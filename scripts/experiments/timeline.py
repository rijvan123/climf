# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Evidence-timeline assembler (Algorithm 2, Eqs. 13 and 19) on D3 attack_data episodes, with the
Sigma-style rule baseline, anti-forensic masks (simulated) and the 33 real evidence-destroying incidents.
Usage: python timeline.py [--frac 1.0] [--seed 0] --out DIR
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
from climf.paths import DATA, SCHEMAS, WORK
import argparse, collections, csv, glob, json, os, sys, time
import numpy as np, pandas as pd
from climf import core as L, sigma_rules
from sklearn.feature_extraction import FeatureHasher
from sklearn.linear_model import SGDClassifier
from scipy.stats import kendalltau

S2 = f"{SCHEMAS}"
AF = {"T1685.005": "log_cleared", "T1685.001": "logging_disabled", "T1685": "logging_disabled",
      "T1690": "logging_disabled", "T1070.004": "file_deleted", "T1070.006": "timestamp_inconsistent",
      "T1027.002": "packing"}
tech = pd.read_csv(f"{S2}/attack_v20.1_techniques.csv"); valid = set(tech.id)
order = json.load(open(f"{S2}/attack_v20.1_tactic_order.json")); rank = {t[0]: i for i, t in enumerate(order)}
short = {"reconnaissance": "TA0043", "resource-development": "TA0042", "initial-access": "TA0001", "execution": "TA0002",
         "persistence": "TA0003", "privilege-escalation": "TA0004", "stealth": "TA0005", "defense-impairment": "TA0112",
         "credential-access": "TA0006", "discovery": "TA0007", "lateral-movement": "TA0008", "collection": "TA0009",
         "command-and-control": "TA0011", "exfiltration": "TA0010", "impact": "TA0040"}
t2tac = {r.id: [short.get(x.strip(), x) for x in str(r.tactics).split("|")] for r in tech.itertuples()}


def first_tactic(t):
    tac = t2tac.get(t) or t2tac.get(t.split(".")[0]) or ["TA9999"]
    return min(tac, key=lambda x: rank.get(x, 99))


def tokens_from_events(e):
    toks = collections.Counter()
    for col, pre in [("event_id", "eid"), ("channel", "ch"), ("img", "img"), ("pimg", "pimg")]:
        for v, c in e[col].astype(str).value_counts().items():
            if v and v != "nan": toks[f"{pre}:{v}".lower()] += c
    for s in e.cmd_tokens.dropna():
        for w in set(str(s).lower().split()): toks[f"cmd:{w}"] += 1
    return dict(toks.most_common(400))


def apply_mask(e, kind, rng):
    """Simulated anti-forensic masks on an episode's events (labelled 'simulated')."""
    if len(e) == 0: return e
    if kind == "log_cleared":  # all events before a random cut are removed
        ts = e.ts.sort_values(); cut = ts.iloc[int(rng.integers(0, len(ts)))]
        return e[e.ts >= cut]
    if kind == "logging_disabled":  # one channel stops logging
        ch = rng.choice(e.channel.dropna().unique()) if e.channel.notna().any() else None
        return e[e.channel != ch]
    if kind == "file_deleted":  # file-creation and file-delete telemetry lost (Sysmon 11, 23, 26)
        return e[~e.event_id.astype(str).isin(["11", "23", "26"])]
    if kind == "timestomp":  # timestamps of a random 20% shifted by up to 30 days (simulated only)
        e = e.copy(); m = rng.random(len(e)) < 0.2
        e.loc[m, "ts"] = e.loc[m, "ts"] - pd.to_timedelta(rng.integers(1, 30, m.sum()), unit="D"); return e
    return e


def gap_flags(e, n_full_channels):
    """Heuristic gap detection from the evidence itself (no labels)."""
    g = []
    if len(e) == 0: return ["missing_source"]
    eids = set(e.event_id.astype(str))
    if eids & {"1102", "104"}: g.append("log_cleared")
    if e.channel.nunique() < n_full_channels: g.append("logging_disabled")
    ts = e.ts.dropna().sort_values()
    if len(ts) > 5:
        d = ts.diff().dt.total_seconds().dropna()
        if (d < 0).any() or d.max() > 20 * max(d.median(), 1.0) + 3600: g.append("timestamp_inconsistent")
    return g


def assemble(pred, sig_hits, w, first_ts, thr=0.5):
    """Eq. (13) noisy-OR per technique, then order by time -> tactic order -> technique id."""
    techs = set(pred) | set(sig_hits)
    ent = []
    for t in techs:
        ev = []
        if t in pred: ev.append(("detector", pred[t]))
        if t in sig_hits: ev.append(("event_log", 1.0))
        conf = 1 - np.prod([1 - w[s] * p for s, p in ev])
        if conf >= thr:
            ent.append(dict(time=first_ts, tactic_id=first_tactic(t), technique_id=t, confidence=float(conf),
                            evidence=[dict(source=s, weight=float(w[s])) for s, _ in ev], basis="observed"))
    ent.sort(key=lambda x: (x["time"] or "", rank.get(x["tactic_id"], 99), x["technique_id"]))
    for i, x in enumerate(ent): x["order"] = i + 1
    return ent


def score(ent, gt):
    p = [x["technique_id"] for x in ent]; P, G = set(p), set(gt)
    tp = len(P & G); prec = tp / len(P) if P else 0.0; rec = tp / len(G) if G else np.nan
    f1 = 2 * prec * rec / (prec + rec) if prec + rec > 0 else 0.0
    common = [t for t in gt if t in P]
    tau = np.nan
    if len(common) >= 2:
        gr = [rank.get(first_tactic(t), 99) for t in common]; pr = [p.index(t) for t in common]
        tau = kendalltau(gr, pr).statistic if len(set(gr)) > 1 else np.nan
    return dict(precision=prec, recall=rec, f1=f1, kendall_tau=tau, completeness=rec)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--frac", type=float, default=1.0); ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", default=f"{DATA}/summaries/dryrun"); a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True); rng = np.random.default_rng(a.seed); t0 = time.time()
    E = pd.read_parquet(f"{WORK}/streams/d3_episodes.parquet")
    if a.frac < 1:
        keep = E.anti_forensic.eq(1) | (rng.random(len(E)) < a.frac); E = E[keep]
    cols = ["event_id", "time", "channel", "Image", "ParentImage", "cmd_tokens", "descriptor"]; keepd = set(E.descriptor)
    ev = pd.concat([d[d.descriptor.isin(keepd)] for d in (pd.read_parquet(f, columns=[c for c in cols if c in __import__("pyarrow.parquet").parquet.ParquetFile(f).schema_arrow.names]).reindex(columns=cols) for f in sorted(glob.glob(f"{WORK}/parsed/d3/events/*.parquet")))],
                   ignore_index=True)
    for c in ["event_id", "channel", "descriptor"]: ev[c] = ev[c].astype("category")
    ev["ts"] = pd.to_datetime(ev.time, errors="coerce", utc=True, format="mixed")
    ev["img"] = ev.Image.fillna("").str.lower().str.rsplit("\\", n=1).str[-1]
    ev["pimg"] = ev.ParentImage.fillna("").str.lower().str.rsplit("\\", n=1).str[-1]
    evg = dict(tuple(ev.groupby("descriptor")))
    rules = sigma_rules.load_rules(f"{WORK}/raw/sigma/sigma", valid)
    H = FeatureHasher(2 ** 14, input_type="dict")
    vec = lambda toks: H.transform([{k: np.log1p(v) for k, v in t.items()} for t in toks])
    E = E.sort_values("task"); tasks = sorted(E.task.unique())
    w = {"detector": 0.9, "event_log": 0.5}; thr = 0.5  # refitted on validation tasks <= 3 below
    val = []
    out = collections.defaultdict(list); seen_t = set(); clf = {}
    for t in tasks:
        cur = E[E.task == t]
        if t > tasks[0] and clf:
            for mask in ["none", "log_cleared", "logging_disabled", "file_deleted", "timestomp", "incident_replay"]:
                rows = cur if mask != "incident_replay" else cur[cur.anti_forensic == 1]
                for r in rows.itertuples():
                    e = evg.get(r.descriptor, ev.iloc[:0]); nch = e.channel.nunique() if len(e) else 0
                    em = apply_mask(e, mask, rng) if mask not in ("none", "incident_replay") else e
                    toks = tokens_from_events(em) if len(em) else {}
                    x = vec([toks]); pred = {k: float(c.predict_proba(x)[0, 1]) for k, c in clf.items()}
                    pred = {k: v for k, v in pred.items() if v >= 0.2}
                    hits = sigma_rules.match(rules, set(toks))
                    first = None if em.ts.dropna().empty else em.ts.min().isoformat()
                    gt = [x_ for x_ in r.techniques.split("|") if x_]
                    if mask == "none" and t <= tasks[min(2, len(tasks) - 1)]: val.append((pred, hits, first, gt))
                    for name, ent in (("climf", assemble(pred, hits, w, first, thr)),
                                      ("detector_only", assemble(pred, {}, w, first)),
                                      ("sigma_rules", assemble({}, hits, {"detector": 0, "event_log": 1.0}, first))):
                        s = score(ent, gt)
                        gflags = set(gap_flags(em, nch)) | {AF[x["technique_id"]] for x in ent if x["technique_id"] in AF}
                        true_g = {AF[t_] for t_ in gt if t_ in AF} | ({mask.replace("timestomp", "timestamp_inconsistent")} if mask not in ("none", "incident_replay") else set())
                        s.update(task=int(t), mask=mask, method=name, episode=r.id, n_gt=len(gt),
                                 zero_day_techniques=len([g for g in gt if g not in seen_t]),
                                 gap_true=len(true_g), gap_hit=len(true_g & gflags), gap_false=len(gflags - true_g),
                                 gap_label="observed" if mask in ("none", "incident_replay") else "simulated")
                        out["rows"].append(s)
                        if mask == "incident_replay" and name == "climf":
                            out["examples"].append(dict(ground_truth=gt, events=int(len(em)), channels=int(nch),
                                                        first_event=first, last_event=None if em.ts.dropna().empty else em.ts.max().isoformat(),
                                                        gap_flags=sorted(gflags), true_gaps=sorted(true_g), entries=ent, **{k_: v_ for k_, v_ in s.items()}))
        # train the multi-label detector on all labelled episodes so far (tasks <= t)
        hist = E[E.task <= t]
        Xh = vec([json.loads(s) for s in hist.tokens]); Y = [set(s.split("|")) for s in hist.techniques]
        labs = sorted({x for y in Y for x in y if x})
        clf = {}
        for lab in labs:
            yb = np.array([lab in y for y in Y])
            if yb.sum() >= 2 and (~yb).sum() >= 2:
                clf[lab] = SGDClassifier(loss="log_loss", alpha=1e-4, max_iter=30, class_weight="balanced", random_state=a.seed).fit(Xh, yb)
        seen_t |= set(labs)
        if t == tasks[min(2, len(tasks) - 1)] and out["rows"]:  # fit source weights on validation tasks <= 3
            best = (-1, w, thr)
            for wd in (0.25, 0.5, 0.75, 1.0):
                for we in (0.25, 0.5, 0.75, 1.0):
                    for th in (0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8):
                        ww = {"detector": wd, "event_log": we}
                        f = np.mean([score(assemble(p_, h_, ww, f_, th), g_)["f1"] for p_, h_, f_, g_ in val])
                        if f > best[0]: best = (f, ww, th)
            _, w, thr = best; print("validation weights", w, "threshold", thr, "F1", round(best[0], 4), flush=True)
    json.dump(out["examples"], open(f"{a.out}/D3_incident_timelines_seed{a.seed}.json", "w"), indent=1, default=str)
    R = pd.DataFrame(out["rows"])
    R.to_csv(f"{a.out}/D3_timeline_rows_seed{a.seed}.csv", index=False)
    summ = R.groupby(["method", "mask"]).agg(f1=("f1", "mean"), precision=("precision", "mean"), recall=("recall", "mean"),
                                             kendall_tau=("kendall_tau", "mean"), gap_recall=("gap_hit", "sum"),
                                             gap_true=("gap_true", "sum"), gap_false=("gap_false", "sum"),
                                             episodes=("episode", "nunique")).reset_index()
    summ["gap_recall"] = summ.gap_recall / summ.gap_true.replace(0, np.nan)
    summ.to_csv(f"{a.out}/D3_timeline_summary_seed{a.seed}.csv", index=False)
    json.dump(dict(source_weights=w, threshold=thr, seconds=round(time.time() - t0, 1), frac=a.frac,
                   label="measured (dry run)" if a.frac < 1 else "measured"), open(f"{a.out}/D3_timeline_meta_seed{a.seed}.json", "w"))
    print(summ.to_string())


if __name__ == "__main__":
    main()
