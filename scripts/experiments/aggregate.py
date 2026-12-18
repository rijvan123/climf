# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""S5 aggregation: per-run summaries, mean +/- s.d. over seeds, paired tests with Holm correction, bootstrap 95 % CIs,
effect sizes (Cohen's d_z), exact P values. Writes CSV and Markdown tables. All values: measured.
Usage: python aggregate.py --runs /work/s5_runs --sweep /work/s5_sweep --side /work/s5_out --out DIR
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
from climf.paths import WORK
import argparse, glob, json, os
import numpy as np, pandas as pd
from scipy import stats

ap = argparse.ArgumentParser(); ap.add_argument("--runs", default=f"{WORK}/s5_runs"); ap.add_argument("--sweep", default=f"{WORK}/s5_sweep")
ap.add_argument("--side", default=f"{WORK}/s5_out"); ap.add_argument("--out", required=True); a = ap.parse_args()
os.makedirs(a.out, exist_ok=True); rng = np.random.default_rng(0)
NAMES = dict(climf="CLIMF", joint="Joint retraining", finetune="Fine-tuning", lgbm="LightGBM", xgb="XGBoost", ewc="EWC",
             lwf="LwF", er="ER", icarl="iCaRL", madar="MADAR-style", gan="GAN replay (MalCL-style)", vae="VAE replay",
             climf_closed="CLIMF, closed set (no rejection)", climf_ordinary="CLIMF, ordinary split conformal",
             climf_known_only="CLIMF, known-class replay only", climf_no_contrastive="CLIMF, no variant contrastive loss",
             climf_no_distill="CLIMF, no distillation", climf_no_replay="CLIMF, no generative replay")
MAIN = ["joint", "finetune", "lgbm", "xgb", "ewc", "lwf", "er", "icarl", "madar", "gan", "vae", "climf"]
ABL = ["climf", "climf_known_only", "climf_no_contrastive", "climf_closed", "climf_ordinary", "climf_no_distill", "climf_no_replay"]
TASKCOLS = ["det_auroc", "det_tpr", "det_fpr", "prec_pi1", "prec_pi5", "prec_pi10", "zd_auroc_proto", "zd_auroc_msp", "zd_auroc_energy",
            "zd_auroc_mahalanobis", "zd_auroc_openmax", "zd_auroc_proto_named", "zd_auroc_proto_norm", "oscr", "far_known_malware",
            "tpr_unknown", "disc_purity", "disc_ari", "disc_nmi", "disc_queries", "disc_clusters", "kmeans_input_ari", "hdbscan_input_ari",
            "challenge_detect_rate", "family_macro_f1_known", "acc_known", "zd_auroc_near_proto", "zd_auroc_far_proto",
            "zd_auroc_near_msp", "zd_auroc_far_msp"]


def load(folder):
    rows = []
    for f in sorted(glob.glob(f"{folder}/*_seed*.json")):
        d = json.load(open(f))
        if "per_task" not in d or "forgetting" not in d: continue
        P = pd.DataFrame(d["per_task"]); tag = os.path.basename(f).split("_seed")[0]
        r = dict(stream=d["stream"], method=d["method"], tag=tag, seed=d["seed"], **d["forgetting"], AUT_F1=d.get("aut_f1"),
                 AUT_ZD=d.get("aut_zd_auroc"), confirmed=len(d.get("confirmed", [])), held_out=len(d.get("held_out_families", [])),
                 memory_mb=P.memory_mb.max() if "memory_mb" in P else np.nan, train_s=P.train_seconds.sum() if "train_seconds" in P else np.nan,
                 seconds=d.get("seconds"), n_tasks=len(P))
        ttd = d.get("time_to_discovery") or {}
        r["time_to_discovery_mean"] = float(np.mean(list(ttd.values()))) if ttd else np.nan
        for c in TASKCOLS:
            if c in P: r[c] = float(np.nanmean(P[c].astype(float))) if P[c].notna().any() else np.nan
        rows.append(r)
    return pd.DataFrame(rows)


def msd(x):
    x = np.asarray(x, float); x = x[~np.isnan(x)]
    if len(x) == 0: return "–"
    return f"{x.mean():.3f} ± {x.std(ddof=1):.3f}" if len(x) > 1 else f"{x.mean():.3f}"


def paired(base, other):
    """Paired over seeds: difference other - base; t-test exact P, Cohen's d_z, bootstrap 95 % CI of the mean difference."""
    m = base.index.intersection(other.index); d = (other[m] - base[m]).dropna()
    if len(d) < 3: return dict(n=len(d), diff=np.nan, ci_lo=np.nan, ci_hi=np.nan, p=np.nan, dz=np.nan)
    bs = [rng.choice(d.values, len(d)).mean() for _ in range(10000)]
    t = stats.ttest_rel(other[d.index], base[d.index])
    sd = d.std(ddof=1)
    return dict(n=len(d), diff=d.mean(), ci_lo=np.quantile(bs, .025), ci_hi=np.quantile(bs, .975), p=float(t.pvalue),
                dz=d.mean() / sd if sd > 0 else np.nan)


def holm(p):
    p = np.asarray(p, float); o = np.argsort(np.where(np.isnan(p), 2, p)); adj = np.full(len(p), np.nan); run = 0
    m = (~np.isnan(p)).sum()
    for k, i in enumerate(o):
        if np.isnan(p[i]): continue
        run = max(run, min(1, (m - k) * p[i])); adj[i] = run
    return adj


R = load(a.runs); R.to_csv(f"{a.out}/runs_summary.csv", index=False)
md = ["# S5 tables (all values measured; mean ± s.d. over seeds)\n"]
# ---------------- Table 3: main results, all tiers, with 95 % CI and exact P of CLIMF vs the best baseline per metric
TIER = dict(joint="R0", finetune="R0", lgbm="R0", xgb="R0", ewc="R1", lwf="R1", er="R1", icarl="R1", madar="R1", gan="R1", vae="R1", climf="Ours")
cols = [("A_T", "A_T", 1), ("F", "F", -1), ("AUT_F1", "AUT (macro-F1)", 1), ("zd_auroc_proto", "Zero-day AUROC", 1), ("oscr", "OSCR", 1),
        ("det_auroc", "Detection AUROC", 1), ("memory_mb", "Memory (MB)", 0)]
T2, CMP = [], []
for s in ["D1", "D2", "D4", "D4dyn"]:
    for m in MAIN:
        g = R[(R.stream == s) & (R.tag == f"{s}_{m}")]
        if g.empty: continue
        row = {"Stream": s, "Tier": TIER[m], "Method": NAMES[m], "Seeds": len(g)}
        for c, n, _ in cols:
            v = g[c] if c in g else pd.Series(dtype=float)
            if c == "zd_auroc_proto" and m in ("lgbm", "xgb"): v = g["zd_auroc_msp"] if "zd_auroc_msp" in g else v
            row[n] = msd(v)
        T2.append(row)
    base = R[(R.tag == f"{s}_climf")].set_index("seed")
    for c, n, sign in cols:
        if sign == 0 or c not in R or base.empty or base[c].isna().all(): continue
        cand = {m: R[(R.tag == f"{s}_{m}")].set_index("seed")[c] for m in MAIN if m != "climf" and not (c in ("zd_auroc_proto", "oscr") and m in ("lgbm", "xgb"))}
        cand = {m: v for m, v in cand.items() if len(v.dropna())}
        if not cand: continue
        best = max(cand, key=lambda m: sign * cand[m].mean())
        st = paired(cand[best], base[c]); CMP.append(dict(Stream=s, Metric=n, Best_baseline=NAMES[best], Best=msd(cand[best]), CLIMF=msd(base[c]), **st))
T2 = pd.DataFrame(T2); T2.to_csv(f"{a.out}/Table3_main.csv", index=False)
CMP = pd.DataFrame(CMP)
if len(CMP): CMP.to_csv(f"{a.out}/Table3b_climf_vs_best.csv", index=False)
md += ["## Table 3. Main results, all tiers (mean ± s.d. over seeds; zero-day AUROC for LightGBM/XGBoost uses MSP)\n", T2.to_markdown(index=False), "\n",
       "## Table 3 (continued). CLIMF minus the best baseline per metric (paired over seeds; bootstrap 95 % CI; exact two-sided P, paired t-test; Cohen's d_z)\n",
       CMP.assign(p=CMP.p.map(lambda v: f"{v:.2e}")).round(4).to_markdown(index=False) if len(CMP) else "", "\n"]
NCLAIM = dict(climf_known_only="N1 zero-day replay", climf_closed="N1 rejection", climf_ordinary="N1 drift weighting",
              climf_no_replay="N1 generative replay", climf_no_distill="N1 distillation", climf_no_contrastive="N2 variant invariance")
# ---------------- Table 3: ablations vs CLIMF (paired over seeds, Holm across all comparisons of the table)
T3 = []
for s in ["D1", "D2"]:
    base = R[(R.tag == f"{s}_climf")].set_index("seed")
    for m in ABL[1:]:
        o = R[(R.tag == f"{s}_{m}")].set_index("seed")
        if o.empty or base.empty: continue
        for c, n in [("A_T", "A_T"), ("F", "F"), ("zd_auroc_proto", "Zero-day AUROC"), ("far_known_malware", "False rejection (known malware)"),
                     ("disc_purity", "Discovery purity")]:
            if c not in o or c not in base: continue
            st = paired(base[c], o[c]); T3.append(dict(Claim=NCLAIM[m], Stream=s, Variant=NAMES[m], Metric=n, CLIMF=msd(base[c]), Variant_value=msd(o[c]), **st))
# N2 profile update and N3 components, from the profile and timeline runs (paired over seeds)
for f in sorted(glob.glob(f"{a.side}/profiles2/*_profiles_climf_seed*.json")): pass
PRx = []
for f in sorted(glob.glob(f"{a.side}/profiles2/*_profiles_climf_seed*.json")):
    d = json.load(open(f)); P = pd.DataFrame(d["per_task"]); PRx.append(dict(stream=d["stream"], seed=d["seed"],
        dec=np.nanmean(P.stability_decoder.astype(float)), frq=np.nanmean(P.stability_frequency.astype(float)),
        adec=np.nanmean(P.attribution_acc_decoder.astype(float)), afrq=np.nanmean(P.attribution_acc_frequency.astype(float))))
PRx = pd.DataFrame(PRx)
for s_ in ["D1", "D2"]:
    g = PRx[PRx.stream == s_].set_index("seed") if len(PRx) else pd.DataFrame()
    if len(g):
        T3.append(dict(Claim="N2 continual profile", Stream=s_, Variant="Frequency profiles instead of decoder", Metric="Stability on unseen variant clusters",
                       CLIMF=msd(g.dec), Variant_value=msd(g.frq), **paired(g.dec, g.frq)))
        T3.append(dict(Claim="N2 continual profile", Stream=s_, Variant="Frequency profiles instead of decoder", Metric="Attribution accuracy, unseen variants",
                       CLIMF=msd(g.adec), Variant_value=msd(g.afrq), **paired(g.adec, g.afrq)))
TLr = [pd.read_csv(f).assign(seed=int(f.split("seed")[1].split(".")[0])) for f in sorted(glob.glob(f"{a.side}/timeline/D3_timeline_summary_seed*.csv"))]
if TLr:
    TLr = pd.concat(TLr)
    for mask, lab in [("none", "no mask"), ("incident_replay", "real incidents")]:
        b = TLr[(TLr.method == "climf") & (TLr["mask"] == mask)].set_index("seed")
        for alt, an in [("sigma_rules", "Sigma-style rules only"), ("detector_only", "Detector only (no event-log fusion)")]:
            o = TLr[(TLr.method == alt) & (TLr["mask"] == mask)].set_index("seed")
            for c, n in [("f1", f"Technique F1 ({lab})"), ("recall", f"Technique recall ({lab})"), ("gap_recall", f"Gap-flag recall ({lab})")]:
                T3.append(dict(Claim="N3 timeline assembler", Stream="D3", Variant=an, Metric=n, CLIMF=msd(b[c]), Variant_value=msd(o[c]), **paired(b[c], o[c])))
T3 = pd.DataFrame(T3)
if len(T3):
    T3["p_holm"] = np.nan  # Holm within each family of comparisons: one stream x one metric (all variants vs CLIMF)
    for _, ix in T3.groupby(["Stream", "Metric"]).groups.items(): T3.loc[ix, "p_holm"] = holm(T3.loc[ix, "p"].values)
    T3.to_csv(f"{a.out}/Table4_ablations.csv", index=False)
    show = T3.copy()
    for c in ["diff", "ci_lo", "ci_hi", "dz"]: show[c] = show[c].map(lambda v: f"{v:.3f}" if pd.notna(v) else "–")
    for c in ["p", "p_holm"]: show[c] = show[c].map(lambda v: f"{v:.2e}" if pd.notna(v) else "–")
    md += ["## Table 4. Ablations tied to N1–N3 (difference = variant − CLIMF; paired t-test over seeds; Holm-adjusted within each stream and metric)\n",
           show.to_markdown(index=False), "\n"]
# ---------------- Table 4: zero-day scores, discovery, profiles
T4 = []
for s in ["D1", "D2", "D4", "D4dyn"]:
    g = R[R.tag == f"{s}_climf"]
    if g.empty: continue
    row = {"Stream": s}
    for c, n in [("zd_auroc_proto", "Eq. 7 prototype"), ("zd_auroc_msp", "MSP"), ("zd_auroc_energy", "Energy"), ("zd_auroc_mahalanobis", "Mahalanobis"),
                 ("zd_auroc_openmax", "OpenMax-style")]:
        row[n] = msd(g[c]) if c in g else "–"
    cf = sorted(glob.glob(f"{a.side}/cade/{s}_cade_seed*.json"))
    row["CADE-style"] = msd([np.nanmean([t.get("zd_auroc_cade", np.nan) for t in json.load(open(f))["per_task"]]) for f in cf]) if cf else "–"
    for c, n in [("disc_purity", "Discovery purity"), ("disc_ari", "Discovery ARI"), ("kmeans_input_ari", "k-means (input) ARI"),
                 ("hdbscan_input_ari", "HDBSCAN (input) ARI"), ("disc_queries", "Analyst queries / task"), ("confirmed", "Families confirmed"),
                 ("time_to_discovery_mean", "Tasks to discovery")]:
        row[n] = msd(g[c]) if c in g else "–"
    T4.append(row)
T4 = pd.DataFrame(T4); T4.to_csv(f"{a.out}/ESM_TableS5_zero_day_discovery.csv", index=False)
md += ["## ESM Table S5. Zero-day scores (CLIMF encoder) and discovery with the simulated analyst\n", T4.to_markdown(index=False), "\n"]
# profiles
PR = []
for f in sorted(glob.glob(f"{a.side}/profiles2/*_profiles_climf_seed*.json")):
    d = json.load(open(f)); P = pd.DataFrame(d["per_task"])
    PR.append(dict(stream=d["stream"], seed=d["seed"], **{c: float(np.nanmean(P[c].astype(float))) for c in
              ["token_f1_decoder", "token_f1_freq_global", "token_f1_freq_family_oracle", "attribution_acc_decoder", "attribution_acc_frequency",
               "stability_decoder", "stability_frequency", "drift_js_mean"] if c in P},
              drift_alarms=int(P.get("drift_alarms", pd.Series(dtype=float)).fillna(0).sum()), drift_tested=int(P.get("drift_tested", pd.Series(dtype=float)).fillna(0).sum()),
              observed_changes=int(P.get("observed_changes", pd.Series(dtype=float)).fillna(0).sum()),
              alarm_and_change=int(P.get("alarm_and_change", pd.Series(dtype=float)).fillna(0).sum())))
PR = pd.DataFrame(PR)
if len(PR):
    from scipy.stats import hypergeom
    PR["alarm_precision"] = PR.alarm_and_change / PR.drift_alarms.replace(0, np.nan)
    PR["alarm_recall"] = PR.alarm_and_change / PR.observed_changes.replace(0, np.nan)
    PR["change_base_rate"] = PR.observed_changes / PR.drift_tested.replace(0, np.nan)
    PR["p_overlap_vs_chance"] = [float(hypergeom.sf(k - 1, N, K, n)) if N > 0 and n > 0 else np.nan
                                 for k, N, K, n in zip(PR.alarm_and_change, PR.drift_tested, PR.observed_changes, PR.drift_alarms)]
    PR.to_csv(f"{a.out}/profiles_runs.csv", index=False)
    t = PR.groupby("stream").agg(lambda x: msd(x)).drop(columns="seed").reset_index()
    md += ["## ESM Table S6. Behaviour profiles (unseen variant clusters)\n", t.to_markdown(index=False), "\n"]
# ---------------- Table 5: timelines
TL = pd.concat([pd.read_csv(f).assign(seed=int(f.split("seed")[1].split(".")[0])) for f in sorted(glob.glob(f"{a.side}/timeline/D3_timeline_summary_seed*.csv"))]) \
    if glob.glob(f"{a.side}/timeline/D3_timeline_summary_seed*.csv") else pd.DataFrame()
if len(TL):
    TL.to_csv(f"{a.out}/timeline_runs.csv", index=False)
    t5 = TL.groupby(["mask", "method"]).agg(F1=("f1", msd), Precision=("precision", msd), Recall=("recall", msd),
                                            Gap_recall=("gap_recall", msd), Episodes=("episodes", "first")).reset_index()
    t5.to_csv(f"{a.out}/ESM_TableS7_timelines.csv", index=False)
    md += ["## ESM Table S7. Evidence timelines on D3 under anti-forensic masks (simulated) and the real incidents (observed)\n", t5.to_markdown(index=False), "\n"]
# ---------------- cross-source, MIA, ledger, sweeps (ESM)
CS = []
for f in sorted(glob.glob(f"{a.side}/cross/cross_source_seed*.json")):
    d = json.load(open(f)); CS += [dict(seed=d["seed"], **r) for r in d["runs"]]
CS = pd.DataFrame(CS)
if len(CS):
    CS.to_csv(f"{a.out}/cross_source_runs.csv", index=False)
    t = CS.groupby(["source", "target", "method"]).agg(**{k: (k, msd) for k in ["acc_shared", "macro_f1_shared", "acc_shared_in_source", "zd_auroc_proto", "zd_auroc_msp"] if k in CS}).reset_index()
    md += ["## ESM Table S1. Cross-source test (7 alias-matched families)\n", t.to_markdown(index=False), "\n"]
MI = []
for f in sorted(glob.glob(f"{a.side}/mia/*_mia_seed*.json")):
    d = json.load(open(f)); MI += [dict(seed=d["seed"], **r) for r in d["per_task"]]
MI = pd.DataFrame(MI)
if len(MI):
    MI.to_csv(f"{a.out}/mia_runs.csv", index=False)
    t = MI.groupby("task").agg(**{k: (k, msd) for k in ["mia_auroc_loss", "dcr_ratio", "copy_rate", "closer_to_member_share"]}).reset_index()
    md += ["## ESM Table S2. Membership inference and memorisation of the latent generator (D2)\n", t.to_markdown(index=False), "\n"]
LG = [json.load(open(f)) for f in sorted(glob.glob(f"{a.side}/ledger/ledger_tests_seed*.json"))]
if LG:
    rows = [dict(seed=d["seed"], attack=k, **v) for d in LG for k, v in d["tamper"].items()]
    t = pd.DataFrame(rows).groupby("attack").agg(trials=("trials", "sum"), detected=("detected_rate", "mean"),
                                                  detected_with_anchor=("detected_rate_with_anchor", "mean"), localised=("localised_rate", "mean")).reset_index()
    t.to_csv(f"{a.out}/ledger_tamper.csv", index=False)
    md += [f"## ESM Table S3. Ledger tamper tests ({LG[0]['entries']} entries, {len(LG)} seeds)\n", t.to_markdown(index=False), "\n"]
SW = load(a.sweep)
if len(SW):
    MAP = {"_mem5": "mem=5", "_mem10": "mem=10", "_mem40": "mem=40", "_d32": "d=32", "_d128": "d=128", "_B10": "B=10", "_B25": "B=25",
           "_B100": "B=100", "_a01": "a=0.01", "_a10": "a=0.1", "_lr0": "lr=0", "_lr05": "lr=0.5", "_lr2": "lr=2", "_lz0": "lz=0",
           "_lz1": "lz=1", "_ld0": "ld=0", "_ld2": "ld=2"}
    sr = SW.assign(setting=SW.tag.str.replace("D2_climf", "").map(MAP))
    sr = pd.concat([sr, R[R.tag == "D2_climf"].assign(setting="default")]); sr.to_csv(f"{a.out}/sweeps_runs.csv", index=False)
    base = R[R.tag == "D2_climf"].set_index("seed")
    rows = []
    for tag, g in SW.groupby("tag"):
        g = g.set_index("seed"); r = dict(setting=tag.replace("D2_climf_", ""), seeds=len(g))
        for c in ["A_T", "F", "zd_auroc_proto", "disc_purity", "far_known_malware", "memory_mb"]:
            if c in g: r[c] = msd(g[c])
        st = paired(base["A_T"], g["A_T"]) if len(base) else {}
        r.update(dA_T=st.get("diff"), p=st.get("p")); rows.append(r)
    b = dict(setting="default (20 MB, d=64, B=50, alpha=0.05, lambda_r=1, lambda_z=0.5, lambda_d=1)", seeds=len(base))
    for c in ["A_T", "F", "zd_auroc_proto", "disc_purity", "far_known_malware", "memory_mb"]: b[c] = msd(base[c]) if c in base else "–"
    t = pd.DataFrame([b] + rows); t["p_holm"] = holm(t.p.values.astype(float)) if "p" in t else np.nan
    t.to_csv(f"{a.out}/Table5_sensitivity.csv", index=False)
    md += ["## Table 5. Parameter sensitivity on D2 (CLIMF; difference in A_T vs default, paired over seeds, Holm across settings)\n", t.to_markdown(index=False), "\n"]
open(f"{a.out}/S5_tables.md", "w").write("\n".join(md))
print("\n".join(md)[:6000])
