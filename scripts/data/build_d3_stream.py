# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""D3 attack_data stream: half-year tasks, technique zero-day lists, per-episode token
bags (pseudonymised events) and timeline ground truth. Author: Rijvan Beg, SRM University-AP."""
from climf.paths import DATA, SCHEMAS, WORK
import glob, json, os, collections, hashlib
import numpy as np, pandas as pd
P = f"{WORK}/parsed/d3"; OUT = f"{WORK}/streams"; ZD = f"{DATA}/zero_day_lists"
S2 = f"{SCHEMAS}"
idx = pd.read_parquet(f"{P}/descriptor_index.parquet")
win = idx[idx.windows == 1]
tech = pd.read_csv(f"{S2}/attack_v20.1_techniques.csv")
tac_order = json.load(open(f"{S2}/attack_v20.1_tactic_order.json"))
short = {"reconnaissance": "TA0043", "resource-development": "TA0042", "initial-access": "TA0001", "execution": "TA0002",
         "persistence": "TA0003", "privilege-escalation": "TA0004", "stealth": "TA0005", "defense-impairment": "TA0112",
         "credential-access": "TA0006", "discovery": "TA0007", "lateral-movement": "TA0008", "collection": "TA0009",
         "command-and-control": "TA0011", "exfiltration": "TA0010", "impact": "TA0040"}
rank = {t[0]: i for i, t in enumerate(tac_order)}
t2tac = {r.id: [short.get(x.strip(), x) for x in str(r.tactics).split("|")] for r in tech.itertuples()}
# events by descriptor
ev = pd.concat([pd.read_parquet(f) for f in glob.glob(f"{P}/events/*.parquet")], ignore_index=True)
ev["ts"] = pd.to_datetime(ev.time, errors="coerce", utc=True, format="mixed")
ev["img"] = ev.Image.fillna("").str.lower().str.rsplit("\\", n=1).str[-1]
ev["pimg"] = ev.ParentImage.fillna("").str.lower().str.rsplit("\\", n=1).str[-1]
rows, gt = [], []
for d, g in win.groupby("descriptor"):
    e = ev[ev.descriptor == d] if False else None
    rows.append(d)
evg = dict(tuple(ev.groupby("descriptor")))
ep = []
for d, g in win.groupby("descriptor"):
    r = g.iloc[0]
    e = evg.get(d)
    toks = collections.Counter()
    t0 = t1 = None; n = 0; chans = []
    if e is not None and len(e):
        n = len(e)
        for col, pre in [("event_id", "eid"), ("channel", "ch"), ("img", "img"), ("pimg", "pimg")]:
            for v, c in e[col].astype(str).value_counts().items():
                if v and v != "nan": toks[f"{pre}:{v}"] += c
        for s in e.cmd_tokens.dropna():
            for w in set(str(s).split()): toks[f"cmd:{w}"] += 1
        t0, t1 = e.ts.min(), e.ts.max(); chans = sorted(e.channel.dropna().unique().tolist())
    techs = [t for t in str(r.techniques_v20_1).split("|") if t]
    date = pd.Timestamp(r.date)
    ep.append(dict(descriptor=d, id=r.id, date=r.date, half=f"{date.year}H{1 if date.month <= 6 else 2}",
                   techniques=techs, anti_forensic=int(g.anti_forensic.max()), n_events=n,
                   first_ts=None if t0 is None or pd.isna(t0) else t0.isoformat(),
                   last_ts=None if t1 is None or pd.isna(t1) else t1.isoformat(), channels="|".join(chans),
                   log_oids="|".join(sorted(g.lfs_oid.dropna())),
                   tokens=json.dumps(dict(toks.most_common(400)))))
    # timeline ground truth: descriptor labels + tactic order + log timestamps (no invented sequences)
    ent = []
    for t in techs:
        tacs = t2tac.get(t) or t2tac.get(t.split(".")[0]) or []
        for ta in tacs: ent.append((rank.get(ta, 99), ta, t))
    ent.sort()
    oid_hash = hashlib.sha256("|".join(sorted(g.lfs_oid.dropna())).encode()).hexdigest()
    gt.append(dict(timeline_id=f"D3::{r.id}", subject=dict(kind="attack_episode", id_hash=oid_hash, stream="D3"),
                   attack_version="Enterprise ATT&CK v20.1",
                   entries=[dict(order=i + 1, time=ep[-1]["first_ts"], tactic_id=ta, technique_id=t, basis="observed")
                            for i, (_, ta, t) in enumerate(ent)],
                   gaps=[dict(kind={"T1685.005": "log_cleared", "T1685.001": "logging_disabled", "T1685": "logging_disabled",
                                    "T1690": "logging_disabled", "T1070.004": "file_deleted"}[t], related_technique=t,
                              between_orders=[], label="observed") for t in techs
                         if t in ("T1685.005", "T1685.001", "T1685", "T1690", "T1070.004")]))
E = pd.DataFrame(ep)
cnt = E.half.value_counts(); hs = sorted(cnt.index); mrg = {}; carry = []
for h in hs:  # a half-year with < 10 episodes is merged into the next (stated)
    carry.append(h)
    if cnt[h] >= 10 or h == hs[-1]:
        for c in carry: mrg[c] = h
        carry = []
E["half"] = E.half.map(mrg)
halves = sorted(E.half.unique()); E["task"] = E.half.map({h: i + 1 for i, h in enumerate(halves)})
seen = set(); E["zero_day_techniques"] = ""
for t in range(1, len(halves) + 1):
    m = E.task == t; new = set()
    for i in E[m].index:
        z = [x for x in E.at[i, "techniques"] if x not in seen and t > 1]
        E.at[i, "zero_day_techniques"] = "|".join(z); new |= set(E.at[i, "techniques"])
    if t > 1:
        zz = collections.Counter(x for s in E[m].zero_day_techniques for x in s.split("|") if x)
        pd.DataFrame([dict(stream="D3", task=t, half=halves[t - 1], technique=k, n_episodes=v, m_min_ok=v >= 10)
                      for k, v in sorted(zz.items())]).to_csv(f"{ZD}/D3_task{t:02d}.csv", index=False)
    seen |= new
E["techniques"] = E.techniques.map("|".join)
E.to_parquet(f"{OUT}/d3_episodes.parquet")
with open(f"{OUT}/d3_timeline_ground_truth.jsonl", "w") as f:
    for g_ in gt: f.write(json.dumps(g_) + "\n")
s = E.groupby(["task", "half"]).agg(episodes=("id", "size"), events=("n_events", "sum"),
     anti_forensic=("anti_forensic", "sum"), zd_eps=("zero_day_techniques", lambda s: (s != "").sum())).reset_index()
s.to_csv(f"{DATA}/summaries/D3_task_summary.csv", index=False)
print(s.to_string()); print("incidents (anti-forensic with Windows logs):", int(E.anti_forensic.sum()),
      "with events:", int(((E.anti_forensic == 1) & (E.n_events > 0)).sum()))
