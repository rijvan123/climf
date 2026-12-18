# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Case study (D2 WinMET): one held-out family followed through detection, discovery by the simulated analyst,
behaviour profile and an ATT&CK v20.1 evidence timeline assembled from its CAPE-signature mappings.
Picks the held-out family confirmed in the most seeds (ties: most reports). Labels: measured (counts, results)
and observed (signature-derived techniques). Usage: python case_study.py --out DIR
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
from climf.paths import SCHEMAS, WORK
import argparse, collections, glob, json, os
import numpy as np, pandas as pd

ap = argparse.ArgumentParser(); ap.add_argument("--out", required=True); ap.add_argument("--runs", default=f"{WORK}/s5_runs"); a = ap.parse_args()
S2 = f"{SCHEMAS}"
tech = pd.read_csv(f"{S2}/attack_v20.1_techniques.csv"); name = dict(zip(tech.id, tech.name))
order = json.load(open(f"{S2}/attack_v20.1_tactic_order.json")); rank = {t[0]: i for i, t in enumerate(order)}
tname = {t[0]: t[1] for t in order}
short = {"reconnaissance": "TA0043", "resource-development": "TA0042", "initial-access": "TA0001", "execution": "TA0002",
         "persistence": "TA0003", "privilege-escalation": "TA0004", "stealth": "TA0005", "defense-impairment": "TA0112",
         "credential-access": "TA0006", "discovery": "TA0007", "lateral-movement": "TA0008", "collection": "TA0009",
         "command-and-control": "TA0011", "exfiltration": "TA0010", "impact": "TA0040"}
t2tac = {r.id: [short.get(x.strip(), x) for x in str(r.tactics).split("|")] for r in tech.itertuples()}
runs = [json.load(open(f)) for f in sorted(glob.glob(f"{a.runs}/D2_climf_seed*.json"))]
held = collections.Counter(f for d in runs for f in d["held_out_families"]); conf = collections.Counter(f for d in runs for f in d["confirmed"])
M = pd.read_parquet(f"{WORK}/streams/d2_meta.parquet", columns=["fam", "task", "ttps", "variant_cluster"])
size = M.fam.value_counts()
def richness(f):  # number of techniques present in >= 50 % of the family's reports, and large variant clusters
    gf = M[M.fam == f]; cc = collections.Counter(t for s in gf.ttps.fillna("") for t in s.split("|") if t)
    vcs = gf.variant_cluster.value_counts()
    return sum(n / len(gf) >= 0.5 for n in cc.values()), int((vcs >= 10).sum())
rich = {f: richness(f) for f in conf}
# pre-stated rule: confirmed in >= 2 seeds, >= 3 variant clusters of >= 10 reports; then most majority techniques
cands = sorted([f for f in conf if conf[f] >= 2 and rich[f][1] >= 3] or list(conf), key=lambda f: (-rich[f][0], -conf[f], -size.get(f, 0)))
fam = cands[0]; g = M[M.fam == fam]
res = dict(family=fam, selection_rule="confirmed in >= 2 seeds, >= 3 variant clusters of >= 10 reports, then most majority techniques", candidates={f: list(rich[f]) + [conf[f]] for f in cands[:8]}, label="measured", seeds=len(runs), held_out_in_seeds=held[fam], confirmed_in_seeds=conf[fam],
           tasks_to_discovery=[d["time_to_discovery"].get(fam) for d in runs if fam in d["time_to_discovery"]],
           reports_per_task=g.task.value_counts().sort_index().to_dict(), variant_clusters=int(g.variant_cluster.nunique()),
           first_task=int(g.task.min()))
cnt = collections.Counter(t for s in g.ttps.fillna("") for t in s.split("|") if t)
top = [(t, c / len(g)) for t, c in cnt.most_common(12)]
res["top_techniques"] = [dict(id=t, name=name.get(t, name.get(t.split(".")[0], "")), share=round(s, 3)) for t, s in top]
# per-variant-cluster profile agreement (observed signatures): Jaccard of each large cluster's majority techniques to the family's
fam_set = {t for t, s in top if s >= 0.5}
vc = g.variant_cluster.value_counts(); jac = []
for c in vc[vc >= 10].index:
    gc = g[g.variant_cluster == c]; cc = collections.Counter(t for s in gc.ttps.fillna("") for t in s.split("|") if t)
    cs = {t for t, n in cc.items() if n / len(gc) >= 0.5}
    if fam_set | cs: jac.append(len(fam_set & cs) / len(fam_set | cs))
res["variant_cluster_jaccard_to_family_profile"] = dict(n=len(jac), mean=float(np.mean(jac)) if jac else None, min=float(np.min(jac)) if jac else None)
# timeline for the family medoid by technique coverage (report with most majority techniques), ordered by tactic (Eq. 13 ordering rule)
cov = g.ttps.fillna("").map(lambda s: len(set(s.split("|")) & fam_set)); rep = g.loc[cov.idxmax()]
ents = []
for t in sorted(set(x for x in rep.ttps.split("|") if x)):
    tac = min(t2tac.get(t) or t2tac.get(t.split(".")[0]) or ["TA9999"], key=lambda x: rank.get(x, 99))
    ents.append(dict(tactic_id=tac, tactic=tname.get(tac, ""), technique_id=t, technique=name.get(t, name.get(t.split(".")[0], "")),
                     share_in_family=round(cnt[t] / len(g), 3), basis="observed (CAPE signature -> ATT&CK v20.1)"))
ents.sort(key=lambda e: (rank.get(e["tactic_id"], 99), e["technique_id"]))
for i, e in enumerate(ents): e["order"] = i + 1
res["timeline_medoid"] = ents
os.makedirs(a.out, exist_ok=True); json.dump(res, open(f"{a.out}/case_study_D2.json", "w"), indent=1, default=int)
print(json.dumps({k: v for k, v in res.items() if k != "timeline_medoid"}, indent=1, default=int)); print(len(ents), "timeline entries")
