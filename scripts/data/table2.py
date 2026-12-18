# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Table 2: datasets, versions, licences, records, tasks, known/zero-day families or techniques per task, base rates,
label budget and stress masks (all counts measured from the S4 streams). Usage: python table2.py --out DIR
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
from climf.paths import WORK
import argparse, os, sys
import numpy as np, pandas as pd
from climf import streams

ap = argparse.ArgumentParser(); ap.add_argument("--out", required=True); a = ap.parse_args()
SRC = {"D1": ("EMBER2024 (thrember features v3, 2,568 dims)", "HF joyce8/EMBER2024; thrember 0ef753e", "Apache-2.0", "Calendar month"),
       "D2": ("WinMET v3 (CAPEv2 reports)", "Zenodo 16414116", "GPL-3.0-or-later", "Calendar quarter"),
       "D4": ("Quo Vadis, static (EMBER v2, 2,381 dims)", "HF dtrizna/quovadis-ember fc2e98f", "Apache-2.0", "Jan 2022 / Apr 2022"),
       "D4dyn": ("Quo Vadis, dynamic (Speakeasy)", "HF dtrizna/quovadis-speakeasy fc2e98f", "Apache-2.0", "Jan 2022 / Apr 2022"),
       "D5": ("Avast-CTU (reduced CAPEv2 reports)", "Drive link in repo README, b4210e5", "MIT", "Calendar quarter")}
rows = []
for s in ["D1", "D2", "D4", "D4dyn", "D5"]:
    tasks, H, ch = streams.load(s, 1.0, seed=0)
    seen, kn, zd, n = set(), [], [], 0
    fams_all = set()
    for T in tasks:
        f = set(x for x in T["fam"] if x not in ("__benign__", "__unlabelled__")); n += len(T["fam"])
        if seen: kn.append(len(f & seen)); zd.append(len(f - seen))
        seen |= f; fams_all |= f
    mal = np.concatenate([T["mal"] for T in tasks]).mean()
    sizes = [len(T["fam"]) for T in tasks]
    rows.append({"Stream": s, "Dataset": SRC[s][0], "Source / version": SRC[s][1], "Licence": SRC[s][2], "Records": n,
                 "Tasks (unit)": f"{len(tasks)} ({SRC[s][3]})", "Families": len(fams_all),
                 "Known / new families per task (mean, tasks ≥ 2)": f"{np.mean(kn):.0f} / {np.mean(zd):.0f}" if kn else "–",
                 "Held-out zero-day families": len(H), "Malware share": f"{mal:.2f}",
                 "Label budget B per task": f"min(50, 1 %) = {int(np.mean([min(50, max(1, int(0.01 * x))) for x in sizes]))} (mean)",
                 "Challenge set": (f"{len(ch['mal'])} rows" if ch is not None else "–")})
E = pd.read_parquet(f"{WORK}/streams/d3_episodes.parquet")
nt = len({x for s in E.techniques for x in s.split("|") if x})
rows.append({"Stream": "D3", "Dataset": "Splunk attack_data (Windows logs, 4,960,274 events)", "Source / version": "GitHub splunk/attack_data e0985e7",
             "Licence": "Apache-2.0", "Records": len(E), "Tasks (unit)": f"{E.task.nunique()} (half-year)", "Families": f"{nt} techniques",
             "Known / new families per task (mean, tasks ≥ 2)": "techniques; 205 first appearances", "Held-out zero-day families": "–",
             "Malware share": "–", "Label budget B per task": "–",
             "Challenge set": f"{int(E.anti_forensic.sum())} real evidence-destroying incidents; masks: log cleared, logging disabled, file telemetry lost, timestomp (simulated)"})
T2 = pd.DataFrame(rows); os.makedirs(a.out, exist_ok=True); T2.to_csv(f"{a.out}/Table2_datasets.csv", index=False)
open(f"{a.out}/Table2_datasets.md", "w").write(T2.to_markdown(index=False)); print(T2.to_markdown(index=False))
