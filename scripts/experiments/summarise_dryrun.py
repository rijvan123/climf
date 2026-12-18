# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Collect the dry-run JSON files into one table (labelled 'measured (dry run, 5%)').
Author: Rijvan Beg, SRM University-AP."""
from climf.paths import DATA
import glob, json, sys
import numpy as np, pandas as pd
D = sys.argv[1] if len(sys.argv) > 1 else f"{DATA}/summaries/dryrun"
rows = []
for f in sorted(glob.glob(f"{D}/D*_seed0.json")):
    r = json.load(open(f))
    if "per_task" not in r or "method" not in r or "acc_matrix" not in r: continue
    pt = pd.DataFrame(r["per_task"][1:])
    g = lambda c: float(pt[c].astype(float).mean()) if c in pt else np.nan
    zd_keys = [c for c in pt.columns if c.startswith("zd_auroc_") and c not in ("zd_auroc_near", "zd_auroc_far")]
    best = max(zd_keys, key=lambda c: g(c)) if zd_keys else None
    rows.append(dict(stream=r["stream"], method=r["method"], tasks=len(r["per_task"]), A_T=r["forgetting"]["A_T"],
                     F=r["forgetting"]["F"], BWT=r["forgetting"]["BWT"], AUT_F1=r["aut_f1"], det_auroc=g("det_auroc"),
                     prec_pi1=g("prec_pi1"), family_f1_known=g("family_macro_f1_known"), zd_auroc_proto=g("zd_auroc_proto"),
                     zd_auroc_proto_named=g("zd_auroc_proto_named"), best_posthoc=best, best_posthoc_auroc=g(best) if best else np.nan,
                     far_known=g("far_known"), tpr_unknown=g("tpr_unknown"), oscr=g("oscr"), disc_purity=g("disc_purity"),
                     confirmed=len(r["confirmed"]), held_out=len(r["held_out_families"]), memory_mb=float(pt.memory_mb.max()) if "memory_mb" in pt else np.nan,
                     train_s=float(sum(x.get("train_seconds", 0) for x in r["per_task"])), challenge=g("challenge_detect_rate"),
                     label="measured (dry run, 5%, 1 seed, 3 epochs)"))
T = pd.DataFrame(rows); T.to_csv(f"{D}/dryrun_summary.csv", index=False)
pd.set_option("display.width", 250); print(T.drop(columns=["label"]).round(3).to_string())
