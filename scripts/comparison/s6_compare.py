# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""S6: reproduced rows of Table 6 (measured) - CLIMF vs MalCL-style, MADAR-style and CADE-style on the S5 runs."""
from climf.paths import WORK
import json, glob, numpy as np, pandas as pd
from scipy import stats
rng = np.random.default_rng(0)
R = pd.read_csv(f"{WORK}/s5_final/runs_summary.csv")
def per_task_zd(path, key):
    d = json.load(open(path)); v = [t.get(key, np.nan) for t in d["per_task"] if t.get("task", 1) >= 2]
    return float(np.nanmean(v))
def boot(x, n=10000):
    m = rng.choice(x, (n, len(x))).mean(1); return np.percentile(m, [2.5, 97.5])
rows, tests = [], []
for s in ["D1", "D2", "D4", "D4dyn"]:
    for m, name, ref in [("climf", "CLIMF (this work)", "-"), ("gan", "MalCL-style GAN replay", "[15]"), ("madar", "MADAR-style replay", "[16]")]:
        g = R[R.tag == f"{s}_{m}"].sort_values("seed")
        if g.empty: continue
        row = dict(stream=s, method=name, ref=ref, seeds=len(g))
        for c, lab in [("A_T", "A_T"), ("F", "F"), ("AUT_F1", "AUT_F1"), ("zd_auroc_proto", "ZD_AUROC"), ("oscr", "OSCR"), ("memory_mb", "memory_MB"), ("train_s", "train_s")]:
            if c in g and g[c].notna().any(): row[lab] = g[c].values
        rows.append(row)
    # CADE vs CLIMF on per-task mean zero-day AUROC (tasks >= 2)
    cf = sorted(glob.glob(f"{WORK}/s5_out/cade/{s}_cade_seed*.json"))
    if cf:
        cade = np.array([per_task_zd(f, "zd_auroc_cade") for f in cf])
        cl = np.array([per_task_zd(f"{WORK}/s5_runs/{s}_climf_seed{i}.json", "zd_auroc_proto") for i in range(len(cf))])
        rows.append(dict(stream=s, method="CADE-style drift detector", ref="[20]", seeds=len(cf), ZD_AUROC_taskmean=cade))
        rows.append(dict(stream=s, method="CLIMF (this work)", ref="-", seeds=len(cl), ZD_AUROC_taskmean=cl))
out = []
for r in rows:
    o = {k: v for k, v in r.items() if not isinstance(v, np.ndarray)}
    for k, v in r.items():
        if isinstance(v, np.ndarray): o[k] = f"{np.mean(v):.3f} ± {np.std(v, ddof=1):.3f}"
    out.append(o)
T = pd.DataFrame(out)
# paired tests CLIMF vs each reproduced method (higher is better except F, memory, time)
for s in ["D1", "D2", "D4", "D4dyn"]:
    rs = [r for r in rows if r["stream"] == s]
    cl = next((r for r in rs if r["method"].startswith("CLIMF") and "A_T" in r), None)
    clz = next((r for r in rs if r["method"].startswith("CLIMF") and "ZD_AUROC_taskmean" in r), None)
    for r in rs:
        if r["method"].startswith("CLIMF"): continue
        base = clz if "ZD_AUROC_taskmean" in r else cl
        for k in ["A_T", "F", "AUT_F1", "ZD_AUROC", "OSCR", "ZD_AUROC_taskmean"]:
            if k in r and base is not None and k in base:
                a, b = base[k], r[k]; d = a - b
                p = stats.ttest_rel(a, b).pvalue if np.std(d) > 0 else np.nan
                lo, hi = boot(d)
                tests.append(dict(stream=s, metric=k, climf=f"{a.mean():.3f}", other=r["method"], other_value=f"{b.mean():.3f}",
                                  diff_pp=round(100 * d.mean(), 1), rel_pct=round(100 * d.mean() / b.mean(), 1), ci_lo_pp=round(100 * lo, 1),
                                  ci_hi_pp=round(100 * hi, 1), p=f"{p:.2e}", dz=round(d.mean() / d.std(ddof=1), 2) if d.std(ddof=1) > 0 else np.nan,
                                  better="CLIMF" if (d.mean() < 0 if k == "F" else d.mean() > 0) else r["method"], label="measured"))
T.to_csv(f"{WORK}/s6/out/Table6_reproduced_rows_measured.csv", index=False)
pd.DataFrame(tests).to_csv(f"{WORK}/s6/out/Table6_reproduced_tests_measured.csv", index=False)
print(T.to_string()); print(pd.DataFrame(tests).to_string())
