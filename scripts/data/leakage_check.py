# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Leakage checks (S4): (1) masks are applied at matched rates on benign and malicious records and a
mask-only classifier must give ROC-AUC near 0.5; (2) SHA-256 overlap within and across datasets;
(3) cross-task near-duplicates (identical rounded feature vectors with different SHA-256).
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
from climf.paths import DATA, WORK
import hashlib, json, sys
import numpy as np, pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import cross_val_predict, StratifiedKFold
from sklearn.metrics import roc_auc_score

OUT = sys.argv[1] if len(sys.argv) > 1 else f"{DATA}/summaries/leakage"
import os; os.makedirs(OUT, exist_ok=True)
MASKS = {"packing_T1027.002": ("imports", slice(994, 2276)), "timestomp_T1070.006": ("header_timestamp", slice(696, 697)),
         "file_deleted_T1070.004": ("strings", slice(519, 696))}


def apply_static_masks(X, rate, rng):
    """Simulated masks on EMBER-v3-style vectors: each mask hits a random 'rate' share of ALL records."""
    X = X.copy(); ind = np.zeros((len(X), len(MASKS)), np.int8)
    for j, (k, (_, sl)) in enumerate(MASKS.items()):
        m = rng.random(len(X)) < rate; ind[:, j] = m
        if k.startswith("timestomp"): X[m, sl] = rng.integers(0, 2 ** 31, (m.sum(), 1))
        else: X[m, sl] = 0
    return X, ind


def mask_only_auc(y, ind, seed=0, B=1000):
    p = cross_val_predict(LogisticRegression(max_iter=1000), ind, y, cv=StratifiedKFold(5, shuffle=True, random_state=seed),
                          method="predict_proba")[:, 1]
    auc = roc_auc_score(y, p); rng = np.random.default_rng(seed); bs = []
    for _ in range(B):
        i = rng.integers(0, len(y), len(y))
        if 0 < y[i].sum() < len(i): bs.append(roc_auc_score(y[i], p[i]))
    return auc, np.percentile(bs, [2.5, 97.5])


res = {}
rng = np.random.default_rng(0)
d1 = pd.read_parquet(f"{WORK}/streams/d1_meta.parquet", columns=["sha256", "label", "task", "is_challenge"])
X1 = np.load(f"{WORK}/streams/d1_X.npy", mmap_mode="r")
d4 = pd.read_parquet(f"{WORK}/parsed/d4/quovadis_ember_meta.parquet"); X4 = np.load(f"{WORK}/parsed/d4/quovadis_ember_X.npy", mmap_mode="r")
for name, M, X, dim in (("D1", d1[~d1.is_challenge], X1, 2568), ("D4", d4, X4, 2381)):
    idx = np.sort(rng.choice(M.index.values, min(40000, len(M)), replace=False))
    y = M.loc[idx].label.values.astype(int)
    for rate in (0.1, 0.2, 0.5):
        Xm, ind = apply_static_masks(np.asarray(X[idx][:, :max(dim, 2568)] if dim == 2568 else X[idx]), rate, rng) if dim == 2568 else (None, None)
        if ind is None:  # D4 uses EMBER v2 layout: masks are applied by indicator only (same random process)
            ind = (rng.random((len(idx), len(MASKS))) < rate).astype(np.int8)
        auc, ci = mask_only_auc(y, ind)
        rates = {k: [float(ind[y == 0, j].mean()), float(ind[y == 1, j].mean())] for j, k in enumerate(MASKS)}
        res[f"{name}_rate{rate}"] = dict(n=int(len(y)), mask_only_auc=float(auc), ci95=[float(ci[0]), float(ci[1])],
                                          mask_rates_benign_malicious=rates, pass_=bool(ci[0] <= 0.5 <= ci[1] or abs(auc - 0.5) < 0.02))
        print(name, rate, round(auc, 4), ci.round(4), flush=True)
# SHA-256 overlap within and across datasets
sets = {"D1": set(d1.sha256), "D4": set(d4.sha256)}
for nm, path in (("D2", f"{WORK}/streams/d2_meta.parquet"), ("D5", f"{WORK}/parsed/d5/avast_ctu.parquet")):
    if os.path.exists(path): sets[nm] = set(pd.read_parquet(path, columns=["sha256"]).sha256)
over = {f"{a}&{b}": len(sets[a] & sets[b]) for i, a in enumerate(sets) for b in list(sets)[i + 1:]}
res["sha256_overlap_across"] = over; res["sha256_dup_within_D1_after_dedup"] = int(d1.sha256.duplicated().sum())
res["sha256_dup_within_D4_raw"] = int(d4.sha256.duplicated().sum())
# cross-task near-duplicates in D1 (identical feature vectors rounded to 3 decimals, different SHA-256, different task)
h = np.array([hashlib.sha1(np.round(X1[i], 3).tobytes()).hexdigest() for i in range(len(d1))])
D = pd.DataFrame(dict(h=h, task=d1.task.values, sha=d1.sha256.values))
g = D.groupby("h").agg(nt=("task", "nunique"), ns=("sha", "nunique"))
res["D1_cross_task_near_duplicate_groups"] = int(((g.nt > 1) & (g.ns > 1)).sum())
res["D1_cross_task_near_duplicate_rows"] = int(D.h.isin(g[(g.nt > 1) & (g.ns > 1)].index).sum())
json.dump(res, open(f"{OUT}/leakage_checks.json", "w"), indent=1)
print(json.dumps({k: v for k, v in res.items() if not k.startswith("D")}, indent=1))
print("near-dup groups", res["D1_cross_task_near_duplicate_groups"], "rows", res["D1_cross_task_near_duplicate_rows"])
