# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""D1 EMBER2024 task stream: monthly tasks, SHA-256 de-duplication, zero-day lists,
variant clusters. Author: Rijvan Beg, SRM University-AP."""
from climf.paths import DATA, WORK
import glob, os, re, sys
import numpy as np, pandas as pd
from climf import variant_clusters as vc
P = f"{WORK}/parsed/d1"; OUT = f"{WORK}/streams"; ZD = f"{DATA}/zero_day_lists"
files = sorted(glob.glob(f"{P}/*.parquet"))
metas, offs, n = [], [], 0
for f in files:
    m = pd.read_parquet(f); stem = os.path.basename(f)[:-8]
    wk = stem[:10]; part = stem[22:]
    m["week_start"] = wk; m["part"] = part; m["row_in_file"] = np.arange(len(m)); m["src"] = stem
    metas.append(m)
M = pd.concat(metas, ignore_index=True)
M["is_challenge"] = M.part.str.startswith("challenge")
# month of the week's first day; months with < 2 weeks merged into next
M["month"] = M.week_start.str[:7]
wk_per_month = M[~M.is_challenge].groupby("month").week_start.nunique()
months = sorted(wk_per_month.index); merge = {}
carry = []
for mo in months:
    carry.append(mo)
    if wk_per_month[mo] >= 2 or mo == months[-1]:
        for c in carry: merge[c] = mo
        carry = []
M["task_month"] = M.month.map(merge)
tm = sorted(M[~M.is_challenge].task_month.dropna().unique())
M["task"] = M.task_month.map({m: i + 1 for i, m in enumerate(tm)})
# de-duplicate by SHA-256 (keep earliest week; challenge rows that duplicate stream rows dropped)
M = M.sort_values(["is_challenge", "week_start"])
dup = M.duplicated("sha256", keep="first"); print("dup sha256 removed", int(dup.sum()))
M = M[~dup].copy()
M["fam"] = np.where(M.label == 1, M.family.replace("", "__unlabelled__"), "__benign__")
# zero-day: family with no sample in tasks < t (Eq. 1); benign and unlabelled excluded
S = M[(~M.is_challenge) & (M.label == 1) & (M.fam != "__unlabelled__")]
first = S.groupby("fam").task.min()
M["family_first_task"] = M.fam.map(first)
M["zero_day"] = (M.label == 1) & (M.fam != "__unlabelled__") & (~M.is_challenge) & (M.task == M.family_first_task) & (M.task > 1)
cnt_first = S[S.task == S.fam.map(first)].groupby("fam").size()
M["zd_small"] = M.zero_day & (M.fam.map(cnt_first) < 10)
for t in range(2, len(tm) + 1):
    z = M[M.zero_day & (M.task == t)].groupby("fam").agg(n=("sha256", "size")).reset_index()
    z["m_min_ok"] = z.n >= 10; z["stream"] = "D1"; z["task"] = t; z["task_month"] = tm[t - 1]
    z.to_csv(f"{ZD}/D1_task{t:02d}.csv", index=False)
# variant clusters (malware with family label)
mal = M[(M.label == 1) & (M.fam != "__unlabelled__")]
mal = vc.build(mal, "fam", "sec_sig", "imports")
M = M.join(mal[["variant_cluster", "variant_split"]])
M["variant_split"] = M.variant_split.fillna("none")
M.reset_index(drop=True).to_parquet(f"{OUT}/d1_meta.parquet")
summ = M[~M.is_challenge].groupby(["task", "task_month"]).agg(n=("sha256", "size"), malicious=("label", "mean"),
        families=("fam", lambda s: s[~s.isin(["__benign__", "__unlabelled__"])].nunique()),
        zero_day_samples=("zero_day", "sum")).reset_index()
summ.to_csv(f"{DATA}/summaries/D1_task_summary.csv", index=False)
print(summ.to_string()); print("challenge", int(M.is_challenge.sum()))
print("variant clusters", mal.variant_cluster.nunique(), mal.variant_split.value_counts().to_dict())
