# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Stream loaders for the harness: D1 EMBER2024, D4 Quo Vadis (static), D2 WinMET (after parse).
Each task: dict(X, fam, mal, var, sha, tokens). Author: Rijvan Beg, SRM University-AP."""
from climf.paths import WORK
import os, hashlib
import numpy as np, pandas as pd
S = f"{WORK}/streams"


def build_d1_matrix():
    M = pd.read_parquet(f"{S}/d1_meta.parquet")
    out = np.lib.format.open_memmap(f"{S}/d1_X.npy", mode="w+", dtype=np.float32, shape=(len(M), 2568))
    for src, g in M.groupby("src"):
        A = np.load(f"{WORK}/parsed/d1/{src}.npy", mmap_mode="r")
        out[g.index.values] = A[g.row_in_file.values]
    out.flush(); return out.shape


def held_out_families(meta, fam_col="fam", task_col="task", rate=0.3, seed=0, m_min=10):
    """Families first appearing at task >= 2 with >= m_min samples there; a seeded 30% are held out:
    their labels are never revealed, only confirmable through the simulated analyst."""
    first = meta.groupby(fam_col)[task_col].min()
    n_first = meta[meta[task_col] == meta[fam_col].map(first)].groupby(fam_col).size()
    cand = sorted(f for f in first.index if first[f] >= 2 and n_first.get(f, 0) >= m_min
                  and not f.startswith("__"))
    h = lambda f: int(hashlib.sha256(f"{f}|{seed}".encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
    return {f for f in cand if h(f) < rate}


class LazyTask(dict):
    """Task whose feature matrix is read from the memory-mapped store on access (saves RAM when runs share a node)."""
    tf = None
    def __getitem__(self, k):
        if k == "X" and not dict.__contains__(self, "X"):
            A = np.asarray(self["_src"][self["_idx"]], dtype=np.float32)
            return self.tf(A) if self.tf is not None else A
        return dict.__getitem__(self, k)
    def __setitem__(self, k, v):
        if k == "X" and callable(v) and not isinstance(v, np.ndarray):
            self.tf = v; return
        dict.__setitem__(self, k, v)


def load(stream, frac=1.0, seed=0):
    rng = np.random.default_rng(seed)
    if stream == "D1":
        M = pd.read_parquet(f"{S}/d1_meta.parquet", columns=["sha256", "label", "task", "fam", "variant_cluster", "variant_split",
                            "caps", "ttps", "is_challenge", "near_dup_later"]); X = np.load(f"{S}/d1_X.npy", mmap_mode="r")
        tok = (M.caps.fillna("") + "|" + M.ttps.fillna("")).values
        M = M.assign(tokens=tok)
        stream_rows = M[~M.is_challenge & ~M.get("near_dup_later", False)]  # cross-task near-duplicates dropped
        challenge = M[M.is_challenge]
    elif stream == "D4":
        M = pd.read_parquet(f"{WORK}/parsed/d4/quovadis_ember_meta.parquet")
        X = np.load(f"{WORK}/parsed/d4/quovadis_ember_X.npy", mmap_mode="r")
        M = M.assign(fam=np.where(M.label == 1, M.category, "__benign__"), task=M.task + 1,
                     variant_cluster="", tokens="")
        M = M[~M.duplicated("sha256")]
        stream_rows, challenge = M, None
    elif stream == "D4dyn":
        M = pd.read_parquet(f"{S}/d4dyn_meta.parquet"); X = np.load(f"{S}/d4dyn_X.npy", mmap_mode="r")
        stream_rows, challenge = M, None
    elif stream in ("D2", "D5"):
        k = stream.lower(); M = pd.read_parquet(f"{S}/{k}_meta.parquet"); X = np.load(f"{S}/{k}_X.npy", mmap_mode="r")
        M = M.assign(label=1); M = M[M.fam != "__unlabelled__"]; stream_rows, challenge = M, None
    else:
        raise ValueError(stream)
    held = held_out_families(stream_rows, seed=0)
    tasks = []
    for t, g in stream_rows.groupby("task"):
        idx = g.index.values
        if frac < 1:
            idx = np.sort(rng.choice(idx, max(50, int(len(idx) * frac)), replace=False))
        g = stream_rows.loc[idx]
        tasks.append(LazyTask(t=int(t), _src=X, _idx=idx, fam=g.fam.values.astype(str),
                          mal=g.label.values.astype(int), var=g.variant_cluster.fillna("").values.astype(str),
                          sha=g.sha256.values, tokens=g.tokens.fillna("").values,
                          vsplit=(g.variant_split.fillna("none").values.astype(str) if "variant_split" in g else np.full(len(g), "none"))))
    ch = None
    if challenge is not None and len(challenge):
        idx = challenge.index.values
        if frac < 1:
            idx = np.sort(rng.choice(idx, max(50, int(len(idx) * frac)), replace=False))
        ch = dict(X=np.asarray(X[idx], dtype=np.float32), mal=challenge.loc[idx].label.values.astype(int))
    return tasks, held, ch
