# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Variant clusters (S2 Sect. 4.4): keys merged by connected components when
set-Jaccard >= 0.8; 60/20/20 cluster split for families with >= 3 clusters.
Author: Rijvan Beg, SRM University-AP."""
import hashlib
import numpy as np, pandas as pd
from scipy import sparse
from scipy.sparse.csgraph import connected_components

def _jaccard_components(sets, thr=0.8):
    vocab = {}
    rows, cols = [], []
    for i, s in enumerate(sets):
        for t in s:
            rows.append(i); cols.append(vocab.setdefault(t, len(vocab)))
    n = len(sets)
    if n == 1 or not vocab:
        return np.arange(n)
    M = sparse.csr_matrix((np.ones(len(rows), np.float32), (rows, cols)), shape=(n, len(vocab)))
    sz = np.asarray(M.sum(1)).ravel()
    I = (M @ M.T).tocoo()
    j = I.data / np.maximum(sz[I.row] + sz[I.col] - I.data, 1)
    keep = (j >= thr) & (I.row != I.col)
    A = sparse.csr_matrix((np.ones(keep.sum()), (I.row[keep], I.col[keep])), shape=(n, n))
    return connected_components(A, directed=False)[1]

def build(df, family_col, key_col, set_col, seed=0, thr=0.8, max_keys=6000):
    """df rows = samples; set_col holds '|' joined tokens. Returns df with cluster, variant_split."""
    out_cluster = pd.Series(index=df.index, dtype=object)
    split = pd.Series("none", index=df.index, dtype=object)
    for fam, g in df.groupby(family_col):
        keys = g.groupby(key_col)[set_col].first()
        sets = [frozenset(str(s).split("|")) - {""} for s in keys.values]
        if len(keys) > max_keys:  # very large families: key = own cluster (stated)
            comp = np.arange(len(keys))
        else:
            comp = _jaccard_components(sets, thr)
        kmap = dict(zip(keys.index, comp))
        cl = g[key_col].map(kmap).astype(int)
        out_cluster[g.index] = [f"{fam}::c{c}" for c in cl]
        uc = np.unique(cl)
        if len(uc) >= 3:
            h = int(hashlib.sha256(f"{fam}{seed}".encode()).hexdigest()[:8], 16)
            rng = np.random.default_rng(h)
            perm = rng.permutation(uc)
            n_tr = max(1, int(round(0.6 * len(uc)))); n_va = max(1, int(round(0.2 * len(uc))))
            n_tr = min(n_tr, len(uc) - 2)
            lab = {c: "train" for c in perm[:n_tr]}
            lab.update({c: "val" for c in perm[n_tr:n_tr + n_va]})
            lab.update({c: "unseen_test" for c in perm[n_tr + n_va:]})
            split[g.index] = cl.map(lab).values
    df = df.copy(); df["variant_cluster"] = out_cluster; df["variant_split"] = split
    return df
