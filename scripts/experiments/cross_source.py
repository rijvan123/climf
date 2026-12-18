# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Cross-source test (D2 WinMET <-> D5 Avast-CTU) on the families shared after AVClass alias resolution.
Feature space: the common imports + behaviour-summary space built at S4 (1,549 dims).
Train on all labelled malware of the source; test on the target's shared families (closed set over the shared
families) and on the target's non-shared families as unknowns (zero-day AUROC). Labels: measured.
Usage: python cross_source.py --seed 0 --out DIR
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
from climf.paths import WORK
import argparse, json, os, sys, time
import numpy as np, pandas as pd
from climf import core as L, methods as Mth
from sklearn.metrics import f1_score

ap = argparse.ArgumentParser(); ap.add_argument("--seed", type=int, default=0); ap.add_argument("--out", required=True)
ap.add_argument("--epochs", type=int, default=10); ap.add_argument("--Ts", type=float, default=16.0)
ap.add_argument("--max_src", type=int, default=30000); ap.add_argument("--min_shared", type=int, default=10)
a = ap.parse_args(); L.seed_all(a.seed); rng = np.random.default_rng(a.seed); t0 = time.time()

al = {}
for l in open(f"{WORK}/raw/avclass/default.tagging"):  # AVClass 2.8.10 alias lines: token<TAB>canonical family
    p = l.strip().split("\t")
    if len(p) == 2 and ":" not in p[1]: al[p[0].lower()] = p[1].lower()
canon = lambda f: al.get(str(f).lower(), str(f).lower())
D = {}
for k in ("d2", "d5"):
    M = pd.read_parquet(f"{WORK}/streams/{k}_meta.parquet", columns=["fam", "label", "variant_cluster"])
    X = np.load(f"{WORK}/streams/{k}_common_X.npy", mmap_mode="r")
    keep = np.where((M.label == 1) & ~M.fam.isin(["__unlabelled__", "__benign__"]))[0]
    D[k] = (X, keep, M.variant_cluster.fillna("").astype(str).values[keep], np.array([canon(f) for f in M.fam.values[keep]]))
c2, c5 = pd.Series(D["d2"][3]).value_counts(), pd.Series(D["d5"][3]).value_counts()
shared = sorted(f for f in set(c2.index) & set(c5.index) if c2[f] >= a.min_shared and c5[f] >= a.min_shared)
res = dict(seed=a.seed, shared=shared, shared_counts={f: [int(c2[f]), int(c5[f])] for f in shared}, label="measured", runs=[])
for src, tgt in (("d5", "d2"), ("d2", "d5")):
    Xs, ks, vs, ys = D[src]; Xt, kt, _, yt = D[tgt]
    sel = np.arange(len(ks))
    if len(sel) > a.max_src:  # seeded cap on source size (compute); shared families always kept whole
        sh = np.isin(ys, shared); rest = np.where(~sh)[0]
        sel = np.sort(np.r_[np.where(sh)[0], rng.choice(rest, max(0, a.max_src - sh.sum()), replace=False)])
    # families with < 10 source samples train as one catch-all class
    vc = pd.Series(ys[sel]).value_counts(); ytr = np.array([f if vc[f] >= 10 else "__rare_malware__" for f in ys[sel]])
    Xs_ = np.asarray(Xs[ks[sel]], np.float32); sc = L.Scaler().fit(Xs_); Xs_ = sc(Xs_)
    perm = rng.permutation(len(sel)); ncal = len(sel) // 10; cal, tr = perm[:ncal], perm[ncal:]
    tsel = np.where(np.isin(yt, shared))[0]
    unk_fams = set(yt) - set(ys)  # target families never seen in the source = unknowns
    usel = np.where(np.isin(yt, list(unk_fams)))[0]
    if len(usel) > 5000: usel = np.sort(rng.choice(usel, 5000, replace=False))
    Xt_s = sc(np.asarray(Xt[kt[tsel]], np.float32)); Xt_u = sc(np.asarray(Xt[kt[usel]], np.float32))
    for meth in ("climf", "climf_no_contrastive", "lgbm"):
        ts = time.time()
        if meth == "lgbm":
            m = Mth.GBT("lgbm", seed=a.seed); m.fit_task(Xs_[tr], ytr[tr])
        else:
            m = Mth.NeuralCL(Xs_.shape[1], strategy="climf", epochs=a.epochs, seed=a.seed, Ts=a.Ts,
                             contrastive=(meth == "climf"))
            m.fit_task(Xs_[tr], ytr[tr], vs[sel][tr], Xs_[cal], ytr[cal])
        names = np.array(m.C.names)
        P, _, _ = m.predict(Xt_s); idx = [m.C.idx[f] for f in shared if f in m.C.idx]
        pred = np.array(m.C.names)[np.array(idx)[P[:, idx].argmax(1)]]  # closed set over the shared families
        r = dict(source=src, target=tgt, method=meth, n_train=int(len(tr)), n_target_shared=int(len(tsel)),
                 n_target_unknown=int(len(usel)), acc_shared=float((pred == yt[tsel]).mean()),
                 macro_f1_shared=float(f1_score(yt[tsel], pred, labels=shared, average="macro", zero_division=0)),
                 seconds=round(time.time() - ts, 1))
        # source in-distribution reference on the source calibration split, same closed set
        Pc, _, _ = m.predict(Xs_[cal]); mc = np.isin(ytr[cal], shared)
        if mc.any(): r["acc_shared_in_source"] = float((names[np.array(idx)[Pc[mc][:, idx].argmax(1)]] == ytr[cal][mc]).mean())
        if meth != "lgbm" and len(usel):
            Sk, _, _ = m.scores(Xt_s); Su, _, _ = m.scores(Xt_u)
            for k_ in ("proto", "msp"):
                r[f"zd_auroc_{k_}"] = L.safe_auc(np.r_[np.zeros(len(tsel)), np.ones(len(usel))], np.r_[Sk[k_], Su[k_]])
        res["runs"].append(r); print(json.dumps(r), flush=True)
res["seconds"] = round(time.time() - t0, 1); os.makedirs(a.out, exist_ok=True)
json.dump(res, open(f"{a.out}/cross_source_seed{a.seed}.json", "w"), indent=1, default=float)
