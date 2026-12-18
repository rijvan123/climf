# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""CADE-style zero-day comparator (R2) on a stream: before task t, a contrastive autoencoder is refitted on the
labelled malware of tasks < t (seeded cap of 30,000 rows, held-out families excluded as they are never confirmed
here); its MAD-normalised centroid distance scores task t; zero-day AUROC = known malware vs unseen families,
matching run_stream.py's definition (without analyst confirmations). Labels: measured.
Usage: python cade_run.py --stream D2 --seed 0 --out DIR
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
import argparse, json, os, sys, time
import numpy as np
from climf import core as L, methods as Mth, streams

ap = argparse.ArgumentParser(); ap.add_argument("--stream", default="D2"); ap.add_argument("--seed", type=int, default=0)
ap.add_argument("--out", required=True); ap.add_argument("--cap", type=int, default=30000)
a = ap.parse_args(); L.seed_all(a.seed); rng = np.random.default_rng(a.seed); t0 = time.time()
tasks, H, _ = streams.load(a.stream, 1.0, seed=a.seed); sc = L.Scaler().fit(tasks[0]["X"])
seen, pool, rec = set(), [], []
for i, T in enumerate(tasks):
    X = sc(T["X"]); fam = T["fam"]
    if i > 0 and pool:
        Xp = np.vstack([p[0] for p in pool]); yp = np.concatenate([p[1] for p in pool])
        if len(yp) > a.cap: s = rng.choice(len(yp), a.cap, replace=False); Xp, yp = Xp[s], yp[s]
        cls, yi = np.unique(yp, return_inverse=True)
        m = Mth.CADE(X.shape[1], seed=a.seed).fit(Xp.astype(np.float32), yi)
        km = np.array([(f in seen) and f != "__benign__" for f in fam]); unk = np.array([(f not in seen) and f not in ("__benign__", "__unlabelled__") for f in fam])
        r = dict(task=T["t"], n_known=int(km.sum()), n_unknown=int(unk.sum()))
        if km.any() and unk.any():
            s_ = m.score(np.r_[X[km], X[unk]].astype(np.float32))
            r["zd_auroc_cade"] = L.safe_auc(np.r_[np.zeros(km.sum()), np.ones(unk.sum())], s_)
        rec.append(r); print(json.dumps(r), flush=True)
    mal = np.array([f not in H and f not in ("__benign__", "__unlabelled__") for f in fam])
    tr = np.where(mal)[0]; tr = tr[rng.random(len(tr)) < 0.7]  # same 70 % training share as the harness
    pool.append((X[tr], fam[tr])); seen.update(f for f in fam if f not in H)
os.makedirs(a.out, exist_ok=True)
json.dump(dict(stream=a.stream, seed=a.seed, per_task=rec, seconds=round(time.time() - t0, 1), label="measured"),
          open(f"{a.out}/{a.stream}_cade_seed{a.seed}.json", "w"), indent=1, default=float)
