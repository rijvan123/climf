# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Prediction audit from the per-task CLIMF checkpoints (labels: measured).
P1: share of unseen-family malware that the closed-set prototype classifier (model of task t-1) assigns to a known
family, and share assigned with confidence >= 0.9, per task. Also expected calibration error (ECE, 15 bins) on known
malware, and detection MCC and TPR at the 1 % FPR threshold fixed on the previous task's benign data (D1 only).
Usage: python pred_audit.py --stream D2 --seed 0 --out DIR
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
from climf.paths import WORK
import argparse, json, os, sys
import numpy as np, torch
from climf import core as L, streams
from sklearn.metrics import matthews_corrcoef

ap = argparse.ArgumentParser(); ap.add_argument("--stream", default="D2"); ap.add_argument("--seed", type=int, default=0)
ap.add_argument("--ckpt", default=f"{WORK}/ckpt_s5"); ap.add_argument("--Ts", type=float, default=16); ap.add_argument("--out", required=True)
a = ap.parse_args(); rng = np.random.default_rng(a.seed)
tasks, H, _ = streams.load(a.stream, 1.0, seed=a.seed)
seen, rec, thr = set(), [], None


def ece(conf, corr, nb=15):
    b = np.minimum((conf * nb).astype(int), nb - 1); e = 0.0
    for k in range(nb):
        m = b == k
        if m.any(): e += m.mean() * abs(corr[m].mean() - conf[m].mean())
    return float(e)


for i, T in enumerate(tasks):
    fam = T["fam"]
    if i > 0:
        st = torch.load(f"{a.ckpt}/{a.stream}_climf_s{a.seed}_task{tasks[i - 1]['t']:02d}.pt", weights_only=False)
        enc = L.Encoder(T["X"].shape[1]); enc.load_state_dict(st["enc"]); enc.eval(); sc = L.Scaler(); sc.m, sc.s = st["scaler"]
        names = np.array(st["classes"]); mu = st["mu"]
        idx = np.arange(len(fam)); idx = idx if len(idx) <= 20000 else np.sort(rng.choice(idx, 20000, replace=False))
        X = sc(np.asarray(T["_src"][T["_idx"][idx]], np.float32)); f = fam[idx]
        with torch.no_grad():
            z = torch.cat([enc(torch.as_tensor(X[j:j + 4096])) for j in range(0, len(X), 4096)])
            P = L.proto_logits(z, mu, a.Ts).softmax(1).numpy()
        pred = names[P.argmax(1)]; conf = P.max(1)
        malfam = np.array([x not in ("__benign__", "__unlabelled__") for x in f])
        unk = malfam & np.array([x not in seen for x in f]); kn = malfam & np.array([x in seen and x in set(names) for x in f])
        r = dict(task=T["t"], n_unseen=int(unk.sum()))
        if unk.any():
            to_known = np.isin(pred[unk], [n for n in names if n not in ("__benign__",)])
            r.update(unseen_to_known_family=float(to_known.mean()), unseen_to_known_conf90=float((to_known & (conf[unk] >= 0.9)).mean()),
                     unseen_to_benign=float((pred[unk] == "__benign__").mean()))
        if kn.any(): r.update(ece_known=ece(conf[kn], pred[kn] == f[kn]), acc_known=float((pred[kn] == f[kn]).mean()))
        if "__benign__" in names:
            b = list(names).index("__benign__"); D = ((z.numpy()[:, None, :] - mu.numpy()[None]) ** 2).sum(-1)
            ds = D[:, b] - np.delete(D, b, 1).min(1); y = (T["mal"][idx] == 1).astype(int)
            if thr is not None:
                yp = (ds > thr).astype(int); r.update(det_mcc=float(matthews_corrcoef(y, yp)), det_tpr=float(yp[y == 1].mean()),
                                                      det_fpr=float(yp[y == 0].mean()))
            thr = float(np.quantile(ds[y == 0], 0.99)) if (y == 0).any() else thr  # fixed for the next task
        rec.append(r); print(json.dumps(r), flush=True)
    seen.update(x for x in fam if x not in H)
os.makedirs(a.out, exist_ok=True)
json.dump(dict(stream=a.stream, seed=a.seed, per_task=rec, label="measured"), open(f"{a.out}/{a.stream}_audit_seed{a.seed}.json", "w"), indent=1)
