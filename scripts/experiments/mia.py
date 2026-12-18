# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Memorisation and membership inference on CLIMF's latent generator (labels: measured).
CLIMF is trained task by task on a stream; after each task the latent CVAE is audited:
(i) loss-based membership inference: per-sample generator loss (mean of 20 draws) on training latents (members)
    vs held-out latents of the same classes (non-members) -> AUROC (0.5 = no leakage);
(ii) distance to closest record (DCR): for generated latents, distance to the nearest member vs nearest non-member;
    ratio median(DCR_member)/median(DCR_nonmember) (about 1 = no memorisation), and share of generated points
    closer to a member than any member is to its own nearest neighbour (copy rate).
Usage: python mia.py --stream D2 --seed 0 --out DIR
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
import argparse, json, os, sys, time
import numpy as np, torch
from climf import core as L, methods as Mth, streams

ap = argparse.ArgumentParser(); ap.add_argument("--stream", default="D2"); ap.add_argument("--seed", type=int, default=0)
ap.add_argument("--out", required=True); ap.add_argument("--epochs", type=int, default=10); ap.add_argument("--Ts", type=float, default=16)
ap.add_argument("--max_tasks", type=int, default=99)
a = ap.parse_args(); L.seed_all(a.seed); rng = np.random.default_rng(a.seed); t0 = time.time()
tasks, H, _ = streams.load(a.stream, 1.0, seed=a.seed); tasks = tasks[: a.max_tasks]
X0 = tasks[0]["X"]; sc = L.Scaler().fit(X0); m = None; rec = []
for T in tasks:
    X = sc(T["X"]); fam = T["fam"].astype(object); keep = np.array([f not in H and f != "__unlabelled__" for f in fam])
    vc = dict(zip(*np.unique(fam[keep], return_counts=True)))
    fam = np.array([f if vc.get(f, 0) >= 10 else "__rare_malware__" for f in fam], dtype=object)
    idx = np.where(keep)[0]; perm = rng.permutation(idx); n = len(perm)
    tr, cal, te = perm[: int(.7 * n)], perm[int(.7 * n): int(.8 * n)], perm[int(.8 * n):]
    if m is None: m = Mth.NeuralCL(X.shape[1], strategy="climf", epochs=a.epochs, seed=a.seed, Ts=a.Ts)
    m.fit_task(X[tr], fam[tr].astype(str), T["var"][tr], X[cal], fam[cal].astype(str))
    g = m.gen; g.eval()
    Zm, Zn = m.latents(X[tr]), m.latents(X[te]); ym, yn = m.C.encode(fam[tr].astype(str)), m.C.encode(fam[te].astype(str))
    def gl(Z, y):
        out = []
        with torch.no_grad():
            for i in range(0, len(Z), 4096):
                zb, cb = torch.as_tensor(Z[i:i + 4096]), torch.as_tensor(y[i:i + 4096]).long()
                ce = g.emb(cb); mu, lv = g.enc(torch.cat([zb, ce], 1)).chunk(2, 1)
                kl = 0.5 * (mu.pow(2) + lv.exp() - 1 - lv).sum(1); s = 0
                for _ in range(20):
                    e = mu + torch.randn_like(mu) * (0.5 * lv).exp(); s = s + ((g.dec(torch.cat([e, ce], 1)) - zb) ** 2).sum(1)
                out.append((s / 20 + kl).numpy())
        return np.concatenate(out)
    k = min(len(Zm), len(Zn), 5000); im, inn = rng.choice(len(Zm), k, replace=False), rng.choice(len(Zn), k, replace=False)
    lm, ln = gl(Zm[im], ym[im]), gl(Zn[inn], yn[inn])
    auc = L.safe_auc(np.r_[np.ones(k), np.zeros(k)], -np.r_[lm, ln])  # lower loss -> predicted member
    cls = np.unique(ym[im]); G = g.sample(torch.as_tensor(rng.choice(cls, 2000))).numpy()
    Zmt, Znt = torch.as_tensor(Zm[im]), torch.as_tensor(Zn[inn])
    dm = torch.cdist(torch.as_tensor(G), Zmt).min(1).values.numpy(); dn = torch.cdist(torch.as_tensor(G), Znt).min(1).values.numpy()
    nn_m = torch.cdist(Zmt, Zmt).fill_diagonal_(1e9).min(1).values.numpy()
    r = dict(task=T["t"], n_members=int(k), mia_auroc_loss=auc, dcr_member_median=float(np.median(dm)),
             dcr_nonmember_median=float(np.median(dn)), dcr_ratio=float(np.median(dm) / max(np.median(dn), 1e-9)),
             copy_rate=float((dm < np.quantile(nn_m, 0.05)).mean()), closer_to_member_share=float((dm < dn).mean()))
    rec.append(r); print(json.dumps(r), flush=True)
os.makedirs(a.out, exist_ok=True)
json.dump(dict(stream=a.stream, seed=a.seed, per_task=rec, seconds=round(time.time() - t0, 1), label="measured"),
          open(f"{a.out}/{a.stream}_mia_seed{a.seed}.json", "w"), indent=1, default=float)
