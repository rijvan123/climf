# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Continual behaviour profiles (Eqs. 11-12): multi-label token decoder on CLIMF latents (per-task
encoder checkpoints), family profiles from observed samples only, stability across variant clusters
(train vs unseen-variant clusters), drift with permutation tests and Holm correction, attribution
from profiles alone; frequency-based profiles as the R2 baseline.
Usage: python profiles.py --stream D1 --ckpt DIR --method climf --seed 0 [--frac 0.05] --out DIR
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
from climf.paths import DATA
import argparse, collections, json, os, sys, time
import numpy as np, torch, torch.nn.functional as F
from climf import core as L, streams

ap = argparse.ArgumentParser(); ap.add_argument("--stream", default="D1"); ap.add_argument("--ckpt", required=True)
ap.add_argument("--method", default="climf"); ap.add_argument("--seed", type=int, default=0)
ap.add_argument("--frac", type=float, default=1.0); ap.add_argument("--out", default=f"{DATA}/summaries/dryrun")
ap.add_argument("--vocab", type=int, default=1024); ap.add_argument("--pw_cap", type=float, default=0.0)
ap.add_argument("--dec_epochs", type=int, default=20); ap.add_argument("--max_tasks", type=int, default=99)
ap.add_argument("--tag", default=""); ap.add_argument("--n_perm", type=int, default=1000)
a = ap.parse_args(); t0 = time.time(); L.seed_all(a.seed)
tasks, H, _ = streams.load(a.stream, a.frac, seed=a.seed)
rec = []; prev = {}; dec = None; vocab = []
for T in tasks[:a.max_tasks]:
    ck = f"{a.ckpt}/{a.stream}_{a.method}_s{a.seed}_task{T['t']:02d}.pt"
    if not os.path.exists(ck): break
    st = torch.load(ck, weights_only=False); enc = L.Encoder(T["X"].shape[1]); enc.load_state_dict(st["enc"]); enc.eval()
    sc = L.Scaler(); sc.m, sc.s = st["scaler"]
    mal = (T["mal"] == 1) & ~np.isin(T["fam"], list(H)) & np.array([len(str(x).strip("|")) > 0 for x in T["tokens"]])
    if mal.sum() < 20: continue
    Xraw = T["X"][mal]
    with torch.no_grad(): Z = enc(torch.as_tensor(sc(Xraw))).numpy()
    toks = [set(x for x in str(s).split("|") if x) for s in T["tokens"][mal]]; fam = T["fam"][mal]; var = T["var"][mal]
    unseen = T["vsplit"][mal] == "unseen_test"  # unseen variant clusters: never used to build profiles
    # vocabulary fitted on tasks <= t (document frequency), grows over time
    df = collections.Counter(x for s in toks for x in s)
    for w, _ in df.most_common():
        if len(vocab) >= a.vocab: break
        if w not in vocab: vocab.append(w)
    vi = {w: i for i, w in enumerate(vocab)}
    Y = np.zeros((len(toks), len(vocab)), np.float32)
    for i, s in enumerate(toks):
        for x in s:
            if x in vi: Y[i, vi[x]] = 1
    if dec is None: dec = L.ProfileDecoder(Z.shape[1], len(vocab))
    else: dec.grow(len(vocab))
    opt = torch.optim.Adam(dec.parameters(), 1e-3); Zt, Yt = torch.as_tensor(Z), torch.as_tensor(Y)
    fit = ~unseen; Zf, Yf = Zt[fit], Yt[fit]
    pw = None
    if a.pw_cap > 0:  # class-balanced positive weight against collapse to the majority (all-absent) output
        pos = Yf.sum(0).clamp(min=1); pw = ((len(Yf) - pos) / pos).clamp(1, a.pw_cap)
    for _ in range(a.dec_epochs):
        for b in torch.randperm(len(Zf)).split(512):
            loss = F.binary_cross_entropy_with_logits(dec(Zf[b]), Yf[b], pos_weight=pw); opt.zero_grad(); loss.backward(); opt.step()
    with torch.no_grad(): Pd = torch.sigmoid(dec(Zt)).numpy()
    r = dict(task=T["t"], n=int(mal.sum()), vocab=len(vocab), families=0)
    # token recovery on unseen-variant samples (not used to fit the decoder): micro-F1, decoder vs frequency profiles
    def f1(P, Yg):
        tp = (P & Yg).sum(); return float(2 * tp / max(1, P.sum() + Yg.sum()))
    if unseen.sum() >= 10:
        Yu = Y[unseen] > 0; fr = Y[~unseen].mean(0)
        famfreq = {f: Y[(fam == f) & ~unseen].mean(0) for f in np.unique(fam[unseen]) if ((fam == f) & ~unseen).sum() >= 1}
        Pf = np.stack([famfreq.get(f, fr) for f in fam[unseen]]) > 0.5
        r.update(token_f1_decoder=f1(Pd[unseen] > 0.5, Yu), token_f1_freq_global=f1(np.broadcast_to(fr > 0.5, Yu.shape), Yu),
                 token_f1_freq_family_oracle=f1(Pf, Yu), n_unseen=int(unseen.sum()))
    r.update(decoder_output_spread=float(Pd.std(0).mean()), label_spread=float(Y.std(0).mean()))
    stab, stab_freq, drift_p, drift_js, fams, obs_p = [], [], [], [], [], []
    prof_now = {}
    for f in np.unique(fam):
        m = (fam == f) & ~unseen
        if m.sum() < 10: continue
        prof_now[f] = (Pd[m], Y[m], Xraw[m][:200], [w for w in vocab])
        ma = fam == f
        cl = [c for c in np.unique(var[ma]) if (var[ma] == c).sum() >= 3]
        if len(cl) >= 2:  # stability: 1 - mean pairwise JS across variant clusters incl. unseen ones
            P = [L.profile(Pd[ma][var[ma] == c]) for c in cl]; Q = [L.profile(Y[ma][var[ma] == c] + 1e-6) for c in cl]
            js = [L.js(P[i], P[j]) for i in range(len(P)) for j in range(i + 1, len(P))]
            jq = [L.js(Q[i], Q[j]) for i in range(len(Q)) for j in range(i + 1, len(Q))]
            stab.append(1 - np.mean(js)); stab_freq.append(1 - np.mean(jq))
        if f in prev:
            # previous task's samples re-encoded and decoded with the CURRENT encoder/decoder, so the test sees behaviour
            # change and not model change
            _, Yp, Xp, vp = prev[f]
            with torch.no_grad(): Ap = torch.sigmoid(dec(enc(torch.as_tensor(sc(Xp))))).numpy()
            js_, p = L.drift_perm_test(Ap[:200], Pd[m][:200], n_perm=a.n_perm, seed=a.seed, h=50)
            # observed (label-side) behaviour change: same test on the observed token vectors (signature/behaviour tokens)
            Yp2 = np.zeros((len(Yp), len(vocab)), np.float32); Yp2[:, : Yp.shape[1]] = Yp
            _, po = L.drift_perm_test(Yp2[:200] + 1e-6, Y[m][:200] + 1e-6, n_perm=a.n_perm, seed=a.seed + 1, h=50)
            drift_js.append(js_); drift_p.append(p); fams.append(f); obs_p.append(po)
    # attribution from profiles alone: nearest family profile by JS on the decoded token vector
    if len(prof_now) >= 2:
        names = list(prof_now); PR = np.stack([L.profile(prof_now[f][0]) for f in names])
        FR = np.stack([L.profile(prof_now[f][1] + 1e-6) for f in names])
        m = np.isin(fam, names) & unseen; hit = hit_f = 0
        for i in np.where(m)[0]:
            hit += names[int(np.argmin([L.js(Pd[i] + 1e-9, p) for p in PR]))] == fam[i]
            hit_f += names[int(np.argmin([L.js(Y[i] + 1e-6, p) for p in FR]))] == fam[i]
        if m.sum(): r.update(attribution_unseen_variants_n=int(m.sum()), attribution_acc_decoder=hit / m.sum(), attribution_acc_frequency=hit_f / m.sum())
    if drift_p:
        adj = L.holm(drift_p); r.update(drift_alarms=int((adj < 0.01).sum()), drift_tested=len(adj), drift_js_mean=float(np.mean(drift_js)))
        ob = L.holm(obs_p) < 0.01; al = adj < 0.01
        r.update(observed_changes=int(ob.sum()), alarm_and_change=int((al & ob).sum()),
                 alarm_precision=float((al & ob).sum() / al.sum()) if al.any() else None,
                 alarm_recall=float((al & ob).sum() / ob.sum()) if ob.any() else None, change_base_rate=float(ob.mean()))
    r.update(families=len(prof_now), stability_decoder=float(np.mean(stab)) if stab else None,
             stability_frequency=float(np.mean(stab_freq)) if stab_freq else None)
    prev = prof_now; rec.append(r); print(json.dumps(r), flush=True)
os.makedirs(a.out, exist_ok=True)
json.dump(dict(stream=a.stream, method=a.method, seed=a.seed, frac=a.frac, per_task=rec, seconds=round(time.time() - t0, 1),
               label="measured (dry run)" if a.frac < 1 else "measured"),
          open(f"{a.out}/{a.stream}_profiles_{a.method}{a.tag}_seed{a.seed}.json", "w"), indent=1, default=float)
