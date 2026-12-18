# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Harness: prequential test-then-train over a task stream for one method and seed.
Usage: python run_stream.py --stream D1 --method climf --seed 0 [--frac 0.05] [--epochs 10] --out DIR
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
from climf.paths import DATA
import argparse, json, os, sys, time
import numpy as np
from climf import core as L, methods as Mth, streams
from sklearn.metrics import f1_score
from sklearn.decomposition import PCA
from sklearn.cluster import KMeans, HDBSCAN
from sklearn.metrics import adjusted_rand_score, normalized_mutual_info_score

ap = argparse.ArgumentParser()
ap.add_argument("--stream", default="D1"); ap.add_argument("--method", default="climf")
ap.add_argument("--seed", type=int, default=0); ap.add_argument("--frac", type=float, default=1.0)
ap.add_argument("--epochs", type=int, default=10); ap.add_argument("--alpha", type=float, default=0.05)
ap.add_argument("--out", default=f"{DATA}/summaries/dryrun"); ap.add_argument("--max_tasks", type=int, default=0)
ap.add_argument("--ckpt", default="")
ap.add_argument("--Ts", type=float, default=1.0); ap.add_argument("--d", type=int, default=64)
ap.add_argument("--B", type=int, default=50); ap.add_argument("--R", type=int, default=200)
ap.add_argument("--lam_r", type=float, default=1.0); ap.add_argument("--lam_z", type=float, default=0.5); ap.add_argument("--lam_d", type=float, default=1.0)
ap.add_argument("--mem_mb", type=float, default=20.0); ap.add_argument("--tag", default="")
a = ap.parse_args()
os.makedirs(a.out, exist_ok=True); L.seed_all(a.seed); t0 = time.time()

tasks, H, challenge = streams.load(a.stream, a.frac, seed=a.seed)
if a.max_tasks: tasks = tasks[: a.max_tasks]
p = tasks[0]["X"].shape[1]
sc = L.Scaler().fit(tasks[0]["X"])  # fitted on task 1 only (data available at that time)
for T in tasks: T["X"] = sc  # applied lazily on access
if challenge is not None: challenge["X"] = sc(challenge["X"])

VAR = dict(climf=dict(strategy="climf"), climf_closed=dict(strategy="climf", conformal=None),
           climf_ordinary=dict(strategy="climf", conformal="split"),
           climf_known_only=dict(strategy="climf", zd_replay=False),
           climf_no_contrastive=dict(strategy="climf", contrastive=False),
           climf_no_distill=dict(strategy="climf", lam_d=0.0), climf_no_replay=dict(strategy="climf", lam_r=0.0),
           joint=dict(strategy="joint", conformal="split"), finetune=dict(strategy="finetune", conformal="split"),
           ewc=dict(strategy="ewc", conformal="split"), lwf=dict(strategy="lwf", conformal="split"),
           er=dict(strategy="er", conformal="split"), icarl=dict(strategy="icarl", conformal="split"),
           madar=dict(strategy="madar", conformal="split"), gan=dict(strategy="gan", conformal="split"),
           vae=dict(strategy="vae", conformal="split"))
if a.method in ("lgbm", "xgb"):
    model = Mth.GBT(a.method, a.seed)
else:
    kw_ = dict(VAR[a.method]); kw_.setdefault("lam_r", a.lam_r); kw_.setdefault("lam_d", a.lam_d); kw_.setdefault("lam_z", a.lam_z)
    model = Mth.NeuralCL(p, epochs=a.epochs, seed=a.seed, alpha=a.alpha, Ts=a.Ts, d=a.d, R=a.R, mem_mb=a.mem_mb, **kw_)
uses_rejection = a.method not in ("lgbm", "xgb", "climf_closed")
rng = np.random.default_rng(a.seed)
for T in tasks:  # 70/10/20 split per task, seeded
    o = rng.permutation(len(T["fam"])); n = len(o)
    T["tr"], T["cal"], T["te"] = o[: int(.7 * n)], o[int(.7 * n): int(.8 * n)], o[int(.8 * n):]

confirmed, first_seen_task, discovered_at = set(), {}, {}
for T in tasks:
    for f in np.unique(T["fam"]): first_seen_task.setdefault(f, T["t"])
nT = len(tasks); acc = np.full((nT, nT), np.nan); per_task = []; det_thr = None


seen = set()  # families whose labels were revealed in earlier tasks (Eq. 1) or confirmed


def det_score(P, z=None):
    """Malice score: margin between the nearest malware prototype and the benign prototype (no softmax saturation);
    1 - p(benign) for models without prototypes."""
    b = model.C.idx["__benign__"]
    if z is not None and hasattr(model, "mu"):
        mu = model.mu.data.numpy(); D = ((z[:, None, :] - mu[None]) ** 2).sum(-1)
        others = np.delete(D, b, axis=1)
        return (D[:, b] - others.min(1)) if others.shape[1] else -D[:, b]
    return 1 - P[:, b]


def known_mask(fam):
    return np.array([f in model.C.idx for f in fam])


def seen_mask(fam):
    return np.array([(f in seen) or (f == "__benign__") for f in fam])


for i, T in enumerate(tasks):
    rec = dict(task=T["t"], n=int(len(T["fam"])))
    X, fam = T["X"], T["fam"]
    # ---------------- arrival evaluation with the model of task t-1
    if i > 0:
        if hasattr(model, "scores"):
            S, P, z = model.scores(X)
        else:
            P, _, z = model.predict(X); S = dict(msp=1 - P.max(1))
        km = seen_mask(fam); unk = (~km) & (fam != "__benign__"); kc = known_mask(fam)
        pred = np.array(model.C.names)[P.argmax(1)]
        mal_known = kc & (fam != "__benign__")
        if mal_known.any():
            rec["family_macro_f1_known"] = float(f1_score(fam[mal_known], pred[mal_known], average="macro"))
        rec["acc_known"] = float((pred[kc] == fam[kc]).mean()) if kc.any() else np.nan
        if "__benign__" in model.C.idx and 0 < T["mal"].sum() < len(T["mal"]):
            ds = det_score(P, z)
            rec["det_auroc"] = L.safe_auc(T["mal"], ds)
            if det_thr is not None:
                tpr = float((ds[T["mal"] == 1] > det_thr).mean()); fpr = float((ds[T["mal"] == 0] > det_thr).mean())
                rec.update(det_tpr=tpr, det_fpr=fpr, **{f"prec_pi{int(pi*100)}": L.prec_at_base_rate(tpr, fpr, pi) for pi in (.01, .05, .10)})
        rec["n_known"] = int(km.sum()); rec["n_unknown"] = int(unk.sum())
        rec["n_zero_day_eq1"] = int(sum(first_seen_task[f] == T["t"] for f in fam[unk]))
        kmal = km & (fam != "__benign__")  # known malware families (benign is not a family; detection is separate)
        if unk.any() and kmal.any():
            lab = np.r_[np.zeros(kmal.sum()), np.ones(unk.sum())]
            for k, s in S.items(): rec[f"zd_auroc_{k}"] = L.safe_auc(lab, np.r_[s[kmal], s[unk]])
        if unk.any() and km.any():
            lab = np.r_[np.zeros(km.sum()), np.ones(unk.sum())]
            for k, s in S.items(): rec[f"zdall_auroc_{k}"] = L.safe_auc(lab, np.r_[s[km], s[unk]])
            key = "proto" if "proto" in S else "msp"
            correct = (pred[kmal] == fam[kmal]) | ((pred[kmal] == "__rare_malware__") & ~kc[kmal])
            rec["oscr"] = L.oscr(correct, S[key][kmal], S[key][unk])
            if z is not None:  # near / far split by median novelty of unknown families
                nu = {f: float(np.median(S["proto"][(fam == f)])) for f in np.unique(fam[unk])} if "proto" in S else {}
                if nu:
                    med = np.median(list(nu.values())); near = np.array([nu.get(f, np.nan) <= med for f in fam])
                    for nm, msk in (("near", unk & near), ("far", unk & ~near)):
                        if msk.any():
                            for sk in ("proto", "msp"):
                                rec[f"zd_auroc_{nm}_{sk}"] = L.safe_auc(np.r_[np.zeros(kmal.sum()), np.ones(msk.sum())], np.r_[S[sk][kmal], S[sk][msk]])
        if uses_rejection and getattr(model, "cal", None) is not None and z is not None:
            q = model.threshold(z)
            if "__benign__" in model.C.idx:  # rejection acts on samples the detector calls malicious
                ds_ = det_score(P, z); is_mal = ds_ > (det_thr if det_thr is not None else 0.0)
            else:
                is_mal = np.ones(len(fam), bool)
            rej = (S["proto"] > q) & is_mal
            rec["far_known"] = float(rej[km].mean()) if km.any() else np.nan
            rec["far_known_malware"] = float(rej[kmal].mean()) if kmal.any() else np.nan
            rec["tpr_unknown"] = float(rej[unk].mean()) if unk.any() else np.nan
            rec["rejected"] = int(rej.sum())
            B = int(min(a.B, max(1, 0.01 * len(fam)))) if a.B > 0 else 0
            lab, info = L.discover(z[rej], fam[rej], model.mu.data.numpy(), set(model.C.idx), B, m=10, seed=a.seed)
            rec.update({f"disc_{k}": v for k, v in info.items() if k != "confirmed"})
            rec["disc_confirmed"] = sorted(set(info["confirmed"].values()))
            for f in rec["disc_confirmed"]:
                confirmed.add(f); discovered_at.setdefault(f, T["t"])
            if rej.sum() >= 20 and len([k for k in np.unique(lab) if k >= 0]) >= 2:  # R2 discovery comparators
                Xr = X[rej]; Zp = PCA(min(50, Xr.shape[1], len(Xr) - 1), random_state=a.seed).fit_transform(Xr)
                k = len([k for k in np.unique(lab) if k >= 0])
                km_lab = KMeans(k, n_init=5, random_state=a.seed).fit_predict(Zp)
                hd_lab = HDBSCAN(min_cluster_size=10).fit_predict(Zp)
                rec["kmeans_input_ari"] = float(adjusted_rand_score(fam[rej], km_lab))
                rec["hdbscan_input_ari"] = float(adjusted_rand_score(fam[rej], hd_lab))
            # zero-day clusters for CLIMF replay: unconfirmed clusters' latents (cluster ids only, no raw samples)
            zd_clusters = {f"t{T['t']}k{k}": z[rej][lab == k] for k in np.unique(lab) if k >= 0 and k not in info["confirmed"]}
            # samples of confirmed clusters get the confirmed family label (analyst decision)
            cl_label = np.array([None] * len(fam), dtype=object)
            rej_idx = np.where(rej)[0]
            for k, f in info["confirmed"].items(): cl_label[rej_idx[lab == k]] = f
        else:
            zd_clusters, cl_label = {}, np.array([None] * len(fam), dtype=object)
        if challenge is not None and det_thr is not None and "__benign__" in model.C.idx:
            Pc, _, zc = model.predict(challenge["X"]); rec["challenge_detect_rate"] = float((det_score(Pc, zc) > det_thr).mean())
    else:
        zd_clusters, cl_label = {}, np.array([None] * len(fam), dtype=object)
    # ---------------- training on task t: held-out families stay unlabelled unless confirmed
    lab_fam = fam.copy().astype(object)
    hidden = np.array([(f in H) and (f not in confirmed) for f in fam])
    lab_fam[hidden] = cl_label[hidden]
    usable = np.array([v is not None for v in lab_fam])
    # families with < 10 labelled samples that are not yet classes train as one "rare malware" class
    vals, cnts = np.unique([v for v in lab_fam[T["tr"]] if v is not None], return_counts=True); small = dict(zip(vals, cnts))
    for j in np.where(usable)[0]:
        f = lab_fam[j]
        if f != "__benign__" and f not in model.C.idx and small.get(f, 0) < 10: lab_fam[j] = "__rare_malware__"
    seen.update(f for f, h in zip(fam, hidden) if not h); seen.update(confirmed)
    tr = np.intersect1d(T["tr"], np.where(usable)[0]); cal = np.intersect1d(T["cal"], np.where(usable & ~hidden)[0])
    ts = time.time()
    kw = dict(zd_clusters=zd_clusters) if a.method.startswith("climf") else {}
    model.fit_task(X[tr], lab_fam[tr].astype(str), T["var"][tr], X[cal], lab_fam[cal].astype(str), **kw) \
        if not isinstance(model, Mth.GBT) else model.fit_task(X[tr], lab_fam[tr].astype(str))
    rec["train_seconds"] = round(time.time() - ts, 1); rec["memory_mb"] = round(model.memory_mb(), 3)
    if "__benign__" in model.C.idx:
        Pc, _, zc = model.predict(X[cal]); bm = fam[cal] == "__benign__"
        if bm.any(): det_thr = float(np.quantile(det_score(Pc, zc)[bm], 0.99))  # 1% FPR on benign calibration data
    # ---------------- forgetting matrix row
    for k in range(i + 1):
        Tk = tasks[k]; te = Tk["te"]; f = Tk["fam"][te]; km = known_mask(f)
        if km.any():
            if "_Xte" not in Tk: dict.__setitem__(Tk, "_Xte", Tk["X"][te])  # cache the scaled test split (read once)
            pr = np.array(model.C.names)[model.predict(Tk["_Xte"][km])[0].argmax(1)]
            acc[i, k] = float((pr == f[km]).mean())
    if a.ckpt and hasattr(model, "enc"):
        import torch; os.makedirs(a.ckpt, exist_ok=True)
        torch.save(dict(enc=model.enc.state_dict(), mu=model.mu.data, classes=model.C.names, scaler=(sc.m, sc.s)),
                   f"{a.ckpt}/{a.stream}_{a.method}_s{a.seed}_task{T['t']:02d}.pt")
    per_task.append(rec); print(json.dumps({k: v for k, v in rec.items() if not isinstance(v, list)}), flush=True)

res = dict(stream=a.stream, method=a.method, seed=a.seed, frac=a.frac, epochs=a.epochs, alpha=a.alpha,
           held_out_families=sorted(H), confirmed=sorted(confirmed),
           time_to_discovery={f: discovered_at[f] - first_seen_task[f] for f in discovered_at},
           acc_matrix=acc.tolist(), forgetting=L.forgetting_stats(acc),
           aut_f1=L.aut([r.get("family_macro_f1_known", np.nan) for r in per_task[1:]]),
           aut_zd_auroc=L.aut([r.get("zd_auroc_proto", r.get("zd_auroc_msp", np.nan)) for r in per_task[1:]]),
           per_task=per_task, seconds=round(time.time() - t0, 1), label="measured" if a.frac == 1 else "measured (dry run)")
fn = f"{a.out}/{a.stream}_{a.method}{a.tag}_seed{a.seed}.json"
json.dump(res, open(fn, "w"), indent=1, default=lambda o: None if (isinstance(o, float) and np.isnan(o)) else float(o) if isinstance(o, (np.floating,)) else int(o) if isinstance(o, np.integer) else str(o))
print("saved", fn, res["forgetting"], res["seconds"], "s")
