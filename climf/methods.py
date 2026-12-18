# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Learners for the harness: CLIMF and its variants (closed-set, ordinary conformal, known-only
replay) and the R0/R1 baselines on one shared encoder (joint, fine-tuning, EWC, LwF, ER, iCaRL,
MADAR-style, GAN replay (MalCL-style), VAE replay), plus LightGBM/XGBoost per task and the R2
post-hoc open-set scores (MSP, energy, Mahalanobis, OpenMax-style Weibull, CADE-style).
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
import copy, math
import numpy as np
import torch, torch.nn as nn, torch.nn.functional as F
from scipy.stats import weibull_min
from sklearn.ensemble import IsolationForest
from climf import core as L

MB = 2 ** 20


class Classes:
    """Growing label space shared by a learner (families, benign, confirmed candidates)."""
    def __init__(self): self.names = []; self.idx = {}

    def add(self, n):
        if n not in self.idx: self.idx[n] = len(self.names); self.names.append(n)
        return self.idx[n]

    def encode(self, arr): return np.array([self.idx.get(a, -1) for a in arr])


class NeuralCL:
    """One encoder + prototype head; the strategy decides how past tasks are kept."""
    def __init__(self, p, strategy="climf", d=64, epochs=10, lr=1e-3, batch=512, mem_mb=20.0, seed=0,
                 lam_r=1.0, lam_z=0.5, lam_d=1.0, tau=0.1, R=200, contrastive=True, zd_replay=True,
                 conformal="weighted", alpha=0.05, Ts=1.0, m0=None):
        L.seed_all(seed)
        self.p, self.d, self.s, self.seed = p, d, strategy, seed
        self.enc = L.Encoder(p, d); self.mu = nn.Parameter(torch.zeros(0, d))
        self.C = Classes(); self.epochs, self.lr, self.batch = epochs, lr, batch
        self.mem_bytes = mem_mb * MB; self.lam = dict(r=lam_r, z=lam_z, d=lam_d)
        self.tau, self.R, self.contrastive, self.zd_replay = tau, R, contrastive, zd_replay
        self.conformal, self.alpha, self.Ts, self.m0 = conformal, alpha, Ts, m0
        self.old = None; self.gen = None; self.zd_conds = {}; self.buffer = None; self.allX = None
        self.fisher = None; self.theta_star = None; self.ingen = None; self.cal = None

    # ------------------------------------------------------------ helpers
    def _grow(self, n):
        k = len(self.C.names) - self.mu.shape[0]
        if k > 0:
            self.mu = nn.Parameter(torch.cat([self.mu.data, torch.randn(k, self.d) * 0.01]))

    def latents(self, X, enc=None):
        enc = enc or self.enc; enc.eval(); out = []
        with torch.no_grad():
            for i in range(0, len(X), 4096): out.append(enc(torch.as_tensor(X[i:i + 4096])))
        return torch.cat(out).numpy() if out else np.zeros((0, self.d), np.float32)

    def probs(self, X):
        z = torch.as_tensor(self.latents(X))
        with torch.no_grad(): lg = L.proto_logits(z, self.mu.data, self.Ts)
        return lg.softmax(1).numpy(), lg.numpy(), z.numpy()

    def predict(self, X):
        if self.s == "icarl" and self.buffer is not None:
            return self._nme(X)
        P, lg, z = self.probs(X); return P, lg, z

    # ------------------------------------------------------------ memory for raw-replay baselines
    def _per_sample_bytes(self): return self.p * 4

    def _update_buffer(self, X, y, mode):
        cap = int(self.mem_bytes // self._per_sample_bytes())
        Xb, yb = (X, y) if self.buffer is None else (np.vstack([self.buffer[0], X]), np.r_[self.buffer[1], y])
        cls = np.unique(yb); per = max(1, cap // max(1, len(cls))); keep = []
        rng = np.random.default_rng(self.seed)
        Z = self.latents(Xb) if mode in ("herding", "madar") else None
        for c in cls:
            idx = np.where(yb == c)[0]
            if len(idx) <= per: keep.extend(idx); continue
            if mode == "random":
                keep.extend(rng.choice(idx, per, replace=False))
            elif mode == "herding":  # iCaRL herding on normalised latents
                zc = Z[idx] / (np.linalg.norm(Z[idx], axis=1, keepdims=True) + 1e-9); m = zc.mean(0); sel = []; acc = np.zeros(self.d)
                for k in range(per):
                    cand = np.linalg.norm(m - (acc + zc) / (k + 1), axis=1); cand[sel] = np.inf
                    j = int(cand.argmin()); sel.append(j); acc += zc[j]
                keep.extend(idx[sel])
            elif mode == "madar":  # distribution-aware: half representative, half anomalous (Isolation Forest)
                sc = IsolationForest(n_estimators=50, random_state=self.seed).fit(Z[idx]).score_samples(Z[idx])
                o = np.argsort(sc); h = per // 2
                keep.extend(idx[o[:h]]); keep.extend(idx[o[::-1][:per - h]])
        keep = np.array(sorted(set(int(k) for k in keep)))
        self.buffer = (Xb[keep], yb[keep])

    # ------------------------------------------------------------ input-space generators (GAN / VAE replay)
    def _fit_input_gen(self, X, y, kind):
        n_cond = 4096; p = self.p
        if self.ingen is None:
            if kind == "vae":
                self.ingen = dict(kind="vae", m=InputCVAE(p, n_cond))
            else:
                self.ingen = dict(kind="gan", G=CondG(p, n_cond), D=CondD(p, n_cond))
        Xs, ys = X, y
        if self.ingen.get("trained"):  # generative replay of the generator itself
            Xo, yo = self._sample_input_gen(self.ingen["classes"], min(2000, len(X)))
            Xs, ys = np.vstack([X, Xo]), np.r_[y, yo]
        g = self.ingen; Xt = torch.as_tensor(Xs); yt = torch.as_tensor(ys).long()
        if kind == "vae":
            opt = torch.optim.Adam(g["m"].parameters(), 1e-3)
            for _ in range(self.epochs):
                for b in torch.randperm(len(Xt)).split(self.batch):
                    loss = g["m"](Xt[b], yt[b]); opt.zero_grad(); loss.backward(); opt.step()
        else:
            oG = torch.optim.Adam(g["G"].parameters(), 2e-4, betas=(0.5, 0.999))
            oD = torch.optim.Adam(g["D"].parameters(), 2e-4, betas=(0.5, 0.999))
            for _ in range(self.epochs):
                for b in torch.randperm(len(Xt)).split(self.batch):
                    xr, c = Xt[b], yt[b]; xf = g["G"](torch.randn(len(b), 64), c)
                    dl = F.binary_cross_entropy_with_logits(g["D"](xr, c), torch.ones(len(b), 1)) + \
                         F.binary_cross_entropy_with_logits(g["D"](xf.detach(), c), torch.zeros(len(b), 1))
                    oD.zero_grad(); dl.backward(); oD.step()
                    gl = F.binary_cross_entropy_with_logits(g["D"](xf, c), torch.ones(len(b), 1))
                    oG.zero_grad(); gl.backward(); oG.step()
        g["trained"] = True; g["classes"] = sorted(set(ys.tolist()))

    def _sample_input_gen(self, classes, n):
        c = torch.as_tensor(np.random.default_rng(self.seed).choice(classes, n)).long(); g = self.ingen
        with torch.no_grad():
            X = g["m"].sample(c) if g["kind"] == "vae" else g["G"](torch.randn(n, 64), c)
        return X.numpy().astype(np.float32), c.numpy()

    # ------------------------------------------------------------ CLIMF latent generator (Eq. 5)
    def _fit_latent_gen(self, Z, cond):
        if self.gen is None:
            self.gen = L.LatentCVAE(self.d, n_cond=4096)
        opt = torch.optim.Adam(self.gen.parameters(), 1e-3)
        Zt, ct = torch.as_tensor(Z), torch.as_tensor(cond).long()
        for _ in range(max(5, self.epochs)):
            for b in torch.randperm(len(Zt)).split(self.batch):
                loss = self.gen(Zt[b], ct[b]); opt.zero_grad(); loss.backward(); opt.step()

    def _synthetic(self, classes, R):
        if self.gen is None or not classes: return None, None
        c = torch.as_tensor(np.repeat(classes, R)).long()
        return self.gen.sample(c), c

    # ------------------------------------------------------------ training on one task
    def fit_task(self, X, fam, var, X_cal=None, fam_cal=None, zd_clusters=None):
        """X, fam: labelled training data of task t (unconfirmed held-out families already removed).
        zd_clusters: dict cluster_id -> latents of rejected zero-day clusters (CLIMF only)."""
        for f in np.unique(fam): self.C.add(f)
        self._grow(len(self.C.names)); y = self.C.encode(fam)
        old_classes = list(range(self.mu.shape[0])) if self.old is None else list(range(self.old["mu"].shape[0]))
        if self.s == "joint":
            self.allX = (X, y) if self.allX is None else (np.vstack([self.allX[0], X]), np.r_[self.allX[1], y])
            self.enc = L.Encoder(self.p, self.d); self.mu = nn.Parameter(torch.randn(len(self.C.names), self.d) * 0.01)
            Xtr, ytr = self.allX
        else:
            Xtr, ytr = X, y
        if self.s in ("er", "icarl", "madar") and self.buffer is not None:
            Xtr, ytr = np.vstack([Xtr, self.buffer[0]]), np.r_[ytr, self.buffer[1]]
        if self.s in ("gan", "vae") and self.ingen is not None and self.ingen.get("trained"):
            Xg, yg = self._sample_input_gen(self.ingen["classes"], min(len(X), 200 * len(self.ingen["classes"])))
            Xtr, ytr = np.vstack([Xtr, Xg]), np.r_[ytr, yg]
        vmap = {v: i for i, v in enumerate(np.unique(var))}
        vtr = np.r_[np.array([vmap[v] for v in var]), -1 - np.arange(len(ytr) - len(var))] if len(ytr) > len(var) else np.array([vmap[v] for v in var])
        if self.s == "joint": vtr = np.arange(len(ytr))
        # initialise new prototypes at class means of current latents
        with torch.no_grad():
            Z0 = torch.as_tensor(self.latents(Xtr))
            for c in np.unique(ytr):
                if self.old is None or c >= self.old["mu"].shape[0]:
                    self.mu.data[c] = Z0[torch.as_tensor(ytr == c)].mean(0)
        params = list(self.enc.parameters()) + [self.mu]
        opt = torch.optim.AdamW(params, lr=self.lr)
        Xt, yt, vt = torch.as_tensor(Xtr), torch.as_tensor(ytr).long(), torch.as_tensor(vtr)
        old_enc = self.old["enc"] if self.old else None; old_mu = self.old["mu"] if self.old else None
        past = [c for c in range(old_mu.shape[0])] if old_mu is not None else []
        zd_ids = sorted(self.zd_conds.values()) if (self.s == "climf" and self.zd_replay) else []
        for ep in range(self.epochs):
            self.enc.train()
            for b in torch.randperm(len(Xt)).split(self.batch):
                z = self.enc(Xt[b]); lg = L.proto_logits(z, self.mu, self.Ts)
                loss = F.cross_entropy(lg, yt[b])
                if self.s == "climf":
                    if self.contrastive: loss = loss + L.supcon_variant(z, yt[b], vt[b], self.tau)
                    if past and self.gen is not None and self.lam["r"] > 0:
                        pc = list(np.random.choice(past, min(len(past), 64), replace=False))
                        zs, cs = self._synthetic(pc, max(2, len(b) // (2 * len(pc))))
                        if zs is not None:
                            loss = loss + self.lam["r"] * F.cross_entropy(L.proto_logits(zs, self.mu, self.Ts), cs)
                    if zd_ids and self.gen is not None and self.lam["z"] > 0:  # L_zd hinge (remembered rejection)
                        zz, _ = self._synthetic(zd_ids, 8)
                        dmin = torch.cdist(zz, self.mu).min(1).values
                        loss = loss + self.lam["z"] * F.relu(self.m0 - dmin).mean()
                if self.s in ("climf", "lwf", "icarl") and old_enc is not None and self.lam["d"] > 0:
                    with torch.no_grad():
                        po = L.proto_logits(old_enc(Xt[b]), old_mu, self.Ts).log_softmax(1)
                    pn = L.proto_logits(z, self.mu[: old_mu.shape[0]], self.Ts).log_softmax(1)
                    loss = loss + self.lam["d"] * F.kl_div(pn, po, log_target=True, reduction="batchmean")
                if self.s == "ewc" and self.fisher is not None:
                    pen = sum((f * (p - p0).pow(2)).sum() for f, p, p0 in zip(self.fisher, self.enc.parameters(), self.theta_star))
                    loss = loss + 100.0 * pen
                opt.zero_grad(); loss.backward(); opt.step()
        # post-task: prototypes, memories, generators
        Zr = self.latents(X)
        with torch.no_grad():
            for c in np.unique(y): self.mu.data[c] = torch.as_tensor(Zr[y == c].mean(0))
        if self.s == "climf":
            conds = list(y)
            Zg = [Zr]
            for cid, zc in (zd_clusters or {}).items():
                self.zd_conds.setdefault(cid, 3000 + len(self.zd_conds)); Zg.append(zc); conds += [self.zd_conds[cid]] * len(zc)
            if past and self.gen is not None:  # generator replays itself for past classes and zd clusters
                allc = past + sorted(self.zd_conds.values())
                zs, cs = self._synthetic(allc, max(10, min(self.R, 20000 // len(allc))))
                Zg.append(zs.numpy()); conds += cs.tolist()
                with torch.no_grad():
                    for c in past:
                        if c not in set(y): self.mu.data[c] = zs[cs == c].mean(0)
            self._fit_latent_gen(np.vstack(Zg).astype(np.float32), np.array(conds))
            if self.m0 is None:
                dm = torch.cdist(torch.as_tensor(Zr), self.mu.data).min(1).values
                self.m0 = float(dm.quantile(0.95))
        if self.s == "er": self._update_buffer(X, y, "random")
        if self.s == "icarl": self._update_buffer(X, y, "herding")
        if self.s == "madar": self._update_buffer(X, y, "madar")
        if self.s in ("gan", "vae"): self._fit_input_gen(X, y, self.s)
        if self.s == "ewc": self._fisher(X, y)
        self.old = dict(enc=copy.deepcopy(self.enc).eval(), mu=self.mu.data.clone())
        if X_cal is not None and len(X_cal):  # calibration (labelled known samples of the latest task)
            yc = self.C.encode(fam_cal); ok = (yc >= 0) & (np.asarray(fam_cal) != "__benign__")  # rejection is calibrated on known malware
            Zc = self.latents(X_cal[ok]); self.cal = dict(z=Zc, s=L.zd_score(Zc, self.mu.data.numpy()))
            self.fit_posthoc(Zc, yc[ok])

    def _fisher(self, X, y, n=2000):
        idx = np.random.default_rng(self.seed).choice(len(X), min(n, len(X)), replace=False)
        fis = [torch.zeros_like(p) for p in self.enc.parameters()]; self.enc.eval()
        for b in torch.as_tensor(idx).split(256):
            self.enc.zero_grad()
            lg = L.proto_logits(self.enc(torch.as_tensor(X[b.numpy()])), self.mu, self.Ts)
            F.cross_entropy(lg, torch.as_tensor(y[b.numpy()]).long()).backward()
            for f, p in zip(fis, self.enc.parameters()):
                if p.grad is not None: f += p.grad.pow(2) * len(b) / len(idx)
        old = self.fisher
        self.fisher = fis if old is None else [0.5 * (a + b) for a, b in zip(old, fis)]
        self.theta_star = [p.detach().clone() for p in self.enc.parameters()]

    def _nme(self, X):
        Xb, yb = self.buffer; Zb = self.latents(Xb); Zb /= np.linalg.norm(Zb, axis=1, keepdims=True) + 1e-9
        means = np.stack([Zb[yb == c].mean(0) if (yb == c).any() else self.mu.data[c].numpy() for c in range(len(self.C.names))])
        z = self.latents(X); zn = z / (np.linalg.norm(z, axis=1, keepdims=True) + 1e-9)
        lg = -((zn[:, None, :] - means[None]) ** 2).sum(-1) * 10
        P = torch.as_tensor(lg).softmax(1).numpy(); return P, lg, z

    # ------------------------------------------------------------ R2 post-hoc open-set scores
    def fit_posthoc(self, Zc, yc):
        cls = np.unique(yc); self.ph = {}
        means = {c: Zc[yc == c].mean(0) for c in cls}
        mu = self.mu.data.numpy(); rad = np.ones(mu.shape[0])
        for c in cls:  # class radius: median distance of calibration members to their prototype
            rad[c] = max(float(np.median(np.linalg.norm(Zc[yc == c] - mu[c], axis=1))), 1e-3)
        med = float(np.median(rad[cls])); rad[[i for i in range(len(rad)) if i not in set(cls)]] = med
        self.ph["radius"] = rad
        cov = np.cov((Zc - np.stack([means[c] for c in yc])).T) + 1e-3 * np.eye(self.d)
        self.ph["prec"] = np.linalg.inv(cov); self.ph["means"] = means
        wb = {}
        for c in cls:  # OpenMax-style Weibull on the largest distances to the class mean
            dist = np.linalg.norm(Zc[yc == c] - means[c], axis=1); tail = np.sort(dist)[-20:]
            if len(tail) >= 3 and np.std(tail) > 0:
                try: wb[c] = weibull_min.fit(tail, floc=0)
                except Exception: pass
        self.ph["weibull"] = wb

    def scores(self, X):
        """Higher = more likely zero-day. Returns dict of score arrays plus latents and probs."""
        P, lg, z = self.predict(X); mu = self.mu.data.numpy()
        out = dict(proto=L.zd_score(z, mu), msp=1 - P.max(1), energy=-torch.logsumexp(torch.as_tensor(lg), 1).numpy())
        if "__rare_malware__" in self.C.idx and mu.shape[0] > 1:  # Eq. (7) over named classes only (catch-all excluded)
            keep = [i for i in range(mu.shape[0]) if i != self.C.idx["__rare_malware__"]]
            out["proto_named"] = L.zd_score(z, mu[keep])
        if getattr(self, "ph", None) and len(self.ph.get("radius", [])) == mu.shape[0]:
            D_ = np.linalg.norm(z[:, None, :] - mu[None], axis=2) / self.ph["radius"][None]
            out["proto_norm"] = D_.min(1)
        if getattr(self, "ph", None):
            ms = self.ph["means"]; prec = self.ph["prec"]
            Mu = np.stack(list(ms.values())); zP = z @ prec  # squared Mahalanobis to every class mean, vectorised
            D = (zP * z).sum(1)[:, None] - 2 * zP @ Mu.T + ((Mu @ prec) * Mu).sum(1)[None]
            out["mahalanobis"] = D.min(1)
            if self.ph["weibull"]:
                keys = list(self.ph["weibull"])
                dist = np.stack([np.linalg.norm(z - ms[c], axis=1) for c in keys], 1)
                cdf = np.stack([weibull_min.cdf(dist[:, i], *self.ph["weibull"][c]) for i, c in enumerate(keys)], 1)
                out["openmax"] = cdf.min(1)
        return out, P, z

    def threshold(self, z_test):
        """Rejection thresholds per test point: weighted (Eq. 8) or ordinary split conformal."""
        if self.cal is None: return np.full(len(z_test), np.inf)
        if self.conformal == "weighted":
            w = L.density_ratio(self.cal["z"], z_test, self.seed)
            return L.weighted_threshold(self.cal["s"], w(self.cal["z"]), w(z_test), self.alpha)
        return np.full(len(z_test), L.split_threshold(self.cal["s"], self.alpha))

    def memory_mb(self):
        if self.s == "climf": return L.size_mb(self.gen) + self.mu.numel() * 4 / MB if self.gen else 0
        if self.s in ("er", "icarl", "madar") and self.buffer is not None: return self.buffer[0].nbytes / MB
        if self.s in ("gan", "vae") and self.ingen: return L.size_mb(*[m for k, m in self.ingen.items() if isinstance(m, nn.Module)])
        if self.s == "joint" and self.allX is not None: return self.allX[0].nbytes / MB
        return 0.0


class InputCVAE(nn.Module):
    def __init__(self, p, n_cond, e=32, h=512):
        super().__init__(); self.emb = nn.Embedding(n_cond, 32); self.e = e
        self.enc = nn.Sequential(nn.Linear(p + 32, h), nn.ReLU(), nn.Linear(h, 2 * e))
        self.dec = nn.Sequential(nn.Linear(e + 32, h), nn.ReLU(), nn.Linear(h, p))

    def forward(self, x, c):
        ce = self.emb(c); mu, lv = self.enc(torch.cat([x, ce], 1)).chunk(2, 1)
        r = self.dec(torch.cat([mu + torch.randn_like(mu) * (0.5 * lv).exp(), ce], 1))
        return F.mse_loss(r, x, reduction="none").sum(1).mean() + 0.5 * (mu.pow(2) + lv.exp() - 1 - lv).sum(1).mean()

    def sample(self, c):
        return self.dec(torch.cat([torch.randn(len(c), self.e), self.emb(c)], 1))


class CondG(nn.Module):
    def __init__(self, p, n_cond):
        super().__init__(); self.emb = nn.Embedding(n_cond, 32)
        self.net = nn.Sequential(nn.Linear(64 + 32, 512), nn.ReLU(), nn.Linear(512, p))

    def forward(self, e, c): return self.net(torch.cat([e, self.emb(c)], 1))


class CondD(nn.Module):
    def __init__(self, p, n_cond):
        super().__init__(); self.emb = nn.Embedding(n_cond, 32)
        self.net = nn.Sequential(nn.Linear(p + 32, 256), nn.LeakyReLU(0.2), nn.Linear(256, 1))

    def forward(self, x, c): return self.net(torch.cat([x, self.emb(c)], 1))


class CADE:
    """CADE-style drift detector: contrastive autoencoder; score = MAD-normalised distance of the
    latent to the nearest class centroid (Yang et al., USENIX Security 2021), fitted per task."""
    def __init__(self, p, d=32, epochs=10, seed=0, margin=10.0):
        L.seed_all(seed); self.e = nn.Sequential(nn.Linear(p, 512), nn.ReLU(), nn.Linear(512, d))
        self.dd = nn.Sequential(nn.Linear(d, 512), nn.ReLU(), nn.Linear(512, p)); self.epochs = epochs; self.m = margin

    def fit(self, X, y):
        opt = torch.optim.Adam(list(self.e.parameters()) + list(self.dd.parameters()), 1e-3)
        Xt, yt = torch.as_tensor(X), torch.as_tensor(y)
        for _ in range(self.epochs):
            for b in torch.randperm(len(Xt)).split(256):
                z = self.e(Xt[b]); rec = F.mse_loss(self.dd(z), Xt[b])
                i, j = torch.randint(0, len(b), (2, len(b)))
                same = (yt[b][i] == yt[b][j]).float(); dist = (z[i] - z[j]).norm(dim=1)
                con = (same * dist.pow(2) + (1 - same) * F.relu(self.m - dist).pow(2)).mean()
                loss = rec + 0.1 * con; opt.zero_grad(); loss.backward(); opt.step()
        with torch.no_grad(): Z = self.e(Xt).numpy()
        self.cent = {c: Z[y == c].mean(0) for c in np.unique(y)}
        self.mad = {}
        for c in self.cent:
            dd = np.linalg.norm(Z[y == c] - self.cent[c], axis=1); med = np.median(dd)
            self.mad[c] = (med, 1.4826 * np.median(np.abs(dd - med)) + 1e-6)
        return self

    def score(self, X):
        with torch.no_grad(): Z = self.e(torch.as_tensor(X)).numpy()
        s = [np.abs(np.linalg.norm(Z - self.cent[c], axis=1) - self.mad[c][0]) / self.mad[c][1] for c in self.cent]
        return np.min(np.stack(s, 1), 1)


class GBT:
    """LightGBM or XGBoost retrained per task on all labelled data so far (R0)."""
    def __init__(self, kind="lgbm", seed=0, n_estimators=50, max_rows=int(__import__("os").environ.get("CLIMF_GBT_CAP", "30000"))):
        self.kind, self.seed, self.n, self.max_rows = kind, seed, n_estimators, max_rows; self.X = None; self.C = Classes()

    def fit_task(self, X, fam, *a, **k):
        for f in np.unique(fam): self.C.add(f)
        y = self.C.encode(fam)
        self.X = (X, y) if self.X is None else (np.vstack([self.X[0], X]), np.r_[self.X[1], y])
        Xa, ya = self.X
        if len(ya) > self.max_rows:  # compute cap (S5 deviation): seeded uniform subsample of all data so far
            sel = np.sort(np.random.default_rng(self.seed + len(ya)).choice(len(ya), self.max_rows, replace=False))
            Xa, ya = Xa[sel], ya[sel]
        cls = np.unique(ya); self.cls = cls; ym = np.searchsorted(cls, ya)
        if self.kind == "lgbm":
            import lightgbm as lgb
            self.m = lgb.LGBMClassifier(n_estimators=self.n, num_leaves=31, learning_rate=0.1, random_state=self.seed,
                                        n_jobs=int(__import__("os").environ.get("CLIMF_THREADS", "4")), verbose=-1).fit(Xa, ym)
        else:
            import xgboost as xgb
            self.m = xgb.XGBClassifier(n_estimators=self.n, max_depth=6, learning_rate=0.1, random_state=self.seed,
                                       n_jobs=int(__import__("os").environ.get("CLIMF_THREADS", "4")), tree_method="hist").fit(Xa, ym)

    def predict(self, X):
        Pm = self.m.predict_proba(X); P = np.zeros((len(X), len(self.C.names))); P[:, self.cls] = Pm
        return P, np.log(P + 1e-9), None

    def memory_mb(self): return self.X[0].nbytes / MB if self.X is not None else 0
