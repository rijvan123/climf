# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""CLIMF core: encoder, prototype classifier, latent CVAE replay, drift-aware weighted
conformal rejection, HDBSCAN discovery with a simulated analyst, behaviour profiles,
metrics. Equation numbers refer to the S3 model.
Author: Rijvan Beg, Dept. of CSE, SRM University-AP, Amaravati, India."""
import hashlib, json, math
import numpy as np
import torch, torch.nn as nn, torch.nn.functional as F
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, f1_score, adjusted_rand_score, normalized_mutual_info_score

import os
torch.set_num_threads(int(os.environ.get("CLIMF_THREADS", "4")))
DEV = "cpu"


def seed_all(s):
    np.random.seed(s); torch.manual_seed(s)


def slog(X):
    """Signed log transform used before standardisation (fitted per stream on task 1)."""
    return np.sign(X) * np.log1p(np.abs(X))


class Scaler:
    def fit(self, X):
        Z = slog(X); self.m = Z.mean(0); s = Z.std(0); self.s = np.where(s < 1e-3, 1.0, s); return self

    def __call__(self, X):
        return np.clip((slog(X) - self.m) / self.s, -10, 10).astype(np.float32)


# ---------------------------------------------------------------- encoder (Eq. 3)
class Encoder(nn.Module):
    def __init__(self, p, d=64):
        super().__init__()
        self.net = nn.Sequential(nn.Linear(p, 512), nn.ReLU(), nn.Dropout(0.1),
                                 nn.Linear(512, 256), nn.ReLU(), nn.Linear(256, d))

    def forward(self, x):
        return self.net(x)


def n_params(m):
    return sum(p.numel() for p in m.parameters())


def proto_logits(z, mu, Ts=1.0):
    """p_theta(c|x) = softmax(-||z - mu_c||^2 / T_s)  (Eq. 6)."""
    return -torch.cdist(z, mu).pow(2) / Ts


def supcon_variant(z, y, v, tau=0.1):
    """Variant-invariant supervised contrastive loss (Eq. 4): positives share the family
    but come from a different variant cluster."""
    zn = F.normalize(z, dim=1)
    sim = zn @ zn.T / tau
    n = len(y)
    eye = torch.eye(n, dtype=torch.bool)
    pos = (y[:, None] == y[None, :]) & (v[:, None] != v[None, :]) & ~eye
    if pos.sum() == 0:
        return z.sum() * 0
    sim = sim.masked_fill(eye, -1e9)
    logp = sim - torch.logsumexp(sim, dim=1, keepdim=True)
    has = pos.any(1)
    return -((logp * pos).sum(1)[has] / pos.sum(1)[has]).mean()


# ---------------------------------------------------------------- latent CVAE (Eq. 5)
class LatentCVAE(nn.Module):
    def __init__(self, d=64, n_cond=1024, e=16, h=256, emb=32):
        super().__init__()
        self.emb = nn.Embedding(n_cond, emb)
        self.enc = nn.Sequential(nn.Linear(d + emb, h), nn.ReLU(), nn.Linear(h, 2 * e))
        self.dec = nn.Sequential(nn.Linear(e + emb, h), nn.ReLU(), nn.Linear(h, h), nn.ReLU(), nn.Linear(h, d))
        self.e = e

    def forward(self, z, c):
        ce = self.emb(c)
        mu, lv = self.enc(torch.cat([z, ce], 1)).chunk(2, 1)
        eps = mu + torch.randn_like(mu) * (0.5 * lv).exp()
        rec = self.dec(torch.cat([eps, ce], 1))
        kl = 0.5 * (mu.pow(2) + lv.exp() - 1 - lv).sum(1).mean()  # closed-form Gaussian KL
        return F.mse_loss(rec, z, reduction="none").sum(1).mean() + kl

    @torch.no_grad()
    def sample(self, c):
        e = torch.randn(len(c), self.e)
        return self.dec(torch.cat([e, self.emb(c)], 1))


def size_mb(*mods, extra_floats=0):
    n = sum(n_params(m) for m in mods) + extra_floats
    return n * 4 / 2 ** 20


# ---------------------------------------------------------------- conformal (Eqs. 7-9)
def zd_score(z, mu):
    """Eq. (7): distance to nearest known prototype."""
    return torch.cdist(torch.as_tensor(z), torch.as_tensor(mu)).min(1).values.numpy()


def density_ratio(z_cal, z_test, seed=0):
    """w(z) = (n_cal/n_test) * pi/(1-pi), pi from a logistic domain classifier (Eq. 8)."""
    Xd = np.vstack([z_cal, z_test]); yd = np.r_[np.zeros(len(z_cal)), np.ones(len(z_test))]
    clf = LogisticRegression(max_iter=500, random_state=seed).fit(Xd, yd)
    def w(z):
        p = np.clip(clf.predict_proba(z)[:, 1], 1e-4, 1 - 1e-4)
        return (len(z_cal) / len(z_test)) * p / (1 - p)
    return w


def weighted_threshold(s_cal, w_cal, w_test, alpha):
    """q_hat(z) for each test point: (1-alpha) quantile of sum_i p_i^w delta_{s_i} + p_{n+1}^w delta_inf."""
    o = np.argsort(s_cal); s = s_cal[o]; wc = w_cal[o]; cw = np.cumsum(wc)
    q = np.empty(len(w_test))
    for j, wt in enumerate(w_test):
        tot = cw[-1] + wt
        k = np.searchsorted(cw / tot, 1 - alpha, side="left")
        q[j] = s[k] if k < len(s) else np.inf
    return q


def split_threshold(s_cal, alpha):
    """Ordinary split-conformal threshold (R2 comparator)."""
    n = len(s_cal); k = int(math.ceil((n + 1) * (1 - alpha)))
    return np.inf if k > n else np.sort(s_cal)[k - 1]


# ---------------------------------------------------------------- discovery (Eq. 10)
def discover(z_rej, y_true_rej, mu, known, budget, m=10, seed=0):
    """HDBSCAN candidates on rejected latents; simulated analyst queries medoid first, then
    nearest members, within budget B. Returns candidate labels, confirmed {cluster: family},
    queries used and purity/ARI/NMI (clusters with >= m members)."""
    from sklearn.cluster import HDBSCAN
    out = dict(n_rejected=len(z_rej), clusters=0, confirmed={}, queries=0, purity=np.nan, ari=np.nan, nmi=np.nan)
    if len(z_rej) < m:
        return np.full(len(z_rej), -1), out
    lab = HDBSCAN(min_cluster_size=m).fit_predict(z_rej)
    ks = [k for k in np.unique(lab) if k >= 0]
    out["clusters"] = len(ks)
    rng = np.random.default_rng(seed)
    nov = {k: float(zd_score(z_rej[lab == k], mu).mean()) for k in ks}
    left = budget
    for k in sorted(ks, key=lambda k: -nov[k]):  # most novel first
        if left <= 0:
            break
        idx = np.where(lab == k)[0]
        cen = z_rej[idx].mean(0)
        order = idx[np.argsort(((z_rej[idx] - cen) ** 2).sum(1))]  # medoid first
        q = order[: min(3, left, len(order))]
        left -= len(q); out["queries"] += len(q)
        vals, cnt = np.unique(np.asarray(y_true_rej)[q], return_counts=True)
        maj = vals[cnt.argmax()]
        if cnt.max() * 2 > len(q) and maj not in known and maj != "__benign__":
            out["confirmed"][int(k)] = str(maj)
    m_ok = lab >= 0
    if m_ok.sum():
        yt = np.asarray(y_true_rej)[m_ok]; yl = lab[m_ok]
        pur = sum(np.unique(yt[yl == k], return_counts=True)[1].max() for k in ks) / m_ok.sum()
        out.update(purity=float(pur), ari=float(adjusted_rand_score(yt, yl)), nmi=float(normalized_mutual_info_score(yt, yl)))
    return lab, out


# ---------------------------------------------------------------- profiles (Eqs. 11-12)
class ProfileDecoder(nn.Module):
    def __init__(self, d, V):
        super().__init__(); self.lin = nn.Sequential(nn.Linear(d, 256), nn.ReLU(), nn.Linear(256, V))

    def forward(self, z):
        return self.lin(z)

    def grow(self, V_new):
        old = self.lin[2]
        if V_new <= old.out_features:
            return
        new = nn.Linear(old.in_features, V_new)
        with torch.no_grad():
            new.weight[: old.out_features] = old.weight; new.bias[: old.out_features] = old.bias
        self.lin[2] = new


def js(p, q):
    p = np.asarray(p, float) + 1e-12; q = np.asarray(q, float) + 1e-12
    p /= p.sum(); q /= q.sum(); m = 0.5 * (p + q)
    return float(0.5 * (p * np.log2(p / m)).sum() + 0.5 * (q * np.log2(q / m)).sum())


def profile(probs):
    s = probs.sum(0); return s / max(s.sum(), 1e-12)


def drift_perm_test(A, B, n_perm=1000, seed=0, h=None):
    """Permutation p-value for JS(profile(A) || profile(B)) (Eq. 12)."""
    rng = np.random.default_rng(seed); obs = js(profile(A), profile(B))
    X = np.vstack([A, B]); na = len(A); c = 0
    for k in range(n_perm):
        o = rng.permutation(len(X)); c += js(profile(X[o[:na]]), profile(X[o[na:]])) >= obs
        if h and c >= h:  # Besag-Clifford sequential stop: p = h / permutations drawn
            return obs, h / (k + 1)
    return obs, (c + 1) / (n_perm + 1)


def holm(p):
    p = np.asarray(p); o = np.argsort(p); m = len(p); adj = np.empty(m); run = 0
    for r, i in enumerate(o):
        run = max(run, (m - r) * p[i]); adj[i] = min(run, 1)
    return adj


# ---------------------------------------------------------------- metrics (Eqs. 16-20)
def forgetting_stats(a):
    """a[l, k] = accuracy on task k after task l (NaN where k > l). Eq. (16)."""
    T = a.shape[0]
    A = np.nanmean(a[T - 1, :T])
    Fk = [np.nanmax(a[:T - 1, k]) - a[T - 1, k] for k in range(T - 1) if not np.all(np.isnan(a[:T - 1, k]))]
    bwt = np.nanmean([a[T - 1, k] - a[k, k] for k in range(T - 1)]) if T > 1 else np.nan
    return dict(A_T=float(A), F=float(np.nanmean(Fk)) if Fk else np.nan, BWT=float(bwt))


def aut(g):
    """Eq. (17)."""
    g = [x for x in g if not np.isnan(x)]
    return float(np.mean([(g[k] + g[k + 1]) / 2 for k in range(len(g) - 1)])) if len(g) > 1 else np.nan


def oscr(correct_known, score_known, score_zd):
    """Eq. (18): area under CCR vs FPR as the rejection threshold varies (higher score = more novel)."""
    th = np.unique(np.r_[score_known, score_zd, np.inf])
    ccr = [(correct_known & (score_known < t)).mean() for t in th]
    fpr = [(score_zd < t).mean() for t in th]
    o = np.argsort(fpr)
    return float(np.trapezoid(np.array(ccr)[o], np.array(fpr)[o]))


def prec_at_base_rate(tpr, fpr, pi):
    """Eq. (20)."""
    d = tpr * pi + fpr * (1 - pi)
    return tpr * pi / d if d > 0 else np.nan


def safe_auc(y, s):
    y = np.asarray(y)
    return float(roc_auc_score(y, s)) if 0 < y.sum() < len(y) else np.nan


def sha256_json(o):
    return hashlib.sha256(json.dumps(o, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()
