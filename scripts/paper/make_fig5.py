# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""S9 page budget: Fig. 5 as one row (accuracy D1/D2, zero-day AUROC, false alarms) and forgetting vs memory as ESM Fig. S4, at final size for a two-column Springer page (double column 174 mm). All plotted values
are measured (means over 5 seeds; error bars = s.d.) unless a panel says simulated. Usage: python make_figs2.py --agg DIR --out DIR
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
from climf.paths import WORK
import argparse, collections, glob, json, os
import numpy as np, pandas as pd
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt, matplotlib.ticker as mt

ap = argparse.ArgumentParser(); ap.add_argument("--agg", required=True); ap.add_argument("--runs", default=f"{WORK}/s5_runs")
ap.add_argument("--side", default=f"{WORK}/s5_out"); ap.add_argument("--sweep", default=f"{WORK}/s5_sweep"); ap.add_argument("--out", required=True)
a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
MM = 1 / 25.4; W = 174 * MM
B1, O2, A3, Y4, GREY, TXT, TXT2 = "#257de0", "#f47230", "#00b894", "#f2a600", "#b4b4b4", "#191919", "#666666"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 6.5, "axes.labelsize": 6.5, "axes.titlesize": 7, "xtick.labelsize": 6,
                     "ytick.labelsize": 6, "legend.fontsize": 6, "axes.edgecolor": TXT2, "axes.labelcolor": TXT, "xtick.color": TXT2,
                     "ytick.color": TXT2, "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.color": "#e6e6e6",
                     "grid.linewidth": 0.5, "axes.axisbelow": True, "lines.linewidth": 1.4, "savefig.dpi": 600, "legend.frameon": False})
R = pd.read_csv(f"{a.agg}/runs_summary.csv")
NM = dict(climf="CLIMF", joint="Joint", finetune="Fine-tune", lgbm="LightGBM", xgb="XGBoost", ewc="EWC", lwf="LwF", er="ER", icarl="iCaRL",
          madar="MADAR-style", gan="GAN replay", vae="VAE replay")


def title(ax, s): ax.set_title(s, loc="left", color=TXT, fontweight="bold")
def save(fig, n): fig.savefig(f"{a.out}/{n}.pdf", bbox_inches="tight"); fig.savefig(f"{a.out}/{n}.png", bbox_inches="tight", dpi=400); plt.close(fig)
def runs(s, m, folder=None): return [json.load(open(f)) for f in sorted(glob.glob(f"{folder or a.runs}/{s}_{m}_seed*.json"))]
def ms(v):
    v = np.asarray(v, float); v = v[~np.isnan(v)]
    return (v.mean() if len(v) else np.nan, v.std(ddof=1) if len(v) > 1 else 0.0)


def acc_curve(s, m):
    c = [[np.nanmean(np.array(d["acc_matrix"], float)[t, : t + 1]) for t in range(len(d["acc_matrix"]))] for d in runs(s, m)]
    return np.array(c) if c else None


# =============================== Fig. 5
fig = plt.figure(figsize=(W, 60 * MM)); gs = fig.add_gridspec(1, 4, wspace=0.42, width_ratios=[1, 1, 1.7, 1.15])
HL = [("climf", B1), ("joint", O2), ("er", A3), ("lgbm", Y4)]
for k, s in enumerate(["D1", "D2"]):
    ax = fig.add_subplot(gs[0, k])
    for m in ["finetune", "ewc", "lwf", "icarl", "madar", "gan", "vae", "xgb"]:
        c = acc_curve(s, m)
        if c is not None: ax.plot(np.arange(1, c.shape[1] + 1), c.mean(0), color=GREY, lw=0.7, zorder=1)
    for m, col in HL:
        c = acc_curve(s, m)
        if c is None: continue
        x = np.arange(1, c.shape[1] + 1); mu = c.mean(0); sd = c.std(0, ddof=1) if len(c) > 1 else 0 * mu
        ax.fill_between(x, mu - sd, mu + sd, color=col, alpha=0.15, lw=0); ax.plot(x, mu, color=col, marker="o", ms=2.5, label=NM[m])
    ax.set_ylim(0, 1.02); ax.xaxis.set_major_locator(mt.MaxNLocator(integer=True)); ax.set_xlabel("Task t")
    ax.set_ylabel("Mean accuracy, tasks 1..t" if k == 0 else ""); title(ax, f"(a{k + 1}) {s}")
    if k == 0: ax.plot([], [], color=GREY, lw=0.7, label="Other R0/R1"); ax.legend(loc="upper center", bbox_to_anchor=(1.12, -0.22), ncol=3, fontsize=5.3)

# (c) zero-day near/far, OSCR, challenge
ax = fig.add_subplot(gs[0, 2])
items = [("D1", "zd_auroc_near_proto", "D1\nnear"), ("D1", "zd_auroc_far_proto", "D1\nfar"), ("D1", "oscr", "D1\nOSCR"), ("D1", "challenge_detect_rate", "D1\nchall."),
         ("D2", "zd_auroc_near_proto", "D2\nnear"), ("D2", "zd_auroc_far_proto", "D2\nfar"), ("D2", "oscr", "D2\nOSCR")]
meths = [("climf", B1), ("joint", O2), ("er", A3)]; x = np.arange(len(items)); w = 0.26
for j, (m, col) in enumerate(meths):
    mu, sd = zip(*[ms(R[R.tag == f"{s}_{m}"][c]) if c in R else (np.nan, 0) for s, c, _ in items])
    ax.bar(x + (j - 1) * (w + 0.02), mu, w, yerr=sd, color=col, label=NM[m], error_kw=dict(lw=0.6, capsize=1.2, ecolor=TXT2))
ax.axhline(0.5, color=TXT2, lw=0.6, ls="--"); ax.set_xticks(x, [l for *_, l in items]); ax.set_ylim(0, 1); ax.grid(axis="x", visible=False)
ax.set_ylim(0, 1.12); ax.set_ylabel("AUROC / OSCR / rate"); title(ax, "(b) Zero-day detection"); ax.legend(loc="upper right", ncol=3, fontsize=5.3); ax.tick_params(axis="x", labelsize=5.2)
# (d) false alarms vs nominal alpha per task, weighted vs ordinary (D1)
ax = fig.add_subplot(gs[0, 3])
for m, col, lab in [("climf", B1, "Drift-aware (weighted)"), ("climf_ordinary", O2, "Ordinary split")]:
    rs = runs("D1", m)
    if not rs: continue
    M_ = np.array([[t.get("far_known_malware", np.nan) for t in d["per_task"]] for d in rs], float)
    xs = np.arange(1, M_.shape[1] + 1); mu = np.nanmean(M_, 0); sd = np.nanstd(M_, 0)
    ax.fill_between(xs, mu - sd, mu + sd, color=col, alpha=0.15, lw=0); ax.plot(xs, mu, color=col, marker="o", ms=2.5, label=lab)
ax.axhline(0.05, color=TXT2, lw=0.7, ls="--", label="Nominal α = 0.05")
ax.set_xlabel("Task t (D1)"); ax.set_ylabel("False rejection, known malware"); ax.xaxis.set_major_locator(mt.MaxNLocator(integer=True))
ax.set_ylim(0, 0.125); title(ax, "(c) False alarms vs α"); ax.legend(loc="upper left", fontsize=5.3)
save(fig, "Fig5_continual_zero_day")

# (b) forgetting vs memory
fig = plt.figure(figsize=(84 * MM, 62 * MM)); ax = fig.add_subplot(111)
for s, mk in [("D1", "o"), ("D2", "s")]:
    for m in NM:
        g = R[R.tag == f"{s}_{m}"]
        if g.empty or g.memory_mb.isna().all(): continue
        x = max(g.memory_mb.mean(), 0.05); y = g.F.mean()
        col = B1 if m == "climf" else GREY
        ax.scatter(x, y, marker=mk, s=14, color=col, edgecolor="white", linewidth=0.6, zorder=3 if m == "climf" else 2)
        if m in ("climf", "joint", "er", "lgbm") : ax.annotate(f"{NM[m]} ({s})", (x, y), xytext=((-4, -7) if (m, s) == ("climf", "D1") else (3, 2)), ha=("right" if (m, s) == ("climf", "D1") else "left"), textcoords="offset points", fontsize=5.3, color=TXT)
ax.set_xscale("log"); ax.set_xlabel("Memory kept for replay or retraining (MB, log)"); ax.set_ylabel("Forgetting F"); title(ax, "Forgetting vs memory")
ax.scatter([], [], marker="o", color=GREY, s=12, label="D1"); ax.scatter([], [], marker="s", color=GREY, s=12, label="D2"); ax.legend(loc="upper right")
ax.text(0.0, -0.38, "Learners with no buffer are plotted at 0.05 MB.", fontsize=5, color=TXT2, transform=ax.transAxes)

save(fig, "ESM_FigS4_forgetting_memory")
