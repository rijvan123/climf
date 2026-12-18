# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Figs. 5-8 (and ESM figures) at final size for a two-column Springer layout (single column 84 mm, double 174 mm).
All plotted values are measured (mean over seeds, error bars = s.d.). Usage: python make_figs.py --agg DIR --out DIR
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
from climf.paths import WORK
import argparse, glob, json, os
import numpy as np, pandas as pd
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt, matplotlib.ticker

ap = argparse.ArgumentParser(); ap.add_argument("--agg", required=True); ap.add_argument("--runs", default=f"{WORK}/s5_runs")
ap.add_argument("--side", default=f"{WORK}/s5_out"); ap.add_argument("--out", required=True); a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
MM = 1 / 25.4; W1, W2 = 84 * MM, 174 * MM
S1, S2, S3, GREY, TXT, TXT2 = "#257de0", "#f47230", "#00b894", "#b4b4b4", "#191919", "#666666"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 7, "axes.labelsize": 7, "axes.titlesize": 7.5, "xtick.labelsize": 6.5,
                     "ytick.labelsize": 6.5, "legend.fontsize": 6.5, "axes.edgecolor": TXT2, "axes.labelcolor": TXT, "xtick.color": TXT2,
                     "ytick.color": TXT2, "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.color": "#e6e6e6",
                     "grid.linewidth": 0.5, "axes.axisbelow": True, "lines.linewidth": 1.5, "savefig.dpi": 600})
R = pd.read_csv(f"{a.agg}/runs_summary.csv")


def save(fig, name):
    fig.savefig(f"{a.out}/{name}.pdf", bbox_inches="tight"); fig.savefig(f"{a.out}/{name}.png", bbox_inches="tight", dpi=600); plt.close(fig)


# ---------------- Fig. 5: average accuracy on all tasks seen so far, after each task (D1, D2)
HL = {"climf": ("CLIMF", S1), "joint": ("Joint retraining", S2), "er": ("ER", S3)}
OTH = ["finetune", "ewc", "lwf", "icarl", "madar", "gan", "vae"]
fig, axs = plt.subplots(1, 2, figsize=(W2, 55 * MM))
for ax, s in zip(axs, ["D1", "D2"]):
    def curve(m):
        cs = []
        for f in glob.glob(f"{a.runs}/{s}_{m}_seed*.json"):
            A = np.array(json.load(open(f))["acc_matrix"], float); cs.append([np.nanmean(A[t, : t + 1]) for t in range(len(A))])
        return np.array(cs) if cs else None
    for m in OTH:
        c = curve(m)
        if c is not None: ax.plot(np.arange(1, c.shape[1] + 1), c.mean(0), color=GREY, lw=0.8, zorder=1)
    for m, (lab, col) in HL.items():
        c = curve(m)
        if c is None: continue
        x = np.arange(1, c.shape[1] + 1); mu, sd = c.mean(0), c.std(0, ddof=1) if len(c) > 1 else 0 * c.mean(0)
        ax.fill_between(x, mu - sd, mu + sd, color=col, alpha=0.15, lw=0, zorder=2); ax.plot(x, mu, color=col, marker="o", ms=3, zorder=3, label=lab)
    ax.set_title(f"{s} ({'EMBER2024, 15 monthly tasks' if s == 'D1' else 'WinMET, 4 tasks'})", color=TXT, loc="left")
    ax.set_xlabel("Task t"); ax.set_ylim(0, 1.02); ax.xaxis.set_major_locator(matplotlib.ticker.MaxNLocator(integer=True))
axs[0].set_ylabel("Mean accuracy on tasks 1..t")
axs[0].plot([], [], color=GREY, lw=0.8, label="Other learners (R0/R1)"); axs[0].legend(frameon=False, loc="lower left")
save(fig, "Fig5_accuracy_over_tasks")

# ---------------- Fig. 6: zero-day AUROC by novelty score (CLIMF encoder) + CADE-style, D1 and D2
SC = [("zd_auroc_proto", "Eq. 7 prototype"), ("zd_auroc_msp", "MSP"), ("zd_auroc_energy", "Energy"), ("zd_auroc_mahalanobis", "Mahalanobis"),
      ("zd_auroc_openmax", "OpenMax-style"), ("cade", "CADE-style")]
fig, axs = plt.subplots(1, 2, figsize=(W2, 50 * MM), sharey=True)
for ax, s in zip(axs, ["D1", "D2"]):
    g = R[R.tag == f"{s}_climf"]; mu, sd = [], []
    for c, _ in SC:
        if c == "cade":
            v = [np.nanmean([t.get("zd_auroc_cade", np.nan) for t in json.load(open(f))["per_task"]]) for f in glob.glob(f"{a.side}/cade/{s}_cade_seed*.json")]
        else: v = g[c].values if c in g else []
        v = np.asarray(v, float); mu.append(np.nanmean(v) if len(v) else np.nan); sd.append(np.nanstd(v, ddof=1) if len(v) > 1 else 0)
    y = np.arange(len(SC))[::-1]
    ax.barh(y, mu, xerr=sd, color=[S1] + [GREY] * (len(SC) - 1), height=0.6, error_kw=dict(lw=0.7, capsize=1.5, ecolor=TXT2))
    for yi, m_ in zip(y, mu):
        if not np.isnan(m_): ax.text(m_ + 0.02, yi, f"{m_:.2f}", va="center", fontsize=6, color=TXT)
    ax.axvline(0.5, color=TXT2, lw=0.6, ls="--"); ax.set_xlim(0, 1); ax.set_xlabel("Zero-day AUROC (known vs unseen malware families)")
    ax.set_title(s, loc="left", color=TXT); ax.set_yticks(y, [n for _, n in SC]); ax.grid(axis="y", visible=False)
save(fig, "Fig6_zero_day_scores")

# ---------------- Fig. 7: behaviour profiles on unseen variant clusters (decoder vs frequency profiles)
P = pd.read_csv(f"{a.agg}/profiles_runs.csv") if os.path.exists(f"{a.agg}/profiles_runs.csv") else pd.DataFrame()
if len(P):
    met = [("token_f1_decoder", "token_f1_freq_family_oracle", "Token micro-F1"), ("attribution_acc_decoder", "attribution_acc_frequency", "Attribution accuracy"),
           ("stability_decoder", "stability_frequency", "Stability (1 - JS)")]
    fig, axs = plt.subplots(1, 3, figsize=(W2, 48 * MM), sharey=True)
    for ax, (c1, c2, t) in zip(axs, met):
        x = np.arange(2); w = 0.36
        for k, (c, lab, col) in enumerate([(c1, "CLIMF decoder", S1), (c2, "Frequency profile", S2)]):
            mu = [P[P.stream == s][c].mean() for s in ["D1", "D2"]]; sd = [P[P.stream == s][c].std(ddof=1) for s in ["D1", "D2"]]
            ax.bar(x + (k - 0.5) * w - (0.01 if k == 0 else -0.01), mu, w, yerr=sd, color=col, label=lab, error_kw=dict(lw=0.7, capsize=1.5, ecolor=TXT2))
        ax.set_xticks(x, ["D1", "D2"]); ax.set_title(t, loc="left", color=TXT); ax.set_ylim(0, 1.05); ax.grid(axis="x", visible=False)
    axs[0].legend(frameon=False, loc="upper left", bbox_to_anchor=(0, -0.12), ncol=2)
    save(fig, "Fig7_profiles")

# ---------------- Fig. 8: timelines under masks (D3)
T = pd.read_csv(f"{a.agg}/timeline_runs.csv") if os.path.exists(f"{a.agg}/timeline_runs.csv") else pd.DataFrame()
if len(T):
    masks = ["none", "log_cleared", "logging_disabled", "file_deleted", "timestomp", "incident_replay"]
    mlab = ["No mask", "Log cleared", "Logging disabled", "File telemetry lost", "Timestomp", "Real incidents (29)"]
    meths = [("climf", "CLIMF assembler", S1), ("sigma_rules", "Sigma-style rules", S2), ("detector_only", "Detector only", S3)]
    fig, axs = plt.subplots(1, 2, figsize=(W2, 55 * MM))
    for ax, (c, t) in zip(axs, [("recall", "Technique recall"), ("gap_recall", "Evidence-gap recall")]):
        x = np.arange(len(masks)); w = 0.26
        for k, (m, lab, col) in enumerate(meths):
            g = T[T.method == m].groupby("mask")[c]; mu = [g.mean().get(mk, np.nan) for mk in masks]; sd = [g.std(ddof=1).get(mk, 0) for mk in masks]
            ax.bar(x + (k - 1) * (w + 0.02), mu, w, yerr=sd, color=col, label=lab, error_kw=dict(lw=0.6, capsize=1.2, ecolor=TXT2))
        ax.set_xticks(x, mlab, rotation=30, ha="right"); ax.set_title(t, loc="left", color=TXT); ax.set_ylim(0, 1); ax.grid(axis="x", visible=False)
    axs[0].legend(frameon=False, loc="upper right")
    save(fig, "Fig8_timelines")

# ---------------- ESM: sweeps (A_T and zero-day AUROC vs setting, D2)
SW = pd.read_csv(f"{a.agg}/sweeps_runs.csv") if os.path.exists(f"{a.agg}/sweeps_runs.csv") else pd.DataFrame()
if len(SW):
    groups = [("Replay memory (MB)", "mem", [5, 10, 20, 40]), ("Latent size d", "d", [32, 64, 128]), ("Analyst budget B", "B", [10, 25, 50, 100]),
              ("alpha", "a", [0.01, 0.05, 0.10]), ("lambda_r", "lr", [0, 0.5, 1, 2]), ("lambda_z", "lz", [0, 0.5, 1]), ("lambda_d", "ld", [0, 1, 2])]
    default = dict(mem=20, d=64, B=50, a=0.05, lr=1, lz=0.5, ld=1)
    fig, axs = plt.subplots(2, 4, figsize=(W2, 90 * MM)); axs = axs.ravel()
    for ax, (t, key, vals) in zip(axs, groups):
        for c, col, lab in [("A_T", S1, "A_T"), ("zd_auroc_proto", S2, "Zero-day AUROC")]:
            mu, sd = [], []
            for v in vals:
                g = SW[SW.setting == key + "=" + str(v)] if v != default[key] else SW[SW.setting == "default"]
                mu.append(g[c].mean() if len(g) else np.nan); sd.append(g[c].std(ddof=1) if len(g) > 1 else 0)
            ax.errorbar(range(len(vals)), mu, yerr=sd, color=col, marker="o", ms=3, capsize=1.5, lw=1.2, label=lab)
        ax.set_xticks(range(len(vals)), [str(v) for v in vals]); ax.set_title(t, loc="left", color=TXT); ax.set_ylim(0, 1)
    axs[-1].axis("off"); axs[0].legend(frameon=False, loc="lower left")
    save(fig, "FigS1_sensitivity")
print(sorted(os.listdir(a.out)))
