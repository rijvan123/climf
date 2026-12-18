# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""S9 page budget: Fig. 7 as one row (timeline accuracy, stress masks, ledger) and the example incident timeline as ESM Fig. S3, at final size for a two-column Springer page (double column 174 mm). All plotted values
are measured (means over 5 seeds; error bars = s.d.) unless a panel says simulated. Usage: python make_figs2.py --agg DIR --out DIR
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
from climf.paths import SCHEMAS, WORK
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


fig = plt.figure(figsize=(W, 58 * MM)); gs = fig.add_gridspec(1, 3, wspace=0.32, width_ratios=[1.05, 1, 1.15])
TL = pd.concat([pd.read_csv(f).assign(seed=f) for f in glob.glob(f"{a.side}/timeline/D3_timeline_summary_seed*.csv")])
mlist = [("climf", "CLIMF assembler", B1), ("sigma_rules", "Sigma-style rules", O2), ("detector_only", "Detector only", A3)]
ax = fig.add_subplot(gs[0, 0]); mets = [("f1", "Tech.\nF1"), ("precision", "Preci-\nsion"), ("recall", "Recall"), ("gap_recall", "Gap-flag\nrecall")]
x = np.arange(len(mets)); w = 0.26
for j, (m, lab, col) in enumerate(mlist):
    g = TL[(TL.method == m) & (TL["mask"] == "none")]; mu, sd = zip(*[ms(g[c]) for c, _ in mets])
    ax.bar(x + (j - 1) * (w + 0.02), mu, w, yerr=sd, color=col, label=lab, error_kw=dict(lw=0.6, capsize=1.2, ecolor=TXT2))
ax.set_xticks(x, [n for _, n in mets]); ax.set_ylim(0, 1); ax.grid(axis="x", visible=False); ax.legend(loc="upper left", fontsize=5.5)
ax.tick_params(axis="x", labelsize=5.5)
title(ax, "(a) No mask (667 episodes)")

# (c) degradation under masks and incidents
ax = fig.add_subplot(gs[0, 1]); masks = ["none", "log_cleared", "logging_disabled", "file_deleted", "timestomp", "incident_replay"]
ml = ["None", "Log\ncleared", "Log.\noff", "File\nlost", "Time-\nstomp", "Real\n(29)"]
for m, lab, col in mlist:
    g = TL[TL.method == m].groupby("mask").recall; mu = [g.mean().get(k, np.nan) for k in masks]; sd = [g.std().get(k, 0) for k in masks]
    ax.errorbar(range(len(masks)), mu, yerr=sd, color=col, marker="o", ms=3, capsize=1.5, label=lab)
ax.set_xticks(range(len(masks)), ml); ax.set_ylim(0, 1); ax.set_ylabel("Technique recall"); ax.legend(loc="upper left")
title(ax, "(b) Masks (simulated), incidents")
# (d) ledger tamper detection and overhead
ax = fig.add_subplot(gs[0, 2]); LG = pd.read_csv(f"{a.agg}/ledger_tamper.csv")
att = ["field_edit", "payload_substitution", "delete", "insert_forged", "swap", "truncate_tail"]
al = ["Field\nedit", "Pay-\nload", "De-\nlete", "Forged\ninsert", "Entry\nswap", "Tail\ncut"]
LG = LG.set_index("attack").loc[att]; x = np.arange(len(att))
ax.bar(x - 0.15, LG.detected, 0.28, color=B1, label="Chain check only"); ax.bar(x + 0.15, LG.detected_with_anchor, 0.28, color=O2, label="With external head hash")
ax.set_xticks(x, al); ax.tick_params(axis="x", labelsize=5.3); ax.set_ylim(0, 1.35); ax.set_yticks([0,0.2,0.4,0.6,0.8,1.0]); ax.set_ylabel("Detection rate (5,000 trials)"); ax.grid(axis="x", visible=False); ax.legend(loc="upper left", ncol=1, fontsize=5.5)
lt = [json.load(open(f)) for f in glob.glob(f"{a.side}/ledger/ledger_tests_seed*.json")]
rp = json.load(open(f"{a.side}/ledger/replay.json")) if os.path.exists(f"{a.side}/ledger/replay.json") else None
txt = f"Verify {np.mean([d['verify_ms_per_1000_entries'] for d in lt]):.1f} ms per 1,000 entries"
if rp: txt += f";\nreplay: {rp['match']}/{rp['found']} result files match"
ax.text(0.0, -0.30, txt, transform=ax.transAxes, fontsize=5.3, color=TXT2)
title(ax, "(c) Ledger tamper detection")

# (b) example incident timeline
save(fig, "Fig7_timelines_ledger")
fig = plt.figure(figsize=(120 * MM, 62 * MM)); ax = fig.add_subplot(111)
EX = json.load(open(f"{a.side}/timeline_ex/D3_incident_timelines_seed0.json")); EX = sorted(EX, key=lambda e: (-e["f1"], -e["recall"], -len(e["entries"])))[0]
order = json.load(open(f"{SCHEMAS}/attack_v20.1_tactic_order.json")); tn = {t[0]: t[1] for t in order}; rk = {t[0]: i for i, t in enumerate(order)}
ents = EX["entries"]
for e in ents:
    TN = {v.lower().replace(" ", "-"): k for k, v in tn.items()}
    tac = e["tactic_id"] if e["tactic_id"] in rk else min([TN.get(x.strip(), "TA0002") for x in e["tactic_id"].split(";")], key=lambda z: rk.get(z, 99))
    e["tactic_id"] = tac
    y = rk.get(tac, 0); src = "+".join(s["source"].replace("event_log", "log").replace("detector", "det") for s in e["evidence"])
    good = e["technique_id"] in EX["ground_truth"]
    ax.scatter(e["order"], y, s=26 if good else 14, color=B1 if good else GREY, edgecolor=TXT if good else "white", linewidth=0.6, zorder=3)
    ax.annotate(f"{e['technique_id']} ({src})", (e["order"], y), xytext=(1, 4), textcoords="offset points", fontsize=4.8, color=TXT, rotation=35)
ys = sorted({rk.get(e["tactic_id"], rk["TA0002"]) for e in ents}); ax.set_yticks(ys, [tn[order[i][0]] for i in ys]); ax.set_ylim(max(ys) + 0.8, min(ys) - 3.6)
ax.set_xlabel("Timeline order (time → tactic order → technique)"); ax.set_xlim(0.5, len(ents) + 2.5)
ax.text(0.01, -0.40, f"Gap flags raised: {', '.join(EX['gap_flags']) or 'none'} (true: {', '.join(EX['true_gaps']) or 'none'}); "
        "\n"
        f"{EX['events']} events, ground truth {', '.join(EX['ground_truth'])} (filled marker)", transform=ax.transAxes, fontsize=5, color=TXT2)
title(ax, "Real evidence-destroying incident (observed)")
save(fig, "ESM_FigS3_example_timeline")
