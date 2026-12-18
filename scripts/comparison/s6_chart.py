# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""S6 chart: reproduced published methods vs CLIMF on the same streams and protocol (measured, 5 seeds)."""
from climf.paths import PAPER, WORK
import json, numpy as np, pandas as pd, matplotlib
matplotlib.use("Agg"); import matplotlib.pyplot as plt
R = pd.read_csv(f"{WORK}/s5_final/runs_summary.csv")
B1, O2, A3, Y4, TXT, TXT2 = "#257de0", "#f47230", "#00b894", "#f2a600", "#191919", "#666666"
plt.rcParams.update({"font.size": 7, "axes.titlesize": 7.5, "axes.labelsize": 7, "xtick.labelsize": 6.5, "ytick.labelsize": 6.5,
                     "legend.fontsize": 6.5, "axes.edgecolor": TXT2, "xtick.color": TXT2, "ytick.color": TXT2, "axes.grid": True,
                     "grid.color": "#e6e6e6", "grid.linewidth": 0.5, "axes.axisbelow": True, "legend.frameon": False,
                     "axes.spines.top": False, "axes.spines.right": False, "savefig.dpi": 600})
def cade(s):
    v = []
    for i in range(5):
        d = json.load(open(f"{WORK}/s5_out/cade/{s}_cade_seed{i}.json")); v.append(np.nanmean([t["zd_auroc_cade"] for t in d["per_task"]]))
    return np.array(v)
mets = [("A_T", "A_T"), ("F", "F (lower\nis better)"), ("AUT_F1", "AUT\nmacro-F1"), ("zd_auroc_proto", "Zero-day\nAUROC"), ("oscr", "OSCR")]
meths = [("climf", "CLIMF", B1), ("gan", "MalCL-style GAN replay [11]", O2), ("madar", "MADAR-style replay [12]", A3), ("cade", "CADE-style [13]", Y4)]
MM = 1 / 25.4; fig, axs = plt.subplots(1, 2, figsize=(174 * MM, 62 * MM), sharey=True); w = 0.2
for ax, s in zip(axs, ["D1", "D2"]):
    for j, (m, lab, col) in enumerate(meths):
        for i, (c, _) in enumerate(mets):
            if m == "cade":
                if c != "zd_auroc_proto": continue
                v = cade(s)
            else:
                v = R[R.tag == f"{s}_{m}"][c].values
            ax.bar(i + (j - 1.5) * w, v.mean(), w * 0.92, yerr=v.std(ddof=1), color=col, edgecolor="white", linewidth=0.4,
                   error_kw=dict(lw=0.6, capsize=1.5, ecolor=TXT2), label=lab if i == 3 else None)
    ax.axhline(0.5, color=TXT2, lw=0.6, ls="--", zorder=0)
    ax.set_xticks(range(len(mets)), [n for _, n in mets]); ax.set_ylim(0, 1); ax.grid(axis="x", visible=False)
    ax.set_title(f"({'a' if s == 'D1' else 'b'}) {s} ({'EMBER2024' if s == 'D1' else 'WinMET'}), 5 seeds, measured", loc="left", fontweight="bold")
axs[0].set_ylabel("Score (mean ± s.d.)")
h, l = axs[1].get_legend_handles_labels(); fig.legend(h, l, loc="lower center", ncol=4, bbox_to_anchor=(0.5, -0.02))
fig.text(0.5, -0.08, "Dashed line: chance level for AUROC. CADE-style is a drift detector, so only its zero-day AUROC is shown.", ha="center", fontsize=6, color=TXT2)
fig.tight_layout(rect=(0, 0.08, 1, 1))
for ext in ["pdf", "png"]: fig.savefig(f"{PAPER}/esm/figs/FigS6_reproduced_comparison.{ext}", bbox_inches="tight")
print("ok")
