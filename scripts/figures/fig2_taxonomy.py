# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Fig. 2 Taxonomy of prior work and the research gap.
Works are shown by their reference numbers in order of first citation."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from diagram_style import *

rows = [
    ("Learning\nsetting", [
        ("Closed-set,\ntrained once", "[17, 19, 22, 39]"),
        ("Class-\nincremental", "[11, 12, 26, 27, 28, 30]"),
        ("Open-set,\ntrained once", "[13, 14, 15, 35]"),
        ("Open-world\ncontinual", "[31] images;\n[32] flows"),
        ("Open-world continual\nmalware forensics", "CLIMF"),
    ]),
    ("Replay\nmemory", [
        ("None or\nregularisation", "[26, 27]"),
        ("Exact\nsamples", "[12, 28, 30]"),
        ("GAN or\ndiffusion", "[11, 32]"),
        ("Latent,\nknown only", "[29, 31]"),
        ("Latent, known +\nzero-day clusters", "CLIMF"),
    ]),
    ("Zero-day\nhandling", [
        ("None\n(forced label)", "[11, 12, 30]"),
        ("Post hoc\nOOD score", "[14, 33, 34]"),
        ("Drift\ndetector", "[2, 13, 36, 38]"),
        ("Conformal\n(exchangeable)", "[15, 43]"),
        ("Drift-aware conformal\n+ discovery", "CLIMF\n(theory: [16, 42])"),
    ]),
    ("Behaviour\nprofiling", [
        ("Family\nlabels only", "[1, 23]"),
        ("Static\nembeddings", "[19, 39]"),
        ("Lineage /\nmanual study", "[5, 6]"),
        ("One-off\nclustering", "[37, 38]"),
        ("Continual,\nvariant-invariant", "CLIMF"),
    ]),
    ("Evidence\nanalysis", [
        ("None\n(verdict only)", "most detectors\nabove"),
        ("Technique\nmapping", "[17, 18]"),
        ("Provenance\ngraphs", "[41]"),
        ("Timeline\nreconstruction", "[8, 9, 10]"),
        ("Automated timelines\n+ ledger", "CLIMF"),
    ]),
]

H = 5 * 17 + 10
fig, ax = new_fig(H)
x0, lw_, cw, rh, gap = 1, 19, 29.4, 15.5, 1.5
for i, (dim, cells) in enumerate(rows):
    y = H - 2 - (i + 1) * (rh + gap)
    box(ax, x0, y, lw_, rh, dim, "plain", fs=6.5, bold=True)
    for j, (lvl, works) in enumerate(cells):
        x = x0 + lw_ + 1 + j * (cw + 0.8)
        st = "highlight" if j == 4 else "process"
        box(ax, x, y, cw, rh, "", st, r=0.8)
        ax.text(x + cw / 2, y + rh - 1.2, lvl, fontsize=6, fontweight="bold",
                ha="center", va="top", linespacing=1.05)
        ax.text(x + cw / 2, y + 1.3, works, fontsize=5.6, ha="center", va="bottom",
                linespacing=1.1, fontweight="bold" if works.startswith("CLIMF") else "normal")
# gap annotation
yb = 2.2
ax.text(x0 + lw_ + 1, yb + 1.5, "increasing capability  →", fontsize=5.8, color=OI["grey"], va="center")
box(ax, 96, yb, 7, 3.2, "", "highlight", r=0.6)
ax.text(104.5, yb + 1.6, "CLIMF (this work); no prior work occupies these cells (research gap)", fontsize=5.8, va="center")
save(fig, sys.argv[1])
