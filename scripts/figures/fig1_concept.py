# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Fig. 1 Closed-world, manual forensics versus the CLIMF continual loop."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from diagram_style import *

fig, ax = new_fig(98)
# ---------- panel a ----------
panel(ax, 1, 97, "a")
ax.plot([0.5, 173.5], [64, 64], color=OI["grey"], lw=0.5, ls=(0, (2, 2)))
s1 = box(ax, 6, 76, 30, 14, "Stream of samples\nweek 1 … week T\n(new families, variants)", "observed")
d1 = box(ax, 46, 76, 30, 14, "Closed-set detector\ntrained once", "process")
k1 = box(ax, 88, 82, 32, 8, "Known family A / B / C", "known")
z1 = box(ax, 88, 70.5, 32, 8, "Zero-day family\nforced into family B", "zeroday")
arrow(ax, anchor(s1, "r"), anchor(d1, "l"))
arrow(ax, anchor(d1, "r"), anchor(k1, "l"))
arrow(ax, anchor(d1, "r"), anchor(z1, "l"), label="H1", lpos=0.55, loff=(0, -2.2))
ax.text(104, 67.2, "polymorphic variants: no behaviour profile", fontsize=5.8,
        ha="center", style="italic", color=OI["grey"])
an1 = box(ax, 130, 76, 38, 14, "Analyst assembles\nevidence by hand\n(logs, reports, ATT&CK)", "analyst")
arrow(ax, anchor(k1, "r"), (130, 85))
arrow(ax, anchor(z1, "r"), (130, 79))
ax.text(149, 71.5, "slow, not reproducible\nafter model updates", fontsize=5.8, ha="center",
        style="italic", color=OI["grey"])

# ---------- panel b ----------
panel(ax, 1, 62, "b")
ev = box(ax, 3, 40, 27, 16, "Evidence stream\nfiles · sandbox traces\n· host telemetry", "observed")
tk = box(ax, 35, 43, 17, 10, "Task t\n(hashed)", "observed")
dm = box(ax, 57, 43, 18, 10, "Drift\nmonitor", "process")
en = box(ax, 80, 38, 30, 20, "", "process")
ax.text(95, 55, "Encoder  f$_\\theta$", fontsize=6.5, ha="center", va="center")
gm = box(ax, 83, 40, 24, 10, "Latent generative\nmemory g(z|c)", "synthetic", fs=6)
kv = box(ax, 118, 49, 26, 9, "Known verdict", "known")
zr = box(ax, 118, 36, 26, 10, "Zero-day rejection\n(conformal, rate α)", "zeroday", fs=6)
cf = box(ax, 149, 36, 22, 10, "Candidate\nfamilies", "zeroday", fs=6)
ac = box(ax, 149, 20, 22, 10, "Analyst\nconfirmation (B)", "analyst", fs=6)
arrow(ax, anchor(ev, "r"), anchor(tk, "l"))
arrow(ax, anchor(tk, "r"), anchor(dm, "l"))
arrow(ax, anchor(dm, "r"), (80, 48))
arrow(ax, (110, 52), anchor(kv, "l"))
arrow(ax, (110, 44), anchor(zr, "l"))
arrow(ax, anchor(zr, "r"), anchor(cf, "l"))
arrow(ax, anchor(cf, "b"), anchor(ac, "t"))
poly(ax, [anchor(ac, "l"), (95, 25), (95, 38)], label="new classes", lidx=0, loff=(0, 1.6))
ax.text(64, 31.5, "replay of known families and\npast zero-day clusters", fontsize=5.6,
        ha="center", color=OI["orange"])
# bottom row
pf = box(ax, 35, 6, 34, 11, "Behaviour profiles of\nfamilies updated", "process")
tl = box(ax, 76, 6, 40, 11, "ATT&CK v20.1 evidence\ntimeline (ordered, gap flags)", "process")
lg = box(ax, 123, 6, 48, 11, "Ledger (hash chain) and\nforensic report", "ledger")
poly(ax, [(86, 38), (86, 21), (52, 21), (52, 17)], label="verdicts, latents", lidx=1, loff=(0, 1.5))
arrow(ax, anchor(pf, "r"), anchor(tl, "l"))
arrow(ax, anchor(tl, "r"), anchor(lg, "l"))
legend_styles(ax, 4, 0.6, keys=("observed", "synthetic", "known", "zeroday", "analyst"), gap=33)
save(fig, sys.argv[1])
