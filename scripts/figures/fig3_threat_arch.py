# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Fig. 3 Threat model (a) and layered architecture (b) of CLIMF."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from diagram_style import *

fig, ax = new_fig(108)
panel(ax, 1, 107, "a")
# adversaries
a1 = box(ax, 4, 86, 40, 16, "A1 zero-day / polymorphic author\nT1027 Obfuscated Files or Inf.\nT1027.002 Software Packing\nT1027.014 Polymorphic Code", "threat", fs=5.6)
a2 = box(ax, 48, 86, 50, 16, "A2 anti-forensic attacker\nTA0112: T1685.005, T1685.001,\nT1685, T1690\nTA0005: T1070.004, T1070.006", "threat", fs=5.6)
a3 = box(ax, 102, 86, 32, 16, "A3 poisoner of the\nupdate stream\n(mislabelled / crafted\nsamples)", "threat", fs=5.6)
a4 = box(ax, 138, 86, 34, 16, "A4 curious analyst or\nthird party\n(re-identification,\nmembership inference)", "threat", fs=5.6)
# trust chain
y = 60; h = 13
c1 = box(ax, 4, y, 26, h, "Endpoint /\nsandbox", "observed")
c2 = box(ax, 40, y, 26, h, "Collector\n(SHA-256 on entry)", "observed", fs=6)
c3 = box(ax, 76, y, 28, h, "Evidence store\n(read-only)", "observed")
c4 = box(ax, 114, y, 24, h, "Learner\n(CLIMF)", "process")
c5 = box(ax, 147, y, 25, h, "Report +\nledger", "ledger")
for p, q in [(c1, c2), (c2, c3), (c3, c4), (c4, c5)]:
    arrow(ax, anchor(p, "r"), anchor(q, "l"))
for xb in (35, 71, 109, 142.5):
    ax.plot([xb, xb], [55, 80], color=OI["black"], lw=0.6, ls=(0, (3, 2)))
ax.text(35, 53.3, "trust boundaries", fontsize=5.6, ha="center", color=OI["grey"])
TC = dict(color=OI["black"], ls=(0, (3, 1.5)))
arrow(ax, (14, 86), (12, 73), **TC)
arrow(ax, (52, 86), (25, 73), **TC)
arrow(ax, (66, 86), (55, 73), **TC)
arrow(ax, anchor(a3, "b"), (123, 73), **TC)
arrow(ax, (146, 86), (133, 73), **TC)
arrow(ax, (162, 86), (160, 73), **TC)
# assets and hazards
ax.text(4, 46, "Assets: observed features, traces and telemetry; learner and generator\nparameters; verdicts, profiles, timelines; ledger.", fontsize=5.8, va="center")
h1 = box(ax, 102, 41, 34, 7, "H1 zero-day misattributed", "process", fs=5.8)
h2 = box(ax, 138, 41, 34, 7, "H2 synthetic taken as evidence", "process", fs=5.8)
arrow(ax, anchor(c4, "b"), anchor(h1, "t"), lw=0.5)
arrow(ax, (130, 60), anchor(h2, "t"), lw=0.5)

# ---------- panel b ----------
panel(ax, 1, 37, "b")
ax.plot([0.5, 173.5], [39, 39], color=OI["grey"], lw=0.5, ls=(0, (2, 2)))
L = [
    ("L1 Acquisition +\ndrift monitoring", "files, traces, logs\nstreaming parsers\ndrift weights (Eq. 8)", "observed"),
    ("L2 Preservation\n+ ledger", "SHA-256 per item\nhash chain, Eq. (14)\nmodel versions", "ledger"),
    ("L3 Privacy", "HMAC pseudonyms,\nEq. (2); latent-only\nreplay; MIA test", "process"),
    ("L4 Continual\nopen-world learner", "encoder, generator,\nconformal rejection,\ndiscovery, Eqs. (3)-(10)", "process"),
    ("L5 Behaviour\nprofiling", "variant-invariant\nprofiles, stability,\ndrift, Eqs. (11)-(12)", "process"),
    ("L6 Timeline +\nreporting", "ATT&CK v20.1 order,\ngap flags, Eq. (13);\nforensic report", "process"),
]
w = 26.0; g = 2.9; y = 7
for i, (t, d, st) in enumerate(L):
    x = 3 + i * (w + g)
    b = box(ax, x, y, w, 25, "", st, r=1)
    ax.text(x + w / 2, y + 22.8, t, fontsize=6, fontweight="bold", ha="center", va="top")
    ax.text(x + w / 2, y + 2.0, d, fontsize=5.5, ha="center", va="bottom", linespacing=1.15)
    if i < 5:
        arrow(ax, (x + w, y + 12.5), (x + w + g, y + 12.5))
legend_styles(ax, 4, 1.2, keys=("observed", "threat", "process", "ledger"),
              labels={"observed": "observed evidence path", "threat": "adversary",
                      "process": "CLIMF component", "ledger": "ledger / report"}, gap=42)
save(fig, sys.argv[1])
