# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Fig. 4 Internal working (a) and per-task process flow (b) of CLIMF."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from diagram_style import *
from matplotlib.patches import Polygon

fig, ax = new_fig(122)
panel(ax, 1, 121, "a")
# --- row 1: inference path
Y1 = 101; H = 11
dt = box(ax, 5, Y1, 21, H, "Task data D$_t$\n(observed, hashed)", "observed", fs=6)
en = box(ax, 31, Y1, 24, H, "Encoder f$_\\theta$\nEqs. (3), (4)", "process", fs=6)
pr = box(ax, 61, Y1, 23, H, "Prototypes μ$_c$\nscore s(x), Eq. (7)", "process", fs=6)
th = box(ax, 90, Y1, 31, H, "Drift-aware threshold q̂$_t$\nweights w(z), Eqs. (8), (9)", "process", fs=6)
kv = box(ax, 130, Y1 + 6, 23, 7.5, "Known verdict", "known", fs=6)
zd = box(ax, 130, Y1 - 3.5, 23, 7.5, "Zero-day (reject)", "zeroday", fs=6)
arrow(ax, anchor(dt, "r"), anchor(en, "l"))
arrow(ax, anchor(en, "r"), anchor(pr, "l"), label="z", loff=(0, 1.6))
arrow(ax, anchor(pr, "r"), anchor(th, "l"))
arrow(ax, (121, 108), anchor(kv, "l"), label="s ≤ q̂", lpos=0.4, loff=(0, 2.0))
arrow(ax, (121, 104), anchor(zd, "l"), label="s > q̂", lpos=0.4, loff=(0, -2.2))
# --- row 2: replay, generator, discovery
Y2 = 79
rp = box(ax, 5, Y2, 50, H, "Replay + distillation: L$_{new}$ + λ$_r$L$_{replay}$\n+ λ$_z$L$_{zd\\text{-}replay}$ + λ$_d$KL, Eq. (6)", "synthetic", fs=5.8)
gm = box(ax, 64, Y2, 46, H, "Generator g$_\\phi$(z | c), c ∈ known ∪ zero-day\nclusters, Eq. (5); ≤ 20 MB", "synthetic", fs=5.8)
hd = box(ax, 126, Y2, 22, H, "HDBSCAN, size ≥ m\nEq. (10)", "zeroday", fs=6)
cd = box(ax, 153, Y2, 19, H, "Candidates\n(unverified)", "zeroday", fs=5.8)
arrow(ax, anchor(gm, "l"), anchor(rp, "r"), label="ẑ (synthetic)", lpos=0.5, loff=(0, 3.2))
arrow(ax, (43, Y2 + H), (43, Y1), label="update θ", lpos=0.5, loff=(7, 0))
arrow(ax, anchor(zd, "b"), (141.5, Y2 + H))
arrow(ax, anchor(hd, "r"), anchor(cd, "l"))
arrow(ax, anchor(hd, "l"), anchor(gm, "r"), label="cluster ids", loff=(0, 2.0))
ax.text(30, Y2 - 3.2, "bound: Eq. (15); no raw past samples kept", fontsize=5.6,
        ha="center", color=OI["orange"])
# --- row 3: profiles, timelines, ledger, analyst
Y3 = 54
pf = box(ax, 5, Y3, 41, H, "Behaviour profiles P$_{c,t}$, stability and\ndrift (permutation test), Eqs. (11), (12)", "process", fs=5.8)
tl = box(ax, 52, Y3, 47, H, "Timeline assembler: detections + profile match\n+ telemetry → conf$_k$, gap flags, Eq. (13)", "process", fs=5.8)
lg = box(ax, 105, Y3, 39, H, "Ledger h$_i$ = H(e$_i$ ‖ h$_{i-1}$), Eq. (14):\nevery artefact + model version", "ledger", fs=5.6)
an = box(ax, 153, Y3, 19, H, "Analyst\nbudget B", "analyst", fs=5.8)
arrow(ax, anchor(cd, "b"), anchor(an, "t"))
poly(ax, [anchor(an, "l"), (148, Y3 + 5.5), (148, 71), (87, 71), (87, Y2)],
     label="confirmed → new classes", lidx=2, loff=(0, 1.6))
poly(ax, [(35, Y1), (35, 95), (2, 95), (2, Y3 + 5.5), (5, Y3 + 5.5)],
     label="latents, verdicts", lidx=1, loff=(0, 1.6))
arrow(ax, anchor(pf, "r"), anchor(tl, "l"))
arrow(ax, anchor(tl, "r"), anchor(lg, "l"))

# ---------- panel b ----------
ax.plot([0.5, 173.5], [45, 45], color=OI["grey"], lw=0.5, ls=(0, (2, 2)))
panel(ax, 1, 43.5, "b")
steps1 = ["New task t", "Integrity\ncheck (hash)", "Inference\nEqs. (3), (7)", "Drift weights\nŵ(z), Eq. (8)"]
xs = [8, 34, 60, 86]
yb1, hb = 28, 9
bs = []
for x, s in zip(xs, steps1):
    st = "observed" if s.startswith("New") else "process"
    bs.append(box(ax, x, yb1, 21, hb, s, st, fs=5.8))
for a, b in zip(bs, bs[1:]):
    arrow(ax, anchor(a, "r"), anchor(b, "l"))
# decision diamond
cx, cy, dw, dh = 126, yb1 + hb / 2, 22, 13
ax.add_patch(Polygon([(cx - dw / 2, cy), (cx, cy + dh / 2), (cx + dw / 2, cy), (cx, cy - dh / 2)],
                     closed=True, ec=OI["grey"], fc="white", lw=0.7, zorder=2))
ax.text(cx, cy, "s(x) > q̂$_t$ ?", fontsize=5.8, ha="center", va="center", zorder=4)
arrow(ax, anchor(bs[-1], "r"), (cx - dw / 2, cy))
acc = box(ax, 145, yb1 + 6, 26, 7.5, "Accept: known verdict", "known", fs=5.6)
rej = box(ax, 145, yb1 - 4.5, 26, 7.5, "Reject: zero-day", "zeroday", fs=5.6)
arrow(ax, (cx + 4, cy + 4.5), anchor(acc, "l"), label="no", lpos=0.4, loff=(0, 1.6))
arrow(ax, (cx + 4, cy - 4.5), anchor(rej, "l"), label="yes", lpos=0.4, loff=(0, -1.8))
steps2 = ["Report", "Ledger\nEq. (14)", "Timeline\nAlg. 2", "Profile\nupdate", "Model update\nreplay, Eq. (6)", "Discovery +\nconfirmation"]
xs2 = [3, 29, 55, 81, 107, 146]
yb2 = 7
b2 = []
for x, s in zip(xs2, steps2):
    st = {"Report": "ledger", "Ledger\nEq. (14)": "ledger", "Discovery +\nconfirmation": "zeroday"}.get(s, "process")
    w = 26 if s.startswith("Model") else 21
    if s.startswith("Discovery"):
        w = 24
    b2.append(box(ax, x, yb2, w, hb, s, st, fs=5.8))
for a, b in zip(b2[1:], b2[:-1]):
    arrow(ax, anchor(a, "l"), anchor(b, "r"))
arrow(ax, anchor(rej, "b"), anchor(b2[-1], "t"))
arrow(ax, (cx, cy - dh / 2), (cx, yb2 + hb), label="all labelled data", lpos=0.5, loff=(-11, 0))
ax.text(3, 2.2, "Algorithm 1 covers the steps from the integrity check to the ledger; Algorithm 2 covers the timeline.",
        fontsize=5.6, color=OI["grey"])
save(fig, sys.argv[1])
