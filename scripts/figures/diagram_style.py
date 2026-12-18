# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Shared drawing style for CLIMF diagrams (Figs. 1-4).

Okabe-Ito palette plus line style or hatching; one sans-serif font at 7-8 pt
final size; lines >= 0.5 pt; units are millimetres at final size (174 mm wide).
Four fixed styles: observed evidence, synthetic replay, known verdict,
zero-day candidate.
Author: Rijvan Beg, Department of Computer Science and Engineering,
SRM University-AP, Amaravati-522240, Andhra Pradesh, India.
"""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle

MM = 1 / 25.4
OI = dict(black="#000000", orange="#E69F00", sky="#56B4E9", green="#009E73",
          yellow="#F0E442", blue="#0072B2", verm="#D55E00", purple="#CC79A7",
          grey="#6E6E6E")

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 7, "pdf.fonttype": 42,
    "ps.fonttype": 42, "svg.fonttype": "none", "hatch.linewidth": 0.5,
    "axes.linewidth": 0.6,
})

# The four fixed styles (also used by later results figures)
STYLES = {
    "observed": dict(ec=OI["blue"], fc="#DCEBF7", ls="-", hatch=None, lw=0.9),
    "synthetic": dict(ec=OI["orange"], fc="#FFF3D6", ls=(0, (4, 2)), hatch="////", lw=0.9),
    "known": dict(ec=OI["green"], fc="#D9F2EA", ls="-", hatch=None, lw=1.4),
    "zeroday": dict(ec=OI["verm"], fc="#FBE3D6", ls=(0, (1, 1.2)), hatch="....", lw=1.1),
    "process": dict(ec=OI["grey"], fc="white", ls="-", hatch=None, lw=0.7),
    "analyst": dict(ec=OI["purple"], fc="#F6E6F0", ls="-", hatch=None, lw=0.9),
    "ledger": dict(ec=OI["black"], fc="#E4E4E4", ls="-", hatch=None, lw=1.2),
    "highlight": dict(ec=OI["black"], fc="#FBF6B9", ls="-", hatch=None, lw=1.6),
    "threat": dict(ec=OI["black"], fc="white", ls=(0, (3, 1.5)), hatch=None, lw=0.9),
    "plain": dict(ec="none", fc="none", ls="-", hatch=None, lw=0),
}


def new_fig(h_mm, w_mm=174):
    fig = plt.figure(figsize=(w_mm * MM, h_mm * MM))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, w_mm)
    ax.set_ylim(0, h_mm)
    ax.axis("off")
    return fig, ax


def box(ax, x, y, w, h, text, style="process", fs=6.5, bold=False, r=1.2,
        color="black", ha="center", va="center"):
    s = STYLES[style]
    p = FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={r}",
                       ec=s["ec"], fc=s["fc"], ls=s["ls"], lw=s["lw"],
                       hatch=s["hatch"], zorder=2)
    ax.add_patch(p)
    if text:
        tx = x + w / 2 if ha == "center" else x + 1.2
        t = ax.text(tx, y + h / 2, text, ha=ha, va=va, fontsize=fs,
                    fontweight="bold" if bold else "normal", color=color,
                    zorder=4, linespacing=1.15)
        if s["hatch"]:
            t.set_bbox(dict(fc=s["fc"], ec="none", pad=0.6, alpha=0.95))
    return (x, y, w, h)


def anchor(b, side):
    x, y, w, h = b
    return {"l": (x, y + h / 2), "r": (x + w, y + h / 2), "t": (x + w / 2, y + h),
            "b": (x + w / 2, y), "c": (x + w / 2, y + h / 2)}[side]


def arrow(ax, p, q, label=None, ls="-", color="black", lw=0.7, rad=0.0,
          fs=5.8, lpos=0.5, loff=(0, 1.3), style="-|>", ms=6):
    a = FancyArrowPatch(p, q, arrowstyle=style, mutation_scale=ms, lw=lw,
                        color=color, ls=ls, connectionstyle=f"arc3,rad={rad}",
                        zorder=3, shrinkA=0.5, shrinkB=0.5)
    ax.add_patch(a)
    if label:
        mx = p[0] + (q[0] - p[0]) * lpos + loff[0]
        my = p[1] + (q[1] - p[1]) * lpos + loff[1]
        ax.text(mx, my, label, fontsize=fs, ha="center", va="center", zorder=5,
                bbox=dict(fc="white", ec="none", pad=0.3))
    return a


def poly(ax, pts, label=None, ls="-", color="black", lw=0.7, fs=5.8, lidx=0,
         loff=(0, 1.3)):
    """Orthogonal polyline with an arrow head on the last segment."""
    for i in range(len(pts) - 2):
        ax.plot([pts[i][0], pts[i + 1][0]], [pts[i][1], pts[i + 1][1]],
                color=color, lw=lw, ls=ls, zorder=3, solid_capstyle="butt")
    arrow(ax, pts[-2], pts[-1], ls=ls, color=color, lw=lw)
    if label:
        p, q = pts[lidx], pts[lidx + 1]
        ax.text((p[0] + q[0]) / 2 + loff[0], (p[1] + q[1]) / 2 + loff[1], label,
                fontsize=fs, ha="center", va="center", zorder=5,
                bbox=dict(fc="white", ec="none", pad=0.3))


def panel(ax, x, y, letter):
    ax.text(x, y, letter, fontsize=8, fontweight="bold", ha="left", va="top")


def legend_styles(ax, x, y, keys=("observed", "synthetic", "known", "zeroday"),
                  labels=None, w=7, h=3.2, gap=31):
    labels = labels or {"observed": "observed evidence", "synthetic": "synthetic replay",
                        "known": "known verdict", "zeroday": "zero-day candidate",
                        "analyst": "analyst", "ledger": "ledger / hash chain",
                        "highlight": "CLIMF (this work)", "threat": "adversary"}
    for i, k in enumerate(keys):
        box(ax, x + i * gap, y, w, h, "", style=k, r=0.6)
        ax.text(x + i * gap + w + 1.2, y + h / 2, labels[k], fontsize=6, va="center")


def save(fig, path_noext):
    fig.savefig(path_noext + ".pdf")
    fig.savefig(path_noext + ".eps")
    fig.savefig(path_noext + ".png", dpi=600)
    plt.close(fig)
