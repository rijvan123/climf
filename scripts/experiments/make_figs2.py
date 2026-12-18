# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Figs. 5-8 in the V12 layout, at final size for a two-column Springer page (double column 174 mm). All plotted values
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


# =============================== Fig. 5
fig = plt.figure(figsize=(W, 112 * MM)); gs = fig.add_gridspec(2, 3, hspace=0.72, wspace=0.42)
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
    if k == 0: ax.plot([], [], color=GREY, lw=0.7, label="Other R0/R1"); ax.legend(loc="upper center", bbox_to_anchor=(1.12, -0.27), ncol=5, fontsize=5.5)
# (b) forgetting vs memory
ax = fig.add_subplot(gs[0, 2])
for s, mk in [("D1", "o"), ("D2", "s")]:
    for m in NM:
        g = R[R.tag == f"{s}_{m}"]
        if g.empty or g.memory_mb.isna().all(): continue
        x = max(g.memory_mb.mean(), 0.05); y = g.F.mean()
        col = B1 if m == "climf" else GREY
        ax.scatter(x, y, marker=mk, s=14, color=col, edgecolor="white", linewidth=0.6, zorder=3 if m == "climf" else 2)
        if m in ("climf", "joint", "er", "lgbm") : ax.annotate(f"{NM[m]} ({s})", (x, y), xytext=((-4, -7) if (m, s) == ("climf", "D1") else (3, 2)), ha=("right" if (m, s) == ("climf", "D1") else "left"), textcoords="offset points", fontsize=5.3, color=TXT)
ax.set_xscale("log"); ax.set_xlabel("Memory kept for replay or retraining (MB, log)"); ax.set_ylabel("Forgetting F"); title(ax, "(b) Forgetting vs memory")
ax.scatter([], [], marker="o", color=GREY, s=12, label="D1"); ax.scatter([], [], marker="s", color=GREY, s=12, label="D2"); ax.legend(loc="upper right")
ax.text(0.0, -0.38, "Learners with no buffer are plotted at 0.05 MB.", fontsize=5, color=TXT2, transform=ax.transAxes)
# (c) zero-day near/far, OSCR, challenge
ax = fig.add_subplot(gs[1, 0:2])
items = [("D1", "zd_auroc_near_proto", "D1 near"), ("D1", "zd_auroc_far_proto", "D1 far"), ("D1", "oscr", "D1\nOSCR"), ("D1", "challenge_detect_rate", "D1\nchallenge"),
         ("D2", "zd_auroc_near_proto", "D2 near"), ("D2", "zd_auroc_far_proto", "D2 far"), ("D2", "oscr", "D2\nOSCR")]
meths = [("climf", B1), ("joint", O2), ("er", A3)]; x = np.arange(len(items)); w = 0.26
for j, (m, col) in enumerate(meths):
    mu, sd = zip(*[ms(R[R.tag == f"{s}_{m}"][c]) if c in R else (np.nan, 0) for s, c, _ in items])
    ax.bar(x + (j - 1) * (w + 0.02), mu, w, yerr=sd, color=col, label=NM[m], error_kw=dict(lw=0.6, capsize=1.2, ecolor=TXT2))
ax.axhline(0.5, color=TXT2, lw=0.6, ls="--"); ax.set_xticks(x, [l for *_, l in items]); ax.set_ylim(0, 1); ax.grid(axis="x", visible=False)
ax.set_ylim(0, 1.12); ax.set_ylabel("AUROC / OSCR / rate"); title(ax, "(c) Zero-day AUROC (near, far), OSCR, challenge set"); ax.legend(loc="upper right", ncol=3)
# (d) false alarms vs nominal alpha per task, weighted vs ordinary (D1)
ax = fig.add_subplot(gs[1, 2])
for m, col, lab in [("climf", B1, "Drift-aware (weighted)"), ("climf_ordinary", O2, "Ordinary split")]:
    rs = runs("D1", m)
    if not rs: continue
    M_ = np.array([[t.get("far_known_malware", np.nan) for t in d["per_task"]] for d in rs], float)
    xs = np.arange(1, M_.shape[1] + 1); mu = np.nanmean(M_, 0); sd = np.nanstd(M_, 0)
    ax.fill_between(xs, mu - sd, mu + sd, color=col, alpha=0.15, lw=0); ax.plot(xs, mu, color=col, marker="o", ms=2.5, label=lab)
ax.axhline(0.05, color=TXT2, lw=0.7, ls="--", label="Nominal α = 0.05")
ax.set_xlabel("Task t (D1)"); ax.set_ylabel("Known-malware false rejection"); ax.xaxis.set_major_locator(mt.MaxNLocator(integer=True))
ax.set_ylim(0, 0.125); title(ax, "(d) False alarms vs α"); ax.legend(loc="upper left", fontsize=5.3)
save(fig, "Fig5_continual_zero_day")

# =============================== Fig. 6
fig = plt.figure(figsize=(W, 62 * MM)); gs = fig.add_gridspec(1, 3, wspace=0.55, width_ratios=[1, 1.35, 1])
ax = fig.add_subplot(gs[0, 0]); Bs = [10, 25, 50, 100]
for c, col, lab in [("disc_purity", B1, "Purity"), ("disc_ari", O2, "ARI")]:
    mu, sd = [], []
    for b in Bs:
        rs = runs("D2", "climf" if b == 50 else f"climf_B{b}", None if b == 50 else a.sweep)
        v = [np.nanmean([t.get(c, np.nan) for t in d["per_task"]]) for d in rs]; m_, s_ = ms(v); mu.append(m_); sd.append(s_)
    ax.errorbar(range(4), mu, yerr=sd, color=col, marker="o", ms=3, capsize=1.5, label=lab)
km = ms(R[R.tag == "D2_climf"].kmeans_input_ari)[0]; hd = ms(R[R.tag == "D2_climf"].hdbscan_input_ari)[0]
ax.axhline(km, color=GREY, ls="--", lw=0.8); ax.text(3, km + 0.015, "k-means ARI", fontsize=5.2, color=TXT2, ha="right")
ax.axhline(hd, color=GREY, ls=":", lw=0.8); ax.text(3, hd + 0.015, "HDBSCAN ARI", fontsize=5.2, color=TXT2, ha="right")
ttd = []
for b in Bs:
    rs = runs("D2", "climf" if b == 50 else f"climf_B{b}", None if b == 50 else a.sweep)
    v = [np.mean(list(d["time_to_discovery"].values())) for d in rs if d["time_to_discovery"]]; ttd.append(ms(v)[0])
for i, t_ in enumerate(ttd): ax.text(i, 0.03, f"{t_:.1f}", ha="center", fontsize=5.2, color=TXT)
ax.text(-0.3, 0.09, "tasks to discovery:", fontsize=5.2, color=TXT2)
ax.set_xticks(range(4), [str(b) for b in Bs]); ax.set_xlabel("Analyst budget B per task (D2)"); ax.set_ylim(0, 1); ax.legend(loc="upper left")
title(ax, "(a) Discovery vs label budget")
# (b) heatmap of techniques across variant clusters for selected families (observed signature mappings)
ax = fig.add_subplot(gs[0, 1])
M = pd.read_parquet(f"{WORK}/streams/d2_meta.parquet", columns=["fam", "ttps", "variant_cluster", "task"])
cs = json.load(open(f"{a.side}/case_study/case_study_D2.json")); fams = [cs["family"]]
cov = M.assign(h=M.ttps.fillna("").str.len() > 0).groupby("fam").agg(h=("h", "mean"), n=("h", "size"), v=("variant_cluster", "nunique"))
for f in cov[(cov.h > 0.8) & (cov.n >= 300)].sort_values("v", ascending=False).index:  # rule: >= 80 % of reports mapped, >= 300 reports, most clusters
    if f not in fams and f != "__unlabelled__" and len(fams) < 3: fams.append(f)
cols_, mats = [], []
for f in fams:
    g = M[M.fam == f]; top = g.variant_cluster.value_counts(); top = top[top >= 10].index[:3]
    for c in top:
        gc = g[g.variant_cluster == c]; cnt = collections.Counter(t for s in gc.ttps.fillna("") for t in s.split("|") if t)
        mats.append({t: n / len(gc) for t, n in cnt.items()}); cols_.append(f"{f} v{list(top).index(c) + 1}\nn={len(gc)}")
allt = collections.Counter(); [allt.update({t: v}) for d in mats for t, v in d.items()]
techs = [t for t, _ in allt.most_common(12)]
H = np.array([[d.get(t, 0) for d in mats] for t in techs])
im = ax.imshow(H, cmap="Blues", vmin=0, vmax=1, aspect="auto")
ax.set_yticks(range(len(techs)), techs); ax.set_xticks(range(len(cols_)), cols_, rotation=90, fontsize=4.8); ax.grid(False)
cb = fig.colorbar(im, ax=ax, fraction=0.04, pad=0.02); cb.ax.tick_params(labelsize=5); cb.set_label("Share of reports", fontsize=5.5)
title(ax, "(b) Techniques by variant cluster (D2)")
# (c) stability and drift alarms over time (D1)
ax = fig.add_subplot(gs[0, 2])
P = [pd.DataFrame(json.load(open(f))["per_task"]) for f in sorted(glob.glob(f"{a.side}/profiles2/D1_profiles_climf_seed*.json"))]
if P:
    tasks = sorted(set(int(t) for p in P for t in p.task))
    def series(c):
        return np.array([[float(p.set_index("task")[c].get(t, np.nan)) if c in p else np.nan for t in tasks] for p in P], float)
    for c, col, lab in [("stability_decoder", B1, "Stability, decoder"), ("stability_frequency", O2, "Stability, frequency")]:
        S_ = series(c); ax.plot(tasks, np.nanmean(S_, 0), color=col, marker="o", ms=2.3, label=lab)
    al = series("drift_alarms") / series("drift_tested"); ob = series("observed_changes") / series("drift_tested")
    ax.plot(tasks, np.nanmean(al, 0), color=A3, ls="-", marker="^", ms=2.3, label="Drift-alarm rate")
    ax.plot(tasks, np.nanmean(ob, 0), color=GREY, ls="--", label="Observed-change rate")
ax.set_ylim(0, 1.05); ax.set_xlabel("Task t (D1)"); ax.xaxis.set_major_locator(mt.MaxNLocator(integer=True)); ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.2), fontsize=5, ncol=2)
title(ax, "(c) Stability and drift alarms")
save(fig, "Fig6_discovery_profiles")

# =============================== Fig. 7
fig = plt.figure(figsize=(W, 110 * MM)); gs = fig.add_gridspec(2, 2, hspace=0.6, wspace=0.3)
TL = pd.concat([pd.read_csv(f).assign(seed=f) for f in glob.glob(f"{a.side}/timeline/D3_timeline_summary_seed*.csv")])
mlist = [("climf", "CLIMF assembler", B1), ("sigma_rules", "Sigma-style rules", O2), ("detector_only", "Detector only", A3)]
ax = fig.add_subplot(gs[0, 0]); mets = [("f1", "Technique F1"), ("precision", "Precision"), ("recall", "Recall"), ("gap_recall", "Gap-flag recall")]
x = np.arange(len(mets)); w = 0.26
for j, (m, lab, col) in enumerate(mlist):
    g = TL[(TL.method == m) & (TL["mask"] == "none")]; mu, sd = zip(*[ms(g[c]) for c, _ in mets])
    ax.bar(x + (j - 1) * (w + 0.02), mu, w, yerr=sd, color=col, label=lab, error_kw=dict(lw=0.6, capsize=1.2, ecolor=TXT2))
ax.set_xticks(x, [n for _, n in mets]); ax.set_ylim(0, 1); ax.grid(axis="x", visible=False); ax.legend(loc="upper left")

title(ax, "(a) Timeline accuracy, no mask (667 episodes)")
# (b) example incident timeline
ax = fig.add_subplot(gs[0, 1])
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
title(ax, "(b) Real evidence-destroying incident (observed)")
# (c) degradation under masks and incidents
ax = fig.add_subplot(gs[1, 0]); masks = ["none", "log_cleared", "logging_disabled", "file_deleted", "timestomp", "incident_replay"]
ml = ["No\nmask", "Log\ncleared", "Logging\ndisabled", "File\ntelemetry\nlost", "Time-\nstomp", "Real\nincidents\n(29)"]
for m, lab, col in mlist:
    g = TL[TL.method == m].groupby("mask").recall; mu = [g.mean().get(k, np.nan) for k in masks]; sd = [g.std().get(k, 0) for k in masks]
    ax.errorbar(range(len(masks)), mu, yerr=sd, color=col, marker="o", ms=3, capsize=1.5, label=lab)
ax.set_xticks(range(len(masks)), ml); ax.set_ylim(0, 1); ax.set_ylabel("Technique recall"); ax.legend(loc="upper left")
title(ax, "(c) Stress masks (simulated), real incidents")
# (d) ledger tamper detection and overhead
ax = fig.add_subplot(gs[1, 1]); LG = pd.read_csv(f"{a.agg}/ledger_tamper.csv")
att = ["field_edit", "payload_substitution", "delete", "insert_forged", "swap", "truncate_tail"]
al = ["Field\nedit", "Payload\nswap", "Delete", "Forged\ninsert", "Entry\nswap", "Tail\ncut"]
LG = LG.set_index("attack").loc[att]; x = np.arange(len(att))
ax.bar(x - 0.15, LG.detected, 0.28, color=B1, label="Chain check only"); ax.bar(x + 0.15, LG.detected_with_anchor, 0.28, color=O2, label="With external head hash")
ax.set_xticks(x, al); ax.set_ylim(0, 1.15); ax.set_ylabel("Detection rate (5,000 trials)"); ax.grid(axis="x", visible=False); ax.legend(loc="upper left", ncol=2)
lt = [json.load(open(f)) for f in glob.glob(f"{a.side}/ledger/ledger_tests_seed*.json")]
rp = json.load(open(f"{a.side}/ledger/replay.json")) if os.path.exists(f"{a.side}/ledger/replay.json") else None
txt = f"verification {np.mean([d['verify_ms_per_1000_entries'] for d in lt]):.1f} ms per 1,000 entries"
if rp: txt += f"; replay after all tasks: {rp['match']}/{rp['found']} result files match"
ax.text(0.0, -0.36, txt, transform=ax.transAxes, fontsize=5.3, color=TXT2)
title(ax, "(d) Ledger tamper detection")
save(fig, "Fig7_timelines_ledger")

# =============================== Fig. 8
fig = plt.figure(figsize=(W, 108 * MM)); gs = fig.add_gridspec(2, 5, hspace=0.75, wspace=0.55)
SW = pd.read_csv(f"{a.agg}/sweeps_runs.csv")
grp = [("λ_r", "lr", [0, 0.5, 1, 2]), ("λ_z", "lz", [0, 0.5, 1]), ("λ_d", "ld", [0, 1, 2]), ("Latent size d", "d", [32, 64, 128]), ("α", "a", [0.01, 0.05, 0.1])]
dflt = dict(lr=1, lz=0.5, ld=1, d=64, a=0.05)
for k, (t, key, vals) in enumerate(grp):
    ax = fig.add_subplot(gs[0, k])
    for c, col, lab in [("A_T", B1, "A_T"), ("zd_auroc_proto", O2, "Zero-day AUROC")]:
        mu, sd = zip(*[ms((SW[SW.setting == "default"] if v == dflt[key] else SW[SW.setting == f"{key}={v}"])[c]) for v in vals])
        ax.errorbar(range(len(vals)), mu, yerr=sd, color=col, marker="o", ms=2.6, capsize=1.3, label=lab)
    ax.set_xticks(range(len(vals)), [str(v) for v in vals]); ax.set_ylim(0, 1); title(ax, f"(a{k + 1}) {t}")
    if k == 0: ax.legend(loc="lower left", fontsize=5.2)
ax = fig.add_subplot(gs[1, 0])
for c, col, lab in [("A_T", B1, "A_T"), ("disc_purity", O2, "Purity")]:
    mu, sd = zip(*[ms((SW[SW.setting == "default"] if b == 50 else SW[SW.setting == f"B={b}"])[c]) for b in Bs])
    ax.errorbar(range(4), mu, yerr=sd, color=col, marker="o", ms=2.6, capsize=1.3, label=lab)
ax.set_xticks(range(4), [str(b) for b in Bs]); ax.set_ylim(0, 1); ax.set_xlabel("B (D2)"); title(ax, "(b1) Label budget"); ax.legend(loc="lower left", fontsize=5.2)
ax = fig.add_subplot(gs[1, 1])
for m, col in [("climf", B1), ("joint", O2), ("er", A3), ("icarl", Y4)]:
    c = acc_curve("D1", m)
    if c is None: continue
    Ts = [5, 10, 15]; mu = [c[:, T - 1].mean() for T in Ts]; sd = [c[:, T - 1].std(ddof=1) for T in Ts]
    ax.errorbar(Ts, mu, yerr=sd, color=col, marker="o", ms=2.6, capsize=1.3, label=NM[m])
ax.set_xticks([5, 10, 15]); ax.set_xlim(3.5, 16.5); ax.set_ylim(0, 1); ax.set_xlabel("Number of tasks T (D1)"); title(ax, "(b2) Tasks"); ax.legend(loc="lower left", fontsize=5)
ax = fig.add_subplot(gs[1, 2:4]); order_m = ["climf", "er", "icarl", "madar", "gan", "vae", "ewc", "lwf", "finetune", "joint", "lgbm", "xgb"]
tt = [R[R.tag == f"D2_{m}"].assign(v=lambda d: d.train_s / d.n_tasks).v for m in order_m]
mu, sd = zip(*[ms(v) for v in tt]); x = np.arange(len(order_m))
ax.bar(x, mu, 0.6, yerr=sd, color=[B1 if m == "climf" else GREY for m in order_m], error_kw=dict(lw=0.6, capsize=1.2, ecolor=TXT2))
for i, m in enumerate(order_m):
    mem = R[R.tag == f"D2_{m}"].memory_mb.mean()
    if not np.isnan(mu[i]): ax.text(i, (mu[i] + (sd[i] or 0)) * 1.15, f"{mem:.0f} MB" if mem >= 1 else f"{mem:.1f} MB", ha="center", fontsize=4.8, color=TXT, rotation=90, va="bottom")
ax.set_xticks(x, [NM[m] for m in order_m], rotation=45, ha="right"); ax.set_ylabel("Train time per task (s)"); ax.grid(axis="x", visible=False)
ax.set_yscale("log"); ax.set_ylim(1, max([v for v in mu if not np.isnan(v)]) * 30); title(ax, "(c1) Cost on D2")
ax = fig.add_subplot(gs[1, 4]); MI = pd.read_csv(f"{a.agg}/mia_runs.csv")
g = MI.groupby("task").mia_auroc_loss; ax.errorbar(g.mean().index, g.mean(), yerr=g.std(), color=B1, marker="o", ms=2.6, capsize=1.3)
ax.axhline(0.5, color=TXT2, ls="--", lw=0.7); ax.set_ylim(0.3, 0.7); ax.set_xlabel("Task t (D2)"); ax.xaxis.set_major_locator(mt.MaxNLocator(integer=True))
ax.set_ylabel("MIA AUROC"); title(ax, "(c2) Privacy")
save(fig, "Fig8_sensitivity_cost")
print(sorted(os.listdir(a.out)))
