# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Build LaTeX Tables 2-6 for the manuscript from the S5/S6 result files (values measured unless stated)."""
from climf.paths import PAPER, RESULTS
import pandas as pd, numpy as np, re
S5 = f"{RESULTS}/s5_tables/"; S6 = f"{RESULTS}/s6_comparison/"; OUT = f"{PAPER}/manuscript/tables/"
def m(s):  # "0.458 ± 0.102" -> (0.458, 0.102)
    if not isinstance(s, str) or "±" not in s: return None
    a, b = s.split("±"); return float(a), float(b)
def short(x): return f"{x:.3f}".replace("0.", ".", 1) if abs(x) < 1 else f"{x:.3f}"
def cell(s, best=False):
    v = m(s)
    if v is None: return "--"
    t = f"{v[0]:.3f}\\,$\\pm$\\,{short(v[1])}"
    return f"\\textbf{{{t}}}" if best else t
def sg(x): return ("$-$" if x < 0 else "+") + f"{abs(x):.3f}"
def pfmt(p):
    if p < 1e-3: e = int(np.floor(np.log10(p))); return f"${p/10**e:.1f}\\times10^{{{e}}}$"
    return f"{p:.3f}"
# ---------------- Table 3
t = pd.read_csv(S5 + "Table3_main.csv"); b = pd.read_csv(S5 + "Table3b_climf_vs_best.csv")
cols = [("D1", "A_T", 1), ("D1", "Zero-day AUROC", 1), ("D2", "A_T", 1), ("D2", "F", -1), ("D2", "AUT (macro-F1)", 1),
        ("D2", "Zero-day AUROC", 1), ("D2", "OSCR", 1), ("D4", "A_T", 1), ("D4dyn", "A_T", 1)]
order = ["Joint retraining", "Fine-tuning", "LightGBM", "XGBoost", "EWC", "LwF", "ER", "iCaRL", "MADAR-style",
         "GAN replay (MalCL-style)", "VAE replay", "CLIMF"]
tier = {"Joint retraining": "R0", "Fine-tuning": "R0", "LightGBM": "R0", "XGBoost": "R0", "CLIMF": "Ours"}
best = {}
for s, c, d in cols:
    sub = t[t.Stream == s].copy(); sub["v"] = sub[c].map(lambda x: m(x)[0] if m(x) else np.nan)
    best[(s, c)] = sub.loc[sub.v.idxmax() if d > 0 else sub.v.idxmin(), "Method"]
def block(cols, head1, head2):
    out = [head1, head2 + "\\\\\\midrule"]
    for meth in order:
        row = [tier.get(meth, "R1"), meth]
        for s_, c, d in cols:
            r = t[(t.Stream == s_) & (t.Method == meth)]
            row.append(cell(r[c].iloc[0], best[(s_, c)] == meth) if len(r) and m(r[c].iloc[0]) else "--")
        if meth == "CLIMF": out.append("\\midrule")
        out.append(" & ".join(row) + "\\\\")
    out.append("\\midrule")
    dd, cc, pp, bb = ["", "$\\Delta$ vs best"], ["", "95\\% CI"], ["", "$P$ (paired $t$)"], ["", "Best baseline"]
    for s_, c, d in cols:
        r = b[(b.Stream == s_) & (b.Metric == c)].iloc[0]
        dd.append(sg(r["diff"])); cc.append(f"[{sg(r.ci_lo)}, {sg(r.ci_hi)}]".replace("+", "")); pp.append(pfmt(r.p)); bb.append(abbrev.get(r.Best_baseline, r.Best_baseline))
    for x in (bb, dd, cc, pp): out.append(" & ".join(x) + "\\\\")
    return out
abbrev = {"Joint retraining": "Joint", "XGBoost": "XGBoost", "LightGBM": "LightGBM", "ER": "ER", "iCaRL": "iCaRL"}
c2 = [c for c in cols if c[0] == "D2"]; c1 = [c for c in cols if c[0] != "D2"]
L = ["\\begin{table*}[!tp]\n\\caption{Main results by tier: mean\\,$\\pm$\\,s.d. over five seeds (measured)}\\label{tab:main}\n\\footnotesize\n\\begin{tabular*}{\\textwidth}{@{\\extracolsep\\fill}llccccc@{}}\n\\toprule"]
L += block(c2, "& & \\multicolumn{5}{c}{(a) D2 WinMET}\\\\\\cmidrule(l){3-7}", "Tier & Method & $A_T$ & $F$ & AUT (macro-F1) & ZD-AUROC & OSCR")
L.append("\\midrule")
L += block(c1, "& & \\multicolumn{2}{c}{(b) D1 EMBER2024} & D4 & D4dyn & \\\\\\cmidrule(lr){3-4}\\cmidrule(lr){5-5}\\cmidrule(lr){6-6}", "Tier & Method & $A_T$ & ZD-AUROC & $A_T$ & $A_T$ &")
L.append("\\botrule\n\\end{tabular*}\n\\footnotetext{$A_T$, average accuracy after the last task (Eq.~\\ref{eq:acc}); $F$, average forgetting (lower is better); AUT, area under the macro-F1 curve over tasks (Eq.~\\ref{eq:aut}); ZD-AUROC, AUROC of known malware against held-out zero-day families; OSCR, Eq.~\\ref{eq:oscr}. Best value per column in bold. $\\Delta$, CLIMF minus the best baseline, paired over seeds 0--4, with a 95\\% bootstrap CI (10,000 resamples) and an exact two-sided paired $t$-test. Memory, detection AUROC and per-task results are in ESM Table S7. All values measured.}\n\\end{table*}")
open(OUT + "table3.tex", "w").write("\n".join(L))
# ---------------- Table 4 ablations
a = pd.read_csv(S5 + "Table4_ablations.csv")
keep = [("N1 generative replay", "D2", "A_T"), ("N1 zero-day replay", "D2", "Zero-day AUROC"), ("N1 zero-day replay", "D2", "A_T"),
        ("N1 drift weighting", "D1", "False rejection (known malware)"),         ("N1 distillation", "D2", "A_T"),         ("N2 variant invariance", "D2", "A_T"), ("N2 continual profile", "D2", "Stability on unseen variant clusters"),
        ("N2 continual profile", "D2", "Attribution accuracy, unseen variants"),         ("N3 timeline assembler", "D3", "Technique recall (no mask)"), ("N3 timeline assembler", "D3", "Technique F1 (no mask)"),
        ("N3 timeline assembler", "D3", "Gap-flag recall (no mask)"), ("N3 timeline assembler", "D3", "Technique recall (real incidents)")]
DROP_REAL_DET = True
L = ["\\begin{table*}[!tp]\n\\caption{Ablation tied to N1--N3: CLIMF against the variant without one component (measured, five seeds)}\\label{tab:ablation}\n\\footnotesize\n\\begin{tabularx}{\\textwidth}{@{}llYYccccc@{}}\n\\toprule",
     "Claim & Stream & Variant & Metric & CLIMF & Variant & $\\Delta$ & $P$ & $P_{\\mathrm{Holm}}$\\\\\\midrule"]
for cl, s, met in keep:
    sub = a[(a.Claim == cl) & (a.Stream == s) & (a.Metric == met)]
    for _, r in sub.iterrows():
        if "real" in met and "Detector" in r.Variant: continue
        if "F1" in met and "Detector" in r.Variant: continue
        if "Gap" in met and "Detector" in r.Variant: continue
        if cl == "N1 zero-day replay" and met == "A_T": continue
        var = r.Variant.replace("CLIMF, ", "").replace("Frequency profiles instead of decoder", "frequency profiles").replace(" (no event-log fusion)", "").replace("Sigma-style rules only", "Sigma-style rules")
        mt = met.replace("False rejection (known malware)", "False rejection").replace("Stability on unseen variant clusters", "Stability (unseen variants)").replace("Attribution accuracy, unseen variants", "Attribution (unseen variants)").replace("Discovery purity", "Purity").replace("A_T", "$A_T$").replace(" (no mask)", "").replace("Technique ", "").replace(" (real incidents)", ", 29 real incidents")
        cv, vv = cell(r.CLIMF), cell(r.Variant_value)
        sig = r.p_holm < 0.05
        L.append(" & ".join([cl.split(" ")[0], s, var, mt, cv, vv, sg(-r["diff"]) if False else sg(r["diff"]) , pfmt(r.p), ("\\textbf{" + pfmt(r.p_holm) + "}") if sig else pfmt(r.p_holm)]) + "\\\\")
L.append("\\botrule\n\\end{tabularx}\n\\footnotetext{$\\Delta$ is variant minus CLIMF (paired over seeds). $P$, exact two-sided paired $t$-test; $P_{\\mathrm{Holm}}$, Holm-adjusted within each stream and metric; bold, $P_{\\mathrm{Holm}}<0.05$. Rules and frequency profiles are deterministic (s.d.\\ 0). Analyst simulated; D3 masks not applied in these rows. All other rows are in ESM Table S7. All values measured.}\n\\end{table*}")
open(OUT + "table4.tex", "w").write("\n".join(L))
# ---------------- Table 5 sensitivity
s5 = pd.read_csv(S5 + "Table5_sensitivity.csv")
names = {"lr0": "$\\lambda_r=0$", "lr05": "$\\lambda_r=0.5$", "lr2": "$\\lambda_r=2$", "lz0": "$\\lambda_z=0$", "lz1": "$\\lambda_z=1$",
         "ld0": "$\\lambda_d=0$", "ld2": "$\\lambda_d=2$", "d32": "$d=32$", "d128": "$d=128$", "a01": "$\\alpha=0.01$", "a10": "$\\alpha=0.10$",
         "B10": "$B=10$", "B25": "$B=25$", "B100": "$B=100$", "mem5": "Memory 5, 10, 40 MB"}
L = ["\\begin{table}[!tp]\n\\caption{Parameter sensitivity on D2 (measured, five seeds per setting)}\\label{tab:sens}\n\\footnotesize\\setlength{\\tabcolsep}{2pt}\n\\begin{tabular*}{\\columnwidth}{@{\\extracolsep\\fill}lccccc@{}}\n\\toprule",
     "Setting & $A_T$ & ZD-AUROC & Purity & FRR & $P_{\\mathrm{Holm}}$\\\\\\midrule"]
for _, r in s5.iterrows():
    k = r.setting.split(" ")[0]
    if k in ("mem10", "mem40"): continue
    nm = "Default" if k == "default" else names[k]
    ph = "--" if pd.isna(r.p_holm) else f"{r.p_holm:.2f}"
    L.append(" & ".join([nm, cell(r.A_T), cell(r.zd_auroc_proto), cell(r.disc_purity), cell(r.far_known_malware), ph]) + "\\\\")
L.append("\\botrule\n\\end{tabular*}\n\\footnotetext{Default: $d=64$, $\\alpha=0.05$, $\\lambda_r=1$, $\\lambda_z=0.5$, $\\lambda_d=1$, $B=50$, 20\\,MB. FRR, known-malware false-rejection rate. $P_{\\mathrm{Holm}}$ for $A_T$ against the default (paired over seeds). CLIMF uses about 1\\,MB, so the memory settings give identical results.}\n\\end{table}")
open(OUT + "table5.tex", "w").write("\n".join(L))
print("ok")
