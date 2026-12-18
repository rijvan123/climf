# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
from climf.paths import DATA, LOGS, PAPER, RESULTS, SCHEMAS, WORK
# Builds the Electronic Supplementary Material (esm.tex) for the CLIMF manuscript
# from the stage CSV outputs. Run: python3 -I make_esm.py ; then pdflatex esm.tex x2
import csv, json, os, re, sys, glob
from collections import Counter, defaultdict

OUT = os.path.dirname(os.path.abspath(__file__))
ESM_OUT = os.environ.get('CLIMF_ESM_OUT', f'{PAPER}/esm'); os.makedirs(ESM_OUT, exist_ok=True)
sys.path.insert(0, OUT)
from S1_rows import R as S1R  # noqa: E402

def rd(p):
    with open(p, encoding='utf-8-sig') as f:
        return list(csv.DictReader(f))

def esc(s):
    s = str(s)
    rep = {'\\': r'\textbackslash{}', '&': r'\&', '%': r'\%', '$': r'\$', '#': r'\#',
           '_': r'\_', '{': r'\{', '}': r'\}', '~': r'\textasciitilde{}', '^': r'\textasciicircum{}'}
    s = ''.join(rep.get(c, c) for c in s)
    uni = {'±': r'$\pm$', '≥': r'$\geq$', '≤': r'$\leq$', '–': '--', '—': '---', 'α': r'$\alpha$',
           'λ': r'$\lambda$', '→': r'$\rightarrow$', '×': r'$\times$', 'τ': r'$\tau$', 'μ': r'$\mu$',
           '≈': r'$\approx$', '’': "'", '“': '``', '”': "''", 'é': r"\'e", 'ü': r'\"u', 'ö': r'\"o',
           'á': r"\'a", 'ó': r"\'o", 'í': r"\'i", 'ł': r'\l{}', 'ç': r'\c{c}', 'ñ': r'\~n', 'ś': r"\'s",
           'ć': r"\'c", 'ă': r'\u{a}', 'ş': r'\c{s}', 'ğ': r'\u{g}', 'ı': r'\i{}', 'ä': r'\"a',
           '‐': '-', '−': '$-$', '…': r'\ldots{}', 'Δ': r'$\Delta$', 'δ': r'$\delta$', 'θ': r'$\theta$',
           'ψ': r'$\psi$', 'φ': r'$\phi$', 'ν': r'$\nu$', 'ω': r'$\omega$', 'π': r'$\pi$', 'ε': r'$\epsilon$',
           '↔': r'$\leftrightarrow$', '\u202f': '~', ' ': r'\,', ' ': '~'}
    return ''.join(uni.get(c, c) for c in s)

# ---------- notation symbols (manual, to typeset as maths) ----------
SYM = {
 'T': r'$T$', 'D_t, Y_t': r'$D_t, Y_t$', 'Z_t': r'$Z_t$', 'K_t': r'$K_t$',
 'u, ũ, K': r'$u, \tilde{u}, K$', 'H': r'$H$', 'x, z, d': r'$x, z, d$', 'f_θ': r'$f_\theta$',
 'μ_c, N_c': r'$\mu_c, N_c$', 'y, v': r'$y, v$', 'P(i), τ, z̄': r'$P(i), \tau, \bar{z}$',
 'q_ψ, p_φ, e': r'$q_\psi, p_\phi, e$', 'C^zd_t': r'$C^{\mathrm{zd}}_t$',
 'λ_r, λ_z, λ_d': r'$\lambda_r, \lambda_z, \lambda_d$', 'T_s, m_0': r'$T_s, m_0$', 's(x)': r'$s(x)$',
 'α, q̂_t': r'$\alpha, \hat{q}_t$', 'ŵ, π̂': r'$\hat{w}, \hat{\pi}$',
 'n, n_cal, n_test': r'$n, n_{\mathrm{cal}}, n_{\mathrm{test}}$', 'R_t, m, ν_k': r'$R_t, m, \nu_k$',
 'B': r'$B$', 'V, h_ω': r'$V, h_\omega$', 'P_c_t': r'$P_{c,t}$',
 'Stab_c_t, D_c_t, K_c': r'$\mathrm{Stab}_{c,t}, D_{c,t}, K_c$', 'JS': r'$\mathrm{JS}$',
 'conf_k, E_k, ω_src, p_e': r'$\mathrm{conf}_k, E_k, \omega_{\mathrm{src}}, p_e$', 'g_j': r'$g_j$',
 'h_i, e_i': r'$h_i, e_i$',
 'R_real, R_syn, L, W_1, ε_distill': r'$R_{\mathrm{real}}, R_{\mathrm{syn}}, L, W_1, \epsilon_{\mathrm{distill}}$',
 'a_l_k, A_T, F_k': r'$a_{l,k}, A_T, F_k$', 'AUT, g, N': r'$\mathrm{AUT}, g, N$',
 'OSCR, CCR, FPR, δ, T_K, T_Z': r'$\mathrm{OSCR}, \mathrm{CCR}, \mathrm{FPR}, \delta, T_K, T_Z$',
 'P, R, F1, τ, n_c, n_d': r'$P, R, F_1, \tau, n_c, n_d$', 'π, Prec_π': r'$\pi, \mathrm{Prec}_\pi$',
}

L = []
A = L.append

A(r'''\documentclass[10pt,a4paper]{article}
\usepackage[T1]{fontenc}
\usepackage[utf8]{inputenc}
\usepackage{lmodern}
\usepackage[margin=2cm]{geometry}
\usepackage{graphicx,booktabs,longtable,array,amsmath,amssymb,caption,pdflscape}
\usepackage[hyphens]{xurl}
\usepackage[hidelinks,pdftitle={Electronic supplementary material: A Continual Learning-Based Intelligent Malware Forensics Framework},pdfauthor={Rijvan Beg},pdfsubject={Electronic supplementary material},pdfkeywords={continual learning, zero-day malware, conformal prediction, malware forensics}]{hyperref}
\renewcommand{\thetable}{S\arabic{table}}
\renewcommand{\thefigure}{S\arabic{figure}}
\captionsetup{font=small,labelfont=bf}
\setlength{\LTcapwidth}{\textwidth}
\newcolumntype{P}[1]{>{\raggedright\arraybackslash}p{#1}}
\begin{document}
\begin{center}
{\Large\bfseries Electronic supplementary material}\\[6pt]
{\large A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discovery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis}\\[6pt]
Rijvan Beg\\
Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India\\
\texttt{rijvan.beg@gmail.com}
\end{center}

\noindent This file supplements the article. Reference numbers in square brackets are those of the article's reference list; equation, algorithm and section numbers refer to the article. Every value is labelled: \emph{measured} (computed in this study over five seeds unless stated), \emph{simulated} (the analyst oracle and the anti-forensic stress masks), \emph{reported} (taken from the cited work, on other data) or \emph{synthetic} (replayed latents). Zero-day clusters are \emph{candidates} until the simulated analyst confirms them. Code, schemas and the full logs are in the archived repository (\url{https://github.com/rijvan123/climf}).

\tableofcontents
\listoffigures
\listoftables
\clearpage
''')

# ---------------- Figures ----------------
FIGS = [
 ('FigS1_engine_flow.pdf', 'Internal working of CLIMF',
  r'Internal working and per-task process of CLIMF (equation and algorithm numbers refer to the article). (a) Data flow: encoder, prototypes and zero-day score, drift-aware weighted conformal threshold, and the known or zero-day decision. The latent generator, conditioned on known classes and zero-day cluster identifiers, supplies synthetic latents (orange) for replay, with about 1\,MB of memory and no raw past samples; rejected latents are clustered by HDBSCAN into unverified candidates (vermillion) and confirmed under the label budget $B$; profiles, timelines and the ledger close the loop. (b) Flowchart for one task, matching Algorithms~1 and~2. Blue boxes hold observed evidence.'),
 ('FigS2_forgetting_memory.pdf', 'Forgetting against replay memory',
  r'Average forgetting $F$ against the memory kept for replay or retraining (MB, logarithmic axis) on D1 and D2 (measured, mean of five seeds). CLIMF stores only a latent generator of about 1\,MB, whereas joint retraining and gradient-boosted trees keep all past data and experience replay (ER) keeps a raw buffer. Labelled points name the method and stream; unlabelled markers are the remaining methods of Table~3 of the article. Learners with no buffer are plotted at 0.05\,MB so that they appear on the logarithmic axis.'),
 ('FigS3_discovery_profiles.pdf', 'Discovery and behaviour profiles',
  r'Discovery and behaviour profiles (measured; analyst simulated). (a) Purity and adjusted Rand index (ARI) of the confirmed candidate families against the analyst budget $B$ per task on D2, with the $k$-means and HDBSCAN input-space baselines as reference lines. (b) Share of reports carrying each ATT\&CK v20.1 technique in each variant cluster of the selected D2 families (darker is more frequent). (c) Profile stability of the decoder and of a frequency baseline, and the drift-alarm and observed-change rates per task. Error bars, $\pm1$ s.d.\ over five seeds.'),
 ('FigS4_timelines_ledger.pdf', 'Evidence timelines and ledger',
  r'Evidence timelines and the ledger on D3 (observed evidence; masks simulated). (a) Technique F1, precision, recall and gap-flag recall of the CLIMF assembler, Sigma-style rules and the detector alone on 667 test episodes without masks. (b) Technique recall under the four simulated anti-forensic masks (log cleared, logging disabled, file telemetry lost, timestomping) and on the 29 replayable real evidence-destroying incidents. (c) Share of 5,000 tamper trials per attack that are detected by the hash chain alone and with an external head hash, with the verification time per 1,000 entries. Error bars, $\pm1$ s.d.\ over five seeds.'),
 ('FigS5_sensitivity_cost.pdf', 'Sensitivity, scaling, cost and privacy',
  r'Sensitivity, scaling, cost and privacy (measured, five seeds per setting). (a1--a5) Average accuracy $A_T$ and zero-day AUROC on D2 against the replay weight $\lambda_r$, the zero-day replay weight $\lambda_z$, the distillation weight $\lambda_d$, the latent size $d$ and the nominal rate $\alpha$. (b1) $A_T$ and discovery purity against the label budget $B$. (b2) $A_T$ against the number of tasks on D1 for CLIMF, joint retraining, ER and LightGBM. (c1) Training time per task on D2 (logarithmic axis) with the memory of each method. (c2) Membership-inference AUROC on the synthetic latents per task (0.5 is chance). Error bars, $\pm1$ s.d.; values in Table~S8.'),
 ('FigS6_reproduced_comparison.pdf', 'Reproduced comparison with published designs',
  r'Reproduced comparison with published designs on (a) D1 (EMBER2024) and (b) D2 (WinMET), measured over five seeds on the CLIMF streams. Bars give $A_T$, forgetting $F$ (lower is better), AUT macro-F1, zero-day AUROC and OSCR for CLIMF and the MalCL-style GAN replay [11], MADAR-style replay [12] and CADE-style detector [13] re-implementations. The CADE-style method is a drift detector, so only its zero-day AUROC is shown; the dashed line marks chance for AUROC. Error bars, $\pm1$ s.d.\ over seeds. Numbers are in Table~4 of the article.'),
 ('FigS7_example_timeline.pdf', 'Example incident timeline',
  r'Evidence timeline that the CLIMF assembler builds for one real evidence-destroying incident from D3 (observed, no mask). Each point is an ATT\&CK v20.1 technique placed by time, tactic order and technique; ``log” marks evidence from event logs and ``det” from detections. The filled marker is the ground-truth technique T1685 under Defense Impairment. The assembler raised the logging-disabled gap flag, which matches the true evidence loss in this incident of 64 events. Techniques other than the ground truth are candidates inferred from the remaining evidence.'),
]

def wc(s):
    return len(re.sub(r'\$[^$]*\$', 'X', s).split())

A(r'\section*{Supplementary figures}\addcontentsline{toc}{section}{Supplementary figures}')
for i, (f, short, cap) in enumerate(FIGS, 1):
    n = wc(cap)
    assert 40 <= n <= 120, (f, n)
    A(r'\begin{figure}[!htbp]\centering')
    A(r'\includegraphics[width=\textwidth,height=0.8\textheight,keepaspectratio]{figs/%s}' % f)
    A(r'\caption[%s]{%s}\label{fig:s%d}' % (short, cap, i))
    A(r'\end{figure}')
A(r'\clearpage')

A(r'\section*{Supplementary tables}\addcontentsline{toc}{section}{Supplementary tables}')

# ---------------- Table S1 ----------------
log = {int(r['Ref #']): r for r in rd(f'{LOGS}/Reference_Verification_Log.csv')}
def title_of(full):
    m = re.search(r'\(\d{4}[a-z]?\)\s*(.*)', full)
    t = m.group(1) if m else full
    # title ends at first '. ' followed by venue (In:, capital, or end)
    parts = re.split(r'\.\s+(?=In:|[A-Z0-9])', t, maxsplit=1)
    return parts[0].strip().rstrip('.')
def authors_of(full):
    a = full.split('(')[0].strip()
    first = a.split(',')[0].strip()
    yr = re.search(r'\((\d{4})', full).group(1)
    return f'{first} et al. ({yr})' if a.count(',') >= 1 else f'{first} ({yr})'

A(r'\begin{landscape}')
A(r'\scriptsize\setlength{\tabcolsep}{3pt}')
A(r'\begin{longtable}{@{}r P{4.4cm} P{4.6cm} P{3.4cm} P{3.4cm} P{3.0cm} P{1.9cm}@{}}')
A(r'\caption[Literature matrix]{Literature matrix of 35 studies from the article’s reference list (Sect.~2). G1--G3 are the research gaps of Sect.~2.6: G1, a closed-loop continual learner that rejects zero-day families at a controlled rate and learns them; G2, behaviour profiles that stay stable across polymorphic variants; G3, evidence timelines that are learned, flag evidence gaps and can be verified. Content is restricted to what the article and the Reference Verification Log state about each study.}\label{tab:s1}\\')
hdr = r'\toprule S.No & Title & Methods/Techniques & Idea used in CLIMF & Limitations & Research gaps & Citation\\\midrule'
A(hdr + r'\endfirsthead')
A(r'\multicolumn{7}{@{}l}{\emph{Table S1 continued}}\\' + hdr + r'\endhead')
A(r'\bottomrule\endfoot')
for k, (ref, meth, idea, lim, gap) in enumerate(S1R, 1):
    full = log[ref]['Full reference (Springer Basic)']
    A(' & '.join([str(k), esc(title_of(full)), esc(meth), esc(idea), esc(lim), esc(gap),
                  esc(authors_of(full)) + f' [{ref}]']) + r'\\')
A(r'\end{longtable}')
A(r'\end{landscape}')
A(r'\normalsize')

# ---------------- Table S2 ----------------
s2 = [r for r in rd(f'{PAPER}/esm_sources/ESM_TableS2_comparable_methods_S8.csv')
      if 'not in list' not in r['Ref (manuscript no.)']]
A(r'\scriptsize')
A(r'\begin{longtable}{@{}P{3.1cm} r r P{2.8cm} P{4.9cm} P{2.5cm}@{}}')
A(r'\caption[Results reported in the cited works]{Comparable methods and the results reported in the cited works (reported, on the authors’ own data; not directly comparable with the measured results of the article). ``Use” states whether a method was re-implemented on the CLIMF streams (Table~4 of the article and Fig.~S6) or is discussed in Sect.~5.6 only.}\label{tab:s2}\\')
hdr = r'\toprule Method & Ref. & Year & Venue & Headline result (reported) & Use\\\midrule'
A(hdr + r'\endfirsthead' + r'\multicolumn{6}{@{}l}{\emph{Table S2 continued}}\\' + hdr + r'\endhead\bottomrule\endfoot')
for r in s2:
    u = r['Use in S6']
    if u.startswith('Table 6: reproduced'):
        use = 'Re-implemented (article Table 4, Fig. S6)'
    elif u.startswith('Table 6: reported'):
        use = 'Reported here only'
    else:
        use = u.replace('Sect. 5.6 text only', 'Discussed in Sect. 5.6').replace(' (Table 6 row cap)', '')
    res = r['Headline reported result (label)'].replace(' (reported)', '').replace('ablation (Table 4)', 'ablation (Table 5 of the article)').replace('journal volume and pages confirmed at S8; values not used in the manuscript', 'journal volume and pages verified; values not used in the article')
    A(' & '.join(esc(x) for x in [r['Method'], r['Ref (manuscript no.)'], r['Year'], r['Venue'], res, use]).replace('(doi:', r'(doi:\allowbreak{}').replace('10.1109/', r'10.1109/\allowbreak{}') + r'\\')
A(r'\end{longtable}')

# ---------------- Table S3 ----------------
s3 = rd(f'{PAPER}/esm_sources/ESM_Table_S3_Notation.csv')
A(r'\small')
A(r'\begin{longtable}{@{}P{4.2cm} P{9.2cm} P{2.4cm}@{}}')
A(r'\caption[Notation]{Notation used in the article, in order of first use. Equation numbers refer to the article.}\label{tab:s3}\\')
hdr = r'\toprule Symbol & Meaning & First use\\\midrule'
A(hdr + r'\endfirsthead\multicolumn{3}{@{}l}{\emph{Table S3 continued}}\\' + hdr + r'\endhead\bottomrule\endfoot')
for r in s3:
    A(SYM[r['Symbol']] + ' & ' + esc(r['Meaning']) + ' & ' + esc(r['First use']) + r'\\')
A(r'\end{longtable}')

# ---------------- Table S4 provenance ----------------
prov = rd(f'{LOGS}/Data_Provenance_Log.csv')
g = defaultdict(list)
for r in prov:
    g[r['dataset']].append(r)
A(r'\scriptsize')
A(r'\setlength{\tabcolsep}{3pt}\begin{longtable}{@{}P{2.3cm} P{3.8cm} r r P{3.4cm} P{2.6cm} P{1.6cm}@{}}')
A(r'\caption[Data provenance]{Data provenance per dataset (measured from the Data Provenance Log, %d file records). Sizes are of the files as downloaded; every file carries a SHA-256 digest in the log, compared with the publisher’s checksum where one is published. Only features, recorded reports, logs and metadata were used: no sample binary was downloaded, unpacked or executed. User, host and IP fields were pseudonymised with a keyed HMAC before modelling.}\label{tab:s4}\\' % len(prov))
hdr = r'\toprule Dataset & Source & Files & Size (GB) & Checksum check & Licence & Accessed\\\midrule'
A(hdr + r'\endfirsthead\multicolumn{7}{@{}l}{\emph{Table S4 continued}}\\' + hdr + r'\endhead\bottomrule\endfoot')
for ds in sorted(g):
    rows = g[ds]
    hosts = Counter(re.sub(r'^https?://([^/]+)/?(([^/]+/[^/]+))?.*', r'\1/\3', r['url']).rstrip('/') for r in rows)
    src = '; '.join(re.sub(r'\s*\(.*$', '', h) for h, _ in hosts.most_common(2))
    size = sum(float(r['size_bytes'] or 0) for r in rows) / 1e9
    def norm(c):
        c = c.replace('_', ' ')
        if 'md5' in c: return 'Zenodo MD5 match'
        if c.startswith('no published checksum'): return 'none published; SHA-256 recorded'
        if c.startswith('per-file check'): return 'per-file SHA-256 manifest: ' + c.split(':')[1].split('(')[0].strip()
        return c
    chk = '; '.join(f'{k} ({v})' for k, v in Counter(norm(r['checksum_check']) for r in rows).most_common(3))
    lic = '; '.join(sorted(set(r['licence'].split(';')[0].split(' (signature')[0].strip() for r in rows)))
    dates = sorted(r['access_utc'][:10] for r in rows if r['access_utc'])
    dr = dates[0] if dates[0] == dates[-1] else f'{dates[0]} to {dates[-1]}'
    A(' & '.join([esc(ds.replace('_', ' ')), esc(src).replace('/', r'/\allowbreak{}'), str(len(rows)), f'{size:.2f}', esc(chk.replace('_', ' ')).replace('(sha256', r'(\allowbreak{}sha256'), esc(lic), esc(dr)]) + r'\\')
A(r'\end{longtable}')

# ---------------- Table S5 masks + crosswalk ----------------
A(r'\small')
A(r'\begin{longtable}{@{}P{3.2cm} P{8.4cm} P{4.6cm}@{}}')
A(r'\caption[Anti-forensic masks and ATT\&CK crosswalk]{(a) The four simulated anti-forensic stress masks applied to each D3 test episode (Sect.~4 of the article) and the ATT\&CK v20.1 behaviour each one imitates. (b) Crosswalk from revoked or deprecated ATT\&CK identifiers found in source data to Enterprise v20.1 (%d entries). CAPE signatures in D2 and D5 are mapped to v20.1 through %d signature entries taken from the CAPEv2 and community signature sources (full table in the repository).}\label{tab:s5}\\' % (len(rd(f"{SCHEMAS}/attack_v20.1_crosswalk_revoked.csv")), len(rd(f"{SCHEMAS}/cape_signature_to_attack_v20.1.csv"))))
A(r'\toprule \multicolumn{3}{@{}l}{(a) Masks (simulated)}\\\midrule Mask & Operation on the episode & Imitated behaviour (v20.1)\\\midrule\endfirsthead')
A(r'\multicolumn{3}{@{}l}{\emph{Table S5 continued}}\\\toprule\endhead\bottomrule\endfoot')
MASKS = [
 ('Log cleared', 'All events before a random cut point are removed.', 'T1685.005 Clear Windows Event Logs (Defense Impairment)'),
 ('Logging disabled', 'Every event of one randomly chosen log channel is removed.', 'T1685.001 Disable or Modify Windows Event Log (Defense Impairment)'),
 ('File telemetry lost', 'All file-creation and file-deletion events are removed.', 'T1070.004 File Deletion (Stealth)'),
 ('Timestomping', '20\\% of the timestamps are shifted back by 1--29 days.', 'T1070.006 Timestomp (Stealth)'),
]
for m in MASKS:
    A(f'{m[0]} & {m[1]} & {m[2]}' + r'\\')
A(r'\midrule\multicolumn{3}{@{}l}{(b) Crosswalk of revoked or deprecated identifiers to Enterprise v20.1}\\\midrule')
A(r'\end{longtable}')
cw = rd(f'{SCHEMAS}/attack_v20.1_crosswalk_revoked.csv')
A(r'\scriptsize\setlength{\tabcolsep}{3pt}')
A(r'\begin{longtable}{@{}l P{3.4cm} l P{0.1cm}|l P{3.4cm} l@{}}')
A(r'\toprule Old ID & Old name & v20.1 ID & & Old ID & Old name & v20.1 ID\\\midrule\endfirsthead')
A(r'\toprule Old ID & Old name & v20.1 ID & & Old ID & Old name & v20.1 ID\\\midrule\endhead\bottomrule\endfoot')
half = (len(cw) + 1) // 2
for i in range(half):
    a = cw[i]; b = cw[i + half] if i + half < len(cw) else None
    left = [esc(a['old_id']), esc(a['old_name']), esc(a['v20.1_id'])]
    right = [esc(b['old_id']), esc(b['old_name']), esc(b['v20.1_id'])] if b else ['', '', '']
    A(' & '.join(left + [''] + right) + r'\\')
A(r'\end{longtable}')

# ---------------- Table S6 task / zero-day / variant lists ----------------
def per_task_n(stream):
    d = json.load(open(f'{WORK}/s5_runs/{stream}_climf_seed0.json'))
    return {t['task']: t['n'] for t in d['per_task']}, d['held_out_families']
zd = defaultdict(dict)
for p in sorted(glob.glob(f'{DATA}/zero_day_lists/*.csv')):
    s, t = re.match(r'.*/(D\d)_task(\d+)\.csv', p).groups()
    rows = rd(p)
    per = (rows[0].get('task_month') or rows[0].get('quarter') or rows[0].get('half')) if rows else ''
    zd[s][int(t)] = (len(rows), sum(r['m_min_ok'] == 'True' for r in rows), per)
import pandas as pd  # noqa: E402
d3 = pd.read_parquet(f'{WORK}/streams/d3_episodes.parquet', columns=['task', 'half'])
d3n = d3.groupby('task').size().to_dict(); d3h = d3.groupby('task')['half'].first().to_dict()
d5 = {int(r['task']): (r['task_q'], int(r['n'])) for r in rd(f'{DATA}/summaries/D5_task_summary.csv')}
A(r'\scriptsize')
A(r'\begin{longtable}{@{}l r l r r r@{}}')
A(r'\caption[Task, zero-day and variant lists]{Task definitions and zero-day counts per stream (measured). ``New” counts the families (techniques on D3) that first appear in the task; ``$\geq m$” counts those with at least the minimum cluster size of samples, which are eligible for discovery. The held-out zero-day families and the variant-cluster split follow the table. Full per-task family lists are in the repository (zero\_day\_lists).}\label{tab:s6}\\')
hdr = r'\toprule Stream & Task & Period & Samples & New & New $\geq m$\\\midrule'
A(hdr + r'\endfirsthead\multicolumn{6}{@{}l}{\emph{Table S6 continued}}\\' + hdr + r'\endhead\bottomrule\endfoot')
tot = {}
for s in ['D1', 'D2', 'D3', 'D4', 'D4dyn', 'D5']:
    if s in ('D1', 'D2', 'D4', 'D4dyn'):
        nmap, _ = per_task_n(s)
    elif s == 'D3':
        nmap = d3n
    else:
        nmap = {k: v[1] for k, v in d5.items()}
    tot[s] = sum(nmap.values())
    for t in sorted(nmap):
        key = 'D3' if s == 'D3' else s
        z = zd.get(key, {}).get(t)
        if s == 'D3':
            per = d3h.get(t, '')
        elif s == 'D5':
            per = d5[t][0]
        elif z:
            per = z[2]
        elif s in ('D4', 'D4dyn'):
            per = {1: 'Jan 2022', 2: 'Apr 2022'}[t]
        else:
            per = 'first period'
        new = (str(z[0]), str(z[1])) if z else (('--', '--') if t == 1 else ('0', '0'))
        A(' & '.join(esc(x) for x in [s, t, per, f'{nmap[t]:,}', new[0], new[1]]) + r'\\')
    A(r'\midrule')
A(r'\end{longtable}')
_, h1 = per_task_n('D1'); _, h2 = per_task_n('D2')
A(r'\small\noindent\textbf{Held-out zero-day families} (withheld from all training labels by name unless the simulated analyst confirms them; a seeded 30\,\%% of the families that first appear at task $\geq2$ with at least 10 samples). D1 (%d): %s. D2 (%d): %s. D4, D4dyn and D5 have no family that meets the rule.' % (len(h1), esc(', '.join(h1)), len(h2), esc(', '.join(h2))))
A(r'\par\medskip\noindent\textbf{Variant clusters.} Within each family, samples are grouped into variant clusters by the clustering script of the repository; the clusters of each family are split 60/20/20 into training, validation and unseen test clusters, so that profile stability is measured only on variants never used in training.')
A(r'\par\medskip')

# ---------------- Table S7 full results ----------------
t3 = rd(f'{RESULTS}/s5_tables/Table3_main.csv')
A(r'\begin{landscape}')
A(r'\scriptsize\setlength{\tabcolsep}{3pt}')
A(r'\begin{longtable}{@{}l l P{3.0cm} r r r r r r r@{}}')
A(r'\caption[Main results on all streams, memory and detection]{(a) Main results on all streams (measured, mean $\pm$ s.d.\ over the seeds shown), including memory and detection AUROC. Table~3 of the article shows the D2 rows. A dash marks a metric that does not apply. Tiers R0--R3 are defined in Sect.~4 of the article.}\label{tab:s7}\\')
hdr = r'\toprule Stream & Tier & Method & $A_T$ & $F$ & AUT (F1) & Zero-day AUROC & OSCR & Det.\ AUROC & Memory (MB)\\\midrule'
A(hdr + r'\endfirsthead\multicolumn{10}{@{}l}{\emph{Table S7a continued}}\\' + hdr + r'\endhead\bottomrule\endfoot')
prev = None
for r in t3:
    if prev and r['Stream'] != prev:
        A(r'\midrule')
    prev = r['Stream']
    vals = [r['Stream'], r['Tier'], r['Method'], r['A_T'], r['F'], r['AUT (macro-F1)'], r['Zero-day AUROC'], r['OSCR'], r['Detection AUROC'], r['Memory (MB)']]
    A(' & '.join(esc(v if v else '--') for v in vals) + r'\\')
A(r'\end{longtable}')

def simple_table(rows, cols, caption, short, label, spec, rename=None):
    rename = rename or {}
    A(r'\begin{longtable}{@{}%s@{}}' % spec)
    A(r'\caption[%s]{%s}\label{%s}\\' % (short, caption, label) if label else r'\caption[%s]{%s}\\' % (short, caption))
    hdr = r'\toprule ' + ' & '.join(esc(rename.get(c, c)) for c in cols) + r'\\\midrule'
    A(hdr + r'\endfirsthead' + hdr + r'\endhead\bottomrule\endfoot')
    for r in rows:
        A(' & '.join(esc(r[c] if r[c] != '' else '--') for c in cols) + r'\\')
    A(r'\end{longtable}')

A(r'\end{landscape}')
A(r'\addtocounter{table}{-1}')
zdd = rd(f'{RESULTS}/s5_tables/ESM_TableS5_zero_day_discovery.csv')
cols = list(zdd[0].keys())
simple_table(zdd, cols[:7], r'(b) Zero-day AUROC of CLIMF’s prototype score (Eq.~7) and of baseline scores computed on the same encoder (measured).', 'Zero-day scores', None, 'l' + 'r' * 6)
A(r'\addtocounter{table}{-1}')
simple_table(zdd, [cols[0]] + cols[7:], r'(c) Discovery of zero-day candidates under budget $B$ (measured; analyst simulated): purity and ARI of confirmed candidates, input-space clustering baselines, analyst queries per task, families confirmed and tasks to discovery.', 'Discovery', None, 'l' + 'r' * 7,
             {'Discovery purity': 'Purity', 'Discovery ARI': 'ARI', 'Analyst queries / task': 'Queries/task', 'Families confirmed': 'Confirmed', 'Tasks to discovery': 'Tasks to disc.', 'k-means (input) ARI': 'k-means ARI', 'HDBSCAN (input) ARI': 'HDBSCAN ARI'})
A(r'\addtocounter{table}{-1}')
tl = rd(f'{RESULTS}/s5_tables/ESM_TableS7_timelines.csv')
for r in tl:
    r['method'] = {'climf': 'CLIMF assembler', 'detector_only': 'Detector only', 'sigma_rules': 'Sigma-style rules'}.get(r['method'], r['method'])
    r['mask'] = r['mask'].replace('_', ' ')
simple_table(tl, list(tl[0].keys()), r'(d) Evidence timelines on D3 under each simulated mask and without a mask (measured; masks simulated).', 'Timelines under masks', None, 'l l r r r r r',
             {'mask': 'Mask', 'method': 'Method', 'Gap_recall': 'Gap recall'})
A(r'\addtocounter{table}{-1}')
au = rd(f'{RESULTS}/s5_tables/ESM_TableS6_P1_audit.csv')
rows = []
for r in au:
    f = lambda k: '' if r[k + '_mean'] == '' else f"{float(r[k + '_mean']):.3f} $\\pm$ {float(r[k + '_std']):.3f}"
    rows.append({'Stream': r['stream'], 'Task': r['task'], 'Unseen to known family': f('unseen_to_known_family'),
                 'Same, conf. > 0.9': f('unseen_to_known_conf90'), 'ECE (known)': f('ece_known'),
                 'Det. MCC': f('det_mcc'), 'Det. TPR': f('det_tpr'), 'Det. FPR': f('det_fpr')})
def simple_raw(rows, cols, caption, short, spec):
    A(r'\begin{longtable}{@{}%s@{}}' % spec)
    A(r'\caption[%s]{%s}\\' % (short, caption))
    hdr = r'\toprule ' + ' & '.join(esc(c) for c in cols) + r'\\\midrule'
    A(hdr + r'\endfirsthead' + hdr + r'\endhead\bottomrule\endfoot')
    for r in rows:
        A(' & '.join((r[c] if r[c] != '' else '--') for c in cols) + r'\\')
    A(r'\end{longtable}')
simple_raw(rows, list(rows[0].keys()), r'(e) Per-task audit of the closed-world hazard (measured): share of unseen-family samples that a closed-set detector assigns to a known family, the share assigned with confidence above 0.9, calibration error on known families, and detection MCC, TPR and FPR.', 'Per-task closed-world audit', 'l r r r r r r r')

A(r'\begin{landscape}')
A(r'\addtocounter{table}{-1}')
ab = rd(f'{RESULTS}/s5_tables/Table4_ablations.csv')
rows = []
for r in ab:
    rows.append({'Claim': r['Claim'], 'Stream': r['Stream'], 'Variant': r['Variant'], 'Metric': r['Metric'],
                 'CLIMF': r['CLIMF'], 'Variant value': r['Variant_value'], 'n': r['n'],
                 '$\\Delta$ [95\\% CI]': f"{float(r['diff']):+.3f} [{float(r['ci_lo']):+.3f}, {float(r['ci_hi']):+.3f}]" if r['diff'] else '',
                 '$P_{\\mathrm{Holm}}$': f"{float(r['p_holm']):.3f}" if r['p_holm'] else ''})
A(r'\begin{longtable}{@{}P{3.2cm} l P{5.0cm} P{2.2cm} r r r r r@{}}')
A(r'\caption[Full ablation results]{(f) Full ablation results (measured; paired over seeds). $\Delta$ is variant minus CLIMF with a bootstrap 95\% confidence interval; $P_{\mathrm{Holm}}$ is the Holm-adjusted paired $P$ value. Table~5 of the article shows the main rows.}\\')
cols = list(rows[0].keys())
hdr = r'\toprule ' + ' & '.join(c if '$' in c else esc(c) for c in cols) + r'\\\midrule'
A(hdr + r'\endfirsthead' + hdr + r'\endhead\bottomrule\endfoot')
for r in rows:
    A(' & '.join((r[c] if '$' in c and r[c] else esc(r[c] if r[c] != '' else '--')) for c in cols) + r'\\')
A(r'\end{longtable}')

# ---------------- Table S8 sensitivity ----------------
s8 = rd(f'{PAPER}/esm_sources/ESM_TableS8_sensitivity.csv')
A(r'\begin{longtable}{@{}P{6.5cm} r r r r r r r r r@{}}')
A(r'\caption[Parameter sensitivity]{Parameter sensitivity on D2 (measured, five seeds per setting; plotted in Fig.~S5). $\Delta A_T$ is the change from the default setting, with the paired $P$ value and its Holm adjustment; FAR, false-alarm rate on known malware at the nominal $\alpha$.}\label{tab:s8}\\')
hdr = r'\toprule Setting & Seeds & $A_T$ & $F$ & Zero-day AUROC & Disc.\ purity & FAR & Memory (MB) & $\Delta A_T$ & $P$ / $P_{\mathrm{Holm}}$\\\midrule'
A(hdr + r'\endfirsthead' + hdr + r'\endhead\bottomrule\endfoot')
for r in s8:
    pp = '' if not r['p'] else f"{float(r['p']):.3f} / {float(r['p_holm']):.3f}"
    da = '' if not r['dA_T'] else f"{float(r['dA_T']):+.3f}"
    vals = [esc(r['setting'])] + [esc(r[c]) for c in ['seeds', 'A_T', 'F', 'zd_auroc_proto', 'disc_purity', 'far_known_malware', 'memory_mb']] + [da, pp]
    A(' & '.join(v if v else '--' for v in vals) + r'\\')
A(r'\end{longtable}')

A(r'\end{landscape}')
A(r'\end{document}')
open(os.path.join(ESM_OUT, 'esm.tex'), 'w', encoding='utf-8').write('\n'.join(L) + '\n')
print('esm.tex written', len(L), 'lines')
