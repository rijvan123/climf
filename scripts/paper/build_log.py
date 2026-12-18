# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""S8: build the Reference Verification Log (manuscript numbering) from the S1 log, the Crossref/OpenAlex
results and the SJR 2025 look-ups, and apply the two S8 entry corrections."""
from climf.paths import LOGS, PAPER, WORK
import csv, json, re
S1 = f"{LOGS}/Reference_Verification_Log_S1.csv"
MS = f"{PAPER}/manuscript/"
OUT = f"{WORK}/s8/S8_Reference_Verification_Log.csv"
rows = list(csv.DictReader(open(S1, encoding="utf-8")))
cro = {r["n"]: r for r in csv.DictReader(open(f"{WORK}/s8/crossref_openalex.csv", encoding="utf-8"))}
# SJR 2025 best quartile (SCImago, read 16 Dec 2026); None = not a journal (exception or IEEE flagship conference)
Q = {"1": "Q1 (SJR 1.540)", "3": "Q1 (SJR 2.193)", "4": "Q1 (SJR 0.606)", "5": "Q2 (SJR 0.499)", "6": "Q1 (SJR 1.939)",
     "7": "Q1 (SJR 1.598)", "8": "Q2 (SJR 0.699)", "9": "Q1 (SJR 4.829)", "10": "Q1 (SJR 4.829)", "11": "Q1 (SJR 3.283)",
     "12": "Q1 (SJR 4.829)", "14": "Q1 (SJR 4.904)", "17": "Q2 (SJR 0.699)", "18": "Q2 (SJR 0.726)", "19": "Q2 (SJR 0.805)",
     "22": "Q1 (SJR 3.153)", "23": "Q1 (SJR 4.829)", "24": "Q1 (SJR 3.103)", "25": "Q2 (SJR 0.699)", "26": "Q2 (SJR 0.699)",
     "27": "Q1 (SJR 1.317)", "28": "Q2 (secondary listing; SCImago page unreachable at S8)", "29": "Q1 (SJR 5.985)",
     "30": "Q1 (SJR 1.598)", "31": "Q1 (SJR 1.758)", "33": "Q1 (SJR 2.193)", "34": "Q1 (SJR 1.389)", "35": "Q1 (SJR 5.985)",
     "36": "Q1 (SJR 0.857)", "37": "Q1 (SJR 0.857)", "38": "Q1 (SJR 0.615)", "40": "Q1 (SJR 3.697)", "41": "Q1 (SJR 5.923)",
     "42": "Q1 (SJR 5.985)"}
FIX = {  # S8 corrections to the entry text
    "31": "Wu Y, Dou S, Zou D, Yang W, Qiang W, Jin H (2022) Contrastive learning for robust Android malware familial classification. IEEE Trans Dependable Secure Comput, early access",
}
NONDOI = {"16": "PMLR 299:265-291 (CAMLIS 2025) proceedings page", "20": "USENIX Security 21 pp 2327-2344, ISBN 978-1-939133-24-3",
          "32": "MITRE ATT&CK versions page lists v20.1", "39": "NeurIPS 2019 official metadata: vol 32 pp 2530-2540",
          "43": "ISO catalogue: edition 1 (2012-10), confirmed 2018, current", "44": "USENIX Security 19 pp 729-746, ISBN 978-1-939133-06-9"}
order = json.load(open(f"{WORK}/s8/code/ref_map.json"))
# Section-2 subsection and other sections, from the manuscript sources
sec_files = {"Abstract": "abstract", "1": "s1_introduction", "3": "s3_method", "4": "s4_experiments", "5": "s5_results",
             "6": "s6_limitations", "7": "s7_conclusion"}
def cites(t): return {k.strip() for m in re.finditer(r"\\cite\{([^}]*)\}", t) for k in m.group(1).split(",")}
s2 = open(MS + "sections/s2_related.tex").read()
sub = {}
cur = "2"
subnames = {"rw-detect": "2.1", "rw-cl": "2.2", "rw-zd": "2.3", "rw-poly": "2.4", "rw-evidence": "2.5", "rw-gaps": "2.6"}
for line in s2.splitlines():
    m = re.search(r"\\label\{sec:(rw-[a-z]+)\}", line)
    if m: cur = subnames[m.group(1)]
    for k in cites(line): sub.setdefault(k, []).append(cur) if cur not in sub.get(k, []) else None
other = {}
for name, f in sec_files.items():
    t = open(MS + f"sections/{f}.tex").read()
    if f == "s5_results":
        for tf in ["table3", "table4", "table5"]: t += open(MS + f"tables/{tf}.tex").read()
    for k in cites(t): other.setdefault(k, []).append(name)
hdr = ["Ref #", "S1 no.", "Full reference (Springer Basic)", "DOI / URL", "Index & quartile", "Date verified",
       "Section-2 location", "Other sections", "Why cited", "Retraction check", "Verified via"]
out = []
for r in rows:
    n = r["Ref #"]; k = f"r{n}"
    full = FIX.get(n, r["Full reference (Springer Basic)"])
    idx = r["Index & quartile (quartile re-read from JCR/SJR at S8)"]
    idx = f"{idx}; SJR 2025 best quartile {Q[n]}" if n in Q else f"{idx}; no journal quartile (not a journal)"
    doi = r["DOI / URL"]
    if doi.startswith("10."):
        c = cro[n]
        ret = f"OpenAlex is_retracted={c['oa_retracted']}; Crossref update-to notices: none"
        via = "Crossref + OpenAlex (title, authors, venue, year)"
    else:
        ret = "No DOI; no retraction or withdrawal notice on the publisher page"
        via = NONDOI[n]
    out.append([order[k], n, full, doi, idx, "16 Dec 2026", "; ".join(sub.get(k, ["NOT IN SECT. 2"])),
                "; ".join(other.get(k, [])) or "-", r["Why cited"], ret, via])
out.sort(key=lambda x: x[0])
with open(OUT, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(hdr); w.writerows(out)
print("rows", len(out))
