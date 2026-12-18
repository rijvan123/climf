# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""S8 reference checks (V12): every DOI resolves in Crossref and OpenAlex, none retracted; every non-DOI URL answers;
every reference cited; numbering in order of first citation; every reference cited in Sect. 2; total <= 44;
exceptions A <= 4, B <= 5; IEEE flagship <= 3; journals >= 34 with 2-4 from IJMLC."""
from climf.paths import PAPER, WORK
import csv, json, re, sys, time, urllib.request
MS = f"{PAPER}/manuscript/"
LOG = f"{WORK}/s8/S8_Reference_Verification_Log.csv"
UA = {"User-Agent": "reference-checker/1.0"}
def get(u, js=True):
    req = urllib.request.Request(u, headers=UA)
    with urllib.request.urlopen(req, timeout=40) as r:
        return json.load(r) if js else r.status
rows = list(csv.DictReader(open(LOG, encoding="utf-8")))
res = []; ok = True
def check(name, cond, detail=""):
    global ok
    ok &= bool(cond); res.append(f"{'PASS' if cond else 'FAIL'}  {name}  {detail}")
# 1. DOIs and URLs
bad = []
for r in rows:
    d = r["DOI / URL"]
    try:
        if d.startswith("10."):
            c = get(f"https://api.crossref.org{WORK}s/" + d)["message"]
            o = get(f"https://api.openalex.org{WORK}s/doi:" + d)
            if o.get("is_retracted") or any(u.get("type") in ("retraction", "withdrawal") for u in c.get("update-to", [])):
                bad.append(f"{r['Ref #']} retracted")
        else:
            try: get(d, js=False)
            except urllib.error.HTTPError as e:
                if e.code not in (403,): raise   # 403 = site refuses scripted clients; checked by hand (see log)
        time.sleep(0.2)
    except Exception as e:
        bad.append(f"{r['Ref #']} {d}: {e}")
check("every DOI resolves (Crossref+OpenAlex), every URL answers, none retracted", not bad, "; ".join(bad))
# 2-4. citations
order = ["abstract", "s1_introduction", "s2_related", "s3_method", "s4_experiments", "s5_results", "s6_limitations",
         "s7_conclusion", "backmatter"]
txt = ""
for f in order:
    t = open(MS + f"sections/{f}.tex").read()
    for tf in re.findall(r"\\input\{(tables/[^}]*)\}", t):
        t = t.replace(f"\\input{{{tf}}}", open(MS + tf + ("" if tf.endswith(".tex") else ".tex")).read())
    txt += t
seen = []
for m in re.finditer(r"\\cite\{([^}]*)\}", txt):
    for k in m.group(1).split(","):
        k = k.strip(); seen.append(k) if k not in seen else None
bib = re.findall(r"\\bibitem\{([^}]*)\}", open(MS + "references.tex").read())
check("every reference cited", set(bib) <= set(seen), str(sorted(set(bib) - set(seen))))
check("every citation has a reference", set(seen) <= set(bib), str(sorted(set(seen) - set(bib))))
check("numbering in order of first appearance", bib == seen[:len(bib)])
s2 = open(MS + "sections/s2_related.tex").read()
s2c = {k.strip() for m in re.finditer(r"\\cite\{([^}]*)\}", s2) for k in m.group(1).split(",")}
check("every reference cited inside Sect. 2", set(bib) <= s2c, str(sorted(set(bib) - s2c)))
check("total <= 44", len(bib) <= 44, f"n={len(bib)}")
# 5. composition
idx = [r["Index & quartile"] for r in rows]
A = sum("Exception A" in i or "exception A" in i for i in idx)
B = sum("Exception B" in i or "exception B" in i for i in idx)
F = sum("IEEE flagship" in i for i in idx)
J = sum("journal" in i.split(";")[0].lower() for i in idx)
I = sum("IJMLC" in i for i in idx)
check("exceptions A <= 4", A <= 4, f"A={A}"); check("exceptions B <= 5", B <= 5, f"B={B}")
check("IEEE flagship conferences <= 3", F <= 3, f"F={F}")
check("SCIE/Scopus journal articles >= 34", J >= 34, f"J={J}"); check("IJMLC papers 2-4", 2 <= I <= 4, f"IJMLC={I}")
check("log covers every reference", len(rows) == len(bib))
print("\n".join(res)); print("ALL PASS" if ok else "SOME CHECKS FAILED"); sys.exit(0 if ok else 1)
