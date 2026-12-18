# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
from climf.paths import LOGS, WORK
import json, re, time, urllib.request, urllib.parse, pandas as pd, sys
UA = {"User-Agent": "reference-check/1.0 (mailto:noreply@example.org)"}
def get(u):
    for i in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=40) as r: return json.load(r)
        except Exception as e: err = str(e); time.sleep(2)
    return {"_error": err}
r = pd.read_csv(f"{LOGS}/Reference_Verification_Log_S1.csv")
out = []
for _, x in r.iterrows():
    n, ref, d = int(x.iloc[0]), x.iloc[1], str(x.iloc[2])
    row = dict(n=n, ref=ref, doi=d)
    if d.startswith("10."):
        c = get(f"https://api.crossref.org{WORK}s/" + urllib.parse.quote(d))
        m = c.get("message", {}) if "message" in c else {}
        row.update(cr_ok="_error" not in c, cr_title=(m.get("title") or [""])[0], cr_container=(m.get("container-title") or [""])[0],
                   cr_volume=m.get("volume"), cr_issue=m.get("issue"), cr_page=m.get("page"), cr_article=m.get("article-number"),
                   cr_year=(m.get("published-print") or m.get("published-online") or m.get("issued") or {}).get("date-parts", [[None]])[0][0],
                   cr_year_issued=(m.get("issued") or {}).get("date-parts", [[None]])[0][0],
                   cr_authors="; ".join(f"{a.get('family','')} {a.get('given','')}".strip() for a in m.get("author", [])),
                   cr_nauth=len(m.get("author", [])), cr_updates=json.dumps(m.get("update-to") or m.get("relation", {}).get("is-retracted-by") or ""),
                   cr_type=m.get("type"))
        o = get(f"https://api.openalex.org{WORK}s/https://doi.org/" + d)
        row.update(oa_ok="_error" not in o, oa_retracted=o.get("is_retracted"), oa_title=o.get("title"), oa_year=o.get("publication_year"),
                   oa_source=((o.get("primary_location") or {}).get("source") or {}).get("display_name"), oa_cited=o.get("cited_by_count"))
    out.append(row); print(n, row.get("cr_ok"), row.get("oa_retracted"), file=sys.stderr)
pd.DataFrame(out).to_csv("crossref_openalex.csv", index=False)
