# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
from climf.paths import WORK
import json, sys, time, urllib.request, urllib.parse
def get(u):
    for k in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "climf-checks/1.0"}), timeout=40) as r:
                return json.load(r)
        except Exception as e:
            time.sleep(4 * (k + 1)); err = e
    raise err
names = sys.argv[1:]
out = []
for n in names:
    d = get("https://api.openalex.org/authors?search=" + urllib.parse.quote(n) + "&per-page=5&sort=works_count:desc")
    for a in d["results"][:3]:
        inst = [i["display_name"] + " (" + (i.get("country_code") or "") + ")" for i in (a.get("last_known_institutions") or [])]
        aid = a["id"].split("/")[-1]
        w = get(f"https://api.openalex.org{WORK}s?filter=author.id:{aid},from_publication_date:2025-01-01&per-page=200&select=id,title,publication_year,authorships")
        coauth = set()
        for x in w["results"]:
            for au in x["authorships"]:
                coauth.add(au["author"]["display_name"])
        beg = sorted(c for c in coauth if "beg" == c.split()[-1].lower() or "rijvan" in c.lower())
        rec = dict(query=n, name=a["display_name"], openalex=aid, orcid=a.get("orcid"), works=a["works_count"], inst=inst,
                   works_2025_26=w["meta"]["count"], topics=[t["display_name"] for t in (a.get("topics") or [])[:3]], beg_coauthor=beg,
                   sample=[x["title"] for x in w["results"][:2]])
        out.append(rec); print(json.dumps(rec)[:700]); time.sleep(1)
json.dump(out, open(f"{WORK}/paper_build/reviewers_openalex.json", "w"), indent=1)
