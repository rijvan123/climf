# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""D5 Avast-CTU reduced CAPEv2 reports: read the nested zip as a stream (no extraction to disk),
keep static PE features, imports, behaviour-summary counts and resolved APIs; join public labels.
Usage: python -I d5_parse.py <download.zip> <out.parquet>. Author: Rijvan Beg, SRM University-AP."""
import io, json, sys, zipfile, time
import pandas as pd
src, out = sys.argv[1], sys.argv[2]; t0 = time.time()
z = zipfile.ZipFile(src)
labels = pd.read_csv(io.BytesIO(z.read("public_labels.csv")))
inner = zipfile.ZipFile(z.open("public_small_reports.zip"))
rows, skipped = [], []
KEYS = ["files", "read_files", "write_files", "delete_files", "keys", "read_keys", "write_keys", "delete_keys",
        "executed_commands", "resolved_apis", "mutexes", "created_services", "started_services"]
for info in inner.infolist():
    if info.is_dir(): continue
    if not info.filename.endswith(".json"): skipped.append(info.filename); continue
    d = json.loads(inner.read(info))
    pe = (d.get("static") or {}).get("pe") or {}
    summ = ((d.get("behavior") or {}).get("summary")) or {}
    imps = []
    for blk in pe.get("imports") or []:
        dll = str(blk.get("dll", "")).lower()
        imps += [f"{dll}:{x.get('name')}" for x in blk.get("imports") or [] if x.get("name")]
    secs = pe.get("sections") or []
    s = {k: len(summ.get(k) or []) for k in KEYS}
    s["resolved_apis_list"] = sorted(set(summ.get("resolved_apis") or []))[:500]
    rows.append(dict(sha256=info.filename.rsplit("/", 1)[-1][:-5], imphash=pe.get("imphash"),
                     sections="|".join(str(x.get("name")) for x in secs),
                     section_entropy="|".join(str(x.get("entropy")) for x in secs),
                     pe_timestamp=pe.get("timestamp"), imports="|".join(imps[:3000]), summary=json.dumps(s)))
D = pd.DataFrame(rows).merge(labels, on="sha256", how="left")
D.to_parquet(out)
print(json.dumps(dict(reports=len(D), labelled=int(D.classification_family.notna().sum()), skipped_non_json=skipped,
                      families=D.classification_family.value_counts().to_dict(), date_min=str(D.date.min()),
                      date_max=str(D.date.max()), seconds=round(time.time() - t0))))
