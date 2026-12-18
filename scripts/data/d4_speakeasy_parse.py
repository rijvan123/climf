# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""D4 Quo Vadis Speakeasy reports aggregated per sha256 (all entry points and threads): API counts,
API 3-grams, entry-point count, file-access count, error flag. Reads JSON only.
Usage: python -I d4_speakeasy_parse.py <root> <out.parquet>. Author: Rijvan Beg, SRM University-AP."""
import collections, glob, json, os, sys, time
import pandas as pd
root, out = sys.argv[1], sys.argv[2]; t0 = time.time(); rows = []; bad = 0
for split, sub in (("train", "windows_emulation_trainset"), ("test", "windows_emulation_testset")):
    for f in glob.glob(f"{root}/{sub}/report_*/**/*.json", recursive=True):
        cat = f.split(f"{sub}/report_")[1].split("/")[0]
        try:
            eps = json.load(open(f))
        except Exception:
            bad += 1; continue
        if isinstance(eps, dict): eps = eps.get("entry_points", [])
        api = collections.Counter(); tri = collections.Counter(); fa = 0; err = 0
        for e in eps:
            seq = [str(x.get("api_name", "")).split(".")[-1] for x in e.get("apis") or []]
            api.update(seq); tri.update(">".join(seq[i:i + 3]) for i in range(len(seq) - 2))
            fa += len(e.get("file_access") or []); err += int(bool(e.get("error")))
        rows.append(dict(sha256=os.path.basename(f)[:-5], split=split, category=cat, n_entry_points=len(eps), n_api=sum(api.values()),
                         api=json.dumps(dict(api.most_common(300))), tri=json.dumps(dict(tri.most_common(200))),
                         file_access=fa, errors=err))
D = pd.DataFrame(rows); D.to_parquet(out)
print(json.dumps(dict(reports=len(D), unreadable=bad, by=D.groupby(["split", "category"]).size().to_dict().__repr__(), seconds=round(time.time() - t0))))
