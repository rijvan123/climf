# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Static text extraction of CAPE signature name -> ATT&CK IDs (never imports or runs the files),
then crosswalk to ATT&CK v20.1. Author: Rijvan Beg, SRM University-AP."""
from climf.paths import SCHEMAS
import ast, glob, re, csv, sys, json
ROOT = sys.argv[1]; OUT = sys.argv[2]
S2 = f"{SCHEMAS}"
cw = {r["old_id"] if "old_id" in r else r[list(r)[0]]: r for r in csv.DictReader(open(f"{S2}/attack_v20.1_crosswalk_revoked.csv"))}
valid = {r["id"] for r in csv.DictReader(open(f"{S2}/attack_v20.1_techniques.csv"))}
rows = []
for f in glob.glob(f"{ROOT}/**/signatures/**/*.py", recursive=True):
    src = open(f, errors="ignore").read()
    try:
        tree = ast.parse(src)
    except SyntaxError:
        continue
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            name, ttps = None, []
            for b in node.body:
                if isinstance(b, ast.Assign) and len(b.targets) == 1 and isinstance(b.targets[0], ast.Name):
                    k = b.targets[0].id
                    try:
                        v = ast.literal_eval(b.value)
                    except Exception:
                        continue
                    if k == "name" and isinstance(v, str): name = v
                    if k == "ttps" and isinstance(v, (list, tuple)): ttps = [str(x) for x in v]
            if name:
                rows.append((name, ttps, f.split(ROOT)[-1]))
print("signatures", len(rows), "with ttps", sum(1 for r in rows if r[1]))
print(list(cw.items())[:1])
out = []
for name, ttps, path in rows:
    mapped = []
    for t in ttps:
        t = t.strip().upper()
        if not re.match(r"^T\d{4}(\.\d{3})?$", t):
            continue  # MBC or non-ATT&CK ids skipped
        v = cw[t]["v20.1_id"] if t in cw else t
        if v in valid: mapped.append(v)
        elif v.split(".")[0] in valid: mapped.append(v.split(".")[0])
    out.append(dict(signature=name, ttps_raw="|".join(ttps), ttps_v20_1="|".join(sorted(set(mapped))), source=path))
with open(OUT, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(out[0])); w.writeheader(); w.writerows(out)
print("written", OUT, "mapped", sum(1 for o in out if o["ttps_v20_1"]))
