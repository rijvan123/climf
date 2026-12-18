# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""D3 Splunk attack_data: index descriptors, techniques, Windows-log LFS pointers.
Author: Rijvan Beg, SRM University-AP."""
from climf.paths import SCHEMAS, WORK
import os, glob, yaml, json, re, csv, sys
ROOT = f"{WORK}/raw/d3/attack_data"
cw = {r["old_id"]: r["v20.1_id"] for r in csv.DictReader(open(f"{SCHEMAS}/attack_v20.1_crosswalk_revoked.csv"))}
active = {r["id"]: r for r in csv.DictReader(open(f"{SCHEMAS}/attack_v20.1_techniques.csv"))}
AF = {"T1685.005", "T1685.001", "T1685", "T1690", "T1070.004", "T1070.006"}
rows = []
for y in glob.glob(f"{ROOT}/datasets/**/*.yml", recursive=True):
    if y.endswith("TEMPLATE.yml"): continue
    try: d = yaml.safe_load(open(y))
    except Exception as e: continue
    if not isinstance(d, dict) or "datasets" not in d: continue
    techs = [str(t).strip() for t in (d.get("mitre_technique") or [])]
    techs20 = sorted({cw.get(t, t) for t in techs if re.match(r"^T\d{4}(\.\d{3})?$", cw.get(t, t))})
    for ds in d.get("datasets") or []:
        if not isinstance(ds, dict): continue
        p = (ds.get("path") or "").lstrip("/")
        st = str(ds.get("sourcetype") or ""); src = str(ds.get("source") or "")
        win = "WinEventLog" in st or "WinEventLog" in src
        fp = os.path.join(ROOT, p); oid = size = None
        if os.path.exists(fp):
            h = open(fp, "rb").read(300).decode("utf8", "ignore")
            m = re.search(r"oid sha256:([0-9a-f]{64})\s+size (\d+)", h)
            if m: oid, size = m.group(1), int(m.group(2))
        rows.append(dict(descriptor=os.path.relpath(y, ROOT), id=d.get("id"), date=str(d.get("date")),
                         category=os.path.relpath(y, ROOT).split("/")[1], techniques_raw="|".join(techs),
                         techniques_v20_1="|".join(techs20),
                         unknown_ids="|".join(t for t in techs20 if t not in active),
                         anti_forensic=int(bool(set(techs20) & AF)),
                         log_path=p, sourcetype=st, source=src, windows=int(win), lfs_oid=oid, lfs_size=size))
import pandas as pd
df = pd.DataFrame(rows)
os.makedirs(f"{WORK}/parsed/d3", exist_ok=True)
df.to_parquet(f"{WORK}/parsed/d3/descriptor_index.parquet")
desc = df.groupby("descriptor").agg(date=("date", "first"), techs=("techniques_v20_1", "first"),
                                    win=("windows", "max"), af=("anti_forensic", "max"))
w = df[(df.windows == 1) & df.lfs_oid.notna()]
print("descriptors", len(desc), "| with Windows logs", int(desc.win.sum()),
      "| Windows log files", len(w), "| bytes", int(w.drop_duplicates("lfs_oid").lfs_size.sum()))
print("unique techniques (v20.1)", len({t for s in desc.techs for t in s.split("|") if t}))
print("anti-forensic descriptors (any)", int(desc.af.sum()), "| with Windows logs", int(desc[(desc.af == 1) & (desc.win == 1)].shape[0]))
print("date range", desc.date.min(), desc.date.max())
print("unknown (not active v20.1) ids:", sorted({u for s in df.unknown_ids for u in s.split("|") if u})[:30])
