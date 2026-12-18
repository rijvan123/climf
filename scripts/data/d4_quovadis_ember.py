# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""D4 Quo Vadis EMBER features: verify LFS oids, log provenance, build arrays.
Author: Rijvan Beg, SRM University-AP. Reads only .npy/.txt files (no binaries)."""
from climf.paths import WORK
import hashlib, json, os, sys
import numpy as np, pandas as pd
from climf.provenance import log_file

ROOT = f"{WORK}/raw/d4/quovadis-ember"; OUT = f"{WORK}/parsed/d4"
REPO = "https://huggingface.co/datasets/dtrizna/quovadis-ember/resolve/main/"
tree = {x["path"]: x for x in json.load(open(f"{WORK}/hf_quovadis-ember.json")) if x["type"] == "file"}

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()

rows, feats = [], []
for path, meta in (sorted(tree.items()) if os.environ.get("LOG","0")=="1" else []):
    fp = os.path.join(ROOT, path); s = sha(fp)
    oid = (meta.get("lfs") or {}).get("oid")
    check = ("match_lfs_oid" if s == oid else "MISMATCH") if oid else "git_blob(no_lfs_oid)"
    log_file("D4_QuoVadis_ember", REPO + path, path, os.path.getsize(fp), s, check, "Apache-2.0")
for split in ["train", "test"]:
    for cat in sorted(os.listdir(os.path.join(ROOT, split))):
        d = os.path.join(ROOT, split, cat)
        X = np.load(os.path.join(d, "features.npy"))
        hs = pd.read_csv(os.path.join(d, "hashes.txt"), header=None, names=["idx", "sha256"])
        err = set()
        if os.path.getsize(os.path.join(d, "errors.log")):
            err = {int(l.split(",")[0]) for l in open(os.path.join(d, "errors.log")) if l.strip()}
        hs = hs[~hs.idx.isin(err)]
        hs = hs[[bool(np.any(X[i])) for i in hs.idx]]
        keep = hs.idx.values
        feats.append(X[keep])
        rows.append(pd.DataFrame({"sha256": hs.sha256.values, "split": split,
                                  "task": 0 if split == "train" else 1,
                                  "month": "2022-01" if split == "train" else "2022-04",
                                  "category": cat, "label": int(cat != "benign")}))
        print(split, cat, X.shape, len(hs), "err", len(err), "kept", len(keep), flush=True)
X = np.concatenate(feats).astype(np.float32); M = pd.concat(rows, ignore_index=True)
np.save(f"{OUT}/quovadis_ember_X.npy", X); M.to_parquet(f"{OUT}/quovadis_ember_meta.parquet")
print("total", X.shape, M.label.mean())
