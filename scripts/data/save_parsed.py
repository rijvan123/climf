# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Copy compact parsed arrays and metadata to the project folder (compressed), with SHA-256 manifest.
Author: Rijvan Beg, SRM University-AP."""
from climf.paths import WORK
import hashlib, os, sys, shutil, glob
import numpy as np, pandas as pd
O = f"{WORK}/parsed_compact"; os.makedirs(O, exist_ok=True)
items = sys.argv[1:]
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 22), b""): h.update(b)
    return h.hexdigest()
for it in items:
    if it.endswith(".npy"):
        X = np.load(it, mmap_mode="r"); step = max(1, int(300 * 2**20 // (X.shape[1] * 4)))  # parts below the folder's file-size limit
        for k, i in enumerate(range(0, len(X), step)):
            out = f"{O}/{os.path.basename(it)[:-4]}.part{k:02d}.npz"; np.savez_compressed(out, X=np.asarray(X[i:i + step]), start=i)
            with open(f"{O}/MANIFEST_sha256.txt", "a") as f: f.write(f"{sha(out)}  {os.path.basename(out)}  {os.path.getsize(out)}\n")
        print("saved", it, k + 1, "parts", flush=True); continue
    elif it == "d1_meta":
        out = f"{O}/d1_meta.parquet"; pd.read_parquet(f"{WORK}/streams/d1_meta.parquet").drop(columns=["imports"]).to_parquet(out, compression="zstd")
    elif it == "d3_events":
        out = f"{O}/d3_events.parquet"
        pd.concat([pd.read_parquet(f) for f in glob.glob(f"{WORK}/parsed/d3/events/*.parquet")], ignore_index=True).to_parquet(out, compression="zstd")
    else:
        out = f"{O}/{os.path.basename(it)}"; shutil.copy(it, out)
    with open(f"{O}/MANIFEST_sha256.txt", "a") as f: f.write(f"{sha(out)}  {os.path.basename(out)}  {os.path.getsize(out)}\n")
    print("saved", out, os.path.getsize(out) // 2**20, "MB", flush=True)
