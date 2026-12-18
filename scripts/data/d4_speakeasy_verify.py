# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Verify every Speakeasy report against the Hugging Face tree (git blob SHA-1, or LFS oid), write a
SHA-256 manifest and one provenance row for the manifest. Author: Rijvan Beg, SRM University-AP."""
from climf.paths import LOGS, WORK
import hashlib, os, sys, csv
from huggingface_hub import HfApi
from climf.provenance import log_file
R = f"{WORK}/raw/d4/quovadis-speakeasy"; repo = "dtrizna/quovadis-speakeasy"
api = HfApi(); info = api.dataset_info(repo); rev = info.sha
tree = {e.path: e for e in api.list_repo_tree(repo, repo_type="dataset", recursive=True, revision=rev) if hasattr(e, "blob_id")}
man = f"{LOGS}/D4_speakeasy_sha256_manifest.csv"; ok = bad = 0
with open(man, "w", newline="") as f:
    w = csv.writer(f); w.writerow(["path", "size", "sha256", "check"])
    for p, e in sorted(tree.items()):
        fp = os.path.join(R, p)
        if not os.path.exists(fp): w.writerow([p, "", "", "MISSING"]); bad += 1; continue
        b = open(fp, "rb").read(); s = hashlib.sha256(b).hexdigest()
        if e.lfs: c = "lfs_oid_match" if s == e.lfs.sha256 else "MISMATCH"
        else: c = "git_blob_sha1_match" if hashlib.sha1(b"blob %d\0" % len(b) + b).hexdigest() == e.blob_id else "MISMATCH"
        ok += c.endswith("match"); bad += not c.endswith("match"); w.writerow([p, len(b), s, c])
ms = hashlib.sha256(open(man, "rb").read()).hexdigest()
log_file("D4_QuoVadis_speakeasy", f"https://huggingface.co/datasets/{repo} (revision {rev})", f"{len(tree)} files; manifest D4_speakeasy_sha256_manifest.csv",
         sum(os.path.getsize(os.path.join(R, p)) for p in tree if os.path.exists(os.path.join(R, p))), ms,
         f"per-file check: {ok} match, {bad} mismatch/missing (manifest sha256 given)", "Apache-2.0")
print("revision", rev, "files", len(tree), "ok", ok, "bad", bad)
