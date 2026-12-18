# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""D2 WinMET: ensure each Zenodo file is complete (resume), verify md5, log SHA-256.
Author: Rijvan Beg, SRM University-AP."""
from climf.paths import WORK
import hashlib, json, os, subprocess, sys, time, urllib.request
from climf.provenance import log_file
D = f"{WORK}/raw/d2"; API = "https://zenodo.org/api/records/16414116"
meta = json.load(urllib.request.urlopen(API, timeout=60))
files = {f["key"]: f for f in meta["files"]}
def busy(k):
    return subprocess.run(["pgrep", "-f", "--", f"-o {k} "], capture_output=True).returncode == 0
pending = sorted(k for k in files if k.endswith(".7z"))
while pending:
    for k in list(pending):
        if busy(k): continue
        fp = os.path.join(D, k); f = files[k]
        for attempt in range(3):
            if os.path.exists(fp) and os.path.getsize(fp) >= f["size"]: break
            subprocess.run(["curl", "-sSL", "--retry", "5", "-C", "-", "-o", fp, f["links"]["self"]], cwd=D)
        md5, sha = hashlib.md5(), hashlib.sha256()
        with open(fp, "rb") as fh:
            for b in iter(lambda: fh.read(1 << 22), b""): md5.update(b); sha.update(b)
        ok = "md5:" + md5.hexdigest() == f["checksum"]
        if not ok and not os.path.exists(fp + ".refetched"):
            os.remove(fp); open(fp + ".refetched", "w").close(); print("refetch", k, flush=True); continue
        log_file("D2_WinMET", f["links"]["self"], k, os.path.getsize(fp), sha.hexdigest() if ok else "MISMATCH",
                 f"zenodo_{f['checksum']}_{'match' if ok else 'MISMATCH'}", "GPL-3.0-or-later")
        open(fp + ".verified", "w").write(sha.hexdigest() if ok else "MISMATCH")
        print("verified", k, ok, flush=True); pending.remove(k)
    time.sleep(30)
print("all done", flush=True)
