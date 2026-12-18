# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Ledger replay after later tasks (Fig. 7d): copies the S4 evidence ledger, appends one entry per S5 result file
(SHA-256 of the file, path relative to the results root, label measured), verifies the chain, then re-hashes every
referenced file and counts matches. Reports append and verification overhead. Usage:
python ledger_replay.py --ledger S4_LEDGER --roots DIR [DIR ...] --out DIR
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
from climf.paths import WORK
import argparse, datetime, glob, hashlib, json, os, time

ap = argparse.ArgumentParser(); ap.add_argument("--ledger", required=True); ap.add_argument("--roots", nargs="+", required=True)
ap.add_argument("--out", required=True); a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
E = [json.loads(l) for l in open(a.ledger)]


def eh(e, prev):
    body = {k: v for k, v in e.items() if k != "entry_hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode() + bytes.fromhex(prev)).hexdigest()


def fh(p):
    s = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): s.update(b)
    return s.hexdigest()


files = sorted(p for r in a.roots for p in glob.glob(f"{r}/**/*", recursive=True) if os.path.isfile(p) and not os.path.basename(p).startswith("."))
t0 = time.time(); n0 = len(E)
for p in files:
    prev = E[-1]["entry_hash"]
    e = dict(index=len(E), timestamp_utc=datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat(), kind="result",
             payload_hash=fh(p), payload_ref=os.path.relpath(p, f"{WORK}"), task=None, label="measured", prev_hash=prev)
    e["entry_hash"] = eh(e, prev); E.append(e)
t_app = (time.time() - t0) / max(1, len(files))
out_ledger = f"{a.out}/evidence_ledger_S5.jsonl"
with open(out_ledger, "w") as f:
    for e in E: f.write(json.dumps(e) + "\n")
t1 = time.time(); prev = "0" * 64; ok = True
for e in (json.loads(l) for l in open(out_ledger)):
    if e["prev_hash"] != prev or eh(e, prev) != e["entry_hash"]: ok = False; break
    prev = e["entry_hash"]
t_ver = time.time() - t1
found = match = 0
for e in E[n0:]:
    p = os.path.join(f"{WORK}", e["payload_ref"])
    if os.path.isfile(p): found += 1; match += fh(p) == e["payload_hash"]
res = dict(entries_before=n0, entries_after=len(E), appended=len(files), chain_verifies=ok, found=found, match=match,
           append_ms_per_entry_incl_hashing=round(1000 * t_app, 2), verify_ms_total=round(1000 * t_ver, 1),
           head_hash=E[-1]["entry_hash"], label="measured")
json.dump(res, open(f"{a.out}/replay.json", "w"), indent=1); print(json.dumps(res, indent=1))
