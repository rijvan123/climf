# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Data Provenance Log and evidence ledger helpers (Eq. 14).
Author: Rijvan Beg, SRM University-AP."""
from climf.paths import LOGS, WORK
import csv, datetime, fcntl, hashlib, json, os

LOG = f"{LOGS}/Data_Provenance_Log.csv"
LEDGER = f"{LOGS}/evidence_ledger.jsonl"
FIELDS = ["dataset", "url", "file", "size_bytes", "sha256", "checksum_check", "licence", "access_utc"]


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


import threading
_TLOCK = threading.Lock()
LOCKFILE = f"{WORK}/locks/ledger.lock"  # local-disk lock: flock is not reliable on the project network mount


def ledger_append(kind, payload_hash, payload_ref, label="observed", task=None):
    os.makedirs(os.path.dirname(LEDGER), exist_ok=True); os.makedirs(os.path.dirname(LOCKFILE), exist_ok=True)
    with _TLOCK, open(LOCKFILE, "a") as lk, open(LEDGER, "a+") as f:
        fcntl.flock(lk, fcntl.LOCK_EX)
        f.seek(0); lines = f.read().splitlines()
        prev = json.loads(lines[-1])["entry_hash"] if lines else "0" * 64
        e = dict(index=len(lines), timestamp_utc=_now(), kind=kind, payload_hash=payload_hash,
                 payload_ref=payload_ref, task=task, label=label, prev_hash=prev)
        canon = json.dumps({k: v for k, v in e.items()}, sort_keys=True, separators=(",", ":"))
        e["entry_hash"] = hashlib.sha256(canon.encode() + bytes.fromhex(prev)).hexdigest()
        f.write(json.dumps(e) + "\n"); f.flush(); os.fsync(f.fileno())
        fcntl.flock(lk, fcntl.LOCK_UN)
    return e["entry_hash"]


def log_file(dataset, url, fname, size, sha, check, licence):
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    new = not os.path.exists(LOG)
    with open(LOG, "a", newline="") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        w = csv.writer(f)
        if new:
            w.writerow(FIELDS)
        w.writerow([dataset, url, fname, size, sha, check, licence, _now()])
        fcntl.flock(f, fcntl.LOCK_UN)
    if sha != "MISMATCH":
        ledger_append("input_file", sha, f"{dataset}/{fname}")


def verify_ledger(path=LEDGER):
    prev = "0" * 64
    for line in open(path):
        e = json.loads(line); h = e.pop("entry_hash")
        if e["prev_hash"] != prev:
            return False
        canon = json.dumps(e, sort_keys=True, separators=(",", ":"))
        if hashlib.sha256(canon.encode() + bytes.fromhex(prev)).hexdigest() != h:
            return False
        prev = h
    return True
