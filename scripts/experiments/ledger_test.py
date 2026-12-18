# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Ledger replay and tamper tests for the hash-chained evidence ledger (Eq. 14). Labels: measured.
Replay: re-verify the chain and re-hash every artefact the ledger points to that is still on disk.
Tamper: on in-memory copies, apply seeded edits (field edit, deletion, insertion of a forged entry with a
recomputed own hash, swap of two entries, payload substitution, tail truncation) and record whether verification
fails and the first index reported. Tail truncation is only detectable against an externally anchored head hash,
which is tested separately.
Usage: python ledger_test.py --ledger PATH --seed 0 --trials 1000 --out DIR
Author: Rijvan Beg, Dept. of CSE, SRM University-AP."""
from climf.paths import WORK
import argparse, copy, hashlib, json, os, time
import numpy as np

ap = argparse.ArgumentParser(); ap.add_argument("--ledger", required=True); ap.add_argument("--seed", type=int, default=0)
ap.add_argument("--trials", type=int, default=1000); ap.add_argument("--out", required=True)
ap.add_argument("--roots", nargs="*", default=[f"{WORK}/raw", f"{WORK}/project_s4"])
a = ap.parse_args(); rng = np.random.default_rng(a.seed); t0 = time.time()
E = [json.loads(l) for l in open(a.ledger)]


def h(e, prev):
    body = {k: v for k, v in e.items() if k != "entry_hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode() + bytes.fromhex(prev)).hexdigest()


def verify(L, anchor=None):
    """Returns (ok, first_bad_index). anchor = (length, head hash) published outside the ledger."""
    prev = "0" * 64
    for i, e in enumerate(L):
        if e["prev_hash"] != prev or h(e, prev) != e["entry_hash"] or e["index"] != i: return False, i
        prev = e["entry_hash"]
    if anchor is not None and (len(L) != anchor[0] or prev != anchor[1]): return False, len(L)
    return True, None


ok0, _ = verify(E); anchor = (len(E), E[-1]["entry_hash"])
res = dict(seed=a.seed, entries=len(E), chain_verifies=ok0, label="measured", tamper={})
t1 = time.time(); [verify(E) for _ in range(20)]; res["verify_ms_per_1000_entries"] = (time.time() - t1) / 20 / len(E) * 1e6
# replay: re-hash artefacts still on disk (inputs were deleted after hashing by design, so most are absent)
found = match = 0
for e in E:
    ref = e.get("payload_ref") or ""
    for r in a.roots:
        p = os.path.join(r, ref)
        if ref and os.path.isfile(p) and os.path.getsize(p) < 2 * 2 ** 30:
            found += 1; s = hashlib.sha256()
            with open(p, "rb") as f:
                for b in iter(lambda: f.read(1 << 20), b""): s.update(b)
            match += s.hexdigest() == e["payload_hash"]; break
res.update(replay_artefacts_found=found, replay_artefacts_match=match)
kinds = ["field_edit", "delete", "insert_forged", "swap", "payload_substitution", "truncate_tail"]
for kind in kinds:
    det = det_anchor = loc_ok = 0
    for _ in range(a.trials):
        L = copy.deepcopy(E); i = int(rng.integers(1, len(L) - 1))
        if kind == "field_edit": L[i]["timestamp_utc"] = L[i]["timestamp_utc"][:-6] + "+01:00"
        elif kind == "payload_substitution":
            L[i]["payload_hash"] = hashlib.sha256(rng.bytes(32)).hexdigest(); L[i]["entry_hash"] = h(L[i], L[i]["prev_hash"])
        elif kind == "delete": del L[i]
        elif kind == "insert_forged":
            f = dict(L[i]); f["payload_ref"] = "forged/item"; f["prev_hash"] = L[i - 1]["entry_hash"]; f["index"] = i
            f["entry_hash"] = h(f, f["prev_hash"]); L.insert(i, f)
        elif kind == "swap": L[i], L[i + 1] = L[i + 1], L[i]
        elif kind == "truncate_tail": L = L[: i]
        ok, bad = verify(L); ok2, _ = verify(L, anchor)
        det += not ok; det_anchor += not ok2
        if kind != "truncate_tail" and bad is not None: loc_ok += bad in (i, i + 1)
    res["tamper"][kind] = dict(trials=a.trials, detected_rate=det / a.trials, detected_rate_with_anchor=det_anchor / a.trials,
                               localised_rate=loc_ok / a.trials if kind != "truncate_tail" else None)
res["seconds"] = round(time.time() - t0, 1); os.makedirs(a.out, exist_ok=True)
json.dump(res, open(f"{a.out}/ledger_tests_seed{a.seed}.json", "w"), indent=1)
print(json.dumps(res, indent=1))
