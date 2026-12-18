# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""The hash-chained ledger detects edits, deletions and reordering (Eq. 14)."""
import json
from climf import provenance as P


def test_ledger_chain_and_tamper(tmp_path, monkeypatch):
    led = tmp_path / "ledger.jsonl"
    monkeypatch.setattr(P, "LEDGER", str(led)); monkeypatch.setattr(P, "LOCKFILE", str(tmp_path / "lock"))
    for i in range(5):
        P.ledger_append("result", f"{i:064x}", f"item{i}", label="measured", task=i)
    assert P.verify_ledger(str(led))
    lines = led.read_text().splitlines()
    e = json.loads(lines[2]); e["payload_ref"] = "edited"; bad = lines[:2] + [json.dumps(e)] + lines[3:]
    led.write_text("\n".join(bad) + "\n"); assert not P.verify_ledger(str(led))
    led.write_text("\n".join(lines[:2] + lines[3:]) + "\n"); assert not P.verify_ledger(str(led))
    led.write_text("\n".join([lines[1], lines[0]] + lines[2:]) + "\n"); assert not P.verify_ledger(str(led))
