# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""ATT&CK v20.1 schemas are consistent: crosswalk targets, signature mappings and masks use valid IDs."""
import csv, json
from pathlib import Path

S = Path(__file__).resolve().parents[1] / "schemas"
valid = {r["id"] for r in csv.DictReader(open(S / "attack_v20.1_techniques.csv", encoding="utf-8"))}


def test_crosswalk_targets_exist():
    rows = list(csv.DictReader(open(S / "attack_v20.1_crosswalk_revoked.csv", encoding="utf-8")))
    assert len(rows) > 100
    cw = {r["old_id"]: r["v20.1_id"] for r in rows}
    def resolve(t):
        for _ in range(4):
            if t in valid:
                return t
            t = cw.get(t, t)
        return t
    assert all(resolve(r["v20.1_id"]) in valid for r in rows)


def test_cape_mapping_ids_exist():
    for r in csv.DictReader(open(S / "cape_signature_to_attack_v20.1.csv", encoding="utf-8")):
        for t in filter(None, r["ttps_v20_1"].split("|")):
            assert t in valid, t


def test_mask_ids_exist():
    for m in json.load(open(S / "anti_forensic_masks.json"))["masks"]:
        assert m["attack_v20_1"].split()[0] in valid


def test_tactic_order_has_defense_impairment():
    order = json.load(open(S / "attack_v20.1_tactic_order.json"))
    assert "TA0112" in [t[0] for t in order]
