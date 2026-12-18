# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Replaces the Zenodo DOI token with the minted DOI in the repository and, optionally, the manuscript.
Usage: python tools/update_doi.py 10.5281/zenodo.1234567 [--manuscript PATH_TO_LATEX_DIR ...]"""
import re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "zenodo." + "X" * 7
doi = sys.argv[1].strip()
doi = re.sub(r"^https?://(dx\.)?doi\.org/", "", doi)
if not re.fullmatch(r"10\.5281/zenodo\.\d{5,10}", doi):
    sys.exit(f"not a Zenodo DOI: {doi}")
new = doi.split("/", 1)[1]
targets = [ROOT]
if "--manuscript" in sys.argv:
    targets += [Path(p) for p in sys.argv[sys.argv.index("--manuscript") + 1:]]
n = 0
for base in targets:
    for p in sorted(base.rglob("*")):
        if not p.is_file() or p.suffix not in {".py", ".sh", ".md", ".cff", ".bib", ".json", ".toml", ".yaml", ".tex", ".txt"}:
            continue
        if p.name in ("update_doi.py", "check_metadata.py"):
            continue
        t = p.read_text(encoding="utf-8", errors="ignore")
        if TOKEN in t:
            p.write_text(t.replace(TOKEN, new), encoding="utf-8"); n += 1; print("updated", p)
print(f"{n} files updated with DOI {doi}")
