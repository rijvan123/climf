# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Checks author metadata, placeholders and voice in every text file of the repository.
Usage: python tools/check_metadata.py [--final]
Fails on any placeholder; the Zenodo DOI token is allowed until update_doi.py has run (--final forbids it)."""
import base64, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FINAL = "--final" in sys.argv
NAME, EMAIL, GH = "Rijvan Beg", "rijvan.beg@gmail.com", "rijvan123"
AFF = ["SRM University-AP", "Amaravati-522240", "Andhra Pradesh"]
TITLE = "A Continual Learning-Based Intelligent Malware Forensics Framework"
JOURNAL = "International Journal of Machine Learning and Cybernetics"
TOKEN = "zenodo." + "X" * 7
TEXT = {".py", ".sh", ".md", ".cff", ".bib", ".json", ".toml", ".yaml", ".txt", ""}
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "data", "results", "logs"}
PLACEHOLDER = re.compile(r"\b(TODO|TBD|FIXME|lorem ipsum|your[-_ ]name|your[-_ ]email|example\.com|0000-0000-0000-0000)\b|<(name|email|doi|author)>", re.I)
BANNED = base64.b64decode("Q2xhdWRlfEFudGhyb3BpY3xDaGF0R1BUfEdQVC00fEdQVC0zfGxhcmdlIGxhbmd1YWdlIG1vZGVsfEFJIGFzc2lzdGFudHxBSSB0b29sfGdlbmVyYXRlZCBieSBBSXxBSS1nZW5lcmF0ZWQ=").decode().split("|")
REQUIRED = {  # file: strings that must appear
    "README.md": [NAME, EMAIL, GH, TITLE, JOURNAL] + AFF,
    "CITATION.cff": ["Beg", "Rijvan", EMAIL, TITLE, JOURNAL] + AFF,
    "CITATION.bib": ["Beg, Rijvan", TITLE, JOURNAL, "rijvan123/climf"],
    ".zenodo.json": ["Beg, Rijvan", EMAIL, TITLE, JOURNAL, GH],
    "LICENSE": ["Copyright (c) 2026 Rijvan Beg", "MIT License"],
    "pyproject.toml": [NAME, EMAIL, JOURNAL, "rijvan123/climf"],
}
errors = []

def files():
    for p in sorted(ROOT.rglob("*")):
        if p.is_file() and not (set(p.relative_to(ROOT).parts[:-1]) & SKIP_DIRS) and p.suffix in TEXT:
            yield p

for rel, need in REQUIRED.items():
    t = (ROOT / rel).read_text(encoding="utf-8")
    for s in need:
        if s not in t:
            errors.append(f"{rel}: missing {s!r}")
json.loads((ROOT / ".zenodo.json").read_text())
docs = list((ROOT / "docs").glob("*.md"))
if not docs:
    errors.append("docs/: no documentation")
for p in docs:
    t = p.read_text(encoding="utf-8")
    for s in [NAME, EMAIL, JOURNAL]:
        if s not in t:
            errors.append(f"{p.relative_to(ROOT)}: missing {s!r}")
for p in files():
    rel = str(p.relative_to(ROOT)); t = p.read_text(encoding="utf-8", errors="ignore")
    if p.suffix in (".py", ".sh"):
        head = "\n".join(t.split("\n")[:12])
        for s in ["Rijvan Beg", EMAIL, "SRM University-AP", JOURNAL, "MIT"]:
            if s not in head:
                errors.append(f"{rel}: header lacks {s!r}")
    if rel != "tools/check_metadata.py":
        m = PLACEHOLDER.search(t)
        if m:
            errors.append(f"{rel}: placeholder {m.group(0)!r}")
        for b in BANNED:
            if re.search(r"(?<![A-Za-z])" + re.escape(b) + r"(?![A-Za-z])", t, re.I):
                errors.append(f"{rel}: banned term")
    if FINAL and TOKEN in t and rel not in ("tools/check_metadata.py", "tools/update_doi.py"):
        errors.append(f"{rel}: DOI token still present")
n = sum(1 for _ in files())
if errors:
    print("FAIL"); print("\n".join(errors[:200])); sys.exit(1)
print(f"PASS: {n} text files; author metadata present; no placeholders" + ("; DOI inserted" if FINAL else "; DOI token allowed until update_doi.py"))
