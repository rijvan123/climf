# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""The repository metadata check passes."""
import subprocess, sys
from pathlib import Path


def test_check_metadata():
    root = Path(__file__).resolve().parents[1]
    r = subprocess.run([sys.executable, str(root / "tools/check_metadata.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
