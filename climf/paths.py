# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Locations used by the scripts. WORK holds downloaded and derived data (several tens of GB);
set CLIMF_WORK to move it. The HMAC key used to pseudonymise telemetry is read from CLIMF_HMAC_KEY
(default WORK/secret/hmac.key) and is never stored in the repository."""
import os
from pathlib import Path

REPO = str(Path(__file__).resolve().parents[1])
WORK = os.environ.get("CLIMF_WORK", "/work")
SCHEMAS = os.path.join(REPO, "schemas")
DATA = os.path.join(REPO, "data")
LOGS = os.environ.get("CLIMF_LOGS", os.path.join(REPO, "logs"))
RESULTS = os.environ.get("CLIMF_RESULTS", os.path.join(REPO, "results"))
PAPER = os.path.join(REPO, "paper")
HMAC_KEY = os.environ.get("CLIMF_HMAC_KEY", os.path.join(WORK, "secret", "hmac.key"))
