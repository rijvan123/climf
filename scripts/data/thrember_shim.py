# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Load thrember (EMBER feature version 3) for vectorising *raw feature records only*.
signify is used by thrember only to parse Authenticode from binaries, which this
project never touches; a stub avoids its libcrypto dependency.
Author: Rijvan Beg, SRM University-AP."""
import sys, types
for name in ("signify", "signify.authenticode"):
    if name not in sys.modules:
        m = types.ModuleType(name); sys.modules[name] = m
sys.modules["signify.authenticode"].SignedPEFile = object
sys.modules["signify"].authenticode = sys.modules["signify.authenticode"]
from thrember.features import PEFeatureExtractor  # noqa: E402
