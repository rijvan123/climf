#!/bin/bash
# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
CLIMF_WORK=${CLIMF_WORK:-/work}
CLIMF_REPO=${CLIMF_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}
# Volumes 1-4 in parallel, volume 5 when a slot frees. Author: Rijvan Beg.
for v in 1 2 3 4; do $CLIMF_REPO/scripts/data/d2_run_volume.sh $v & done
wait -n; $CLIMF_REPO/scripts/data/d2_run_volume.sh 5 &
wait
echo all > $CLIMF_WORK/d2_parse_all.done
