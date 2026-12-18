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
# final runs: at most 2 D1 LightGBM jobs at a time (each grows to ~6 GB by task 15), then D4 lgbm 3 alone
for SD in 3 1 4; do
  while true; do n=$(pgrep -fc "$CLIMF_REPO/scripts/experiments/run_stream.py"); av=$(awk '/MemAvailable/{print int($2/1048576)}' /proc/meminfo)
    [ "$n" -lt 2 ] && [ "$av" -ge 6 ] && break; sleep 30; done
  $CLIMF_REPO/scripts/runs/job.sh D1 lgbm $SD & sleep 90
done
while pgrep -f "$CLIMF_REPO/scripts/experiments/run_stream.py" >/dev/null; do sleep 30; done
$CLIMF_REPO/scripts/runs/job.sh D4 lgbm 3
echo "$(date +%T) tail_runner finished" >> $CLIMF_REPO/scripts/runs/done.txt
