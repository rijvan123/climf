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
# memory-aware runner: up to 4 jobs; starts a job only if >= 5 GB is available
while read -r S M SD; do
  [ -z "$S" ] && continue
  [ -f $CLIMF_WORK/s5_runs/${S}_${M}_seed${SD}.json ] && continue
  [ -f $CLIMF_WORK/s5_runs/.running_${S}_${M}_${SD} ] && continue
  while true; do
    n=$(pgrep -fc "$CLIMF_REPO/scripts/experiments/run_stream.py"); av=$(awk '/MemAvailable/{print int($2/1048576)}' /proc/meminfo)
    [ "$n" -lt 4 ] && [ "$av" -ge 5 ] && break; sleep 20
  done
  $CLIMF_REPO/scripts/runs/job.sh $S $M $SD & sleep 60
done < $CLIMF_REPO/scripts/runs/queue3.txt
wait
