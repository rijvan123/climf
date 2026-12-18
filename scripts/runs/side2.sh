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
cd $CLIMF_WORK
for S in D2 D1 D4; do for s in 0 1 2 3 4; do
  [ -f $CLIMF_WORK/s5_out/cade/${S}_cade_seed$s.json ] && continue
  CLIMF_THREADS=1 nice python3 -W ignore $CLIMF_REPO/scripts/experiments/cade_run.py --stream $S --seed $s --out $CLIMF_WORK/s5_out/cade > $CLIMF_WORK/s5_out/cade/log_${S}_s$s.txt 2>&1
  echo "$(date +%T) side cade $S $s" >> $CLIMF_REPO/scripts/runs/done.txt
done; done
