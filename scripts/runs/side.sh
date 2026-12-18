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
# side jobs on the 4th core, after the cross-source loop

cd $CLIMF_WORK
: # mia done

# profiles for every CLIMF checkpoint set that is complete (D1 and D2), polled until the grid has produced all seeds
for round in $(seq 1 400); do
  for S in D1 D2; do for s in 0 1 2 3 4; do
    o=$CLIMF_WORK/s5_out/profiles/${S}_profiles_climf_seed$s.json
    [ -f $o ] && continue
    [ -f $CLIMF_WORK/s5_runs/${S}_climf_seed$s.json ] || continue
    CLIMF_THREADS=1 nice python3 -W ignore $CLIMF_REPO/scripts/experiments/profiles.py --stream $S --ckpt $CLIMF_WORK/ckpt_s5 --seed $s --n_perm 10000 --out $CLIMF_WORK/s5_out/profiles > $CLIMF_WORK/s5_out/profiles/log_${S}_s$s.txt 2>&1
    echo "$(date +%T) side profiles $S $s" >> $CLIMF_REPO/scripts/runs/done.txt
  done; done
  n=$(ls $CLIMF_WORK/s5_out/profiles/*_profiles_climf_seed*.json 2>/dev/null | wc -l); [ "$n" -ge 10 ] && break
  sleep 120
done
