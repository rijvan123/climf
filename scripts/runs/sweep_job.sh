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
# sweep_job.sh TAG SEED args...  (CLIMF on D2)
TAG=$1; SD=$2; shift 2
OUT=$CLIMF_WORK/s5_sweep/D2_climf${TAG}_seed${SD}.json; [ -f "$OUT" ] && exit 0
cd $CLIMF_WORK && CLIMF_THREADS=1 python3 -W ignore $CLIMF_REPO/scripts/experiments/run_stream.py --stream D2 --method climf --seed $SD --epochs 10 --Ts 16 --out $CLIMF_WORK/s5_sweep --tag $TAG "$@" > $CLIMF_WORK/s5_sweep/logs/${TAG}_s${SD}.log 2>&1
echo "$(date +%T) sweep $TAG $SD rc=$?" >> $CLIMF_REPO/scripts/runs/done.txt
