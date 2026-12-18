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
S=$1; M=$2; SD=$3; shift 3
OUT=$CLIMF_WORK/s5_runs/${S}_${M}_seed${SD}.json; RUN=$CLIMF_WORK/s5_runs/.running_${S}_${M}_${SD}
[ -f "$OUT" ] && exit 0; [ -f "$RUN" ] && exit 0; touch $RUN
CK=""; [ "$M" = climf ] && CK="--ckpt $CLIMF_WORK/ckpt_s5"
GC=30000; [ "$S" = D1 ] && GC=10000; cd $CLIMF_WORK && CLIMF_GBT_CAP=$GC CLIMF_THREADS=1 python3 -W ignore $CLIMF_REPO/scripts/experiments/run_stream.py --stream $S --method $M --seed $SD --epochs 10 --Ts 16 --out $CLIMF_WORK/s5_runs $CK "$@" > $CLIMF_WORK/s5_runs/logs/${S}_${M}_s${SD}.log 2>&1
echo "$(date +%T) done $S $M $SD rc=$?" >> $CLIMF_REPO/scripts/runs/done.txt; rm -f $RUN
