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
# 5% dry run of every learner (1 seed); CLIMF also saves per-task checkpoints for profiles. Author: Rijvan Beg.
OUT=$CLIMF_REPO/data/summaries/dryrun; CK=$CLIMF_WORK/ckpt_dry; mkdir -p $OUT/logs
M="climf climf_closed climf_ordinary climf_known_only climf_no_contrastive climf_no_distill climf_no_replay joint finetune ewc lwf er icarl madar gan vae lgbm xgb"
for S in $STREAMS; do for m in $M; do
  [ -f $OUT/${S}_${m}_seed0.json ] && continue
  while [ $(jobs -rp | wc -l) -ge ${PAR:-2} ]; do sleep 5; done
  extra=""; [ "$m" = "climf" ] && extra="--ckpt $CK"
  ( timeout ${TMAX:-5400} python3 -W ignore $CLIMF_REPO/scripts/experiments/run_stream.py --stream $S --method $m --seed 0 --frac 0.05 --epochs 3 --out $OUT $extra > $OUT/logs/${S}_${m}.log 2>&1; echo "$S $m rc=$?" >> $OUT/logs/status.txt ) &
done; done; wait
