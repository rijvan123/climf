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
# Parse one WinMET volume, then delete it (hash already logged). Author: Rijvan Beg.
v=$1
mkdir -p $CLIMF_WORK/inspect/v$v && cd $CLIMF_WORK/inspect/v$v || exit 1
python3 -I $CLIMF_REPO/scripts/data/d2_parse.py $CLIMF_WORK/raw/d2/WinMET_volume_$v.7z $CLIMF_WORK/parsed/d2/vol$v.parquet 0 > $CLIMF_WORK/d2_parse_v$v.log 2>&1
if [ $? -eq 0 ] && [ -s $CLIMF_WORK/parsed/d2/vol$v.parquet ]; then rm -f $CLIMF_WORK/raw/d2/WinMET_volume_$v.7z; echo "deleted volume $v" >> $CLIMF_WORK/d2_parse_v$v.log; fi
