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
# prints pages + fraction of last page used (lines on last page / lines on second-to-last page)
cd $CLIMF_REPO/paper/manuscript
pdflatex -interaction=nonstopmode main.tex >/dev/null; pdflatex -interaction=nonstopmode main.tex >/dev/null
n=$(pdfinfo main.pdf | awk '/Pages/{print $2}')
a=$(pdftotext -f $n -l $n main.pdf - | grep -c .); b=$(pdftotext -f $((n-1)) -l $((n-1)) main.pdf - | grep -c .)
python3 -c "print('pages',$n,'eff',round($n-1+$a/$b,2))"
