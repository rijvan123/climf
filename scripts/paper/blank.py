# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
from climf.paths import PAPER, WORK
import glob, subprocess, sys
import numpy as np
from PIL import Image
subprocess.run(f"rm -f {WORK}/paper_build/png/g-*; pdftoppm -r 30 -gray {PAPER}/manuscript/main.pdf {WORK}/paper_build/png/g", shell=True)
for f in sorted(glob.glob(f'{WORK}/paper_build/png/g-*.pgm')):
    a = np.array(Image.open(f)); h, w = a.shape; top = int(h * 0.06); bot = int(h * 0.93); out = []
    for x0, x1 in ((int(w * 0.08), int(w * 0.49)), (int(w * 0.51), int(w * 0.92))):
        rows = np.where((a[top:bot, x0:x1] < 200).any(1))[0]
        out.append(round(1 - (rows.max() / (bot - top)) if len(rows) else 1.0, 2))
    if max(out) > 0.2: print(f[-6:-4], out)
