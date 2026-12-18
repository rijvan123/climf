# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
import re,subprocess,sys
def prose(f):
    s=open(f).read()
    s=re.sub(r"\\begin\{(table\*?|figure\*?|algorithm|equation|multline)\}.*?\\end\{\1\}","",s,flags=re.S)
    s=re.sub(r"\\input\{[^}]*\}","",s)
    out=subprocess.run(["detex"],input=s,capture_output=True,text=True).stdout
    return len(out.split())
tot=0
for f in sys.argv[1:]:
    n=prose(f);tot+=n;print(f,n)
print("total",tot)
