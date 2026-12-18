# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Order references by first citation in the manuscript (Springer Basic, numbered) and write references.tex,
the old->new number map and the Fig. 2 label map."""
from climf.paths import LOGS, PAPER, WORK
import re, json, pandas as pd
MS = f"{PAPER}/manuscript/"
order_files = ["sections/abstract.tex", "sections/s1_introduction.tex", "sections/s2_related.tex", "sections/s3_method.tex",
               "sections/s4_experiments.tex", "tables/table3.tex", "sections/s5_results.tex", "tables/table4.tex", "tables/table5.tex",
               "sections/s6_limitations.tex", "sections/s7_conclusion.tex", "sections/backmatter.tex"]
txt = ""
for f in order_files:
    s = open(MS + f).read()
    # tables are \input inside s5 at their place; inline them to keep order exact
    txt += s
seen = []
for m in re.finditer(r"\\cite\{([^}]*)\}", txt):
    for k in m.group(1).split(","):
        k = k.strip()
        if k not in seen: seen.append(k)
r = pd.read_csv(f"{LOGS}/Reference_Verification_Log_S1.csv")
ref = {f"r{int(x.iloc[0])}": (x.iloc[1], str(x.iloc[2])) for _, x in r.iterrows()}
missing = [k for k in ref if k not in seen]
print("cited:", len(seen), "missing:", missing)
def tex(s):
    s = s.replace("&", "\\&").replace("%", "\\%").replace("_", "\\_")
    s = re.sub(r"(\d)-(\d)", r"\1--\2", s)
    s = s.replace("—", "--")
    return s
out = ["\\begin{thebibliography}{44}"]
for k in seen:
    t, d = ref[k]
    t = t.strip().rstrip(".")
    link = ""
    if d.startswith("10."): link = f" \\url{{https://doi.org/{d}}}"
    elif d.startswith("http") and "http" not in t: link = f" \\url{{{d}}}"
    t = re.sub(r"(https?://\S+?)\.?(\s|$)", lambda m: "\\url{" + m.group(1) + "}" + (". " if m.group(2) else ""), t)
    out.append(f"\\bibitem{{{k}}} {tex_keep(t) if False else tex(t) if 'url' not in t else t.replace('&','\\&').replace('%','\\%')}.{link}")
out.append("\\end{thebibliography}")
open(MS + "references.tex", "w").write("\n".join(out) + "\n")
mp = {k: i + 1 for i, k in enumerate(seen)}
json.dump(mp, open(f"{WORK}/s7/code/ref_map.json", "w"), indent=0)
print(mp)
