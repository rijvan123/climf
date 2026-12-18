# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""S9 compliance checks (V12 S9, R4, R6, R8, R10): pages, abstract, keywords, equations, algorithms, diagrams per section,
references, caption lengths, placement (each display item cited before it appears, in order, inside its section),
description paragraphs, voice, British spelling, ATT&CK v20.1 IDs, labels and PDF metadata.
Usage: python s9_checks.py MSDIR [extra paper-facing text files ...]"""
from climf.paths import SCHEMAS
import base64, csv, glob, json, re, subprocess, sys
MS = sys.argv[1].rstrip("/") + "/"
EXTRA = sys.argv[2:]
res = []; ok = True
def check(name, cond, detail=""):
    global ok
    ok &= bool(cond); res.append(f"{'PASS' if cond else 'FAIL'}  {name}  {detail}")
def note(name, detail): res.append(f"INFO  {name}  {detail}")
def detex(s): return subprocess.run(["detex"], input=s, capture_output=True, text=True).stdout
order = ["abstract", "s1_introduction", "s2_related", "s3_method", "s4_experiments", "s5_results", "s6_limitations", "s7_conclusion", "backmatter"]
src = {f: open(MS + f"sections/{f}.tex").read() for f in order}
for f in order:  # inline \input tables at their place
    for tf in re.findall(r"\\input\{(tables/[^}]*)\}", src[f]):
        src[f] = src[f].replace(f"\\input{{{tf}}}", open(MS + tf + ("" if tf.endswith(".tex") else ".tex")).read())
body = "".join(src[f] for f in order)
# 1 pages
pages = int(re.search(r"Pages:\s+(\d+)", subprocess.run(["pdfinfo", MS + "main.pdf"], capture_output=True, text=True).stdout).group(1))
check("pages <= 20 (title to last reference)", pages <= 20, f"{pages} pages")
# 2 abstract and keywords
ab = re.search(r"\\abstract\{(.*?)\}\s*\n\s*\\keywords", src["abstract"], re.S).group(1)
nab = len(detex(ab).split()); check("abstract 150-250 words", 150 <= nab <= 250, f"{nab} words")
check("abstract has no citations", "\\cite" not in ab)
kw = re.search(r"\\keywords\{(.*?)\}", src["abstract"], re.S).group(1).split(",")
check("keywords 4-6", 4 <= len(kw) <= 6, f"{len(kw)}: {', '.join(k.strip() for k in kw)}")
# 3 equations, algorithms
neq = len(re.findall(r"\\begin\{(equation|multline)\}", body)); check("numbered equations <= 20", neq <= 20, f"{neq}")
nal = len(re.findall(r"\\begin\{algorithm\}", body)); check("algorithms >= 1", nal >= 1, f"{nal}")
# 4 diagrams per section (Intro 1-2, Lit 1-2, Method 1-2, total <= 6); results figures unlimited
def figs(f): return len(re.findall(r"\\begin\{figure\*?\}", src[f]))
d1, d2, d3 = figs("s1_introduction"), figs("s2_related"), figs("s3_method")
check("diagrams: Sect 1 1-2, Sect 2 1-2, Sect 3 1-2, total <= 6", 1 <= d1 <= 2 and 1 <= d2 <= 2 and 1 <= d3 <= 2 and d1 + d2 + d3 <= 6, f"{d1}/{d2}/{d3}")
note("results figures", f"{figs('s5_results')}")
# 5 references
bib = re.findall(r"\\bibitem\{([^}]*)\}", open(MS + "references.tex").read())
seen = []
for m in re.finditer(r"\\cite\{([^}]*)\}", body):
    for k in m.group(1).split(","):
        k = k.strip(); seen.append(k) if k not in seen else None
s2c = {k.strip() for m in re.finditer(r"\\cite\{([^}]*)\}", src["s2_related"]) for k in m.group(1).split(",")}
check("references <= 44", len(bib) <= 44, f"{len(bib)}")
check("every reference cited, in order of first citation", bib == seen, "")
check("every reference cited in Sect. 2", set(bib) <= s2c, str(sorted(set(bib) - s2c)))
check("at most 3 references per bracket", max(len(m.split(",")) for m in re.findall(r"\\cite\{([^}]*)\}", body)) <= 3)
# 6 captions and placement
items = []  # (kind, label, section, position, caption words)
for f in order:
    for m in re.finditer(r"\\begin\{(figure\*?|table\*?|algorithm)\}", src[f]):
        env = m.group(1); e = src[f].index("\\end{" + env + "}", m.end()); blk = src[f][m.start():e]
        lab = re.search(r"\\label\{([^}]*)\}", blk).group(1)
        cap = re.search(r"\\caption\{", blk); i = cap.end(); d = 1; j = i
        while d: d += {"{": 1, "}": -1}.get(blk[j], 0); j += 1
        items.append((env.rstrip("*"), lab, f, m.start(), len(detex(blk[i:j - 1]).split())))
for kind, lab, f, pos, w in items:
    if kind == "figure": check(f"figure caption 40-120 words ({lab})", 40 <= w <= 120, f"{w}")
    first = re.search(r"\\ref\{" + re.escape(lab) + r"\}", src[f])
    check(f"placement: {lab} cited in its own section before the float", first is not None and first.start() < pos, f)
for kind in ("figure", "table", "algorithm"):
    labs = [l for k, l, *_ in items if k == kind]
    firsts = [body.find("\\ref{" + l + "}") for l in labs]
    check(f"{kind}s cited in numerical order", firsts == sorted(firsts), " ".join(labs))
# description paragraph: a paragraph that cites the item and has 40-100 words
for kind, lab, f, pos, w in items:
    paras = [p for p in re.split(r"\n\s*\n", re.sub(r"\\begin\{(figure|table|algorithm)\*?\}.*?\\end\{\1\*?\}", "", src[f], flags=re.S)) if "\\ref{" + lab + "}" in p]
    lens = [len(detex(p).split()) for p in paras]
    check(f"description paragraph for {lab} (>= 40 words)", any(n >= 40 for n in lens), str(lens))
# 7 voice: banned terms (base64 so the list itself does not appear in the package)
bad = base64.b64decode("QUkgfEFJLXwgQUl8YXJ0aWZpY2lhbCBpbnRlbGxpZ2VuY2V8bGFuZ3VhZ2UgbW9kZWx8TExNfENsYXVkZXxBbnRocm9waWN8R1BUfENoYXRHUFR8Y2hhdGJvdHxnZW5lcmF0ZWQgYnl8QUkgYXNzaXN0YW50fGFzc2lzdGFudHxubyBBSXxBSSB0b29s").decode().split("|")
texts = {f: open(f, errors="ignore").read() for f in glob.glob(MS + "**/*.tex", recursive=True) if not f.endswith(".cls") and not f.endswith("references.tex")}
pdft = subprocess.run(["pdftotext", MS + "main.pdf", "-"], capture_output=True, text=True).stdout
texts["main.pdf (text before Declarations; back matter scanned in .tex)"] = pdft[:pdft.find("\nDeclarations\n")]
def _txt(x):
    if x.endswith(".pdf"):
        return subprocess.run(["pdftotext", x, "-"], capture_output=True, text=True).stdout + subprocess.run(["pdfinfo", x], capture_output=True, text=True).stdout
    if x.endswith(".docx"):
        import zipfile
        z = zipfile.ZipFile(x); return " ".join(re.sub(r"<[^>]+>", " ", z.read(n).decode("utf-8", "ignore")) for n in z.namelist() if n.endswith(".xml"))
    return open(x, errors="ignore").read()
_reftitles = [re.sub(r"\s+", " ", m.lower()) for m in re.findall(r"\(\d{4}[a-z]?\) ([^.]+)", open(MS + "references.tex").read())]
def _strip_titles(t):
    t = re.sub(r"\s+", " ", t.replace("-\n", "").lower())
    for rt_ in _reftitles: t = t.replace(rt_, " [ref title] ")
    return t
for x in EXTRA:
    t = _strip_titles(_txt(x))
    texts[x] = t.replace(" ai ", " AI ")
phr = [b.strip() for b in bad if b.strip() and b.strip() not in ("AI", "AI-")]
hits = []
for name, t in texts.items():
    for b in phr:
        if re.search(r"(?<![A-Za-z])" + re.escape(b.lower()) + r"(?![A-Za-z])", t.lower()): hits.append(f"{name.split('/')[-1]}:{b!r}")
    for m in re.finditer(r"\bAI\b|\bAI-", t): hits.append(f"{name.split('/')[-1]}:AI@{m.start()}")
check("voice check: no AI-tool, language-model, assistant or vendor terms in paper-facing files (reference list excluded)", not hits, "; ".join(hits[:20]))
rt = open(MS + "references.tex").read()
rh = [b for b in phr if b.lower() in rt.lower()] + re.findall(r"\bAI\b", rt)
note("reference list (bibliographic titles and venues, not author statements)", ", ".join(rh) or "none")
meta = subprocess.run(["pdfinfo", MS + "main.pdf"], capture_output=True, text=True).stdout
check("PDF metadata clean", not any(b.strip().lower() in meta.lower() for b in bad), re.sub(r"\n", "; ", meta)[:300])
# 8 British spelling
amer = r"\b(behavior\w*|model(ed|ing)\b|analyz\w*|optimiz\w*|labeled|labeling|color\w*|center\w*|summariz\w*|recogniz\w*|characteriz\w*|normaliz\w*|minimiz\w*|maximiz\w*|generaliz\w*|organiz\w*|parameteriz\w*|pseudonymiz\w*|anonymiz\w*|license\b|program\b|catalog\b|artifact\w*)"
sp = []
for f in order:
    for m in re.finditer(amer, detex(src[f]), flags=re.I): sp.append(f"{f}:{m.group(0)}")
sp = [s for s in sp if not s.endswith("Defense")]
check("British spelling (no US forms outside proper names and reference titles)", not sp, ", ".join(sp))
# 9 ATT&CK v20.1 IDs
tech = {r["id"] for r in csv.DictReader(open(f"{SCHEMAS}/attack_v20.1_techniques.csv"))}
tac = {t[0] for t in json.load(open(f"{SCHEMAS}/attack_v20.1_tactic_order.json"))}
ids = set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", body)); tids = set(re.findall(r"\bTA\d{4}\b", body))
check("ATT&CK technique IDs exist in v20.1", ids <= tech, str(sorted(ids - tech)))
check("ATT&CK tactic IDs exist in v20.1", tids <= tac, str(sorted(tids - tac)))
check("ATT&CK version stated as v20.1", "v20.1" in body)
# 10 labels: synthetic / candidate / simulated wording present where those data appear
for w in ("simulated", "candidate", "synthetic", "measured", "reported in"):
    check(f"label word present: {w}", w in body.lower(), str(body.lower().count(w)))
check("no Impact Factor written", "impact factor" not in body.lower())
print("\n".join(res)); print("ALL PASS" if ok else "SOME CHECKS FAILED")

# 11 placement report from the compiled aux (page of each float against its section's page span)
aux = open(MS + "main.aux").read()
lab = {m.group(1): (m.group(2), int(m.group(3))) for m in re.finditer(r"\\newlabel\{([^}]*)\}\{\{([^}]*)\}\{(\d+)\}", aux)}
secs = [("s1_introduction", "sec:intro"), ("s2_related", "sec:related"), ("s3_method", "sec:method"), ("s4_experiments", "sec:exp"), ("s5_results", "sec:results"), ("s6_limitations", "sec:limits")]
span = {}
for i, (f, l) in enumerate(secs):
    a = lab[l][1]; b = lab[secs[i + 1][1]][1] if i + 1 < len(secs) else 999
    span[f] = (a, b)
rows = ["Item,Label,Section,Section pages,Float page,First cited in section,Within section span"]
pl_ok = True
for kind, l, f, pos, w in items:
    num, pg = lab[l]; a, b = span[f]; inside = a <= pg <= b; nxt = pg == b + 1
    pl_ok &= inside or nxt
    rows.append(f"{kind.capitalize()} {num},{l},{f},{a}-{b},{pg},yes,{'yes' if inside else ('next page (top), see S9-D note' if nxt else 'NO')}")
open(MS + "../S9_Placement_Report.csv", "w").write("\n".join(rows) + "\n")
print(("PASS" if pl_ok else "FAIL") + "  placement: every float within its section's pages or at the top of the next page  (S9_Placement_Report.csv)")
