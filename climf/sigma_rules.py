# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Sigma-style rule-based ATT&CK mapping baseline (R2): reads SigmaHQ Windows rules as YAML text
(DRL 1.1) and matches a simplified subset of selections (Image/ParentImage endswith, OriginalFileName,
CommandLine contains, EventID, Channel) against per-episode tokens. Filters and complex conditions are
approximated by "any selection matches". Author: Rijvan Beg, SRM University-AP."""
import glob, re, ntpath
import yaml


def _vals(v):
    return [str(x) for x in (v if isinstance(v, list) else [v])]


def load_rules(root, valid):
    rules = []
    for f in glob.glob(f"{root}/rules/windows/**/*.yml", recursive=True):
        try:
            r = yaml.safe_load(open(f, errors="ignore"))
        except Exception:
            continue
        if not isinstance(r, dict): continue
        techs = sorted({t.split(".", 1)[1].upper() for t in r.get("tags", []) or [] if re.match(r"attack\.t\d{4}", t)})
        techs = [t for t in techs if t in valid or t.split(".")[0] in valid]
        det = r.get("detection") or {}
        sels = []; groups = 0; skipped_group = False
        cond = str(det.get("condition", "")).lower()
        need_all = (" and " in cond.replace("and not", "")) or cond.startswith("all of")
        for k, v in det.items():
            if k == "condition" or k.startswith("filter") or not isinstance(v, (dict, list)): continue
            items = v if isinstance(v, list) else [v]; groups += 1; before = len(sels)
            for it in items:
                if not isinstance(it, dict): continue
                req = []; unsupported = False
                for fk, fv in it.items():
                    field, *mods = fk.split("|")
                    vals = [x.lower() for x in _vals(fv)]
                    if field in ("Image", "ParentImage", "OriginalFileName"):
                        pre = "pimg:" if field == "ParentImage" else "img:"
                        req.append(("any", [pre + ntpath.basename(x.replace("\\", "\\")).lower().lstrip("\\") for x in vals]))
                    elif field == "CommandLine" and "contains" in mods:
                        toks = [[w for w in re.findall(r"[a-z0-9_\-\.]{2,}", x)] for x in vals]
                        req.append(("all" if "all" in mods else "anycmd", toks))
                    elif field == "EventID":
                        req.append(("any", [f"eid:{x}" for x in vals]))
                    elif field == "Channel":
                        req.append(("any", [f"ch:{x}" for x in vals]))
                    else:
                        unsupported = True
                # a selection is kept only when every field is supported and it names a process or command line
                if req and not unsupported and any(k != "any" or any(v.startswith(("img:", "pimg:")) for v in vs) for k, vs in req):
                    sels.append(req)
            if len(sels) == before: skipped_group = True
        if need_all and (skipped_group or groups > 1):
            # all groups must hold; approximate by requiring one combined selection
            if skipped_group: sels = []
            else: sels = [[c for s_ in sels for c in s_]]
        if techs and sels:
            rules.append(dict(id=r.get("id"), title=r.get("title"), techniques=techs, selections=sels))
    return rules


def match(rules, tokens):
    """tokens: set of lower-case tokens (img:, pimg:, eid:, ch:, cmd:). Returns {technique: n_rules}."""
    cmd = {t[4:] for t in tokens if t.startswith("cmd:")}; low = {t.lower() for t in tokens}
    hits = {}
    for r in rules:
        ok = False
        for sel in r["selections"]:
            good = True
            for kind, vals in sel:
                if kind == "any": good = any(v in low for v in vals)
                elif kind == "all": good = all(all(w in cmd for w in ws) for ws in vals if ws)
                else: good = any(ws and all(w in cmd for w in ws) for ws in vals)
                if not good: break
            if good: ok = True; break
        if ok:
            for t in r["techniques"]: hits[t] = hits.get(t, 0) + 1
    return hits
