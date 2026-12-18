# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""D3 Splunk attack_data: fetch Windows event-log LFS objects from
media.githubusercontent.com, accept only if SHA-256 equals the pointer oid,
parse as a stream into pseudonymised event records (Eq. 2), delete raw files.
Identifiers (computer, user, domain, IP, SID) are replaced by HMAC-SHA-256
pseudonyms before any modelling. Command lines are reduced to safe tokens.
Author: Rijvan Beg, SRM University-AP."""
from climf.paths import HMAC_KEY, WORK
import hashlib, hmac, os, re, sys, time, json
from concurrent.futures import ThreadPoolExecutor
import pandas as pd, requests
from climf.provenance import log_file
KEY = open(f"{HMAC_KEY}", "rb").read()
BASE = "https://media.githubusercontent.com/media/splunk/attack_data/master/"
OUT = f"{WORK}/parsed/d3/events"; os.makedirs(OUT, exist_ok=True)
CAP = 10 * 1024**3
ID_FIELDS = {"Computer", "User", "SubjectUserName", "TargetUserName", "SubjectDomainName", "TargetDomainName",
             "IpAddress", "SourceIp", "DestinationIp", "SourceHostname", "DestinationHostname", "WorkstationName",
             "SubjectUserSid", "TargetUserSid", "UserID", "AccountName", "ClientAddress", "SourceAddress", "DestAddress"}
KEEP = {"Image", "ParentImage", "NewProcessName", "ParentProcessName", "TargetObject", "ServiceName",
        "TargetFilename", "ImageLoaded", "QueryName", "DestinationPort", "LogonType", "ObjectName", "GrantedAccess",
        "CallTrace", "PipeName", "ScriptBlockText", "CommandLine", "ProcessCommandLine", "Channel", "Provider"}

def pseud(v):
    return "p_" + hmac.new(KEY, v.encode("utf8", "ignore"), hashlib.sha256).hexdigest()[:16]

USERPATH = re.compile(r"(?i)(\\users\\)([^\\\s\"']+)")
def scrub(v):
    return USERPATH.sub(lambda m: m.group(1) + pseud(m.group(2)), v)

def tokens(cmd):
    cmd = scrub(cmd.lower())[:2000]
    return " ".join(sorted(set(re.findall(r"[a-z][a-z0-9_.\-]{1,40}", cmd)))[:200])

EV = re.compile(r"<Event[ >].*?</Event>", re.S)
F = re.compile(r"<Data Name=['\"]([^'\"]+)['\"]>(.*?)</Data>", re.S)
def parse_xml(ev):
    r = {}
    m = re.search(r"<EventID[^>]*>(\d+)</EventID>", ev); r["event_id"] = int(m.group(1)) if m else -1
    m = re.search(r"SystemTime=['\"]([^'\"]+)['\"]", ev); r["time"] = m.group(1) if m else None
    m = re.search(r"<Channel>([^<]*)</Channel>", ev); r["channel"] = m.group(1) if m else ""
    m = re.search(r"<Provider Name=['\"]([^'\"]+)['\"]", ev); r["provider"] = m.group(1) if m else ""
    m = re.search(r"<Computer>([^<]*)</Computer>", ev); r["computer"] = pseud(m.group(1)) if m else ""
    m = re.search(r"<Security UserID=['\"]([^'\"]+)['\"]", ev); r["user"] = pseud(m.group(1)) if m else ""
    for k, v in F.findall(ev):
        if k in ID_FIELDS: r["id_" + k] = pseud(v)
        elif k in ("CommandLine", "ProcessCommandLine", "ScriptBlockText"): r["cmd_tokens"] = tokens(v)
        elif k in KEEP: r[k] = scrub(v)[:300]
    return r

def one(row):
    path, oid, size, desc = row
    out = os.path.join(OUT, oid + ".parquet")
    if os.path.exists(out): return path, "cached", 0
    url = BASE + path
    for attempt in (1, 2):
        try:
            b = requests.get(url, timeout=300).content
        except Exception as e:
            b = b""
        if hashlib.sha256(b).hexdigest() == oid:
            break
    else:
        log_file("D3", url, path, size, "MISMATCH", "pointer oid mismatch, excluded", "Apache-2.0"); return path, "mismatch", 0
    log_file("D3", url, path, size, oid, "Git LFS pointer oid match", "Apache-2.0")
    txt = b.decode("utf8", "ignore"); del b
    recs = [parse_xml(e) for e in EV.findall(txt)]
    if not recs:  # JSON-lines variant
        for line in txt.splitlines():
            try: j = json.loads(line)
            except Exception: continue
            r = {"event_id": int(j.get("EventID", j.get("EventCode", -1)) or -1), "time": j.get("UtcTime") or j.get("TimeCreated") or j.get("_time"),
                 "channel": j.get("Channel", ""), "provider": j.get("SourceName", "")}
            for k, v in j.items():
                if k in ID_FIELDS: r["id_" + k] = pseud(str(v))
                elif k in ("CommandLine", "ScriptBlockText"): r["cmd_tokens"] = tokens(str(v))
                elif k in KEEP: r[k] = scrub(str(v))[:300]
            recs.append(r)
    df = pd.DataFrame(recs); df["log_path"] = path; df["descriptor"] = desc
    df.astype({c: "string" for c in df.columns if df[c].dtype == object}).to_parquet(out)
    return path, "ok", len(df)

if __name__ == "__main__":
    idx = pd.read_parquet(f"{WORK}/parsed/d3/descriptor_index.parquet")
    w = idx[(idx.windows == 1) & idx.lfs_oid.notna()].sort_values(["date", "log_path"]).drop_duplicates("lfs_oid")
    w = w[w.lfs_size.cumsum() <= CAP]
    rows = list(zip(w.log_path, w.lfs_oid, w.lfs_size, w.descriptor))
    t0 = time.time(); n = 0
    with ThreadPoolExecutor(6) as ex:
        for p, st, k in ex.map(one, rows):
            n += 1
            if n % 50 == 0: print(n, len(rows), f"{time.time()-t0:.0f}s", flush=True)
            if st != "ok" and st != "cached": print(p, st, flush=True)
    print("done", n)
