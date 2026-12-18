# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""D1 EMBER2024 acquisition: download, verify SHA-256 against the Hugging Face
LFS oid, sample <= 5,000 files per week (Win32 3,750 + Win64 1,250, stratified
by label), vectorise raw features with EMBER feature version 3 (2,568 dims) and
keep metadata (family, tags, capa capabilities, ATT&CK techniques, section
layout, imports) for profiles, timelines and variant clusters.
No binaries are downloaded: EMBER2024 ships raw feature records only.
Author: Rijvan Beg, Department of Computer Science and Engineering,
SRM University-AP, Amaravati-522240, Andhra Pradesh, India.
Usage: python d1_ember2024.py <file_key> e.g. Win32_train
"""
from climf.paths import WORK
import hashlib, json, os, re, subprocess, sys, time, zipfile
import numpy as np, pandas as pd, requests
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from thrember_shim import PEFeatureExtractor
from climf.provenance import log_file

REPO = "joyce8/EMBER2024"
RAW, OUT = f"{WORK}/raw/d1", f"{WORK}/parsed/d1"
PER_WEEK = {"Win32": 3750, "Win64": 1250}
SEED = 0
os.makedirs(RAW, exist_ok=True); os.makedirs(OUT, exist_ok=True)
LAB = re.compile(rb'"label":\s*(-?\d)')


def lfs_oid(fname):
    tree = requests.get(f"https://huggingface.co/api/datasets/{REPO}/tree/main", timeout=60).json()
    for t in tree:
        if t["path"] == fname:
            return t["lfs"]["oid"], t["size"]
    raise KeyError(fname)


def download(fname):
    url = f"https://huggingface.co/datasets/{REPO}/resolve/main/{fname}"
    dst = os.path.join(RAW, fname)
    oid, size = lfs_oid(fname)
    for attempt in (1, 2):  # V12: re-fetch once, then exclude
        subprocess.run(["curl", "-sSL", "--retry", "5", "-C", "-", "-o", dst, url], check=True)
        h = hashlib.sha256()
        with open(dst, "rb") as f:
            for b in iter(lambda: f.read(1 << 24), b""):
                h.update(b)
        if h.hexdigest() == oid:
            log_file("D1", url, fname, size, h.hexdigest(), "HF LFS oid match", "Apache-2.0 (HF card)")
            return dst
        os.remove(dst)
    log_file("D1", url, fname, size, "MISMATCH", "excluded after 2 attempts", "Apache-2.0")
    raise RuntimeError("hash mismatch " + fname)


def section_signature(d):
    secs = (d.get("section") or {}).get("sections") or []
    canon = ";".join(f'{s.get("name","")}:{int(np.log2(s["size"])) if s.get("size",0)>0 else -1}:'
                     f'{round(2*s.get("entropy",0))/2}' for s in secs)
    return hashlib.sha256(canon.encode()).hexdigest()[:16]


def meta(d):
    imps = d.get("imports") or {}
    return dict(
        sha256=d["sha256"], first_seen=int(d.get("first_submission_date") or 0),
        label=int(d.get("label", -1)), file_type=d.get("file_type"), family=d.get("family") or "",
        family_conf=float(d.get("family_confidence") or 0), week_id=int(d.get("week_id", -1)),
        behavior="|".join(d.get("behavior") or []), packer="|".join(d.get("packer") or []),
        file_property="|".join(d.get("file_property") or []),
        caps="|".join(sorted({c.get("Capability", "") for c in (d.get("caps") or [])})),
        ttps="|".join(sorted({re.findall(r"\[(T[\d.]+)\]", t.get("Technique", "") or "")[0]
                              for t in (d.get("ttps") or []) if re.findall(r"\[(T[\d.]+)\]", t.get("Technique", "") or "")})),
        mbc="|".join(sorted({m.get("Behavior", "") for m in (d.get("mbc") or [])})),
        sec_sig=section_signature(d),
        imports="|".join(sorted(f"{k.lower()}:{f}" for k, v in imps.items() for f in (v or [])))[:20000],
        detection_ratio=d.get("detection_ratio", ""))


def process(fname, ftype):
    ext = PEFeatureExtractor()
    path = download(fname)
    with zipfile.ZipFile(path) as z:
        for info in sorted(z.infolist(), key=lambda i: i.filename):
            stem = info.filename.replace(".jsonl", "")
            if os.path.exists(os.path.join(OUT, stem + ".parquet")):
                continue
            t0 = time.time()
            with z.open(info) as f:
                lines = f.readlines()
            labs = np.array([int(m.group(1)) if (m := LAB.search(l[-4000:]) or LAB.search(l)) else -1 for l in lines])
            rng = np.random.default_rng(abs(hash((stem, SEED))) % (2**32) if False else
                                        int(hashlib.sha256(f"{stem}{SEED}".encode()).hexdigest()[:8], 16))
            k = PER_WEEK.get(ftype, len(lines)) if "challenge" not in fname else len(lines)
            idx = []
            for lab in np.unique(labs):  # proportional stratification by label
                pool = np.flatnonzero(labs == lab)
                n = int(round(k * len(pool) / len(lines)))
                idx += list(rng.choice(pool, size=min(n, len(pool)), replace=False))
            idx = sorted(idx)
            X = np.zeros((len(idx), ext.dim), np.float32); M = []
            for j, i in enumerate(idx):
                d = json.loads(lines[i])
                X[j] = ext.process_raw_features(d); M.append(meta(d))
            del lines
            np.save(os.path.join(OUT, stem + ".npy"), X)
            pd.DataFrame(M).to_parquet(os.path.join(OUT, stem + ".parquet"))
            print(f"{stem}: {len(idx)} rows in {time.time()-t0:.0f}s", flush=True)
    os.remove(path)  # V12 disk discipline: keep hashes and parsed arrays only


if __name__ == "__main__":
    key = sys.argv[1]
    ftype = key.split("_")[0]
    process(key + ".zip", ftype)
