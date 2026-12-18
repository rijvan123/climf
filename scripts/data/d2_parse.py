# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""D2 WinMET: stream one 7z volume member by member (password per the dataset page) into an
incremental JSON parser; keep compact behaviour records only. Nothing is written to disk
except the parsed table. Never executes anything from the archive.
Usage: python -I d2_parse.py <volume.7z> <out.parquet> [limit]
Author: Rijvan Beg, SRM University-AP."""
import collections, json, sys, time, threading
import ijson, py7zr
import pandas as pd
from py7zr.io import Py7zIO, WriterFactory

VOL, OUT = sys.argv[1], sys.argv[2]
LIMIT = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3] != "0" else None
FAST = len(sys.argv) <= 4 or sys.argv[4] != "slow"
P_API = "behavior.processes.item.calls.item.api"
P_CAT = "behavior.processes.item.calls.item.category"
P_TS = "behavior.processes.item.calls.item.timestamp"
P_FS = "behavior.processes.item.first_seen"
P_PID = "behavior.processes.item.process_id"
P_SIG = "signatures.item.name"
P_IMP = "target.file.pe.imphash"
P_SEC = "target.file.pe.sections.item.name"
P_SECE = "target.file.pe.sections.item.entropy"
P_AV = "avclass_detection"
P_TYPE = "target.file.type"
P_PET = "target.file.pe.timestamp"


import re
R_CALL = re.compile(rb'"category":\s*"([^"]*)",\s*"api":\s*"([^"]*)"')
R_PROC = re.compile(rb'\{\s*"process_id":\s*\d+,\s*"process_name"')
R_FS = re.compile(rb'"first_seen":\s*"([^"]*)"')
R_TS = re.compile(rb'"timestamp":\s*"(\d{4}-\d\d-\d\d [^"]*)",\s*"thread_id"')
R_SIG = re.compile(rb'\{\s*"name":\s*"([^"]*)",\s*"description"')
R_IMP = re.compile(rb'"imphash":\s*"([0-9a-fA-F]{32})"')
R_SEC = re.compile(rb'\{\s*"name":\s*"([^"]*)",\s*"raw_address"[^{}]*?"entropy":\s*"([^"]*)"')
R_AV = re.compile(rb'"avclass_detection":\s*"([^"]*)"')
R_TYPE = re.compile(rb'"type":\s*"([^"]*)"')
R_PET = re.compile(rb'"timestamp":\s*"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)",\s*"icon"')


class RecFast:
    """Byte-level extraction for the fixed CAPE key order (validated against the ijson parser)."""
    def __init__(self, name, size):
        self.name, self.size, self.buf, self.done = name, size, bytearray(), False

    def feed(self, data):
        self.buf += data
        if len(self.buf) >= self.size:
            self.done = True; self.result = self._row()  # parse now and free the buffer

    def row(self):
        return getattr(self, "result", None) or self._row()

    def _row(self):
        b = self.buf; self.buf = bytearray()  # regex runs on the bytearray directly (no second copy)
        d = lambda x: bytes(x).decode("utf-8", "replace")
        sig_at = max(b.rfind(b'"signatures": ['), b.rfind(b'"signatures":['))
        ends = [p for p in (b.find(b'"procdump"'), b.find(b'"CAPE"'), b.find(b'"behavior"')) if p > 0]
        tgt_end = min(ends) if ends else len(b)
        procs = [m.start() for m in R_PROC.finditer(b)]
        api = collections.Counter(); cat = collections.Counter(); tri = collections.Counter()
        pi, win, n = 0, collections.deque(maxlen=3), 0
        for m in R_CALL.finditer(b):
            while pi < len(procs) and procs[pi] < m.start(): pi += 1; win.clear()
            c, a = d(m.group(1)), d(m.group(2)); api[a] += 1; cat[c] += 1; n += 1; win.append(a)
            if len(win) == 3: tri["|".join(win)] += 1
        fs = [d(x) for x in R_FS.findall(b)]; ts = R_TS.search(b)
        s0 = b.find(b'"sections"', 0, tgt_end); s1 = b.find(b'"overlay"', s0) if s0 > 0 else -1
        secs = R_SEC.findall(b, s0, s1) if s0 > 0 and s1 > s0 else []
        sigs = sorted({d(x) for x in R_SIG.findall(b, sig_at)}) if sig_at > 0 else []
        i0 = b.find(b'"imports":', 0, tgt_end); i1 = b.find(b'"exported_dll_name"', i0) if i0 > 0 else -1
        imports = []
        if i0 > 0 and i1 > i0:
            for blk in b[i0:i1].split(b'"dll":')[1:]:
                m = re.match(rb'\s*"([^"]*)"', blk)
                if m:
                    dll = d(m.group(1)).lower()
                    imports += [f"{dll}:{d(x)}" for x in re.findall(rb'"name":\s*"([^"]*)"', blk)]
        u0 = b.find(b'"summary": {'); u1 = b.find(b'"enhanced"', u0) if u0 > 0 else -1
        summ = {}
        if u0 > 0 and u1 > u0:
            sb = b[u0:u1]
            for key in (b"files", b"read_files", b"write_files", b"delete_files", b"keys", b"read_keys", b"write_keys",
                        b"delete_keys", b"executed_commands", b"resolved_apis", b"mutexes", b"created_services", b"started_services"):
                m = re.search(rb'"' + key + rb'":\s*\[((?:\s*"(?:[^"\\]|\\.)*"\s*,?)*)\s*\]', sb)
                if not m: continue
                items = re.findall(rb'"((?:[^"\\]|\\.)*)"', m.group(1))
                summ[d(key)] = len(items)
                if key == b"resolved_apis": summ["resolved_apis_list"] = sorted({d(x) for x in items})[:500]
        imp = R_IMP.search(b, 0, tgt_end); av = R_AV.findall(b); ty = R_TYPE.search(b, 0, tgt_end); pet = R_PET.search(b, 0, tgt_end)
        return dict(report=self.name, sha256=self.name[:-5], avclass_in_report=d(av[-1]) if av else None,
                    imphash=d(imp.group(1)) if imp else None, sections="|".join(d(x[0]) for x in secs),
                    section_entropy="|".join(d(x[1]) for x in secs), file_type=d(ty.group(1)) if ty else None,
                    pe_timestamp=d(pet.group(1)) if pet else None, first_seen=min(fs) if fs else None,
                    first_call=d(ts.group(1)) if ts else None, n_calls=n, n_proc=len(procs),
                    api=json.dumps(dict(api.most_common(400))), cat=json.dumps(dict(cat)),
                    tri=json.dumps(dict(tri.most_common(300))), sigs="|".join(sigs),
                    imports="|".join(imports[:3000]), summary=json.dumps(summ))


class Rec:
    def __init__(self, name, size):
        self.name, self.size, self.got = name, size, 0
        self.events = ijson.sendable_list()
        self.coro = ijson.parse_coro(self.events)
        self.api = collections.Counter(); self.cat = collections.Counter(); self.tri = collections.Counter()
        self.sigs = []; self.secs = []; self.sec_ent = []; self.imphash = None; self.av = None
        self.first_seen = None; self.first_call = None; self.n_calls = 0; self.n_proc = 0
        self.ftype = None; self.pe_ts = None; self.win = collections.deque(maxlen=3); self.done = False

    def feed(self, data):
        self.coro.send(data); self.got += len(data)
        for prefix, ev, val in self.events:
            if ev not in ("string", "number"):
                if prefix == "behavior.processes.item" and ev == "start_map":
                    self.n_proc += 1; self.win.clear()
                continue
            if prefix == P_API:
                self.api[val] += 1; self.n_calls += 1; self.win.append(val)
                if len(self.win) == 3: self.tri["|".join(self.win)] += 1
            elif prefix == P_CAT: self.cat[val] += 1
            elif prefix == P_TS:
                if self.first_call is None or val < self.first_call: self.first_call = val
            elif prefix == P_FS:
                if self.first_seen is None or val < self.first_seen: self.first_seen = val
            elif prefix == P_SIG: self.sigs.append(val)
            elif prefix == P_IMP: self.imphash = val
            elif prefix == P_SEC: self.secs.append(val)
            elif prefix == P_SECE: self.sec_ent.append(str(val))
            elif prefix == P_AV: self.av = val
            elif prefix == P_TYPE: self.ftype = val
            elif prefix == P_PET: self.pe_ts = val
        del self.events[:]
        if self.got >= self.size and not self.done:
            self.coro.close(); self.done = True

    def row(self):
        return dict(report=self.name, sha256=self.name[:-5], avclass_in_report=self.av, imphash=self.imphash,
                    sections="|".join(map(str, self.secs)), section_entropy="|".join(self.sec_ent),
                    file_type=self.ftype, pe_timestamp=self.pe_ts, first_seen=self.first_seen,
                    first_call=self.first_call, n_calls=self.n_calls, n_proc=self.n_proc,
                    api=json.dumps(dict(self.api.most_common(400))), cat=json.dumps(dict(self.cat)),
                    tri=json.dumps(dict(self.tri.most_common(300))), sigs="|".join(sorted(set(self.sigs))))


class IO(Py7zIO):
    def __init__(self, rec): self.rec = rec; self.n = 0
    def write(self, d):
        if not self.rec.done: self.rec.feed(bytes(d))
        self.n += len(d); return len(d)
    def read(self, size=None): return b""
    def seek(self, o, w=0): return 0
    def flush(self): pass
    def size(self): return self.n


import glob as _glob, os as _os
DONE = set()
for _p in _glob.glob(OUT + ".part*.parquet"):
    DONE |= set(pd.read_parquet(_p, columns=["report"]).report)


class Fac(WriterFactory):
    def __init__(self, sizes): self.sizes = sizes; self.recs = []; self.skipped = []; self.lock = threading.Lock(); self.part = len(_glob.glob(OUT + ".part*.parquet"))
    def flush_rows(self, final=False):
        ready = [r for r in self.recs if r.done and r.name.endswith(".json") and r.name not in DONE]
        if ready and (final or len(ready) >= 500):
            pd.DataFrame([r.row() for r in ready]).to_parquet(f"{OUT}.part{self.part:03d}.parquet"); self.part += 1
            for r in ready: DONE.add(r.name)
            self.recs = [r for r in self.recs if not r.done]
    def create(self, fn):
        self.flush_rows()
        r = (RecFast if FAST else Rec)(fn, self.sizes.get(fn, 1 << 62))
        if fn in DONE: r.done = True; r.feed = lambda data: None  # parsed in an earlier (interrupted) run
        if not fn.endswith(".json"):
            self.skipped.append(fn); r.done = True  # never opened or parsed; logged
        with self.lock: self.recs.append(r)
        return IO(r)


t0 = time.time()
with py7zr.SevenZipFile(VOL, password="infected") as z:
    L = z.list()
    names = [x.filename for x in L if not x.is_directory]
    sizes = {x.filename: x.uncompressed for x in L}
    fac = Fac(sizes)
    targets = names[:LIMIT] if LIMIT else None
    z.extract(targets=targets, factory=fac)
fac.flush_rows(final=True)
parts = sorted(_glob.glob(OUT + ".part*.parquet"))
allrows = pd.concat([pd.read_parquet(p) for p in parts], ignore_index=True).drop_duplicates("report")
allrows.to_parquet(OUT)
for p in parts: _os.remove(p)
rows = allrows
print(json.dumps(dict(volume=VOL, members=len(names), parsed=len(rows), skipped_non_json=fac.skipped,
                      seconds=round(time.time() - t0), uncompressed_gb=round(sum(sizes.values()) / 1e9, 2))), flush=True)
