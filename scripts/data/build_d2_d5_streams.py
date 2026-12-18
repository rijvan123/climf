# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""D2 WinMET and D5 Avast-CTU task streams: hashed behaviour features (no fitted vocabulary, so no
leakage), behaviour tokens for profiles, CAPE signature -> ATT&CK v20.1 techniques, quarterly tasks by
report date, zero-day lists, variant clusters (imphash key; signature-set Jaccard merge), label-quality
table (AVClass vs CAPE), and the shared cross-source feature space (imports + behaviour summary).
Usage: python build_d2_d5_streams.py D2|D5. Author: Rijvan Beg, SRM University-AP."""
from climf.paths import DATA, SCHEMAS, WORK
import glob, hashlib, json, sys
import numpy as np, pandas as pd
from sklearn.feature_extraction import FeatureHasher
from climf import variant_clusters as vc
S = f"{WORK}/streams"; ZD = f"{DATA}/zero_day_lists"; RES = f"{DATA}/summaries"
which = sys.argv[1]
sig2t = pd.read_csv(f"{SCHEMAS}/cape_signature_to_attack_v20.1.csv").fillna("")
sig2t = {r.signature: [t for t in r.ttps_v20_1.split("|") if t] for r in sig2t.itertuples()}
SUMK = ["files", "read_files", "write_files", "delete_files", "keys", "read_keys", "write_keys", "delete_keys",
        "executed_commands", "resolved_apis", "mutexes", "created_services", "started_services"]


def hashed(dicts, n):
    return FeatureHasher(n, input_type="dict", alternate_sign=False).transform(dicts).toarray().astype(np.float32)


def common_space(D):
    """Cross-source features shared by WinMET full and Avast-CTU reduced reports."""
    imp = hashed([{x: 1.0 for x in str(s).split("|") if x} for s in D.imports.fillna("")], 1024)
    sm = [json.loads(s) if isinstance(s, str) and s else {} for s in D.summary]
    cnt = np.log1p(np.array([[x.get(k, 0) for k in SUMK] for x in sm], np.float32))
    ra = hashed([{a: 1.0 for a in x.get("resolved_apis_list", [])} for x in sm], 512)
    return np.hstack([imp, cnt, ra])


if which == "D2":
    D = pd.concat([pd.read_parquet(f) for f in sorted(glob.glob(f"{WORK}/parsed/d2/vol*.parquet"))], ignore_index=True)
    lab = json.load(open(f"{WORK}/raw/d2/reports_consensus_label.json"))
    D["avclass"] = D.sha256.map(lambda s: (lab.get(s) or {}).get("avclass"))
    D["cape_label"] = D.sha256.map(lambda s: (lab.get(s) or {}).get("cape"))
    D["date"] = pd.to_datetime(D.first_seen.fillna(D.first_call).str.slice(0, 19), errors="coerce")
    D["fam"] = D.avclass.where(D.avclass.notna() & (D.avclass != "(n/a)") & (D.avclass != ""), "__unlabelled__")
    api = [json.loads(s) for s in D.api]; tri = [json.loads(s) for s in D.tri]; cat = [json.loads(s) for s in D.cat]
    F = np.hstack([np.log1p(hashed(api, 1024)), np.log1p(hashed(tri, 1024)), np.log1p(hashed(cat, 64)),
                   hashed([{s: 1.0 for s in str(x).split("|") if s} for x in D.sigs], 512), common_space(D)])
    D["ttps"] = ["|".join(sorted({t for s in str(x).split("|") if s for t in sig2t.get(s, [])})) for x in D.sigs]
    D["tokens"] = ["|".join([f"cat:{k}" for k in c] + [f"tri:{k.replace('|', '>')}" for k in list(t)[:50]] +
                            [f"sig:{s}" for s in str(g).split("|") if s] + [x for x in str(tt).split("|") if x])
                   for c, t, g, tt in zip(cat, tri, D.sigs, D.ttps)]
    setcol = "sigs"
    # label quality: AVClass vs CAPE agreement (both present)
    both = D[D.avclass.notna() & D.cape_label.notna() & (D.avclass != "(n/a)") & (D.cape_label != "(n/a)")]
    pd.DataFrame([dict(stream="D2", n_reports=len(D), avclass_labelled=int((D.fam != "__unlabelled__").sum()),
                       both_labelled=len(both), agreement=float((both.avclass.str.lower() == both.cape_label.str.lower()).mean()))]
                 ).to_csv(f"{RES}/D2_label_quality.csv", index=False)
else:
    D = pd.read_parquet(f"{WORK}/parsed/d5/avast_ctu.parquet")
    D["date"] = pd.to_datetime(D.date, errors="coerce"); D["fam"] = D.classification_family.fillna("__unlabelled__")
    F = common_space(D)
    sm = [json.loads(s) for s in D.summary]
    D["ttps"] = ""; D["tokens"] = ["|".join(f"rapi:{a}" for a in x.get("resolved_apis_list", [])[:100]) for x in sm]
    D["sigs"] = ["|".join(x.get("resolved_apis_list", [])) for x in sm]; setcol = "sigs"  # reduced reports carry no signatures
D = D.drop_duplicates("sha256").reset_index(drop=True); F = F[D.index.values] if len(F) != len(D) else F
D["label"] = 1
D["quarter"] = D.date.dt.to_period("Q").astype(str)
# quarters with < 200 reports are merged into the next quarter (stated)
q = D.quarter.value_counts().sort_index(); mrg, carry = {}, []
for k in q.index:
    carry.append(k)
    if q[k] >= 200 or k == q.index[-1]:
        for c in carry: mrg[c] = k
        carry = []
keys = sorted(set(mrg.values()))
if len(keys) > 1 and sum(q[k_] for k_ in q.index if mrg[k_] == keys[-1]) < 200:  # a short final quarter joins the previous task
    mrg = {k_: (keys[-2] if v == keys[-1] else v) for k_, v in mrg.items()}
D["task_q"] = D.quarter.map(mrg); tq = sorted(D.task_q.dropna().unique()); D["task"] = D.task_q.map({k: i + 1 for i, k in enumerate(tq)})
# variant key: imphash (not a model input), else SHA-256 of sorted section names
D["vkey"] = [i if isinstance(i, str) and len(i) == 32 else "sec:" + hashlib.sha256("|".join(sorted(str(s).split("|"))).encode()).hexdigest()[:16]
             for i, s in zip(D.imphash, D.sections)]
lab = D[D.fam != "__unlabelled__"]
lab = vc.build(lab, "fam", "vkey", setcol)
D = D.join(lab[["variant_cluster", "variant_split"]]); D["variant_split"] = D.variant_split.fillna("none")
S_ = D[D.fam != "__unlabelled__"]; first = S_.groupby("fam").task.min()
cnt_first = S_[S_.task == S_.fam.map(first)].groupby("fam").size()
for t in range(2, len(tq) + 1):
    z = S_[(S_.task == t) & (S_.fam.map(first) == t)].groupby("fam").size().rename("n").reset_index()
    z["m_min_ok"] = z.n >= 10; z["stream"] = which; z["task"] = t; z["quarter"] = tq[t - 1]
    z.to_csv(f"{ZD}/{which}_task{t:02d}.csv", index=False)
D = D.dropna(subset=["task"]); D["task"] = D.task.astype(int)
np.save(f"{S}/{which.lower()}_X.npy", F[D.index.values].astype(np.float32))
keep = ["sha256", "fam", "label", "task", "task_q", "date", "imphash", "vkey", "variant_cluster", "variant_split", "tokens", "ttps"]
D[keep].reset_index(drop=True).to_parquet(f"{S}/{which.lower()}_meta.parquet")
np.save(f"{S}/{which.lower()}_common_X.npy", (common_space(D) if which == "D2" else F[D.index.values]).astype(np.float32))
summ = D.groupby(["task", "task_q"]).agg(n=("sha256", "size"), families=("fam", "nunique"),
        new_families=("fam", lambda s: int((s.map(first) == D.loc[s.index, "task"]).sum()))).reset_index()
summ.to_csv(f"{RES}/{which}_task_summary.csv", index=False)
print(summ.to_string()); print("features", F.shape, "variant clusters", lab.variant_cluster.nunique(), lab.variant_split.value_counts().to_dict())
