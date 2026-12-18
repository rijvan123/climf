# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""D4 Quo Vadis dynamic stream (Speakeasy reports aggregated per sha256): hashed API and API 3-gram
counts; two tasks (January 2022 train -> April 2022 test). Author: Rijvan Beg, SRM University-AP."""
from climf.paths import DATA, WORK
import json
import numpy as np, pandas as pd
from sklearn.feature_extraction import FeatureHasher
D = pd.read_parquet(f"{WORK}/parsed/d4/speakeasy.parquet").drop_duplicates("sha256").reset_index(drop=True)
D["label"] = (~D.category.isin(["clean", "windows_syswow64"])).astype(int)
D["fam"] = np.where(D.label == 1, D.category, "__benign__"); D["task"] = np.where(D.split == "train", 1, 2)
H = lambda n: FeatureHasher(n, input_type="dict", alternate_sign=False)
api = [json.loads(s) for s in D.api]; tri = [json.loads(s) for s in D.tri]
X = np.hstack([np.log1p(H(1024).transform(api).toarray()), np.log1p(H(1024).transform(tri).toarray()),
               np.log1p(D[["n_entry_points", "n_api", "file_access", "errors"]].values)]).astype(np.float32)
D["tokens"] = ["|".join([f"api:{k}" for k in list(a)[:100]] + [f"tri:{k}" for k in list(t)[:50]]) for a, t in zip(api, tri)]
D["variant_cluster"] = ""; D["variant_split"] = "none"
np.save(f"{WORK}/streams/d4dyn_X.npy", X)
D[["sha256", "label", "fam", "task", "split", "category", "tokens", "variant_cluster", "variant_split", "n_api"]].to_parquet(f"{WORK}/streams/d4dyn_meta.parquet")
s = D.groupby(["task", "category"]).size().unstack(0); s.to_csv(f"{DATA}/summaries/D4_speakeasy_counts.csv"); print(s); print(X.shape, "empty traces", int((D.n_api == 0).sum()))
