# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Variant clusters group near-identical behaviour sets and split each family 60/20/20."""
import pandas as pd
from climf import variant_clusters as vc


def test_clusters_and_split():
    rows = []
    for c in range(10):
        for k in range(3):
            rows.append(dict(fam="A", key=f"k{c}_{k}", toks="|".join([f"t{c}_{j}" for j in range(10)] + ([f"x{k}"] if k else []))))
    df = vc.build(pd.DataFrame(rows), "fam", "key", "toks", seed=0)
    assert df.variant_cluster.nunique() == 10
    counts = df.drop_duplicates("variant_cluster").variant_split.value_counts().to_dict()
    assert counts == {"train": 6, "val": 2, "unseen_test": 2}
