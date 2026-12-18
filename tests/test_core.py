# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
"""Unit tests of the CLIMF core: conformal thresholds, discovery helpers, profiles and metrics."""
import numpy as np
from climf import core as L


def test_split_threshold_coverage():
    rng = np.random.default_rng(0)
    s = rng.normal(size=2000); q = L.split_threshold(s[:1000], 0.1)
    assert abs((s[1000:] > q).mean() - 0.1) < 0.03


def test_weighted_threshold_equals_split_for_unit_weights():
    rng = np.random.default_rng(1)
    s = rng.normal(size=500); w = np.ones(500)
    q = L.weighted_threshold(s, w, np.ones(3), 0.05)
    assert np.allclose(q, L.split_threshold(s, 0.05))


def test_weighted_threshold_under_covariate_shift():
    rng = np.random.default_rng(2)
    zc = rng.normal(0, 1, (3000, 2)); zt = rng.normal(0.7, 1, (3000, 2))
    score = lambda z: np.abs(z[:, 0]) + 0.1 * rng.normal(size=len(z))
    sc, st = score(zc), score(zt)
    wf = L.density_ratio(zc, zt, seed=0)
    q = L.weighted_threshold(sc, wf(zc), wf(zt), 0.1)
    assert abs((st > q).mean() - 0.1) < 0.04


def test_js_bounds_and_symmetry():
    p, q = np.array([0.7, 0.2, 0.1]), np.array([0.1, 0.3, 0.6])
    assert 0 <= L.js(p, q) <= 1 and abs(L.js(p, q) - L.js(q, p)) < 1e-12 and L.js(p, p) < 1e-9


def test_drift_perm_test_detects_change():
    rng = np.random.default_rng(3)
    A = rng.dirichlet([5, 1, 1], 200); B = rng.dirichlet([1, 1, 5], 200)
    obs, p = L.drift_perm_test(A, B, n_perm=200, seed=0)
    assert p < 0.01
    _, p0 = L.drift_perm_test(A[:100], A[100:], n_perm=200, seed=0)
    assert p0 > 0.01


def test_forgetting_and_aut():
    a = np.array([[0.9, np.nan, np.nan], [0.7, 0.8, np.nan], [0.6, 0.7, 0.9]])
    st = L.forgetting_stats(a)
    assert abs(st["A_T"] - np.mean([0.6, 0.7, 0.9])) < 1e-9
    assert abs(st["F"] - np.mean([0.3, 0.1])) < 1e-9
    assert abs(L.aut([0.2, 0.4, 0.6]) - 0.4) < 1e-9


def test_holm_monotone_and_bounded():
    adj = L.holm([0.01, 0.04, 0.03, 0.5])
    assert np.all(adj <= 1) and np.all(adj >= np.array([0.01, 0.04, 0.03, 0.5]))
    assert abs(adj[0] - 0.04) < 1e-12


def test_oscr_perfect_and_prec_at_base_rate():
    ck = np.ones(100, bool); sk = np.zeros(100); sz = np.ones(100)
    assert L.oscr(ck, sk, sz) > 0.99
    assert abs(L.prec_at_base_rate(0.9, 0.1, 0.5) - 0.9) < 1e-12


def test_sha256_json_is_canonical():
    assert L.sha256_json({"a": 1, "b": 2}) == L.sha256_json({"b": 2, "a": 1})
