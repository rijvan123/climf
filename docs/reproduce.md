# Reproducing the results

**Article:** A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discovery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis. Submitted to the *International Journal of Machine Learning and Cybernetics* (Springer).

**Author:** Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India. E-mail: rijvan.beg@gmail.com. GitHub and Zenodo: rijvan123.

**Repository:** https://github.com/rijvan123/climf (release v1.0.0, MIT licence). **Archive:** https://doi.org/10.5281/zenodo.25392647

1. `python -m pip install -e ".[data,test]"` and install thrember from FutureComputing4AI/EMBER2024 at commit 0ef753e.
2. `export CLIMF_WORK=/path/with/space` and place a random 32-byte key at `$CLIMF_WORK/secret/hmac.key` (or set `CLIMF_HMAC_KEY`).
3. Data: run, in `scripts/data/`, `d1_ember2024.py`, `d2_fetch_verify.py` then `d2_run_all.sh`, `d3_index.py` and `d3_fetch_parse.py`, `d4_quovadis_ember.py`, `d4_speakeasy_verify.py` and `d4_speakeasy_parse.py`, `d5_parse.py`, `cape_sig_attack.py`; then `build_d1_stream.py`, `build_d2_d5_streams.py`, `build_d3_stream.py`, `build_d4_dyn.py` and `leakage_check.py`.
4. Experiments: `scripts/experiments/run_stream.py --stream D2 --method climf --seed 0 --epochs 10 --Ts 16 --out $CLIMF_WORK/s5_runs` for every stream, method and seed (queues and runners in `scripts/runs/`); then `cade_run.py`, `profiles.py`, `timeline.py`, `ledger_test.py`, `ledger_replay.py`, `mia.py`, `cross_source.py`, `pred_audit.py`, `case_study.py`.
5. `scripts/experiments/aggregate.py` rebuilds `results/s5_tables/`; `scripts/comparison/s6_compare.py` rebuilds the comparison.
6. Unit tests: `python -m pytest -q`.

Defaults are in `configs/default.yaml`. A full five-seed run took several days on 4 CPU cores and 15 GB of memory; run at most two D1 gradient-boosting jobs at a time.
