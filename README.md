# CLIMF: continual learning-based intelligent malware forensics framework

**Article:** A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discovery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis. Submitted to the *International Journal of Machine Learning and Cybernetics* (Springer).

**Author:** Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India. E-mail: rijvan.beg@gmail.com. GitHub and Zenodo: rijvan123.

**Repository:** https://github.com/rijvan123/climf (release v1.0.0, MIT licence). **Archive:** https://doi.org/10.5281/zenodo.25392647

CLIMF learns continually from a stream of malware evidence without storing past samples, rejects zero-day families at a stated false-alarm rate under drift, discovers and confirms candidate families under a label budget, keeps variant-invariant behaviour profiles of polymorphic families, and turns its verdicts into ATT&CK v20.1-ordered evidence timelines with gap flags and a SHA-256 hash-chained ledger.

## Layout

| Path | Contents |
|---|---|
| `climf/` | Python package: `core` (encoder, prototypes, latent CVAE replay, density-ratio weighted conformal threshold, HDBSCAN discovery, profile decoder, metrics), `methods` (CLIMF and baselines R0-R3), `streams`, `variant_clusters`, `sigma_rules`, `provenance`, `paths` |
| `scripts/data/` | Fetch, checksum and parse the five public datasets; build task streams, zero-day lists and variant clusters; leakage checks |
| `scripts/experiments/` | Run every method on every stream and seed; ablations, sensitivity, profiles, timelines, ledger, privacy; aggregation and result figures |
| `scripts/comparison/` | Re-implemented MalCL-style, MADAR-style and CADE-style comparison |
| `scripts/figures/`, `scripts/paper/` | Diagram sources (Figs 1-3, ESM Fig. S1), result-figure scripts, the supplementary-material generator and the manuscript checks |
| `scripts/runs/` | The job queues and runners used for the five-seed runs |
| `schemas/` | ATT&CK Enterprise v20.1 techniques, tactic order and revoked-ID crosswalk; CAPE signature mapping; profile, timeline, ledger, variant-cluster and mask schemas |
| `configs/` | Default hyper-parameters |
| `data/` | Task summaries and zero-day family lists (no raw data) |
| `results/` | Aggregated results (mean and s.d. over five seeds, paired tests) and per-run summaries |
| `logs/` | Data Provenance Log, Reference Verification Logs and Novelty Logs |
| `docs/` | Data, reproduction, figure and safety notes |
| `tools/` | `check_metadata.py` and `update_doi.py` |
| `tests/` | Unit tests (`python -m pytest`) |

## Install

```bash
git clone https://github.com/rijvan123/climf.git
cd climf
python -m pip install -e ".[data,test]"
python -m pytest -q
```

Python 3.13, CPU only. Pinned versions are in `requirements.txt`. The EMBER2024 feature code (thrember) is installed from FutureComputing4AI/EMBER2024 at commit 0ef753e.

## Reproduce

See `docs/reproduce.md`. In short: set `CLIMF_WORK` to a directory with several tens of GB free, run the scripts in `scripts/data/` to fetch and parse the datasets, run `scripts/experiments/run_stream.py` for each stream, method and seed (queues in `scripts/runs/`), then `scripts/experiments/aggregate.py` to rebuild `results/s5_tables/`.

## Data and safety

All data are public and fetched from their publishers (`docs/data.md`). Only features, recorded sandbox reports, event logs and metadata are used: no sample binary is downloaded, unpacked or executed, and no sandbox or emulator is run. User, host and IP fields are pseudonymised with a keyed HMAC before modelling; the key is read from `CLIMF_HMAC_KEY` and is never stored here. Values are labelled measured, simulated (analyst oracle, anti-forensic masks), synthetic (replayed latents) or reported (cited work).

## Evidence ledger

`logs/ledger/evidence_ledger_S5.jsonl` is the SHA-256 hash-chained ledger of every input file, parsed output and result file of the study (1,948 entries; `python -c "from climf import provenance as P; print(P.verify_ledger('logs/ledger/evidence_ledger_S5.jsonl'))"`). Its head hash, anchored by this release and its Zenodo deposit, is

`a3f4bf3587e39aaab6674303d94cfee492dfead0ccab47271579498ad0b85bb8`

## Citation

Please cite the article and this software (`CITATION.cff`, `CITATION.bib`).

## Licence

MIT, Copyright (c) 2026 Rijvan Beg. Datasets keep their own licences.
