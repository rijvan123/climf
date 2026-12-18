# Data sources and provenance

**Article:** A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discovery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis. Submitted to the *International Journal of Machine Learning and Cybernetics* (Springer).

**Author:** Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India. E-mail: rijvan.beg@gmail.com. GitHub and Zenodo: rijvan123.

**Repository:** https://github.com/rijvan123/climf (release v1.0.0, MIT licence). **Archive:** https://doi.org/10.5281/zenodo.25392647

| Stream | Dataset | Source | Licence | Use |
|---|---|---|---|---|
| D1 | EMBER2024 (features, thrember v3) | huggingface.co/datasets/joyce8/EMBER2024 | Apache-2.0 | 15 monthly tasks, challenge set |
| D2 | WinMET v3 (CAPEv2 reports) | doi.org/10.5281/zenodo.16414116 | GPL-3.0-or-later | 4 quarterly tasks |
| D3 | Splunk attack_data (Windows logs) | github.com/splunk/attack_data, commit e0985e7 | Apache-2.0 | 741 episodes, 13 half-year tasks, timelines |
| D4, D4dyn | Quo Vadis (static and Speakeasy) | huggingface.co/datasets/dtrizna/quovadis-ember, quovadis-speakeasy | Apache-2.0 | 2 tasks |
| D5 | Avast-CTU Public CAPEv2 (reduced reports) | github.com/avast/avast-ctu-cape-dataset | MIT | 11 quarterly tasks, transfer |

Every downloaded file is listed in `logs/Data_Provenance_Log.csv` with URL, size, SHA-256, checksum comparison, licence and access time. Raw data are not redistributed.

## Known data notes

- Three revoked ATT&CK identifiers map to identifiers that were themselves revoked later (T1073, T1150, T1162); the crosswalk resolves them in a second step (tests/test_schemas.py). The D3 index applies one step, which affects no D3 episode; one CAPE signature with T1073 maps to the parent technique T1574.
- One attack_data episode (suspicious_spawn_svchost_old, task 10) carries the label T1035.009, which does not exist in any ATT&CK version (the revoked parent T1035 maps to T1569.002). It was kept as labelled by the source; it affects 1 of 741 episodes.
