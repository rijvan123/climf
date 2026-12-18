# Safety and privacy

**Article:** A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discovery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis. Submitted to the *International Journal of Machine Learning and Cybernetics* (Springer).

**Author:** Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India. E-mail: rijvan.beg@gmail.com. GitHub and Zenodo: rijvan123.

**Repository:** https://github.com/rijvan123/climf (release v1.0.0, MIT licence). **Archive:** https://doi.org/10.5281/zenodo.25392647

- No live malware: only published features, recorded sandbox reports, event logs and metadata. No sample binary is downloaded, unpacked or executed; no sandbox, emulator, packer or obfuscator is run.
- Archives are read with isolated Python streaming parsers; nothing shipped with a dataset is executed. An archive member that is an executable would be deleted unopened and logged.
- Only datasets that need no account or request form are used, under their stated licences.
- User, host and IP fields in telemetry are pseudonymised with a keyed HMAC-SHA-256 before modelling. The key is not part of this repository.
- Every input, verdict and result is recorded in a SHA-256 hash-chained ledger (`climf.provenance`).
