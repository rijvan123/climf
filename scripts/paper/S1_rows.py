# CLIMF: A Continual Learning-Based Intelligent Malware Forensics Framework for Zero-Day Threat Discov
#        ery, Polymorphic Behaviour Profiling, and Automated Cyberattack Evidence Analysis
# Code for the article submitted to the International Journal of Machine Learning and Cybernetics (Springer).
# Author: Rijvan Beg, Department of Computer Science and Engineering, SRM University-AP,
#         Amaravati-522240, Andhra Pradesh, India <rijvan.beg@gmail.com> (GitHub and Zenodo: rijvan123)
# Repository: https://github.com/rijvan123/climf   Archive: https://doi.org/10.5281/zenodo.25392647
# Copyright (c) 2026 Rijvan Beg. Released under the MIT licence (see LICENSE).
# ESM Table S1 literature matrix: (manuscript ref no., methods/techniques, idea used in CLIMF, limitation, research gap (G1-G3))
# Content restricted to what Sect. 2, Table 1 and the Reference Verification Log state about each study.
R = [
(1, "Benchmark of 3.2 million files in six formats with family and behaviour tags and an undetected-at-first challenge set", "Main continual stream D1 and its challenge set", "Dataset paper; static features only for PE files", "G1: a stream in which new families must be both rejected and learned"),
(2, "Malware detection modelled as a data stream with drift detectors and stream classifiers", "Stream view of detection and drift", "Recall of stream classifiers collapses as malware evolves; no rejection of unknown families", "G1"),
(3, "Analysis of pitfalls (sampling bias, data snooping, label inaccuracy) in security ML", "Evaluation protocol: time splits, no leakage", "Guidance paper; no method", "-"),
(4, "Temporal and spatial bias constraints and the AUT metric for malware classifiers", "AUT metric (Eq. 17) and time-aware evaluation", "Evaluation framework; classifiers are trained once", "G1"),
(5, "Survey of file packing techniques and analysis approaches", "Packing and polymorphism in threat model A1", "Survey; no learning under drift", "G2"),
(6, "Measurement study of malware lineage across versions", "Families evolve through versions that share behaviour", "Manual lineage; no learned profiles", "G2"),
(8, "Review of machine-learning methods in digital forensics and incident response", "Forensic workload and the role of learned tools", "Review; no evidence-timeline method", "G3"),
(9, "Systematisation of timeline-based event reconstruction", "Timeline terminology and evaluation gaps", "SoK; no learned assembler", "G3"),
(10, "Evaluation of tamper resistance of forensic artefacts during reconstruction", "Anti-forensic masks and gap flags", "Describes the problem; no learned detector of gaps", "G3"),
(11, "GAN-based generative replay for class-incremental malware family classification", "GAN replay baseline (R1)", "Closed-set; stores no unknown-family signal; no rejection", "G1"),
(12, "Distribution-aware replay of stored samples for continual malware analysis", "Distribution-aware replay baseline (R1)", "Closed-set; exact samples stored", "G1"),
(13, "Contrastive autoencoder that detects and explains drifting samples", "CADE-style drift detector (R2)", "Trained once; no continual update or coverage guarantee", "G1"),
(14, "Multimodal dual-embedding network for malware open-set recognition", "Open-set recognition of malware", "Trained once; no continual update or family discovery", "G1"),
(15, "Conformal evaluation to reject unreliable predictions under drift", "Conformal rejection as baseline idea", "Ordinary (exchangeable) conformal; no coverage under shift", "G1"),
(16, "Weighted conformal prediction under covariate shift", "Density-ratio weighted threshold (Eqs. 8-9)", "General method; not applied to malware streams", "G1"),
(17, "Attention-based localisation of API calls for ATT&CK techniques", "Per-sample technique mapping", "No tactic ordering, gap flags, continual model or ledger", "G3"),
(18, "Retrieval of ATT&CK techniques from unstructured threat reports", "Technique mapping from text", "Text reports, not telemetry; no timelines", "G3"),
(19, "Self-attention encoder for dynamic malware analysis reports", "Dynamic-report view (D4dyn source)", "Trained once; detection only", "G1, G2"),
(20, "Dataset of Windows malware execution traces (CAPEv2)", "Zero-day and profiling stream D2", "Dataset paper", "G2"),
(21, "Framework that generates datasets of malware execution traces with label sources", "Label provenance of D2", "Dataset tooling", "-"),
(22, "Lightweight CNN for malware classification (IJMLC)", "Closed-set classifier contrast", "Trained once on a fixed split", "G1"),
(23, "Benchmark for malware family classification under concept drift", "Label noise and drift of family labels", "Benchmark; no continual open-set method", "G1, G2"),
(28, "Classifier with exemplars and nearest-mean rule for class-incremental learning", "iCaRL baseline (R1); prototype classifier", "Stores exemplars; closed-set; vision benchmarks", "G1"),
(29, "Brain-inspired replay of internal representations", "Latent (not input) generative replay", "Closed-set; non-security data", "G1"),
(30, "Exemplar-based class-incremental intrusion detection (IJMLC)", "Class-incremental security learner contrast", "Stores exemplars; closed-set", "G1"),
(31, "Unified generative replay with open-set recognition", "Combining replay and open-set scores", "Image benchmarks; no shift-weighted threshold or discovery loop", "G1"),
(32, "Drift-triggered diffusion replay for zero-day network attacks", "Closest recent competitor for drift-aware replay", "Network flows; no conformal guarantee or family discovery", "G1"),
(33, "Survey of open-set recognition (OpenMax and related scores)", "OpenMax-style baseline (R2)", "Survey", "G1"),
(34, "Survey of generalised out-of-distribution detection", "MSP, energy and Mahalanobis baselines (R2)", "Survey", "G1"),
(35, "Ensemble-based robust novelty detection (IJMLC)", "Novelty detection contrast", "No continual update or family discovery", "G1"),
(36, "Autoencoder-based concept-drift detection for data streams (IJMLC)", "Drift monitoring in layer L1", "Detects drift only; no rejection guarantee", "G1"),
(38, "Classification and online clustering of zero-day malware", "Discovery of unseen families by clustering", "No replay, continual learner or error control", "G1"),
(39, "Contrastive learning of Android malware family embeddings robust to obfuscation", "Variant-robust embedding idea (Eq. 4)", "Static and trained once; no profiles or drift test", "G2"),
(41, "Survey of provenance-based intrusion detection", "Attack reconstruction from system events", "Graph detection; no ATT&CK-ordered evidence report or ledger", "G3"),
(44, "Survey of membership-inference attacks", "Privacy test of the latent generator", "Survey", "-"),
]
