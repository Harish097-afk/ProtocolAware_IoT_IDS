# Protocol-Aware IoT Intrusion Detection System (`ProtocolAware_IoT_IDS`)

A **Protocol-Routed CorrAUC Top-8 Ensemble** for IoT intrusion detection on the **UNSW BoT-IoT (5% subset)** dataset, auditing and extending the IEEE ICADAAI 2026 baseline (*Abbasi et al.*).

Instead of running all 32 flow/window features through a single monolithic model, incoming flows in the deployed Phase 4–5 architecture are routed by network protocol:
- **`tcp` & `udp`** -> Pruned specialist Random Forests (`n_estimators=50`, `max_depth=16` in the serialized single-core edge bundle) using only each protocol's **Top-8 CorrAUC** features (**75% fewer features**).
- **`arp`, `icmp`, `ipv6-icmp`** (< 100 training flows or single-class in Phase 4–5 via `MIN_SAMPLES_FOR_ROUTER = 100`) -> Safe fallback to a bundled **32-feature Global Random Forest**. *(Note: Phase 3's prototype router evaluated deterministic constant routes for single-class `icmp`/`ipv6-icmp` and a specialist `arp` tree on 41 flows before introducing the `< 100` fallback guard in Phase 4.)*

---

## Repository Structure

~~~text
ProtocolAware_IoT_IDS/
├── .github/
│   ├── dependabot.yml                            # Weekly pip & GitHub Actions security updates
│   └── workflows/security-ci.yml                 # Secret scan, notebook AST & pickle integrity CI
├── notebooks/
│   ├── 01_data_audit_and_baseline.ipynb              # Phase 1-2: Identifier leakage audit & baseline ablation
│   ├── 02_corrauc_and_protocol_routing.ipynb         # Phase 3: CorrAUC ranking & prototype protocol router
│   ├── 03_imbalanced_multiclass_generalization.ipynb # Phase 4: 100,561-flow imbalanced & 5-class eval
│   └── 04_xai_edge_benchmarking.ipynb                # Phase 5: Figures, edge profiling, stats & LaTeX tables
├── scripts/
│   └── verify_and_load_models.py                 # SHA-256 + pickle opcode allowlist verifier before joblib.load
├── artifacts/
│   ├── figures/                                      # 300 DPI publication plots
│   ├── metrics/                                      # Phase 1-5 CSV/JSON outputs & ieee_tables.tex
│   └── models/                                       # Serialized single-core joblib bundles + SHA256SUMS.txt
├── requirements.txt
├── SECURITY.md
├── LICENSE
└── .gitignore
~~~

> **Dataset & Credentials Note:** Raw BoT-IoT 5% CSVs (`reduced_data_1.csv`–`reduced_data_4.csv`, ~1.03 GB total) are excluded via `.gitignore`. Place the four CSV files in `data/raw/`, or set `KAGGLE_USERNAME` / `KAGGLE_KEY` (via environment variables, Colab Secrets, or the interactive `getpass` prompt in Notebook 01) to download them automatically.

---

## Key Audit Fixes Over the ICADAAI 2026 Baseline

1. **Full 5% Dataset Coverage:** Streamed all `3,668,522` raw rows (vs. `nrows=50000` partial slice in the base paper, where Reconnaissance appeared largest instead of DDoS/DoS).
2. **Identifier & Timestamp Leakage Removal:** Audited and removed `pkSeqID` (single-feature AUC `0.9751`), `stime` (`0.9875`), and `ltime` (`0.9869`), alongside IP/port session identifiers (`saddr`, `sport`, `daddr`, `dport`).
3. **Strict Pre-Split Hygiene:** Applied `SMOTE` strictly inside `imblearn.pipeline` training folds—zero synthetic rows touch held-out test sets.
4. **Scaled Baselines:** Added `StandardScaler` in the RBF-SVM pipeline, lifting accuracy from `52.27%` (unscaled baseline) to **`99.43%`** without identifier leakage.
5. **Realistic Imbalance & 5-Class Detection:** Scaled testing from `704` binary flows to **`20,113` imbalanced test flows** across `DDoS`, `DoS`, `Reconnaissance`, `Normal`, and rare `Theft` (`79` total flows).
6. **Per-Protocol Threshold Calibration:** Tuned attack probability thresholds (`0.90` for `tcp`/`udp`) on an internal validation split, reducing binary test FPR from `2.11%` to **`0.00%`** (`0/95` Normal flows misclassified on this split).

---

## Results Summary

### Phase 2 - Identifier/Timestamp Leakage Ablation (704 Held-Out Test Flows)

| Track | Model | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Track_A_With_Leakage_21F` | RandomForest_Tuned | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 |
| `Track_A_With_Leakage_21F` | XGBoost | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 |
| `Track_A_With_Leakage_21F` | LogisticRegression_Scaled | 0.9957 | 0.9984 | 0.9967 | 0.9975 | 0.0105 | 0.9994 | 0.9999 |
| `Track_A_With_Leakage_21F` | SVM_RBF_Scaled | 0.9943 | 0.9984 | 0.9951 | 0.9967 | 0.0105 | 0.9990 | 0.9999 |
| `Track_B_Leak_Free_18F` | RandomForest_Tuned | 0.9972 | 1.0000 | 0.9967 | 0.9984 | 0.0000 | 0.9998 | 1.0000 |
| `Track_B_Leak_Free_18F` | XGBoost | 0.9972 | 1.0000 | 0.9967 | 0.9984 | 0.0000 | 1.0000 | 1.0000 |
| `Track_B_Leak_Free_18F` | LogisticRegression_Scaled | 0.9943 | 0.9984 | 0.9951 | 0.9967 | 0.0105 | 0.9949 | 0.9991 |
| `Track_B_Leak_Free_18F` | SVM_RBF_Scaled | 0.9943 | 0.9984 | 0.9951 | 0.9967 | 0.0105 | 0.9883 | 0.9958 |

### Phase 3 - Prototype Protocol Routing (2,000 Test Flows, 32 Behavioral/Window Features)

| Architecture | Features/Flow | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC | Batch (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Global_RF_All_32F` | 32 | 0.9990 | 0.9995 | 0.9995 | 0.9995 | 0.0105 | 1.0000 | 1.0000 | 94.81 |
| `Protocol_Routed_CorrAUC_Top5` | 5 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 205.82 |
| `Protocol_Routed_CorrAUC_Top8` | 8 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 217.48 |
| `Protocol_Routed_CorrAUC_Top12` | 12 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 219.57 |

### Phase 4 - Imbalanced Binary & 5-Class Taxonomy (20,113 Test Flows)

**Binary Detection**

| Model | Features | Accuracy | Balanced Acc | Macro-F1 | FPR | FNR | ROC-AUC | PR-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Global_RF_All_32F (Imbalanced)` | 32 | 1.00000 | 1.00000 | 1.00000 | 0.00000 | 0.00000 | 1.00000 | 1.00000 |
| `Protocol_Routed_CorrAUC_Top8 (Imbalanced)` | 8 | 0.99995 | 0.99998 | 0.99737 | 0.00000 | 0.00005 | 1.00000 | 1.00000 |

**5-Class Report (`Protocol_Routed_CorrAUC_Top8`)**

| Class | Precision | Recall | F1-Score | Support |
| :--- | :---: | :---: | :---: | :---: |
| DDoS | 0.9985 | 0.9997 | 0.9991 | 10,506 |
| DoS | 0.9994 | 0.9982 | 0.9988 | 8,999 |
| Normal | 1.0000 | 0.9895 | 0.9947 | 95 |
| Reconnaissance | 0.9980 | 0.9960 | 0.9970 | 497 |
| Theft | 1.0000 | 1.0000 | 1.0000 | 16 |
| **Overall Accuracy** | — | — | **0.9989** | **20,113** |
| **Macro Avg** | **0.9992** | **0.9967** | **0.9979** | **20,113** |
| **Weighted Avg** | **0.9989** | **0.9989** | **0.9989** | **20,113** |

### Phase 5 - Single-Core Edge Benchmark (`n_jobs=1`) & 10-Fold Significance

| Model | Features | Disk (MB) | Traced Heap (MB)* | Batch 2,000 (ms) | Flow (ms) | Flows/s | Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Global_RF_All_32F (Single-Core)` | 32 | 1.278 | 0.985 | 66.59 | 0.0333 | 30,034.1 | PASS |
| `Protocol_Routed_CorrAUC_Top8 (Single-Core)` | 8 | 2.459 | **0.156** | 99.14 | 0.0496 | 20,172.9 | PASS |

*\*Measured via Python `tracemalloc` peak heap allocation during inference (`0.985 MB` -> `0.156 MB`, 84.2% lower traced Python heap; note that `tracemalloc` excludes native Cython/C allocations and process RSS). The `2.459 MB` disk bundle embeds the `1.278 MB` global fallback model (~`1.18 MB` for the routed TCP/UDP specialist forests).*

- **10-Fold Stratified Paired Test (`Routed Top-8` vs. `Global 32F` on 25,000 flows):** Mean Macro-F1 `0.9892` vs. `0.9909` (`Δ = -0.0017`, paired *t*-test `t = -1.0163, p = 0.3360`; paired Wilcoxon signed-rank `p = 0.0488`) — trading a `0.17` percentage-point difference in 5-class Macro-F1 for a **75% reduction in per-flow features** on `tcp`/`udp` traffic.

---

## Figures

### Protocol-Conditioned CorrAUC Divergence
![CorrAUC Divergence](artifacts/figures/fig1_corrauc_protocol_divergence.png)

### 5-Class Normalized Confusion Matrix
![Confusion Matrix](artifacts/figures/fig2_multiclass_confusion_matrix.png)

### TCP vs. UDP Specialist Feature Importances
![Feature Importances](artifacts/figures/fig3_protocol_feature_importances.png)

---

## Limitations & Methodological Notes

1. **Small Benign Sample & Shared 477 Normal Pool:** The BoT-IoT 5% subset contains only **477 real Normal flows** (`95` in the 20% held-out test set). Because all 477 Normal records are included in both Phase 3 (10k subset used to rank Top-8 CorrAUC features on an 80% split) and Phase 4 (100k imbalanced subset), future re-runs should recompute CorrAUC strictly inside Phase 4's own `train_df` fold to eliminate cross-phase feature-selection overlap on benign flows.
2. **Window-Aggregated Counters & `seq`:** The 32 retained features exclude record/timestamp identifiers (`pkSeqID`, `stime`, `ltime`) and IP/port tuples, but still retain BoT-IoT's 100-flow sliding-window counters (`TnP_*`, `AR_P_*`, `N_IN_Conn_*`) and Argus `seq` (ranked #8 for `udp`), which strongly separate synthetic Cyber Range bursts from benign traffic. Observed `0.00%` FPR (`0/95`) reflects performance on this benchmark split rather than zero false alarms on live production networks.
3. **Planned Extensions:** Ablating sliding-window counters + `seq` (pure per-flow stateless features), applying Nadeau–Bengio variance-corrected CV testing, measuring full container RSS on ARM edge hardware, and cross-dataset generalization on **TON_IoT** and **CICIoT2023**.

---

## Authors & Reference

- **Group Members:** Harsh Sinha, Abhishek Kumar, Sujeet Kumar, Rahul Kumar
- **Baseline Reference:** A. Abbasi *et al.*, *"Protocol-Aware IoT Intrusion Detection Using Random Forest and CorrAUC,"* IEEE ICADAAI, 2026. DOI: `10.1109/ICADAAI64945.2026.11679187`
