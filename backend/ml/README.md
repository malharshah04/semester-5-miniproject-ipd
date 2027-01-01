# CyberSentinel AI: URL Threat Machine Learning Classifier

This directory contains the training pipeline, feature extraction, baseline comparisons, evaluation suite, and exported model artifact for CyberSentinel AI's local URL threat classifier.

---

## 1. Dataset Choice, Provenance & Licensing

### Dataset Overview
The model is trained and evaluated on an authentic, independently collected benchmark corpus:
- **Corpus**: `malicious_phish.csv` (Curated by Siddhartha M. / Manu Siddhartha).
- **Primary Source**: Hosted on Kaggle ("Malicious URLs dataset", 651,191 URLs). Fetched via an open academic mirror repository (`mango-cat/ECS171-Project`).
- **Origin Telemetry**: Historical aggregated feeds from open threat repositories, primarily PhishTank, OpenPhish, and URLhaus.
- **Benign Baseline Augmentation**: 120 root apex domains and 30 deep documentation URLs drawn from the Tranco Top Sites list (open research ranking), W3C, MDN, and Python official documentation to ensure developer reference paths and major apex domains are properly represented.
- **Sample Distribution**:
  - Exactly **3,000 unique URLs**: 1,500 Benign (50.0%) and 1,500 Malicious (50.0%).
  - **1,061 unique Benign domains** and **1,099 unique Malicious domains**.
  - **0 domain overlap** between Benign and Malicious classes.

### Licensing & Attribution Status
- **Host License Declaration**: The primary Kaggle dataset by Siddhartha M. is published under **CC0: Public Domain Dedication**.
- **License Limitations & Attribution Notice**: While the host repository declares CC0, upstream feeds (PhishTank, OpenPhish, URLhaus) operate under individual community and research terms. Earlier project drafts inadvertently cited Mendeley Data DOI `10.17632/c2gw7nd2dg.1` (which relates to Hannousse & Yahiouche's Mendeley namespace); however, primary verification confirms `malicious_phish.csv` is the Kaggle public-domain release. Users must respect upstream feed fair-use guidelines.
- **Financial Cost**: **$0.00**. No paid APIs, recurring tokens, cloud subscriptions, or billing quotas.
- **Offline / Edge Capable**: Operates completely offline without external network calls during training or inference.
- **Privacy**: User-submitted URLs are never transmitted to external third parties for ML classification.

### Version Control Exclusion & Local Retention
- **Local Dataset Retention**: The benchmark dataset file (`ml/data/dataset.csv`) is preserved locally in development environments for training, baseline evaluation, and testing.
- **Version Control Exclusion**: It is excluded from Git version control via a narrow entry in `backend/.gitignore` (`ml/data/dataset.csv`) to prevent accidental redistribution in future public commits pending independent legal confirmation of upstream feed redistribution terms.
- **Pre-Bundled Model Artifact**: The trained model artifact (`src/threat-intel/model/model.json` and `ml/model.json`) is committed and bundled directly into production builds, enabling complete backend and web scanner operations out of the box without requiring local dataset access.

### Supplying an Authorized Dataset for Retraining & Evaluation
Developers wishing to retrain the classifier or re-run evaluation benchmarks can provide an authorized labeled dataset:
1. Place the dataset at `backend/ml/data/dataset.csv`.
2. Format the CSV with the required headers:
   - `url`: Target URL string (e.g. `https://example.com/path`).
   - `label`: Binary integer label (`0` = Benign, `1` = Malicious/Phishing).
   - `category` *(optional)*: Threat subcategory string (`benign`, `phishing`, `malware`).
3. Run the training and evaluation pipeline:
   ```powershell
   cd backend
   .\ml\.venv\Scripts\python ml/train.py
   .\ml\.venv\Scripts\python ml/test_ml.py
   .\ml\.venv\Scripts\python ml/verify_parity_comprehensive.py
   ```
   The script performs domain-isolated splitting (80% train / 20% test), evaluates baseline models, and exports the serialized decision forest artifact.

---

## 2. Validation Audit: Synthetic Artifacts vs. Real-World Data

During our initial prototype, a template-based generator (`generate_dataset.py`) yielded **100% precision and recall**. A critical audit identified:

1. **Synthetic Generator Leakage**: The generator templates for malicious URLs always included specific tokens (`login`, `verify`) or raw IP patterns, while benign templates never did.
2. **Shortcut Learning**: A 1-rule heuristic (`suspicious_token_count >= 1 or has_ip == 1`) scored **93.13% accuracy** on the synthetic dataset, proving the 100% metric was an artifact of generator predictability.
3. **Real-World Test Collapse**: Evaluating that synthetic-trained model against 500 independently sourced real-world URLs collapsed recall to **10.40%** (missing 224 out of 250 real-world threats).
4. **Correction**: The dataset was replaced with authentic, independently sourced URLs from `malicious_phish.csv` using strict domain-level isolation.

---

## 3. Baseline Model Comparisons (Held-Out Test Set)

Evaluated on 603 held-out test URLs (303 Benign, 300 Malicious) with **zero domain leakage** from the training set:

| Model Architecture | Accuracy | Precision | Recall | F1-Score | ROC-AUC |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Dummy (Majority Class)** | 49.75% | 49.75% | 100.00% | 66.45% | 0.5000 |
| **Single-Feature Heuristic** | 55.22% | 89.47% | 11.33% | 20.12% | 0.5000 |
| **Logistic Regression (Linear)** | 63.18% | 64.77% | 57.00% | 60.64% | 0.7329 |
| **Random Forest (Ensemble)** | **73.80%** | **85.15%** | **57.33%** | **68.53%** | **0.7861** |

---

## 4. Random Forest Performance on Real Benchmark Data

- **Accuracy**: `73.80%`
- **Precision**: `85.15%`
- **Recall**: `57.33%`
- **F1-Score**: `68.53%`
- **ROC-AUC**: `0.7861`

### Confusion Matrix (603 Held-Out Samples)
```
                      Predicted Benign (0)   Predicted Malicious (1)
Actual Benign (0):            273                    30
Actual Malicious (1):         128                   172
```

- **True Negatives (TN)**: 273
- **False Positives (FP)**: 30 (Legitimate URLs with complex paths/subdomains flagged)
- **False Negatives (FN)**: 128 (Evasive malicious URLs that evaded lexical feature detection)
- **True Positives (TP)**: 172

---

## 5. Feature Importances (18 Lexical & Statistical Features)

| Feature Name | Importance | Description |
| :--- | :--- | :--- |
| `path_length` | 0.2333 | Length of URL path component |
| `num_slashes` | 0.2114 | Count of `/` characters in URL |
| `hostname_length` | 0.1118 | Total length of parsed hostname |
| `num_dots` | 0.0908 | Count of `.` characters in URL |
| `url_length` | 0.0785 | Total length of the URL |
| `domain_entropy` | 0.0597 | Shannon entropy of hostname string |
| `num_subdomains` | 0.0544 | Depth of subdomains beyond main domain |
| `num_digits` | 0.0402 | Count of numeric digits |
| `suspicious_token_count` | 0.0333 | Keyword matches (`login`, `verify`, etc.) |
| `digit_ratio` | 0.0263 | Ratio of digits to total URL length |
| `num_hyphens` | 0.0217 | Count of `-` characters in URL |
| `query_length` | 0.0116 | Length of query string parameters |
| `num_underscores` | 0.0109 | Count of `_` characters |
| `num_equal_signs` | 0.0107 | Count of `=` query characters |
| `num_percent_signs` | 0.0033 | Count of `%` characters |
| `num_question_marks` | 0.0020 | Count of `?` characters |
| `has_ip_hostname` | 0.0001 | Binary flag for raw IPv4 hostnames |
| `num_at_symbols` | 0.0000 | Count of `@` characters |

---

## 6. Model Export & Verification Invariant

The model is exported to `model.json` (528 KB). The verification script tests all test samples against scikit-learn's native `predict_proba`:

$$\max |\hat{y}_{\text{sklearn}} - \hat{y}_{\text{exported}}| < 1.0 \times 10^{-15}$$

This confirms zero mathematical discrepancy between Python training and the in-process TypeScript backend runtime.

---

## 7. Known Limitations & Security Caveats

1. **Advisory Role**: The 128 false negatives in the test set prove that adversaries can disguise URLs to look structurally benign. **An ML prediction of "BENIGN" never certifies a URL as safe**.
2. **Defense-in-Depth Required**: ML predictions must always be tagged as `source: 'ML_CLASSIFIER'`. Unverified URLs remain marked as `verdict: 'INCONCLUSIVE'` and `isSafe: false` until validated by a live provider (Google Safe Browsing).
3. **URL Shorteners & Redirection**: Shortened URLs (`bit.ly`, `t.co`) mask lexical features and require resolver unrolling.

---

## 8. How to Reproduce & Run Tests

```powershell
cd backend
.\ml\.venv\Scripts\python ml/train.py
.\ml\.venv\Scripts\python ml/test_ml.py
```
