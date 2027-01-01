"""
Validation Audit & Baseline Comparison Script for CyberSentinel AI.

Compares:
1. Dummy Classifier (majority baseline)
2. Single-Feature Heuristic Baseline (rule-based)
3. Logistic Regression Baseline (linear model)
4. Random Forest Classifier
5. Real-World Benchmark Evaluation (using open real-world URLs from malicious_phish.csv)
"""

import json
import os
import sys
import urllib.request
import numpy as np
from sklearn.dummy import DummyClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix

sys.path.append(os.path.dirname(__file__))
from dataset import load_dataset, split_train_test_no_leakage
from features import extract_feature_vector, FEATURE_NAMES

ML_DIR = os.path.dirname(__file__)


def run_baselines():
    print("=" * 60)
    print("STAGE 1 VALIDATION AUDIT & BASELINE COMPARISON")
    print("=" * 60)

    # 1. Load synthetic dataset
    urls, labels = load_dataset()
    train_urls, test_urls, y_train, y_test = split_train_test_no_leakage(urls, labels, test_ratio=0.20, random_seed=42)

    X_train = np.array([extract_feature_vector(u) for u in train_urls], dtype=np.float64)
    X_test = np.array([extract_feature_vector(u) for u in test_urls], dtype=np.float64)

    results = {}

    # Baseline 1: Dummy Majority Classifier
    dummy = DummyClassifier(strategy='most_frequent')
    dummy.fit(X_train, y_train)
    y_pred_dummy = dummy.predict(X_test)
    results['Dummy (Majority)'] = {
        'accuracy': float(accuracy_score(y_test, y_pred_dummy)),
        'precision': float(precision_score(y_test, y_pred_dummy, zero_division=0)),
        'recall': float(recall_score(y_test, y_pred_dummy, zero_division=0)),
        'f1': float(f1_score(y_test, y_pred_dummy, zero_division=0)),
        'cm': confusion_matrix(y_test, y_pred_dummy).tolist(),
    }

    # Baseline 2: Single-Feature Heuristic Rule (suspicious_token_count > 0 or has_ip == 1)
    # Feature 17 is suspicious_token_count, Feature 16 is has_ip_hostname
    token_idx = FEATURE_NAMES.index('suspicious_token_count')
    ip_idx = FEATURE_NAMES.index('has_ip_hostname')
    y_pred_heuristic = ((X_test[:, token_idx] >= 1) | (X_test[:, ip_idx] == 1)).astype(int)
    results['Single-Feature Heuristic Rule'] = {
        'accuracy': float(accuracy_score(y_test, y_pred_heuristic)),
        'precision': float(precision_score(y_test, y_pred_heuristic, zero_division=0)),
        'recall': float(recall_score(y_test, y_pred_heuristic, zero_division=0)),
        'f1': float(f1_score(y_test, y_pred_heuristic, zero_division=0)),
        'cm': confusion_matrix(y_test, y_pred_heuristic).tolist(),
    }

    # Baseline 3: Logistic Regression (linear model)
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    lr = LogisticRegression(random_state=42, max_iter=1000)
    lr.fit(X_train_scaled, y_train)
    y_pred_lr = lr.predict(X_test_scaled)
    y_proba_lr = lr.predict_proba(X_test_scaled)[:, 1]
    results['Logistic Regression (Linear)'] = {
        'accuracy': float(accuracy_score(y_test, y_pred_lr)),
        'precision': float(precision_score(y_test, y_pred_lr, zero_division=0)),
        'recall': float(recall_score(y_test, y_pred_lr, zero_division=0)),
        'f1': float(f1_score(y_test, y_pred_lr, zero_division=0)),
        'roc_auc': float(roc_auc_score(y_test, y_proba_lr)),
        'cm': confusion_matrix(y_test, y_pred_lr).tolist(),
    }

    # Model: Random Forest
    rf = RandomForestClassifier(n_estimators=30, max_depth=6, random_state=42)
    rf.fit(X_train, y_train)
    y_pred_rf = rf.predict(X_test)
    y_proba_rf = rf.predict_proba(X_test)[:, 1]
    results['Random Forest (Ensemble)'] = {
        'accuracy': float(accuracy_score(y_test, y_pred_rf)),
        'precision': float(precision_score(y_test, y_pred_rf, zero_division=0)),
        'recall': float(recall_score(y_test, y_pred_rf, zero_division=0)),
        'f1': float(f1_score(y_test, y_pred_rf, zero_division=0)),
        'roc_auc': float(roc_auc_score(y_test, y_proba_rf)),
        'cm': confusion_matrix(y_test, y_pred_rf).tolist(),
    }

    print("\n--- SYNTHETIC DATASET MODEL COMPARISON ---")
    print(f"{'Model':<30} | {'Accuracy':<8} | {'Precision':<9} | {'Recall':<8} | {'F1-Score':<8} | {'ROC-AUC':<8}")
    print("-" * 85)
    for model_name, m in results.items():
        auc_str = f"{m.get('roc_auc', 0.0):.4f}" if 'roc_auc' in m else "N/A"
        print(f"{model_name:<30} | {m['accuracy']:<8.4f} | {m['precision']:<9.4f} | {m['recall']:<8.4f} | {m['f1']:<8.4f} | {auc_str:<8}")

    # 2. Real-World Generalization Test using independent real-world URLs from open malicious_phish.csv mirror
    print("\n--- REAL-WORLD BENCHMARK GENERALIZATION TEST ---")
    real_urls, real_labels = fetch_real_benchmark_samples(limit_per_class=250)
    if real_urls:
        X_real = np.array([extract_feature_vector(u) for u in real_urls], dtype=np.float64)
        y_pred_real = rf.predict(X_real)
        y_proba_real = rf.predict_proba(X_real)[:, 1]

        acc_real = accuracy_score(real_labels, y_pred_real)
        prec_real = precision_score(real_labels, y_pred_real, zero_division=0)
        rec_real = recall_score(real_labels, y_pred_real, zero_division=0)
        f1_real = f1_score(real_labels, y_pred_real, zero_division=0)
        auc_real = roc_auc_score(real_labels, y_proba_real)
        cm_real = confusion_matrix(real_labels, y_pred_real).tolist()

        results['Real-World Generalization (RF)'] = {
            'accuracy': float(acc_real),
            'precision': float(prec_real),
            'recall': float(rec_real),
            'f1': float(f1_real),
            'roc_auc': float(auc_real),
            'cm': cm_real,
            'samples': len(real_labels),
        }

        print(f"Evaluated on {len(real_labels)} independently sourced real-world URLs:")
        print(f"  Accuracy:  {acc_real:.4f} ({acc_real*100:.2f}%)")
        print(f"  Precision: {prec_real:.4f} ({prec_real*100:.2f}%)")
        print(f"  Recall:    {rec_real:.4f} ({rec_real*100:.2f}%)")
        print(f"  F1-Score:  {f1_real:.4f} ({f1_real*100:.2f}%)")
        print(f"  ROC-AUC:   {auc_real:.4f}")
        print(f"  Confusion Matrix [[TN, FP], [FN, TP]]: {cm_real}")
    else:
        print("Could not retrieve real-world benchmark samples (network unavailable).")

    return results


def fetch_real_benchmark_samples(limit_per_class: int = 250):
    """Fetches real-world URLs from the open malicious_phish benchmark stream."""
    url = 'https://raw.githubusercontent.com/mango-cat/ECS171-Project/master/malicious_phish.csv'
    req = urllib.request.Request(url, headers={'User-Agent': 'CyberSentinel-Audit/1.0'})

    benign: list[str] = []
    malicious: list[str] = []

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            # Skip header
            resp.readline()
            for line in resp:
                if len(benign) >= limit_per_class and len(malicious) >= limit_per_class:
                    break
                decoded = line.decode('utf-8', errors='ignore').strip()
                parts = decoded.rsplit(',', 1)
                if len(parts) == 2:
                    raw_u, label_str = parts[0].strip(), parts[1].strip()
                    if label_str == 'benign' and len(benign) < limit_per_class:
                        benign.append(raw_u)
                    elif label_str in ('phishing', 'malware') and len(malicious) < limit_per_class:
                        malicious.append(raw_u)

        all_urls = benign + malicious
        all_labels = [0] * len(benign) + [1] * len(malicious)
        return all_urls, all_labels
    except Exception as e:
        print(f"Warning: Failed to fetch online benchmark: {e}")
        return [], []


if __name__ == '__main__':
    run_baselines()
