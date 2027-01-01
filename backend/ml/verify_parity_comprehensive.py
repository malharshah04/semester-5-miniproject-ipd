"""
Comprehensive Parity Verification Script: Python vs TypeScript URL Classifier.

Verifies:
1. Feature extraction exact parity across all 18 features.
2. Inference score exact parity across:
   - Representative held-out URLs from authentic benchmark dataset (with domain-level isolation)
   - URLs with scores near the 0.5 threshold (e.g. 0.35 to 0.65)
   - Edge cases (bare domains, ports, IPs, deep subdomains, queries, punycode, embedded auth)
3. Classification decision parity (predictedClass: MALICIOUS vs BENIGN).
"""

import json
import os
import subprocess
import sys
import numpy as np

sys.path.append(os.path.dirname(__file__))
from dataset import load_dataset, split_train_test_no_leakage
from features import FEATURE_NAMES, extract_feature_vector, extract_features_dict
from train import predict_proba_from_dict

ML_DIR = os.path.dirname(__file__)
BACKEND_DIR = os.path.dirname(ML_DIR)
MODEL_JSON_PATH = os.path.join(BACKEND_DIR, 'src', 'threat-intel', 'model', 'model.json')
TEMP_URLS_PATH = os.path.join(BACKEND_DIR, 'parity_urls.json')
TEMP_TS_OUTPUT_PATH = os.path.join(BACKEND_DIR, 'parity_ts_out.json')


def gather_test_cases():
    urls, labels = load_dataset()
    _, test_urls, _, test_labels = split_train_test_no_leakage(urls, labels, test_ratio=0.20, random_seed=42)

    with open(MODEL_JSON_PATH, 'r', encoding='utf-8') as f:
        model_data = json.load(f)

    # Compute Python scores for all held-out test URLs to locate near-threshold samples
    test_vecs = np.array([extract_feature_vector(u) for u in test_urls], dtype=np.float64)
    py_scores = predict_proba_from_dict(model_data, test_vecs)

    selected_urls = []
    metadata = {}

    # 1. Held-out test samples near the 0.5 threshold (0.35 <= score <= 0.65)
    near_threshold_indices = [
        i for i, s in enumerate(py_scores) if 0.35 <= s <= 0.65
    ]
    # Pick up to 15 near-threshold held-out samples
    for idx in near_threshold_indices[:15]:
        u = test_urls[idx]
        selected_urls.append(u)
        metadata[u] = f"Held-out (Near-Threshold, score={py_scores[idx]:.4f})"

    # 2. Confident held-out benign samples (score < 0.25)
    benign_indices = [i for i, s in enumerate(py_scores) if s < 0.25]
    for idx in benign_indices[:10]:
        u = test_urls[idx]
        if u not in metadata:
            selected_urls.append(u)
            metadata[u] = f"Held-out (Benign, score={py_scores[idx]:.4f})"

    # 3. Confident held-out malicious samples (score > 0.75)
    mal_indices = [i for i, s in enumerate(py_scores) if s > 0.75]
    for idx in mal_indices[:10]:
        u = test_urls[idx]
        if u not in metadata:
            selected_urls.append(u)
            metadata[u] = f"Held-out (Malicious, score={py_scores[idx]:.4f})"

    # 4. Curated edge cases & boundary conditions
    edge_cases = [
        # Bare domains without trailing slash
        ('http://example.com', 'Edge: Bare HTTP domain no slash'),
        ('https://google.com', 'Edge: Bare HTTPS domain no slash'),
        ('https://tranco-list.eu', 'Edge: Bare domain European TLD'),
        # Bare domains with trailing slash
        ('http://example.com/', 'Edge: Bare HTTP domain with slash'),
        ('https://google.com/', 'Edge: Bare HTTPS domain with slash'),
        # Numeric IP hostnames
        ('http://192.168.1.1/admin', 'Edge: Private IPv4 router gateway'),
        ('http://185.220.101.5/login.php', 'Edge: Public IPv4 with path'),
        ('http://127.0.0.1:3000/api/v1/health', 'Edge: Loopback with port'),
        ('http://45.33.32.156:8080/payload.exe', 'Edge: Public IPv4 with port & ext'),
        # Deep paths and complex queries
        ('https://bank.example.com/auth/login?session=123&user=test&lang=en#token', 'Edge: Deep path, query & fragment'),
        ('https://docs.nestjs.com/techniques/database#typeorm-integration', 'Edge: Technical docs with anchor'),
        # Multiple subdomains
        ('http://a.b.c.d.e.f.phishing-target.xyz/confirm', 'Edge: 6 nested subdomains'),
        ('https://auth.secure.login.pay.paypal.com.verify.com', 'Edge: Deceptive multi-subdomain chain'),
        # Embedded credentials
        ('https://admin:pass123@legit-looking.org/dashboard', 'Edge: Embedded HTTP Basic credentials'),
        # Percent-encoded characters and spaces
        ('https://target.com/path%20with%20spaces?param=%21%40%23%24', 'Edge: Percent-encoded query & path'),
        # Punycode / Internationalized domain
        ('http://xn--80ak6aa92e.com/login', 'Edge: Punycode homograph domain'),
        # High entropy hostname
        ('https://asdf9876qwer1234zxcv0987.xyz/verify', 'Edge: High entropy domain string'),
        # Keyword-stuffed phishing candidate
        ('http://secure-login-verify-account-update-bank.com/signin.php', 'Edge: Keyword-stuffed hostname'),
        # Minimal short URL
        ('http://a.co', 'Edge: Extremely short bare URL'),
        ('https://t.co/xyz123', 'Edge: Shortened redirector URL'),
    ]

    for u, desc in edge_cases:
        if u not in metadata:
            selected_urls.append(u)
            metadata[u] = desc

    return selected_urls, metadata, model_data


def run_ts_evaluator(urls):
    with open(TEMP_URLS_PATH, 'w', encoding='utf-8') as f:
        json.dump(urls, f)

    runner_ts_code = """import * as fs from 'fs';
import { MlClassifierService } from './src/threat-intel/ml-classifier.service';

const service = new MlClassifierService();
service.onModuleInit();

const raw = fs.readFileSync('parity_urls.json', 'utf-8');
const urls = JSON.parse(raw);
const results: Record<string, any> = {};

for (const u of urls) {
  const feat = service.extractFeatures(u);
  const cls = service.classifyUrl(u);
  results[u] = {
    features: feat.features,
    vector: feat.vector,
    rawScore: cls.rawScore,
    predictedClass: cls.predictedClass,
  };
}

fs.writeFileSync('parity_ts_out.json', JSON.stringify(results), 'utf-8');
"""
    runner_script_path = os.path.join(BACKEND_DIR, '_temp_runner.ts')
    with open(runner_script_path, 'w', encoding='utf-8') as f:
        f.write(runner_ts_code)

    try:
        proc = subprocess.run(
            ['npx', 'ts-node', '_temp_runner.ts'],
            cwd=BACKEND_DIR,
            capture_output=True,
            text=True,
            shell=True,
        )
        if proc.returncode != 0:
            print("STDOUT:", proc.stdout)
            print("STDERR:", proc.stderr)
            raise RuntimeError(f"TypeScript evaluator failed with code {proc.returncode}")

        with open(TEMP_TS_OUTPUT_PATH, 'r', encoding='utf-8') as f:
            ts_results = json.load(f)

        return ts_results
    finally:
        if os.path.exists(runner_script_path):
            os.remove(runner_script_path)


def main():
    print("=" * 110)
    print("CyberSentinel AI: Comprehensive Python vs TypeScript Parity Verification")
    print("=" * 110)

    urls, metadata, model_data = gather_test_cases()
    print(f"Total verification URLs: {len(urls)} samples")

    print("\nRunning TypeScript inference via MlClassifierService...")
    ts_results = run_ts_evaluator(urls)

    max_score_diff = 0.0
    max_feat_diff = 0.0
    class_mismatches = 0
    near_threshold_count = 0

    print("\n" + "=" * 110)
    print(f"{'Category / Description':<38} | {'Py Score':<8} | {'TS Score':<8} | {'Diff':<8} | {'Py Class':<9} | {'TS Class':<9} | {'Parity'}")
    print("-" * 110)

    for u in urls:
        desc = metadata.get(u, 'Test sample')
        ts_res = ts_results[u]
        ts_score = float(ts_res['rawScore'])
        ts_class = ts_res['predictedClass']
        ts_vector = ts_res['vector']

        # Python evaluation
        py_dict = extract_features_dict(u)
        py_vec = extract_feature_vector(u)
        vec_np = np.array([py_vec], dtype=np.float64)
        py_score = float(predict_proba_from_dict(model_data, vec_np)[0])
        py_class = 'MALICIOUS' if py_score >= 0.50 else 'BENIGN'

        # Feature difference
        feat_diff = max(abs(pv - tv) for pv, tv in zip(py_vec, ts_vector))
        if feat_diff > max_feat_diff:
            max_feat_diff = feat_diff

        # Score difference (TS rounds rawScore to 4 decimals)
        diff = abs(py_score - ts_score)
        if diff > max_score_diff:
            max_score_diff = diff

        is_near_threshold = 0.35 <= py_score <= 0.65
        if is_near_threshold:
            near_threshold_count += 1

        match = 'EXACT' if (diff < 1e-4 and py_class == ts_class and feat_diff < 1e-4) else 'FAIL'
        if py_class != ts_class:
            class_mismatches += 1

        display_desc = desc if len(desc) <= 38 else desc[:35] + '...'
        print(f"{display_desc:<38} | {py_score:<8.4f} | {ts_score:<8.4f} | {diff:<8.2e} | {py_class:<9} | {ts_class:<9} | {match}")

    print("-" * 110)
    print(f"\nVerification Summary:")
    print(f"  - Total URLs evaluated:               {len(urls)}")
    print(f"  - Near-threshold samples [0.35, 0.65]: {near_threshold_count}")
    print(f"  - Maximum feature difference:          {max_feat_diff:.2e}")
    print(f"  - Maximum score difference:            {max_score_diff:.2e}")
    print(f"  - Classification class mismatches:     {class_mismatches}")

    # Clean up temp files
    for p in [TEMP_URLS_PATH, TEMP_TS_OUTPUT_PATH]:
        if os.path.exists(p):
            os.remove(p)

    assert max_feat_diff < 1e-4, f"Feature parity failed! Max diff: {max_feat_diff}"
    assert max_score_diff < 1e-4, f"Score parity failed! Max diff: {max_score_diff}"
    assert class_mismatches == 0, f"Class decision mismatch detected! Mismatches: {class_mismatches}"

    print("\nPARITY RESULT: 100% PERFECT PARITY CONFIRMED ACROSS ALL TEST CASES!")
    print("=" * 110)


if __name__ == '__main__':
    main()
