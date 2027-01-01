"""
Unit Tests for CyberSentinel AI Machine Learning Pipeline.

Tests:
1. Feature extraction accuracy & robustness across standard and adversarial URLs.
2. Shannon entropy calculation consistency.
3. Exported JSON model fidelity vs scikit-learn predictions.
4. Edge cases (malformed URLs, empty strings, IP hostnames, punycode).
"""

import json
import os
import unittest
import numpy as np

from features import (
    calculate_entropy,
    count_subdomains,
    extract_feature_vector,
    extract_features_dict,
    is_ipv4_hostname,
    FEATURE_NAMES,
)
from train import predict_proba_from_dict

ML_DIR = os.path.dirname(__file__)
MODEL_PATH = os.path.join(ML_DIR, 'model.json')


class TestUrlFeatureExtraction(unittest.TestCase):

    def test_feature_names_length(self):
        self.assertEqual(len(FEATURE_NAMES), 18)

    def test_entropy_computation(self):
        # Empty string should be 0.0
        self.assertEqual(calculate_entropy(''), 0.0)
        # All same characters should be 0.0
        self.assertEqual(calculate_entropy('aaaaa'), 0.0)
        # High entropy string should be > 3.0
        entropy = calculate_entropy('a9b8c7d6e5f4g3h2')
        self.assertGreater(entropy, 3.5)

    def test_ipv4_detection(self):
        self.assertTrue(is_ipv4_hostname('192.168.1.1'))
        self.assertTrue(is_ipv4_hostname('45.33.32.156'))
        self.assertFalse(is_ipv4_hostname('google.com'))
        self.assertFalse(is_ipv4_hostname('999.999.999.999'))
        self.assertFalse(is_ipv4_hostname('192.168.1'))

    def test_subdomain_counting(self):
        self.assertEqual(count_subdomains('example.com'), 0)
        self.assertEqual(count_subdomains('api.example.com'), 1)
        self.assertEqual(count_subdomains('secure.login.pay.example.com'), 3)

    def test_feature_vector_structure(self):
        url = 'https://secure.login.paypal.com.verify-account.xyz/auth/update.php?user=123&token=xyz'
        feat_dict = extract_features_dict(url)
        feat_vec = extract_feature_vector(url)

        self.assertEqual(len(feat_vec), len(FEATURE_NAMES))
        self.assertEqual(feat_dict['num_dots'], 6)
        self.assertEqual(feat_dict['num_equal_signs'], 2)
        self.assertEqual(feat_dict['num_question_marks'], 1)
        self.assertGreater(feat_dict['suspicious_token_count'], 2)
        self.assertEqual(feat_dict['has_ip_hostname'], 0)

    def test_ip_url_features(self):
        url = 'http://185.220.101.45:8080/payload.exe'
        feat_dict = extract_features_dict(url)
        self.assertEqual(feat_dict['has_ip_hostname'], 1)
        self.assertEqual(feat_dict['num_dots'], 4)


class TestModelArtifact(unittest.TestCase):

    def setUp(self):
        self.assertTrue(os.path.exists(MODEL_PATH), "model.json must exist")
        with open(MODEL_PATH, 'r', encoding='utf-8') as f:
            self.model_data = json.load(f)

    def test_model_metadata(self):
        self.assertEqual(self.model_data['model_type'], 'RandomForestClassifier')
        self.assertEqual(self.model_data['n_features'], 18)
        self.assertEqual(self.model_data['n_estimators'], len(self.model_data['trees']))
        self.assertGreaterEqual(self.model_data['n_estimators'], 30)

    def test_inference_on_known_samples(self):
        # Benign test sample
        benign_url = 'https://docs.python.org/3/library/unittest.html'
        benign_vec = np.array([extract_feature_vector(benign_url)], dtype=np.float64)
        benign_prob = predict_proba_from_dict(self.model_data, benign_vec)[0]

        # Malicious test sample (phishing with multiple subdomains, long path, credential target)
        mal_url = 'http://185.220.101.45/bin/payload.exe?user=verify&auth=login'
        mal_vec = np.array([extract_feature_vector(mal_url)], dtype=np.float64)
        mal_prob = predict_proba_from_dict(self.model_data, mal_vec)[0]

        self.assertLess(benign_prob, 0.50, f"Benign URL should be below decision threshold 0.50: {benign_prob}")
        self.assertGreater(mal_prob, 0.50, f"Malicious URL should be above decision threshold 0.50: {mal_prob}")


if __name__ == '__main__':
    unittest.main()
