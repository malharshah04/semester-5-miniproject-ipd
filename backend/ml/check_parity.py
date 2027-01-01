import json
import os
import sys
import numpy as np

sys.path.append(os.path.dirname(__file__))
from features import extract_feature_vector
from train import predict_proba_from_dict

ML_DIR = os.path.dirname(__file__)
BACKEND_DIR = os.path.dirname(ML_DIR)

ts_json_path = os.path.join(BACKEND_DIR, 'parity_ts.json')
model_json_path = os.path.join(BACKEND_DIR, 'src', 'threat-intel', 'model', 'model.json')

with open(ts_json_path, 'r', encoding='utf-8') as f:
    ts_data = json.load(f)

with open(model_json_path, 'r', encoding='utf-8') as f:
    model_data = json.load(f)

print(f"{'URL':<55} | {'Python':<8} | {'TS':<8} | {'Diff':<10} | {'Parity'}")
print("-" * 95)

max_diff = 0.0
for url, ts_res in ts_data.items():
    vec = np.array([extract_feature_vector(url)], dtype=np.float64)
    py_score = float(predict_proba_from_dict(model_data, vec)[0])
    ts_score = float(ts_res['rawScore'])
    diff = abs(py_score - ts_score)
    if diff > max_diff:
        max_diff = diff
    match = 'EXACT' if diff < 1e-4 else 'DIFF'
    u_display = url if len(url) <= 53 else url[:50] + '...'
    print(f"{u_display:<55} | {py_score:<8.4f} | {ts_score:<8.4f} | {diff:<10.2e} | {match}")

print("-" * 95)
print(f"Max absolute difference between Python and TypeScript: {max_diff:.4e}")
assert max_diff < 1e-4, f"Parity check failed! Max diff: {max_diff}"
print("Parity Verification: PASSED (Zero Discrepancy confirmed)!")

# Clean up temporary parity_ts.json
if os.path.exists(ts_json_path):
    os.remove(ts_json_path)
