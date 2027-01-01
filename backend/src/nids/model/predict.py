"""
NIDS Prediction Script for CyberSentinel AI.
Loads the original trained UNSW-NB15 Random Forest Pipeline (intrusion_detection_model.pkl).
Performs batch inference on network flow CSV data.
Strictly excludes 'id', 'label', and 'attack_cat' from model features (zero ground-truth leakage).
Supports standard UNSW-NB15 column aliases for seamless CSV input compatibility.
"""

import sys
import os
import json
import warnings
warnings.filterwarnings("ignore")
import joblib
import pandas as pd
import numpy as np

# Ensure dill is imported in case unpickling requires it
try:
    import dill
except ImportError:
    pass

# Compatibility shims for unpickling scikit-learn models across versions
try:
    import sklearn.compose._column_transformer as _ct
    if not hasattr(_ct, '_RemainderColsList'):
        class _RemainderColsList(list):
            pass
        _ct._RemainderColsList = _RemainderColsList
except Exception:
    pass

try:
    from sklearn.impute import SimpleImputer
    _orig_si_transform = SimpleImputer.transform
    def _patched_si_transform(self, X):
        if not hasattr(self, '_fill_dtype'):
            self._fill_dtype = getattr(self.statistics_, 'dtype', None)
        return _orig_si_transform(self, X)
    SimpleImputer.transform = _patched_si_transform
except Exception:
    pass

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Candidate paths for the original trained model
CANDIDATE_MODEL_PATHS = [
    os.path.join(BASE_DIR, "intrusion_detection_model.pkl"),
    os.path.join(BASE_DIR, "..", "model", "intrusion_detection_model.pkl"),
    os.path.join(os.getcwd(), "src", "nids", "model", "intrusion_detection_model.pkl"),
    os.path.join(os.getcwd(), "ml", "nids", "intrusion_detection_model.pkl"),
    os.path.join(os.getcwd(), "dist", "nids", "model", "intrusion_detection_model.pkl"),
]

# Core UNSW-NB15 metadata and categorical columns
CATEGORICAL_COLS = ["proto", "service", "state"]
META_COLS = ["id", "label", "attack_cat", "timestamp", "srcip", "dstip", "sport", "dsport"]

# Standard UNSW-NB15 column naming aliases (e.g. training set abbreviations vs raw feature names)
UNSW_ALIAS_MAP = {
    "spkts": "Spkts",
    "dpkts": "Dpkts",
    "sinpkt": "Sintpkt",
    "dinpkt": "Dintpkt",
    "sjit": "Sjit",
    "smean": "smeansz",
    "dmean": "dmeansz",
}


def load_model():
    """Loads the original trained intrusion_detection_model.pkl pipeline."""
    for path in CANDIDATE_MODEL_PATHS:
        normalized = os.path.normpath(path)
        if os.path.exists(normalized):
            return joblib.load(normalized)
    raise FileNotFoundError(
        f"Original model intrusion_detection_model.pkl not found in candidates: {CANDIDATE_MODEL_PATHS}"
    )


def run_inference(csv_path: str):
    try:
        if not os.path.exists(csv_path):
            print(json.dumps({"error": f"CSV file not found at: {csv_path}"}))
            sys.exit(1)

        # 1. Read CSV
        df = pd.read_csv(csv_path)
        total_records = len(df)
        if total_records == 0:
            print(json.dumps({"error": "Uploaded CSV file contains no data rows."}))
            sys.exit(1)

        # Cap processing for real-time safety (10,000 max rows)
        if total_records > 10000:
            df = df.iloc[:10000].copy()
            total_records = len(df)

        # 2. Extract ground truth labels if present (STRICTLY FOR VALIDATION METRICS, NEVER FOR MODEL INPUT)
        actual_labels = None
        has_actual_labels = False
        if "label" in df.columns:
            has_actual_labels = True
            actual_labels = df["label"].astype(int).tolist()
        elif "attack_cat" in df.columns:
            has_actual_labels = True
            actual_labels = [
                0 if str(cat).strip().lower() in ["normal", "0", "nan", "none"] else 1
                for cat in df["attack_cat"]
            ]

        # 3. Apply standard column aliases so both shortened and standard UNSW-NB15 CSVs are accepted
        df_aliased = df.rename(columns=UNSW_ALIAS_MAP)

        # 4. Clean and isolate input feature matrix
        # Drop metadata / target columns
        features_df = df_aliased.drop(columns=META_COLS, errors="ignore").copy()

        # Load the original model pipeline
        pipeline = load_model()

        # Identify expected features from the pipeline's ColumnTransformer or Pipeline
        expected_features = None
        if hasattr(pipeline, "feature_names_in_"):
            expected_features = list(pipeline.feature_names_in_)
        elif hasattr(pipeline, "steps") and len(pipeline.steps) > 0:
            first_step = pipeline.steps[0][1]
            if hasattr(first_step, "feature_names_in_"):
                expected_features = list(first_step.feature_names_in_)

        # Standardize categorical columns
        for col in CATEGORICAL_COLS:
            if col in features_df.columns:
                features_df[col] = (
                    features_df[col]
                    .astype(str)
                    .replace(["-", "nan", "None", ""], "unknown")
                    .fillna("unknown")
                )
            else:
                features_df[col] = "unknown"

        # Standardize and fill numeric columns
        numeric_cols = features_df.select_dtypes(include=[np.number]).columns
        features_df[numeric_cols] = features_df[numeric_cols].fillna(0)

        # Align features with expected schema if available
        if expected_features:
            for feat in expected_features:
                if feat not in features_df.columns:
                    features_df[feat] = 0
            X_input = features_df[expected_features].copy()
        else:
            X_input = features_df.copy()

        # 5. Run inference using the original pipeline
        preds = pipeline.predict(X_input)
        probs = pipeline.predict_proba(X_input) if hasattr(pipeline, "predict_proba") else None

        # 6. Aggregate statistics
        normal_count = int(np.sum(preds == 0))
        attack_count = int(np.sum(preds == 1))
        attack_percentage = (
            round((attack_count / total_records) * 100, 2) if total_records > 0 else 0.0
        )

        # 7. Confusion matrix if ground truth was present
        confusion_matrix_data = None
        if has_actual_labels and actual_labels is not None:
            y_true = np.array(actual_labels[:total_records])
            y_pred = np.array(preds)

            tn = int(np.sum((y_true == 0) & (y_pred == 0)))
            fp = int(np.sum((y_true == 0) & (y_pred == 1)))
            fn = int(np.sum((y_true == 1) & (y_pred == 0)))
            tp = int(np.sum((y_true == 1) & (y_pred == 1)))

            accuracy = round(float(np.mean(y_true == y_pred)), 4)
            precision = round(float(tp / (tp + fp)), 4) if (tp + fp) > 0 else 0.0
            recall = round(float(tp / (tp + fn)), 4) if (tp + fn) > 0 else 0.0
            f1 = (
                round(float(2 * precision * recall / (precision + recall)), 4)
                if (precision + recall) > 0
                else 0.0
            )

            confusion_matrix_data = {
                "trueNegative": tn,
                "falsePositive": fp,
                "falseNegative": fn,
                "truePositive": tp,
                "accuracy": accuracy,
                "precision": precision,
                "recall": recall,
                "f1Score": f1,
            }

        # 8. Compile per-record details (up to 1000 records for API response efficiency)
        detailed_records = []
        limit_details = min(total_records, 1000)

        for i in range(limit_details):
            pred_val = int(preds[i])
            is_attack = pred_val == 1
            conf = 1.0
            p_attack = 1.0 if is_attack else 0.0

            if probs is not None:
                p_attack = float(probs[i, 1])
                conf = float(probs[i, pred_val])

            risk_score = round(p_attack * 100, 1)
            if risk_score >= 80:
                risk_level = "CRITICAL"
            elif risk_score >= 50:
                risk_level = "HIGH"
            elif risk_score >= 25:
                risk_level = "MEDIUM"
            else:
                risk_level = "LOW"

            rec = {
                "index": i + 1,
                "prediction": "Attack" if is_attack else "Normal",
                "predictedClass": pred_val,
                "confidence": round(conf * 100, 1),
                "riskScore": risk_score,
                "riskLevel": risk_level,
                "proto": str(df.get("proto", pd.Series(["unknown"] * total_records)).iloc[i]),
                "service": str(df.get("service", pd.Series(["unknown"] * total_records)).iloc[i]),
                "state": str(df.get("state", pd.Series(["unknown"] * total_records)).iloc[i]),
                "dur": float(df.get("dur", pd.Series([0.0] * total_records)).iloc[i]),
                "sbytes": int(df.get("sbytes", pd.Series([0] * total_records)).iloc[i])
                if pd.notnull(df.get("sbytes", pd.Series([0] * total_records)).iloc[i])
                else 0,
                "dbytes": int(df.get("dbytes", pd.Series([0] * total_records)).iloc[i])
                if pd.notnull(df.get("dbytes", pd.Series([0] * total_records)).iloc[i])
                else 0,
            }

            if has_actual_labels and actual_labels is not None:
                actual_val = int(actual_labels[i])
                rec["actualLabel"] = "Attack" if actual_val == 1 else "Normal"
                rec["isCorrect"] = actual_val == pred_val

            detailed_records.append(rec)

        result = {
            "success": True,
            "totalRecords": total_records,
            "normalCount": normal_count,
            "attackCount": attack_count,
            "attackPercentage": attack_percentage,
            "hasActualLabels": has_actual_labels,
            "confusionMatrix": confusion_matrix_data,
            "predictions": detailed_records,
            "truncated": total_records > limit_details,
            "modelInfo": {
                "algorithm": "Random Forest",
                "dataset": "UNSW-NB15",
                "estimators": 150,
                "binaryClassification": "Normal (0) vs Attack (1)",
                "source": "intrusion_detection_model.pkl (Original Mini Project Model)",
            },
        }

        print(json.dumps(result))

    except Exception as e:
        error_res = {
            "success": False,
            "error": str(e),
        }
        print(json.dumps(error_res))
        sys.exit(1)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps({"error": "Usage: python predict.py <path_to_csv>"}))
        sys.exit(1)
    run_inference(sys.argv[1])
