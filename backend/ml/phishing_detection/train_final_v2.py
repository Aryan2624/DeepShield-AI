"""
DeepShield AI - Phishing Detection Final Training v2

Purpose
-------
Build the final calibrated binary phishing-message detector from the existing
word-level TF-IDF + Linear SVM approach.

Data policy
-----------
- Uses the existing train/validation/test split files.
- The test split is never used for fitting, calibration, threshold tuning,
  or model selection.
- Train + validation are combined only for the final calibrated model.
- The final model exposes calibrated threat probabilities through
  predict_proba(), so the API can report a threat score on a 0-100 scale
  without treating a raw SVM margin as a probability.

Expected labels
---------------
0 = LEGITIMATE
1 = THREAT
"""

from __future__ import annotations

import json
import re
import time
import unicodedata
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

DATA_ROOT = Path(r"E:\DeepShield-Datasets\phishing_messages\processed")
MODEL_DIR = Path(r"backend\ml\saved_models")
OUTPUT_DIR = DATA_ROOT

TRAIN_PATH = DATA_ROOT / "phishing_train_v1.csv"
VALIDATION_PATH = DATA_ROOT / "phishing_validation_v1.csv"
TEST_PATH = DATA_ROOT / "phishing_test_v1.csv"

MODEL_PATH = MODEL_DIR / "phishing_detector_v2_calibrated.joblib"
METADATA_PATH = MODEL_DIR / "phishing_detector_v2_metadata.json"
EVAL_PATH = OUTPUT_DIR / "phishing_final_v2_test_metrics.json"
REPORT_PATH = OUTPUT_DIR / "phishing_final_v2_test_report.csv"


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

RANDOM_STATE = 42
CALIBRATION_FOLDS = 5

TFIDF_CONFIG = {
    "lowercase": True,
    "strip_accents": "unicode",
    "ngram_range": (1, 2),
    "min_df": 2,
    "max_df": 0.995,
    "max_features": 120_000,
    "sublinear_tf": True,
    "analyzer": "word",
}

SVM_CONFIG = {
    "C": 1.0,
    "class_weight": None,
    "random_state": RANDOM_STATE,
    "max_iter": 5000,
}


# ---------------------------------------------------------------------------
# Text normalization
# ---------------------------------------------------------------------------

def normalize_text(value: object) -> str:
    """Normalize message text without changing its security meaning."""
    if pd.isna(value):
        return ""

    text = str(value)
    text = unicodedata.normalize("NFKC", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def find_text_column(df: pd.DataFrame) -> str:
    """Find the text column used by the existing phishing dataset."""
    candidates = [
        "text_combined",
        "text",
        "message",
        "body",
        "content",
    ]

    for column in candidates:
        if column in df.columns:
            return column

    raise ValueError(
        f"Could not find a message-text column. Available columns: {list(df.columns)}"
    )


def load_split(path: Path) -> tuple[pd.Series, pd.Series]:
    if not path.exists():
        raise FileNotFoundError(f"Dataset split not found: {path}")

    df = pd.read_csv(path)

    if "label" not in df.columns:
        raise ValueError(f"'label' column missing from {path}")

    text_column = find_text_column(df)

    texts = df[text_column].map(normalize_text)
    labels = pd.to_numeric(df["label"], errors="raise").astype(int)

    if texts.eq("").any():
        empty_count = int(texts.eq("").sum())
        raise ValueError(f"{path.name} contains {empty_count} empty messages.")

    if not set(labels.unique()).issubset({0, 1}):
        raise ValueError(
            f"{path.name} contains unexpected labels: {sorted(labels.unique())}"
        )

    return texts, labels


# ---------------------------------------------------------------------------
# Data integrity
# ---------------------------------------------------------------------------

def assert_no_overlap(
    train_texts: pd.Series,
    validation_texts: pd.Series,
    test_texts: pd.Series,
) -> None:
    train_set = set(train_texts)
    validation_set = set(validation_texts)
    test_set = set(test_texts)

    train_val = len(train_set & validation_set)
    train_test = len(train_set & test_set)
    validation_test = len(validation_set & test_set)

    print("\nSplit overlap check")
    print("-------------------")
    print(f"Train ∩ Validation: {train_val}")
    print(f"Train ∩ Test:       {train_test}")
    print(f"Validation ∩ Test:  {validation_test}")

    if train_val or train_test or validation_test:
        raise ValueError("Message overlap detected between dataset splits.")


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def calculate_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    threat_probability: np.ndarray,
) -> dict:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()

    metrics = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "threat_precision": float(
            precision_score(y_true, y_pred, pos_label=1, zero_division=0)
        ),
        "threat_recall": float(
            recall_score(y_true, y_pred, pos_label=1, zero_division=0)
        ),
        "threat_f1": float(
            f1_score(y_true, y_pred, pos_label=1, zero_division=0)
        ),
        "macro_f1": float(
            f1_score(y_true, y_pred, average="macro", zero_division=0)
        ),
        "weighted_f1": float(
            f1_score(y_true, y_pred, average="weighted", zero_division=0)
        ),
        "roc_auc": float(roc_auc_score(y_true, threat_probability)),
        "pr_auc": float(average_precision_score(y_true, threat_probability)),
        "brier_score": float(brier_score_loss(y_true, threat_probability)),
        "false_alarm_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "true_negative": int(tn),
        "false_positive": int(fp),
        "false_negative": int(fn),
        "true_positive": int(tp),
    }

    return metrics


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    start = time.time()

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print("=" * 90)
    print("DeepShield AI - Phishing Detection Final Training v2")
    print("=" * 90)

    print("\nLoading dataset splits...")

    train_texts, y_train = load_split(TRAIN_PATH)
    validation_texts, y_validation = load_split(VALIDATION_PATH)
    test_texts, y_test = load_split(TEST_PATH)

    assert_no_overlap(train_texts, validation_texts, test_texts)

    print("\nSplit sizes")
    print("-----------")
    print(f"Train:      {len(train_texts):,}")
    print(f"Validation: {len(validation_texts):,}")
    print(f"Test:       {len(test_texts):,}")

    print("\nTrain labels")
    print("------------")
    print(y_train.value_counts().sort_index().to_string())

    print("\nValidation labels")
    print("-----------------")
    print(y_validation.value_counts().sort_index().to_string())

    print("\nTest labels")
    print("-----------")
    print(y_test.value_counts().sort_index().to_string())

    # -----------------------------------------------------------------------
    # Development check: train v1-style classifier on train only and evaluate
    # on validation. This is NOT the final artifact.
    # -----------------------------------------------------------------------

    print("\n" + "=" * 90)
    print("Development check: word TF-IDF + Linear SVM")
    print("=" * 90)

    development_pipeline = Pipeline(
        steps=[
            ("tfidf", TfidfVectorizer(**TFIDF_CONFIG)),
            ("classifier", LinearSVC(**SVM_CONFIG)),
        ]
    )

    development_start = time.time()
    development_pipeline.fit(train_texts, y_train)

    validation_margin = development_pipeline.decision_function(validation_texts)
    validation_pred = (validation_margin >= 0.0).astype(int)

    development_metrics = calculate_metrics(
        y_validation.to_numpy(),
        validation_pred,
        1.0 / (1.0 + np.exp(-np.clip(validation_margin, -35, 35))),
    )

    print(f"Validation accuracy:       {development_metrics['accuracy']:.4f}")
    print(f"Validation threat recall:  {development_metrics['threat_recall']:.4f}")
    print(f"Validation threat F1:      {development_metrics['threat_f1']:.4f}")
    print(f"Validation macro F1:       {development_metrics['macro_f1']:.4f}")
    print(f"Validation false alarm:    {development_metrics['false_alarm_rate']:.4f}")
    print(f"Development fit time:      {time.time() - development_start:.1f}s")

    # -----------------------------------------------------------------------
    # Final model:
    # combine train + validation, then perform 5-fold sigmoid calibration
    # internally. Test remains completely untouched until final evaluation.
    # -----------------------------------------------------------------------

    print("\n" + "=" * 90)
    print("Final calibrated model")
    print("=" * 90)

    final_texts = pd.concat(
        [train_texts, validation_texts],
        ignore_index=True,
    )
    final_labels = pd.concat(
        [y_train, y_validation],
        ignore_index=True,
    )

    print(f"Final fitting samples: {len(final_texts):,}")
    print(f"Calibration folds:     {CALIBRATION_FOLDS}")
    print("Calibration method:    sigmoid")
    print("Test set:              untouched")

    base_pipeline = Pipeline(
        steps=[
            ("tfidf", TfidfVectorizer(**TFIDF_CONFIG)),
            ("classifier", LinearSVC(**SVM_CONFIG)),
        ]
    )

    calibrated_model = CalibratedClassifierCV(
        estimator=base_pipeline,
        method="sigmoid",
        cv=CALIBRATION_FOLDS,
        n_jobs=-1,
        ensemble=True,
    )

    final_fit_start = time.time()
    calibrated_model.fit(final_texts, final_labels)

    print(f"Final fit time: {time.time() - final_fit_start:.1f}s")

    # -----------------------------------------------------------------------
    # Final untouched test evaluation
    # -----------------------------------------------------------------------

    print("\n" + "=" * 90)
    print("Final untouched test evaluation")
    print("=" * 90)

    test_probability_matrix = calibrated_model.predict_proba(test_texts)
    classes = calibrated_model.classes_

    threat_index = int(np.where(classes == 1)[0][0])
    threat_probability = test_probability_matrix[:, threat_index]

    test_pred = calibrated_model.predict(test_texts)

    test_metrics = calculate_metrics(
        y_test.to_numpy(),
        test_pred,
        threat_probability,
    )

    print(f"Accuracy:          {test_metrics['accuracy']:.4f}")
    print(f"Threat Precision:   {test_metrics['threat_precision']:.4f}")
    print(f"Threat Recall:      {test_metrics['threat_recall']:.4f}")
    print(f"Threat F1:          {test_metrics['threat_f1']:.4f}")
    print(f"Macro F1:           {test_metrics['macro_f1']:.4f}")
    print(f"Weighted F1:        {test_metrics['weighted_f1']:.4f}")
    print(f"ROC-AUC:            {test_metrics['roc_auc']:.4f}")
    print(f"PR-AUC:             {test_metrics['pr_auc']:.4f}")
    print(f"Brier Score:        {test_metrics['brier_score']:.4f}")
    print(f"False Alarm Rate:   {test_metrics['false_alarm_rate']:.4f}")

    print("\nConfusion matrix")
    print("----------------")
    print("              Pred Legit   Pred Threat")
    print(
        f"Actual Legit   {test_metrics['true_negative']:>10,}"
        f"   {test_metrics['false_positive']:>11,}"
    )
    print(
        f"Actual Threat  {test_metrics['false_negative']:>10,}"
        f"   {test_metrics['true_positive']:>11,}"
    )

    print("\nClassification report")
    print("---------------------")
    print(
        classification_report(
            y_test,
            test_pred,
            target_names=["LEGITIMATE", "THREAT"],
            digits=4,
            zero_division=0,
        )
    )

    # -----------------------------------------------------------------------
    # Save final artifact
    # -----------------------------------------------------------------------

    metadata = {
        "model_name": "DeepShield Phishing Detector v2",
        "detector_type": "Binary phishing-message classifier",
        "labels": {
            "0": "LEGITIMATE",
            "1": "THREAT",
        },
        "architecture": {
            "vectorizer": "TfidfVectorizer",
            "classifier": "LinearSVC",
            "calibration": "CalibratedClassifierCV",
            "calibration_method": "sigmoid",
            "calibration_folds": CALIBRATION_FOLDS,
            "ensemble": True,
        },
        "tfidf_config": {
            key: list(value) if isinstance(value, tuple) else value
            for key, value in TFIDF_CONFIG.items()
        },
        "svm_config": SVM_CONFIG,
        "training_data": {
            "train_rows": int(len(train_texts)),
            "validation_rows": int(len(validation_texts)),
            "final_fit_rows": int(len(final_texts)),
            "test_rows": int(len(test_texts)),
            "test_used_for_fitting": False,
            "test_used_for_calibration": False,
        },
        "test_metrics": test_metrics,
        "development_validation_metrics": development_metrics,
        "notes": [
            "The final model was fit using train + validation data.",
            "Sigmoid calibration was performed internally using 5-fold cross-validation.",
            "The untouched test split was used only for final evaluation.",
            "The threat score exposed by the inference API should be the calibrated THREAT probability multiplied by 100.",
            "This model is a binary LEGITIMATE vs THREAT detector; it does not claim a separate phishing/spam/fraud taxonomy.",
        ],
        "random_state": RANDOM_STATE,
    }

    joblib.dump(calibrated_model, MODEL_PATH, compress=3)

    with METADATA_PATH.open("w", encoding="utf-8") as handle:
        json.dump(metadata, handle, indent=2)

    with EVAL_PATH.open("w", encoding="utf-8") as handle:
        json.dump(metadata, handle, indent=2)

    report = pd.DataFrame(
        [
            {
                "split": "test",
                **test_metrics,
            }
        ]
    )
    report.to_csv(REPORT_PATH, index=False)

    print("\nSaved artifacts")
    print("---------------")
    print(f"Model:    {MODEL_PATH}")
    print(f"Metadata: {METADATA_PATH}")
    print(f"Metrics:  {EVAL_PATH}")
    print(f"Report:   {REPORT_PATH}")

    print("\nTotal runtime: {:.1f}s".format(time.time() - start))
    print("=" * 90)
    print("FINAL TRAINING COMPLETE")
    print("=" * 90)


if __name__ == "__main__":
    main()
