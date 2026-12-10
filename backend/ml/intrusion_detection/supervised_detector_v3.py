
from pathlib import Path
import logging

import joblib
import numpy as np

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)

from ml.intrusion_detection.supervised_detector import (
    SupervisedIntrusionDetector,
    MODEL_PATH as V2_MODEL_PATH,
)

logger = logging.getLogger(__name__)

BACKEND_DIR = Path(__file__).resolve().parents[2]

V3_MODEL_PATH = (
    BACKEND_DIR
    / "ml"
    / "saved_models"
    / "supervised_intrusion_v3_no_dst_port.joblib"
)

# Same 18 features as v2, except dst_port.
V3_FEATURE_NAMES = [
    "duration_seconds",
    "packet_count",
    "byte_count",
    "packets_per_second",
    "bytes_per_second",
    "average_packet_size",
    "syn_count",
    "fin_count",
    "rst_count",
    "ack_count",
    "psh_count",
    "forward_packet_count",
    "reverse_packet_count",
    "forward_byte_count",
    "reverse_byte_count",
    "forward_reverse_byte_ratio",
    "forward_reverse_packet_ratio",
]


class SupervisedIntrusionDetectorV3(SupervisedIntrusionDetector):

    def __init__(self):
        super().__init__(n_estimators=200)
        self.feature_names = V3_FEATURE_NAMES.copy()

    def train_evaluate_cic(self):

        print("\nDEEPSHIELD AI - SUPERVISED NIDS V3")
        print("Experiment: Random Forest without dst_port")
        print("=" * 55)

        print("\nLoading CIC-IDS2017 samples...")

        # Uses the existing deterministic v2 dataset sampling.
        X, y = self._load_dataset()

        self.class_names = sorted(np.unique(y).tolist())

        # Same split settings as v2.
        X_train, X_test, y_train, y_test = train_test_split(
            X,
            y,
            test_size=0.25,
            random_state=42,
            stratify=y,
        )

        print(f"\nTraining samples: {len(X_train)}")
        print(f"Testing samples: {len(X_test)}")
        print(f"Features: {len(self.feature_names)}")

        print("\nTraining Random Forest...")

        self.model = RandomForestClassifier(
            n_estimators=200,
            max_features="sqrt",
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=-1,
        )

        self.model.fit(X_train, y_train)

        predictions = self.model.predict(X_test)

        report = classification_report(
            y_test,
            predictions,
            labels=self.class_names,
            zero_division=0,
            output_dict=True,
        )

        matrix = confusion_matrix(
            y_test,
            predictions,
            labels=self.class_names,
        )

        self.metrics = {
            "training_samples": int(len(X_train)),
            "testing_samples": int(len(X_test)),
            "attack_categories": self.class_names,
            "accuracy": float(
                accuracy_score(y_test, predictions)
            ),
            "macro_precision": float(
                precision_score(
                    y_test,
                    predictions,
                    average="macro",
                    zero_division=0,
                )
            ),
            "macro_recall": float(
                recall_score(
                    y_test,
                    predictions,
                    average="macro",
                    zero_division=0,
                )
            ),
            "macro_f1": float(
                f1_score(
                    y_test,
                    predictions,
                    average="macro",
                    zero_division=0,
                )
            ),
            "weighted_f1": float(
                f1_score(
                    y_test,
                    predictions,
                    average="weighted",
                    zero_division=0,
                )
            ),
            "classification_report": report,
            "confusion_matrix": matrix.tolist(),
            "confusion_matrix_labels": self.class_names,
            "evaluation_method": (
                "Same stratified random holdout as v2; "
                "dst_port excluded"
            ),
        }

        V3_MODEL_PATH.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        artifact = {
            "model": self.model,
            "feature_names": self.feature_names,
            "class_names": self.class_names,
            "metrics": self.metrics,
            "experiment": "v3_without_dst_port",
        }

        joblib.dump(artifact, V3_MODEL_PATH)

        print("\nV3 MODEL SAVED:")
        print(V3_MODEL_PATH)

        self._print_results()
        self._compare_with_v2()

        return self.metrics

    def _print_results(self):

        print("\nV3 EVALUATION RESULTS")
        print("=" * 55)

        print(f"Accuracy:       {self.metrics['accuracy']:.4f}")
        print(f"Macro Precision:{self.metrics['macro_precision']:.4f}")
        print(f"Macro Recall:   {self.metrics['macro_recall']:.4f}")
        print(f"Macro F1:       {self.metrics['macro_f1']:.4f}")
        print(f"Weighted F1:    {self.metrics['weighted_f1']:.4f}")

        print("\nPER-CLASS PERFORMANCE")

        report = self.metrics["classification_report"]

        for name in self.class_names:
            values = report[name]

            print(
                f"{name:35s} "
                f"Precision: {values['precision']:.4f}  "
                f"Recall: {values['recall']:.4f}  "
                f"F1: {values['f1-score']:.4f}  "
                f"Support: {int(values['support'])}"
            )

        print("\nV3 FEATURE IMPORTANCE")

        importance = sorted(
            zip(
                self.feature_names,
                self.model.feature_importances_,
            ),
            key=lambda item: item[1],
            reverse=True,
        )

        for name, value in importance:
            print(f"{name:35s} {value:.5f}")

    def _compare_with_v2(self):

        print("\nV2 vs V3 COMPARISON")
        print("=" * 55)

        if not V2_MODEL_PATH.exists():
            print("V2 model not found. Comparison skipped.")
            return

        v2_artifact = joblib.load(V2_MODEL_PATH)
        v2_metrics = v2_artifact.get("metrics", {})

        metrics_to_compare = [
            ("Accuracy", "accuracy"),
            ("Macro Precision", "macro_precision"),
            ("Macro Recall", "macro_recall"),
            ("Macro F1", "macro_f1"),
            ("Weighted F1", "weighted_f1"),
        ]

        print(f"{'Metric':20s} {'V2':>12s} {'V3':>12s} {'Change':>12s}")

        for label, key in metrics_to_compare:

            old = v2_metrics.get(key)
            new = self.metrics.get(key)

            if old is None or new is None:
                continue

            print(
                f"{label:20s} "
                f"{old:12.4f} "
                f"{new:12.4f} "
                f"{new - old:+12.4f}"
            )

        print("\nWEB ATTACK RECALL COMPARISON")

        old_report = v2_metrics.get(
            "classification_report", {}
        )
        new_report = self.metrics.get(
            "classification_report", {}
        )

        for label in self.class_names:

            if not label.startswith("Web Attack"):
                continue

            old_recall = old_report.get(label, {}).get("recall")
            new_recall = new_report.get(label, {}).get("recall")

            if old_recall is not None and new_recall is not None:
                print(
                    f"{label:35s} "
                    f"V2: {old_recall:.4f}  "
                    f"V3: {new_recall:.4f}  "
                    f"Change: {new_recall - old_recall:+.4f}"
                )


if __name__ == "__main__":

    logging.basicConfig(level=logging.INFO)

    detector = SupervisedIntrusionDetectorV3()
    detector.train_evaluate_cic()
