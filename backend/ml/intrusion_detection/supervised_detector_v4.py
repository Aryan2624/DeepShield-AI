
from pathlib import Path
import logging

import joblib
import numpy as np

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.utils.class_weight import compute_class_weight
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
)

from ml.intrusion_detection.supervised_detector import (
    SupervisedIntrusionDetector,
    MODEL_PATH as V2_MODEL_PATH,
)

logging.basicConfig(level=logging.INFO)

BACKEND_DIR = Path(__file__).resolve().parents[2]
MODEL_DIR = BACKEND_DIR / "ml" / "saved_models"

V2_FEATURE_NAMES = [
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
    "dst_port",
]


class SupervisedIntrusionDetectorV4:

    def __init__(self):
        self.loader = SupervisedIntrusionDetector(
            n_estimators=200
        )
        self.loader.feature_names = V2_FEATURE_NAMES.copy()

    def evaluate(self, y_test, predictions, class_names):

        report = classification_report(
            y_test,
            predictions,
            labels=class_names,
            zero_division=0,
            output_dict=True,
        )

        matrix = confusion_matrix(
            y_test,
            predictions,
            labels=class_names,
        )

        return {
            "accuracy": float(
                accuracy_score(y_test, predictions)
            ),
            "macro_precision": float(
                precision_score(
                    y_test, predictions,
                    average="macro", zero_division=0
                )
            ),
            "macro_recall": float(
                recall_score(
                    y_test, predictions,
                    average="macro", zero_division=0
                )
            ),
            "macro_f1": float(
                f1_score(
                    y_test, predictions,
                    average="macro", zero_division=0
                )
            ),
            "weighted_f1": float(
                f1_score(
                    y_test, predictions,
                    average="weighted", zero_division=0
                )
            ),
            "classification_report": report,
            "confusion_matrix": matrix.tolist(),
            "confusion_matrix_labels": class_names,
        }

    def print_results(self, name, metrics, class_names):

        print(f"\n{name} RESULTS")
        print("=" * 65)

        for metric in [
            "accuracy",
            "macro_precision",
            "macro_recall",
            "macro_f1",
            "weighted_f1",
        ]:
            print(f"{metric:22s}: {metrics[metric]:.4f}")

        print("\nPER-CLASS PERFORMANCE")

        report = metrics["classification_report"]

        for label in class_names:
            values = report[label]

            print(
                f"{label:35s} "
                f"Precision: {values['precision']:.4f}  "
                f"Recall: {values['recall']:.4f}  "
                f"F1: {values['f1-score']:.4f}  "
                f"Support: {int(values['support'])}"
            )

    def run_candidate(
        self,
        name,
        multiplier,
        X_train,
        X_test,
        y_train,
        y_test,
        class_names,
    ):

        print(f"\nTraining {name}...")
        print(f"Web Attack weight multiplier: {multiplier}")

        # Calculate balanced weights from training data only.
        classes = np.unique(y_train)

        weights = compute_class_weight(
            class_weight="balanced",
            classes=classes,
            y=y_train,
        )

        class_weights = dict(zip(classes, weights))

        # Increase weights only for Web Attack categories.
        for label in class_weights:
            if label.startswith("Web Attack"):
                class_weights[label] *= multiplier

        print("\nApplied class weights:")
        for label, weight in sorted(class_weights.items()):
            print(f"{label:35s} {weight:.4f}")

        model = RandomForestClassifier(
            n_estimators=200,
            max_features="sqrt",
            min_samples_leaf=2,
            class_weight=class_weights,
            random_state=42,
            n_jobs=-1,
        )

        model.fit(X_train, y_train)

        predictions = model.predict(X_test)

        metrics = self.evaluate(
            y_test,
            predictions,
            class_names,
        )

        self.print_results(name, metrics, class_names)

        artifact_path = (
            MODEL_DIR / f"{name.lower()}_candidate.joblib"
        )

        artifact = {
            "model": model,
            "feature_names": V2_FEATURE_NAMES.copy(),
            "class_names": class_names,
            "metrics": metrics,
            "experiment": name,
            "web_attack_weight_multiplier": multiplier,
        }

        joblib.dump(artifact, artifact_path)

        print(f"\nSaved: {artifact_path}")

        return metrics

    def compare(self, v2_metrics, candidate_results):

        print("\nV2 vs V4 COMPARISON")
        print("=" * 75)

        candidates = [
            ("V2", v2_metrics),
            *candidate_results.items(),
        ]

        metric_names = [
            ("Accuracy", "accuracy"),
            ("Macro Precision", "macro_precision"),
            ("Macro Recall", "macro_recall"),
            ("Macro F1", "macro_f1"),
            ("Weighted F1", "weighted_f1"),
        ]

        for label, key in metric_names:
            print(f"\n{label}")

            for name, metrics in candidates:
                print(f"  {name:12s}: {metrics[key]:.4f}")

        print("\nWEB ATTACK RECALL COMPARISON")

        for label in V2_FEATURE_NAMES[:0]:
            pass

        v2_report = v2_metrics.get(
            "classification_report", {}
        )

        for class_name in v2_report:
            if not class_name.startswith("Web Attack"):
                continue

            print(f"\n{class_name}")

            for name, metrics in candidates:
                report = metrics.get(
                    "classification_report", {}
                )

                if class_name in report:
                    recall = report[class_name]["recall"]
                    print(f"  {name:12s}: {recall:.4f}")

    def train(self):

        print("\nDEEPSHIELD AI - SUPERVISED NIDS V4")
        print("Experiment: Web Attack class weighting")
        print("=" * 65)

        X, y = self.loader._load_dataset()

        class_names = sorted(np.unique(y).tolist())

        # Same split settings as V2.
        X_train, X_test, y_train, y_test = train_test_split(
            X,
            y,
            test_size=0.25,
            random_state=42,
            stratify=y,
        )

        print(f"\nTraining samples: {len(X_train)}")
        print(f"Testing samples: {len(X_test)}")
        print(f"Features: {len(V2_FEATURE_NAMES)}")

        # Load the original V2 evaluation for comparison.
        if not V2_MODEL_PATH.exists():
            raise FileNotFoundError(
                f"V2 model not found: {V2_MODEL_PATH}"
            )

        v2_artifact = joblib.load(V2_MODEL_PATH)
        v2_metrics = v2_artifact["metrics"]

        MODEL_DIR.mkdir(parents=True, exist_ok=True)

        results = {}

        for multiplier in (1.5, 2.0):

            name = f"supervised_intrusion_v4_x{multiplier}"

            metrics = self.run_candidate(
                name=name,
                multiplier=multiplier,
                X_train=X_train,
                X_test=X_test,
                y_train=y_train,
                y_test=y_test,
                class_names=class_names,
            )

            results[name] = metrics

        self.compare(v2_metrics, results)

        print("\nV4 EXPERIMENTS COMPLETED.")
        print("No existing model has been replaced.")


if __name__ == "__main__":
    detector = SupervisedIntrusionDetectorV4()
    detector.train()
