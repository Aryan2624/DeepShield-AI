
from pathlib import Path
import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
)
from sklearn.model_selection import train_test_split

from ml.intrusion_detection.supervised_detector import (
    SupervisedIntrusionDetector,
    FEATURE_NAMES as V2_FEATURE_NAMES,
)


BACKEND_DIR = Path(__file__).resolve().parents[2]

V5_MODEL_PATH = (
    BACKEND_DIR
    / "ml"
    / "saved_models"
    / "supervised_intrusion_v5_candidate.joblib"
)

EXTRA_FEATURES = [
    "flow_iat_mean",
    "flow_iat_max",
    "fwd_iat_mean",
    "fwd_iat_min",
    "fwd_packets_per_second",
    "bwd_packets_per_second",
    "max_packet_length",
    "init_win_bytes_backward",
]

V5_FEATURE_NAMES = V2_FEATURE_NAMES + EXTRA_FEATURES


class SupervisedIntrusionDetectorV5(SupervisedIntrusionDetector):

    def __init__(self):
        super().__init__()
        self.feature_names = V5_FEATURE_NAMES.copy()

    def _convert_features(self, frame):

        frame = frame.copy()
        frame.columns = frame.columns.str.strip()

        # Extract original 18 V2 features using the original schema.
        original_detector = SupervisedIntrusionDetector()
        original_features = original_detector._convert_features(frame)

        result = pd.DataFrame(
            original_features,
            columns=V2_FEATURE_NAMES,
            index=frame.index,
        )

        # Additional CIC-IDS2017 features.
        extra_mapping = {
            "flow_iat_mean": "Flow IAT Mean",
            "flow_iat_max": "Flow IAT Max",
            "fwd_iat_mean": "Fwd IAT Mean",
            "fwd_iat_min": "Fwd IAT Min",
            "fwd_packets_per_second": "Fwd Packets/s",
            "bwd_packets_per_second": "Bwd Packets/s",
            "max_packet_length": "Max Packet Length",
            "init_win_bytes_backward": "Init_Win_bytes_backward",
        }

        for feature, source_column in extra_mapping.items():

            if source_column in frame.columns:
                result[feature] = pd.to_numeric(
                    frame[source_column],
                    errors="coerce",
                )
            else:
                result[feature] = 0.0

        result = result.replace(
            [np.inf, -np.inf],
            np.nan,
        ).fillna(0)

        return result[V5_FEATURE_NAMES].to_numpy(
            dtype=np.float32
        )

    def train_evaluate_cic(self):

        print("Loading CIC-IDS2017 dataset for V5...")

        X, y = self._load_dataset()

        self.class_names = sorted(np.unique(y).tolist())

        X_train, X_test, y_train, y_test = train_test_split(
            X,
            y,
            test_size=0.25,
            random_state=42,
            stratify=y,
        )

        print(f"\nFeatures: {len(self.feature_names)}")
        print(f"Training samples: {len(X_train)}")
        print(f"Testing samples: {len(X_test)}")

        self.model = RandomForestClassifier(
            n_estimators=200,
            max_features="sqrt",
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=-1,
        )

        print("\nTraining V5 Random Forest...")

        self.model.fit(X_train, y_train)

        predictions = self.model.predict(X_test)

        report = classification_report(
            y_test,
            predictions,
            labels=self.class_names,
            zero_division=0,
            output_dict=True,
        )

        self.metrics = {
            "model": "V5",
            "training_samples": len(X_train),
            "testing_samples": len(X_test),
            "feature_count": len(self.feature_names),
            "accuracy": accuracy_score(y_test, predictions),
            "macro_precision": precision_score(
                y_test,
                predictions,
                average="macro",
                zero_division=0,
            ),
            "macro_recall": recall_score(
                y_test,
                predictions,
                average="macro",
                zero_division=0,
            ),
            "macro_f1": f1_score(
                y_test,
                predictions,
                average="macro",
                zero_division=0,
            ),
            "weighted_f1": f1_score(
                y_test,
                predictions,
                average="weighted",
                zero_division=0,
            ),
            "classification_report": report,
            "confusion_matrix": confusion_matrix(
                y_test,
                predictions,
                labels=self.class_names,
            ).tolist(),
            "confusion_matrix_labels": self.class_names,
            "evaluation_method": (
                "Stratified random holdout across four CIC-IDS2017 files"
            ),
        }

        V5_MODEL_PATH.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        joblib.dump(
            {
                "model": self.model,
                "feature_names": self.feature_names,
                "class_names": self.class_names,
                "metrics": self.metrics,
                "model_version": "V5",
            },
            V5_MODEL_PATH,
        )

        print("\nV5 RESULTS")
        print("=" * 60)

        for key in [
            "accuracy",
            "macro_precision",
            "macro_recall",
            "macro_f1",
            "weighted_f1",
        ]:
            print(f"{key}: {self.metrics[key] * 100:.2f}%")

        print("\nCLASSIFICATION REPORT")
        print(
            classification_report(
                y_test,
                predictions,
                labels=self.class_names,
                zero_division=0,
            )
        )

        print("\nCONFUSION MATRIX")
        print(self.metrics["confusion_matrix"])

        print(f"\nV5 model saved: {V5_MODEL_PATH}")

        return self.metrics


if __name__ == "__main__":

    detector = SupervisedIntrusionDetectorV5()
    detector.train_evaluate_cic()
