
from pathlib import Path
import logging

import joblib
import numpy as np
import pandas as pd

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

logger = logging.getLogger(__name__)

BACKEND_DIR = Path(__file__).resolve().parents[2]
DATASET_DIR = BACKEND_DIR / "datasets" / "cic_ids2017"
MODEL_PATH = (
    BACKEND_DIR / "ml" / "saved_models" /
    "supervised_intrusion_v2.joblib"
)

DATA_FILES = [
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
]

FEATURE_NAMES = [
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


class SupervisedIntrusionDetector:

    def __init__(
        self,
        n_estimators=200,
        max_samples_per_class_per_file=8000,
    ):
        self.n_estimators = n_estimators
        self.max_samples_per_class_per_file = (
            max_samples_per_class_per_file
        )
        self.model = None
        self.metrics = {}
        self.feature_names = FEATURE_NAMES.copy()
        self.class_names = []

    def _numeric(self, frame, column):
        if column not in frame.columns:
            return pd.Series(0.0, index=frame.index)

        return pd.to_numeric(
            frame[column], errors="coerce"
        ).fillna(0)

    def _convert_features(self, frame):
        frame = frame.copy()
        frame.columns = frame.columns.str.strip()

        duration = self._numeric(frame, "Flow Duration") / 1_000_000

        fwd_packets = self._numeric(
            frame, "Total Fwd Packets"
        )
        bwd_packets = self._numeric(
            frame, "Total Backward Packets"
        )

        fwd_bytes = self._numeric(
            frame, "Total Length of Fwd Packets"
        )
        bwd_bytes = self._numeric(
            frame, "Total Length of Bwd Packets"
        )

        packet_count = fwd_packets + bwd_packets
        byte_count = fwd_bytes + bwd_bytes

        result = pd.DataFrame(index=frame.index)

        result["duration_seconds"] = duration
        result["packet_count"] = packet_count
        result["byte_count"] = byte_count

        result["packets_per_second"] = (
            packet_count / duration.replace(0, np.nan)
        )
        result["bytes_per_second"] = (
            byte_count / duration.replace(0, np.nan)
        )
        result["average_packet_size"] = (
            byte_count / packet_count.replace(0, np.nan)
        )

        result["syn_count"] = self._numeric(
            frame, "SYN Flag Count"
        )
        result["fin_count"] = self._numeric(
            frame, "FIN Flag Count"
        )
        result["rst_count"] = self._numeric(
            frame, "RST Flag Count"
        )
        result["ack_count"] = self._numeric(
            frame, "ACK Flag Count"
        )
        result["psh_count"] = self._numeric(
            frame, "PSH Flag Count"
        )

        result["forward_packet_count"] = fwd_packets
        result["reverse_packet_count"] = bwd_packets
        result["forward_byte_count"] = fwd_bytes
        result["reverse_byte_count"] = bwd_bytes

        result["forward_reverse_byte_ratio"] = (
            fwd_bytes / bwd_bytes.replace(0, np.nan)
        )
        result["forward_reverse_packet_ratio"] = (
            fwd_packets / bwd_packets.replace(0, np.nan)
        )

        result["dst_port"] = self._numeric(
            frame, "Destination Port"
        )

        result = result.replace(
            [np.inf, -np.inf], np.nan
        ).fillna(0)

        return result[self.feature_names].to_numpy(
            dtype=np.float32
        )

    def _load_dataset(self):
        collected = {}
        total_rows = 0

        for filename in DATA_FILES:
            path = DATASET_DIR / filename

            if not path.exists():
                raise FileNotFoundError(
                    f"Dataset file missing: {path}"
                )

            print(f"\nReading {filename}")

            file_counts = {}

            for chunk in pd.read_csv(
                path,
                chunksize=50000,
                low_memory=False,
            ):
                chunk.columns = chunk.columns.str.strip()

                labels = (
                    chunk["Label"]
                    .astype(str)
                    .str.strip()
                )

                for label in labels.unique():
                    remaining = (
                        self.max_samples_per_class_per_file
                        - file_counts.get(label, 0)
                    )

                    if remaining <= 0:
                        continue

                    matching = chunk.loc[labels == label]

                    if matching.empty:
                        continue

                    sample = matching.sample(
                        n=min(remaining, len(matching)),
                        random_state=42,
                    )

                    collected.setdefault(label, []).append(sample)

                    file_counts[label] = (
                        file_counts.get(label, 0) + len(sample)
                    )

                total_rows += len(chunk)

                if all(
                    count >= self.max_samples_per_class_per_file
                    for count in file_counts.values()
                ) and len(file_counts) >= 2:
                    # Continue reading to discover other labels.
                    # Existing label caps prevent over-collection.
                    pass

            print("Collected categories:")
            for label, count in sorted(file_counts.items()):
                print(f"  {label}: {count}")

        frames = []

        for label, parts in collected.items():
            if parts:
                combined = pd.concat(parts, ignore_index=True)
                combined["__target__"] = label
                frames.append(combined)

        if not frames:
            raise ValueError("No dataset samples were collected.")

        dataset = pd.concat(frames, ignore_index=True)

        X = self._convert_features(dataset)

        y = dataset["__target__"].astype(str).to_numpy()

        if len(np.unique(y)) < 2:
            raise ValueError("At least two classes are required.")

        print(f"\nTotal sampled rows: {len(X)}")
        print("\nFinal category counts:")
        print(pd.Series(y).value_counts().to_string())

        return X, y

    def train_evaluate_cic(self):
        print("Loading CIC-IDS2017 samples...")

        X, y = self._load_dataset()

        self.class_names = sorted(np.unique(y).tolist())

        X_train, X_test, y_train, y_test = train_test_split(
            X,
            y,
            test_size=0.25,
            random_state=42,
            stratify=y,
        )

        print(f"\nTraining samples: {len(X_train)}")
        print(f"Testing samples: {len(X_test)}")
        print("\nTraining Random Forest...")

        self.model = RandomForestClassifier(
            n_estimators=self.n_estimators,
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
            "confusion_matrix_labels": self.class_names,
            "evaluation_method": (
                "Stratified random holdout across four CIC-IDS2017 files"
            ),
        }

        MODEL_PATH.parent.mkdir(
            parents=True, exist_ok=True
        )

        joblib.dump(
            {
                "model": self.model,
                "feature_names": self.feature_names,
                "class_names": self.class_names,
                "metrics": self.metrics,
            },
            MODEL_PATH,
        )

        print(f"\nModel saved: {MODEL_PATH}")

        return self.metrics

    def predict_flow(self, flow):
        if self.model is None:
            raise RuntimeError(
                "Load or train the model first."
            )

        values = np.array(
            [
                float(flow.get(name, 0) or 0)
                for name in self.feature_names
            ],
            dtype=np.float32,
        ).reshape(1, -1)

        prediction = self.model.predict(values)[0]

        probabilities = self.model.predict_proba(values)[0]

        confidence = float(np.max(probabilities))

        return {
            "prediction": str(prediction),
            "label": str(prediction),
            "is_attack": str(prediction).upper() != "BENIGN",
            "confidence": confidence,
            "class_probabilities": {
                str(name): float(probability)
                for name, probability in zip(
                    self.model.classes_, probabilities
                )
            },
        }

    def load_model(self):
        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                f"Model not found: {MODEL_PATH}"
            )

        artifact = joblib.load(MODEL_PATH)

        if artifact["feature_names"] != self.feature_names:
            raise ValueError(
                "Saved model feature schema mismatch."
            )

        self.model = artifact["model"]
        self.class_names = artifact["class_names"]
        self.metrics = artifact.get("metrics", {})

        return True
