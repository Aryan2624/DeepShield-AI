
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
    BACKEND_DIR
    / "ml"
    / "saved_models"
    / "supervised_intrusion_v6.joblib"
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

REQUIRED_COLUMNS = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "SYN Flag Count",
    "FIN Flag Count",
    "RST Flag Count",
    "ACK Flag Count",
    "PSH Flag Count",
    "Destination Port",
    "Label",
]


class SupervisedIntrusionDetectorV6:

    def __init__(
        self,
        n_estimators=200,
        max_samples_per_class_per_file=8000,
        random_state=42,
    ):
        self.n_estimators = n_estimators
        self.max_samples_per_class_per_file = (
            max_samples_per_class_per_file
        )
        self.random_state = random_state

        self.model = None
        self.metrics = {}
        self.feature_names = FEATURE_NAMES.copy()
        self.class_names = []

    # --------------------------------------------------
    # DATA VALIDATION
    # --------------------------------------------------

    def _validate_columns(self, columns, filename):
        normalized = {
            str(column).strip()
            for column in columns
        }

        missing = sorted(
            set(REQUIRED_COLUMNS) - normalized
        )

        if missing:
            raise ValueError(
                f"Missing required columns in {filename}: "
                f"{missing}"
            )

    # --------------------------------------------------
    # NUMERIC CONVERSION
    # --------------------------------------------------

    def _numeric(self, frame, column):
        if column not in frame.columns:
            raise ValueError(
                f"Required feature column missing: {column}"
            )

        values = pd.to_numeric(
            frame[column],
            errors="coerce",
        )

        return values.replace(
            [np.inf, -np.inf],
            np.nan,
        ).fillna(0.0)

    # --------------------------------------------------
    # CIC-IDS2017 TO LIVE FEATURE CONVERSION
    # --------------------------------------------------

    def _convert_features(self, frame):
        frame = frame.copy()
        frame.columns = frame.columns.str.strip()

        self._validate_columns(
            frame.columns,
            "feature conversion",
        )

        duration = (
            self._numeric(frame, "Flow Duration")
            / 1_000_000.0
        )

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
            [np.inf, -np.inf],
            np.nan,
        ).fillna(0.0)

        values = result[self.feature_names].to_numpy(
            dtype=np.float32
        )

        if not np.isfinite(values).all():
            raise ValueError(
                "Non-finite values found after feature conversion."
            )

        return values

    # --------------------------------------------------
    # UNIFORM RESERVOIR SAMPLING
    # --------------------------------------------------

    def _update_reservoir(
        self,
        reservoirs,
        label,
        matching,
        rng,
    ):
        limit = self.max_samples_per_class_per_file

        if matching.empty:
            return

        candidates = matching.copy()

        candidates["__priority__"] = rng.random(
            len(candidates)
        )

        if label in reservoirs:
            candidates = pd.concat(
                [reservoirs[label], candidates],
                ignore_index=True,
            )

        # Retain the smallest random priorities.
        # This gives a uniform sample without replacement
        # across the complete file for each label.
        if len(candidates) > limit:
            selected = np.argpartition(
                candidates["__priority__"].to_numpy(),
                limit - 1,
            )[:limit]

            candidates = candidates.iloc[selected]

        reservoirs[label] = candidates.reset_index(
            drop=True
        )

    # --------------------------------------------------
    # DATASET LOADING
    # --------------------------------------------------

    def _load_dataset(self):
        rng = np.random.default_rng(
            self.random_state
        )

        collected_frames = []
        total_rows = 0

        for filename in DATA_FILES:
            path = DATASET_DIR / filename

            if not path.exists():
                raise FileNotFoundError(
                    f"Dataset file missing: {path}"
                )

            print(f"\nReading: {filename}")

            # Inspect the actual CSV header before loading chunks.
            header = pd.read_csv(
                path,
                nrows=0,
            )

            normalized_columns = [
                str(column).strip()
                for column in header.columns
            ]

            self._validate_columns(
                normalized_columns,
                filename,
            )

            reservoirs = {}

            for chunk in pd.read_csv(
                path,
                chunksize=50000,
                low_memory=False,
            ):
                chunk.columns = chunk.columns.str.strip()

                self._validate_columns(
                    chunk.columns,
                    filename,
                )

                labels = (
                    chunk["Label"]
                    .astype(str)
                    .str.strip()
                )

                chunk["__target__"] = labels

                total_rows += len(chunk)

                for label in labels.unique():
                    matching = chunk.loc[
                        labels == label
                    ]

                    self._update_reservoir(
                        reservoirs,
                        label,
                        matching,
                        rng,
                    )

            print("Collected samples:")

            for label, sample in sorted(
                reservoirs.items()
            ):
                print(f"  {label}: {len(sample)}")

                collected_frames.append(
                    sample.drop(
                        columns=["__priority__"],
                        errors="ignore",
                    )
                )

        if not collected_frames:
            raise ValueError(
                "No dataset samples were collected."
            )

        dataset = pd.concat(
            collected_frames,
            ignore_index=True,
        )

        dataset["__target__"] = (
            dataset["__target__"]
            .astype(str)
            .str.strip()
        )

        X = self._convert_features(dataset)

        y = dataset["__target__"].to_numpy()

        if len(np.unique(y)) < 2:
            raise ValueError(
                "At least two classes are required."
            )

        print(f"\nOriginal rows scanned: {total_rows}")
        print(f"Total sampled rows: {len(X)}")

        print("\nFinal category counts:")
        print(
            pd.Series(y)
            .value_counts()
            .to_string()
        )

        return X, y

    # --------------------------------------------------
    # MODEL TRAINING AND EVALUATION
    # --------------------------------------------------

    def train_evaluate_cic(self):
        print("Loading CIC-IDS2017 dataset...")

        X, y = self._load_dataset()

        self.class_names = sorted(
            np.unique(y).tolist()
        )

        class_counts = pd.Series(y).value_counts()

        if (class_counts < 2).any():
            raise ValueError(
                "Every class needs at least two samples "
                "for stratified evaluation."
            )

        X_train, X_test, y_train, y_test = (
            train_test_split(
                X,
                y,
                test_size=0.25,
                random_state=self.random_state,
                stratify=y,
            )
        )

        print(f"\nTraining samples: {len(X_train)}")
        print(f"Testing samples: {len(X_test)}")

        print("\nTraining Random Forest...")

        self.model = RandomForestClassifier(
            n_estimators=self.n_estimators,
            max_features="sqrt",
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=self.random_state,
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
            "model_version": "V6",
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
                "Stratified random holdout across "
                "four CIC-IDS2017 files. "
                "Not independent-day evaluation."
            ),
        }

        MODEL_PATH.parent.mkdir(
            parents=True,
            exist_ok=True,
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

        print("\nEvaluation results:")
        print(
            classification_report(
                y_test,
                predictions,
                zero_division=0,
            )
        )

        return self.metrics

    # --------------------------------------------------
    # LIVE FLOW INPUT VALIDATION
    # --------------------------------------------------

    def _validate_live_flow(self, flow):
        if not isinstance(flow, dict):
            raise TypeError(
                "Flow input must be a dictionary."
            )

        missing = [
            name
            for name in self.feature_names
            if name not in flow
        ]

        if missing:
            raise ValueError(
                f"Missing live-flow features: {missing}"
            )

        values = []

        for name in self.feature_names:
            try:
                value = float(flow[name])
            except (TypeError, ValueError):
                raise ValueError(
                    f"Invalid numeric feature: {name}"
                )

            if not np.isfinite(value):
                raise ValueError(
                    f"Non-finite feature value: {name}"
                )

            values.append(value)

        return np.asarray(
            values,
            dtype=np.float32,
        ).reshape(1, -1)

    # --------------------------------------------------
    # LIVE PREDICTION
    # --------------------------------------------------

    def predict_flow(self, flow):
        if self.model is None:
            raise RuntimeError(
                "Load or train the model first."
            )

        values = self._validate_live_flow(flow)

        prediction = self.model.predict(values)[0]

        probabilities = self.model.predict_proba(
            values
        )[0]

        confidence = float(
            np.max(probabilities)
        )

        return {
            "prediction": str(prediction),
            "label": str(prediction),

            "is_attack": (
                str(prediction).upper() != "BENIGN"
            ),

            "confidence": confidence,

            "class_probabilities": {
                str(name): float(probability)
                for name, probability in zip(
                    self.model.classes_,
                    probabilities,
                )
            },
        }

    # --------------------------------------------------
    # MODEL LOADING
    # --------------------------------------------------

    def load_model(self):
        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                f"Model not found: {MODEL_PATH}"
            )

        artifact = joblib.load(MODEL_PATH)

        if artifact.get("feature_names") != self.feature_names:
            raise ValueError(
                "Saved model feature schema mismatch."
            )

        self.model = artifact["model"]
        self.class_names = artifact["class_names"]
        self.metrics = artifact.get("metrics", {})

        return True


if __name__ == "__main__":
    detector = SupervisedIntrusionDetectorV6()

    results = detector.train_evaluate_cic()

    print("\nFinal metrics:")
    for key, value in results.items():
        if key not in (
            "classification_report",
            "confusion_matrix",
        ):
            print(f"{key}: {value}")
