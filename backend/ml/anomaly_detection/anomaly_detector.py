
from pathlib import Path
import logging

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

logger = logging.getLogger(__name__)


class AnomalyDetector:
    """
    Isolation Forest anomaly detector.

    Uses features shared by CIC-IDS2017 flow CSVs and live NIDS flows.
    Lower decision_function values indicate more anomalous traffic.
    """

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

    def __init__(
        self,
        contamination=0.05,
        n_estimators=200,
        random_state=42,
        min_training_samples=20,
    ):
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.random_state = random_state
        self.min_training_samples = min_training_samples

        self.model = None
        self.training_samples = 0
        self.threshold = 0.0
        self.calibration_samples = 0
        self.calibration_fpr_target = None

    # =====================================================
    # FEATURE EXTRACTION
    # =====================================================

    @staticmethod
    def _safe_number(value):
        try:
            number = float(value)

            if not np.isfinite(number):
                return 0.0

            return number

        except (TypeError, ValueError):
            return 0.0

    def extract_features(self, flow):
        """Convert a live NIDS flow dictionary into model feature order."""

        return [
            self._safe_number(flow.get(name, 0))
            for name in self.FEATURE_NAMES
        ]

    def _feature_frame(self, flows):
        """Normalize feature columns and enforce consistent feature order."""

        if isinstance(flows, pd.DataFrame):
            frame = flows.copy()
        else:
            frame = pd.DataFrame(flows)

        for feature in self.FEATURE_NAMES:
            if feature not in frame.columns:
                frame[feature] = 0

        frame = frame[self.FEATURE_NAMES].apply(
            pd.to_numeric,
            errors="coerce",
        )

        frame = frame.replace(
            [np.inf, -np.inf],
            np.nan,
        )

        frame = frame.fillna(0)

        return frame.astype(np.float64)

    # =====================================================
    # MODEL TRAINING
    # =====================================================

    def train(self, flows):
        """Train Isolation Forest using flow dictionaries or a DataFrame."""

        frame = self._feature_frame(flows)

        if len(frame) < self.min_training_samples:
            raise ValueError(
                f"At least {self.min_training_samples} training samples "
                f"are required; received {len(frame)}."
            )

        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=-1,
        )

        self.model.fit(frame)

        self.training_samples = len(frame)

        self.threshold = 0.0
        self.calibration_samples = 0
        self.calibration_fpr_target = None

        return {
            "success": True,
            "model": "IsolationForest",
            "training_samples": self.training_samples,
            "features": len(self.FEATURE_NAMES),
        }

    # =====================================================
    # SINGLE FLOW PREDICTION
    # =====================================================

    def predict_flow(self, flow):

        if self.model is None:
            raise RuntimeError(
                "Anomaly detector has not been trained."
            )

        features = self.extract_features(flow)

        frame = pd.DataFrame(
            [features],
            columns=self.FEATURE_NAMES,
        )

        decision_score = float(
            self.model.decision_function(frame)[0]
        )

        is_anomaly = decision_score < self.threshold

        return {
            "prediction": -1 if is_anomaly else 1,
            "label": "ANOMALY" if is_anomaly else "BENIGN",
            "is_anomaly": bool(is_anomaly),
            "anomaly_score": float(-decision_score),
            "decision_score": decision_score,
            "threshold": float(self.threshold),
            "features": dict(
                zip(self.FEATURE_NAMES, features)
            ),
        }

    def predict_batch(self, flows):
        return [
            self.predict_flow(flow)
            for flow in flows
        ]

    # =====================================================
    # CIC DATASET PROCESSING
    # =====================================================

    @staticmethod
    def _clean_columns(frame):
        frame.columns = (
            frame.columns.astype(str).str.strip()
        )

        return frame

    def _cic_to_features(self, frame):
        """Map CIC-IDS2017 columns to the shared live-flow schema."""

        frame = self._clean_columns(frame)

        required = [
            "Flow Duration",
            "Total Fwd Packets",
            "Total Backward Packets",
            "Total Length of Fwd Packets",
            "Total Length of Bwd Packets",
            "Flow Bytes/s",
            "Flow Packets/s",
            "Average Packet Size",
            "SYN Flag Count",
            "FIN Flag Count",
            "RST Flag Count",
            "ACK Flag Count",
            "PSH Flag Count",
            "Destination Port",
            "Label",
        ]

        missing = [
            column
            for column in required
            if column not in frame.columns
        ]

        if missing:
            raise ValueError(
                f"CIC dataset is missing columns: {missing}"
            )

        numeric_columns = [
            column
            for column in required
            if column != "Label"
        ]

        for column in numeric_columns:
            frame[column] = pd.to_numeric(
                frame[column],
                errors="coerce",
            )

        frame[numeric_columns] = frame[numeric_columns].replace(
            [np.inf, -np.inf],
            np.nan,
        )

        frame = frame.dropna(
            subset=numeric_columns
        ).copy()

        fwd_packets = frame[
            "Total Fwd Packets"
        ].clip(lower=0)

        bwd_packets = frame[
            "Total Backward Packets"
        ].clip(lower=0)

        fwd_bytes = frame[
            "Total Length of Fwd Packets"
        ].clip(lower=0)

        bwd_bytes = frame[
            "Total Length of Bwd Packets"
        ].clip(lower=0)

        packet_ratio = np.divide(
            fwd_packets,
            bwd_packets,
            out=np.zeros(len(frame), dtype=float),
            where=bwd_packets.to_numpy() != 0,
        )

        byte_ratio = np.divide(
            fwd_bytes,
            bwd_bytes,
            out=np.zeros(len(frame), dtype=float),
            where=bwd_bytes.to_numpy() != 0,
        )

        features = pd.DataFrame(
            index=frame.index
        )

        features["duration_seconds"] = (
            frame["Flow Duration"].clip(lower=0)
            / 1_000_000
        )

        features["packet_count"] = (
            fwd_packets + bwd_packets
        )

        features["byte_count"] = (
            fwd_bytes + bwd_bytes
        )

        features["packets_per_second"] = (
            frame["Flow Packets/s"]
        )

        features["bytes_per_second"] = (
            frame["Flow Bytes/s"]
        )

        features["average_packet_size"] = (
            frame["Average Packet Size"]
        )

        features["syn_count"] = (
            frame["SYN Flag Count"]
        )

        features["fin_count"] = (
            frame["FIN Flag Count"]
        )

        features["rst_count"] = (
            frame["RST Flag Count"]
        )

        features["ack_count"] = (
            frame["ACK Flag Count"]
        )

        features["psh_count"] = (
            frame["PSH Flag Count"]
        )

        features["forward_packet_count"] = (
            fwd_packets
        )

        features["reverse_packet_count"] = (
            bwd_packets
        )

        features["forward_byte_count"] = (
            fwd_bytes
        )

        features["reverse_byte_count"] = (
            bwd_bytes
        )

        features["forward_reverse_byte_ratio"] = (
            byte_ratio
        )

        features["forward_reverse_packet_ratio"] = (
            packet_ratio
        )

        features["dst_port"] = (
            frame["Destination Port"]
        )

        features = self._feature_frame(features)

        labels = (
            frame["Label"]
            .astype(str)
            .str.strip()
            .str.upper()
        )

        return features, labels

    # =====================================================
    # TRAINING DATA SAMPLING
    # =====================================================

    def _read_cic_sample(
        self,
        file_path,
        max_samples,
        benign_only=False,
        chunk_size=50_000,
        samples_per_chunk=5_000,
    ):
        """
        Read a bounded sample across the entire CSV.

        Uses deterministic random sampling rather than
        selecting only the first rows.
        """

        if max_samples <= 0 or chunk_size <= 0 or samples_per_chunk <= 0:
            raise ValueError(
                "Sampling limits must be positive."
            )

        collected = []

        rng = np.random.default_rng(
            self.random_state
        )

        for chunk in pd.read_csv(
            file_path,
            chunksize=chunk_size,
            encoding="latin1",
            low_memory=False,
        ):

            features, labels = self._cic_to_features(
                chunk
            )

            if benign_only:
                mask = labels == "BENIGN"
                features = features.loc[mask]

            if features.empty:
                continue

            take = min(
                samples_per_chunk,
                len(features),
            )

            if len(features) > take:
                indices = rng.choice(
                    len(features),
                    size=take,
                    replace=False,
                )

                features = features.iloc[indices]

            collected.append(features)

        if not collected:
            return pd.DataFrame(
                columns=self.FEATURE_NAMES
            )

        result = pd.concat(
            collected,
            ignore_index=True,
        )

        if len(result) > max_samples:
            result = result.sample(
                n=max_samples,
                random_state=self.random_state,
            )

        return result.reset_index(drop=True)

    # =====================================================
    # EVALUATION DATA SAMPLING
    # =====================================================

    def _read_cic_evaluation_sample(
        self,
        file_path,
        max_samples,
        chunk_size=50_000,
        samples_per_chunk=5_000,
    ):
        """
        Sample features and labels together.

        Feature-label alignment is preserved throughout sampling.
        """

        if max_samples <= 0 or chunk_size <= 0 or samples_per_chunk <= 0:
            raise ValueError(
                "Sampling limits must be positive."
            )

        collected_features = []
        collected_labels = []

        rng = np.random.default_rng(
            self.random_state
        )

        for chunk in pd.read_csv(
            file_path,
            chunksize=chunk_size,
            encoding="latin1",
            low_memory=False,
        ):

            features, labels = self._cic_to_features(
                chunk
            )

            if features.empty:
                continue

            take = min(
                samples_per_chunk,
                len(features),
            )

            if len(features) > take:
                indices = rng.choice(
                    len(features),
                    size=take,
                    replace=False,
                )

                features = features.iloc[indices]
                labels = labels.iloc[indices]

            collected_features.append(features)

            collected_labels.append(
                labels.reset_index(drop=True)
            )

        if not collected_features:
            return (
                pd.DataFrame(
                    columns=self.FEATURE_NAMES
                ),
                pd.Series(dtype=str),
            )

        X = pd.concat(
            collected_features,
            ignore_index=True,
        )

        y = pd.concat(
            collected_labels,
            ignore_index=True,
        )

        if len(X) > max_samples:
            selected = rng.choice(
                len(X),
                size=max_samples,
                replace=False,
            )

            X = X.iloc[selected].reset_index(drop=True)
            y = y.iloc[selected].reset_index(drop=True)

        return X, y

    # =====================================================
    # CIC TRAINING AND EVALUATION PIPELINE
    # =====================================================

    def train_and_evaluate_cic(
        self,
        dataset_dir,
        model_path,
        training_file="Monday-WorkingHours.pcap_ISCX.csv",
        chunk_size=50_000,
        max_training_samples=100_000,
        max_evaluation_samples_per_file=25_000,
        benign_fpr_target=0.01,
    ):
        """
        Train on Monday BENIGN flows.

        Split Monday BENIGN flows into training and calibration sets.

        Evaluate on bounded samples from each available later-day CSV.
        """

        if not 0 < benign_fpr_target < 1:
            raise ValueError(
                "benign_fpr_target must be between 0 and 1."
            )

        if chunk_size <= 0:
            raise ValueError(
                "chunk_size must be positive."
            )

        if max_training_samples <= 0:
            raise ValueError(
                "max_training_samples must be positive."
            )

        if max_evaluation_samples_per_file <= 0:
            raise ValueError(
                "max_evaluation_samples_per_file must be positive."
            )

        dataset_dir = Path(dataset_dir)

        training_path = dataset_dir / training_file

        if not training_path.exists():
            raise FileNotFoundError(
                f"Training dataset not found: {training_path}"
            )

        # -------------------------------------------------
        # 1. Load Monday BENIGN training data
        # -------------------------------------------------

        logger.info(
            "Reading Monday BENIGN training data..."
        )

        training_data = self._read_cic_sample(
            training_path,
            max_samples=max_training_samples,
            benign_only=True,
            chunk_size=chunk_size,
        )

        if len(training_data) < self.min_training_samples * 2:
            raise ValueError(
                "Not enough BENIGN training data for "
                "training and calibration."
            )

        # -------------------------------------------------
        # 2. Split training and calibration data
        # -------------------------------------------------

        shuffled = training_data.sample(
            frac=1,
            random_state=self.random_state,
        ).reset_index(drop=True)

        split_index = int(
            len(shuffled) * 0.8
        )

        model_training = shuffled.iloc[
            :split_index
        ]

        calibration_data = shuffled.iloc[
            split_index:
        ]

        if (
            len(model_training) < self.min_training_samples
            or len(calibration_data) == 0
        ):
            raise ValueError(
                "Insufficient samples after training/calibration split."
            )

        logger.info(
            "Training on %s benign flows; calibrating on %s benign flows.",
            len(model_training),
            len(calibration_data),
        )

        # -------------------------------------------------
        # 3. Train Isolation Forest
        # -------------------------------------------------

        self.train(model_training)

        # -------------------------------------------------
        # 4. Calibrate threshold on held-out BENIGN data
        # -------------------------------------------------

        calibration_scores = self.model.decision_function(
            calibration_data[self.FEATURE_NAMES]
        )

        self.threshold = float(
            np.quantile(
                calibration_scores,
                benign_fpr_target,
            )
        )

        self.calibration_samples = len(
            calibration_data
        )

        self.calibration_fpr_target = (
            benign_fpr_target
        )

        logger.info(
            "Calibrated threshold: %.12f",
            self.threshold,
        )

        # -------------------------------------------------
        # 5. Collect independent evaluation data
        # -------------------------------------------------

        logger.info(
            "Collecting independent evaluation data..."
        )

        evaluation_features = []
        evaluation_labels = []
        evaluation_files = []

        per_file_counts = {}

        csv_files = sorted(
            path
            for path in dataset_dir.glob("*.csv")
            if path.name != training_file
        )

        for csv_path in csv_files:

            logger.info(
                "Reading evaluation file: %s",
                csv_path.name,
            )

            # Read features and labels together exactly once.
            file_features, file_labels = (
                self._read_cic_evaluation_sample(
                    csv_path,
                    max_samples=max_evaluation_samples_per_file,
                    chunk_size=chunk_size,
                )
            )

            if file_features.empty:
                logger.warning(
                    "No valid evaluation samples in %s",
                    csv_path.name,
                )
                continue

            binary_labels = (
                file_labels != "BENIGN"
            ).astype(int)

            evaluation_features.append(
                file_features
            )

            evaluation_labels.extend(
                binary_labels.tolist()
            )

            evaluation_files.append(
                csv_path.name
            )

            per_file_counts[csv_path.name] = {
                "samples": len(file_features),
                "benign": int(
                    (binary_labels == 0).sum()
                ),
                "attacks": int(
                    (binary_labels == 1).sum()
                ),
            }

        if not evaluation_features:
            raise ValueError(
                "No evaluation samples were collected."
            )

        # -------------------------------------------------
        # 6. Evaluate the model
        # -------------------------------------------------

        X_eval = pd.concat(
            evaluation_features,
            ignore_index=True,
        )

        y_true = np.asarray(
            evaluation_labels,
            dtype=int,
        )

        scores = self.model.decision_function(
            X_eval
        )

        y_pred = (
            scores < self.threshold
        ).astype(int)

        report = classification_report(
            y_true,
            y_pred,
            labels=[0, 1],
            target_names=["BENIGN", "ATTACK"],
            output_dict=True,
            zero_division=0,
        )

        # -------------------------------------------------
        # 7. Save trained model
        # -------------------------------------------------

        model_path = Path(model_path)

        self.save_model(model_path)

        # -------------------------------------------------
        # 8. Return evaluation results
        # -------------------------------------------------

        metrics = {
            "accuracy": float(
                accuracy_score(y_true, y_pred)
            ),
            "attack_precision": float(
                precision_score(
                    y_true,
                    y_pred,
                    zero_division=0,
                )
            ),
            "attack_recall": float(
                recall_score(
                    y_true,
                    y_pred,
                    zero_division=0,
                )
            ),
            "attack_f1": float(
                f1_score(
                    y_true,
                    y_pred,
                    zero_division=0,
                )
            ),
            "confusion_matrix": confusion_matrix(
                y_true,
                y_pred,
                labels=[0, 1],
            ).tolist(),
            "classification_report": report,
        }

        return {
            "success": True,
            "model": "IsolationForest",
            "training_file": training_file,
            "training_samples": len(model_training),
            "calibration_samples": len(calibration_data),
            "calibration_target_false_positive_rate": benign_fpr_target,
            "calibrated_threshold": self.threshold,
            "evaluation_samples": len(y_true),
            "evaluation_files": evaluation_files,
            "evaluation_samples_per_file": per_file_counts,
            "metrics": metrics,
            "model_path": str(model_path),
            "feature_count": len(self.FEATURE_NAMES),
            "feature_names": self.FEATURE_NAMES,
            "feature_notes": [
                "Only features available in both CIC-IDS2017 and live NIDS flows are used.",
                "Protocol, source port, and separate SYN-ACK count are excluded.",
                "Threshold calibrated using held-out BENIGN Monday flows.",
                "Evaluation samples are drawn from each available later-day CSV.",
                "Evaluation is sample-based, not a production performance guarantee.",
            ],
        }

    # =====================================================
    # MODEL PERSISTENCE
    # =====================================================

    def save_model(self, model_path):

        if self.model is None:
            raise RuntimeError(
                "No trained model is available to save."
            )

        model_path = Path(model_path)

        model_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        artifact = {
            "model": self.model,
            "feature_names": self.FEATURE_NAMES,
            "training_samples": self.training_samples,
            "threshold": self.threshold,
            "calibration_samples": self.calibration_samples,
            "calibration_fpr_target": self.calibration_fpr_target,
            "contamination": self.contamination,
            "n_estimators": self.n_estimators,
        }

        joblib.dump(
            artifact,
            model_path,
        )

        logger.info(
            "Anomaly model saved to %s",
            model_path,
        )

    def load_model(self, model_path):

        model_path = Path(model_path)

        if not model_path.exists():
            return False

        artifact = joblib.load(
            model_path
        )

        if (
            not isinstance(artifact, dict)
            or "model" not in artifact
        ):
            logger.warning(
                "Unsupported anomaly model artifact."
            )
            return False

        saved_features = artifact.get(
            "feature_names",
            [],
        )

        if saved_features != self.FEATURE_NAMES:
            logger.warning(
                "Saved model uses an incompatible feature schema. "
                "Retrain it with the current detector."
            )
            return False

        self.model = artifact["model"]

        self.training_samples = artifact.get(
            "training_samples",
            0,
        )

        self.threshold = artifact.get(
            "threshold",
            0.0,
        )

        self.calibration_samples = artifact.get(
            "calibration_samples",
            0,
        )

        self.calibration_fpr_target = artifact.get(
            "calibration_fpr_target"
        )

        self.contamination = artifact.get(
            "contamination",
            self.contamination,
        )

        self.n_estimators = artifact.get(
            "n_estimators",
            self.n_estimators,
        )

        return True
