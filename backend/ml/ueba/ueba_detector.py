
"""
DeepShield AI - UEBA Detection Engine

Explainable, rule-based User and Entity Behavior Analytics.

Training:
    Uses baseline authentication events only.

Detection:
    Evaluates incoming events against learned user behavior.

Rules:
    1. Failed login burst
    2. Off-hours login
    3. New device
    4. Unusual country
    5. Bulk download
    6. Privilege change

Note:
    The current synthetic experiment uses UTC operating hours.
    The normal login window is 08:00 inclusive to 19:00 exclusive.
    This is an experimental policy, not a universal production rule.
"""

from collections import defaultdict, deque

import pandas as pd


class UBEADetector:

    REQUIRED_COLUMNS = {
        "event_id",
        "user_id",
        "timestamp",
        "event_type",
        "success",
        "source_ip",
        "country",
        "device_id",
        "resource",
        "bytes_transferred",
        "split",
    }

    RULE_SCORES = {
        "FAILED_LOGIN_BURST": 80,
        "PRIVILEGE_CHANGE": 85,
        "BULK_DOWNLOAD": 75,
        "FOREIGN_COUNTRY": 65,
        "NEW_DEVICE": 55,
        "OFF_HOURS_LOGIN": 45,
    }

    def __init__(
        self,
        failed_login_threshold=5,
        failed_login_window_seconds=120,
        bulk_download_min_bytes=10_000_000,
        normal_login_start_hour=8,
        normal_login_end_hour=19,
    ):

        if failed_login_threshold < 1:
            raise ValueError(
                "Failed login threshold must be at least 1."
            )

        if failed_login_window_seconds <= 0:
            raise ValueError(
                "Failed login window must be positive."
            )

        if bulk_download_min_bytes < 0:
            raise ValueError(
                "Bulk download minimum cannot be negative."
            )

        if not (
            0 <= normal_login_start_hour
            < normal_login_end_hour
            <= 24
        ):
            raise ValueError(
                "Login hours must satisfy "
                "0 <= start < end <= 24."
            )

        self.failed_login_threshold = failed_login_threshold
        self.failed_login_window_seconds = failed_login_window_seconds
        self.bulk_download_min_bytes = bulk_download_min_bytes

        self.normal_login_start_hour = normal_login_start_hour
        self.normal_login_end_hour = normal_login_end_hour

        self.user_profiles = {}
        self.is_fitted = False

    # =================================================
    # DATA VALIDATION
    # =================================================

    def _prepare_data(self, data):

        if not isinstance(data, pd.DataFrame):
            raise TypeError(
                "Input must be a pandas DataFrame."
            )

        missing = self.REQUIRED_COLUMNS - set(data.columns)

        if missing:
            raise ValueError(
                f"Missing required columns: {sorted(missing)}"
            )

        df = data.copy().reset_index(drop=True)

        df["timestamp"] = pd.to_datetime(
            df["timestamp"],
            errors="coerce",
            utc=True,
        )

        if df["timestamp"].isna().any():
            raise ValueError(
                "Dataset contains invalid timestamps."
            )

        df["success"] = pd.to_numeric(
            df["success"],
            errors="coerce",
        )

        df["bytes_transferred"] = pd.to_numeric(
            df["bytes_transferred"],
            errors="coerce",
        ).fillna(0)

        if df["user_id"].isna().any():
            raise ValueError(
                "Dataset contains missing user IDs."
            )

        return df

    # =================================================
    # BASELINE TRAINING
    # =================================================

    def fit(self, data):
        """
        Learn user behavior from baseline events only.

        Ground-truth anomaly labels are not used for fitting.
        """

        df = self._prepare_data(data)

        baseline = df[
            df["split"].astype(str).str.lower() == "baseline"
        ].copy()

        if baseline.empty:
            raise ValueError(
                "No baseline events available."
            )

        if baseline["user_id"].nunique() == 0:
            raise ValueError(
                "No users found in baseline data."
            )

        self.user_profiles = {}

        for user_id, user_data in baseline.groupby("user_id"):

            login_events = user_data[
                user_data["event_type"] == "login_success"
            ]

            download_events = user_data[
                user_data["event_type"] == "file_download"
            ]

            # Learn known devices from successful logins.
            known_devices = set(
                login_events["device_id"]
                .dropna()
                .astype(str)
            )

            # Learn known countries from successful logins.
            known_countries = set(
                login_events["country"]
                .dropna()
                .astype(str)
            )

            # Calculate a user-specific download threshold.
            if not download_events.empty:

                normal_download_limit = max(
                    self.bulk_download_min_bytes,
                    float(
                        download_events["bytes_transferred"].quantile(
                            0.99
                        )
                    ) * 5,
                )

            else:
                normal_download_limit = (
                    self.bulk_download_min_bytes
                )

            self.user_profiles[user_id] = {
                "known_devices": known_devices,
                "known_countries": known_countries,
                "normal_download_limit": normal_download_limit,
            }

        self.is_fitted = True

        return self

    # =================================================
    # FAILED LOGIN BURST DETECTION
    # =================================================

    def _detect_failed_login_bursts(self, df, detections):

        failures = df[
            (df["event_type"] == "login_failure")
            & (df["success"] == 0)
        ]

        for (user_id, source_ip), group in failures.groupby(
            ["user_id", "source_ip"],
            dropna=False,
        ):

            group = group.sort_values("timestamp")

            window = deque()

            for index, row in group.iterrows():

                current_time = row["timestamp"]

                window.append(
                    (index, current_time)
                )

                while (
                    window
                    and (
                        current_time - window[0][1]
                    ).total_seconds()
                    > self.failed_login_window_seconds
                ):
                    window.popleft()

                if len(window) >= self.failed_login_threshold:

                    for event_index, _ in window:

                        detections[event_index].add(
                            "FAILED_LOGIN_BURST"
                        )

    # =================================================
    # MAIN DETECTION ENGINE
    # =================================================

    def detect(self, data):
        """
        Detect behavioral anomalies in supplied events.

        Returns all input events with detection information.
        """

        if not self.is_fitted:
            raise RuntimeError(
                "Detector has not been trained. Call fit() first."
            )

        df = self._prepare_data(data)

        detections = defaultdict(set)

        # ---------------------------------------------
        # Rule 1: Failed login burst
        # ---------------------------------------------

        self._detect_failed_login_bursts(
            df,
            detections,
        )

        # ---------------------------------------------
        # Rules 2-6: Behavioral deviations
        # ---------------------------------------------

        for index, row in df.iterrows():

            user_id = row["user_id"]

            profile = self.user_profiles.get(user_id)

            if profile is None:
                continue

            event_type = str(row["event_type"])

            device_id = str(row["device_id"])
            country = str(row["country"])

            timestamp = row["timestamp"]

            # -----------------------------------------
            # Rule 2: Off-hours login
            # -----------------------------------------

            if event_type == "login_success":

                login_hour = (
                    timestamp.hour
                    + timestamp.minute / 60
                    + timestamp.second / 3600
                )

                if (
                    login_hour < self.normal_login_start_hour
                    or login_hour >= self.normal_login_end_hour
                ):

                    detections[index].add(
                        "OFF_HOURS_LOGIN"
                    )

            # -----------------------------------------
            # Rule 3: New device
            # -----------------------------------------

            if (
                event_type == "login_success"
                and device_id not in profile["known_devices"]
            ):

                detections[index].add(
                    "NEW_DEVICE"
                )

            # -----------------------------------------
            # Rule 4: Unusual country
            # -----------------------------------------

            if (
                event_type == "login_success"
                and country not in profile["known_countries"]
            ):

                detections[index].add(
                    "FOREIGN_COUNTRY"
                )

            # -----------------------------------------
            # Rule 5: Bulk download
            # -----------------------------------------

            if (
                event_type == "file_download"
                and row["bytes_transferred"]
                > profile["normal_download_limit"]
            ):

                detections[index].add(
                    "BULK_DOWNLOAD"
                )

            # -----------------------------------------
            # Rule 6: Privilege change
            # -----------------------------------------

            if event_type == "privilege_change":

                detections[index].add(
                    "PRIVILEGE_CHANGE"
                )

        # =================================================
        # BUILD DETECTION RESULTS
        # =================================================

        results = df.copy()

        results["rules_triggered"] = ""
        results["reasons"] = ""
        results["risk_score"] = 0
        results["severity"] = "LOW"
        results["detected"] = False

        for index, rules in detections.items():

            if not rules:
                continue

            ordered_rules = sorted(
                rules,
                key=lambda rule: self.RULE_SCORES[rule],
                reverse=True,
            )

            risk_score = min(
                100,
                sum(
                    self.RULE_SCORES[rule]
                    for rule in ordered_rules
                ),
            )

            if risk_score >= 80:
                severity = "CRITICAL"

            elif risk_score >= 60:
                severity = "HIGH"

            elif risk_score >= 40:
                severity = "MEDIUM"

            else:
                severity = "LOW"

            reasons = [
                self._get_reason(rule)
                for rule in ordered_rules
            ]

            results.at[index, "rules_triggered"] = ",".join(
                ordered_rules
            )

            results.at[index, "reasons"] = " | ".join(
                reasons
            )

            results.at[index, "risk_score"] = risk_score
            results.at[index, "severity"] = severity
            results.at[index, "detected"] = True

        return results

    # =================================================
    # EXPLANATIONS
    # =================================================

    @staticmethod
    def _get_reason(rule):

        explanations = {

            "FAILED_LOGIN_BURST": (
                "Multiple failed login attempts from "
                "the same user and source IP within "
                "the configured time window."
            ),

            "OFF_HOURS_LOGIN": (
                "Login occurred outside the configured "
                "normal UTC operating window."
            ),

            "NEW_DEVICE": (
                "Login originated from a device "
                "not observed in the user's baseline."
            ),

            "FOREIGN_COUNTRY": (
                "Login originated from a country "
                "not observed in the user's baseline."
            ),

            "BULK_DOWNLOAD": (
                "Download volume exceeded the "
                "user's baseline-derived threshold."
            ),

            "PRIVILEGE_CHANGE": (
                "A privilege-change event was detected."
            ),
        }

        return explanations.get(
            rule,
            "Unusual user behavior detected.",
        )

    # =================================================
    # EVALUATION
    # =================================================

    def evaluate(self, results):
        """
        Evaluate event-level predictions against
        labelled evaluation data.
        """

        if "is_anomaly" not in results.columns:
            raise ValueError(
                "Evaluation requires is_anomaly labels."
            )

        evaluation = results[
            results["split"].astype(str).str.lower()
            == "evaluation"
        ].copy()

        if evaluation.empty:
            raise ValueError(
                "No evaluation events available."
            )

        y_true = pd.to_numeric(
            evaluation["is_anomaly"],
            errors="raise",
        ).astype(int)

        if not y_true.isin([0, 1]).all():
            raise ValueError(
                "Anomaly labels must contain only 0 or 1."
            )

        y_pred = evaluation["detected"].astype(int)

        tp = int(
            ((y_true == 1) & (y_pred == 1)).sum()
        )

        tn = int(
            ((y_true == 0) & (y_pred == 0)).sum()
        )

        fp = int(
            ((y_true == 0) & (y_pred == 1)).sum()
        )

        fn = int(
            ((y_true == 1) & (y_pred == 0)).sum()
        )

        precision = (
            tp / (tp + fp)
            if (tp + fp) > 0
            else 0.0
        )

        recall = (
            tp / (tp + fn)
            if (tp + fn) > 0
            else 0.0
        )

        f1 = (
            2 * precision * recall / (precision + recall)
            if (precision + recall) > 0
            else 0.0
        )

        accuracy = (
            (tp + tn) / len(evaluation)
        )

        return {
            "total_events": len(evaluation),
            "true_positives": tp,
            "true_negatives": tn,
            "false_positives": fp,
            "false_negatives": fn,
            "accuracy": round(accuracy, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
        }
