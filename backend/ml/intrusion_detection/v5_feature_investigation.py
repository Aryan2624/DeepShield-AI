
from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.feature_selection import mutual_info_classif
from sklearn.preprocessing import StandardScaler


BACKEND_DIR = Path(__file__).resolve().parents[2]

DATASET_PATH = (
    BACKEND_DIR
    / "datasets"
    / "cic_ids2017"
    / "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"
)

SAMPLE_LIMIT = 5000
RANDOM_STATE = 42

TARGETS = [
    "BENIGN",
    "Web Attack Brute Force",
    "Web Attack XSS",
]


def identify_category(label):
    label = str(label).strip().lower()

    if label == "benign":
        return "BENIGN"

    if "brute force" in label:
        return "Web Attack Brute Force"

    if "xss" in label:
        return "Web Attack XSS"

    if "sql injection" in label:
        return "Web Attack SQL Injection"

    return None


def load_samples():

    if not DATASET_PATH.exists():
        raise FileNotFoundError(DATASET_PATH)

    collected = {name: [] for name in TARGETS}
    actual_counts = {
        name: 0
        for name in TARGETS + ["Web Attack SQL Injection"]
    }

    print("Reading CIC-IDS2017 Web Attacks dataset...")

    for chunk in pd.read_csv(
        DATASET_PATH,
        chunksize=50000,
        low_memory=False,
        encoding_errors="replace",
    ):

        chunk.columns = chunk.columns.str.strip()

        if "Label" not in chunk.columns:
            raise ValueError("Label column not found.")

        categories = chunk["Label"].map(identify_category)

        for category in actual_counts:
            actual_counts[category] += int(
                (categories == category).sum()
            )

        for category in TARGETS:

            remaining = (
                SAMPLE_LIMIT - sum(
                    len(part) for part in collected[category]
                )
            )

            if remaining <= 0:
                continue

            matching = chunk.loc[categories == category]

            if matching.empty:
                continue

            sample = matching.sample(
                n=min(remaining, len(matching)),
                random_state=RANDOM_STATE,
            ).copy()

            sample["__target__"] = category
            collected[category].append(sample)

    frames = []

    for category, parts in collected.items():
        if parts:
            frames.append(
                pd.concat(parts, ignore_index=True)
            )

    if not frames:
        raise ValueError("No matching records found.")

    dataset = pd.concat(frames, ignore_index=True)

    print("\nActual dataset category counts:")

    for category, count in actual_counts.items():
        print(f"{category:35s}: {count}")

    print("\nCollected sample counts:")

    print(
        dataset["__target__"]
        .value_counts()
        .to_string()
    )

    return dataset


def prepare_features(dataset):

    excluded = {
        "Label",
        "__target__",
        "Flow ID",
        "Source IP",
        "Destination IP",
        "Timestamp",
    }

    candidate_columns = [
        column
        for column in dataset.columns
        if column not in excluded
    ]

    numeric = dataset[candidate_columns].apply(
        pd.to_numeric,
        errors="coerce",
    )

    numeric = numeric.replace(
        [np.inf, -np.inf],
        np.nan,
    )

    # Remove columns with no usable values or no variation.
    numeric = numeric.dropna(axis=1, how="all")

    numeric = numeric.loc[
        :,
        numeric.nunique(dropna=True) > 1
    ]

    # Remove columns with more than 50% missing values.
    valid_columns = (
        numeric.isna().mean() <= 0.50
    )

    numeric = numeric.loc[:, valid_columns]

    if numeric.empty:
        raise ValueError("No usable numeric features found.")

    numeric = numeric.fillna(
        numeric.median()
    )

    # Limit extreme values for stable diagnostic scaling.
    lower = numeric.quantile(0.01)
    upper = numeric.quantile(0.99)

    numeric = numeric.clip(
        lower=lower,
        upper=upper,
        axis=1,
    )

    return numeric


def run_investigation():

    dataset = load_samples()

    # Balance classes for a fair initial feature-ranking exercise.
    counts = dataset["__target__"].value_counts()

    if len(counts) != 3:
        raise ValueError(
            "Expected BENIGN, Brute Force and XSS samples."
        )

    balanced_count = int(counts.min())

    balanced_parts = []

    for category in TARGETS:

        part = dataset.loc[
            dataset["__target__"] == category
        ]

        part = part.sample(
            n=balanced_count,
            random_state=RANDOM_STATE,
        )

        balanced_parts.append(part)

    balanced = pd.concat(
        balanced_parts,
        ignore_index=True,
    )

    X = prepare_features(balanced)

    y = balanced["__target__"].to_numpy()

    print("\nFEATURE INVESTIGATION")
    print("=" * 65)

    print(f"Balanced records: {len(X)}")
    print(f"Numeric features: {X.shape[1]}")

    print("\nFeature ranking using Mutual Information...")

    scaler = StandardScaler()

    X_scaled = scaler.fit_transform(X)

    scores = mutual_info_classif(
        X_scaled,
        y,
        discrete_features=False,
        n_neighbors=3,
        random_state=RANDOM_STATE,
    )

    ranking = pd.DataFrame({
        "feature": X.columns,
        "mutual_information": scores,
    }).sort_values(
        "mutual_information",
        ascending=False,
    )

    print("\nTOP 20 FEATURES")
    print("=" * 65)

    print(
        ranking.head(20).to_string(
            index=False,
            formatters={
                "mutual_information": "{:.5f}".format
            },
        )
    )

    print("\nCLASS-WISE MEDIAN VALUES")
    print("=" * 65)

    top_features = ranking.head(10)["feature"].tolist()

    for feature in top_features:

        print(f"\n{feature}")

        for category in TARGETS:

            values = balanced.loc[
                balanced["__target__"] == category,
                feature,
            ]

            print(
                f"  {category:30s}: "
                f"median={values.median():.5f}, "
                f"IQR={values.quantile(0.75) - values.quantile(0.25):.5f}"
            )

    output_path = (
        BACKEND_DIR
        / "ml"
        / "saved_models"
        / "v5_feature_ranking.csv"
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    ranking.to_csv(output_path, index=False)

    print("\nInvestigation completed.")
    print(f"Feature ranking saved: {output_path}")


if __name__ == "__main__":
    run_investigation()
