
from pathlib import Path
import json

import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

from ml.intrusion_detection.supervised_detector import (
    SupervisedIntrusionDetector,
    DATASET_DIR,
)

from ml.intrusion_detection.supervised_detector_v5 import (
    SupervisedIntrusionDetectorV5,
)


TRAIN_FILES = [
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
]

TEST_FILE = "Friday-WorkingHours-Morning.pcap_ISCX.csv"

SAMPLE_CAP = 8000
CHUNK_SIZE = 50000
RANDOM_STATE = 42

OUTPUT_PATH = (
    Path(__file__).resolve().parents[2]
    / "ml"
    / "saved_models"
    / "independent_day_evaluation.json"
)


def load_file_samples(filename):

    path = DATASET_DIR / filename

    if not path.exists():
        raise FileNotFoundError(path)

    collected = {}
    counts = {}

    print(f"\nReading {filename}")

    for chunk in pd.read_csv(
        path,
        chunksize=CHUNK_SIZE,
        low_memory=False,
        encoding_errors="replace",
    ):

        chunk.columns = chunk.columns.str.strip()

        labels = (
            chunk["Label"]
            .astype(str)
            .str.strip()
        )

        for label in labels.unique():

            current_count = counts.get(label, 0)
            remaining = SAMPLE_CAP - current_count

            if remaining <= 0:
                continue

            matching = chunk.loc[labels == label]

            if matching.empty:
                continue

            sample = matching.sample(
                n=min(remaining, len(matching)),
                random_state=RANDOM_STATE,
            )

            collected.setdefault(label, []).append(sample)

            counts[label] = current_count + len(sample)

    frames = []

    for label, parts in collected.items():

        combined = pd.concat(parts, ignore_index=True)
        combined["__target__"] = label
        frames.append(combined)

    if not frames:
        raise ValueError(f"No samples loaded from {filename}")

    result = pd.concat(frames, ignore_index=True)

    print("Collected categories:")
    print(result["__target__"].value_counts().to_string())

    return result


def load_train_and_test():

    train_frames = []

    for filename in TRAIN_FILES:
        train_frames.append(load_file_samples(filename))

    train_data = pd.concat(
        train_frames,
        ignore_index=True,
    )

    test_data = load_file_samples(TEST_FILE)

    return train_data, test_data


def evaluate_model(name, detector, X_train, y_train, X_test, y_test):

    print(f"\n{'=' * 65}")
    print(f"TRAINING {name}")
    print("=" * 65)

    model = RandomForestClassifier(
        n_estimators=200,
        max_features="sqrt",
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )

    model.fit(X_train, y_train)

    predictions = model.predict(X_test)
    probabilities = model.predict_proba(X_test)

    known_classes = set(model.classes_)

    known_mask = np.array([
        label in known_classes
        for label in y_test
    ])

    unknown_mask = ~known_mask

    all_labels = sorted(
        set(y_test.tolist()) | set(model.classes_.tolist())
    )

    report = classification_report(
        y_test,
        predictions,
        labels=all_labels,
        zero_division=0,
        output_dict=True,
    )

    result = {
        "model": name,
        "features": len(detector.feature_names),
        "training_samples": len(X_train),
        "testing_samples": len(X_test),
        "training_classes": sorted(model.classes_.tolist()),
        "test_classes": sorted(np.unique(y_test).tolist()),
        "accuracy_all_test_records": float(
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
        "known_class_samples": int(known_mask.sum()),
        "known_class_accuracy": (
            float(accuracy_score(
                y_test[known_mask],
                predictions[known_mask],
            ))
            if known_mask.any()
            else None
        ),
        "unseen_class_samples": int(unknown_mask.sum()),
        "unseen_class_prediction_distribution": {},
        "unseen_class_mean_max_probability": None,
        "classification_report": report,
        "confusion_matrix": confusion_matrix(
            y_test,
            predictions,
            labels=all_labels,
        ).tolist(),
        "confusion_matrix_labels": all_labels,
    }

    if unknown_mask.any():

        unknown_predictions = predictions[unknown_mask]

        result["unseen_class_prediction_distribution"] = {
            str(label): int(count)
            for label, count in zip(
                *np.unique(
                    unknown_predictions,
                    return_counts=True,
                )
            )
        }

        result["unseen_class_mean_max_probability"] = float(
            np.max(probabilities[unknown_mask], axis=1).mean()
        )

    print(f"\n{name} RESULTS")

    for metric in [
        "accuracy_all_test_records",
        "macro_precision",
        "macro_recall",
        "macro_f1",
        "weighted_f1",
        "known_class_accuracy",
    ]:

        value = result[metric]

        if value is not None:
            print(f"{metric}: {value * 100:.2f}%")

    print("\nTraining classes:")
    print(result["training_classes"])

    print("\nTest classes:")
    print(result["test_classes"])

    print("\nUnseen class samples:")
    print(result["unseen_class_samples"])

    print("\nUnseen class prediction distribution:")
    print(result["unseen_class_prediction_distribution"])

    print("\nUnseen class mean maximum probability:")
    print(result["unseen_class_mean_max_probability"])

    print("\nCLASSIFICATION REPORT")
    print(
        classification_report(
            y_test,
            predictions,
            labels=all_labels,
            zero_division=0,
        )
    )

    return result


def main():

    print("INDEPENDENT-DAY NIDS EVALUATION")
    print("=" * 65)
    print("Training: Tuesday, Wednesday, Thursday")
    print("Testing: Friday")

    train_data, test_data = load_train_and_test()

    y_train = train_data["__target__"].astype(str).to_numpy()
    y_test = test_data["__target__"].astype(str).to_numpy()

    print("\nConverting V2 features...")

    v2_detector = SupervisedIntrusionDetector()

    X_train_v2 = v2_detector._convert_features(train_data)
    X_test_v2 = v2_detector._convert_features(test_data)

    print("Converting V5 features...")

    v5_detector = SupervisedIntrusionDetectorV5()

    X_train_v5 = v5_detector._convert_features(train_data)
    X_test_v5 = v5_detector._convert_features(test_data)

    print("\nDataset summary")
    print("-" * 65)
    print(f"Training records: {len(y_train)}")
    print(f"Testing records: {len(y_test)}")
    print(f"V2 features: {X_train_v2.shape[1]}")
    print(f"V5 features: {X_train_v5.shape[1]}")

    print("\nTraining label distribution:")
    print(pd.Series(y_train).value_counts().to_string())

    print("\nTesting label distribution:")
    print(pd.Series(y_test).value_counts().to_string())

    v2_results = evaluate_model(
        "V2",
        v2_detector,
        X_train_v2,
        y_train,
        X_test_v2,
        y_test,
    )

    v5_results = evaluate_model(
        "V5",
        v5_detector,
        X_train_v5,
        y_train,
        X_test_v5,
        y_test,
    )

    final_results = {
        "evaluation_method": (
            "Train on Tuesday, Wednesday and Thursday; "
            "test on Friday. Friday is excluded from training."
        ),
        "warning": (
            "Friday Bot traffic is absent from training. "
            "This evaluates unseen-class behaviour, not Bot "
            "classification generalization."
        ),
        "V2": v2_results,
        "V5": v5_results,
    }

    OUTPUT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
        json.dump(
            final_results,
            file,
            indent=4,
            ensure_ascii=False,
        )

    print("\n" + "=" * 65)
    print("EVALUATION COMPLETED")
    print(f"Results saved: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
