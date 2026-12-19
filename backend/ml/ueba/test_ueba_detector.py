
import pandas as pd

from ueba_detector import UBEADetector


DATASET = "backend/datasets/ueba/synthetic_auth_events.csv"


def main():

    print("\nLoading UEBA dataset...")

    df = pd.read_csv(DATASET)

    baseline = df[df["split"] == "baseline"]
    evaluation = df[df["split"] == "evaluation"]

    print("Baseline events:", len(baseline))
    print("Evaluation events:", len(evaluation))

    detector = UBEADetector()

    print("\nTraining behavioral baselines...")

    detector.fit(baseline)

    print("Users learned:", len(detector.user_profiles))

    print("\nRunning UEBA detection...")

    results = detector.detect(evaluation)

    print("Detected events:", int(results["detected"].sum()))

    print("\nDetection rules:")

    detected = results[results["detected"]]

    if detected.empty:
        print("No detections.")
    else:
        print(
            detected["rules_triggered"]
            .value_counts()
            .to_string()
        )

    print("\nEvaluation metrics:")

    metrics = detector.evaluate(results)

    for key, value in metrics.items():
        print(f"{key}: {value}")

    results.to_csv(
        "backend/datasets/ueba/ueba_detection_results.csv",
        index=False,
    )

    print("\nResults saved successfully.")


if __name__ == "__main__":
    main()
