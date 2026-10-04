from ml.phishing_detection.predict import predict_message


def analyze_phishing_message(
    message: str,
    subject: str | None = None,
) -> dict:
    """
    Run the DeepShield phishing-message ML detector.

    The actual prediction logic is handled by:
    ml/phishing_detection/predict.py
    """

    return predict_message(
        message=message,
        subject=subject,
    )