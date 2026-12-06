from pathlib import Path
import joblib
import pandas as pd

from detector import analyze_url as validate_url
from ml.features import extract_features

MODEL_PATH = Path("models/phishing_model.pkl")
_model = None


def get_model():
    global _model
    if _model is None:
        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                "Trained model not found at models/phishing_model.pkl. "
                "Run 'python -m ml.train_model' first."
            )
        _model = joblib.load(MODEL_PATH)
    return _model


def predict_url(url):
    validation = validate_url(url)
    if not validation["valid"]:
        return validation

    model = get_model()
    features = extract_features(url)
    input_data = pd.DataFrame([features])

    prediction = int(model.predict(input_data)[0])
    classes = list(model.classes_)
    phishing_index = classes.index(1)
    score = round(float(model.predict_proba(input_data)[0][phishing_index]) * 100)

    verdict = (
        "Potentially Phishing" if prediction == 1
        else "Lower Risk"
    )

    indicators = [
        "Classification performed using trained Random Forest (300 trees).",
        "11 URL lexical & host features extracted and analyzed.",
        f"Model phishing probability score: {score}%",
    ]
    if features["has_ip"]:
        indicators.append("Warning: Hostname uses a raw IP address.")
    if features["has_at"]:
        indicators.append("Warning: '@' symbol detected in URL authority.")
    if features["suspicious_words"] > 0:
        indicators.append(f"Detected {features['suspicious_words']} suspicious keyword(s) in URL.")
    if features["has_shortener"]:
        indicators.append("Warning: Known URL shortening service detected.")
    if features["has_punycode"]:
        indicators.append("Warning: Punycode ('xn--') domain encoding detected.")
    if features["https"] == 0:
        indicators.append("Notice: URL does not use HTTPS scheme.")

    return {
        "submitted_url": url.strip(),
        "valid": True,
        "verdict": verdict,
        "risk_score": score,
        "indicators": indicators,
        "features": features,
    }
