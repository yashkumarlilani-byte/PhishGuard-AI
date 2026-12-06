import json
from pathlib import Path
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from ml.features import extract_features


def train():
    df = pd.read_csv("dataset/urls.csv")
    df = df[["url", "label"]].dropna()

    label_map = {
        "legitimate": 0, "benign": 0, "good": 0, "0": 0,
        "phishing": 1, "malicious": 1, "bad": 1, "1": 1
    }

    df["label"] = df["label"].astype(str).str.lower().map(label_map)
    df = df.dropna(subset=["label"])
    df["label"] = df["label"].astype(int)
    df = df.drop_duplicates(subset=["url"])

    X = pd.DataFrame([extract_features(u) for u in df["url"]])
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=300,
        random_state=42,
        class_weight="balanced",
        n_jobs=-1
    )
    model.fit(X_train, y_train)

    predictions = model.predict(X_test)
    acc = accuracy_score(y_test, predictions)
    prec = precision_score(y_test, predictions, zero_division=0)
    rec = recall_score(y_test, predictions, zero_division=0)
    f1 = f1_score(y_test, predictions, zero_division=0)
    cm = confusion_matrix(y_test, predictions)

    print("Accuracy:", round(acc, 4))
    print(classification_report(
        y_test, predictions,
        target_names=["Legitimate", "Phishing"],
        zero_division=0
    ))
    print("Confusion matrix:")
    print(cm)

    Path("models").mkdir(exist_ok=True)
    Path("static").mkdir(exist_ok=True)

    joblib.dump(model, "models/phishing_model.pkl")

    # Save evaluation metrics JSON for Flask dashboard
    feature_importances = dict(
        sorted(
            zip(X.columns.tolist(), [round(float(v), 4) for v in model.feature_importances_]),
            key=lambda item: item[1],
            reverse=True,
        )
    )
    metrics_payload = {
        "total_samples": int(len(df)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "accuracy": round(float(acc) * 100, 2),
        "precision": round(float(prec) * 100, 2),
        "recall": round(float(rec) * 100, 2),
        "f1_score": round(float(f1) * 100, 2),
        "confusion_matrix": cm.tolist(),
        "feature_importances": feature_importances,
    }
    with open("models/metrics.json", "w", encoding="utf-8") as f:
        json.dump(metrics_payload, f, indent=2)

    # Save Confusion Matrix plot using Matplotlib & Seaborn
    plt.figure(figsize=(5, 4))
    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        cmap="Blues",
        xticklabels=["Legitimate", "Phishing"],
        yticklabels=["Legitimate", "Phishing"],
    )
    plt.xlabel("Predicted Label")
    plt.ylabel("Actual Label")
    plt.title("Random Forest Confusion Matrix")
    plt.tight_layout()
    plt.savefig("static/confusion_matrix.png", dpi=150)
    plt.close()

    print("Model saved successfully to models/phishing_model.pkl!")


if __name__ == "__main__":
    train()
