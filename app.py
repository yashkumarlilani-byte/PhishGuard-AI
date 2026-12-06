import json
from pathlib import Path
from flask import Flask, render_template, request
from database import get_recent_scans, init_db, save_scan
from ml.ml_detector import predict_url

app = Flask(__name__)
init_db()


def load_metrics():
    metrics_file = Path("models/metrics.json")
    if metrics_file.exists():
        with open(metrics_file, "r", encoding="utf-8") as f:
            return json.load(f)
    return None


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    submitted_url = ""
    error_message = None

    if request.method == "POST":
        submitted_url = request.form.get("url", "").strip()
        try:
            result = predict_url(submitted_url)
            if result.get("valid"):
                save_scan(result)
        except FileNotFoundError as exc:
            error_message = str(exc)

    history = get_recent_scans(limit=15)
    metrics = load_metrics()
    return render_template(
        "index.html",
        result=result,
        submitted_url=submitted_url,
        history=history,
        metrics=metrics,
        error_message=error_message,
    )


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
