# PhishGuard ML — Phishing URL Detection System

Complete Flask + Scikit-learn Random Forest implementation following the 13-step PhishGuard ML Implementation Guide.

## Project Structure
```
PhishGuard/
├── app.py                  # Flask backend & routes
├── detector.py             # URL syntax & domain validator
├── database.py             # SQLite scan history persistence
├── requirements.txt        # Python dependencies
├── dataset/
│   └── urls.csv            # Labelled URL dataset (url, label)
├── ml/
│   ├── __init__.py
│   ├── features.py         # 11 lexical & host URL feature extractor
│   ├── train_model.py      # Random Forest training, evaluation & model export
│   └── ml_detector.py      # Saved model loader & prediction pipeline
├── models/
│   ├── phishing_model.pkl  # Generated after running train_model.py
│   └── metrics.json        # Generated evaluation metrics & feature importances
├── templates/
│   └── index.html          # Complete frontend UI (Scanner, Features, Evaluation, History)
└── static/
    ├── style.css           # Styling
    └── confusion_matrix.png # Generated after running train_model.py
```

## How to Run in VS Code
1. Open the `PhishGuard` folder in VS Code and activate your virtual environment:
   ```bash
   python -m venv venv
   # Windows:
   venv\Scripts\activate
   # Mac/Linux:
   source venv/bin/activate
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Train and evaluate the Random Forest model (creates `models/phishing_model.pkl`, `models/metrics.json`, and `static/confusion_matrix.png`):
   ```bash
   python -m ml.train_model
   ```
4. Start the Flask web application:
   ```bash
   python app.py
   ```
5. Open `http://127.0.0.1:5000` in your browser.
