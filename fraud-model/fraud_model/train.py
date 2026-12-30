"""Trains the risk model and writes model/model.joblib, model/metrics.json (part 5).

    python -m fraud_model.train            (from fraud-model/)

Model: scikit-learn's HistGradientBoostingClassifier (gradient-boosted decision trees). Trees suit this data: a few
yes/no signals whose COMBINATION matters (new device AND new recipient AND most of the balance), no scaling needed,
and they train in seconds on a laptop. A logistic regression is trained as the baseline it has to beat.
Evaluation: 80/20 split, stratified so both halves have the same 3% fraud; metrics at the two thresholds FortPay
uses (0.5 = ask for an authenticator code, 0.85 = refuse).
"""
import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from . import synthetic

MODEL_DIR = Path(__file__).resolve().parents[1] / "model"
MODEL_VERSION = "fortpay-fraud-hgb-2"
TRANSFERS = 120_000
SEED = 7
THRESHOLDS = {"challenge": 0.5, "block": 0.85}


def at_threshold(labels: np.ndarray, scores: np.ndarray, threshold: float) -> dict:
    flagged = scores >= threshold
    fraud, genuine = labels == 1, labels == 0
    true_positives = int((flagged & fraud).sum())
    return {
        "threshold": threshold,
        "recall": round(true_positives / max(1, int(fraud.sum())), 3),             # share of fraud caught
        "precision": round(true_positives / max(1, int(flagged.sum())), 3),         # share of flags that were fraud
        "false_positive_rate": round(int((flagged & genuine).sum()) / max(1, int(genuine.sum())), 4),
    }


def evaluate(labels: np.ndarray, scores: np.ndarray, patterns: np.ndarray) -> dict:
    caught = scores >= THRESHOLDS["challenge"]
    return {
        "roc_auc": round(float(roc_auc_score(labels, scores)), 4),
        "pr_auc": round(float(average_precision_score(labels, scores)), 4),
        **{name: at_threshold(labels, scores, t) for name, t in THRESHOLDS.items()},
        "recall_by_pattern_at_challenge": {p: round(float(caught[patterns == p].mean()), 3)
                                           for p in synthetic.PATTERNS},
    }


def train(transfers: int = TRANSFERS, seed: int = SEED) -> tuple[HistGradientBoostingClassifier, dict]:
    data = synthetic.generate(transfers, seed)
    x_train, x_test, y_train, y_test, _, p_test = train_test_split(
        data.rows, data.labels, data.patterns, test_size=0.2, stratify=data.labels, random_state=seed)
    model = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.08, random_state=seed)
    model.fit(x_train, y_train)
    baseline = make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000)).fit(x_train, y_train)
    metrics = {
        "model_version": MODEL_VERSION,
        "data": {"transfers": transfers, "fraud_share": synthetic.FRAUD_SHARE, "seed": seed, "test_size": len(y_test),
                 "test_fraud": int(y_test.sum()), "synthetic": True},
        "gradient_boosting": evaluate(y_test, model.predict_proba(x_test)[:, 1], p_test),
        "logistic_regression_baseline": evaluate(y_test, baseline.predict_proba(x_test)[:, 1], p_test),
    }
    return model, metrics


def main() -> None:
    model, metrics = train()
    MODEL_DIR.mkdir(exist_ok=True)
    joblib.dump({"model": model, "version": MODEL_VERSION}, MODEL_DIR / "model.joblib")
    (MODEL_DIR / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
