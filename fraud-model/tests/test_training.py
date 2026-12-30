"""Training is reproducible and the model beats its baseline on the held-out synthetic data (small run: fast)."""
from fraud_model import synthetic, train


def test_same_seed_same_data():
    a, b = synthetic.generate(500, seed=3), synthetic.generate(500, seed=3)
    assert (a.rows == b.rows).all() and (a.labels == b.labels).all()


def test_every_pattern_is_present_and_fraud_is_rare():
    data = synthetic.generate(20_000, seed=1)
    assert set(data.patterns) == {"genuine", *synthetic.PATTERNS}
    assert 0.02 < data.labels.mean() < 0.04


def test_the_model_learns_the_planted_patterns_better_than_the_baseline():
    _, metrics = train.train(transfers=20_000, seed=11)
    boosted, baseline = metrics["gradient_boosting"], metrics["logistic_regression_baseline"]
    assert boosted["pr_auc"] > baseline["pr_auc"]
    assert boosted["challenge"]["false_positive_rate"] < 0.01
    assert metrics["data"]["synthetic"] is True
