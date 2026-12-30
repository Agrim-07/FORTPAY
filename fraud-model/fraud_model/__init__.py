"""FortPay risk model (part 5): a small scikit-learn model that scores each transfer between 0 (normal) and 1 (fraud).

The Java app collects the signals (dev.fortpay.fraud.SignalCollector) and asks this service for a score before every
transfer; the rules in Java hold the hard limits. Trained on SYNTHETIC data (synthetic.py): FortPay has no real fraud
history, so the numbers in model/metrics.json say how well the model learns the patterns we planted, not how it would
do on real fraud. See model/MODEL-CARD.md.
"""
