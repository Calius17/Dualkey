"""Advisory AI risk checker (IsolationForest + pressure-phrase keywords).

The checker only ADVISES: a flagged transfer still needs two approvals and a
call-back confirmation. Any failure or the kill switch flags the transfer.
"""

import os

import numpy as np
from sklearn.ensemble import IsolationForest

# Case-insensitive phrases that often appear in social-engineering notes.
PRESSURE_PHRASES = [
    "urgent", "secret", "don't tell", "do not tell", "ceo",
    "immediately", "right now", "wire now",
]

# Trained once per process, shared by every app instance.
_MODEL = None


def _train_model():
    """Train IsolationForest on 500 synthetic "normal" transfers (seed 42)."""
    rng = np.random.default_rng(42)

    # Normal amounts are roughly 500 to 8000.
    amounts = rng.uniform(500, 8000, size=500)

    # Hours are mostly 9..17, with a small number outside working hours.
    hours = rng.integers(9, 18, size=500)
    outside = rng.random(500) < 0.10
    hours[outside] = rng.integers(0, 24, size=int(outside.sum()))

    # Recipients are almost always known (is_new_recipient = 0).
    is_new_recipient = (rng.random(500) < 0.10).astype(int)

    features = np.column_stack([amounts, hours, is_new_recipient])
    model = IsolationForest(random_state=42)
    model.fit(features)
    return model


def _get_model():
    """Return the lazily trained singleton model."""
    global _MODEL
    if _MODEL is None:
        _MODEL = _train_model()
    return _MODEL


def warm_up():
    """Train the model at startup; failures are handled by score_transfer."""
    if os.environ.get("DUALKEY_DISABLE_RISK") == "1":
        return
    try:
        _get_model()
    except Exception:
        pass  # score_transfer() will apply the fail-safe when called.


def score_transfer(amount, recipient_known, hour, note):
    """Return {"score", "flagged", "reasons"} for one transfer (advisory only)."""
    # Explicit switch for demos/tests: behave as if the checker is unavailable.
    if os.environ.get("DUALKEY_DISABLE_RISK") == "1":
        return {
            "score": 0.0,
            "flagged": True,
            "reasons": ["risk checker unavailable"],
        }

    try:
        model = _get_model()
        features = [[float(amount), int(hour), 0 if recipient_known else 1]]
        score = float(model.decision_function(features)[0])
        anomaly = bool(model.predict(features)[0] == -1)

        reasons = []
        if anomaly:
            reasons.append("model flagged unusual transfer pattern")
        text = str(note or "").lower()
        for phrase in PRESSURE_PHRASES:
            if phrase in text:
                reasons.append("pressure phrase: %s" % phrase)

        return {
            "score": score,
            "flagged": anomaly or bool(reasons),
            "reasons": reasons,
        }
    except Exception:
        # Fail safe: never crash a request, and never treat it as low risk.
        return {
            "score": 0.0,
            "flagged": True,
            "reasons": ["risk checker unavailable"],
        }
