"""Version-independent model files.

Pickled scikit-learn objects only load reliably with the exact library version
that wrote them.  The deployed application therefore stores its models as
plain JSON: the XGBoost booster in XGBoost's own JSON format and the
logistic-regression page model as its scaler statistics and coefficients.
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np


class PortableLogReg:
    """Logistic regression on log1p-transformed, standardised features."""

    def __init__(self, mean, scale, coef, intercept, use_log=True, features=None):
        self.mean = np.asarray(mean, dtype=float)
        self.scale = np.asarray(scale, dtype=float)
        self.coef = np.asarray(coef, dtype=float)
        self.intercept = float(intercept)
        self.use_log = use_log
        self.features = features or []

    # --- construction -----------------------------------------------------------
    @classmethod
    def from_pipeline(cls, pipe, features):
        sc, clf = pipe.named_steps["scale"], pipe.named_steps["clf"]
        return cls(sc.mean_, sc.scale_, clf.coef_.ravel(), clf.intercept_[0], "log" in pipe.named_steps, list(features))

    def to_json(self, path: Path) -> None:
        with open(path, "w") as fh:
            json.dump({"type": "logreg", "use_log": self.use_log, "features": self.features,
                       "mean": self.mean.tolist(), "scale": self.scale.tolist(),
                       "coef": self.coef.tolist(), "intercept": self.intercept}, fh, indent=1)

    @classmethod
    def from_json(cls, path: Path):
        d = json.load(open(path))
        return cls(d["mean"], d["scale"], d["coef"], d["intercept"], d["use_log"], d["features"])

    # --- inference ----------------------------------------------------------------
    def standardise(self, X) -> np.ndarray:
        X = np.asarray(X, dtype=float)
        if self.use_log:
            X = np.log1p(np.clip(X, 0, None))
        return (X - self.mean) / self.scale

    def decision_function(self, X) -> np.ndarray:
        return self.standardise(X) @ self.coef + self.intercept

    def predict_proba(self, X) -> np.ndarray:
        p = 1.0 / (1.0 + np.exp(-self.decision_function(X)))
        return np.column_stack([1 - p, p])

    def contributions(self, X) -> np.ndarray:
        """Exact linear SHAP values (training mean is 0 after standardisation)."""
        return self.standardise(X) * self.coef


class PortableXGB:
    """Thin wrapper around an XGBoost Booster saved in XGBoost's JSON format."""

    def __init__(self, booster, features: list[str] | None = None):
        self.booster = booster
        self.features = list(features) if features else []

    def get_booster(self):
        return self.booster

    def predict_proba(self, X) -> np.ndarray:
        import xgboost as xgb
        p = self.booster.predict(xgb.DMatrix(np.asarray(X, dtype=np.float32)))
        return np.column_stack([1 - p, p])

    def contributions(self, X) -> np.ndarray:
        """Exact TreeSHAP feature contributions (excluding trailing bias column)."""
        import xgboost as xgb
        dm = xgb.DMatrix(np.asarray(X, dtype=np.float32))
        return self.booster.predict(dm, pred_contribs=True)[:, :-1]


def save_xgb(model, path: Path) -> None:
    model.get_booster().save_model(str(path))


def load_xgb(path: Path, features: list[str] | None = None) -> PortableXGB:
    import xgboost as xgb
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"XGBoost model artifact not found: {p}")
    booster = xgb.Booster()
    booster.load_model(str(p))
    return PortableXGB(booster, features=features)
