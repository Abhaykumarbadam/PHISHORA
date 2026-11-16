"""Stage-1 model zoo, metrics and persistence helpers."""
from __future__ import annotations

import time
from dataclasses import dataclass

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score, average_precision_score)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler, FunctionTransformer
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier

from .config import RANDOM_STATE

try:  # XGBoost is optional at import time so the web app still starts without it
    from xgboost import XGBClassifier
except ImportError:  # pragma: no cover
    XGBClassifier = None

MODEL_LABELS = {
    "logreg": "Logistic Regression",
    "dtree": "Decision Tree",
    "rf": "Random Forest",
    "svm": "Support Vector Machine",
    "xgb": "XGBoost",
}


def _log1p_nonneg(x):
    return np.log1p(np.clip(x, 0, None))


def make_model(name: str, **params):
    """Return an un-fitted estimator for *name* with the given hyper-parameters."""
    if name == "logreg":
        return Pipeline([("log", FunctionTransformer(_log1p_nonneg)), ("scale", StandardScaler()),
                         ("clf", LogisticRegression(C=params.get("C", 1.0), max_iter=2000,
                                                    random_state=RANDOM_STATE))])
    if name == "dtree":
        return DecisionTreeClassifier(max_depth=params.get("max_depth"), min_samples_leaf=params.get("min_samples_leaf", 1),
                                      random_state=RANDOM_STATE)
    if name == "rf":
        return RandomForestClassifier(n_estimators=params.get("n_estimators", 300), max_depth=params.get("max_depth"),
                                      min_samples_leaf=params.get("min_samples_leaf", 1), max_features="sqrt",
                                      n_jobs=-1, random_state=RANDOM_STATE)
    if name == "svm":
        base = LinearSVC(C=params.get("C", 1.0), dual=False, max_iter=5000, random_state=RANDOM_STATE)
        return Pipeline([("log", FunctionTransformer(_log1p_nonneg)), ("scale", StandardScaler()),
                         ("clf", CalibratedClassifierCV(base, cv=3, method="sigmoid"))])
    if name == "xgb":
        if XGBClassifier is None:
            raise ImportError("xgboost is not installed: pip install xgboost")
        return XGBClassifier(n_estimators=params.get("n_estimators", 400), max_depth=params.get("max_depth", 8),
                             learning_rate=params.get("learning_rate", 0.1), subsample=0.8, colsample_bytree=0.8,
                             min_child_weight=params.get("min_child_weight", 1), tree_method="hist",
                             eval_metric="logloss", n_jobs=-1, random_state=RANDOM_STATE)
    raise ValueError(f"unknown model {name}")


# hyper-parameter grids searched on the validation split
PARAM_GRIDS = {
    "logreg": [{"C": c} for c in (0.1, 1.0, 10.0)],
    "dtree": [{"max_depth": d, "min_samples_leaf": l} for d in (10, 20, 30, None) for l in (1, 5)],
    "rf": [{"n_estimators": 300, "max_depth": d, "min_samples_leaf": l} for d in (None, 30) for l in (1, 2)],
    "svm": [{"C": c} for c in (0.1, 1.0)],
    "xgb": [{"n_estimators": n, "max_depth": d, "learning_rate": 0.1} for n in (300, 600) for d in (6, 8, 10)],
}


@dataclass
class Metrics:
    accuracy: float
    precision: float
    recall: float
    f1: float
    roc_auc: float
    pr_auc: float
    fpr: float
    fnr: float
    tn: int
    fp: int
    fn: int
    tp: int

    def as_dict(self) -> dict:
        return self.__dict__.copy()


def compute_metrics(y_true, proba, threshold: float = 0.5) -> Metrics:
    y_true = np.asarray(y_true).astype(int)
    proba = np.asarray(proba, dtype=float)
    pred = (proba >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    both = len(np.unique(y_true)) == 2
    return Metrics(
        accuracy=accuracy_score(y_true, pred),
        precision=precision_score(y_true, pred, zero_division=0),
        recall=recall_score(y_true, pred, zero_division=0),
        f1=f1_score(y_true, pred, zero_division=0),
        roc_auc=roc_auc_score(y_true, proba) if both else float("nan"),
        pr_auc=average_precision_score(y_true, proba) if both else float("nan"),
        fpr=fp / (fp + tn) if (fp + tn) else 0.0,
        fnr=fn / (fn + tp) if (fn + tp) else 0.0,
        tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp),
    )


def predict_proba(model, X) -> np.ndarray:
    return model.predict_proba(X)[:, 1]


def time_it(fn, *args, repeat: int = 1):
    t0 = time.perf_counter()
    for _ in range(repeat):
        out = fn(*args)
    return out, (time.perf_counter() - t0) / repeat


def save(obj, path) -> None:
    joblib.dump(obj, path, compress=3)


def load(path):
    return joblib.load(path)
