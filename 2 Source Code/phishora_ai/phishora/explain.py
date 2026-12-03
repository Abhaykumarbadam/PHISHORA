"""Explainability: per-prediction feature contributions.

* XGBoost  -> exact TreeSHAP values (Lundberg et al., 2020) computed by
  XGBoost's built-in ``pred_contribs`` routine - identical to ``shap.TreeExplainer``
  but without the extra dependency.
* Linear models (Logistic Regression, the Stage-2 page model) -> exact linear
  SHAP values  phi_i = w_i * (x_i - E[x_i])  in standardised space.
Values are in log-odds units; positive values push towards *phishing*.
"""
from __future__ import annotations

import numpy as np

from .features import FEATURES
from .investigator import PAGE_FEATURE_DESCRIPTIONS

_DESC = dict(FEATURES) | PAGE_FEATURE_DESCRIPTIONS

# Short natural-language templates for the most common URL evidence.
_TEMPLATES = {
    "has_ip": "The link uses a raw IP address instead of a domain name",
    "suspicious_tld": "The domain ending (TLD) is frequently abused by phishers",
    "brand_impersonation": "A well-known brand name appears in a URL that the brand does not own",
    "brand_lookalike": "The domain name imitates a well-known brand (typosquatting)",
    "suspicious_keywords": "The URL contains phishing-style words (login, verify, secure, ...)",
    "is_shortener": "A URL-shortening service hides the real destination",
    "has_punycode": "The domain uses international characters that can imitate other letters",
    "num_subdomains": "The host has an unusual number of sub-domains",
    "num_hyphens_host": "The domain contains many hyphens",
    "url_length": "The URL is unusually long",
    "email_in_url": "The URL carries an e-mail address (typical of targeted phishing)",
    "double_slash_path": "The path contains '//' which can hide a redirect",
    "has_port": "The URL uses a non-standard port",
    "num_at": "The URL contains '@', which can disguise the real host",
    "host_entropy": "The host name looks randomly generated",
    "suspicious_extension": "The URL points directly to a script or executable file",
    "domain_label_length": "The domain name length is atypical",
    "path_depth": "The URL path depth is atypical",
}


# Wording for the common case of a warning sign that is *absent* and so lowers the risk.
_NEG_TEMPLATES = {
    "has_ip": "The link uses a normal domain name, not a raw IP address",
    "suspicious_tld": "The domain ending is not one that phishers commonly abuse",
    "brand_impersonation": "No well-known brand name is misused in the address",
    "brand_lookalike": "The domain name does not imitate a well-known brand",
    "suspicious_keywords": "The address contains no phishing-style words",
    "is_shortener": "The link is not hidden behind a URL shortener",
    "has_punycode": "The domain uses plain characters, not look-alike international ones",
    "email_in_url": "The address carries no e-mail address",
    "double_slash_path": "The path contains no hidden redirect ('//')",
    "has_port": "The link uses the standard web port",
    "suspicious_extension": "The address does not point straight to a script or program file",
    "num_subdomains": "The host has no extra sub-domains",
}


def tree_shap_xgb(model, X: np.ndarray) -> np.ndarray:
    """Exact TreeSHAP for an XGBClassifier. Returns (n, n_features + 1); last column = bias."""
    import xgboost as xgb  # local import keeps xgboost optional
    booster = model.get_booster()
    dm = xgb.DMatrix(np.asarray(X, dtype=np.float32))
    return booster.predict(dm, pred_contribs=True)


def linear_shap(pipeline, X: np.ndarray, background_mean: np.ndarray | None = None) -> np.ndarray:
    """Exact SHAP values of a (log -> scale ->) logistic-regression pipeline."""
    steps = dict(pipeline.named_steps)
    Z = np.asarray(X, dtype=float)
    if "log" in steps:
        Z = steps["log"].transform(Z)
    if "scale" in steps:
        Z = steps["scale"].transform(Z)
    clf = steps["clf"]
    coef = clf.coef_.ravel()
    mean = np.zeros_like(coef) if background_mean is None else background_mean
    return (Z - mean) * coef


def contributions(model, model_name: str, x_row: np.ndarray) -> np.ndarray | None:
    if model is None:
        return None
    try:
        x = np.asarray(x_row, dtype=float).reshape(1, -1)
        if x.size == 0 or not np.all(np.isfinite(x)):
            return None
        if hasattr(model, "contributions"):          # PortableLogReg / PortableXGB
            return np.asarray(model.contributions(x)[0], dtype=float)
        if model_name in ("xgb", "page_xgb"):
            return np.asarray(tree_shap_xgb(model, x)[0, :-1], dtype=float)
        if model_name in ("logreg", "page_lr"):
            return np.asarray(linear_shap(model, x)[0], dtype=float)
    except (ValueError, TypeError, AttributeError):
        return None
    return None


def describe(name: str, value: float, contribution: float) -> dict:
    direction = "raises" if contribution > 0 else "lowers"
    if contribution > 0:
        text = _TEMPLATES.get(name)
    else:
        text = _NEG_TEMPLATES.get(name) if value == 0 else None
    if text is None:
        text = f"{_DESC.get(name, name)} = {value:.3g}"
    return {"feature": name, "value": float(value), "contribution": float(contribution),
            "direction": direction, "text": text}


def top_reasons(names, values, contribs, k: int = 6) -> list[dict]:
    """The *k* features with the largest absolute contribution, largest first."""
    if contribs is None:
        return []
    order = np.argsort(-np.abs(contribs))[:k]
    return [describe(names[i], values[i], contribs[i]) for i in order if abs(contribs[i]) > 1e-6]
