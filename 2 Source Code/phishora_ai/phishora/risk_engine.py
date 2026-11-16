"""Evidence fusion: turns Stage-1 and Stage-2 evidence into a risk score.

    base  = 100 * p_url                                  (Stage 2 not run)
    base  = 100 * (alpha * p_url + (1 - alpha) * p_page) (Stage 2 run)
    score = min(100, base + sum(rule points))            rule layer
    score = max(score, 80)  if a *critical* indicator is present

Verdict:  score < SAFE_UPPER -> Safe;  score >= PHISHING_LOWER -> Phishing;
otherwise Suspicious.  alpha and the escalation threshold are tuned on the
validation split (scripts/train.py) and stored in models/risk_config.json.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import config

CRITICAL_FLOOR = 80.0
RULE_POINTS_CAP = 30.0


@dataclass
class RiskResult:
    score: float
    verdict: str
    p_url: float
    p_page: float | None
    stage2_run: bool
    rule_points: float
    reasons: list[str] = field(default_factory=list)


def verdict_for(score: float, safe_upper: float | None = None, phish_lower: float | None = None) -> str:
    safe_upper = config.get("SAFE_UPPER") if safe_upper is None else safe_upper
    phish_lower = config.get("PHISHING_LOWER") if phish_lower is None else phish_lower
    if score >= phish_lower:
        return "Phishing"
    if score >= safe_upper:
        return "Suspicious"
    return "Safe"


def fuse(p_url: float, p_page: float | None = None, indicators=None, alpha: float | None = None,
         url_rule_points: float = 0.0) -> RiskResult:
    alpha = config.get("URL_WEIGHT") if alpha is None else alpha
    indicators = indicators or []
    stage2 = p_page is not None
    base = 100.0 * (alpha * p_url + (1 - alpha) * p_page) if stage2 else 100.0 * p_url
    pts = min(RULE_POINTS_CAP, sum(getattr(i, "points", 0.0) for i in indicators) + url_rule_points)
    score = min(100.0, base + pts)
    if any(getattr(i, "severity", "") == "critical" for i in indicators):
        score = max(score, CRITICAL_FLOOR)
    score = round(max(0.0, score), 1)
    reasons = [i.message for i in sorted(indicators, key=lambda i: -getattr(i, "points", 0)) if getattr(i, "points", 0) > 0]
    return RiskResult(score=score, verdict=verdict_for(score), p_url=float(p_url),
                      p_page=None if p_page is None else float(p_page), stage2_run=stage2,
                      rule_points=round(pts, 1), reasons=reasons)
