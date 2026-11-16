"""Phishora AI - a hybrid, explainable phishing website detection system.

Stage 1 : machine-learning classification of lexical/structural URL features.
Stage 2 : controlled, passive investigation of the web page (no credentials are
          ever submitted, no JavaScript is executed).
Fusion  : an explainable risk engine that combines both sources of evidence
          into a 0-100 risk score and a Safe / Suspicious / Phishing verdict.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
