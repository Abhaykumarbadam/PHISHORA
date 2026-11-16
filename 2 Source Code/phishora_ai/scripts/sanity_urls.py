"""Shortcut check: score everyday legitimate links and typical phishing-style links
with the FULL-feature and the DEPLOYED URL models (results/sanity_urls.csv)."""
import numpy as np
import pandas as pd

from common import RESULTS_DIR
from phishora.config import MODEL_DIR
from phishora.features import extract_features
from phishora.models import load

LEGIT = [
    "https://www.google.com/", "https://github.com/explore", "https://www.amazon.in/gp/cart/view.html",
    "https://nptel.ac.in/courses", "https://docs.python.org/3/library/os.html", "https://www.irctc.co.in/nget/train-search",
    "https://stackoverflow.com/questions/231767", "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://en.wikipedia.org/wiki/Phishing", "https://www.hdfcbank.com/personal/pay/cards/credit-cards",
    "https://onlinesbi.sbi/", "https://mail.google.com/mail/u/0/",
]
PHISH_STYLE = [
    "http://paypal-login-verify.tk/account", "http://sbi-kyc-update.in/login.php",
    "https://appleid.apple.com.verify-account.info/", "http://192.168.1.10/bank/login.php",
    "http://secure-paypa1-login.xyz/signin/verify.php", "https://bit.ly/3xYzAbc",
]


def main():
    full, dep = load(MODEL_DIR / "url_model_full.joblib"), load(MODEL_DIR / "url_model.joblib")
    rows = []
    for kind, urls in (("Legitimate", LEGIT), ("Phishing-style", PHISH_STYLE)):
        for u in urls:
            f = extract_features(u)
            pf = float(full["model"].predict_proba(np.array([[f[n] for n in full["features"]]]))[0, 1])
            pd_ = float(dep["model"].predict_proba(np.array([[f[n] for n in dep["features"]]]))[0, 1])
            rows.append({"kind": kind, "url": u, "p_full": pf, "p_deploy": pd_})
    df = pd.DataFrame(rows)
    df.to_csv(RESULTS_DIR / "sanity_urls.csv", index=False)
    print(df.round(3).to_string())


if __name__ == "__main__":
    main()
