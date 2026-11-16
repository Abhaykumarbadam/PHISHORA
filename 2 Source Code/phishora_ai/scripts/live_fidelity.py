"""Compare the page features computed by the Phishora investigator on live pages with the
values recorded in the PhiUSIIL dataset for the same URLs (crawler fidelity check).

Usage: python scripts/live_fidelity.py live_batch1.csv [live_batch2.csv ...]
"""
import json
import sys

import numpy as np
import pandas as pd

from common import RESULTS_DIR
from phishora.config import PROCESSED_DIR
from phishora.investigator import PAGE_FEATURE_NAMES

BINARY = [f for f in PAGE_FEATURE_NAMES if f.startswith(("has_", "is_")) or f in ("external_form_submit", "bank_keywords", "pay_keywords", "crypto_keywords")]


def main():
    live = pd.concat([pd.read_csv(RESULTS_DIR / f) for f in sys.argv[1:]], ignore_index=True)
    live = live[(live.fetched == True) & (live.group == "PhiUSIIL legitimate home pages")]  # noqa: E712
    live = live[live.reliable.astype(bool) & live.status.between(200, 299)]
    ref = pd.read_csv(PROCESSED_DIR / "phiusiil_pages.csv.gz").set_index("url")
    live = live[live.url.isin(ref.index)]
    out = []
    for f in PAGE_FEATURE_NAMES:
        a, b = live[f"pf_{f}"].values.astype(float), ref.loc[live.url, f].values.astype(float)
        if f in BINARY:
            out.append({"feature": f, "type": "binary", "agreement": float(((a > 0) == (b > 0)).mean())})
        else:
            rho = pd.Series(a).rank().corr(pd.Series(b).rank())
            out.append({"feature": f, "type": "count", "spearman": float(rho), "median_live": float(np.median(a)), "median_dataset": float(np.median(b))})
    df = pd.DataFrame(out)
    df.to_csv(RESULTS_DIR / "live_fidelity.csv", index=False)
    summ = {"n_pages": int(len(live)), "median_binary_agreement": float(df.agreement.median()),
            "median_count_spearman": float(df.spearman.median())}
    (RESULTS_DIR / "live_fidelity_summary.json").write_text(json.dumps(summ, indent=1))
    print(summ)
    print(df.round(3).to_string())


if __name__ == "__main__":
    main()
