"""Build the cleaned, de-duplicated and domain-disjoint Phishora AI corpus.

Outputs (data/processed/):
  urls.csv.gz            url, label (1 = phishing, 0 = legitimate), source, reg_domain, split
  phiusiil_pages.csv.gz  PhiUSIIL rows with page-evidence features (Stage 2), same split
  external_phishdb.csv.gz independent 2026 phishing hold-out (domains unseen in training)
  data_summary.json      counts reported in Chapter 5
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phishora.config import PROCESSED_DIR, RANDOM_STATE, RAW_DIR  # noqa: E402
from phishora.investigator import PAGE_FEATURE_MAP  # noqa: E402
from phishora.url_utils import safe_parse  # noqa: E402

EXTERNAL_SAMPLE = 10_000
CURATED_PER_DOMAIN = 30


def canon(url: str):
    p = safe_parse(url)
    if p is None:
        return None, None
    return p.url, p.registered_domain


def load_sources() -> tuple[pd.DataFrame, pd.DataFrame]:
    phi = pd.read_csv(RAW_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv")
    phi_urls = pd.DataFrame({"url": phi["URL"], "label": 1 - phi["label"], "source": "PhiUSIIL-2024"})
    page = phi[["URL", *PAGE_FEATURE_MAP.values()]].rename(
        columns={v: k for k, v in PAGE_FEATURE_MAP.items()} | {"URL": "url"})
    page["label"] = 1 - phi["label"]          # PhiUSIIL uses 1 = legitimate

    tank = pd.read_csv(RAW_DIR / "PhishTank_online_valid.csv")
    tank = pd.DataFrame({"url": tank["url"], "label": 1, "source": "PhishTank-2020"})

    iscx = pd.read_csv(RAW_DIR / "ISCX_URL2016_benign.csv", header=None, names=["url"])
    iscx["label"], iscx["source"] = 0, "ISCX-URL-2016"

    cur = pd.read_csv(RAW_DIR / "CuratedLinks_benign.txt", sep="\t", header=None, names=["url", "repo"],
                      quoting=3, dtype=str).dropna()
    cur["reg"] = cur["url"].map(lambda u: canon(u)[1])
    cur = cur.dropna(subset=["reg"]).drop_duplicates(subset=["url"])
    # at most CURATED_PER_DOMAIN links per registered domain keeps the source diverse
    cur = cur.sample(frac=1.0, random_state=RANDOM_STATE).groupby("reg", group_keys=False).head(CURATED_PER_DOMAIN)
    cur = pd.DataFrame({"url": cur["url"], "label": 0, "source": "CuratedLinks-2026"})
    return pd.concat([phi_urls, tank, iscx, cur], ignore_index=True), page


def main() -> None:
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    df, page = load_sources()
    summary = {"raw_counts": df.groupby(["source", "label"]).size().rename("n").reset_index().to_dict("records")}
    n0 = len(df)

    parsed = df["url"].astype(str).map(canon)
    df["url"] = parsed.map(lambda t: t[0])
    df["reg_domain"] = parsed.map(lambda t: t[1])
    invalid = int(df["url"].isna().sum())
    df = df.dropna(subset=["url"])

    # conflicting labels for the same canonical URL are removed entirely
    lab_per_url = df.groupby("url")["label"].nunique()
    conflicts = set(lab_per_url[lab_per_url > 1].index)
    df = df[~df["url"].isin(conflicts)]
    before_dup = len(df)
    df = df.drop_duplicates(subset=["url"]).reset_index(drop=True)
    dups = before_dup - len(df)

    # ---- domain-disjoint stratified split: 70 / 10 / 20 -----------------------
    df["split"] = "train"
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)
    _, test_idx = next(sgkf.split(df, df["label"], groups=df["reg_domain"]))
    df.loc[test_idx, "split"] = "test"
    rest = df.index[df["split"] == "train"]
    sgkf2 = StratifiedGroupKFold(n_splits=8, shuffle=True, random_state=RANDOM_STATE)
    _, val_rel = next(sgkf2.split(df.loc[rest], df.loc[rest, "label"], groups=df.loc[rest, "reg_domain"]))
    df.loc[rest[val_rel], "split"] = "val"

    df.to_csv(PROCESSED_DIR / "urls.csv.gz", index=False, compression="gzip")

    # ---- Stage-2 page evidence rows follow the same split -----------------------
    page["url"] = page["url"].map(lambda u: canon(u)[0])
    page = page.dropna(subset=["url"]).drop_duplicates(subset=["url"])
    page = page.merge(df[["url", "split", "source"]], on="url", how="inner")
    page = page[page["source"] == "PhiUSIIL-2024"].drop(columns=["source"])
    page.to_csv(PROCESSED_DIR / "phiusiil_pages.csv.gz", index=False, compression="gzip")

    # ---- external, temporally separated phishing hold-out ----------------------
    lines = (RAW_DIR / "PhishingDatabase_active_links.txt").read_text(encoding="utf-8", errors="ignore").splitlines()
    ext = pd.DataFrame({"url": [l.strip() for l in lines if l.strip() and not l.startswith("#")]})
    p2 = ext["url"].map(canon)
    ext["url"], ext["reg_domain"] = p2.map(lambda t: t[0]), p2.map(lambda t: t[1])
    ext = ext.dropna(subset=["url"]).drop_duplicates(subset=["url"])
    seen = set(df["reg_domain"])
    ext = ext[~ext["reg_domain"].isin(seen)]
    # at most 3 URLs per domain so that a few large campaigns do not dominate
    ext = ext.groupby("reg_domain", group_keys=False).head(3)
    ext = ext.sample(n=min(EXTERNAL_SAMPLE, len(ext)), random_state=RANDOM_STATE)
    ext["label"], ext["source"] = 1, "PhishingDatabase-2026"
    ext.to_csv(PROCESSED_DIR / "external_phishdb.csv.gz", index=False, compression="gzip")

    summary.update({
        "total_raw": n0, "invalid_removed": invalid, "conflicting_urls_removed": len(conflicts),
        "duplicates_removed": dups, "final_total": len(df),
        "final_by_source_label": df.groupby(["source", "label"]).size().rename("n").reset_index().to_dict("records"),
        "split_counts": df.groupby(["split", "label"]).size().rename("n").reset_index().to_dict("records"),
        "unique_domains": int(df["reg_domain"].nunique()),
        "page_rows": int(len(page)),
        "page_split_counts": page.groupby(["split", "label"]).size().rename("n").reset_index().to_dict("records"),
        "external_rows": int(len(ext)),
        "external_unique_domains": int(ext["reg_domain"].nunique()),
        "domain_overlap_train_test": int(len(set(df[df.split == "train"].reg_domain) & set(df[df.split == "test"].reg_domain))),
    })
    with open(PROCESSED_DIR / "data_summary.json", "w") as fh:
        json.dump(summary, fh, indent=2, default=int)
    print(json.dumps(summary, indent=2, default=int))


if __name__ == "__main__":
    main()
