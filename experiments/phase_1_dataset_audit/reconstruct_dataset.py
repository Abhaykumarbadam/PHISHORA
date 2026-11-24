"""Dataset Reconstruction and Reproducibility Verification Script.

Executes a standalone reconstruction of the Phishora AI corpus from `3 Dataset/raw/`:
- Tracks every excluded record with reason (invalid, conflicting, duplicate) into `excluded_records.csv.gz`.
- Outputs clean reconstructed datasets into `experiments/phase_1_dataset_audit/reconstructed/`:
  - `urls_reconstructed.csv.gz`
  - `phiusiil_pages_reconstructed.csv.gz`
  - `external_phishdb_reconstructed.csv.gz`
  - `dataset_summary_reconstructed.json`
  - `excluded_records.csv.gz`
  - `processing_log.json`
- Verifies record-for-record, label-for-label, domain-for-domain, and split-for-split identity
  against `3 Dataset/processed/`.
"""

from __future__ import annotations

import gzip
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from phishora.config import RANDOM_STATE
from phishora.investigator import PAGE_FEATURE_MAP
from phishora.url_utils import safe_parse

RAW_DIR = ROOT / "3 Dataset" / "raw"
ORIG_PROCESSED_DIR = ROOT / "3 Dataset" / "processed"
OUT_DIR = ROOT / "experiments" / "phase_1_dataset_audit" / "reconstructed"
LOG_DIR = ROOT / "experiments" / "phase_1_dataset_audit" / "processing_logs"

EXTERNAL_SAMPLE = 10_000
CURATED_PER_DOMAIN = 30


def canon(url: str):
    p = safe_parse(url)
    if p is None:
        return None, None
    return p.url, p.registered_domain


def main():
    start_time = time.time()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    
    log_events = []
    def log(msg):
        t = time.strftime("%Y-%m-%d %H:%M:%S")
        print(f"[{t}] {msg}")
        log_events.append({"timestamp": t, "message": msg})

    log("Starting Phase 1 Dataset Reconstruction...")
    
    # 1. Load Raw Sources
    log("Loading PhiUSIIL raw dataset...")
    phi = pd.read_csv(RAW_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv")
    phi_urls = pd.DataFrame({"url": phi["URL"], "label": 1 - phi["label"], "source": "PhiUSIIL-2024"})
    page = phi[["URL", *PAGE_FEATURE_MAP.values()]].rename(
        columns={v: k for k, v in PAGE_FEATURE_MAP.items()} | {"URL": "url"})
    page["label"] = 1 - phi["label"]

    log("Loading PhishTank raw dataset...")
    tank = pd.read_csv(RAW_DIR / "PhishTank_online_valid.csv")
    tank = pd.DataFrame({"url": tank["url"], "label": 1, "source": "PhishTank-2020"})

    log("Loading ISCX-URL-2016 raw dataset...")
    iscx = pd.read_csv(RAW_DIR / "ISCX_URL2016_benign.csv", header=None, names=["url"])
    iscx["label"], iscx["source"] = 0, "ISCX-URL-2016"

    log("Loading CuratedLinks raw dataset...")
    cur = pd.read_csv(RAW_DIR / "CuratedLinks_benign.txt", sep="\t", header=None, names=["url", "repo"],
                      quoting=3, dtype=str).dropna()
    cur["reg"] = cur["url"].map(lambda u: canon(u)[1])
    cur = cur.dropna(subset=["reg"]).drop_duplicates(subset=["url"])
    cur = cur.sample(frac=1.0, random_state=RANDOM_STATE).groupby("reg", group_keys=False).head(CURATED_PER_DOMAIN)
    cur = pd.DataFrame({"url": cur["url"], "label": 0, "source": "CuratedLinks-2026"})

    raw_df = pd.concat([phi_urls, tank, iscx, cur], ignore_index=True)
    raw_total = len(raw_df)
    log(f"Combined raw records ingested: {raw_total:,}")

    # Track excluded records
    excluded_records = []

    # 2. Canonicalization
    log("Parsing and canonicalizing URLs...")
    parsed = raw_df["url"].astype(str).map(canon)
    raw_df["canon_url"] = parsed.map(lambda t: t[0])
    raw_df["reg_domain"] = parsed.map(lambda t: t[1])

    # Record invalid URLs
    invalid_mask = raw_df["canon_url"].isna()
    for _, r in raw_df[invalid_mask].iterrows():
        excluded_records.append({
            "raw_url": r["url"],
            "canonical_url": "",
            "registered_domain": "",
            "source": r["source"],
            "label": r["label"],
            "exclusion_reason": "INVALID_URL_OR_DOMAIN_EXTRACTION_FAILURE"
        })
    valid_df = raw_df[~invalid_mask].copy()
    valid_df["url"] = valid_df["canon_url"]
    valid_df = valid_df.drop(columns=["canon_url"])
    log(f"Invalid URLs excluded: {invalid_mask.sum():,}; valid records remaining: {len(valid_df):,}")

    # 3. Conflicting Labels
    log("Checking for conflicting labels on canonical URLs...")
    lab_per_url = valid_df.groupby("url")["label"].nunique()
    conflicts = set(lab_per_url[lab_per_url > 1].index)
    conflict_mask = valid_df["url"].isin(conflicts)
    for _, r in valid_df[conflict_mask].iterrows():
        excluded_records.append({
            "raw_url": r["url"],
            "canonical_url": r["url"],
            "registered_domain": r["reg_domain"],
            "source": r["source"],
            "label": r["label"],
            "exclusion_reason": "CONFLICTING_CROSS_SOURCE_LABEL"
        })
    resolved_df = valid_df[~conflict_mask].copy()
    log(f"Conflicting label records excluded: {conflict_mask.sum():,}; records remaining: {len(resolved_df):,}")

    # 4. Deduplication
    log("Deduplicating canonical URLs...")
    dup_mask = resolved_df.duplicated(subset=["url"], keep="first")
    for _, r in resolved_df[dup_mask].iterrows():
        excluded_records.append({
            "raw_url": r["url"],
            "canonical_url": r["url"],
            "registered_domain": r["reg_domain"],
            "source": r["source"],
            "label": r["label"],
            "exclusion_reason": "DUPLICATE_CANONICAL_URL"
        })
    dedup_df = resolved_df.drop_duplicates(subset=["url"]).reset_index(drop=True)
    log(f"Duplicates excluded: {dup_mask.sum():,}; final de-duplicated records: {len(dedup_df):,}")

    # 5. Domain-Disjoint Stratified Split: 70 / 10 / 20
    log("Applying domain-disjoint stratified splitting (70 train / 10 val / 20 test)...")
    dedup_df["split"] = "train"
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)
    _, test_idx = next(sgkf.split(dedup_df, dedup_df["label"], groups=dedup_df["reg_domain"]))
    dedup_df.loc[test_idx, "split"] = "test"
    
    rest = dedup_df.index[dedup_df["split"] == "train"]
    sgkf2 = StratifiedGroupKFold(n_splits=8, shuffle=True, random_state=RANDOM_STATE)
    _, val_rel = next(sgkf2.split(dedup_df.loc[rest], dedup_df.loc[rest, "label"], groups=dedup_df.loc[rest, "reg_domain"]))
    dedup_df.loc[rest[val_rel], "split"] = "val"

    # Save reconstructed URLs
    reconstructed_urls_path = OUT_DIR / "urls_reconstructed.csv.gz"
    dedup_df.to_csv(reconstructed_urls_path, index=False, compression="gzip")
    log(f"Saved reconstructed URLs to {reconstructed_urls_path}")

    # 6. Reconstruct Page Evidence Dataset
    log("Reconstructing Stage-2 page evidence dataset...")
    page["url"] = page["url"].map(lambda u: canon(u)[0])
    page = page.dropna(subset=["url"]).drop_duplicates(subset=["url"])
    page = page.merge(dedup_df[["url", "split", "source"]], on="url", how="inner")
    page = page[page["source"] == "PhiUSIIL-2024"].drop(columns=["source"])
    reconstructed_page_path = OUT_DIR / "phiusiil_pages_reconstructed.csv.gz"
    page.to_csv(reconstructed_page_path, index=False, compression="gzip")
    log(f"Saved reconstructed page dataset to {reconstructed_page_path}")

    # 7. Reconstruct External Phishing Holdout Dataset
    log("Reconstructing external holdout dataset...")
    lines = (RAW_DIR / "PhishingDatabase_active_links.txt").read_text(encoding="utf-8", errors="ignore").splitlines()
    ext = pd.DataFrame({"url": [l.strip() for l in lines if l.strip() and not l.startswith("#")]})
    p2 = ext["url"].map(canon)
    ext["url"], ext["reg_domain"] = p2.map(lambda t: t[0]), p2.map(lambda t: t[1])
    ext = ext.dropna(subset=["url"]).drop_duplicates(subset=["url"])
    seen = set(dedup_df["reg_domain"])
    ext = ext[~ext["reg_domain"].isin(seen)]
    ext = ext.groupby("reg_domain", group_keys=False).head(3)
    ext = ext.sample(n=min(EXTERNAL_SAMPLE, len(ext)), random_state=RANDOM_STATE)
    ext["label"], ext["source"] = 1, "PhishingDatabase-2026"
    reconstructed_ext_path = OUT_DIR / "external_phishdb_reconstructed.csv.gz"
    ext.to_csv(reconstructed_ext_path, index=False, compression="gzip")
    log(f"Saved reconstructed external holdout to {reconstructed_ext_path}")

    # 8. Save Excluded Records
    excl_df = pd.DataFrame(excluded_records)
    excl_path = OUT_DIR / "excluded_records.csv.gz"
    excl_df.to_csv(excl_path, index=False, compression="gzip")
    log(f"Saved {len(excl_df):,} excluded records to {excl_path}")

    # 9. Save Summary & Log
    summary = {
        "raw_counts": raw_df.groupby(["source", "label"]).size().rename("n").reset_index().to_dict("records"),
        "total_raw": raw_total,
        "invalid_removed": int(invalid_mask.sum()),
        "conflicting_records_removed": int(conflict_mask.sum()),
        "conflicting_distinct_urls": len(conflicts),
        "duplicates_removed": int(dup_mask.sum()),
        "final_total": len(dedup_df),
        "final_by_source_label": dedup_df.groupby(["source", "label"]).size().rename("n").reset_index().to_dict("records"),
        "split_counts": dedup_df.groupby(["split", "label"]).size().rename("n").reset_index().to_dict("records"),
        "unique_domains": int(dedup_df["reg_domain"].nunique()),
        "page_rows": int(len(page)),
        "page_split_counts": page.groupby(["split", "label"]).size().rename("n").reset_index().to_dict("records"),
        "external_rows": int(len(ext)),
        "external_unique_domains": int(ext["reg_domain"].nunique()),
        "domain_overlap_train_test": int(len(set(dedup_df[dedup_df.split == "train"].reg_domain) & set(dedup_df[dedup_df.split == "test"].reg_domain))),
    }
    summary_path = OUT_DIR / "dataset_summary_reconstructed.json"
    with open(summary_path, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, default=int)
    log(f"Saved summary to {summary_path}")

    # 10. Reproducibility Comparison
    log("Comparing reconstructed dataset with original processed dataset...")
    orig_urls = pd.read_csv(ORIG_PROCESSED_DIR / "urls.csv.gz")
    orig_page = pd.read_csv(ORIG_PROCESSED_DIR / "phiusiil_pages.csv.gz")
    orig_ext = pd.read_csv(ORIG_PROCESSED_DIR / "external_phishdb.csv.gz")
    
    urls_match = dedup_df.equals(orig_urls)
    page_match = page.equals(orig_page)
    ext_match = ext.equals(orig_ext)
    
    log(f"Exact row-for-row match for urls.csv.gz: {urls_match}")
    log(f"Exact row-for-row match for phiusiil_pages.csv.gz: {page_match}")
    log(f"Exact row-for-row match for external_phishdb.csv.gz: {ext_match}")
    
    # Save processing log
    processing_log = {
        "execution_date": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_seconds": round(time.time() - start_time, 2),
        "reproducibility": {
            "urls_csv_gz_identical": urls_match,
            "phiusiil_pages_csv_gz_identical": page_match,
            "external_phishdb_csv_gz_identical": ext_match
        },
        "log_events": log_events
    }
    log_path = OUT_DIR / "processing_log.json"
    with open(log_path, "w", encoding="utf-8") as lf:
        json.dump(processing_log, lf, indent=2)
    # Also save in processing_logs
    with open(LOG_DIR / "processing_log.json", "w", encoding="utf-8") as lf:
        json.dump(processing_log, lf, indent=2)
    log(f"Saved processing log to {log_path}")
    log("Reconstruction and verification finished successfully.")


if __name__ == "__main__":
    main()
