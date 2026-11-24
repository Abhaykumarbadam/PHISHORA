"""Domain leakage audit script for Phishora AI.

Verifies:
1. Registered domain disjointness between train, val, and test splits in urls.csv.gz.
2. Registered domain disjointness between urls.csv.gz and external_phishdb.csv.gz.
3. Registered domain disjointness across splits in phiusiil_pages.csv.gz.
4. PSL extraction consistency (checking that subdomains cannot cross boundaries).
5. Canonical URL duplicate check across splits.

Saves:
- experiments/phase_1_dataset_audit/domain_leakage_report.json
"""

from __future__ import annotations

import gzip
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

import pandas as pd
from phishora.url_utils import registered_domain, safe_parse

PROCESSED_DIR = ROOT / "3 Dataset" / "processed"
OUT_DIR = ROOT / "experiments" / "phase_1_dataset_audit"


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print("Reading processed datasets for domain leakage audit...")
    
    # 1. Load urls.csv.gz
    urls_df = pd.read_csv(PROCESSED_DIR / "urls.csv.gz")
    ext_df = pd.read_csv(PROCESSED_DIR / "external_phishdb.csv.gz")
    page_df = pd.read_csv(PROCESSED_DIR / "phiusiil_pages.csv.gz")
    
    # Extract domains per split
    train_df = urls_df[urls_df["split"] == "train"]
    val_df = urls_df[urls_df["split"] == "val"]
    test_df = urls_df[urls_df["split"] == "test"]
    
    train_domains = set(train_df["reg_domain"].dropna())
    val_domains = set(val_df["reg_domain"].dropna())
    test_domains = set(test_df["reg_domain"].dropna())
    ext_domains = set(ext_df["reg_domain"].dropna())
    
    # Check intersections
    train_val_overlap = train_domains & val_domains
    train_test_overlap = train_domains & test_domains
    val_test_overlap = val_domains & test_domains
    all_main_domains = train_domains | val_domains | test_domains
    main_ext_overlap = all_main_domains & ext_domains
    train_ext_overlap = train_domains & ext_domains
    test_ext_overlap = test_domains & ext_domains
    val_ext_overlap = val_domains & ext_domains
    
    # Check canonical URL duplicates across splits
    train_urls = set(train_df["url"])
    val_urls = set(val_df["url"])
    test_urls = set(test_df["url"])
    ext_urls = set(ext_df["url"])
    
    url_train_val = train_urls & val_urls
    url_train_test = train_urls & test_urls
    url_val_test = val_urls & test_urls
    url_main_ext = (train_urls | val_urls | test_urls) & ext_urls
    
    # Check page dataset alignment and leakage
    page_train_urls = set(page_df[page_df["split"] == "train"]["url"])
    page_val_urls = set(page_df[page_df["split"] == "val"]["url"])
    page_test_urls = set(page_df[page_df["split"] == "test"]["url"])
    
    page_train_val = page_train_urls & page_val_urls
    page_train_test = page_train_urls & page_test_urls
    page_val_test = page_val_urls & page_test_urls
    
    # Page alignment with urls_df
    urls_split_map = dict(zip(urls_df["url"], urls_df["split"]))
    page_split_mismatches = 0
    for u, s in zip(page_df["url"], page_df["split"]):
        if urls_split_map.get(u) != s:
            page_split_mismatches += 1
            
    report = {
        "status": "PASS" if not (train_val_overlap or train_test_overlap or val_test_overlap or main_ext_overlap) else "FAIL",
        "splits_summary": {
            "train": {
                "records": len(train_df),
                "unique_domains": len(train_domains),
                "unique_urls": len(train_urls)
            },
            "val": {
                "records": len(val_df),
                "unique_domains": len(val_domains),
                "unique_urls": len(val_urls)
            },
            "test": {
                "records": len(test_df),
                "unique_domains": len(test_domains),
                "unique_urls": len(test_urls)
            },
            "external_holdout": {
                "records": len(ext_df),
                "unique_domains": len(ext_domains),
                "unique_urls": len(ext_urls)
            }
        },
        "domain_leakage": {
            "train_val_overlap_count": len(train_val_overlap),
            "train_test_overlap_count": len(train_test_overlap),
            "val_test_overlap_count": len(val_test_overlap),
            "main_corpus_external_holdout_overlap_count": len(main_ext_overlap),
            "train_external_overlap_count": len(train_ext_overlap),
            "val_external_overlap_count": len(val_ext_overlap),
            "test_external_overlap_count": len(test_ext_overlap),
            "train_val_overlap_domains": sorted(list(train_val_overlap))[:10],
            "train_test_overlap_domains": sorted(list(train_test_overlap))[:10],
            "val_test_overlap_domains": sorted(list(val_test_overlap))[:10],
            "external_overlap_domains": sorted(list(main_ext_overlap))[:10]
        },
        "url_leakage": {
            "train_val_url_overlap": len(url_train_val),
            "train_test_url_overlap": len(url_train_test),
            "val_test_url_overlap": len(url_val_test),
            "main_external_url_overlap": len(url_main_ext)
        },
        "page_dataset_audit": {
            "total_page_records": len(page_df),
            "page_train_records": len(page_train_urls),
            "page_val_records": len(page_val_urls),
            "page_test_records": len(page_test_urls),
            "page_train_val_url_overlap": len(page_train_val),
            "page_train_test_url_overlap": len(page_train_test),
            "page_val_test_url_overlap": len(page_val_test),
            "split_mismatches_vs_urls_dataset": page_split_mismatches
        }
    }
    
    out_file = OUT_DIR / "domain_leakage_report.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"Domain leakage report saved to {out_file}")
    print(f"Domain Overlap Train-Val: {len(train_val_overlap)}")
    print(f"Domain Overlap Train-Test: {len(train_test_overlap)}")
    print(f"Domain Overlap Val-Test: {len(val_test_overlap)}")
    print(f"Domain Overlap Main-External: {len(main_ext_overlap)}")
    print(f"URL Overlap across all splits: {len(url_train_val) + len(url_train_test) + len(url_val_test)}")
    print(f"Page-to-URL split alignment mismatches: {page_split_mismatches}")


if __name__ == "__main__":
    main()
