"""Download the public datasets used by Phishora AI into data/raw/.

Sources (all public, all fetched from GitHub with plain `git`):
  1. PhiUSIIL Phishing URL Dataset (Prasad & Chandra, 2024) - mirror repo
     https://github.com/elaaatif/DATA-MINING-PhiUSIIL-Phishing-URL
  2. PhishTank verified-online phishing URLs and ISCX-URL-2016 benign URLs
     https://github.com/shreyagopal/Phishing-Website-Detection-by-Machine-Learning-Techniques
  3. Phishing.Database active phishing links (independent, recent hold-out)
     https://github.com/mitchellkrogza/Phishing.Database
  4. Legitimate deep links harvested from 36 curated link lists on GitHub
     (scripts/harvest_benign_links.py)

Usage:  python scripts/download_data.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"

SOURCES = [
    # (repo url, files inside repo, target names)
    ("https://github.com/elaaatif/DATA-MINING-PhiUSIIL-Phishing-URL.git",
     ["PhiUSIIL_Phishing_URL_Dataset.csv"], ["PhiUSIIL_Phishing_URL_Dataset.csv"]),
    ("https://github.com/shreyagopal/Phishing-Website-Detection-by-Machine-Learning-Techniques.git",
     ["DataFiles/1.Benign_list_big_final.csv", "DataFiles/2.online-valid.csv"],
     ["ISCX_URL2016_benign.csv", "PhishTank_online_valid.csv"]),
    ("https://github.com/mitchellkrogza/Phishing.Database.git",
     ["phishing-links-ACTIVE/phishing-links-ACTIVE1.txt"], ["PhishingDatabase_active_links.txt"]),
]


def run(cmd: list[str], cwd: Path | None = None) -> None:
    print("+", " ".join(cmd))
    subprocess.run(cmd, cwd=cwd, check=True)


def main() -> int:
    if shutil.which("git") is None:
        print("git is required: https://git-scm.com/downloads")
        return 1
    RAW.mkdir(parents=True, exist_ok=True)
    for repo, files, targets in SOURCES:
        if all((RAW / t).exists() for t in targets):
            print(f"already present: {targets}")
            continue
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / "repo"
            run(["git", "clone", "--depth", "1", "--filter=blob:none", "--sparse", repo, str(dst)])
            run(["git", "sparse-checkout", "set", "--no-cone", *["/" + f for f in files]], cwd=dst)
            for f, t in zip(files, targets):
                shutil.copy(dst / f, RAW / t)
                print(f"saved data/raw/{t}")
    if not (RAW / "CuratedLinks_benign.txt").exists():
        run([sys.executable, str(ROOT / "scripts" / "harvest_benign_links.py")])
    return 0


if __name__ == "__main__":
    sys.exit(main())
