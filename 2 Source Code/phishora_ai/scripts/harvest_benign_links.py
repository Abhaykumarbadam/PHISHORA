"""Collect legitimate URLs *with paths* from community-curated link lists on GitHub.

Why: in the public datasets almost every legitimate URL is either a bare home
page (PhiUSIIL) or a 2016-era deep link from a narrow set of sites (ISCX), so a
model learns "has a path => phishing".  Curated lists (free programming books,
public APIs, engineering blogs, course catalogues, ...) contain tens of
thousands of genuine deep links across thousands of domains.

Output: data/raw/CuratedLinks_benign.txt (one URL per line, with the repo it came from)
"""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "raw" / "CuratedLinks_benign.txt"

REPOS = """
EbookFoundation/free-programming-books public-apis/public-apis awesome-selfhosted/awesome-selfhosted
vinta/awesome-python avelino/awesome-go trimstray/the-book-of-secret-knowledge
josephmisiti/awesome-machine-learning ripienaar/free-for-dev jwasham/coding-interview-university
sdmg15/Best-websites-a-programmer-should-visit academic/awesome-datascience sindresorhus/awesome
dypsilon/frontend-dev-bookmarks awesome-foss/awesome-sysadmin enaqx/awesome-react
mahmoud/awesome-python-applications bayandin/awesome-awesomeness lukasz-madon/awesome-remote-job
kdeldycke/awesome-falsehood ossu/computer-science kilimchoi/engineering-blogs
binhnguyennus/awesome-scalability awesomedata/awesome-public-datasets codecrafters-io/build-your-own-x
practical-tutorials/project-based-learning prakhar1989/awesome-courses Developer-Y/cs-video-courses
mtdvio/every-programmer-should-know akullpp/awesome-java rust-unofficial/awesome-rust
veggiemonk/awesome-docker humanetech-community/awesome-humane-tech sdras/awesome-actions
fffaraz/awesome-cpp vuejs/awesome-vue sindresorhus/awesome-nodejs
""".split()

URL_RE = re.compile(r"https?://[^\s\)\]\>\"'`<,|]+")


def extract(folder: Path) -> set[str]:
    found = set()
    for f in list(folder.rglob("*.md")) + list(folder.rglob("*.yml")):
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        found.update(m.rstrip(".;:*_") for m in URL_RE.findall(text))
    return found


def main(local_clones: Path | None = None) -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for repo in REPOS:
            folder = (local_clones / repo.replace("/", "_")) if local_clones else Path(tmp) / repo.replace("/", "_")
            if not folder.exists():
                subprocess.run(["git", "clone", "-q", "--depth", "1", "--filter=blob:limit=2m",
                                f"https://github.com/{repo}.git", str(folder)], check=False)
            if folder.exists():
                urls = extract(folder)
                rows += [f"{u}\t{repo}" for u in sorted(urls)]
                print(f"{repo}: {len(urls)} links")
                if not local_clones:
                    shutil.rmtree(folder, ignore_errors=True)
    OUT.write_text("\n".join(rows), encoding="utf-8")
    print(f"saved {len(rows)} links to {OUT}")


if __name__ == "__main__":
    import sys
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else None)
