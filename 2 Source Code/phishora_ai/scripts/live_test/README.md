# Live false-alarm test (legitimate websites only)

1. Put one URL per line in `urls.txt` in this folder (legitimate sites only — do not fetch phishing sites from a personal computer).
2. Windows: double-click `run_live_test.bat` (uses Python if installed, otherwise PowerShell). Other systems:
   `python live_fetch.py urls.txt result`.
3. Copy the `result` folder (or `live_result.zip`) to the project and run
   `python scripts/analyze_live.py <result folder> <urls_meta.csv with url,group columns> <tag>`.

The fetcher applies the same rules as the Phishora investigator: GET only, no scripts, no cookies kept,
manual redirects (max 8), private addresses refused, 2 MB and 8-second limits.
