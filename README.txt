PHISHORA AI: HYBRID EXPLAINABLE PHISHING WEBSITE DETECTION
B.Tech Computer Science and Engineering - Final Year Project


CONTENTS OF THIS DISC
---------------------
1_Thesis/
   Phishora_AI_Thesis.pdf    Final thesis (as printed and bound)
   Phishora_AI_Thesis.docx   Editable Word version

2_Source_Code/
   RUN_ME_Windows.bat        Double-click to run the web application (see below)
   phishora_ai/              Complete project: code, trained models, processed data,
                             tests, scripts to reproduce every result, deployment files.
                             Start with phishora_ai/README.md.

3_Dataset/
   raw/                      Original public datasets used (PhiUSIIL, PhishTank,
                             ISCX-URL-2016, PhishingDatabase 2026, curated legitimate links)
   processed/                Cleaned, de-duplicated corpus with the domain-disjoint
                             train / validation / test split

4_Trained_Models_and_Results/
   models/                   Trained Stage-1 (XGBoost) and Stage-2 (logistic regression) models
   results/                  All metrics, live-test results and figures reported in Chapter 7

5_Demo/
   Phishora_Demo_offline.html  Open in Chrome, Edge or Firefox. Runs Stage 1 (URL model with
                               explanation) entirely in the browser - no installation, no Internet.
   screenshots/              Screenshots of the web application
   diagrams/                 Architecture, DFD and UML diagrams

6_Seminar_and_Presentation/  Seminar document and presentation

HOW TO RUN
----------
Quickest (no installation):
   Open 5_Demo/Phishora_Demo_offline.html in a web browser.

Full web application (both stages, Windows):
   1. Install Python 3.10 - 3.13 from python.org (tick "Add Python to PATH").
   2. Double-click 2_Source_Code/RUN_ME_Windows.bat.
      It copies the project to your user folder, installs the libraries
      (Internet needed the first time only) and opens http://127.0.0.1:5000
   Linux / macOS: see 2_Source_Code/phishora_ai/README.md (Quick start).

Reproduce the experiments:
   See 2_Source_Code/phishora_ai/README.md, section "Reproduce every experiment".
   Automated tests: python -m pytest  (52 tests)

SAFETY NOTE
-----------
The web application only reads web pages passively (no scripts are run, no forms are
submitted). The test laboratory (demo_site/) contains harmless synthetic pages only.
No live phishing pages are included on this disc. The datasets in 3_Dataset contain
known phishing URLs as plain text for research use - do not open them in a browser.
