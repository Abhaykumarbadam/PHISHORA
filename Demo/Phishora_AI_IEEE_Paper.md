# Phishora AI: A Hybrid, Explainable Phishing Detection System Combining Fast URL Screening and Passive Page Investigation

**Deepthi Lahari, Student Member, IEEE, and Project Research Team**  
*Department of Computer Science and Engineering*  
*Affiliated Engineering College / University*  
*Email: deepthi.lahari@example.edu*

---

### Abstract
*Phishing attacks remain one of the most pervasive cyber threats, increasingly evading static blocklists and lightweight URL classifiers through zero-day domain registrations and deceptive lexical obfuscation. While content-based scanners offer richer semantic indicators, comprehensive page crawling introduces severe latency, high resource consumption, and significant security vulnerabilities such as Server-Side Request Forgery (SSRF) and untrusted script execution. This paper presents **Phishora AI**, a hybrid, two-stage, and explainable phishing website detection framework that synergizes ultra-fast URL screening with controlled, passive web page inspection and an interpretable risk-scoring engine.*

*Using a domain-disjoint corpus of 305,527 unique URLs compiled from PhiUSIIL, PhishTank, ISCX-URL-2016, and curated legitimate deep links, we extract 40 robust lexical and structural features. A systematic ablation study reveals that popular benchmark models inadvertently exploit dataset collection shortcuts—specifically the HTTPS scheme and "www." prefix—causing detection rates to plummet from 96.6% to 53.6% under basic adversarial rewriting. By stripping these shortcut features, our deployed Stage-1 XGBoost classifier achieves robust, shortcut-free inference in 1.88 ms per URL. Suspicious addresses are escalated ($\theta = 0.03$) to a sandboxed Stage-2 investigator that passively extracts 25 DOM/HTML features via idempotent GET requests under strict SSRF defenses, an 8-second execution timeout, and an automated Reliability Gate that mitigates anti-bot/WAF false alarms. Evaluated on held-out test splits, the complete Phishora AI framework achieves an Accuracy of 99.48%, Precision of 99.56%, Recall of 99.22%, F1-score of 99.39%, and a False Positive Rate of 0.33%, outperforming URL-only models (F1 of 84.83%) by reducing missed phishing instances by thirtyfold. Furthermore, Phishora AI sustains >99.3% detection recall across adversarial evasion transforms, drops live web false alarms from 31.4% to 13.1% across 1,000 live websites, and provides human-interpretable dual TreeSHAP and linear SHAP explanations for every verdict.*

**Index Terms**—Phishing Detection, Machine Learning, XGBoost, Explainable AI, SHAP, Shortcut Learning, Passive Web Analysis, Cyber Security.

---

## I. Introduction

Phishing attacks represent a catastrophic attack vector in contemporary cyberspace, functioning as the primary conduit for credential harvesting, financial fraud, identity theft, and enterprise network infiltration. According to the Anti-Phishing Working Group (APWG), over 3.8 million phishing attacks were observed in 2025, with an unprecedented 971,181 unique campaigns logged in the first quarter of 2026 alone—a 13.8% surge quarter-over-quarter [1]. Similarly, national security agencies such as the Indian Computer Emergency Response Team (CERT-In) reported resolving over 29.44 lakh cybersecurity incidents in 2025 [2].

Traditional defensive mechanisms rely heavily on static blacklists (e.g., Google Safe Browsing, PhishTank). While blacklists exhibit near-zero false-positive rates, their reactive nature renders them ineffective against modern zero-day attacks: contemporary phishing infrastructure frequently operates for fewer than 4 to 24 hours before teardown, exposing users long before entries are reported and verified [3], [4].

To bridge this temporal vulnerability, researchers have widely embraced machine learning (ML) trained on Uniform Resource Locator (URL) lexical and topological features [5], [6]. Although URL-only classifiers provide real-time inference ($<$5 ms), they suffer from critical limitations:
1. **Vulnerability to Shortcut Learning:** Classifiers frequently capitalize on spurious dataset collection artefacts—such as assuming that HTTPS or "www." signifies legitimacy—rather than learning genuine phishing characteristics [7]. When attackers acquire free TLS certificates and configure standard subdomains, standard URL models experience catastrophic drops in recall.
2. **Adversarial Evasion:** Advanced evasion tactics (e.g., legitimate cloud hosting, URL shorteners, domain squatting) generate links that are syntactically indistinguishable from authentic domains [8].

Conversely, deep content-based systems that crawl and render web pages via headless browsers achieve superior detection fidelity [9], [10]. However, active browser rendering incurs significant processing overhead (often exceeding 3–10 seconds per page), exposes internal network perimeters to Server-Side Request Forgery (SSRF) [11], risks executing client-side malicious payloads, and fails when Content Delivery Networks (CDNs) or Web Application Firewalls (WAFs) issue anti-bot challenges [12]. Furthermore, complex deep learning or large language model (LLM) agents operate as computational black boxes, hindering rapid forensic investigation by security operation center (SOC) analysts.

### Key Contributions
To overcome these conflicting trade-offs, we present **Phishora AI**, a hybrid, two-stage, explainable phishing detection architecture. Phishora AI combines an ultra-fast, shortcut-resistant URL classifier (Stage 1) with a strictly controlled, passive page investigator (Stage 2) and an explainable risk fusion engine. The core contributions of this work are:
* **A Tiered Hybrid Architecture:** We design a two-stage screening framework that achieves microsecond-level triage for clear benign/malicious links, dynamically escalating ambiguous or high-risk URLs ($\theta = 0.03$) to a passive page analyzer, achieving an optimal trade-off between computational overhead and security recall.
* **Identification and Mitigation of Shortcut Learning:** Through rigorous ablation on a 305,527-URL corpus, we reveal severe dataset leakage in standard benchmarks (where 100% of legitimate URLs contained HTTPS and "www."). We construct a robust 40-feature deployed model that prevents a 43.0% evasion collapse under trivial URL rewrites.
* **Controlled and Passive Safe Page Investigation:** We implement a hardened Stage-2 investigator that inspects DOM structural evidence using single GET requests, zero script execution, strict SSRF pre-resolution filtering, and an automated *Reliability Gate* that neutralizes WAF/bot-check false positives.
* **Calibrated Risk Engine and Dual Explainability:** We formulate an evidence-fusion engine ($\alpha = 0.40$) mapping multi-stage signals to an actionable 0–100 risk score, providing transparent, localized explanations using TreeSHAP for URL features and linear SHAP for DOM evidence.
* **Extensive Empirical Validation:** We perform extensive testing across a 61,106-URL domain-disjoint test set, evaluate resilience against 7 adversarial evasion transformations, and validate performance on 1,000 live Internet websites, establishing real-world viability and low operational latency (1.88 ms Stage-1 inference).

---

## II. Related Work

Existing research in automated phishing detection can be categorized into four primary paradigms: list-based heuristics, URL-based machine learning, content/DOM visual inspection, and multimodal deep learning/LLM frameworks.

### A. List-Based and Heuristic Approaches
Early defenses focused on blacklisting verified phishing domain names and IP addresses [3]. While tools like Google Safe Browsing and DNS-based blackhole lists maintain exceptional precision, studies reveal that over 40% of zero-day phishing sites disappear before appearing on blacklists. Heuristic rule-engines evaluate structural anomalies (e.g., IP addresses within URLs, excess hyphens, targeted brand tokens in subdomains). However, static heuristics fail to adapt to evolving attacker tradecraft, necessitating probabilistic and learned feature representations.

### B. Machine Learning on URL Features
Pioneering work by Ma et al. [5] and Sahingoz et al. [4] established the efficacy of training supervised classifiers on lexical properties (length, character entropy, delimiter frequencies) and host-level metadata. Mamun et al. [6] demonstrated that lexical attributes alone could achieve over 90% benchmark accuracy. However, Kulkarni et al. [8] recently proved that URL-only models are exceptionally fragile against adversarial perturbations: inserting benign tokens, omitting phishing keywords, or leveraging free SSL/TLS certificates drastically degrades detection accuracy.

### C. Content-Based and Visual Inspection
Content-based methods examine the Document Object Model (DOM), text semantics, and visual assets of target pages [13]. Prasad and Chandra introduced the PhiUSIIL framework [13], compiling an extensive dataset combining URL lexical attributes with 27 web page features. While page-level features (such as external hyperlink ratios, null form actions, and missing metadata) provide decisive signals for credential-harvesting sites, acquiring these features safely at scale remains challenging. Naive automated fetching exposes systems to SSRF and bot-detection blocks.

### D. Multimodal, Explainable, and LLM-Based Approaches
Recent investigations explore explainability and multi-agent systems. Goldenits et al. [9] evaluated small language models (SLMs) across 10,395 sites, proving that local models can analyze HTML snippets while preserving privacy, though at significant computational cost. Vulfin et al. [10] combined computer vision and text analysis via explainable AI (XAI) to produce localized heatmaps, highlighting the necessity of human-interpretable outputs in security operations. Li et al. [12] proposed PhishDebate, an LLM-based multi-agent consensus system; however, inference latencies exceeding several seconds make it impractical for inline gateway filtering.

---

## III. System Architecture and Methodology

The Phishora AI architecture operates as a hierarchical, two-stage detection pipeline designed to maximize detection recall while minimizing latency and network exposure.

```
+-------------------------------------------------------------------------+
|                               Input URL                                 |
+-------------------------------------------------------------------------+
                                     |
                                     v
                  +-------------------------------------+
                  |   URL Validation & Normalization    |
                  |     (RFC 3986 & Public Suffix)      |
                  +-------------------------------------+
                                     |
                                     v
                  +-------------------------------------+
                  |  Stage 1: 40 Lexical/Host Features  |
                  +-------------------------------------+
                                     |
                                     v
                  +-------------------------------------+
                  |  Tuned XGBoost URL Classifier       | ---> P_url
                  +-------------------------------------+
                                     |
                    +--------------------------------+
                    | Escalation Decision:           |
                    | Is P_url >= 0.03 or Full Scan? |
                    +--------------------------------+
                       /                          \
             No       /                            \  Yes
                     v                              v
        +-------------------------+      +-------------------------------+
        | Fast Result (URL Only)  |      | Stage 2: Passive Safe Fetch   |
        | Score = 100 * P_url     |      | (SSRF Guard, GET, 8s Timeout) |
        +-------------------------+      +-------------------------------+
                                                        |
                                                        v
                                         +-------------------------------+
                                         |       Reliability Gate        |
                                         | (WAF challenge / Error check) |
                                         +-------------------------------+
                                                        |
                                                        v
                                         +-------------------------------+
                                         | 25 DOM / HTML Evidence Feats  |
                                         +-------------------------------+
                                                        |
                                                        v
                                         +-------------------------------+
                                         | Stage 2 Page Model (LogReg)   | ---> P_page
                                         +-------------------------------+
                                                        |
                                                        v
                                         +-------------------------------+
                                         | Deterministic Rule Checks     | ---> R_rules
                                         +-------------------------------+
                                                        |
                                                        v
                                         +-------------------------------+
                                         | Risk Engine Evidence Fusion   |
                                         | Score = 100*((1-a)P_p + aP_u) |
                                         +-------------------------------+
                                                        |
                                                        v
                                         +-------------------------------+
                                         | Dual Explainability (TreeSHAP |
                                         | + Linear Page SHAP) & Verdict |
                                         +-------------------------------+
```

### A. URL Normalization and Preprocessing
Submitted web links first undergo strict validation and canonicalization adhering to RFC 3986. The parser decomposes each URL into protocol, host, port, path, query, and fragment. Fully Qualified Domain Names (FQDNs) are processed using the Mozilla Public Suffix List [14] to distinguish the registered domain (e.g., `example.co.uk`) from arbitrary subdomains. This parsing ensures that obfuscation tricks (such as embedding fake domains into URL paths or credentials) do not distort feature extraction.

### B. Stage-1 Feature Engineering and Shortcut Ablation
Stage 1 maps the URL string into an engineered numeric feature space. Initially, 42 features were constructed across three categories:
1. **Lexical and Length Metrics:** URL length, host length, path length, query length, character counts (dots, hyphens, underscores, slashes, digits).
2. **Entropy and Structural Complexity:** Shannon entropy of the URL and hostname strings, vowel-to-consonant ratios, consecutive delimiter sequences, and subdomain depth.
3. **Security and Domain Indicators:** Use of raw IPv4/IPv6 addresses, abused Top-Level Domains (TLDs) such as `.tk`, `.top`, and `.xyz`, brand keywords within path/subdomains, and homoglyph/punycode flags.

#### Shortcut Learning Ablation
Standard public benchmarks (notably PhiUSIIL [13]) exhibit strong collection biases: 100% of legitimate sample URLs begin with the `https://www.` prefix and terminate at the domain root, whereas phishing URLs are frequently bare HTTP addresses with deep paths. A model trained on such data rapidly exploits `is_https` and `has_www` as shortcuts [7]. 

As quantified in Section V, an initial 42-feature XGBoost model achieved 96.6% detection on test phishing URLs, but detection collapsed to 53.6% when phishing URLs were minimally rewritten to prepend `https://www.`. To construct a resilient model, we eliminated `is_https` and `has_www`, retaining 40 structural and lexical features (**DEPLOY** set). While the baseline benchmark F1-score adjusted to 80.97%, the model demonstrated complete invariance to protocol and subdomain tampering.

### C. Escalation Policy
Rather than executing resource-intensive web fetches indiscriminately, Phishora AI deploys an asymmetric escalation threshold $\theta$:

$$\text{Escalate to Stage 2} \iff P_{\text{url}} \ge \theta \quad \text{or} \quad \text{UserRequested} = \text{True}$$

Empirical grid-search identified $\theta = 0.03$ as the optimal operating threshold. At this sensitivity, virtually all phishing URLs (100.0% of PhishTank and 99.9% of PhiUSIIL phishing samples) are escalated for physical page inspection, while obviously benign deep links bypass Stage 2, preserving network bandwidth.

### D. Stage-2 Controlled, Passive Page Investigation
To safely analyze page content without exposing the host system to compromise, Stage 2 enforces rigorous defensive invariants:
* **Idempotent GET Requests:** Only standard HTTP GET requests are dispatched. Forms are statically parsed from the DOM but never submitted; user inputs and credentials are never transmitted.
* **Zero Script Execution:** JavaScript execution is disabled entirely, neutralizing drive-by downloads, zero-day browser exploits, and client-side fingerprinting.
* **SSRF and Private Network Defenses:** Prior to establishing socket connections, target FQDNs are resolved via DNS. IP addresses falling within RFC 1918 private ranges, RFC 4193 unique local addresses, loopback (`127.0.0.0/8`), link-local (`169.254.0.0/16`), or cloud metadata endpoints (`169.254.169.254`) are immediately aborted [11]. Redirect chains are inspected iteratively, re-validating every target hop.
* **Resource Caps:** Requests enforce a strict 8-second connection/read timeout and a 2 MB response body ceiling.

#### Reliability Gate
Live Internet scanning frequently encounters CDN challenges, Cloudflare/Radware captcha screens, HTTP 403/429 status codes, or empty 202 responses. To a naive parser, an empty error page lacks links and scripts, mimicking a stripped-down phishing kit. Phishora AI introduces a **Reliability Gate**: if a response returns an HTTP error code or matches verified bot-challenge signatures (e.g., "One moment, please...", "Bot Verification"), the page DOM is discarded, and the system reverts safely to Stage-1 URL risk estimation.

#### DOM Feature Extraction
When the Reliability Gate passes, the parser extracts 25 structural attributes:
* **Hyperlink Topology:** Count and ratio of external vs. same-site anchor links, percentage of null/empty anchors (`#`, `javascript:void(0)`).
* **Form Dynamics:** Presence of password input elements, form action URLs targeting external registered domains, empty form actions.
* **Asset and Script Integration:** Count of embedded images, internal/external script tags, stylesheets, and hidden iframe elements.
* **Identity Alignment:** Levenshtein similarity between page title and registered domain, meta descriptions, copyright notices, and social profile links.

A calibrated L2-regularized Logistic Regression classifier models these 25 standardized features, producing the posterior page probability $P_{\text{page}}$. Concurrently, a deterministic rule-engine scans for critical threat patterns (e.g., a password input whose form targets a foreign FQDN), contributing additive risk points $R_{\text{rules}}$.

### E. Risk Engine and Evidence Fusion
The risk engine synthesizes probabilistic estimates from both stages into a unified scalar score $S \in [0, 100]$:

$$S = \min\left(100, \, 100 \times \left[ (1 - \alpha) P_{\text{page}} + \alpha P_{\text{url}} \right] + R_{\text{rules}}\right)$$

where $\alpha \in [0, 1]$ represents the fusion parameter balancing URL and DOM evidence (empirically calibrated at $\alpha = 0.40$). In configurations where Stage 2 is bypassed or blocked by the Reliability Gate, the score simplifies to $S = 100 \times P_{\text{url}}$.

The fused score is mapped to a three-tier, color-coded security verdict:
* **Safe:** $0 \le S < 40$
* **Suspicious:** $40 \le S < 70$
* **Phishing:** $70 \le S \le 100$

### F. Dual Explainability Layer
To establish analyst trust, Phishora AI provides transparent explanations decomposed into two stages:
* **Stage-1 Local Explanations (TreeSHAP):** Utilizing the TreeSHAP algorithm [15], we compute exact additive feature attributions $\phi_i$ satisfying $\sum \phi_i = \log \frac{P_{\text{url}}}{1 - P_{\text{url}}} - \mathbb{E}[f(x)]$. This pinpoints exact lexical cues driving suspicion (e.g., host length, entropy, abused TLD).
* **Stage-2 DOM Attributions (Linear SHAP):** For the Logistic Regression page model, standardized linear coefficients $\beta_j (x_j - \mu_j) / \sigma_j$ immediately yield intuitive explanations (e.g., absence of external assets, external password posting).

---

## IV. Experimental Setup

### A. Corpus Composition
To avoid domain memorization and evaluation bias, a diverse corpus of 305,527 distinct URLs was compiled from authoritative public repositories:
1. **PhiUSIIL Dataset [13]:** 134,850 legitimate URLs and 100,945 verified phishing URLs containing paired URL and 27 DOM attributes.
2. **PhishTank [16]:** 26,488 active phishing URLs collected from crowdsourced verifications.
3. **ISCX-URL-2016 [6]:** 22,454 legitimate deep links representing organic web browsing.
4. **Curated Legitimate Deep Links:** 20,790 verified legitimate subpage links harvested from academic, documentation, and government repositories to balance short homepages.
5. **Independent 2026 Phishing Feed [17]:** 10,000 recent phishing URLs from Phishing.Database used strictly as an unseen holdout set.

### B. Domain-Disjoint Splitting Protocol
Conventional random splitting inadvertently leaks registered domains across partitions, allowing models to memorize domain names rather than generalizing to attack patterns. We enforce a strict **domain-disjoint** split: all URLs sharing the same registered domain (e.g., `*.paypal.com`) are isolated to a single partition. The corpus was split into 60% Training (183,315 URLs), 20% Validation (61,106 URLs), and 20% Testing (61,106 URLs).

### C. Baseline Models and Evaluation Metrics
We benchmarked five supervised algorithms for Stage 1: Logistic Regression (L2 penalty), Decision Tree (CART), Random Forest (300 estimators), Linear Support Vector Machine (with Platt scaling [18]), and Extreme Gradient Boosting (XGBoost [19]). Hyperparameters were tuned on the validation split via 5-fold grouped cross-validation.

Performance was evaluated using standard classification metrics: Accuracy, Precision, Recall (detection rate), F1-Score, False Positive Rate (FPR), False Negative Rate (FNR), Area Under the ROC Curve (ROC-AUC), and per-sample latency. Phishing is designated as the positive class.

---

## V. Results and Discussion

### A. Stage-1 Model Comparison
Table I compares the five classifiers on the 61,106 held-out test URLs across both the 42-feature (FULL) and 40-feature (DEPLOY) representations.

**TABLE I: Stage-1 Test Performance Across Classifiers (61,106 Test URLs)**

| Feature Set | Model | Accuracy (%) | Precision (%) | Recall (%) | F1-Score (%) | ROC-AUC | Latency (ms/URL) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **FULL (42 feats)** | Logistic Regression | 91.00 | 85.71 | 91.20 | 88.37 | 0.9568 | 1.53 |
| | Decision Tree | 93.80 | 89.47 | 94.59 | 91.96 | 0.9537 | 1.08 |
| | Random Forest | **94.91** | **90.51** | **96.55** | **93.43** | **0.9919** | 77.47 |
| | SVM (linear) | 90.61 | 83.85 | 92.83 | 88.11 | 0.9581 | 4.10 |
| | XGBoost | 94.22 | 89.26 | 96.13 | 92.57 | 0.9897 | **1.17** |
| **DEPLOY (40 feats)** | Logistic Regression | 82.78 | 80.72 | 71.04 | 75.57 | 0.8793 | 1.86 |
| | Decision Tree | 84.39 | 81.64 | 75.29 | 78.33 | 0.8782 | 1.51 |
| | Random Forest | 85.64 | 82.89 | **77.71** | 80.22 | 0.9024 | 77.25 |
| | SVM (linear) | 83.65 | 82.15 | 72.02 | 76.75 | 0.8742 | 3.08 |
| | **XGBoost\*** | **86.32** | **84.55** | 77.68 | **80.97** | **0.9092** | **1.88** |

*\*Deployed Stage-1 model.*

While Random Forest slightly edges XGBoost in F1-score on the FULL feature set (93.43% vs. 92.57%), its inference latency is over 40 times higher (77.47 ms vs. 1.17 ms). On the robust DEPLOY feature set, XGBoost delivers the highest F1-score (80.97%), highest ROC-AUC (0.9092), and superior latency (1.88 ms including complete feature extraction).

Table II presents 5-fold grouped cross-validation results across the training/validation splits, confirming that XGBoost maintains consistent performance with minimal variance across disjoint domain partitions.

**TABLE II: 5-Fold Grouped Cross-Validation (DEPLOY Feature Set)**

| Model | Accuracy (%) | Precision (%) | Recall (%) | F1-Score (%) | ROC-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Logistic Regression | 83.21 $\pm$ 0.95 | 84.21 $\pm$ 3.12 | 68.13 $\pm$ 2.41 | 75.26 $\pm$ 1.27 | 0.8777 $\pm$ 0.0088 |
| Decision Tree | 84.42 $\pm$ 1.46 | 84.60 $\pm$ 3.89 | 71.64 $\pm$ 1.90 | 77.53 $\pm$ 1.74 | 0.8691 $\pm$ 0.0104 |
| Random Forest | 87.01 $\pm$ 1.46 | 87.81 $\pm$ 3.60 | 76.02 $\pm$ 1.10 | 81.46 $\pm$ 1.73 | 0.9018 $\pm$ 0.0096 |
| SVM (linear) | 83.08 $\pm$ 1.01 | 83.18 $\pm$ 3.00 | 68.94 $\pm$ 2.53 | 75.33 $\pm$ 1.39 | 0.8653 $\pm$ 0.0109 |
| **XGBoost** | **87.78 $\pm$ 0.69** | **89.72 $\pm$ 1.45** | **76.14 $\pm$ 1.43** | **82.36 $\pm$ 1.03** | **0.9145 $\pm$ 0.0074** |

### B. Shortcut Leakage and Evasion Robustness
To measure vulnerability to adversarial evasion, 5,000 verified phishing URLs from the test split were subjected to three zero-cost transformations described by Kulkarni et al. [8]:
1. **Prefix Transformation:** Prepending `https://www.` to raw URLs.
2. **Root Reduction:** Truncating deep paths to root domains (`https://www.host/`).
3. **Keyword Stripping:** Removing sensitive tokens (`login`, `verify`, `update`) from the path.

Table III contrasts the detection rates of the FULL URL model, DEPLOY URL model, and the two-stage Phishora AI framework.

**TABLE III: Adversarial Evasion Robustness on 5,000 Phishing URLs**

| Transformation | FULL URL Model | DEPLOY URL Model | Phishora AI (Complete) | Escalated to Stage 2 |
| :--- | :---: | :---: | :---: | :---: |
| Original URLs | 96.64% | 77.22% | **99.40%** | 99.98% |
| + `https://www.` | 53.58% | 77.22% | **99.40%** | 99.98% |
| Host Root Only | 42.80% | 70.14% | **99.34%** | 99.98% |
| Keyword Stripped | 95.96% | 76.50% | **99.34%** | 99.94% |

Under the prefix rewrite, the FULL model's detection rate collapsed by 43.06 percentage points (from 96.64% to 53.58%), exposing the peril of shortcut features. In contrast, the DEPLOY model remained completely unaffected (77.22%), and the complete two-stage Phishora AI framework sustained an exceptional >99.3% detection rate across all evasion strategies.

### C. Evaluation on Unseen 2026 Phishing Feed
When evaluated on 10,000 independent phishing URLs gathered from the Phishing.Database feed in 2026 [17] (which shared zero domains with the training corpus), the deployed Stage-1 XGBoost model attained a detection recall of **91.3%**. This demonstrates that the engineered lexical and structural features capture genuine attack infrastructure characteristics rather than temporal or collection-specific artefacts.

### D. Stage-2 Page Model and Evidence Fusion
Table IV details the performance of the Stage-2 page-evidence model on the 47,048 test pages with recorded DOM properties. The regularized Logistic Regression model achieved an accuracy of 99.38% and an ROC-AUC of 0.9994, matching the non-linear XGBoost page classifier while preserving direct interpretability.

**TABLE IV: Stage-2 Page Model Comparison (47,048 Test Pages)**

| Model | Accuracy (%) | Precision (%) | Recall (%) | F1-Score (%) | ROC-AUC | FPR (%) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Logistic Regression\*** | **99.38** | 99.19 | **99.35** | **99.27** | 0.9994 | 0.61 |
| XGBoost | 99.31 | **99.64** | 98.76 | 99.20 | **0.9997** | **0.27** |

*\*Deployed Stage-2 model.*

Validation grid search established a broad plateau between $\alpha \in [0.30, 0.50]$, confirming that page evidence reliably dominates clear decisions while URL signals effectively arbitrate borderline instances. The optimal operating point was locked at $\alpha = 0.40$ and escalation threshold $\theta = 0.03$. At $\theta = 0.03$, the escalation rate is 99.6%, yielding a test recall of 99.22% and FPR of 0.33%.

### E. End-to-End Complete System Performance
Table V provides an end-to-end performance comparison between Stage 1, Stage 2, and the integrated Phishora AI framework on the test split.

**TABLE V: End-to-End System Evaluation (47,048 Test Pages)**

| Configuration | Accuracy (%) | Precision (%) | Recall (%) | F1-Score (%) | FPR (%) | FNR (%) | Escalation |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Stage 1 Only (URL) | 88.29 | 95.48 | 76.31 | 84.83 | 2.71 | 23.69 | 0.0% |
| Stage 2 Only (DOM) | 99.38 | 99.19 | 99.35 | 99.27 | 0.61 | 0.65 | 100.0% |
| Fusion (Always Fetch) | 99.48 | 99.56 | 99.24 | 99.40 | 0.33 | 0.76 | 100.0% |
| **Phishora AI (Two-Stage)** | **99.48** | **99.56** | **99.22** | **99.39** | **0.33** | **0.78** | **99.6%** |

The complete Phishora AI system elevates detection recall from 76.31% (Stage 1 alone) to **99.22%**, while simultaneously suppressing the false-positive rate from 2.71% to **0.33%**. Missed phishing attacks are reduced by a factor of 30, while preserving the capability to triage clear benign URLs instantly.

### F. Live Internet Evaluation and Reliability Gate
To rigorously evaluate real-world resilience, Phishora AI was deployed against 1,000 live legitimate websites partitioned into two mutually exclusive sets of 500 URLs: Batch 1 (diagnostic development) and Batch 2 (frozen confirmation). 

On initial testing, a baseline naive scanner generated a 38.4% false-alarm rate on Batch 1. Diagnostic audits revealed two root causes:
1. **Formatting Artefacts:** Two attributes in the PhiUSIIL benchmark—lines of code and length of the longest line—reflected formatting rather than content. Modern minified production sites compress HTML onto single lines, causing the baseline model to misclassify them as stripped phishing kits.
2. **WAF and Anti-Bot Interception:** 25.5% of automated fetches received HTTP 403/429 responses or Cloudflare/Radware verification challenges ("One moment, please..."). Because these challenge pages lack standard links, the baseline scored 98.2% of them as phishing.

Eliminating formatting features and deploying the **Reliability Gate** resolved these failure modes. On the unseen confirmation Batch 2, the false-alarm rate dropped from 31.4% to **13.1%** (and 8.9% with extended heuristic gating), proving the practical necessity of network-aware reliability filtering.

### G. Latency and Operational Feasibility
Benchmark measurements confirm that Stage-1 feature extraction and XGBoost classification require a median of **1.88 ms** per URL. Computing the full TreeSHAP explanation increases processing time to a modest **4.3 ms**. In local environments, Stage-2 page parsing and scoring requires **10 ms**. Over live Internet connections, end-to-end execution is bounded by network transit and the 8-second ceiling, demonstrating that Phishora AI delivers responsive security suitable for inline email gateways, browser extensions, and SOC triage workflows.

---

## VI. System Implementation and Deployment

Phishora AI is implemented in Python and architected for modularity and production readiness:
* **Web Application and REST API:** Built with Flask, featuring asynchronous scanning, SQLite persistent audit logging, and responsive user dashboards with localized SHAP visual risk breakdowns.
* **Containerized Microservice:** Packaged with Docker and Gunicorn, enforcing non-root execution, minimal attack surface, and security headers.
* **Synthetic Test Laboratory:** A self-contained laboratory simulating credential-harvesting kits, spoofed brands, cross-domain password posts, and clean sites, accompanied by 52 automated unit and integration tests.
* **Zero-Dependency Offline Browser Engine:** A standalone JavaScript implementation of Stage 1 packaged in a single offline HTML file, validating identical mathematical feature extraction across 1,800 test URLs directly in client browsers.

---

## VII. Conclusion and Future Work

This paper presented Phishora AI, an explainable, hybrid two-stage phishing website detection framework. By synthesizing ultra-fast URL screening with controlled, passive page investigation, Phishora AI resolves the acute trade-off between classification latency and semantic detection depth. Our empirical findings demonstrate that eliminating dataset shortcut features prevents catastrophic evasion vulnerability, while a dedicated Reliability Gate and passive fetching protocols enable safe inspection of live web pages. Achieving a 99.48% accuracy, 99.39% F1-score, and 0.33% false positive rate across 61,106 domain-disjoint test links, Phishora AI establishes a robust foundation for next-generation web defense.

Future extensions will incorporate headless rendering within isolated sandboxes to analyze Single-Page Applications (SPAs) and dynamic JavaScript-generated DOM structures, alongside lightweight perceptual hashing to assess visual favicon and brand alignment.

---

## References

1. Anti-Phishing Working Group, "Phishing activity trends report, 1st quarter 2026," APWG, Tech. Rep., Apr. 2026.
2. Indian Computer Emergency Response Team (CERT-In), "Annual report 2025: Cyber security incidents in India," Ministry of Electronics and Information Technology, Government of India, 2025.
3. C. Whittaker, B. Ryner, and M. Nazif, "Large-scale automatic classification of phishing pages," in *Proc. Network and Distributed System Security Symposium (NDSS)*, 2010.
4. O. K. Sahingoz, E. Buber, O. Demir, and B. Diri, "Machine learning based phishing detection from URLs," *Expert Systems with Applications*, vol. 117, pp. 345–357, 2019.
5. J. Ma, L. K. Saul, S. Savage, and G. M. Voelker, "Beyond blacklists: Learning to detect malicious web sites from suspicious URLs," in *Proc. 15th ACM SIGKDD Int. Conf. on Knowledge Discovery and Data Mining*, 2009, pp. 1245–1254.
6. M. S. I. Mamun, M. A. Rathore, A. H. Lashkari, N. Stakhanova, and A. A. Ghorbani, "Detecting malicious URLs using lexical analysis," in *Network and System Security (NSS 2016)*, LNCS vol. 9955, Springer, 2016, pp. 467–482.
7. R. Geirhos, J.-H. Jacobsen, C. Michaelis, R. Zemel, W. Brendel, M. Bethge, and F. A. Wichmann, "Shortcut learning in deep neural networks," *Nature Machine Intelligence*, vol. 2, pp. 665–673, 2020.
8. A. Kulkarni, V. Balachandran, D. M. Divakaran, and T. Das, "From ML to LLM: Evaluating the robustness of phishing web page detection models against adversarial attacks," *Digital Threats: Research and Practice*, vol. 6, no. 2, Art. 10, 2025.
9. G. Goldenits, P. König, S. Raubitzek, and A. Ekelhart, "Small language models for phishing website detection: Cost, performance, and privacy trade-offs," *Journal of Cybersecurity and Privacy*, vol. 6, no. 2, Art. 48, 2026.
10. A. Vulfin, A. Sulavko, V. Vasiliev, A. Minko, A. Kirillova, and A. Samotuga, "A multimodal phishing website detection system using explainable artificial intelligence technologies," *Machine Learning and Knowledge Extraction*, vol. 8, no. 1, Art. 11, 2026.
11. OWASP Foundation, "Server-Side Request Forgery Prevention Cheat Sheet," OWASP Cheat Sheet Series, 2026.
12. W. Li, S. Manickam, Y.-W. Chong, and S. Karuppayah, "PhishDebate: An LLM-based multi-agent framework for phishing website detection," in *Proc. 2025 IEEE Int. Conf. on Big Data (BigData)*, 2025, pp. 6606–6615.
13. A. Prasad and S. Chandra, "PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning," *Computers & Security*, vol. 136, Art. 103545, 2024.
14. Mozilla Foundation, "Public Suffix List," 2026. [Online]. Available: https://publicsuffix.org/list/
15. S. M. Lundberg, G. Erion, H. Chen, et al., "From local explanations to global understanding with explainable AI for trees," *Nature Machine Intelligence*, vol. 2, pp. 56–67, 2020.
16. PhishTank, "PhishTank: Out of the net, into the tank," 2026. [Online]. Available: https://phishtank.org
17. M. Krog et al., "Phishing.Database: Phishing domains, URLs, websites and threats database," GitHub repository, 2026.
18. J. C. Platt, "Probabilistic outputs for support vector machines and comparisons to regularized likelihood methods," in *Advances in Large Margin Classifiers*, MIT Press, 1999, pp. 61–74.
19. T. Chen and C. Guestrin, "XGBoost: A scalable tree boosting system," in *Proc. 22nd ACM SIGKDD Int. Conf. on Knowledge Discovery and Data Mining*, 2016, pp. 785–794.
20. K. Kehkashan, et al., "Explainable phishing website detection via transparent feature attribution," *IEEE Trans. Dependable Secure Comput.*, 2025.

