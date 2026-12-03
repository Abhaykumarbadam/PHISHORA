# Phishora AI — Phase D2: Dynamic Rendering Security Hardening Report

**Date:** 2026-12-03  
**Scope:** Isolated research hardening inside `experiments/phase_d_dynamic_rendering/`. **Zero production source files, models, configurations, Dockerfile, or tests were modified.**  
**Final Decision:** **`PARTIALLY PASSED — SPECIFIC FIXES REMAIN`**

---

## 1. Executive Summary

Phase D2 remediated the prototype implementation vulnerabilities identified in Phase D inside an isolated experimental implementation ([egress_guard_proxy.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/egress_guard_proxy.py) and [hardened_renderer.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/hardened_renderer.py)), while preserving the original Phase 3 prototype ([evaluate_dynamic_rendering.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_3/dynamic_rendering/evaluate_dynamic_rendering.py)) unmodified for baseline comparison.

- **Security & Lifecycle Suite ([security_test_results.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/security_test_results.csv)):** **`21 / 21` local security, SSRF, DNS-rebinding, WebSocket, scheme, large-HTML, timeout, crash, and teardown tests passed** (`total_canary_hits = 0`, `total_orphan_processes = 0`, `all_temp_cleaned = True`). Crucially, subresource HTTP, fetch, JS/meta/302 redirects, and WebSocket SSRF probes were blocked **at `ValidatingEgressProxy` with Playwright `ctx.route` disabled**.
- **Detection Re-evaluation ([detection_comparison.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/detection_comparison.csv)):** Identical accuracy/F1 (`0.9655` overall F1, `0/8` `js_legitimate` FPR, `0.0120` Brier, `100%` feature completeness across `N = 28`) to Phase D with zero threshold or model modifications.
- **Performance Re-evaluation ([performance_comparison.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/performance_comparison.csv)):** Hardened Cold rendering median is **`2291.66 ms`** (`P95 = 2792.57 ms`, `123.47 MB` median RSS, `0` orphans) and Hardened Warm Context Pool median is **`678.27 ms`** (`P95 = 816.59 ms`).
- **Why Decision Is `PARTIALLY PASSED — SPECIFIC FIXES REMAIN`:** While application-layer proxy, DNS-pinning, sandbox, input-channel, and Windows Kernel Job Object controls passed all local canary tests, this Windows host cannot enforce a Linux container network namespace / default-deny `nftables`/`iptables` egress firewall around Chromium's Network Service (Docker daemon is offline and WSL2 lacks a browser/netfilter stack). Until kernel-level network-namespace egress drop rules and Linux container sandbox verification are validated in CI/container runtime, browser proxy flags remain a user-space routing boundary rather than production network certification.

---

## 2. Vulnerability Remediation Matrix

| Vulnerability (Phase D) | Implemented Correction (Phase D2) | Security Boundary | Verification Method | Test Result | Remaining Limitation |
| --- | --- | --- | --- | --- | --- |
| **`--no-sandbox` disabled OS sandbox** | Removed `--no-sandbox`; `chromium_sandbox=True`; ephemeral incognito context + cookie/storage isolation | Chromium OS sandbox + ephemeral profile | `sec_ephemeral_profile_isolation` + Playwright launch args audit | **PASSED** (`cookie_or_ls_leaked=False`, `profile_cleaned=True`) | Production Linux container must keep userns/seccomp enabled without `--no-sandbox` |
| **WebSocket (`ws://`) bypassed `ctx.route`** | Routed via `ValidatingEgressProxy` (`--proxy-server`, `--proxy-bypass-list=<-loopback>`, `--disable-quic`, WebRTC non-proxied UDP disabled) | Out-of-process `ValidatingEgressProxy` | `sec_websocket_ssrf` with `ctx.route` **disabled** | **PASSED** (`canary_hits=0`, blocked `restricted_port`) | Relies on Chrome honoring proxy flags without OS packet-drop netns |
| **HTTP `<img>`, `fetch`, JS/meta/`302` SSRF** | Proxy validates scheme (`http`/`https`), allowed ports (`{80,443}`), public IPs, and `3xx Location:` headers before upstream connect | `ValidatingEgressProxy` socket connect gate | `sec_http_img_ssrf`, `sec_js_fetch_ssrf`, `sec_js_redirect_ssrf`, `sec_meta_refresh_ssrf`, `sec_http_302_redirect_ssrf` (`ctx.route` disabled) | **PASSED** (`5/5`, `0` canary hits across all vectors) | Direct raw socket exploit in compromised browser requires OS netns firewall |
| **Private IP & Cloud Metadata access** | Pre-connect IPv4/IPv6 validation rejecting RFC1918, `127/8`, `169.254/16`, CGNAT `100.64/10`, `::1`, `::ffff:*` | `ValidatingEgressProxy._validate_host_port` | `sec_private_ip_nav` (`10.0.0.1`), `sec_cloud_metadata_nav` (`169.254.169.254`), `sec_restricted_port` (`1.1.1.1:8080`) | **PASSED** (`3/3` blocked with HTTP `403`, `ok=False`, `err=blocked_by_egress_proxy`) | Same kernel netns caveat as above |
| **DNS Rebinding TOCTOU** | `--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"` + single-shot DNS lookup & IP-pinned TCP connect in proxy | Chromium DNS block + `ValidatingEgressProxy` IP pinning | `sec_dns_rebinding_pinning` (returns `127.0.0.1` + stateful flip `192.0.2.1 -> 127.0.0.1`) | **PASSED** (`flip_resolver_calls=1`, `canary_hits=0`, non-public DNS blocked) | Requires host resolver isolation in container netns (`--dns` disabled) |
| **`file://` local file disclosure** | Pre-navigation URL validator rejects non-`http`/`https`; scheme check + proxy guard block `file://` | Python controller + proxy + Chromium scheme isolation | `sec_file_uri_navigation` (`unsupported_scheme:file`) + `sec_local_file_iframe` | **PASSED** (`0` secret token leaked) | None for local `file://` URI entrypoints |
| **>32 KB CLI truncation (`WinError 206`) & silent fallback** | Replaced CLI `data:` URI with `MAX_HTML_BYTES = 2 MiB` temp-file + synthetic memory host channel; explicit error codes (`input_too_large`, `empty_input`) | `hardened_renderer.render_html_bounded` | `sec_large_html_35kb` (`35,156 B`), `sec_large_html_1_5mb` (`1.5 MB`), `sec_oversized_html_rejected` (`2.5 MB`), `sec_malformed_and_empty_html` | **PASSED** (`35 KB` & `1.5 MB` hydrated cleanly; `2.5 MB` & empty rejected; `temp_cleaned=True`) | Synthetic HTML origin does not run external relative `<script src>` fetches unless served by target site |
| **Orphan Chrome PIDs & infinite-loop hangs** | `WindowsJobGuard` (`KILL_ON_JOB_CLOSE`, `1024 MiB` memory limit, `32` process cap) + recursive `psutil` tree kill + exception-safe pool recovery | **Windows Kernel Job Object** | `sec_infinite_js_loop`, `sec_stalled_navigation`, `sec_repeated_lifecycle_5x`, `sec_browser_crash_recovery` | **PASSED** (`0` orphans across all `21` security tests + all `32` evaluation runs) | Linux production requires `prctl`/`setpgid` + cgroup v2 memory limits (`--memory`) |

---

## 3. Performance Re-Evaluation (`N = 28` Controlled Primary Samples)

Measured cleanly **after** the security suite passed `21/21` ([performance_comparison.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/performance_comparison.csv), [d2_performance_summary.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/d2_performance_summary.json)):

| Implementation | Mean (ms) | Median P50 (ms) | P95 (ms) | Peak RSS P50 / Max (MB) | CPU Median (s) | Timeout / Crash / Orphans | Profile Cleaned |
| --- | ---: | ---: | ---: | ---: | ---: | --- | :---: |
| **Passive HTTP (Phase D Baseline)** | `23.74` | **`20.43`** | `53.94` | In-process | — | `0%` / `0%` / `0` | N/A |
| **Original Prototype CLI B1 (`data: --no-sandbox`)** | `1243.73` | `1183.74` | `1735.41` | `613.46` / `723.30` | — | `0%` primary (`diag` hung + `2` orphans) | No |
| **Unhardened Playwright Cold B2 (Phase D)** | `888.15` | `872.81` | `971.62` | `182.01` / `250.37` | `0.60` | `0%` / `0%` / `0` | N/A |
| **Hardened Cold (`render_url_isolated`, D2)** | `2305.45` | **`2291.66`** | `2792.57` | **`123.47`** / `209.61` | `0.61` | `0%` / `0%` / **`0`** | **`32/32`** |
| **Hardened Warm Context Pool (`HardenedBrowserPool`, D2)** | `700.75` | **`678.27`** | `816.59` | Shared browser pool | — | `0%` / `0%` / **`0`** | **`32/32`** |

- **Latency Trade-off:** Hardening cold launches (`WindowsJobGuard` + Chromium startup `148.68 ms` median + teardown wait) brings cold total latency to `2.29 s` (`3.2×` slower than unhardened cold, `112×` slower than passive HTTP), while warm-context pooling with per-scan incognito contexts runs at **`678.27 ms` median** (`P95 = 816.59 ms`) and lowers peak per-scan RSS to `123.47 MB` (`5×` lower than CLI B1).

---

## 4. Detection Re-Evaluation (Unmodified `page_model_xgb.json` & `PAGE_MODEL_FEATURES`)

Evaluated identically over the Phase D `28`-page controlled population ([detection_comparison.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/detection_comparison.csv)):

| Scope (`N`) | Approach | Coverage | `(TP, FP, TN, FN)` | F1 | FPR | FNR | Brier |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: |
| **Overall (`N=28`)** | Approach A: Passive HTTP | `100%` | `(14, 9, 5, 0)` | `0.7568` | `64.29%` | `0.00%` | `0.2572` |
| **Overall (`N=28`)** | Approach B1: Prototype CLI | `100%` | `(14, 5, 9, 0)` | `0.8485` | `35.71%` | `0.00%` | `0.1440` |
| **Overall (`N=28`)** | Phase D Unhardened Browser | `100%` | `(14, 1, 13, 0)` | `0.9655` | `7.14%` | `0.00%` | `0.0120` |
| **Overall (`N=28`)** | **Phase D2 Hardened Browser** | **`100%`** | **`(14, 1, 13, 0)`** | **`0.9655`** | **`7.14%`** | **`0.00%`** | **`0.0120`** |
| **`js_legitimate` (`N=8`)** | Approach A Passive -> **D2 Hardened** | `100%` | `FP: 8 -> 0` | — | `100% -> 0%` | — | `0.8639 -> 0.0058` |
| **`static_legitimate` (`N=6`)** | Approach A Passive -> **D2 Hardened** | `100%` | `FP: 1 -> 1` | — | `16.67% -> 16.67%` | — | `0.0484 -> 0.0484` |
| **`static_phishing` (`N=6`)** | Approach A Passive -> **D2 Hardened** | `100%` | `TP: 6 -> 6` | `1.0000` | — | `0.00%` | `0.0000` |
| **`js_phishing` (`N=8`)** | Approach A Passive -> **D2 Hardened** | `100%` | `TP: 8 -> 8` | `1.0000` | — | `0.00%` | `0.0000` |

Hardening introduced **zero detection degradation**: every predicted probability and feature vector matches Phase D's unhardened HTTP browser identically, with `25 / 25` feature completeness on all `28` primary samples and clean `None` exclusion on all `4` diagnostic cases (`diag_http_403_waf`, `diag_http_500_error`, `diag_ssrf_loopback_blocked`, `diag_infinite_js_timeout`).

---

## 5. Selective Rendering Trigger (`35 / 675`) Reassessment

Re-evaluated [selective_trigger_reassessment.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/selective_trigger_reassessment.json) independently across the two historical batches of real legitimate pages:

| Dataset Split | Reliable Pages | Triggered (`Rate`) | Passive XGB FPs (`p>=0.5`) | FPs Captured (`Recall`) | Trigger-to-FP Precision |
| --- | ---: | ---: | ---: | ---: | ---: |
| `live_batch1` | `326` | `20` (`6.13%`) | `36` | `20` (`55.56%`) | **`100.0%` (`20/20`)** |
| `live_batch2` | `349` | `15` (`4.30%`) | `33` | `14` (`42.42%`) | **`93.33%` (`14/15`)** |
| **Combined** | **`675`** | **`35` (`5.19%`)** | **`69`** | **`34` (`49.28%`)** | **`97.14%` (`34/35`)** |

- **Reproducibility & Appropriateness:** The refined trigger (`total_refs <= 3`, `num_images < 2`, empty strict SPA mount `{#root,#app,#__next,#__nuxt,app-root}` with `num_js >= 1`, or minimal-text/JS-redirect stub) is deterministic, rejects `#main-content` SSR false triggers, and holds consistent selectivity across independent URL batches (`4.30%–6.13%`).
- **Safety Caveats:** (`1`) Five of the `35` triggered HTML payloads exceed `32 KB`, confirming bounded HTTP/temp transport (not CLI) is essential; (`2`) `live_batch1+2` are benign-only archives lacking paired external JS bundles, so live external-JS hydration recovery on those `34` domains and phishing-evasion edge cases on non-empty decoy shells (`num_self_refs > 3`) remain untested until a gated Linux container staging evaluation; (`3`) **safe as an opt-in future fallback condition** when coupled with passive retention on render failure and isolated container deployment.

---

## 6. Files Created in Phase D2 & Production Preservation Check

**All files created strictly under `experiments/phase_d_dynamic_rendering/`:**
- [egress_guard_proxy.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/egress_guard_proxy.py)
- [hardened_renderer.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/hardened_renderer.py)
- [run_security_suite.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/run_security_suite.py) & [security_test_results.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/security_test_results.csv) & [security_suite_summary.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/security_suite_summary.json)
- [evaluate_phase_d2.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/evaluate_phase_d2.py) & [performance_comparison.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/performance_comparison.csv) & [d2_performance_summary.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/d2_performance_summary.json) & [detection_comparison.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/detection_comparison.csv) & [selective_trigger_reassessment.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/selective_trigger_reassessment.json)
- [security_architecture.md](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/security_architecture.md)
- [PHASE_D2_SECURITY_HARDENING_REPORT.md](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/PHASE_D2_SECURITY_HARDENING_REPORT.md)

Verified via `git status --short` that **zero** production files (`phishora/`, `webapp/`, `models/`, `requirements.txt`, `Dockerfile`, `tests/`) were modified.

---

## 7. Final Decision

**Decision: `PARTIALLY PASSED — SPECIFIC FIXES REMAIN`**

All application-level browser hardening, bounded input validation, out-of-process egress proxy SSRF/WebSocket/DNS-rebinding defenses, and kernel Job Object process cleanup controls passed `21/21` local tests while preserving `0.9655` detection F1 (`0/8` SPA FPR). **Remaining required fixes before any Phase D3 production integration review:**
1. Enforce **OS-level kernel network-namespace + `nftables`/`iptables` egress firewall isolation** inside the Linux deployment container so raw sockets cannot bypass `--proxy-server`.
2. Verify Chromium sandboxing (`chromium_sandbox=True`, no `--no-sandbox`) and cgroup memory/CPU enforcement inside the target `python:3.12-slim` Docker Linux sidecar image.
