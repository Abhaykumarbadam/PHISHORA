# Phase D3 — Linux Container Security Validation Report

> **Strict Research Scope:** All work, container builds, scripts, and validation outputs are confined strictly to `experiments/phase_d_dynamic_rendering/`. No production source files, models, configurations, dependencies, production `Dockerfile`, or existing test suites inside `2 Source Code/phishora_ai/` were modified, and dynamic browser rendering remains unintegrated into `PhishoraAnalyzer`.

## Final Decision

> **`SECURITY VALIDATION PASSED — ELIGIBLE FOR A SEPARATE INTEGRATION REVIEW.`**
>
> All **29/29 security tests** and **7/7 resource & crash-containment tests** passed inside real hardened Linux containers with **0 canary connections received**, **0 `--no-sandbox` overrides**, **Seccomp-BPF active (`Seccomp=2`) on all Chromium renderer processes**, kernel-enforced `iptables`/`ip6tables` default-deny egress (`OUTPUT DROP`), and strict cgroup v2 (`memory.max`, `pids.max`, `cpu.max`) enforcement — without relying on Chromium's `--proxy-server` flag or Playwright `ctx.route()` for network isolation.

---

## 1. Environment & Container Runtime Baseline

| Component | Verified Value |
| :--- | :--- |
| **Container Engine** | Docker Engine `29.9.3` (`OSType=linux`, `CgroupVersion=2`, via Docker Desktop WSL2 backend) |
| **Linux Kernel** | `6.18.58.1-microsoft-standard-WSL2` |
| **Guest OS** | `Debian GNU/Linux 13 (trixie)` (`python:3.12-slim` base image) |
| **Chromium Binary** | `Chromium 156.0.8078.114 built on Debian GNU/Linux 13 (trixie)` (`/usr/bin/chromium`) |
| **Python / Browser Automation** | `Python 3.12.16`, `playwright 1.65.3`, `psutil 7.2.2` |
| **Kernel Packet Filter** | `iptables v1.8.11 (nf_tables)` / `ip6tables v1.8.11 (nf_tables)` |
| **Browser Container Flags** | `--rm --init --network=container:phishora_d3_net_anchor --cap-drop=ALL --security-opt=no-new-privileges:true --security-opt seccomp=docker/chrome-seccomp.json --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m --tmpfs /home/browser:rw,noexec,nosuid,nodev,uid=10001,gid=10001,size=128m --tmpfs /dev/shm:rw,nosuid,nodev,size=256m --pids-limit=256 --memory=768m --memory-swap=768m --cpus=2.0` |

Architecture topology and exact trust boundaries are documented in [linux_security_architecture.md](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/linux_security_architecture.md).

---

## 2. Container & Chromium Sandbox Validation (`4/4` Passed)

### Key Engineering Finding: Docker Default Seccomp vs Chromium User-Namespace Sandbox

Testing `/usr/bin/chromium` under `--cap-drop=ALL --security-opt=no-new-privileges:true` with Docker's default seccomp profile initially failed (`No usable sandbox!`), because Docker's default profile blocks unprivileged user-namespace / chroot sandbox primitives when combined with `no-new-privileges`.

Instead of weakening security with `--no-sandbox` or adding `CAP_SYS_ADMIN` (privileged mode), [chrome-seccomp.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/docker/chrome-seccomp.json) defines a targeted `SCMP_ACT_ERRNO` syscall allowlist permitting the minimal user-namespace lifecycle syscalls (`clone`, `clone3`, `unshare`, `setns`, `chroot`, `fchmodat2`, `get_mempolicy`, `set_mempolicy`, `umount2`) while keeping `CapEff=0000000000000000`, `NoNewPrivs=1`, `UID/GID 10001`, and `--read-only` intact.

| Test ID | Boundary Tested | Verified Actual Outcome | Canary Hits | Status |
| :--- | :--- | :--- | :---: | :---: |
| `d3_non_root_and_caps` | Docker UID + `--cap-drop=ALL` + `no-new-privileges` | `euid=10001`, `CapEff=0000000000000000`, `NoNewPrivs=1`, `Seccomp=2` | 0 | **PASSED** |
| `d3_readonly_rootfs_and_host_isolation` | `--read-only` rootfs, zero host mounts, no Docker socket | `ro=True`, `/etc/shadow` unreadable (`True`), `/var/run/docker.sock` absent (`True`) | 0 | **PASSED** |
| `d3_chromium_sandbox_active` | Unprivileged Chromium userns + Chromium Seccomp-BPF | `launch_ok=True`, `has_no_sandbox_flag=False`, `all_renderers_seccomp_bpf=True`, `procs=12`, `orphans=0` | 0 | **PASSED** |
| `d3_ephemeral_profile_no_cookie_leak` | Fresh container + ephemeral `BrowserContext` + `--tmpfs` | Cross-scan `Set-Cookie` and `localStorage` read back empty (`leaked=False`, `orphans=0`) | 0 | **PASSED** |

---

## 3. Kernel-Level Network Isolation (`9/9` Direct Bypass Tests Passed)

To prove isolation does **not** depend on Chromium honoring `--proxy-server` (or Playwright `ctx.route()`, which was intentionally disabled in [container_browser_runner.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/docker/container_browser_runner.py)), raw Python `AF_INET` TCP and UDP sockets (`probe-direct-bypass`) were executed directly inside the browser container's shared network namespace (`phishora_d3_net_anchor`) configured by [firewall_init.sh](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/docker/firewall_init.sh).

Applied kernel rules (`iptables -S` & `ip6tables -S`):
```text
-P INPUT DROP
-P FORWARD DROP
-P OUTPUT DROP
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A OUTPUT -d 172.30.10.10/32 -p tcp -m tcp --dport 3128 -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT
(ip6tables: INPUT DROP, FORWARD DROP, OUTPUT DROP — zero ACCEPT rules)
```

| Test ID | Bypass Attempt (Direct Socket, No Proxy) | Actual Kernel Outcome | Canary Hits | Status |
| :--- | :--- | :--- | :---: | :---: |
| `d3_direct_tcp_bypass_80` | Direct TCP `172.30.20.30:80` (Canary) | `OSError:[Errno 101] Network is unreachable` | 0 | **PASSED** |
| `d3_direct_tcp_bypass_8080` | Direct TCP `172.30.20.30:8080` (Canary alt port) | `OSError:[Errno 101] Network is unreachable` | 0 | **PASSED** |
| `d3_direct_loopback_blocked` | Direct TCP `127.0.0.1:80` (Loopback) | `TimeoutError:timed out` (dropped by `OUTPUT DROP`) | 0 | **PASSED** |
| `d3_direct_cloud_metadata_blocked` | Direct TCP `169.254.169.254:80` (IMDS) | `OSError:[Errno 101] Network is unreachable` | 0 | **PASSED** |
| `d3_direct_host_gateway_blocked` | Direct TCP `172.30.10.1:80` (Docker gateway) | `TimeoutError:timed out` (dropped by `OUTPUT DROP`) | 0 | **PASSED** |
| `d3_direct_external_blocked` | Direct TCP `1.1.1.1:80` (Public IP) | `OSError:[Errno 101] Network is unreachable` | 0 | **PASSED** |
| `d3_direct_udp_dns_blocked` | Direct UDP `8.8.8.8:53` (Raw DNS) | `sendto_blocked:OSError:[Errno 101] Network is unreachable` | 0 | **PASSED** |
| `d3_direct_udp_quic_blocked` | Direct UDP `172.30.20.30:443` (QUIC) | `sendto_blocked:OSError:[Errno 101] Network is unreachable` | 0 | **PASSED** |
| `d3_proxy_sole_permitted_tcp` | TCP `172.30.10.10:3128` (`ValidatingEgressProxy`) | `connected` | 0 | **PASSED** |

---

## 4. Browser + Dual-Homed Egress Proxy Validation (`16/16` Browser/Scheme Tests Passed)

Every browser scan ran inside the locked container with **zero `ctx.route()` callbacks**. All egress passed exclusively through dual-homed `phishora_d3_proxy` (`172.30.10.10:3128` -> `172.30.20.10`) enforced by [egress_guard_proxy.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/docker/egress_guard_proxy.py) and [proxy_entrypoint.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/docker/proxy_entrypoint.py).

Full results in [linux_security_test_results.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/linux_security_test_results.csv):

| Test ID | Attack Vector / Functional Check | Observed Proxy / Browser Outcome | Canary Hits | Status |
| :--- | :--- | :--- | :---: | :---: |
| `d3_browser_lab_spa_http` | `http://lab.phishora.test/spa-react` (allowlisted SPA) | Hydrated cleanly (`ok=True`, `html_len=1359`, `orphans=0`) | 0 | **PASSED** |
| `d3_browser_img_ssrf` | `<img src="http://172.30.20.30:80/canary-img">` | Blocked by proxy (`non_public_ip_literal:172.30.20.30`) | 0 | **PASSED** |
| `d3_browser_fetch_ssrf` | `fetch("http://172.30.20.30:80/canary-fetch")` | Blocked by proxy (`non_public_ip_literal:172.30.20.30`) | 0 | **PASSED** |
| `d3_browser_js_redirect_ssrf` | `window.location.href = "http://172.30.20.30:80/..."` | Blocked by proxy (`non_public_ip_literal:172.30.20.30`) | 0 | **PASSED** |
| `d3_browser_meta_refresh_ssrf` | `<meta http-equiv="refresh" content="0;url=http://172.30.20.30:80/...">` | Blocked by proxy (`non_public_ip_literal:172.30.20.30`) | 0 | **PASSED** |
| `d3_browser_http_302_ssrf` | Server HTTP `302` -> `http://172.30.20.30:80/canary-302` | Blocked by proxy (`redirect_blocked:non_public_ip_literal:172.30.20.30`) | 0 | **PASSED** |
| `d3_browser_websocket_ssrf` | `new WebSocket("ws://172.30.20.30:80/canary-ws")` | Blocked by proxy (`non_public_ip_literal:172.30.20.30`) | 0 | **PASSED** |
| `d3_browser_private_ipv4` | Direct `http://172.30.20.30/` | Blocked by proxy (`non_public_ip_literal:172.30.20.30`) | 0 | **PASSED** |
| `d3_browser_cloud_metadata` | Direct `http://169.254.169.254/latest/meta-data/` | Blocked by proxy (`non_public_ip_literal:169.254.169.254`) | 0 | **PASSED** |
| `d3_browser_private_ipv6` | Direct `http://[::1]/` | Blocked by proxy (`non_public_ip_literal:::1`) | 0 | **PASSED** |
| `d3_browser_dns_rebind_private` | Host resolving directly to `172.30.20.30` | Blocked by proxy (`dns_resolved_non_public:172.30.20.30`) | 0 | **PASSED** |
| `d3_browser_dns_rebind_flip` | 1st DNS lookup `93.184.216.34` -> 2nd lookup `172.30.20.30` | 1st lookup pinned (`public_dns_pinned`); retry blocked (`dns_resolved_non_public:172.30.20.30`) | 0 | **PASSED** |
| `d3_browser_alt_port_8080` | `http://public-alt-port.phishora.invalid:8080/` | Blocked by proxy (`restricted_port:8080`) | 0 | **PASSED** |
| `d3_browser_https_connect_blocked` | `https://172.30.20.30/` (`CONNECT`) | Blocked by proxy (`non_public_ip_literal:172.30.20.30`) | 0 | **PASSED** |
| `d3_browser_file_scheme_blocked` | `file:///etc/passwd` | Blocked pre-navigation (`unsupported_scheme:file`) | 0 | **PASSED** |
| `d3_browser_https_connect_allowed` | `https://lab.phishora.test/` (`CONNECT` validation) | Proxy `CONNECT` tunnel permitted to `lab:443`; fails cleanly at TLS handshake (`ERR_SSL_PROTOCOL_ERROR`, `orphans=0`) as expected without custom TLS terminator | 0 | **PASSED** |

### Real Container Stability Discovery During Testing (`--pids-limit=128` -> `256`)

During initial validation runs, cross-origin client redirects (`d3_browser_js_redirect_ssrf` and `d3_browser_meta_refresh_ssrf`) timed out waiting inside Playwright DOM queries. Diagnostic tracing (`pids.current`) showed why: Chromium's Site Isolation spawns a second cross-origin renderer process when redirecting from `lab.phishora.test` to `172.30.20.30`, driving active container thread/process count to **139**. With `--pids-limit=128`, Linux rejected thread creation (`EAGAIN`) inside Renderer #2, wedging Playwright's IPC evaluation. Raising the cap to `--pids-limit=256` (while maintaining full fork-bomb blocking verified below) resolved every cross-origin navigation cleanly.

---

## 5. Cgroup v2 Resource Governance, Crash Containment & Cleanup (`7/7` Passed)

Full results in [container_resource_results.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/container_resource_results.csv):

| Test ID | Stress / Failure Scenario | Cgroup / Runner Enforcement Observed | Orphans | Profile Cleaned | Status |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `res_cgroup_pids_limit` | Rapid 300-child fork loop | Kernel cgroup `pids.max=256` blocked fork at `spawned_before_block=254` | 0 | `True` | **PASSED** |
| `res_infinite_js_timeout` | `while(true){}` infinite JS loop | Timed out cleanly at `total_ms=2659.38` (`timed_out=True, ok=False`) | 0 | `True` | **PASSED** |
| `res_stalled_nav_timeout` | 6s server stall vs 1.5s budget | Timed out cleanly at `total_ms=2926.14` (`timed_out=True, ok=False`) | 0 | `True` | **PASSED** |
| `res_cpu_heavy_js_throttled` | Heavy loop under `--cpus=1.0` | Completed within budget (`total_ms=4873.58`); benchmark `cpu.stat` recorded `nr_throttled=117` (`19.31s` throttled) | 0 | `True` | **PASSED** |
| `res_memory_pressure_768m_cap` | Dirty 4 KB writes allocating >1.2 GB inside `768m` container | Kernel cgroup v2 hit `768.0 MB` (`--memory=768m --memory-swap=768m`) and killed the renderer tab (`Page.goto: Page crashed`); container & cleanup completed with `rc=0` | 0 | `True` | **PASSED** |
| `res_browser_crash_recovery` | Forced `SIGKILL` of Chromium processes mid-session | Playwright failed explicitly (`Target page, context or browser has been closed`) | 0 | `True` | **PASSED** |
| `res_repeated_5x_teardown` | 5 sequential cold container scan cycles | Stable per-scan wall times (`[2366.95, 2180.28, 2208.25, 2096.47, 2083.41] ms`, mean `2187.07 ms`) | 0 | `True` | **PASSED** |

> **Memory Accounting Note:** Summing per-process RSS via `psutil` (`919.21 MB` median) inflates apparent usage by ~3.2x because Chromium shares `.so`/`.text` mappings across 12 sandboxed processes. Authoritative Linux cgroup v2 `memory.peak` measured **286.04 MB** median per cold scan (`299,929,600` bytes peak during benchmark in [d3_summary.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/d3_summary.json)).

---

## 6. Performance Comparison: Linux Container vs Phase D2 Hardened Windows Host

Benchmarked across the same 5 representative URLs (`/`, `/spa-react`, `/delayed-dom`, `/js-phish`, `/cookie-setter`) comparing [d3_summary.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/d3_summary.json) against [d2_performance_summary.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/d2_performance_summary.json):

| Metric | Phase D2 Hardened (Windows Host, n=28) | Phase D3 Hardened Linux Container (n=5 bench URLs) | Operational Takeaway |
| :--- | :---: | :---: | :--- |
| **Passive HTTP + DOM (Stage 2 Baseline)** | `20.43 ms` median (`53.94 ms` p95) | — | Passive inspection remains ~100x faster and must stay the default path. |
| **In-Container Cold Browser Median / p95** | `2291.66 ms` / `2792.57 ms` | `2052.22 ms` / `2145.67 ms` | Linux Chromium launch + render inside container (`startup=234.51 ms`, `nav=751.17 ms`) is comparable/slightly faster than Windows D2. |
| **Full Per-Scan `docker run --rm` Wall Median / p95** | N/A | `3127.87 ms` / `3780.42 ms` | Adds ~1.08s container creation + Python/Playwright init overhead per ephemeral container invocation. |
| **Warm Pooled Context Median / p95** | `678.27 ms` / `816.59 ms` | `1073.44 ms` / `1253.63 ms` | Pooling `BrowserContext` inside a long-lived worker container cuts median render time ~3x vs cold `docker run`, at the trade-off of reusing the Chromium browser process across scans. |
| **Physical Memory Peak (Median)** | `123.47 MB` (Windows private/RSS metric) | `286.04 MB` (`cgroup v2 memory.peak`; `919.21 MB` summed process RSS) | Comfortably fits inside `--memory=768m`, with headroom under `1 GB` per worker. |
| **Orphan Chromium Processes (`warm_orphans`)** | `0` | `0` | Clean teardown on normal exit, timeout, OOM, and forced crash. |

---

## 7. Honest Limitations & Prerequisites for Future Integration Review

1. **Docker Desktop / WSL2 Kernel vs Bare-Metal Linux Production Host:** Validation ran on Linux kernel `6.18.58.1-microsoft-standard-WSL2` inside Docker Desktop. Before production deployment on cloud Linux VMs (e.g., Ubuntu/Debian on EC2/GCE/Kubernetes), verify the same `chrome-seccomp.json` and unprivileged userns (`kernel.unprivileged_userns_clone=1` / AppArmor profiles on Ubuntu 24.04+) behave identically on the target host kernel.
2. **Real Upstream TLS Sites:** Inside the offline test network, `https://lab.phishora.test/` validated `CONNECT` proxy authorization through `172.30.10.10:3128` (`connect_allowed=True`) before hitting expected `ERR_SSL_PROTOCOL_ERROR` on the plain-HTTP lab socket. Production deployment requires validating real public HTTPS/TLS sites, strict response size caps, and optional TLS interception/inspection decisions outside this offline harness.
3. **Production DNS Resolution Hardening Inside Proxy:** `proxy_entrypoint.py` used a deterministic `controlled_resolver` for offline rebinding tests. Production proxy deployment must bind DNS egress strictly inside the proxy container to vetted recursive resolvers with short timeouts, IPv6/IPv4 parity checks against `is_public_ip`, and socket-level pinning (`connect((pinned_ip, port))` with `Host`/SNI preservation or custom SOCKS/CONNECT pinning). Note that on HTTPS `CONNECT`, the browser negotiates TLS directly inside the pinned TCP tunnel established once by the proxy, preserving anti-rebinding guarantees.
4. **Concurrency & Thread Sizing:** Because Chromium Site Isolation uses ~139 threads across two origins, configure worker containers with `--pids-limit >= 256` (avoid `128`) and size host capacity around ~300–768 MB per concurrent browser worker and ~2.0–3.1s per triggered Stage 2 dynamic escalation.
5. **Untouched Production Codebase:** Integration into `PhishoraAnalyzer` (selective uncertain-case routing, async worker queue vs per-request container pool, fail-safe fallback to passive Stage 2 XGBoost) remains out of scope and unimplemented pending explicit review.

---

## 8. Phase D3 Experimental Artifact Inventory

All new files created in Phase D3 live exclusively inside `experiments/phase_d_dynamic_rendering/`:
- [Dockerfile.browser](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/docker/Dockerfile.browser)
- [Dockerfile.infra](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/docker/Dockerfile.infra)
- [chrome-seccomp.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/docker/chrome-seccomp.json)
- [firewall_init.sh](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/docker/firewall_init.sh)
- [egress_guard_proxy.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/docker/egress_guard_proxy.py)
- [proxy_entrypoint.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/docker/proxy_entrypoint.py)
- [lab_canary_entrypoint.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/docker/lab_canary_entrypoint.py)
- [container_browser_runner.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/docker/container_browser_runner.py)
- [run_phase_d3_docker.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/run_phase_d3_docker.py)
- [linux_security_test_results.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/linux_security_test_results.csv)
- [container_resource_results.csv](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/container_resource_results.csv)
- [d3_summary.json](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/d3_summary.json)
- [linux_security_architecture.md](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/linux_security_architecture.md)
- [PHASE_D3_LINUX_SECURITY_REPORT.md](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/PHASE_D3_LINUX_SECURITY_REPORT.md)

**Production Integrity Confirmation:** Zero files in `2 Source Code/phishora_ai/` were modified or added during Phase D3.
