# Phishora AI — Phase D2 Hardened Dynamic Rendering Security Architecture

**Status:** Research & Evaluation Artifact (`experiments/phase_d_dynamic_rendering/` — **not integrated into production**)

---

## 1. Defense-in-Depth Control Layers

| Layer | Component | Enforced Controls | Actual Enforcement Boundary |
| --- | --- | --- | --- |
| **1. Input & Scheme Gate** | `hardened_renderer.validate_navigation_url` & `render_html_bounded` | Allows `http://` & `https://` URLs only; rejects `file://`, `chrome://`, `data:`, `javascript:`, `ws://`; enforces `MAX_HTML_BYTES = 2 MiB`; writes/validates temp input instead of CLI args; **never silently falls back on error** | Python controller (pre-browser) |
| **2. Browser Sandbox & Profile Isolation** | Playwright Chromium (`chromium_sandbox=True`) | **`--no-sandbox` removed**; ephemeral incognito `BrowserContext` per scan (`accept_downloads=False`, `service_workers="block"`, `ignore_https_errors=False`); `--disable-background-networking`, `--disable-sync`, `--disable-extensions`, `--no-first-run` | Chromium multi-process OS sandbox (user-mode/Win32 token + site isolation) |
| **3. Out-of-Process Egress Validation** | [egress_guard_proxy.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/egress_guard_proxy.py) (`ValidatingEgressProxy`) | Validates every HTTP request, `CONNECT` tunnel, `Upgrade: websocket` handshake, and `3xx Location:` header; enforces port allowlist (`{80, 443}` default); blocks loopback, RFC1918, CGNAT `100.64.0.0/10`, link-local/cloud metadata (`169.254.0.0/16`), IPv4-mapped IPv6, multicast, reserved; single-shot DNS lookup + direct IP-pinned `socket.create_connection` | **External Python proxy process/socket layer** (independent of Playwright `ctx.route`) |
| **4. Chromium Routing Hardening** | `_build_chrome_args()` in [hardened_renderer.py](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/hardened_renderer.py) | `--proxy-server`, `--proxy-bypass-list=<-loopback>` (forces loopback through proxy), `--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"` (disables browser direct DNS), `--disable-quic`, `--webrtc-ip-handling-policy=disable_non_proxied_udp` | **Chromium network-service flag configuration** (user-space; **not** a kernel firewall) |
| **5. Kernel Process & Resource Caps** | `WindowsJobGuard` (`CreateJobObjectW` + `SetInformationJobObject`) | `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (`0x2000`), `JobMemoryLimit = 1024 MiB`, `ActiveProcessLimit = 32`, recursive `psutil` cleanup fallback, wall-clock navigation/settle timeouts (`1.5–5.0 s`) | **Windows Kernel Job Object** (`0` orphaned child PIDs on timeouts/crashes) |

---

## 2. Explicit Boundary Limitations (Windows Host vs. Target Linux Sidecar)

1. **Flag-Based Proxy Routing Is Not a Kernel Network Firewall:**  
   On this Windows audit host (Docker daemon unavailable; WSL2 lacks Chromium/`iptables`), forcing Chrome to route via `ValidatingEgressProxy` depends on Chromium honoring `--proxy-server`, `--proxy-bypass-list=<-loopback>`, and `--host-resolver-rules`. While `21/21` canary probes confirmed `0` connections bypassed the proxy during normal execution (even with Playwright `ctx.route` disabled), **a memory-corruption exploit inside Chromium's Network Service could issue raw OS TCP/UDP sockets directly unless constrained by a kernel firewall**.
2. **Required Production Linux Boundary (Future Phase D3 Target):**  
   Before production deployment inside [Dockerfile](file:///C:/Users/Madhu/Documents/PHISHORA/2%20Source%20Code/phishora_ai/Dockerfile) / cloud infrastructure:
   - Run the Chromium renderer inside an **isolated Linux container / network namespace** where default egress is `DROP` via `nftables`/`iptables`, permitting **only** loopback/veth TCP connections to the external `ValidatingEgressProxy` container/host.
   - Verify container Linux seccomp + unprivileged user-namespace configuration keeps Chromium's sandbox active (`--no-sandbox` permanently disallowed).
   - Isolate renderer workers behind a capped semaphore/RPC queue separate from Flask/Gunicorn web workers.
