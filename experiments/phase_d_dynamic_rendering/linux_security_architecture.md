# Phase D3 Linux Container Security Architecture (Experimental)

> **Scope Notice:** This document describes the isolated research-only container validation architecture under `experiments/phase_d_dynamic_rendering/`. Dynamic browser rendering is **NOT** integrated into the Phishora AI production pipeline (`2 Source Code/phishora_ai/`).

---

## 1. Network & Container Topology

```mermaid
flowchart LR
    subgraph isoNet["Docker Network: phishora_d3_isolated (--internal, 172.30.10.0/24)"]
        subgraph netns["Shared Browser Network Namespace"]
            ANCHOR["phishora_d3_net_anchor (172.30.10.50)<br/>NET_ADMIN init: default DROP iptables/ip6tables<br/>Sole ALLOW: TCP dst 172.30.10.10:3128"]
            BROWSER["phishora-d3-browser (--network=container:net_anchor)<br/>UID/GID 10001, --cap-drop=ALL, no-new-privileges<br/>--read-only, seccomp=chrome-seccomp.json<br/>Chromium + userns + seccomp-BPF"]
            BROWSER --- ANCHOR
        end
        PROXY_IN["phishora_d3_proxy<br/>eth0: 172.30.10.10:3128<br/>ValidatingEgressProxy"]
        ANCHOR -->|"Allowed TCP/3128 only"| PROXY_IN
    end

    subgraph upNet["Docker Network: phishora_d3_upstream (--internal, 172.30.20.0/24)"]
        PROXY_OUT["phishora_d3_proxy<br/>eth1: 172.30.20.10"]
        LAB["phishora_d3_lab (172.30.20.20)<br/>Controlled Lab Targets<br/>Ports: 80, 443"]
        CANARY["phishora_d3_canary (172.30.20.30)<br/>Canary Trap Target<br/>Ports: 80, 443, 8080"]
        PROXY_IN --- PROXY_OUT
        PROXY_OUT -->|"Allowed: lab_host_routes<br/>or validated public IP + pinned socket"| LAB
        PROXY_OUT -."Blocked (403/502): private/link-local IPs,<br/>DNS rebinding, bad ports, unsafe redirects".-> CANARY
    end
```

---

## 2. Layered Defense-in-Depth Boundaries

| Layer | Component / Control | Exact Configuration | Enforced Threat Mitigation |
| :--- | :--- | :--- | :--- |
| **Layer 1: Process Identity & Capabilities** | Non-root user + capability drop | `USER 10001:10001`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true` | Prevents privilege escalation (`CapEff=0000000000000000`, `NoNewPrivs=1`, unreadable `/etc/shadow`). |
| **Layer 2: Filesystem Isolation** | Read-only rootfs + restricted tmpfs | `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m`, `--tmpfs /home/browser:rw,noexec,nosuid,nodev,uid=10001,gid=10001,size=128m`, `--tmpfs /dev/shm:rw,nosuid,nodev,size=256m`, no host mounts, no `docker.sock` | Prevents persistent malware writes, executable drops in `/tmp`, host secret access, and container escape via Docker socket. |
| **Layer 3: Container Syscall Filtering** | Explicit seccomp allowlist | `--security-opt seccomp=docker/chrome-seccomp.json` (`defaultAction: SCMP_ACT_ERRNO`) | Blocks dangerous kernel syscalls while explicitly permitting unprivileged user-namespace primitives (`clone`, `clone3`, `unshare`, `setns`, `chroot`) required for Chromium's internal sandbox without `CAP_SYS_ADMIN`. |
| **Layer 4: Chromium Internal Sandbox** | Unprivileged userns + Seccomp-BPF | `chromium_sandbox=True`, NO `--no-sandbox` flag | All renderer and utility processes run inside Chromium's multi-process sandbox (`Seccomp=2`, `NoNewPrivs=1`, `UID=10001`). |
| **Layer 5: Kernel Network Namespace Firewall** | Shared netns anchor (`phishora_d3_net_anchor`) | `iptables` & `ip6tables` default policy `DROP` on `INPUT`/`FORWARD`/`OUTPUT`; only `ESTABLISHED,RELATED` and `OUTPUT -d 172.30.10.10 -p tcp --dport 3128 -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT` | Kernel-level block against direct TCP/UDP bypass, direct loopback (`127.0.0.1`/`::1`) dialing, cloud IMDS (`169.254.169.254`), host gateway access, raw UDP DNS (`53`), QUIC (`443`), and IPv6 traffic — independent of `--proxy-server` flags. |
| **Layer 6: Dual-Homed Network Segmentation** | `--internal` Docker bridges | `phishora_d3_isolated` (`172.30.10.0/24`) has no internet gateway and no direct L2 route to `172.30.20.0/24`; only dual-homed `phishora_d3_proxy` bridges both networks | Even without iptables, browser containers have no kernel route to `phishora_d3_canary` (`172.30.20.30`) or external networks. |
| **Layer 7: Validating Egress Proxy** | `ValidatingEgressProxy` (`172.30.10.10:3128`) | Ports `{80, 443}` only, literal IP validation (`is_public_ip`), single-resolution DNS pinning, redirect hop validation (`allow_redirects=False` manual re-validation), `CONNECT` & WebSocket upgrade validation | Blocks non-public IPs (RFC1918, loopback IPv4/IPv6, IMDS `169.254.169.254`), DNS rebinding, alternate ports (`8080`), HTTP `302` internal redirects, JS/meta redirects, and WebSocket SSRF — verified **without** Playwright `ctx.route()`. |
| **Layer 8: Kernel Cgroup v2 Resource Limits** | Container + per-scan budgets | `--pids-limit=256`, `--memory=768m`, `--memory-swap=768m`, `--cpus=2.0`, `--init`, fresh container per scan (`--rm`) | Bounds fork bombs (`pids.max=256`), CPU loops (`cpu.stat` throttling), physical memory exhaustion (kernel/tab OOM containment at 768 MB), and eliminates persistent cookies/storage and zombie processes. |

---

## 3. Authoritative Kernel Rules Applied Inside Browser Network Namespace

Executed by [firewall_init.sh](file:///C:/Users/Madhu/Documents/PHISHORA/experiments/phase_d_dynamic_rendering/docker/firewall_init.sh) inside `phishora_d3_net_anchor`:

```text
=== IPv4 iptables rules ===
-P INPUT DROP
-P FORWARD DROP
-P OUTPUT DROP
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A OUTPUT -d 172.30.10.10/32 -p tcp -m tcp --dport 3128 -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT
=== IPv6 ip6tables rules ===
-P INPUT DROP
-P FORWARD DROP
-P OUTPUT DROP
```
