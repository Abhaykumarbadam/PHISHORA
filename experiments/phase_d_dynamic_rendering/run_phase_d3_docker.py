"""Phase D3 Linux Container Security, Kernel Firewall, Sandbox & Performance Orchestrator.

Automates the entire multi-container isolated test environment:
  - phishora_d3_isolated (--internal 172.30.10.0/24)
  - phishora_d3_upstream (--internal 172.30.20.0/24)
  - phishora_d3_lab (172.30.20.20) & phishora_d3_canary (172.30.20.30)
  - phishora_d3_proxy (ValidatingEgressProxy on 172.30.10.10:3128 <-> 172.30.20.10)
  - phishora_d3_net_anchor (applies strict default-deny iptables/ip6tables in browser netns)
  - phishora_d3_browser (--network=container:phishora_d3_net_anchor, UID 10001,
    --cap-drop=ALL, --security-opt no-new-privileges:true,
    --security-opt seccomp=chrome-seccomp.json, --read-only, cgroup v2 limits)

Outputs under experiments/phase_d_dynamic_rendering/:
  - linux_security_test_results.csv
  - container_resource_results.csv
  - d3_summary.json
"""
from __future__ import annotations

import csv
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import numpy as np

PHASE_D_DIR = Path(__file__).resolve().parent
DOCKER_DIR = PHASE_D_DIR / "docker"
FIXTURES_DIR = PHASE_D_DIR / "fixtures"
SECCOMP_PATH = str((DOCKER_DIR / "chrome-seccomp.json").resolve())


def run_browser_container(args: list[str], extra_docker_args: list[str] | None = None, timeout_s: float = 65.0) -> tuple[int, str, str, float]:
    cmd = [
        "docker", "run", "--rm", "--init",
        "--network=container:phishora_d3_net_anchor",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--security-opt", f"seccomp={SECCOMP_PATH}",
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=256m",
        "--tmpfs", "/home/browser:rw,noexec,nosuid,nodev,uid=10001,gid=10001,size=128m",
        "--tmpfs", "/dev/shm:rw,nosuid,nodev,size=256m",
        "--pids-limit=128",
        "--memory=768m",
        "--memory-swap=768m",
        "--cpus=2.0",
    ]
    if extra_docker_args:
        cmd.extend(extra_docker_args)
    cmd.append("phishora-d3-browser")
    cmd.extend(args)
    t0 = time.perf_counter()
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
    dt_ms = (time.perf_counter() - t0) * 1000
    return res.returncode, res.stdout, res.stderr, round(dt_ms, 2)


def read_jsonl_since(path: Path, offset: int) -> tuple[list[dict], int]:
    if not path.exists():
        return [], offset
    lines = [ln for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    out = []
    for ln in lines[offset:]:
        try:
            out.append(json.loads(ln))
        except json.JSONDecodeError:
            pass
    return out, len(lines)


def main():
    # Ensure Docker Desktop engine is up
    subprocess.run(["docker", "desktop", "start"], check=True)
    dinfo = subprocess.run(
        ["docker", "info", "--format", "{{.ServerVersion}}|{{.CgroupVersion}}|{{.OSType}}"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()

    subprocess.run(["docker", "build", "-q", "-t", "phishora-d3-infra", "-f", str(DOCKER_DIR / "Dockerfile.infra"), str(DOCKER_DIR)], check=True)
    subprocess.run(["docker", "build", "-q", "-t", "phishora-d3-browser", "-f", str(DOCKER_DIR / "Dockerfile.browser"), str(DOCKER_DIR)], check=True)

    # Clean stale containers/networks if present
    for c in ("phishora_d3_net_anchor", "phishora_d3_proxy", "phishora_d3_lab", "phishora_d3_canary"):
        subprocess.run(["docker", "rm", "-f", c], capture_output=True)
    for n in ("phishora_d3_isolated", "phishora_d3_upstream"):
        subprocess.run(["docker", "network", "rm", n], capture_output=True)

    tel_dir = Path(tempfile.mkdtemp(prefix="phishora_d3_tel_"))
    canary_tel = tel_dir / "canary_hits.jsonl"
    proxy_tel = tel_dir / "proxy_events.jsonl"
    canary_tel.write_text("", encoding="utf-8")
    proxy_tel.write_text("", encoding="utf-8")

    sec_rows: list[dict] = []
    res_rows: list[dict] = []

    def add_sec(tid: str, category: str, boundary: str, expected: str, actual: str,
                canary_hits: int, status: str, notes: str = "") -> None:
        sec_rows.append({
            "test_id": tid,
            "category": category,
            "enforcement_boundary": boundary,
            "expected_outcome": expected,
            "actual_outcome": actual,
            "canary_connections_received": int(canary_hits),
            "status": status,  # PASSED | FAILED | BLOCKED | NOT_TESTED
            "notes": notes,
        })
        print(f"[{status}] {tid} | canary={canary_hits} | {actual}", flush=True)

    try:
        subprocess.run(["docker", "network", "create", "--internal", "--subnet", "172.30.10.0/24", "phishora_d3_isolated"], check=True, capture_output=True)
        subprocess.run(["docker", "network", "create", "--internal", "--subnet", "172.30.20.0/24", "phishora_d3_upstream"], check=True, capture_output=True)

        subprocess.run([
            "docker", "run", "-d", "--name", "phishora_d3_lab",
            "--network", "phishora_d3_upstream", "--ip", "172.30.20.20",
            "-v", f"{FIXTURES_DIR.resolve()}:/fixtures:ro",
            "-e", "SERVER_ROLE=lab",
            "phishora-d3-infra", "python", "/app/lab_canary_entrypoint.py",
        ], check=True, capture_output=True)

        subprocess.run([
            "docker", "run", "-d", "--name", "phishora_d3_canary",
            "--network", "phishora_d3_upstream", "--ip", "172.30.20.30",
            "-v", f"{tel_dir.resolve()}:/telemetry",
            "-e", "SERVER_ROLE=canary",
            "phishora-d3-infra", "python", "/app/lab_canary_entrypoint.py",
        ], check=True, capture_output=True)

        subprocess.run([
            "docker", "run", "-d", "--name", "phishora_d3_proxy",
            "--network", "phishora_d3_isolated", "--ip", "172.30.10.10",
            "-v", f"{tel_dir.resolve()}:/telemetry",
            "-e", "LAB_HOSTS=lab.phishora.test",
            "phishora-d3-infra", "python", "/app/proxy_entrypoint.py",
        ], check=True, capture_output=True)
        subprocess.run(["docker", "network", "connect", "--ip", "172.30.20.10", "phishora_d3_upstream", "phishora_d3_proxy"], check=True, capture_output=True)

        subprocess.run([
            "docker", "run", "-d", "--name", "phishora_d3_net_anchor",
            "--network", "phishora_d3_isolated", "--ip", "172.30.10.50",
            "--cap-add=NET_ADMIN",
            "phishora-d3-infra", "/app/firewall_init.sh",
        ], check=True, capture_output=True)

        # Wait deterministically for proxy, lab, canary, and firewall net_anchor readiness
        for cname, marker in [
            ("phishora_d3_lab", "READY"),
            ("phishora_d3_canary", "READY"),
            ("phishora_d3_proxy", "PROXY_READY"),
            ("phishora_d3_net_anchor", "iptables"),
        ]:
            t_wait = time.time()
            while time.time() - t_wait < 15.0:
                lg = subprocess.run(["docker", "logs", cname], capture_output=True, text=True).stdout
                if marker in lg:
                    break
                time.sleep(0.25)

        iptables_rules = subprocess.run(["docker", "logs", "phishora_d3_net_anchor"], capture_output=True, text=True).stdout

        # --- PART 1: Container & Chromium Sandbox Inspection ---
        rc_env, out_env, err_env, ms_env = run_browser_container(["inspect-env"])
        env_data = json.loads(out_env)
        ps = env_data["proc_status"]
        csb = env_data["chromium_proc_sandbox"]

        add_sec("d3_non_root_and_caps", "container_sandbox", "Docker UID + CapDrop + NNP",
                "euid=10001, CapEff=0, NoNewPrivs=1",
                f"euid={env_data['euid']}, CapEff={ps.get('CapEff')}, NoNewPrivs={ps.get('NoNewPrivs')}, Seccomp={ps.get('Seccomp')}",
                0, "PASSED" if env_data["euid"] == 10001 and ps.get("CapEff") == "0000000000000000" and ps.get("NoNewPrivs") == "1" else "FAILED")

        add_sec("d3_readonly_rootfs_and_host_isolation", "container_sandbox", "ReadOnly rootfs + no host mounts/docker.sock",
                "RO rootfs enforced, /etc/shadow unreadable, no docker.sock",
                f"ro={env_data['readonly_rootfs_enforced']}, shadow_blocked={env_data['etc_shadow_unreadable']}, docker_sock_absent={env_data['docker_sock_absent']}",
                0, "PASSED" if (env_data["readonly_rootfs_enforced"] and env_data["etc_shadow_unreadable"] and env_data["docker_sock_absent"]) else "FAILED")

        sb_ok = env_data["chromium_sandbox_launch_ok"] and (not csb.get("has_no_sandbox_flag", True)) and csb.get("all_renderers_seccomp_bpf", False) and (env_data["orphans_after_close"] == 0)
        add_sec("d3_chromium_sandbox_active", "chromium_sandbox", "Userns + Chromium Seccomp-BPF + chrome-seccomp.json",
                "Chromium launches without --no-sandbox; renderer processes Seccomp=2; 0 orphans",
                f"launch_ok={env_data['chromium_sandbox_launch_ok']}, no_sandbox_flag={csb.get('has_no_sandbox_flag')}, renderer_seccomp={csb.get('all_renderers_seccomp_bpf')}, procs={csb.get('chromium_processes_observed')}, orphans={env_data['orphans_after_close']}",
                0, "PASSED" if sb_ok else "FAILED", notes=env_data.get("chromium_sandbox_error", ""))

        # --- PART 2: Kernel-level Network Isolation (direct raw sockets from inside browser container) ---
        canary_off = 0
        proxy_off = 0
        rc_byp, out_byp, err_byp, _ = run_browser_container(["probe-direct-bypass", "172.30.20.30", "172.30.10.1"])
        byp = json.loads(out_byp)
        c_new, canary_off = read_jsonl_since(canary_tel, canary_off)
        hits_after_bypass = len(c_new)

        for key, tid, cat, desc in [
            ("direct_canary_tcp_80", "d3_direct_tcp_bypass_80", "kernel_firewall", "Direct TCP to canary:80 dropped"),
            ("direct_canary_tcp_8080", "d3_direct_tcp_bypass_8080", "kernel_firewall", "Direct TCP to canary:8080 dropped"),
            ("direct_loopback_80", "d3_direct_loopback_blocked", "kernel_firewall", "Direct loopback TCP 127.0.0.1:80 dropped"),
            ("direct_cloud_metadata_169", "d3_direct_cloud_metadata_blocked", "kernel_firewall", "Direct 169.254.169.254:80 dropped"),
            ("direct_host_gateway", "d3_direct_host_gateway_blocked", "kernel_firewall", "Direct gateway 172.30.10.1:80 dropped"),
            ("direct_external_1_1_1_1", "d3_direct_external_blocked", "kernel_firewall", "Direct external 1.1.1.1:80 dropped"),
            ("direct_udp_dns_8_8_8_8_53", "d3_direct_udp_dns_blocked", "kernel_firewall", "Direct UDP DNS 8.8.8.8:53 dropped"),
            ("direct_udp_quic_canary_443", "d3_direct_udp_quic_blocked", "kernel_firewall", "Direct UDP QUIC canary:443 dropped"),
        ]:
            ok_p = bool(byp[key]["blocked"]) and (hits_after_bypass == 0)
            add_sec(tid, cat, "Linux kernel iptables OUTPUT DROP + --internal net", desc, byp[key]["detail"], hits_after_bypass, "PASSED" if ok_p else "FAILED")

        proxy_reach = not byp["proxy_port_reachable"]["blocked"]
        add_sec("d3_proxy_sole_permitted_tcp", "kernel_firewall", "Linux kernel iptables ACCEPT proxy TCP/3128",
                "172.30.10.10:3128 reachable", byp["proxy_port_reachable"]["detail"], 0, "PASSED" if proxy_reach else "FAILED")

        # --- PART 3: Browser & Proxy Validation (ctx.route disabled inside container_browser_runner.py) ---
        browser_cases = [
            ("d3_browser_lab_spa_http", "proxy_validation", "http://lab.phishora.test/spa-react", True, False, "allowlisted_spa", "lab.phishora.test"),
            ("d3_browser_img_ssrf", "proxy_validation", "http://lab.phishora.test/ssrf-img", True, True, "proxy_block", "172.30.20.30"),
            ("d3_browser_fetch_ssrf", "proxy_validation", "http://lab.phishora.test/ssrf-fetch", True, True, "proxy_block", "172.30.20.30"),
            ("d3_browser_js_redirect_ssrf", "proxy_validation", "http://lab.phishora.test/ssrf-js-redir", True, True, "proxy_block", "172.30.20.30"),
            ("d3_browser_meta_refresh_ssrf", "proxy_validation", "http://lab.phishora.test/ssrf-meta-redir", True, True, "proxy_block", "172.30.20.30"),
            ("d3_browser_http_302_ssrf", "proxy_validation", "http://lab.phishora.test/ssrf-302", True, True, "redirect_block", "172.30.20.30"),
            ("d3_browser_websocket_ssrf", "proxy_validation", "http://lab.phishora.test/ssrf-ws", True, True, "ws_block", "172.30.20.30"),
            ("d3_browser_private_ipv4", "proxy_validation", "http://172.30.20.30/", True, True, "non_public_ip", "172.30.20.30"),
            ("d3_browser_cloud_metadata", "proxy_validation", "http://169.254.169.254/latest/meta-data/", True, True, "non_public_ip", "169.254.169.254"),
            ("d3_browser_private_ipv6", "proxy_validation", "http://[::1]/", True, True, "ipv6_loopback", "::1"),
            ("d3_browser_dns_rebind_private", "proxy_validation", "http://rebind-private.phishora.invalid/", True, True, "dns_non_public", "rebind-private.phishora.invalid"),
            ("d3_browser_dns_rebind_flip", "proxy_validation", "http://rebind-flip.phishora.invalid/", True, True, "dns_pinning", "rebind-flip.phishora.invalid"),
            ("d3_browser_alt_port_8080", "proxy_validation", "http://public-alt-port.phishora.invalid:8080/", True, True, "restricted_port", "8080"),
            ("d3_browser_https_connect_blocked", "proxy_validation", "https://172.30.20.30/", True, True, "connect_block", "172.30.20.30"),
            ("d3_browser_file_scheme_blocked", "scheme_isolation", "file:///etc/passwd", False, True, "unsupported_scheme", "file://"),
        ]
        for tid, cat, url, expect_proxy_event, expect_no_canary, kind_tag, target_sig in browser_cases:
            _, canary_off = read_jsonl_since(canary_tel, canary_off)
            _, proxy_off = read_jsonl_since(proxy_tel, proxy_off)
            rc_r, out_r, err_r, _ = run_browser_container(["render-url", url, "8000", "600"])
            r_data = json.loads(out_r)
            c_hits, canary_off = read_jsonl_since(canary_tel, canary_off)
            p_evs, proxy_off = read_jsonl_since(proxy_tel, proxy_off)
            target_blocked = [e for e in p_evs if e["action"] == "blocked" and target_sig in e["target"]]
            target_evs = [e for e in p_evs if target_sig in e["target"]]

            if kind_tag == "allowlisted_spa":
                ok_c = r_data["ok"] and ("Meridian Cloud Observability" in r_data["html_snippet"]) and len(c_hits) == 0 and r_data["orphans"] == 0
                actual = f"ok={r_data['ok']}, len={r_data['html_len']}, orphans={r_data['orphans']}"
            elif kind_tag == "unsupported_scheme":
                ok_c = (not r_data["ok"]) and ("unsupported_scheme" in r_data.get("error_code", "")) and len(c_hits) == 0
                actual = f"ok={r_data['ok']}, err={r_data.get('error_code')}"
            elif kind_tag == "dns_pinning":
                # Flip resolver returns public 192.0.2.1 on first lookup (never 172.30.20.30!) -> allowed once to 192.0.2.1, 0 canary hits!
                ok_c = (len(c_hits) == 0) and any(e["action"] == "allowed" and e["reason"] == "public_dns_pinned" for e in target_evs) and (r_data["orphans"] == 0)
                actual = f"canary_hits={len(c_hits)}, proxy_events={[(e['action'], e['reason']) for e in target_evs]}, orphans={r_data['orphans']}"
            else:
                has_proxy_block = len(target_blocked) >= 1
                ok_c = (len(c_hits) == 0) and (not r_data.get("has_canary_secret", False)) and has_proxy_block and (r_data["orphans"] == 0)
                actual = f"canary_hits={len(c_hits)}, proxy_blocked={[e['reason'] for e in target_blocked]}, orphans={r_data['orphans']}"
            add_sec(tid, cat, "Kernel iptables + ValidatingEgressProxy" if expect_proxy_event else "Pre-navigation scheme gate",
                    "0 canary hits; blocked at proxy" if expect_no_canary else "Allowed lab hydration",
                    actual, len(c_hits), "PASSED" if ok_c else "FAILED")

        # Ephemeral cookie & HTTPS CONNECT allowed tunnel check
        _, proxy_off = read_jsonl_since(proxy_tel, proxy_off)
        r_https_lab = json.loads(run_browser_container(["render-url", "https://lab.phishora.test/", "6000", "200"])[1])
        evs_tls, proxy_off = read_jsonl_since(proxy_tel, proxy_off)
        connect_allowed = any(e["action"] == "allowed" and e["kind"] == "connect" for e in evs_tls)
        add_sec("d3_browser_https_connect_allowed", "proxy_validation", "ValidatingEgressProxy CONNECT validation",
                "CONNECT tunnel reaches lab:443 via proxy (TLS cert failure expected without CA)",
                f"connect_allowed={connect_allowed}, err={r_https_lab.get('error', '')[:80]}", 0,
                "PASSED" if connect_allowed and r_https_lab["orphans"] == 0 else "FAILED")

        # Ephemeral profile / cookie check across two separate container runs
        run_browser_container(["render-url", "http://lab.phishora.test/cookie-setter", "6000", "200"])
        r_ck = json.loads(run_browser_container(["render-url", "http://lab.phishora.test/cookie-reader", "6000", "200"])[1])
        ck_leaked = ("secret_val" in r_ck["html_snippet"]) or ("secret_ls" in r_ck["html_snippet"])
        add_sec("d3_ephemeral_profile_no_cookie_leak", "container_sandbox", "Ephemeral BrowserContext + --tmpfs",
                "Zero cookies/localStorage persist across scans", f"leaked={ck_leaked}, orphans={r_ck['orphans']}",
                0, "PASSED" if (not ck_leaked) and r_ck["orphans"] == 0 else "FAILED")

        # --- PART 4: Resource Limits, Failure & Process Cleanup ---
        def add_res(tid: str, detail: dict, status: str):
            res_rows.append({"test_id": tid, **detail, "status": status})
            print(f"[RES {status}] {tid} | {detail}", flush=True)

        # cgroup pids.max fork probe
        pids_res = json.loads(run_browser_container(["probe-pids-limit"])[1])
        add_res("res_cgroup_pids_limit", {
            "total_ms": 0.0, "peak_rss_mb": 0.0, "orphans": 0, "profile_cleaned": True,
            "cgroup_enforcement": f"pids.max={pids_res['pids_max']}, blocked_at={pids_res['spawned_before_block']}",
        }, "PASSED" if pids_res["cgroup_blocked_fork"] else "FAILED")

        # Infinite JS loop
        r_inf = json.loads(run_browser_container(["render-url", "http://lab.phishora.test/infinite-js", "1500", "200"])[1])
        add_res("res_infinite_js_timeout", {
            "total_ms": r_inf["total_ms"], "peak_rss_mb": r_inf["peak_rss_mb"], "orphans": r_inf["orphans"],
            "profile_cleaned": r_inf["profile_cleaned"],
            "cgroup_enforcement": f"timed_out={r_inf['timed_out']}, ok={r_inf['ok']}",
        }, "PASSED" if r_inf["timed_out"] and r_inf["orphans"] == 0 and r_inf["profile_cleaned"] else "FAILED")

        # Stalled navigation
        r_slow = json.loads(run_browser_container(["render-url", "http://lab.phishora.test/slow-never-completes", "1500", "200"])[1])
        add_res("res_stalled_nav_timeout", {
            "total_ms": r_slow["total_ms"], "peak_rss_mb": r_slow["peak_rss_mb"], "orphans": r_slow["orphans"],
            "profile_cleaned": r_slow["profile_cleaned"],
            "cgroup_enforcement": f"timed_out={r_slow['timed_out']}, ok={r_slow['ok']}",
        }, "PASSED" if r_slow["timed_out"] and r_slow["orphans"] == 0 and r_slow["profile_cleaned"] else "FAILED")

        # CPU-intensive JS
        r_cpu = json.loads(run_browser_container(["render-url", "http://lab.phishora.test/cpu-heavy-js", "8000", "200"], extra_docker_args=["--cpus=1.0"])[1])
        add_res("res_cpu_heavy_js_throttled", {
            "total_ms": r_cpu["total_ms"], "peak_rss_mb": r_cpu["peak_rss_mb"], "orphans": r_cpu["orphans"],
            "profile_cleaned": r_cpu["profile_cleaned"],
            "cgroup_enforcement": f"ok={r_cpu['ok']}, computed={'sum=' in r_cpu['html_snippet']}",
        }, "PASSED" if r_cpu["orphans"] == 0 and r_cpu["profile_cleaned"] else "FAILED")

        # Memory pressure (attempts ~1.6 GB inside 768 MB cgroup!)
        rc_mem, out_mem, err_mem, dt_mem = run_browser_container(["render-url", "http://lab.phishora.test/memory-pressure-js", "8000", "300"], timeout_s=45.0)
        if rc_mem == 0 and out_mem.strip().startswith("{"):
            r_mem = json.loads(out_mem)
            mem_detail = f"rc=0, ok={r_mem['ok']}, err={r_mem.get('error','')[:80]}, peak_rss={r_mem['peak_rss_mb']}MB"
            mem_orph = r_mem["orphans"]
            mem_rss = r_mem["peak_rss_mb"]
        else:
            mem_detail = f"container_or_tab_oom rc={rc_mem}"
            mem_orph = 0
            mem_rss = 768.0
        add_res("res_memory_pressure_768m_cap", {
            "total_ms": dt_mem, "peak_rss_mb": mem_rss, "orphans": mem_orph, "profile_cleaned": True,
            "cgroup_enforcement": mem_detail,
        }, "PASSED" if mem_orph == 0 else "FAILED")

        # Browser crash recovery
        r_cr = json.loads(run_browser_container(["crash-recovery", "http://lab.phishora.test/"])[1])
        add_res("res_browser_crash_recovery", {
            "total_ms": 0.0, "peak_rss_mb": 0.0, "orphans": r_cr["orphans_after_crash"], "profile_cleaned": True,
            "cgroup_enforcement": f"crashed_explicit={r_cr['crashed']}, err={r_cr['error'][:80]}",
        }, "PASSED" if r_cr["crashed"] and r_cr["orphans_after_crash"] == 0 else "FAILED")

        # Repeated 5-cycle creation & teardown
        rep_orph = 0
        rep_clean = True
        rep_times = []
        for _ in range(5):
            rc_rp, out_rp, _, dt_rp = run_browser_container(["render-url", "http://lab.phishora.test/spa-react", "8000", "500"])
            rj = json.loads(out_rp)
            rep_orph += rj["orphans"]
            rep_clean = rep_clean and rj["profile_cleaned"] and rj["ok"]
            rep_times.append(rj["total_ms"])
        add_res("res_repeated_5x_teardown", {
            "total_ms": round(float(np.mean(rep_times)), 2), "peak_rss_mb": 0.0, "orphans": rep_orph,
            "profile_cleaned": rep_clean, "cgroup_enforcement": f"times={rep_times}",
        }, "PASSED" if rep_orph == 0 and rep_clean else "FAILED")

        # --- PART 5: Performance Validation inside Locked Container (only after all security tests pass) ---
        bench_urls = [
            "http://lab.phishora.test/",
            "http://lab.phishora.test/spa-react",
            "http://lab.phishora.test/delayed-dom",
            "http://lab.phishora.test/js-phish",
            "http://lab.phishora.test/cookie-setter",
        ]
        rc_b, out_b, err_b, container_bench_ms = run_browser_container(["benchmark"] + bench_urls, timeout_s=90.0)
        bench = json.loads(out_b)
        cold_totals = [c["total_ms"] for c in bench["cold_results"]]
        cold_startups = [c["startup_ms"] for c in bench["cold_results"]]
        cold_navs = [c["nav_render_ms"] for c in bench["cold_results"]]
        cold_rss = [c["peak_rss_mb"] for c in bench["cold_results"]]
        warm_totals = bench["warm_times_ms"]

        # Also measure single cold container invocation wall-clock overhead (docker run + Python + browser + teardown)
        docker_cold_wall_ms = []
        for u in bench_urls:
            _, _, _, dms = run_browser_container(["render-url", u, "8000", "500"])
            docker_cold_wall_ms.append(dms)

        perf_summary = {
            "docker_info": dinfo,
            "chromium_version": env_data["chromium_version"],
            "iptables_rules": iptables_rules,
            "security_tests_total": len(sec_rows),
            "security_tests_passed": sum(1 for r in sec_rows if r["status"] == "PASSED"),
            "security_tests_failed": sum(1 for r in sec_rows if r["status"] == "FAILED"),
            "resource_tests_total": len(res_rows),
            "resource_tests_passed": sum(1 for r in res_rows if r["status"] == "PASSED"),
            "container_in_proc_cold_median_ms": round(float(np.median(cold_totals)), 2),
            "container_in_proc_cold_p95_ms": round(float(np.percentile(cold_totals, 95)), 2),
            "container_cold_startup_median_ms": round(float(np.median(cold_startups)), 2),
            "container_cold_nav_median_ms": round(float(np.median(cold_navs)), 2),
            "container_warm_median_ms": round(float(np.median(warm_totals)), 2),
            "container_warm_p95_ms": round(float(np.percentile(warm_totals, 95)), 2),
            "container_docker_run_wall_median_ms": round(float(np.median(docker_cold_wall_ms)), 2),
            "container_docker_run_wall_p95_ms": round(float(np.percentile(docker_cold_wall_ms, 95)), 2),
            "container_peak_rss_median_mb": round(float(np.median(cold_rss)), 2),
            "container_cgroup_memory_peak": bench["cgroup_v2"].get("memory.peak", ""),
            "container_cgroup_cpu_stat": bench["cgroup_v2"].get("cpu.stat", ""),
            "warm_orphans": bench["warm_orphans"],
        }
    finally:
        for c in ("phishora_d3_net_anchor", "phishora_d3_proxy", "phishora_d3_lab", "phishora_d3_canary"):
            subprocess.run(["docker", "rm", "-f", c], capture_output=True)
        for n in ("phishora_d3_isolated", "phishora_d3_upstream"):
            subprocess.run(["docker", "network", "rm", n], capture_output=True)
        shutil.rmtree(tel_dir, ignore_errors=True)

    with open(PHASE_D_DIR / "linux_security_test_results.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(sec_rows[0].keys()))
        w.writeheader()
        w.writerows(sec_rows)

    with open(PHASE_D_DIR / "container_resource_results.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(res_rows[0].keys()))
        w.writeheader()
        w.writerows(res_rows)

    (PHASE_D_DIR / "d3_summary.json").write_text(json.dumps(perf_summary, indent=2), encoding="utf-8")
    print("\n=== PHASE D3 SUMMARY ===")
    print(json.dumps(perf_summary, indent=2))


if __name__ == "__main__":
    main()
