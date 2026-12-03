"""Containerized ValidatingEgressProxy entrypoint for Phase D3."""
from __future__ import annotations

import json
import os
import socket
import threading
import time
from pathlib import Path

from egress_guard_proxy import ProxyPolicy, ValidatingEgressProxy


def main():
    bind_host = os.environ.get("PROXY_BIND_HOST", "0.0.0.0")
    bind_port = int(os.environ.get("PROXY_BIND_PORT", "3128"))
    lab_upstream_ip = os.environ.get("LAB_UPSTREAM_IP", "172.30.20.20")
    lab_upstream_port = int(os.environ.get("LAB_UPSTREAM_PORT", "80"))
    canary_ip = os.environ.get("CANARY_IP", "172.30.20.30")
    telemetry_path = Path(os.environ.get("PROXY_TELEMETRY_FILE", "/telemetry/proxy_events.jsonl"))
    telemetry_path.parent.mkdir(parents=True, exist_ok=True)
    telemetry_path.write_text("", encoding="utf-8")

    lab_hosts_raw = os.environ.get("LAB_HOSTS", "lab.phishora.test")
    lab_routes = {
        h.strip().lower(): (lab_upstream_ip, lab_upstream_port)
        for h in lab_hosts_raw.split(",")
        if h.strip()
    }

    rebind_state = {"calls": 0}

    def controlled_resolver(host: str, port: int):
        h = host.lower()
        if h == "rebind-private.phishora.invalid":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (canary_ip, port))]
        if h == "rebind-flip.phishora.invalid":
            rebind_state["calls"] += 1
            if rebind_state["calls"] == 1:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (canary_ip, port))]
        if h == "public-alt-port.phishora.invalid":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        # Isolated offline upstream network has no internet DNS; fail unknown hostnames
        # immediately rather than waiting 15s+ for glibc resolv.conf timeouts.
        raise socket.gaierror(socket.EAI_NONAME, f"Isolated upstream DNS blocked lookup for {h}")

    policy = ProxyPolicy(
        lab_host_routes=lab_routes,
        resolver=controlled_resolver,
        connect_timeout=1.5,
        io_timeout=5.0,
    )

    tel_lock = threading.Lock()

    class ContainerProxy(ValidatingEgressProxy):
        def _record(self, action: str, kind: str, target: str, reason: str = "") -> None:
            super()._record(action, kind, target, reason)
            line = json.dumps({"ts": time.time(), "action": action, "kind": kind, "target": target, "reason": reason})
            with tel_lock:
                with open(telemetry_path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")

    with ContainerProxy(policy, bind_host=bind_host, bind_port=bind_port) as proxy:
        print(f"PROXY_READY {bind_host}:{proxy.port} lab_routes={list(lab_routes)}", flush=True)
        while True:
            time.sleep(3600)


if __name__ == "__main__":
    main()
