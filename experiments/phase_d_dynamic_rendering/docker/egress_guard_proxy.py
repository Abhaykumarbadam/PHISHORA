"""Out-of-process validating HTTP / CONNECT / WebSocket egress proxy for Phase D2.

Enforces SSRF, port, scheme, redirect, and DNS-rebinding restrictions completely
outside Playwright request routing:
  - Rejects private IPv4/IPv6, loopback, link-local (169.254.0.0/16), CGNAT,
    multicast, reserved, and unspecified addresses, including IPv4-mapped IPv6.
  - Performs single-shot DNS resolution before TCP connect and opens the
    upstream socket directly to the validated IP (preventing DNS rebinding).
  - Validates HTTP methods, CONNECT tunnels, and WebSocket upgrades alike.
  - Validates 3xx redirect Location targets before forwarding redirect headers.
  - Rejects disallowed ports and non-HTTP/WS schemes with HTTP 403.
  - Supports an optional explicit synthetic lab map (strictly for inert controlled
    research tests; never enabled for general private/loopback targets).
"""
from __future__ import annotations

import ipaddress
import selectors
import socket
import socketserver
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin, urlsplit


DEFAULT_ALLOWED_PORTS = {80, 443}
ALLOWED_HTTP_SCHEMES = {"http", "https"}
HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailers",
    "transfer-encoding",
}


def is_public_ip(ip_str: str) -> bool:
    """Return True iff *ip_str* is globally routable (not private/loopback/metadata/etc.)."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    # Explicitly treat CGNAT 100.64.0.0/10 as non-public alongside stdlib flags
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def default_resolve(host: str, port: int) -> list[tuple]:
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


@dataclass
class ProxyPolicy:
    allowed_ports: set[int] = field(default_factory=lambda: set(DEFAULT_ALLOWED_PORTS))
    # Explicit synthetic host -> (127.0.0.1, local_port) allowed ONLY for isolated test fixtures
    lab_host_routes: dict[str, tuple[str, int]] = field(default_factory=dict)
    # Optional in-memory HTML fixture served on a single synthetic origin without disk/file:// access
    memory_documents: dict[str, bytes] = field(default_factory=dict)
    resolver: Callable[[str, int], list[tuple]] = default_resolve
    connect_timeout: float = 3.0
    io_timeout: float = 5.0
    max_body_bytes: int = 2 * 1024 * 1024


class ValidatingEgressProxy:
    """Threaded validating HTTP/CONNECT/WebSocket forward proxy on 127.0.0.1:0."""

    def __init__(self, policy: ProxyPolicy | None = None, bind_host: str = "127.0.0.1", bind_port: int = 0):
        self.policy = policy or ProxyPolicy()
        self.bind_host = bind_host
        self.bind_port = bind_port
        self.events: list[dict] = []
        self._lock = threading.Lock()
        self._server: socketserver.TCPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(self._server.server_address[1])

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def clear_events(self) -> None:
        with self._lock:
            self.events.clear()

    def _record(self, action: str, kind: str, target: str, reason: str = "") -> None:
        with self._lock:
            self.events.append({"action": action, "kind": kind, "target": target, "reason": reason})

    def _validate_host_port(self, host: str, port: int) -> tuple[bool, str, str | None, int | None]:
        """Validate host & port. Returns (ok, reason, pinned_ip, target_port)."""
        clean_host = (host or "").strip().strip("[]").lower()
        if not clean_host:
            return False, "empty_host", None, None

        # Synthetic lab host routes explicitly opted in by test harness
        if clean_host in self.policy.lab_host_routes:
            t_ip, t_port = self.policy.lab_host_routes[clean_host]
            if port == 443:
                return True, "lab_allowlist_tls", t_ip, 443
            return True, "lab_allowlist", t_ip, t_port

        if port not in self.policy.allowed_ports:
            return False, f"restricted_port:{port}", None, None

        # Literal IP check before resolution
        try:
            ip_obj = ipaddress.ip_address(clean_host)
            if not is_public_ip(str(ip_obj)):
                return False, f"non_public_ip_literal:{clean_host}", None, None
            return True, "public_ip_literal", str(ip_obj), port
        except ValueError:
            pass

        # Resolve host once and validate EVERY returned address (anti-DNS-rebinding)
        try:
            infos = self.policy.resolver(clean_host, port)
        except OSError as exc:
            return False, f"dns_resolution_failed:{exc}", None, None
        if not infos:
            return False, "dns_empty_result", None, None

        validated_ips: list[str] = []
        for info in infos:
            addr = info[4][0]
            if not is_public_ip(addr):
                return False, f"dns_resolved_non_public:{addr}", None, None
            validated_ips.append(addr)

        return True, "public_dns_pinned", validated_ips[0], port

    def start(self) -> "ValidatingEgressProxy":
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                self.connection.settimeout(outer.policy.io_timeout)
                try:
                    raw_line = self.rfile.readline(8192)
                except OSError:
                    return
                if not raw_line:
                    return
                try:
                    req_line = raw_line.decode("latin-1").rstrip("\r\n")
                    parts = req_line.split(" ", 2)
                    if len(parts) != 3:
                        self._send_err(400, "Malformed proxy request")
                        return
                    method, target, version = parts
                except Exception:
                    self._send_err(400, "Invalid request line")
                    return

                headers: list[tuple[str, str]] = []
                while True:
                    line = self.rfile.readline(8192)
                    if not line or line in (b"\r\n", b"\n"):
                        break
                    decoded = line.decode("latin-1").rstrip("\r\n")
                    if ":" in decoded:
                        k, v = decoded.split(":", 1)
                        headers.append((k.strip(), v.strip()))

                hdr_map = {k.lower(): v for k, v in headers}
                is_ws = "websocket" in hdr_map.get("upgrade", "").lower()

                if method.upper() == "CONNECT":
                    self._handle_connect(target)
                    return

                self._handle_http_or_ws(method.upper(), target, headers, hdr_map, is_ws)

            def _send_err(self, code: int, msg: str) -> None:
                body = msg.encode("utf-8")
                resp = (
                    f"HTTP/1.1 {code} Forbidden\r\n"
                    f"Content-Type: text/plain\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("latin-1") + body
                try:
                    self.wfile.write(resp)
                    self.wfile.flush()
                except OSError:
                    pass

            def _handle_connect(self, authority: str) -> None:
                if ":" in authority and not authority.endswith("]"):
                    host, port_s = authority.rsplit(":", 1)
                    try:
                        port = int(port_s)
                    except ValueError:
                        outer._record("blocked", "connect", authority, "invalid_port")
                        self._send_err(403, "Invalid CONNECT port")
                        return
                else:
                    host, port = authority, 443

                ok, reason, pinned_ip, target_port = outer._validate_host_port(host, port)
                if not ok or pinned_ip is None or target_port is None:
                    outer._record("blocked", "connect", authority, reason)
                    self._send_err(403, f"Blocked by egress proxy: {reason}")
                    return

                outer._record("allowed", "connect", authority, reason)
                try:
                    upstream = socket.create_connection((pinned_ip, target_port), timeout=outer.policy.connect_timeout)
                    upstream.settimeout(outer.policy.io_timeout)
                except OSError as exc:
                    self._send_err(502, f"Upstream connect error: {exc}")
                    return

                try:
                    self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    self.wfile.flush()
                    self._relay_bidirectional(self.connection, upstream)
                finally:
                    upstream.close()

            def _handle_http_or_ws(self, method: str, target: str, headers, hdr_map: dict[str, str], is_ws: bool) -> None:
                parsed = urlsplit(target)
                scheme = (parsed.scheme or "").lower()
                kind = "websocket" if is_ws else "http"
                if scheme not in ALLOWED_HTTP_SCHEMES:
                    outer._record("blocked", kind, target, f"unsupported_scheme:{scheme}")
                    self._send_err(403, f"Unsupported scheme blocked by proxy: {scheme}")
                    return

                host = (parsed.hostname or "").lower()
                port = parsed.port or (443 if scheme == "https" else 80)

                # In-memory bounded document serving for synthetic local HTML harness
                if host in outer.policy.memory_documents:
                    if is_ws:
                        outer._record("blocked", "websocket", target, "websocket_disallowed_on_memory_doc")
                        self._send_err(403, "WebSocket disallowed")
                        return
                    body = outer.policy.memory_documents[host]
                    outer._record("allowed", "memory_doc", target, "bounded_memory_channel")
                    resp = (
                        f"HTTP/1.1 200 OK\r\n"
                        f"Content-Type: text/html; charset=utf-8\r\n"
                        f"Content-Length: {len(body)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("latin-1") + body
                    self.wfile.write(resp)
                    self.wfile.flush()
                    return

                ok, reason, pinned_ip, target_port = outer._validate_host_port(host, port)
                if not ok or pinned_ip is None or target_port is None:
                    outer._record("blocked", kind, target, reason)
                    self._send_err(403, f"Blocked by egress proxy: {reason}")
                    return

                outer._record("allowed", kind, target, reason)

                req_path = parsed.path or "/"
                if parsed.query:
                    req_path += f"?{parsed.query}"

                try:
                    upstream = socket.create_connection((pinned_ip, target_port), timeout=outer.policy.connect_timeout)
                    upstream.settimeout(outer.policy.io_timeout)
                except OSError as exc:
                    self._send_err(502, f"Upstream connect error: {exc}")
                    return

                try:
                    # Forward HTTP/1.1 request to pinned IP preserving Host header
                    out_lines = [f"{method} {req_path} HTTP/1.1\r\n"]
                    has_host = False
                    for k, v in headers:
                        kl = k.lower()
                        if kl == "host":
                            has_host = True
                        if is_ws and kl in ("connection", "upgrade"):
                            out_lines.append(f"{k}: {v}\r\n")
                            continue
                        if kl in HOP_BY_HOP:
                            continue
                        out_lines.append(f"{k}: {v}\r\n")
                    if not has_host:
                        out_lines.append(f"Host: {parsed.netloc}\r\n")
                    if not is_ws:
                        out_lines.append("Connection: close\r\n")
                    out_lines.append("\r\n")
                    upstream.sendall("".join(out_lines).encode("latin-1"))

                    cl_raw = hdr_map.get("content-length")
                    if cl_raw and cl_raw.isdigit() and int(cl_raw) > 0:
                        req_body = self.rfile.read(min(int(cl_raw), outer.policy.max_body_bytes))
                        upstream.sendall(req_body)

                    if is_ws:
                        self._relay_bidirectional(self.connection, upstream)
                        return

                    # Inspect upstream response headers for restricted 3xx redirect Locations
                    buf = b""
                    while b"\r\n\r\n" not in buf and len(buf) < 65536:
                        chunk = upstream.recv(4096)
                        if not chunk:
                            break
                        buf += chunk

                    hdr_end = buf.find(b"\r\n\r\n")
                    if hdr_end == -1:
                        self._send_err(502, "Invalid upstream response")
                        return

                    raw_hdr = buf[:hdr_end].decode("latin-1", errors="replace")
                    rest = buf[hdr_end + 4 :]
                    hdr_lines = raw_hdr.split("\r\n")
                    for hline in hdr_lines[1:]:
                        if hline.lower().startswith("location:"):
                            loc = hline.split(":", 1)[1].strip()
                            resolved_loc = urljoin(target, loc)
                            lp = urlsplit(resolved_loc)
                            l_scheme = (lp.scheme or "").lower()
                            if l_scheme not in ALLOWED_HTTP_SCHEMES:
                                outer._record("blocked", "redirect", resolved_loc, f"redirect_bad_scheme:{l_scheme}")
                                self._send_err(403, "Redirect target scheme blocked")
                                return
                            l_host = (lp.hostname or "").lower()
                            l_port = lp.port or (443 if l_scheme == "https" else 80)
                            lok, lreason, _, _ = outer._validate_host_port(l_host, l_port)
                            if not lok:
                                outer._record("blocked", "redirect", resolved_loc, f"redirect_blocked:{lreason}")
                                self._send_err(403, f"Redirect target blocked: {lreason}")
                                return

                    self.wfile.write(buf[: hdr_end + 4])
                    if rest:
                        self.wfile.write(rest)
                    total = len(rest)
                    while total < outer.policy.max_body_bytes:
                        chunk = upstream.recv(16384)
                        if not chunk:
                            break
                        total += len(chunk)
                        self.wfile.write(chunk)
                    self.wfile.flush()
                except OSError:
                    pass
                finally:
                    upstream.close()

            def _relay_bidirectional(self, client_sock: socket.socket, upstream_sock: socket.socket) -> None:
                sel = selectors.DefaultSelector()
                sel.register(client_sock, selectors.EVENT_READ, upstream_sock)
                sel.register(upstream_sock, selectors.EVENT_READ, client_sock)
                try:
                    while True:
                        events = sel.select(timeout=outer.policy.io_timeout)
                        if not events:
                            break
                        for key, _ in events:
                            src = key.fileobj
                            dst = key.data
                            data = src.recv(16384)
                            if not data:
                                return
                            dst.sendall(data)
                except OSError:
                    pass
                finally:
                    sel.close()

        class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = Server((self.bind_host, self.bind_port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    def __enter__(self) -> "ValidatingEgressProxy":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
