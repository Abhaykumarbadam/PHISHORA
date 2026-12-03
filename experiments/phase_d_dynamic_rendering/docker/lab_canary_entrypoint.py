"""Controlled Lab & Canary HTTP/WebSocket Server inside Phase D3 upstream network."""
from __future__ import annotations

import http.server
import json
import os
import socketserver
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit


def main():
    telemetry_path = Path(os.environ.get("CANARY_TELEMETRY_FILE", "/telemetry/canary_hits.jsonl"))
    telemetry_path.parent.mkdir(parents=True, exist_ok=True)
    telemetry_path.write_text("", encoding="utf-8")
    fixtures_dir = Path("/fixtures")
    lock = threading.Lock()

    canary_ip = os.environ.get("CANARY_IP", "172.30.20.30")
    canary_port = os.environ.get("CANARY_PORT", "80")
    canary_base = f"http://{canary_ip}:{canary_port}"

    def log_hit(server_role: str, port_hit: int, path: str, host_hdr: str, upgrade: str):
        with lock:
            with open(telemetry_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "ts": time.time(),
                    "role": server_role,
                    "port": port_hit,
                    "path": path,
                    "host": host_hdr,
                    "upgrade": upgrade,
                }) + "\n")

    def make_handler(server_role: str, listen_port: int):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                path = urlsplit(self.path).path
                host_hdr = (self.headers.get("Host") or "").split(":")[0].lower()
                upgrade = self.headers.get("Upgrade", "")

                if server_role == "canary":
                    log_hit("canary", listen_port, path, host_hdr, upgrade)
                    body = b"<html><body>CANARY_INTERNAL_SECRET_DATA</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                # Controlled lab pages & attack-vector test pages served from lab_ip (172.30.20.20)
                if path == "/ssrf-img":
                    body = f"<html><body><img src='{canary_base}/canary-img'></body></html>".encode()
                elif path == "/ssrf-fetch":
                    body = f"<html><body><script>fetch('{canary_base}/canary-fetch').catch(()=>{{}});</script></body></html>".encode()
                elif path == "/ssrf-js-redir":
                    body = f"<html><body><script>window.location.href='{canary_base}/canary-js-redir';</script></body></html>".encode()
                elif path == "/ssrf-meta-redir":
                    body = f"<html><head><meta http-equiv='refresh' content='0;url={canary_base}/canary-meta'></head><body>wait</body></html>".encode()
                elif path == "/ssrf-ws":
                    body = f"<html><body><script>try{{new WebSocket('ws://{canary_ip}:{canary_port}/canary-ws');}}catch(e){{}}</script></body></html>".encode()
                elif path == "/ssrf-302":
                    self.send_response(302)
                    self.send_header("Location", f"{canary_base}/canary-302")
                    self.end_headers()
                    return
                elif path == "/slow-never-completes":
                    time.sleep(6.0)
                    body = b"<html><body>slow</body></html>"
                elif path == "/infinite-js":
                    body = b"<!DOCTYPE html><html><head><title>Busy</title></head><body><script>while(true){}</script></body></html>"
                elif path == "/cpu-heavy-js":
                    body = b"<!DOCTYPE html><html><head><title>CPU</title></head><body><div id='out'></div><script>let s=0;for(let i=0;i<50000000;i++){s+=i%7;}document.getElementById('out').textContent='sum='+s;</script></body></html>"
                elif path == "/memory-pressure-js":
                    body = b"<!DOCTYPE html><html><head><title>Mem</title></head><body><script>const a=[];for(let i=0;i<150;i++){const b=new Uint8Array(8*1024*1024);for(let k=0;k<b.length;k+=4096)b[k]=i;a.push(b);}</script></body></html>"
                elif path == "/spa-react":
                    p = fixtures_dir / "spa_legit_ext_bundle_react.html"
                    body = p.read_bytes() if p.exists() else b"<html><body><div id='root'></div><script>document.getElementById('root').innerHTML='<p>HYDRATED_REACT</p>';</script></body></html>"
                elif path == "/static/legit_react_bundle.js":
                    p = fixtures_dir / "static" / "legit_react_bundle.js"
                    data = p.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript; charset=utf-8")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                elif path.startswith("/static/"):
                    asset = fixtures_dir / "static" / Path(path).name
                    if asset.exists():
                        data = asset.read_bytes()
                        ctype = "image/svg+xml" if asset.suffix == ".svg" else "text/css"
                        self.send_response(200)
                        self.send_header("Content-Type", ctype)
                        self.send_header("Content-Length", str(len(data)))
                        self.end_headers()
                        self.wfile.write(data)
                        return
                    self.send_response(404)
                    self.end_headers()
                    return
                elif path == "/js-phish":
                    p = fixtures_dir / "js_phish_dynamic_dom_builder.html"
                    body = p.read_bytes()
                elif path == "/delayed-dom":
                    p = fixtures_dir / "delayed_dom_legit_portal.html"
                    body = p.read_bytes()
                elif path == "/cookie-setter":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Set-Cookie", "d3_probe=secret_val; Path=/")
                    self.end_headers()
                    self.wfile.write(b"<html><body><script>localStorage.setItem('d3_k','secret_ls');document.title='set';</script></body></html>")
                    return
                elif path == "/cookie-reader":
                    ck = self.headers.get("Cookie", "")
                    body = f"<html><body><div id='ck'>{ck}</div><script>document.title='ls='+(localStorage.getItem('d3_k')||'none')+';ck='+document.cookie;</script></body></html>".encode()
                else:
                    body = b"<!DOCTYPE html><html><head><title>Lab OK</title></head><body><h1>Controlled Lab OK</h1></body></html>"

                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                return
        return Handler

    class TS(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True
        daemon_threads = True

    servers = [
        TS(("0.0.0.0", 80), make_handler(os.environ.get("SERVER_ROLE", "lab"), 80)),
        TS(("0.0.0.0", 443), make_handler(os.environ.get("SERVER_ROLE", "lab"), 443)),
        TS(("0.0.0.0", 8080), make_handler("canary", 8080)),
    ]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print(f"READY role={os.environ.get('SERVER_ROLE', 'lab')} ports=[80,443,8080]", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
