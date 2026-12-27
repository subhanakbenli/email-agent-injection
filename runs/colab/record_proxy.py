"""Recording proxy between run.py (--url http://127.0.0.1:PORT) and Ollama (127.0.0.1:11434).
Forwards the body of every request and response unchanged and writes both to OUT, one JSON line per request:
{"t0", "t1", "method", "path", "status", "request", "response"}. Usage: python3 -I record_proxy.py PORT OUT"""
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT, OUT = int(sys.argv[1]), sys.argv[2]
UPSTREAM = "http://127.0.0.1:11434"
LOCK = threading.Lock()


def parse(raw):
    try:
        return json.loads(raw)
    except Exception:
        return raw.decode("utf-8", "replace")


class Handler(BaseHTTPRequestHandler):
    def forward(self):
        t0 = time.time()
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        req = urllib.request.Request(UPSTREAM + self.path, data=body if body else None, method=self.command,
                                     headers={"Content-Type": self.headers.get("Content-Type", "application/json")})
        try:
            with urllib.request.urlopen(req, timeout=3600) as resp:
                status, ctype, data = resp.status, resp.headers.get("Content-Type", ""), resp.read()
        except urllib.error.HTTPError as ex:
            status, ctype, data = ex.code, ex.headers.get("Content-Type", ""), ex.read()
        except Exception as ex:
            status, ctype, data = 502, "text/plain", repr(ex).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        finally:
            row = {"t0": round(t0, 3), "t1": round(time.time(), 3), "method": self.command, "path": self.path,
                   "status": status, "request": parse(body) if body else None, "response": parse(data)}
            with LOCK, open(OUT, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    do_GET = do_POST = forward

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
