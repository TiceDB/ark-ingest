#!/usr/bin/env python3
"""Slow / flaky HTTP proxy in front of a WISE server for tests.
Usage: slow-proxy.py LISTEN_PORT UPSTREAM_PORT DELAY_SECONDS [FAIL_FIRST_N]
Every request is delayed; the first FAIL_FIRST_N POSTs get HTTP 503."""
import http.server, sys, threading, time, urllib.request

LISTEN, UP, DELAY = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
FAIL = [int(sys.argv[4]) if len(sys.argv) > 4 else 0]
lock = threading.Lock()


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def fwd(self, method):
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0)) if method == 'POST' else None
        time.sleep(DELAY)
        if method == 'POST':
            with lock:
                fail = FAIL[0] > 0
                FAIL[0] -= 1
            if fail:
                self.send_response(503); self.send_header('Content-Length', '0'); self.end_headers(); return
        r = urllib.request.urlopen(urllib.request.Request(f'http://127.0.0.1:{UP}{self.path}', data=body, method=method))
        data = r.read()
        self.send_response(r.status); self.send_header('Content-Length', str(len(data))); self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.fwd('GET')

    def do_POST(self):
        self.fwd('POST')


http.server.ThreadingHTTPServer(('127.0.0.1', LISTEN), H).serve_forever()
