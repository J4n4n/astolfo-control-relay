#!/usr/bin/env python3
"""Astolfo control relay — outbound long-poll relay, stdlib only.

The phone app cannot accept inbound connections (VPN slot taken, NAT),
so it long-polls this relay over HTTPS and Muse posts commands here:

  POST /relay/cmd     (Muse)  X-Token, {method, path, body}
                      -> blocks until the phone answers or timeout,
                         returns {code, contentType, bodyBase64}
  GET  /relay/poll    (phone)   X-Token -> {id, method, path, body} or 204
  POST /relay/result  (phone)   X-Token, {id, code, contentType, bodyBase64}
  GET  /relay/health            -> {ok: true}

Pairing: the channel is sha256(token). The token itself is never stored,
only its hash as an in-memory dict key. Commands and results live in
memory only, expire after TTL seconds, and a result is deleted the
moment it is delivered to Muse. Screen content is never written to
disk and never logged. Without the 128-bit token nobody can reach a
phone channel; a wrong token simply lands on an empty channel.
"""
import hashlib
import json
import os
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_CMD_BODY = 64 * 1024
MAX_RESULT_BODY = 12 * 1024 * 1024
POLL_WAIT = 25          # phone long-poll hold, seconds
CMD_WAIT = 55           # Muse command wait, seconds
TTL = 120               # in-memory expiry, seconds


class Channel:
    def __init__(self):
        self.cond = threading.Condition()
        self.queue = []          # pending commands for the phone
        self.results = {}        # id -> result dict
        self.last_seen = time.time()


channels = {}
channels_lock = threading.Lock()


def channel_for(token):
    key = hashlib.sha256(token.encode()).hexdigest()
    with channels_lock:
        ch = channels.get(key)
        if ch is None:
            ch = Channel()
            channels[key] = ch
        return ch


def cleanup():
    while True:
        time.sleep(30)
        now = time.time()
        with channels_lock:
            dead = [k for k, ch in channels.items()
                    if now - ch.last_seen > TTL and not ch.queue]
            for k in dead:
                del channels[k]
        for ch in list(channels.values()):
            with ch.cond:
                ch.queue = [c for c in ch.queue if now - c["ts"] < TTL]
                ch.results = {i: r for i, r in ch.results.items()
                              if now - r["ts"] < TTL}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "astolfo-relay/0.2"

    def log_message(self, fmt, *args):
        pass  # never log requests; they may carry screen content

    # -- helpers ---------------------------------------------------------
    def send_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_empty(self, code):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def token(self):
        t = (self.headers.get("X-Token") or "").strip()
        return t if TOKEN_RE.match(t) else None

    def read_json(self, cap):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        if length <= 0 or length > cap:
            return None
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None

    # -- routes ----------------------------------------------------------
    def do_GET(self):
        if self.path == "/relay/health":
            return self.send_json(200, {"ok": True, "relay": "astolfo-control"})
        if self.path == "/relay/poll":
            return self.handle_poll()
        return self.send_json(404, {"ok": False, "error": "not_found"})

    def do_POST(self):
        if self.path == "/relay/cmd":
            return self.handle_cmd()
        if self.path == "/relay/result":
            return self.handle_result()
        return self.send_json(404, {"ok": False, "error": "not_found"})

    def handle_poll(self):
        token = self.token()
        if not token:
            return self.send_json(401, {"ok": False, "error": "bad_token"})
        ch = channel_for(token)
        deadline = time.time() + POLL_WAIT
        with ch.cond:
            ch.last_seen = time.time()
            while not ch.queue:
                remaining = deadline - time.time()
                if remaining <= 0:
                    return self.send_empty(204)
                ch.cond.wait(remaining)
            cmd = ch.queue.pop(0)
            ch.last_seen = time.time()
        return self.send_json(200, {
            "id": cmd["id"], "method": cmd["method"],
            "path": cmd["path"], "body": cmd["body"],
        })

    def handle_cmd(self):
        token = self.token()
        if not token:
            return self.send_json(401, {"ok": False, "error": "bad_token"})
        data = self.read_json(MAX_CMD_BODY)
        if not isinstance(data, dict) or "path" not in data:
            return self.send_json(400, {"ok": False, "error": "bad_json"})
        ch = channel_for(token)
        cmd_id = secrets.token_hex(8)
        cmd = {
            "id": cmd_id,
            "method": str(data.get("method", "GET")).upper()[:8],
            "path": str(data["path"])[:200],
            "body": str(data.get("body", ""))[:MAX_CMD_BODY],
            "ts": time.time(),
        }
        deadline = time.time() + CMD_WAIT
        with ch.cond:
            ch.queue.append(cmd)
            ch.cond.notify_all()
            while cmd_id not in ch.results:
                remaining = deadline - time.time()
                if remaining <= 0:
                    ch.queue = [c for c in ch.queue if c["id"] != cmd_id]
                    return self.send_json(
                        504, {"ok": False, "error": "phone_timeout"})
                ch.cond.wait(remaining)
            result = ch.results.pop(cmd_id)  # delivered once, then gone
        return self.send_json(200, {
            "code": result["code"],
            "contentType": result["contentType"],
            "bodyBase64": result["bodyBase64"],
        })

    def handle_result(self):
        token = self.token()
        if not token:
            return self.send_json(401, {"ok": False, "error": "bad_token"})
        data = self.read_json(MAX_RESULT_BODY)
        if not isinstance(data, dict) or "id" not in data:
            return self.send_json(400, {"ok": False, "error": "bad_json"})
        ch = channel_for(token)
        with ch.cond:
            ch.last_seen = time.time()
            ch.results[str(data["id"])] = {
                "code": int(data.get("code", 200)),
                "contentType": str(data.get("contentType", "application/json"))[:100],
                "bodyBase64": str(data.get("bodyBase64", "")),
                "ts": time.time(),
            }
            ch.cond.notify_all()
        return self.send_json(200, {"ok": True})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8766"))
    threading.Thread(target=cleanup, daemon=True).start()
    print(f"astolfo relay listening on {port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
