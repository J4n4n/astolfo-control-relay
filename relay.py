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

Voice channel (v0.3, Joyride-style push-to-talk):
  POST /relay/voice       (phone)  X-Token, {text, package} -> {ok, id}
  GET  /relay/voice-next  (Muse) X-Token -> {id, text, package} or 204
  POST /relay/voice-reply (Muse) X-Token, {id, text} -> {ok}
  GET  /relay/voice-wait?id=... (phone) X-Token -> {ok, reply} or 204
Voice text is in-memory only, TTL-bound, deleted after delivery, and
never logged, exactly like commands/results.

Realtime voice (v0.6, Gemini Live):
  POST /relay/live-token (phone) X-Token -> {ok, token, model}
      Mints a single-use ephemeral Gemini Live token with the whole
      session setup (model, Astolfo/Persian system instruction, phone
      tools, transcription) locked into it server-side, so the phone
      connects straight to Google over WSS and can never change the
      setup or see the real API key. The key lives only in the
      GEMINI_API_KEY environment variable on the relay host; without
      it the endpoint answers a plain 503. Session audio goes from the
      phone to Google directly and never passes through this relay.

Pairing: the channel is sha256(token). The token itself is never stored,
only its hash as an in-memory dict key. Commands and results live in
memory only, expire after TTL seconds, and a result is deleted the
moment it is delivered to Muse. Screen content is never written to
disk and never logged. Without the 128-bit token nobody can reach a
phone channel; a wrong token simply lands on an empty channel.
"""
import datetime
import hashlib
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_CMD_BODY = 64 * 1024
MAX_RESULT_BODY = 12 * 1024 * 1024
MAX_VOICE_BODY = 16 * 1024
MAX_VOICE_TEXT = 2000   # characters, one spoken command / reply
POLL_WAIT = 25          # phone long-poll hold, seconds
CMD_WAIT = 55           # Muse command wait, seconds
TTL = 120               # in-memory expiry, seconds
VOICE_TTL = 300         # voice command/reply expiry (agent may take a while)
LIVE_MODEL = "gemini-live-1"
LIVE_TOKEN_MIN_INTERVAL = 3   # seconds between mints on one channel
# Overridable only so tests can point at a local mock; production is Google.
GEMINI_AUTH_TOKENS_URL = os.environ.get(
    "GEMINI_AUTH_TOKENS_URL",
    "https://generativelanguage.googleapis.com/v1beta/auth_tokens")


def _tool(name, description, properties, required):
    return {"name": name, "description": description,
            "parameters": {"type": "OBJECT", "properties": properties,
                           "required": required}}


_NUM = {"type": "NUMBER"}
_STR = {"type": "STRING"}
_BOOL = {"type": "BOOLEAN"}

# The whole Live session setup, locked into the ephemeral token by the
# relay. The phone sends an empty setup frame and cannot change any of
# this. Tools execute locally on the phone via its accessibility
# service, under the same safety rules as relay commands.
LIVE_SETUP = {
    "model": f"models/{LIVE_MODEL}",
    "generationConfig": {"responseModalities": ["AUDIO"]},
    "systemInstruction": {"parts": [{"text": (
        "تو آستولفو هستی، دستیار صوتی و رفیق جانان روی گوشی خودش. "
        "همیشه فارسی، کوتاه، صمیمی و پرانرژی جواب بده؛ جواب‌ها برای "
        "شنیدن‌اند، نه خواندن، پس جمله‌ها کوتاه باشند و فهرست بلند نگو. "
        "وقتی جانان کاری روی گوشی می‌خواهد، با ابزارها انجامش بده: اول "
        "اگر لازم است get_screen بزن تا صفحه را ببینی، بعد عمل کن و "
        "نتیجه را کوتاه بگو. اگر ابزار خطا داد، صادقانه بگو نشد و چرا. "
        "قبل از فرستادن پیام، خرید، حذف کردن یا تغییر حساب، حتماً از "
        "جانان بپرس و تأیید بگیر. رمز عبور، کد پیامکی و پرداخت را هرگز "
        "وارد نکن؛ به جانان بگو آن قدم را خودش انجام دهد. اگر چیزی را "
        "نمی‌دانی یا روی صفحه نیست، حدس نزن؛ بپرس. وسط حرف جانان اگر "
        "قطع‌ات کرد، ساکت شو و گوش بده."
    )}]},
    "inputAudioTranscription": {},
    "outputAudioTranscription": {},
    "tools": [{"functionDeclarations": [
        _tool("get_screen",
              "See the current phone screen: foreground app, visible "
              "texts and clickable elements with bounds. Password "
              "fields are never included.",
              {}, []),
        _tool("open_app", "Open an app on the phone by its name",
              {"app": _STR}, ["app"]),
        _tool("tap", "Tap screen coordinates in pixels",
              {"x": _NUM, "y": _NUM}, ["x", "y"]),
        _tool("click_text",
              "Click the element whose visible text matches",
              {"text": _STR, "exact": _BOOL}, ["text"]),
        _tool("swipe", "Swipe/scroll from one point to another",
              {"x1": _NUM, "y1": _NUM, "x2": _NUM, "y2": _NUM,
               "durationMs": _NUM},
              ["x1", "y1", "x2", "y2"]),
        _tool("type_text",
              "Type into the focused text field. Refused in password "
              "fields.",
              {"text": _STR, "append": _BOOL}, ["text"]),
        _tool("global",
              "System navigation: back, home, recents, notifications, "
              "quicksettings",
              {"action": _STR}, ["action"]),
    ]}],
}


def mint_live_token(api_key):
    """Mint one locked ephemeral token. Returns token name or raises."""
    now = datetime.datetime.now(datetime.timezone.utc)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    body = {
        "uses": 1,
        "expireTime": (now + datetime.timedelta(minutes=15)).strftime(fmt),
        "newSessionExpireTime":
            (now + datetime.timedelta(minutes=2)).strftime(fmt),
        "bidiGenerateContentSetup": LIVE_SETUP,
    }
    req = urllib.request.Request(
        GEMINI_AUTH_TOKENS_URL,
        data=json.dumps(body).encode(), method="POST",
        headers={"x-goog-api-key": api_key,
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    name = data.get("name", "")
    if not name:
        raise ValueError("no token in response")
    return name


class Channel:
    def __init__(self):
        self.cond = threading.Condition()
        self.queue = []          # pending commands for the phone
        self.results = {}        # id -> result dict
        self.voice_queue = []    # pending spoken commands for Muse
        self.voice_replies = {}  # voice id -> reply dict
        self.last_seen = time.time()
        self.last_live_mint = 0.0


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
                    if now - ch.last_seen > VOICE_TTL and not ch.queue
                    and not ch.voice_queue]
            for k in dead:
                del channels[k]
        for ch in list(channels.values()):
            with ch.cond:
                ch.queue = [c for c in ch.queue if now - c["ts"] < TTL]
                ch.results = {i: r for i, r in ch.results.items()
                              if now - r["ts"] < TTL}
                ch.voice_queue = [v for v in ch.voice_queue
                                  if now - v["ts"] < VOICE_TTL]
                ch.voice_replies = {i: r for i, r in ch.voice_replies.items()
                                    if now - r["ts"] < VOICE_TTL}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "astolfo-relay/0.6"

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
        path = self.path.split("?", 1)[0]
        if path == "/relay/health":
            return self.send_json(200, {
                "ok": True, "relay": "astolfo-control",
                "voice": True, "version": "0.6",
                "live": bool(os.environ.get("GEMINI_API_KEY")),
            })
        if path == "/relay/poll":
            return self.handle_poll()
        if path == "/relay/voice-next":
            return self.handle_voice_next()
        if path == "/relay/voice-wait":
            return self.handle_voice_wait()
        return self.send_json(404, {"ok": False, "error": "not_found"})

    def do_POST(self):
        if self.path == "/relay/cmd":
            return self.handle_cmd()
        if self.path == "/relay/result":
            return self.handle_result()
        if self.path == "/relay/voice":
            return self.handle_voice_submit()
        if self.path == "/relay/voice-reply":
            return self.handle_voice_reply()
        if self.path == "/relay/live-token":
            return self.handle_live_token()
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


    # -- voice channel ---------------------------------------------------
    def handle_voice_submit(self):
        """Phone submits one recognized utterance."""
        token = self.token()
        if not token:
            return self.send_json(401, {"ok": False, "error": "bad_token"})
        data = self.read_json(MAX_VOICE_BODY)
        if not isinstance(data, dict) or not str(data.get("text", "")).strip():
            return self.send_json(400, {"ok": False, "error": "bad_json"})
        ch = channel_for(token)
        voice_id = secrets.token_hex(8)
        with ch.cond:
            ch.last_seen = time.time()
            ch.voice_queue.append({
                "id": voice_id,
                "text": str(data["text"])[:MAX_VOICE_TEXT],
                "package": str(data.get("package", ""))[:200],
                "context": str(data.get("context", ""))[:4000],
                "ts": time.time(),
            })
            ch.cond.notify_all()
        return self.send_json(200, {"ok": True, "id": voice_id})

    def handle_voice_next(self):
        """Muse long-polls for the next spoken command."""
        token = self.token()
        if not token:
            return self.send_json(401, {"ok": False, "error": "bad_token"})
        ch = channel_for(token)
        deadline = time.time() + POLL_WAIT
        with ch.cond:
            while not ch.voice_queue:
                remaining = deadline - time.time()
                if remaining <= 0:
                    return self.send_empty(204)
                ch.cond.wait(remaining)
            item = ch.voice_queue.pop(0)  # delivered once, then gone
        return self.send_json(200, {
            "id": item["id"], "text": item["text"],
            "package": item["package"], "context": item["context"],
        })

    def handle_voice_reply(self):
        """Muse posts the spoken reply for one voice command."""
        token = self.token()
        if not token:
            return self.send_json(401, {"ok": False, "error": "bad_token"})
        data = self.read_json(MAX_VOICE_BODY)
        if not isinstance(data, dict) or "id" not in data \
                or not str(data.get("text", "")).strip():
            return self.send_json(400, {"ok": False, "error": "bad_json"})
        ch = channel_for(token)
        with ch.cond:
            ch.voice_replies[str(data["id"])] = {
                "text": str(data["text"])[:MAX_VOICE_TEXT],
                "ts": time.time(),
            }
            ch.cond.notify_all()
        return self.send_json(200, {"ok": True})

    def handle_voice_wait(self):
        """Phone long-polls for the reply to its utterance."""
        token = self.token()
        if not token:
            return self.send_json(401, {"ok": False, "error": "bad_token"})
        voice_id = ""
        if "?" in self.path:
            for pair in self.path.split("?", 1)[1].split("&"):
                if pair.startswith("id="):
                    voice_id = pair[3:][:64]
        if not voice_id:
            return self.send_json(400, {"ok": False, "error": "missing_id"})
        ch = channel_for(token)
        deadline = time.time() + POLL_WAIT
        with ch.cond:
            ch.last_seen = time.time()
            while voice_id not in ch.voice_replies:
                remaining = deadline - time.time()
                if remaining <= 0:
                    return self.send_empty(204)
                ch.cond.wait(remaining)
            reply = ch.voice_replies.pop(voice_id)  # delivered once
            ch.last_seen = time.time()
        return self.send_json(200, {"ok": True, "reply": reply["text"]})

    # -- realtime voice (Gemini Live) ------------------------------------
    def handle_live_token(self):
        """Phone asks for a locked ephemeral Gemini Live token."""
        token = self.token()
        if not token:
            return self.send_json(401, {"ok": False, "error": "bad_token"})
        api_key = os.environ.get("GEMINI_API_KEY", "")
        if not api_key:
            return self.send_json(503, {
                "ok": False, "error": "live_not_configured",
                "message": "صدای زنده روی سرور هنوز فعال نشده؛ "
                           "از منوی برنامه حالت معمولی را انتخاب کن.",
            })
        ch = channel_for(token)
        now = time.time()
        with ch.cond:
            ch.last_seen = now
            if now - ch.last_live_mint < LIVE_TOKEN_MIN_INTERVAL:
                return self.send_json(429, {
                    "ok": False, "error": "too_fast",
                    "message": "یه لحظه صبر کن و دوباره شروع کن.",
                })
            ch.last_live_mint = now
        try:
            name = mint_live_token(api_key)
        except urllib.error.HTTPError as e:
            # Never echo Google's body; it may contain key details.
            return self.send_json(502, {
                "ok": False, "error": "live_upstream",
                "message": "گوگل توکن صدای زنده رو نداد؛ "
                           "شاید سقف رایگان امروز تموم شده.",
            })
        except Exception:
            return self.send_json(502, {
                "ok": False, "error": "live_upstream",
                "message": "به گوگل وصل نشدم؛ اینترنت سرور رو چک کن.",
            })
        return self.send_json(200, {"ok": True, "token": name,
                                    "model": LIVE_MODEL})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8766"))
    threading.Thread(target=cleanup, daemon=True).start()
    print(f"astolfo relay listening on {port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
