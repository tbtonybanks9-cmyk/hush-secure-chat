"""Hush web gateway: serves the chat page and does ALL cryptography in Python.

Browser (HTML/JS) <--HTTPS, long-polling--> web_gateway.py <--AES-256-GCM over TCP--> server.py

Security design (a small hybrid cryptosystem):
  1. Every user has an X25519 key pair. Public keys are shared through the server.
  2. For each pair of users, both sides compute the SAME secret with ECDH and turn it into an
     AES-256 key with HKDF. Nobody types or sends that key - it is never on the network.
  3. Messages are encrypted with AES-256-GCM using that shared key ("DM1:" payload).
     The chat server only forwards ciphertext, it cannot read direct messages.
  4. Optional extra lock: the sender can also protect a message with a secret CODE
     ("E2E1:" payload) - the receiver then sees ciphertext until they enter the code.
  5. The whole thing travels inside the channel-encrypted TCP connection (what Wireshark sees).

The browser talks to us with plain POST requests (no WebSockets / Server-Sent Events), so it works
behind any proxy or tunnel. Live updates use long-polling: the browser asks "anything new after #N?"
and we answer as soon as there is something (or after ~25 seconds with an empty list).

Usage: python web_gateway.py [--web-host 127.0.0.1] [--web-port 8000] [--chat-host 127.0.0.1]
                             [--chat-port 5000] [--key PASSPHRASE]
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from common import derive_channel_key, recv_encrypted_ex, send_encrypted

HERE = os.path.dirname(os.path.abspath(__file__))
CFG = {}
sessions = {}                 # token -> Session
sessions_lock = threading.Lock()

DM_PREFIX = "DM1:"            # encrypted with the ECDH-derived shared key
E2E_PREFIX = "E2E1:"          # optional extra lock with a secret code

POLL_HOLD = 25                # seconds a poll request waits for news
SESSION_GRACE = 40            # a session with no poll for this long is closed (tab closed / phone asleep)
MAX_SESSIONS = 1000
MAX_BODY = 64 * 1024
AUTH_PER_MINUTE = 30          # sign-in / sign-up requests per visitor address per minute
SEND_BURST, SEND_WINDOW = 30, 10   # at most 30 messages per 10 seconds per user

auth_log = {}                 # ip -> recent auth timestamps
auth_lock = threading.Lock()


# ---------------- optional "secret code" lock ----------------
def _code_key(code, salt):
    return hashlib.pbkdf2_hmac("sha256", code.encode(), salt, 100_000, dklen=32)


def e2e_encrypt(text, code):
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(_code_key(code, salt)).encrypt(nonce, text.encode(), None)
    return E2E_PREFIX + base64.b64encode(salt + nonce + ct).decode()


def e2e_decrypt(payload, code):
    raw = base64.b64decode(payload[len(E2E_PREFIX):])
    salt, nonce, ct = raw[:16], raw[16:28], raw[28:]
    return AESGCM(_code_key(code, salt)).decrypt(nonce, ct, None).decode()


def payload_hex(payload):
    return base64.b64decode(payload[len(E2E_PREFIX):]).hex()


# ---------------- sessions ----------------
class Session:
    def __init__(self, sock, user, password):
        self.sock, self.user = sock, user
        self.send_lock = threading.Lock()
        self.cond = threading.Condition()
        self.events, self.seq = [], 0          # event log for long-polling
        self.polling, self.last_seen = 0, time.time()
        self.closed = False
        self.sent_times = []
        # Remember a verifier of the password so a refresh/re-login can replace a lingering old session.
        self.verifier = hashlib.sha256(b"verify|" + user.encode() + b"|" + password.encode()).digest()
        # Key pair derived from the password: the same user always gets the same key pair, so messages
        # sent while they were offline can still be decrypted when they log in again. (A real app would
        # keep a random private key on the user's own device instead.)
        seed = hashlib.pbkdf2_hmac("sha256", password.encode(), b"hush-x25519|" + user.encode(), 100_000, 32)
        self.priv = X25519PrivateKey.from_private_bytes(seed)
        self.pub_hex = self.priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        self.peers = {}    # name -> public key hex
        self.keys = {}     # name -> (public key hex, derived AES key)
        self.pending = []  # messages that arrived before we knew the sender's public key

    # ----- event log -----
    def push(self, ev):
        with self.cond:
            self.seq += 1
            ev["seq"] = self.seq
            self.events.append(ev)
            del self.events[:-500]
            self.cond.notify_all()

    def poll(self, after):
        """Return events newer than `after` (waiting up to POLL_HOLD seconds if there are none)."""
        deadline = time.time() + POLL_HOLD
        with self.cond:
            self.polling += 1
            try:
                self.events = [e for e in self.events if e["seq"] > after]   # acknowledged ones can go
                while not self.events and not self.closed:
                    left = deadline - time.time()
                    if left <= 0:
                        break
                    self.cond.wait(left)
                return list(self.events), self.seq
            finally:
                self.polling -= 1
                self.last_seen = time.time()

    # ----- crypto -----
    def transmit(self, obj):
        with self.send_lock:
            return send_encrypted(self.sock, CFG["key"], obj)

    def dm_key(self, peer):
        """Shared AES-256 key with `peer`, derived by ECDH + HKDF (identical on both sides)."""
        pub = self.peers.get(peer)
        if not pub:
            raise KeyError(peer)
        cached = self.keys.get(peer)
        if cached and cached[0] == pub:
            return cached[1]
        shared = self.priv.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(pub)))
        info = b"secure-chat-dm-v1|" + "|".join(sorted([self.user, peer])).encode()
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared)
        self.keys[peer] = (pub, key)
        return key

    def fingerprint(self, peer):
        """Short code both users can compare to prove nobody swapped the keys (anti-MITM)."""
        h = hashlib.sha256(b"fingerprint|" + self.dm_key(peer)).hexdigest()[:16].upper()
        return "-".join(h[i:i + 4] for i in range(0, 16, 4))

    # ----- receiving from the chat server -----
    def pump(self):
        try:
            while True:
                obj, frame = recv_encrypted_ex(self.sock, CFG["key"])
                kind = obj.get("type")
                if kind == "users":
                    for info in obj.get("users", []):
                        self.on_contact(info)
                    waiting, self.pending = self.pending, []   # retry messages that waited for a key
                    for o, f in waiting:
                        self.on_msg(o, f, retry=True)
                elif kind == "status":
                    self.on_contact({"name": obj.get("name"), "exists": True,
                                     "online": obj.get("online"), "pub": obj.get("pub", "")})
                elif kind == "results":
                    self.push({"type": "results", "q": obj.get("q", ""), "users": obj.get("users", [])})
                elif kind == "receipt":
                    self.push({"type": "receipt", "id": obj.get("id"), "status": obj.get("status"), "to": obj.get("to")})
                elif kind == "signal":
                    self.push({"type": "signal", "from": obj.get("from"), "kind": obj.get("kind")})
                elif kind == "error":
                    self.push({"type": "error", "text": obj.get("text", "error")})
                elif kind == "msg" and obj.get("from") != "server":
                    self.on_msg(obj, frame)
        except Exception:
            pass
        finally:
            self.closed = True
            self.push({"type": "closed"})

    def on_contact(self, info):
        name = info.get("name")
        if not name or name == self.user:
            return
        pub = info.get("pub") or ""
        if pub:
            self.peers[name] = pub
        fp = None
        if name in self.peers:
            try:
                fp = self.fingerprint(name)
            except Exception:
                fp = None
        self.push({"type": "contact", "name": name, "exists": info.get("exists", True),
                   "online": bool(info.get("online")), "fp": fp})

    def on_msg(self, obj, frame, retry=False):
        sender, text = obj["from"], obj["text"]
        ev = {"type": "msg", "from": sender, "cipher": frame.hex(), "ts": obj.get("ts") or time.time(), "id": obj.get("id", "")}
        if text.startswith(DM_PREFIX):
            try:
                raw = base64.b64decode(text[len(DM_PREFIX):])
            except ValueError:
                return
            ev["dm"] = raw.hex()
            if sender not in self.peers and not retry:
                self.pending.append((obj, frame))     # ask the server for their public key first
                try:
                    self.transmit({"type": "watch", "users": [sender]})
                except OSError:
                    pass
                return
            try:
                inner = AESGCM(self.dm_key(sender)).decrypt(raw[:12], raw[12:], None).decode()
            except (KeyError, InvalidTag, ValueError):
                ev["text"] = "Could not decrypt this message (unknown or wrong key)."
                ev["failed"] = True
            else:
                if inner.startswith(E2E_PREFIX):
                    ev.update(locked=True, payload=inner, inner=payload_hex(inner))
                else:
                    ev["text"] = inner
        else:
            ev["text"] = text   # legacy plaintext frame
        self.push(ev)

    def allow_send(self):
        now = time.time()
        self.sent_times = [t for t in self.sent_times if now - t < SEND_WINDOW]
        if len(self.sent_times) >= SEND_BURST:
            return False
        self.sent_times.append(now)
        return True

    def close(self):
        self.closed = True
        # shutdown() first: it wakes the thread blocked in recv() and tells the server right away
        for action in (lambda: self.sock.shutdown(socket.SHUT_RDWR), self.sock.close):
            try:
                action()
            except OSError:
                pass
        with self.cond:
            self.cond.notify_all()


def drop_session(token):
    with sessions_lock:
        sess = sessions.pop(token, None)
    if sess:
        sess.close()


def sweeper():
    """Closes sessions whose browser stopped polling (tab closed, phone locked, network lost)."""
    while True:
        time.sleep(10)
        now = time.time()
        with sessions_lock:
            dead = [t for t, s in sessions.items()
                    if s.closed or (s.polling == 0 and now - s.last_seen > SESSION_GRACE)]
        for t in dead:
            drop_session(t)
        with auth_lock:
            for ip in [i for i, ts in auth_log.items() if not ts or now - ts[-1] > 120]:
                auth_log.pop(ip, None)


# ---------------- HTTP ----------------
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 90   # drops connections that stall mid-request

    def log_message(self, *a):
        pass

    def client_ip(self):
        # Behind a hosting proxy the real visitor address is the LAST entry the proxy appended.
        fwd = self.headers.get("X-Forwarded-For", "")
        if fwd:
            return fwd.split(",")[-1].strip()[:64]
        return self.client_address[0]

    def _headers(self, ctype, length):
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                         "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if self.headers.get("X-Forwarded-Proto") == "https":
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.end_headers()

    def _json(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self._headers("application/json", len(data))
        self.wfile.write(data)

    def _text(self, code, ctype, data):
        self.send_response(code)
        self._headers(ctype, len(data))
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0))
        if n > MAX_BODY:
            raise ValueError("too large")
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            page = os.path.join(HERE, "web", "index.html")
            try:
                with open(page, "rb") as f:
                    data = f.read()
            except OSError:
                print("ERROR: missing", page)
                return self._text(500, "text/plain; charset=utf-8",
                                  ("index.html not found.\nExpected it here:\n" + page +
                                   "\nCreate a folder named 'web' next to web_gateway.py and put index.html inside it.").encode())
            self._text(200, "text/html; charset=utf-8", data)
        elif path == "/healthz":
            self._text(200, "text/plain", b"ok")
        else:
            self._json(404, {"error": "not found"})

    def throttled(self):
        ip, now = self.client_ip(), time.time()
        with auth_lock:
            ts = [t for t in auth_log.get(ip, []) if now - t < 60]
            ts.append(now)
            auth_log[ip] = ts
            return len(ts) > AUTH_PER_MINUTE

    def connect_chat(self, mode, user, pw):
        sock = socket.create_connection((CFG["chat_host"], CFG["chat_port"]), timeout=8)
        try:
            send_encrypted(sock, CFG["key"], {"type": mode, "user": user, "pass": pw, "ip": self.client_ip()})
            reply, _ = recv_encrypted_ex(sock, CFG["key"])
        except Exception:
            sock.close()
            raise
        sock.settimeout(None)
        return sock, reply

    def do_login(self, body, mode):
        if self.throttled():
            return self._json(429, {"error": "Too many attempts. Please wait a minute."})
        user, pw = str(body.get("user", "")).strip().lower(), str(body.get("pass", ""))
        if not user or not pw or len(user) > 40 or len(pw) > 128:
            return self._json(400, {"error": "Enter a username and a password."})
        with sessions_lock:
            if len(sessions) >= MAX_SESSIONS:
                return self._json(503, {"error": "The server is full right now. Try again in a few minutes."})
        try:
            sock, reply = self.connect_chat(mode, user, pw)
            if not reply.get("ok") and "elsewhere" in str(reply.get("reason", "")):
                # Often just our own leftover session (page refresh). Replace it if the password matches.
                ver = hashlib.sha256(b"verify|" + user.encode() + b"|" + pw.encode()).digest()
                with sessions_lock:
                    old = [t for t, s in sessions.items() if s.user == user and hmac.compare_digest(s.verifier, ver)]
                if old:
                    for t in old:
                        drop_session(t)
                    time.sleep(0.4)
                    sock, reply = self.connect_chat("login", user, pw)
        except Exception:
            return self._json(502, {"error": "Cannot reach the chat server right now. Please try again."})
        if not reply.get("ok"):
            sock.close()
            code = 401 if not reply.get("reason") else 400
            return self._json(code, {"error": reply.get("reason", "Wrong username or password.")})
        sess = Session(sock, user, pw)
        token = secrets.token_urlsafe(24)
        with sessions_lock:
            sessions[token] = sess
        threading.Thread(target=sess.pump, daemon=True).start()
        sess.transmit({"type": "pub", "key": sess.pub_hex})   # publish PUBLIC key for the key exchange
        self._json(200, {"token": token, "user": user, "new": mode == "register"})

    def do_POST(self):
        try:
            body = self._body()
        except (ValueError, TypeError):
            return self._json(400, {"error": "bad request"})
        path = urlparse(self.path).path

        if path == "/api/login":
            return self.do_login(body, "login")
        if path == "/api/register":
            return self.do_login(body, "register")

        token = str(body.get("token", ""))
        with sessions_lock:
            sess = sessions.get(token)
        if not sess or sess.closed:
            return self._json(401, {"error": "invalid session"})
        sess.last_seen = time.time()

        if path == "/api/poll":
            try:
                after = int(body.get("after", 0))
            except (TypeError, ValueError):
                after = 0
            events, seq = sess.poll(after)
            if sess.closed:
                with sessions_lock:
                    sessions.pop(token, None)
            return self._json(200, {"events": events, "seq": seq})

        if path == "/api/logout":
            drop_session(token)
            return self._json(200, {"ok": True})

        try:
            if path == "/api/watch":
                names = [str(n).strip().lower() for n in body.get("users", [])][:100]
                sess.transmit({"type": "watch", "users": names})
                return self._json(200, {"ok": True})

            if path == "/api/search":
                sess.transmit({"type": "search", "q": str(body.get("q", ""))[:20]})
                return self._json(200, {"ok": True})

            if path == "/api/send":
                to = str(body.get("to", "")).strip().lower()
                text = str(body.get("text", "")).strip()[:2000]
                code = str(body.get("code", ""))[:200]
                if not text:
                    return self._json(400, {"error": "empty"})
                if not to:
                    return self._json(400, {"error": "Choose a contact first."})
                if not sess.allow_send():
                    return self._json(429, {"error": "You are sending too fast. Slow down a little."})
                try:
                    key = sess.dm_key(to)
                except KeyError:
                    return self._json(400, {"error": f"{to} has not opened Hush yet, so there is no encryption key for them."})
                inner = e2e_encrypt(text, code) if code else text
                nonce = os.urandom(12)
                raw = nonce + AESGCM(key).encrypt(nonce, inner.encode(), None)
                payload = DM_PREFIX + base64.b64encode(raw).decode()
                mid = secrets.token_hex(6)   # lets the sender match delivery / read receipts to this message
                frame = sess.transmit({"type": "msg", "to": to, "text": payload, "id": mid})
                return self._json(200, {"id": mid, "cipher": frame.hex(), "dm": raw.hex(), "ts": time.time(), "locked": bool(code)})

            if path == "/api/signal":
                kind, to = str(body.get("kind", "")), str(body.get("to", "")).strip().lower()
                if kind not in ("typing", "read") or not to:
                    return self._json(400, {"error": "bad signal"})
                sess.transmit({"type": "signal", "to": to, "kind": kind})
                return self._json(200, {"ok": True})

            if path == "/api/decrypt":
                try:
                    text = e2e_decrypt(str(body.get("payload", "")), str(body.get("code", "")))
                except (InvalidTag, ValueError):
                    return self._json(400, {"error": "Wrong code - cannot decrypt this message."})
                return self._json(200, {"text": text})
        except OSError:
            return self._json(502, {"error": "disconnected"})

        self._json(404, {"error": "not found"})


def run(web_host="127.0.0.1", web_port=8000, chat_host="127.0.0.1", chat_port=5000, key="class-demo-passphrase"):
    CFG.update(chat_host=chat_host, chat_port=chat_port, key=derive_channel_key(key))
    threading.Thread(target=sweeper, daemon=True).start()
    srv = ThreadingHTTPServer((web_host, web_port), Handler)
    srv.daemon_threads = True
    print(f"Hush web page on http://{web_host}:{web_port}  (chat server {chat_host}:{chat_port})")
    srv.serve_forever()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--web-host", default="127.0.0.1")
    p.add_argument("--web-port", type=int, default=8000)
    p.add_argument("--chat-host", default="127.0.0.1")
    p.add_argument("--chat-port", type=int, default=5000)
    p.add_argument("--key", default="class-demo-passphrase")
    a = p.parse_args()
    run(a.web_host, a.web_port, a.chat_host, a.chat_port, a.key)


if __name__ == "__main__":
    main()