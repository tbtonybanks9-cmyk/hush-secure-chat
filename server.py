"""Hush chat server.

Usage:
  python server.py [--host 127.0.0.1] [--port 5000] [--key PASSPHRASE]
  python server.py adduser <username> <password>      # optional: create/reset an account from the command line

What the server does
  - lets anybody create an account (register) and sign in (salted PBKDF2 hashes, lockouts, rate limits)
  - lets users search for other usernames and "watch" the people they chat with (online status + public key)
  - relays end-to-end encrypted direct messages and small "signals" (typing / read receipts)
  - keeps messages for people who are offline and delivers them when they sign in
  - sends delivery receipts back to the sender: "queued" (receiver offline) or "delivered"
The server never sees a private key. Direct-message payloads are encrypted, so it only stores/forwards ciphertext.

Environment variables (all optional): DATA_DIR, MAX_USERS, REG_PER_HOUR
"""
import argparse
import hmac
import json
import os
import re
import socket
import sys
import threading
import time

from cryptography.exceptions import InvalidTag

from common import (derive_channel_key, hash_password, recv_encrypted,
                    send_encrypted)

BASE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR") or BASE
os.makedirs(DATA_DIR, exist_ok=True)
USERS_FILE = os.path.join(DATA_DIR, "users.json")   # salted password hashes
PUBS_FILE = os.path.join(DATA_DIR, "pubs.json")     # public keys only (safe to store)
MAX_FAILS, LOCK_SECONDS, QUEUE_LIMIT = 5, 30, 200
MAX_USERS = int(os.environ.get("MAX_USERS", "5000"))
REG_PER_HOUR = int(os.environ.get("REG_PER_HOUR", "10"))   # accounts one network may create per hour
NAME_RE = re.compile(r"^[a-z0-9_]{3,20}$")


# ---------------- storage ----------------
def _load_json(path):
    if os.path.exists(path):
        try:
            with open(path) as f:
                return json.load(f)
        except ValueError:
            return {}
    return {}


def _save_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2)
    os.replace(tmp, path)   # atomic: a crash can never leave a half-written file


users_lock = threading.Lock()
_users, _users_mtime = {}, None


def load_users():
    """Registered users (cached; re-read if the file was changed from outside, e.g. by `adduser`)."""
    global _users, _users_mtime
    with users_lock:
        try:
            mtime = os.path.getmtime(USERS_FILE)
        except OSError:
            mtime = None
        if mtime != _users_mtime:
            _users, _users_mtime = _load_json(USERS_FILE), mtime
        return _users


def valid_name(name):
    return bool(NAME_RE.match(name)) and name != "server"


def add_user(username, password, overwrite=False):
    global _users, _users_mtime
    username = username.strip().lower()
    if not valid_name(username):
        raise ValueError("Username must be 3-20 characters: letters, numbers or _.")
    if not (6 <= len(password) <= 128):
        raise ValueError("Password must be 6-128 characters.")
    salt = os.urandom(16)
    entry = {"salt": salt.hex(), "hash": hash_password(password, salt)}
    with users_lock:
        users = _load_json(USERS_FILE)
        if username in users and not overwrite:
            raise KeyError(username)
        users[username] = entry
        _save_json(USERS_FILE, users)
        _users, _users_mtime = users, os.path.getmtime(USERS_FILE)


def check_login(username, password):
    u = load_users().get(username)
    if not u:
        return False
    expected = hash_password(password, bytes.fromhex(u["salt"]))
    return hmac.compare_digest(expected, u["hash"])  # constant-time comparison


# ---------------- state ----------------
clients = {}            # username -> socket (signed in)
ready = set()           # users whose public key was published this session (they can receive messages)
pubs = _load_json(PUBS_FILE)   # username -> public key hex, kept even while the user is offline
queues = {}             # username -> messages waiting for them to come online
watch = {}              # username -> set of usernames whose status they follow
fails = {}              # (ip, username) -> [failed count, locked-until timestamp]
reg_log = {}            # ip -> timestamps of recent registrations
lock = threading.Lock()
send_lock = threading.Lock()  # one frame at a time so concurrent threads never interleave bytes


def safe_send(sock, key, obj):
    with send_lock:
        send_encrypted(sock, key, obj)


def locked_out(k):
    e = fails.get(k)
    return bool(e and e[1] > time.time())


def record_fail(k):
    if len(fails) > 5000:   # forget expired entries so this dictionary cannot grow forever
        now = time.time()
        for old in [x for x, e in fails.items() if e[1] < now and e[0] == 0]:
            fails.pop(old, None)
    e = fails.setdefault(k, [0, 0])
    e[0] += 1
    if e[0] >= MAX_FAILS:
        e[0], e[1] = 0, time.time() + LOCK_SECONDS


def register(user, pw, ip):
    """Create an account. Returns an error message, or None on success."""
    if not valid_name(user):
        return "Username must be 3-20 characters: letters, numbers or _."
    if not (6 <= len(pw) <= 128):
        return "Password must be 6-128 characters."
    now = time.time()
    with lock:
        recent = [t for t in reg_log.get(ip, []) if now - t < 3600]
        reg_log[ip] = recent
        if len(recent) >= REG_PER_HOUR:
            return "Too many accounts were created from your network. Please try again later."
    if len(load_users()) >= MAX_USERS:
        return "Sorry, sign-ups are full right now."
    try:
        add_user(user, pw)
    except KeyError:
        return "That username is already taken."
    with lock:
        reg_log.setdefault(ip, []).append(now)
    print(f"[new] account '{user}' created")
    return None


def info_for(names):
    users = load_users()
    return [{"name": n, "exists": n in users, "online": n in ready, "pub": pubs.get(n, "")} for n in names]


def send_to(user, payload, key, need_ready=True):
    """Send to a signed-in user. Returns False if they are offline (or not ready yet)."""
    with lock:
        target = clients.get(user) if (user in ready or not need_ready) else None
    if not target:
        return False
    try:
        safe_send(target, key, payload)
        return True
    except OSError:
        return False


def notify_watchers(name, online, key):
    """Tell the people who follow `name` that they came online / went offline."""
    with lock:
        targets = [s for u, s in clients.items() if u != name and name in watch.get(u, ())]
    msg = {"type": "status", "name": name, "online": online, "pub": pubs.get(name, "")}
    for s in targets:
        try:
            safe_send(s, key, msg)
        except OSError:
            pass


def broadcast_legacy(sender, text, key):
    """Old command-line clients never publish a key; they chat in one shared room (course demo)."""
    with lock:
        targets = [s for n, s in clients.items() if n != sender and n not in ready]
    for s in targets:
        try:
            safe_send(s, key, {"type": "msg", "from": sender, "text": text})
        except OSError:
            pass


def flush_queue(user, key):
    """Deliver messages that arrived while `user` was offline, and tell the senders."""
    with lock:
        pending = queues.pop(user, [])
    for i, p in enumerate(pending):
        if not send_to(user, p, key):
            with lock:
                queues[user] = pending[i:] + queues.get(user, [])
            return
        send_to(p["from"], {"type": "receipt", "id": p["id"], "to": user, "status": "delivered"}, key)


# ---------------- one connection ----------------
def handle(conn, addr, key):
    username = None
    try:
        # 1. Sign in or create an account (credentials travel inside the encrypted channel)
        conn.settimeout(15)   # a connection that never speaks is dropped
        first = recv_encrypted(conn, key)
        mode = first.get("type")
        if mode not in ("login", "register"):
            return
        user = str(first.get("user", "")).strip().lower()
        pw = str(first.get("pass", ""))
        ip = str(first.get("ip") or addr[0])[:64]   # the real visitor address, passed on by the web gateway
        k = (ip, user)
        if mode == "register":
            err = register(user, pw, ip)
            if err:
                send_encrypted(conn, key, {"type": "auth", "ok": False, "reason": err})
                return
        elif locked_out(k):
            send_encrypted(conn, key, {"type": "auth", "ok": False,
                                       "reason": f"Too many failed attempts. Wait {LOCK_SECONDS} seconds."})
            return
        if not check_login(user, pw):
            record_fail(k)
            send_encrypted(conn, key, {"type": "auth", "ok": False})
            print(f"[!] Failed login for '{user}'")
            return
        fails.pop(k, None)
        with lock:
            if user in clients:
                # `username` stays None here, so cleanup below will not touch the real session
                send_encrypted(conn, key, {"type": "auth", "ok": False, "reason": "Already signed in elsewhere."})
                return
            clients[user] = conn
            username = user
            # reply while holding the lock so no other message can reach this socket before the reply
            safe_send(conn, key, {"type": "auth", "ok": True})
        conn.settimeout(None)
        print(f"[+] {username} connected")
        broadcast_legacy("server", f"{username} joined", key)

        # 2. Relay loop
        last_search = 0.0
        while True:
            m = recv_encrypted(conn, key)
            kind = m.get("type")

            if kind == "pub":
                pubs[username] = str(m.get("key", ""))[:128]
                _save_json(PUBS_FILE, pubs)
                with lock:
                    ready.add(username)
                notify_watchers(username, True, key)
                flush_queue(username, key)   # deliver what arrived while they were away

            elif kind == "watch":            # follow people: reply with their status and public key
                names = [str(n).strip().lower() for n in m.get("users", [])][:100]
                names = [n for n in names if NAME_RE.match(n)]
                with lock:
                    w = watch.setdefault(username, set())
                    if len(w) < 500:
                        w.update(names)
                safe_send(conn, key, {"type": "users", "users": info_for(names)})

            elif kind == "search":           # find people by username
                now = time.time()
                if now - last_search < 0.2:
                    continue
                last_search = now
                q = str(m.get("q", "")).strip().lower()[:20]
                found = []
                if len(q) >= 2:
                    found = sorted((n for n in load_users() if q in n and n != username),
                                   key=lambda n: (not n.startswith(q), n))[:20]
                safe_send(conn, key, {"type": "results", "q": q,
                                      "users": [{"name": n, "online": n in ready} for n in found]})

            elif kind == "msg":
                text, mid = str(m.get("text", ""))[:12000], str(m.get("id", ""))[:32]
                to = str(m.get("to", "")).strip().lower()
                if not to:
                    broadcast_legacy(username, text, key)
                elif to == username:
                    safe_send(conn, key, {"type": "error", "text": "You cannot message yourself."})
                elif to not in load_users():
                    safe_send(conn, key, {"type": "error", "text": f"There is no user named {to}."})
                else:
                    print(f"[relay] {username} -> {to}: {text[:40]}")
                    payload = {"type": "msg", "from": username, "text": text, "ts": time.time(), "id": mid}
                    if send_to(to, payload, key):
                        status = "delivered"      # receiver is online
                    else:
                        status = "queued"         # receiver offline: keep it until they sign in
                        with lock:
                            q = queues.setdefault(to, [])
                            q.append(payload)
                            del q[:-QUEUE_LIMIT]
                    safe_send(conn, key, {"type": "receipt", "id": mid, "to": to, "status": status})

            elif kind == "signal":  # typing indicator / read receipt (no content)
                sig, to = m.get("kind"), str(m.get("to", "")).strip().lower()
                if sig in ("typing", "read") and to:
                    send_to(to, {"type": "signal", "from": username, "kind": sig}, key)
    except InvalidTag:
        print(f"[!] {addr}: bad key or tampered message - dropping")
    except (ConnectionError, OSError, ValueError):
        pass
    finally:
        if username:
            with lock:
                clients.pop(username, None)
                ready.discard(username)
                watch.pop(username, None)
            notify_watchers(username, False, key)
            broadcast_legacy("server", f"{username} left", key)
            print(f"[-] {username} disconnected")
        conn.close()


def serve(host, port, key):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(128)
    print(f"Chat server listening on {host}:{port} (AES-256-GCM channel)")
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle, args=(conn, addr, key), daemon=True).start()


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "adduser":
        if len(sys.argv) != 4:
            sys.exit("usage: python server.py adduser <username> <password>")
        try:
            add_user(sys.argv[2], sys.argv[3], overwrite=True)
        except ValueError as e:
            sys.exit(str(e))
        return print(f"User '{sys.argv[2].lower()}' saved to {USERS_FILE}")

    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5000)
    p.add_argument("--key", default="class-demo-passphrase", help="shared passphrase -> AES-256 channel key")
    a = p.parse_args()
    serve(a.host, a.port, derive_channel_key(a.key))


if __name__ == "__main__":
    main()