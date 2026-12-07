"""Shared crypto + framing for the secure chat app.

Channel security: AES-256-GCM (symmetric, authenticated encryption).
Key: derived from a shared passphrase with PBKDF2-HMAC-SHA256.
Wire format of every frame:  [4-byte length][12-byte nonce][ciphertext+16-byte GCM tag]
"""
import json
import os
import struct
import hashlib

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Fixed, public salt for deriving the channel key (the passphrase is the secret).
CHANNEL_SALT = b"secure-chat-demo-salt-v1"


def derive_channel_key(passphrase: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), CHANNEL_SALT, 200_000, dklen=32)


def hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000).hex()


def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def send_encrypted(sock, key: bytes, obj: dict) -> bytes:
    """Encrypt a dict as JSON and send it. Returns the raw frame (for demo logging)."""
    nonce = os.urandom(12)  # must be unique per message with the same key
    ct = AESGCM(key).encrypt(nonce, json.dumps(obj).encode(), None)
    frame = nonce + ct
    sock.sendall(struct.pack(">I", len(frame)) + frame)
    return frame


def recv_encrypted_ex(sock, key: bytes):
    """Receive one frame. Returns (decoded dict, raw encrypted frame)."""
    (length,) = struct.unpack(">I", _recv_exact(sock, 4))
    if length > 1_000_000:
        raise ValueError("frame too large")
    frame = _recv_exact(sock, length)
    nonce, ct = frame[:12], frame[12:]
    # Raises InvalidTag if the message was tampered with or the key is wrong.
    return json.loads(AESGCM(key).decrypt(nonce, ct, None)), frame


def recv_encrypted(sock, key: bytes) -> dict:
    return recv_encrypted_ex(sock, key)[0]