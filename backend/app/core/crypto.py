import base64
import hashlib
import hmac
import json
import os
from typing import Any, Dict, Optional

from app.config import settings


def _derive_keys() -> tuple[bytes, bytes]:
    master = settings.SECRET_KEY.encode("utf-8")
    enc_key = hashlib.sha256(b"sentinelai:cred-enc:" + master).digest()
    mac_key = hashlib.sha256(b"sentinelai:cred-mac:" + master).digest()
    return enc_key, mac_key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    counter = 0
    total = 0
    while total < length:
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest()
        blocks.append(block)
        total += len(block)
        counter += 1
    return b"".join(blocks)[:length]


def encrypt_credentials_payload(payload: Optional[Dict[str, Any]]) -> Optional[str]:
    """
    Encrypts sensitive test credentials with a random 16-byte nonce, SHA-256 CTR stream,
    and Encrypt-then-MAC HMAC-SHA256 tag derived from SECRET_KEY.
    """
    if not payload:
        return None
    enc_key, mac_key = _derive_keys()
    plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    nonce = os.urandom(16)
    stream = _keystream(enc_key, nonce, len(plaintext))
    ciphertext = bytes(p ^ s for p, s in zip(plaintext, stream))
    tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    blob = base64.urlsafe_b64encode(nonce + tag + ciphertext).decode("ascii")
    return f"v1:{blob}"


def decrypt_credentials_payload(token: Optional[str]) -> Optional[Dict[str, Any]]:
    """
    Verifies HMAC-SHA256 tag in constant time before decrypting stored credentials.
    Returns None if token is empty or fails integrity check.
    """
    if not token or not token.startswith("v1:"):
        return None
    try:
        raw = base64.urlsafe_b64decode(token[3:].encode("ascii"))
        if len(raw) < 48:
            return None
        nonce = raw[:16]
        tag = raw[16:48]
        ciphertext = raw[48:]
        enc_key, mac_key = _derive_keys()
        expected = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            return None
        stream = _keystream(enc_key, nonce, len(ciphertext))
        plaintext = bytes(c ^ s for c, s in zip(ciphertext, stream))
        data = json.loads(plaintext.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None
