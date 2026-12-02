"""Cryptography helpers (from scratch XOR/RC4/base64 + optional AES-256-GCM).

Universal-decoder angle: detect *wrapping* (base64/hex/XOR-single-byte/RC4-with-password/
AES-GCM-with-password) and try to unwrap, then re-scan. Cannot break unknown keys.
"""
from __future__ import annotations

import base64
import hashlib
from typing import Optional

# ---- XOR ---------------------------------------------------------------------

def xor(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    k = bytes(key)
    return bytes(b ^ k[i % len(k)] for i, b in enumerate(data))

xor_encrypt = xor
xor_decrypt = xor

# ---- RC4 (KSA + PRGA), from scratch (cf. Priyansh-15 repo) -------------------

def rc4(key: bytes, data: bytes) -> bytes:
    if not key:
        raise ValueError("RC4 key must be non-empty")
    S = list(range(256))
    j = 0
    k = bytes(key)
    for i in range(256):
        j = (j + S[i] + k[i % len(k)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray(len(data))
    i = j = 0
    for n, byte in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out[n] = byte ^ S[(S[i] + S[j]) & 0xFF]
    return bytes(out)

# ---- base64 / hex wrapping ---------------------------------------------------

def b64e(data: bytes) -> bytes:
    return base64.b64encode(data)

def b64d(data: bytes) -> bytes:
    return base64.b64decode(data, validate=False)

def hexe(data: bytes) -> bytes:
    return data.hex().encode()

def hexd(s: bytes | str) -> bytes:
    if isinstance(s, bytes):
        s = s.decode("ascii", "ignore")
    s = "".join(s.split()).removeprefix("0x")
    if len(s) % 2:
        s = "0" + s
    return bytes.fromhex(s)

# ---- optional AES-256-GCM (cryptography) -------------------------------------

def have_aes() -> bool:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
        return True
    except Exception:
        return False

def derive_key(password: str | bytes, salt: bytes, *, n: int = 2**14, r: int = 8, p: int = 1) -> bytes:
    pw = password.encode() if isinstance(password, str) else password
    try:
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
        kdf = Scrypt(salt=salt, length=32, n=n, r=r, p=p)
        return kdf.derive(pw)
    except Exception:
        return hashlib.scrypt(pw, salt=salt, n=n, r=r, p=p, dklen=32)

def aes_gcm_encrypt(key: bytes, plaintext: bytes, *, nonce: Optional[bytes] = None, aad: bytes = b"") -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import os
    nonce = nonce or os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)  # ciphertext||tag appended by lib

def aes_gcm_decrypt(key: bytes, blob: bytes, *, aad: bytes = b"") -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce, ct = blob[:12], blob[12:]
    return AESGCM(key).decrypt(nonce, ct, aad)

# Password container for a payload: salt(16) + nonce(12) + ct||tag ; key=scrypt(password,salt)

def encrypt_payload(password: str, plaintext: bytes) -> bytes:
    import os
    salt = os.urandom(16)
    key = derive_key(password, salt)
    return salt + aes_gcm_encrypt(key, plaintext)

def decrypt_payload(password: str, blob: bytes) -> bytes:
    salt, rest = blob[:16], blob[16:]
    key = derive_key(password, salt)
    return aes_gcm_decrypt(key, rest)

# ---- XOR single-byte brute force --------------------------------------------

def _english_score(b: bytes) -> float:
    if not b:
        return 0.0
    printable = sum(1 for c in b if c in (9, 10, 13) or 32 <= c < 127)
    common = sum(b.lower().count(w) for w in (b"the ", b" and ", b"ing", b" you", b"flag", b"ctf"))
    return printable / len(b) + 0.1 * common

def xor_brute(data: bytes, *, top: int = 5) -> list[tuple[int, bytes, float]]:
    """Try all single-byte XOR keys; return top (key, plaintext, score)."""
    results = [(k, xor(data, bytes([k])), 0.0) for k in range(256)]
    results = [(k, pt, _english_score(pt)) for k, pt, _ in results]
    results.sort(key=lambda t: t[2], reverse=True)
    return results[:top]

# ---- detect + try to unwrap --------------------------------------------------

def try_unwrap(data: bytes) -> list[tuple[str, bytes]]:
    """Return [(method, unwrapped)] for any reversible wrapping we can undo w/o a key."""
    out: list[tuple[str, bytes]] = []
    stripped = data.strip()
    # base64
    try:
        if stripped and all(c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\r\n" for c in stripped):
            dec = base64.b64decode(stripped, validate=False)
            if dec and dec != data:
                out.append(("base64", dec))
    except Exception:
        pass
    # hex
    try:
        s = stripped.decode("ascii", "ignore").strip()
        if len(s) >= 2 and len(s) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in s):
            dec = bytes.fromhex(s)
            if dec and dec != data:
                out.append(("hex", dec))
    except Exception:
        pass
    # XOR single byte
    for k, pt, score in xor_brute(data, top=3):
        if pt != data and score > 0.85:
            out.append((f"xor-0x{k:02x}", pt))
    return out
