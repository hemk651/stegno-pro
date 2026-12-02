"""UniversalEncoder / UniversalDecoder dispatch over the method registry + `USTG1` container."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from . import crypto, formats
from .container import Frame, build_frame, find_frames
from .methods import Method, all_methods, get


class NeedPassword(Exception):
    pass

@dataclass
class Recovered:
    payload: bytes
    orig_name: str
    orig_type: str
    method: str
    enc: str
    confidence: float
    source: str
    flags: list[str]

def choose_method(name: Optional[str], fmt: formats.Fmt, cover: bytes) -> Method:
    if name and name != "auto":
        return get(name)
    # auto: prefer format-specific lossless, else universal append
    for mid in ("lsb-image", "lsb-audio", "zip-inject", "pe-cave"):
        m = get(mid)
        if m.available and m.supports(fmt.kind, fmt.ext, cover):
            return m
    return get("append")

def encode_payload(secret: bytes, password: Optional[str]) -> tuple[bytes, str, str]:
    """Return (payload_for_frame, enc, kdf)."""
    if password:
        if not crypto.have_aes():
            raise RuntimeError("AES-256-GCM requested but `cryptography` is not installed")
        return crypto.encrypt_payload(password, secret), "aes-256-gcm", "scrypt"
    return secret, "none", ""

def build_for(secret: bytes, *, orig_name: str = "", orig_type: str = "",
              method: str = "append", password: Optional[str] = None, note: str = "") -> bytes:
    payload, enc, kdf = encode_payload(secret, password)
    return build_frame(payload, orig_name=orig_name, orig_type=orig_type, orig_size=len(secret),
                       method=method, enc=enc, kdf=kdf, note=note)

def unwrap(frame: Frame, password: Optional[str] = None) -> bytes:
    if frame.enc == "aes-256-gcm":
        if not password:
            raise NeedPassword("payload is AES-256-GCM encrypted; password required")
        return crypto.decrypt_payload(password, frame.payload)
    return frame.payload

# ---- Universal Encoder -------------------------------------------------------

class UniversalEncoder:
    def __init__(self, cover: bytes):
        self.cover = cover
        self.fmt = formats.detect(cover)

    def methods(self) -> list[Method]:
        return [m for m in all_methods() if m.available and m.supports(self.fmt.kind, self.fmt.ext, self.cover)]

    def capacity(self, method: Optional[str] = None) -> int:
        m = choose_method(method, self.fmt, self.cover)
        return m.capacity(self.cover)

    def encode(self, secret: bytes, *, method: Optional[str] = None, password: Optional[str] = None,
               orig_name: str = "", orig_type: str = "", note: str = "", **kw: Any) -> bytes:
        m = choose_method(method, self.fmt, self.cover)
        if not m.available:
            raise NotImplementedError(f"method {m.id} is roadmap/unavailable")
        frame = build_for(secret, orig_name=orig_name, orig_type=orig_type, method=m.id,
                          password=password, note=note)
        cap = m.capacity(self.cover)
        if cap and len(frame) > cap and m.id != "append":
            raise ValueError(f"payload frame {len(frame)}B exceeds method capacity {cap}B for {m.id}")
        return m.encode(self.cover, frame, **kw)

# ---- Universal Decoder -------------------------------------------------------

class UniversalDecoder:
    def __init__(self, stego: bytes, password: Optional[str] = None):
        self.stego = stego
        self.password = password
        self.fmt = formats.detect(stego)

    def decode_with(self, method: str, **kw: Any) -> list[Recovered]:
        m = get(method)
        return [self._recover(f, m.id, 1.0, "method") for f in m.decode(self.stego, **kw)
                if self._ok(f)]

    def _ok(self, f: Frame) -> bool:
        return f.crc_ok

    def _recover(self, f: Frame, method: str, confidence: float, source: str) -> Recovered:
        from .flagscan import scan_flags
        try:
            payload = unwrap(f, self.password)
        except NeedPassword:
            payload = f.payload  # leave encrypted; flag-scan raw anyway
        return Recovered(payload=payload, orig_name=f.orig_name, orig_type=f.orig_type,
                         method=f.method or method, enc=f.enc, confidence=confidence,
                         source=source, flags=scan_flags(payload))

    def universal(self, **kw: Any):
        from .scanner import universal_scan
        return universal_scan(self.stego, password=self.password, **kw)
