"""Zero-width Unicode steganography. U+200B=0, U+200C=1 (cf. Priyansh-15 zero-width scheme)."""
from __future__ import annotations

from ..container import Frame, find_frames
from . import Method, register

ZWSP = "\u200b"
ZWNJ = "\u200c"

def _bits_of(data: bytes):
    for byte in data:
        for bit in range(8):
            yield (byte >> bit) & 1

def _stream_bits(stream: bytes):
    return list(_bits_of(stream))

def _bits_to_bytes(bits) -> bytes:
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        v = 0
        for b in range(8):
            v |= (bits[i + b] & 1) << b
        out.append(v)
    return bytes(out)

def _pack(frame: bytes) -> bytes:
    return len(frame).to_bytes(4, "big") + frame

@register
class TextZeroWidthMethod(Method):
    id = "text-zw"
    name = "Zero-width Unicode steganography"
    category = "text"
    carriers = {"text"}
    lossy_safe = False
    description = "Encode bits as zero-width space/non-joiner between/after letters; invisible text."

    def supports(self, fmt_kind: str, ext: str, cover: bytes) -> bool:
        return True

    def capacity(self, cover: bytes, **kw) -> int:
        return 1 << 30

    def encode(self, cover: bytes, frame: bytes, **kw) -> bytes:
        stream = _pack(frame)
        zwc = "".join(ZWNJ if b else ZWSP for b in _stream_bits(stream))
        if isinstance(cover, bytes):
            return cover + zwc.encode("utf-8")
        return (cover + zwc).encode("utf-8")

    def decode(self, stego: bytes, **kw) -> list[Frame]:
        try:
            text = stego.decode("utf-8", "replace") if isinstance(stego, bytes) else stego
        except Exception:
            return []
        bits = [1 if ch == ZWNJ else 0 for ch in text if ch in (ZWSP, ZWNJ)]
        if len(bits) < 32:
            return []
        n = int.from_bytes(_bits_to_bytes(bits[:32]), "big")
        total = 4 + n
        if n <= 0 or total * 8 > len(bits):
            return []
        payload = _bits_to_bytes(bits[:total * 8])[4:4 + n]
        return find_frames(payload)
