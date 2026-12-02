"""Whitespace steganography (SNOW-style): spaces/tabs at end of line + trailing blank line."""
from __future__ import annotations

from ..container import Frame, find_frames
from . import Method, register
from .lsb_image import _bits

SPACE = b" "
TAB = b"\t"

def _ws_encode_text(text: bytes, frame: bytes) -> bytes:
    payload = (len(frame).to_bytes(4, "big") + frame)
    bits = list(_bits(payload))
    lines = text.split(b"\n")
    # append marker space first so trailing whitespace isn't trimmed invisibly... keep simple
    out_lines = []
    i = 0
    for line in lines:
        # strip existing trailing ws on the line we manage
        core = line.rstrip(b" \t")
        if i < len(bits):
            core = core + (TAB if bits[i] else SPACE)
            i += 1
        out_lines.append(core)
    # if more bits than lines, append extra blank lines encoding remaining bits
    while i < len(bits):
        out_lines.append(TAB if bits[i] else SPACE)
        i += 1
    return b"\n".join(out_lines) + b"\n"

def _ws_decode_text(text: bytes) -> list[Frame]:
    bits: list[int] = []
    for line in text.split(b"\n"):
        stripped = line.rstrip(b" \t")
        trail = line[len(stripped):]
        if trail:
            bits.append(1 if trail[0:1] == TAB else 0)
    if len(bits) < 32:
        return []
    n = int.from_bytes(_pack_bits(bits[:32]), "big")
    total = 4 + n
    if n <= 0 or total * 8 > len(bits):
        return []
    payload = _pack_bits(bits[:total * 8])[4:4 + n]
    return find_frames(payload)

def _pack_bits(bitlist):
    out = bytearray()
    for i in range(0, len(bitlist) - 7, 8):
        v = 0
        for b in range(8):
            v |= (bitlist[i + b] & 1) << b
        out.append(v)
    return bytes(out)

@register
class TextWhitespaceMethod(Method):
    id = "text-ws"
    name = "Whitespace steganography (SNOW-style)"
    category = "text"
    carriers = {"text"}
    lossy_safe = False
    description = "Encode bits as trailing space(0)/tab(1) per line + appended blank lines."

    def supports(self, fmt_kind: str, ext: str, cover: bytes) -> bool:
        return fmt_kind == "text"

    def capacity(self, cover: bytes, **kw) -> int:
        return (1 << 20)

    def encode(self, cover: bytes, frame: bytes, **kw) -> bytes:
        return _ws_encode_text(cover, frame)

    def decode(self, stego: bytes, **kw) -> list[Frame]:
        try:
            return _ws_decode_text(stego)
        except Exception:
            return []
