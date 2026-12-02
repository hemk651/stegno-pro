"""Least-Significant-Bit image steganography (lossless carriers), from scratch.

Carriers: PNG (own re-encode), BMP 24-bit uncompressed, PNM P5/P6. One secret bit per carrier
byte LSB. Stream = uint32-BE(len(frame)) + frame. Optional Pillow fallback for other images.
"""
from __future__ import annotations

import struct

from .. import formats
from ..container import Frame, find_frames
from ..png import read_png, write_png
from . import Method, register

def _bits(data: bytes):
    for byte in data:
        for bit in range(8):
            yield (byte >> bit) & 1

def _embed(carrier: bytearray, start: int, end: int, payload: bytes) -> None:
    cap = end - start
    need = len(payload) * 8
    if need > cap:
        raise ValueError(f"payload needs {need} carrier bytes, have {cap}")
    idx = start
    for bit in _bits(payload):
        carrier[idx] = (carrier[idx] & 0xFE) | bit
        idx += 1

def _extract(carrier: bytes, start: int, end: int, nbytes: int) -> bytes:
    out = bytearray(nbytes)
    idx = start
    for n in range(nbytes):
        v = 0
        for bit in range(8):
            if idx >= end:
                raise ValueError("ran out of carrier reading LSB stream")
            v |= ((carrier[idx] & 1) << bit)
            idx += 1
        out[n] = v
    return bytes(out)

def _pack(frame: bytes) -> bytes:
    return struct.pack(">I", len(frame)) + frame

def _unpack(blob: bytes) -> bytes:
    (n,) = struct.unpack_from(">I", blob, 0)
    return blob[4:4 + n]

# ---- PNG ----

def _png_encode(png_bytes: bytes, frame: bytes) -> bytes:
    p = read_png(png_bytes)
    if p.colortype == 3:
        raise ValueError("palette PNG LSB not supported; convert to RGB")
    raw = bytearray(p.raw)
    _embed(raw, 0, len(raw), _pack(frame))
    p.raw = bytes(raw)
    return write_png(p)

def _png_decode(png_bytes: bytes) -> list[Frame]:
    p = read_png(png_bytes)
    raw = p.raw
    if len(raw) < 32:
        return []
    n = struct.unpack_from(">I", _extract(raw, 0, len(raw), 4))[0]
    total = 4 + n
    if n <= 0 or total * 8 > len(raw):
        return []
    blob = _extract(raw, 0, len(raw), total)
    return find_frames(_unpack(blob))

# ---- BMP 24-bit ----

def _bmp_region(bmp: bytes):
    if bmp[:2] != b"BM":
        raise ValueError("not BMP")
    pixel_off = struct.unpack_from("<I", bmp, 10)[0]
    return pixel_off, len(bmp)

def _bmp_encode(bmp_bytes: bytes, frame: bytes) -> bytes:
    bmp = bytearray(bmp_bytes)
    start, end = _bmp_region(bytes(bmp))
    _embed(bmp, start, end, _pack(frame))
    return bytes(bmp)

def _bmp_decode(bmp_bytes: bytes) -> list[Frame]:
    start, end = _bmp_region(bmp_bytes)
    if end - start < 32:
        return []
    n = struct.unpack_from(">I", _extract(bmp_bytes, start, end, 4))[0]
    total = 4 + n
    if n <= 0 or total * 8 > end - start:
        return []
    return find_frames(_unpack(_extract(bmp_bytes, start, end, total)))

# ---- PNM (P5/P6) ----

def _pnm_split(data: bytes):
    # returns (header, raster_start, raster_len)
    if data[:2] not in (b"P5", b"P6"):
        raise ValueError("not PNM P5/P6")
    # tokenize header: magic width height maxval then single whitespace
    tokens = []
    i = 2
    while len(tokens) < 3:
        while i < len(data) and data[i:i+1].isspace():
            i += 1
        if data[i:i+1] == b"#":  # comment
            while i < len(data) and data[i:i+1] not in (b"\n", b"\r"):
                i += 1
            continue
        j = i
        while j < len(data) and not data[j:j+1].isspace():
            j += 1
        tokens.append(data[i:j].decode())
        i = j
    i += 1  # single whitespace after maxval
    return data[:i], i, len(data) - i

def _pnm_encode(data: bytes, frame: bytes) -> bytes:
    header, start, rlen = _pnm_split(data)
    body = bytearray(data[start:start + rlen])
    _embed(body, 0, len(body), _pack(frame))
    return bytes(header) + bytes(body)

def _pnm_decode(data: bytes) -> list[Frame]:
    header, start, rlen = _pnm_split(data)
    body = data[start:start + rlen]
    if len(body) < 32:
        return []
    n = struct.unpack_from(">I", _extract(body, 0, len(body), 4))[0]
    total = 4 + n
    if n <= 0 or total * 8 > len(body):
        return []
    return find_frames(_unpack(_extract(body, 0, len(body), total)))

@register
class LsbImageMethod(Method):
    id = "lsb-image"
    name = "LSB image (BMP/PNM/PNG, lossless)"
    category = "image"
    carriers = {"image"}
    lossy_safe = False
    description = "One secret bit per pixel-channel LSB; lossless re-encode. Robust on BMP/PNM/PNG."

    def supports(self, fmt_kind: str, ext: str, cover: bytes) -> bool:
        return formats.is_png(cover) or formats.is_bmp(cover) or formats.is_pnm(cover)

    def capacity(self, cover: bytes, **kw) -> int:
        try:
            if formats.is_png(cover):
                p = read_png(cover); region = len(p.raw)
            elif formats.is_bmp(cover):
                s, e = _bmp_region(cover); region = e - s
            else:
                _, s, r = _pnm_split(cover); region = r
            return max(0, region // 8 - 4)
        except Exception:
            return 0

    def encode(self, cover: bytes, frame: bytes, **kw) -> bytes:
        if formats.is_png(cover):
            return _png_encode(cover, frame)
        if formats.is_bmp(cover):
            return _bmp_encode(cover, frame)
        if formats.is_pnm(cover):
            return _pnm_encode(cover, frame)
        # optional Pillow fallback
        try:
            return _pillow_encode(cover, frame)
        except Exception as e:
            raise ValueError(f"lsb-image unsupported carrier: {e}")

    def decode(self, stego: bytes, **kw) -> list[Frame]:
        for fn in (_png_decode, _bmp_decode, _pnm_decode):
            try:
                r = fn(stego)
                if r:
                    return r
            except Exception:
                pass
        try:
            return _pillow_decode(stego)
        except Exception:
            return []


def _pillow_encode(cover: bytes, frame: bytes) -> bytes:
    import io
    from PIL import Image
    img = Image.open(io.BytesIO(cover)).convert("RGBA")
    w, h = img.size
    px = bytearray(img.tobytes())
    _embed(px, 0, len(px), _pack(frame))
    out = Image.frombytes("RGBA", (w, h), bytes(px))
    buf = io.BytesIO(); out.save(buf, format="PNG"); return buf.getvalue()

def _pillow_decode(stego: bytes) -> list[Frame]:
    import io
    from PIL import Image
    img = Image.open(io.BytesIO(stego)).convert("RGBA")
    px = img.tobytes()
    if len(px) < 32:
        return []
    n = struct.unpack_from(">I", _extract(px, 0, len(px), 4))[0]
    total = 4 + n
    if n <= 0 or total * 8 > len(px):
        return []
    return find_frames(_unpack(_extract(px, 0, len(px), total)))
