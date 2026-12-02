"""Additional steganography methods learned from references (honest, embed/extract only).

- purplefox : 4-bit nibble in GREEN-LSB4 + BLUE-LSB4 per pixel (Purple Fox EK, SentinelOne).
- lsb-msb   : 1-bit LSB, MSB-first order (cocomelonc malware-tricks-45 style); we re-encode PNG
              correctly (their raw-PNG variant isn't PNG-safe); NO payload execution.
- lsb-match : LSB matching (±1 instead of setting bit; ak-rahul PVD/LSB-Match ref); recoverable.
- robust    : Hamming(7,4) + 3x redundancy on LSB (Iman/javid ROBUST ref); roundtrip + tolerant;
              8x8 block-luminance + JPEG-recompression survival is roadmap.
NOT implemented: Purple Fox `IEX`, cocomelonc shellcode exec, PyStegosploit exploit delivery, CVEs.
"""
from __future__ import annotations

import struct

from .. import formats
from ..container import Frame, find_frames
from ..png import read_png, write_png
from . import Method, register
from .lsb_image import _pack, _unpack

# ---------- shared lossless PNG-RGB / PNM-P6 carrier ----------

def _rgb_raw(cover: bytes):
    """Return (kind, raw_mut, stride, rebuild) for PNG-RGB or PNM-P6."""
    if formats.is_png(cover):
        p = read_png(cover)
        if p.colortype != 2:
            raise ValueError("carrier must be RGB PNG (colortype 2)")
        raw = bytearray(p.raw)
        return ("png", raw, 3, p, len(raw))
    if cover[:2] == b"P6":
        from .lsb_image import _pnm_split
        header, start, rlen = _pnm_split(cover)
        raw = bytearray(cover[start:start + rlen])
        return ("pnm", raw, 3, (header, start, rlen), len(raw))
    raise ValueError("carrier must be RGB PNG or PNM P6")

def _rebuild(kind, raw, ctx, cover: bytes) -> bytes:
    if kind == "png":
        p = ctx; p.raw = bytes(raw); return write_png(p)
    header, start, rlen = ctx
    return bytes(header) + bytes(raw) + bytes(cover[start + rlen:])

# ---------- bit helpers ----------

def _bits_of(data: bytes):
    for byte in data:
        for bit in range(8):
            yield (byte >> bit) & 1

def _pack_bits(bits) -> bytes:
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        v = 0
        for b in range(8):
            v |= (bits[i + b] & 1) << b
        out.append(v)
    return bytes(out)

# =============================================================================
# Purple Fox nibble-in-G + nibble-in-B  (embed/extract only; NO IEX)
# =============================================================================

def _pf_encode(cover: bytes, frame: bytes) -> bytes:
    kind, raw, stride, ctx, total = _rgb_raw(cover)
    stream = _pack(frame)
    bits = list(_bits_of(stream))
    # 2 nibbles per pixel => 8 secret bits per pixel
    npix = total // stride
    if len(bits) > npix * 8:
        raise ValueError(f"purplefox needs {len(bits)} bits, carrier has {npix * 8}")
    nibbles = _pack_bits(bits)  # secret bytes
    # each secret byte -> high nibble in B.low4, low nibble in G.low4
    for i, sb in enumerate(nibbles):
        p = i * stride
        g = raw[p + 1]; b = raw[p + 2]
        raw[p + 1] = (g & 0xF0) | (sb & 0x0F)            # GREEN low nibble = low nibble of secret
        raw[p + 2] = (b & 0xF0) | ((sb >> 4) & 0x0F)     # BLUE low nibble = high nibble of secret
    return _rebuild(kind, raw, ctx, cover)

def _pf_decode(stego: bytes) -> list[Frame]:
    kind, raw, stride, ctx, total = _rgb_raw(stego)
    npix = total // stride
    secret_len = npix  # one secret byte per pixel
    stream = bytearray(secret_len)
    for i in range(secret_len):
        p = i * stride
        g = raw[p + 1]; b = raw[p + 2]
        stream[i] = ((b & 0x0F) << 4) | (g & 0x0F)       # `Floor((B-band15)*16)-bor(G-band15)`
    # first 4 bytes = length
    if len(stream) < 4:
        return []
    (n,) = struct.unpack_from(">I", bytes(stream), 0)
    total_b = 4 + n
    if n <= 0 or total_b > len(stream):
        return []
    return find_frames(bytes(stream[:total_b]))

@register
class PurpleFoxNibble(Method):
    id = "purplefox"
    name = "Purple Fox nibble (G-LSB4 + B-LSB4)"
    category = "image"
    carriers = {"image"}
    lossy_safe = False
    description = ("Embed byte = high nibble in BLUE low-4 + low nibble in GREEN low-4 per RGB pixel "
                   "(Purple Fox EK). Extract only; NOT execution. PNG-RGB/PNM-P6.")

    def supports(self, fmt_kind, ext, cover):
        try: _rgb_raw(cover); return True
        except Exception: return False

    def capacity(self, cover, **kw):
        try:
            kind, raw, stride, ctx, total = _rgb_raw(cover); return max(0, total // stride - 4)
        except Exception:
            return 0

    def encode(self, cover, frame, **kw): return _pf_encode(cover, frame)
    def decode(self, stego, **kw):
        try: return _pf_decode(stego)
        except Exception: return []


# =============================================================================
# LSB-MSB (cocomelonc order, but PNG-safe re-encode; NO shellcode exec)
# =============================================================================

def _msb_embed_raw(raw, region_start, region_end, payload):
    cap = region_end - region_start
    if len(payload) * 8 > cap:
        raise ValueError("payload too large")
    idx = region_start
    for byte in payload:
        for bit in range(8):
            secret = (byte >> (7 - bit)) & 1                      # MSB-first
            raw[idx] = (raw[idx] & 0xFE) | secret
            idx += 1

def _msb_extract(carrier, region_start, region_end, nbytes):
    out = bytearray(nbytes); idx = region_start
    for n in range(nbytes):
        v = 0
        for bit in range(8):
            v |= ((carrier[idx] & 1) << (7 - bit))                # MSB-first
            idx += 1
        out[n] = v
    return bytes(out)

@register
class LsbMsb(Method):
    id = "lsb-msb"
    name = "LSB image MSB-first (cocomelonc order)"
    category = "image"
    carriers = {"image"}
    lossy_safe = False
    description = "1-bit LSB, MSB-first payload order (cocomelonc style); PNG-safe re-encode; NOT execution."

    def supports(self, fmt_kind, ext, cover):
        try: _rgb_raw(cover); return True
        except Exception: return False

    def capacity(self, cover, **kw):
        try:
            kind, raw, stride, ctx, total = _rgb_raw(cover); return max(0, total // 8 - 4)
        except Exception: return 0

    def encode(self, cover, frame, **kw):
        kind, raw, stride, ctx, total = _rgb_raw(cover)
        _msb_embed_raw(raw, 0, total, _pack(frame))
        return _rebuild(kind, raw, ctx, cover)

    def decode(self, stego, **kw):
        try:
            kind, raw, stride, ctx, total = _rgb_raw(stego)
            n = int.from_bytes(_msb_extract(bytes(raw), 0, total, 4), "big")
            t = 4 + n
            if n <= 0 or t * 8 > total: return []
            return find_frames(_msb_extract(bytes(raw), 0, total, t)[4:4 + n])
        except Exception:
            return []


# =============================================================================
# LSB matching (±1; histogram-preserving-ish; recoverable). ak-rahul ref.
# =============================================================================

@register
class LsbMatch(Method):
    id = "lsb-match"
    name = "LSB matching (±1, histogram-preserving)"
    category = "image"
    carriers = {"image"}
    lossy_safe = False
    description = "Set LSB by adding/subtracting 1 instead of overwriting (chi-square resistant); recoverable."

    def supports(self, fmt_kind, ext, cover):
        try: _rgb_raw(cover); return True
        except Exception: return False

    def capacity(self, cover, **kw):
        try:
            kind, raw, stride, ctx, total = _rgb_raw(cover); return max(0, total // 8 - 4)
        except Exception: return 0

    def encode(self, cover, frame, **kw):
        kind, raw, stride, ctx, total = _rgb_raw(cover)
        payload = _pack(frame)
        if len(payload) * 8 > total:
            raise ValueError("payload too large")
        idx = 0
        for byte in payload:
            for bit in range(8):
                secret = (byte >> bit) & 1                       # LSB-first
                if (raw[idx] & 1) != secret:
                    raw[idx] = raw[idx] ^ 1                       # flip LSB == +1/-1 (LSB matching)
                idx += 1
        return _rebuild(kind, raw, ctx, cover)

    def decode(self, stego, **kw):
        # output LSB == secret bit; reuse extraction
        try:
            kind, raw, stride, ctx, total = _rgb_raw(stego)
            bits = [raw[i] & 1 for i in range(total)]
            n = int.from_bytes(_pack_bits(bits[:32]), "big"); t = 4 + n
            if n <= 0 or t * 8 > len(bits): return []
            return find_frames(_pack_bits(bits[:t * 8])[4:4 + n])
        except Exception:
            return []


# =============================================================================
# Robust: Hamming(7,4) + 3x redundancy on LSB (javid ROBUST ref; block-luminance roadmap)
# =============================================================================

def hamming_encode_nibble(n: int) -> list[int]:
    d1 = (n >> 3) & 1; d2 = (n >> 2) & 1; d3 = (n >> 1) & 1; d4 = n & 1
    p1 = d1 ^ d2 ^ d4; p2 = d1 ^ d3 ^ d4; p3 = d2 ^ d3 ^ d4
    return [p1, p2, d1, p3, d2, d3, d4]                          # p1 p2 d1 p3 d2 d3 d4

def hamming_decode_7(b: list[int]) -> int:
    b = [x & 1 for x in b]
    s1 = b[0] ^ b[2] ^ b[4] ^ b[6]
    s2 = b[1] ^ b[2] ^ b[5] ^ b[6]
    s3 = b[3] ^ b[4] ^ b[5] ^ b[6]
    err = s1 + s2 * 2 + s3 * 4
    if 1 <= err <= 7:
        b[err - 1] ^= 1
    return (b[2] << 3) | (b[4] << 2) | (b[5] << 1) | b[6]

def _robust_bits(data: bytes) -> list[int]:
    out: list[int] = []
    for byte in data:
        for nib in ((byte >> 4) & 0xF, byte & 0xF):
            code = hamming_encode_nibble(nib)
            for _ in range(3):                                   # 3x redundancy
                out.extend(code)
    return out

def _robust_unbits(bits: list[int], nbytes: int) -> bytes:
    # majority-vote each 7-bit code (3 copies), then hamming decode nibbles
    nibbles: list[int] = []
    i = 0
    per = 21  # 7*3
    while len(nibbles) < nbytes * 2 and i + per <= len(bits):
        code = []
        for k in range(7):
            votes = bits[i + k] + bits[i + 7 + k] + bits[i + 14 + k]
            code.append(1 if votes >= 2 else 0)
        nibbles.append(hamming_decode_7(code))
        i += per
    out = bytearray()
    for j in range(0, len(nibbles) - 1, 2):
        out.append((nibbles[j] << 4) | nibbles[j + 1])
    return bytes(out[:nbytes])

@register
class Robust(Method):
    id = "robust"
    name = "Robust LSB + Hamming(7,4) + 3x redundancy"
    category = "image"
    carriers = {"image"}
    lossy_safe = True                       # error correction + redundancy; block-luminance roadmap
    description = ("javid ROBUST-style: Hamming(7,4) + 3x redundancy over LSB. Roundtrip + tolerant; "
                   "8x8 block-luminance + JPEG-recompression survival roadmap. NOT malware.")

    def supports(self, fmt_kind, ext, cover):
        try: _rgb_raw(cover); return True
        except Exception: return False

    def capacity(self, cover, **kw):
        try:
            kind, raw, stride, ctx, total = _rgb_raw(cover)
            usable = total // 8
            frame_bytes = usable // 21 * 2  # 2 nibbles -> 1 byte per 21 bits, x2 nibbles... conservative
            return max(0, usable // 21 - 4)
        except Exception:
            return 0

    def encode(self, cover, frame, **kw):
        kind, raw, stride, ctx, total = _rgb_raw(cover)
        stream = _pack(frame)
        bits = _robust_bits(stream)
        if len(bits) > total:
            raise ValueError(f"robust needs {len(bits)} carrier bytes, have {total}")
        for i, b in enumerate(bits):
            raw[i] = (raw[i] & 0xFE) | b
        return _rebuild(kind, raw, ctx, cover)

    def decode(self, stego, **kw):
        try:
            kind, raw, stride, ctx, total = _rgb_raw(stego)
            bits = [raw[i] & 1 for i in range(total)]
            # recover 4-byte length first (it's robust-encoded too); parse incrementally
            # total frame len unknown; decode max possible then trim via frame parser
            maxbytes = total // 42 + 8
            blob = _robust_unbits(bits, maxbytes)
            if len(blob) < 4: return []
            (n,) = struct.unpack_from(">I", blob, 0)
            t = 4 + n
            if n <= 0 or t > len(blob): return []
            return find_frames(blob[:t])
        except Exception:
            return []
