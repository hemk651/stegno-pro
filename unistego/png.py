"""From-scratch PNG read/unfilter + re-encode (stdlib zlib only). No external codec."""
from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field

PNG_SIG = b"\x89PNG\r\n\x1a\n"
CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}

@dataclass
class Png:
    width: int
    height: int
    bitdepth: int
    colortype: int
    raw: bytes                       # unfiltered scanlines, no per-line filter byte
    palette: bytes = b""             # PLTE
    trns: bytes = b""
    channels: int = 1
    other_chunks: list[tuple[bytes, bytes]] = field(default_factory=list)  # ancillary before IDAT

    @property
    def bpp(self) -> int:
        return max(1, self.channels * self.bitdepth // 8)

    @property
    def stride(self) -> int:
        return (self.width * self.channels * self.bitdepth + 7) // 8

    @property
    def lsb_capable(self) -> bool:
        return self.bitdepth == 8 and self.colortype in (0, 2, 3, 4, 6)


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c

def _unfilter(raw: bytes, height: int, stride: int, bpp: int) -> bytes:
    out = bytearray()
    prev = bytearray(stride)
    pos = 0
    for _ in range(height):
        ftype = raw[pos]; pos += 1
        line = bytearray(raw[pos:pos + stride]); pos += stride
        if len(line) < stride:
            line.extend(b"\x00" * (stride - len(line)))
        recon = bytearray(stride)
        if ftype == 0:
            recon = line
        elif ftype == 1:  # Sub
            for i in range(stride):
                left = recon[i - bpp] if i >= bpp else 0
                recon[i] = (line[i] + left) & 0xFF
        elif ftype == 2:  # Up
            for i in range(stride):
                recon[i] = (line[i] + prev[i]) & 0xFF
        elif ftype == 3:  # Average
            for i in range(stride):
                left = recon[i - bpp] if i >= bpp else 0
                recon[i] = (line[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:  # Paeth
            for i in range(stride):
                a = recon[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                recon[i] = (line[i] + _paeth(a, b, c)) & 0xFF
        else:
            raise ValueError(f"unknown PNG filter {ftype}")
        out.extend(recon)
        prev = recon
    return bytes(out)

def _chunk(ctype: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

def read_png(data: bytes) -> Png:
    if data[:8] != PNG_SIG:
        raise ValueError("not a PNG")
    pos = 8
    idat = bytearray()
    palette = b""
    trns = b""
    other: list[tuple[bytes, bytes]] = []
    ihdr = None
    while pos + 12 <= len(data):
        (clen,) = struct.unpack_from(">I", data, pos)
        ctype = data[pos + 4:pos + 8]
        cdata = data[pos + 8:pos + 8 + clen]
        pos += 12 + clen
        if ctype == b"IHDR":
            ihdr = cdata
        elif ctype == b"PLTE":
            palette = cdata
        elif ctype == b"tRNS":
            trns = cdata
        elif ctype == b"IDAT":
            idat.extend(cdata)
        elif ctype == b"IEND":
            break
        elif ctype not in (b"IHDR", b"PLTE", b"tRNS", b"IDAT"):
            other.append((ctype, cdata))
    if ihdr is None:
        raise ValueError("PNG missing IHDR")
    width, height, bitdepth, colortype, _comp, _filt, _interlace = struct.unpack(">IIBBBBB", ihdr)
    if _interlace != 0:
        raise ValueError("interlaced PNG not supported for re-encode; use Pillow backend")
    channels = CHANNELS[colortype]
    stride = (width * channels * bitdepth + 7) // 8
    raw_zlib = zlib.decompress(bytes(idat))
    raw = _unfilter(raw_zlib, height, stride, max(1, channels * bitdepth // 8))
    return Png(width, height, bitdepth, colortype, raw, palette, trns, channels, other)

def write_png(png: Png, *, preserve_ancillary: bool = False, extra_chunks: list[tuple[bytes, bytes]] | None = None) -> bytes:
    ihdr = struct.pack(">IIBBBBB", png.width, png.height, png.bitdepth, png.colortype, 0, 0, 0)
    stride = png.stride
    # re-filter with filter 0
    raw = bytearray()
    for y in range(png.height):
        raw.append(0)
        raw.extend(png.raw[y * stride:(y + 1) * stride])
    out = bytearray(PNG_SIG)
    out += _chunk(b"IHDR", ihdr)
    if preserve_ancillary:
        for ctype, cdata in png.other_chunks:
            out += _chunk(ctype, cdata)
    if png.palette:
        out += _chunk(b"PLTE", png.palette)
    if png.trns:
        out += _chunk(b"tRNS", png.trns)
    if extra_chunks:
        for ctype, cdata in extra_chunks:
            out += _chunk(ctype, cdata)
    out += _chunk(b"IDAT", zlib.compress(bytes(raw), 9))
    out += _chunk(b"IEND", b"")
    return bytes(out)

def make_chunk(ctype: bytes, data: bytes) -> bytes:
    return _chunk(ctype, data)
