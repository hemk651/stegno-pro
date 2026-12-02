"""Self-describing payload container `USTG1` so the *universal* decoder is deterministic.

Frame layout (all integers big-endian)::

    magic    b"USTG1"                         (5 bytes)
    hdr_len  uint32                           (JSON header length)
    header   UTF-8 JSON {v,orig_name,orig_type,orig_size,method,enc,kdf,ts,note}
    pay_len  uint64                           (payload length)
    payload  bytes  (raw, or AES-256-GCM ciphertext if enc=="aes-256-gcm")
    crc32    uint32  CRC32(payload)

Append method additionally writes ``TRAILER + uint64(frame_len) + frame`` after the cover.
"""
from __future__ import annotations

import json
import struct
import time
import zlib
from dataclasses import dataclass, field
from typing import Any, Optional

MAGIC = b"USTG1"
TRAILER = b"USTGTRAIL"
VERSION = 1


@dataclass
class Frame:
    payload: bytes
    header: dict = field(default_factory=dict)
    offset: int = 0
    raw_len: int = 0
    crc_ok: bool = True

    @property
    def orig_name(self) -> str:
        return str(self.header.get("orig_name", ""))

    @property
    def method(self) -> str:
        return str(self.header.get("method", ""))

    @property
    def enc(self) -> str:
        return str(self.header.get("enc", "none"))

    @property
    def orig_type(self) -> str:
        return str(self.header.get("orig_type", ""))


def build_frame(
    payload: bytes,
    *,
    orig_name: str = "",
    orig_type: str = "",
    orig_size: Optional[int] = None,
    method: str = "append",
    enc: str = "none",
    kdf: str = "",
    note: str = "",
    extra: Optional[dict[str, Any]] = None,
) -> bytes:
    header = {
        "v": VERSION,
        "orig_name": orig_name,
        "orig_type": orig_type,
        "orig_size": len(payload) if orig_size is None else orig_size,
        "method": method,
        "enc": enc,
        "kdf": kdf,
        "ts": int(time.time()),
        "note": note,
    }
    if extra:
        header.update(extra)
    hdr = json.dumps(header, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return b"".join(
        [
            MAGIC,
            struct.pack(">I", len(hdr)),
            hdr,
            struct.pack(">Q", len(payload)),
            payload,
            struct.pack(">I", zlib.crc32(payload) & 0xFFFFFFFF),
        ]
    )


def parse_frame_at(buf: bytes, offset: int) -> Optional[Frame]:
    """Parse a frame whose MAGIC begins exactly at `offset`. None if invalid."""
    try:
        if buf[offset : offset + 5] != MAGIC:
            return None
        (hlen,) = struct.unpack_from(">I", buf, offset + 5)
        hstart = offset + 9
        hend = hstart + hlen
        if hlen > len(buf) or hend > len(buf):
            return None
        header = json.loads(buf[hstart:hend].decode("utf-8"))
        (plen,) = struct.unpack_from(">Q", buf, hend)
        pstart = hend + 8
        pend = pstart + plen
        if pend + 4 > len(buf):
            return None
        payload = buf[pstart:pend]
        (crc,) = struct.unpack_from(">I", buf, pend)
        crc_ok = (zlib.crc32(payload) & 0xFFFFFFFF) == crc
        return Frame(payload=payload, header=header, offset=offset,
                     raw_len=(pend + 4) - offset, crc_ok=crc_ok)
    except (struct.error, ValueError, UnicodeDecodeError, KeyError, IndexError):
        return None


def find_frames(buf: bytes, *, require_crc: bool = True) -> list[Frame]:
    """Find every USTG1 frame anywhere in `buf` (container can be embedded in a carrier)."""
    out: list[Frame] = []
    start = 0
    while True:
        i = buf.find(MAGIC, start)
        if i < 0:
            break
        f = parse_frame_at(buf, i)
        if f is not None and (f.crc_ok or not require_crc):
            out.append(f)
            start = i + max(1, f.raw_len)
        else:
            start = i + 1
    return out


def wrap_trailer(frame: bytes) -> bytes:
    return TRAILER + struct.pack(">Q", len(frame)) + frame


def find_trailers(buf: bytes) -> list[bytes]:
    """Return frames appended with a USTGTRAIL marker."""
    out: list[bytes] = []
    start = 0
    while True:
        i = buf.find(TRAILER, start)
        if i < 0:
            break
        try:
            (flen,) = struct.unpack_from(">Q", buf, i + len(TRAILER))
        except struct.error:
            break
        fstart = i + len(TRAILER) + 8
        fend = fstart + flen
        if fend <= len(buf):
            out.append(buf[fstart:fend])
        start = i + len(TRAILER)
    return out
