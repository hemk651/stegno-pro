"""UNIVERSAL DECODER: run every detector, merge + dedup + rank, recursive, flag-scan."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

from . import crypto, formats
from .container import Frame, find_frames, find_trailers
from .flagscan import scan_flags
from .methods import get
from .methods.metadata import zip_extra_members
from .pe import find_code_cave_frame

@dataclass
class Finding:
    method: str
    confidence: float
    location: str
    artifact: bytes
    orig_name: str = ""
    orig_type: str = ""
    enc: str = ""
    notes: str = ""
    flags: list[str] = field(default_factory=list)
    suggested_output: str = ""

    def key(self):
        return (self.method, self.location, self.artifact[:64], len(self.artifact))

MAGIC_CARVE = [
    (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"), (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpg"), (b"GIF87a", "gif"), (b"GIF89a", "gif"), (b"%PDF", "pdf"),
    (b"Rar!\x1a\x07", "rar"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"MZ", "exe"),
    (b"\x7fELF", "elf"), (b"RIFF", "riff"), (b"SQLite format 3\x00", "sqlite"),
    (b"{\rtf", "rtf"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"USTG1", "ustg1"), (b"fLaC", "flac"), (b"OggS", "ogg"), (b"ID3", "mp3"),
]

def _add(out, **kw):
    kw.setdefault("flags", scan_flags(kw.get("artifact", b"")))
    f = Finding(**kw)
    out.append(f)

def _unwrap_frame(f: Frame, password: Optional[str]) -> bytes:
    if f.enc == "aes-256-gcm":
        if password:
            try:
                return crypto.decrypt_payload(password, f.payload)
            except Exception:
                return f.payload
        return f.payload
    return f.payload

def _emit_frames(out, frames: list[Frame], location: str, password, method_hint=""):
    for f in frames:
        art = _unwrap_frame(f, password)
        name = f.orig_name or (f.orig_type or "recovered.bin")
        _add(out, method=f.method or method_hint or "ustg1", confidence=1.0, location=location,
             artifact=art, orig_name=name, orig_type=f.orig_type, enc=f.enc,
             notes="self-describing USTG1 container" + ("" if f.crc_ok else " (CRC mismatch)"),
             suggested_output=name)

# ---- per-format structural scans --------------------------------------------

def _trailing(data: bytes) -> Optional[bytes]:
    if formats.is_png(data):
        i = data.find(b"IEND")
        if i >= 0:
            end = i + 4 + 4  # type + crc
            return data[end:] or None
    if formats.is_jpeg(data):
        i = data.rfind(b"\xff\xd9")
        if i >= 0:
            return data[i + 2:] or None
    if formats.is_gif(data):
        i = data.rfind(b";")
        if i >= 0:
            return data[i + 1:] or None
    if data[:4] == b"%PDF".lower() or data[:4] == b"%PDF":
        i = data.rfind(b"%%EOF")
        if i >= 0:
            return data[i + 5:] or None
    if formats.is_zip(data):
        i = data.rfind(b"PK\x05\x06")
        if i >= 0:
            try:
                (clen,) = struct.unpack_from("<H", data, i + 20)
                end = i + 22 + clen
                return data[end:] or None
            except struct.error:
                return None
    return None

def _png_chunk_scan(data: bytes, out, password):
    if not formats.is_png(data):
        return
    pos = 8
    while pos + 12 <= len(data):
        try:
            (clen,) = struct.unpack_from(">I", data, pos)
        except struct.error:
            break
        ctype = data[pos + 4:pos + 8]
        cdata = data[pos + 8:pos + 8 + clen]
        name = ctype.decode("latin1", "replace")
        if ctype not in (b"IHDR", b"IDAT", b"IEND", b"PLTE"):
            _emit_frames(out, find_frames(cdata), f"png-chunk:{name}", password, "metadata")
            for wrap, art in crypto.try_unwrap(cdata):
                _emit_frames(out, find_frames(art), f"png-chunk:{name}:{wrap}", password, "metadata")
                for fl in scan_flags(art):
                    _add(out, method="flag", confidence=0.5, location=f"png-chunk:{name}", artifact=art,
                         notes=f"flag in {wrap}", flags=[fl], suggested_output="flag.txt")
            for fl in scan_flags(cdata):
                _add(out, method="metadata", confidence=0.4, location=f"png-chunk:{name}",
                     artifact=cdata, notes="flag in PNG metadata", flags=[fl])
        pos += 12 + clen
        if ctype == b"IEND":
            break

def _jpeg_marker_scan(data: bytes, out, password):
    if not formats.is_jpeg(data):
        return
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            pos += 1; continue
        marker = data[pos + 1]
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            pos += 2; continue
        try:
            (seglen,) = struct.unpack_from(">H", data, pos + 2)
        except struct.error:
            break
        seg = data[pos + 4:pos + 2 + seglen]
        if marker == 0xFE or 0xE0 <= marker <= 0xEF:
            _emit_frames(out, find_frames(seg), f"jpeg-marker:{marker:#x}", password, "metadata")
            for wrap, art in crypto.try_unwrap(seg):
                _emit_frames(out, find_frames(art), f"jpeg-marker:{marker:#x}:{wrap}", password, "metadata")
            for fl in scan_flags(seg):
                _add(out, method="metadata", confidence=0.4, location=f"jpeg-marker:{marker:#x}",
                     artifact=seg, notes="flag in JPEG metadata", flags=[fl])
        pos += 2 + seglen

def _pdf_stream_scan(data: bytes, out, password):
    if not formats.is_pdf(data):
        return
    pos = 0
    while True:
        i = data.find(b"stream", pos)
        if i < 0:
            break
        j = data.find(b"endstream", i)
        if j < 0:
            break
        s = data[i + 6:j].lstrip(b"\r\n")
        _emit_frames(out, find_frames(s), "pdf-stream", password, "metadata")
        for fl in scan_flags(s):
            _add(out, method="metadata", confidence=0.3, location="pdf-stream", artifact=s,
                 notes="flag in PDF stream", flags=[fl])
        pos = j + 9

def _zip_scan(data: bytes, out, password):
    if not formats.is_zip(data):
        return
    for name, content in zip_extra_members(data):
        _emit_frames(out, find_frames(content), f"zip-member:{name}", password, "zip-inject")
        for wrap, art in crypto.try_unwrap(content):
            _emit_frames(out, find_frames(art), f"zip-member:{name}:{wrap}", password, "zip-inject")
        for fl in scan_flags(content):
            _add(out, method="metadata", confidence=0.4, location=f"zip-member:{name}", artifact=content,
                 notes="flag in ZIP/Office member", flags=[fl], suggested_output=name)

# ---- carve known magic -------------------------------------------------------

def _carve(data: bytes, out, password):
    for magic, kind in MAGIC_CARVE:
        start = 0
        while True:
            i = data.find(magic, start)
            if i < 0:
                break
            if i > 0:  # embedded, not the cover itself at offset 0
                artifact = data[i:]
                _add(out, method="carve", confidence=0.35, location=f"offset:{i}", artifact=artifact,
                     notes=f"embedded {kind} magic", suggested_output=f"carved_{i}.{kind}")
                _emit_frames(out, find_frames(artifact), f"carve:{i}", password)
            start = i + 1

# ---- main --------------------------------------------------------------------

def universal_scan(data: bytes, *, password: Optional[str] = None, recursive: bool = True,
                   _depth: int = 0, _seen: Optional[set] = None) -> list[Finding]:
    out: list[Finding] = []
    if _seen is None:
        _seen = set()
    if not data or _depth > 4:
        return out

    # 1 self-describing containers (raw) + trailers
    _emit_frames(out, find_frames(data), "raw", password, "ustg1")
    for blob in find_trailers(data):
        _emit_frames(out, find_frames(blob), "ustg-trail", password, "append")

    # 2 trailing / appended data after EOF
    trailing = _trailing(data)
    if trailing:
        _add(out, method="append", confidence=0.6, location="trailing", artifact=trailing,
             notes="bytes after end-of-file marker", suggested_output="appended.bin")
        _emit_frames(out, find_frames(trailing), "trailing", password, "append")
        for wrap, art in crypto.try_unwrap(trailing):
            _emit_frames(out, find_frames(art), f"trailing:{wrap}", password, "append")
        for fl in scan_flags(trailing):
            _add(out, method="append", confidence=0.5, location="trailing", artifact=trailing,
                 notes="flag in appended data", flags=[fl])

    # 3 format-specific structure
    _png_chunk_scan(data, out, password)
    _jpeg_marker_scan(data, out, password)
    _pdf_stream_scan(data, out, password)
    _zip_scan(data, out, password)

    # 4 lossless LSB
    for mid in ("lsb-image", "lsb-audio", "lsb-msb", "lsb-match", "purplefox", "robust"):
        try:
            _emit_frames(out, get(mid).decode(data), f"lsb:{mid}", password, mid)
        except Exception:
            pass

    # 5 text methods
    try:
        _emit_frames(out, get("text-zw").decode(data), "text-zw", password, "text-zw")
    except Exception:
        pass
    try:
        _emit_frames(out, get("text-ws").decode(data), "text-ws", password, "text-ws")
    except Exception:
        pass

    # 6 PE code cave
    try:
        cf = find_code_cave_frame(data, marker=b"USTG")
        if cf:
            _emit_frames(out, find_frames(cf[1]), "pe-cave", password, "pe-cave")
    except Exception:
        pass
    try:
        _emit_frames(out, get("pe-cave").decode(data), "pe-cave", password, "pe-cave")
    except Exception:
        pass

    # 7 known-magic carving
    _carve(data, out, password)

    # 8 encryption / wrapping unwrap + recurse
    if recursive:
        rec_inputs: list[tuple[str, bytes]] = []
        for wrap, art in crypto.try_unwrap(data):
            rec_inputs.append((wrap, art))
        # recurse on recovered artifacts
        snapshot = list(out)
        for f in snapshot:
            if f.artifact and f.artifact not in _seen and len(f.artifact) < len(data) + 1:
                _seen.add(f.artifact)
                rec_inputs.append((f.method, f.artifact))
        for method, art in rec_inputs:
            if art == data:
                continue
            key = art[:32] + len(art).to_bytes(8, "big")
            if key in _seen:
                continue
            _seen.add(key)
            sub = universal_scan(art, password=password, recursive=True, _depth=_depth + 1, _seen=_seen)
            for s in sub:
                s.location = f"{method}→{s.location}"
                out.append(s)

    # 9 flag scan whole input
    for fl in scan_flags(data):
        _add(out, method="flag", confidence=0.5, location="whole-file", artifact=data,
             notes="secret flag pattern in raw input", flags=[fl], suggested_output="flag.txt")

    return _rank_dedup(out)

def _rank_dedup(findings: list[Finding]) -> list[Finding]:
    seen = {}
    for f in findings:
        k = f.key()
        if k not in seen or f.confidence > seen[k].confidence:
            seen[k] = f
    return sorted(seen.values(), key=lambda f: f.confidence, reverse=True)
