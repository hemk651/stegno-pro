"""File-format detection by magic bytes + kind classification. Works on ANY file."""
from __future__ import annotations

from dataclasses import dataclass

@dataclass
class Fmt:
    kind: str          # image|audio|video|document|text|archive|executable|other
    ext: str
    mime: str
    lossless: bool = True

# (magic, offset, Fmt). Longest-first matching.
_SIGS: list[tuple[bytes, int, Fmt]] = [
    (b"\x89PNG\r\n\x1a\n", 0, Fmt("image", "png", "image/png", True)),
    (b"\xff\xd8\xff", 0, Fmt("image", "jpg", "image/jpeg", False)),
    (b"GIF87a", 0, Fmt("image", "gif", "image/gif", True)),
    (b"GIF89a", 0, Fmt("image", "gif", "image/gif", True)),
    (b"BM", 0, Fmt("image", "bmp", "image/bmp", True)),
    (b"II*\x00", 0, Fmt("image", "tif", "image/tiff", True)),
    (b"MM\x00*", 0, Fmt("image", "tif", "image/tiff", True)),
    (b"RIFF", 0, Fmt("audio", "wav", "audio/wav", True)),       # refined below (WAVE vs AVI/WEBP)
    (b"FORM", 0, Fmt("audio", "aiff", "audio/aiff", True)),
    (b".snd", 0, Fmt("audio", "au", "audio/basic", True)),
    (b"fLaC", 0, Fmt("audio", "flac", "audio/flac", True)),
    (b"OggS", 0, Fmt("audio", "ogg", "audio/ogg", False)),
    (b"ID3", 0, Fmt("audio", "mp3", "audio/mpeg", False)),
    (b"\xff\xfb", 0, Fmt("audio", "mp3", "audio/mpeg", False)),
    (b"\xff\xf3", 0, Fmt("audio", "mp3", "audio/mpeg", False)),
    (b"\xff\xf2", 0, Fmt("audio", "mp3", "audio/mpeg", False)),
    (b"ftyp", 4, Fmt("video", "mp4", "video/mp4", False)),
    (b"\x1a\x45\xdf\xa3", 0, Fmt("video", "mkv", "video/x-matroska", False)),
    (b"RIFF", 0, Fmt("video", "avi", "video/avi", False)),
    (b"%PDF", 0, Fmt("document", "pdf", "application/pdf", True)),
    (b"PK\x03\x04", 0, Fmt("archive", "zip", "application/zip", True)),
    (b"PK\x05\x06", 0, Fmt("archive", "zip", "application/zip", True)),
    (b"PK\x07\x08", 0, Fmt("archive", "zip", "application/zip", True)),
    (b"Rar!\x1a\x07", 0, Fmt("archive", "rar", "application/x-rar", False)),
    (b"7z\xbc\xaf\x27\x1c", 0, Fmt("archive", "7z", "application/x-7z-compressed", False)),
    (b"\x1f\x8b", 0, Fmt("archive", "gz", "application/gzip", True)),
    (b"ustar", 257, Fmt("archive", "tar", "application/x-tar", True)),
    (b"MZ", 0, Fmt("executable", "exe", "application/vnd.microsoft.portable-executable", True)),
    (b"\x7fELF", 0, Fmt("executable", "elf", "application/x-elf", True)),
    (b"SQLite format 3\x00", 0, Fmt("document", "sqlite", "application/vnd.sqlite3", True)),
    (b"{\rtf", 0, Fmt("document", "rtf", "application/rtf", True)),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, Fmt("document", "ole", "application/x-ole-storage", True)),
    (b"\x00\x00\x00\x1cftyp", 0, Fmt("video", "mp4", "video/mp4", False)),
]

_OFFICE_HINT = (b"[Content_Types].xml", b"word/", b"xl/", b"ppt/")

def detect(data: bytes) -> Fmt:
    if not data:
        return Fmt("other", "bin", "application/octet-stream", True)
    best: Fmt | None = None
    best_len = -1
    for magic, off, fmt in _SIGS:
        if data[off : off + len(magic)] == magic and len(magic) > best_len:
            best, best_len = fmt, len(magic)
    # RIFF disambiguation
    if data[:4] == b"RIFF" and len(data) >= 12:
        tag = data[8:12]
        if tag == b"WAVE":
            best = Fmt("audio", "wav", "audio/wav", True)
        elif tag == b"AVI ":
            best = Fmt("video", "avi", "video/avi", False)
        elif tag == b"WEBP":
            best = Fmt("image", "webp", "image/webp", False)
    # Office (zip + content types)
    if data[:4] == b"PK\x03\x04" or data[:4] == b"PK\x05\x06":
        if any(h in data[:4096] for h in _OFFICE_HINT):
            kind = "document"
            ext = ("docx" if b"word/" in data[:4096] else
                   "xlsx" if b"xl/" in data[:4096] else
                   "pptx" if b"ppt/" in data[:4096] else "zip")
            best = Fmt(kind, ext, f"application/{ext}", True)
    if best:
        return best
    # text heuristic
    if _looks_text(data):
        return Fmt("text", _text_ext(data), "text/plain", True)
    return Fmt("other", "bin", "application/octet-stream", True)

def _looks_text(data: bytes) -> bool:
    sample = data[:8192]
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        # allow latin-1-ish
        return sum(1 for c in sample if c in (9, 10, 13) or 32 <= c < 127) / max(1, len(sample)) > 0.92

def _text_ext(data: bytes) -> str:
    s = data.lstrip()[:64].lower()
    if s.startswith(b"<!doctype html") or s.startswith(b"<html"):
        return "html"
    if s.startswith(b"<?xml"):
        return "xml"
    if s.startswith(b"{") or s.startswith(b"["):
        return "json"
    return "txt"

# carrier checks used by methods
def is_png(d: bytes) -> bool: return d[:8] == b"\x89PNG\r\n\x1a\n"
def is_bmp(d: bytes) -> bool: return d[:2] == b"BM"
def is_pnm(d: bytes) -> bool: return d[:2] in (b"P5", b"P6", b"P2", b"P3")
def is_jpeg(d: bytes) -> bool: return d[:3] == b"\xff\xd8\xff"
def is_gif(d: bytes) -> bool: return d[:6] in (b"GIF87a", b"GIF89a")
def is_pdf(d: bytes) -> bool: return d[:4] == b"%PDF"
def is_zip(d: bytes) -> bool: return d[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
def is_wav(d: bytes) -> bool: return d[:4] == b"RIFF" and d[8:12] == b"WAVE"
def is_pe(d: bytes) -> bool: return d[:2] == b"MZ"
def is_office(d: bytes) -> bool:
    return is_zip(d) and any(h in d[:8192] for h in _OFFICE_HINT)
