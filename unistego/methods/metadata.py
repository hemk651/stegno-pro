"""In-place metadata injection: PNG tEXt, JPEG COM/APPn, PDF, ZIP/Office extra. Also trailing."""
from __future__ import annotations

import base64
import io
import struct
import zipfile

from .. import formats
from ..container import Frame, find_frames, wrap_trailer
from ..png import make_chunk, read_png, write_png
from . import Method, register

KEYWORD = "USTG"
B64 = lambda b: base64.b64encode(b).decode("ascii")

# ---- PNG tEXt ----------------------------------------------------------------

def png_text_inject(png_bytes: bytes, keyword: str, text: str) -> bytes:
    p = read_png(png_bytes)
    chunk = (keyword.encode("latin1", "replace") + b"\x00" + text.encode("latin1", "replace"))
    return write_png(p, preserve_ancillary=True, extra_chunks=[(b"tEXt", chunk)])

def _png_chunks(data: bytes):
    pos = 8
    while pos + 12 <= len(data):
        (clen,) = struct.unpack_from(">I", data, pos)
        ctype = data[pos + 4:pos + 8]
        cdata = data[pos + 8:pos + 8 + clen]
        yield ctype, cdata
        pos += 12 + clen
        if ctype == b"IEND":
            break

# ---- JPEG COM / APPn ---------------------------------------------------------

def jpeg_inject(jpeg: bytes, marker: int, payload: bytes) -> bytes:
    # insert marker segment right after SOI
    seg = b"\xff" + bytes([marker]) + struct.pack(">H", len(payload) + 2) + payload
    return jpeg[:2] + seg + jpeg[2:]

# ---- PDF ---------------------------------------------------------------------

def pdf_inject(pdf: bytes, payload: bytes) -> bytes:
    obj = (b"\n99999 0 obj\n<< /Type /USTG /Length %d >>\nstream\n" % len(payload)) + payload + b"\nendstream\nendobj\n"
    return pdf + obj

@register
class MetadataMethod(Method):
    id = "metadata"
    name = "Metadata / chunk injection"
    category = "universal"
    carriers = {"*"}
    lossy_safe = True
    description = "PNG tEXt, JPEG COM/APPn, PDF unused object/stream, ZIP/Office extra member + trailing."

    def supports(self, fmt_kind: str, ext: str, cover: bytes) -> bool:
        return True

    def capacity(self, cover: bytes, **kw) -> int:
        return 1 << 30

    def encode(self, cover: bytes, frame: bytes, **kw) -> bytes:
        # choose in-place method by format; always ALSO append for safety
        if formats.is_png(cover):
            out = png_text_inject(cover, KEYWORD, B64(frame))
        elif formats.is_jpeg(cover):
            out = jpeg_inject(cover, 0xFE, b"USTG" + base64.b64encode(frame))  # COM marker
        elif formats.is_pdf(cover):
            out = pdf_inject(cover, frame)
        elif formats.is_office(cover) or formats.is_zip(cover):
            out = _zip_inject(cover, frame)
        else:
            out = cover
        return out + wrap_trailer(frame)

    def decode(self, stego: bytes, **kw) -> list[Frame]:
        return find_frames(stego)


def _zip_inject(zip_bytes: bytes, frame: bytes) -> bytes:
    src = zipfile.ZipFile(io.BytesIO(zip_bytes))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as dst:
        for name in src.namelist():
            dst.writestr(name, src.read(name))
        dst.writestr("USTG/payload.bin", frame)
    return buf.getvalue()

def zip_extra_members(zip_bytes: bytes) -> list[tuple[str, bytes]]:
    try:
        z = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except Exception:
        return []
    out = []
    for n in z.namelist():
        try:
            out.append((n, z.read(n)))
        except Exception:
            continue
    return out
