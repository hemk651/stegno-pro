"""ZIP / Office (DOCX/XLSX/PPTX) structure injection: add a member not in [Content_Types].xml."""
from __future__ import annotations

import io
import zipfile

from .. import formats
from ..container import Frame, find_frames, wrap_trailer
from . import Method, register
from .metadata import _zip_inject, zip_extra_members

MEMBER = "USTG/payload.bin"

@register
class ZipInjectMethod(Method):
    id = "zip-inject"
    name = "ZIP / Office member injection"
    category = "document"
    carriers = {"archive", "document"}
    lossy_safe = True
    description = "Add a hidden member to ZIP/DOCX/XLSX/PPTX without registering it; office still opens."

    def supports(self, fmt_kind: str, ext: str, cover: bytes) -> bool:
        return formats.is_zip(cover) or formats.is_office(cover)

    def capacity(self, cover: bytes, **kw) -> int:
        return 1 << 30

    def encode(self, cover: bytes, frame: bytes, **kw) -> bytes:
        if not (formats.is_zip(cover) or formats.is_office(cover)):
            raise ValueError("zip-inject requires a ZIP or Office carrier")
        return _zip_inject(cover, frame)

    def decode(self, stego: bytes, **kw) -> list[Frame]:
        out: list[Frame] = []
        for name, data in zip_extra_members(stego):
            if name == MEMBER or name.endswith("payload.bin"):
                out.extend(find_frames(data))
            out.extend(find_frames(data))
        # also raw
        out.extend(find_frames(stego))
        # dedup by offset+payload
        seen = set(); res = []
        for f in out:
            key = (f.offset, f.payload)
            if key not in seen:
                seen.add(key); res.append(f)
        return res
