"""Minimal PE32/PE32+ code-cave injection (structure per 0xRick PE8). Not a self-extractor."""
from __future__ import annotations

from .. import formats
from ..container import Frame, find_frames
from ..pe import find_code_cave_frame, parse_pe
from . import Method, register

@register
class PeCodeCaveMethod(Method):
    id = "pe-cave"
    name = "PE code-cave injection (PE32/PE32+)"
    category = "executable"
    carriers = {"executable"}
    lossy_safe = True
    description = "Inject a marked payload into a 0x00 cave in a PE section without breaking SizeOfRawData."

    def supports(self, fmt_kind: str, ext: str, cover: bytes) -> bool:
        return formats.is_pe(cover)

    def capacity(self, cover: bytes, **kw) -> int:
        try:
            pe = parse_pe(cover)
            caves = pe.find_caves(min_size=16)
            return max(0, (caves[0][1] - 16) if caves else 0)
        except Exception:
            return 0

    def encode(self, cover: bytes, frame: bytes, **kw) -> bytes:
        pe = parse_pe(cover)
        pe.inject_into_cave(frame, marker=b"USTG")
        return bytes(pe.data)

    def decode(self, stego: bytes, **kw) -> list[Frame]:
        found = find_code_cave_frame(stego, marker=b"USTG")
        if not found:
            return []
        return find_frames(found[1]) or _wrap(found[1])

def _wrap(payload: bytes) -> list[Frame]:
    return find_frames(payload)
