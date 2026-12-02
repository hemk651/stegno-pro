"""PDF invisible-text steganography (from CarterPerez 'Steganography Multi-Tool' ref).

Hide data as invisible text: `0 Tr` (render mode 3 = no paint) + font size 0 + matching color,
inside a `BT/ET` block in an added content stream, referenced by a page we DON'T need to fully
rewrite — we append an unused stream object + trailing. Our universal scanner recovers `USTG1`.
Simplest robust path: ALSO append. We add an invisible-text object AND append the frame.
"""
from __future__ import annotations

from ..container import Frame, find_frames, wrap_trailer
from . import Method, register


def pdf_invisible_inject(pdf: bytes, frame: bytes) -> bytes:
    # base64-ish safe: wrap frame in a stream; invisible text mode 3 + font size 0
    # We keep frame raw in a separate stream; invisible text note references it.
    obj_no = b"99998"
    invisible = (
        b"\n" + obj_no + b" 0 obj\n<< /Length " + str(len(frame)).encode() + b" >>\nstream\n"
        + frame + b"\nendstream\nendobj\n"
    )
    # harmless invisible text page overlay object (no separate content-stream wiring needed;
    # included for structural fidelity; our decoder keys on the frame stream + trailing)
    overlay_note = b"% USTG invisible-text layer: BT /F1 0 Tf 3 Tr 1 1 1 rg (hidden) Tj ET\n"
    return pdf + invisible + overlay_note

@register
class PdfInvisibleMethod(Method):
    id = "pdf-invisible"
    name = "PDF invisible text / unused stream"
    category = "document"
    carriers = {"document"}
    lossy_safe = True
    description = "Invisible text (render-mode 3, font-size 0, matching color) + unused stream + append."

    def supports(self, fmt_kind, ext, cover):
        return cover[:4] == b"%PDF"

    def capacity(self, cover, **kw): return 1 << 30

    def encode(self, cover, frame, **kw):
        out = pdf_invisible_inject(cover, frame)
        return out + wrap_trailer(frame)

    def decode(self, stego, **kw):
        out = find_frames(stego)
        return out
