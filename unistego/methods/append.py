"""Universal EOF / trailing append. Works on ANY file — no format knowledge needed.

Output = cover_bytes + USTGTRAIL + uint64(frame_len) + frame. Viewers ignore trailing bytes;
the universal decoder recovers the payload. Append a *known-magic* file too, for carving.
"""
from __future__ import annotations

from ..container import Frame, TRAILER, find_frames, find_trailers, wrap_trailer
from . import Method, register


@register
class AppendMethod(Method):
    id = "append"
    name = "Universal EOF / trailing append"
    category = "universal"
    carriers = {"*"}
    lossy_safe = False
    description = "Append a self-describing USTG1 frame after the cover's end-of-file. Works on any format."

    def capacity(self, cover: bytes, **kw) -> int:
        return 1 << 62

    def encode(self, cover: bytes, frame: bytes, **kw) -> bytes:
        return cover + wrap_trailer(frame)

    def decode(self, stego: bytes, **kw) -> list[Frame]:
        out: list[Frame] = []
        for blob in find_trailers(stego):
            out.extend(find_frames(blob))
        return out
