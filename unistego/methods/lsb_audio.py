"""LSB audio steganography for uncompressed PCM WAV (and any WAV data chunk), from scratch."""
from __future__ import annotations

import struct

from .. import formats
from ..container import Frame, find_frames
from . import Method, register
from .lsb_image import _embed, _extract, _pack, _unpack


def _wav_data_region(wav: bytes) -> tuple[int, int]:
    if wav[:4] != b"RIFF" or wav[8:12] != b"WAVE":
        raise ValueError("not WAV")
    pos = 12
    while pos + 8 <= len(wav):
        cid = wav[pos:pos + 4]
        (clen,) = struct.unpack_from("<I", wav, pos + 4)
        if cid == b"data":
            return pos + 8, pos + 8 + clen
        pos += 8 + clen + (clen & 1)
    raise ValueError("WAV has no data chunk")

def _wav_encode(wav_bytes: bytes, frame: bytes) -> bytes:
    wav = bytearray(wav_bytes)
    start, end = _wav_data_region(bytes(wav))
    _embed(wav, start, min(end, len(wav)), _pack(frame))
    return bytes(wav)

def _wav_decode(wav_bytes: bytes) -> list[Frame]:
    start, end = _wav_data_region(wav_bytes)
    body = wav_bytes[start:min(end, len(wav_bytes))]
    if len(body) < 32:
        return []
    n = struct.unpack_from(">I", _extract(body, 0, len(body), 4))[0]
    total = 4 + n
    if n <= 0 or total * 8 > len(body):
        return []
    return find_frames(_unpack(_extract(body, 0, len(body), total)))

@register
class LsbAudioMethod(Method):
    id = "lsb-audio"
    name = "LSB audio (WAV PCM)"
    category = "audio"
    carriers = {"audio"}
    lossy_safe = False
    description = "One secret bit per PCM sample-byte LSB in a WAV `data` chunk. Lossless round-trip."

    def supports(self, fmt_kind: str, ext: str, cover: bytes) -> bool:
        return formats.is_wav(cover)

    def capacity(self, cover: bytes, **kw) -> int:
        try:
            s, e = _wav_data_region(cover); return max(0, (e - s) // 8 - 4)
        except Exception:
            return 0

    def encode(self, cover: bytes, frame: bytes, **kw) -> bytes:
        if not formats.is_wav(cover):
            raise ValueError("lsb-audio requires WAV PCM carrier")
        return _wav_encode(cover, frame)

    def decode(self, stego: bytes, **kw) -> list[Frame]:
        try:
            return _wav_decode(stego)
        except Exception:
            return []
