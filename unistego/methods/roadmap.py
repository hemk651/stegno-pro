"""Roadmap methods registered but `available=False`. Surfaced in `unistego methods`, not yet implemented."""
from __future__ import annotations

from . import Method, register

def _mk(mid, name, category, desc):
    @register
    class _R(Method):
        id = mid
        _name = name
        def __init__(self):
            self.name = name
            self.category = category
            self.description = desc
            self.available = False
        def encode(self, cover, frame, **kw):
            raise NotImplementedError(f"{mid} is roadmap; use append/metadata/lsb-* instead")
        def decode(self, stego, **kw):
            return []
    return _R

_mk("jpeg-dct", "JPEG DCT/F5 transform-domain", "image", "Embed in JPEG DCT coefficients; survives re-save. Needs JPEG coefficient codec.")
_mk("dwt", "DWT wavelet transform-domain", "image", "Embed in wavelet coefficients (DWT).")
_mk("gif-palette", "GIF palette sorting/duplicate", "image", "Encode bits in 256-color palette order / duplicate entries.")
_mk("gif-delay", "GIF frame-delay encoding", "image", "Encode bits in ms frame delays.")
_mk("audio-parity", "Audio parity coding", "audio", "Modify parity bit of sample groups.")
_mk("audio-phase", "Audio phase coding", "audio", "Phase substitution of initial segments.")
_mk("audio-echo", "Audio echo hiding", "audio", "Inaudible echo; delay/decay = bits.")
_mk("audio-spread", "Audio spread spectrum", "audio", "Spread secret across spectrum as low noise.")
_mk("video-motion", "Video motion-vector modification", "video", "Perturb H.264/H.265 motion vectors. Needs codec.")
_mk("video-keyframe", "Video keyframe LSB/DCT", "video", "Apply image LSB/DCT to I-frames. Needs ffmpeg.")
_mk("video-stream", "Video unused stream/track injection", "video", "Subtitle/metadata/padding tracks. Needs container lib.")
_mk("pdf-white", "PDF white-on-white / zero-size text", "document", "Invisible text layer.")
_mk("pdf-shift", "PDF line/word shifting", "document", "Sub-mm spacing encodes bits.")
_mk("office-xml", "Office XML attribute/revision/hidden", "document", "Custom XML props, tracked changes, hidden slides.")
_mk("ole-slack", "Legacy OLE slack space", "document", "Unused sectors in OLE compound files.")
_mk("sqlite-slack", "SQLite freelist/page slack", "document", "Unallocated pages / deleted slots.")
_mk("pcap-header", "PCAP protocol-header steganography", "network", "Unused flags/IDs + packet timing.")
_mk("linguistic", "Synonym / linguistic substitution", "text", "Predetermined synonyms encode bits.")
_mk("attr-reorder", "HTML/XML attribute reordering", "text", "Tag/attribute order encodes bits.")
_mk("elf-cave", "ELF code-cave injection", "executable", "Padding in ELF sections.")
_mk("self-extract", "Self-extracting executable", "executable", "Stego file also runs to drop payload.")
_mk("watermark", "Robust watermarking", "universal", "OpenStego-style invisible signature + verify.")
_mk("steganalysis", "Steganalysis scoring", "universal", "RS / chi-square / sample-pairs detection scoring.")
_mk("qr-stego", "QR error-correction steganography", "image", "Reed-Solomon ECC redundancy; hidden payload; QR still scans. Needs QR+RS codec. (CarterPerez ref.)")
_mk("pvd", "Pixel Value Differencing", "image", "Range-based difference-pair embedding; chi-square resistant. (ak-rahul PVD ref.)")
_mk("robust-luminance", "ROBUST 8x8 block-luminance + Hamming", "image", "javid ROBUST full: 8x8 block luminance + ECC; survives JPEG recompression. (have robust-lite)")
_mk("lsb-seed", "Seeded LSB", "image", "Pseudo-random carrier order via seed (x011/SecretPixel ref).")
_mk("nonlinear-lsb", "Non-linear LSB", "image", "Non-sequential carrier selection (StegX ref).")
_mk("iterative", "Iterative encoding", "image", "Re-embed until stable / self-rendering (PyStegosploit ref). NOT exploit.")
_mk("polyglot", "HTML+image polyglot", "image", "Fuse image + HTML/JS decoder; render as image AND text (PyStegosploit ref). NOT exploit delivery.")
_mk("git-name", "Git author-name variation", "document", "Covered by gitstego channel=name.")
