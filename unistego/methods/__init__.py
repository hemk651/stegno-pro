"""Steganography method registry. Each Method can encode/decode a self-describing `USTG1` frame."""
from __future__ import annotations

from typing import Any, Optional

from ..container import Frame


class Method:
    id: str = ""
    name: str = ""
    category: str = "universal"          # image|audio|video|document|text|archive|executable|universal
    carriers: set[str] = {"*"}
    lossy_safe: bool = False
    available: bool = True
    description: str = ""

    def supports(self, fmt_kind: str, ext: str, cover: bytes) -> bool:
        return "*" in self.carriers or fmt_kind in self.carriers or ext in self.carriers

    def capacity(self, cover: bytes, **kw: Any) -> int:
        return 1 << 30

    def encode(self, cover: bytes, frame: bytes, **kw: Any) -> bytes:
        raise NotImplementedError

    def decode(self, stego: bytes, **kw: Any) -> list[Frame]:
        raise NotImplementedError


REGISTRY: dict[str, Method] = {}

def register(cls):
    m = cls()
    REGISTRY[m.id] = m
    return cls

def get(name: str) -> Method:
    if name not in REGISTRY:
        raise KeyError(f"unknown method {name!r}; known: {sorted(REGISTRY)}")
    return REGISTRY[name]

def all_methods() -> list[Method]:
    return sorted(REGISTRY.values(), key=lambda m: (not m.available, m.category, m.id))

# import methods to register
from . import append, metadata, lsb_image, lsb_audio, ziplnject, text_ws, text_zw, pecave, extras, pdf_invisible, roadmap  # noqa: E402,F401
