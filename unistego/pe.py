"""Minimal PE32 / PE32+ parser + code-cave injection (structure per 0xRick win-internals/pe8).

Finds runs of 0x00 padding inside section raw data ("code caves"), injects a payload there
WITHOUT changing SizeOfRawData, and can re-find it. Does NOT rebuild a working loader.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

PE_SIG = b"PE\x00\x00"
IMAGE_DOS_SIGNATURE = 0x5A4D
OPT32 = 0x10B
OPT64 = 0x20B
SECT_ALIGN = 40

@dataclass
class Section:
    name: bytes
    virtual_size: int
    virtual_address: int
    size_of_raw_data: int
    pointer_to_raw_data: int
    characteristics: int
    header_offset: int

@dataclass
class PE:
    data: bytearray
    e_lfanew: int
    is_pe32_plus: bool
    num_sections: int
    size_of_optional_header: int
    sections: list[Section] = field(default_factory=list)
    image_base: int = 0

    def rva_to_offset(self, rva: int) -> int | None:
        for s in self.sections:
            span = max(s.virtual_size, s.size_of_raw_data)
            if s.virtual_address <= rva < s.virtual_address + span:
                off = s.pointer_to_raw_data + (rva - s.virtual_address)
                if off < len(self.data):
                    return off
        return None

    def find_caves(self, min_size: int = 8, byte: int = 0x00) -> list[tuple[int, int, str]]:
        """Return [(file_offset, length, section_name)] of runs of `byte` in section raw data
        that lie past VirtualSize (i.e. padding) or anywhere in raw if VirtualSize unknown."""
        caves: list[tuple[int, int, str]] = []
        for s in self.sections:
            if s.pointer_to_raw_data == 0 or s.size_of_raw_data == 0:
                continue
            start = s.pointer_to_raw_data
            end = min(len(self.data), start + s.size_of_raw_data)
            i = start
            while i < end:
                if self.data[i] == byte:
                    j = i
                    while j < end and self.data[j] == byte:
                        j += 1
                    if j - i >= min_size:
                        caves.append((i, j - i, s.name.rstrip(b"\x00").decode("latin1", "replace")))
                    i = j
                else:
                    i += 1
        caves.sort(key=lambda c: c[1], reverse=True)
        return caves

    def inject_into_cave(self, payload: bytes, *, marker: bytes = b"USTG", min_size: int = 8) -> tuple[int, str]:
        for off, length, sec in self.find_caves(min_size=max(min_size, len(payload) + len(marker) + 8)):
            blob = marker + struct.pack(">Q", len(payload)) + payload
            if len(blob) <= length:
                self.data[off:off + len(blob)] = blob
                return off, sec
        raise ValueError(f"no code cave >= {len(payload) + len(marker) + 8} bytes found")

def parse_pe(data: bytes | bytearray) -> PE:
    buf = bytearray(data)
    if len(buf) < 0x40 or struct.unpack_from("<H", buf, 0)[0] != IMAGE_DOS_SIGNATURE:
        raise ValueError("not a PE file (no MZ)")
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    if e_lfanew + 24 > len(buf) or buf[e_lfanew:e_lfanew + 4] != PE_SIG:
        raise ValueError("not a PE file (no PE\\0\\0)")
    machine, num_sections, _ts, _psym, _nsym, size_opt, _chars = struct.unpack_from("<HHIIIHH", buf, e_lfanew + 4)
    opt_off = e_lfanew + 24
    magic = struct.unpack_from("<H", buf, opt_off)[0]
    is_pe32_plus = magic == OPT64
    if magic not in (OPT32, OPT64):
        raise ValueError(f"unknown optional header magic {magic:#x}")
    # ImageBase offset differs
    image_base = struct.unpack_from("<I", buf, opt_off + 28)[0] if not is_pe32_plus else struct.unpack_from("<Q", buf, opt_off + 24)[0]
    sec_off = opt_off + size_opt
    sections: list[Section] = []
    for i in range(num_sections):
        h = sec_off + i * SECT_ALIGN
        if h + SECT_ALIGN > len(buf):
            break
        name = bytes(buf[h:h + 8])
        vsz, va, rawsz, rawptr = struct.unpack_from("<IIII", buf, h + 8)
        characteristics = struct.unpack_from("<I", buf, h + 36)[0]
        sections.append(Section(name, vsz, va, rawsz, rawptr, characteristics, h))
    return PE(buf, e_lfanew, is_pe32_plus, num_sections, size_opt, sections, image_base)

def find_code_cave_frame(data: bytes, marker: bytes = b"USTG") -> tuple[int, bytes] | None:
    """Locate an injected marker+len+payload anywhere."""
    i = data.find(marker)
    if i < 0:
        return None
    try:
        (plen,) = struct.unpack_from(">Q", data, i + len(marker))
    except struct.error:
        return None
    pstart = i + len(marker) + 8
    if pstart + plen > len(data):
        return None
    return i, data[pstart:pstart + plen]
