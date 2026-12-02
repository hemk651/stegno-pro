"""Git-commit steganography (CarterPerez 'Steganography Multi-Tool' ref).

Encode bits in commit metadata. Channels:
- 'ws'   : trailing space (0) / tab (1) in commit message
- 'time' : author timestamp SECONDS even(0) / odd(1)
- 'name' : author name variation (lower 'a'=0 / upper 'A'=1 suffix... base name + 'a'/'A')
Creates empty commits; decoder reads `git log`. NOT for hiding anything security-critical.
"""
from __future__ import annotations

import os
import struct
import subprocess

def _git(repo, *args, env=None):
    e = dict(os.environ); e.update(env or {})
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True, env=e).stdout

def _pack(secret: bytes) -> bytes:
    return len(secret).to_bytes(4, "big") + secret

def _bits(data: bytes):
    for byte in data:
        for bit in range(8):
            yield (byte >> bit) & 1

def _pack_bits(bits) -> bytes:
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        v = 0
        for b in range(8):
            v |= (bits[i + b] & 1) << b
        out.append(v)
    return bytes(out)

def git_stego_encode(repo: str, secret: bytes, *, channel: str = "ws",
                     name: str = "Usteg", email: str = "usteg@example.com",
                     base_epoch: int = 1_700_000_000) -> int:
    stream = _pack(secret); bits = list(_bits(stream)); n = len(bits)
    # ensure git repo + identity
    try:
        _git(repo, "rev-parse", "--is-inside-work-tree")
    except subprocess.CalledProcessError:
        _git(repo, "init"); 
    subprocess.run(["git", "-C", repo, "config", "user.name", name], check=True)
    subprocess.run(["git", "-C", repo, "config", "user.email", email], check=True)
    for i, bit in enumerate(bits):
        msg = f"stego {i}"
        author_name = name
        if channel == "ws":
            msg = msg + ("\t" if bit else " ")
        elif channel == "name":
            author_name = name + ("A" if bit else "a")
        epoch = base_epoch + i
        if channel == "time":
            epoch = epoch - (epoch % 2) + bit                       # seconds parity = bit
        env = {"GIT_AUTHOR_DATE": f"@{epoch} +0000", "GIT_COMMITTER_DATE": f"@{epoch} +0000"}
        _git(repo, "commit", "--allow-empty", "--cleanup=verbatim", "-m", msg, f"--author={author_name} <{email}>", env=env)
    return n

def git_stego_decode(repo: str, *, channel: str = "ws", limit: int = 100000) -> bytes:
    bits: list[int] = []
    if channel == "ws":
        # raw body, verbatim: trailing space(0)/tab(1) on the stego line; %s would strip it
        log = _git(repo, "log", f"--max-count={limit}", "--format=%B", "--reverse")
        for line in log.split("\n"):
            if line.startswith("stego "):
                bits.append(1 if line.endswith("\t") else 0)
    else:
        fmt = "%s%x00%at%x00%an"
        log = _git(repo, "log", f"--max-count={limit}", f"--format={fmt}", "--reverse")
        for line in log.split("\n"):
            if not line.strip():
                continue
            parts = line.split("\x00")
            at = parts[1] if len(parts) > 1 else "0"; an = parts[2] if len(parts) > 2 else ""
            if channel == "time":
                try: bits.append(int(at) & 1)
                except ValueError: bits.append(0)
            elif channel == "name":
                bits.append(1 if an.endswith("A") else 0)
    if len(bits) < 32:
        return b""
    (n,) = struct.unpack_from(">I", _pack_bits(bits[:32]), 0)
    total = 4 + n
    if n <= 0 or total * 8 > len(bits):
        return b""
    return _pack_bits(bits[:total * 8])[4:4 + n]
