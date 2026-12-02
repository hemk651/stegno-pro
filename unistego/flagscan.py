"""Secret-flag detection over recovered artifacts (CTF + generic secrets)."""
from __future__ import annotations

import re

FLAG_RE = re.compile(
    rb"""(?ix)
    (?:
        (?:CTF|flag|FLAG|HTB|THM|picoCTF|pico|SEKAI|SEKAITEAM|CORCTF|DUCTF|UIUCTF|
           TJCTF|BCACTF|RGBCTF|NACTF|CSAW|LACTF|KCTF|CCTF|HACK|HACKER|SYSNAPSE|
           sun{|grey{|infosec|flagformat|key)
        \{[^}\r\n]{1,200}\}
    )
    |
    (?:
        (?:flag|secret|password|passwd|key|token|pwd)\s*[:=]\s*['\"]?[^\s'\"]{2,200}
    )
    """,
    re.VERBOSE | re.IGNORECASE,
)

# generic: XXX{...} where XXX is 2-16 word chars
GENERIC_BRACE = re.compile(rb"\b([A-Za-z0-9_\-]{2,16})\{([^{}\r\n]{1,200})\}")
HEX_RE = re.compile(rb"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b")

def scan_flags(data: bytes, *, limit: int = 100) -> list[str]:
    text = data
    out: list[str] = []
    seen = set()
    for m in FLAG_RE.finditer(text):
        s = m.group(0).decode("utf-8", "replace").strip()
        if s not in seen:
            seen.add(s); out.append(s)
    for m in GENERIC_BRACE.finditer(text):
        s = m.group(0).decode("utf-8", "replace").strip()
        if s not in seen and not s.lower().startswith(("http", "www")):
            seen.add(s); out.append(s)
    for m in HEX_RE.finditer(text):
        s = m.group(0).decode().strip()
        if s not in seen:
            seen.add(s); out.append(s)
    return out[:limit]
