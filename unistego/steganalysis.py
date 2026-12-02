"""Steganalysis (defensive): entropy, chi-square, LSB pattern, PSNR, capacity (ak-rahul ref)."""
from __future__ import annotations

import math
from collections import Counter

def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data); counts = Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())

def chi_square(data: bytes) -> float:
    """Pearson chi-square of byte histogram vs uniform; LSB-embedding raises even/odd symmetry."""
    n = len(data)
    if n == 0:
        return 0.0
    counts = Counter(data); expected = n / 256.0
    return sum((counts.get(i, 0) - expected) ** 2 / expected for i in range(256)) if expected > 0 else 0.0

def chi_square_lsb(data: bytes) -> float:
    """Classic chi-square attack on LSB: even/odd pairs should equalize under LSB embedding."""
    n = len(data)
    if n < 2:
        return 0.0
    pairs = [(Counter(data).get(2 * i, 0), Counter(data).get(2 * i + 1, 0)) for i in range(128)]
    chi = 0.0
    for ev, od in pairs:
        exp = (ev + od) / 2.0
        if exp > 0:
            chi += ((ev - exp) ** 2 + (od - exp) ** 2) / exp
    return chi

def lsb_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    ones = sum(b & 1 for b in data); n = len(data); p = ones / n
    if p in (0.0, 1.0):
        return 0.0
    return -(p * math.log2(p) + (1 - p) * math.log2(1 - p))

def psnr(original: bytes, stego: bytes) -> float:
    """Peak Signal-to-Noise Ratio (dB) between two equal-length byte buffers; inf if identical."""
    n = min(len(original), len(stego))
    if n == 0:
        return float("inf")
    mse = sum((original[i] - stego[i]) ** 2 for i in range(n)) / n
    if mse == 0:
        return float("inf")
    return 20 * math.log10(255.0 / math.sqrt(mse))

def capacity(cover: bytes, method: str = "append") -> int:
    from .methods import get
    try:
        return get(method).capacity(cover)
    except Exception:
        return 0

def analyze(cover: bytes, stego: bytes | None = None, method: str = "append") -> dict:
    out = {
        "size": len(cover),
        "entropy_bits_per_byte": round(entropy(cover), 4),
        "chi_square_uniform": round(chi_square(cover), 3),
        "chi_square_lsb_pairs": round(chi_square_lsb(cover), 3),
        "lsb_entropy": round(lsb_entropy(cover), 4),
        "capacity_bytes": capacity(cover, method),
    }
    if stego is not None:
        out["psnr_db"] = round(psnr(cover, stego), 3)
        out["stego_entropy_bits_per_byte"] = round(entropy(stego), 4)
        out["stego_chi_square_lsb_pairs"] = round(chi_square_lsb(stego), 3)
    return out
