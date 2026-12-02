"""`unistego` command-line interface (also used by the GUI)."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .core import UniversalDecoder, UniversalEncoder
from .formats import detect
from .methods import all_methods
from .scanner import universal_scan

def _read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()

def _write(path: str, data: bytes) -> None:
    with open(path, "wb") as fh:
        fh.write(data)

def cmd_methods(_args) -> int:
    for m in all_methods():
        flag = " " if m.available else "*"
        print(f"{flag}{m.id:18s} {m.category:11s} {m.name}  carriers={sorted(m.carriers)} lossy_safe={m.lossy_safe}")
    print("\n* = roadmap / not yet implemented")
    return 0

def cmd_formats(args) -> int:
    data = _read(args.file)
    f = detect(data)
    print(json.dumps({"kind": f.kind, "ext": f.ext, "mime": f.mime, "lossless": f.lossless, "size": len(data)}, indent=2))
    return 0

def cmd_capacity(args) -> int:
    enc = UniversalEncoder(_read(args.cover))
    print(json.dumps({"method": args.method, "capacity_bytes": enc.capacity(args.method),
                      "cover_kind": enc.fmt.kind, "cover_ext": enc.fmt.ext}, indent=2))
    return 0

def cmd_encode(args) -> int:
    cover = _read(args.cover)
    if args.text is not None:
        secret = args.text.encode("utf-8")
        orig_name = args.name or "message.txt"
        orig_type = "text/plain"
    else:
        secret = _read(args.payload)
        orig_name = args.name or os.path.basename(args.payload)
        orig_type = detect(secret).mime
    enc = UniversalEncoder(cover)
    out = enc.encode(secret, method=None if args.method == "auto" else args.method,
                     password=args.password, orig_name=orig_name, orig_type=orig_type, note=args.note or "")
    _write(args.out, out)
    print(json.dumps({"out": args.out, "method": args.method, "cover_kind": enc.fmt.kind,
                      "secret_size": len(secret), "output_size": len(out),
                      "encrypted": bool(args.password)}, indent=2))
    return 0

def cmd_decode(args) -> int:
    dec = UniversalDecoder(_read(args.stego), password=args.password)
    found = dec.decode_with(args.method)
    results = [_rec_json(r) for r in found]
    for i, r in enumerate(found):
        if args.outdir:
            os.makedirs(args.outdir, exist_ok=True)
            name = r.orig_name or f"recovered_{i}.bin"
            _write(os.path.join(args.outdir, os.path.basename(name)), r.payload)
    print(json.dumps({"count": len(found), "results": results}, indent=2))
    return 0

def cmd_universal(args) -> int:
    data = _read(args.stego)
    findings = universal_scan(data, password=args.password, recursive=not args.no_recursive)
    if args.outdir:
        os.makedirs(args.outdir, exist_ok=True)
        for i, f in enumerate(findings):
            name = os.path.basename(f.suggested_output or f.orig_name or f"artifact_{i}.bin")
            safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in name) or f"artifact_{i}.bin"
            try:
                _write(os.path.join(args.outdir, f"{i:03d}_{safe}"), f.artifact)
            except OSError:
                pass
    serial = [{
        "method": f.method, "confidence": round(f.confidence, 3), "location": f.location,
        "orig_name": f.orig_name, "enc": f.enc, "notes": f.notes, "flags": f.flags,
        "suggested_output": f.suggested_output, "size": len(f.artifact),
    } for f in findings]
    if args.json:
        print(json.dumps({"count": len(findings), "findings": serial}, indent=2))
    else:
        print(f"{len(findings)} finding(s):")
        for s in serial:
            print(f"  [{s['confidence']:.2f}] {s['method']:14s} {s['location']:24s} size={s['size']} {s['notes']}")
            for fl in s["flags"]:
                print(f"        FLAG: {fl}")
    return 0



def cmd_analyze(args) -> int:
    from .steganalysis import analyze
    cover = _read(args.cover)
    stego = _read(args.stego) if args.stego else None
    print(json.dumps(analyze(cover, stego, method=args.method), indent=2))
    return 0

def cmd_git_encode(args) -> int:
    from .gitstego import git_stego_encode
    secret = args.text.encode() if args.text is not None else _read(args.payload)
    n = git_stego_encode(args.repo, secret, channel=args.channel)
    print(json.dumps({"repo": args.repo, "channel": args.channel, "bits": n, "commits": n}, indent=2))
    return 0

def cmd_git_decode(args) -> int:
    from .gitstego import git_stego_decode
    secret = git_stego_decode(args.repo, channel=args.channel)
    if args.outdir:
        os.makedirs(args.outdir, exist_ok=True); _write(os.path.join(args.outdir, "gitstego.bin"), secret)
    print(json.dumps({"channel": args.channel, "size": len(secret), "hex": secret.hex(),
                      "text": secret.decode("utf-8", "replace")}, indent=2))
    return 0


def _rec_json(r) -> dict:
    return {"orig_name": r.orig_name, "orig_type": r.orig_type, "method": r.method, "enc": r.enc,
            "size": len(r.payload), "flags": r.flags, "source": r.source}

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="unistego", description="Universal steganography encoder + auto-detecting decoder (Windows-first, from scratch).")
    p.add_argument("--version", action="version", version=f"unistego {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("methods", help="list steganography methods").set_defaults(func=cmd_methods)

    f = sub.add_parser("formats", help="detect file format/kind"); f.add_argument("file"); f.set_defaults(func=cmd_formats)

    c = sub.add_parser("capacity", help="max payload bytes for a method on a cover")
    c.add_argument("cover"); c.add_argument("--method", default="append"); c.set_defaults(func=cmd_capacity)

    e = sub.add_parser("encode", help="hide a payload in a cover")
    e.add_argument("cover"); e.add_argument("out")
    g = e.add_mutually_exclusive_group(required=True)
    g.add_argument("--text", help="secret text to hide")
    g.add_argument("--payload", help="secret file of ANY type to hide")
    e.add_argument("--method", default="auto", help="append|metadata|lsb-image|lsb-audio|lsb-msb|lsb-match|purplefox|robust|zip-inject|pdf-invisible|pe-cave|text-ws|text-zw|auto")
    e.add_argument("--password", help="optional AES-256-GCM password for the payload")
    e.add_argument("--name", help="original name to restore on extract")
    e.add_argument("--note", help="free-form note in the header")
    e.set_defaults(func=cmd_encode)

    d = sub.add_parser("decode", help="extract with a KNOWN method")
    d.add_argument("stego"); d.add_argument("--method", default="append"); d.add_argument("--password")
    d.add_argument("--outdir"); d.set_defaults(func=cmd_decode)

    u = sub.add_parser("universal", help="auto-detect ANY method + extract everything (unknown steganography)")
    u.add_argument("stego"); u.add_argument("--password"); u.add_argument("--outdir")
    u.add_argument("--json", action="store_true"); u.add_argument("--no-recursive", action="store_true")
    u.set_defaults(func=cmd_universal)


    a = sub.add_parser("analyze", help="steganalysis: entropy/chi-square/LSB/PSNR/capacity")
    a.add_argument("cover"); a.add_argument("stego", nargs="?"); a.add_argument("--method", default="append"); a.set_defaults(func=cmd_analyze)

    ge = sub.add_parser("git-encode", help="git-commit steganography: encode secret in commit metadata")
    ge.add_argument("repo"); ge.add_argument("--channel", default="ws", choices=["ws", "time", "name"])
    g = ge.add_mutually_exclusive_group(required=True); g.add_argument("--text"); g.add_argument("--payload"); ge.set_defaults(func=cmd_git_encode)

    gd = sub.add_parser("git-decode", help="git-commit steganography: extract secret from history")
    gd.add_argument("repo"); gd.add_argument("--channel", default="ws", choices=["ws", "time", "name"]); gd.add_argument("--outdir"); gd.set_defaults(func=cmd_git_decode)

    return p

def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except Exception as e:  # honest error reporting
        print(f"error: {e}", file=sys.stderr)
        return 1
