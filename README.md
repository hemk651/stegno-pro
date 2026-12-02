# UniStego — Universal Steganography (Windows), from scratch

A **universal steganography encoder + auto-detecting universal decoder**, built **from scratch**
in pure Python (stdlib) + optional `cryptography`/`Pillow`, with a **tkinter GUI** and a **CLI**,
packaged as a **Windows `.exe`**. See **[PLAN.md](PLAN.md)** for the full study + plan + honest
limits + roadmap.

**Reference (read‑only, not modified, not continued):** `/content/drive/MyDrive/stego`. Nothing
here edits it; no code is copied from it.

---

## What it does

- **Universal Encoder**: hide **any payload** (image, video, audio, link, text, binary, office
  file, anything) inside **any cover** (image, audio, video, document, office, text, archive,
  executable, any file). **`append` works on literally any file.**
- **Methods** (`python -m unistego methods`): `append`, `metadata`, `lsb-image`, `lsb-audio`,
  `zip-inject`, `text-ws`, `text-zw`, `pe-cave`, `auto`, + registered `roadmap` methods.
- **Self‑describing `USTG1` container** (orig name/type, method, CRC32, optional encryption).
- **Universal Decoder** ("you don't know the method"): `unistego universal FILE` runs **every
  detector** — own container, trailing/appended data, known‑magic carving, PNG/JPEG/PDF/ZIP
  structure, lossless **LSB** auto, **zero‑width**, **whitespace**, **PE code‑cave**, **base64/hex/
  XOR‑brute** unwrap, **recursive**, **secret‑flag scan** (`CTF{…}`, `flag{…}`, …) — ranks results.
- **Optional AES‑256‑GCM** payload encryption (`cryptography`, scrypt KDF). Encryption is **not**
  steganography; combine both.
- **Windows GUI** (tkinter): `python gui.py` or `UniStego.exe`. Encode / Decode / Universal Scan.

## Honest limits
- Can't support *every* format × *every* method; universal **append** + **metadata** covers any
  file, plus format‑specific lossless methods; advanced methods are **roadmap** (PLAN §10).
- **Cannot break arbitrary unknown encryption**; universal decode detects our container + known
  wrappers + XOR‑brute + AES‑GCM *with* password, and still **scans for secret flags**.
- **Lossy recompression breaks LSB**; LSB targets lossless BMP/PNM/PNG/WAV‑PCM; we don't recompress
  carriers; use `append`/`metadata` for lossy. PE code‑cave isn't a self‑extracting loader.
- **Windows `.exe` is built on Windows** (`build_exe.bat`); can't build it in a Linux sandbox.
  Core logic + CLI are verified on Linux here.

## Requirements
- **Windows 10/11** + Python **3.9+** (PyInstaller bundles Python in the `.exe`).
- `pip install -r requirements.txt`. Engine runs **without** `cryptography`/`Pillow` (those add
  AES‑GCM + extra image codecs).

## CLI
```bat
python -m unistego methods
python -m unistego formats cover.png
python -m unistego capacity cover.png --method lsb-image

:: hide a secret file in any cover (universal append by default)
python -m unistego encode cover.any out.any --payload secret.any [--method append|metadata|lsb-image|lsb-audio|zip-inject|text-ws|text-zw|pe-cave|auto] [--password pw] [--name name]

:: hide typed text / link
python -m unistego encode cover.any out.any --text "flag{...}" [--method text-zw]

:: extract with a KNOWN method
python -m unistego decode out.any --method append [--password pw] [--outdir recovered]

:: UNIVERSAL: don't know the method -> auto-detect + extract everything + flag-scan
python -m unistego universal out.any [--password pw] [--outdir recovered] [--json] [--no-recursive]

:: steganalysis (defensive): entropy / chi-square / LSB-pairs / PSNR / capacity
python -m unistego analyze cover [stego] [--method lsb-image]

:: git-commit steganography (CarterPerez ref): encode secret in commit metadata
python -m unistego git-encode repo --channel ws|time|name --text "msg"   (or --payload file)
python -m unistego git-decode repo --channel ws|time|name [--outdir recovered]
```

## Windows program (.exe)
```bat
:: on Windows, from this folder:
build_exe.bat
:: produces dist\UniStego.exe   (or: python -m PyInstaller pyinstaller.spec)
```
A CLI-only exe can be built from `unistego\cli.py`/`-m unistego`. (On this Linux sandbox,
`build_exe.sh` builds a *native Linux* binary, **not** a Windows `.exe`.)

## Methods (carrier → technique)
- **Universal/any**: `append` (EOF trailing), `metadata` (+ always append).
- **Lossless image**: `lsb-image` on **BMP/PNM/PNG** (from‑scratch PNG re‑encode; Pillow fallback).
- **Audio**: `lsb-audio` on **WAV PCM**.
- **JPEG** lossy: `metadata` (COM/APPn) + `append` (no recompression); DCT/F5 = roadmap.
- **PNG**: `tEXt` chunk + LSB + append. **GIF**: append (+ roadmap palette/delay).
- **Video**: `append` (+ roadmap unused‑track / motion‑vector / keyframe).
- **PDF**: append + unused object/stream (+ roadmap white‑on‑white / line‑shift).
- **Office DOCX/XLSX/PPTX**: `zip-inject` extra member + append (+ roadmap XML).
- **ZIP**: `zip-inject` + comment/extra + append. **Archives**: append + carve.
- **Executables**: `pe-cave` **PE32/PE32+** (from‑scratch PE parser per 0xRick PE8) + append;
  ELF roadmap. **Text/markup**: `text-zw`, `text-ws`, append.
- **Lossless re‑encode**: PNG re‑encode (own un‑filter + zlib); BMP/PNM/WAV byte‑exact.
- **Purple Fox `purplefox`**: 4‑bit nibble in GREEN‑LSB4 + BLUE‑LSB4 per RGB pixel (SentinelOne Purple Fox EK);
  **extract only — NOT `IEX`/execution**. PNG‑RGB/PNM‑P6.
- **`lsb-msb`**: 1‑bit LSB **MSB‑first** (cocomelonc order) **with PNG‑safe re‑encode**; **NOT shellcode execution**.
- **`lsb-match`**: LSB **matching** ±1 (histogram‑preserving‑ish; ak‑rahul ref); recoverable.
- **`robust`**: **Hamming(7,4) + 3× redundancy** LSB (Iman/javid ROBUST ref); roundtrip + tolerant;
  8×8 **block‑luminance + JPEG‑recompression survival roadmap**.
- **`pdf-invisible`**: PDF **invisible text** (render‑mode 3, font‑size 0, matching color) + unused stream + append.
- **Git‑commit steganography** (`unistego/gitstego.py`, CLI `git-encode/git-decode`): trailing **whitespace**,
  **author‑timestamp seconds**, **author‑name variation**; USTG‑style length framing.
- **Steganalysis** (`unistego/steganalysis.py`, CLI `analyze`; ak‑rahul ref): **Shannon entropy**,
  **chi‑square** (uniform + **LSB even/odd pairs**), **LSB entropy**, **PSNR**, **capacity**, confidence basics.
- **QR error‑correction stego** (CarterPerez ref) = **roadmap** (`qr-stego`); **PVD** (ak‑rahul + PVD ref) =
  **roadmap**; **seeded/non‑linear LSB**, **iterative**, **HTML+image polyglot**, **FLAC**, **8×8 luminance** = **roadmap**.

## Universal decoder internals
`unistego/scanner.py::universal_scan`. See PLAN §5. Output `Finding{method, confidence, location,
artifact, orig_name, enc, notes, flags, suggested_output}`. Recovered artifacts + unwrapped
outputs are re‑scanned recursively; everything is **flag‑scanned**. `unistego.core.unwrap` reverses
`USTG1` `enc` (AES‑GCM needs `--password`).

## References studied (this version adds techniques; no code copied; nothing reuses malware)
- **Purple Fox EK** (SentinelOne): steganography hides payload in real images; specifically
  **byte = `Floor((B&15)*16) | (G&15)`** (nibble‑in‑G + nibble‑in‑B); → `purplefox`. **We do NOT
  implement `IEX`, CVEs, LPE, VMProtect, or execution.** Steganography ≠ safety; hidden data can
  still be malicious — scan it.
- **cocomelonc malware‑tricks‑45** (PNG LSB, C): **MSB‑first** 1‑bit LSB; → `lsb-msb`. Their raw‑PNG
  variant isn't PNG‑safe; we re‑encode. **We do NOT implement `VirtualAlloc`/`RtlMoveMemory`/
  `EnumDesktopsA`, shellcode, or execution.**
- **CarterPerez `Steganography.Multi.Tool`**: image+audio LSB, **QR‑RS**, PDF whitespace/invisible/
  metadata, zero‑width, **git‑commit**, unified CLI + encryption + batch + auto‑detect + capacity.
  → added `pdf-invisible`, `git-stego`, `analyze`; QR `qr-stego` roadmap; AES + batch + auto‑detect
  already present.
- **ak‑rahul `Steganography-Project`** (PyQt6): **PVD**, **LSB‑Match**, AES‑256‑PBKDF2, **steganalysis
  (chi‑square, LSB, entropy, PSNR, confidence, capacity)**, batch. → `lsb-match`, `steganalysis`;
  **PVD roadmap**; AES‑GCM + batch; (app uses PyQt6, we use tkinter).
- **Iman `javid-steganography`**: no‑pixel file‑structure; **ROBUST 8×8 block‑luminance + Hamming(7,4)
  + 3× redundancy**, JPEG‑recompression; image‑in‑image (zlib + PBKDF2‑XOR + CRC32); PBKDF2; Unicode.
  → `robust` (Hamming+3×, roundtrip); **block‑luminance + recompression roadmap**; image‑in‑image
  (any payload incl. image + `append`); CRC32; UTF‑8; `lsb-image`... 
- **GitHub `lsb-steganography` topic** (surveyed): **seeded LSB**, **non‑linear LSB**, **PVD**,
  **JPEG‑robust**, **signed/deniable**, **DCT/DWT**, WAV/MP3/AVI, video, capacity; surveyed not
  fully re‑implemented; relevant ones **roadmap**. We do NOT adopt anti‑EDR / stealth‑loader tools.
- **PyStegosploit** (Charmve): steganography + **polyglot**; **iterative encoding**; image‑layer
  analysis; HTML/JS decoder; **exploit delivery / CVE‑2014‑0282 / meterpreter**. → stego parts
  `robust`/`lsb`/carving + `lsb_entropy` + **`iterative`/`polyglot` roadmap**; **NOT implementing
  drive‑by exploit, XSS, meterpreter, or execution.** 
- **0xRick PE8**: PE32/PE32+ + **code‑cave** (`pe-cave`). **Priyansh‑15**: LSB + zero‑width + audio‑LSB +
  **RC4** (`crypto.rc4`); `purplefox`...; **OpenStego**: hiding + watermarking (roadmap); user catalog.
  See **PLAN.md**.

## Steganography methods reference
See **PLAN §1/§4** for the full catalog + source references (user list; Priyansh‑15; OpenStego;
dev.to; 0xRick PE8; local read‑only `StegoTool`). LSB; metadata/chunk; EOF append; palette; GIF
delay; DCT/DWT; spread spectrum; F5; parity; phase; echo; motion‑vector; keyframe; unused‑stream;
PDF object/white‑on‑white/line‑shift; Office ZIP/XML; legacy OLE slack; whitespace; zero‑width;
linguistic; attribute‑reorder; ZIP padding; **code‑cave**; SQLite slack; 3D vertex; PCAP.

## Testing
```bat
python -m unittest discover -s tests -v
```
Round‑trips per method; universal scan; PNG re‑encode; PE cave; crypto; flag‑scan.

## Use responsibly
Dual‑use. Education, CTF, digital forensics, **authorized** testing. Hidden data is not encryption
by itself; appended/metadata stego is trivially detectable. Obey laws and policies.
