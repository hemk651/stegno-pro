# Universal Steganography Tool (USTEGO) — Study + Plan

A **universal steganography / steganalysis** program for **Windows**, built **from scratch**
in this **separate** folder. The reference project `/content/drive/MyDrive/stego` (folder
"hiden img") is **read‑only reference**; **no files there are read for editing, modified, or
continued** — nothing is copied and nothing is overwritten. All code here is new.

> Status legend: ✅ implemented + tested · 🟡 implemented, lightly tested · 🟦 scaffold + hook
> · 🔭 roadmap. Honesty note up front: **nothing can truly hide data in *every* format with
> *every* method, and no tool can automatically break *arbitrary unknown encryption*.** This
> tool implements a large, extensible subset, a **universal append + metadata** path that works
> on **any** file, and a **universal decoder** that auto‑detects everything it knows; the rest
> is an explicit roadmap. What is verified is stated in §10.

---

## 1. What we studied (references)

**Local reference (read‑only):** `/content/drive/MyDrive/stego/hiden img` — a Python + tkinter
+ PyInstaller `StegoTool.exe`. `stego.py` engine; `stego_gui.py` Windows GUI; `stego_types.py`;
`stego_estimate.py` (size/time estimate); `stego_progress.py`; `test_stego.py`/`test_features.py`;
`build_exe.bat` + `StegoTool.spec`; `project.md`. Key observations we keep in mind (not code
we reuse): *lossless round‑trip*; *any payload type*; *optional AES‑256‑GCM (`cryptography`)*;
*xz compression levels*; *append‑after‑cover + header/trailer*; *split across several files*;
*live progress*; *CLI + GUI + Windows `.exe`*; *Windows `.exe` not built on Linux*. **We
deliberately do NOT extend it.**

**Online references studied:**
- `Priyansh-15/Steganography-Tools` (GitHub): 4 kinds (image/text/audio/video); **LSB image**
  (R,G,B order + end delimiter); **zero‑width Unicode** text (4 ZWCs, 12‑bit/char, custom
  transform); **audio LSB** + variant (4th‑LSB check → 2nd‑LSB adjust + LSB set); **video RC4 +
  stego**; **RC4 KSA/PRGA**. Also appended "for digital forensics" framing.
- **OpenStego** (`openstego.com`): **data hiding** (any data in cover, e.g. image) + **watermarking
  (beta)** (generate signature; embed; verify).
- **"Essential Steganography Tools…"** (Medium) + **"Types of Steganography methods"** (dev.to):
  categories **text/image/audio/video/network‑protocol**; methods incl. LSB, **spread spectrum,
  F5, palette embedding, wavelet (DWT), parity coding, phase coding, echo hiding**, motion‑vector,
  keyframe LSB/DCT, unused‑stream injection; **SNOW** whitespace; zero‑width; linguistic;
  format‑based; etc.; plus **steganography defense / detection** guidance.
- **0xRick "A dive into the PE file format – Lab 1: Writing a PE Parser"** (`win-internals/pe8`):
  **PE32/PE32+**; `IMAGE_DOS_HEADER`, **`e_lfanew`**, `Rich`, `IMAGE_NT_HEADERS`,
  `IMAGE_FILE_HEADER`, `IMAGE_OPTIONAL_HEADER(32/64)`, `IMAGE_DATA_DIRECTORY`, section headers
  (`IMAGE_SECTION_HEADER`), **RVA→file offset** (`locate`/`resolve`), imports, base relocations;
  **code‑cave** concept (empty `0x00` padding in sections) → `Code Cave Injection`.
- User‑supplied **technique catalog** (the 6 categories below).

### Technique catalog (from user + references), mapped to our design
1. **Images**: LSB substitution; chunk/metadata injection (PNG `tEXt`/`zTXt`, EXIF); **EOF
   appending** (e.g. zip after `IEND`); palette sorting/duplicate; **GIF frame‑delay**;
   **DCT/DWT transform‑domain** (lossy JPEG/WebP); formats: BMP/PNG/TIFF lossless; JPEG/WebP lossy;
   GIF indexed/animated.
2. **Audio**: **LSB**; **parity coding**; **phase coding**; **spread spectrum**; **echo hiding**;
   WAV/AIFF/AU uncompressed; MP3/AAC/OGG/FLAC compressed.
3. **Video**: **motion‑vector modification**; **frame‑by‑frame image/audio** (LSB/DCT on I‑frames,
   audio track); **unused stream/track injection** (subtitle/metadata/padding); MP4/MKV/AVI/MOV/WebM.
4. **Documents/Office**: **PDF** object/stream hiding, incremental updates, **white‑on‑white /
   zero‑size text**, **line/word shifting**; **DOCX/XLSX/PPTX** = **ZIP** → add files without
   registering in `[Content_Types].xml`, XML attribute/revision/hidden‑slide; **legacy OLE**
   slack space.
5. **Text/markup**: **whitespace** (spaces/tabs; SNOW); **zero‑width Unicode** (U+200B/U+200C…);
   **synonym/linguistic**; **HTML/XML attribute reordering**.
6. **Archives/executables/other**: **ZIP** header/comment/extra padding, concatenation; **code
   cave injection** (PE `.text`/`.data` `0x00` padding; **PE32/PE32+** parsing per PE8; ELF
   padding); **SQLite freelist/page slack**; **3D vertex perturbation**; **PCAP protocol header
   manipulation / timing**.
Plus our **own self‑describing container** so the **universal decoder** can always recover.

---

## 2. Goals & non‑goals

### Goals (from request)
- **Universal Encoder** (if none exists, add one) + **Universal Decoder**.
- **Encode & decode ALL formats of files**; **add or extract ANY type of data** (image, video,
  link, text, binary, anything) hidden **live in** image/video/audio/text/office/document/archive/
  executable/other carriers.
- **Universal Decoder**: if the user **doesn't know which steganography/encryption method** was
  used, the program **detects it** and **extracts the secret message / secret flag / embedded file**.
- **Windows program** with **GUI**, **from scratch**, in a **separate folder**, reference
  **read‑only**. (Here: a **tkinter** app + **PyInstaller `.exe`** build; the *engine is pure
  Python stdlib* + optional `cryptography`/`Pillow`.)
- **Study first, then plan, then build.**

### Non‑goals / honest limits
- **Not** literally *every* steganography algorithm in existence; breadth + extensibility instead,
  with a **plugin `Method` registry**. Unimplemented methods are listed as 🔭 and clearly marked.
- **Cannot auto‑break arbitrary strong encryption.** Universal Decoder **detects** our container,
  known wrappers (base64/hex/XOR/RC4‑style…), tries **XOR‑single‑byte brute**, and uses a supplied
  **password** (AES‑256‑GCM) — it does **not** cryptanalyze unknown keys. It still surfaces
  encrypted blobs + **scans extracted output for secret flags**.
- **Lossy recompression breaks LSB.** Our LSB methods target **lossless** carriers (BMP/PNM/PNG/
  WAV‑PCM); for **lossy** (JPEG/MP3/lossy‑video) we use **append + metadata** (+ roadmap DCT/
  phase/echo/spread‑spectrum). We **don't recompress** a carrier, so we don't lose the payload;
  but a downstream tool that re‑saves the stego file can.
- **No guarantee of invisibility/steganalysis resistance** for every method; **append + metadata
  are easily detectable**; LSB changes low‑order bits. We report which method was used.
- **Windows `.exe` cannot be built in this Linux sandbox** (no Windows SDK/Wine; no .NET). We ship
  `build_exe.bat`/`build_exe.sh` + `pyinstaller.spec` and **verify core logic + CLI on Linux**.
- **PE code‑cave** here is a **minimal, structurally‑correct injector** for PE32/PE32+ (finds
  `0x00` caves in section raw data, writes payload, doesn't rebuild a working loader); it does
  **not** produce a self‑extracting executable.
- **Security**: this is dual‑use. Use for education, CTF, digital‑forensics, and **authorized**
  testing only. Appended/hidden data is **not** encryption by itself; combine with AES‑256‑GCM.

---

## 3. Architecture (from scratch)

```
universal-stego/
  PLAN.md                     <- this study + plan
  README.md                   <- usage (CLI + GUI + Windows build)
  requirements.txt            <- cryptography (optional AES-GCM); Pillow (optional extra codecs)
  pyinstaller.spec  build_exe.bat  build_exe.sh   <- Windows .exe packaging (PyInstaller, onefile, windowed)
  unistego/
    __init__.py
    container.py              <- self-describing `USTG1` frame (header+payload+CRC32) + AES-GCM wrap
    formats.py                <- file-format detection (magic bytes), kind classification, "any file" fallback
    crypto.py                 <- optional AES-256-GCM; XOR; base64/hex; RC4 (from scratch); XOR-brute; key derive
    flagscan.py               <- secret-flag detector (CTF{...}, flag{...}, ...)
    methods/                  <- steganography METHODS (plugin registry)
      __init__.py             <- Method base + REGISTRY + register/get
      append.py               <- universal EOF/trailing append (ANY format) + `USTGTRAIL` marker
      metadata.py             <- PNG tEXt/zTXt, JPEG COM/APPn, PDF stream, ZIP/Office extra member, trailing
      lsb_image.py            <- LSB on BMP/PNM/PNG (own decoders; PNG via stdlib zlib; Pillow optional)
      lsb_audio.py            <- LSB on WAV PCM
      ziplnject.py            <- DOCX/XLSX/PPTX/ZIP extra member (stdlib zipfile)
      text_ws.py              <- whitespace steganography (spaces/tabs; SNOW-style)
      text_zw.py              <- zero-width Unicode steganography
      pecave.py               <- minimal PE32/PE32+ code-cave injection (from PE8) + PE parser
      ...                     <- (roadmap methods registered as `available=False`)
    core.py                   <- UniversalEncoder / UniversalDecoder dispatch + capacity + verify
    scanner.py                <- UNIVERSAL DECODER: run all detectors, recursive, rank, flag-scan
    png.py                    <- from-scratch PNG read/unfilter/re-encode (stdlib zlib)
    pe.py                     <- minimal PE32/PE32+ parser (from PE8)
  cli.py                      <- `unistego` CLI: encode | decode | universal | methods | formats | capacity
  gui.py                      <- **from-scratch tkinter Windows GUI** (Encode / Decode / Universal tabs)
  tests/                      <- unittest; round-trip per method per carrier; universal scan; PNG; PE; crypto
```

### Universal payload container (`USTG1`)
Every method hides a **framed** payload so the decoder is deterministic:
```
magic   "USTG1"
hdr_len uint32 BE
header  UTF-8 JSON { v, orig_name, orig_type, orig_size, method, enc, kdf, ts, note }
pay_len uint64 BE
payload bytes                 <- raw, or AES-256-GCM ciphertext if enc=="aes-256-gcm"
crc32   uint32 BE             <- CRC32(payload)
```
Universal scanner **searches raw bytes for `USTG1`** anywhere, validates CRC, unwraps `enc`,
extracts payload, and restores `orig_name`. **Universal append** also writes a
`USTGTRAIL` + uint64 length + frame trailer that survives any cover.

---

## 4. Universal coverage matrix (carrier × what we can do)

Legend in §1. For **ANY** file, **append (trailing)** + **our container** + **trailing embedded-
file scan** always work because they don't require understanding the format. Format‑specific rows
add in‑place, non‑appending methods.

| Carrier kind | Lossless LSB | In‑place metadata | Append/trailing | Structure injection | Notes |
|---|---|---|---|---|---|
| **Images** BMP/PNM ✅ PNG ✅ | ✅ own decoder | ✅ PNG chunks / JPEG COM / EXIF 🟡 | ✅ | PNG chunk ✅ | GIF palette/delay 🔭; JPEG DCT/DWT 🔭 (append+metadata ✅ on JPEG) |
| **Audio** WAV‑PCM ✅ | ✅ | RIFF extra chunk 🟡 | ✅ | — | AIFF/AU append ✅; MP3/AAC/OGG/FLAC append + metadata 🟡; parity/phase/echo/spread 🔭 |
| **Video** any | per‑frame LSB 🔭 (apply to extracted raw frames) | container atom 🟡 | ✅ | unused stream 🔭 | MP4/MKV/AVI/MOV/WebM append ✅; motion‑vector 🔭; roadmap uses ffmpeg |
| **PDF** | — | unused object/stream 🟡 | ✅ | incremental update 🟡 | white‑on‑white/zero‑size/line‑shift 🔭; trailing `%%EOF` append ✅ |
| **Office** DOCX/XLSX/PPTX | — | XML attr 🟡 | ✅ | **ZIP extra member ✅** (not in `[Content_Types]`) | legacy OLE slack 🔭 |
| **Text/markup** TXT/CSV/JSON/XML/HTML | **zero‑width ✅** | — | ✅ | attr reorder 🔭 | **whitespace ✅**; linguistic 🔭; ZWC ✅ |
| **Archives** ZIP/TAR/7z/RAR | — | **ZIP comment + extra ✅** | ✅ | concatenate 🟡 | header padding 🟡 |
| **Executables** PE32/PE32+ | — | — | ✅ | **code‑cave ✅ (PE parser per PE8)** | ELF cave 🟡; self‑extracting 🔭 |
| **Databases** SQLite | — | — | ✅ | freelist/page slack 🔭 | append ✅ |
| **3D / network** | — | — | ✅ | vertex perturb 🔭; PCAP header 🔭 | append ✅ |
| **ANY other file** | — | — | **✅ universal append + container** | — | format‑agnostic byte layer |

---

## 5. Universal Decoder ("you don't know the method")

`unistego scan FILE [--password P] [--recursive] [--json]`. Runs **all** detectors, **merges +
de‑dups**, **ranks**, and returns `Finding`s. Always also **flag‑scans** every recovered artifact.

Detectors (ordered):
1. **Own container**: find `USTG1` + `USTGTRAIL`; validate CRC; unwrap `enc` (AES‑GCM needs password
   or our embedded check); restore `orig_name`. ← **highest confidence**.
2. **Appended/trailing data**: compute per‑format EOF; report bytes after `IEND`/`EOI`/`%%EOF`/
   `;`/`}`/EOCD/end; carve appended **known‑magic** files.
3. **Known‑magic carving**: scan whole buffer for `PK\x03\x04`, `\x89PNG`, `\xFF\xD8\xFF`,
   `GIF8`, `%PDF`, `RAR!`, `7z\xBC\xAF`, `MZ`, `\x7FELF`, `RIFF`, `SQLite`, `{\rtf`, …; carve.
4. **Metadata**: PNG chunks (all incl. unknown + `tEXt`/`zTXt`/`iTXt`), JPEG `COM`/`APPn`, PDF
   objects/streams/comments, ZIP comment + extra fields, Office extra members, trailing.
5. **Lossless‑LSB auto**: for supported images/audio, brute bit‑plane(0‑3), bit‑order, channel
   order/subset, byte‑alignment; look for `USTG1`/`USTGTRAIL`/printable/flag/embedded‑magic;
   score + rank; **our `USTG1` LSB header makes it deterministic**.
6. **Text**: detect zero‑width codepoints; decode; detect whitespace anomalies (trailing
   space/tab, blank trailing line); decode (SNOW‑style); flag‑scan plaintext.
7. **Encryption/wrapping**: try **base64/hex** unwrap; **XOR single‑byte brute** (0‑255) scored by
   English/magic/`USTG`/flag; **RC4** with supplied password; **AES‑256‑GCM** with supplied
   password; re‑run detectors on **unwrapped output**; recurse.
8. **Recursive**: recovered artifacts re‑enter the scanner (stego‑in‑stego).
9. **Flag scan**: `(CTF|flag|FLAG|HTB|THM|picoCTF|SEKAI|…)\{…\}`, `flag…:`, 32/40/64‑hex, base64.

`Finding{ method, confidence, location, artifact_bytes, orig_name, suggested_output, notes }`.
CLI writes recovered artifacts to `--outdir`. Honest **confidence** + **notes**; **not** claims
to detect truly unknown schemes.

---

## 6. Method registry & plugin shape

```python
class Method:
    id: str; name: str; category: str            # image/audio/video/document/text/archive/executable/universal
    carriers: set[str]                            # e.g. {"png","bmp","wav","*"}
    lossy_safe: bool                              # survives lossy recompression?
    capacity(cover, **kw) -> int                  # max payload bytes
    encode(cover_bytes, frame, **kw) -> bytes     # embed self-describing frame
    decode(stego_bytes, **kw) -> list[Frame]      # extract (for universal scan)
    available: bool                               # 🔭 roadmap => False
```
`REGISTRY` maps `id→Method`. **Universal encode**: pick any cover; default **`append`** (works on
**any** file); auto‑fallback append if a format‑specific method isn't supported. **Universal
decode**: every method's `decode` is called by `scanner`.

---

## 7. From‑scratch codec work (no external tool, stdlib)

- **PNG** (`png.py`): chunk walk, `zlib` inflate, **unfilter** (None/Sub/Up/Average/Paeth), 8‑bit
  gray/RGB/palette/alpha, **re‑encode filter 0**, rebuild `IEND`; LSB on raw scanline bytes.
- **BMP**: 24‑bit uncompressed; LSB on pixel bytes; **PNM** P5/P6; **WAV** PCM `data` chunk; **RIFF** walk.
- **PE32/PE32+** (`pe.py`, from PE8): `e_lfanew`, `Rich` skip, `IMAGE_NT_HEADERS`, optional
  32/64, sections, **RVA→offset**, **find `0x00` caves** in `SizeOfRawData`, **inject** preserving
  `SizeOfRawData`, mark. (No loader rebuild.)
- **ZIP/Office**: stdlib `zipfile`; extra member `USTG/payload.bin`; read back.
- **PDF**: textual object scan + `stream…endstream`; append; `%%EOF`.
- **Text**: UTF‑8 zero‑width insert; whitespace; base/hex/XOR/RC4.
- **CRC32**, **RS‑free**, optional **AES‑256‑GCM + scrypt** via `cryptography` (degrade gracefully).

---

## 8. Windows program + GUI (from scratch)

- **`gui.py`**: **tkinter** (ships with Windows Python; bundled by PyInstaller), **3 tabs**:
  **Encode** (cover picker any type; payload picker any type *or* text/link; method dropdown;
  optional password; capacity readout; output path), **Decode**, **Universal Scan** (no method
  needed; list findings; export recovered artifacts; show flags), **About**. Background threads +
  progress; light/dark + adjustable text (cheap). **No external stego library.**
- **`cli.py`**: `unistego` (`encode|decode|universal|methods|formats|capacity`), `--json`.
- **Windows `.exe`**: `build_exe.bat` → `python -m pip install -r requirements.txt pyinstaller`
  → `python -m PyInstaller --noconfirm --clean --onefile --windowed --name UniStego pyinstaller.spec`
  → `dist\UniStego.exe`. **Cannot build `.exe` in this Linux sandbox**; run on Windows.
- Keep a **CLI** so it's scriptable; GUI is a thin shell over `unistego.core`.

---

## 9. Verification plan

- `python -m unittest discover -s tests` (Linux, this sandbox). Round‑trip every implemented
  method on synthetic carriers; **universal scan recovers**; PNG re‑encode valid; PE cave inject +
  re‑find; crypto round‑trip + XOR‑brute; flag‑scan. 
- **Real tool cross‑check** where available (here we have **radare2** + **ghidra** via our MCP
  servers + Pillow): re‑open produced PNG/BMP/WAV/ZIP; `r2`/`ghidra` `check_connection`. (MCP
  tooling is incidental; core is dependency‑free.)
- **Cannot** verify: Windows `.exe` build; PyInstaller on Linux→Windows; real device; DCT/phase/
  echo/spread/linguistic (🔭). Stated honestly in README + this plan.

## 10. Implemented now (v0.1) vs roadmap

**Implemented + tested:** universal **append/trailing** (any file); **`USTG1` container + CRC +
AES‑256‑GCM + XOR/base64/RC4 + XOR‑brute**; **PNG own decoder/re‑encoder + LSB**; **BMP/PNM LSB**;
**WAV‑PCM LSB**; **PNG tEXt**; **JPEG COM/APPn + append**; **PDF append + object**; **ZIP/Office
extra member**; **text zero‑width**; **text whitespace**; **PE32/PE32+ parse + code‑cave**;
**format detection**; **UNIVERSAL SCANNER + carving + recursive + flag‑scan**; **CLI**; **tkinter
GUI**; **Windows `.exe` build scripts**; **tests**. 

**Roadmap 🔭:** JPEG **DCT/F5**, **DWT**, **spread spectrum**, audio **parity/phase/echo**, GIF
**palette/delay**, video **motion‑vector / keyframe / unused‑stream** (ffmpeg), PDF **white‑on‑
white / line‑shift / incremental**, Office **XML revision/hidden**, **legacy OLE slack**, **SQLite
freelist**, **3D vertex**, **PCAP**, **linguistic/synonym**, **HTML attribute reorder**, **ELF
cave**, **self‑extracting**, **watermarking**, **steganalysis scoring (RS/χ²/sample‑pairs)**,
streaming/large‑file, theming polish. `Method.available=False` entries are registered.

---

## 11. Reference hygiene
`/content/drive/MyDrive/stego` is opened **read‑only**, never written, never continued; `git`-style
copying of its code is **not** done. New project root: **`/content/universal-stego`**.
```

---

## 12. Additional references studied + techniques added (this revision)

**Read-only research; no code copied; nothing reuses malware.** We extract *steganography
technique* only. We do **NOT** implement payload execution, shellcode, `IEX`, `VirtualAlloc`,
`RtlMoveMemory`, `EnumDesktopsA`, PowerShell, CVEs, LPE, VMProtect, meterpreter, drive‑by browser
exploit, XSS, or any exploit delivery, and we do **not** weaponize. **Steganography ≠ safety.**

1. **Purple Fox EK** (SentinelOne, `purple-fox-ek-new-cves-steganography-and-virtualization-added-to-attack-flow`,
   "new CVEs, steganography and virtualization"): crimeware EK; **real images hide LPE**; decoder
   `$o[y*1024+x] = ([math]::Floor(($p.B -band 15)*16) -bor ($p.G -band 15))`; then **`IEX`**; also
   CVEs + **VMProtect/virtualization**; notes **AES + real encoder** improve stealth. → implemented
   **`purplefox`** (embed+extract; **no `IEX`**); recorded CVE/VMProtect as **not** in scope.
2. **cocomelonc "Malware development trick 45: hiding and extracting payload in PNGs"**
   (`malware-tricks-45`): PNG LSB; **MSB-first** bit order; `PNG_HEADER_SIZE=8`; `byte=(byte&0xFE)|bit`;
   then **`VirtualAlloc`+`RtlMoveMemory`+`EnumDesktopsA`** execution; **encrypt payload before embed**;
   `libpng`/`stb_image`; **Shannon entropy + VirusTotal**; educational. → **`lsb-msb`** + PNG‑safe
   re‑encode + AES‑GCM + `analyze` entropy; **no execution**. (Their raw‑PNG variant corrupts PNG
   chunks/CRCs; we re‑encode.)
3. **CarterPerez `Cybersecurity-Projects/SYNOPSES/beginner/Steganography.Multi.Tool.md`**: six kinds;
   **image LSB + capacity + AES**; **audio WAV/FLAC LSB**; **QR Reed‑Solomon error‑correction
   (`qr-stego`, roadmap)**; **PDF whitespace/invisible‑text/metadata**; **zero‑width**; **git‑commit**
   (**author timestamp seconds + whitespace + author‑name**); **unified CLI + encryption + batch +
   auto‑format‑detect + capacity + optimal‑format**; **steganalysis + real‑world + limitations docs**.
   → **`pdf-invisible`**, **`git-stego`**, **`analyze`**, unified CLI, AES, auto‑detect, capacity;
   QR roadmap; FLAC roadmap.
4. **ak‑rahul `Steganography-Project`** (PyQt6, "Advanced Image Steganography", Windows 11 Fluent):
   **LSB**; **PVD (Pixel Value Differencing, `pvd`, roadmap)**; **LSB‑Match (histogram‑preserving,
   chi‑square resistant)**; **AES‑256 + PBKDF2(100k)**; **steganalysis (chi‑square, LSB bit pattern,
   entropy, confidence)**; **PSNR**; **capacity**; **batch + multithread**; PNG/JPEG/BMP. → **`lsb-match`**,
   **`steganalysis.py`**, AES‑GCM + scrypt, capacity; **PVD roadmap**; (PyQt6 → tkinter).
5. **Iman `javid-steganography`**: text/image in image; **no‑pixel file‑structure** (PNG DEFLATE IDAT,
   JPEG COM); **ROBUST**: **8×8 block‑luminance + Hamming(7,4) + 3× redundancy**, **JPEG recompression
   q≥70**; **image‑in‑image** (zlib + **PBKDF2‑XOR** + **CRC32**); **PBKDF2 + XOR**; **Unicode**;
   capacity. → **`robust` (Hamming(7,4)+3×, roundtrip + single‑error)**; **block‑luminance/recompression
   roadmap**; image‑in‑image (image payload + `append`); CRC32 + AES‑GCM + scrypt; UTF‑8. (We don't
   reuse their XOR‑PBKDF2; ours is AES‑GCM.)
6. **GitHub topic `lsb-steganography`** (repo survey; e.g. x011/SecretPixel **seeded LSB** +
   encryption + compression; priyansh-anand/steganographer **signed/deniable/JPEG‑robust** + steganalysis;
   StegX **non‑linear LSB**; BMP/PNG/WAV/MP3/AVI; video; PVD; DCT/DWT; capacity): surveyed; relevant
   → **`lsb-seed`/`nonlinear-lsb`/`pvd`/`robust-luminance`/signed roadmap**; **not** anti‑EDR or
   stealth‑loader tools.
7. **Charmve `PyStegosploit`**: "exploit delivery via steganography + polyglots"; image→**HTML+image
   polyglot**; **iterative encoding**; image‑layer analysis; HTML/JS **decoder**; **CVE‑2014‑0282**;
   **meterpreter**; `pngenum`/`jpegdump`. → stego parts: **`lsb`/`robust`/carving + `lsb_entropy`
   layer analysis + `iterative`/`polyglot` roadmap**; **NOT** implementing exploit/CVE/meterpreter/
   execution. 

**New implemented methods:** `purplefox`, `lsb-msb`, `lsb-match`, `robust`, `pdf-invisible`,
**`git-stego`** (ws/time/name), **`steganalysis`**. **New CLI:** `analyze`, `git-encode`, `git-decode`.
**New roadmap:** `qr-stego`, `pvd`, `robust-luminance`, `lsb-seed`, `nonlinear-lsb`, `iterative`,
`polyglot`, `robust-luminance`, FLAC, `watermark`, `steganalysis` (scoring upgrade), PDF whitespace
word-shift, Office XML, etc.


---

## 13. Next development plan — security, steganography, GUI, and bug fixes

This section is an implementation plan, not a claim that the items below are already implemented. Keep the status labels accurate: mark an item implemented only after code changes, round-trip tests, malformed-input tests, and relevant regression tests pass.

### 13.1 Encryption and key management

**Keep AES-256-GCM as the default authenticated-encryption method.** Do not describe Base64, hexadecimal, XOR, or RC4 as secure encryption. Base64 and hex are encodings; XOR is obfuscation; RC4 is obsolete and should be retained only in clearly labelled legacy-detection/decode paths if compatibility requires it.

Planned improvements:

1. Keep the payload envelope versioned and explicit: KDF identifier, KDF parameters, 16-byte random salt, 12-byte GCM nonce, ciphertext, and authentication tag. Reject truncated or malformed envelopes before attempting decryption.
2. Authenticate security-relevant container metadata. Serialize the selected header fields canonically and supply them as AES-GCM associated data (AAD), or move them into an authenticated encrypted envelope. Define exactly which fields are authenticated and preserve backward compatibility through a format-version change.
3. Enforce nonce uniqueness per key. Generate nonces with a cryptographically secure random source; never reuse a nonce with the same AES-GCM key. Document per-key usage limits.
4. Benchmark and tune scrypt parameters on supported Windows/Linux hardware. Store KDF parameters with the envelope, validate safe upper bounds before allocating resources, and avoid silently accepting attacker-controlled excessive work factors. Consider Argon2id as an optional modern KDF after dependency, packaging, and interoperability review.
5. Validate password type/length, salt length, nonce length, minimum ciphertext/tag length, and key length. Catch only expected dependency/import and authentication errors; do not hide unrelated programming errors behind broad exception handlers.
6. Return a clear wrong-password/tampering error without exposing plaintext or secret material. Never log passwords, derived keys, plaintext payloads, or sensitive metadata.
7. Add tamper tests: flip bits in ciphertext, tag, nonce, salt, and authenticated header fields; all invalid cases must fail closed. Add tests for wrong passwords, truncated blobs, empty payloads, large payloads, and old-format compatibility.
8. Treat CRC32 only as an accidental-corruption check, never as cryptographic authentication. AES-GCM authentication is the security boundary for encrypted payloads.

### 13.2 Highest-value missing steganography methods

Implement incrementally through the existing Method registry. Each method must have a precise carrier list, capacity calculation, explicit lossless/lossy behavior, deterministic decoding, and a documented threat/robustness model.

**Image priority**
1. JPEG DCT coefficient embedding, then evaluate F5-style matrix encoding. Use a maintained coefficient-level JPEG library; do not decode and re-encode pixels and call that DCT embedding. Test across JPEG quality settings, metadata stripping, and repeated save cycles.
2. Pixel Value Differencing (PVD), with overflow/underflow prevention, adaptive capacity, and image-quality measurements. Compare detectability against current LSB/LSB-match methods.
3. DWT transform-domain embedding. Specify wavelet, sub-band selection, quantization, synchronization, and robustness trade-offs.
4. Robust block-luminance embedding with error-correction coding. Treat JPEG recompression survival as an experimental target, not a guarantee; measure results across a defined quality/resizing corpus.
5. Seeded/nonlinear LSB as optional variants, not replacements for transform-domain methods. Define secure seed derivation and ensure the decoder can reproduce the carrier order.

**Audio priority**
1. Parity coding and phase coding for uncompressed PCM, with controlled distortion and objective audio-quality tests.
2. Echo hiding with defined delay/decay parameters and listening tests.
3. Spread-spectrum embedding with synchronization and robustness evaluation.
4. Expand format support only after codec round-trip tests; do not claim LSB survives lossy MP3/AAC/OGG recompression.

**Video priority**
1. Frame/keyframe embedding with an explicit frame-selection and synchronization strategy.
2. Unused stream/track or subtitle/metadata injection as a separate, clearly detectable container method.
3. Motion-vector embedding only after codec-aware parsing and tests across re-encoding. Document that ordinary video transcoding can destroy hidden data.

**Additional coverage**
- GIF palette/delay; PDF incremental updates and invisible text; Office XML/revision/hidden-slide methods; SQLite freelist/page slack; QR error-correction-based hiding; linguistic/synonym and HTML/XML attribute-order methods; ELF padding.
- Watermarking should be a separate feature from secret-file steganography: implement signature generation, embedding, detection, and verification, with a stated robustness model.
- Keep exploit delivery, payload execution, shellcode loaders, and weaponized polyglots out of scope. Focus on benign data hiding, watermarking, CTF, and authorized forensic analysis.

### 13.3 GUI improvements

The GUI remains a thin frontend over the engine; business logic and validation must live in reusable engine functions.

1. Add clear sections/tabs for Encode, Decode, Universal Scan, Analyze/Steganalysis, Encryption, and Settings/About. Group methods by carrier and show only methods compatible with the selected cover.
2. Show method availability accurately: implemented methods selectable; roadmap methods visible but disabled and labelled "planned".
3. Add encryption controls for AES-256-GCM, KDF selection where supported, password confirmation when creating a payload, password visibility toggle, and clear warnings when encryption is disabled. Never display or persist passwords.
4. Show estimated capacity, actual payload size, remaining capacity, expected output size, and warnings before embedding. Recalculate when the cover, method, or payload changes.
5. Add progress reporting, cancellation where safe, and clear success/failure states. Long-running work must not freeze the window.
6. Keep every Tkinter widget read/write on the main thread. Worker threads should send progress/results/errors through a thread-safe queue; the UI should consume them using the Tk event loop (for example, after()). Do not update widgets directly from worker threads.
7. Add input/output path validation, overwrite confirmation, safe temporary-file handling, and clear handling for permission errors, disk-full conditions, and unsupported formats.
8. Make Universal Scan results inspectable: method, confidence, byte offset, carrier, extracted filename/type, password-required state, and export action. Do not label heuristic findings as confirmed secrets.
9. Improve accessibility and usability: resizable layout, sensible minimum size, keyboard navigation, readable status/error messages, and consistent light/dark styling.
10. Keep CLI functionality available and ensure GUI and CLI call the same tested core APIs.

### 13.4 Critical bug-fix and hardening backlog

Prioritize these before adding many new algorithms:

- **GUI thread safety:** audit every Tkinter call made from worker threads. Route all widget updates through the main event loop and add a test/manual stress procedure for repeated scans and cancellations.
- **Git steganography safety:** before creating commits, detect staged and unstaged user changes. Refuse to commit unrelated staged content; preferably operate in an isolated temporary repository or a dedicated worktree. Do not modify the user's Git identity/configuration without explicit consent, and restore any temporary configuration.
- **Archive/scanner resource limits:** cap recursion depth, archive member count, decompressed bytes, compression ratio, individual file size, and total scan budget. Detect ZIP bombs and cyclic/nested archive abuse. Fail safely with a resource-limit finding instead of exhausting memory or disk.
- **Capacity correctness:** reconcile each method's capacity formula with the exact number of bits/bytes written by its encoder. In particular, review the extras/text encoding capacity estimate against its actual per-byte bit cost. Add boundary tests for exact-fit, one-byte-too-large, and empty payloads.
- **Steganalysis correctness:** compute PSNR and related image metrics from decoded pixel arrays with matching dimensions/modes, not raw encoded file bytes. Label chi-square, entropy, and LSB heuristics as indicators rather than proof; add known-cover/known-stego test corpora and false-positive reporting.
- **Container/parser hardening:** set strict maximum header, payload, and metadata sizes; validate lengths before slicing/allocating; reject malformed JSON, invalid encodings, integer overflow conditions, overlapping/truncated structures, and unsupported versions safely.
- **Crypto envelope validation:** implement the validation and authenticated-header work in §13.1. Never treat CRC32 as tamper protection.
- **File safety:** write outputs atomically to a new temporary file then rename; never overwrite the input; preserve original files on failure; enforce output path and size limits.
- **PNG/format handling:** test all supported color types, bit depths, interlacing and transparency combinations; reject unsupported variants explicitly rather than silently corrupting them. Verify chunk CRCs and re-open outputs with independent decoders.
- **PE code-cave handling:** validate section bounds, cave size, alignment, and file structure; do not imply the result is executable or self-extracting. Keep PE modification opt-in and operate on copies.
- **Error handling:** replace broad exception swallowing with narrow exceptions and actionable user-facing errors; retain diagnostic details without leaking secrets.

### 13.5 Release gates and verification

For every new method or fix:

1. Unit tests for encode/decode round-trip and deterministic framing.
2. Boundary tests for capacity and malformed/truncated inputs.
3. Corruption/tampering tests and wrong-password tests where encryption applies.
4. Cross-format validation with independent parsers/viewers.
5. Regression tests for all previously implemented methods.
6. Resource-abuse tests for nested archives and oversized metadata/payloads.
7. GUI manual tests on Windows and Linux where supported, including long tasks, repeated runs, cancellation, and error paths.
8. Record measured payload capacity, image/audio quality, robustness after transformations, and false-positive/false-negative rates. Do not claim "robust", "undetectable", or "lossy-safe" without repeatable measurements.

**Suggested order:** first fix GUI thread safety, Git staged-file safety, archive resource limits, capacity calculations, parser bounds, and crypto authentication; next complete encryption tests and GUI usability; then implement JPEG DCT/F5 and PVD; then DWT and robust luminance; then advanced audio and video; finally watermarking and lower-priority carrier families.
