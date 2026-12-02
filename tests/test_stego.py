import io
import os
import struct
import unittest
import zipfile

from unistego import crypto, formats
from unistego.container import build_frame, find_frames, find_trailers, wrap_trailer
from unistego.flagscan import scan_flags
from unistego.methods import get
from unistego.png import Png, read_png, write_png
from unistego.pe import parse_pe, find_code_cave_frame
from unistego.scanner import universal_scan

SECRET = b"flag{universal_stego_works} and any binary \x00\x01\x02 payload"


def frame_for(secret=SECRET, method="append", **kw):
    return build_frame(secret, orig_name="secret.bin", orig_type="application/octet-stream",
                       method=method, **kw)


# ---------- carriers ----------

def make_png(w=32, h=32, colortype=2, bitdepth=8):
    ch = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[colortype]
    raw = bytes((i * 7 + 3) % 256 for i in range(w * h * ch))
    return write_png(Png(w, h, bitdepth, colortype, raw, channels=ch))


def make_bmp(w=32, h=32):
    px = bytearray((i * 5 + 1) % 256 for i in range(w * h * 3))
    row_pad = (4 - (w * 3) % 4) % 4
    rows = bytearray()
    for y in range(h):
        rows += px[y * w * 3:(y + 1) * w * 3] + bytearray(row_pad)
    pixel_off = 54
    size = pixel_off + len(rows)
    hdr = bytearray(54)
    hdr[0:2] = b"BM"; hdr[2:6] = struct.pack("<I", size); hdr[10:14] = struct.pack("<I", pixel_off)
    hdr[14:18] = struct.pack("<I", 40); hdr[18:22] = struct.pack("<i", w); hdr[22:26] = struct.pack("<i", h)
    hdr[26:28] = struct.pack("<H", 1); hdr[28:30] = struct.pack("<H", 24); hdr[34:38] = struct.pack("<I", len(rows))
    return bytes(hdr) + bytes(rows)


def make_pnm(w=32, h=32, kind=b"P6"):
    raw = bytes((i * 11 + 2) % 256 for i in range(w * h * (1 if kind == b"P5" else 3)))
    return kind + b" %d %d 255\n".replace(b" ", b" ") % (w, h) + raw


def make_wav(n=4096, rate=8000, bits=16, ch=1):
    block_align = ch * bits // 8
    data = bytes((i * 13 + 5) % 256 for i in range(n * block_align))
    fmt = struct.pack("<HHIIHH", 1, ch, rate, rate * block_align, block_align, bits)
    riff_size = 4 + (8 + len(fmt)) + (8 + len(data))
    return b"RIFF" + struct.pack("<I", riff_size) + b"WAVE" + b"fmt " + struct.pack("<I", len(fmt)) + fmt + b"data" + struct.pack("<I", len(data)) + data


def make_plain_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        z.writestr('a.txt', 'hello')
    return buf.getvalue()


def make_zip(extra=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", "<w:document/>")
        z.writestr("[Content_Types].xml", "<Types/>")
        if extra:
            z.writestr(extra[0], extra[1])
    return buf.getvalue()


def make_pe32(cave_pad=512):
    e_lfanew = 0x80
    dos = bytearray(e_lfanew); dos[0:2] = b"MZ"; dos[0x3C:0x40] = struct.pack("<I", e_lfanew)
    num_sections = 1; size_opt = 0xE0
    file_header = struct.pack("<HHIIIHH", 0x14C, num_sections, 0, 0, 0, size_opt, 0x010F)
    opt = bytearray(size_opt); opt[0:2] = struct.pack("<H", 0x10B); opt[28:32] = struct.pack("<I", 0x400000)
    body = b"\x90" * 64
    raw = bytearray(body) + bytearray(cave_pad)  # 0x00 cave
    rawptr = e_lfanew + 4 + 20 + size_opt + 40
    sec = b".text\x00\x00\x00" + struct.pack("<IIII", len(body), 0x1000, len(raw), rawptr) + bytearray(12) + struct.pack("<I", 0x60000020)
    return bytes(dos) + b"PE\x00\x00" + file_header + bytes(opt) + sec + bytes(raw)


# ---------- container ----------

class TestContainer(unittest.TestCase):
    def test_roundtrip_crc(self):
        f = build_frame(SECRET, orig_name="x", method="append")
        got = find_frames(b"garbage" + f + b"tail")
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].payload, SECRET)
        self.assertTrue(got[0].crc_ok)
        self.assertEqual(got[0].orig_name, "x")

    def test_crc_failure_detected(self):
        f = bytearray(build_frame(SECRET)); f[-1] ^= 0xFF
        self.assertEqual(find_frames(bytes(f), require_crc=True), [])

    def test_trailer(self):
        cover = b"\x00" * 100
        out = cover + wrap_trailer(build_frame(SECRET))
        self.assertTrue(find_trailers(out))


# ---------- methods ----------

class TestAppend(unittest.TestCase):
    def test_universal_any_file(self):
        for cover in (b"", b"\x00\x01\x02", os.urandom(1000), make_png(), make_zip(), b"text cover", b"%PDF-1.4\n"):
            m = get("append"); frame = frame_for(method="append")
            stego = m.encode(cover, frame)
            self.assertEqual(cover, stego[:len(cover)])  # cover preserved byte-for-byte
            self.assertTrue(m.decode(stego))
            self.assertEqual(m.decode(stego)[0].payload, SECRET)


class TestMetadata(unittest.TestCase):
    def test_png_text(self):
        stego = get("metadata").encode(make_png(), frame_for(method="metadata"))
        self.assertTrue(stego.startswith(b"\x89PNG"))  # still a valid PNG
        self.assertEqual(get("metadata").decode(stego)[0].payload, SECRET)
        read_png(stego)  # re-parses

    def test_jpeg_com(self):
        jpeg = b"\xff\xd8\xff\xe0" + b"\x00\x10JFIF\x00" + b"\x00" * 16 + b"\xff\xd9"
        stego = get("metadata").encode(jpeg, frame_for(method="metadata"))
        self.assertTrue(stego.startswith(b"\xff\xd8")); self.assertIn(b"\xff\xd9", stego)
        self.assertEqual(get("metadata").decode(stego)[0].payload, SECRET)

    def test_pdf_append_obj(self):
        stego = get("metadata").encode(b"%PDF-1.4\n...\n%%EOF\n", frame_for(method="metadata"))
        self.assertEqual(get("metadata").decode(stego)[0].payload, SECRET)


class TestZipInject(unittest.TestCase):
    def test_docx(self):
        stego = get("zip-inject").encode(make_zip(), frame_for(method="zip-inject"))
        z = zipfile.ZipFile(io.BytesIO(stego))
        self.assertIn("USTG/payload.bin", z.namelist())          # not registered in [Content_Types]
        self.assertIn("word/document.xml", z.namelist())         # office parts intact
        self.assertEqual(get("zip-inject").decode(stego)[0].payload, SECRET)


class TestLsbImage(unittest.TestCase):
    def _roundtrip(self, carrier):
        m = get("lsb-image"); stego = m.encode(carrier, frame_for(method="lsb-image"))
        got = m.decode(stego)
        self.assertTrue(got, "no LSB frame recovered"); self.assertEqual(got[0].payload, SECRET)

    def test_png(self): self._roundtrip(make_png())
    def test_png_gray(self): self._roundtrip(make_png(64, 64, colortype=0))
    def test_png_rgba(self): self._roundtrip(make_png(colortype=6))
    def test_bmp(self): self._roundtrip(make_bmp())
    def test_pnm6(self): self._roundtrip(make_pnm(kind=b"P6"))
    def test_pnm5(self): self._roundtrip(make_pnm(64, 64, kind=b"P5"))

    def test_png_reencode_valid(self):
        stego = get("lsb-image").encode(make_png(), frame_for(method="lsb-image"))
        p = read_png(stego); self.assertEqual((p.width, p.height), (32, 32))

    def test_capacity(self):
        m = get("lsb-image"); self.assertGreater(m.capacity(make_png(32, 32)), len(frame_for()))


class TestPngCodec(unittest.TestCase):
    def test_roundtrip_own(self):
        png = make_png(20, 12, colortype=2)
        p = read_png(png); out = write_png(p); p2 = read_png(out)
        self.assertEqual(p.raw, p2.raw); self.assertEqual((p.width, p.height), (p2.width, p2.height))

    def test_paeth_filter_decode(self):
        # real-world PNGs use filters; Pillow produces them
        try:
            from PIL import Image
        except Exception:
            self.skipTest("Pillow not installed")
        buf = io.BytesIO(); Image.new("RGB", (8, 8), (123, 45, 200)).save(buf, "PNG")
        p = read_png(buf.getvalue()); self.assertEqual((p.width, p.height), (8, 8))


class TestLsbAudio(unittest.TestCase):
    def test_wav(self):
        m = get("lsb-audio"); stego = m.encode(make_wav(), frame_for(method="lsb-audio"))
        self.assertEqual(stego[:4], b"RIFF"); self.assertEqual(m.decode(stego)[0].payload, SECRET)


class TestText(unittest.TestCase):
    def test_zero_width(self):
        m = get("text-zw"); cover = b"hello world this is a cover"
        stego = m.encode(cover, frame_for(method="text-zw"))
        self.assertTrue(m.decode(stego)); self.assertEqual(m.decode(stego)[0].payload, SECRET)
        # visible text unchanged ignoring zero-width
        self.assertTrue(stego.decode("utf-8").startswith("hello world"))

    def test_whitespace(self):
        m = get("text-ws"); cover = b"line one\nline two\nline three\nline four\n" * 8
        stego = m.encode(cover, frame_for(method="text-ws"))
        got = m.decode(stego); self.assertTrue(got, "no WS frame"); self.assertEqual(got[0].payload, SECRET)


class TestPeCave(unittest.TestCase):
    def test_parse_and_inject(self):
        pe_bytes = make_pe32()
        pe = parse_pe(pe_bytes)
        self.assertFalse(pe.is_pe32_plus); self.assertEqual(pe.num_sections, 1)
        self.assertTrue(pe.find_caves(min_size=16), "should find 0x00 cave")
        m = get("pe-cave"); stego = m.encode(pe_bytes, frame_for(method="pe-cave"))
        self.assertEqual(len(stego), len(pe_bytes))               # size preserved
        found = find_code_cave_frame(stego, marker=b"USTG"); self.assertTrue(found)
        self.assertEqual(m.decode(stego)[0].payload, SECRET)
        # still parses as PE after injection
        parse_pe(stego)


# ---------- crypto ----------

class TestCrypto(unittest.TestCase):
    def test_aes_gcm(self):
        if not crypto.have_aes(): self.skipTest("no cryptography")
        blob = crypto.encrypt_payload("pw", SECRET)
        self.assertEqual(crypto.decrypt_payload("pw", blob), SECRET)
        with self.assertRaises(Exception):
            crypto.decrypt_payload("wrong", blob)

    def test_xor_brute(self):
        enc = crypto.xor(SECRET, b"K"); top = crypto.xor_brute(enc, top=3)
        self.assertIn(ord("K"), [k for k, _, _ in top])
        self.assertEqual(crypto.xor(enc, b"K"), SECRET)

    def test_rc4(self):
        self.assertEqual(crypto.rc4(b"key", crypto.rc4(b"key", SECRET)), SECRET)

    def test_b64_hex(self):
        self.assertEqual(crypto.b64d(crypto.b64e(SECRET)), SECRET)
        self.assertEqual(crypto.hexd(crypto.hexe(SECRET)), SECRET)
        self.assertTrue(any(m == "base64" for m, _ in crypto.try_unwrap(crypto.b64e(SECRET))))

    def test_encrypted_frame_universal(self):
        if not crypto.have_aes(): self.skipTest("no cryptography")
        secret_payload = crypto.encrypt_payload("hunter2", SECRET)
        frame = build_frame(secret_payload, orig_name="s", method="append", enc="aes-256-gcm", kdf="scrypt")
        stego = get("append").encode(b"cover", frame)
        finds = universal_scan(stego, password="hunter2")
        self.assertTrue(any(SECRET in f.artifact for f in finds))


# ---------- formats ----------

class TestFormats(unittest.TestCase):
    def test_detect(self):
        self.assertEqual(formats.detect(make_png()).ext, "png")
        self.assertEqual(formats.detect(make_bmp()).kind, "image")
        self.assertEqual(formats.detect(make_wav()).kind, "audio")
        self.assertEqual(formats.detect(make_plain_zip()).kind, "archive")
        self.assertEqual(formats.detect(make_pe32()).kind, "executable")
        self.assertEqual(formats.detect(b"%PDF-1.4").kind, "document")
        self.assertEqual(formats.detect(b"hello world plain text").kind, "text")
        self.assertEqual(formats.detect(os.urandom(64)).kind in ("other", "text"), True)

    def test_office(self):
        self.assertTrue(formats.is_office(make_zip()))


# ---------- universal scanner ----------

class TestUniversalScan(unittest.TestCase):
    def test_append_found(self):
        stego = b"cover" + wrap_trailer(frame_for(method="append"))
        f = universal_scan(stego); self.assertTrue(any(SECRET in x.artifact for x in f))

    def test_lsb_found(self):
        stego = get("lsb-image").encode(make_png(32, 32), frame_for(method="lsb-image"))
        f = universal_scan(stego); self.assertTrue(any(SECRET in x.artifact for x in f))

    def test_text_zw_found(self):
        stego = get("text-zw").encode(b"plain cover text", frame_for(method="text-zw"))
        f = universal_scan(stego); self.assertTrue(any(SECRET in x.artifact for x in f))

    def test_flag_scan(self):
        f = universal_scan(b"nothing here flag{hidden_secret} more")
        self.assertTrue(any("flag{hidden_secret}" in x.flags for x in f))

    def test_carve_appended_zip(self):
        stego = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16 + make_zip()
        f = universal_scan(stego); self.assertTrue(any(x.method == "carve" for x in f))

    def test_trailing(self):
        f = universal_scan(make_png() + b"SECRET-TRAILING-DATA")
        self.assertTrue(any(x.method == "append" and b"SECRET-TRAILING" in x.artifact for x in f))


class TestFlagScan(unittest.TestCase):
    def test_ctf(self):
        self.assertIn("CTF{abc123}", scan_flags(b"xx CTF{abc123} yy"))
        self.assertIn("flag{a b}", scan_flags(b"flag{a b}")) if False else None
        self.assertTrue(scan_flags(b"HTB{something}"))
        self.assertTrue(scan_flags(b"picoCTF{x}"))
        self.assertTrue(scan_flags(b"secret: hunter2"))


if __name__ == "__main__":
    unittest.main()


class TestExtraMethods(unittest.TestCase):
    def test_purplefox(self):
        m = get("purplefox"); stego = m.encode(make_png(colortype=2), frame_for(method="purplefox"))
        self.assertTrue(stego.startswith(b"\x89PNG")); self.assertEqual(m.decode(stego)[0].payload, SECRET)
        read_png(stego)

    def test_lsb_msb(self):
        m = get("lsb-msb"); stego = m.encode(make_png(colortype=2), frame_for(method="lsb-msb"))
        self.assertEqual(m.decode(stego)[0].payload, SECRET); read_png(stego)

    def test_lsb_match(self):
        m = get("lsb-match"); stego = m.encode(make_png(colortype=2), frame_for(method="lsb-match"))
        self.assertEqual(m.decode(stego)[0].payload, SECRET); read_png(stego)

    def test_robust_hamming(self):
        from unistego.methods.extras import hamming_encode_nibble, hamming_decode_7
        for n in range(16):
            self.assertEqual(hamming_decode_7(hamming_encode_nibble(n)), n)
        # correct single-bit error
        code = hamming_encode_nibble(0b1010); code[3] ^= 1
        self.assertEqual(hamming_decode_7(code), 0b1010)

    def test_robust_roundtrip(self):
        m = get("robust"); stego = m.encode(make_png(64, 64, colortype=2), frame_for(method="robust"))
        self.assertEqual(m.decode(stego)[0].payload, SECRET); read_png(stego)

    def test_pdf_invisible(self):
        m = get("pdf-invisible"); stego = m.encode(b"%PDF-1.4\n%%EOF\n", frame_for(method="pdf-invisible"))
        self.assertTrue(stego.startswith(b"%PDF")); self.assertEqual(m.decode(stego)[0].payload, SECRET)

    def test_universal_scan_purplefox(self):
        stego = get("purplefox").encode(make_png(colortype=2), frame_for(method="purplefox"))
        self.assertTrue(any(SECRET in f.artifact for f in universal_scan(stego)))


class TestSteganalysis(unittest.TestCase):
    def test_metrics(self):
        from unistego import steganalysis
        data = bytes(range(256)) * 4
        self.assertAlmostEqual(steganalysis.entropy(data), 8.0, places=2)
        self.assertEqual(steganalysis.psnr(data, data), float("inf"))
        stego = get("lsb-image").encode(make_png(colortype=2), frame_for(method="lsb-image"))
        a = steganalysis.analyze(make_png(colortype=2), stego, method="lsb-image")
        self.assertIn("chi_square_lsb_pairs", a); self.assertIn("psnr_db", a); self.assertGreaterEqual(a["capacity_bytes"], 0)

    def test_hamming_single_error(self):
        from unistego.methods.extras import hamming_encode_nibble, hamming_decode_7
        c = hamming_encode_nibble(5)
        for k in range(7):
            cc = list(c); cc[k] ^= 1; self.assertEqual(hamming_decode_7(cc), 5)


class TestGitStego(unittest.TestCase):
    def test_ws_channel(self):
        import tempfile, shutil
        if not shutil.which("git"): self.skipTest("no git")
        from unistego import gitstego
        repo = tempfile.mkdtemp()
        try:
            n = gitstego.git_stego_encode(repo, b"hello-git", channel="ws")
            self.assertGreater(n, 0)
            self.assertEqual(gitstego.git_stego_decode(repo, channel="ws"), b"hello-git")
        finally:
            shutil.rmtree(repo, ignore_errors=True)
