#!/usr/bin/env python3
"""
Snowsky Echo Nano (Rockchip RKNanoD) firmware image extractor.

Usage:  python3 -I echonano_fw.py NANOV300.IMG OUTDIR          extract everything
        python3 -I echonano_fw.py patch IN OUT [--date D] P...  apply patch files

Image layout (all little-endian), reverse-engineered from V3.0.0:
  0x000  u16 year, u16 monthday: BCD build date; the loader boots the
         installed copy with the newest date
  0x010  "Rockchip" / "RKnano SDK 1.0" header, section table at 0x50..0x1FF
  0x1F4  u32 fw_len; a copy of the 0x200-byte header sits at fw_len
  0x200  firmware: u32 load_base(0x03050000), u32 nseg, nseg * 8xu32 segments:
         code_lma, code_vma, code_size, data_lma, data_vma, data_size,
         bss_vma, bss_size          (file_off = lma - load_base + 0x200)
  font12  65536 glyphs * 32 B : 12 rows of u16 BE bitmap, byte 24 = 0x80|advance
  font16  65536 glyphs * 33 B : 16 rows of u16 BE bitmap, byte 32 = 0x80|advance
  cptab   codepage -> unicode tables (u16 BE)
  menu    u16 nlang, u32 offsets[nlang]; per language: records of 258 B
          (29 x u16 menu-tree header, 100 x UTF-16LE chars)
  images  "ROCK26IMAGERES  ", u32 count, 12 pad, count * {u16 w,h,x,y; u32 size, off}
          RGB565 little-endian pixels, off relative to section start
  last 4 bytes: Rockchip CRC32 (poly 0x04C10DB7, init 0, MSB-first) of the rest
"""
import csv, json, os, struct, sys, zlib

IMG_MAGIC = b"ROCK26IMAGERES  "
# order of the 21 language blocks in the menu string section
LANGS = ["zh-CN", "zh-TW", "en", "ja", "ko", "fr", "de", "it", "es", "pt", "ru",
         "sv", "th", "pl", "da", "nl", "el", "cs", "tr", "he", "ar"]


def rkcrc32(buf):
    tab = []
    for i in range(256):
        c = i << 24
        for _ in range(8):
            c = ((c << 1) ^ 0x04C10DB7) if c & 0x80000000 else (c << 1)
            c &= 0xFFFFFFFF
        tab.append(c)
    crc = 0
    for b in buf:
        crc = ((crc << 8) & 0xFFFFFFFF) ^ tab[((crc >> 24) ^ b) & 0xFF]
    return crc


def write_png(path, w, h, rgb_rows):
    """Minimal PNG writer (no PIL dependency). rgb_rows: list of bytes (w*3)."""
    raw = b"".join(b"\x00" + r for r in rgb_rows)
    def chunk(t, data):
        c = struct.pack(">I", len(data)) + t + data
        return c + struct.pack(">I", zlib.crc32(t + data) & 0xFFFFFFFF)
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)))
        f.write(chunk(b"IDAT", zlib.compress(raw, 9)))
        f.write(chunk(b"IEND", b""))


def rgb565_to_rows(px, w, h):
    rows = []
    for y in range(h):
        r = bytearray()
        for x in range(w):
            v = px[y * w + x]
            r += bytes((((v >> 11) & 31) * 255 // 31,
                        ((v >> 5) & 63) * 255 // 63,
                        (v & 31) * 255 // 31))
        rows.append(bytes(r))
    return rows


class Firmware:
    def __init__(self, data):
        self.d = data
        if data[0x10:0x18] != b"Rockchip" or data[0x1F8:0x200] != b"RKnanoFW":
            raise SystemExit("not an RKnano firmware image")
        u = lambda o: struct.unpack_from("<I", data, o)[0]
        self.sections = {
            "firmware": (0x200, u(0x70)),
            "font12": (u(0x78), u(0x7C)),
            "font16": (u(0x80), u(0x84)),
            "cptable": (u(0xCC), u(0xD0)),
            "menu_strings": (u(0xF8), u(0xFC)),
            "images": (u(0x14C), u(0x150)),
        }
        self.crc_stored = u(len(data) - 4)

    # ---------------- code ----------------
    def segments(self):
        d = self.d
        base, n = struct.unpack_from("<II", d, 0x200)
        segs = []
        for i in range(n):
            s = struct.unpack_from("<8I", d, 0x208 + i * 32)
            segs.append(dict(idx=i, code_lma=s[0], code_vma=s[1], code_size=s[2],
                             data_lma=s[3], data_vma=s[4], data_size=s[5],
                             bss_vma=s[6], bss_size=s[7],
                             code_off=s[0] - base + 0x200, data_off=s[3] - base + 0x200))
        return base, segs

    def extract_code(self, out):
        os.makedirs(out, exist_ok=True)
        base, segs = self.segments()
        d = self.d
        with open(os.path.join(out, "segments.csv"), "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["idx", "code_vma", "code_size", "code_file_off", "data_vma",
                        "data_size", "data_file_off", "bss_vma", "bss_size"])
            for s in segs:
                if not (s["code_size"] or s["data_size"] or s["bss_size"]):
                    continue
                if s["code_size"]:
                    open(os.path.join(out, f"seg{s['idx']:02d}_code_{s['code_vma']:08x}.bin"), "wb").write(
                        d[s["code_off"]:s["code_off"] + s["code_size"]])
                if s["data_size"]:
                    open(os.path.join(out, f"seg{s['idx']:02d}_data_{s['data_vma']:08x}.bin"), "wb").write(
                        d[s["data_off"]:s["data_off"] + s["data_size"]])
                w.writerow([s["idx"], f"0x{s['code_vma']:08x}", s["code_size"], f"0x{s['code_off']:x}",
                            f"0x{s['data_vma']:08x}", s["data_size"], f"0x{s['data_off']:x}",
                            f"0x{s['bss_vma']:08x}", s["bss_size"]])
        self.write_elf(os.path.join(out, "seg00_main.elf"), segs[0])
        return segs

    def write_elf(self, path, s):
        """ELF32 ARM of the resident segment 0 (text + data + bss) for Ghidra/IDA/objdump."""
        d = self.d
        text = d[s["code_off"]:s["code_off"] + s["code_size"]]
        data = d[s["data_off"]:s["data_off"] + s["data_size"]]
        entry = struct.unpack_from("<I", text, 4)[0]  # reset vector (thumb bit set)
        shstr = b"\0.text\0.data\0.bss\0.shstrtab\0"
        ehsz, phsz, shsz = 52, 32, 40
        nph = 3
        off_text = ehsz + nph * phsz
        off_text = (off_text + 15) & ~15
        off_data = off_text + len(text)
        off_shstr = off_data + len(data)
        off_sh = (off_shstr + len(shstr) + 3) & ~3
        eh = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\0" * 8
        eh += struct.pack("<HHIIIIIHHHHHH", 2, 40, 1, entry, ehsz, off_sh, 0x05000200,
                          ehsz, phsz, nph, shsz, 5, 4)
        ph = struct.pack("<8I", 1, off_text, s["code_vma"], s["code_vma"], len(text), len(text), 5, 4)
        ph += struct.pack("<8I", 1, off_data, s["data_vma"], s["data_vma"], len(data), len(data), 6, 4)
        ph += struct.pack("<8I", 1, off_shstr, s["bss_vma"], s["bss_vma"], 0, s["bss_size"], 6, 4)
        sh = b"\0" * shsz
        sh += struct.pack("<10I", 1, 1, 6, s["code_vma"], off_text, len(text), 0, 0, 4, 0)
        sh += struct.pack("<10I", 7, 1, 3, s["data_vma"], off_data, len(data), 0, 0, 4, 0)
        sh += struct.pack("<10I", 13, 8, 3, s["bss_vma"], off_shstr, s["bss_size"], 0, 0, 4, 0)
        sh += struct.pack("<10I", 18, 3, 0, 0, off_shstr, len(shstr), 0, 0, 1, 0)
        buf = bytearray(eh + ph)
        buf += b"\0" * (off_text - len(buf))
        buf += text + data + shstr
        buf += b"\0" * (off_sh - len(buf))
        buf += sh
        open(path, "wb").write(buf)

    # ---------------- fonts ----------------
    def font_glyph(self, name, cp):
        off, _ = self.sections[name]
        rows, stride, meta = (12, 32, 24) if name == "font12" else (16, 33, 32)
        g = self.d[off + cp * stride: off + (cp + 1) * stride]
        bm = [struct.unpack_from(">H", g, r * 2)[0] for r in range(rows)]
        return bm, g[meta] & 0x7F, rows

    def extract_fonts(self, out):
        os.makedirs(out, exist_ok=True)
        stats = {}
        for name in ("font12", "font16"):
            _, _, rows = self.font_glyph(name, 0x41)
            desc = 2 if rows == 12 else 3
            glyphs = []
            for cp in range(0x10000):
                bm, adv, _ = self.font_glyph(name, cp)
                if adv or any(bm):
                    glyphs.append((cp, bm, adv))
            stats[name] = len(glyphs)
            with open(os.path.join(out, f"{name}.bdf"), "w") as f:
                f.write(f"STARTFONT 2.1\nFONT -echonano-{name}-medium-r-normal--{rows}-{rows*10}-75-75-p-0-iso10646-1\n")
                f.write(f"SIZE {rows} 75 75\nFONTBOUNDINGBOX 16 {rows} 0 {-desc}\n")
                f.write(f"STARTPROPERTIES 2\nFONT_ASCENT {rows-desc}\nFONT_DESCENT {desc}\nENDPROPERTIES\n")
                f.write(f"CHARS {len(glyphs)}\n")
                for cp, bm, adv in glyphs:
                    f.write(f"STARTCHAR U+{cp:04X}\nENCODING {cp}\nSWIDTH {adv*1000//rows} 0\nDWIDTH {adv} 0\n")
                    f.write(f"BBX 16 {rows} 0 {-desc}\nBITMAP\n")
                    f.write("".join(f"{r:04X}\n" for r in bm))
                    f.write("ENDCHAR\n")
                f.write("ENDFONT\n")
            for lo, hi, tag in ((0x0000, 0x0600, "latin_greek_cyrillic_hebrew_arabic"),
                                (0x0E00, 0x0E80, "thai"), (0x3000, 0x3100, "cjk_punct_kana"),
                                (0x4E00, 0x5200, "cjk_sample"), (0xAC00, 0xAE00, "hangul_sample")):
                self.font_sheet(name, lo, hi, os.path.join(out, f"{name}_{lo:04X}-{hi-1:04X}_{tag}.png"))
        return stats

    def font_sheet(self, name, lo, hi, path, cols=32):
        _, _, rows = self.font_glyph(name, 0x41)
        cw, chh = 18, rows + 2
        n = hi - lo
        W, H = cols * cw, ((n + cols - 1) // cols) * chh
        img = [bytearray(b"\xff\xff\xff" * W) for _ in range(H)]
        for i in range(n):
            bm, adv, _ = self.font_glyph(name, lo + i)
            ox, oy = (i % cols) * cw + 1, (i // cols) * chh + 1
            for y in range(rows):
                for x in range(16):
                    if bm[y] & (0x8000 >> x):
                        p = (ox + x) * 3
                        img[oy + y][p:p + 3] = b"\0\0\0"
            if adv:  # advance marker line under cell
                for x in range(adv):
                    p = (ox + x) * 3
                    img[oy + rows][p:p + 3] = b"\xff\xa0\xa0"
        write_png(path, W, H, [bytes(r) for r in img])

    # ---------------- strings ----------------
    def extract_strings(self, out):
        os.makedirs(out, exist_ok=True)
        off, size = self.sections["menu_strings"]
        d = self.d
        nlang = struct.unpack_from("<H", d, off)[0]
        loffs = struct.unpack_from(f"<{nlang}I", d, off + 2)
        rec = 258
        nrec = (loffs[1] - loffs[0]) // rec if nlang > 1 else (size - loffs[0]) // rec
        table = []
        for li, lo in enumerate(loffs):
            col = []
            for r in range(nrec):
                b = d[off + lo + r * rec: off + lo + (r + 1) * rec]
                hdr = struct.unpack_from("<29H", b, 0)
                txt = b[58:].decode("utf-16le", "replace").split("\0")[0]
                col.append((hdr, txt))
            table.append(col)
        langs = [f"lang{li:02d}_{LANGS[li]}" if li < len(LANGS) and nlang == 21 else f"lang{li:02d}"
                 for li in range(nlang)]
        with open(os.path.join(out, "menu_strings.csv"), "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["record", "header_u16"] + langs)
            for r in range(nrec):
                hdr = " ".join(f"{x:04x}" for x in table[0][r][0])
                w.writerow([r, hdr] + [table[li][r][1] for li in range(nlang)])
        for li in range(nlang):
            with open(os.path.join(out, f"{langs[li]}.txt"), "w", encoding="utf-8") as f:
                for r, (hdr, txt) in enumerate(table[li]):
                    f.write(f"{r:3d}\t{txt}\n")
        return nlang, nrec

    # ---------------- images ----------------
    def extract_images(self, out):
        os.makedirs(out, exist_ok=True)
        off, size = self.sections["images"]
        d = self.d
        assert d[off:off + 16] == IMG_MAGIC
        n = struct.unpack_from("<I", d, off + 16)[0]
        meta = []
        for i in range(n):
            w, h, x, y, sz, po = struct.unpack_from("<HHHHII", d, off + 0x20 + i * 16)
            px = struct.unpack_from(f"<{w*h}H", d, off + po)
            write_png(os.path.join(out, f"img{i:03d}_{w}x{h}.png"), w, h, rgb565_to_rows(px, w, h))
            meta.append(dict(index=i, w=w, h=h, x=x, y=y, size=sz, offset=po))
        json.dump(meta, open(os.path.join(out, "images.json"), "w"), indent=1)
        return n

    def extract_raw(self, out):
        os.makedirs(out, exist_ok=True)
        for k, (o, l) in self.sections.items():
            open(os.path.join(out, f"{k}_{o:06x}.bin"), "wb").write(self.d[o:o + l])


PATCH_HELP = """
patch IN.IMG OUT.IMG [--date YYYYMMDD] PATCHFILE...
  Patch lines ('#' starts a comment):
    MOD:EXECADDR:OLDHEX>NEWHEX   replace bytes at an exec address of module MOD
                                 (code or data region); OLDHEX must match first
    lang:ID:LANG:text            replace UI string ID (hex) in language LANG
                                 (code such as en, index, or * for all)
    image:ID:WxH@SRC             image table entry ID = W x H pixels taken from
                                 image SRC's pixel data (SRC must be >= W*H px);
                                 raises the image count if needed
  After patching, the 0x200-byte header copy at fw_len is synced and the
  RKCRC32 trailer recomputed. The loader boots the copy with the newest date,
  so give every build a date later than the one installed (--date).
"""


def apply_patches(data, files, date=None):
    d = bytearray(data)
    fw = Firmware(bytes(d))
    _, segs = fw.segments()
    img_off, _ = fw.sections["images"]

    def region(mod, addr):
        s = segs[mod]
        for k in ("code", "data"):
            vma, sz, off = s[k + "_vma"], s[k + "_size"], s[k + "_off"]
            if vma <= addr < vma + sz:
                return off + addr - vma, vma + sz - addr
        raise SystemExit(f"0x{addr:08x} is not inside module {mod}")

    for pf in files:
        for ln, line in enumerate(open(pf), 1):
            line = line.split("#")[0].strip()
            if not line:
                continue
            where = f"{pf}:{ln}"
            if line.startswith("image:"):
                _, iid, spec = line.split(":")
                wh, src = spec.split("@")
                w, h = map(int, wh.lower().split("x"))
                iid, src = int(iid, 0), int(src, 0)
                sw, sh, _, _, _, spo = struct.unpack_from("<HHHHII", d, img_off + 0x20 + src * 16)
                if w * h > sw * sh:
                    raise SystemExit(f"{where}: image {src} too small for {w}x{h}")
                first_data = min(struct.unpack_from("<I", d, img_off + 0x20 + i * 16 + 12)[0]
                                 for i in range(struct.unpack_from("<I", d, img_off + 16)[0]))
                ent = img_off + 0x20 + iid * 16
                if ent + 16 > img_off + first_data:
                    raise SystemExit(f"{where}: no table slot for image {iid}")
                struct.pack_into("<HHHHII", d, ent, w, h, 0, 0, w * h * 2, spo)
                cnt = struct.unpack_from("<I", d, img_off + 16)[0]
                if iid >= cnt:
                    struct.pack_into("<I", d, img_off + 16, iid + 1)
                print(f"image {iid}: {w}x{h} from image {src} pixels (table file 0x{ent:x})")
                continue
            if line.startswith("lang:"):
                _, sid, lang, text = line.split(":", 3)
                sid = int(sid, 16)
                moff, _ = fw.sections["menu_strings"]
                nlang = struct.unpack_from("<H", d, moff)[0]
                langs = range(nlang) if lang == "*" else [
                    LANGS.index(lang) if lang in LANGS else int(lang, 0)]
                raw = text.strip().encode("utf-16le")
                if len(raw) > 200:
                    raise SystemExit(f"{where}: text longer than 100 characters")
                for li in langs:
                    blk = moff + struct.unpack_from("<I", d, moff + 2 + li * 4)[0]
                    slot = blk + sid * 258
                    if struct.unpack_from("<H", d, slot)[0] != sid:
                        raise SystemExit(f"{where}: string 0x{sid:x} not found in language {li}")
                    d[slot + 58:slot + 258] = raw.ljust(200, b"\0")
                    print(f"lang {LANGS[li]} string 0x{sid:x}: {text.strip()!r}")
                continue
            mod, addr, val = line.split(":", 2)
            mod, addr = int(mod, 10), int(addr, 16)
            old, new = (bytes.fromhex(x.replace(" ", "")) for x in val.split(">"))
            if len(old) != len(new):
                raise SystemExit(f"{where}: old/new length differ")
            off, room = region(mod, addr)
            if len(new) > room:
                raise SystemExit(f"{where}: patch overruns module {mod}")
            if d[off:off + len(old)] != old:
                raise SystemExit(f"{where}: expected {old.hex()} at mod{mod} 0x{addr:08x}, "
                                 f"found {d[off:off+len(old)].hex()} - wrong firmware version?")
            d[off:off + len(new)] = new
            print(f"mod{mod} 0x{addr:08x} (file 0x{off:x}): {old.hex()} -> {new.hex()}")
    if date:
        struct.pack_into("<HH", d, 0, int(date[:4], 16), int(date[4:], 16))
    fl = struct.unpack_from("<I", d, 0x1F4)[0]
    d[fl:fl + 0x200] = d[:0x200]
    struct.pack_into("<I", d, len(d) - 4, rkcrc32(d[:-4]))
    return bytes(d)


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "patch":
        a = sys.argv[2:]
        if len(a) < 3:
            raise SystemExit(PATCH_HELP)
        src, dst, rest = a[0], a[1], a[2:]
        date = None
        if rest[:1] == ["--date"]:
            date, rest = rest[1], rest[2:]
        out = apply_patches(open(src, "rb").read(), rest, date)
        open(dst, "wb").write(out)
        y, md = struct.unpack_from("<HH", out, 0)
        print(f"wrote {dst}: date {y:04x}-{md:04x}, crc 0x{struct.unpack_from('<I', out, len(out)-4)[0]:08x}")
        return
    if len(sys.argv) != 3:
        raise SystemExit(__doc__ + PATCH_HELP)
    data = open(sys.argv[1], "rb").read()
    out = sys.argv[2]
    fw = Firmware(data)
    crc = rkcrc32(data[:-4])
    info = dict(sections={k: dict(offset=hex(o), size=l) for k, (o, l) in fw.sections.items()},
                crc_stored=hex(fw.crc_stored), crc_calc=hex(crc), crc_ok=crc == fw.crc_stored)
    print("CRC", "OK" if info["crc_ok"] else "MISMATCH", info["crc_stored"])
    fw.extract_raw(os.path.join(out, "sections"))
    segs = fw.extract_code(os.path.join(out, "code"))
    print("code segments:", len(segs))
    print("glyphs:", fw.extract_fonts(os.path.join(out, "fonts")))
    print("strings (langs, records):", fw.extract_strings(os.path.join(out, "strings")))
    print("images:", fw.extract_images(os.path.join(out, "images")))
    json.dump(info, open(os.path.join(out, "info.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
