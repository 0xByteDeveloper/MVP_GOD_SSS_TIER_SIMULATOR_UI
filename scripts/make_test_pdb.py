#!/usr/bin/env python3
# ============================================================================
#  MVP_GOD_SSS_TIER_SIMULATOR_UI — scripts/make_test_pdb.py
#  Sentetik MSF 7.00 PDB + mini PE32 exe üretir (tests/data/):
#    test32.exe      : 3 küçük x86 fonksiyon (Topla, Deneme, Basla)
#    test32.pdb      : PDBX çekirdeğinin okuduğu yapıları gerçek formatta üretir:
#                      - MSF 7.00 süperblok + akış dizini
#                      - akış 1: PDB info (GUID/age)
#                      - akış 2: TPI (LF_ARGLIST + LF_PROCEDURE kayıtları)
#                      - akış 5: modül sembol akışı (S_GPROC32 + S_BPREL32 + S_END)
#                      - akış 6: globals (120x S_PUB32 + dolgu)
#    test32_bad.pdb  : v2 — UYUMSUZ PDB (GUID ters + fonksiyonlar .text dolgu
#                      bölgesine kaydırılmış): içerik doğrulaması %100 başarısız
#                      → "PDB REDDED" yolunun birim testi (T7).
#  Amaç: PDB okuma hattının (MSF→TPI→GPROC32→PUB32→VA eşleme) birim testi.
# ============================================================================
import struct, os, sys

OUT = os.path.join(os.path.dirname(__file__), "..", "tests", "data")
os.makedirs(OUT, exist_ok=True)

# ---------------- yardımcılar ----------------
def u8(v):  return struct.pack("<B", v)
def u16(v): return struct.pack("<H", v)
def u32(v): return struct.pack("<I", v)
def i32(v): return struct.pack("<i", v)

# ============================================================================
# 1) mini PE32 (x86)
# ============================================================================
IMAGE_BASE = 0x400000

# .text içeriği (RVA 0x1000'den):
#   Topla(a,b)  @0x1000: mov eax,[esp+4]; add eax,[esp+8]; ret
#   Deneme(a,b) @0x1010: push 5; push 3; call Topla; add esp,8; ret
#   Basla       @0x1020: push 3; push 4; call Deneme; add esp,8; xor eax,eax; ret
topla = bytes.fromhex("8B442404") + bytes.fromhex("03442408") + bytes.fromhex("C3")      # 9 bayt
deneme = bytes.fromhex("6A05") + bytes.fromhex("6A03") + b"\xE8" + i32(0) + bytes.fromhex("83C408") + bytes.fromhex("C3")
# call rel32: hedef 0x1000; site = 0x1010+4+1+2+2 = çağrı komutu 0x1018'de (5 bayt): rel = 0x1000 - (0x1018+5)
call_site = 0x1010 + 2 + 2      # 0x1014? hesap: 6A05(2) 6A03(2) → call @0x1014, 5 bayt → next=0x1019
rel = 0x1000 - (call_site + 5)
deneme = bytes.fromhex("6A056A03") + b"\xE8" + i32(rel) + bytes.fromhex("83C408C3")     # 2+2+5+3+1 = 13
basla = bytes.fromhex("6A036A04") + b"\xE8" + i32(0x1010 - (0x1020 + 4 + 5)) + bytes.fromhex("83C408") + bytes.fromhex("31C0C3")

text = topla + b"\xCC" * (0x10 - len(topla))
text += deneme + b"\xCC" * (0x10 - len(deneme))
text += basla + b"\xCC" * (0x20 - len(basla))
text += b"\xCC" * (0x200 - len(text))

def build_pe32():
    mz = bytearray(0x40)
    mz[0:2] = b"MZ"
    struct.pack_into("<I", mz, 0x3C, 0x40)
    pe = bytearray()
    pe += b"PE\0\0"
    pe += u16(0x14C)          # machine i386
    pe += u16(1)              # sections
    pe += u32(0)              # timestamp
    pe += u32(0)              # symtab
    pe += u32(0)              # nsyms
    pe += u16(0xE0)           # optsz
    pe += u16(0x102)          # characteristics: EXECUTABLE|32BIT
    opt = bytearray()
    opt += u16(0x10B)         # PE32 magic
    opt += u8(14) + u8(0)     # link major/minor
    opt += u32(0x200)         # size of code
    opt += u32(0) + u32(0)    # init/uninit data (doldurulacak)
    opt += u32(0x1000)        # entry RVA
    opt += u32(0x1000)        # code base
    opt += u32(0x1000)        # data base
    opt += u32(IMAGE_BASE)    # image base
    opt += u32(0x1000)        # section align
    opt += u32(0x200)         # file align
    opt += u16(4) + u16(0)    # os maj/min
    opt += u16(0) + u16(0)    # image version
    opt += u16(4) + u16(0)    # subsystem version
    opt += u32(0)             # Win32VersionValue (reserved) ← PE32 = 0xE0 için gerekli
    opt += u32(0x2000)        # size of image
    opt += u32(0x200)         # size of headers
    opt += u32(0)             # checksum
    opt += u16(3)             # subsystem console
    opt += u16(0)             # dll chars
    opt += u32(0x100000) + u32(0x1000)   # stack res/commit
    opt += u32(0x100000) + u32(0x1000)   # heap
    opt += u32(0)             # loader flags
    opt += u32(16)            # data dir count
    opt += b"\0" * (16 * 8)   # data dizinleri (boş)
    assert len(opt) == 0xE0
    pe += opt
    sec = bytearray()
    sec += b".text\0\0\0"
    sec += u32(0x200)         # vsize
    sec += u32(0x1000)        # VA
    sec += u32(0x200)         # rawsize
    sec += u32(0x200)         # rawptr
    sec += u32(0) * 3         # relocs, linenum, nreloc/nline
    sec += u32(0x60000020)    # CODE|EXEC|READ
    assert len(sec) == 40
    pe += sec
    img = bytearray(0x200)
    img[0:len(mz)] = mz
    # PE ofseti 0x40
    hdr = bytes(pe)
    img[0x40:0x40 + len(hdr)] = hdr
    out = bytes(img) + text
    return out

pe_bytes = build_pe32()
with open(os.path.join(OUT, "test32.exe"), "wb") as f:
    f.write(pe_bytes)
print("test32.exe:", len(pe_bytes), "bayt")

# ============================================================================
# 2) sentetik PDB (parametreli: GUID / age / fonksiyon yerleşimi)
# ============================================================================
BLOCK = 512
GUID = bytes(range(0x10, 0x20))     # 16 sahte bayt
AGE = 1

# ---- TPI ----
idx_arglist = 0x1000                       # LF_ARGLIST 2 arg
idx_proc2 = 0x1001                         # 2 arg'lı prosedür (Topla)
idx_arglist0 = 0x1002                      # LF_ARGLIST 0 arg
idx_proc0 = 0x1003                         # 0 arg'lı prosedür (Deneme/Basla)

def build_tpi():
    tpi = bytearray()
    tpi += u32(0x9E)         # version
    tpi += u32(56)           # hdrSize (PDBX: rd32(+4))
    tpi += u32(0x1000)       # tpiBegin
    tpi += u32(0x1002)       # tpiEnd (yaklaşık)
    tpi += u32(0) * 10       # hash alanları (dolgu) → toplam 56 (0x38)
    assert len(tpi) == 56

    def tpi_rec(leaf, body):
        # kayıt: [u16 ln][u16 leaf][body]; ln = 2 + len(body)
        ln = 2 + len(body)
        return u16(ln) + u16(leaf) + body

    recs = b""
    recs += tpi_rec(0x1201, u32(2))                                    # ARGLIST(2)
    recs += tpi_rec(0x1008, u32(0x74) + u16(0) + u16(2) + u32(idx_arglist))   # PROC(int,2 arg)
    recs += tpi_rec(0x1201, u32(0))                                    # ARGLIST(0)
    recs += tpi_rec(0x1008, u32(0x74) + u16(0) + u16(0) + u32(idx_arglist0))  # PROC(int,0 arg)
    recs += b"\0\0" * 8                                                # temiz durus (ln=0 -> parser durur)
    tpi = bytes(tpi) + recs
    while len(tpi) < 64:
        tpi += b"\0\0"
    return bytes(tpi)

# ---- modül sembol akışı ----
def gproc32(pEnd, codesz, tidx, off, seg, name, locals_):
    body = u32(0)            # pParent
    body += u32(pEnd)        # pEnd (mutlak akış ofseti — sonra düzeltilecek)
    body += u32(0)           # pNext
    body += u32(codesz)      # len
    body += u32(0)           # DbgStart
    body += u32(0)           # DbgEnd
    body += u32(tidx)        # type
    body += u32(off)         # offset (bölüm başına göre)
    body += u16(seg)         # segment
    body += u8(0)            # flags
    body += name.encode() + b"\0"
    rec = u16(2 + len(body)) + u16(0x1110) + body
    # locals: S_BPREL32_NEW (0x110B): off i32, tidx u32, name
    out = rec
    for (loff, ltidx, lname) in locals_:
        lb = i32(loff) + u32(ltidx) + lname.encode() + b"\0"
        out += u16(2 + len(lb)) + u16(0x110B) + lb
    out += u16(2) + u16(0x0006)   # S_END
    return out

def build_module_stream(funcs_list):
    # pEnd değerleri: kayıtlar dizilince hesaplanır → iki geçiş
    # kayıt dizilimi: [GPROC][locals...][S_END]
    sizes = []
    for (nm, off, sz, ti, loc) in funcs_list:
        gbody = 36 + len(nm) + 1
        gsz = 2 + 2 + gbody
        lsz = sum(2 + 2 + 4 + 4 + len(x[2]) + 1 for x in loc)
        end = 4
        sizes.append((gsz, lsz, end))
    pos = 0
    stream = b""
    for i, (nm, off, sz, ti, loc) in enumerate(funcs_list):
        gsz, lsz, end = sizes[i]
        gStart = pos
        endOff = gStart + gsz + lsz          # S_END kaydının başı
        rec = gproc32(endOff, sz, ti, off, 1, nm, loc)
        stream += rec
        pos += len(rec)
    # dolgu: 200 bayt altına düşmesin + çöp kayıtlar (bilinmeyen tür — atlanır)
    while len(stream) < 256:
        stream += u16(2) + u16(0x0000)
    return stream

# ---- globals ----
def build_globals():
    def pub32(off, seg, name):
        body = u32(0)            # (PDBX: body+4'ten off okur → ilk u32 dolgu)
        body += u32(off)
        body += u16(seg)
        body += name.encode() + b"\0"
        return u16(2 + len(body)) + u16(0x110E) + body

    glob = b""
    for i in range(120):
        off = 0x1000 + (i % 3) * 0x10
        nm = f"_pub{i:03d}"
        glob += pub32(off, 1, nm)
    glob += pub32(0x10, 1, "?Deneme@@YAXXZ")     # dekorlu karşılık (mangled)
    while len(glob) < 4096:
        glob += u16(2) + u16(0x0000)
    return glob

def build_pdb(guid, age, funcs_list):
    """MSF 7.00 kabinı kurar; fonksiyon yerleşimi (seg/off/size) parametreli."""
    # ---- akış 1: PDB info ----
    info = bytearray()
    info += u32(0x9E)        # VC70 sürümü
    info += u32(0x12345678)  # zaman imzası
    info += u32(age)
    info += guid
    info += u32(0)           # names hash boş
    info = bytes(info)

    tpi = build_tpi()
    mod_stream = build_module_stream(funcs_list)
    glob = build_globals()

    streams = [None, info, tpi, b"", b"", mod_stream, glob]   # 0: boş (sayılmaz ama index 0)

    superblock = bytearray(BLOCK)
    magic = b"Microsoft C/C++ MSF 7.00"
    superblock[0:len(magic)] = magic
    # blockSize @0x20, numBlocks @0x28, dirBytes @0x2C, dirMapAddr @0x34
    struct.pack_into("<I", superblock, 0x20, BLOCK)

    # akış verilerini bloklara ser
    next_block = 2
    stream_blocks = []         # stream başına blok listesi
    for si, sdata in enumerate(streams):
        if si == 0 or not sdata:
            stream_blocks.append([])
            continue
        n = (len(sdata) + BLOCK - 1) // BLOCK
        blks = list(range(next_block, next_block + n))
        next_block += n
        stream_blocks.append(blks)

    # dizin içeriği
    dir_content = bytearray()
    dir_content += u32(len(streams))
    for si in range(len(streams)):
        d = streams[si] if si < len(streams) else None
        dir_content += u32(len(d) if d else 0)
    for si in range(len(streams)):
        for b in stream_blocks[si]:
            dir_content += u32(b)
    dir_bytes = bytes(dir_content)
    n_dir_blocks = (len(dir_bytes) + BLOCK - 1) // BLOCK
    dir_blocks = list(range(next_block, next_block + n_dir_blocks))
    next_block += n_dir_blocks
    dir_map_block = next_block
    next_block += 1

    struct.pack_into("<I", superblock, 0x28, next_block)          # numBlocks
    struct.pack_into("<I", superblock, 0x2C, len(dir_bytes))      # dirBytes
    struct.pack_into("<I", superblock, 0x34, dir_map_block)       # dirMapAddr

    # dosya
    msf = bytearray(next_block * BLOCK)
    msf[0:BLOCK] = superblock
    # akış verileri
    for si, sdata in enumerate(streams):
        if not sdata: continue
        for bi, b in enumerate(stream_blocks[si]):
            chunk = sdata[bi * BLOCK:(bi + 1) * BLOCK]
            msf[b * BLOCK:b * BLOCK + len(chunk)] = chunk
    # dizin blokları
    for bi, b in enumerate(dir_blocks):
        chunk = dir_bytes[bi * BLOCK:(bi + 1) * BLOCK]
        msf[b * BLOCK:b * BLOCK + len(chunk)] = chunk
    # dizin haritası
    for b in dir_blocks:
        struct.pack_into("<I", msf, dir_map_block * BLOCK, b)
    return bytes(msf), magic

# ---- iyi PDB: fonksiyonlar gerçek yerlerinde (sonları ret) ----
funcs_good = [
    # (name, off, size, tidx, locals: (ebp-göreli, tip, isim))
    ("Topla",  0x00, len(topla), idx_proc2, [(8, 0x74, "a"), (12, 0x74, "b")]),
    ("Deneme", 0x10, len(deneme), idx_proc0, [(-4, 0x74, "sonuc")]),
    ("Basla",  0x20, len(basla), idx_proc0, []),
]
msf, magic = build_pdb(GUID, AGE, funcs_good)
pdb_path = os.path.join(OUT, "test32.pdb")
with open(pdb_path, "wb") as f:
    f.write(msf)
print("test32.pdb:", len(msf), "bayt | blok", BLOCK, "| akışlar: 7")

# ---- KÖTÜ PDB (v2): GUID ters çevrilmiş + fonksiyonlar 0x100 kaydırılmış ----
# 0x100..0x13F bölgesi .text'in int3 (0xCC) DOLGU alanıdır: PDB'deki
# boyutlu fonksiyonların "son" baytları gerçek kod değil dolgu çıkar →
# içerik doğrulaması %100 başarısız → PDB REDDED (bu exe'ye ait değil).
bad_guid = bytes([GUID[0] ^ 0xFF]) + GUID[1:]
funcs_bad = [
    ("Topla",  0x100, len(topla),  idx_proc2, [(8, 0x74, "a"), (12, 0x74, "b")]),
    ("Deneme", 0x110, len(deneme), idx_proc0, [(-4, 0x74, "sonuc")]),
    ("Basla",  0x120, len(basla),  idx_proc0, []),
]
msf_bad, _ = build_pdb(bad_guid, AGE + 7, funcs_bad)
bad_path = os.path.join(OUT, "test32_bad.pdb")
with open(bad_path, "wb") as f:
    f.write(msf_bad)
print("test32_bad.pdb:", len(msf_bad), "bayt (UYUMSUZ: GUID+off kaydırık — T7 testi)")

# ---- doğrulama (aynı formatı PDBX'in beklediği gibi hızlıca kontrol) ----
raw = bytes(msf)
assert raw[0:24] == magic
assert struct.unpack_from("<I", raw, 0x20)[0] == BLOCK
raw_bad = bytes(msf_bad)
assert raw_bad[0:24] == magic
print("OK: tests/data altında test32.exe + test32.pdb + test32_bad.pdb üretildi")
