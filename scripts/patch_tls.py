#!/usr/bin/env python3
# ============================================================================
#  MVP_GOD_SSS_TIER_SIMULATION — scripts/patch_tls.py
#  PE'ye (x64) elle IMAGE_TLS_DIRECTORY + callback dizisi enjekte eder.
#  Toolchain emutls üretse de bu yolla GERÇEK native TLS dizini oluşur:
#    - yeni bölüm ".mytls" (RW):
#        [0x00] IMAGE_TLS_DIRECTORY (40 bayt):
#               StartVA=0, EndVA=0 (şablon yok), IndexVA→index dword,
#               CallbacksVA→callback dizisi, ZeroFill=0, Char=0
#        [0x28] __tls_index için dword (RW — loader 0 yazar)
#        [0x30] callback dizisi: [TlsCallback VA, NULL]
#    - DataDirectory[9] (TLS) güncellenir
#  Kullanım: patch_tls.py <exe> <callbackRVA>
# ============================================================================
import struct
import sys

def align(v, a):
    return (v + a - 1) & ~(a - 1)

def main():
    if len(sys.argv) != 3:
        print("kullanim: patch_tls.py <exe> <callbackRVA(hex)>")
        return 1
    path = sys.argv[1]
    cb_rva = int(sys.argv[2], 16)

    data = bytearray(open(path, "rb").read())
    if data[:2] != b"MZ":
        print("MZ yok")
        return 1
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        print("PE imzasi yok")
        return 1
    fh = pe_off + 4
    machine, num_sec, _ts, _psym, nsym, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, fh)
    assert machine in (0x8664, 0x14c), "x64 veya x86 olmali"
    is64 = (machine == 0x8664)
    opt = fh + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    assert magic == (0x20B if is64 else 0x10B), "PE32+/PE32 olmali"
    file_align = struct.unpack_from("<I", data, opt + 36)[0]
    sect_align = struct.unpack_from("<I", data, opt + 32)[0]
    # PE32+: ImageBase opt+24 (QWORD) | PE32: opt+28 (DWORD)
    image_base = (struct.unpack_from("<Q", data, opt + 24)[0] if is64
                  else struct.unpack_from("<I", data, opt + 28)[0])
    # PE32+: DataDirectory opt+112 | PE32: opt+96
    dd_off = opt + (112 if is64 else 96)
    # nm hem RVA hem VA verebilir — VA ise RVA'ya indir
    cb_val = int(sys.argv[2], 16)
    if cb_val >= image_base:
        cb_val -= image_base
    cb_rva = cb_val
    tls_rva, tls_size = struct.unpack_from("<II", data, dd_off + 9 * 8)
    if tls_rva:
        print("zaten TLS dizini var (0x%x) — patch atlandi" % tls_rva)
        return 0

    # bölüm tablosu
    sec_tab = opt + opt_size
    max_end_rva = 0
    max_raw_end = 0
    for i in range(num_sec):
        e = sec_tab + i * 40
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, e + 8)
        max_end_rva = max(max_end_rva, va + vsize)
        max_raw_end = max(max_raw_end, rptr + rsize)

    # v4 DÜZELTMESİ: COFF sembol tablosu + string tablosu dosyanın sonunda
    # olabilir — yeni bölüm verisi (blob) asla üstüne yazmamalı! (Eski hata:
    # raw sonundan başlayan blob, sembol tablosunun ilk ~24 baytını SIFIRLIYOR
    # → nm/objdump ve motor sembolleri kaybediyordu.)
    sym_end = 0
    if nsym and _psym:
        st_size = struct.unpack_from("<I", data, _psym + nsym * 18)[0] if \
            _psym + nsym * 18 + 4 <= len(data) else 0
        sym_end = _psym + nsym * 18 + st_size

    new_va = align(max_end_rva, sect_align)
    new_rptr = align(max(max_raw_end, sym_end), file_align)

    # bölüm içeriği — x64: IMAGE_TLS_DIRECTORY64 (40B, QWORD alanlar)
    #                    x86: IMAGE_TLS_DIRECTORY32 (24B, DWORD alanlar)
    if is64:
        blob = bytearray(0x40)
        idx_off, arr_off = 0x28, 0x30
        struct.pack_into("<Q", blob, 0x00, 0)                # StartVA
        struct.pack_into("<Q", blob, 0x08, 0)                # EndVA
        struct.pack_into("<Q", blob, 0x10, image_base + new_va + idx_off)  # IndexVA
        struct.pack_into("<Q", blob, 0x18, image_base + new_va + arr_off)  # CallbacksVA
        struct.pack_into("<I", blob, 0x20, 0)                # ZeroFill
        struct.pack_into("<I", blob, 0x24, 0)                # Characteristics
        struct.pack_into("<Q", blob, idx_off, 0x1234)        # index (loader yazar)
        struct.pack_into("<Q", blob, arr_off, image_base + cb_rva)
        struct.pack_into("<Q", blob, arr_off + 8, 0)         # NULL son
        tls_dir_size = 40
    else:
        blob = bytearray(0x40)
        idx_off, arr_off = 0x20, 0x28
        struct.pack_into("<I", blob, 0x00, 0)                 # StartVA
        struct.pack_into("<I", blob, 0x04, 0)                 # EndVA
        struct.pack_into("<I", blob, 0x08, image_base + new_va + idx_off)  # IndexVA
        struct.pack_into("<I", blob, 0x0C, image_base + new_va + arr_off)  # CallbacksVA
        struct.pack_into("<I", blob, 0x10, 0)                 # ZeroFill
        struct.pack_into("<I", blob, 0x14, 0)                 # Characteristics
        struct.pack_into("<I", blob, idx_off, 0x1234)         # index (loader yazar)
        struct.pack_into("<I", blob, arr_off, image_base + cb_rva)
        struct.pack_into("<I", blob, arr_off + 4, 0)         # NULL son
        tls_dir_size = 24

    # yeni bölüm başlığı
    name = b".mytls\0\0"
    new_sec = bytearray(40)
    new_sec[0:8] = name
    vsize = len(blob)
    rsize = align(len(blob), file_align)
    struct.pack_into("<I", new_sec, 8, vsize)
    struct.pack_into("<I", new_sec, 12, new_va)
    struct.pack_into("<I", new_sec, 16, rsize)
    struct.pack_into("<I", new_sec, 20, new_rptr)
    # Characteristics: CODE|INITIALIZED|READ|WRITE = 0x20|0x40|0x40000000|0x80000000
    struct.pack_into("<I", new_sec, 36, 0xC0000060)

    # dosyayı büyüt + bölümü yaz
    new_file_size = new_rptr + rsize
    while len(data) < new_file_size:
        data.append(0)
    data[new_rptr:new_rptr + len(blob)] = blob

    # bölüm tablosuna ekle (tablo boşluğu: pe_off+4+20+opt_size + num*40 —
    # hemen ardından ilk bölüm verisi başlarsa taşma riski: kontrol)
    sec_entry = sec_tab + num_sec * 40
    if new_rptr < sec_entry + 40:
        print("UYARI: bölüm tablosu için yer yok — dosya sonuna taşınıyor")
        return 1
    data[sec_entry:sec_entry + 40] = new_sec
    struct.pack_into("<H", data, fh + 2, num_sec + 1)

    # TLS DataDirectory
    struct.pack_into("<II", data, dd_off + 9 * 8, new_va, tls_dir_size)

    # SizeOfImage
    new_img = align(new_va + vsize, sect_align)
    struct.pack_into("<I", data, opt + 56, new_img)

    open(path, "wb").write(data)
    print("TLS dizini enjekte edildi: VA 0x%x (RVA 0x%x) | callback 0x%x | index 0x%x"
          % (image_base + new_va, new_va, image_base + cb_rva,
             image_base + new_va + idx_off))
    return 0

if __name__ == "__main__":
    sys.exit(main())
