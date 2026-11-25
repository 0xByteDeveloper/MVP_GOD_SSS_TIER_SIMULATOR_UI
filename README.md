# MVP_GOD_SSS_TIER_SIMULATOR_UI

**GOD SSS TIER Benzetim Arayüzü** — `MVP_GOD_SSS_TIER_SIMULATION` motorunu
(Windows process %100 benzetimi, K0–K10, ULTRA gerçek-etki modu) **IDA Pro
tarzı bir WebGUI** ile birleştiren üst-seviye analiz aracı. Win32 GUI yerine
**C++'a bağlı HTML WebGUI** (bug'sız, tasarımı kolay — PDBX v3'ün
doğrulanmış yaklaşımı).

```
   ┌─────────────────────────────────────────────────────────────────┐
   │ exe yolu [................] PDB [....]        [Aç / Analiz Et]   │
   ├───────────┬───────────────────────────────────────┬─────────────┤
   │ FONKSİYON │ Disassembly│Decompiler│Strings│Sections│ ⏻ Başlangıç │
   │ LİSTESİ   │  (IDA tarzı anotasyonlu, x86+x64)      │ 🌲 Sim Ağacı│
   │ sub_0x00. │  .text:004D7610  call sub_...         │ ⚙  MODLAR   │
   │           │                                          │  • Tam     │
   │ [pdbless] │                                          │  • ULTRA   │
   │ [PDB]     │                                          │  • Fonksiyon│
   ├───────────┴───────────────────────────────────────┴─────────────┤
   │ DEBUG KONSOLU (sunucu logu + program çıktısı canlı akar)        │
   └─────────────────────────────────────────────────────────────────┘
```

## Ne yapar

- **exe'yi AÇMADAN** "process gibi" belleğe map eder (i4MConsoleLoader
  yaklaşımı) → disasm/strings/sections bu görüntüden okunur
- **Fonksiyon listesi** üç kaynağın füzyonu (öncelik sırasıyla):
  1. **PDB** (PDBX v3 çekirdeği: MSF 7.00 + TPI + S_GPROC32 + S_PUB32 —
     isim, prototip, yerel değişkenler)
  2. **COFF sembol tablosu** (MinGW üretimlerinde gerçek isimler)
  3. **PDBless tespit** (PDBScope motoru: .pdata/RTTI/call hedefleri/
     prolog katmanları + güven skoru CERTAIN→LOW) → isimsizler
     `sub_0x00xxxxxx` adlandırılır
- **Simülasyon modları** (sağ panel):
  - **Tam Simülasyon**: K0→K10 zinciri — handle/thread/TEB/PEB kurulur →
    loader → TLS callback'ler (EP'den ÖNCE) → EP → kooperatif thread
    zamanlayıcı → TLS DETACH → rapor
  - **ULTRA Tam Simülasyon**: exe açılmadan GERÇEK dünya etkileri; ağ
    gerçek/ws2_32, dosya etkisi ultra_root'a; yıkıcı işlemler
    **dry-run → onayla → uygula** akışıyla
  - **Sadece Fonksiyon**: K0–K7 aynen kurulur, RIP seçili fonksiyona
    yönlendirilir (EP atlanır); RCX/RDX/R8/R9 = argümanlar; fonksiyon
    `ret`'i thread-magic dönüşüne düşer → normal çıkış zinciri
  - **Tüm Olasılıklar (Explore)**: dal zorlama (JCC flag çevirimi) +
    girdi alfabesi (WASD) + yol bütçesi; birleşik kapsam ölçümü
- **Tam iz (JSONL)**: her komutta tüm GPR'lar + EFLAGS bit bit + XMM +
  yığın penceresi; dallanma kararı ("decider":"ZF") — İz sekmesinden
  izlenebilir
- **Decompiler sekmesi**: temel blok + pattern tabanlı **deneysel**
  pseudo-C (tam decompiler değildir — dürüst etiketle sunulur)

## v2 (kullanıcı geri bildirimi sürümü)

- **x1 — 64-bit fonksiyon-sonu algılama düzeltildi:** PDBScope'un boyut
  tahmini 32-bit bayt-taramasıydı (dizide `0xC3` ara); x64'te imm32/disp32
  içindeki `C3` bir ret sanılıp yürüyüş talimat hizasından çıkıyordu →
  fonksiyonlar push ile "bitiyordu". Artık **Capstone talimat yürüyüşü**:
  son = ret/retf/temel jmp + kanıt (ardında int3/nop dolgusu, yürüyüş sınırı,
  kanıtlı sonraki aday veya güçlü prolog); dolgu fonksiyona DAHİL EDİLMİYOR.
  `call ExitProcess` tarzı ret'siz sonlar kanıtlı sınırda CC/90 kırpılarak
  verilir. (.pdata x64'te her zamanki gibi kesin kaynaktır.)
- **x1 — uyumsuz PDB reddi:** PDB artık iki aşamalı doğrulanır: exe'de RSDS
  CodeView kaydı varsa **GUID+age birebir eşleşmeli**; kayıt yoksa **içerik
  doğrulaması** (PDB'deki boyutlu fonksiyonların son komutları exe'de gerçekten
  ret/jmp ile bitmeli — >%25 başarısız → `"PDB REDDED (bu exe'ye ait degil)"`
  → pdbless+COFF'a düşülür). COFF tarafında GNU ld işaretçi sembolleri
  (`__end__`, `*start__`, `*end__`, `__image_base__`, `l__*`, `e__*`,
  `__rtti_*`, `*psrelocs*`) filtrelenir; mutlak sanal bölüm sembolleri
  (0xFFFF/0xFFFE) ve exec olmayan bölümden semboller hayalet fonksiyon
  üretmez.
- **x2 — TAM MODÜL disassembly** (i4MGUI tarzı): exec bölümün tamamı satır
  satır (`/api/disasmfull`); bölümler arası geçiş için bölüm seçici,
  çapa+`dir=after|before` pencere pencere **sonsuz kaydırma**, fonksiyon
  ayraçları (`; ==== sub_XXXX ====`), 1MB/200K komut tavanı, DOM bütçesi
  6000 satır. **Ctrl+G git diyaloğu**: tam adres (`0x140001000`), kısa RVA
  (`12D8` → base+RVA) veya sembol adı (`entry`, `Sleep`); canlı önizleme,
  sunucu fallback'i.
- **x3 — Imports (IAT) grubu:** `imp:Kernel32.dll!...` girdileri (IAT
  thunk'ları) fonksiyon listesinden AYRI, katlanabilir grup altında.
- **x4 — canlı arama:** fonksiyon kutusu yazdıkça yenilenir; **isim VEYA
  hex adres** (`0x140001000` / `140001000`) eşleşir; boşken hepsi.
- **x5 — sonuç kaydı:** simülasyon sonuçları `sonuclar/` altında
  `YYYYMMDD_HHMMSS_mode_exeBası_etiket.json` (+ varsa `.trace.jsonl`) olarak
  kalır; Sonuçlar sekmesinde listeleme/görüntüleme/indirme. `/api/result`
  yol-geçiş saldırılarına kapalı (`/`, `\`, `..` reddi).
- Testler **44 → 51**: T7 (uyumsuz PDB reddi + sahte isim girmez + uyumlu
  PDB etkilenmez), T8 (üç exe üzerinde hiçbir fonksiyon push/başka talimatla
  bitmez — x1'in doğrudan kanıtı).

## Belgeler (docs/)

- [`docs/WORKLOG.md`](docs/WORKLOG.md) — tüm konuşmaları kapsayan çalışma günlüğü
- [`docs/SUREC_SEMASI.md`](docs/SUREC_SEMASI.md) — süreç simülasyonunun birebir ölçekli şeması (K0–K10, bellek haritası, TEB/PEB, yığınlar, handle tablosu, izlenen/diziLENMEYEN derin katmanlar)
- [`docs/DETAY_GERCEK_VERILER.md`](docs/DETAY_GERCEK_VERILER.md) — insan dilinde, kanıt dosyalarındaki gerçek adres/değerlerle koşu anlatısı

## Derleme

```bash
./scripts/build.sh          # cmake + g++ (C++17); unicorn/capstone third_party'de hazır
```

## Çalıştırma

```bash
./scripts/run.sh                 # http://127.0.0.1:27043 → exe yolunu gir → Aç/Analiz
./scripts/run.sh 27043 pe/01_hello.exe     # açılışta otomatik yükle
./scripts/demo.sh                # başsız uçtan uca kanıt üretimi (kanit/)
```

Başsız (headless) komutlar:

```bash
./build/bin/mvp_ui analyze pe/01_hello.exe
./build/bin/mvp_ui analyze tests/data/test32.exe --pdb tests/data/test32.pdb
./build/bin/mvp_ui disasm pe/04_deneme.exe 0x140001000
```

## API (localhost, JSON)

| Uç | İş |
| --- | --- |
| `GET /api/open?exe=&pdb=` | analiz + oturum (fonksiyon/string/modül/TLS/PDB durumu; uyumsuz PDB → REDD) |
| `GET /api/funcs?o=&n=&q=` | fonksiyon listesi (sayfalı; q = isim VEYA hex adres) + ayrı `imports` (IAT) dizisi |
| `GET /api/disasm?addr=` | IDA tarzı disassembly + temel bloklar |
| `GET /api/disasmfull?sec=&addr=&n=&dir=` | TAM MODÜL disassembly (v2 — pencere pencere) |
| `GET /api/decompile?addr=` | deneysel pseudo-C |
| `GET /api/sections│strings│modules│info` | analiz sekmeleri |
| `POST /api/simulate` | `{"mode":"full│ultra│func│explore", ...}` |
| `POST /api/save` | son simülasyon sonucunu kaydet (v2) |
| `GET /api/results` | kayıtlı sonuçları listele (v2) |
| `GET /api/result?name=&raw=1` | kayıtlı sonucu oku (v2; yol-geçiş koruması) |
| `GET /api/console?since=` | WebGUI debug konsolu akışı |
| `GET /api/trace?head=` | son iz dosyasının başı |

## Testler

```bash
cd build && ctest --output-on-failure     # 51 birim testi
python3 scripts/make_test_pdb.py          # sentetik MSF PDB + mini PE32 üret
                                          # (test32.pdb + test32_bad.pdb)
```

Test kapsamı: sembol motoru (pdbless+COFF), Capstone disasm, decompiler,
JSON, **sentetik PDB ayrıştırma (MSF→TPI→GPROC32→PUB32→VA eşleme)**,
**sadece-fonksiyon modu** (isimli Deneme), **ULTRA dry-run davranışı**,
**uyumsuz PDB reddi (T7)**, **fonksiyon sonları talimat hizasında (T8)**.

## Miras (nereden ne alındı)

| Bileşen | Kaynak |
| --- | --- |
| K0–K10 motor, ULTRA, iz, explore | `MVP_GOD_SSS_TIER_SIMULATION` (godsim_core) |
| PDB ayrıştırıcı | **PDBX v3** (`pdbx_core.cpp` — kütüphanesiz MSF/TPI/DBI) |
| PDB'siz fonksiyon tespiti | **PDBScope 2.0.0** (`pdbless.cpp` çok katmanlı güven) |
| PE ayrıştırıcı (pdbless girişi) | PDBScope `pe.cpp` |
| HTTP/WebGUI omurgası | PDBX `pdbx_server.cpp` yaklaşımı (POSIX+winsock taşınabilir) |
| i4MConsoleLoader zip | repo gizli olduğundan erişilemedi; "process gibi bellek
  açma" işlevi DECOMPILER'daki gömülü GOD haliyle (mapper) zaten mevcut |

Motor kopyasına yapılan eklemeler (belgelenmiş delta):
- `SimConfig.funcMode/startAddressOverride/funcArg1..4` + `process.cpp`
  RIP yönlendirmesi → **sadece-fonksiyon modu**
- `core/log.cpp` → `LogSetSink` kancası: tüm motor logu WebGUI konsoluna
  akar (ANSI temizlenmiş, satır bazlı)

## Dürüst sınırlar

- Dekompiler **deneysel** pattern kaldırıcıdır (tam semantik değil)
- "%100 birebir" ölçütü: kendi test setinde birebir + diferansiyel iz
  karşılaştırması (native WinDbg/x64dbg izi ↔ benzetim izi) — yolculuktur
- PDB'siz tespit güven skoruna dayanır (PDBScope'un bilinen zayıflığına
  karşı COFF + PDB + .pdata çapraz doğrulama eklendi)
- Win32 GUI'li araçlar yerine WebGUI tercih edildi (kullanıcının tercihi)
