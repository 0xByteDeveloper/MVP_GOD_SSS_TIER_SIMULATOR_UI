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
  - **GOD MOD — SSS TIER — MVP KOŞU** (v3): %100 simülasyona doğru —
    durum latisi (her adreste, tüm yollardan görülen register/flag/
    yığın görüntüleri), dolaysız dal kaydı (VM dispatcher key→handler
    tablosu = devirt verisi), girdi sınıfı alfabesi (WASD + recv
    EMPTY/ERROR/SHORT/FULL), yakınsama eğrisi, Trace-Analyst, API
    kapsam kataloğu. **BASE modlara dokunmaz** — hata durumunda eski
    moda güvenle dönün (ayrıntı: docs/GODMODE_MIMARI.md)
  - **MEGA KOŞU — xHARDCOREMEGA** (v4): fixpoint bilgi-geribeslemeli
    devirt — tur tur koş-yöntem-uygula-öğren; olasılık zinciri girdi
    sınıfları (W/A/S/D/T + NULL girdi + recv + GetTickCount paritesi);
    dispatcher'a ULAŞAN yollar öncelikli; SABİT NOKTA = öğrenme doydu;
    devirt pseudo-C ("call rax" → `switch (rax) { case …: H_DamageGoblin(vm_ctx); }`
    — gerçek COFF isimleriyle!); zincir anlatısı: EP → hesap girişi →
    karakter seçimi → damage(canavar_id); çözüm yüzdesi (vm64.dll: %100)
  - **API MONITOR V2** (v4): açmadan sıralı API tespiti — [M1] IAT
    öngörüsü (katalog durumlu) + [M2] koşu sıralı zaman çizelgesi
    (insn damgası + çağıran + argümanlar) + [M3] eşleşme ve ölü
    importlar (`/api/apimonitor`, WebGUI 📡 paneli)
  - **DLL koşu düzenleri** (v4 — "exe, dll'lerde?"): PE bir DLL ise
    **standalone** (DllMain(ATTACH) — inject'siz analiz) veya
    **inject** (DllMain(ATTACH) → K9b EXPORT fazı: export thread'i
    kendi yığını/TEB'siyle koşar — CreateRemoteThread(LoadLibraryA)
    sonrası akış); x64 RCX/RDX/R8, x86 yığın argüman düzeni
  - **32-bit tam desteği** (v4): x86-32 korpus (06_deneme32,
    07_tls32, 08_game32, 10_vm32.dll) — eax..esp durum latisi,
    dword yığın pencereleri, EAX anahtarlı dispatcher çözümü
- **Tam iz (JSONL)**: her komutta tüm GPR'lar + EFLAGS bit bit + XMM +
  yığın penceresi; dallanma kararı ("decider":"ZF") — İz sekmesinden
  izlenebilir
- **Trace-Analyst** (v3): izi ÜRETEN değil izi OKUYAN katman — API çağrı
  grafı (caller→api, zaman damgalı), top-20 sıcak yığın yolu, anomali
  raporu (`/api/traceanalyst`)
- **API shim kataloğu** (v3): 158 girişli korpus tablosu + yüklü PE'nin
  import kapsama raporu (SIM/STOK/DUVAR/BILINMIYOR) — "hangi oyun/dll
  kaçını karşılıyor" (`/api/apicatalog`)
- **Decompiler sekmesi**: temel blok + pattern tabanlı **deneysel**
  pseudo-C (tam decompiler değildir — dürüst etiketle sunulur)

## Derleme

```bash
./scripts/build_gcc.sh release   # cmake gerektirmez (önerilen — g++ doğrudan)
# veya cmake ile: mkdir build && cd build && cmake .. && make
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
| `GET /api/open?exe=&pdb=` | analiz + oturum (fonksiyon/string/modül/TLS/PDB durumu) |
| `GET /api/funcs?o=&n=&q=` | fonksiyon listesi (sayfalı, aranabilir) |
| `GET /api/disasm?addr=` | IDA tarzı disassembly + temel bloklar |
| `GET /api/decompile?addr=` | deneysel pseudo-C |
| `GET /api/sections│strings│modules│info` | analiz sekmeleri |
| `POST /api/simulate` | `{"mode":"full│ultra│func│explore│god│mega", rounds, budget, dllMode, dllExport, ...}` |
| `POST /api/apimonitor` | API MONITOR V2 — sıralı tespit (v4) |
| `GET /api/console?since=` | WebGUI debug konsolu akışı |
| `GET /api/trace?head=` | son iz dosyasının başı |

## Testler

```bash
cd build && ctest --output-on-failure     # 117 birim testi (79 v3 + 38 v4)
./scripts/build_pe_corpus.sh             # 32/64-bit EXE+DLL korpusunu yeniden üret
./scripts/kanit_v4.sh                    # 22 kanıt koşusu: GOD matrisi + MEGA + API MONITOR
```

Test kapsamı: sembol motoru (pdbless+COFF — v4: gerçek COFF isimleri),
Capstone disasm, decompiler, JSON, **sentetik PDB ayrıştırma
(MSF→TPI→GPROC32→PUB32→VA eşleme)**, **sadece-fonksiyon modu** (isimli
Deneme), **ULTRA dry-run davranışı**, **32-bit GOD latisi**, **32-bit
TLS sırası**, **x86/x64 DLL standalone+inject** (PlayTurn VM senaryosu:
hesap girişi → karakter seçimi → damage(canavar_id)), **MEGA fixpoint +
devirt pseudo-C**, **API MONITOR**.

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
