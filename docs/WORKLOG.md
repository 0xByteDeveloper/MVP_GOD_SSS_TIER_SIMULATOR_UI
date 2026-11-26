# MVP_GOD_SSS_TIER — KAPSAMLI ÇALIŞMA GÜNLÜĞÜ (WORKLOG)

> Bu belge, tüm konuşmaları kapsayan dürüst ve eksiksiz çalışma günlüğüdür.
> Her aşamada ne yapıldığı, hangi dosyanın değiştiği, nasıl kanıtlandığı ve
> hangi hataların düzeltildiği kayıtlıdır. Tarihler yerel saate göredir.

---

## 0. Proje kimliği

| Öğe | Değer |
| --- | --- |
| Ana depo (motor) | `MVP_GOD_SSS_TIER_SIMULATION` — godsim_core |
| Üst katman (arayüz) | `MVP_GOD_SSS_TIER_SIMULATOR_UI` (bu depo) |
| Amaç | Windows PE exe'sini **süreç olarak hiç açmadan** %100 benzetim: K0–K10 süreç doğum zinciri, TLS EP'den önce, packer senaryosu, tüm-olasılıklar yol keşfi, ULTRA gerçek-etki modu, çok oyunculu oyun sunucusu |
| Yürütücü çekirdek | Unicorn Engine (x86/x64) + Capstone (disasm) + el yapımı MSF/PDB okuyucu (PDBX) + PDBScope pdbless katmanları |
| Arayüz | IDA Pro tarzı WebGUI (HTML + C++ HTTP sunucu, kütüphanesiz) |
| GitHub | `0xByteDeveloper/MVP_GOD_SSS_TIER_SIMULATOR_UI` |

---

## 1. Konuşma 1 — Motor: MVP_GOD_SSS_TIER_SIMULATION (Faz 0–5)

**Hedef:** "exe'yi hiç çalıştırmadan, açmış gibi %100 simüle et" iddiasının
çalışan, kanıtlanabilir bir çekirdeğe dönüşmesi.

### Faz 0 — PE yükleme ve "process gibi" belleğe serme
- `engine/format/pe.cpp`: paketsiz (hizalamasız) PE32/PE32+ parser: DOS/NT
  header, section tablosu, import (bound tespiti dâhil), export, base
  relocation, **TLS dizini** (PE32/PE32+ genişlik-farkında; PE32+'ta
  callback alanının d+24'te okunması — v9.2 düzeltmesi), zengin başlık,
  **COFF sembol tablosu** (MinGW üretimlerinde gerçek isimler).
- `engine/mapper/mapper.cpp`: bölümleri raw→virtual serme, header 4KB kopya,
  reloc delta uygulama (ASLR simülasyonu: delta=0 tercih edilen base).

### Faz 1 — Unicorn emülasyonu + Shadow IAT
- `engine/emulate/emulator.cpp`: Unicorn kurulumu; x64'te **GS base = TEB**
  (MSR 0xC0000101), x86'da FS base (MSR 0xC0000100) — Win32 thread'in
  `gs:[0x30]` / `fs:[0x18]` self-TEB okuması çalışır.
- **Shadow IAT:** importlar `LoadLibrary`/`GetProcAddress` ile çözülmez;
  her import, emülatör içindeki yerel C++ saplamaya (apishim) yönlendirilir.
  İlk komut (K8-9) EP'den önce çalıştırılabilir hale gelir.
- **Thread-magic dönüşü:** ana yığının tepesine (stackTop-0x100) "bitiş
  sayfası" adresi yazılır; fonksiyon `ret`'i bu sihirli adrese düşer →
  emülatör bunu "temiz çıkış" olarak yorumlar (kod aslında sonsuza kadar
  koşabilir, süreç kapanışı simülatörün kontrolünde kalır).
- x86-32 düzeltmesi: ESP/RSP kimliği (32-bit modda u64 yazmak işaretçiyi
  bozuyordu — v8 düzeltmesi).

### Faz 2 — Süreç nesneleri: handle tablosu, VMM, VFS
- `engine/sim/handles.cpp`: Windows-vari **tek handle tablosu** + kernel
  nesnesi modeli (Process/Thread/File/Event/Mutex/Semaphore/Socket/Console/
  Stdin/RegKey/Module), referans sayımı, CloseHandle, pseudo-handle'lar
  (GetCurrentProcess=-1, GetCurrentThread=-2).
- `engine/sim/vmm.cpp`: VirtualAlloc/Commit/Protect benzeri bölge defteri
  (region: taban+boy+koruma), bellek türü raporu
  ("image:.text", "stack:main", "heap" …).
- `engine/sim/vfs.cpp`: `C:\...` yollarının sanal köke (`sandbox_root/sim`
  veya ULTRA'da `ultra_root/sim`) eşlenmesi; CreateFile/WriteFile/DeleteFile
  davranışları — **exe hiç açılmadan disk etkisi üretme yeteneği** buradan
  gelir.

### Faz 3 — PEB/TEB/Ldr + gerçek ofsetler
- `engine/sim/pebteb.cpp`: TEB (x64: 0x00 ExceptionList, 0x08 StackBase,
  0x10 StackLimit, 0x30 Self, 0x40 Pid, 0x48 Tid, 0x58 TLS dizisi, 0x60 PEB;
  x86 ofsetleri ayrı), PEB (0x02 BeingDebugged, 0x10 ImageBase, 0x18 Ldr,
  0x20 ProcessParameters), **InMemoryOrderModuleList** ile 9 sahte DLL
  (ntdll 0x7FF800000000, kernel32 0x7FF810000000, kernelbase, user32,
  ws2_32, ucrt, msvcrt, advapi32, exe'nin kendisi). `__tls_index=0`
  yazımı + TEB→ThreadLocalStoragePointer + slot[0] şablonu.
- Örnek program `02_tls.exe` kendi TEB'ini `gs:[0x30]` üzerinden okuyup
  gerçek Windows'takiyle aynı biçimde thread kimliğini yazdı → **kanıt: TEB
  görünümü birebir**.

### Faz 4 — K0–K10 süreç doğum zinciri + scheduler + iz
- `engine/sim/process.cpp`: fazlar — K0-2 kernel (map + handle tablosu +
  ana thread yığını+TEB), K3 VFS, K4-6 loader (PEB/TEB/Ldr + DLL DllMain),
  **K7 TLS-ATTACH (callback'ler EP'den ÖNCE, reason=1)**, K8-9 EP+koşu
  (kooperatif thread zamanlayıcı, API çağrı yakalama), K8-9 bitiş, **K10
  çıkış zinciri: TLS-DETACH (reason=0) — gerçek Windows çıkış sırası**.
- `engine/sim/scheduler.cpp`: kooperatif deterministik zamanlayıcı;
  CreateThread → yeni thread'e kendi yığını (1MB) + kendi TEB'i
  (0x7FE100000000 alanı, thread başına sayfa) verilir; WaitForSingleObject
  ile gerçekçi bayrak beklemesi.
- `engine/sim/trace2.cpp`: **tam iz (JSONL)** — her komutta tüm GPR'lar,
  EFLAGS bit bit, XMM, yığın penceresi; dallanma kararı
  ("decider":"ZF") — izler dosyaya yazılır (`kanit/trace_last.jsonl`).

### Faz 5 — packer senaryosu, tüm-olasılıklar, ULTRA, oyun
- `03_packer.exe`: kendini bellekte açan (decompress → yeni bölge → kontrol
  aktarımı) senaryo; VMM bölge izleriyle kanıtlandı.
- `engine/sim/explore.cpp`: **tüm-olasılıklar yol keşfi**: JCC dal zorlama
  (flag çevirimi), girdi alfabesi (WASDT), yol bütçesi; yol başına komut/
  kaplama/duruş raporu + birleşik kapsam ölçümü.
- **ULTRA mod:** dry-run → etki listesi (kategori/işlem/hedef) → kullanıcı
  onayı → GERÇEK uygulama (dosya silme/oluşturma/yazma ultra_root altında;
  ağ gerçek ws2_32 → host soketi). `04_deneme.exe` ile uçtan uca kanıt:
  `deneme_hedef.txt` exe hiç açılmadan GERÇEKTEN silindi.
- `engine/game/game_server.cpp` + `game_client.exe`: **çok oyunculu oyun**
  — simülatör içindeki istemci, dışarıdaki oyun sunucusuna bağlanır, hamle
  gönderir; sunucu logu kanıt olarak tutuldu
  (`build/demos/11_game_server_kanit.log`).
- Birim testler (49): loader, TLS sırası, handle'lar, scheduler, iz,
  explore, ULTRA — `build/bin/sim_tests`.

**Sonuç:** motor kanıtlandı; "exe açmadan %100 benzetim" iddiası kendi
test setinde birebir + iz karşılaştırmalarıyla desteklendi.

---

## 2. Konuşma 2 — Arayüz: SIMULATOR_UI v1 (IDA tarzı WebGUI)

**Hedef:** motoru Win32 GUI yerine **C++'a bağlı HTML WebGUI** ile sunmak
(PDBX v3'ün doğrulanmış yaklaşımı; bug'sız, tasarımı kolay).

- `src/http_server.cpp/h`: localhost HTTP sunucusu + POST gövde okuma +
  statik dosya servisi + konsol ring-buffer (LogSetSink'e bağlı — motor
  logu tarayıcı konsoluna canlı akar).
- `src/symengine.cpp/h`: **birleşik sembol motoru** — 1) PDB (PDBX v3
  çekirdeği: MSF 7.00 + TPI + S_GPROC32 + S_PUB32 → isim, prototip, locals),
  2) COFF sembolleri (MinGW gerçek isimleri), 3) PDBless tespit (PDBScope
  çok katmanlı güven: .pdata/export/GFIDS/SafeSEH/TLS/COFF/reloc/RTTI/
  vftable/call hedefleri/prolog kalıpları), 4) `sub_XXXX` son çare.
  Füzyon önceliği: PDB > COFF ismi > export/RTTI > sub_XXXX. Bellek
  görüntüsü i4MConsoleLoader yaklaşımı: exe AÇMADAN "process gibi" map.
- `src/capdisasm.cpp/h`: Capstone tabanlı IDA tarzı disasm — call/jmp
  hedefine sembol, rip-göreli veriye string yorumu; temel blok çözümlemesi.
- `src/decomp.cpp/h`: deneysel pattern tabanlı pseudo-C kaldırıcı (dürüst
  etiketle: "tam decompiler değildir").
- `src/simbridge.cpp/h`: modlar full|ultra|func|explore; **sadece-fonksiyon
  modu** (K0–K7 kurulur, RIP seçili fonksiyona yönlenir, RCX/RDX/R8/R9 =
  argümanlar; motor tarafına `SimConfig.funcMode/funcArg1..4` eklendi).
- `src/api.cpp/h`: /api/open, funcs, disasm, decompile, sections, strings,
  modules, info, symbol, simulate, console, trace.
- `web/index.html + app.js + style.css`: IDA tarzı koyu tema; sol fonksiyon
  listesi, merkez sekmeler, sağ panel (başlangıç/ağaç/modlar), alt konsol.
- `scripts/make_test_pdb.py`: **sentetik MSF 7.00 PDB üreticisi**
  (superblok + akış dizini + TPI + GPROC32 + BPREL32 + S_END + 120 PUB32)
  + mini PE32 (Topla/Deneme/Basla) — PDB okuma hattının birim testi.
- **44 birim testi** (T1–T6) geçti; `scripts/demo.sh` başsız uçtan uca
  kanıt üretti (kanit/ altına API yanıt dosyaları + ekran görüntüleri).

---

## 3. Konuşma 3 — v2: kullanıcı geri bildirimi (x1–x6)

### x1) 64-bit fonksiyon-sonu algılama hatası + uyumsuz PDB reddi
- **Belirti:** x64 exe'lerde pdbless fonksiyon boyutları yanlış kesiliyor,
  fonksiyonlar `push` ile "bitiyordu".
- **Kök neden:** `pdbless.cpp::estimateSizes` v1'de 32-bit varsayımlı bayt
  taramasıydı: yürüyüş sırasında dizide `0xC3` görünce "ret" sanıyordu;
  x64'te imm32/disp32 içindeki `C3` talimat HİZASINI bozuyordu.
- **Düzeltme (`src/vendor/pdbless.cpp`):** `estimateSizes` tamamen yeniden
  yazıldı — Capstone ile **talimat yürüyüşü**: fonksiyon sonu yalnız
  1) `ret`/`retf` (+ ardından int3/nop dolgu koşusu VEYA yürüyüş sınırı),
  2) temel `jmp` kuyruk çağrısı (+ aynı kanıt),
  3) ret yoksa (call ExitProcess tarzı) kanıtlı sonraki aday sınırı —
  sondaki CC/90 kırpılarak. Dolgu fonksiyona DAHİL EDİLMEZ (son = tam
  ret'te). Sınır kanıtlarına "güçlü prolog" (endbr64, push rbp+mov rbp,rsp,
  sub rsp,imm, ≥2 push, MSVC hotpatch mov edi,edi) eklendi. Yürüyüş her
  durumda bir sonraki aday başlangıcında durur.
- **PDB-PE eşleşme doğrulaması (`src/symengine.cpp`):** A) exe'de RSDS
  CodeView kaydı varsa GUID+age birebir eşleşmeli (karıştırılmış-hex GUID
  karşılaştırması); B) kayıt yoksa **içerik doğrulaması**: PDB'deki boyutlu
  fonksiyonların son komutları exe'de gerçekten ret/jmp ile bitmeli
  (≥3 kontrol, >%25 başarısız → `PDB REDDED (bu exe'ye ait degil)… →
  pdbless+COFF moduna dusuldu`).
- **COFF filtreleri:** `engine/format/pe.cpp::ParseCoffSymbols` artık mutlak
  sanal bölüm sembollerini (secNum 0xFFFF/0xFFFE/0) atlar (v1
  `imageBase+value` uydurması hayalet fonksiyon üretiyordu), yalnız exec
  bölümden sembolleri kabul eder; **GNU ld işaretçileri** (`__end__`,
  `*start__`, `*end__`, `__image_base__`, `l__*`, `e__*`, `__rtti_*`,
  `*psrelocs*`) hem motor hem pdbless tarafında filtrelenir.
- `scripts/make_test_pdb.py`: **test32_bad.pdb** üreticisi (GUID ters +
  fonksiyonlar .text dolgu bölgesine kaydırık → içerik doğrulaması %100
  başarısız → reddin birim testi).

### x2) Tam modül disassembly + Ctrl+G
- `src/api.cpp`: **/api/disasmfull** — exec bölümün tamamı satır satır
  (i4MGUI tarzı); sunucu tarafında oturum-nesli (g_symGen) anahtarlı tam
  önbellek; 1MB/200.000 komut tavanı; ikili aramayla çapa; `dir=after|
  before` pencere pencere kaydırma; her satırda fnStart/fnName/fnProto/
  fnSize.
- `web/`: "Tam Modül" onay kutusu + bölüm seçici; sonsuz kaydırma (alt/üst
  yaklaşınca yeni pencere; DOM bütçesi 6000 satır; üst eklemelerde kaydırma
  konumu korunur); fonksiyon ayraçları `; ============ sub_XXXX ====`.
- **Ctrl+G git diyaloğu (modal):** tam adres (`0x140001000`), kısa RVA
  (`12D8` → base+RVA), sembol adı (`entry`, `Sleep`); canlı önizleme,
  yerel liste + sunucu fallback; **boş pencere koruması** (geçersiz çapa
  mevcut görünümü silmez, uyarı basar).

### x3) Imports (IAT) ayrımı
- `imp:Dll!Fn` girdileri (IAT thunk'ları = 6 baytlık `jmp [rip+…]`
  köprüleri) fonksiyon listesinden AYRI, katlanabilir **"Imports (IAT)"**
  grubuna taşındı (`/api/funcs` artık ayrı `imports` dizisi döndürür).

### x4) Canlı arama
- Arama kutusu yazdıkça yenilenir; **isim VEYA hex adres** eşleşmesi
  (`0x140001000` / `140001000`); boşken hepsi listelenir.

### x5) Simülasyon sonuçlarının kaydı
- `/api/save|results|result`: `sonuclar/` altına
  `YYYYMMDD_HHMMSS_<mode>_<exeBasi>_<etiket>.json` (+ varsa iz kopyası
  `.trace.jsonl`); Sonuçlar sekmesi: listeleme/görüntüleme (pretty JSON /
  iz satırları)/indirme; **yol-geçiş koruması** (`/`, `\`, `..` reddi).
- Sağ ağaç paneline ve Sonuçlar sekmesine "💾 Sonucu Kaydet" düğmesi.

### x6) Metin2 süreç-klon sorusu (dürüst yanıt)
- **Gerçek Windows'ta pratik değil:** TCP oturumu kernel soket durumuna
  bağlı (klonlanamaz), karakter durumu SUNUCU tarafında tutulur (klonun
  "kendi" karakteri olmaz), HackShield/güvenlik katmanı ikinci süreç
  algılar. Kavramsal yol (hyper-V checkpoint / COW fork) var ama
  kullanıcı-istasyonunda kontrol edilemez.
- **Simülatörde evet:** durumun tamamı (VMM bölge defteri + handle tablosu
  + thread/TEB + TLS slotları + iz) bellekte tutulur → snapshot/fork
  benzeri geri dönüş mümkündür (gelecek çalışma).

### v2 doğrulama
- Testler **44 → 51** (T7: uyumsuz PDB reddi + "Topla" listeye girmez +
  uyumlu PDB etkilenmez; T8: 04_deneme/01_hello/05_threads üzerinde hiçbir
  fonksiyon push/başka talimatla bitmez — x1'in doğrudan kanıtı).
- `scripts/demo.sh`: 2b (uyumsuz PDB reddi), 3b (disasmfull + geri kaydırma),
  4b (save + results) adımları eklendi; 51 kontrol.
- README'ye "v2" bölümü + API tablosu güncellendi.

---

## 4. Ortam geri dönüşümleri ve kurtarma (dürüst kayıt)

1. **Birinci geri dönüşüm:** v2 kodu + v2 zip silindi; sohbet geçmişinden
   satır satır geri kazanıldı, 51/51 test yeniden geçti, arayüz tarayıcıda
   yeniden doğrulandı (bu kayıt önceki oturumda tutuldu).
2. **İkinci geri dönüşüm (bu oturum, 2026-11-25):** `download/` altındaki
   v2 zip'i ve work ağacındaki v2 kaynak kodu yeniden silinmiş bulundu
   (ağaç v1'e dönmüştü: app.js 511 satır, testlerde T7/T8 yok, GitHub
   deposu boştu — yalnız repo açılmıştı). Yapılan kurtarma:
   - v1 kaynak dosyaları eksiksiz okundu;
   - v2 değişiklikleri dosya dosya yeniden uygulandı: make_test_pdb.py
     (test32_bad.pdb), pdbless.cpp (talimat yürüyüşü + GNU ld filtresi),
     engine/format/pe.cpp (COFF düzeltmeleri), symengine.cpp/h (PDB
     doğrulaması + resolvePdbVas), api.cpp/h (g_symGen, q=adres+isim,
     imports ayrımı, disasmfull, save/results/result), web/index.html +
     app.js + style.css (v2 arayüz), tests (T7/T8), demo.sh (2b/3b/4b),
     README (v2 bölümü), .gitignore (sonuclar/);
   - yeniden derleme: **51/51 PASS**;
   - demo: 36 kanıt dosyası (2b reddi, 3b disasmfull, 4b kayıt dahil);
   - tarayıcı: canlı arama, Imports grubu, Tam Modül + sonsuz kaydırma +
     konum telafisi, Ctrl+G (RVA `12D8`/`1000` + sembol `entry`),
     simülasyon + kaydet akışı DOM üzerinden ve VLM görsel denetimiyle
     doğrulandı; ekran görüntüleri yeniden üretildi.

---

## 5. Bu oturumun teslimatları

| Öğe | Yer |
| --- | --- |
| Tam paket | `MVP_GOD_SSS_TIER_SIMULATOR_UI_v2.zip` (build/, sonuclar/, ultra_root/, .git hariç) |
| Tam modül disassembly ekranı | `kanit/ui_v2_tam_modul_disasm.png` |
| Ctrl+G git diyaloğu ekranı | `kanit/ui_v2_ctrlg_git_dialogu.png` |
| Genel bakış (sim ağacı) | `kanit/ui_v2_genel_bakis.png` |
| 51 test çıktısı | `kanit/ui_v2_testler_51.txt` |
| Süreç şeması (birebir ölçek) | `docs/SUREC_SEMASI.md` |
| Gerçek verilerle insan-detayı | `docs/DETAY_GERCEK_VERILER.md` |
| GitHub push | `0xByteDeveloper/MVP_GOD_SSS_TIER_SIMULATOR_UI` (main) |

---

## 6. Bilinen dürüst sınırlar

- Dekompiler deneyseldir (pattern kaldırıcı; tam semantik değil).
- "%100 birebir" ölçütü kendi test setinde birebir + iz karşılaştırmalarıyla
  desteklenir; dış diferansiyel iz karşılaştırması (WinDbg/x64dbg) yolculuğun
  devamıdır.
- PDB'siz tespit güven skoruna dayanır (COFF + .pdata + içerik doğrulaması
  ile çaprazlanır).
- Çekirdeğin modellemediği derin alanlar için `docs/SUREC_SEMASI.md` son
  bölümüne bakınız ("benim bilmediğim daha derin şeyler" — dürüst liste).

---

# OTURUM v3 — 2026-11-26 — GOD MODE / SSS TIER / MVP KOŞU

## Hedef (kullanıcı direktifi)
- "Şuanki koşu yapıyı BASE olarak al ve şu ek seçeneği ekle → GOD MOD
  SSS TIER MVP KOŞU — %100 simüle OLMASI İÇİN BU GEREKLİ. NEDEN ek
  seçenek: GOD hata yaparsan eskiye güvenle geçmek için."
- Analiz eksikleri: (a) iz üretiyoruz ama izi OKUYAN katman yok,
  (b) API shim kataloğu korpuslaşmalı (100 API'lik tablo),
  (c) devirt %100'e doğru: doğru stack HER addressten geçerse
  disassembly+register+flag+tüm yollar elimizde olur; internet yanıtı
  ECX/EBP/RTTI yazmaz — yalnız VERİ döner (girdi sınıfları taranabilir).

## Yapılanlar (v3)
1. **engine/sim/godmode.cpp/h** — GodModeRunner:
   [G1] durum latisi (adres × tüm-yol register/flag/yığın görüntüleri,
   FNV hash tekilleştirme + tavanlar), [G2] dolaysız dal kaydı
   (jmp/call reg|mem → (sıçrama-öncesi durum, gerçek hedef) çifti =
   devirt key→handler verisi + anahtar-register saflık analizi),
   [G3] girdi sınıfları (natural + WASD + recv EMPTY/ERROR/SHORT/FULL),
   [G4] yakınsama eğrisi, [G6] kapsam skorları (statik .text doğrusal
   tarama vs dinamik birleşik, dal-çift %).
2. **engine/sim/traceanalyst.cpp/h** — Trace-Analyst: JSONL izini OKUYAN
   katman — API çağrı grafı (caller→api, ilk/son insn zaman damgası),
   API histogramı, top-N sıcak yığın yolu (rsp modelinden zincir),
   anomali taraması, fin okuma.
3. **engine/sim/apicatalog.cpp/h** — 158 girişli API korpus tablosu
   (SIM/STOK/DUVAR/BILINMIYOR durumları) + PE import kapsam raporu
   ("hangi oyun/dll kaçını karşılıyor").
4. **trace2.cpp** — godSink/godIndirect/godApi kancaları (dosyasız
   bellek içi toplama); process.cpp SetGodHooks; winsock.cpp
   recvClass zorlaması; simtypes.cpp recvClass alanı.
5. **simbridge/api** — mode "god" JSON raporu (latis/dispatcher/
   yakınsama/analyst), /api/god/states (drill-down), /api/traceanalyst,
   /api/apicatalog uçları.
6. **WebGUI** — GOD MOD radyosu + ayarlar, ⚛ GOD yan paneli (girdi
   sınıfları, yakınsama mini-graf, dispatcher tablosu, analyst, latis
   drill-down), API KATALOĞU paneli.
7. **scripts/build_gcc.sh** — cmake gerektirmeyen doğrudan g++ derlemesi.
8. CMakeLists güncellendi (3 yeni motor dosyası).

## Kanıtlar (gerçek koşular, bu oturum)
- 01_hello: 5 yol, kapsam %13, latis 26 durum (mini program)
- 02_tls: 10 yol, %24, dal-çift %100, 30 çok-durumlu adres
- 03_packer: 10 yol, %38.4, dal-çift %100, 297 durum
- 04_deneme: 8 yol, %66.4, dal-çift %100
- 05_threads: 12 yol, %39.5, dal-çift %100
- game_client: 14 yol, **%79.3 kapsam**, 4.319 latis durumu, 417
  çok-durumlu adres, **1 dispatcher: 0x140001240 (jmp rax, anahtar RAX,
  4 handler eşlemesi)** — devirt key→handler tablosu ölçüldü
- WebGUI (tarayıcı): game_client 20 yol, %81.2, 6.416 durum, 599 adres
- API kapsama: game_client %100 (14/14 import), 01_hello %100 (4/4)
- Testler: **79/79 geçti** (44 eski + 35 yeni: T7 GOD, T8 analyst,
  T9 katalog) — BASE davranışı bit-bitiye korundu (T7 ayrı-format testi)

## Ekran görüntüleri
kanit_ciktilar_ui_v3/: godmode_genel_bakis.png, godmode_sonuc_paneli.png,
godmode_durum_latisi.png, godmode_api_katalogu.png,
godmode_dispatcher_detay.png

## Dokümanlar
- docs/GODMODE_MIMARI.md (yeni) — tam mimari + ölçülmüş kanıt tabloları
- docs/WORKLOG.md (bu dosya) — v3 oturumu

# OTURUM v4 — 2026-11-26 — 32-BIT + DLL / API MONITOR V2 / MEGA KOŞU

## Hedef (kullanıcı direktifi)
- x1) "bu başarı yüzdesi sadece 64 bit exe'de mi denendi? 32 bit ve
  64 bit, exe ve dll'lerde? — DLL'i inject (LoadLibraryA) olarak VE
  inject edilmeden de simüle et."
- xHARDCORE) "API MONITOR V2 gibi yapı ekle — açmadan hangi API'lerin
  kullanılacağını SIRAYLA tespit edebilsin koşu sayesinde."
- xHARDCOREMEGA) "Devirt'i %100'e yakın koşabilelim — Windows'un vereceği
  gerçek değerlerle; adım atamadığın yerde OLASILIKLAR ZİNCİRİNDEN yürü;
  'W tuşuna bas' değil İF'TEN VE FONKSİYONDAN TRUE değerlerle geç; WinMain →
  hesap girişi → karakter seçimi → damage(canavar_id); call eax /
  call [ebp+88h] → call DamageFonksiyonPointeri; dallardan yürürken
  damage taradın, sonra hesap girişi — veriler arttıkça beslendikçe
  ÖĞRENME."
- "YAPIDAKİ HERŞEYİ ENİYİLEŞTİR" + GitHub'a token ile push.

## Yapılanlar (v4)
1. **Korpus büyütme** (scripts/build_pe_corpus.sh + i686 toolchain apt'den
   sandbox-local kuruldu): 06_deneme32.exe, 07_tls32.exe (32-bit TLS!),
   08_game32.exe, 10_vm32.dll (x86), 11_vm64.dll (x64) — dll_vm.cpp:
   VM handler tablosu (0x88 offset!) + vtable devirt + switch jump-table +
   volatile call rax; DllMain + TLS callback; PlayTurn export'u kullanıcı
   senaryosunu birebir koşar.
2. **DLL koşu düzenleri** (simtypes/process): dllMode 1=standalone
   (DllMain(ATTACH) argüman düzeniyle) / 2=inject (K9b EXPORT fazı —
   export thread kendi yığın/TEB/magic'iyle).
3. **32-bit düzeltmeleri**: lstrlenA stdcall 4 bayt (08_game32 kapsam
   %3.9→%71.6); thread alanları 4 GB altına; GOD latisi EREG'lerle okur
   (eax..esp, 4 baytlık yığın penceresi); 32-bit iz satırları EREG'lerle.
4. **API MONITOR V2** (engine/sim/apimonitor.cpp + /api/apimonitor +
   WebGUI 📡 paneli): IAT öngörüsü (açılmadan) + koşu sıralı zaman
   çizelgesi + eşleşme/ölü-import analizi.
5. **MEGA KOŞU** (engine/sim/megamode.cpp — GodModeRunner'dan türer):
   tur çevrimi + olasılık zinciri girdi sınıfları (W/A/S/D/T, NULL girdi,
   recv, tick paritesi) + dispatcher'a ulaşan yollar öncelikli + SABİT
   NOKTA erken dur + devirt pseudo-C (gerçek COFF isimleriyle!) + zincir
   anlatısı (EP→hesap→karakter→damage) + çözüm yüzdesi.
6. **Motor eniyileştirmeleri** (GODMODE_MIMARI.md §12'de tam liste):
   COFF çözümleyici (209→73-98 gerçek isim; RTTI vtable/typeinfo dahil),
   symengine coffNames (ölü koddu — sub_XXXX kalıyordu), patch_tls.py
   sembol tablosu ezme hatası, apiGodStates büyük/küçük harf, jsonw UTF-8
   güvenlik, BFS deque+dedup+taken-istatistiği, unicorn uyarılarının
   giderilmesi.
7. **WebGUI**: MEGA radyosu + tur tablosu + DEVİRT PSEUDO-C paneli,
   API MONITOR paneli, DLL koşu düzeni seçimi (oto/standalone/inject +
   export adı).
8. **Testler**: 79 → **117** (38 yeni: 32-bit GOD, 32-bit TLS sırası,
   x86/x64 DLL standalone+inject, COFF isim düzeltmeleri, dispatcher
   anahtar-register, MEGA fixpoint+pseudo-C, API MONITOR).
9. **Kanıt**: kanit_ciktilar_ui_v4/ — 13 GOD koşusu (mimari×tür matrisi),
   4 MEGA, 4 API MONITOR, 5 ekran görüntüsü, V4_KANIT_OZETI.txt,
   117/117 test çıktısı.

## Ölçülmüş sonuç (v4)
- **Matris tamam**: x64 EXE (6) + x86 EXE (3) + x86 DLL (2: standalone+
  inject) + x64 DLL (2) — hepsi GOD lattice'iyle ölçüldü.
- **32-bit devirt çözüldü**: 08_game32 dispatcher (EAX anahtar, 4 hedef);
  10_vm32.dll inject (EAX, 7 hedef); 11_vm64.dll inject (RAX, 8 hedef).
- **MEGA fixpoint**: 4/4 hedefte SABİT NOKTA bulundu; vm DLL'lerde devirt
  **%100 (3/3)**; game_client kapsam 79.3→**81.2%**.
- **API MONITOR**: game_client 981 olay/14 API %100 eşleşme; 06_deneme32
  %75 (ölü libgcc importları listelendi).

## Bilinen dürüst sınırlar (v4)
- 32-bit forced-flip yolları TLS callback içinde bazen HATA ile ölür
  (zorlanan bayrak TLS kodunu bozar) — dürüst raporlanır, koşu sürer.
- vm64 standalone (yalnız DllMain) kapsamı düşük (%15.7): DLL'in gövdesi
  PlayTurn export'undadır — inject düzeni bunun cevabıdır (%74.5).
- MEGA çözüm yüzdesi "gözlemlenebilir" dolaysız noktalar içindir; hiç
  koşulmayan hedefler (ölü handler'lar) tabloya giremez — kapsamı
  artırmak için tur/girdi sınıfı bütçesi açılır.

# OTURUM v5-REHBER — 2026-11-26 — SONRAKİ GÜNCELLEME KILAVUZU

## Hedef (kullanıcı direktifi)
- "GOD SSS TIER MVP'nin ÜSTÜNDEKİ yapı için SONRAKİ GÜNCELLEME
  KILAVUZU — YAPIYI MD OLARAK KAYDET": Windows EXE→Process dönüşümünün
  TAM şeması (SYSTEM32 DLL'ler, PID/HANDLE/THREAD/İZİNLER, NTDLL
  yüklenmesi, derleyici DLL'leri, IAT/SECTION/MODULE BASE-END,
  altfonksiyonlar, ENTRYPOINT/TLS callback tespiti, kernel↔debug↔stack
  ilişkisi, stack başlangıç adresi + ilk yazmaç değerleri) + API
  MONITOR fikirlerinin değerlendirmesi + TOP-1 "IMMORTAL" eksik analizi.
- Soruların chat'te cevaplanması + GitHub'a token ile push.

## Yapılanlar (bu oturum — uygulama DEĞİL, rehber + analiz)
1. **docs/V5_REHBER_WINDOWS_PROCESS_SIMULASYONU.md** (yeni, ~470 satır):
   - §1 v4 durum matrisinin dürüst raporu (koşu %100 altyapı /
     kapsam değil; gözlemlenebilir devirt %100 / keşif %72–81)
   - §2 Windows'un EXE→Process dönüşümü ADIM ADIM (W1–W16) + her
     adımın bizdeki K0–K10 karşılığı + ✔/◐/✖ durum matrisi
   - §2.2 PID/HANDLE/THREAD/İZİNLER şeması (CID havuzu, 4'ün katı,
     granted-access + belirteç iki katmanı)
   - §2.3 NTDLL + derleyici DLL zinciri (KnownDlls, MSVC /MD zinciri,
     MinGW msvcrt, delay-load)
   - §2.6 STACK başlangıcı: PE başlığından boyut, guard page, TEB
     alanları, ilk yığın içeriği, RtlUserThreadStart zinciri, yazmaç
     ilk değerleri (resmi: yalnız RSP tanımlı — R0 ile ölçüm)
   - §2.7 kernel↔debug↔stack (merak sorusu): kernel yalnız kurulumda
     APC CONTEXT çerçevesi + InitialTeb + parametre bloğu yazar
   - §3 [R0] GERÇEK DEĞER TOPLAYICI tasarımı (truth_profile JSON)
   - §4 kullanıcı API fikirleri F1–F6: değerlendirme + düzeltmeler
     (F5: deterministik yolda olasılık değil sıra-istatistiği)
   - §5 devirt %100: olasılık zinciri şeması + İTERATİF ÖĞRENME
     (god_knowledge.json kalıcı hatıra — kullanıcı fikri) + dürüst
     %100 ölçütleri
   - §6 TOP-1 EKSİK MATRİSİ M-1..M-14 (kod-düzeyinde doğrulandı) +
     "immortal" 6 adımı
   - §7 v5 iş paketleri P1–P9 (motor dosyaları + kabul ölçütleri)
   - §8 soru-cevap özeti
2. **Kod-düzeyi doğrulama** (rehber iddialarının hepsi bu oturumda
   koddan teyitli): XMM latis'te yok; SEH/VEH yok; ASLR rastgele taban
   yok (reloc VAR); LoadLibraryA ikinci-modül eşlemesi yok;
   FindWindowA/OpenProcess/WriteProcessMemory/CreateRemoteThread
   katalogda yok (yalnız VirtualAllocEx var → M-7); PEB/Ldr/ProcessParams/
   TLS gerçek ofsetlerle VAR; relocation VAR; DLL inject K9b VAR.
3. **GODMODE_MIMARI.md §15** — rehbere işaretçi.
4. **GitHub push** (PUSH.sh; token yalnız process ortamında).

## Ölçülmüş sonuç (bu oturum)
- Rehber: 16 Windows adımı × karşılık matrisi; 14 eksik maddesi; 9 iş
  paketi; 6 fikir değerlendirmesi — hepsi teyitli.
- Sistem durumu (SORU 1 cevabı): 13/13 matris hücresi koşuyor;
  gözlemlenebilir devirt 4/4 %100; kapsam %13–88 (bütçeyle açılır).
