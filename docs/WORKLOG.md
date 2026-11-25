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
