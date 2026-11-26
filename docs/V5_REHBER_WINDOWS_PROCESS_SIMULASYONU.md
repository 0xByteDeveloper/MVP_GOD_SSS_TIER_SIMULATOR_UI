# v5 REHBERİ — GOD SSS TIER MVP'NİN ÜSTÜNDEKİ YAPI
## "WINDOWS EXE → PROCESS" %100 SİMÜLASYON — SONRAKİ GÜNCELLEMENİN KILAVUZU

> **Doküman niteliği:** Bu, bir SONRAKİ GÜNCELLEME (v5) KILAVUZUDUR — bu
> oturumda yalnız rehber + analiz + doğrulama yapıldı; **uygulama v5'te
> yaptırılacak**. Kullanıcının dediği gibi: "BU YAPIYI MD OLARAK
> KAYDEDECEKSİN, SONRAKİ GÜNCELLEMEDE BUNU YAPTIRICAM."
>
> Tarih: 26.11.2026 · Temel: v4 motoru (117/117 test, 13 hücrelik
> mimari×tür matrisi, MEGA fixpoint devirt, API MONITOR V2) + bu oturumda
> kod-düzeyinde doğrulanmış eksik analizi.

---

## 0. KULLANICI DİREKTİFİ (aynen korundu)

> "HERŞEYİ SİMÜLE EDİYOR MU WİNDOWS EXE'Yİ PROCESSE ÇEVİRİRKEN, RUNTIME
> KERNEL TARAFI SYSTEM32 DEKİ DLL LER, WİNDOWS PROCESS HAVUZUNDAN UYGUN
> KİMLİK PID, HANDLE, HANDLELER, THREADLAR, İZİNLER, NTDL YÜKLENMESİ,
> MSVC VE HANGİ DERLEYİCİYLE DERLENDİYSE GEREKLİ DLL LERİN YÜKLENMESİ,
> İAT, SECTİON, MODULE BASE – MODUL END, DİĞER MODÜLLER DAHİL, MODULUN
> ALTFONKSYONLARI (KERNEL32.LOADLIBRARYA), ENTRYPOİNT, TLSCALLBACK
> TESPİTİ (WİNDOWSUN), KERNELLE ARADAKİ BAĞ <-> DEBUG <-> STACKLARIN
> KERNELDEN Mİ İLETİLDİĞİ, STACK BAŞLANGIÇ ADRESİ TESPİTİ — WINDOWS BUNU
> NASIL YAPIYOR VE STACKI HANGİ DEĞERLERDEN BAŞLATIYOR VE HANGİ
> STACKLARI KULLANIYOR YANİ RBP, RCX, EBP, ECX, XMM0, AL, AF, AX Mİ VE
> BU STACKLARA HANGİ DEĞERLERİ VERİYOR İLK BAŞLANGIÇ STACKTAN MI
> BAŞLIYOR? TÜM YAPILARI LİSTELE ŞEMATİK ADIM ADIM."

Bu doküman: (a) Windows'un EXE→Process dönüşümünün **adım adım gerçek
şeması**, (b) bizim motordaki **karşılığı** (K0–K10 zinciri), (c) her
adımın **durumu** (var / kısmi / yok), (d) v5'te nasıl kapatılacağı.
İçindeki soruların özet cevapları §8'de; uzun cevaplar chat'te verildi.

**Durum göstergeleri:** ✔ mevcut ve ölçülmüş · ◐ kısmen var / zayıf ·
✖ yok (v5 iş paketi)

---

## 1. DÜRÜST DURUM RAPORU — "şu an sistem nasıl koşuyor, %100 mü?"

### 1.1 KOŞU — 13 hücrelik mimari × tür matrisi (v4, hepsi ölçülüyor)

| PE | mimari | kapsam% | dal-çift% | latis | çoklu | dispatcher |
|---|---|---|---|---|---|---|
| 01_hello | x64 EXE | 13.0 | — | 26 | 0 | 0 |
| 02_tls | x64 EXE | 24.0 | **100** | 114 | 30 | 1 |
| 03_packer | x64 EXE | 38.4 | **100** | 233 | 11 | 1 |
| 04_deneme | x64 EXE | 66.4 | **100** | 104 | 13 | 0 |
| 05_threads | x64 EXE | 39.5 | **100** | 159 | 12 | 1 |
| game_client | x64 EXE | **79.3** | 57.9 | 4.259 | 417 | 1 |
| 06_deneme32 | x86 EXE | 87.8 | **100** | 103 | 3 | 0 |
| 07_tls32 | x86 EXE | 25.9 | **100** | 130 | 36 | 1 |
| 08_game32 | x86 EXE | 71.6 | 55.0 | 3.880 | 421 | 1 |
| vm32 standalone | x86 DLL | 16.3 | 75.0 | 155 | 52 | 0 |
| vm32 inject | x86 DLL | 69.6 | 58.3 | 2.235 | 238 | 3 |
| vm64 standalone | x64 DLL | 15.7 | 75.0 | 143 | 49 | 0 |
| vm64 inject | x64 DLL | 74.5 | 58.3 | 2.144 | 211 | 3 |

**KOŞU MOTORU: %100 çalışır durumda.** 13/13 hücre koşuyor (x64/x86 ×
EXE/DLL × standalone/inject), 32-bit yazmaç alanları, 32-bit stdcall,
32-bit TLS, DLL EXPORT fazı dahil. **KAPSAM %100 DEĞİL** — 5/13 hücrede
dal-çift %100'e ulaştı (küçük/orta PE'lerde "gözlemlenebilir dallılık
tamamlandı"); büyük dağıtıcılı PE'lerde (game_client, 08_game32, vm
inject) kapsam %69.6–79.3 → fark TÜM BÜTÇEYLE açılıyor (yakınsama
eğrisi ölçülüyor, latis tavanı 400 bin durum, adres başına tavan ayarlı).

### 1.2 DEVİRT

- **Gözlemlenebilir dolaysız noktalar:** MEGA fixpoint 4/4 hedefte
  SABİT NOKTA buldu; çözülen nokta oranı **4/4 = %100** (vm64 3/3,
  vm32 3/3, game_client 1/1, game32 1/1) — `switch (rax)` pseudo-C'ye
  döküldü, hedefler GERÇEK COFF isimleriyle (H_DamageGoblin, DllMain…).
- **Keşif kapsamı:** %72.7–81.2. Hiç koşulmayan ölü handler, dolaysız
  nokta tabloya GİREMEZ — keşif kapsamı büyüdükçe yeni nokka/kenar
  çıkar (iteratif öğrenme, §5).
- **Net dürüst cevap:** "Her şey %100 mü?" → **Hayır.** Üç ayrı cümle:
  koşu altyapısı %100 (matris tam), gözlemlenebilir devirt %100
  (bulunan her dispatcher çözüldü), keşif kapsamı %100 DEĞİL (bütçeyle
  artan, yakınsama ölçülü). v5'in amacı üçünü birden %100'e yaklaştırmak.

---

## 2. WINDOWS'UN "EXE → PROCESS" DÖNÜŞÜMÜ — ADIM ADIM TAM ŞEMA

### 2.1 Ana zincir: 16 adım (W1–W16)

```
CreateProcessW (kernel32/kernelbase)
        │
        ▼
[W1] Dosya açılır, PE doğrulanır (DOS/PE imzası, hedef mimari x86/x64)
     → SECTION OBJECT oluşturulur (görüntü belleğe map edilebilir hâl)
        │
        ▼
[W2] NtCreateUserProcess (ntdll'den syscall) — KERNEL MODA geçilir:
     EPROCESS/KPROCESS nesnesi doğar (süreç yönetim bloğu)
        │
        ▼
[W3] Adres uzayı kurulur (MmCreateProcessAddressSpace):
     sayfa dizini kopyalanır/oluşturulur, kullanıcı bölgesi hazır
        │
        ▼
[W4] SÜREÇ HAVUZU — KİMLİK ATANIR:
     PID (CID tablosundan, 4'ün katı değerler, kapanınca geri dönüşümlü),
     TID'ler aynı uzaydan; süreç erişim belirteci (EPROCESS->Token:
     kullanıcı, gruplar, ayrıcalıklar SeDebugPrivilege gibi LUID'ler,
     bütünlük düzeyi) devralınır
        │
        ▼
[W5] EXE görüntüsü bölümlerine map edilir (section object'tan):
     .text RX, .data RW, .rsrc... — MODULE BASE = görüntü tabanı
     (tercih edilen ImageBase; çakışırsa kernel/loader yeniden konumlar),
     MODULE END = ImageBase + SizeOfImage; alta hizalı
        │
        ▼
[W6] NTDLL mutlaka yüklenir (kernel haritalar — her süreçte zorunlu).
     wow64 senaryosunda wow64 dll'leri de. SYSTEM32'nin GERİ KALANI
     (kernel32, KernelBase, ucrtbase...) kullanıcı-modu LOADER tarafından
     KnownDlls bölüm nesnelerinden (disk I/O'suz, paylaşımlı) map edilir
        │
        ▼
[W7] PEB kurulur (kernel yazar): BeingDebugged, ImageBaseAddress,
     Ldr (PEB_LDR_DATA), ProcessParameters, ProcessHeap, NtGlobalFlag,
     TLS dizisi; TEB'ler MmCreateTeb ile her thread için ayrılır
        │
        ▼
[W8] İLK THREAD kurulur (PspCreateThread → ETHREAD/KTHREAD):
     yığın reserve/commit DEĞERLERİ EXE PE BAŞLIĞINDAN gelir
     (SizeOfStackReserve/SizeOfStackCommit; MSVCöntanımlı ~1MB/4KB,
     MinGW ld ~2MB/64KB — derleyici ne yazdıysa o!), guard sayfası eklenir
        │
[W8b] İlk thread'in kullanıcı-modu başlangıcı bir APC ile yapılır:
     kernel, kullanıcı yığınına bir CONTEXT çerçevesi YAZAR ve
     RIP=KiUserApcDispatcher'a döner → LdrInitializeThunk çağrılır
     (aşağıda §2.7 — "stackler kernelden mi iletiliyor?" sorusunun cevabı)
        │
        ▼
[W9] LOADER BAŞLANGICI (ntdll!LdrpInitializeProcess):
     a) Ldr üç listesi kurulur (InLoadOrder / InMemoryOrder /
        InInitializationOrder) — ilk girdi EXE, sonra ntdll, kernel32...
     b) Static import çözümü (IAT dolgu): her DLL için graf bağımlılık
        sırasıyla DLL_PROCESS_ATTACH (DllMain) — bağımlılık alttan üste
     c) IAT (Import Address Table): her girdi çözülen gerçek adrese
        yazılır (thunk snap); delay-load tabloları İLK ÇAĞRIDA çözülür
     d) Forwarder'lar: örn. kernel32!LoadLibraryA → KernelBase!LoadLibraryAExW
        → ntdll!LdrLoadDll zinciri (modülün "altfonksiyonları" gerçekten
        başka modüle yönlenir)
     e) Yeniden konumlama (relocation): taban değiştiyse Ldr relocations
        işler (ASLR: taban rastgeleleştirilir)
     f) TLS: her modülün TLS şablonu kopyalanır, TEB->ThreadLocalStoragePointer
        kurulur; TLS CALLBACK dizisi PE TLS dizininden okunur
        (AddressOfCallBacks — sıfır sonlandırılmalı işaretçi dizisi)
        │
        ▼
[W10] EXE'NİN TLS CALLBACK'LERİ çağrılır (DLL_PROCESS_ATTACH,
      EP'DEN ÖNCE) — bizde ölçülen sıra: K7 TLS-ATTACH → K8-9 EP
        │
        ▼
[W11] GİRİŞ NOKTASI (EP): CRT başlangıcı (MSVC: __scrt_common_main_seh /
      WinMainCRTStartup; MinGW: __tmainCRTStartup) → WinMain(main)
      Argümanlar: hInstance=ImageBase (GERÇEK değer), hPrevInstance=NULL
      (belgelenmiş: hep NULL), lpCmdLine=GetCommandLine verisi,
      nShowCmd=STARTUPINFO'dan
        │
        ▼
[W12] WinMain → CreateThread'ler → oyun döngüsü → hesap girişi →
      karakter seçimi → damage(canavar_id) → ... (kullanıcı senaryosu)
        │
        ▼
[W13] ExitProcess zinciri: DLL_PROCESS_DETACH (bağımlılık ters sırada),
      TLS DLL_THREAD_DETACH/PROCESS_DETACH callback'leri, thread kapanışı
      (bizde K10 TLS-DETACH ölçülüyor)
[W14] DEBUG (istersen): DebugActiveProcess → DEBUG_OBJECT kurulur,
      WaitForDebugEvent döngüsü: CREATE_PROCESS_DEBUG_EVENT ile ilk
      thread CONTEXT'i + TEB + görüntü tabanı hata ayıklayıcıya verilir
[W15] Süreç nesnesi kapanır: PID havuza döner, handle tablosu boşalır,
      sayfa dizini yok edilir; kod sayfaları fiziğe geri
[W16] (DLL senaryosu) LoadLibraryA(dll) → LdrLoadDll → görüntü map +
      IAT + TLS + DllMain(ATTACH) → EXPORT'lar çağrılabilir
      (bizde: dllMode 2=inject K9b EXPORT fazı birebir)
```

### 2.1.1 Adım × bizim motor × durum matrisi

| Windows adımı | Bizdeki karşılık | Durum |
|---|---|---|
| W1 PE doğrulama + section | Mapper: PE parse (format/pe.cpp) + section'ları map | ✔ |
| W2 EPROCESS | rep_ süreç bloğu (process.cpp) | ✔ (mantıksal) |
| W3 adres uzayı | VMM (sim/vmm.cpp) | ✔ |
| W4 PID/TID/izin | HandleTable (handles.cpp) | ◐ PID değerleri gerçekçi değil, izin modeli yok → P2 |
| W5 modül map + base-end | Mapper + MappedImage (base=preferred) | ✔ (ASLR yok → P5) |
| W6 ntdll yüklemesi | PEB/Ldr sahte girdili (pebteb.cpp) | ◐ girdi VAR, gerçek modül gövdesi yok → P3 |
| W6b System32 geri kalanı | shadow IAT stub'ları | ◐ → P3 |
| W6c derleyici DLL'leri | — (MinGW korpus statik CRT) | ✖ dinamik CRT zinciri → P3 |
| W7 PEB/TEB | pebteb.cpp GERÇEK ofsetlerle + Ldr 3 liste + ProcessParameters + TLS dizisi | ✔ |
| W8 ilk thread yığını | stackTop−0x100 sabit + TEB StackBase/Limit | ◐ PE başlığındaki reserve/commit OKUNMUYOR → P1 |
| W8b APC çerçevesi | yok (EP doğrudan) | ✖ → P1 |
| W9 loader IAT/forwarder | shadow IAT + COFF sembolleri | ◐ forwarder zinciri yok → P3 |
| W9e relocation | Mapper::ApplyRelocsPE (delta≠0'da) | ✔ (rastgele taban yok → P5) |
| W9f TLS şablon+callback | K7 + pebteb TLS dizisi + patch_tls.py | ✔ |
| W10 EXE TLS callback | ölçüldü (02_tls, 07_tls32 testleri) | ✔ |
| W11 EP + CRT argümanları | K8-9 (RCX=RIP yönlendirme, hPrev=NULL) | ◐ gerçek argüman düzeni → P1 |
| W13 çıkış zinciri | K10 TLS-DETACH + CRT exit notu | ✔ |
| W14 debug olayları | yok (PEB BeingDebugged=0 sabit) | ✖ → P4 (debugger kanalı) |
| W16 DLL yüklemesi | dllMode 1/2 + K9b EXPORT | ✔ (LoadLibraryA ile İKİNCİ bir DLL eşleme yok → P3) |

### 2.2 SÜREÇ HAVUZU — PID, HANDLE, THREAD, İZİNLER (W4 detayı)

```
WINDOWS GERÇEK MODELİ
┌────────────────────────────────────────────────────────────────┐
│ CID (Client ID) tablosu — PID ve TID aynı havuzdan             │
│   • değerler 4'ün katı (0, 4=System, 8, 12, ... 0x1234...)     │
│   • PID 0 = System Idle Process                                 │
│   • süreç kapanınca kimlik GERİ DÖNÜŞÜMLÜ (havuz mantığı)      │
├────────────────────────────────────────────────────────────────┤
│ HANDLE tablosu (süreç başına, kernel tarafında)                 │
│   • HANDLE = girdi indeksinin kodlanmış hâli (4'e hizalı)       │
│   • her girdi: nesne işaretçisi + GRANTED ACCESS maskesi +      │
│     OBJ_INHERIT bayrağı (bInheritHandles)                       │
│   • sahte-handle'lar: GetCurrentProcess()=(HANDLE)-1,          │
│     GetCurrentThread()=(HANDLE)-2                               │
├────────────────────────────────────────────────────────────────┤
│ THREAD'lar: ETHREAD/KTHREAD (TID de CID havuzundan),            │
│   başlangıç RIP=ntdll!RtlUserThreadStart, öncelik/afinite,     │
│   suspend count, her birinin kendi TEB'i ve yığını var         │
├────────────────────────────────────────────────────────────────┤
│ İZİNLER iki katmanlıdır:                                        │
│   1) süreç erişim belirteci (token): kullanıcı SID, gruplar,    │
│      ayrıcalıklar (SeDebugPrivilege, SeShutdownPrivilege...),    │
│      bütünlük düzeyi — SeAccessCheck bu belirtece bakar          │
│   2) handle başına GRANTED ACCESS maskesi (PROCESS_VM_READ/     │
│      WRITE, PROCESS_CREATE_THREAD... OpenProcess istenen maskeyi │
│      belirteçle denetleyip girişe yazar)                         │
└────────────────────────────────────────────────────────────────┘
BİZDE: HandleTable var (referans sayımı, CloseHandle, sahte-handle'lar,
tip tabanlı nesneler: mutex/socket/thread...) → P2: değer modeli
(4'ün katı PID/TID/HANDLE, geri dönüşüm), granted-access maskesi +
belirteç denetimi (OpenProcess(PROCESS_VM_WRITE) reddi gibi DALLAR!)
```

**Önemli v5 etkisi:** izin denetimi YENİ DAL NOKTASI kaynağıdır —
`if (OpenProcess(...)==NULL)` ve `if (WriteProcessMemory(...))`
başarısızlık yolları bugün sim'de koşulamıyor (§6 M-7).

### 2.3 NTDLL + DERLEYİCİ DLL ZİNCİRİ (W6/W9 detayı)

- **NTDLL:** kernel her süreçte kendisi haritalar; sistem servisi
  diyalektiği (syscall) buradadır. Bizde: Ldr listesinde girdi var,
  gövde yok (shadow IAT üstünden sim API'ler).
- **SYSTEM32 geri kalanı:** kullanıcı-modu loader, KnownDlls bölüm
  nesnelerinden map eder (kernel32, KernelBase, user32, gdi32,
  advapi32, ucrtbase...). Yükleme arama sırası (SafeDllSearchMode):
  1) EXE dizini, 2) System32, 3) 16-bit, 4) Windows dizini, 5) CWD,
  6) PATH.
- **MSVC (dinamik /MD):** ucrtbase.dll (Universal CRT) +
  vcruntime140.dll (derleyici yardımcıları) + msvcp140.dll (C++
  kütüphanesi) + api-ms-win-crt-* iletme girdileri. MSVC (statik /MT):
  ek DLL yok.
- **MinGW:** msvcrt.dll (sistem CRT'si) ya da UCRT konfigürasyonu;
  korpusumuz MinGW + statik olduğu için şimdilik tek modül (bu yüzden
  "derleyici DLL zinciri" bugün ölçülmüyor → P3).
- **DELAY-LOAD:** ilk çağrıda çözümlenir (DllMain'den SONRA bir dal
  noktasıdır — olasılık zinciri için ayrı sınıf).
- **v5 P3 hedefi:** `LoadLibraryA("x.dll")` sim'de GERÇEK ikinci modül
  eşlemesi olsun (mapper'tan map + IAT dolgusu + Ldr girdisi + DllMain
  ATTACH + export çözümü) — "modulun altfonksiyonları" maddesinin tam
  karşılığı (bugün: apishim'de LoadLibraryA yok, katalogda da yok).

### 2.4 IAT / SECTION / MODULE BASE–END / FORK ZİNCİRİ

- **IAT:** import deseni → İAT hücresi gerçek adrese yazılır ("thunk
  snap"). Bizde: shadow IAT bölgesi + stub (ret) + DispatchApi —
  çözümleme kanalı birebir aynı fikir; ama tablo görüntü İÇİNDE değil
  (shadow'da) → P3'te İAT hücreleri görüntü içine gerçek değerle
  yazılacak (devirt kalitesi artar: `call dword ptr [rip+IAT]` hücresi
  gerçek hedefi taşısın).
- **SECTION → koruma haritası:** .text→RX, .data→RW, .rsrc→R,
  .idata/.reloc→R — mapper biliyor; karakteristiği olmayan bölümler.
- **MODULE BASE–END:** görüntü tabanı .. +SizeOfImage; Ldr girdisi
  DllBase/SizeOfImage taşır — bizde LdrModuleInfo aynı alanları
  tutuyor (✔ ölçülü).
- **FORWARDER (altfonksiyon zinciri):** kernel32!LoadLibraryA aslında
  KernelBase!LoadLibraryAExW'ye, o da ntdll!LdrLoadDll'a yönlenir;
  kernel32 çoğu API'de ince bir iletme kabuğudur. v5: forwarder
  çözümü (export tablosunda isim→"dll.func" iletmesi) — API MONITOR
  çağrı grafiğine "gerçek nihai ev sahibi modül" sütunu ekler.

### 2.5 ENTRYPOINT + TLS CALLBACK TESPİTİ (W10 detayı)

- PE optional header `AddressOfEntryPoint` (RVA) → mutlak EP.
- TLS dizini `AddressOfCallBacks` → sıfır sonlandırmalı işaretçi
  dizisi. **Çağrı sırası (Windows):** statik DLL'lerin
  DLL_PROCESS_ATTACH'i bağımlılık sırasıyla → EXE'nin TLS
  callback'leri (DLL_PROCESS_ATTACH) → **EP**. Thread doğuşlarında
  DLL_THREAD_ATTACH (TLS callback + DllMain), çıkışta DETACH (ters
  sırada).
- Bizde: K7 fazı EP'den önce ATTACH callback'leri koşuyor (02_tls ve
  07_tls32 testleriyle ölçülü); thread doğumu/ölümünde ATTACH/DETACH
  scheduler'da (05_threads). Per-DLL "DllMain mi önce, TLS callback
  mi" inceliği → R0 profiliyle tablolaştırılacak (sürüm bağımlıdır).

### 2.6 STACK BAŞLANGIÇ ADRESİ + İLK DEĞERLER (kullanıcının ana sorusu)

**Windows yığını nasıl başlatır — adım adım:**

1. **İLK (ana) thread yığını KERNEL tarafından kurulur** (sonraki
   thread'lerde CreateThread kullanıcı modunda VirtualAlloc ile
   ayırır — bu ayrım "ilk başlangıç stack'tan mı başlıyor?" sorusunun
   cevabıdır: **ana thread yığını süreç kurulumunun parçasıdır,
   kernel yerleştirir**; taban adresi rastgeleleştirilmiş üst bölgede
   (x64 tipik 0x7FF...'ler civarı, sürüm bağımlı)).
2. **Boyutlar PE başlığından:** SizeOfStackReserve (MSVC ~1MB,
   MinGW ~2MB) / SizeOfStackCommit — kernel reserve eder, commit
   kısmı kullanılabilir yapar, alta guard page koyar.
3. **TEB alanları:** x64: TEB+0x08 StackBase (taban, en yüksek adres),
   TEB+0x10 StackLimit (commit sınırı), DeallocationStack (reserve
   sınırı); x86: +0x04/+0x08 (bizde pebteb.cpp bu gerçek ofsetleri
   yazıyor — ✔).
4. **İlk yığın içeriği (yukarıdan aşağı):** ortam dizgileri (env
   block), komut satırı, RTL_USER_PROCESS_PARAMETERS alanları (sürüm
   bağımlı yerleşim; PEB->ProcessParameters gösterir); onun altında
   APC çerçevesi (yalnız ilk thread — §2.7); sonra kullanıcı-modu
   çağrı zincirinin çerçeveleri.
5. **RIP zinciri:** RtlUserThreadStart → (__RtlUserThreadStart) →
   CRT başlangıcı → WinMain. Yani **EP anında RSP, ntdll çerçevesine
   dönüş adresi taşır** ve x64'te RSP%16==8'dir (çagrı hizası).
6. **Yazmaç ilk değerleri — RESMİ SÖZLEŞME (Raymond Chen/MSDN):**
   *"Girişte tanımlı TEK yazmaç stack pointer'dır; gerileri uygulama
   detayıdır ve sürümlerle değişebilir."* Pratik gözlem tablosu
   (sürüme göre değişebilir — kanıt: R0 toplayıcı):
   - RSP: tanımlı (16 bayt hizalı, dönüş adresi üzerinde)
   - RCX/RDX: thread başlangıç parametreleri (RtlUserThreadStart:
     RCX=start adresi, RDX=parametre) — EP'de CRT kalıntıları
   - RAX/RBX/RBP/RSI/RDI/R10–R15, XMM0–15: "tanımsız" (pratikte
     loader kalıntısı/sıfır); **yanlış bilinen:** RBP'i Windows
     "çerçeve işaretçisi" olarak AYARLAMAZ — derleyicinin tercihi
   - EFLAGS: tipik 0x202 (IF=1 + rezerve bit) — bizim latis ölçümleri
     koşu sırasında 0x17 gibi değerler görüyor (komutların sonucu)
7. **"RBP, RCX, EBP, ECX, XMM0, AL, AF, AX" DÜZELTMESİ (kullanıcı
   istedi):** bunlar üç ayrı ailedir, hepsi "stack" DEĞİL:
   - **Yazmaçlar:** RBP/RCX/EBP/ECX/XMM0 (RBP=64-bit, EBP=alt 32 bit'i;
     RCX/ECX aynı; XMM0 kayan nokta/SIMD yazmacı — argüman geçişinde
     kullanılır)
   - **Alt yazmaçlar:** AL=RAX'ın alt 8 biti, AX=alt 16 biti
   - **Bayraklar:** AF, CF, ZF... EFLAGS yazmacının BİTLERİDİR,
     ayrı bir "stack" değil
   - "Stack" yalnızca bellekteki yığıttır (RSP burayı gösterir);
     Windows yığına şunları yazar: dönüş adresleri, APC CONTEXT
     çerçevesi, parametre bloğu (§2.7'de listeli).
   - v5'te latis ayrıca **XMM0–15'i** de duruma katacak (bugün GPR16 +
     EFLAGS + yığın penceresi var; XMM yok → M-3).

### 2.7 KERNEL ↔ DEBUG ↔ STACK İLİŞKİSİ (merak sorusu — dürüst cevap)

**"Stackler kernelden mi iletiliyor?" → KISMEN, EVET, ama yalnız İLK andan:**

1. **Kernel'in kullanıcı yığıtına YAZDIIKLARI (yalnız kurulum anında):**
   - İlk thread için **APC çerçevesi**: KiInitializeUserApc, yığın üstüne
     bir CONTEXT yapısı + KiUserApcDispatcher çerçevesi kurar; RIP'i
     oraya çevirir. Süreç ilk nefesinde bu kernel-yazısı çerçeveyle
     kullanıcı moduna döner (LdrInitializeThunk çağrılır).
   - **InitialTeb/TEB alanları**: StackBase/StackLimit/dealloc bilgisi.
   - **Parametre/ortam dizgileri** ilk yığın bölgesine yazılır.
2. **Onun ardından yığın tamamen kullanıcı-modundur:** ntdll (loader),
   CRT, program çerçeveleri... Kernel bir daha "stack iletmez";
   istisnai durumlar için KULLANICI MODUNDA istisna dağıtımı
   (KiUserExceptionDispatcher) yine aynı yığını kullanır — v5'te SEH/VEH
   simülasyonu bunun karşılığı (M-6).
3. **DEBUG ilişkisi:** kernel yığını hata ayıklayıcıya "iletmek"
   yerine, DEBUG_OBJECT üzerinden OLAY verir (CREATE_PROCESS_DEBUG_
   EVENT: görüntü tabanı + ilk thread'in context'i + TEB'i handle'larla
   görünür kılır). WaitForDebugEvent/ContinueDebugEvent döngüsü
   hata ayıklayıcının çekirdeği. Bizde bu kanal yok → **P4: sim
   debugger kanalı** (BeingDebugged=1 profili, OutputDebugStringA sim,
   IsDebuggerPresent dallarını koşulatabilen "anti-debug koşu modu" —
   packer'lar için kritik).

---

## 3. [R0] GERÇEK DEĞER TOPLAYICI — "Windows'un vereceği gerçek değerler"

v5'in temel taşı (HARDCOREMEGA direktifi): **folklor değil, ÖLÇÜM.**

**Yapı:** build_pe_corpus.sh'e `r0_dump` hedefi eklenir — CRT'siz
(entry=dump fonksiyonu, /NODEFAULTLIB) iki mini exe (x64 + x86):

1. EP anında tüm GPR16 + EFLAGS + XMM0–15 + RSP hizasını döker
2. TEB/PEB seçili alanlarını (BeingDebugged, NtGlobalFlag, Ldr,
   ProcessParameters, StackBase/Limit/DeallocationStack) döker
3. İlk yığın penceresini (parametre bloğu + ortam) döker
4. İlk handle değerlerini (stdout=4/8 gibi), GetCommandLine/
   GetStartupInfo dönüşlerini, TLS callback sırasını kaydeder
5. Hepsi `truth_profile_{x64,x86}.json` olarak çıkar

**Kullanım:** kullanıcı bunu GERÇEK Windows'unda koşar → JSON sim'e
yüklenir → sim'in ilk durumu Windows'un GERÇEK değerleriyle kurulur
(bugünkü sabit stackTop−0x100 + sıfır PEB-lite yerine). Koşulamayan
hedef makinada: sürüm-etiketli yerleşik profil (win10-x64, win11-x64…).
Bu, devirt'in "adım atamadığın yerde olasılık zinciri" fikrinin
İLK adımını daraltır: ilk durum artık gerçek.

---

## 4. API TAHMİN KATMANI — KULLANICI FİKİRLERİNİN DEĞERLENDİRMESİ

Kullanıcının senaryosu (aynen): *"deneme.exe açıldığında game.exe'yi
FindWindowA ile bulur, PID'ini alır, OpenProcess yapar, WriteProcess-
Memory ile 0xMermi adresine sınırsız mermi yazar."* → **bu senaryo
bugün koşulamaz** (FindWindowA/OpenProcess/WriteProcessMemory ne
katalogda ne sim'de → M-7). Fikirlerin değerlendirmesi:

| # | Fikir (özet) | Değerlendirme | v5 paketi |
|---|---|---|---|
| F1 | "Olasılık koşu modu: FindWindowA true/false dönerse İKİ dalı da gez" | **DOĞRU ve güçlü.** Genelleştirme: recv 4-sınıfı gibi her API için DÖNÜŞ SINIFI alfabesi (FindWindowA: buldu/bulamadı; OpenProcess: handle/NULL/access-denied; WriteProcessMemory: ok/hata; GetTickCount: çift/tek zaten var…) | P6 API dönüş sınıfları |
| F2 | "Akıllı dallanma ayarı — yol seçip ilerle" | Doğru; MEGA'daki hiQ/loQ öncelik kuyruğunun geneliştirilmesi: politika seçici (BFS/derinlik-öncelik/kapsam-güdümlü/en-görülmemiş-dal) | P6 (aynı motor) |
| F3 | "XXX900 ile XXX400 arasında bağ var mı; XXX900 tetiklenirse hangi API'ler koşar, XXX400'e ulaşırsa sonuna kadar listele" | **DOĞRU — yeni yetenek: KORİDOR KOŞUSU.** İki fonksiyon arası yönlü ulaşılabilirlik + API zaman çizelgesi; ulaşılamazsa "olasılık zinciri girdi sınıflarıyla zorla dallandır" | P7 koridor motoru |
| F4 | "XXX327 için: (1) çağıracağı API'ler, (2) çağıranların çağırdığı API'ler, (3) dolaysız (call eax/[ebp+88h]) yolla ulaşanların API'leri" | **DOĞRU — ÜÇLÜ SORGU.** (1) ileri API kapanışı (statik + latis çözümlü dolaysızlar); (2) geri dilim (xref + izden caller grafı); (3) devirt verisiyle dolaysız kenar ekleme | P8 sorgu uçları |
| F5 | "Hangisi önce tetiklenir olasılığı (XXX900 mü XXX400 mü önce)" | Düzeltme: deterministik tek-yolda sıra DETERMİNİSTTİR (olasılık yoktur); olasılık yalnız (a) girdi sınıfı/koşut thread farklılıklarında, (b) keşif tamamlanmadığında "henüz hangi yol önce görüldü" istatistiğinde anlam kazanır → v5 "tetiklenme sırası tekrar sayacı" olarak eklenir (tur istatistiğinden ölçülür) | P7 istatistik |
| F6 | "Binlerce olasılık var" | Doğru — patlama yönetimi şart: görev imzası dedup (var), durum tavanı (var), kapsam-güdümlü seçim (P6) + zaman/mem bütçesi | P6 |

**Bir düzeltme daha (klasik izleyici hakkında):** gerçek API Monitor
V2 süreç AÇAR ve yalnız GEÇMİŞİ loglar — gelecek görmez. Bizim M1
öngörü + M2 sıralı gözlem + F1 olasılık koşusu birlikte "açılmadan
gelecek API akışı" verir; bu kombinasyonun izleyicide karşılığı yok.

---

## 5. DEVİRT %100 — OLASILIK ZİNCİRİ + İTERATİF ÖĞRENME

### 5.1 Zincir şeması (HARDCOREMEGA tam formu)

```
[R0] gerçek ilk durum (Windows profilinden)
  ↓
[girdi sınıfları] natural + keys:W/A/S/D/T + keys:NULL +
  recv:EMPTY/ERROR/SHORT/FULL + tick:odd  (MEGA'da VAR)
  + [P6] API DÖNÜŞ SINIFLARI (FindWindowA±, OpenProcess±, …)
  + [P2] İZNİN denetim dalları (access denied yolları)
  ↓
[tur çevrimi + SABİT NOKTA] (MEGA'da VAR)
  ↓
[devirt çözümü] key→handler tabloları + pseudo-C (VAR)
  ↓
[P9] KALICI BİLGİ TABANI: lattice + dispatcher + kenar kümesi
  tur'lar ARASI ve koşular ARASI taşınır → İTERATİF ÖĞRENME
  (kullanıcı fikri: "damage'i taradın → karaktereGiris'i tara →
  yeniden muhakeme; veri arttıkça besledikçe %100'e")
```

**İteratif öğrenmenin motorda bugünkü hâli:** MEGA fixpoint tek koşu
içinde öğrenir (tur→tur bilgi). Eksik olan: koşudan koşuya KALICI
hatıra → `god_knowledge.json`: dispatcher tabloları, latis özetleri,
çözülmüş dolaysız kenarlar, API kapanışları. Yeni PE analizinde: aynı
imzalı yapılar (ör. aynı VM kabuğu ailesi) önceden beslenir; yeni
koşu "boş latis"le değil "öğrenmiş latis"le başlar. Kabul ölçütü:
aynı PE'de tur sayısı düşmeli veya kapsam aynı turda artmalı.

### 5.2 "%100" ölçütü (dürüst matematik)

- **Gözlemlenebilir devirt %100:** bulunan her dolaysız nokta çözüldü
  (bugün 4/4) — bu ölçüt tutuyor.
- **Keşif kapsamı %100:** "statik olarak var olan her dolaysız nokta
  EN AZ BİR yol tarafından görüldü" — CAPSTONE statik taramasıyla
  `call reg/mem` siteleri sayılır, koşularda görülen sitelerle
  fark alınır (v5 raporuna "statik dolaysız nokta / görülen / çözülen"
  üçlüsü eklenir — bugün "görülen/çözülen" ikilisi var).
- **Dal-yön %100:** her jcc'nin iki yönü (küçük PE'lerde tamamlanmış).
- "Tüm sonsuz yollar %100" ölçülemez (halting) — yerine doygunluk +
  yakınsama raporu (bu dürüst çerçeve v3'ten beri raporlanıyor).

---

## 6. TOP-1 "IMMORTAL GOD MODE" — EKSİK ANALİZ MATRİSİ

**Mevcut yapıda ne eksik (bu oturumda kod-düzeyinde doğrulandı):**

| # | Eksik | Bugünkü hâl | v5 planı | Not |
|---|---|---|---|---|
| M-1 | İlk durum gerçekçiliği | stackTop−0x100 sabit, PEB-lite boş | P1 + R0 profili | EP argüman düzeni (hInstance vb.) |
| M-2 | PE yığın başlığından reserve/commit okuma | sabit stackSize | P1 | guard page sim |
| M-3 | XMM0–15 latis durumu | yok (GPR+EFLAGS+yığın var) | P1 | SIMD dallarını da tekille |
| M-4 | PID/TID/HANDLE değer modeli | artımlı ama gerçekçi değil | P2 | 4'ün katı, geri dönüşüm |
| M-5 | İzin/belirteç modeli | yok | P2 | access-denied DALLARI |
| M-6 | SEH/VEH istisna simülasyonu | yok (geçersiz erişim = dur) | P4 | packer'lar istisna ile açılır! 03_packer %100 dal-çift ama istisna yolu koşulamıyor |
| M-7 | ÇOK-SÜREÇ dünyası + süreçler-arası API'ler | yok (FindWindowA/OpenProcess/WriteProcessMemory/CreateRemoteThread katalogda YOK — sadece VirtualAllocEx var) | P3 | kullanıcının senaryosunun ta kendisi |
| M-8 | LoadLibraryA ile ikinci modül eşleme | yok (dllMode yalnız hedef PE'yi koşar) | P3 | + delay-load + forwarder |
| M-9 | Debugger kanalı (BeingDebugged=1 profili, DebugActiveProcess sim) | yok (BeingDebugged=0 sabit) | P4 | anti-debug dalları |
| M-10 | ASLR taban rastgeleliği | preferred taban + reloc VAR ama taban hep preferred | P5 | reloc yolu da ölçülsün |
| M-11 | Kalıcı öğrenme (koşular-arası) | yok (fixpoint koşu-içi) | P9 | god_knowledge.json |
| M-12 | API dönüş sınıfı alfabesi | yalnız recv/WASD/tick | P6 | F1 fikri |
| M-13 | Koridor + üçlü sorgu (F3/F4) | yok | P7/P8 | fonksiyon↔API künyesi |
| M-14 | Devirt pseudo-C → tam fonksiyon kurtarma | switch iskeleti var | (v6 — GODMODE §8 round-trip) | decompiler birleşimi |

**"Ne yaparsak IMMORTAL oluruz?" — sıralı cevap:**

1. **R0 gerçek profil** → ilk durum Windows'un ta kendisi (P1)
2. **Çok-süreç dünyası** → deneme.exe→game.exe senaryosu koşar (P3)
3. **SEH/VEH** → packer/anti-debug sınıfı açılır (P4) — devirt'in en
   büyük gerçek-dünya engeli budur
4. **API dönüş sınıfları + izin dalları** → "binlerce olasılık"
   taranabilir hâle gelir (P2+P6)
5. **Kalıcı öğrenme** → her koşu bir önceini besler; kapsam eğrisi
   tavana oturur (P9)
6. **Koridor/sorgu katmanı** → "hangi fonksiyon hangi API'yi, hangi
   sırada, hangi olasılıkla" sorusu tek tık (P7/P8)

Buna ek: görsel (WebGUI) aynı hızda zenginleşmeli (P1–P9 her paketin
kendi panel/sütunu); testler her pakette büyür (117 → hedef 150+).

---

## 7. v5 İŞ PAKETLERİ — UYGULAMA SIRASI VE KABUL ÖLÇÜTLERİ

| Paket | Motor dosyası | İş | Kabul ölçütü (test) |
|---|---|---|---|
| **P1** | emulator.cpp (SetupStackAndPeb), simtypes | R0 profili yükleme + PE yığın başlığı okuma + guard page + ilk APC çerçevesi + XMM latis | 02_tls/01_hello EP anındaki regs=profil; XMM durumları latiste |
| **P2** | handles.cpp, process.cpp | PID/TID/HANDLE değer modeli (4'ün katı, geri dönüşüm) + granted-access + belirteç denetimi | OpenProcess(VM_WRITE) reddi dalı koşar |
| **P3** | mapper, apishim, pebteb | LoadLibraryA→gerçek ikinci modül eşleme + IAT görüntü-içi dolgu + forwarder + delay-load + dinamik CRT korpusu (ucrt) | iki-modüllü korpus PE'si IAT'i görüntü içinde; LoadLibrary dalları ölçülür |
| **P4** | emulator (istisna kanca), process | SEH/VEH sim (KiUserExceptionDispatcher eşdeğeri) + debugger profili (BeingDebugged=1) + OutputDebugStringA | 03_packer istisna yolu koşar; IsDebuggerPresent iki dalı da |
| **P5** | mapper, simconfig | ASLR taban rastgeleliği (+ high-entropy) + reloc koşusu | taban≠preferred PE koşusu reloc'li %eşit kapsam |
| **P6** | godmode/megamode | API dönüş sınıfı alfabesi (katalog tabanlı) + kapsam-güdümlü görev seçimi | FindWindowA± iki dalı da koşan korpus |
| **P7** | yeni sim/corridor.cpp | KORİDOR KOŞUSU (F3) + tetiklenme sırası istatistiği (F5) | iki-fonksiyon koridor API çizelgesi raporu |
| **P8** | traceanalyst, api.cpp | ÜÇLÜ SORGU uçları (F4): /api/apiclosure?func=…&mode=forward/backward/indirect | XXX327 tarzı sorgu 3 modda da yanıt |
| **P9** | megamode | god_knowledge.json kalıcı öğrenme + statik-dolaysıznokta raporu (5.2) | aynı PE ikinci koşuda tur↓ veya kapsam↑ |

**Sıra:** P1→P2→P3 temel gerçeklik; P4 packer'ları açar; P5 hızlı;
P6→P7→P8 tahmin katmanı; P9 en son (öncekilerin verisiyle anlamlı).
Her paket kendi kanıt koşusunu + ekran görüntüsünü `kanit/` altına
bırakır; testler `tests/test_main.cpp`'e eklenir (117 → 150+ hedef).

---

## 8. SORU–CEVAP ÖZETİ (chat'te uzun hâli verildi)

1. **Sistem %100 mü koşu+devirt?** Koşu motoru %100 (13/13 matris
   hücresi); kapsam %100 değil (%13–88 arası, bütçeyle açılır);
   gözlemlenebilir devirt %100 (4/4 dispatcher çözüldü), keşif
   kapsamı %72–81 — v5 üçünü birden tırmalar (§1, §5.2).
2. **64-bit exe'de mi denendi?** v3'te evet (yalnız x64 EXE); v4'ten
   beri HAYIR — x64+x86 × EXE+DLL × standalone+inject tam matris
   ölçülü (§1.1). Eksi: dinamik-CRT çok-modül zinciri (P3) ve
   çok-süreç (P7 senaryosu) — v5'te.
3. **Stack'i kim başlatır, hangi değerlerle?** Ana thread yığını
   kernel kurar (PE başlığındaki boyutlarla, guard sayfalı, TEB
   StackBase/Limit); kernel yığına YALNIZ kurulumda APC CONTEXT
   çerçevesi + parametre/ortam bloğu yazar; RIP zinciri
   RtlUserThreadStart→CRT→EP; resmi sözleşme "yalnız RSP tanımlı",
   gerisi uygulama detayı (R0 ile ölçülür) (§2.6–2.7).
4. **RBP/RCX/EBP/ECX/XMM0/AL/AF/AX?** Bunlar yazmaç/alt-yazmaç/bayrak
   aileleridir, "stack" değildir; yalnız RSP yığını gösterir.
   Windows bunları şöyle başlatır: RCX/RDX thread başlangıç
   parametreleri; RBP AYARLANMAZ (derleyici tercihi); AL/AX=RAX'ın
   parçaları; AF=EFLAGS'in biti (ilk değer tipik 0x202). XMM0–15
   "tanımsız" — v5'te latis XMM'i de yakalar (M-3) (§2.6.6).
5. **API fikirlerim nasıl?** F1/F2/F3/F4/F6 DOĞRU (P6–P8 paketleri);
   F5 düzeltildi: deterministik yolda "önce tetiklenme olasılığı"
   yerine sıra-istatistiği (§4).
6. **Eksik var mı, immortal ne?** 14 maddelik M-1..M-14 matrisi + 6
   adımlık yol (§6). Özet: R0 profil + çok-süreç + SEH + dönüş
   sınıfları + kalıcı öğrenme + koridor/sorgu.

---

*Bu rehberde geçen her "bugünkü hâl" iddiası bu oturumda kod
düzeyinde doğrulandı (emulator.cpp SetupStackAndPeb, handles.cpp,
pebteb.cpp, apicatalog.cpp, godmode/megamode/apimonitor.cpp,
mapper.cpp). Windows tarafındaki adımlar Windows Internels +
MSDN + pratik RE bilgisiyle yazıldı; sürüm-bağımlı incelikler R0
toplayıcıyla ölçülecek şekilde işaretlendi.*
