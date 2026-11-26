# SÜREÇ SİMÜLASYONUNUN İLERLEYİŞİ — BİREBİR ÖLÇEKLİ ŞEMA

> Bu belge, bir PE exe'nin `MVP_GOD_SSS_TIER_SIMULATION` motoruyla
> simüle edilirken **süreç olarak** nasıl doğduğunu, bellek haritasının
> gerçekte hangi adreslerde durduğunu, thread'lerin ve yığınların nasıl
> kurulduğunu, handle'ların nasıl dizildiğini ve TLS/EP sırasının nasıl
> işlediğini **tam ölçekte** (küçük bir özet değil) çizer.
> Tüm adresler motorun gerçek sabitleridir (`emulator.h`, `scheduler.h`,
> `pebteb.cpp`, `process.cpp`); örnek exe `pe/02_tls.exe` gerçek
> ölçümlerdir. x64 gösterimidir; x86 farkları ayrıca işaretlenmiştir.

---

## 1. K0–K10: süreç doğum zinciri (tam akış)

```
[K0]  BOŞ EVREN
      ┌──────────────────────────────────────────────────────────────────────┐
      │  Unicorn motoru (x86/x64)  ·  ham PE dosyası diskte                  │
      │  henüz bellek yok, thread yok, handle yok                            │
      └──────────────────────────────────────────────────────────────────────┘
                                    │
[K1-2] KERNEL ÇEKİRDEĞİ KURULUMU  (process.cpp: SetupKernel)
      ├─ PE bölümleri diskten okunur, RAW → VIRTUAL serilir (mapper.cpp)
      ├─ bellek görüntüsü:      0x140000000 … 0x140007000   (02_tls: 0x7000)
      ├─ ana thread yığını:     0x7FF000000000 - 0x100000 … 0x7FF000000000
      │        (1 MB reserve; x86'da stackTop = 0x7FF00000)
      ├─ heap:                  0x500000000000 + 16 MB        (x86: 0x52000000)
      ├─ THREAD-MAGIC alanı:    0x7FD000000000 … +0x100000   (bitiş sayfaları)
      ├─ HANDLE TABLOSU         (boş; slot yapısı bölüm 6'da)
      └─ ana thread TEB'i:      0x7FE100000000 (thread TEB alanı başı)
                                    │
[K3]  VFS KÖKÜ
      └─ "C:\" → sandbox_root/sim   (ULTRA modda → ultra_root/sim)
         exe'nin göreceği dosya sistemi buraya bağlanır
                                    │
[K4-6] LOADER (pebteb.cpp: Build)
      ├─ PEB kurulur:             TEB + 0x1000 sayfası (emulator kurulumu)
      │     PEB+0x02 BeingDebugged = 0
      │     PEB+0x10 ImageBase     = 0x140000000
      │     PEB+0x18 Ldr           → PEB_LDR_DATA
      │     PEB+0x20 ProcessParameters (boş)
      ├─ TEB doldurulur (gerçek x64 ofsetleriyle):
      │     TEB+0x00 ExceptionList      TEB+0x08 StackBase
      │     TEB+0x10 StackLimit         TEB+0x30 Self   (gs:[0x30] okur)
      │     TEB+0x40 ClientId.Pid       TEB+0x48 ClientId.Tid
      │     TEB+0x58 ThreadLocalStoragePointer   TEB+0x60 PEB
      ├─ LDR modül listesi (InMemoryOrderModuleList, 9 modül):
      │     ntdll     0x7FF800000000      kernel32  0x7FF810000000
      │     kernelbase 0x7FF820000000     user32    0x7FF830000000
      │     ws2_32    0x7FF840000000      ucrt      0x7FF850000000
      │     msvcrt    0x7FF860000000      advapi32  0x7FF870000000
      │     [exe]     0x140000000
      ├─ Shadow IAT: her import → emülatörün yerel C++ saplaması
      │     (gerçek LoadLibrary/GetProcAddress YOK)
      └─ her "DLL" için DllMain(PROCESS_ATTACH) koşar
                                    │
[K7]  TLS-ATTACH  ***  EP'DEN ÖNCE  ***
      ├─ __tls_index = 0 yazılır
      ├─ TEB→ThreadLocalStoragePointer → slot dizisi; slot[0] = TLS şablonu
      └─ TLS callback dizisi (PE TLS dizini, PE32+'ta d+24'ten okunur):
            her cb(ImageBase=0x140000000, reason=1 /*DLL_PROCESS_ATTACH*/, 0)
         02_tls gerçek verisi: 1 callback → 0x140001000 (sub_1000)
         Kanıt çıktısı: "[TLS] ATTACH — EP'den ONCE calistim (reason=1)"
                                    │
[K8-9] ENTRY POINT + KOŞU
      ├─ RIP = EP = 0x140001150 (02_tls gerçek değeri)
      ├─ RSP = 0x7FEFFFFFFF00 (= stackTop - 0x100)  ← x86: 0x7FEFFFFF00
      │     [rsp] = thread-magic sayfa adresi (dönüş sihri)
      ├─ RCX = 0x140000000 (ImageBase arg'ı)   RDX = 1 (reason)
      ├─ komut komut yürütme; API çağrıları Shadow IAT'tan yakalanır
      │     (CreateFile/WriteFile/CreateThread/Sleep/ExitProcess/...)
      ├─ kooperatif zamanlayıcı: WaitForSingleObject/quantum ile thread geçişi
      │     yeni thread → kendi yığını (1 MB) + kendi TEB'i
      │     (0x7FE100000000 alanında thread başına sayfa)
      └─ bitiş: ret → thread-magic sayfasına düşer → "temiz çıkış"
                                    │
[K8-9] BİTİŞ RAPORU
      └─ dur: EXIT · komut sayısı · API sayısı · thread/handle/vmm istatistiği
                                    │
[K10] ÇIKIŞ ZİNCİRİ  (gerçek Windows sırasıyla TERS)
      ├─ TLS-DETACH: her cb(ImageBase, reason=0 /*DLL_PROCESS_DETACH*/, 0)
      │     Kanıt: "[TLS] DETACH — cikista calistim (reason=0)"
      ├─ handle tablosu kapanır (referans sayımları düşürülür)
      └─ süreç "sonlanır": rapor + (isteğe) tam iz JSONL dışarı yazılır
```

---

## 2. Bellek haritası — birebir ölçekte (x64, 02_tls ölçüleriyle)

```
0x7FF870000000  advapi32        ┐
0x7FF860000000  msvcrt          │
0x7FF850000000  ucrt            │  sahte DLL görüntüleri (Ldr listesi)
0x7FF840000000  ws2_32          │  — sayfa olarak map edilmez, yalnız
0x7FF830000000  user32          │    LDR kaydı + Shadow IAT çözümü
0x7FF820000000  kernelbase      │
0x7FF810000000  kernel32        │
0x7FF800000000  ntdll           ┘
──────────────────────────────────────────────────────────────────────
0x7FF000000000  ANA YIĞIN TEPESİ (stackTop)
                RSP başlangıcı = 0x7FEFFFFFFF00 (stackTop-0x100)
                [0x7FEFFFFFFF00] = thread-magic dönüş adresi
                push'lar aşağı büyür ↓
0x7FEF00000000  ana yığın tabanı (stackTop - 0x100000, 1 MB)
──────────────────────────────────────────────────────────────────────
0x7FE100000000  THREAD TEB ALANI (her thread kendi TEB sayfasını alır)
                 ana thread TEB = 0x7FE100000000
                 worker TEB'leri bu alanda ardışık sayfalarda
──────────────────────────────────────────────────────────────────────
0x7FD000000000  THREAD-MAGIC ALANI (bitiş sayfaları, +0x100000)
                 CreateThread ile açılan her thread'in dönüş sihri
                 buradan bir sayfa alır
──────────────────────────────────────────────────────────────────────
0x500000000000  HEAP (16 MB; VirtualAlloc/heap imleci buradan büyür)
                 x86'da: 0x52000000 + 0x1000000
──────────────────────────────────────────────────────────────────────
0x140007000     image sonu (02_tls: SizeOfImage = 0x7000)
0x140001220       .text sonu (RVA 0x1000 + 0x220 = VA 0x140001220)
0x140001150       EP (02_tls gerçek)
0x140001000       .text başı + TLS callback hedefi (sub_1000, +325)
0x140000000     image tabanı (preferred base; reloc delta=0)
```

> Aynı haritanın iz dosyasındaki karşılığı: ilk komut
> `push rbx` @ `0x140001000` → RSP `0x7FEFFFFFFF00 → 0x7FEFFFFFFEF8`
> (iz satırı 2'de birebir görünür).

---

## 3. Ana thread yığını — kurulum ve ilk kare

```
         yüksek adres
        ┌─────────────────────────────┐ 0x7FF000000000  (stackTop)
        │  (yığın büyür ↑ yönüne —   │
        │   şimdilik kullanılmıyor)  │
        ├─────────────────────────────┤ 0x7FEFFFFFFF08
        │  (8 bayt hizalama boşluğu) │
        ├─────────────────────────────┤ 0x7FEFFFFFFF00  ← RSP (başlangıç)
        │  THREAD-MAGIC DÖNÜŞ ADRESİ │   [rsp] = 0x7FD000xxxxx sayfası
        ├─────────────────────────────┤                    │
        │  push rbx (8)              │ 02_tls             │ K8-9'da ret
        │  ...                        │ callback karesi   │ buraya düşünce
        │  mov/sub/lea ...            │ (TLS cb, EP'den   │ "temiz çıkış"
        │                             │ ÖNCE koşar)       │ olarak yorumlanır
        ├─────────────────────────────┤                    │
        │  ... EP main karesi ...     │                    ▼
        └─────────────────────────────┘ 0x7FEF00000000 (yığın tabanı)
         düşük adres

  YIĞIN OKUMA/YAZMA KURALLARI (vmm.cpp bölge defteri):
    va ∈ [stackTop-stackSize, stackTop)          → "stack:main"
    va ∈ [heapBase, heapBase+heapSize)           → "heap"
    va ∈ image + exec bölüm                      → "image:.text"
    va ∈ THREAD-MAGIC alanı                      → "thread-magic"
    else                                          → erişim uyarısı / duruş
```

## 3b. CreateThread ile yeni bir thread doğduğunda (05_threads kanıtı)

```
  [MAIN]  CreateThread(worker)  çağrısı yakalanır (Shadow IAT)
      │
      ├─ scheduler: Thread kaydı (tid, durum=READY)
      ├─ yeni yığın:  1 MB reserve — ayrı bölge
      ├─ yeni TEB:    0x7FE100000000 alanında yeni sayfa
      │     TEB+0x30 Self     = kendi TEB'i
      │     TEB+0x48 Tid      = yeni tid
      │     TEB+0x58 TLS ptr  = yeni slot dizisi (şablon kopyası)
      ├─ yığın tepesine THREAD-MAGIC sayfası (bitiş sihri)
      └─ RIP = thread fonksiyonu; RSP = yeni yığın - 0x100
      │
  [WORKER]  kendi TEB'ini gs:[0x30] üzerinden OKUR, tid'yi yazar, flag=1
      │      (gerçek Windows'taki self-TEB okuma düzeni birebir)
  [MAIN]  WaitForSingleObject(flag) → kooperatif geçiş → bayrağı görür
```

---

## 4. TEB / PEB yapısı (gerçek ofsetler — pebteb.h)

```
TEB (x64)                              PEB (x64)
┌────────────────────────────┐        ┌────────────────────────────┐
0x00  ExceptionList          │        0x02  BeingDebugged = 0     │
0x08  StackBase              │        0x10  ImageBase = 0x140000000│
0x10  StackLimit             │        0x18  Ldr ────────────────┐ │
0x18  SubSystemTib           │        0x20  ProcessParameters   │ │
0x20  FiberData / Version    │        ...                       │ │
0x30  Self (= TEB)  ◄─ gs:[0x30]      └──────────────────────────┼─┘
0x40  ClientId.Pid            │                                   ▼
0x48  ClientId.Tid            │            PEB_LDR_DATA
0x58  ThreadLocalStoragePointer│   ┌────────────────────────────────┐
0x60  ProcessEnvironmentBlock─┼──►│ InLoadOrderModuleList          │
0x68  LastErrorValue          │   │ InMemoryOrderModuleList ──► 9 │
...                           │   │   modül kaydı:                 │
└────────────────────────────┘   │   [DllBase, EntryPoint,         │
                                  │    FullDllName ("kernel32.dll"),│
  x86 farkları: 0x18 Self,        │    InMemoryOrderLinks ...]      │
  0x20 Pid, 0x24 Tid, 0x2C TLS,  └────────────────────────────────┘
  0x30 PEB, 0x34 LastError

  TLS DİZİNİ (PE TLS Directory) — PE32+ farkına dikkat:
    +0x00 StartAddressOfRawData   +0x08 EndAddressOfRawData
    +0x10 AddressOfIndex          +0x18 AddressOfCallBacks  ← x86'da +0x0C
    (eski kod her iki genişlikte +0x0C okuyordu — v9.2 düzeltmesi)
```

---

## 5. Handle tablosu — süreç "elindeki" her şey (handles.h)

```
 HANDLE DEĞERİ (kullanıcıya görünen)
        │  (indeks+nesil kodu; pseudo: -1 process, -2 thread)
        ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ SLOTS:  slot → KernelObject (tek tablo, referans sayımlı)   │
 ├─────────────────────────────────────────────────────────────┤
 │ ObjType: Process │ Thread │ File │ Event │ Mutex │ Semaphore│
 │          Socket  │ Console│ Stdin│ RegKey│ Module           │
 │                                                             │
 │ KernelObject alanları:                                      │
 │   name ("C:\sim\Users\Public\kanit.txt" / "socket:4")       │
 │   id, signaled, manualReset, ownerTid, recursion (mutex),   │
 │   semCount/semMax, waiters, sockFd (ULTRA: gerçek host fd), │
 │   virtualPeerId (sanal eş) ...                               │
 └─────────────────────────────────────────────────────────────┘
  CloseHandle → referans düşür → 0 olursa nesne yok olur
  WaitForSingleObject → kooperatif bekleme (waiters sayacı)

  02_tls gerçek ölçüm: koşu sonunda 4 canlı handle
  (std akışları + süreç); 05_threads: worker thread açılır/kapanır.
```

---

## 6. TLS → EP → DETACH: gerçek sıra ve kanıt çıktıları

```
   PE TLS callback dizisi
   [0x140001000, NULL]              (02_tls gerçek verisi)
            │
            ▼  K7 — reason=1 (DLL_PROCESS_ATTACH)
   ┌─────────────────────────────────────────────┐
   │ TLS cb karesi: RIP=0x140001000, RSP=stackTop-0x100 │
   │ RCX=0x140000000 (ImageBase), RDX=1 (reason)        │
   │ çıktı: "[TLS] ATTACH — EP'den ONCE calistim (reason=1)"│
   └─────────────────────────────────────────────┘
            │  (callback return — ret)
            ▼  K8-9
   ┌─────────────────────────────────────────────┐
   │ EP: RIP=0x140001150                          │
   │ çıktı: "[EP] simdi ENTRY POINT calisti (TLS'ten SONRA)" │
   │ (bu iki satırın SIRASI testte sabit kılınır)  │
   └─────────────────────────────────────────────┘
            │  ExitProcess yakalanır
            ▼  K10 — reason=0 (DLL_PROCESS_DETACH)
   ┌─────────────────────────────────────────────┐
   │ çıktı: "[TLS] DETACH — cikista calistim (reason=0)" │
   └─────────────────────────────────────────────┘
```

---

## 7. İz (trace) hattı — her komutta ne kaydedilir

```
JSONL satırı (gerçek örnek, 02_tls izinden):
{"t":"i","n":2,"rip":"0x140001001","sz":4,"dis":"add rsp, -0x80",
 "regs":{"rax":"0x0","rbx":"0x0","rcx":"0x140000000","rdx":"0x1",
          "rsi":"0x0","rdi":"0x0","rbp":"0x0","rsp":"0x7feffffffef0",
          "r8":"0x0","r9":"0x0", ...},
 "eflags":{"CF":0,"PF":1,"AF":0,"ZF":0,"SF":0,"TF":0,...},
 "stack":["…yığın penceresi…"], "decider":"ZF"   ← dallanma karar bayrağı}

  t:"i" komut   t:"api" API çağrısı   t:"phase" faz geçişi
  t:"thread" thread olayı   t:"vmm" bölge olayı   ...
  → kanit/trace_last.jsonl; UI İz sekmesi ve sonuclar/*.trace.jsonl
```

---

## 8. "Benim bilmediğim / modellemeyen daha derin şeyler" — dürüst liste

Bu bölüm, sorunun açıkça istediği gibi, **çerçevesinin dışında kalan ve
bu simülatörün bilmediği** derin mekanizmalardır. Bunların her biri
gerçek Windows'ta kernel/kernel-vari katmandadır; simülatör kullanıcı
modu görünümünü (user-mode ABI'yi) birebir verir, kernel içini vermez:

1. **Kernel tarafı tamamen model dışı:** KPCR/KPRCB (her çekirdeğin
   işlemci kaydı), DPC/ISR seviyeleri, IRQL yükseltme/indirgeme,
   kesme zamanlaması, öncelik matrisi + quantum tükenmesi, borrow/
   ödünç öncelik. Simülatörde karşılığı: kooperatif, deterministik
   zamanlayıcı (quantum yok — API/duruş noktalarında geçiş).
2. **Bellek yöneticisi derinliği:** PFN veritabanı, working set
   budaması, sayfa hatalarının kernel tarafı (2. şans LRU, access/
   dirty bit işlenmesi), lookaside listeler, section nesneleri.
   Simülatörde: VMM bölge defteri (taban+boy+koruma) + Unicorn bellek
   (sayfalar her zaman "hazır"; gerçek sayfa hatası yok).
3. **Object Manager:** handle'ların kernel tarafı (granted access
   maskeleri, object directory `\??\`, object header, sayısal ad
   alanı). Simülatörde: tek C++ tablo + referans sayımı.
4. **Güvenlik yığını:** token/impersonation, ACL denetimi, integrity
   level, UIPI, CFG (CFGBitmap okuması gerçek değil — GFIDS yalnız
   analiz kaynağı), VBS/Hyper-V kod bütünlüğü, kimlik doğrulama
   paketleri. Simülatör hepsini "izin var" kabul eder.
5. **Win32k / GUI tarafı:** masaüstü/istasyon nesneleri, pencere
   yöneticisi, GDI nesne tablosu, DWM kompozisyon. Console API'leri
   yakalanır (çıktı kanıtı için), pencere API'leri modellenmez.
6. **Yükleyicinin gerçek sihri:** gerçek LdrpLoadDll kilometreleri,
   SEH/unwind gerçek zinciri (simülatörde .pdata yalnız analiz
   kaynağı; x64 SEH zinciri kurulu DEĞİL), CFG indirect-call
   denetimi, delay-load thunk çözümü, SxS/manifest çözümü,
   fusion log'u.
7. **Ağ yığınının kernel tarafı:** TDI/WFP filtreleri, TCP durum
   makinesinin kernel tarafı (yeniden iletim zamanlayıcıları),
   Winsock katalogı. Simülatör: ws2_32 saplaması — sanal eş
   (virtualPeerId) veya ULTRA'da gerçek host soketi (sockFd).
   (Süreç-klon/klon-analiz sorusunun pratik olmamasının sebebi de
   buradadır: oturum durumu kernel'dedir.)
8. **Zamanlayıcı-gerçekliği olmayan her şey:** GetTickCount'ın ilerleyişi
   deterministik, thread'ler hiçbir zaman "aynı anda" koşmaz, süreç hiç
   preemption yaşamaz. Bu bir tercihtir: izler tekrar üretilebilir
   (determinizm) — gerçek sistemde bu olanak yok.
9. **PE analiz tarafının güven sınırları:** PDB'siz fonksiyon tespiti
   güven skorludur (COFF/.pdata/RSDS doğrulamasıyla çaprazlanır);
   tam-olasılıklar keşfi yol bütçesine bağlıdır (tükenmez değildir).

> Özet: **kullanıcı modu süreç görünümü birebir; kernel içi bilinçli
> olarak soyutlanmıştır.** "%100" iddiası kullanıcı modu ABI ölçeğindedir.

---

## 9. Modlar — aynı çekirdek üzerinde dört farklı koşu kılıfı

```
full     : K0→K10 tam zincir (yukarıdaki şemanın tamamı)
ultra    : K0→K10 + GERÇEK dünya etkileri:
             dry-run → [kategorili etki listesi] → KULLANICI ONAYI → uygula
             (ultra_root/sim altında gerçek dosya silme/oluşturma/yazma;
              ws2_32 → gerçek host soketi) — exe hiç açılmadan
func     : K0–K7 kurulur; RIP seçili FONKSİYONA yönlenir (EP atlanır);
           RCX/RDX/R8/R9 = arg1..4; ret → thread-magic → normal çıkış zinciri
explore  : full zincir + dal zorlama (JCC flag çevirimi) + girdi alfabesi
           (WASDT) + yol bütçesi → yol listesi, kaplama, birleşik kapsam
```

---

# v3 EKİ — GOD MODE / SSS TIER / MVP KOŞU (2026-11-26)

Base K0-K10 zinciri DEĞİŞMEDİ. Üstüne "%100 gözlemlenebilirlik" katmanı
eklendi (ayrı mod — geri dönüş güvenli). Ayrıntılı mimari:
**docs/GODMODE_MIMARI.md**.

```
                    ┌────────────────────────────────────────────────┐
                    │            GOD MODE KOŞU DÖNGÜSÜ              │
                    └────────────────────────────────────────────────┘
   görev kuyruğu: [doğal] [recv:EMPTY] [recv:ERROR] [recv:SHORT]
                  [recv:FULL] + BFS dal-çevirme görevleri (bütçeye kadar)
        │
        ▼  her görev = TAM K0-K10 koşusu (SimProcess)
   ┌───────────────────────────────────────────────────────────────┐
   │ FullTracer kancaları (dosyasız bellek-içi toplama):          │
   │  godSink      → her komutta 16 GPR+EFLAGS+yığın penceresi    │
   │  godIndirect  → jmp/call reg|mem: (durum → gerçek hedef)     │
   │  godApi       → dll!func(caller) + komut-zaman damgası       │
   └───────────────────────────────────────────────────────────────┘
        │                    │                        │
        ▼                    ▼                        ▼
  [G1] DURUM LATİSİ   [G2] DEVİRT KENARLARI    [G5] TRACE-ANALYST
  addr → {regs,flags, (site,key-reg,hedef)      API çağrı grafı,
  stack} kümesi       = key→handler TABLOSU     sıcak yığın yolları,
  (hash tekilleştir)  (anahtar saflık analizi)  anomaliler
        │                    │
        └────────┬───────────┘
                 ▼
  [G6] SKORLAR: kapsam% (dinamik/statik .text) | dal-çift% |
       çok-durumlu adres | dispatcher adayları | yakınsama eğrisi
                 │
                 ▼
  kanit/god_states.jsonl + kanit/godmode_trace.jsonl + JSON rapor
  (WebGUI ⚛ GOD paneli: latis drill-down + dispatcher tablosu)
```

## Ölçülmüş sonuç (kanıt: kanit_ciktilar_ui_v3/GODMODE_KANIT_OZETI.txt)

| PE | yol | kapsam% | dal-çift% | latis durum | çoklu | dispatcher |
|---|---|---|---|---|---|---|
| 02_tls | 10 | 24.0 | 100 | 114 | 30 | 0 |
| 03_packer | 10 | 38.4 | 100 | 233 | 11 | 0 |
| 04_deneme | 8 | 66.4 | 100 | 104 | 13 | 0 |
| 05_threads | 12 | 39.5 | 100 | 159 | 12 | 0 |
| game_client | 14 | 79.3 | 68.4 | 4.319 | 417 | 1 (jmp rax, anahtar RAX, 4 handler) |

API kapsama kataloğu: tüm korpus %100 (158 girişli tablo).
Testler: 79/79 (44 eski + 35 yeni).

---

# v4 EKİ — 32-BIT + DLL KOŞU / API MONITOR V2 / MEGA KOŞU (2026-11-26)

Base K0-K10 ve GOD MODE zinciri DEĞİŞMEDİ. Üç yeni katman eklendi.

## DLL koşu düzenleri (SimConfig.dllMode)

```
 PE bir DLL ise (IMAGE_FILE_DLL):

 [1] STANDALONE ("bir sürece inject edilmeden" — i4mconsole yolu)
     K0-2 kernel ─► K4-6 loader ─► K7 TLS(ATTACH) ─► K8-9: EP = DllMain
     argümanlar: x64  RCX=hinstDLL(ImageBase) RDX=fdwReason(1) R8=reserved
                 x86  [esp+4]=hinstDLL [esp+8]=reason [esp+12]=reserved
     DllMain ret ─► magic sayfa ─► K10 TLS(DETACH) — bitti.

 [2] INJECT (CreateRemoteThread(LoadLibraryA) sonrası akış)
     … [1] ile aynı … DllMain ret (EP-RETTI)
        └─► K9b EXPORT: export thread'i doğar (kendi yığını + TEB'i +
             magic sayfası) → PlayTurn(ctx) koşar → ret → thread ölür
        └─► K10 TLS(DETACH)
     Kanıt (11_vm64.dll + PlayTurn): "[VM] hesap girisi → karakter
     secimi → damage(monsterId=36) → GOBLIN hp -25 …" TAM KOŞTU.
```

x86-32 thread alanları (4 GB altında — 32-bit kod üstünü adresleyemez):
yığın 0x7B000000…, TEB 0x7E000000…, magic 0x7A000000… (Emulator::
InThreadMagic iki pencereyi de tanır).

## API MONITOR V2 (açmadan sıralı tespit)

```
 [M1] AÇMADAN ÖNGÖRÜ   PE import tablosu (IAT sırası)
        │              + katalog durumu (SIM/STOK/DUVAR/BILINMIYOR)
        ▼
 [M2] KOŞU GÖZLEMİ    her API olayı: (insn zamanı, caller, dll!func,
        │              4 argüman, dönüş) → SIRALI zaman çizelgesi
        ▼
 [M3] EŞLEŞME         öngörülenin % kaçı koşuldu + ölü importlar
```
Ölçüm: game_client — 14 öngörü, 981 olay, 14 benzersiz, %100 eşleşme.

## MEGA KOŞU (xHARDCOREMEGA — fixpoint devirt)

```
 tur 0: [doğal] [recv:EMPTY/ERROR/SHORT/FULL] ──────► latis + kenar topla
   │                                                      │
   │  ▼  her tur: koş → YENİ durum/hedef/kenar/kapsam ölç   │
   │  │                                                     ▼
   │  ├── [X3] dolaysız çağrıya ULAŞAN konfigürasyonların ► hiQ (öncelik)
   │  ├── [X2] olasılık zinciri sınıfları: tur 1 → keys:W/A/S/D/T + NULL
   │  │        tur 2 → tick:odd (GetTickCount paritesi)
   │  └── [X4] yeni bilgi SIFIR ise: SABİT NOKTA — öğrenme doydu, DUR
   ▼
 [X5] DEVİRT: her (site,key,hedef) → anahtar saflığı
      "call rax" ─► switch (rax) { case …: H_DamageGoblin(vm_ctx); }
      (hedefler COFF sembollerinden GERÇEK isimlerle)
 [X6] ZİNCİR: EP → hesap girişi → karakter seçimi → damage(canavar_id)
      (insn damgalı; API çağrıları + çözülmüş dolaysız çağrılar)
```

Ölçüm: vm64.dll inject — tur 2'de FIXPOINT, devirt 3/3 = %100;
game_client — tur 3'te FIXPOINT, kapsam %81.2 (GOD: 79.3), devirt 1/1.

## v4 mimari × tür matrisi (kullanıcı x1'in cevabı)

GOD MODE: 6×x64 EXE + 3×x86 EXE + x86 DLL (standalone %16.3 / inject
%69.6) + x64 DLL (standalone %15.7 / inject %74.5) — latis + dispatcher
çözümü hepsinde. Dispatcher anahtarları: x64 RAX, x86 EAX.
