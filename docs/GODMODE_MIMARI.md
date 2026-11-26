# GOD MODE — SSS TIER — MVP KOŞU
## Mimari ve Ölçülmüş Kanıt Verileri (v3, 2026-11-26)

> **Kullanıcı tezi (motivasyon):**
> "Doğru stack HER addressten geçerse devirt için elimizde her şey olur:
> disassembly, register, flag — ve sadece o anlık değil, tüm yapının TÜM
> yollarından gerçeği geçiririz. İnternetten gelen yanıt bile ECX/EBP veya
> RTTI adresi stack'e yazmaz — yalnız VERİ döner."

Bu doküman GOD MODE'un mimarisini anlatır ve **gerçek koşulardan ölçülmüş**
sayılarla kanıtlar. BASE koşu yapısı (full/ultra/func/explore) **hiç
değişmedi** — GOD MODE ek bir seçenektir; hata yaparsanız eski moda
sığınarak güvenle devam edebilirsiniz.

---

## 1. Neden GOD MODE ayrı bir seçenek?

| | BASE (full/ultra/func/explore) | GOD MODE |
|---|---|---|
| Amaç | tek koşu / tek davranış | **%100 gözlemlenebilirlik** (kaplama doygunluğu) |
| Yol sayısı | 1 (explore: bütçeli BFS) | doğal + girdi sınıfları + dal çevirimleri |
| Kayıt | iz JSONL (isteğe bağlı) | **durum latisi** (her adreste tüm yollar) + dolaysız dal çiftleri |
| Devirt verisi | yok | **key→handler tablosu** (somut kenar kümesi) |
| Maliyet | saniyeler | yol başına bir tam K0-K10 koşusu (bütçeli) |
| Risk | — | GOD hata yaparsa BASE'e dön (radyo düğmesi) |

---

## 2. Motor katmanı — 6 bileşen

```
engine/sim/godmode.cpp        [G1] durum latisi + [G2] dolaysız dal kaydı
                              [G3] girdi sınıfı alfabesi + [G4] yakınsama
                              [G6] devirt hazırlık skoru
engine/sim/traceanalyst.cpp   [A1-A5] izi OKUYAN katman (JSONL analiz)
engine/sim/apicatalog.cpp     [C] 158 girişli API korpusu + kapsam raporu
engine/sim/trace2.cpp         godSink/godIndirect/godApi kancaları
engine/sim/process.cpp        SetGodHooks() + recvClass köprüsü
engine/sim/winsock.cpp        recv yanıt sınıfı zorlaması (EMPTY/ERROR/SHORT/FULL)
```

### [G1] Durum Latisi (state lattice)

Her komut çalışmadan ÖNCE şu görüntü yakalanır (dosyaya yazmadan, bellekte):

- 16 GPR (rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, r8-r15)
- EFLAGS (tam bayrak sözcüğü)
- Yığın penceresi [rsp .. rsp+0x28] — dönüş adresleri dahil

Aynı durum (regs+flags FNV-1a hash'i) tekilleştirilir; adres başına tavan
(öntanımlı 24, yapılandırılabilir) ve toplam durum tavanı (400.000) vardır.
**Sonuç: `lattice[addr] = [durum1, durum2, ...]` — "bu adreste tarihte hangi
register/flag/yığın kombinasyonları görüldü" kümesi.**

### [G2] Dolaysız Dal Kaydı (devirt altın madeni)

`jmp reg` / `call reg|mem` komutları (VM dispatcher deseni) için:
- sıçrama ANINDAKİ tam register durumu (anahtar adayı)
- GERÇEK hedef (sonraki komut adresinden çözülür)

Yani `(anahtar-değer → handler-adresi)` ÇİFTLERİ. Anahtar register
bulma: her register için değer→hedef saflık oranı ölçülür; %100 saf
eşleme veren register "anahtar" ilan edilir. Bu, devirtualizasyonun
somut veri tabanıdır: dispatcher'ın seçim mantığı artık bir tablodur.

### [G3] Girdi Sınıfı Alfabeleri

Dünya, programa yalnız şu kanallardan VERİ sokabilir (yazmaç/yığına
YAZMAZ — kullanıcı tezinin teknik ifadesi):

| Sınıf | Kanal | Değer |
|---|---|---|
| `natural` | — | sim'in doğal deterministik akışı |
| `keys:WASDT` | GetAsyncKeyState | yol indeksine göre tuş beslemesi |
| `recv:EMPTY` | recv | 0 bayt (karşı taraf sessiz) |
| `recv:ERROR` | recv | SOCKET_ERROR / WSAECONNRESET |
| `recv:SHORT` | recv | 8 bayt kesik yanıt |
| `recv:FULL` | recv | tamponu dolduran desenli yanıt |

Her sınıf için koşu yenilenir → kapsam birleşimi büyür.

### [G4] Yakınsama Eğrisi

yol → kümülatif birleşik kapsam dizisi. Doygunluk (yeni dal noktası
kalmaması) görülebilir; ölçüt: statik adres × dal yönü × girdi sınıfı.

### [G5] Trace-Analyst (izi OKUYAN katman)

"Analizde iz ÜRETMEK yetmez, izi OKUMAK gerekir":

- [A1] API çağrı grafı: `caller VA → dll!func` kenarları (sayı + ilk/son
  komut zaman damgası)
- [A2] API histogramı (en çok çağrılanlar)
- [A3] top-N SICAK YIĞIN YOLU: ret-adres zincirlerinin frekansı (rsp
  düşüş/artış modelinden çağrı zinciri yeniden kurulur)
- [A4] anomali taraması (hata notları, geçersiz erişimler)
- [A5] her olayın komut sırası = kronoloji

### [G6] Devirt Hazırlık Skoru

- `coveragePct` = birleşik dinamik kapsam ÷ statik .text adresi
  (doğrusal capstone taramasıyla ölçülür)
- `branchBothPct` = iki yönü de görülen dal noktası oranı (%100 = her
  dalın KEŞFEDİLMEMİŞ yönü kalmadı)
- `addrsMultiState` = 2+ farklı durum gören adres (devirt veri zenginliği)
- `dispatchers[]` = aday tablo (site, hedefler, durum sayısı, anahtar
  register, key→handler satırları)

---

## 3. Ölçülmüş kanıt — gerçek koşu verileri (bu oturum)

Test korpusu (MinGW -O2, x64): 01_hello, 02_tls, 03_packer,
04_deneme, 05_threads, game_client (winsock'lu oyun istemcisi).

| PE | yol | kapsam % | dal-çift % | latis | çok-durumlu | dispatcher |
|---|---|---|---|---|---|---|
| 01_hello | 5 | 13.0 | — (dal yok) | 26 durum | 0 | 0 |
| 02_tls | 10 | 24.0 | **100** | 114 durum | 30 | 0 |
| 03_packer | 10 | 38.4 | **100** | 297 durum | 11 | 0 |
| 04_deneme | 8 | 66.4 | **100** | 112 durum | 12 | 0 |
| 05_threads | 12 | 39.5 | **100** | 159 durum | 12 | 0 |
| game_client | 14 | **79.3** | 68.4 | **4.319 durum** | **417** | **1** |

WebGUI tarayıcı koşusu (aynı game_client): 20 yol, **%81.2 kapsam,
6.416 durum, 599 adres latisi, 1 dispatcher.**

### Devirt koridoru — game_client'ten GERÇEK çıktı

```
dispatcher adayı: 0x140001240  (jmp rax)
  hedef sayısı: 4 | benzersiz durum: 8 | ANAHTAR: rax
  rax=0x140001248 -> 0x140001248
  rax=0x140001308 -> 0x140001308
  rax=0x140001390 -> 0x140001390
  rax=0x1400014C0 -> 0x1400014C0
```

Durum latisi drill-down (aynı adresten, `/api/god/states?addr=0x140001240`):

```
yol0 #469:  rax=0x140001390 ... eflags=0x17 [rsp]=0x0
yol0 #793:  rax=0x1400014C0 ... eflags=0x17 [rsp]=0x0
yol0 #1217: rax=0x1400014C0 ... eflags=0x17 [rsp]=0x0
```

Yani: iletinin türüne göre rax farklı handler adreslerini taşıyor —
dispatcher seçim mantığı **ölçülmüş bir tabloya** dönüştü. Bu tablo
devirtualizer'ın girdisidir: (anahtar-değeri → handler) kenar kümesi.

### Trace-Analyst — game_client ana yol izinden

```
0x00014000113A -> KERNEL32.dll!WriteFile   x32 [insn ...]
0x000140001119 -> KERNEL32.dll!lstrlenA    x32
0x000140001037 -> KERNEL32.dll!WriteFile   x19
... 58 kenar, 327 API olayı, 5.025 komut
```

### API kapsama kataloğu (gerçek)

`/api/apicatalog` → game_client: **14 API / 2 dll — %100 kapsam**
(SIM 13, STOK 1, DUVAR 0, BİLİNMİYOR 0; katalog 158 girişli).
01_hello: 4/4 import SIM — %100.

---

## 4. "%100 simülasyona doğru" dürüst ölçüm çerçevesi

Halting problemi nedeniyle "tüm sonsuz yollar" ölçülemez. GOD MODE'un
ölçüt kümesi (hepsi raporlanır):

1. **statik kapsam** — .text'in yüzde kaç adresi koşularda görüldü
2. **dal-yön kapsamı** — dal noktalarının yüzde kaçında İKİ yön de görüldü
3. **girdi sınıfı kapsamı** — 6 sınıfın hepsi tarandı mı
4. **latis doygunluğu** — toplam durum tavanına ulaşılmadıysa keşif
   devam edebilir (bütçe artır → yeniden koş)
5. **yakınsama** — son yollar yeni adres getirmiyorsa doygunluk

Bu çerçevede 02_tls/03_packer/04_deneme/05_threads **dal-yön
kapsamı %100**'e ulaştı: bu korpuslarda "gözlemlenebilir dallılık"
tamamlandı. game_client %79.3 kapsam / %68.4 dal-çift: kalan fark
bütçeyle açılır (yol bütçesini artırın — yakınsama eğrisi neyin
getirdiğini gösterir).

## 5. Kalıcı doğru davranış garantisi

- BASE mod kod yollarına `if (mode=="god")` blokları dışında
  **tek satır dokunulmadı** (kancalar opsiyonel — boşsa eski davranış
  bit-bitiye aynı; T7 bunu ayrı format olarak doğrular).
- 44 eski test aynen geçiyor + 35 yeni test (toplam **79/79**).

## 6. API uçları (v3)

| uç | iş |
|---|---|
| `POST /api/simulate {mode:"god"}` | GOD MODE koşusu (budget, godStatesPerAddr, godRecvClasses) |
| `GET /api/god/states` | latis özeti: en çok durumlu 40 adres |
| `GET /api/god/states?addr=0x..&limit=8` | adresin durum satırları (regs/flags/yığın) |
| `GET /api/traceanalyst?path=kanit/trace_last.jsonl` | izi oku: graf + sıcak yol + anomali |
| `GET /api/apicatalog` | 158'lik katalog + yüklü PE kapsam raporu |

Kanıt dosyaları: `kanit/god_states.jsonl` (latis), `kanit/godmode_trace.jsonl`
(ana yol izi).

## 7. WebGUI

- Mod paneline **GOD MOD — SSS TIER — MVP KOŞU** radyosu + ayarlar
  (recv sınıfı aç/kapa, adres-başına-durum tavanı)
- Sağ panelde yeni **GOD** sekmesi: girdi sınıfları, yakınsama
  mini-grafı, dispatcher tablosu (key→handler satırları), Trace-Analyst
  özeti, durum latisi drill-down (tıkla → tam register dökümü)
- **API KATALOĞU** düğmesi: kapsam + eksik listesi
- BASE modların tüm görünümleri değişmedi

## 8. Sonraki adımlar (bu mimarinin üzerine)

1. **Dispatcher tablosu → CFG yeniden yazımı**: key→handler kenarlarını
   doğrudan devirtualized pseudo-C'ye çeviren pass (decompiler repo'su
   ile birleşir)
2. **Round-trip koridoru**: 10 mini fonksiyon → pseudocode → derle →
   Unicorn difftest (analiz metnindeki öneri; decompiler tarafında)
3. **Latis sembolik türev**: aynı adresin farklı durumlarından
   fark-register analizi → "bu register kim tarafından yazılıyor"
   dataflow kanıtı
4. **API kataloğu büyütme**: 158 → 300+ (oyun dll'leri: d3d9/dinput8)

---

# v4 EKİ — 2026-11-26 — 32-BIT + DLL / API MONITOR V2 / MEGA KOŞU

> **Kullanıcı direktifleri (aynen):**
> x1) "bu başarı yüzdesi (ve testler) sadece 64 bit exe de mi denendi?
>      32 bit ve 64 bit de yapıldı mı, exe, dll'lerde? … x bir process'e
>      inject LoadLibraryA ile yüklenirse ne olacağı simüle edilir ama bir
>      sürece inject edilmeden de analiz edilebilmeli."
> xHARDCORE) "API MONITOR V2 deki gibi yapı ekle — açmadan hangi
>      apilerin kullanılacağını SIRAYLA tespit edebilsin KOŞU sayesinde."
> xHARDCOREMEGA) "DEVİRTİ ARTIK %100'E YAKIN KOŞABİLELİM… ADIM
>      ATAMADIĞIN YERDE OLASILIKLAR ZİNCİRİNDEN YÜRÜME… WinMain → hesap
>      girişi → karakter seçimi → damage(canavar_id)… call eax /
>      call dword ptr [ebp+88h]'ları çözüp call DamageFonksiyonPointeri
>      şeklinde görmek olay… eldeki veriler arttıkça beslendikçe öğrenme."
> + "YAPIDAKİ HERŞEYİ ENİYİLEŞTİR"

## 9. x1 cevabı — mimari × tür matrisi (artık HEPSİ ölçülüyor)

**v3'te dürüst cevap: evet, yalnız x64 EXE'lerde ölçülmüştü.** Korpusun
tek 32-bit PE'si (test32.exe) yalnız PDB testinde kullanılıyordu ve hiç
DLL yoktu. v4'te korpus büyütüldü: **06_deneme32.exe, 07_tls32.exe,
08_game32.exe (x86 EXE) + 10_vm32.dll (x86 DLL) + 11_vm64.dll (x64 DLL)**
— hepsi `scripts/build_pe_corpus.sh` ile sandbox-local mingw toolchain'leri
(x64 + yeni indirilen i686) ile üretilir.

| PE | mimari | yol | kapsam% | dal-çift% | latis | çoklu | nokta | kenar |
|---|---|---|---|---|---|---|---|---|
| 01_hello | x64 EXE | 5 | 13.0 | 0.0 | 26 | 0 | 0 | 0 |
| 02_tls | x64 EXE | 12 | 24.0 | 100 | 114 | 30 | 1 | 1 |
| 03_packer | x64 EXE | 12 | 38.4 | 100 | 233 | 11 | 1 | 1 |
| 04_deneme | x64 EXE | 10 | 66.4 | 100 | 104 | 13 | 0 | 0 |
| 05_threads | x64 EXE | 12 | 39.5 | 100 | 159 | 12 | 1 | 1 |
| game_client | x64 EXE | 12 | 79.3 | 57.9 | 4.259 | 417 | 1 | 4 |
| **06_deneme32** | **x86 EXE** | 10 | 87.8 | 100 | 103 | 3 | 0 | 0 |
| **07_tls32** | **x86 EXE** | 12 | 25.9 | 100 | 130 | 36 | 1 | 1 |
| **08_game32** | **x86 EXE** | 12 | 71.6 | 55.0 | 3.880 | 421 | 1 | 4 |
| **vm32 standalone** | **x86 DLL** | 10 | 16.3 | 75.0 | 155 | 52 | 0 | 0 |
| **vm32 inject** | **x86 DLL** | 12 | 69.6 | 58.3 | 2.235 | 238 | 3 | 9 |
| **vm64 standalone** | **x64 DLL** | 10 | 15.7 | 75.0 | 143 | 49 | 0 | 0 |
| **vm64 inject** | **x64 DLL** | 12 | 74.5 | 58.3 | 2.144 | 211 | 3 | 10 |

32-bit dispatcher çözümü (08_game32, `jmp *tablodan`): **anahtar EAX —
eax=0→0x401370, eax=2→0x4014E0, eax=3→0x401208, eax=4→0x4012E0.**
x86 DLL inject: **anahtar EAX — 7 hedefli VM handler tablosu** (0x6f801031).
x64 DLL inject: **anahtar RAX — 8 hedefli tam tablo** (0x3a50f1039).

### 9a. DLL koşu düzenleri (LoadLibraryA benzeri)

`SimConfig.dllMode`: **0=oto / 1=standalone / 2=inject**.
- **standalone** ("bir sürece inject edilmeden" — i4mconsole yolu): EP =
  DllMainCRTStartup yerine doğrudan DllMain; argümanlar Windows düzeninde:
  x64 RCX=hinstDLL(ImageBase), RDX=fdwReason(1), R8=lpReserved(0);
  x86 yığında [esp+4/8/12].
- **inject** (CreateRemoteThread(LoadLibraryA) sonrası): DllMain(ATTACH)
  bitti (EP-RETTI) → **K9b EXPORT fazı**: export thread'i kendi
  yığını/TEB'si/magic sayfasıyla doğar, seçilen export'u koşar.
  Kanıt (11_vm64.dll + PlayTurn): TLS-ATTACH → DllMain(ATTACH) →
  "hesap girişi → karakter seçimi → damage(monsterId=36) → GOBLIN/DRAGON
  hp" zinciri TAM KOŞTU (kullanıcı senaryosu birebir).

## 10. API MONITOR V2 — açmadan SIRALI API tespiti (xHARDCORE)

`engine/sim/apimonitor.cpp` + `/api/apimonitor` + WebGUI 📡 paneli.
- **[M1] öngörü (açılmadan)**: PE import tablosu IAT sırasıyla listelenir
  + katalog durumu etiketlenir (SIM/STOK/DUVAR/BILINMIYOR).
- **[M2] koşu sayesinde sıralı gözlem**: her API olayı (insn zaman
  damgası, çağıran VA, dll!func, 4 argüman, dönüş) — zaman çizelgesi.
- **[M3] eşleşme**: öngörülenin % kaçı gerçekten kullanıldı + hiç
  kullanılmayanlar (ölü import).

| hedef | mimari | öngörü | olay | benzersiz | eşleşme% |
|---|---|---|---|---|---|
| 01_hello | x86-64 | 4 | 8 | 4 | 100.0 |
| 06_deneme32 | x86-32 | 8 | 16 | 6 | 75.0 |
| game_client | x86-64 | 14 | 981 | 14 | 100.0 |
| vm64.dll inject | x86-64 | 7 | 130 | 5 | 71.4 |

## 11. MEGA KOŞU — xGOD_SSS_TIER_MVP_HARDCOREMEGA (fixpoint devirt)

`engine/sim/megamode.cpp` — GodModeRunner'dan TÜRER (aynı iskelet:
RunTask/latis/dolaysız-dal kaydı; kod ikamesi yok).
- **[X1] tur çevrimi**: her tur "koş → yeni durum/hedef/kenar/kapsam
  ölç → bilgiyi geri besle". **[X4] SABİT NOKTA**: bir tur boyunca
  yeni durum/hedef/kenar/kapsam sıfırsa öğrenme doydu → erken dur.
- **[X2] olasılık zinciri girdi sınıfları**: keys:W/A/S/D/T + **keys:NULL
  ("hiç")** + recv:EMPTY/ERROR/SHORT/FULL + **tick:odd** (GetTickCount
  paritesi — H_CharSelect(tick&1) gibi dallar için).
- **[X3] bilgi geribeslemesi**: dolaysız çağrıya ULAŞAN yolların
  dal-çevirme görevleri ÖNCELİKLİ kuyruğa girer (hiQ/loQ).
- **[X5] devirt çözümü**: her dolaysız nokta için anahtar register →
  hedef saf-eşleme tablosu; ÇÖZÜLEN/tüm noktalar yüzdesi + **pseudo-C**:
  `switch (rax) { case 0x3A50F1150: H_DamageGoblin(vm_ctx); … }`
  (hedefler PE COFF sembollerinden GERÇEK isimlerle).
- **[X6] zincir anlatısı**: doğal yolun insn damgalı adımları —
  "EP → GetStdHandle → WriteFile → … → DOLAYSIZ ÇAĞRI çözüldü:
  0x3a50f1039 → H_AccountLogin".

| hedef | fixpoint | tur | yol | kapsam% | dolaysız nokta | ÇÖZÜLEN | çözüm% |
|---|---|---|---|---|---|---|---|
| vm64.dll inject | **TRUE** | 3 | 24 | 76.0 | 3 | 3 | **100.0** |
| vm32.dll inject | **TRUE** | 3 | 24 | 72.7 | 3 | 3 | **100.0** |
| game_client | **TRUE** | 4 | 40 | **81.2** | 1 | 1 | **100.0** |
| game32 | **TRUE** | 4 | 40 | 73.6 | 1 | 1 | **100.0** |

Not: MEGA game_client kapsamı 81.2% — v3 GOD'un 79.3%'ünden tur-geribeslemesi
+ yeni girdi sınıfları sayesinde daha yüksek; vm DLL'lerde devirt %100.

## 12. v4'te düzeltilen motor hataları ("YAPIDAKİ HERŞEYİ ENİYİLEŞTİR")

1. **COFF sembol çözümleyici** (format/pe.cpp): uzun isimler (string
   tablosu ofseti) hiç çözülmüyordu (ilk dword 0 → erken boş dönüş) ve
   kısa isim alanı s+4'ten okunuyordu → 209 sembolden 2'si çıkıyordu.
   Artık: 73-98 gerçek isim (H_DamageGoblin, DllMain, **vtable for
   Goblin**, typeinfo…) + mutlak bağlayıcı sözde-değerleri (0xFFFF
   bölümü) kod sembollerinden ayrıldı.
2. **symengine coffNames**: `!s.size` koşulu tüm isim haritasını eliyordu
   (ParseCoffSymbols boyut bilmez → coffNames hep BOŞ → pdbless
   fonksiyonlar sub_XXXX kalıyordu). Düzeltildi — gerçek isimler UI'da.
3. **patch_tls.py**: yeni bölüm blob'u COFF sembol tablosunun ÜSTÜNE
   yazıyordu (raw sonundan başlıyordu; sembol tablosu dosya sonundaysa
   eziliyordu). Artık blob sembol+string tablolarından SONRA yerleşir.
4. **x86-32 stdcall tablosu**: `lstrlenA` 0 bayt söküyor sanılıyordu
   (1 arg = 4 bayt) → 32-bit koşularda ESP kayıyor, koşu 3-4 API'den
   sonra pc=0'da ölüyordu. 08_game32: kapsam **%3.9 → %71.6**.
5. **thread bellek alanları** (scheduler): x86-32'de thread yığın/TEB/
   magic sayfaları 4 GB ÜSTÜNDEydi (0x7FE0…) — 32-bit kod oraya
   adresleyemez → CreateThread'li/export'lu 32-bit koşular hata veriyordu.
   Artık x86 alanları: yığın 0x7B000000, TEB 0x7E000000, magic 0x7A000000.
6. **unicorn 32-bit RREG okumaları**: UC_X86_REG_RSP/RCX/… 32-bit
   motorda 0 döner → GOD latisinde 32-bit yığın penceresi hep 0'dan
   okunuyordu + jcc LOOP kararı bozuluyordu. Artık EREG'lerle okunur.
7. **apiGodStates**: jsonl'de adres KÜÇÜK harf, sorgu BÜYÜK harf arıyordu
   → hex harfli adreslerde drill-down hep boş dönüyordu. Artık
   büyük/küçük duyarsız.
8. **jsonw jesc**: API notlarına sızan ham ikili baytlar JSON'u geçersiz
   UTF-8 yapıyordu; artık geçerli UTF-8 sıraları aynen geçer (Türkçe!),
   geçersiz baytlar \u00XX ile kaçar.
9. **BFS görev kancaları**: pi.taken dal istatistiğine artık her yolda
   işlenir (v3'te pi.taken kopyası atlandığı için dal-çift sayacı ve
   genişleme hatalıydı) + **deque (O(1) pop) + görev imzası dedup'ı**
   (aynı koşu iki kez koşulmaz) + lattice_ reserve.

## 13. v4 API uçları

| uç | açıklama |
|---|---|
| POST /api/simulate `{"mode":"mega",rounds,budget}` | MEGA KOŞU raporu |
| POST /api/simulate `{dllMode,dllExport}` | DLL koşu düzeni (0/1/2) |
| POST /api/apimonitor `{budget,maxIns,dllMode}` | API MONITOR V2 |
| GET /api/god/states?addr=… (v4: düzeltildi) | latis drill-down |

## 14. Kalıcı doğru-davranış garantisi (v4)

- 117/117 test (79 v3 testi değişmeden geçiyor; 38 yeni v4 testi).
- BASE modlar (full/ultra/func/explore/god) semantik olarak aynı; tek
  düzeltmeler hata düzeltmesi niteliğinde (lstrlenA stdcall, 32-bit
  alanlar) — bunlar olmadan 32-bit koşular zaten çalışmıyordu.

## 15. v5 REHBERİ — Windows EXE→Process %100 simülasyon (SONRAKİ güncelleme)

Kullanıcı direktifi: "GOD SSS TIER MVP'nin üstündeki yapı için sonraki
güncelleme kılavuzu" — Windows'un EXE→Process dönüşümündeki TÜM
yapılar (PID/HANDLE/THREAD/izinler, NTDLL + derleyici DLL'leri, IAT/
section/module base-end, altfonksiyon zincirleri, ENTRYPOINT/TLS
callback, kernel↔debug↔stack ilişkisi, stack başlangıç adresi + ilk
yazmaç değerleri) adım adım şemalandı; her adımın bizdeki karşılığı
✔/◐/✖ işaretlendi; eksikler M-1..M-14 matrisine, çözüm P1–P9 iş
paketlerine bağlandı. API tahmin katmanı fikirleri (F1–F6) değerlendirip
paketlere bağlandı; iteratif öğrenme (god_knowledge.json) tasarlandı.

→ Tam doküman: **docs/V5_REHBER_WINDOWS_PROCESS_SIMULASYONU.md**
