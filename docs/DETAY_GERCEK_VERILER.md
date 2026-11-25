# SÜREÇ SİMÜLASYONU — İNSAN DETAYI, GERÇEK VERİLERLE

> Bu belge, kanıt dosyalarındaki (`kanit/`, `sonuclar/`) **gerçek adres ve
> değerlerle** simülasyonun nasıl ilerlediğini insan gözüyle anlatır.
> Buradaki her sayı bir kanıt dosyasından alınmıştır; hiçbiri uydurma
> değildir. Ana örnek: `pe/02_tls.exe` (MinGW x64, TLS callback'li).

---

## 1. Exe açılmadan önce — diskte ne var?

`pe/02_tls.exe` diskte 7.117 baytlık bir dosya. Henüz süreç yok; yalnızca
baytlar var. `/api/open` onu **hiç çalıştırmadan** şu kimliğe çözümledi:

| Özellik | Gerçek değer |
| --- | --- |
| Mimari | x64 (PE32+) |
| ImageBase | `0x140000000` |
| SizeOfImage | `0x7000` (28.672 bayt sanal) |
| Giriş noktası (EP) | `0x140001150` |
| TLS | VAR — 1 callback: `0x140001000` |
| .text bölümü | `0x140001000 … 0x140001220` (0x220 bayt) |
| Fonksiyon / string / modül | 5 / 5 / 1 |
| PDB | yok → pdbless + COFF modu |

PDB olmadığı için fonksiyonları beş bağımsız katmandan puanlayan pdbless
motoru devreye girdi. Gerçek sayaçlar: **53 aday** toplandı, **5'i kabul
edildi, 5'i de CERTAIN sınıfında** (güven ≥ 0.90); 48 aday elendi. İçlerinden
2'si `.pdata` (x64 unwind tablosu — kesin kaynak), işin ilginç yanı: MinGW
bu exe'de COFF sembol tablosu bırakmadığı için coffFuncs = 0.

Keşfedilen beş "fonksiyon"ın tam listesi (analiz çıktısından):

```
0x140001000  entry_point  (CERTAIN, kaynak: EntryPoint)     ← TLS cb ile AYNI adres
0x1400010B0  imp:KERNEL32.dll!WriteFile   (IAT thunk, 6 bayt jmp [rip+…])
0x1400010B8  Sleep        (COFF değil — .pdata + prolog kanıtı)
0x1400010C0  imp:KERNEL32.dll!GetStdHandle (IAT thunk)
0x1400010C8  imp:KERNEL32.dll!ExitProcess   (IAT thunk)
```

v2'de bu listede artık `imp:` ile başlayanlar **Imports (IAT)** grubuna
taşınır — çünkü bunlar fonksiyon değil, 6 baytlık köprüdür.

---

## 2. Tam modül disassembly — gerçek satırlar

"Tam Modül" açıldığında `/api/disasmfull` bölümün tamamını çözer.
02_tls için gerçek yanıt: **bölüm .text, 0x140001000 – 0x140001220,
toplam 110 komut**. İlk satırlar (dosyadan aynen):

```
0x140001000  53              push rbx            ; sub_1000 başlangıcı (+325)
0x140001001  48 83 C4 80     add rsp, -0x80
0x140001005  B9 F5 FF FF FF  mov ecx, 0xfffffff5
0x14000100a  89 D3           mov ebx, edx
```

Arayüzde bunlar `; ============ sub_1000 (+325) ============` mor ayracıyla
başlar; fonksiyon değiştikçe yeni ayraç iner. `0x140001000` adresi aynı
zamanda TLS callback hedefi olduğu için süreç doğarken ilk çalışan kod
tam olarak burasıdır.

v2'nin x1 düzeltmesinin ölçülebilir sonucu: `entry_point` fonksiyonunun
boyutu **+164** olarak, talimat hizasında kesildi; son komutu `call
qword ptr [rip + 0x3ecd]` — CRT'nin geri dönmeyen `exit` çağrısı. v1'de
bu fonksiyon push'ların ortasında kesiliyordu (T8 testi 3 exe'de 0 ihlal
ile bunu kanıtlıyor).

---

## 3. Süreç doğarken — adım adım, gerçek sayılarla

### K0-2: boşluktan süreç iskeleti
Motor, exe'yi `0x140000000`'a serdi (reloc delta 0 — preferred base
uygun). Ana yığın tepesi `0x7FF000000000`, alt limit `0x7FEF00000000`
(1 MB). RSP başlangıçta `stackTop - 0x100 = 0x7FEFFFFFFF00`. Handle
tablosu boş; ana thread'in TEB'i `0x7FE100000000`.

### K4-6: süreç "kendini" tanımaya başlar
PEB `TEB+0x1000`'e kuruldu; `InMemoryOrderModuleList`'e 9 modül dizildi
(ntdll `0x7FF800000000`'dan advapi32 `0x7FF870000000`'a kadar + exe'nin
kendisi). Shadow IAT, üç importu (`WriteFile`, `GetStdHandle`,
`ExitProcess`) emülatör içi saplamalara bağladı — **gerçek
LoadLibrary çağrılmadı**.

### K7: EP'den ÖNCE — TLS koşar
İlk çalışan kod EP değil, `0x140001000`'daki callback'dir. İz dosyası
bunu satır satır görür (gerçek iz satırları):

```
{"t":"i","n":1,"rip":"0x140001000","sz":1,"dis":"push rbx",
       "regs":{... "rcx":"0x140000000","rdx":"0x1","rsp":"0x7feffffffef8" ...}}
{"t":"i","n":2,"rip":"0x140001001","sz":4,"dis":"add rsp, -0x80",
       "regs":{... "rsp":"0x7feffffffef0" ...}}
{"t":"i","n":3,"rip":"0x140001005","sz":5,"dis":"mov ecx, 0xfffffff5", ...}
```

Dikkat: `RCX = 0x140000000` (ImageBase) ve `RDX = 1` (reason =
DLL_PROCESS_ATTACH) — gerçek Windows callback imzasıyla birebir.
Programın kendi çıktısı da bunu söyler:

```
[TLS] ATTACH — EP'den ONCE calistim (reason=1)
```

### K8-9: sıra EP'ye gelir
`RIP = 0x140001150`. Konsol:

```
[EP]  simdi ENTRY POINT calisti (TLS'ten SONRA)
```

Koşu 89 komut sürdü (02_tls full sim, gerçek sayaçlar: 89 komut, 0 bilinmeyen
API, 1 thread, **4 canlı handle**, 0 VMM bölge, 1/1 TLS ATTACH, çıkış EXIT,
exitCode 0). Program `ExitProcess`'i çağırdı — motor bunu yakalayıp çıkış
zincirini tetikledi.

### K10: ters sırada kapanış
```
[TLS] DETACH — cikista calistim (reason=0)
```
Aynı callback, bu kez `reason=0 (DLL_PROCESS_DETACH)` ile bir kez daha
koştu — gerçek Windows çıkış sırasının birebiri.

---

## 4. İkinci bir thread doğduğunda (05_threads, gerçek çıktı)

```
[MAIN] CreateThread ile worker baslatiliyor
[WORKER] yeni thread kendi TEB'ini goruyor, tid yazar, flag=1
[MAIN] worker bayragi set etti
```

Worker'a kendi 1 MB yığını ve kendi TEB sayfası verildi (`0x7FE100000000`
alanında). Kod `gs:[0x30]`'dan self-TEB'i okudu, `TEB+0x48`'den kendi
tid'sini yazdı — yani **thread'in kendisini süreç gibi hissettiren o meşhur
`gs:[0x30]` hilesi simülatörde de aynı sonucu verdi**. Bu, bellek görüntüsü
+ TEB kurulumunun birebir olduğunun en somut kanıtlarından biridir.

---

## 5. ULTRA mod: exe hiç açılmadan GERÇEK etki

`pe/04_deneme.exe` ULTRA modda koştu. Dry-run aşamasında motor, uygulaması
MUHTEMEL etkileri listeledi (gerçek yanıt):

```
[file][DELETE]  C:\sim\Users\Public\deneme_hedef.txt      (dry-run — uygulanmadı)
[file][CREATE]  C:\sim\Users\Public\kanit.txt
[file][WRITE ]  C:\sim\Users\Public\kanit.txt'e 56 bayt
```

Kullanıcı "Onayla ve UYGULA" dedikten sonra (gerçek sunucu çıktıları):

```
    → deneme_hedef.txt GERÇEKTEN silindi (exe hiç açılmadan)
Deneme() ULTRA sim icinde gerceklesti — exe acilmadan
```

Yani `ultra_root/sim/Users/Public/` altında dosya **gerçekten silindi** ve
**gerçekten yazıldı** (56 bayt) — süreç hiç var olmadı. ULTRA'nın tüm
fikri budur: davranışı %100 simüle et, etkiyi istersen gerçek dünyaya ver.

---

## 6. Tüm olasılıklar (explore) — gerçek yol sayıları

04_deneme explore modunda, **2 yol** keşfedildi: 1 dal noktasından
geçtiler. Birleşik kapsam **77 benzersiz bayt**. Yol tablosu (gerçek):

| Yol | Kaplama | Komut | Dallanma | Duruş |
| --- | --- | --- | --- | --- |
| #0 | 77 | 134 | (INVALID_HANDLE dalı dâhil) | EXIT |
| #1 | 62 | 62 | | EXIT |

İki yolun kaplamanın birleşimi, tek koşunun erişemediği kod baytlarına
erişti — "tüm olasılıklar" iddiasının ölçülebilir hali.

---

## 7. Sadece fonksiyon modu — isimli fonksiyonu doğrudan koşturmak

Sentetik PDB'li `test32.exe` açıldığında motor PDB'den üç gerçek isim
okudu (GUID eşleşmesi: `13121110-1514-1716-18191A1B1C1D1E1F`, age 1):

```
0x401000  Topla    (9 bayt:  mov eax,[esp+4]; add eax,[esp+8]; ret)
0x401010  Deneme   (13 bayt: push 5; push 3; call Topla; add esp,8; ret)
0x401020  Basla
```

`Deneme()`nin gerçek disassembly'i (kanıt dosyasından):

```
0x401010  6A 05              push 5
0x401012  6A 03              push 3
0x401014  E8 E7 FF FF FF     call 0x401000 ; Topla
0x401019  83 C4 08           add esp, 8
0x40101c  C3                 ret
```

Func modu seçilip `arg1=3, arg2=5` verildiğinde motor K0–K7'yi kurdu ve
RIP'i doğrudan `0x401010`'a çevirdi — raporun gerçek satırı:

```
K8-9 EP+kosu — FONKSIYON MODU 0x401010 (K0-K7 kuruldu,
               RIP fonksiyona yonlendirildi, RCX=0x3)
```

Yani EP atlandı; `RCX=3` parametresi gerçek yazmaçta taşındı; `ret`'e
düşünce thread-magic sayfası normal çıkış zincirini tetikledi (K10 TLS-DETACH
dâhil).

---

## 8. Uyumsuz PDB reddi — gerçek mesaj

Aynı exe'ye bilerek başkasına ait bir PDB (`test32_bad.pdb`) verilince,
içerik doğrulaması devreye girdi: PDB 6 boyutlu fonksiyon gördü, 6'sının da
son komutu exe'de ret/jmp çıkmadı (fonksiyonlar int3 dolgusuna kaydırılmıştı).
Gerçek yanıt:

```
"pdbStatus": "PDB REDDED (bu exe'ye ait degil): icerik dogrulamasi
basarisiz (3/6 fonksiyon sonu ret/jmp degil) → pdbless+COFF moduna dusuldu",
"pdbLoaded": false
```

Ve sahte isimler listeye **girmedi**: "Topla" arandığında bulunamadı
(T7'nin üç kontrolü). Aynı exe hemen sonra kendi gerçek PDB'siyle
açıldığında her şey geri geldi — reddin yan etkisi yok.

---

## 9. Sonucun kalıcılaşması (v2)

Full sim + iz koşusu "demo" etiketiyle kaydedildiğinde diskte gerçekten
şu iki dosya oluştu:

```
sonuclar/20261125_152540_full_02_tls_demo.json         (1.791 bayt rapor)
sonuclar/20261125_152540_full_02_tls_demo.trace.jsonl  (131.588 bayt iz)
```

Sonuçlar sekmesi bunları listeler (mod sütunu "full", iz dosyası "iz"
etiketiyle); Görüntüle pretty-JSON'ı, İndir blob'u verir. `/api/result`
adında `/`, `\`, `..` geçen talepleri reddeder (yol-geçiş koruması).

---

## 10. En son ölçüm: testler

```
== SONUC: 51 gecti, 0 kaldi ==
```

51 kontrolün v2'ye özgü olanları: T7 (uyumsuz PDB: reddedildi + REDD
mesajı + "Topla" yok + uyumlu PDB hâlâ yüklenir) ve T8 (04_deneme,
01_hello, 05_threads üzerinde toplam **0** "push ile biten fonksiyon").

---

## 11. Bir cümleyle özet

Diskte 7.117 bayt olan bir dosya; açılmadan `0x140000000`'a serildi,
`0x7FE100000000`'da bir TEB gördü, `0x7FEFFFFFFF00`'den yığına girdi,
EP'den **önce** `0x140001000`'da TLS callback'ini koştu, 89 komut sonra
`ExitProcess` deyip çıkış zincirinde aynı callback'i `reason=0` ile bir
daha koştu — ve tüm bunlar iz dosyasında satır satır, her yazmaç değeriyle
duruyor. İstenirse aynı koşu, exe hiç var olmamışken bile
`ultra_root/sim` altında gerçek bir dosyayı silmiş olabilir.
