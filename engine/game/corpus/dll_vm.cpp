// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — engine/game/corpus/dll_vm.cpp
//  DLL + VM DISPATCHER DEVİRT KORPUSU (hem i686 hem x86_64 derlenir):
//
//  Amaç (kullanıcı senaryosu):
//    "x bir process'e inject LoadLibraryA ile yüklenirse ne olacağı simüle
//     edilir; bir sürece inject EDİLMEDEN de analiz edilebilmeli."
//    "call eax / call dword ptr [ebp+88h] çağrılarını çözmek amaç —
//     call DamageFonksiyonPointeri şeklinde görmek olay."
//    "WinMain -> hesap girişi -> karakter seçimi -> damage(canavar_id)"
//
//  İçindeki DEVİRT desenleri (hepsi dolaysız çağrı — GOD/MEGA lattice bunları
//  key→handler tablosuna çevirmeli):
//    [D1] vtable çağrısı       : C++ virtual → call [rax] (RTTI devirt kardeşi)
//    [D2] handler tablosu 0x88 : struct üyesi fn-işaretçisi dizisi
//                                (call [reg+0x88+idx*8] deseni)
//    [D3] switch jump-table    : 8'li switch → jmp *table(,idx,8/4)
//    [D4] volatile fn ptr      : call rax / call eax (register dolaysız)
//
//  Girdi noktaları (olabilirlik zinciri): GetAsyncKeyState ('W' basılı mı —
//  oyun-dalları), GetTickCount (zaman), WriteFile (konsol kanıtı).
// ============================================================================
#include <windows.h>
#include <cstdint>

// CRT YOK (kendi sıfırlama — memset bağımlılığı olmasın)
static void Zero8(void* p, size_t n) {
    uint8_t* q = (uint8_t*)p;
    while (n--) *q++ = 0;
}

// -nostartfiles: mingw ld bu sembolü ister (pseudo-reloc) — bizde reloc'lar
// yükleme anında mapper tarafından çözülür → boş stub yeterli
extern "C" void _pei386_runtime_relocator(void) {}
extern "C" void __main(void) {}

// ---- VM bağlamı: "oyun durumu" ----
struct VMCtx {
    HANDLE   out;
    uint32_t monsterId;
    int32_t  hp;
    uint32_t tick;
    uint32_t accountOk;    // hesap girişi yapıldı mı
    uint32_t charId;       // seçilen karakter
};

typedef void (*Handler)(VMCtx*);

// [D2] bilinçli 0x88 offset'inde handler tablosu — "call [ebp+0x88]" sınıfı
struct VMT {
    uint8_t pad[0x88];
    Handler handlers[8];
};

// ---- [D1] C++ sanal çağrı (vtable devirt) ----
struct Monster {
    virtual void damage(VMCtx* c) = 0;
};
struct Goblin : Monster {
    void damage(VMCtx* c) override;
};
struct Dragon : Monster {
    void damage(VMCtx* c) override;
};

// ---- basit yazı yardımcıları (CRT yok — saf Win32) ----
static void W(VMCtx* c, const char* s) {
    DWORD w = 0;
    WriteFile(c->out, s, (DWORD)lstrlenA(s), &w, NULL);
}

static void WDec(VMCtx* c, uint32_t v) {
    char b[16];
    int p = 0;
    if (v == 0) b[p++] = '0';
    char rev[12]; int q = 0;
    while (v) { rev[q++] = (char)('0' + v % 10); v /= 10; }
    while (q) b[p++] = rev[--q];
    b[p] = 0;
    W(c, b);
}

// ---- handler'lar: "oyun fonksiyonları" ----
// (isimler bilinçli okunabilir — devirt ÇÖZÜMÜNÜN doğruluğu böyle gözlemlenir:
//  lattice'in bulduğu hedef VA'ları COFF sembollerinde bu adlarla eşleşir)
static void H_AccountLogin(VMCtx* c) {
    // hesap girişi: internet yanıtı ECX/EBP yazmaz — yalnız VERİ döner;
    // stack nasıl yürüyorsa öyle (kullanıcı tezi: pointer olmayan veri sorun değil)
    W(c, "[VM] hesap girisi: guest/token=0\r\n");
    c->accountOk = 1;
}

static void H_CharSelect(VMCtx* c) {
    // karakter seçimi: stack'ın sürüklediği değerle yürü (pointer değil — VERİ)
    c->charId = (c->tick & 1) ? 7 : 3;
    W(c, "[VM] karakter secimi: id=");
    WDec(c, c->charId);
    W(c, "\r\n");
}

static void H_DamageGoblin(VMCtx* c) {
    // damage(canavar_id): "id'yi istediğin gibi çağırabilirsin — devirt etmen
    // gerekiyor zaten böyle"
    W(c, "[VM] damage(monsterId=");
    WDec(c, c->monsterId);
    W(c, ") -> GOBLIN hp -25\r\n");
    c->hp -= 25;
}

static void H_DamageDragon(VMCtx* c) {
    W(c, "[VM] damage(monsterId=");
    WDec(c, c->monsterId);
    W(c, ") -> DRAGON hp -60\r\n");
    c->hp -= 60;
}

static void H_Move(VMCtx* c) {
    W(c, "[VM] hareket: W basili -> ileri\r\n");
}

static void H_Lobby(VMCtx* c) {
    W(c, "[VM] lobiye donuldu\r\n");
    c->accountOk = 0;
}

static void H_Stat(VMCtx* c) {
    W(c, "[VM] durum: hp=");
    WDec(c, (uint32_t)c->hp);
    W(c, " tick=");
    WDec(c, c->tick);
    W(c, "\r\n");
}

static void H_NoOp(VMCtx* c) { (void)c; }

void Goblin::damage(VMCtx* c) { H_DamageGoblin(c); }
void Dragon::damage(VMCtx* c) { H_DamageDragon(c); }

// ---- [D2] handler tablosu (0x88 offset) ile VM yorumlayıcı ----
// her opcode bir handler'a dolaysız çağrıyla gider — bu döngü DEVİRT hedefi
static void VMRun(const VMT* vmt, VMCtx* c, const uint8_t* prog, int n) {
    for (int i = 0; i < n; i++) {
        uint8_t op = prog[i];
        // volatile: derleyiciyi dolaysız ÇAĞRIYA zorla (call rax deseni)
        volatile Handler h = vmt->handlers[op & 7];
        h(c);
    }
}

// ---- [D3] switch jump-table dispatch: 8 durum → jmp *table(,idx,8) ----
static void Dispatch2(uint32_t op, VMCtx* c) {
    switch (op) {
        case 0: H_AccountLogin(c); break;
        case 1: H_CharSelect(c);    break;
        case 2: H_DamageGoblin(c);  break;
        case 3: H_DamageDragon(c);  break;
        case 4: H_Move(c);          break;
        case 5: H_Lobby(c);         break;
        case 6: H_Stat(c);          break;
        default: H_NoOp(c);         break;
    }
}

// opcode'lar (program = kullanıcı senaryosunun sırası)
enum : uint8_t {
    OP_LOGIN = 0, OP_CHARSEL = 1, OP_DMG_GOB = 2, OP_DMG_DRG = 3,
    OP_MOVE = 4, OP_LOBBY = 5, OP_STAT = 6, OP_NOP = 7
};

// ---- [D1] vtable devirt: monster işaretçisinden damage çağrısı ----
static void VMDamage(Monster* m, VMCtx* c) {
    // call [rax] (vtable slot 0) — GOT/MEGA bunu tek hedefe çözmeli
    m->damage(c);
}

// ============================================================================
//  Export: PlayTurn — tam "oyun turu":
//    hesap girişi → (W? hareket : lobi) → karakter seçimi →
//    damage(goblin) → damage(dragon/vtable) → durum → çıkış
// ============================================================================
extern "C" __declspec(dllexport) void __cdecl PlayTurn(void) {
    VMT vmt;
    Zero8(vmt.pad, sizeof vmt.pad);
    vmt.handlers[OP_LOGIN]    = H_AccountLogin;
    vmt.handlers[OP_CHARSEL]  = H_CharSelect;
    vmt.handlers[OP_DMG_GOB]  = H_DamageGoblin;
    vmt.handlers[OP_DMG_DRG]  = H_DamageDragon;
    vmt.handlers[OP_MOVE]     = H_Move;
    vmt.handlers[OP_LOBBY]    = H_Lobby;
    vmt.handlers[OP_STAT]     = H_Stat;
    vmt.handlers[OP_NOP]      = H_NoOp;

    VMCtx c;
    Zero8(&c, sizeof c);
    c.out      = GetStdHandle(STD_OUTPUT_HANDLE);
    c.monsterId = 0x24;          // damage(canavar_id) — istenen değer
    c.hp       = 100;
    c.tick     = (uint32_t)GetTickCount();   // zaman sınıfı

    W(&c, "[DLL] PlayTurn basladi\r\n");

    // 1) hesap girişi (stack nasıl yürüyorsa — 0 token de olur)
    uint8_t tur1[] = { OP_LOGIN };
    VMRun(&vmt, &c, tur1, (int)sizeof tur1);

    // 2) W tuşu dalı: oyunda hareket / lobiye dönüş (olasılık zinciri burada)
    SHORT key = GetAsyncKeyState('W');
    if (key & 0x8000) {
        uint8_t tur2[] = { OP_MOVE, OP_MOVE };
        VMRun(&vmt, &c, tur2, (int)sizeof tur2);
    } else {
        uint8_t tur2[] = { OP_LOBBY, OP_LOGIN };
        VMRun(&vmt, &c, tur2, (int)sizeof tur2);
    }

    // 3) karakter seçimi + canavar hasarı
    uint8_t tur3[] = { OP_CHARSEL, OP_DMG_GOB };
    VMRun(&vmt, &c, tur3, (int)sizeof tur3);

    // 4) switch dispatch (jump table) — ikinci devirt deseni
    Dispatch2(OP_CHARSEL, &c);
    Dispatch2(OP_DMG_DRG, &c);

    // 5) vtable devirt (C++ sanal çağrı)
    Goblin g; Dragon d;
    Monster* m = (c.charId & 1) ? (Monster*)&d : (Monster*)&g;
    VMDamage(m, &c);
    m = (c.charId & 1) ? (Monster*)&g : (Monster*)&d;
    VMDamage(m, &c);

    // 6) durum + bitiş
    uint8_t tur4[] = { OP_STAT };
    VMRun(&vmt, &c, tur4, (int)sizeof tur4);
    W(&c, "[DLL] PlayTurn bitti\r\n");
}

// ---- DllMain: reason kanıtı (standalone + inject koşularında bu yazılır) ----
// NOT: -nostartfiles ile DERlenir → EP = DllMain (CRT pseudo-reloc'u YOK —
// saf Win32 akışı; korpusun tamamı bu felsefede)
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID lp) {
    (void)h; (void)lp;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD w = 0;
    if (reason == DLL_PROCESS_ATTACH) {
        const char m[] = "[DllMain] DLL_PROCESS_ATTACH (hinst=0x1)\r\n";
        WriteFile(out, m, (DWORD)(sizeof(m) - 1), &w, NULL);
    } else if (reason == DLL_PROCESS_DETACH) {
        const char m[] = "[DllMain] DLL_PROCESS_DETACH\r\n";
        WriteFile(out, m, (DWORD)(sizeof(m) - 1), &w, NULL);
    }
    return TRUE;
}

// ---- TLS callback: DLL TLS fazı kanıtı (patch_tls.py bunu enjekte eder) ----
extern "C" void NTAPI VmTlsCallback(PVOID h, DWORD reason, PVOID p) {
    (void)h; (void)p;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD w = 0;
    if (reason == DLL_PROCESS_ATTACH) {
        const char m[] = "[VM-TLS] ATTACH — DllMain'den ONCE calistim\r\n";
        WriteFile(out, m, (DWORD)(sizeof(m) - 1), &w, NULL);
    } else if (reason == DLL_PROCESS_DETACH) {
        const char m[] = "[VM-TLS] DETACH — cikista calistim\r\n";
        WriteFile(out, m, (DWORD)(sizeof(m) - 1), &w, NULL);
    }
}
