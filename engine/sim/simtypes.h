// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/simtypes.h
//  Simülasyon katmanının ortak tipleri: koşu yapılandırması, koşu raporu,
//  ULTRA etki politikası, koşullu-dallanma (Jcc) çözümleme tablosu.
// ============================================================================
#pragma once
#include "core/types.h"
#include <functional>
#include <string>
#include <vector>

namespace gt {

// ---------------------------------------------------------------------------
// Ağ modu: sanal (sim-içi protokol takidi) veya gerçek (host BSD socket)
// ---------------------------------------------------------------------------
enum class NetMode { Virtual, Real };

// ---------------------------------------------------------------------------
// ULTRA MOD etki politikası — "exe açmadan gerçek etki" katmanı.
//   Virtual mod: her şey sim-içi sandbox kökünde (gerçeğe sıfır etki)
//   Ultra  mod : seçili kategoriler GERÇEKLEŞİR:
//     netReal  = ws2_32 socket'leri host üzerinde gerçek bağlantı yapar
//     fileReal = dosya etkileri ultraRoot köküne yansır (C:\ → ultraRoot)
//                yıkıcı işlemler (Delete/Move) yalnız --confirm ile uygulanır
//   HER gerçek etki effects[] listesine yazılır → dry-run raporu = bu liste.
// ---------------------------------------------------------------------------
struct UltraPolicy {
    bool netReal  = false;
    bool fileReal = false;
    bool confirm  = false;   // yıkıcı etkileri gerçekten uygula
    std::string ultraRoot   = "ultra_root";
    std::string sandboxRoot = "sandbox_root";

    struct Effect {
        std::string category;   // "net" | "file"
        std::string op;         // "CONNECT", "SEND", "RECV", "DELETE", "WRITE", ...
        std::string detail;
        bool executed = false;  // gerçekten uygulandı mı (yoksa dry-run kaydı)
    };
    std::vector<Effect> effects;

    void LogEffect(const std::string& cat, const std::string& op,
                   const std::string& det, bool exec);
    std::string EffectReport() const;
    size_t CountByCategory(const std::string& cat) const;
};

// ---------------------------------------------------------------------------
// Sim koşu yapılandırması
// ---------------------------------------------------------------------------
struct SimConfig {
    // bütçeler
    size_t maxInstructions = 2'000'000;
    size_t apiCallLimit    = 100'000;
    u64    timeoutUs       = 30'000'000;   // 30 sn (Run segment başına)

    // tam iz (trace2)
    bool        traceFull = false;
    std::string tracePath = "trace.jsonl";
    bool        traceXmm  = false;          // XMM0-15 hex dökümü (ağır — isteğe)
    unsigned    traceStackWords = 8;        // yığın penceresi (qword sayısı)

    // girdi simülasyonu: GetAsyncKeyState / ReadFile(stdin) / recv(sanal)
    // noktalarında sırayla tüketilen değerler (explore doldurur)
    std::vector<u64> inputSeq;
    size_t           inputIdx = 0;

    // GOD MODE (v3): sanal recv yanıt SINIFI zorlaması —
    //   -1 = doğal (VirtualPeer yanıtı / boş kuyruk timeout)
    //    0 = EMPTY (karşı taraf sessiz — 0 bayt)
    //    1 = ERROR (WSAECONNRESET — ağ koptu)
    //    2 = SHORT (8 bayt kesik yanıt)
    //    3 = FULL (tamponu dolduran desenli yanıt)
    //   Kullanıcı tezi: internet yanıtı ECX/EBP/RTTI'ye YAZMAZ — yalnız
    //   tampona VERİ koyar; bu yüzden sınıf sayısı azdır ve taranabilir.
    int recvClass = -1;

    // SADECE-FONKSİYON MODU (SIMULATOR_UI): K0-K7 zinciri aynen kurulur
    // (handle/TEB/PEB/TSS/loader/TLS) ama RIP EP yerine hedef fonksiyona
    // yönlendirilir; RCX/RDX/R8/R9 = fonksiyon argümanları. Fonksiyonun
    // `ret`'i thread-magic dönüş adresine düşer → normal K10 çıkış zinciri.
    bool funcMode = false;
    u64  startAddressOverride = 0;
    u64  funcArg1 = 0, funcArg2 = 0, funcArg3 = 0, funcArg4 = 0;

    // DLL KOŞU MODU (v4 — kullanıcı x1 sorusu: "exe, dll'lerde?"):
    // Yüklenen PE bir DLL ise giriş düzeni Windows'un LoadLibrary
    // davranışını izler: EP = DllMainCRTStartup; argümanlar
    // (hinstDLL=ImageBase, fdwReason, lpReserved=0) — x64'te RCX/RDX/R8,
    // x86-32'de yığında [esp+4/8/12].
    //   0 = OTO        : EXE → normal EP; DLL → standalone gibi
    //   1 = STANDALONE : yalnız DllMain(DLL_PROCESS_ATTACH) koşar
    //                    ("bir sürece inject EDİLMEDEN analiz" — i4mconsole yolu)
    //   2 = INJECT     : DllMain(ATTACH) + ardından export koşusu
    //                    (CreateRemoteThread(LoadLibraryA) sonrası çağrı)
    int  dllMode = 0;
    u64  dllExportVa = 0;        // inject: koşulacak export VA (0 = ilk export)
    std::string dllExportName;   // rapor/iz için
    u32  dllReason = 1;          // DLL_PROCESS_ATTACH

    // ultra + ağ
    UltraPolicy ultra;
    NetMode     netMode = NetMode::Virtual;

    // deterministik kimlik (her yürütmede AYNI — analiz sözleşmesi)
    u32 fakePid = 0x1A2B;
    u32 firstTid = 0x1A2C;
    u32 fakeTick = 0x11223344;

    // sınırlar
    size_t maxThreads = 32;

    // PEB ProcessParameters
    std::string cmdlineOverride;    // boş → "C:\sim\<exeadı>"

    bool verbose = false;
    bool quiet   = false;

    u64 NextInput(u64 dflt) {
        if (inputIdx < inputSeq.size()) return inputSeq[inputIdx++];
        return dflt;
    }
};

// ---------------------------------------------------------------------------
// Koşu raporu — K0..K10 fazları + istatistikler + dürüst duruş nedeni
// ---------------------------------------------------------------------------
struct SimReport {
    bool ok = false;
    std::string error;
    struct Phase {
        std::string name;
        bool ok = false;
        std::string detail;
    };
    std::vector<Phase> phases;

    size_t tlsCallbacksTotal = 0, tlsCallbacksAttachRun = 0, tlsCallbacksDetachRun = 0;

    std::string stopReason;      // EXIT | THREAD-EXIT | DUVAR | BUTCE | HATA | KILITLENME
    std::string stopDetail;
    u64    stopPc = 0;
    u64    exitCode = 0;

    size_t instructions = 0, apiCalls = 0, apiUnknown = 0;
    size_t threadsCreated = 1, threadsExited = 0;
    size_t handlesLive = 0, vmmRegions = 0, filesOpened = 0, sockets = 0;
    size_t branches = 0, branchesTaken = 0, distinctAddrs = 0;

    std::vector<std::string> apiTail;      // son 40 çağrı (teşhis)
    std::string console;                   // program çıktısı (WriteFile yakalanan)

    std::string Summary() const;
    void AddPhase(const std::string& name, bool ok, const std::string& det) {
        Phase p; p.name = name; p.ok = ok; p.detail = det;
        phases.push_back(p);
    }
};

// ---------------------------------------------------------------------------
// EFLAGS bitleri (x86/x64 ortak)
// ---------------------------------------------------------------------------
constexpr u64 kFlagCF = 0x0001, kFlagPF = 0x0004, kFlagAF = 0x0010,
              kFlagZF = 0x0040, kFlagSF = 0x0080, kFlagTF = 0x0100,
              kFlagIF = 0x0200, kFlagDF = 0x0400, kFlagOF = 0x0800;

// koşullu dallanma sınıfı (capstone mnemonic'inden)
enum class JccCond { None, E, NE, L, LE, G, GE, B, BE, A, AE, S, NS, O, NO, P, NP, Loop };

// mnemonic ("je", "jne", "jle"...) → koşul; koşullu değilse None
JccCond JccFromMnemonic(const std::string& mnem);
// mevcut EFLAGS (ve LOOP için RCX) ile doğal sonuç: dal alınır mı?
bool    JccNaturalTaken(JccCond c, u64 eflags, u64 rcx);
// istenen sonucu ZORLAMAK için gereken yeni EFLAGS (en az değişiklikle)
u64     JccForceFlags(JccCond c, u64 eflags, bool wantTaken);
// "ZF=1" gibi karar gerekçesi
const char* JccDeciderName(JccCond c);

} // namespace gt
