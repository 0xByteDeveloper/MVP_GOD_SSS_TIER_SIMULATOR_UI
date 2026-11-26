// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — engine/sim/godmode.h
//  GOD MODE — SSS TIER — MVP KOŞU (%100 simülasyona doğru):
//
//  FELSEFE (kullanıcı tezi):
//   "Doğru stack HER addressten geçerse devirt için elimizde her şey olur:
//    disassembly, register, flag — ve sadece o anlık değil, tüm yapının
//    TÜM YOLLARINDAN gerçeği geçiririz. İnternetten gelen yanıt bile ECX/EBP
//    veya RTTI adresi stack'e yazmaz — yalnız VERİ döner. Demek ki dış
//    girdiyi sınıflandırıp her sınıf için yeniden koşarsak gözlemlenebilir
//    evren TAMAMEN bizim elimizde."
//
//  Bu modül BASE koşu yapısını DEĞİŞTİRMEZ (tam/kapsamlı geri dönüş garantisi):
//   GodModeRunner = Explorer'in güçlendirilmiş kardeşi:
//    [G1] DURUM LATİSİ — her adreste, her yoldan görülen register/flag/yığın
//         durumları (sınırlı + hash ile tekilleştirme) → devirt altın madeni
//    [G2] DOLAYSIZ DAL KENARI KAYDI — her jmp/call reg|mem (VM dispatcher
//         deseni) için (durum → hedef) ÇİFTİ kaydedilir → key→handler tablosu
//         = somut devirtualize CFG kenar kümesi
//    [G3] GİRDİ SINIF ALFABESİ — WASD tuşları + recv yanıt sınıfları
//         (EMPTY/ERROR/SHORT/FULL) → dış dünyanın TÜM gözlemlenebilir
//         davranış sınıfları taranır
//    [G4] YAKINSAMA EĞRİSİ — yol → kümülatif birleşik kapsam; kapsam
//         doygunsa (yeni dal noktası kalmadıysa) erken durur
//    [G5] TRACE-ANALYST — API çağrı grafı + top-20 sıcak yığın yolu +
//         anomaliler + zaman (komut) damgaları
//    [G6] DEVİRT HAZIRLIK SKORU — statik .text adreslerinin yüzde kaçı
//         koşularda görüldü + dal noktalarının yüzde kaçında İKİ yön de
//         görüldü + dispatcher adayları tablosu
//
//  Dürüstlük: halting problemi → "yüzde 100" ≠ tüm sonsuz yollar; ölçüt =
//  gözlemlenebilir kapsam doygunluğu (statik adres × dal yönü × girdi sınıfı).
// ============================================================================
#pragma once
#include "sim/process.h"
#include "sim/explore.h"
#include "sim/traceanalyst.h"
#include <functional>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace gt {

// ---------------------------------------------------------------------------
// yapılandırma
// ---------------------------------------------------------------------------
struct GodConfig {
    size_t pathBudget        = 24;        // en fazla bu kadar yol
    size_t insnBudgetPerPath = 200'000;   // yol başına komut bütçesi
    size_t maxStatesPerAddr  = 24;        // adres başına durum tavanı
    size_t maxTotalStates    = 400'000;   // toplam durum tavanı (bellek)
    bool   recvClasses       = true;      // recv yanıt sınıfları beslensin
    bool   writeStates       = true;      // kanit/god_states.jsonl yaz
    std::string keyAlphabet  = "WASDT";   // tuş alfabesi
};

// ---------------------------------------------------------------------------
// durum latisi girişi: bir adreste bir yoldan görülen TAM durum
// ---------------------------------------------------------------------------
struct GodState {
    u64 regs[16] = {};      // rax,rbx,rcx,rdx,rsi,rdi,rbp,rsp,r8..r15
    u64 eflags = 0;
    u64 stack[6] = {};      // [rsp..rsp+40] pencere (ret adresi dahil)
    int  pathIdx = 0;
    u64  insnNo = 0;        // koşu içi komut sırası (zaman damgası)
};

// ---------------------------------------------------------------------------
// dolaysız dal çifti: (jmp/call reg|mem yerinde, sıçrama ÖNCESİ durum) → hedef
// ---------------------------------------------------------------------------
struct IndirectRecord {
    u64 site = 0;           // jmp rax / call rbx ... adresi
    u64 target = 0;         // gerçekten atlanan adres (sonraki komuttan okundu)
    u64 regs[16] = {};      // sıçrama anındaki registerlar (anahtar adayı)
    u64 eflags = 0;
    int pathIdx = 0;
    u64 insnNo = 0;
};

// ---------------------------------------------------------------------------
// VM dispatcher adayı: çok durumlu + çok hedefli dolaysız dal noktası
// ---------------------------------------------------------------------------
struct DispatcherCandidate {
    u64 site = 0;
    bool indirect = false;
    size_t distinctStates = 0;
    std::vector<u64> targets;               // gözlemlenen hedefler (uniq)
    // anahtar ayrımı: hangi register hangi hedefi seçiyor?
    int  keyRegIdx = -1;                    // -1 = bulunamadı
    std::string keyRegName;
    std::vector<std::string> keyToTarget;   // "rax=0x... → 0x..." satırları
};

// ---------------------------------------------------------------------------
// GOD raporu (JSON'a dökülür)
// ---------------------------------------------------------------------------
struct GodReportData {
    // yollar
    size_t paths = 0;
    std::vector<PathInfo> pathList;
    // kapsam
    size_t unionCoverage = 0;
    size_t staticCodeAddrs = 0;             // .text doğrusal tarama (maks)
    double coveragePct = 0.0;               // union / static (%)
    size_t branchSites = 0;
    size_t branchSitesBoth = 0;             // iki yönü de görülen dal
    double branchBothPct = 0.0;
    // durum latisi
    size_t addrsWithStates = 0;
    size_t totalStates = 0;
    size_t addrsMultiState = 0;             // ≥2 farklı durum gören adres
    // yakınsama: yol → kümülatif birleşik kapsam
    std::vector<size_t> convergence;
    // dolaysız dallar / devirt
    size_t indirectSites = 0;
    size_t indirectEdges = 0;               // toplam (site,target) uniq
    std::vector<DispatcherCandidate> dispatchers;
    // trace-analyst (ana yol izi üzerinden)
    TraceReport analyst;
    std::string tracePath;
    u64 traceBytes = 0;
    // girdi sınıfları
    std::vector<std::string> inputClasses;  // beslenen sınıf etiketleri
};

// ---------------------------------------------------------------------------
// GOD MODE koşucu
// ---------------------------------------------------------------------------
class GodModeRunner {
public:
    GodModeRunner(const std::string& exePath, SimConfig base, GodConfig gc);

    GodReportData Run();
    const GodReportData& report() const { return rep_; }

    // durum latisi erişimi (API ucu: /api/god/states?addr=)
    const std::unordered_map<u64, std::vector<GodState>>& states() const { return lattice_; }
    // bir adresin durumlarını satır satır JSON dizi metnine çevir
    std::string StatesJsonFor(u64 addr, size_t limit) const;

    // rapor metni (konsol + kanıt)
    std::string Report() const;

    // god_states.jsonl yolu (yazıldıysa)
    const std::string& statesPath() const { return statesPath_; }

    // v4: hedef PE mimarisi (32-bit görüntüleme: eax..esp, 4-baytlık yığın)
    bool arch64() const { return arch64_; }

protected:
    // v4 MEGA: aynı koşu iskeleti — türeyen sınıf turları sürer
    struct Task {
        std::map<u64, bool> forced;
        int recvClass = -1;      // -1 doğal
        std::string label;
        std::string keySeq;     // v4: girdi sınıfı imzası (dedup)
        int tickVariant = 0;    // v4: GetTickCount olasılık sınıfı
    };
    void ComputeStaticCoverage();           // .text doğrusal capstone taraması
    void ClassifyInputs();                  // girdi sınıfı etiketleri
    void ComputeDispatchers();               // devirt koridoru analizi
    void WriteStates();                     // kanit/god_states.jsonl
    std::string InputSeqFor(int pathIdx, std::vector<u64>& seq);
    // v4: tek görev koşusu → PathInfo; türeyen MEGA da kullanır
    PathInfo RunTask(const Task& task, int pathIdx, SimConfig cfg,
                     std::function<bool(u64, bool)> onBranch,
                     std::function<void(const GodSnap&)> sink,
                     std::function<void(const GodIndirect&)> ind,
                     std::function<void(const GodApiEvent&)> api,
                     std::set<u64>& unionCov, std::set<u64>& sitesSeen);
    // v4: döngüsüz kuyruk O(1) pop + imza dedup (optimizasyon)
    std::string TaskSignature(const Task& t) const;

    std::string exePath_;
    SimConfig base_;
    GodConfig gc_;
    GodReportData rep_;
    bool arch64_ = true;                     // PE mimarisi (v4)

    // durum latisi + hash tekilleştirme
    std::unordered_map<u64, std::vector<GodState>> lattice_;
    std::unordered_map<u64, std::set<u64>> seenHashes_;   // addr → hash kümesi

    // dolaysız dal kayıtları
    std::vector<IndirectRecord> indirects_;

    // dal noktası yön çiftleri
    std::map<u64, std::pair<bool, bool>> siteOutcomes_;

    // api kenarları (tüm yollardan): (caller → dll!func) sayacı
    std::map<std::pair<u64, std::string>, u64> apiEdges_;

    std::string statesPath_ = "kanit/god_states.jsonl";
    u64 snapSeq_ = 0;                       // koşu içi komut sayacı (sink)
    u64 lastRsp_ = 0;                        // çağrı zinciri modeli için
    std::vector<u64> callChain_;             // sıcak yığın yolu modeli
    std::map<std::vector<u64>, size_t> hotPaths_;
    int curPathIdx_ = 0;
    std::set<u64> staticCode_;               // statik .text adres kümesi
};

} // namespace gt
