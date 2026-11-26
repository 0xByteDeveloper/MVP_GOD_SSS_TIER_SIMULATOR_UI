// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — engine/sim/megamode.h
//  xGOD_SSS_TIER_MVP_HARDCOREMEGA — MEGA KOŞU:
//
//  KULLANICI TEZİ (aynen):
//   "DEVİRTİ ARTIK %100'E YAKIN KOŞABİLELİM — WINDOWS'UN VERECEĞİ GERÇEK
//    DEĞERLERLE AÇMADAN GERÇEK SİMÜLE YETENEĞİNİ %100'E ZORLAYAN YAPI VE ADIM
//    ATAMADIĞIN YERDE OLASILIKLAR ZİNCİRİNDEN YÜRÜME, YANİ KOŞU. Seni
//    WinMain'e atar; WinMain sana if ile seçenek sunar; istersen oyunda
//    hareket edersin. 'W' tuşuna basmayı değil, İF'TEN VE FONKSİYONDAN
//    GEÇMEYİ amaçlıyorum — TRUE DEĞERLERLE. damage(canavar_id)'yi stack'ın
//    seni sürüklediği değerle veya sıfırla çağır — devirt etmen gerekiyor.
//    Amaç call eax / call dword ptr [ebp+88h]'ları çözmek: call
//    DamageFonksiyonPointeri şeklinde görmek. Dallardan yürürken damage
//    taradın, sonra karaktereGiris taradın — eldeki veriler arttıkça
//    BESLENDİKÇE ÖĞRENME devirt'i %100'leştirir."
//
//  MİMARİ (GOD'un iskeletini TÜRLEREK kullanır — kod ikamesi yok):
//   [X1] TUR DÖNGÜSÜ — her turda koş-yöntem-uygula-öğren:
//        koş (yol bütçesi) → yeni durum/hedef/kenar ölç → bilgiyi geri besle
//   [X2] OLASILIK ZİNCİRİ girdi sınıfları — adım atılamayan yerde
//        dolaşılacak sınıflar: tuş sınıfları (W/A/S/D/T, NULL girdi),
//        GetTickCount parite sınıfları, recv sınıfları (EMPTY/ERROR/
//        SHORT/FULL) — Windows'un verebileceği davranış sınıfları
//   [X3] BİLGİ GERİ BESLEMESİ — dispatcher'lı yolları bulan konfigürasyonlar
//        öncelikli kuyruğa girer: "bu yol dolaysız çağrı noktasına ULAŞTI" →
//        o konfigürasyondan yeni olasılıklar türet (yükselt)
//   [X4] SABİT NOKTA (fixpoint) — bir tur boyunca YENİ durum/hedef/kenar/
//        kapsam sıfırsa öğrenme doydu → erken dur + yakınsama eğrisi
//        tur tur raporlanır
//   [X5] DEVİRT ÇÖZÜMÜ — her dolaysız nokta için anahtar register → hedef
//        tablosu; çözülen nokta sayısı / tüm noktalar = çözüm yüzdesi;
//        çözümler PE sembol adlarıyla SAĞLANIR (call DamageFonksiyonPointeri)
//   [X6] ZİNCİR ANLATISI — doğal yolun (path 0) insn damgalı adımları:
//        EP → hesap girişi → karakter seçimi → damage(canavar_id) sırası
//        hem API çağrıları hem çözülmüş dolaysız çağrılarla
//
//  Dürüstlük: MEGA = GOD'un üstüne TUR ÇEVRİMİ + yeni girdi sınıfları +
//  önceliklendirme. GOD/full/ultra/func/explore BASE koşuları değişmez.
// ============================================================================
#pragma once
#include "sim/godmode.h"
#include "sim/traceanalyst.h"
#include <deque>
#include <set>

namespace gt {

struct MegaConfig {
    size_t rounds              = 6;        // en çok tur (fixpoint erken keser)
    size_t pathBudgetPerRound  = 10;       // tur başına yol bütçesi
    size_t insnBudgetPerPath   = 200'000;
    size_t maxStatesPerAddr    = 24;
    size_t maxTotalStates      = 400'000;
    bool   recvClasses         = true;     // EMPTY/ERROR/SHORT/FULL
    bool   keyClasses          = true;     // W/A/S/D/T + NULL girdi sınıfı
    bool   tickClasses          = true;     // GetTickCount parite sınıfları
    std::string keyAlphabet    = "WASDT";
};

// tur istatistiği — yakınsama eğrisi verisi
struct MegaRoundInfo {
    int    round = 0;
    size_t paths = 0;              // bu turda koşulan
    size_t newStates = 0;          // turda yeni latis durumu
    size_t newTargets = 0;         // turda yeni dolaysız hedef
    size_t newEdges = 0;           // turda yeni (site,target) kenarı
    size_t newCoverage = 0;        // turda yeni kapsam adresi
    size_t totalStates = 0;
    size_t totalTargets = 0;
    size_t totalEdges = 0;
    size_t unionCoverage = 0;
    double coveragePct = 0;
    double branchBothPct = 0;
    size_t resolvedSites = 0;      // bu tura kadarki çözülmüş dolaysız nokta
};

// zincir anlatısı adımı (doğal yol — WinMain hikâyesi)
struct MegaChainStep {
    u64 insnNo = 0;
    u64 at = 0;                    // çağıran / nokta adresi
    std::string kind;              // "entry" | "api" | "indirect"
    std::string text;              // insan-okur açıklama (sembollü)
};

struct MegaReportData {
    // tur bilgisi
    size_t rounds = 0;
    bool fixpoint = false;
    int fixpointRound = -1;
    // kapsam (GOD ile aynı ölçütler)
    size_t staticCodeAddrs = 0;
    size_t unionCoverage = 0;
    double coveragePct = 0;
    size_t branchSites = 0, branchSitesBoth = 0;
    double branchBothPct = 0;
    // latis
    size_t addrsWithStates = 0, totalStates = 0, addrsMultiState = 0;
    // devirt
    size_t indirectSites = 0, indirectEdges = 0;
    size_t resolvedSites = 0;             // anahtarlı çözülmüş + tek hedef
    double indirectResolvedPct = 0;
    std::vector<DispatcherCandidate> dispatchers;
    // turlar
    std::vector<MegaRoundInfo> roundList;
    // doğal yol anlatısı + devirt pseudo-C
    std::vector<MegaChainStep> chain;
    std::string pseudoC;
    // GOD uyumluluğu (arayüz aynı alanları bekliyor)
    std::vector<PathInfo> pathList;
    std::vector<size_t> convergence;      // yol → kümülatif kapsam
    std::vector<std::string> inputClasses;
    TraceReport analyst;
    std::string report;
};

class MegaRunner : public GodModeRunner {
public:
    MegaRunner(const std::string& exePath, SimConfig base, MegaConfig mc);

    MegaReportData Run();

private:
    void AnalyzeResolution(size_t& resolvedSites);   // [X5]
    void BuildChain();                                // [X6]
    void BuildPseudoC();                               // [X5]
    size_t UniqTargets() const;
    size_t UniqEdges() const;

    MegaConfig mc_;
    MegaReportData mrep_;
    // doğal yol (path 0) olayları — zincir anlatısı için
    std::vector<GodApiEvent> apiEvents0_;
    std::vector<IndirectRecord> indirects0_;
    std::set<u64> unionCov_, sitesSeen_;
    std::string pseudoC_;
    std::vector<MegaChainStep> chain_;
    // sembol çözümü (call DamageFonksiyonPointeri gösterimi için)
    std::unique_ptr<PE> pe_;
    std::string SymFor(u64 va) const;
};

} // namespace gt
