// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/explore.h
//  "TÜM OLASILIKLARDAN GEÇ" motoru:
//   1) koşullu dallanma noktalarında (jcc) kararı ZORLA (flag çevirimi —
//      komut çalışmadan önce ZF/CF/SF/OF... set edilir → jcc o yöne gider)
//   2) kullanıcı girdi noktalarında (GetAsyncKeyState/recv-sanal/stdin)
//      GİRDİ ALFABESİ beslenir (ör. W/A/S/D — oyun kontrolü)
//   3) BFS: her koşuda yeni görülen dal noktaları için "tersine çevrilmiş"
//      karar konfigürasyonları kuyruğa girer → yol bütçesine kadar keşif
//   Dürüstlük: sonsuz yol uzayı (halting problem) → bütçeli kapsam keşfi;
//   ölçüt: birleşik kapsam (benzersiz çalıştırılan adres kümesi) büyümesi.
// ============================================================================
#pragma once
#include "sim/process.h"
#include <map>
#include <set>
#include <string>
#include <vector>

namespace gt {

struct ExploreConfig {
    size_t pathBudget = 16;             // en fazla bu kadar yol koşulur
    size_t insnBudgetPerPath = 300'000;
    std::string alphabet = "WASDT";     // girdi alfabesi (her eleman bir girdi)
    bool verbose = false;
};

struct PathInfo {
    int index = 0;
    std::map<u64, bool> forced;         // zorlanan kararlar (site → yön)
    std::map<u64, bool> taken;          // bu koşuda alınan kararlar
    size_t coverage = 0;                // benzersiz adres
    size_t instructions = 0;
    size_t branches = 0;
    u64 exitCode = 0;
    std::string stopReason;
    std::string console;                // koşunun çıktısı (kısaltılmış)
};

class Explorer {
public:
    Explorer(const std::string& exePath, SimConfig base, ExploreConfig ec);

    std::vector<PathInfo> Run();
    std::string Report() const;
    size_t UnionCoverage() const { return unionCov_.size(); }
    size_t BranchSitesSeen() const { return sitesSeen_.size(); }

private:
    std::string exePath_;
    SimConfig base_;
    ExploreConfig ec_;
    std::vector<PathInfo> paths_;
    std::set<u64> unionCov_;
    std::set<u64> sitesSeen_;           // keşfedilen dal noktaları
};

} // namespace gt
