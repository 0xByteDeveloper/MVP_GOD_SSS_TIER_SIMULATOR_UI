// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/explore.cpp
// ============================================================================
#include "sim/explore.h"
#include "core/log.h"
#include <algorithm>
#include <cstdio>

namespace gt {

Explorer::Explorer(const std::string& exePath, SimConfig base, ExploreConfig ec)
    : exePath_(exePath), base_(std::move(base)), ec_(std::move(ec)) {}

std::vector<PathInfo> Explorer::Run() {
    paths_.clear();
    unionCov_.clear();
    sitesSeen_.clear();

    // BFS kuyruğu: (zorlama haritası, girdi indeksi)
    struct Task {
        std::map<u64, bool> forced;
        size_t inputIdx;
    };
    std::vector<Task> queue;
    queue.push_back(Task{});            // yol 0: doğal koşu (hiç zorlama yok)

    int pathIdx = 0;
    while (!queue.empty() && (size_t)pathIdx < ec_.pathBudget) {
        Task task = queue.front();
        queue.erase(queue.begin());

        SimConfig cfg = base_;
        cfg.maxInstructions = ec_.insnBudgetPerPath;
        cfg.traceFull = true;            // sayaçlar için (dosya /dev/null'a)
        cfg.tracePath = "/dev/null";
        cfg.traceXmm = false;
        cfg.traceStackWords = 0;
        cfg.quiet = true;

        // girdi alfabesi: bu yolun "kullanıcı girdisi" beslemesi
        if (!ec_.alphabet.empty()) {
            for (size_t i = 0; i < 16; i++) {
                // yol index'ine göre alfabe gezintisi (farklı girdiler →
                // farklı hareket dalları)
                char c = ec_.alphabet[(pathIdx + i) % ec_.alphabet.size()];
                cfg.inputSeq.push_back((u64)(u8)c);
            }
        }

        PathInfo pi;
        pi.index = pathIdx;
        pi.forced = task.forced;

        SimProcess proc(exePath_, cfg);
        // dal kararı zorlayıcısı: kaydet + gerekirse çevir (tracer kurulurken bağlanır)
        proc.SetBranchDecider([&pi](u64 site, bool natural) -> bool {
            bool want = natural;
            auto it = pi.forced.find(site);
            if (it != pi.forced.end()) want = it->second;
            pi.taken[site] = want;
            return want;
        });

        SimReport rep = proc.Run();
        pi.coverage = rep.distinctAddrs;
        pi.instructions = rep.instructions;
        pi.branches = rep.branches;
        pi.exitCode = rep.exitCode;
        pi.stopReason = rep.stopReason;
        pi.console = rep.console.size() > 160 ? rep.console.substr(0, 160) + "..."
                                              : rep.console;
        paths_.push_back(pi);
        for (auto& [site, t] : pi.taken) sitesSeen_.insert(site);

        // birleşik kapsam büyüt (çalıştırılan adres kümesi)
        for (u64 a : proc.tracer().SeenAddrs()) unionCov_.insert(a);

        // BFS genişlemesi: bu koşuda ALINMIŞ kararın TERSİNİ zorla
        if (paths_.size() < ec_.pathBudget) {
            for (auto& [site, takenVal] : pi.taken) {
                if (pi.forced.count(site)) continue;   // zaten zorlanmış
                Task nt = task;
                nt.forced[site] = !takenVal;            // tersine çevir
                nt.inputIdx = (size_t)pathIdx;
                queue.push_back(std::move(nt));
                if (queue.size() + paths_.size() >= ec_.pathBudget * 2) break;
            }
        }
        pathIdx++;
    }
    return paths_;
}

std::string Explorer::Report() const {
    std::string s;
    char b[256];
    s += "== EXPLORE — tum olasiliklar taramasi ==\n";
    snprintf(b, sizeof b, "  yol sayisi: %zu / butce %zu | dal noktasi kesfedildi: %zu\n",
             paths_.size(), ec_.pathBudget, sitesSeen_.size());
    s += b;
    s += "  ----------------------------------------------------------------\n";
    for (auto& p : paths_) {
        snprintf(b, sizeof b,
                 "  yol %-3d | kapsam %-7zu | komut %-8zu | dallanma %-6zu | "
                 "dur %-10s | zorlanan %zu\n",
                 p.index, p.coverage, p.instructions, p.branches,
                 p.stopReason.c_str(), p.forced.size());
        s += b;
        if (!p.console.empty()) {
            std::string c = p.console;
            for (auto& ch : c) if (ch == '\n') ch = ' ';
            snprintf(b, sizeof b, "           cikti: %s\n", c.c_str());
            s += b;
        }
    }
    s += "  not: her yol = bastan K0..K10 tam benzetim (deterministik tekrar).\n";
    s += "       zorlama = jcc oncesi flag cevirimi (ZF/CF/SF/OF...) — CPU gercek.\n";
    s += "       girdi alfabesi: \"";
    s += ec_.alphabet;
    s += "\" (GetAsyncKeyState/stdin/recv-sanal noktalarina beslenir).\n";
    return s;
}

} // namespace gt
