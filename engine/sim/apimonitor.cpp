// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — engine/sim/apimonitor.cpp
//  API MONITOR V2 uygulaması — tasarım için apimonitor.h'ye bak.
// ============================================================================
#include "sim/apimonitor.h"
#include "sim/process.h"
#include "sim/godmode.h"
#include "core/log.h"
#include "core/util.h"
#include <algorithm>
#include <deque>
#include <set>

namespace gt {

ApiMonitor::ApiMonitor(const std::string& exePath, SimConfig base,
                       size_t pathBudget, size_t insnBudget)
    : exePath_(exePath), base_(std::move(base)),
      pathBudget_(pathBudget < 1 ? 1 : pathBudget), insnBudget_(insnBudget) {}

// ---------------------------------------------------------------------------
// [M1] statik öngörü — PE import tablosu (IAT düzeni) + katalog durumu
// ---------------------------------------------------------------------------
void ApiMonitor::PredictStatic(ApiMonitorReport& r) {
    PE pe;
    if (!pe.Load(exePath_)) {
        r.error = "PE yuklenemedi";
        return;
    }
    arch64_ = (pe.GetArch() == Arch::X86_64);
    ApiCatalog::CoverageReport cov = ApiCatalog::CoverageForImports(pe.Imports());
    // katalog satırlarını dll!func haritasına dök
    std::map<std::string, std::string> statusOf;
    for (auto& row : cov.rows)
        statusOf[row.dll + "!" + row.func] = ApiCatalog::StatusName(row.status);

    for (auto& d : pe.Imports()) {
        for (auto& fn : d.funcs) {
            ApiMonitorReport::Predicted p;
            p.dll = d.name;
            p.func = fn.name;
            p.status = statusOf.count(d.name + "!" + fn.name)
                           ? statusOf[d.name + "!" + fn.name] : "BILINMIYOR";
            r.predicted.push_back(p);
        }
    }
    r.predictedTotal = r.predicted.size();
}

// ---------------------------------------------------------------------------
// [M2]+[M3] koşu sayesinde sıralı gözlem + eşleşme
// ---------------------------------------------------------------------------
ApiMonitorReport ApiMonitor::Run() {
    ApiMonitorReport r;
    PredictStatic(r);
    if (!r.error.empty()) return r;

    // ---- koşu sınıfları: doğal yol + girdi sınıfları (bütçeli) ----
    struct RunClass {
        std::string label;
        std::string keySeq;      // boş → doğal
    };
    std::deque<RunClass> classes;
    classes.push_back({"natural", ""});
    if (pathBudget_ > 1) classes.push_back({"keys:W", "WWWWWWWWWWWWWWWW"});
    if (pathBudget_ > 2) classes.push_back({"keys:A", "AAAAAAAAAAAAAAAA"});
    if (pathBudget_ > 3) classes.push_back({"keys:0", "0000000000000000"});
    if (pathBudget_ > 4) classes.push_back({"recv:FULL", ""});

    std::vector<ApiSeqEvent> all;         // tüm yolların olayları
    std::set<std::string> observedUniqueSet;
    int pathIdx = 0;
    u64 seq = 0;

    while (!classes.empty() && (size_t)pathIdx < pathBudget_) {
        RunClass rc = classes.front();
        classes.pop_front();

        SimConfig cfg = base_;
        cfg.maxInstructions = insnBudget_;
        cfg.apiCallLimit = insnBudget_ / 2 + 1000;
        cfg.traceFull = false;           // iz dosyası YOK — yalız bellek
        cfg.quiet = true;
        cfg.verbose = false;
        cfg.recvClass = (rc.label == "recv:FULL") ? 3 : -1;
        for (char c : rc.keySeq) cfg.inputSeq.push_back((u64)(u8)c);

        // API kancası: sıra + insn damgasıyla her olayı topla.
        // Not: godSink olmadan insnNo (godSeq_) artmaz — sayacı besleyecek
        // hafif bir sink veriyoruz (durum saklamıyor, yalnız sayaç).
        int curPath = pathIdx;
        auto api = [&](const GodApiEvent& ev) {
            ApiSeqEvent e;
            e.seq = ++seq;
            e.insnNo = ev.insnNo;
            e.caller = ev.caller;
            e.api = ev.dll + "!" + ev.func;
            for (int i = 0; i < 4; i++) e.args[i] = ev.args[i];
            e.ret = ev.ret;
            e.pathIdx = curPath;
            e.note = ev.note;
            all.push_back(e);
            observedUniqueSet.insert(e.api);
        };

        SimProcess proc(exePath_, cfg);
        proc.SetGodHooks(
            [](const GodSnap&) { /* sayaç: godSeq_ ilerlesin — insnNo damgası */ },
            [](const GodIndirect&) {},
            api);
        SimReport sr = proc.Run();
        (void)sr;
        pathIdx++;
    }

    // ---- zaman çizelgesi: insn sırasına göre (doğal yol öncelikli) ----
    std::stable_sort(all.begin(), all.end(),
                     [](const ApiSeqEvent& a, const ApiSeqEvent& b) {
                         if (a.pathIdx != b.pathIdx) return a.pathIdx < b.pathIdx;
                         return a.insnNo < b.insnNo;
                     });
    r.timelineTotal = all.size();
    size_t lim = all.size() < 400 ? all.size() : 400;
    r.timeline.assign(all.begin(), all.begin() + (long)lim);

    r.observedUniqueTotal = observedUniqueSet.size();
    r.observedUnique.assign(observedUniqueSet.begin(), observedUniqueSet.end());

    // ---- [M3] eşleşme: öngörülen ne kadarı koşuda görüldü? ----
    std::set<std::string> predictedSet;
    for (auto& p : r.predicted) predictedSet.insert(p.dll + "!" + p.func);
    size_t observed = 0;
    for (auto& u : observedUniqueSet)
        if (predictedSet.count(u)) observed++;
    if (!predictedSet.empty())
        r.observedPct = 100.0 * (double)observed / (double)predictedSet.size();
    for (auto& p : predictedSet)
        if (!observedUniqueSet.count(p))
            r.unobserved.push_back(p);

    r.ok = true;
    return r;
}

// ---------------------------------------------------------------------------
// insan raporu
// ---------------------------------------------------------------------------
std::string ApiMonitorReport::Report() const {
    std::string s;
    char b[256];
    s += "== API MONITOR V2 — açmadan sıralı API tespiti ==\n";
    snprintf(b, sizeof b, "  [M1] öngörü (IAT sırası): %zu import %s\n",
             predictedTotal, predictedTotal ? "" : "(import yok)");
    s += b;
    // statik listeden ilk satırlar
    for (size_t i = 0; i < predicted.size() && i < 12; i++) {
        snprintf(b, sizeof b, "    %2zu. %s!%s [%s]\n", i + 1,
                 predicted[i].dll.c_str(), predicted[i].func.c_str(),
                 predicted[i].status.c_str());
        s += b;
    }
    if (predicted.size() > 12) s += "    ...\n";
    snprintf(b, sizeof b,
             "  [M2] koşu gözlemi: %zu olay / %zu benzersiz API (zaman çizelgesi %zu satır)\n",
             timelineTotal, observedUniqueTotal, timeline.size());
    s += b;
    for (size_t i = 0; i < timeline.size() && i < 10; i++) {
        snprintf(b, sizeof b, "    #%llu [insn %llu] 0x%llX → %s\n",
                 (unsigned long long)timeline[i].seq,
                 (unsigned long long)timeline[i].insnNo,
                 (unsigned long long)timeline[i].caller,
                 timeline[i].api.c_str());
        s += b;
    }
    if (timeline.size() > 10) s += "    ...\n";
    snprintf(b, sizeof b, "  [M3] eşleşme: öngörülen %.1f%% koşuda görüldü | kullanılmayan: %zu\n",
             observedPct, unobserved.size());
    s += b;
    for (size_t i = 0; i < unobserved.size() && i < 8; i++)
        s += "    - " + unobserved[i] + "\n";
    if (unobserved.size() > 8) s += "    ...\n";
    return s;
}

} // namespace gt
