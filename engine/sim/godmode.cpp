// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — engine/sim/godmode.cpp
//  GOD MODE — SSS TIER — MVP KOŞU uygulaması. Tasarım için godmode.h'ye bak.
//
//  v4 değişiklikleri (BASE full/ultra/func/explore modlarına DOKUNULMADI):
//   [x1] 32-bit farkındalığı: eax..esp adları, 4-baytlık yığın penceresi,
//        x86 dispatchers anahtar çözümü
//   [opt] BFS kuyruğu deque (O(1) pop — v3'te erase(begin) O(n)) +
//        görev imzası dedup'ı (aynı koşuyu tekrar tekrar koşma)
//   [v4] RunTask(): görev koşusu türlenmiş sınıfa açıldı (MEGA turları
//        aynı iskeleti kullanır — kod ikamesi yok)
// ============================================================================
#include "sim/godmode.h"
#include "sim/traceanalyst.h"
#include "core/log.h"
#include "core/util.h"
#include "format/pe.h"
#include <algorithm>
#include <capstone/capstone.h>
#include <cstdio>
#include <cstring>
#include <deque>
#include <sys/stat.h>

namespace gt {

static const char* kRegNames64[16] = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
};
static const char* kRegNames32[8] = {
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"
};

// mimariye göre register adı (idx<8 her iki mimari; idx>=8 yalnız x64)
static const char* RegNameFor(int idx, bool arch64) {
    if (idx < 0) return "?";
    if (!arch64) return idx < 8 ? kRegNames32[idx] : nullptr;
    return kRegNames64[idx];
}

// durum karması: 16 GPR + EFLAGS (FNV-1a)
static u64 HashState(const u64 regs[16], u64 eflags) {
    u64 h = 1469598103934665603ull;
    for (int i = 0; i < 16; i++) { h ^= regs[i]; h *= 1099511628211ull; }
    h ^= eflags; h *= 1099511628211ull;
    return h;
}

// hedef API köprü bölgesinde mi (shadow IAT / dyn stub / thread magic)?
static bool IsApiBridgeRegion(u64 va) {
    return (va >= 0x77000000ull && va < 0x77100000ull) ||
           (va >= Emulator::DYN_STUB_BASE && va < Emulator::DYN_STUB_BASE + Emulator::DYN_STUB_SIZE) ||
           Emulator::InThreadMagic(va);
}

GodModeRunner::GodModeRunner(const std::string& exePath, SimConfig base,
                             GodConfig gc)
    : exePath_(exePath), base_(std::move(base)), gc_(gc) {
    // v4: hedef PE mimarisi (32-bit korpus desteği)
    PE pe;
    if (pe.Load(exePath_))
        arch64_ = (pe.GetArch() == Arch::X86_64);
}

// ---------------------------------------------------------------------------
// görev imzası: aynı (zorlama haritası + recv sınıfı + girdi + tick) =
// aynı koşu — tekrar koşmak yeni bilgi vermez (v4 optimizasyon)
// ---------------------------------------------------------------------------
std::string GodModeRunner::TaskSignature(const Task& t) const {
    std::string s;
    char b[48];
    snprintf(b, sizeof b, "r%d|t%d|", t.recvClass, t.tickVariant);
    s += b;
    s += t.keySeq;
    s += "|";
    for (auto& [site, val] : t.forced) {
        snprintf(b, sizeof b, "%llx:%d;", (unsigned long long)site, val ? 1 : 0);
        s += b;
    }
    return s;
}

// ---------------------------------------------------------------------------
// tek görev koşusu: SimProcess kur + kancaları bağla + raporla
// (v4: Run() içinden ayrıldı — MEGA aynı iskeleti tur tur çağırır)
// ---------------------------------------------------------------------------
PathInfo GodModeRunner::RunTask(
    const Task& task, int pathIdx, SimConfig cfg,
    std::function<bool(u64, bool)> onBranch,
    std::function<void(const GodSnap&)> sink,
    std::function<void(const GodIndirect&)> ind,
    std::function<void(const GodApiEvent&)> api,
    std::set<u64>& unionCov, std::set<u64>& sitesSeen) {

    cfg.maxInstructions = gc_.insnBudgetPerPath;
    cfg.apiCallLimit = gc_.insnBudgetPerPath / 2 + 1000;
    // saydorlar ve dolaysız-dal çözümü için traceFull AÇIK; dosya:
    //   yol 0 → gerçek iz, diğerleri → /dev/null (maliyet yok)
    cfg.traceFull = true;
    cfg.tracePath = (pathIdx == 0) ? "kanit/godmode_trace.jsonl" : "/dev/null";
    cfg.traceXmm = false;
    cfg.traceStackWords = 0;
    cfg.quiet = true;
    cfg.verbose = false;
    cfg.recvClass = task.recvClass;

    // v4: tick olasılık sınıfı (GetTickCount tabanlı dallar için)
    if (task.tickVariant)
        cfg.fakeTick += (u32)task.tickVariant;

    // girdi alfabesi: görevin kendi girdi sınıfı (v3'te pathIdx rotasyonuydu;
    // v4'te görev imzasına bağlı — dedup olsa da DETERMİNİSTİK)
    if (!task.keySeq.empty()) {
        for (size_t i = 0; i < 16 && i < task.keySeq.size(); i++)
            cfg.inputSeq.push_back((u64)(u8)task.keySeq[i]);
    } else if (!gc_.keyAlphabet.empty()) {
        for (size_t i = 0; i < 16; i++)
            cfg.inputSeq.push_back((u64)(u8)gc_.keyAlphabet[(pathIdx + i) % gc_.keyAlphabet.size()]);
    }

    PathInfo pi;
    pi.index = pathIdx;
    pi.forced = task.forced;

    curPathIdx_ = pathIdx;
    SimProcess proc(exePath_, cfg);
    proc.SetBranchDecider([pi, onBranch](u64 site, bool natural) -> bool {
        (void)pi;
        return onBranch(site, natural);
    });
    proc.SetGodHooks(sink, ind, api);

    SimReport sr = proc.Run();
    pi.coverage = sr.distinctAddrs;
    pi.instructions = sr.instructions;
    pi.branches = sr.branches;
    pi.exitCode = sr.exitCode;
    pi.stopReason = sr.stopReason + (task.label.empty() ? "" : " [" + task.label + "]");
    pi.console = sr.console.size() > 120 ? sr.console.substr(0, 120) + "..."
                                         : sr.console;

    for (u64 a : proc.tracer().SeenAddrs()) unionCov.insert(a);
    // NOT: dal kararları ÇAĞIRANIN piShared'ına yazılır (onBranch kapanışı);
    // pi.taken oradan kopyalanır — siteOutcomes güncellemesi Run()'da
    return pi;
}

// ---------------------------------------------------------------------------
// ana koşu — BFS tarama + durum latisi + yakınsama + devirt + analyst
// ---------------------------------------------------------------------------
GodReportData GodModeRunner::Run() {
    rep_ = GodReportData{};
    lattice_.clear();
    seenHashes_.clear();
    indirects_.clear();
    siteOutcomes_.clear();
    apiEdges_.clear();
    hotPaths_.clear();
    callChain_.clear();
    lattice_.reserve(4096);

    ComputeStaticCoverage();
    ClassifyInputs();

    // ---- sink'ler: tracer'dan akan her şeyi latis + kenar kümesine ----
    // [G1] durum latisi: her adreste görülen TÜM register/flag/yığın durumları
    auto sink = [this](const GodSnap& s) {
        if (rep_.totalStates >= gc_.maxTotalStates) return;
        u64 h = HashState(s.regs, s.eflags);
        auto& hs = seenHashes_[s.addr];
        if (hs.count(h)) return;                    // aynı durum → tekilleştir
        if (hs.size() >= gc_.maxStatesPerAddr) return;   // adres tavanı
        hs.insert(h);

        GodState gs;
        memcpy(gs.regs, s.regs, sizeof gs.regs);
        gs.eflags = s.eflags;
        memcpy(gs.stack, s.stack, sizeof gs.stack);
        gs.pathIdx = curPathIdx_;
        gs.insnNo = s.insnNo;
        lattice_[s.addr].push_back(gs);
        rep_.totalStates++;
    };

    auto ind = [this](const GodIndirect& gi) {
        IndirectRecord r;
        r.site = gi.site;
        r.target = gi.target;
        memcpy(r.regs, gi.snap.regs, sizeof r.regs);
        r.eflags = gi.snap.eflags;
        r.pathIdx = curPathIdx_;
        r.insnNo = gi.snap.insnNo;
        indirects_.push_back(r);
    };

    auto api = [this](const GodApiEvent& ev) {
        std::string key = ev.dll + "!" + ev.func;
        apiEdges_[{ev.caller, key}]++;
    };

    // ---- BFS görev kuyruğu (v4: deque + imza dedup) ----
    std::deque<Task> queue;
    std::set<std::string> seenSigs;

    auto enqueue = [&](Task&& t) {
        std::string sig = TaskSignature(t);
        if (seenSigs.count(sig)) return;          // v4 optimizasyon: tekrar yok
        seenSigs.insert(sig);
        queue.push_back(std::move(t));
    };

    Task t0;                                       // yol 0: doğal koşu
    enqueue(std::move(t0));
    if (gc_.recvClasses) {
        const char* names[4] = {"EMPTY", "ERROR", "SHORT", "FULL"};
        for (int c = 0; c < 4; c++) {
            Task t;
            t.recvClass = c;
            t.label = std::string("recv:") + names[c];
            enqueue(std::move(t));
        }
    }

    int pathIdx = 0;
    std::set<u64> unionCov;
    std::set<u64> sitesSeen;

    while (!queue.empty() && (size_t)pathIdx < gc_.pathBudget) {
        Task task = queue.front();
        queue.pop_front();

        // dal kararı: doğal + görev zorlaması; pi.taken'a yaz
        PathInfo piShared;
        piShared.forced = task.forced;
        auto onBranch = [&piShared](u64 site, bool natural) -> bool {
            bool want = natural;
            auto it = piShared.forced.find(site);
            if (it != piShared.forced.end()) want = it->second;
            piShared.taken[site] = want;
            return want;
        };

        PathInfo pi = RunTask(task, pathIdx, base_, onBranch, sink, ind, api,
                              unionCov, sitesSeen);
        pi.taken = piShared.taken;      // dal kararları çağırandaki paylaşımda
        // dal yönü istatistikleri (site → hangi yönler görüldü)
        for (auto& [site, takenVal] : pi.taken) {
            sitesSeen.insert(site);
            auto& outs = siteOutcomes_[site];
            if (takenVal) outs.first = true; else outs.second = true;
        }
        rep_.pathList.push_back(pi);

        // yakınsama kaydı: yol → kümülatif birleşik kapsam
        rep_.convergence.push_back(unionCov.size());

        // BFS genişlemesi: yeni dal noktalarının TERSİNE çevir
        if (rep_.pathList.size() < gc_.pathBudget) {
            for (auto& [site, takenVal] : pi.taken) {
                if (pi.forced.count(site)) continue;
                Task nt = task;
                nt.forced[site] = !takenVal;
                nt.label = "";
                enqueue(std::move(nt));
                if (queue.size() + rep_.pathList.size() >= gc_.pathBudget * 2) break;
            }
        }
        pathIdx++;
    }

    rep_.paths = rep_.pathList.size();
    rep_.unionCoverage = unionCov.size();
    rep_.branchSites = sitesSeen.size();
    for (auto& [s, outs] : siteOutcomes_)
        if (outs.first && outs.second) rep_.branchSitesBoth++;

    // kapsam yüzdesi
    if (rep_.staticCodeAddrs) {
        size_t inImg = 0;
        for (u64 a : unionCov)
            if (staticCode_.count(a)) inImg++;
        rep_.coveragePct = 100.0 * (double)inImg / (double)rep_.staticCodeAddrs;
    }
    if (rep_.branchSites)
        rep_.branchBothPct = 100.0 * (double)rep_.branchSitesBoth /
                             (double)rep_.branchSites;

    // durum latisi istatistikleri
    rep_.addrsWithStates = lattice_.size();
    for (auto& [a, v] : lattice_) {
        (void)a;
        if (v.size() >= 2) rep_.addrsMultiState++;
    }

    // ---- dolaysız dal / dispatcher analizi ----
    ComputeDispatchers();

    // ---- Trace-Analyst: ana yol izi ----
    rep_.tracePath = "kanit/godmode_trace.jsonl";
    struct stat st{};
    if (stat(rep_.tracePath.c_str(), &st) == 0) rep_.traceBytes = (u64)st.st_size;
    if (rep_.traceBytes > 0)
        rep_.analyst = TraceAnalyst::Analyze(rep_.tracePath, 20);

    // ---- durum latisini JSONL'a yaz (drill-down API'si için) ----
    if (gc_.writeStates) WriteStates();

    return rep_;
}

// ---------------------------------------------------------------------------
// [G6a] statik kapsam: çalıştırılabilir bölüm(ler)in doğrusal capstone taraması
// ---------------------------------------------------------------------------
void GodModeRunner::ComputeStaticCoverage() {
    staticCode_.clear();
    PE pe;
    if (!pe.Load(exePath_)) return;

    FILE* f = fopen(exePath_.c_str(), "rb");
    if (!f) return;

    csh cs = 0;
    cs_mode m = (pe.GetArch() == Arch::X86_64) ? CS_MODE_64 : CS_MODE_32;
    if (cs_open(CS_ARCH_X86, m, &cs) != CS_ERR_OK) { fclose(f); return; }

    for (auto& sec : pe.Sections()) {
        if (!sec.executable || !sec.rawSize) continue;
        std::vector<u8> buf(sec.rawSize);
        if (fseek(f, (long)sec.rawOffset, SEEK_SET) != 0) continue;
        if (fread(buf.data(), 1, buf.size(), f) != buf.size()) continue;

        u64 va = sec.va;
        size_t off = 0;
        while (off < buf.size()) {
            cs_insn* ins = nullptr;
            size_t n = cs_disasm(cs, buf.data() + off, buf.size() - off,
                                 va + off, 1, &ins);
            if (n != 1 || !ins) break;        // tarama koptu → bölümü bırak
            staticCode_.insert(ins->address);
            off += ins->size;
            cs_free(ins, 1);
        }
    }
    cs_close(&cs);
    fclose(f);
    rep_.staticCodeAddrs = staticCode_.size();
}

// ---------------------------------------------------------------------------
// [G3] girdi sınıfı etiketleri
// ---------------------------------------------------------------------------
void GodModeRunner::ClassifyInputs() {
    rep_.inputClasses.push_back("natural");
    rep_.inputClasses.push_back("keys:" + gc_.keyAlphabet);
    if (gc_.recvClasses) {
        rep_.inputClasses.push_back("recv:EMPTY");
        rep_.inputClasses.push_back("recv:ERROR");
        rep_.inputClasses.push_back("recv:SHORT");
        rep_.inputClasses.push_back("recv:FULL");
    }
}

// ---------------------------------------------------------------------------
// [G2] dispatcher analizi: dolaysız dal kayıtlarından devirt koridoru
// v4: mimari farkındalıklı anahtar adları (32-bit: eax..esp)
// ---------------------------------------------------------------------------
void GodModeRunner::ComputeDispatchers() {
    // siteye göre grupla (API köprüsü hedefleri hariç — bunlar IAT/stub çağrısı)
    std::map<u64, std::vector<const IndirectRecord*>> bySite;
    std::set<std::pair<u64, u64>> uniqEdges;
    for (auto& r : indirects_) {
        if (IsApiBridgeRegion(r.target)) continue;
        bySite[r.site].push_back(&r);
        uniqEdges.insert({r.site, r.target});
    }
    rep_.indirectSites = bySite.size();
    rep_.indirectEdges = uniqEdges.size();

    std::vector<DispatcherCandidate> cands;
    for (auto& [site, recs] : bySite) {
        // uniq hedefler
        std::set<u64> tg;
        for (auto* r : recs) tg.insert(r->target);
        // durum latisindeki benzersiz durum sayısı (anahtar çeşitliliği)
        size_t st = 0;
        auto lit = lattice_.find(site);
        if (lit != lattice_.end()) st = lit->second.size();

        DispatcherCandidate c;
        c.site = site;
        c.indirect = true;
        c.distinctStates = st;
        c.targets.assign(tg.begin(), tg.end());

        // ---- anahtar register analizi ----
        // bir register ANAHTAR'dır: değerleri hedefleri (neredeyse) tam
        // belirliyorsa. Ölçüt: reg'nin her benzersiz değeri tek hedefe
        // eşleniyor (saf eşleme oranı) VE en az 2 (değer→hedef) çifti var.
        const int nRegs = arch64_ ? 16 : 8;      // v4: x86'da 8 GPR
        int bestReg = -1;
        double bestPurity = 0.0;
        std::map<u64, std::set<u64>> bestMap;
        for (int ri = 0; ri < nRegs; ri++) {
            std::map<u64, std::set<u64>> v2t;      // değer → hedef kümesi
            for (auto* r : recs) v2t[r->regs[ri]].insert(r->target);
            if (v2t.size() < 2) continue;          // az çeşitlilik → ayırt etmez
            size_t pure = 0, total = 0;
            for (auto& [v, ts] : v2t) {
                (void)v;
                total++;
                if (ts.size() == 1) pure++;
            }
            double purity = (double)pure / (double)total;
            if (purity > bestPurity && purity >= 0.999) {
                bestPurity = purity;
                bestReg = ri;
                bestMap = v2t;
            }
        }
        if (bestReg >= 0) {
            c.keyRegIdx = bestReg;
            c.keyRegName = RegNameFor(bestReg, arch64_);
            for (auto& [v, ts] : bestMap) {
                if (ts.size() != 1) continue;
                char b[96];
                snprintf(b, sizeof b, "%s=0x%llX -> 0x%llX",
                         c.keyRegName.c_str(), (unsigned long long)v,
                         (unsigned long long)*ts.begin());
                c.keyToTarget.push_back(b);
                if (c.keyToTarget.size() >= 24) break;
            }
        }

        // adaylık: çok hedef VEYA çok durum (her ikisi de devirt sinyali)
        if (tg.size() >= 2 || st >= 3) cands.push_back(std::move(c));
    }

    // sıralama: (hedef sayısı) × (durum sayısı) — en "dispatcher" olan önde
    std::sort(cands.begin(), cands.end(),
              [](const DispatcherCandidate& a, const DispatcherCandidate& b) {
                  return a.targets.size() * std::max<size_t>(a.distinctStates, 1) >
                         b.targets.size() * std::max<size_t>(b.distinctStates, 1);
              });
    if (cands.size() > 16) cands.resize(16);
    rep_.dispatchers = std::move(cands);
}

// ---------------------------------------------------------------------------
// durum latisi JSONL (drill-down: /api/god/states?addr=)
// v4: mimariye göre register seti (x86: 8 GPR, eax..esp)
// ---------------------------------------------------------------------------
void GodModeRunner::WriteStates() {
    FILE* f = fopen(statesPath_.c_str(), "w");
    if (!f) return;
    const int nRegs = arch64_ ? 16 : 8;
    for (auto& [addr, states] : lattice_) {
        for (auto& s : states) {
            char line[1024];
            std::string regs;
            char b[64];
            for (int i = 0; i < nRegs; i++) {
                snprintf(b, sizeof b, "\"%s\":\"0x%llx\"%s", RegNameFor(i, arch64_),
                         (unsigned long long)s.regs[i], i < nRegs - 1 ? "," : "");
                regs += b;
            }
            std::string stack;
            for (int w = 0; w < 6; w++) {
                snprintf(b, sizeof b, "\"0x%llx\"%s",
                         (unsigned long long)s.stack[w], w < 5 ? "," : "");
                stack += b;
            }
            snprintf(line, sizeof line,
                     "{\"addr\":\"0x%llx\",\"path\":%d,\"n\":%llu,"
                     "\"regs\":{%s},\"eflags\":\"0x%llx\",\"stack\":[%s]}\n",
                     (unsigned long long)addr, s.pathIdx,
                     (unsigned long long)s.insnNo, regs.c_str(),
                     (unsigned long long)s.eflags, stack.c_str());
            fwrite(line, 1, strlen(line), f);
        }
    }
    fclose(f);
}

// ---------------------------------------------------------------------------
// adres için durum satırları (JSON dizi metni)
// ---------------------------------------------------------------------------
std::string GodModeRunner::StatesJsonFor(u64 addr, size_t limit) const {
    auto it = lattice_.find(addr);
    std::string arr;
    if (it == lattice_.end()) return "[]";
    const int nRegs = arch64_ ? 16 : 8;
    size_t n = 0;
    bool first = true;
    for (auto& s : it->second) {
        if (n++ >= limit) break;
        if (!first) arr += ",";
        first = false;
        char b[512];
        std::string regs, stack;
        char cb[64];
        for (int i = 0; i < nRegs; i++) {
            snprintf(cb, sizeof cb, "\"%s\":\"0x%llx\"%s", RegNameFor(i, arch64_),
                     (unsigned long long)s.regs[i], i < nRegs - 1 ? "," : "");
            regs += cb;
        }
        for (int w = 0; w < 6; w++) {
            snprintf(cb, sizeof cb, "\"0x%llx\"%s",
                     (unsigned long long)s.stack[w], w < 5 ? "," : "");
            stack += cb;
        }
        snprintf(b, sizeof b,
                 "{\"path\":%d,\"n\":%llu,\"regs\":{%s},"
                 "\"eflags\":\"0x%llx\",\"stack\":[%s]}",
                 s.pathIdx, (unsigned long long)s.insnNo, regs.c_str(),
                 (unsigned long long)s.eflags, stack.c_str());
        arr += b;
    }
    return "[" + arr + "]";
}

// ---------------------------------------------------------------------------
// insan raporu
// ---------------------------------------------------------------------------
std::string GodModeRunner::Report() const {
    std::string s;
    char b[320];
    s += "== GOD MODE — SSS TIER — MVP KOSU ==\n";
    s += "  (BASE modlar degismedi: full/ultra/func/explore aynen durur)\n";
    snprintf(b, sizeof b, "  hedef: %s | yol: %zu / butce %zu | birlesik kapsam: %zu adres\n",
             arch64_ ? "x86-64" : "x86-32", rep_.paths, gc_.pathBudget,
             rep_.unionCoverage);
    s += b;
    snprintf(b, sizeof b, "  statik .text adres: %zu | dinamik kapsam: %.1f%%\n",
             rep_.staticCodeAddrs, rep_.coveragePct);
    s += b;
    snprintf(b, sizeof b, "  dal noktasi: %zu | iki yonu gorulen: %zu (%.1f%%)\n",
             rep_.branchSites, rep_.branchSitesBoth, rep_.branchBothPct);
    s += b;
    snprintf(b, sizeof b, "  durum latisi: %zu adres / %zu durum / cok-durumlu: %zu\n",
             rep_.addrsWithStates, rep_.totalStates, rep_.addrsMultiState);
    s += b;
    snprintf(b, sizeof b, "  dolaysiz dal: %zu nokta / %zu kenar (API kopru haric)\n",
             rep_.indirectSites, rep_.indirectEdges);
    s += b;

    // yakinsama egrisi
    s += "  yakinsama (yol -> kumulatif kapsam): ";
    for (size_t i = 0; i < rep_.convergence.size() && i < 24; i++) {
        snprintf(b, sizeof b, "%s%zu", i ? "," : "", rep_.convergence[i]);
        s += b;
    }
    s += "\n";

    // girdi siniflari
    s += "  girdi siniflari: ";
    for (size_t i = 0; i < rep_.inputClasses.size(); i++) {
        s += (i ? ", " : "");
        s += rep_.inputClasses[i];
    }
    s += "\n";

    // dispatcher adaylari
    if (!rep_.dispatchers.empty()) {
        s += "  ---- DEVIRT KORIDORU: dispatcher adaylari ----\n";
        size_t k = 0;
        for (auto& d : rep_.dispatchers) {
            if (k++ >= 8) break;
            snprintf(b, sizeof b,
                     "  0x%llX | hedef %zu | durum %zu | anahtar: %s\n",
                     (unsigned long long)d.site, d.targets.size(),
                     d.distinctStates,
                     d.keyRegIdx >= 0 ? d.keyRegName.c_str() : "(belirsiz)");
            s += b;
            for (auto& ln : d.keyToTarget) {
                if (&ln - &d.keyToTarget[0] >= 6) { s += "      ...\n"; break; }
                s += "      " + ln + "\n";
            }
        }
    }
    s += rep_.analyst.Summary();
    return s;
}

} // namespace gt
