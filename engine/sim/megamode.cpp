// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — engine/sim/megamode.cpp
//  MEGA KOŞU uygulaması — tasarım için megamode.h'ye bak.
// ============================================================================
#include "sim/megamode.h"
#include "core/log.h"
#include "core/util.h"
#include "format/pe.h"
#include <algorithm>
#include <sys/stat.h>

namespace gt {

// hedef API köprü bölgesinde mi? (godmode ile aynı ölçüt)
static bool MegaIsApiBridge(u64 va) {
    return (va >= 0x77000000ull && va < 0x77100000ull) ||
           (va >= Emulator::DYN_STUB_BASE && va < Emulator::DYN_STUB_BASE + Emulator::DYN_STUB_SIZE) ||
           Emulator::InThreadMagic(va);
}

MegaRunner::MegaRunner(const std::string& exePath, SimConfig base, MegaConfig mc)
    : GodModeRunner(exePath, std::move(base), GodConfig{}), mc_(mc) {
    // GOD iskelet yapılandırması (RunTask bunu okur)
    gc_.pathBudget = mc_.rounds * mc_.pathBudgetPerRound + 8;   // tavan
    gc_.insnBudgetPerPath = mc_.insnBudgetPerPath;
    gc_.maxStatesPerAddr = mc_.maxStatesPerAddr;
    gc_.maxTotalStates = mc_.maxTotalStates;
    gc_.recvClasses = mc_.recvClasses;
    gc_.keyAlphabet = mc_.keyAlphabet;
    gc_.writeStates = false;    // MEGA kanıtı kendi JSON'unda — states dosyası yok

    pe_ = std::make_unique<PE>();
    if (!pe_->Load(exePath_)) pe_.reset();
}

// ---------------------------------------------------------------------------
// sembol adı: "call DamageFonksiyonPointeri" gösterimi — PE COFF/export
// sembolleri doğrudan VA'dan çözülür; yoksa sub_XXXX
// ---------------------------------------------------------------------------
std::string MegaRunner::SymFor(u64 va) const {
    if (pe_) {
        std::string s = pe_->SymbolAt(va);
        if (!s.empty() && s.rfind("sub_", 0) != 0) return s;
    }
    return "sub_" + ToHex(va);
}

size_t MegaRunner::UniqTargets() const {
    std::set<u64> t;
    for (auto& r : indirects_)
        if (!MegaIsApiBridge(r.target)) t.insert(r.target);
    return t.size();
}

size_t MegaRunner::UniqEdges() const {
    std::set<std::pair<u64, u64>> e;
    for (auto& r : indirects_)
        if (!MegaIsApiBridge(r.target)) e.insert({r.site, r.target});
    return e.size();
}

// ---------------------------------------------------------------------------
// ana koşu — tur çevrimi [X1]
// ---------------------------------------------------------------------------
MegaReportData MegaRunner::Run() {
    mrep_ = MegaReportData{};
    lattice_.clear();
    seenHashes_.clear();
    indirects_.clear();
    siteOutcomes_.clear();
    apiEdges_.clear();
    apiEvents0_.clear();
    indirects0_.clear();
    unionCov_.clear();
    sitesSeen_.clear();
    lattice_.reserve(4096);

    ComputeStaticCoverage();
    mrep_.staticCodeAddrs = rep_.staticCodeAddrs;

    // girdi sınıfı etiketleri [X2]
    mrep_.inputClasses.push_back("natural");
    if (mc_.keyClasses) {
        for (char c : mc_.keyAlphabet)
            mrep_.inputClasses.push_back(std::string("keys:") + c);
        mrep_.inputClasses.push_back("keys:NULL");     // "hiç tuşa basılmadı"
    }
    if (mc_.recvClasses) {
        mrep_.inputClasses.push_back("recv:EMPTY");
        mrep_.inputClasses.push_back("recv:ERROR");
        mrep_.inputClasses.push_back("recv:SHORT");
        mrep_.inputClasses.push_back("recv:FULL");
    }
    if (mc_.tickClasses) {
        mrep_.inputClasses.push_back("tick:odd");      // GetTickCount paritesi
    }

    // ---- kancalar (GOD ile aynı) ----
    auto sink = [this](const GodSnap& s) {
        if (rep_.totalStates >= gc_.maxTotalStates) return;
        u64 h = 0xcbf29ce484222325ull;
        for (int i = 0; i < 16; i++) { h ^= s.regs[i]; h *= 0x100000001b3ull; }
        h ^= s.eflags; h *= 0x100000001b3ull;
        auto& hs = seenHashes_[s.addr];
        if (hs.count(h)) return;
        if (hs.size() >= gc_.maxStatesPerAddr) return;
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
        if (curPathIdx_ == 0) indirects0_.push_back(r);   // [X6] anlatı
    };
    auto api = [this](const GodApiEvent& ev) {
        apiEdges_[{ev.caller, ev.dll + "!" + ev.func}]++;
        if (curPathIdx_ == 0) apiEvents0_.push_back(ev);   // [X6] anlatı
    };

    // ---- görev kuyruğu: öncelikli (dispatcher'a ULAŞAN konfigürasyonlar) ----
    std::deque<Task> hiQ, loQ;                 // [X3] öncelik: hiQ önce
    std::set<std::string> seenSigs;
    auto enqueue = [&](Task&& t, bool hi) {
        std::string sig = TaskSignature(t);
        if (seenSigs.count(sig)) return;
        seenSigs.insert(sig);
        (hi ? hiQ : loQ).push_back(std::move(t));
    };

    // tur 0 tohumları: doğal + recv sınıfları
    enqueue(Task{}, false);
    if (mc_.recvClasses) {
        const char* names[4] = {"EMPTY", "ERROR", "SHORT", "FULL"};
        for (int c = 0; c < 4; c++) {
            Task t;
            t.recvClass = c;
            t.label = std::string("recv:") + names[c];
            enqueue(std::move(t), false);
        }
    }

    int pathIdx = 0;
    const int pathHardCap = (int)(mc_.rounds * mc_.pathBudgetPerRound + 8);

    // ================= TUR ÇEVRİMİ [X1] =================
    for (size_t round = 0; round < mc_.rounds; round++) {
        size_t pathsThisRound = 0;
        const size_t stBefore = rep_.totalStates;
        const size_t tgBefore = UniqTargets();
        const size_t eBefore  = UniqEdges();
        const size_t covBefore = unionCov_.size();

        // tur içi tohumlar [X2]: olasılık zinciri sınıfları
        if (round == 1 && mc_.keyClasses) {
            for (char c : mc_.keyAlphabet) {
                Task t;
                t.keySeq = std::string(16, c);
                t.label = std::string("keys:") + c;
                enqueue(std::move(t), false);
            }
            Task tNull;                        // "hiç" sınıfı — girdi yok
            tNull.keySeq = " ";                // 16 adet 0 girdisi (boşluk=0)
            tNull.label = "keys:NULL";
            enqueue(std::move(tNull), false);
        }
        if (round == 2 && mc_.tickClasses) {
            Task t;                             // GetTickCount paritesi çevir
            t.tickVariant = 1;
            t.label = "tick:odd";
            enqueue(std::move(t), false);
        }

        while ((!hiQ.empty() || !loQ.empty()) &&
               pathsThisRound < mc_.pathBudgetPerRound &&
               pathIdx < pathHardCap) {
            Task task = hiQ.empty() ? std::move(loQ.front()) : std::move(hiQ.front());
            (hiQ.empty() ? loQ : hiQ).pop_front();

            // dal kararları: doğal + zorlama → piShared.taken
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
                                 unionCov_, sitesSeen_);
            pi.taken = piShared.taken;      // dal kararları çağırandaki paylaşımda
            for (auto& [site, takenVal] : pi.taken) {
                sitesSeen_.insert(site);
                auto& outs = siteOutcomes_[site];
                if (takenVal) outs.first = true; else outs.second = true;
            }
            mrep_.pathList.push_back(pi);
            mrep_.convergence.push_back(unionCov_.size());
            pathsThisRound++;
            pathIdx++;

            // ---- BFS genişlemesi: yeni dal noktalarını ters çevir ----
            for (auto& [site, takenVal] : pi.taken) {
                if (pi.forced.count(site)) continue;
                Task nt = task;
                nt.forced[site] = !takenVal;
                nt.label = "";
                // [X3] bu yol dolaysız çağrıya ULAŞTI mı? (öncelik)
                bool reachedDispatch = false;
                for (auto& r : indirects_)
                    if (r.pathIdx == pi.index && !MegaIsApiBridge(r.target)) {
                        reachedDispatch = true;
                        break;
                    }
                enqueue(std::move(nt), reachedDispatch);
            }
        }

        // ---- tur ölçümü ----
        MegaRoundInfo ri;
        ri.round = (int)round;
        ri.paths = pathsThisRound;
        ri.newStates = rep_.totalStates - stBefore;
        ri.newTargets = UniqTargets() - tgBefore;
        ri.newEdges = UniqEdges() - eBefore;
        ri.newCoverage = unionCov_.size() - covBefore;
        ri.totalStates = rep_.totalStates;
        ri.totalTargets = UniqTargets();
        ri.totalEdges = UniqEdges();
        ri.unionCoverage = unionCov_.size();
        if (rep_.staticCodeAddrs) {
            size_t inImg = 0;
            for (u64 a : unionCov_)
                if (staticCode_.count(a)) inImg++;
            ri.coveragePct = 100.0 * (double)inImg / (double)rep_.staticCodeAddrs;
        }
        size_t both = 0;
        for (auto& [s, outs] : siteOutcomes_)
            if (outs.first && outs.second) both++;
        ri.branchBothPct = sitesSeen_.empty() ? 0 :
            100.0 * (double)both / (double)sitesSeen_.size();
        size_t resolved = 0;
        AnalyzeResolution(resolved);
        ri.resolvedSites = resolved;

        mrep_.roundList.push_back(ri);

        // ---- [X4] SABİT NOKTA: öğrenme doydu mu? ----
        if (ri.newStates == 0 && ri.newTargets == 0 && ri.newEdges == 0 &&
            ri.newCoverage == 0 && round > 0) {
            mrep_.fixpoint = true;
            mrep_.fixpointRound = (int)round;
            break;
        }
    }

    // ================= SONUÇ TOPLAMA =================
    mrep_.rounds = mrep_.roundList.size();
    mrep_.unionCoverage = unionCov_.size();
    mrep_.branchSites = sitesSeen_.size();
    mrep_.totalStates = rep_.totalStates;
    mrep_.addrsWithStates = lattice_.size();
    for (auto& [a, v] : lattice_)
        if (v.size() >= 2) mrep_.addrsMultiState++;
    size_t both = 0;
    for (auto& [s, outs] : siteOutcomes_)
        if (outs.first && outs.second) both++;
    mrep_.branchSitesBoth = both;
    mrep_.branchBothPct = sitesSeen_.empty() ? 0 :
        100.0 * (double)both / (double)sitesSeen_.size();

    // dispatcher adayları + çözüm oranı [X5]
    ComputeDispatchers();
    mrep_.dispatchers = rep_.dispatchers;
    mrep_.indirectSites = rep_.indirectSites;
    mrep_.indirectEdges = rep_.indirectEdges;
    size_t resolved = 0;
    AnalyzeResolution(resolved);
    mrep_.resolvedSites = resolved;
    mrep_.indirectResolvedPct = mrep_.indirectSites ?
        100.0 * (double)resolved / (double)mrep_.indirectSites : 0.0;

    if (rep_.staticCodeAddrs) {
        size_t inImg = 0;
        for (u64 a : unionCov_)
            if (staticCode_.count(a)) inImg++;
        mrep_.coveragePct = 100.0 * (double)inImg / (double)rep_.staticCodeAddrs;
    }

    // zincir anlatısı [X6] + devirt pseudo-C [X5]
    BuildChain();
    BuildPseudoC();
    mrep_.chain = chain_;
    mrep_.pseudoC = pseudoC_;

    // Trace-Analyst: doğal yol izi (RunTask yol 0'a yazdı)
    struct stat st{};
    if (stat("kanit/godmode_trace.jsonl", &st) == 0 && st.st_size > 0) {
        mrep_.analyst = TraceAnalyst::Analyze("kanit/godmode_trace.jsonl", 20);
    }

    // insan raporu
    {
        std::string& s = mrep_.report;
        char b[320];
        s += "== MEGA KOSU — xGOD_SSS_TIER_MVP_HARDCOREMEGA ==\n";
        s += "  (olasilik zinciri + bilgi geribeslemesi + fixpoint devirt)\n";
        snprintf(b, sizeof b, "  hedef: %s | tur: %zu%s | yol: %zu | kapsam: %.1f%%\n",
                 arch64_ ? "x86-64" : "x86-32", mrep_.rounds,
                 mrep_.fixpoint ? " (FIXPOINT)" : "",
                 mrep_.pathList.size(), mrep_.coveragePct);
        s += b;
        snprintf(b, sizeof b, "  dal: %zu nokta / iki yon %zu (%.1f%%)\n",
                 mrep_.branchSites, mrep_.branchSitesBoth, mrep_.branchBothPct);
        s += b;
        snprintf(b, sizeof b, "  durum latisi: %zu adres / %zu durum / coklu: %zu\n",
                 mrep_.addrsWithStates, mrep_.totalStates, mrep_.addrsMultiState);
        s += b;
        snprintf(b, sizeof b, "  DEVIRT: dolaysiz nokta %zu | kenar %zu | COZULEN: %zu (%.1f%%)\n",
                 mrep_.indirectSites, mrep_.indirectEdges, mrep_.resolvedSites,
                 mrep_.indirectResolvedPct);
        s += b;
        s += "  tur tur ogrenme (yeni durum / yeni hedef / yeni kapsam):\n";
        for (auto& r : mrep_.roundList) {
            snprintf(b, sizeof b,
                     "    tur %d: yol %zu | yeni durum %zu | hedef %zu | kapsam +%zu | toplam kapsam %.1f%%\n",
                     r.round, r.paths, r.newStates, r.newTargets,
                     r.newCoverage, r.coveragePct);
            s += b;
        }
        s += pseudoC_;
    }
    return mrep_;
}

// ---------------------------------------------------------------------------
// [X5] dolaysız nokta çözümü: anahtar register → hedef (saf eşleme) ölçütü.
// ÇÖZÜLMÜŞ sayılır:
//   a) tek hedef gözlendi (dolaysız ama davranışsal olarak dolaysız çağrı)
//   b) bir register'ın her benzersiz değeri tek hedefe %100 eşleniyor (≥2 çift)
// ---------------------------------------------------------------------------
void MegaRunner::AnalyzeResolution(size_t& resolvedSites) {
    resolvedSites = 0;
    std::map<u64, std::vector<const IndirectRecord*>> bySite;
    for (auto& r : indirects_) {
        if (MegaIsApiBridge(r.target)) continue;
        bySite[r.site].push_back(&r);
    }
    const int nRegs = arch64_ ? 16 : 8;
    for (auto& [site, recs] : bySite) {
        std::set<u64> tg;
        for (auto* r : recs) tg.insert(r->target);
        if (tg.size() == 1) { resolvedSites++; continue; }    // (a)
        bool keyFound = false;                                  // (b)
        for (int ri = 0; ri < nRegs && !keyFound; ri++) {
            std::map<u64, std::set<u64>> v2t;
            for (auto* r : recs) v2t[r->regs[ri]].insert(r->target);
            if (v2t.size() < 2) continue;
            size_t pure = 0;
            for (auto& [v, ts] : v2t) { (void)v; if (ts.size() == 1) pure++; }
            if (pure == v2t.size()) keyFound = true;
        }
        if (keyFound) resolvedSites++;
    }
}

// ---------------------------------------------------------------------------
// [X6] zincir anlatısı — doğal yolun (path 0) insn damgalı adımları:
// "WinMain → hesap girişi → karakter seçimi → damage(canavar_id)"
// ---------------------------------------------------------------------------
void MegaRunner::BuildChain() {
    chain_.clear();
    if (mrep_.pathList.empty()) return;
    u64 ep = base_.startAddressOverride;
    if (!ep && pe_) ep = pe_->EntryPoint();

    MegaChainStep entry;
    entry.kind = "entry";
    entry.at = ep;
    entry.text = "EP 0x" + ToHex(ep) + " (" + SymFor(ep) + ") — koşu başladı" +
                 (pe_ && pe_->IsDll() ? " [DLL DllMain(ATTACH)]" : "");
    chain_.push_back(entry);

    // doğal yol olaylarını birleştir: API + dolaysız çözümler, insn sırasıyla
    struct Ev { u64 n; int kind; };   // kind: 0 api, 1 indirect
    std::vector<Ev> evs;
    for (auto& e : apiEvents0_) evs.push_back({e.insnNo, 0});
    for (auto& r : indirects0_) evs.push_back({r.insnNo, 1});
    std::sort(evs.begin(), evs.end(), [](const Ev& a, const Ev& b) {
        return a.n < b.n;
    });
    size_t ai = 0, ii = 0;
    for (auto& e : evs) {
        if (e.kind == 0) {
            while (ai < apiEvents0_.size() && apiEvents0_[ai].insnNo != e.n) ai++;
            if (ai >= apiEvents0_.size()) break;
            auto& a = apiEvents0_[ai++];
            MegaChainStep s;
            s.insnNo = a.insnNo;
            s.at = a.caller;
            s.kind = "api";
            s.text = std::string(a.dll) + "!" + a.func + "(";
            for (int i = 0; i < 4; i++) {
                s.text += (i ? ", " : "") + ("0x" + ToHex(a.args[i]));
            }
            s.text += ") → 0x" + ToHex(a.ret) + "  @ " + SymFor(a.caller);
            if (!a.note.empty()) s.text += " | " + a.note;
            chain_.push_back(s);
        } else {
            while (ii < indirects0_.size() && indirects0_[ii].insnNo != e.n) ii++;
            if (ii >= indirects0_.size()) break;
            auto& r = indirects0_[ii++];
            if (MegaIsApiBridge(r.target)) continue;   // IAT stub'u — anlatıda değil
            MegaChainStep s;
            s.insnNo = r.insnNo;
            s.at = r.site;
            s.kind = "indirect";
            s.text = "DOLAYSIZ ÇAĞRI çözüldü: 0x" + ToHex(r.site) +
                     " → " + SymFor(r.target) + " (0x" + ToHex(r.target) + ")";
            chain_.push_back(s);
        }
        if (chain_.size() >= 400) break;    // anlatı sınırı
    }
    MegaChainStep fin;
    fin.kind = "entry";
    fin.text = "... koşu bitti — " + std::to_string(apiEvents0_.size()) +
               " API çağrısı, " + std::to_string(indirects0_.size()) +
               " dolaysız çağrı path-0'da";
    chain_.push_back(fin);
}

// ---------------------------------------------------------------------------
// [X5] devirt pseudo-C: dispatcher'ları okunur C'ye çevir —
// "call eax / call [ebp+0x88]" → "call DamageFonksiyonPointeri" gösterimi
// ---------------------------------------------------------------------------
void MegaRunner::BuildPseudoC() {
    pseudoC_.clear();
    int emitted = 0;
    for (auto& d : mrep_.dispatchers) {
        if (d.keyRegIdx < 0 || d.keyToTarget.empty()) continue;
        if (emitted++ >= 8) break;
        pseudoC_ += "// ---- DEVİRT: dispatch noktası 0x" + ToHex(d.site) +
                    " (" + SymFor(d.site) + ") ----\n";
        pseudoC_ += "// anahtar register: " + d.keyRegName +
                    " | hedef sayısı: " + std::to_string(d.targets.size()) + "\n";
        pseudoC_ += "switch (" + d.keyRegName + ") {\n";
        for (auto& kt : d.keyToTarget) {
            // "rax=0x1400013A0 -> 0x1400013B0" biçimini çözümle
            size_t a1 = kt.find("=0x");
            size_t a2 = kt.find(" -> 0x");
            if (a1 == std::string::npos || a2 == std::string::npos) continue;
            u64 key = strtoull(kt.c_str() + a1 + 3, nullptr, 16);
            u64 tgt = strtoull(kt.c_str() + a2 + 6, nullptr, 16);
            pseudoC_ += "    case 0x" + ToHex(key) + ": " +
                        SymFor(tgt) + "(vm_ctx); break;   // 0x" +
                        ToHex(tgt) + "\n";
        }
        pseudoC_ += "}\n\n";
    }
    if (pseudoC_.empty())
        pseudoC_ = "// (çözülebilir dispatcher bulunamadı — dolaysız dallar\n"
                   "//  tek-hedefli veya anahtar saflığı <%100 — daha fazla tur/\n"
                   "//  girdi sınıfı ile taranabilir)\n";
}

} // namespace gt
