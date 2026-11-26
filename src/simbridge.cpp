// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/simbridge.cpp
// ============================================================================
#include "simbridge.h"
#include "jsonw.h"
#include "sim/process.h"
#include "sim/explore.h"
#include "sim/godmode.h"
#include "sim/megamode.h"
#include "sim/apimonitor.h"
#include "sim/traceanalyst.h"
#include "sim/apicatalog.h"
#include "symengine.h"
#include "core/log.h"
#include <sys/stat.h>
#include <ctime>

namespace ui {

static void ensureDir(const std::string& d) {
    mkdir(d.c_str(), 0755);
}

std::string runSimulation(const SymbolEngine& sym, const SimOptions& o,
                          ConsoleBuffer* con) {
    using namespace gt;
    ensureDir("kanit");
    if (o.mode == "ultra" || o.mode == "func" || o.mode == "full") {
        // (trace + ultra kökleri)
        ensureDir("ultra_root");
        ensureDir("sandbox_root");
    }

    // ---- yapılandırma ----
    SimConfig cfg;
    cfg.maxInstructions = o.maxIns;
    cfg.apiCallLimit = o.maxIns / 2 + 1000;
    cfg.quiet = false;
    cfg.verbose = true;

    // ---- v4: DLL koşu düzeni (kullanıcı x1: "exe, dll'lerde?") ----
    // PE bir DLL ise: standalone = yalnız DllMain(ATTACH) (inject'siz analiz);
    // inject = DllMain(ATTACH) + export koşusu (CreateRemoteThread akışı)
    cfg.dllMode = o.dllMode;
    if (!o.dllExport.empty()) cfg.dllExportName = o.dllExport;

    if (o.mode == "ultra") {
        cfg.ultra.netReal = o.allowNet;
        cfg.ultra.fileReal = o.allowFile;
        cfg.ultra.confirm = o.confirm;
        if (!o.ultraRoot.empty()) cfg.ultra.ultraRoot = o.ultraRoot;
        cfg.netMode = o.allowNet ? NetMode::Real : NetMode::Virtual;
        LogLine(LogColor::Magenta, "*** ULTRA MOD *** exe ACILMADAN gercek etkiler (net=%s file=%s confirm=%s)",
                o.allowNet ? "GERCEK" : "sanal", o.allowFile ? "GERCEK" : "sanal",
                o.confirm ? "EVET" : "HAYIR(dry-run)");
    } else {
        cfg.netMode = NetMode::Virtual;
    }

    if (o.mode == "func") {
        cfg.funcMode = true;
        cfg.startAddressOverride = o.addr;
        cfg.funcArg1 = o.arg1;
        cfg.funcArg2 = o.arg2;
        cfg.funcArg3 = o.arg3;
        cfg.funcArg4 = o.arg4;
        const UiFunction* fn = sym.funcExact(o.addr);
        LogLine(LogColor::Cyan, "*** SADECE-FONKSIYON MODU *** %s @ 0x%llX (K0-K7 zinciri kurulup RIP buraya yonlendirilir)",
                fn ? fn->name.c_str() : "?", (unsigned long long)o.addr);
    }

    if (o.trace) {
        cfg.traceFull = true;
        cfg.tracePath = o.tracePath;
        cfg.traceXmm = true;
        cfg.traceStackWords = 8;
    }

    // ---- GOD MODE — SSS TIER — MVP KOŞU (%100 simülasyona doğru) ----
    // BASE modlara DOKUNMAZ: full/ultra/func/explore aynı kalır (geri dönüş güvenli)
    if (o.mode == "god") {
        GodConfig gc;
        gc.pathBudget = o.budget;
        gc.insnBudgetPerPath = o.maxIns;
        gc.maxStatesPerAddr = o.godStatesPerAddr;
        gc.recvClasses = o.godRecvClasses;
        gc.keyAlphabet = o.alphabet;
        LogLine(LogColor::Magenta,
                "*** GOD MODE — SSS TIER — MVP KOSU *** durum latisi + dolaysiz dal "
                "kaydi + girdi siniflari (yol butcesi %zu, adres basina %zu durum)",
                gc.pathBudget, gc.maxStatesPerAddr);
        GodModeRunner god(sym.exePath(), cfg, gc);
        GodReportData rep = god.Run();

        JObj root;
        root.s("mode", "god");
        root.n("paths", (long long)rep.paths);
        root.u("unionCoverage", (unsigned long long)rep.unionCoverage);
        root.u("staticCodeAddrs", (unsigned long long)rep.staticCodeAddrs);
        // yüzdeleri 1 ondalıkla ver (JS'te toFixed gerekmesin)
        {
            char b[32];
            snprintf(b, sizeof b, "%.1f", rep.coveragePct);
            root.raw("coveragePct", b);
            snprintf(b, sizeof b, "%.1f", rep.branchBothPct);
            root.raw("branchBothPct", b);
        }
        root.u("branchSites", (unsigned long long)rep.branchSites);
        root.u("branchSitesBoth", (unsigned long long)rep.branchSitesBoth);
        root.u("addrsWithStates", (unsigned long long)rep.addrsWithStates);
        root.u("totalStates", (unsigned long long)rep.totalStates);
        root.u("addrsMultiState", (unsigned long long)rep.addrsMultiState);
        root.u("indirectSites", (unsigned long long)rep.indirectSites);
        root.u("indirectEdges", (unsigned long long)rep.indirectEdges);

        // yakınsama eğrisi
        {
            std::string arr;
            for (size_t i = 0; i < rep.convergence.size(); i++) {
                if (i) arr += ",";
                arr += ui::Junum(rep.convergence[i]);
            }
            root.raw("convergence", "[" + arr + "]");
        }
        // girdi sınıfları
        {
            std::string arr;
            for (size_t i = 0; i < rep.inputClasses.size(); i++) {
                if (i) arr += ",";
                arr += ui::Jstr(rep.inputClasses[i]);
            }
            root.raw("inputClasses", "[" + arr + "]");
        }
        // yol listesi
        {
            std::string arr;
            bool first = true;
            for (auto& p : rep.pathList) {
                if (!first) arr += ",";
                first = false;
                JObj pj;
                pj.n("index", p.index);
                pj.u("coverage", (unsigned long long)p.coverage);
                pj.u("instructions", (unsigned long long)p.instructions);
                pj.u("branches", (unsigned long long)p.branches);
                pj.u("exitCode", (unsigned long long)p.exitCode);
                pj.s("stopReason", p.stopReason);
                pj.s("console", p.console);
                arr += pj.str();
            }
            root.raw("pathList", "[" + arr + "]");
        }
        // dispatcher adayları (devirt koridoru)
        {
            std::string arr;
            bool first = true;
            for (auto& d : rep.dispatchers) {
                if (!first) arr += ",";
                first = false;
                JObj dj;
                dj.u("site", (unsigned long long)d.site);
                dj.u("targets", (unsigned long long)d.targets.size());
                dj.u("distinctStates", (unsigned long long)d.distinctStates);
                dj.s("keyReg", d.keyRegIdx >= 0 ? d.keyRegName : "");
                std::string ta;
                for (size_t i = 0; i < d.targets.size() && i < 24; i++) {
                    if (i) ta += ",";
                    ta += ui::Jhex(d.targets[i]);
                }
                dj.raw("targetList", "[" + ta + "]");
                std::string ka;
                for (size_t i = 0; i < d.keyToTarget.size(); i++) {
                    if (i) ka += ",";
                    ka += ui::Jstr(d.keyToTarget[i]);
                }
                dj.raw("keyToTarget", "[" + ka + "]");
                arr += dj.str();
            }
            root.raw("dispatchers", "[" + arr + "]");
        }
        // Trace-Analyst (ana yol izi)
        {
            JObj aj;
            aj.b("ok", rep.analyst.ok);
            aj.u("totalInsns", (unsigned long long)rep.analyst.totalInsns);
            aj.u("totalBranches", (unsigned long long)rep.analyst.totalBranches);
            aj.u("branchesTaken", (unsigned long long)rep.analyst.branchesTaken);
            aj.u("totalApi", (unsigned long long)rep.analyst.totalApi);
            aj.u("exitCode", (unsigned long long)rep.analyst.exitCode);
            aj.s("stopReason", rep.analyst.stopReason);
            std::string ea;
            for (size_t i = 0; i < rep.analyst.apiEdges.size(); i++) {
                if (i) ea += ",";
                auto& e = rep.analyst.apiEdges[i];
                JObj ej;
                ej.u("caller", (unsigned long long)e.caller);
                ej.s("api", e.api);
                ej.u("count", (unsigned long long)e.count);
                ej.u("firstInsn", (unsigned long long)e.firstInsn);
                ej.u("lastInsn", (unsigned long long)e.lastInsn);
                ea += ej.str();
            }
            aj.raw("apiEdges", "[" + ea + "]");
            std::string ha;
            for (size_t i = 0; i < rep.analyst.apiHistogram.size(); i++) {
                if (i) ha += ",";
                JObj hj;
                hj.s("api", rep.analyst.apiHistogram[i].first);
                hj.u("count", (unsigned long long)rep.analyst.apiHistogram[i].second);
                ha += hj.str();
            }
            aj.raw("apiHistogram", "[" + ha + "]");
            std::string pa;
            for (size_t i = 0; i < rep.analyst.hotPaths.size(); i++) {
                if (i) pa += ",";
                auto& h = rep.analyst.hotPaths[i];
                JObj pj;
                std::string ca;
                for (size_t j = 0; j < h.chain.size(); j++) {
                    if (j) ca += ",";
                    ca += ui::Jhex(h.chain[j]);
                }
                pj.raw("chain", "[" + ca + "]");
                pj.u("count", (unsigned long long)h.count);
                pa += pj.str();
            }
            aj.raw("hotPaths", "[" + pa + "]");
            std::string aa;
            for (size_t i = 0; i < rep.analyst.anomalies.size(); i++) {
                if (i) aa += ",";
                aa += ui::Jstr(rep.analyst.anomalies[i]);
            }
            aj.raw("anomalies", "[" + aa + "]");
            root.raw("analyst", aj.str());
        }
        root.s("tracePath", rep.tracePath);
        root.u("traceBytes", (unsigned long long)rep.traceBytes);
        root.s("statesPath", god.statesPath());
        root.s("arch", god.arch64() ? "x86-64" : "x86-32");   // v4: 32-bit görünürlük
        root.s("report", god.Report());
        if (con) con->push("GOD MODE kusu bitti: yol=" + std::to_string(rep.paths) +
                           " kapsam=" + std::to_string(rep.unionCoverage) +
                           " durum=" + std::to_string(rep.totalStates));
        return root.str();
    }

    // ---- MEGA KOŞU (v4): fixpoint bilgi-geribeslemeli devirt ----
    // Kullanıcı tezi: "eldeki veriler arttıkça beslendikçe öğrenme" —
    // tur tur koş-yöntem-uygula-öğren + olasılık zinciri girdi sınıfları
    if (o.mode == "mega") {
        MegaConfig mc;
        mc.rounds = o.rounds ? o.rounds : 6;
        mc.pathBudgetPerRound = o.budget ? o.budget : 10;
        mc.insnBudgetPerPath = o.maxIns;
        mc.maxStatesPerAddr = o.godStatesPerAddr;
        mc.recvClasses = o.godRecvClasses;
        mc.keyAlphabet = o.alphabet;
        LogLine(LogColor::Magenta,
                "*** MEGA KOSU — fixpoint devirt *** tur=%zu (tur basina %zu yol) "
                "olasilik zinciri: keys=%s recv=%s tick=%s",
                mc.rounds, mc.pathBudgetPerRound, mc.keyAlphabet.c_str(),
                mc.recvClasses ? "EVET" : "hayir", mc.tickClasses ? "EVET" : "hayir");
        MegaRunner mega(sym.exePath(), cfg, mc);
        MegaReportData rep = mega.Run();

        JObj root;
        root.s("mode", "mega");
        root.b("fixpoint", rep.fixpoint);
        root.n("fixpointRound", (long long)rep.fixpointRound);
        root.u("rounds", (unsigned long long)rep.rounds);
        root.u("staticCodeAddrs", (unsigned long long)rep.staticCodeAddrs);
        root.u("unionCoverage", (unsigned long long)rep.unionCoverage);
        {
            char b[32];
            snprintf(b, sizeof b, "%.1f", rep.coveragePct);
            root.raw("coveragePct", b);
            snprintf(b, sizeof b, "%.1f", rep.branchBothPct);
            root.raw("branchBothPct", b);
            snprintf(b, sizeof b, "%.1f", rep.indirectResolvedPct);
            root.raw("indirectResolvedPct", b);
        }
        root.u("branchSites", (unsigned long long)rep.branchSites);
        root.u("branchSitesBoth", (unsigned long long)rep.branchSitesBoth);
        root.u("addrsWithStates", (unsigned long long)rep.addrsWithStates);
        root.u("totalStates", (unsigned long long)rep.totalStates);
        root.u("addrsMultiState", (unsigned long long)rep.addrsMultiState);
        root.u("indirectSites", (unsigned long long)rep.indirectSites);
        root.u("indirectEdges", (unsigned long long)rep.indirectEdges);
        root.u("resolvedSites", (unsigned long long)rep.resolvedSites);
        root.u("paths", (unsigned long long)rep.pathList.size());
        root.s("arch", mega.arch64() ? "x86-64" : "x86-32");
        {
            std::string arr;
            for (size_t i = 0; i < rep.inputClasses.size(); i++) {
                if (i) arr += ",";
                arr += ui::Jstr(rep.inputClasses[i]);
            }
            root.raw("inputClasses", "[" + arr + "]");
        }

        // turlar (yakınsama eğrisi — tur tur öğrenme)
        {
            std::string arr;
            for (size_t i = 0; i < rep.roundList.size(); i++) {
                if (i) arr += ",";
                auto& r = rep.roundList[i];
                JObj rj;
                rj.n("round", r.round);
                rj.u("paths", (unsigned long long)r.paths);
                rj.u("newStates", (unsigned long long)r.newStates);
                rj.u("newTargets", (unsigned long long)r.newTargets);
                rj.u("newEdges", (unsigned long long)r.newEdges);
                rj.u("newCoverage", (unsigned long long)r.newCoverage);
                rj.u("totalStates", (unsigned long long)r.totalStates);
                rj.u("unionCoverage", (unsigned long long)r.unionCoverage);
                char b[32];
                snprintf(b, sizeof b, "%.1f", r.coveragePct);
                rj.raw("coveragePct", b);
                arr += rj.str();
            }
            root.raw("rounds", "[" + arr + "]");
        }
        // yol listesi
        {
            std::string arr;
            bool first = true;
            for (auto& p : rep.pathList) {
                if (!first) arr += ",";
                first = false;
                JObj pj;
                pj.n("index", p.index);
                pj.u("coverage", (unsigned long long)p.coverage);
                pj.u("instructions", (unsigned long long)p.instructions);
                pj.u("branches", (unsigned long long)p.branches);
                pj.u("exitCode", (unsigned long long)p.exitCode);
                pj.s("stopReason", p.stopReason);
                arr += pj.str();
            }
            root.raw("pathList", "[" + arr + "]");
        }
        // dispatcher'lar (devirt çözümü)
        {
            std::string arr;
            bool first = true;
            for (auto& d : rep.dispatchers) {
                if (!first) arr += ",";
                first = false;
                JObj dj;
                dj.u("site", (unsigned long long)d.site);
                dj.u("targets", (unsigned long long)d.targets.size());
                dj.u("distinctStates", (unsigned long long)d.distinctStates);
                dj.s("keyReg", d.keyRegIdx >= 0 ? d.keyRegName : "");
                std::string ka;
                for (size_t i = 0; i < d.keyToTarget.size(); i++) {
                    if (i) ka += ",";
                    ka += ui::Jstr(d.keyToTarget[i]);
                }
                dj.raw("keyToTarget", "[" + ka + "]");
                arr += dj.str();
            }
            root.raw("dispatchers", "[" + arr + "]");
        }
        // zincir anlatısı: "WinMain → hesap girişi → karakter → damage"
        {
            std::string arr;
            for (size_t i = 0; i < rep.chain.size(); i++) {
                if (i) arr += ",";
                auto& c = rep.chain[i];
                JObj cj;
                cj.u("insnNo", (unsigned long long)c.insnNo);
                cj.u("at", (unsigned long long)c.at);
                cj.s("kind", c.kind);
                cj.s("text", c.text);
                arr += cj.str();
            }
            root.raw("chain", "[" + arr + "]");
        }
        root.s("pseudoC", rep.pseudoC);
        root.s("report", rep.report);
        if (con) con->push("MEGA KOSU bitti: tur=" + std::to_string(rep.rounds) +
                           (rep.fixpoint ? " (FIXPOINT — ogrenme doydu)" : "") +
                           " cozulen=" + std::to_string(rep.resolvedSites) +
                           "/" + std::to_string(rep.indirectSites));
        return root.str();
    }

    // ---- EXPLORE: tüm olasılıklar ----
    if (o.mode == "explore") {
        ExploreConfig ec;
        ec.pathBudget = o.budget;
        ec.alphabet = o.alphabet;
        ec.insnBudgetPerPath = o.maxIns;
        Explorer exp(sym.exePath(), cfg, ec);
        auto paths = exp.Run();

        JObj root;
        root.s("mode", "explore");
        root.n("paths", (long long)paths.size());
        root.u("unionCoverage", (unsigned long long)exp.UnionCoverage());
        root.u("branchSites", (unsigned long long)exp.BranchSitesSeen());
        std::string arr;
        bool first = true;
        for (auto& p : paths) {
            if (!first) arr += ",";
            first = false;
            JObj pj;
            pj.n("index", p.index);
            pj.u("coverage", (unsigned long long)p.coverage);
            pj.u("instructions", (unsigned long long)p.instructions);
            pj.u("branches", (unsigned long long)p.branches);
            pj.u("exitCode", (unsigned long long)p.exitCode);
            pj.s("stopReason", p.stopReason);
            pj.s("console", p.console);
            arr += pj.str();
        }
        root.raw("pathList", "[" + arr + "]");
        root.s("report", exp.Report());
        return root.str();
    }

    // ---- full / ultra / func: SimProcess koşusu ----
    SimProcess proc(sym.exePath(), cfg);
    SimReport rep = proc.Run();

    // ---- JSON rapor ----
    JObj root;
    root.s("mode", o.mode);
    root.b("ok", rep.ok);
    if (!rep.error.empty()) root.s("error", rep.error);

    // K0..K10 ağacı
    std::string phases;
    {
        bool first = true;
        for (auto& ph : rep.phases) {
            if (!first) phases += ",";
            first = false;
            JObj pj;
            pj.s("name", ph.name);
            pj.b("ok", ph.ok);
            pj.s("detail", ph.detail);
            phases += pj.str();
        }
    }
    root.raw("phases", "[" + phases + "]");

    root.u("tlsCallbacksTotal", (unsigned long long)rep.tlsCallbacksTotal);
    root.u("tlsCallbacksAttachRun", (unsigned long long)rep.tlsCallbacksAttachRun);
    root.u("tlsCallbacksDetachRun", (unsigned long long)rep.tlsCallbacksDetachRun);
    root.s("stopReason", rep.stopReason);
    root.s("stopDetail", rep.stopDetail);
    root.u("stopPc", (unsigned long long)rep.stopPc);
    root.u("exitCode", (unsigned long long)rep.exitCode);
    root.u("instructions", (unsigned long long)rep.instructions);
    root.u("apiCalls", (unsigned long long)rep.apiCalls);
    root.u("apiUnknown", (unsigned long long)rep.apiUnknown);
    root.u("threadsCreated", (unsigned long long)rep.threadsCreated);
    root.u("threadsExited", (unsigned long long)rep.threadsExited);
    root.u("handlesLive", (unsigned long long)rep.handlesLive);
    root.u("vmmRegions", (unsigned long long)rep.vmmRegions);
    root.u("filesOpened", (unsigned long long)rep.filesOpened);
    root.u("sockets", (unsigned long long)rep.sockets);
    root.u("branches", (unsigned long long)rep.branches);
    root.u("branchesTaken", (unsigned long long)rep.branchesTaken);
    root.u("distinctAddrs", (unsigned long long)rep.distinctAddrs);
    root.s("console", rep.console);
    root.s("summary", rep.Summary());

    // apiTail → dizi
    {
        std::string tail;
        bool first = true;
        for (auto& a : rep.apiTail) {
            if (!first) tail += ",";
            first = false;
            tail += ui::Jstr(a);
        }
        root.raw("apiTail", "[" + tail + "]");
    }

    // ULTRA etki raporu
    {
        UltraPolicy& pol = const_cast<SimProcess&>(proc).policy();
        std::string effs;
        bool first = true;
        for (auto& e : pol.effects) {
            if (!first) effs += ",";
            first = false;
            JObj ej;
            ej.s("category", e.category);
            ej.s("op", e.op);
            ej.s("detail", e.detail);
            ej.b("executed", e.executed);
            effs += ej.str();
        }
        root.raw("effects", "[" + effs + "]");
        root.s("effectReport", pol.EffectReport());
    }

    if (o.trace) {
        root.s("tracePath", o.tracePath);
        // iz dosyası boyutu
        struct stat st{};
        if (stat(o.tracePath.c_str(), &st) == 0)
            root.u("traceBytes", (unsigned long long)st.st_size);
    }

    if (con) con->push("Simülasyon bitti: mode=" + o.mode +
                       " stop=" + rep.stopReason +
                       " ins=" + std::to_string(rep.instructions));
    return root.str();
}

// ============================================================================
//  Trace-Analyst — iz ÜRETEN değil izi OKUYAN katman:
//  kanit/ altındaki JSONL izini analiz eder: API çağrı grafı, top-20 sıcak
//  yığın yolu, anomaliler, zaman (komut sırası) damgaları.
// ============================================================================
std::string runTraceAnalyst(const SymbolEngine& sym, const std::string& path) {
    using namespace gt;
    (void)sym;

    // yol güvenliği: kanit/ veya ultra_root/ dışına çıkma (taşıma yok)
    std::string p = path.empty() ? "kanit/trace_last.jsonl" : path;
    if (p.find("..") != std::string::npos)
        return "{\"err\":\"gecersiz yol\"}";
    if (p[0] == '/') p = "kanit/" + p.substr(p.find_last_of('/') + 1);

    TraceReport r = TraceAnalyst::Analyze(p, 20);
    if (!r.ok) {
        JObj j;
        j.s("err", r.error);
        return j.str();
    }

    JObj root;
    root.b("ok", true);
    root.s("path", p);
    root.u("totalInsns", (unsigned long long)r.totalInsns);
    root.u("totalBranches", (unsigned long long)r.totalBranches);
    root.u("branchesTaken", (unsigned long long)r.branchesTaken);
    root.u("totalApi", (unsigned long long)r.totalApi);
    root.u("exitCode", (unsigned long long)r.exitCode);
    root.s("stopReason", r.stopReason);

    std::string ea;
    for (size_t i = 0; i < r.apiEdges.size(); i++) {
        if (i) ea += ",";
        auto& e = r.apiEdges[i];
        JObj ej;
        ej.u("caller", (unsigned long long)e.caller);
        ej.s("api", e.api);
        ej.u("count", (unsigned long long)e.count);
        ej.u("firstInsn", (unsigned long long)e.firstInsn);
        ej.u("lastInsn", (unsigned long long)e.lastInsn);
        ea += ej.str();
    }
    root.raw("apiEdges", "[" + ea + "]");

    std::string ha;
    for (size_t i = 0; i < r.apiHistogram.size(); i++) {
        if (i) ha += ",";
        JObj hj;
        hj.s("api", r.apiHistogram[i].first);
        hj.u("count", (unsigned long long)r.apiHistogram[i].second);
        ha += hj.str();
    }
    root.raw("apiHistogram", "[" + ha + "]");

    std::string pa;
    for (size_t i = 0; i < r.hotPaths.size(); i++) {
        if (i) pa += ",";
        auto& h = r.hotPaths[i];
        JObj pj;
        std::string ca;
        for (size_t j = 0; j < h.chain.size(); j++) {
            if (j) ca += ",";
            ca += ui::Jhex(h.chain[j]);
        }
        pj.raw("chain", "[" + ca + "]");
        pj.u("count", (unsigned long long)h.count);
        pa += pj.str();
    }
    root.raw("hotPaths", "[" + pa + "]");

    std::string aa;
    for (size_t i = 0; i < r.anomalies.size(); i++) {
        if (i) aa += ",";
        aa += ui::Jstr(r.anomalies[i]);
    }
    root.raw("anomalies", "[" + aa + "]");
    root.s("report", r.Summary());
    return root.str();
}

// ============================================================================
//  API shim kataloğu — yüklü PE'nin import kapsama raporu:
//  "hangi oyun/dll kaç API'yi karşılıyor" (SIM/STOK/DUVAR/BILINMIYOR)
// ============================================================================
std::string runApiCatalog(const SymbolEngine& sym) {
    using namespace gt;

    // SymbolEngine modül listesini ImportDll vektörüne çevir
    std::vector<ImportDll> imps;
    for (auto& m : sym.modules()) {
        ImportDll d;
        d.name = m.dll;
        for (auto& f : m.funcs) {
            ImportFunc fn;
            fn.name = f;
            d.funcs.push_back(fn);
        }
        imps.push_back(std::move(d));
    }

    ApiCatalog::CoverageReport r = ApiCatalog::CoverageForImports(imps);
    JObj root;
    root.b("ok", true);
    root.u("dllCount", (unsigned long long)r.dllCount);
    root.u("importedTotal", (unsigned long long)r.importedTotal);
    root.u("simLayer", (unsigned long long)r.simLayer);
    root.u("stockShim", (unsigned long long)r.stockShim);
    root.u("wall", (unsigned long long)r.wall);
    root.u("unknown", (unsigned long long)r.unknown);
    {
        char b[32];
        snprintf(b, sizeof b, "%.1f", r.coveragePct);
        root.raw("coveragePct", b);
    }
    std::string rows;
    for (size_t i = 0; i < r.rows.size() && i < 160; i++) {
        if (i) rows += ",";
        JObj rj;
        rj.s("dll", r.rows[i].dll);
        rj.s("func", r.rows[i].func);
        rj.s("status", ApiCatalog::StatusName(r.rows[i].status));
        rows += rj.str();
    }
    root.raw("rows", "[" + rows + "]");
    // katalog tablosunun kendisi (kayıt sayısı kanıtı)
    root.u("catalogEntries", (unsigned long long)ApiCatalog::Table().size());
    root.s("report", r.text);
    return root.str();
}

// ============================================================================
//  API MONITOR V2 (v4) — AÇMADAN SIRALI API TESPİTİ (kullanıcı isteği):
//  [M1] IAT statik öngörü (açılmadan) + [M2] koşu sıralı gözlem +
//  [M3] eşleşme (ölü importlar) — davranış değiştirmez, yalnız gözlemler
// ============================================================================
std::string runApiMonitor(const SymbolEngine& sym, const SimOptions& o,
                          ConsoleBuffer* con) {
    using namespace gt;

    SimConfig cfg;
    cfg.maxInstructions = o.maxIns;
    cfg.quiet = true;
    cfg.verbose = false;
    cfg.dllMode = o.dllMode;             // DLL ise inject/standalone düzeni
    if (!o.dllExport.empty()) cfg.dllExportName = o.dllExport;

    size_t budget = o.budget ? o.budget : 3;
    ApiMonitor mon(sym.exePath(), cfg, budget, o.maxIns);
    ApiMonitorReport r = mon.Run();

    if (!r.ok) {
        JObj j;
        j.s("err", r.error.empty() ? "api monitor kususu basarisiz" : r.error);
        return j.str();
    }

    JObj root;
    root.b("ok", true);
    root.s("mode", "apimonitor");
    root.s("arch", mon.arch64() ? "x86-64" : "x86-32");
    root.u("predictedTotal", (unsigned long long)r.predictedTotal);
    root.u("timelineTotal", (unsigned long long)r.timelineTotal);
    root.u("observedUniqueTotal", (unsigned long long)r.observedUniqueTotal);
    {
        char b[32];
        snprintf(b, sizeof b, "%.1f", r.observedPct);
        root.raw("observedPct", b);
    }

    // [M1] statik öngörü listesi (IAT sırası) + katalog durumu
    {
        std::string arr;
        for (size_t i = 0; i < r.predicted.size() && i < 200; i++) {
            if (i) arr += ",";
            JObj pj;
            pj.n("i", (long long)(i + 1));
            pj.s("dll", r.predicted[i].dll);
            pj.s("func", r.predicted[i].func);
            pj.s("status", r.predicted[i].status);
            arr += pj.str();
        }
        root.raw("predicted", "[" + arr + "]");
    }
    // [M2] sıralı zaman çizelgesi (koşu sayesinde)
    {
        std::string arr;
        for (size_t i = 0; i < r.timeline.size(); i++) {
            if (i) arr += ",";
            auto& e = r.timeline[i];
            JObj ej;
            ej.u("seq", (unsigned long long)e.seq);
            ej.u("insn", (unsigned long long)e.insnNo);
            ej.u("caller", (unsigned long long)e.caller);
            ej.s("api", e.api);
            std::string aa;
            for (int k = 0; k < 4; k++) {
                if (k) aa += ",";
                aa += ui::Jhex(e.args[k]);
            }
            ej.raw("args", "[" + aa + "]");
            ej.u("ret", (unsigned long long)e.ret);
            ej.n("path", e.pathIdx);
            ej.s("note", e.note);
            arr += ej.str();
        }
        root.raw("timeline", "[" + arr + "]");
    }
    // benzersiz gözlemlenenler
    {
        std::string arr;
        for (size_t i = 0; i < r.observedUnique.size(); i++) {
            if (i) arr += ",";
            arr += ui::Jstr(r.observedUnique[i]);
        }
        root.raw("observedUnique", "[" + arr + "]");
    }
    // [M3] koşuda hiç çağrılmayan importlar (ölü import)
    {
        std::string arr;
        for (size_t i = 0; i < r.unobserved.size(); i++) {
            if (i) arr += ",";
            arr += ui::Jstr(r.unobserved[i]);
        }
        root.raw("unobserved", "[" + arr + "]");
    }
    root.s("report", r.Report());
    if (con) con->push("API MONITOR: ongoru " + std::to_string(r.predictedTotal) +
                       " API | kusta " + std::to_string(r.timelineTotal) +
                       " olay / " + std::to_string(r.observedUniqueTotal) + " benzersiz");
    return root.str();
}

} // namespace ui
