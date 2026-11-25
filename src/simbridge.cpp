// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/simbridge.cpp
// ============================================================================
#include "simbridge.h"
#include "jsonw.h"
#include "sim/process.h"
#include "sim/explore.h"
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

} // namespace ui
