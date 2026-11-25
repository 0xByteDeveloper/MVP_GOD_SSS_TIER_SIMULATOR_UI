// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/main.cpp
//  Komut satırı:
//    mvp_ui serve [port]                          WebGUI (exe'yi tarayıcıda aç)
//    mvp_ui serve [port] <exe> [--pdb x.pdb]      açılışta otomatik yükle
//    mvp_ui analyze <exe> [--pdb x.pdb]           başsız özet + fonksiyon listesi
//    mvp_ui disasm <exe> <addr> [size]            başsız disassembly
//  Çalışma dizini web/ + kanit/ + ultra_root/ üretir.
// ============================================================================
#include "http_server.h"
#include "api.h"
#include "symengine.h"
#include "capdisasm.h"
#include "decomp.h"
#include "core/log.h"
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace ui;


static int CmdAnalyze(const std::string& exe, const std::string& pdb) {
    SymbolEngine sym;
    if (!sym.Load(exe, pdb)) {
        gt::LogErr("yukleme hatasi: %s", sym.error().c_str());
        return 2;
    }
    gt::LogLine(gt::LogColor::Cyan, "== ANALIZ: %s ==", exe.c_str());
    gt::Log("  mimari: %s | ImageBase: 0x%llX | EP: 0x%llX | TLS: %s (%zu callback)\n",
            sym.is64() ? "x64" : "x86", (unsigned long long)sym.imageBase(),
            (unsigned long long)sym.entryVa(), sym.hasTls() ? "VAR" : "yok",
            sym.tlsCallbacks().size());
    gt::Log("  PDB: %s\n", sym.pdbStatus().c_str());
    gt::Log("  fonksiyon: %zu | string: %zu | modul: %zu | bolum: %zu\n",
            sym.functions().size(), sym.strings().size(), sym.modules().size(),
            sym.sections().size());
    if (sym.pdbless()) {
        const auto& st = sym.pdbless()->stats();
        gt::Log("  pdbless: aday %u, kabul %u (CERTAIN %u, HIGH %u, pdata %u, coff %u, call %u, rtti %u)\n",
                st.candidates, st.accepted, st.certain, st.high, st.pdataFuncs,
                st.coffFuncs, st.callTargets, st.rttiClasses);
    }
    gt::LogLine(gt::LogColor::Cyan, "-- fonksiyonlar (ilk 60) --");
    size_t k = 0;
    for (auto& f : sym.functions()) {
        if (k++ >= 60) { gt::Log("  ... (%zu daha)\n", sym.functions().size() - 60); break; }
        gt::Log("  0x%012llX  %-8s %-7s %-7s %s%s\n",
                (unsigned long long)f.va, f.kind.c_str(), f.cls.c_str(), f.source.c_str(),
                f.name.c_str(), f.callerCount ? ("  (caller " + std::to_string(f.callerCount) + ")").c_str() : "");
    }
    return 0;
}

static int CmdDisasm(const std::string& exe, const std::string& addrS, const std::string& sizeS) {
    SymbolEngine sym;
    if (!sym.Load(exe, "")) {
        gt::LogErr("yukleme hatasi: %s", sym.error().c_str());
        return 2;
    }
    u64 addr = strtoull(addrS.c_str(), nullptr, 0);
    if (!addr) addr = sym.entryVa();
    u32 size = sizeS.empty() ? 0 : (u32)strtoul(sizeS.c_str(), nullptr, 0);
    DisasmEngine dis(sym);
    if (!size) {
        const UiFunction* fn = sym.funcContaining(addr);
        size = (fn && fn->size) ? fn->size : 0x60;
    }
    auto ins = dis.range(addr, size, 200);
    const UiFunction* fn = sym.funcContaining(addr);
    gt::LogLine(gt::LogColor::Cyan, "== %s @ 0x%llX ==", fn ? fn->name.c_str() : "?",
                (unsigned long long)addr);
    for (auto& in : ins) {
        char line[512];
        snprintf(line, sizeof line, "  %012llX  %-20s %-8s %-28s %s\n",
                 (unsigned long long)in.va, in.bytes.c_str(), in.mnem.c_str(),
                 in.ops.c_str(), in.comment.c_str());
        gt::Log("%s", line);
    }
    return 0;
}

int main(int argc, char** argv) {
    gt::LogInit();

    std::string cmd = argc > 1 ? argv[1] : "serve";
    uint16_t port = 27043;
    std::string exe, pdb;

    // bağımsız komutlar
    if (cmd == "analyze" && argc > 2) {
        for (int i = 3; i < argc; i++) {
            if (!strcmp(argv[i], "--pdb") && i + 1 < argc) pdb = argv[++i];
        }
        return CmdAnalyze(argv[2], pdb);
    }
    if (cmd == "disasm" && argc > 3) {
        return CmdDisasm(argv[2], argv[3], argc > 4 ? argv[4] : "");
    }

    // serve [port] [exe] [--pdb x] | serve [exe] [--port N]
    for (int i = 2; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--pdb" && i + 1 < argc) pdb = argv[++i];
        else if (a == "--port" && i + 1 < argc) port = (uint16_t)strtoul(argv[++i], nullptr, 10);
        else if (a == "serve") {}
        else if (a[0] != '-' && exe.empty() && a.find_first_not_of("0123456789") != std::string::npos)
            exe = a;     // sayı değilse exe yolu
        else if (a[0] != '-' && exe.empty()) port = (uint16_t)strtoul(a.c_str(), nullptr, 10);
    }

    ConsoleBuffer con;
    uiSetConsole(&con);
    gt::LogSetSink([&con](const std::string& line) { con.push(line); });

    gt::LogLine(gt::LogColor::Magenta,
        "MVP_GOD_SSS_TIER_SIMULATOR_UI — GOD SSS TIER benzetim arayuzu (WebGUI)\n");
    gt::Log("  motor: godsim_core (K0-K10) | semboller: PDBX + PDBScope + COFF | disasm: Capstone\n\n");

    HttpServer srv;
    srv.webRoot = "web";
    srv.console = &con;
    registerRoutes(srv);

    // başlangıç exe'si: hemen yükle (kanıt/demo akışı)
    if (!exe.empty()) {
        SymbolEngine sym;
        if (sym.Load(exe, pdb)) {
            size_t nfn = sym.functions().size();
            uiSetSession(std::move(sym));
            gt::LogOk("acilis exe yuklendi: %s (%zu fonksiyon)", exe.c_str(), nfn);
        } else {
            gt::LogErr("acilis exe yuklenemedi: %s", exe.c_str());
        }
    }

    if (!srv.serve(port)) {
        gt::LogErr("sunucu baslatilamadi (port %u mesgul?)", (unsigned)port);
        return 2;
    }
    return 0;
}
