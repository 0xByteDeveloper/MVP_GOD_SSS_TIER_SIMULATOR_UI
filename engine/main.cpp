// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — src/main.cpp
//  Komut satırı:
//    gsssim info    <exe>                      PE özeti (EP/TLS/import/section)
//    gsssim run     <exe> [seçenekler]         tam K0..K10 benzetimi
//    gsssim trace   <exe> -o iz.jsonl [...]    TAM İZ (JSONL: regs+flags+xmm+stack)
//    gsssim explore <exe> [--budget N] [...]   tüm olasılıklar (dal zorlama)
//    gsssim ultra   <exe> --allow net,file     ULTRA MOD (gerçek etki)
//                  [--confirm] [--root dir]
//  Ortak: --max-ins N --api-limit N --verbose --quiet --stdin dosya
// ============================================================================
#include "sim/process.h"
#include "sim/explore.h"
#include "core/log.h"
#include "core/util.h"
#include "format/pe.h"
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace gt;

namespace {

void PrintUsage() {
    LogLine(LogColor::Cyan, "MVP_GOD_SSS_TIER_SIMULATION — Windows process tam benzetimi\n");
    LogLine(LogColor::White, "kullanim: gsssim <komut> <exe> [seçenekler]\n\n");
    Log("  info    <exe>                        PE ozeti: EP, TLS, import, section\n");
    Log("  run     <exe>                        K0..K10 tam benzetim + rapor\n");
    Log("  trace   <exe> -o iz.jsonl            TAM IZ: her komutta tum GPR+EFLAGS\n");
    Log("                                        (+xmm --xmm), yigin, dallanma kararlari\n");
    Log("  explore <exe> [--budget 16]          tum olasiliklar: dal zorlama +\n");
    Log("                                        girdi alfabesi (--alphabet WASD)\n");
    Log("  ultra   <exe> --allow net[,file]     ULTRA MOD: exe acilmadan GERCEK etki\n");
    Log("          [--confirm] [--root ultra_root] [--net real|virtual]\n\n");
    Log("  ortak: --max-ins N --api-limit N --verbose --stdin dosya\n");
}

void PrintPEInfo(const std::string& path) {
    PE pe;
    if (!pe.Load(path)) {
        LogErr("PE yuklenemedi: %s", path.c_str());
        return;
    }
    LogLine(LogColor::Cyan, "== PE BILGI: %s ==\n", path.c_str());
    Log("  format: %s | mimari: %s | boyut: %llu bayt\n",
        pe.FormatName().c_str(), ArchName(pe.GetArch()), (unsigned long long)pe.RawSize());
    Log("  ImageBase: 0x%llx | ImageSize: 0x%llx | EP: 0x%llx\n",
        (unsigned long long)pe.ImageBase(), (unsigned long long)pe.ImageSize(),
        (unsigned long long)pe.EntryPoint());
    Log("  DLL mi: %s | relocation: %s | checksum: 0x%x\n",
        pe.IsDll() ? "EVET" : "hayir", pe.HasRelocs() ? "var" : "yok", pe.Checksum());
    auto& tls = pe.TLS();
    Log("  TLS: %s", tls.present ? "VAR" : "yok");
    if (tls.present) {
        Log(" | index VA: 0x%llx | callback dizisi: 0x%llx | sablon: 0x%llx (%u bayt)\n",
            (unsigned long long)tls.indexVa, (unsigned long long)tls.callbacksVa,
            (unsigned long long)tls.rawStartVa, tls.rawSize);
    } else Log("\n");
    Log("  section'lar (%zu):\n", pe.Sections().size());
    for (auto& s : pe.Sections())
        Log("    %-10s VA 0x%012llx  vsize 0x%-8llx raw 0x%-8llx %s%s%s\n",
            s.name.c_str(), (unsigned long long)s.va, (unsigned long long)s.vsize,
            (unsigned long long)s.rawSize, s.executable ? "X" : "-",
            s.writable ? "W" : "-", s.readable ? "R" : "-");
    Log("  import (%zu DLL):\n", pe.Imports().size());
    for (auto& d : pe.Imports()) {
        std::string fns;
        size_t shown = 0;
        for (auto& f : d.funcs) {
            if (shown++ >= 8) { fns += " ..."; break; }
            fns += f.name.empty() ? ("ord" + std::to_string(f.ordinal)) : f.name;
            fns += " ";
        }
        Log("    %-16s (%zu): %s\n", d.name.c_str(), d.funcs.size(), fns.c_str());
    }
}

// seçenek ayrıştırıcı
struct Options {
    std::string cmd, exe, traceOut = "trace.jsonl";
    size_t maxIns = 2'000'000, apiLimit = 100'000, budget = 16, stackWords = 8;
    bool xmm = false, verbose = false, quiet = false;
    bool ultraNet = false, ultraFile = false, ultraConfirm = false;
    bool netVirtual = true;    // varsayılan: sanal ağ
    std::string ultraRoot, alphabet = "WASDT", stdinFile;
};

Options ParseArgs(int argc, char** argv) {
    Options o;
    if (argc < 3) return o;
    o.cmd = argv[1];
    o.exe = argv[2];
    for (int i = 3; i < argc; i++) {
        std::string a = argv[i];
        auto next = [&]() -> std::string {
            return (i + 1 < argc) ? argv[++i] : "";
        };
        if (a == "--max-ins") o.maxIns = strtoull(next().c_str(), nullptr, 0);
        else if (a == "--api-limit") o.apiLimit = strtoull(next().c_str(), nullptr, 0);
        else if (a == "-o") o.traceOut = next();
        else if (a == "--xmm") o.xmm = true;
        else if (a == "--stack-words") o.stackWords = strtoul(next().c_str(), nullptr, 0);
        else if (a == "--budget") o.budget = strtoul(next().c_str(), nullptr, 0);
        else if (a == "--alphabet") o.alphabet = next();
        else if (a == "--verbose") o.verbose = true;
        else if (a == "--quiet") o.quiet = true;
        else if (a == "--allow") {
            std::string v = next();
            if (v.find("net") != std::string::npos) o.ultraNet = true;
            if (v.find("file") != std::string::npos) o.ultraFile = true;
        }
        else if (a == "--confirm") o.ultraConfirm = true;
        else if (a == "--net") o.netVirtual = (next() != "real");
        else if (a == "--root") o.ultraRoot = next();
        else if (a == "--stdin") o.stdinFile = next();
    }
    return o;
}

} // namespace

int main(int argc, char** argv) {
    LogInit();
    if (argc < 3) {
        PrintUsage();
        return 1;
    }
    Options o = ParseArgs(argc, argv);

    if (o.cmd == "info") {
        PrintPEInfo(o.exe);
        return 0;
    }
    if (o.cmd == "help" || o.cmd == "--help") {
        PrintUsage();
        return 0;
    }

    // ---- sim koşu konfigürasyonu ----
    SimConfig cfg;
    cfg.maxInstructions = o.maxIns;
    cfg.apiCallLimit = o.apiLimit;
    cfg.verbose = o.verbose;
    cfg.quiet = o.quiet;
    cfg.ultra.netReal = o.ultraNet && !o.netVirtual ? o.ultraNet : (o.ultraNet && o.netVirtual == false);
    // netReal: --allow net VE (--net real açıkça) → basitleştirilmiş kural:
    cfg.ultra.netReal = o.ultraNet;      // --allow net → gerçek ağ (ULTRA)
    cfg.ultra.fileReal = o.ultraFile;
    cfg.ultra.confirm = o.ultraConfirm;
    if (!o.ultraRoot.empty()) cfg.ultra.ultraRoot = o.ultraRoot;
    cfg.netMode = cfg.ultra.netReal ? NetMode::Real : NetMode::Virtual;
    if (!o.stdinFile.empty()) {
        auto bytes = ReadFileBytes(o.stdinFile);
        std::string all((const char*)bytes.data(), bytes.size());
        // satırlara böl
        std::vector<std::string> lines;
        std::string cur;
        for (char c : all) {
            if (c == '\n') { lines.push_back(cur); cur.clear(); }
            else if (c != '\r') cur.push_back(c);
        }
        if (!cur.empty()) lines.push_back(cur);
        cfg.inputSeq.clear();
        for (auto& L : lines) cfg.inputSeq.push_back(L.empty() ? 0 : (u64)(u8)L[0]);
        // stdin beslemesi ayrıca satır bazlı verilir (process bunu alacak)
    }

    if (o.cmd == "run" || o.cmd == "trace" || o.cmd == "ultra") {
        if (o.cmd == "trace") {
            cfg.traceFull = true;
            cfg.tracePath = o.traceOut;
            cfg.traceXmm = o.xmm;
            cfg.traceStackWords = (unsigned)o.stackWords;
        }
        if (o.cmd == "ultra" && !o.traceOut.empty() && o.traceOut != "trace.jsonl") {
            // ultra koşunun da izi istenebilir (-o dosya)
            cfg.traceFull = true;
            cfg.tracePath = o.traceOut;
            cfg.traceStackWords = (unsigned)o.stackWords;
        }
        if (o.cmd == "ultra") {
            LogLine(LogColor::Magenta,
                "*** ULTRA MOD *** exe ACILMADAN gercek dunya etkileri:\n");
            Log("  net: %s | file: %s | yikici onay: %s | kok: %s\n",
                cfg.ultra.netReal ? "GERCEK" : "sanal",
                cfg.ultra.fileReal ? "GERCEK (ultra_root)" : "sanal (sandbox_root)",
                cfg.ultra.confirm ? "EVET (--confirm)" : "HAYIR (dry-run)",
                cfg.ultra.fileReal ? cfg.ultra.ultraRoot.c_str()
                                   : cfg.ultra.sandboxRoot.c_str());
            if (!cfg.ultra.confirm)
                LogLine(LogColor::Yellow,
                    "  (dry-run: yikici islemler LISTELENIR, uygulanmaz)\n");
        }

        SimProcess proc(o.exe, cfg);
        SimReport rep = proc.Run();

        LogLine(LogColor::Cyan, "\n%s", rep.Summary().c_str());
        if (o.cmd == "ultra") {
            LogLine(LogColor::Magenta, "\n== ULTRA ETKI RAPORU ==\n%s",
                proc.policy().EffectReport().c_str());
        }
        if (!rep.console.empty()) {
            LogLine(LogColor::Gray, "\n-- program ciktisi (yakalanan) --\n%s\n",
                rep.console.c_str());
        }
        if (o.cmd == "trace") {
            LogLine(LogColor::Cyan, "\nIZ DOSYASI: %s (%s)\n", o.traceOut.c_str(),
                FileExists(o.traceOut) ? "yazildi" : "YOK");
        }
        return rep.ok ? 0 : 2;
    }

    if (o.cmd == "explore") {
        ExploreConfig ec;
        ec.pathBudget = o.budget;
        ec.alphabet = o.alphabet;
        ec.verbose = o.verbose;
        Explorer exp(o.exe, cfg, ec);
        exp.Run();
        LogLine(LogColor::Cyan, "\n%s", exp.Report().c_str());
        return 0;
    }

    PrintUsage();
    return 1;
}
