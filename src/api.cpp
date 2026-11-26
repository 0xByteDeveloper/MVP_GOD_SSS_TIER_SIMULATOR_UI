// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/api.cpp
// ============================================================================
#include "api.h"
#include "jsonw.h"
#include "symengine.h"
#include "capdisasm.h"
#include "decomp.h"
#include "simbridge.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>

namespace ui {

// tek oturum: WebGUI'de aynı anda bir exe açık (IDA davranışı)
static SymbolEngine g_sym;
static bool g_loaded = false;

// açılış exe'sini oturuma taşı (main.cpp serve modunda çağırır)
void uiSetSession(SymbolEngine&& sym) {
    g_sym = std::move(sym);
    g_loaded = true;
}

// WebGUI konsol halkası (main.cpp kurar)
ConsoleBuffer* g_console = nullptr;
void uiSetConsole(ConsoleBuffer* c) { g_console = c; }

static u64 parseAddr(const std::string& s) {
    if (s.empty()) return 0;
    std::string t = s;
    size_t c = t.rfind(':');
    if (c != std::string::npos) t = t.substr(c + 1);
    if (t.size() > 2 && (t[0] == '0') && (t[1] == 'x' || t[1] == 'X')) t = t.substr(2);
    if (t.empty()) return 0;
    for (char ch : t) if (!isxdigit((unsigned char)ch)) return 0;
    return strtoull(t.c_str(), nullptr, 16);
}

static std::string needLoaded() {
    if (!g_loaded)
        return std::string("{\"err\":\"once /api/open?exe=... ile exe acin\"}");
    return std::string();
}

// ------------------------------------------------------------------ /api/open
static std::string apiOpen(const HttpRequest& rq) {
    auto it = rq.qp.find("exe");
    if (it == rq.qp.end() || it->second.empty())
        return "{\"err\":\"exe parametresi gerekli\"}";
    std::string exe = it->second;
    std::string pdb = rq.qp.count("pdb") ? rq.qp.at("pdb") : "";

    if (!g_sym.Load(exe, pdb)) {
        JObj j;
        j.s("ok", "false");
        j.s("error", g_sym.error());
        return j.str();
    }
    g_loaded = true;

    JObj j;
    j.b("ok", true);
    j.s("exe", g_sym.exePath());
    j.b("is64", g_sym.is64());
    j.u("imageBase", (unsigned long long)g_sym.imageBase());
    j.u("imageSize", (unsigned long long)g_sym.imageSize());
    j.u("entryVa", (unsigned long long)g_sym.entryVa());
    j.b("hasTls", g_sym.hasTls());
    j.u("tlsCallbacksVa", (unsigned long long)g_sym.tlsCallbacksVa());
    {
        std::string arr;
        bool first = true;
        for (u64 cb : g_sym.tlsCallbacks()) {
            if (!first) arr += ",";
            first = false;
            arr += Junum((unsigned long long)cb);
        }
        j.raw("tlsCallbacks", "[" + arr + "]");
    }
    j.s("pdbStatus", g_sym.pdbStatus());
    j.b("pdbLoaded", g_sym.pdbLoaded());
    j.n("functions", (long long)g_sym.functions().size());
    j.n("sections", (long long)g_sym.sections().size());
    j.n("strings", (long long)g_sym.strings().size());
    j.n("modules", (long long)g_sym.modules().size());
    // fonksiyon kaynak dağılımı
    {
        std::unordered_map<std::string, long long> bySrc;
        for (auto& f : g_sym.functions()) bySrc[f.source]++;
        std::string arr;
        bool first = true;
        for (auto& kv : bySrc) {
            if (!first) arr += ",";
            first = false;
            JObj sj;
            sj.s("source", kv.first);
            sj.n("count", kv.second);
            arr += sj.str();
        }
        j.raw("bySource", "[" + arr + "]");
    }
    // pdbless istatistikleri
    if (g_sym.pdbless()) {
        const auto& st = g_sym.pdbless()->stats();
        JObj pl;
        pl.n("candidates", st.candidates);
        pl.n("accepted", st.accepted);
        pl.n("certain", st.certain);
        pl.n("high", st.high);
        pl.n("medium", st.medium);
        pl.n("low", st.low);
        pl.n("rejected", st.rejected);
        pl.n("pdataFuncs", st.pdataFuncs);
        pl.n("coffFuncs", st.coffFuncs);
        pl.n("callTargets", st.callTargets);
        pl.n("rttiClasses", st.rttiClasses);
        pl.n("vftables", st.vftables);
        j.raw("pdbless", pl.str());
    }
    return j.str();
}

// ------------------------------------------------------------------ /api/funcs
static std::string apiFuncs(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    size_t off = rq.qp.count("o") ? strtoull(rq.qp.at("o").c_str(), nullptr, 10) : 0;
    size_t n = rq.qp.count("n") ? strtoull(rq.qp.at("n").c_str(), nullptr, 10) : 400;
    if (!n || n > 3000) n = 400;
    std::string q = rq.qp.count("q") ? rq.qp.at("q") : "";
    std::string lq;
    for (char c : q) lq += (char)tolower((unsigned char)c);

    std::string arr;
    size_t total = 0, shown = 0;
    bool first = true;
    for (auto& f : g_sym.functions()) {
        std::string lnm;
        for (char c : f.name) lnm += (char)tolower((unsigned char)c);
        if (!lq.empty() && lnm.find(lq) == std::string::npos) continue;
        total++;
        if (total - 1 < off) continue;
        if (total - 1 >= off + n) continue;
        if (!first) arr += ",";
        first = false;
        JObj fj;
        fj.u("va", (unsigned long long)f.va);
        fj.u("size", (unsigned long long)f.size);
        fj.s("name", f.name);
        fj.s("kind", f.kind);
        fj.s("cls", f.cls);
        fj.s("source", f.source);
        fj.s("proto", f.proto);
        fj.n("callers", (long long)f.callerCount);
        arr += fj.str();
        shown++;
    }
    JObj j;
    j.n("total", (long long)total);
    j.n("shown", (long long)shown);
    j.raw("items", "[" + arr + "]");
    return j.str();
}

// ------------------------------------------------------------------ /api/disasm
static std::string apiDisasm(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    u64 addr = parseAddr(rq.qp.count("addr") ? rq.qp.at("addr") : "");
    if (!addr) return "{\"err\":\"addr gerekli (0x...)\"}";
    u32 size = rq.qp.count("size") ? (u32)strtoul(rq.qp.at("size").c_str(), nullptr, 0) : 0;
    bool wantSize = size != 0;
    if (!wantSize) {
        // fonksiyon kapsamı: hedef fonksiyon (veya sonraki sınır)
        const UiFunction* fn = g_sym.funcContaining(addr);
        if (!fn) fn = g_sym.funcExact(addr);
        if (fn && fn->size) size = fn->size;
        else {
            u64 end = addr + 0x100;
            for (auto& f : g_sym.functions())
                if (f.va > addr && f.va - addr < 0x800 && (u64)end > f.va) end = f.va;
            size = (u32)(end - addr);
        }
        if (addr == g_sym.entryVa() && !size) size = 0x100;
    }
    if (!size || size > 0x2000) size = 0x2000;

    DisasmEngine dis(g_sym);
    auto ins = dis.range(addr, size, 900);

    const UiFunction* fn = g_sym.funcContaining(addr);
    std::string arr;
    {
        bool first = true;
        for (auto& in : ins) {
            if (!first) arr += ",";
            first = false;
            JObj ij;
            ij.u("va", (unsigned long long)in.va);
            ij.u("size", (unsigned long long)in.size);
            ij.s("bytes", in.bytes);
            ij.s("mnem", in.mnem);
            ij.s("ops", in.ops);
            ij.s("comment", in.comment);
            ij.b("isCall", in.isCall);
            ij.b("isJmp", in.isJmp);
            ij.b("isJcc", in.isJcc);
            ij.b("isRet", in.isRet);
            ij.u("target", (unsigned long long)in.target);
            arr += ij.str();
        }
    }
    JObj j;
    j.b("ok", !ins.empty());
    j.u("start", (unsigned long long)addr);
    j.u("size", (unsigned long long)size);
    j.s("func", fn ? fn->name : g_sym.nameFor(addr));
    j.s("proto", fn ? fn->proto : "");
    j.n("count", (long long)ins.size());
    j.raw("insns", "[" + arr + "]");
    // temel bloklar (simülasyon ağacı bölümünde de gösterilir)
    auto blks = DisasmEngine::blocks(ins);
    {
        std::string barr;
        bool first = true;
        for (auto& b : blks) {
            if (!first) barr += ",";
            first = false;
            JObj bj;
            bj.u("begin", (unsigned long long)b.begin);
            bj.u("end", (unsigned long long)b.end);
            bj.u("jump", (unsigned long long)b.jumpTarget);
            bj.u("fall", (unsigned long long)b.fallThrough);
            bj.b("ret", b.endsRet);
            bj.n("insns", (long long)b.insnIdx.size());
            barr += bj.str();
        }
        j.raw("blocks", "[" + barr + "]");
    }
    return j.str();
}

// ------------------------------------------------------------------ /api/decompile
static std::string apiDecompile(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    u64 addr = parseAddr(rq.qp.count("addr") ? rq.qp.at("addr") : "");
    if (!addr) return "{\"err\":\"addr gerekli\"}";
    u32 size = rq.qp.count("size") ? (u32)strtoul(rq.qp.at("size").c_str(), nullptr, 0) : 0;
    DisasmEngine dis(g_sym);
    Decompiler dec(g_sym, dis);
    JObj j;
    j.b("ok", true);
    j.u("addr", (unsigned long long)addr);
    j.s("code", dec.function(addr, size));
    return j.str();
}

// ------------------------------------------------------------------ /api/sections
static std::string apiSections(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    std::string arr;
    bool first = true;
    for (auto& s : g_sym.sections()) {
        if (!first) arr += ",";
        first = false;
        JObj sj;
        sj.s("name", s.name);
        sj.u("va", (unsigned long long)s.va);
        sj.u("vsize", (unsigned long long)s.vsize);
        sj.u("rawsize", (unsigned long long)s.rawsize);
        sj.b("exec", s.exec);
        sj.b("write", s.write);
        sj.b("read", s.read);
        arr += sj.str();
    }
    return "{\"items\":[" + arr + "]}";
}

// ------------------------------------------------------------------ /api/strings
static std::string apiStrings(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    size_t off = rq.qp.count("o") ? strtoull(rq.qp.at("o").c_str(), nullptr, 10) : 0;
    size_t n = rq.qp.count("n") ? strtoull(rq.qp.at("n").c_str(), nullptr, 10) : 300;
    if (!n || n > 2000) n = 300;
    std::string q = rq.qp.count("q") ? rq.qp.at("q") : "";
    std::string lq;
    for (char c : q) lq += (char)tolower((unsigned char)c);

    std::string arr;
    size_t total = 0;
    bool first = true;
    for (auto& s : g_sym.strings()) {
        if (!lq.empty()) {
            std::string lt;
            for (char c : s.text) lt += (char)tolower((unsigned char)c);
            if (lt.find(lq) == std::string::npos) continue;
        }
        total++;
        if (total - 1 < off) continue;
        if (total - 1 >= off + n) continue;
        if (!first) arr += ",";
        first = false;
        JObj sj;
        sj.u("va", (unsigned long long)s.va);
        sj.s("label", s.label);
        sj.s("text", s.text);
        arr += sj.str();
    }
    JObj j;
    j.n("total", (long long)total);
    j.raw("items", "[" + arr + "]");
    return j.str();
}

// ------------------------------------------------------------------ /api/modules
static std::string apiModules(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    std::string arr;
    bool first = true;
    for (auto& m : g_sym.modules()) {
        if (!first) arr += ",";
        first = false;
        std::string fns;
        {
            bool f1 = true;
            for (auto& f : m.funcs) {
                if (!f1) fns += ",";
                f1 = false;
                fns += Jstr(f);
            }
        }
        JObj mj;
        mj.s("dll", m.dll);
        mj.n("count", (long long)m.funcs.size());
        mj.raw("funcs", "[" + fns + "]");
        arr += mj.str();
    }
    return "{\"items\":[" + arr + "]}";
}

// ------------------------------------------------------------------ /api/info
static std::string apiInfo(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    JObj j;
    j.b("ok", true);
    j.s("exe", g_sym.exePath());
    j.b("is64", g_sym.is64());
    j.u("imageBase", (unsigned long long)g_sym.imageBase());
    j.u("imageSize", (unsigned long long)g_sym.imageSize());
    j.u("entryVa", (unsigned long long)g_sym.entryVa());
    j.b("hasTls", g_sym.hasTls());
    j.s("pdbStatus", g_sym.pdbStatus());
    j.n("functions", (long long)g_sym.functions().size());
    j.n("strings", (long long)g_sym.strings().size());
    j.n("modules", (long long)g_sym.modules().size());
    // PE mimarisi adı
    j.s("arch", g_sym.is64() ? "x64 (PE32+)" : "x86 (PE32)");
    return j.str();
}

// ------------------------------------------------------------------ /api/symbol
static std::string apiSymbol(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    u64 va = parseAddr(rq.qp.count("va") ? rq.qp.at("va") : "");
    if (!va) return "{\"err\":\"va gerekli\"}";
    JObj j;
    const UiFunction* fn = g_sym.funcContaining(va);
    j.b("ok", fn != nullptr);
    if (fn) {
        j.u("va", (unsigned long long)fn->va);
        j.s("name", fn->name);
        j.s("proto", fn->proto);
        j.s("symbol", g_sym.symbolAt(va));
    }
    j.s("nameFor", g_sym.nameFor(va));
    return j.str();
}

// ------------------------------------------------------------------ /api/simulate
static std::string apiSimulate(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    JParser jp(rq.body);
    SimOptions o;
    JValue v;
    if ((v = jp.get("mode")).ok) o.mode = v.str;
    if ((v = jp.get("addr")).ok) o.addr = (u64)strtoull(v.str.c_str(), nullptr, 0);
    if ((v = jp.get("arg1")).ok) o.arg1 = (u64)strtoull(v.str.c_str(), nullptr, 0);
    if ((v = jp.get("arg2")).ok) o.arg2 = (u64)strtoull(v.str.c_str(), nullptr, 0);
    if ((v = jp.get("arg3")).ok) o.arg3 = (u64)strtoull(v.str.c_str(), nullptr, 0);
    if ((v = jp.get("arg4")).ok) o.arg4 = (u64)strtoull(v.str.c_str(), nullptr, 0);
    if ((v = jp.get("allowNet")).ok) o.allowNet = v.boolean;
    if ((v = jp.get("allowFile")).ok) o.allowFile = v.boolean;
    if ((v = jp.get("confirm")).ok) o.confirm = v.boolean;
    if ((v = jp.get("trace")).ok) o.trace = v.boolean;
    if ((v = jp.get("maxIns")).ok) o.maxIns = (size_t)v.num;
    if ((v = jp.get("budget")).ok) o.budget = (size_t)v.num;
    if ((v = jp.get("alphabet")).ok) o.alphabet = v.str;
    if ((v = jp.get("ultraRoot")).ok) o.ultraRoot = v.str;
    // ---- GOD MODE ayarları ----
    if ((v = jp.get("godStatesPerAddr")).ok) o.godStatesPerAddr = (size_t)v.num;
    if ((v = jp.get("godRecvClasses")).ok) o.godRecvClasses = v.boolean;
    // ---- MEGA KOŞU ayarları (v4) ----
    if ((v = jp.get("rounds")).ok) o.rounds = (size_t)v.num;
    // ---- DLL koşu düzeni (v4) ----
    if ((v = jp.get("dllMode")).ok) o.dllMode = (int)v.num;
    if ((v = jp.get("dllExport")).ok) o.dllExport = v.str;

    // mod doğrulama
    if (o.mode != "full" && o.mode != "ultra" && o.mode != "func" &&
        o.mode != "explore" && o.mode != "god" && o.mode != "mega")
        return "{\"err\":\"gecersiz mode (full|ultra|func|explore|god|mega)\"}";
    if (o.mode == "func" && !o.addr)
        return "{\"err\":\"func modu icin addr gerekli\"}";

    return runSimulation(g_sym, o, nullptr);
}

// ------------------------------------------------------------ /api/apimonitor
// API MONITOR V2 (v4): açmadan sıralı API tespiti — statik IAT öngörüsü +
// koşu sıralı gözlemi (POST {budget,maxIns,dllMode,dllExport})
static std::string apiApiMonitor(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    JParser jp(rq.body);
    SimOptions o;
    JValue v;
    if ((v = jp.get("budget")).ok) o.budget = (size_t)v.num;
    if ((v = jp.get("maxIns")).ok) o.maxIns = (size_t)v.num;
    if ((v = jp.get("dllMode")).ok) o.dllMode = (int)v.num;
    if ((v = jp.get("dllExport")).ok) o.dllExport = v.str;
    return runApiMonitor(g_sym, o, nullptr);
}

// ------------------------------------------------------------------ /api/console
static std::string apiConsole(const HttpRequest& rq) {
    size_t since = rq.qp.count("since") ? strtoull(rq.qp.at("since").c_str(), nullptr, 10) : 0;
    size_t total = 0;
    auto lines = g_console->since(since, 300, &total);
    std::string arr;
    bool first = true;
    for (auto& L : lines) {
        if (!first) arr += ",";
        first = false;
        arr += Jstr(L);
    }
    JObj j;
    j.n("total", (long long)total);
    j.raw("lines", "[" + arr + "]");
    return j.str();
}

// ------------------------------------------------------------------ /api/trace
static std::string apiTrace(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    size_t head = rq.qp.count("head") ? strtoull(rq.qp.at("head").c_str(), nullptr, 10) : 40;
    if (!head || head > 500) head = 40;
    const char* path = "kanit/trace_last.jsonl";
    std::ifstream f(path);
    if (!f) return "{\"err\":\"iz yok (simulate sirasinda trace:true verin)\"}";
    std::string arr;
    std::string line;
    size_t n = 0, total = 0;
    bool first = true;
    while (std::getline(f, line)) {
        total++;
        if (line.empty()) continue;
        if (n < head) {
            if (!first) arr += ",";
            first = false;
            arr += line;              // iz satırları zaten JSON
            n++;
        }
    }
    JObj j;
    j.b("ok", true);
    j.n("totalLines", (long long)total);
    j.n("shown", (long long)n);
    j.raw("lines", "[" + arr + "]");
    return j.str();
}

// ------------------------------------------------------------------ /api/traceanalyst
// izi OKUYAN katman: JSONL izi → API çağrı grafı + top-20 sıcak yığın yolu +
// anomaliler + zaman damgaları (iz üretmekten daha değerli)
static std::string apiTraceAnalyst(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    std::string path = rq.qp.count("path") ? rq.qp.at("path")
                                            : "kanit/trace_last.jsonl";
    return runTraceAnalyst(g_sym, path);
}

// ------------------------------------------------------------------ /api/apicatalog
// API shim kataloğu: 100+ API tablosu + yüklü PE kapsama raporu
static std::string apiApiCatalog(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    (void)rq;
    return runApiCatalog(g_sym);
}

// ------------------------------------------------------------------ /api/god/states
// GOD MODE durum latisi drill-down: kanit/god_states.jsonl içinden belirli
// adrese (veya en çok durumlu adreslere) ait register/flag/yığın görüntüleri
static std::string apiGodStates(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;

    const char* path = "kanit/god_states.jsonl";
    std::ifstream f(path);
    if (!f) return "{\"err\":\"durum latisi yok (once GOD MODE kosun)\"}";

    u64 addr = 0;
    size_t limit = 8;
    if (rq.qp.count("addr"))
        addr = strtoull(rq.qp.at("addr").c_str(), nullptr, 0);
    if (rq.qp.count("limit"))
        limit = strtoull(rq.qp.at("limit").c_str(), nullptr, 10);
    if (!limit || limit > 64) limit = 8;

    if (addr) {
        // o adresin durum satırları
        // v4 düzeltmesi: god_states.jsonl adresi KÜÇÜK harf (%llx) yazar —
        // v3 büyük harf (%llX) arıyordu → hex harfli adreslerde drill-down
        // hep boş dönüyordu. Artık büyük/küçük harf duyarsız.
        std::string line, arr;
        size_t n = 0;
        bool first = true;
        char addrStr[32];
        snprintf(addrStr, sizeof addrStr, "0x%llx", (unsigned long long)addr);
        std::string needle = "\"addr\":\"" + std::string(addrStr) + "\"";
        auto ciFind = [](const std::string& hay, const std::string& nd) {
            if (nd.size() > hay.size()) return std::string::npos;
            for (size_t p = 0; p + nd.size() <= hay.size(); p++) {
                size_t k = 0;
                while (k < nd.size() &&
                       tolower((unsigned char)hay[p + k]) == tolower((unsigned char)nd[k])) k++;
                if (k == nd.size()) return p;
            }
            return (size_t)std::string::npos;
        };
        while (std::getline(f, line)) {
            if (ciFind(line, needle) == std::string::npos) continue;
            if (n++ >= limit) break;
            if (!first) arr += ",";
            first = false;
            arr += line;
        }
        return "{\"addr\":\"" + std::string(addrStr) + "\",\"rows\":" +
               (n ? "[" + arr + "]" : "[]") + "}";
    }

    // özet: addr → durum sayısı (en çok durumlu ilk 40 adres)
    std::map<u64, size_t> counts;
    std::string line;
    while (std::getline(f, line)) {
        size_t p = line.find("\"addr\":\"");
        if (p == std::string::npos) continue;
        size_t q = line.find('"', p + 8);
        if (q == std::string::npos) continue;
        u64 a = strtoull(line.substr(p + 8, q - p - 8).c_str(), nullptr, 0);
        counts[a]++;
    }
    std::vector<std::pair<u64, size_t>> v(counts.begin(), counts.end());
    std::sort(v.begin(), v.end(), [](auto& a, auto& b) { return a.second > b.second; });
    if (v.size() > 40) v.resize(40);
    std::string arr;
    for (size_t i = 0; i < v.size(); i++) {
        if (i) arr += ",";
        char b[96];
        snprintf(b, sizeof b, "{\"addr\":\"0x%llX\",\"states\":%zu}",
                 (unsigned long long)v[i].first, v[i].second);
        arr += b;
    }
    return "{\"total\":" + std::to_string(counts.size()) + ",\"top\":" +
           (v.empty() ? "[]" : "[" + arr + "]") + "}";
}

// ------------------------------------------------------------------ kayıtlar
void registerRoutes(HttpServer& srv) {
    srv.routes["/api/open"]      = [](const HttpRequest& rq) { return apiOpen(rq); };
    srv.routes["/api/funcs"]     = [](const HttpRequest& rq) { return apiFuncs(rq); };
    srv.routes["/api/disasm"]    = [](const HttpRequest& rq) { return apiDisasm(rq); };
    srv.routes["/api/decompile"] = [](const HttpRequest& rq) { return apiDecompile(rq); };
    srv.routes["/api/sections"]  = [](const HttpRequest& rq) { return apiSections(rq); };
    srv.routes["/api/strings"]   = [](const HttpRequest& rq) { return apiStrings(rq); };
    srv.routes["/api/modules"]   = [](const HttpRequest& rq) { return apiModules(rq); };
    srv.routes["/api/info"]      = [](const HttpRequest& rq) { return apiInfo(rq); };
    srv.routes["/api/symbol"]    = [](const HttpRequest& rq) { return apiSymbol(rq); };
    srv.routes["/api/simulate"]  = [](const HttpRequest& rq) { return apiSimulate(rq); };
    srv.routes["/api/console"]   = [](const HttpRequest& rq) { return apiConsole(rq); };
    srv.routes["/api/trace"]     = [](const HttpRequest& rq) { return apiTrace(rq); };
    srv.routes["/api/traceanalyst"] = [](const HttpRequest& rq) { return apiTraceAnalyst(rq); };
    srv.routes["/api/apicatalog"]   = [](const HttpRequest& rq) { return apiApiCatalog(rq); };
    srv.routes["/api/god/states"]   = [](const HttpRequest& rq) { return apiGodStates(rq); };
    srv.routes["/api/apimonitor"]   = [](const HttpRequest& rq) { return apiApiMonitor(rq); };
}

} // namespace ui
