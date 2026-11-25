// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/api.cpp  (v2)
//  v2 eklemeleri:
//    - g_symGen oturum nesli → tam-modül disasm önbelleği oturum değişince
//      otomatik geçersiz kılır
//    - /api/funcs: q artık İSİM + HEX ADRES eşleşir (0x140001000 / 140001000);
//      import thunk'ları (imp:Dll!Fn) ayrı "imports" dizisine taşındı
//    - /api/disasmfull: TAM MODÜL disassembly (i4MGUI tarzı) — exec bölüm
//      satır satır, 1MB/200K komut tavanı, ikili aramayla çapa, dir=after|before
//      ile pencere pencere sonsuz kaydırma
//    - /api/save|results|result: simülasyon sonuçlarının kalıcı kaydı
//      (sonuclar/ altında JSON + iz), yol-geçiş koruması
// ============================================================================
#include "api.h"
#include "jsonw.h"
#include "symengine.h"
#include "capdisasm.h"
#include "decomp.h"
#include "simbridge.h"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <dirent.h>

namespace ui {

// tek oturum: WebGUI'de aynı anda bir exe açık (IDA davranışı)
static SymbolEngine g_sym;
static bool g_loaded = false;
static unsigned g_symGen = 0;          // v2: oturum nesli (önbellek anahtarı)

// v2: son simülasyon sonucu (kayıt için tutulur)
static std::string g_lastSim;
static std::string g_lastSimMode;
static bool g_hasSim = false;

// açılış exe'sini oturuma taşı (main.cpp serve modunda çağırır)
void uiSetSession(SymbolEngine&& sym) {
    g_sym = std::move(sym);
    g_loaded = true;
    g_symGen++;                        // v2: yeni nesil → önbellek reset
    g_hasSim = false;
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
    g_symGen++;                        // v2: yeni nesil → önbellek reset
    g_hasSim = false;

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
// v2: q = isim VEYA hex adres eşleşmesi; import'lar ayrı dizi
static std::string apiFuncs(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    size_t off = rq.qp.count("o") ? strtoull(rq.qp.at("o").c_str(), nullptr, 10) : 0;
    size_t n = rq.qp.count("n") ? strtoull(rq.qp.at("n").c_str(), nullptr, 10) : 400;
    if (!n || n > 3000) n = 400;
    std::string q = rq.qp.count("q") ? rq.qp.at("q") : "";
    std::string lq;
    for (char c : q) lq += (char)tolower((unsigned char)c);
    u64 qva = parseAddr(q);            // v2: hex adres sorgusu (0x... veya düz hex)

    std::string arr;
    std::string impArr;
    size_t total = 0, shown = 0, impTotal = 0;
    bool first = true, impFirst = true;
    for (auto& f : g_sym.functions()) {
        bool isImport = (f.kind == "import");
        if (isImport) {
            // ---- Imports (IAT) grubu: fonksiyon listesinden AYRI (v2 x3) ----
            impTotal++;
            std::string lnm;
            for (char c : f.name) lnm += (char)tolower((unsigned char)c);
            bool nameHit = !lq.empty() && lnm.find(lq) != std::string::npos;
            bool addrHit = qva && f.va == qva;
            if (lq.empty() || nameHit || addrHit) {
                JObj fj;
                fj.u("va", (unsigned long long)f.va);
                fj.u("size", (unsigned long long)f.size);
                fj.s("name", f.name);
                fj.s("kind", f.kind);
                fj.s("cls", f.cls);
                fj.s("source", f.source);
                if (!impFirst) impArr += ",";
                impFirst = false;
                impArr += fj.str();
            }
            continue;
        }
        std::string lnm;
        for (char c : f.name) lnm += (char)tolower((unsigned char)c);
        // v2: isim içerir VEYA tam adres eşleşmesi
        bool nameHit = lq.empty() || lnm.find(lq) != std::string::npos;
        bool addrHit = qva && f.va == qva;
        if (!nameHit && !addrHit) continue;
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
    j.n("importTotal", (long long)impTotal);
    j.raw("items", "[" + arr + "]");
    j.raw("imports", "[" + impArr + "]");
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

// ------------------------------------------------------------------ /api/disasmfull
// v2: TAM MODÜL disassembly — exec bölümün tamamı satır satır (i4MGUI tarzı).
// Sunucu bölümü bir kez çözümleyip önbelleğe alır (g_symGen'e bağlı); istemci
// addr çapası + dir=after|before ile pencere pencere kaydırır.
struct FullRow {
    u64 va = 0;
    u32 size = 0;
    std::string bytes, mnem, ops, comment;
    bool isCall = false, isJmp = false, isJcc = false, isRet = false;
    u64 target = 0;
    u64 fnStart = 0;
    u32 fnSize = 0;
    std::string fnName, fnProto;
};
struct FullCache {
    unsigned gen = 0;
    std::string sec;
    u64 startVa = 0, endVa = 0;
    std::vector<FullRow> rows;
    bool truncated = false;
};
static FullCache g_full;

static void buildFullCache(const std::string& secName, u64 wantVa) {
    g_full = FullCache{};
    g_full.gen = g_symGen;
    // bölüm seçimi: isim > adresi içeren exec bölüm > ilk exec bölüm
    const UiSection* sel = nullptr;
    if (!secName.empty()) {
        for (auto& s : g_sym.sections())
            if (s.name == secName && s.exec) { sel = &s; break; }
    }
    if (!sel && wantVa) {
        for (auto& s : g_sym.sections())
            if (s.exec && wantVa >= s.va && wantVa < s.va + (s.vsize ? s.vsize : s.rawsize)) { sel = &s; break; }
    }
    if (!sel) {
        for (auto& s : g_sym.sections()) if (s.exec) { sel = &s; break; }
    }
    if (!sel) return;
    g_full.sec = sel->name;
    g_full.startVa = sel->va;
    u64 span = sel->vsize ? sel->vsize : sel->rawsize;
    if (span > 0x100000) { span = 0x100000; g_full.truncated = true; }   // 1MB tavan
    g_full.endVa = sel->va + span;

    DisasmEngine dis(g_sym);
    auto ins = dis.range(sel->va, (u32)span, 200000);                     // 200K komut tavanı
    if (ins.size() >= 200000) g_full.truncated = true;
    g_full.rows.reserve(ins.size());
    for (auto& in : ins) {
        FullRow r;
        r.va = in.va; r.size = in.size;
        r.bytes = in.bytes; r.mnem = in.mnem; r.ops = in.ops; r.comment = in.comment;
        r.isCall = in.isCall; r.isJmp = in.isJmp; r.isJcc = in.isJcc; r.isRet = in.isRet;
        r.target = in.target;
        const UiFunction* fn = g_sym.funcContaining(in.va);
        if (fn) {
            r.fnStart = fn->va; r.fnSize = fn->size;
            r.fnName = fn->name; r.fnProto = fn->proto;
        }
        g_full.rows.push_back(std::move(r));
    }
}

static std::string apiDisasmFull(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    std::string sec = rq.qp.count("sec") ? rq.qp.at("sec") : "";
    u64 addr = parseAddr(rq.qp.count("addr") ? rq.qp.at("addr") : "");
    size_t n = rq.qp.count("n") ? strtoull(rq.qp.at("n").c_str(), nullptr, 10) : 200;
    if (!n || n > 2000) n = 200;
    std::string dir = rq.qp.count("dir") ? rq.qp.at("dir") : "after";

    // önbellek: nesil farklı VEYA bölüm değişti VEYA çapa başka exec bölümde → yeniden kur
    bool needBuild = (g_full.gen != g_symGen) || g_full.rows.empty();
    if (!needBuild && !sec.empty() && sec != g_full.sec) needBuild = true;
    if (!needBuild && addr && (addr < g_full.startVa || addr >= g_full.endVa)) needBuild = true;
    if (needBuild) buildFullCache(sec, addr);
    if (g_full.rows.empty())
        return "{\"err\":\"calistirilabilir bolum bulunamadi / disasm basarisiz\"}";

    // ikili arama çapa: va >= addr olan ilk satır
    size_t lo = 0, hi = g_full.rows.size();
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (g_full.rows[mid].va < addr) lo = mid + 1;
        else hi = mid;
    }
    size_t idx = lo;
    size_t from, to;
    if (dir == "before") {
        to = idx;
        from = to >= n ? to - n : 0;
    } else {
        from = idx;
        to = std::min(from + n, g_full.rows.size());
    }

    std::string arr;
    {
        bool first = true;
        for (size_t i = from; i < to; i++) {
            const FullRow& r = g_full.rows[i];
            if (!first) arr += ",";
            first = false;
            JObj ij;
            ij.u("va", (unsigned long long)r.va);
            ij.u("size", (unsigned long long)r.size);
            ij.s("bytes", r.bytes);
            ij.s("mnem", r.mnem);
            ij.s("ops", r.ops);
            ij.s("comment", r.comment);
            ij.b("isCall", r.isCall);
            ij.b("isJmp", r.isJmp);
            ij.b("isJcc", r.isJcc);
            ij.b("isRet", r.isRet);
            ij.u("target", (unsigned long long)r.target);
            ij.u("fnStart", (unsigned long long)r.fnStart);
            ij.u("fnSize", (unsigned long long)r.fnSize);
            ij.s("fnName", r.fnName);
            ij.s("fnProto", r.fnProto);
            arr += ij.str();
        }
    }
    // bölüm listesi (seçici için — her yanıtta küçük)
    std::string sarr;
    {
        bool first = true;
        for (auto& s : g_sym.sections()) {
            if (!s.exec) continue;
            if (!first) sarr += ",";
            first = false;
            JObj sj;
            sj.s("name", s.name);
            sj.u("va", (unsigned long long)s.va);
            sj.u("vsize", (unsigned long long)s.vsize);
            sarr += sj.str();
        }
    }
    JObj j;
    j.b("ok", to > from);
    j.n("gen", (long long)g_symGen);
    j.s("sec", g_full.sec);
    j.u("secStart", (unsigned long long)g_full.startVa);
    j.u("secEnd", (unsigned long long)g_full.endVa);
    j.n("total", (long long)g_full.rows.size());
    j.n("from", (long long)from);
    j.n("to", (long long)to);
    j.n("count", (long long)(to - from));
    j.b("truncated", g_full.truncated);
    j.b("doneAfter", to >= g_full.rows.size());
    j.b("doneBefore", from == 0);
    j.raw("rows", "[" + arr + "]");
    j.raw("sections", "[" + sarr + "]");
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

    // mod doğrulama
    if (o.mode != "full" && o.mode != "ultra" && o.mode != "func" && o.mode != "explore")
        return "{\"err\":\"gecersiz mode (full|ultra|func|explore)\"}";
    if (o.mode == "func" && !o.addr)
        return "{\"err\":\"func modu icin addr gerekli\"}";

    std::string res = runSimulation(g_sym, o, nullptr);
    // v2: sonucu kayıt için tut
    g_lastSim = res;
    g_lastSimMode = o.mode;
    g_hasSim = !res.empty();
    return res;
}

// ------------------------------------------------------------------ /api/save
// v2: son simülasyon sonucunu sonuclar/ altına kalıcı yaz
// ad: YYYYMMDD_HHMMSS_<mode>_<exeBasi>_<etiket>.json (+ .trace.jsonl kopyası)
static std::string sanitizeLabel(const std::string& in) {
    std::string out;
    for (char c : in) {
        if (isalnum((unsigned char)c) || c == '_' || c == '-') out += c;
        else out += '_';
    }
    if (out.size() > 40) out.resize(40);
    return out.empty() ? "sim" : out;
}

static std::string apiSave(const HttpRequest& rq) {
    std::string pre = needLoaded();
    if (!pre.empty()) return pre;
    if (!g_hasSim)
        return "{\"err\":\"once bir simülasyon çalıştırın (sonuç bellekte yok)\"}";
    JParser jp(rq.body);
    std::string label = "sim";
    JValue v;
    if ((v = jp.get("label")).ok && !v.str.empty()) label = v.str;
    label = sanitizeLabel(label);

    mkdir("sonuclar", 0777);

    // zaman damgası
    char ts[32];
    {
        time_t t = time(nullptr);
        struct tm tmv;
        localtime_r(&t, &tmv);
        strftime(ts, sizeof ts, "%Y%m%d_%H%M%S", &tmv);
    }
    // exe adı (uzantısız)
    std::string exeBase = g_sym.exePath();
    size_t bs = exeBase.find_last_of("/\\");
    if (bs != std::string::npos) exeBase = exeBase.substr(bs + 1);
    size_t dot = exeBase.find_last_of('.');
    if (dot != std::string::npos) exeBase = exeBase.substr(0, dot);
    exeBase = sanitizeLabel(exeBase);

    std::string name = std::string(ts) + "_" + g_lastSimMode + "_" + exeBase + "_" + label + ".json";
    std::string path = "sonuclar/" + name;
    {
        std::ofstream f(path, std::ios::binary);
        if (!f) return "{\"err\":\"dosya yazilamadi: " + path + "\"}";
        f << g_lastSim;
    }
    // iz varsa yanına kopyala
    std::string traceName;
    {
        std::ifstream tf("kanit/trace_last.jsonl", std::ios::binary);
        if (tf) {
            traceName = std::string(ts) + "_" + g_lastSimMode + "_" + exeBase + "_" + label + ".trace.jsonl";
            std::ofstream of("sonuclar/" + traceName, std::ios::binary);
            of << tf.rdbuf();
        }
    }
    JObj j;
    j.b("ok", true);
    j.s("file", name);
    j.s("trace", traceName);
    j.n("bytes", (long long)g_lastSim.size());
    j.s("mode", g_lastSimMode);
    if (g_console)
        g_console->push("[kayit] sonuc yazildi: sonuclar/" + name +
                        (traceName.empty() ? "" : " (iz: " + traceName + ")"));
    return j.str();
}

// ------------------------------------------------------------------ /api/results
// v2: kayıtlı sonuçları listele (yeniden eskiye)
static std::string apiResults(const HttpRequest& rq) {
    (void)rq;
    DIR* d = opendir("sonuclar");
    if (!d) return "{\"items\":[]}";;
    std::vector<std::string> names;
    struct dirent* e;
    while ((e = readdir(d)) != nullptr) {
        std::string nm = e->d_name;
        if (nm == "." || nm == "..") continue;
        names.push_back(nm);
    }
    closedir(d);
    std::sort(names.begin(), names.end());
    std::reverse(names.begin(), names.end());   // timestamp önekli → yeniden eskiye

    std::string arr;
    bool first = true;
    for (auto& nm : names) {
        struct stat st;
        if (stat(("sonuclar/" + nm).c_str(), &st) != 0) continue;
        bool isTrace = nm.size() > 12 && nm.substr(nm.size() - 12) == ".trace.jsonl";
        // mod: 2. '_' alanı
        std::string mode;
        {
            // ad düzeni: YYYYMMDD_HHMMSS_<mode>_<exe>_<etiket>.json[.trace]
            size_t p1 = nm.find('_');
            size_t p2 = p1 == std::string::npos ? std::string::npos : nm.find('_', p1 + 1);
            size_t p3 = p2 == std::string::npos ? std::string::npos : nm.find('_', p2 + 1);
            if (p3 != std::string::npos) mode = nm.substr(p2 + 1, p3 - p2 - 1);
        }
        if (!first) arr += ",";
        first = false;
        JObj rj;
        rj.s("name", nm);
        rj.s("mode", mode);
        rj.b("isTrace", isTrace);
        rj.n("bytes", (long long)st.st_size);
        arr += rj.str();
    }
    return "{\"items\":[" + arr + "]}";
}

// ------------------------------------------------------------------ /api/result
// v2: kayıtlı sonucu oku (yol-geçiş koruması: /, \, .. reddi)
static bool readFileText(const std::string& path, std::string& out, size_t cap) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    out = ss.str();
    if (out.size() > cap) out.resize(cap);
    return true;
}

static std::string apiResult(const HttpRequest& rq) {
    std::string name = rq.qp.count("name") ? rq.qp.at("name") : "";
    if (name.empty()) return "{\"err\":\"name parametresi gerekli\"}";
    if (name.find('/') != std::string::npos || name.find('\\') != std::string::npos ||
        name.find("..") != std::string::npos)
        return "{\"err\":\"gecersiz ad (yol gecisi reddedildi)\"}";
    std::string path = "sonuclar/" + name;
    struct stat st;
    if (stat(path.c_str(), &st) != 0)
        return "{\"err\":\"kayit bulunamadi: " + name + "\"}";
    bool isTrace = name.size() > 12 && name.substr(name.size() - 12) == ".trace.jsonl";
    bool raw = rq.qp.count("raw") && rq.qp.at("raw") == "1";

    if (raw || !isTrace) {
        std::string content;
        if (!readFileText(path, content, 8u * 1024 * 1024))
            return "{\"err\":\"okunamadi\"}";
        JObj j;
        j.b("ok", true);
        j.s("name", name);
        j.n("bytes", (long long)st.st_size);
        j.b("isTrace", isTrace);
        j.s("content", content);
        return j.str();
    }
    // iz dosyası: ilk N satır + toplam satır sayısı
    size_t head = rq.qp.count("head") ? strtoull(rq.qp.at("head").c_str(), nullptr, 10) : 300;
    if (!head || head > 5000) head = 300;
    std::ifstream f(path);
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
    j.s("name", name);
    j.n("bytes", (long long)st.st_size);
    j.b("isTrace", true);
    j.n("totalLines", (long long)total);
    j.n("shown", (long long)n);
    j.raw("lines", "[" + arr + "]");
    return j.str();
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

// ------------------------------------------------------------------ kayıtlar
void registerRoutes(HttpServer& srv) {
    srv.routes["/api/open"]        = [](const HttpRequest& rq) { return apiOpen(rq); };
    srv.routes["/api/funcs"]       = [](const HttpRequest& rq) { return apiFuncs(rq); };
    srv.routes["/api/disasm"]      = [](const HttpRequest& rq) { return apiDisasm(rq); };
    srv.routes["/api/disasmfull"]  = [](const HttpRequest& rq) { return apiDisasmFull(rq); };
    srv.routes["/api/decompile"]   = [](const HttpRequest& rq) { return apiDecompile(rq); };
    srv.routes["/api/sections"]    = [](const HttpRequest& rq) { return apiSections(rq); };
    srv.routes["/api/strings"]     = [](const HttpRequest& rq) { return apiStrings(rq); };
    srv.routes["/api/modules"]     = [](const HttpRequest& rq) { return apiModules(rq); };
    srv.routes["/api/info"]        = [](const HttpRequest& rq) { return apiInfo(rq); };
    srv.routes["/api/symbol"]      = [](const HttpRequest& rq) { return apiSymbol(rq); };
    srv.routes["/api/simulate"]    = [](const HttpRequest& rq) { return apiSimulate(rq); };
    srv.routes["/api/save"]        = [](const HttpRequest& rq) { return apiSave(rq); };
    srv.routes["/api/results"]     = [](const HttpRequest& rq) { return apiResults(rq); };
    srv.routes["/api/result"]      = [](const HttpRequest& rq) { return apiResult(rq); };
    srv.routes["/api/console"]     = [](const HttpRequest& rq) { return apiConsole(rq); };
    srv.routes["/api/trace"]       = [](const HttpRequest& rq) { return apiTrace(rq); };
}

} // namespace ui
