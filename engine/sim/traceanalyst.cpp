// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — engine/sim/traceanalyst.cpp
// ============================================================================
#include "sim/traceanalyst.h"
#include "core/util.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>

namespace gt {

// ---------------------------------------------------------------------------
// minik JSON alan çekici: "key":"value" veya "key":sayı (tırnaksız)
// iz satırları bizim ürettiğimiz basit JSON olduğundan tam ayrıştırıcı
// gerekmez; ama string içinde kaçış (\" \/) nazikçe çözülür.
// ---------------------------------------------------------------------------
static bool JsonGetStr(const std::string& j, const std::string& key,
                       std::string& out) {
    std::string pat = "\"" + key + "\":\"";
    size_t p = j.find(pat);
    if (p == std::string::npos) return false;
    p += pat.size();
    std::string v;
    while (p < j.size() && j[p] != '"') {
        if (j[p] == '\\' && p + 1 < j.size()) { v += j[p + 1]; p += 2; }
        else v += j[p++];
    }
    out = v;
    return true;
}

static bool JsonGetNum(const std::string& j, const std::string& key,
                       long long& out) {
    std::string pat = "\"" + key + "\":";
    size_t p = j.find(pat);
    if (p == std::string::npos) return false;
    p += pat.size();
    bool neg = false;
    if (p < j.size() && (j[p] == '-' || j[p] == '+')) { neg = (j[p] == '-'); p++; }
    long long v = 0;
    bool any = false;
    // 0x... hex veya ondalık — ikisini de kabul et
    if (p + 1 < j.size() && j[p] == '0' && (j[p + 1] == 'x' || j[p + 1] == 'X')) {
        p += 2;
        while (p < j.size()) {
            char c = j[p];
            int d = -1;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            if (d < 0) break;
            v = v * 16 + d;
            any = true;
            p++;
        }
    } else {
        while (p < j.size() && j[p] >= '0' && j[p] <= '9') {
            v = v * 10 + (j[p] - '0');
            any = true;
            p++;
        }
    }
    if (!any) return false;
    out = neg ? -v : v;
    return true;
}

static bool JsonGetBool(const std::string& j, const std::string& key) {
    std::string pat = "\"" + key + "\":true";
    return j.find(pat) != std::string::npos;
}

// "stack":["0x..","0x.."] dizisinden ilk N elemanı çek
static std::vector<u64> JsonGetStack(const std::string& j, size_t n) {
    std::vector<u64> out;
    size_t p = j.find("\"stack\":[");
    if (p == std::string::npos) return out;
    p += 9;
    while (p < j.size() && out.size() < n) {
        if (j[p] == '"') {
            size_t q = j.find('"', p + 1);
            if (q == std::string::npos) break;
            out.push_back(strtoull(j.substr(p + 1, q - p - 1).c_str(), nullptr, 0));
            p = q + 1;
        } else if (j[p] == ']') break;
        else p++;
    }
    return out;
}

// ---------------------------------------------------------------------------
// analizin çekirdeği (dosya ya da string kaynağı)
// ---------------------------------------------------------------------------
template <typename LineFn>
static TraceReport AnalyzeCore(const std::string& label, LineFn nextLine,
                               size_t topN, size_t maxLines) {
    TraceReport r;
    r.sourcePath = label;

    // durum
    std::map<std::pair<u64, std::string>, ApiEdgeTA> edges;
    std::map<std::string, u64> hist;
    std::map<std::vector<u64>, size_t> hot;
    u64 prevRsp = 0;
    std::vector<u64> chain;         // çağrı zinciri (ret adresleri)
    size_t lineNo = 0;
    u64 curInsn = 0;
    std::string line;

    while (nextLine(line) && lineNo < maxLines) {
        lineNo++;
        if (line.empty() || line[0] != '{') continue;
        std::string t;
        if (!JsonGetStr(line, "t", t)) continue;

        if (t == "i") {
            long long n = 0;
            if (JsonGetNum(line, "n", n)) curInsn = (u64)n;
            r.totalInsns = curInsn;
            std::string rspStr;
            u64 rsp = 0;
            if (JsonGetStr(line, "rsp", rspStr))
                rsp = strtoull(rspStr.c_str(), nullptr, 0);
            // çağrı zinciri modeli: rsp 8 azaldıysa call (ret itildi),
            // büyük arttıysa ret / thread geçişi
            if (prevRsp && rsp < prevRsp) {
                auto stk = JsonGetStack(line, 1);
                if (!stk.empty() && stk[0]) chain.push_back(stk[0]);
                if (chain.size() > 64) chain.erase(chain.begin());
            } else if (prevRsp && rsp > prevRsp + 8) {
                // ret(ler) — rsp artışı kadar geri sar (8'er adım)
                u64 delta = rsp - prevRsp;
                while (delta >= 8 && !chain.empty()) {
                    chain.pop_back();
                    delta -= 8;
                }
            } else if (prevRsp && (rsp > prevRsp + 0x100000 || rsp + 0x100000 < prevRsp)) {
                chain.clear();      // thread yığını değişti
            }
            prevRsp = rsp;
        } else if (t == "br") {
            r.totalBranches++;
            if (JsonGetBool(line, "taken")) r.branchesTaken++;
        } else if (t == "api") {
            r.totalApi++;
            std::string dll, func, note;
            long long ret = 0;
            JsonGetStr(line, "dll", dll);
            JsonGetStr(line, "func", func);
            JsonGetStr(line, "note", note);
            JsonGetNum(line, "ret", ret);
            std::string rspStr, callerStr;
            u64 caller = 0;
            if (JsonGetStr(line, "caller", callerStr))
                caller = strtoull(callerStr.c_str(), nullptr, 0);
            std::string api = dll + "!" + func;

            // [A1] kenar + zaman damgası
            auto key = std::make_pair(caller, api);
            auto& e = edges[key];
            if (e.api.empty()) {
                e.caller = caller;
                e.api = api;
                e.firstInsn = curInsn;
            }
            e.count++;
            e.lastInsn = curInsn;

            // [A2] histogram
            hist[api]++;

            // [A3] sıcak yığın yolu: API anındaki çağrı zinciri
            {
                std::vector<u64> snap = chain;
                if (snap.size() > 12) snap.erase(snap.begin(), snap.end() - 12);
                hot[snap]++;
            }

            // [A4] anomali taraması
            if (r.anomalies.size() < 200) {
                std::string lnote = note;
                std::transform(lnote.begin(), lnote.end(), lnote.begin(), ::tolower);
                if (lnote.find("hata") != std::string::npos ||
                    lnote.find("invalid") != std::string::npos ||
                    lnote.find("yanlis") != std::string::npos ||
                    lnote.find("bilinmeyen") != std::string::npos) {
                    char b[256];
                    snprintf(b, sizeof b, "[insn %llu] %s — %s (ret=0x%llx)",
                             (unsigned long long)curInsn, api.c_str(),
                             note.c_str(), (unsigned long long)ret);
                    r.anomalies.push_back(b);
                }
            }
        } else if (t == "fin") {
            JsonGetStr(line, "reason", r.stopReason);
            long long ec = 0;
            if (JsonGetNum(line, "exitCode", ec)) r.exitCode = (u64)ec;
        }
    }

    // [A1] sıralama: sayıya göre
    r.apiEdges.reserve(edges.size());
    for (auto& [k, e] : edges) r.apiEdges.push_back(e);
    std::sort(r.apiEdges.begin(), r.apiEdges.end(),
              [](const ApiEdgeTA& a, const ApiEdgeTA& b) {
                  if (a.count != b.count) return a.count > b.count;
                  return a.api < b.api;
              });
    if (r.apiEdges.size() > 64) r.apiEdges.resize(64);

    // [A2] histogram sıralama
    for (auto& [api, c] : hist) r.apiHistogram.emplace_back(api, c);
    std::sort(r.apiHistogram.begin(), r.apiHistogram.end(),
              [](auto& a, auto& b) { return a.second > b.second; });
    if (r.apiHistogram.size() > 32) r.apiHistogram.resize(32);

    // [A3] sıcak yollar top-N
    for (auto& [c, n] : hot) {
        HotPathTA h;
        h.chain = c;
        h.count = n;
        r.hotPaths.push_back(h);
    }
    std::sort(r.hotPaths.begin(), r.hotPaths.end(),
              [](const HotPathTA& a, const HotPathTA& b) {
                  if (a.count != b.count) return a.count > b.count;
                  return a.chain.size() > b.chain.size();
              });
    if (r.hotPaths.size() > topN) r.hotPaths.resize(topN);

    r.ok = true;
    return r;
}

TraceReport TraceAnalyst::Analyze(const std::string& jsonlPath, size_t topN,
                                  size_t maxLines) {
    std::ifstream f(jsonlPath);
    if (!f) {
        TraceReport r;
        r.error = "iz dosyasi acilamadi: " + jsonlPath;
        return r;
    }
    return AnalyzeCore(jsonlPath, [&f](std::string& line) -> bool {
        return (bool)std::getline(f, line);
    }, topN, maxLines);
}

TraceReport TraceAnalyst::AnalyzeText(const std::string& content,
                                      const std::string& label, size_t topN) {
    size_t pos = 0;
    return AnalyzeCore(label, [&](std::string& line) -> bool {
        if (pos >= content.size()) return false;
        size_t q = content.find('\n', pos);
        if (q == std::string::npos) { line = content.substr(pos); pos = content.size(); }
        else { line = content.substr(pos, q - pos); pos = q + 1; }
        return true;
    }, topN, 1'000'000);
}

// ---------------------------------------------------------------------------
// insan raporu
// ---------------------------------------------------------------------------
std::string TraceReport::Summary() const {
    std::string s;
    char b[256];
    if (!ok) {
        s += "IZ ANALIZI HATA: " + error + "\n";
        return s;
    }
    s += "== TRACE-ANALYST — izi OKUYAN katman ==\n";
    snprintf(b, sizeof b, "  kaynak: %s\n", sourcePath.c_str());
    s += b;
    snprintf(b, sizeof b, "  komut: %zu | dal: %zu (alindi %zu) | API: %zu\n",
             totalInsns, totalBranches, branchesTaken, totalApi);
    s += b;
    if (!stopReason.empty()) {
        snprintf(b, sizeof b, "  durus: %s (cikis=0x%llx)\n", stopReason.c_str(),
                 (unsigned long long)exitCode);
        s += b;
    }
    // API histogram
    s += "  ---- en cok cagrilan API'ler ----\n";
    size_t k = 0;
    for (auto& [api, c] : apiHistogram) {
        if (k++ >= 12) break;
        snprintf(b, sizeof b, "  %-44s %llu\n", api.c_str(), (unsigned long long)c);
        s += b;
    }
    // cagri grafiği kenarlari
    s += "  ---- API cagri grafi (caller -> api) ----\n";
    k = 0;
    for (auto& e : apiEdges) {
        if (k++ >= 16) break;
        snprintf(b, sizeof b, "  0x%012llX -> %-36s x%llu [insn %llu..%llu]\n",
                 (unsigned long long)e.caller, e.api.c_str(),
                 (unsigned long long)e.count, (unsigned long long)e.firstInsn,
                 (unsigned long long)e.lastInsn);
        s += b;
    }
    // sicak yigin yollari
    s += "  ---- top sıcak yığın yolları (ret zinciri, dis->ic) ----\n";
    k = 0;
    for (auto& h : hotPaths) {
        if (k++ >= 8) break;
        std::string chainStr;
        for (size_t i = 0; i < h.chain.size() && i < 6; i++) {
            char cb[24];
            snprintf(cb, sizeof cb, "%s0x%llX", i ? "->" : "",
                     (unsigned long long)h.chain[i]);
            chainStr += cb;
        }
        snprintf(b, sizeof b, "  x%-5zu %s\n", h.count, chainStr.c_str());
        s += b;
    }
    // anomaliler
    if (!anomalies.empty()) {
        s += "  ---- anomaliler (ilk 12) ----\n";
        for (size_t i = 0; i < anomalies.size() && i < 12; i++)
            s += "  " + anomalies[i] + "\n";
    }
    return s;
}

} // namespace gt
