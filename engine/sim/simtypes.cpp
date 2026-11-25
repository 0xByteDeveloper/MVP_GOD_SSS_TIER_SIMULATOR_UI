// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/simtypes.cpp
//  UltraPolicy etki günlüğü + Jcc çözümleme tabloları.
// ============================================================================
#include "sim/simtypes.h"
#include <cstdio>
#include <cstring>

namespace gt {

// ---------------------------------------------------------------------------
// UltraPolicy
// ---------------------------------------------------------------------------
void UltraPolicy::LogEffect(const std::string& cat, const std::string& op,
                            const std::string& det, bool exec) {
    Effect e;
    e.category = cat;
    e.op = op;
    e.detail = det;
    e.executed = exec;
    effects.push_back(e);
}

size_t UltraPolicy::CountByCategory(const std::string& cat) const {
    size_t n = 0;
    for (auto& e : effects) if (e.category == cat) n++;
    return n;
}

std::string UltraPolicy::EffectReport() const {
    std::string s;
    char b[256];
    if (effects.empty()) {
        s += "  (gerçek dünya etkisi yok — sanal modda koştu)\n";
        return s;
    }
    size_t netN = CountByCategory("net"), fileN = CountByCategory("file");
    snprintf(b, sizeof b, "  toplam etki: %zu (net: %zu, file: %zu) — uygulanan: ",
             effects.size(), netN, fileN);
    s += b;
    size_t done = 0;
    for (auto& e : effects) if (e.executed) done++;
    snprintf(b, sizeof b, "%zu / dry-run: %zu\n", done, effects.size() - done);
    s += b;
    size_t maxShow = effects.size() > 40 ? 40 : effects.size();
    for (size_t i = 0; i < maxShow; i++) {
        snprintf(b, sizeof b, "    [%s][%-7s] %s%s\n", effects[i].category.c_str(),
                 effects[i].op.c_str(), effects[i].detail.c_str(),
                 effects[i].executed ? "  (UYGULANDI)" : "  (dry-run)");
        s += b;
    }
    if (effects.size() > maxShow) {
        snprintf(b, sizeof b, "    ... +%zu etki daha\n", effects.size() - maxShow);
        s += b;
    }
    return s;
}

// ---------------------------------------------------------------------------
// SimReport özeti
// ---------------------------------------------------------------------------
std::string SimReport::Summary() const {
    std::string s;
    char b[512];
    s += "== MVP_GOD_SSS_TIER_SIMULATION raporu ==\n";
    if (!ok) {
        snprintf(b, sizeof b, "  HATA: %s\n", error.c_str());
        s += b;
        return s;
    }
    snprintf(b, sizeof b, "  durus: %-10s %s @ rip=0x%llx  (exitCode=%llu)\n",
             stopReason.c_str(), stopDetail.c_str(),
             (unsigned long long)stopPc, (unsigned long long)exitCode);
    s += b;
    snprintf(b, sizeof b,
             "  TLS: %zu callback toplam | ATTACH(oncesi): %zu | DETACH: %zu\n",
             tlsCallbacksTotal, tlsCallbacksAttachRun, tlsCallbacksDetachRun);
    s += b;
    snprintf(b, sizeof b,
             "  komut: %zu (benzersiz adres: %zu) | API: %zu (bilinmeyen: %zu)\n",
             instructions, distinctAddrs, apiCalls, apiUnknown);
    s += b;
    snprintf(b, sizeof b,
             "  dallanma: %zu (alindi: %zu) | thread: +%zu/-%zu | handle: %zu\n",
             branches, branchesTaken, threadsCreated, threadsExited, handlesLive);
    s += b;
    snprintf(b, sizeof b,
             "  VMM bolge: %zu | dosya: %zu | socket: %zu\n",
             vmmRegions, filesOpened, sockets);
    s += b;
    s += "  fazlar:\n";
    for (auto& p : phases) {
        snprintf(b, sizeof b, "    [%s] %s%s\n", p.ok ? "OK " : "-- ",
                 p.name.c_str(), p.detail.empty() ? "" : (" — " + p.detail).c_str());
        s += b;
    }
    if (!apiTail.empty()) {
        s += "  son API cagrilari:\n";
        for (auto& t : apiTail) s += "    " + t + "\n";
    }
    return s;
}

// ---------------------------------------------------------------------------
// Jcc çözümleme
// ---------------------------------------------------------------------------
JccCond JccFromMnemonic(const std::string& m) {
    if (m == "je" || m == "jz")   return JccCond::E;
    if (m == "jne" || m == "jnz") return JccCond::NE;
    if (m == "jl" || m == "jnge") return JccCond::L;
    if (m == "jle" || m == "jng") return JccCond::LE;
    if (m == "jg" || m == "jnle") return JccCond::G;
    if (m == "jge" || m == "jnl") return JccCond::GE;
    if (m == "jb" || m == "jnae" || m == "jc")  return JccCond::B;
    if (m == "jbe" || m == "jna") return JccCond::BE;
    if (m == "ja" || m == "jnbe") return JccCond::A;
    if (m == "jae" || m == "jnb" || m == "jnc") return JccCond::AE;
    if (m == "js")  return JccCond::S;
    if (m == "jns") return JccCond::NS;
    if (m == "jo")  return JccCond::O;
    if (m == "jno") return JccCond::NO;
    if (m == "jp" || m == "jpe") return JccCond::P;
    if (m == "jnp" || m == "jpo") return JccCond::NP;
    if (m == "loop" || m == "loope" || m == "loopne") return JccCond::Loop;
    return JccCond::None;    // jmp / call / koşulsuz
}

bool JccNaturalTaken(JccCond c, u64 eflags, u64 rcx) {
    bool cf = eflags & kFlagCF, zf = eflags & kFlagZF, sf = eflags & kFlagSF,
         of = eflags & kFlagOF, pf = eflags & kFlagPF;
    switch (c) {
        case JccCond::E:  return zf;
        case JccCond::NE: return !zf;
        case JccCond::L:  return sf != of;
        case JccCond::LE: return (sf != of) || zf;
        case JccCond::G:  return (sf == of) && !zf;
        case JccCond::GE: return sf == of;
        case JccCond::B:  return cf;
        case JccCond::BE: return cf || zf;
        case JccCond::A:  return !cf && !zf;
        case JccCond::AE: return !cf;
        case JccCond::S:  return sf;
        case JccCond::NS: return !sf;
        case JccCond::O:  return of;
        case JccCond::NO: return !of;
        case JccCond::P:  return pf;
        case JccCond::NP: return !pf;
        case JccCond::Loop: return rcx != 0;    // yaklaşık (loope/ne ZF'i de sayar)
        default: return true;
    }
}

u64 JccForceFlags(JccCond c, u64 eflags, bool wantTaken) {
    auto setz = [&](u64 f, bool v) { return v ? (f | kFlagZF) : (f & ~kFlagZF); };
    auto setc = [&](u64 f, bool v) { return v ? (f | kFlagCF) : (f & ~kFlagCF); };
    auto sets = [&](u64 f, bool v) { return v ? (f | kFlagSF) : (f & ~kFlagSF); };
    auto seto = [&](u64 f, bool v) { return v ? (f | kFlagOF) : (f & ~kFlagOF); };
    auto setp = [&](u64 f, bool v) { return v ? (f | kFlagPF) : (f & ~kFlagPF); };
    const bool w = wantTaken;
    switch (c) {
        case JccCond::E:  return setz(eflags, w);
        case JccCond::NE: return setz(eflags, !w);
        case JccCond::S:  return sets(eflags, w);
        case JccCond::NS: return sets(eflags, !w);
        case JccCond::O:  return seto(eflags, w);
        case JccCond::NO: return seto(eflags, !w);
        case JccCond::P:  return setp(eflags, w);
        case JccCond::NP: return setp(eflags, !w);
        case JccCond::B:  return setc(eflags, w);
        case JccCond::AE: return setc(eflags, !w);
        case JccCond::A:  {   // A = !CF && !ZF
            if (w) { u64 f = setc(eflags, false); return setz(f, false); }
            return setc(eflags, true);            // CF=1 → A yanlış
        }
        case JccCond::BE: {   // BE = CF || ZF
            if (w) return setc(eflags, true);     // CF=1 → BE doğru
            u64 f = setc(eflags, false); return setz(f, false);
        }
        case JccCond::L:  {   // L = SF ^ OF
            if (w) { u64 f = sets(eflags, true);  return seto(f, false); }
            u64 f = sets(eflags, false); return seto(f, false);   // SF==OF → L yanlış
        }
        case JccCond::LE: {   // LE = (SF^OF) || ZF
            if (w) return setz(eflags, true);     // ZF=1 → LE doğru
            u64 f = setz(eflags, false);
            f = sets(f, false);
            return seto(f, false);
        }
        case JccCond::G:  {   // G = !(SF^OF) && !ZF
            if (w) { u64 f = setz(eflags, false); f = sets(f, false); return seto(f, false); }
            return setz(eflags, true);            // ZF=1 → G yanlış
        }
        case JccCond::GE: {   // GE = !(SF^OF)
            if (w) { u64 f = sets(eflags, false); return seto(f, false); }
            u64 f = sets(eflags, true);  return seto(f, false);    // SF^OF → GE yanlış
        }
        case JccCond::Loop: return eflags;    // RCX'e bağlı — flag ile zorlanamaz
        default: return eflags;
    }
}

const char* JccDeciderName(JccCond c) {
    switch (c) {
        case JccCond::E:  return "ZF";
        case JccCond::NE: return "ZF";
        case JccCond::L:  return "SF^OF";
        case JccCond::LE: return "(SF^OF)|ZF";
        case JccCond::G:  return "!((SF^OF)|ZF)";
        case JccCond::GE: return "!(SF^OF)";
        case JccCond::B:  return "CF";
        case JccCond::BE: return "CF|ZF";
        case JccCond::A:  return "!(CF|ZF)";
        case JccCond::AE: return "!CF";
        case JccCond::S:  return "SF";
        case JccCond::NS: return "!SF";
        case JccCond::O:  return "OF";
        case JccCond::NO: return "!OF";
        case JccCond::P:  return "PF";
        case JccCond::NP: return "!PF";
        case JccCond::Loop: return "RCX!=0";
        default: return "?";
    }
}

} // namespace gt
