// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/decomp.cpp
//  Pattern tabanlı pseudo-C üretimi:
//    mov/lea/cmp/add/sub/xor/and/or/call/ret/jcc/jmp/push/pop → satırlar
//    jcc koşulu: cmp üçlüsünden 'if (lhs OP rhs) goto loc_XXXX;'
//    string/symbol referansları: aXxx / sub_XXXX / modül!Fonk yorumlarıyla
// ============================================================================
#include "decomp.h"
#include <cstdio>
#include <unordered_set>

namespace ui {

static bool startsWith(const std::string& s, const std::string& p) {
    return s.rfind(p, 0) == 0;
}

std::string Decompiler::regVar(const std::string& reg) {
    auto it = regVars_.find(reg);
    if (it != regVars_.end()) return it->second;
    char b[32];
    snprintf(b, sizeof b, "v%d", ++varSeq_);
    regVars_[reg] = b;
    return b;
}

// "[rbp+8]" → "a1"; "[rbp-8]" → "v_local8"; register → vN; imm → sayı/string
std::string Decompiler::operand(const std::string& raw) {
    std::string s = raw;
    // rip-göreli: "rip + 0x1234" hedefi zaten comment'te; burada offset bırakalım
    if (s.find('[') == 0 || (s.size() > 1 && s[0] == ' ' && s.find('[') != std::string::npos)) {
        size_t ob = s.find('[');
        std::string inner = s.substr(ob + 1, s.find(']', ob) - ob - 1);
        // base + disp
        std::string base, disp;
        size_t plus = inner.find('+');
        if (plus != std::string::npos) {
            base = inner.substr(0, plus);
            disp = inner.substr(plus + 1);
        } else {
            size_t minus = inner.find('-');
            if (minus != std::string::npos) {
                base = inner.substr(0, minus);
                disp = "-" + inner.substr(minus + 1);
            } else base = inner;
        }
        for (char& c : base) if (c == ' ') c = '\0';
        std::string b2;
        for (char c : base) if (c) b2 += c;
        long d = 0;
        if (!disp.empty()) d = strtol(disp.c_str(), nullptr, 0);
        if (b2 == "rbp" || b2 == "ebp") {
            if (d > 0) {
                char b[32];
                snprintf(b, sizeof b, "arg_%llX", (unsigned long long)(d - 8));
                return b;
            } else {
                char b[32];
                snprintf(b, sizeof b, "local_%llX", (unsigned long long)(-d));
                return b;
            }
        }
        if (b2 == "rsp" || b2 == "esp") {
            char b[32];
            if (d >= 0) snprintf(b, sizeof b, "sp_%llX", (unsigned long long)d);
            else snprintf(b, sizeof b, "sp_m%llX", (unsigned long long)(-d));
            return b;
        }
        return "*" + s;
    }
    // işlenen register mi?
    {
        static const char* regs[] = {
            "rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp",
            "r8","r9","r10","r11","r12","r13","r14","r15",
            "eax","ebx","ecx","edx","esi","edi","al","bl","cl","dl"
        };
        for (const char* r : regs) if (s == r) return regVar(s);
    }
    // imm: hex/dec — string/symbol bağla
    if (!s.empty() && (isdigit((unsigned char)s[0]) || s[0] == '-' || s[0] == '0')) {
        long long v = strtoll(s.c_str(), nullptr, 0);
        if (v > 0) {
            std::string str = sym_.stringAt((u64)v, 120);
            if (!str.empty()) return "\"" + str + "\"";
            std::string gs = sym_.symbolAt((u64)v);
            if (!gs.empty()) return gs;
        }
        return s;
    }
    return s;
}

std::string Decompiler::function(u64 va, u32 size) {
    const UiFunction* fn = sym_.funcExact(va);
    if (!fn) fn = sym_.funcContaining(va);
    if (!fn) size = size ? size : 64;
    else if (!size) {
        // sonraki fonksiyona kadar
        u64 end = va + 0x800;
        const UiFunction* nxt = nullptr;
        for (auto& f : sym_.functions())
            if (f.va > va) { nxt = &f; break; }
        if (nxt && nxt->va - va < 0x10000) end = nxt->va;
        size = (u32)(end - va);
    }

    std::vector<UiInsn> ins = dis_.range(va, size);
    if (ins.empty()) return "// cozumlenemedi (bellek erisimi yok?)\n";
    std::vector<UiBlock> blks = DisasmEngine::blocks(ins);

    std::string name = fn ? fn->name : sym_.nameFor(va);
    std::string out;
    out += "// deneysel pseudocode — pattern tabanli kaldirici (tam decompiler degildir)\n";
    out += "// PDB prototipi: " + (fn && !fn->proto.empty() ? fn->proto : std::string("yok")) + "\n";

    // imza: PDB prototipi varsa onu kullan
    if (fn && !fn->proto.empty()) out += fn->proto + "\n{\n";
    else out += "__int64 " + name + "(__int64 a1, __int64 a2)\n{\n";

    // CMP hatırlama (jcc koşul tercümesi için)
    std::string cmpLhs, cmpRhs;

    // bloklar adres sırasına göre; loc etiketleri yalnız hedef olan bloklara
    std::unordered_set<u64> targetLabels;
    for (auto& b : blks) if (b.jumpTarget) targetLabels.insert(b.jumpTarget);

    for (auto& b : blks) {
        if (targetLabels.count(b.begin)) {
            char lb[64];
            snprintf(lb, sizeof lb, "loc_%llX:\n", (unsigned long long)b.begin);
            out += lb;
        }
        for (size_t ii : b.insnIdx) {
            const UiInsn& in = ins[ii];
            std::string mn = in.mnem;
            // operandları ayır (", " ile)
            std::vector<std::string> ops;
            {
                size_t p = 0;
                std::string s = in.ops;
                while (p <= s.size()) {
                    size_t c = s.find(", ", p);
                    if (c == std::string::npos) { ops.push_back(s.substr(p)); break; }
                    ops.push_back(s.substr(p, c - p));
                    p = c + 2;
                }
            }
            std::string line = "  ";
            if (mn == "mov" || mn == "movzx" || mn == "movsxd" || mn == "movsx") {
                if (ops.size() == 2) line += operand(ops[0]) + " = " + operand(ops[1]) + ";";
                else line += in.mnem + " " + in.ops + ";";
            } else if (mn == "lea") {
                if (ops.size() == 2) {
                    // lea reg, [rip+X] → "reg = \"string\"" / "&sembol"
                    std::string rhs = operand(ops[1]);
                    line += operand(ops[0]) + " = " + (rhs[0] == '*' ? rhs.substr(1) : rhs) + ";";
                } else line += in.mnem + " " + in.ops + ";";
            } else if (mn == "cmp" || mn == "test") {
                if (ops.size() == 2) {
                    cmpLhs = operand(ops[0]);
                    cmpRhs = operand(ops[1]);
                    line += "// " + in.mnem + " " + in.ops + "  → sonraki jcc koşulu";
                }
            } else if (mn == "add" || mn == "sub" || mn == "xor" || mn == "and" ||
                       mn == "or" || mn == "shl" || mn == "shr" || mn == "sar" || mn == "imul") {
                if (ops.size() == 2 && mn != "imul")
                    line += operand(ops[0]) + " " +
                            (mn == "add" ? "+=" : mn == "sub" ? "-=" : mn == "xor" ? "^=" :
                             mn == "and" ? "&=" : mn == "or" ? "|=" : mn == "shl" ? "<<=" :
                             mn == "shr" ? ">>=" : mn == "sar" ? ">>=" : "?=") +
                            " " + operand(ops[1]) + ";";
                else line += in.mnem + " " + in.ops + ";";
            } else if (mn == "inc" || mn == "dec") {
                if (!ops.empty()) line += operand(ops[0]) + (mn == "inc" ? "++;" : "--;");
                else line += in.ops + ";";
            } else if (mn == "call") {
                std::string tgt = in.target ? sym_.nameFor(in.target) : "call_?";
                line += tgt + "();";
            } else if (mn == "ret" || mn == "retn") {
                line += "return;   // (eax/rax dönüş)";
            } else if (mn == "leave") {
                line += "// leave (yığın çerçevesi kapanışı)";
            } else if (mn == "push") {
                line += "push(" + (ops.empty() ? "" : operand(ops[0])) + ");";
            } else if (mn == "pop") {
                line += "pop(" + (ops.empty() ? "" : operand(ops[0])) + ");";
            } else if (mn == "nop") {
                line += ";";
            } else if (mn == "int3") {
                line += "breakpoint();";
            } else if (in.isJmp && mn == "jmp") {
                char lb[64];
                snprintf(lb, sizeof lb, "goto loc_%llX;", (unsigned long long)in.target);
                line += lb;
            } else if (in.isJcc) {
                // koşul tercümesi
                std::string cond = in.mnem;
                std::string expr;
                if (!cmpLhs.empty()) {
                    std::string op;
                    if (cond == "je")  op = "==";
                    else if (cond == "jne") op = "!=";
                    else if (cond == "jl")  op = "<";
                    else if (cond == "jle") op = "<=";
                    else if (cond == "jg")  op = ">";
                    else if (cond == "jge") op = ">=";
                    else if (cond == "jb")  op = "< (unsigned)";
                    else if (cond == "jbe") op = "<= (unsigned)";
                    else if (cond == "ja")  op = "> (unsigned)";
                    else if (cond == "jae") op = ">= (unsigned)";
                    else if (cond == "js")  op = "< 0 (SF)";
                    else if (cond == "jns") op = ">= 0 (SF)";
                    if (!op.empty()) expr = cmpLhs + " " + op + " " + cmpRhs;
                    cmpLhs.clear(); cmpRhs.clear();
                }
                if (expr.empty()) expr = "cond_" + cond;
                char lb[64];
                snprintf(lb, sizeof lb, "goto loc_%llX;", (unsigned long long)in.target);
                line += "if (" + expr + ") " + lb;
            } else {
                line += in.mnem + " " + in.ops + ";";
            }
            if (!in.comment.empty()) line += "   " + in.comment;
            out += line + "\n";
        }
    }
    out += "}\n";
    return out;
}

} // namespace ui
