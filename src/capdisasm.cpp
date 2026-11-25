// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/capdisasm.cpp
// ============================================================================
#include "capdisasm.h"
#include <capstone/capstone.h>
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace ui {

DisasmEngine::DisasmEngine(const SymbolEngine& sym) : sym_(sym) {
    is64_ = sym_.is64();
    csh s = 0;
    cs_mode mode = is64_ ? CS_MODE_64 : CS_MODE_32;
    if (cs_open(CS_ARCH_X86, mode, &s) != CS_ERR_OK) return;
    cs_option(s, CS_OPT_DETAIL, CS_OPT_ON);
    csh_ = (void*)s;
    ok_ = true;
}

DisasmEngine::~DisasmEngine() {
    if (ok_) cs_close((csh*)&csh_);
}

u32 DisasmEngine::stepSize(u64 va) {
    if (!ok_) return 0;
    const u8* code = sym_.vaPtr(va, 16);
    if (!code) return 0;
    cs_insn* insn = cs_malloc((csh)csh_);
    if (!insn) return 0;
    u32 out = 0;
    const u8* p = code;
    size_t sz = 16;
    u64 a = va;
    if (cs_disasm_iter((csh)csh_, &p, &sz, &a, insn)) out = insn->size;
    cs_free(insn, 1);
    return out;
}

std::vector<UiInsn> DisasmEngine::range(u64 start, u32 size, size_t maxInsn) {
    std::vector<UiInsn> out;
    if (!ok_) return out;
    if (size == 0) return out;
    if (size > 0x100000) size = 0x100000;    // 1MB tavan
    const u8* code = sym_.vaPtr(start, 1);
    if (!code) return out;
    // vaPtr uzun sınırlamalarında kısıtlanabilir; adım adım ilerle
    u64 va = start;
    u64 end = start + size;
    cs_insn* insn = cs_malloc((csh)csh_);
    if (!insn) return out;
    while (va < end && out.size() < maxInsn) {
        size_t avail = sym_.imageSize() - (size_t)(va - sym_.imageBase());
        const u8* p = sym_.vaPtr(va, std::min<u64>(64, std::min<u64>(avail, end - va)));
        if (!p || avail == 0) break;
        size_t sz = std::min<size_t>(64, std::min<size_t>(avail, (size_t)(end - va)));
        u64 a = va;
        if (!cs_disasm_iter((csh)csh_, &p, &sz, &a, insn)) {
            // çözümlenemeyen bayt → db XX
            UiInsn bad;
            bad.va = va;
            bad.size = 1;
            char b[16];
            snprintf(b, sizeof b, "%02X", sym_.vaPtr(va, 1) ? *sym_.vaPtr(va, 1) : 0);
            bad.bytes = b;
            bad.mnem = "db";
            bad.ops = b;
            out.push_back(bad);
            va++;
            continue;
        }
        UiInsn ui;
        ui.va = insn->address;
        ui.size = insn->size;
        for (u32 i = 0; i < insn->size; i++) {
            char b[8];
            snprintf(b, sizeof b, "%02X ", insn->bytes[i]);
            ui.bytes += b;
        }
        if (!ui.bytes.empty() && ui.bytes.back() == ' ') ui.bytes.pop_back();
        ui.mnem = insn->mnemonic;
        ui.ops = insn->op_str;

        // --- sınıflandırma + hedef çözümü ---
        bool isJump = false, isCall = false, isRet = false, isInt = false;
        for (u8 g = 0; g < insn->detail->groups_count; g++) {
            switch (insn->detail->groups[g]) {
            case CS_GRP_JUMP: isJump = true; break;
            case CS_GRP_CALL: isCall = true; break;
            case CS_GRP_RET:  isRet = true;  break;
            case CS_GRP_INT:  isInt = true;  break;
            }
        }
        ui.isCall = isCall;
        ui.isRet = isRet;
        ui.isJmp = isJump && !isCall;

        // koşullu dal? (jcc adları: 'j' + koşul, jrcxz/jecxz/loop hariç jmp değiller)
        if (isJump) {
            ui.isJcc = (ui.mnem != "jmp" && ui.mnem.rfind("loop", 0) != 0 &&
                        ui.mnem != "jrcxz" && ui.mnem != "jecxz");
            if (ui.mnem == "jmp") ui.isJcc = false;
        }

        // doğrudan IMM hedefli call/jmp
        if ((isCall || isJump) && insn->detail->x86.op_count >= 1 &&
            insn->detail->x86.operands[0].type == X86_OP_IMM) {
            ui.target = (u64)insn->detail->x86.operands[0].imm;
            std::string s = sym_.symbolAt(ui.target);
            if (!s.empty()) ui.comment = "; " + s;
        }

        // bellek işlenenleri: rip-göreli (x64) veya mutlak (x86) → string/global
        for (u8 oi = 0; oi < insn->detail->x86.op_count; oi++) {
            const cs_x86_op& op = insn->detail->x86.operands[oi];
            if (op.type != X86_OP_MEM) continue;
            u64 ref = 0;
            if (is64_ && op.mem.base == X86_REG_RIP) {
                ref = insn->address + insn->size + op.mem.disp;
            } else if (!is64_ && op.mem.base == 0 && op.mem.index == 0 && op.mem.disp) {
                ref = (u64)(u32)op.mem.disp;    // x86 mutlak adres
            } else if (is64_ && op.mem.base == 0 && op.mem.index == 0 && op.mem.disp > 0x1000) {
                ref = (u64)(i64)op.mem.disp;
            }
            if (!ref) continue;
            if (ref >= sym_.imageBase() && ref < sym_.imageBase() + sym_.imageSize()) {
                std::string str = sym_.stringAt(ref, 160);
                if (!str.empty() && ui.comment.empty())
                    ui.comment = "; \"" + str + "\"";
                else if (ui.comment.empty()) {
                    std::string gs = sym_.symbolAt(ref);
                    if (!gs.empty()) ui.comment = "; " + gs;
                }
                if (ui.comment.empty() && !str.empty()) ui.comment = "; \"" + str + "\"";
            }
        }
        // IMM işleneninde mutlak veri adresi (push offset aStr32 — x86 klasiği)
        if (ui.comment.empty() && !isCall && !isJump) {
            for (u8 oi = 0; oi < insn->detail->x86.op_count; oi++) {
                const cs_x86_op& op = insn->detail->x86.operands[oi];
                if (op.type != X86_OP_IMM) continue;
                u64 ref = (u64)(i64)op.imm;
                if (ref < sym_.imageBase() || ref >= sym_.imageBase() + sym_.imageSize()) continue;
                std::string str = sym_.stringAt(ref, 160);
                if (!str.empty()) { ui.comment = "; \"" + str + "\""; break; }
                std::string gs = sym_.symbolAt(ref);
                if (!gs.empty()) { ui.comment = "; " + gs; break; }
            }
        }

        out.push_back(std::move(ui));
        va = insn->address + insn->size;
    }
    cs_free(insn, 1);
    return out;
}

std::vector<UiBlock> DisasmEngine::blocks(const std::vector<UiInsn>& insns) {
    std::vector<UiBlock> out;
    if (insns.empty()) return out;
    // liderler: ilk komut, dal hedefleri, dal sonrası düşüş, ret sonrası
    std::vector<u64> leaders;
    leaders.push_back(insns[0].va);
    for (auto& in : insns) {
        if (in.isCall || in.isJmp || in.isJcc || in.isRet) {
            if (in.isJmp || in.isJcc) {
                if (in.target) leaders.push_back(in.target);
            }
            // düşüş adresi (ret/jmp hariç)
            if (!in.isRet && !(in.isJmp)) {
                u64 ft = in.va + in.size;
                if (ft > insns.front().va && ft < insns.back().va + insns.back().size)
                    leaders.push_back(ft);
            }
        }
    }
    std::sort(leaders.begin(), leaders.end());
    leaders.erase(std::unique(leaders.begin(), leaders.end()), leaders.end());

    // blokları kur
    size_t idx = 0;
    for (size_t li = 0; li < leaders.size(); li++) {
        UiBlock b;
        b.begin = leaders[li];
        // bu liderden sonraki lidere (veya sona) kadar
        u64 end = (li + 1 < leaders.size()) ? leaders[li + 1]
                                            : insns.back().va + insns.back().size;
        while (idx < insns.size() && insns[idx].va < end) {
            b.insnIdx.push_back(idx);
            const UiInsn& in = insns[idx];
            if (in.isJmp || in.isJcc) {
                b.jumpTarget = in.target;
                b.fallThrough = in.isJcc ? (u64)(in.va + in.size) : 0;
            } else if (in.isJcc) {
                b.jumpTarget = in.target;
                b.fallThrough = in.va + in.size;
            }
            if (in.isRet) { b.endsRet = true; b.jumpTarget = 0; b.fallThrough = 0; }
            if (in.isCall) b.fallThrough = in.va + in.size;
            idx++;
        }
        b.end = idx < insns.size() ? insns[idx].va : insns.back().va + insns.back().size;
        if (b.end < b.begin) b.end = b.begin;
        out.push_back(std::move(b));
    }
    return out;
}

} // namespace ui
