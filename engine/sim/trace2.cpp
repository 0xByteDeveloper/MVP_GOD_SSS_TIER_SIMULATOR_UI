// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/trace2.cpp
// ============================================================================
#include "sim/trace2.h"
#include "core/util.h"
#include <capstone/capstone.h>
#include <cstring>

namespace gt {

FullTracer::FullTracer(Emulator& emu, const SimConfig& cfg) : emu_(emu), cfg_(cfg) {
    cs_mode m = (emu_.GetArch() == Arch::X86_64) ? CS_MODE_64 : CS_MODE_32;
    csOpen_ = (cs_open(CS_ARCH_X86, m, (csh*)&cs_) == CS_ERR_OK);
}

FullTracer::~FullTracer() {
    if (csOpen_) cs_close((csh*)&cs_);
    if (f_) fclose(f_);
}

void FullTracer::Start(const std::string& path) {
    if (!cfg_.traceFull) return;
    f_ = fopen(path.c_str(), "w");
    if (!f_) {
        // iz açılamadı → sessiz devre dışı (koşu etkilenmesin)
        cfg_.traceFull = false;
    }
}

// ---------------------------------------------------------------------------
// yardımcı: register dökümü + JSONL satırı
// ---------------------------------------------------------------------------
static const char* kGprNames[18] = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15",
    "rip", "eflags"
};
static const int kGprRegs[18] = {
    UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP,
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
    UC_X86_REG_RIP, UC_X86_REG_EFLAGS
};

void FullTracer::OnInsn(u64 addr, u32 size) {
    if (!cfg_.traceFull || !f_) return;
    if (insns_ >= maxInsns_) return;
    ResolvePendingJcc(addr);
    EmitInsn(addr, size);
}

void FullTracer::EmitInsn(u64 addr, u32 size) {
    insns_++;
    seen_.insert(addr);

    // disasm + jcc çözümleme (capstone)
    char dis[96] = "?";
    u8 code[16] = {};
    u32 sz = size < 16 ? size : 16;
    if (sz) emu_.ReadMem(addr, code, sz);
    if (csOpen_) {
        cs_insn* ins = nullptr;
        if (cs_disasm((csh)cs_, code, sz, addr, 1, &ins)) {
            snprintf(dis, sizeof dis, "%s %s", ins->mnemonic, ins->op_str);
            // koşullu dallanma? → pending'e koy (yön bir sonraki komuttan)
            JccCond c = JccFromMnemonic(ins->mnemonic);
            if (c != JccCond::None) {
                pendingJccAddr_ = addr;
                pendingJccSize_ = ins->size;
                pendingJccMnem_ = ins->mnemonic;
                pendingJccOps_ = ins->op_str;
                pendingJccCond_ = c;
                pendingJccFlags_ = emu_.GetReg(UC_X86_REG_EFLAGS);
                // hedef: op_str'deki ilk sayı
                pendingJccTarget_ = 0;
                if (ins->op_str[0] != 0) {
                    char* endp = nullptr;
                    unsigned long long t = strtoull(ins->op_str, &endp, 0);
                    if (endp != ins->op_str) pendingJccTarget_ = (u64)t;
                }
                // EXPLORE kancası: doğal kararı değiştirme (flag flip —
                // komut HENÜZ çalışmadığından jcc bu bayrakla koşacak)
                if (decideBranch) {
                    u64 rcx = emu_.GetReg(UC_X86_REG_RCX);
                    bool natural = JccNaturalTaken(c, pendingJccFlags_, rcx);
                    bool want = decideBranch(addr, natural);
                    if (want != natural) {
                        u64 forced = JccForceFlags(c, pendingJccFlags_, want);
                        emu_.SetReg(UC_X86_REG_EFLAGS, forced);
                        pendingJccFlags_ = forced;
                    }
                }
            }
            cs_free(ins, 1);
        }
    }

    // ---- JSONL satırı ----
    std::string line;
    char b[160];
    snprintf(b, sizeof b, "{\"t\":\"i\",\"n\":%llu,\"rip\":\"0x%llx\",\"sz\":%u,"
             "\"dis\":\"%s\",\"regs\":{",
             (unsigned long long)insns_, (unsigned long long)addr, size, dis);
    line += b;
    // periyodik flush: koşu askıda kalırsa iz kaybolmasın
    if ((insns_ & 0xFF) == 0) fflush(f_);
    u64 vals[18];
    for (int i = 0; i < 18; i++) vals[i] = emu_.GetReg(kGprRegs[i]);
    for (int i = 0; i < 18; i++) {
        snprintf(b, sizeof b, "\"%s\":\"0x%llx\"%s", kGprNames[i],
                 (unsigned long long)vals[i], i < 17 ? "," : "");
        line += b;
    }
    line += "},";
    // türev görünüm: eax/ax/al, ebx/ebx16... (rax,rcx,rdx,rbx,rsi,rdi)
    line += "\"views\":{";
    static const int kDerivFrom[6] = {0, 2, 3, 1, 4, 5};
    static const char* kDerivNames[6][3] = {
        {"eax", "ax", "al"}, {"ecx", "cx", "cl"}, {"edx", "dx", "dl"},
        {"ebx", "bx", "bl"}, {"esi", "si", "sil"}, {"edi", "di", "dil"}
    };
    for (int d = 0; d < 6; d++) {
        u64 v = vals[kDerivFrom[d]];
        u32 e32 = (u32)v;
        snprintf(b, sizeof b, "\"%s\":\"0x%x\",\"%s\":\"0x%x\",\"%s\":\"0x%02x\"%s",
                 kDerivNames[d][0], e32, kDerivNames[d][1], (u32)(v & 0xFFFF),
                 kDerivNames[d][2], (u32)(v & 0xFF), d < 5 ? "," : "");
        line += b;
    }
    line += "},";
    // flags bit bit
    u64 fl = vals[17];
    snprintf(b, sizeof b, "\"flags\":{\"cf\":%llu,\"pf\":%llu,\"af\":%llu,"
             "\"zf\":%llu,\"sf\":%llu,\"tf\":%llu,\"if\":%llu,\"df\":%llu,\"of\":%llu},",
             (unsigned long long)(fl & 1 ? 1 : 0), (unsigned long long)((fl >> 2) & 1),
             (unsigned long long)((fl >> 4) & 1), (unsigned long long)((fl >> 6) & 1),
             (unsigned long long)((fl >> 7) & 1), (unsigned long long)((fl >> 8) & 1),
             (unsigned long long)((fl >> 9) & 1), (unsigned long long)((fl >> 10) & 1),
             (unsigned long long)((fl >> 11) & 1));
    line += b;

    // XMM (isteğe bağlı — 16×32 hex karakter)
    if (cfg_.traceXmm) {
        line += "\"xmm\":{";
        static const int kXmmRegs[16] = {
            UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3,
            UC_X86_REG_XMM4, UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7,
            UC_X86_REG_XMM8, UC_X86_REG_XMM9, UC_X86_REG_XMM10, UC_X86_REG_XMM11,
            UC_X86_REG_XMM12, UC_X86_REG_XMM13, UC_X86_REG_XMM14, UC_X86_REG_XMM15
        };
        for (int i = 0; i < 16; i++) {
            u8 x[16] = {};
            uc_reg_read(emu_.Raw(), kXmmRegs[i], x);
            line += "\"xmm" + std::to_string(i) + "\":\"";
            for (int j = 15; j >= 0; j--) {
                snprintf(b, sizeof b, "%02x", x[j]);
                line += b;
            }
            line += (i < 15 ? "\"," : "\"");
        }
        line += "},";
    }

    // yığın penceresi
    if (cfg_.traceStackWords) {
        u64 sp = vals[7];
        line += "\"stack\":[";
        for (unsigned w = 0; w < cfg_.traceStackWords; w++) {
            u64 v = 0;
            emu_.ReadMem(sp + w * 8, (u8*)&v, 8);
            snprintf(b, sizeof b, "\"0x%llx\"%s", (unsigned long long)v,
                     w + 1 < cfg_.traceStackWords ? "," : "");
            line += b;
        }
        line += "],";
    }

    // bölge sınıflandırması
    if (classifyRegion) {
        std::string reg = classifyRegion(addr);
        snprintf(b, sizeof b, "\"region\":\"%s\"", reg.c_str());
        line += b;
        line += ",";
    } else {
        line += "\"region\":\"?\",";
    }
    // baytlar
    snprintf(b, sizeof b, "\"bytes\":\"%s\"}\n", ToHexBytes(code, sz).c_str());
    line += b;

    fwrite(line.data(), 1, line.size(), f_);
}

// ---------------------------------------------------------------------------
// bekleyen jcc'nin yönü: bir sonraki komut adresi düşmezse DAL ALINDI
// ---------------------------------------------------------------------------
void FullTracer::ResolvePendingJcc(u64 nextAddr) {
    if (pendingJccCond_ == JccCond::None) return;
    if (!cfg_.traceFull || !f_) { pendingJccCond_ = JccCond::None; return; }

    bool taken = (nextAddr != pendingJccAddr_ + pendingJccSize_);
    branches_++;
    if (taken) branchesTaken_++;

    char b[320];
    snprintf(b, sizeof b,
             "{\"t\":\"br\",\"rip\":\"0x%llx\",\"dis\":\"%s %s\",\"taken\":%s,"
             "\"decider\":\"%s\",\"flags\":\"0x%llx\",\"to\":\"0x%llx\"}\n",
             (unsigned long long)pendingJccAddr_, pendingJccMnem_.c_str(),
             pendingJccOps_.c_str(), taken ? "true" : "false",
             JccDeciderName(pendingJccCond_),
             (unsigned long long)pendingJccFlags_,
             (unsigned long long)(taken ? pendingJccTarget_
                                        : pendingJccAddr_ + pendingJccSize_));
    fwrite(b, 1, strlen(b), f_);
    pendingJccCond_ = JccCond::None;
}

// ---------------------------------------------------------------------------
// API olayı
// ---------------------------------------------------------------------------
void FullTracer::OnApi(const std::string& dll, const std::string& func,
                       const u64 args[4], u64 ret, u64 caller,
                       const std::string& note) {
    apiEvents_++;
    if (!cfg_.traceFull || !f_) return;
    char b[512];
    snprintf(b, sizeof b,
             "{\"t\":\"api\",\"dll\":\"%s\",\"func\":\"%s\",\"args\":[\"0x%llx\","
             "\"0x%llx\",\"0x%llx\",\"0x%llx\"],\"ret\":\"0x%llx\","
             "\"caller\":\"0x%llx\",\"note\":\"%s\"}\n",
             dll.c_str(), func.c_str(),
             (unsigned long long)args[0], (unsigned long long)args[1],
             (unsigned long long)args[2], (unsigned long long)args[3],
             (unsigned long long)ret, (unsigned long long)caller,
             note.c_str());
    fwrite(b, 1, strlen(b), f_);
}

void FullTracer::Finish(const std::string& reason, u64 exitCode,
                        size_t instructions, size_t apis) {
    if (cfg_.traceFull && f_) {
        char b[256];
        snprintf(b, sizeof b,
                 "{\"t\":\"fin\",\"reason\":\"%s\",\"exitCode\":%llu,"
                 "\"instructions\":%zu,\"apis\":%zu,\"branches\":%llu,"
                 "\"distinct\":%zu}\n",
                 reason.c_str(), (unsigned long long)exitCode, instructions, apis,
                 (unsigned long long)branches_, seen_.size());
        fwrite(b, 1, strlen(b), f_);
        fflush(f_);
    }
}

std::string FullTracer::Summary() const {
    std::string s;
    char b[256];
    snprintf(b, sizeof b, "  IZ: %llu komut | %llu dallanma (%llu alindi) | "
             "%zu benzersiz adres | %llu API olayi\n",
             (unsigned long long)insns_, (unsigned long long)branches_,
             (unsigned long long)branchesTaken_, seen_.size(),
             (unsigned long long)apiEvents_);
    s += b;
    return s;
}

} // namespace gt
