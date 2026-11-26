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
    if (godSink) CollectGod(addr, size);            // GOD: dosyasız toplama
    if (!cfg_.traceFull || !f_) return;
    if (insns_ >= maxInsns_) { pendingIndValid_ = false; return; }
    ResolvePendingIndirect(addr);                   // GOD: dolaysız dal çözümü
    ResolvePendingJcc(addr);
    EmitInsn(addr, size);
}

// ---------------------------------------------------------------------------
// GOD MODE: durum görüntüsü — GPR'lar + EFLAGS + yığın penceresi (dosyasız)
// v4: pointer-boyu farkındalıklı — x86-32'de yığın penceresi 4 baytlık
// kelimelerden ESP'den okunur (önceki hâlada 8 bayt qword → 32-bit'te pencere
// kayırdı: [DÜZELTİLECEK x1 sınıfı hata])
// ---------------------------------------------------------------------------
void FullTracer::CollectSnapshot(GodSnap& s, u64 addr) {
    s.addr = addr;
    s.insnNo = godSeq_++;
    // v4: x86-32'de yalnız 8 GPR (eax..esp) — unicorn EREG'leri ile oku:
    // 32-bit motorda UC_X86_REG_RSP/RCX gibi RREG'ler 0 döner (no-op)!
    const bool is64 = (emu_.GetArch() == Arch::X86_64);
    static const int kGpr64[16] = {
        UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
        UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP,
        UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
    };
    // s.regs sırası: rax,rbx,rcx,rdx,rsi,rdi,rbp,rsp → 32-bit eşleri
    static const int kGpr32[8] = {
        UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
        UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP, UC_X86_REG_ESP
    };
    if (is64) {
        for (int i = 0; i < 16; i++) s.regs[i] = emu_.GetReg(kGpr64[i]);
    } else {
        for (int i = 0; i < 8; i++) s.regs[i] = emu_.GetReg(kGpr32[i]);
        for (int i = 8; i < 16; i++) s.regs[i] = 0;
    }
    s.eflags = emu_.GetReg(UC_X86_REG_EFLAGS);
    const u64 ps  = is64 ? 8 : 4;      // pointer boyu
    u64 sp = s.regs[7];
    for (int w = 0; w < 6; w++) {
        u64 v = 0;
        // x64: qword'lar | x86: dword'lar (üst sıfırlı)
        emu_.ReadMem(sp + (u64)w * ps, (u8*)&v, ps);
        s.stack[w] = v;
    }
}

void FullTracer::CollectGod(u64 addr, u32 size) {
    (void)size;
    GodSnap s;
    CollectSnapshot(s, addr);
    godSink(s);
}

// ---------------------------------------------------------------------------
// GOD: dolaysız dal (jmp/call reg|mem) çözümü — hedef = sonraki komut addr,
// düşmediyse gerçek sıçrama oldu. (öncesi durum pendingIndSnap_ içinde)
// ---------------------------------------------------------------------------
void FullTracer::ResolvePendingIndirect(u64 nextAddr) {
    if (!pendingIndValid_) return;
    pendingIndValid_ = false;
    if (!godIndirect) return;
    if (nextAddr == pendingIndAddr_ + pendingIndSize_) return;   // düşüş = dal yok
    GodIndirect gi;
    gi.site = pendingIndAddr_;
    gi.target = nextAddr;
    gi.snap = pendingIndSnap_;
    godIndirect(gi);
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
            // ---- GOD: dolaysız dal mı? (jmp/call reg|mem) ----
            // op_str tamamen sayısal değilse dolaysız (reg/mem ifadesi)
            if ((strcmp(ins->mnemonic, "jmp") == 0 ||
                 strcmp(ins->mnemonic, "call") == 0) &&
                ins->op_str[0] != 0) {
                char* endp = nullptr;
                strtoull(ins->op_str, &endp, 0);
                bool numeric = (endp && *endp == 0);
                if (!numeric) {
                    // sıçrama öncesi durumu al: GOD sink zaten bu komut için
                    // çağrıldı — aynısını pending'e koy (kolasyon için)
                    GodSnap s;
                    CollectSnapshot(s, addr);
                    s.insnNo = godSeq_ ? godSeq_ - 1 : 0;   // bu komutun numarası
                    pendingIndAddr_ = addr;
                    pendingIndSize_ = ins->size;
                    pendingIndSnap_ = s;
                    pendingIndValid_ = true;
                }
            }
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
                    // v4: 32-bit motorda RCX okuma 0 döner → ECX kullan
                    u64 rcx = emu_.GetReg(emu_.GetArch() == Arch::X86_64
                                          ? UC_X86_REG_RCX : UC_X86_REG_ECX);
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
    // v4: x86-32'de r8..r15 yok — yalnız mevcut registerları oku/yaz
    // (32-bit motorda RREG okuma 0 döner: EREG kullan!)
    const bool trc64 = (emu_.GetArch() == Arch::X86_64);
    u64 vals[18] = {};
    vals[17] = emu_.GetReg(UC_X86_REG_EFLAGS);
    if (trc64) {
        for (int i = 0; i < 16; i++) vals[i] = emu_.GetReg(kGprRegs[i]);
        vals[16] = emu_.GetReg(UC_X86_REG_RIP);
    } else {
        static const int kEreg[8] = {
            UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
            UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP, UC_X86_REG_ESP
        };
        for (int i = 0; i < 8; i++) vals[i] = emu_.GetReg(kEreg[i]);
    }
    if (trc64) {
        for (int i = 0; i < 18; i++) {
            snprintf(b, sizeof b, "\"%s\":\"0x%llx\"%s", kGprNames[i],
                     (unsigned long long)vals[i], i < 17 ? "," : "");
            line += b;
        }
    } else {
        static const char* kGprNames32[9] = {
            "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eflags"
        };
        for (int i = 0; i < 9; i++) {
            snprintf(b, sizeof b, "\"%s\":\"0x%llx\"%s", kGprNames32[i],
                     (unsigned long long)vals[i < 8 ? i : 17], i < 8 ? "," : "");
            line += b;
        }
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
    if (godApi) {
        GodApiEvent ev;
        ev.dll = dll;
        ev.func = func;
        for (int i = 0; i < 4; i++) ev.args[i] = args[i];
        ev.ret = ret;
        ev.caller = caller;
        ev.note = note;
        ev.insnNo = godSeq_;
        godApi(ev);
    }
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
