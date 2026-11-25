// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/capdisasm.h
//  Capstone tabanlı IDA-tarzı disassembly motoru (x86 + x64):
//    - anotasyonlar: call/jmp hedefi → sembol ismi; rip-göreli veri → string
//    - her komut: va, boy, baytlar, mnemonic, operandlar, yorum
//    - temel blok çözümleme (decompiler + simülasyon ağacı için)
// ============================================================================
#pragma once
#include "symengine.h"
#include <string>
#include <vector>

namespace ui {

struct UiInsn {
    u64 va = 0;
    u32 size = 0;
    std::string bytes;       // "55 8B EC"
    std::string mnem;        // "push"
    std::string ops;         // "ebp"
    std::string comment;     // "; CPythonNetwork::SendPacket" / "; \"Merhaba\""
    bool isCall = false, isJmp = false, isJcc = false, isRet = false;
    u64 target = 0;          // doğrudan hedef (call/jmp/jcc) veya bellek ref
};

struct UiBlock {
    u64 begin = 0, end = 0;          // [begin, end)
    std::vector<size_t> insnIdx;     // insn'ler dizisine indeks
    u64 jumpTarget = 0;              // koşullu/koşulsuz dal hedefi (0 = yok)
    u64 fallThrough = 0;             // düşerek geçilen adres (0 = yok)
    bool endsRet = false;
};

class DisasmEngine {
public:
    explicit DisasmEngine(const SymbolEngine& sym);
    ~DisasmEngine();

    // [start, start+size) aralığını çözümle; hata sonrası durur (maxInsn tavanı)
    std::vector<UiInsn> range(u64 start, u32 size, size_t maxInsn = 4000);

    // komut listesinden temel bloklar
    static std::vector<UiBlock> blocks(const std::vector<UiInsn>& insns);

    // yardımcı: sonraki komut sınırını bul (tek adım disasm)
    u32 stepSize(u64 va);

private:
    const SymbolEngine& sym_;
    void* csh_ = nullptr;      // csh (void* — capstone tipi başlıkta sızmasın)
    void* csInsns_ = nullptr;  // cs_insn dizisi
    bool ok_ = false;
    bool is64_ = true;
};

} // namespace ui
