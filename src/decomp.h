// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/decomp.h
//  Deneysel pseudo-C decompiler: temel blok analizi + pattern kaldırma.
//  (Tam semantik decompiler değildir — IDA'nın ilk pseudocode pass'ine
//   benzer okunabilir akış üretir; dürüst etiketle sunulur.)
// ============================================================================
#pragma once
#include "capdisasm.h"
#include <string>

namespace ui {

class Decompiler {
public:
    Decompiler(const SymbolEngine& sym, DisasmEngine& dis) : sym_(sym), dis_(dis) {}
    // fonksiyon (va, size) → pseudo-C; size 0 → sonraki fonksiyona kadar
    std::string function(u64 va, u32 size);

private:
    std::string regVar(const std::string& reg);
    std::string operand(const std::string& ops);   // işlenen → pseudocode ifadesi
    const SymbolEngine& sym_;
    DisasmEngine& dis_;
    std::unordered_map<std::string, std::string> regVars_;
    int varSeq_ = 0;
};

} // namespace ui
