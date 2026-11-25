// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/simbridge.h
//  SIMULATOR_UI → godsim_core köprüsü:
//    modlar: full (K0-K10) | ultra (gerçek etki) | func (sadece fonksiyon)
//            | explore (tüm olasılıklar)
//  Tüm koşu çıktısı WebGUI konsoluna akar (LogSetSink → ConsoleBuffer).
// ============================================================================
#pragma once
#include "symengine.h"
#include "http_server.h"
#include <string>

namespace ui {

struct SimOptions {
    std::string mode = "full";       // full | ultra | func | explore
    u64  addr = 0;                   // func modu: hedef fonksiyon VA'sı
    u64  arg1 = 0, arg2 = 0, arg3 = 0, arg4 = 0;
    bool allowNet = false;           // ultra: gerçek ağ
    bool allowFile = false;          // ultra: gerçek dosya etkisi
    bool confirm = false;            // ultra: yıkıcı onayı
    bool trace = false;              // tam iz JSONL yaz
    std::string tracePath = "kanit/trace_last.jsonl";
    size_t maxIns = 400'000;
    size_t budget = 12;              // explore: yol bütçesi
    std::string alphabet = "WASDT";
    std::string ultraRoot = "ultra_root";
};

// koşuyu çalıştır → JSON rapor (ağaç + istatistik + konsol + etkiler)
std::string runSimulation(const SymbolEngine& sym, const SimOptions& o,
                          ConsoleBuffer* con);

} // namespace ui
