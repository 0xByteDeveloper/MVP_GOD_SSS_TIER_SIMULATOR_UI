// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/simbridge.h
//  SIMULATOR_UI → godsim_core köprüsü:
//    modlar: full (K0-K10) | ultra (gerçek etki) | func (sadece fonksiyon)
//            | explore (tüm olasılıklar)
//            | god   (GOD MODE — SSS TIER — MVP KOŞU: durum latisi + devirt
//                    koridoru + girdi sınıfları + Trace-Analyst; BASE
//                    modlara dokunmaz — geri dönüş güvenli)
//  Tüm koşu çıktısı WebGUI konsoluna akar (LogSetSink → ConsoleBuffer).
// ============================================================================
#pragma once
#include "symengine.h"
#include "http_server.h"
#include <string>

namespace ui {

struct SimOptions {
    std::string mode = "full";       // full | ultra | func | explore | god | mega
    u64  addr = 0;                   // func modu: hedef fonksiyon VA'sı
    u64  arg1 = 0, arg2 = 0, arg3 = 0, arg4 = 0;
    bool allowNet = false;           // ultra: gerçek ağ
    bool allowFile = false;          // ultra: gerçek dosya etkisi
    bool confirm = false;            // ultra: yıkıcı onayı
    bool trace = false;              // tam iz JSONL yaz
    std::string tracePath = "kanit/trace_last.jsonl";
    size_t maxIns = 400'000;
    size_t budget = 12;              // explore/god: yol bütçesi
    std::string alphabet = "WASDT";
    std::string ultraRoot = "ultra_root";
    // ---- GOD MODE ek ayarları ----
    size_t godStatesPerAddr = 24;    // adres başına durum latisi tavanı
    bool   godRecvClasses = true;    // recv yanıt sınıfları (EMPTY/ERROR/SHORT/FULL)
    // ---- MEGA KOŞU (v4) ayarları ----
    size_t rounds = 6;               // tur bütçesi (fixpoint erken keser)
    // ---- DLL koşu düzeni (v4 — kullanıcı x1) ----
    int  dllMode = 0;                // 0 oto | 1 standalone | 2 inject
    std::string dllExport;           // inject: koşulacak export adı (boş = ilk)
};

// koşuyu çalıştır → JSON rapor (ağaç + istatistik + konsol + etkiler)
std::string runSimulation(const SymbolEngine& sym, const SimOptions& o,
                          ConsoleBuffer* con);

// Trace-Analyst: herhangi bir iz dosyasını analiz et → JSON
// (iz ÜRETEN değil izi OKUYAN katman — API ucu: /api/traceanalyst)
std::string runTraceAnalyst(const SymbolEngine& sym, const std::string& path);

// API shim kataloğu: yüklü PE'nin import kapsama raporu → JSON
// ("hangi oyun/dll kaçını karşılıyor" sorusunun cevabı)
std::string runApiCatalog(const SymbolEngine& sym);

// API MONITOR V2 (v4): açmadan sıralı API tespiti —
// statik IAT öngörüsü + koşu sıralı gözlemi + eşleşme
std::string runApiMonitor(const SymbolEngine& sym, const SimOptions& o,
                          ConsoleBuffer* con);

} // namespace ui
