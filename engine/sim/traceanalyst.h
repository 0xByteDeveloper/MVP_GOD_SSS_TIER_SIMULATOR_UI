// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — engine/sim/traceanalyst.h
//  TRACE-ANALYST — "iz üretmek değil, izi OKUYAN katman":
//   JSONL tam izi (trace2 formatı) okur ve analiz eder:
//    [A1] API çağrı grafı: caller VA → dll!func kenarları (sayıyla)
//    [A2] API直 histogram: en çok çağrılan API'ler
//    [A3] top-N SICAK YIĞIN YOLU: ret adres zincirlerinin frekansı
//         (call itme/ret çekme modeliyle zincir yeniden kurulur)
//    [A4] anormallikler: duvar duruşu, hata notları, geçersiz erişim
//    [A5] zaman damgası: her API olayının komut sırası (insnNo) —
//         "hangi sırada ne oldu" kronolojisi
//   Girdi: herhangi bir trace2 JSONL dosyası (godmode ana yolu dahil).
//   Çıktı: TraceReport (JSON'a dökülür + insan raporu).
// ============================================================================
#pragma once
#include "core/types.h"
#include <map>
#include <string>
#include <vector>

namespace gt {

struct ApiEdgeTA {
    u64 caller = 0;              // çağıran dönüş adresi
    std::string api;             // "kernel32.dll!CreateFileA"
    u64 count = 0;               // bu kenar kaç kez
    u64 firstInsn = 0, lastInsn = 0;   // zaman damgası aralığı
};

struct HotPathTA {
    std::vector<u64> chain;      // ret adres zinciri (dıştan içe: caller→callee)
    size_t count = 0;
};

struct TraceReport {
    bool ok = false;
    std::string error;
    std::string sourcePath;

    size_t totalInsns = 0;
    size_t totalBranches = 0;
    size_t branchesTaken = 0;
    size_t totalApi = 0;
    u64 exitCode = 0;
    std::string stopReason;

    std::vector<ApiEdgeTA> apiEdges;                 // caller → api
    std::vector<std::pair<std::string, u64>> apiHistogram;
    std::vector<HotPathTA> hotPaths;                 // top-N
    std::vector<std::string> anomalies;              // satır listesi (sınırlı)

    // insan raporu (konsol + JSON "report" alanı)
    std::string Summary() const;
};

class TraceAnalyst {
public:
    // bir JSONL izini analiz et
    static TraceReport Analyze(const std::string& jsonlPath,
                               size_t topN = 20,
                               size_t maxLines = 2'000'000);
    // string olarak verilmiş iz içeriğini analiz et (test için)
    static TraceReport AnalyzeText(const std::string& content,
                                   const std::string& label,
                                   size_t topN = 20);
};

} // namespace gt
