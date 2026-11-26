// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — engine/sim/apimonitor.h
//  API MONITOR V2 (kullanıcı isteği: "API MONITOR V2 deki gibi yapı ekle,
//  açmadan hangi apilerin kullanılacağını SIRAYLA tespit edebilsin KOŞU
//  sayesinde"):
//
//  [M1] AÇMADAN ÖNGÖRÜ  — statik IAT taraması: PE import tablosu koşu
//       YOKKEN bile "bu modül hangi API'leri isteyecek" listesini SIRAYLA
//       verir (IAT düzeni = loader düzeni) + shim katalogu durum etiketi
//       (SIM/STOK/DUVAR/BILINMIYOR — koşu duvara çarpmadan görülür)
//  [M2] KOŞU İLE SIRALI GÖZLEM — SimProcess koşusu (doğal yol + girdi
//       sınıfları) sırasında her API olayı (insn sıra damgası, çağıran,
//       dll!func, argümanlar, dönüş) yakalanır → ZAMAN ÇİZELGESİ:
//       "hangi API hangi sırayla, kimden çağrıldı"
//  [M3] EŞLEŞME — öngörülen × gözlenen: yüzde kaç koşuda gerçekten
//       kullanıldı, hangi importlar hiç kullanılmadı (ölü kod/import)
//
//  Dürüstlük: bu katman İZ ÜRETİR ve OKUR — davranış değiştirmez;
//  BASE modlara ve GOD/MEGA koşularına dokunmaz.
// ============================================================================
#pragma once
#include "sim/simtypes.h"
#include "sim/apicatalog.h"
#include "format/pe.h"
#include <string>
#include <vector>

namespace gt {

struct ApiSeqEvent {
    u64 seq = 0;                 // gözlem sırası (1'den)
    u64 insnNo = 0;              // koşu içi komut sırası (zaman damgası)
    u64 caller = 0;              // çağıran VA
    std::string api;             // "kernel32.dll!WriteFile"
    u64 args[4] = {};
    u64 ret = 0;
    int  pathIdx = 0;
    std::string note;
};

struct ApiMonitorReport {
    bool ok = false;
    std::string error;

    // [M1] öngörü (açılmadan — IAT sırası)
    struct Predicted {
        std::string dll, func, status;   // status: SIM/STOK/DUVAR/BILINMIYOR
    };
    std::vector<Predicted> predicted;
    size_t predictedTotal = 0;

    // [M2] sıralı gözlem (koşu sayesinde)
    std::vector<ApiSeqEvent> timeline;      // insn sırasına göre (limit'li)
    size_t timelineTotal = 0;               // limit öncesi toplam olay
    std::vector<std::string> observedUnique; // koşuda görülen benzersiz API
    size_t observedUniqueTotal = 0;

    // [M3] eşleşme
    double observedPct = 0;                 // öngörülen API'lerin % kaçı görüldü
    std::vector<std::string> unobserved;     // hiç çağrılmayan importlar

    std::string Report() const;
};

class ApiMonitor {
public:
    // pathBudget: kaç sınıf koşulsun (1 = yalnız doğal yol)
    ApiMonitor(const std::string& exePath, SimConfig base,
               size_t pathBudget = 3, size_t insnBudget = 120'000);

    ApiMonitorReport Run();

    // v4: hedef mimari (32-bit korpus görünürlüğü)
    bool arch64() const { return arch64_; }

private:
    void PredictStatic(ApiMonitorReport& r);     // [M1]
    std::string exePath_;
    SimConfig base_;
    size_t pathBudget_;
    size_t insnBudget_;
    bool arch64_ = true;
};

} // namespace gt
