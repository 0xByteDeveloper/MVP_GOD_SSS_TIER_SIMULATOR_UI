// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — engine/sim/apicatalog.h
//  API SHIM KATALOĞU — korpus yaklaşımı:
//   100+ yaygın Win32 API'sinin statik tablosu + sim motorunun KAPSAMA
//   raporu. "Hangi oyun/dll kaçını karşılıyor?" sorusunun cevabı:
//    - CoverageFor(pe): PE'nin import tablosundaki HER API için
//      durumu: SIM (sim katmanı tam semantik) / STOK (gerçekçi shim) /
//      DUVAR (bilinçli duruş) / BILINMIYOR (zararsız 0 dönüşü)
//    - CoverageText: insan raporu
//   Tablo kategorileri: process/thread/sync/memory/file/console/net/time/
//   env/string/crt/math/exception/user32-gdi.
//   Not: tablo katalog amaçlıdır — sim katmanı process.cpp'de, stok shim
//   apishim.cpp'de uygulanır; buradaki implemented bayrağı iki kaynağın
//   BİRLİKTE fotoğrafıdır (elle senkronize edilir + test doğrular).
// ============================================================================
#pragma once
#include "format/binary.h"
#include <string>
#include <vector>

namespace gt {

enum class ApiStatus {
    Unknown = 0,      // stok: zararsız dönüş (0) — davranış yaklaşık
    StockShim = 1,    // stok shim: gerçekçi semantik (HeapAlloc, GetVersion...)
    SimLayer = 2,     // sim katmanı: TAM semantik (handle/VMM/thread/sched...)
    Wall = 3,         // duvar: bilinçli dürüst duruş (PeekMessage/GetMessage)
};

struct ApiCatalogEntry {
    const char* dll;
    const char* name;
    const char* category;
    ApiStatus status;
};

class ApiCatalog {
public:
    // 100+ girişli statik katalog ( alfabetik DEĞİL — kategori gruplu )
    static const std::vector<ApiCatalogEntry>& Table();

    // API adından (küçük harf) durum ara — yoksa Unknown
    static ApiStatus StatusOf(const std::string& dllLower,
                              const std::string& funcLower);

    // PE importlarıyla çapraz kapsam
    struct CoverageReport {
        bool ok = false;
        std::string error;
        size_t dllCount = 0;
        size_t importedTotal = 0;
        size_t simLayer = 0, stockShim = 0, wall = 0, unknown = 0;
        double coveragePct = 0.0;         // (sim+stok+duvar) / toplam
        struct Row {
            std::string dll, func;
            ApiStatus status;
        };
        std::vector<Row> rows;            // eksikler önde
        std::string text;                 // insan raporu
    };

    static CoverageReport CoverageFor(const Binary& bin);
    static CoverageReport CoverageForImports(const std::vector<ImportDll>& imports);
    static std::string CoverageText(const CoverageReport& r);
    static const char* StatusName(ApiStatus s);
};

} // namespace gt
