// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/symengine.h
//  BİRLEŞİK SEMBOL MOTORU:
//    1) PDB varsa      → PDBX çekirdeği (MSF/TPI/DBI, isim+tip+locals)
//    2) PDB yoksa      → PDBScope pdbless motoru (çok katmanlı güven tespiti)
//    3) MinGW COFF     → godsim PE parser'ı (gerçek fonksiyon isimleri)
//    4) son çare       → sub_0x00xxxxxx adlandırma (IDA tarzı)
//  Füzyon önceliği: PDB > COFF ismi > export/RTTI > sub_XXXX
//  Bellek görüntüsü i4MConsoleLoader yaklaşımı: exe AÇILMADAN "process gibi"
//  map edilir (bölümler RVA'ya serilir) — disasm/strings bundan okur.
// ============================================================================
#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <unordered_map>

#include "vendor/pdbscope_pe.h"     // pdbscope::PeFile
#include "vendor/pdbless.h"         // pdbscope::PdblessAnalyzer
#include "vendor/pdbx.h"            // PdbData (PDBX)
#include <memory>

namespace ui {

typedef uint64_t u64;
typedef uint32_t u32;
typedef uint8_t  u8;

struct UiFunction {
    u64 va = 0;
    u32 size = 0;
    std::string name;        // görünen ad (PDB/COFF/export/sub_XXXX)
    std::string kind;        // func | entry | tls | vfunc | thunk | import
    std::string cls;         // PDB | CERTAIN | HIGH | MEDIUM | LOW | COFF | ENTRY
    std::string proto;       // PDB'den varsa
    std::string source;      // pdb | pdbless | coff | export | entry | tls
    u32  callerCount = 0;
};

struct UiSection {
    std::string name;
    u64 va = 0;
    u32 vsize = 0, rawsize = 0, chars = 0;
    bool exec = false, write = false, read = false;
};

struct UiModule {
    std::string dll;
    std::vector<std::string> funcs;
};

struct UiString {
    u64 va = 0;
    std::string text;
    std::string label;       // IDA tarzı aXxx etiketi
};

class SymbolEngine {
public:
    // exe + (opsiyonel) pdb yükle; pdb boşsa otomatik keşif denenir
    bool Load(const std::string& exePath, const std::string& pdbPath = "");

    // --- erişimler ---
    const std::vector<UiFunction>& functions() const { return funcs_; }
    const std::vector<UiSection>& sections() const { return secs_; }
    const std::vector<UiModule>& modules() const { return mods_; }
    const std::vector<UiString>& strings() const { return strs_; }
    const std::string& exePath() const { return exePath_; }
    const std::string& pdbStatus() const { return pdbStatus_; }
    bool pdbLoaded() const { return pdbOk_; }
    u64  imageBase() const { return imageBase_; }
    u32  imageSize() const { return imageSize_; }
    bool is64() const { return is64_; }
    u64  entryVa() const { return entryVa_; }
    // TLS
    bool hasTls() const { return hasTls_; }
    u64  tlsCallbacksVa() const { return tlsCallbacksVa_; }
    const std::vector<u64>& tlsCallbacks() const { return tlsCallbacks_; }
    // pdbless istatistikleri (UI bilgi sekmesi)
    const pdbscope::PdblessAnalyzer* pdbless() const { return pdbless_.get(); }

    // --- bellek görüntüsü (i4MConsoleLoader: "process gibi" map) ---
    const u8* vaPtr(u64 va, size_t len) const;
    bool readVa(u64 va, void* dst, size_t len) const;
    // yazdırılabilir string oku (null sonlandırmalı; max sınırı)
    std::string stringAt(u64 va, size_t maxLen = 200) const;
    // sembol çözümü: tam eşleşme → isim; kapsayan fonksiyon → isim+0xoffs
    std::string symbolAt(u64 va) const;
    const UiFunction* funcContaining(u64 va) const;
    const UiFunction* funcExact(u64 va) const;
    // güvenle adlandır: bilinen sembol yoksa sub_0xXXXXXX
    std::string nameFor(u64 va) const;

    // pdbless taramayı (varsa) tekrar çalıştır — ileride seçenekli
    const std::string& error() const { return err_; }

private:
    void buildImage();
    void discoverFunctions();
    void resolvePdbVas();        // v2: PDB seg/off → RVA çözümü (idempotent)
    void scanStringsOwn();
    void loadTlsInfo();
    std::string subName(u64 va) const;

    std::string exePath_, pdbPath_, pdbStatus_, err_;
    pdbscope::PeFile pe_;                    // PDBScope PE parser (pdbless girişi)
    std::unique_ptr<pdbscope::PdblessAnalyzer> pdbless_;
    PdbData pdb_;                            // PDBX (varsa)
    bool pdbOk_ = false;

    std::vector<u8> image_;                  // RVA-indexli bellek görüntüsü
    u64 imageBase_ = 0;
    u32 imageSize_ = 0;
    bool is64_ = false;
    u64 entryVa_ = 0;
    bool hasTls_ = false;
    u64 tlsCallbacksVa_ = 0;
    std::vector<u64> tlsCallbacks_;

    std::vector<UiFunction> funcs_;
    std::unordered_map<u64, size_t> funcByVa_;
    std::vector<UiFunction> sorted_;         // VA'ya göre sıralı (kapsayan arama)
    std::vector<UiSection> secs_;
    std::vector<UiModule> mods_;
    std::vector<UiString> strs_;
};

} // namespace ui
