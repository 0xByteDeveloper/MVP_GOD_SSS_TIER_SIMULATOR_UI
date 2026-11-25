// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/vmm.h
//  Sanal Bellek Yöneticisi: VirtualAlloc / VirtualFree / VirtualProtect /
//  VirtualQuery'ı GERÇEK bölge yönetimiyle (unicorn map/protect/unmap) yapar.
//
//  PACKER senaryosunun kalbi: "x-> koşup freemem açılıp oraya bellek
//  yazılıyorsa" — VirtualAlloc(RWX) yeni bölge açar, packer oraya çözülmüş
//  kodu YAZAR, oraya ZIPLAR (iz motoru otomatik takip eder — bölge sınıfı
//  "vmm:0x..." olarak görünür), VirtualFree eski bölgeyi KAPATIR.
// ============================================================================
#pragma once
#include "sim/simtypes.h"
#include "emulate/emulator.h"
#include <string>
#include <vector>

namespace gt {

// Windows PAGE_* / MEM_* sabitleri (pechecksum değil — gerçek değerler)
constexpr u32 kPageNoAccess        = 0x01;
constexpr u32 kPageReadOnly        = 0x02;
constexpr u32 kPageReadWrite       = 0x04;
constexpr u32 kPageWriteCopy       = 0x08;
constexpr u32 kPageExecute         = 0x10;
constexpr u32 kPageExecuteRead     = 0x20;
constexpr u32 kPageExecuteReadWrite = 0x40;

constexpr u32 kMemCommit   = 0x1000;
constexpr u32 kMemReserve  = 0x2000;
constexpr u32 kMemDecommit = 0x4000;
constexpr u32 kMemRelease  = 0x8000;
constexpr u32 kMemTopDown  = 0x100000;

struct VmmRegion {
    u64 base = 0, size = 0;
    u32 prot = 0;                  // PAGE_* (Windows değerleri)
    bool reserved = false;
    bool committed = false;
    bool mapped = false;           // unicorn'da gerçekten map'li mi
};

class VMM {
public:
    explicit VMM(Emulator& emu) : emu_(emu) {}

    // VirtualAlloc: addr=0 → otomatik (deterministik yukarı doğru).
    // COMMIT|RESERVE ayrımı Windows gibi: reserve bölgeyi ayırır, commit
    // unicorn'da gerçekten map'ler (yazılabilir/okunur).
    u64  Alloc(u64 addr, u64 size, u32 type, u32 prot);
    // VirtualFree: MEM_DECOMMIT → sayfaları sıfırla (map kalır),
    //               MEM_RELEASE  → bölgeyi tamamen kaldır (unmap)
    bool Free(u64 addr, u64 size, u32 type);
    // VirtualProtect: bölge korumasını değiştir (uc_mem_protect)
    bool Protect(u64 addr, u64 size, u32 prot, u64& oldProt);
    // VirtualQuery: MEMORY_BASIC_INFORMATION yaz (x64: 48 bayt)
    bool Query(u64 addr, u64 mbiVa, u32 ptrSize);

    const std::vector<VmmRegion>& Regions() const { return regions_; }
    VmmRegion* FindRegion(u64 va);
    size_t LiveRegions() const;
    std::string Dump() const;
    static const char* ProtName(u32 prot);

private:
    Emulator& emu_;
    std::vector<VmmRegion> regions_;
    u64 nextBase_ = 0x300000000000ull;   // deterministik VMM tahsis alanı
    static u32 ProtToUc(u32 prot);
};

} // namespace gt
