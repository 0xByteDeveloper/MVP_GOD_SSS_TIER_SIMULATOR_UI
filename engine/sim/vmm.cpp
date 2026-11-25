// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/vmm.cpp
// ============================================================================
#include "sim/vmm.h"
#include <algorithm>
#include <cstdio>

namespace gt {

u32 VMM::ProtToUc(u32 prot) {
    bool r = false, w = false, x = false;
    if (prot & (kPageReadOnly | kPageReadWrite | kPageWriteCopy |
                kPageExecuteRead | kPageExecuteReadWrite)) r = true;
    if (prot & (kPageReadWrite | kPageWriteCopy | kPageExecuteReadWrite)) w = true;
    if (prot & (kPageExecute | kPageExecuteRead | kPageExecuteReadWrite)) x = true;
    int uc = (r ? UC_PROT_READ : 0) | (w ? UC_PROT_WRITE : 0) | (x ? UC_PROT_EXEC : 0);
    if (uc == 0) uc = UC_PROT_READ;    // NOACCESS bile unicorn'da okunur kalsın
    return (u32)uc;
}

const char* VMM::ProtName(u32 prot) {
    if (prot & kPageExecuteReadWrite) return "RWX";
    if (prot & kPageExecuteRead)      return "RX";
    if (prot & kPageExecute)          return "X";
    if (prot & kPageReadWrite)        return "RW";
    if (prot & kPageReadOnly)         return "R";
    if (prot & kPageWriteCopy)        return "RWC";
    return "NA";
}

u64 VMM::Alloc(u64 addr, u64 size, u32 type, u32 prot) {
    if (size == 0) return 0;
    u64 sz = (size + 0xFFF) & ~0xFFFull;      // sayfa yuvarlama

    if (addr == 0) {
        addr = nextBase_;
        nextBase_ += sz + 0x10000;            // bölge arası boşluk (Windows alışkanlığı)
    } else {
        addr &= ~0xFFFull;
    }

    // çakışma kontrolü
    for (auto& r : regions_) {
        if (addr < r.base + r.size && r.base < addr + sz) {
            if (r.reserved && !r.committed && (type & kMemCommit)) {
                // aynı bölgeye commit: yerinde aktive et
                r.committed = true;
                r.prot = prot;
                if (!r.mapped) {
                    if (emu_.MapRegion(r.base, r.size) &&
                        uc_mem_protect(emu_.Raw(), r.base, r.size, ProtToUc(prot)) == UC_ERR_OK) {
                        r.mapped = true;
                    }
                } else {
                    uc_mem_protect(emu_.Raw(), r.base, r.size, ProtToUc(prot));
                }
                return r.base;
            }
            return 0;                          // STATUS_NO_MEMORY davranışı
        }
    }

    VmmRegion r;
    r.base = addr;
    r.size = sz;
    r.prot = prot;
    r.reserved = (type & kMemReserve) || (type & kMemCommit);
    r.committed = (type & kMemCommit) != 0;

    if (r.committed) {
        if (!emu_.MapRegion(r.base, r.size)) return 0;
        uc_mem_protect(emu_.Raw(), r.base, r.size, ProtToUc(prot));
        r.mapped = true;
        // yeni bölge sıfır başlasın (Windows: MEM_COMMIT sayfaları sıfırlı gelir)
        std::vector<u8> zeros(sz, 0);
        uc_mem_write(emu_.Raw(), r.base, zeros.data(), (size_t)sz);
    }
    regions_.push_back(r);
    return r.base;
}

bool VMM::Free(u64 addr, u64 size, u32 type) {
    for (auto it = regions_.begin(); it != regions_.end(); ++it) {
        if (it->base == addr) {
            if (type & kMemRelease) {
                if (it->mapped)
                    uc_mem_unmap(emu_.Raw(), it->base, (size_t)it->size);
                regions_.erase(it);
                return true;
            }
            if (type & kMemDecommit) {
                if (it->mapped) {
                    std::vector<u8> zeros(it->size, 0);
                    uc_mem_write(emu_.Raw(), it->base, zeros.data(), (size_t)it->size);
                }
                it->committed = false;
                return true;
            }
            return true;                       // bilinmeyen tip → zararsız başarılı
        }
    }
    return false;
}

bool VMM::Protect(u64 addr, u64 size, u32 prot, u64& oldProt) {
    VmmRegion* r = FindRegion(addr);
    if (!r) return false;
    oldProt = r->prot;
    u64 b = addr & ~0xFFFull;
    u64 e = (addr + size + 0xFFF) & ~0xFFFull;
    if (r->mapped)
        uc_mem_protect(emu_.Raw(), b, (size_t)(e - b), ProtToUc(prot));
    r->prot = prot;
    return true;
}

bool VMM::Query(u64 addr, u64 mbiVa, u32 ptrSize) {
    VmmRegion* r = FindRegion(addr);
    // MEMORY_BASIC_INFORMATION (x64): Base,AllocBase,AllocProtect,Size,State,
    // Protect,Type — 7 alan, u64×5 + u32×4 (48 bayt). x86: 28 bayt.
    u64 base = r ? r->base : 0;
    u64 allocBase = r ? r->base : 0;
    u64 regSize = r ? r->size : 0;
    u32 state = r ? (r->committed ? 0x1000u /*MEM_COMMIT*/ : 0x2000u /*MEM_RESERVE*/)
                  : 0x10000u /*MEM_FREE*/;
    u32 protect = r ? r->prot : kPageNoAccess;
    u32 type = 0x20000 /*MEM_PRIVATE*/;
    u32 allocProt = r ? r->prot : kPageNoAccess;

    if (ptrSize == 8) {
        emu_.WriteMem(mbiVa + 0x00, (u8*)&base, 8);
        emu_.WriteMem(mbiVa + 0x08, (u8*)&allocBase, 8);
        emu_.WriteMem(mbiVa + 0x10, (u8*)&allocProt, 4);
        emu_.WriteMem(mbiVa + 0x18, (u8*)&regSize, 8);
        emu_.WriteMem(mbiVa + 0x20, (u8*)&state, 4);
        emu_.WriteMem(mbiVa + 0x24, (u8*)&protect, 4);
        emu_.WriteMem(mbiVa + 0x28, (u8*)&type, 4);
    } else {
        emu_.WriteMem(mbiVa + 0x00, (u8*)&base, 4);
        emu_.WriteMem(mbiVa + 0x04, (u8*)&allocBase, 4);
        emu_.WriteMem(mbiVa + 0x08, (u8*)&allocProt, 4);
        emu_.WriteMem(mbiVa + 0x0C, (u8*)&regSize, 4);
        emu_.WriteMem(mbiVa + 0x10, (u8*)&state, 4);
        emu_.WriteMem(mbiVa + 0x14, (u8*)&protect, 4);
        emu_.WriteMem(mbiVa + 0x18, (u8*)&type, 4);
    }
    return true;
}

VmmRegion* VMM::FindRegion(u64 va) {
    for (auto& r : regions_)
        if (va >= r.base && va < r.base + r.size) return &r;
    return nullptr;
}

size_t VMM::LiveRegions() const {
    size_t n = 0;
    for (auto& r : regions_) if (r.mapped) n++;
    return n;
}

std::string VMM::Dump() const {
    std::string s;
    char b[160];
    snprintf(b, sizeof b, "  VMM: %zu bolge\n", regions_.size());
    s += b;
    size_t i = 0;
    for (auto& r : regions_) {
        if (i++ >= 16) { s += "    ...\n"; break; }
        snprintf(b, sizeof b, "    0x%012llx + %-8llx %s %s%s\n",
                 (unsigned long long)r.base, (unsigned long long)r.size,
                 ProtName(r.prot), r.committed ? "[COMMIT]" : "[RESERVE]",
                 r.mapped ? "" : " (maplenmemis)");
        s += b;
    }
    return s;
}

} // namespace gt
