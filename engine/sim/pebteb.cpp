// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/pebteb.cpp
//  Gerçek ofsetlerle TEB/PEB/Ldr kurulumu (birebir simülasyonun "görünür
//  gerçeklik" katmanı — windows.internal yapılarındaki alan ofsetleri).
// ============================================================================
#include "sim/pebteb.h"
#include "core/log.h"
#include <cstring>

namespace gt {

namespace {
// deterministik sahte modül tabanları (gerçek Windows'ta ASLR ile değişir;
// analiz tekrarlanabilirliği için sabit — "kalibre edilmiş gerçekçi bölge")
constexpr u64 kFakeNtdllBase    = 0x7FF800000000ull;
constexpr u64 kFakeKernel32Base = 0x7FF810000000ull;
constexpr u64 kFakeKernelBase   = 0x7FF820000000ull;
constexpr u64 kFakeUser32Base   = 0x7FF830000000ull;
constexpr u64 kFakeWs2_32Base   = 0x7FF840000000ull;
constexpr u64 kFakeUcrtBase     = 0x7FF850000000ull;
constexpr u64 kFakeMsvcrtBase   = 0x7FF860000000ull;
constexpr u64 kFakeAdvapi32Base = 0x7FF870000000ull;
} // namespace

PebTebBuilder::PebTebBuilder(Emulator& emu, const PE& pe, const SimConfig& cfg)
    : emu_(emu), pe_(pe), cfg_(cfg) {
    is64_ = (pe.GetArch() == Arch::X86_64);
}

// ---------------------------------------------------------------------------
// yardımcılar
// ---------------------------------------------------------------------------
u64 PebTebBuilder::WriteZeroBlock(size_t n) {
    u64 va = emu_.AllocHeap(n);
    if (va) {
        std::vector<u8> z(n, 0);
        emu_.WriteMem(va, z.data(), n);
    }
    return va;
}

u64 PebTebBuilder::WriteUtf16Heap(const std::string& ascii) {
    std::vector<u8> w;
    w.reserve(ascii.size() * 2 + 2);
    for (char c : ascii) { w.push_back((u8)c); w.push_back(0); }
    w.push_back(0); w.push_back(0);
    u64 va = emu_.AllocHeap(w.size());
    if (va) emu_.WriteMem(va, w.data(), w.size());
    return va;
}

// ---------------------------------------------------------------------------
// TEB ortak alanlar (x64/x86 ofsetleriyle)
// ---------------------------------------------------------------------------
void PebTebBuilder::FillTebCommon(u64 teb, u64 stackBase, u64 stackLimit, u32 tid) {
    const u64 ps = is64_ ? 8 : 4;
    u64 one = is64_ ? 0ull : 0xFFFFFFFFull;      // ExceptionList boş: x64=0, x86=-1
    emu_.WriteMem(teb + (is64_ ? 0x00 : 0x00), (u8*)&one, ps);
    emu_.WriteMem(teb + (is64_ ? 0x08 : 0x04), (u8*)&stackBase, ps);
    emu_.WriteMem(teb + (is64_ ? 0x10 : 0x08), (u8*)&stackLimit, ps);
    u64 self = teb;
    emu_.WriteMem(teb + (is64_ ? 0x30 : 0x18), (u8*)&self, ps);
    u64 pid = cfg_.fakePid;
    emu_.WriteMem(teb + (is64_ ? 0x40 : 0x20), (u8*)&pid, ps);
    u64 tidV = tid;
    emu_.WriteMem(teb + (is64_ ? 0x48 : 0x24), (u8*)&tidV, ps);
    u32 lastErr = 0;
    emu_.WriteMem(teb + (is64_ ? 0x68 : 0x34), (u8*)&lastErr, 4);
    // EnvironmentPointer (x64: 0x38, x86: 0x1C) — ProcessParams içinde de var
    // GDI/soft: Win32ThreadInfo = 0
    u64 zero = 0;
    emu_.WriteMem(teb + (is64_ ? 0x78 : 0x40), (u8*)&zero, ps);
}

// ---------------------------------------------------------------------------
// ana kurulum
// ---------------------------------------------------------------------------
bool PebTebBuilder::Build(u64 mainStackBase, u64 mainStackLimit) {
    const u64 teb = emu_.TebVa();
    const u64 peb = emu_.PebVa();
    const u64 ps = is64_ ? 8 : 4;

    // 1) TEB — ana thread kimliği
    FillTebCommon(teb, mainStackBase, mainStackLimit, cfg_.firstTid);
    emu_.WriteMem(teb + (is64_ ? 0x60 : 0x30), (u8*)&peb, ps);

    // 2) ProcessHeap (exe için varsayılan yığın): PEB+0x30(x64)/+0x18(x86)
    processHeapHandle_ = emu_.HeapBase();
    emu_.WriteMem(peb + (is64_ ? 0x30 : 0x18), (u8*)&processHeapHandle_, ps);

    // 3) NtGlobalFlag: PEB+0xBC(x64)/+0x68(x86) — 0 (debugger yok)
    u32 gflags = 0;
    emu_.WriteMem(peb + (is64_ ? 0xBC : 0x68), (u8*)&gflags, 4);
    u8 being = 0;
    emu_.WriteMem(peb + 0x02, &being, 1);

    // 4) ImageBase
    u64 imgBase = pe_.ImageBase();
    emu_.WriteMem(peb + (is64_ ? 0x10 : 0x08), (u8*)&imgBase, ps);

    // 5) PEB_LDR_DATA (heap) + üç liste kafası
    ldr_ = WriteZeroBlock(0x60);
    if (!ldr_) return false;
    // PEB_LDR_DATA: +0x00 Length, +0x04 Initialized, +0x10 InLoadOrderModuleList,
    // +0x20 InMemoryOrder, +0x30 InInitializationOrder
    u32 len = 0x60, inited = 1;
    emu_.WriteMem(ldr_ + 0x00, (u8*)&len, 4);
    emu_.WriteMem(ldr_ + 0x04, (u8*)&inited, 4);
    emu_.WriteMem(peb + (is64_ ? 0x18 : 0x0C), (u8*)&ldr_, ps);

    // 6) sahte modüller: exe + sistem DLL'leri (MZ başlıklarıyla!)
    struct Def { const char* name; u64 base; };
    Def defs[] = {
        { "ntdll.dll",    kFakeNtdllBase },
        { "kernel32.dll", kFakeKernel32Base },
        { "kernelbase.dll", kFakeKernelBase },
        { "user32.dll",   kFakeUser32Base },
        { "ws2_32.dll",   kFakeWs2_32Base },
        { "ucrtbase.dll", kFakeUcrtBase },
        { "msvcrt.dll",   kFakeMsvcrtBase },
        { "advapi32.dll", kFakeAdvapi32Base },
    };
    // exe ilk entry (Windows'ta sıra: exe → ntdll → kernel32 ...)
    // liste kafaları: LIST_ENTRY adresleri (Flink, Blink çifti)
    u64 loadHead = ldr_ + (is64_ ? 0x10 : 0x0C);
    u64 memHead  = ldr_ + (is64_ ? 0x20 : 0x14);
    u64 initHead = ldr_ + (is64_ ? 0x30 : 0x1C);

    // çembersel çift bağlantılı listeye kuyruğa ekle:
    //   node->Flink = head; node->Blink = last; last->Flink = node; head->Blink = node
    auto appendList = [&](u64 head, u64 nodeVa) {
        u64 last = 0;
        emu_.ReadMem(head + ps, (u8*)&last, ps);      // head->Blink
        if (last == 0) last = head;                    // boş liste → head
        emu_.WriteMem(last, (u8*)&nodeVa, ps);         // last->Flink = node
        emu_.WriteMem(nodeVa + ps, (u8*)&last, ps);    // node->Blink  = last
        emu_.WriteMem(nodeVa, (u8*)&head, ps);         // node->Flink  = head
        emu_.WriteMem(head + ps, (u8*)&nodeVa, ps);    // head->Blink  = node
    };

    auto addModule = [&](const std::string& name, u64 base, u64 size, u64 entry) {
        // sahte görüntü bölgesini map'le + MZ yaz (gezici kod okuyabilsin)
        if (base) {
            emu_.MapRegion(base, size);
            u8 mz[2] = { 'M', 'Z' };
            emu_.WriteMem(base, mz, 2);
            u32 lfanew = 0xF0;                          // e_lfanew
            emu_.WriteMem(base + 0x3C, (u8*)&lfanew, 4);
        }
        u64 entryVa = WriteZeroBlock(0x90);   // LDR_DATA_TABLE_ENTRY
        // x64: +0x00 InLoad, +0x10 InMemory, +0x20 InInit, +0x30 DllBase,
        //      +0x38 EntryPoint, +0x40 SizeOfImage, +0x48 FullDllName(US),
        //      +0x58 BaseDllName(US)
        // x86: +0x00 InLoad, +0x08 InMemory, +0x10 InInit, +0x18 DllBase,
        //      +0x1C EntryPoint, +0x20 SizeOfImage, +0x24 FullDllName,
        //      +0x2C BaseDllName
        u64 dllBaseOff  = is64_ ? 0x30 : 0x18;
        u64 entryPtOff  = is64_ ? 0x38 : 0x1C;
        u64 sizeImgOff  = is64_ ? 0x40 : 0x20;
        u64 fullUsOff   = is64_ ? 0x48 : 0x24;
        u64 baseUsOff   = is64_ ? 0x58 : 0x2C;
        emu_.WriteMem(entryVa + dllBaseOff, (u8*)&base, ps);
        emu_.WriteMem(entryVa + entryPtOff, (u8*)&entry, ps);
        emu_.WriteMem(entryVa + sizeImgOff, (u8*)&size, is64_ ? 8 : 4);
        // UNICODE_STRING: u16 Length, u16 Max, (pad), ptr Buffer
        u64 fullBuf = WriteUtf16Heap("C:\\sim\\" + name);
        u64 baseBuf = WriteUtf16Heap(name);
        u16 fullLen = (u16)(name.size() * 2 + 12);
        u16 baseLen = (u16)(name.size() * 2);
        u16 fullMax = (u16)(fullLen + 2), baseMax = (u16)(baseLen + 2);
        emu_.WriteMem(entryVa + fullUsOff, (u8*)&fullLen, 2);
        emu_.WriteMem(entryVa + fullUsOff + 2, (u8*)&fullMax, 2);
        emu_.WriteMem(entryVa + fullUsOff + 8, (u8*)&fullBuf, ps);
        emu_.WriteMem(entryVa + baseUsOff, (u8*)&baseLen, 2);
        emu_.WriteMem(entryVa + baseUsOff + 2, (u8*)&baseMax, 2);
        emu_.WriteMem(entryVa + baseUsOff + 8, (u8*)&baseBuf, ps);

        // üç listeye de bağla
        appendList(loadHead, entryVa + (is64_ ? 0x00 : 0x00));
        appendList(memHead,  entryVa + (is64_ ? 0x10 : 0x08));
        appendList(initHead, entryVa + (is64_ ? 0x20 : 0x10));

        LdrModuleInfo mi;
        mi.name = name;
        mi.fakeBase = base;
        mi.sizeOfImage = size;
        mi.entryVa = entry;
        modules_.push_back(mi);
    };

    // exe (DllBase = gerçek ImageBase, EntryPoint = gerçek EP)
    addModule("sim_target.exe", pe_.ImageBase(), pe_.ImageSize(), pe_.EntryPoint());
    for (auto& d : defs)
        addModule(d.name, d.base, 0x11000 /*SizeOfImage sahte*/, 0);

    // 7) RTL_USER_PROCESS_PARAMETERS (heap) + PEB'e bağla
    params_ = WriteZeroBlock(0x400);
    if (!params_) return false;
    emu_.WriteMem(peb + (is64_ ? 0x20 : 0x10), (u8*)&params_, ps);

    std::string exeName = "sim_target.exe";
    std::string cmd = cfg_.cmdlineOverride.empty()
                          ? ("\"C:\\sim\\" + exeName + "\"")
                          : cfg_.cmdlineOverride;
    u64 cmdBuf = WriteUtf16Heap(cmd);
    u64 imgPathBuf = WriteUtf16Heap("C:\\sim\\" + exeName);
    u64 curDirBuf = WriteUtf16Heap("C:\\sim");
    u64 dllPathBuf = WriteUtf16Heap("C:\\sim;C:\\Windows\\System32");
    u64 envBuf = WriteUtf16Heap("PATH=C:\\sim;C:\\Windows\\System32\0USERNAME=sim\0");

    // UNICODE_STRING yazıcı (u16 Len, u16 Max, pad, u64 ptr)
    auto writeUs = [&](u64 va, u64 buf, u32 bytes) {
        u16 l = (u16)bytes, m = (u16)(bytes + 2);
        emu_.WriteMem(va, (u8*)&l, 2);
        emu_.WriteMem(va + 2, (u8*)&m, 2);
        emu_.WriteMem(va + 8, (u8*)&buf, ps);
    };
    u32 maxL = 0x400, l400 = 0x390;
    emu_.WriteMem(params_ + 0x00, (u8*)&maxL, 4);
    emu_.WriteMem(params_ + 0x04, (u8*)&l400, 4);
    // StandardInput/Output/Error (Console handle değerleri — process.cpp
    // gerçek handle tablosuyla eşleşik değerleri sonradan yazar)
    // CurrentDirectory: x64 +0x38 (CURDIR: US + Handle), x86 +0x24
    // DllPath: x64 +0x50, x86 +0x30
    // ImagePathName: x64 +0x60, x86 +0x38 ; CommandLine: x64 +0x70, x86 +0x40
    if (is64_) {
        writeUs(params_ + 0x38, curDirBuf, (u32)(9 * 2));
        writeUs(params_ + 0x50, dllPathBuf, (u32)(dllPathBuf ? 70 : 0));
        writeUs(params_ + 0x60, imgPathBuf, (u32)((9 + exeName.size()) * 2));
        writeUs(params_ + 0x70, cmdBuf, (u32)(cmd.size() * 2));
        emu_.WriteMem(params_ + 0x80, (u8*)&envBuf, 8);   // Environment (UTF-16 blok)
    } else {
        writeUs(params_ + 0x24, curDirBuf, (u32)(9 * 2));
        writeUs(params_ + 0x30, dllPathBuf, (u32)(dllPathBuf ? 70 : 0));
        writeUs(params_ + 0x38, imgPathBuf, (u32)((9 + exeName.size()) * 2));
        writeUs(params_ + 0x40, cmdBuf, (u32)(cmd.size() * 2));
        emu_.WriteMem(params_ + 0x48, (u8*)&envBuf, 4);
    }

    return true;
}

// ---------------------------------------------------------------------------
// thread TEB'i (yeni sayfa — scheduler'ın TEB alanından)
// ---------------------------------------------------------------------------
u64 PebTebBuilder::BuildThreadTeb(u64 stackBase, u64 stackLimit, u32 tid) {
    const u64 teb = 0x7FE100000000ull;      // TEB alanı (scheduler ile aynı sabit)
    // scheduler map'lemiş olmalı; biz yalnız dolduruyoruz
    FillTebCommon(teb, stackBase, stackLimit, tid);
    u64 peb = emu_.PebVa();
    const u64 ps = is64_ ? 8 : 4;
    emu_.WriteMem(teb + (is64_ ? 0x60 : 0x30), (u8*)&peb, ps);
    return teb;
}

// ---------------------------------------------------------------------------
// TLS: __tls_index = 0 + TEB->ThreadLocalStoragePointer + şablon kopyası
// ---------------------------------------------------------------------------
bool PebTebBuilder::SetupTlsForTeb(u64 teb) {
    auto tls = pe_.TLS();
    const u64 ps = is64_ ? 8 : 4;
    if (!tls.present) return true;

    // 1) __tls_index = 0 (loader davranışı — exe hep 0)
    if (tls.indexVa) {
        u64 zero = 0;
        emu_.WriteMem(tls.indexVa, (u8*)&zero, ps);
    }

    // 2) TLS slot dizisi: [0] = thread'e özel TLS bloğu (şablon kopyası)
    u64 tlsArray = WriteZeroBlock(0x20);
    u64 tlsBlock = WriteZeroBlock(tls.rawSize + 0x40);
    if (!tlsArray || !tlsBlock) return false;

    // şablonu kopyala (StartAddressOfRawData → thread bloğunun başına)
    if (tls.rawSize && tls.rawStartVa) {
        std::vector<u8> tpl(tls.rawSize);
        if (emu_.ReadMem(tls.rawStartVa, tpl.data(), tls.rawSize))
            emu_.WriteMem(tlsBlock, tpl.data(), tls.rawSize);
    }
    emu_.WriteMem(tlsArray, (u8*)&tlsBlock, ps);       // slot[0] → blok
    emu_.WriteMem(teb + (is64_ ? 0x58 : 0x2C), (u8*)&tlsArray, ps);
    return true;
}

std::string PebTebBuilder::Dump() const {
    std::string s;
    char b[160];
    snprintf(b, sizeof b, "  PEB/TEB: TEB=0x%llx PEB=0x%llx Ldr=0x%llx Params=0x%llx\n",
             (unsigned long long)emu_.TebVa(), (unsigned long long)emu_.PebVa(),
             (unsigned long long)ldr_, (unsigned long long)params_);
    s += b;
    snprintf(b, sizeof b, "  Ldr modulleri (%zu): ", modules_.size());
    s += b;
    for (auto& m : modules_) {
        snprintf(b, sizeof b, "%s@0x%llx ", m.name.c_str(), (unsigned long long)m.fakeBase);
        s += b;
    }
    s += "\n";
    return s;
}

} // namespace gt
