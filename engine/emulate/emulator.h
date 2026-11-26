// ============================================================================
//  i4M GodTier Engine — emulate/emulator.h
//  Unicorn Engine sarmalayıcı: "kod çalıştırmadan çalıştırma".
//  Özellikler (Unicorn 10/10 + Speakeasy API shim + Qiling OS katmanı dersi):
//   - mapped görüntüyü emülatör belleğine kurar (shadow IAT dahil)
//   - yığın + PEB-lite + TEB-lite kurar (fs/gs tabanlı erişimler çökmesin)
//   - instruction trace (her komut hook'u — x64dbg trace gibi)
//   - bellek erişim günlüğü (okuma/yazma/erişim ihlali)
//   - register görünümü, tek adım / N adım / çalıştır-durdur
//   - API çağrısı yakalama: shadow adrese düşülünce shim çalışır
//
//  MVP_GOD_SSS_TIER_SIMULATION eklentileri (sim/ katmanına açılan kapılar):
//   - simApi  : shadow-IAT / dyn-stub çağrıları ÖNCE sim OS katmanına gider;
//               halletmezse (handled=false) stok ApiShim çalışır.
//               yieldThread=true → kooperatif thread geçişi (Sleep/Wait/recv)
//   - onInsn : her komut öncesi tam-iz callback'i (trace2: tüm GPR+EFLAGS+XMM)
//   - RunCont: yığını/registleri BOZMADAN kaldığı yerden devam (thread zamanlayıcı)
//   - THREAD_MAGIC aralığı: CreateThread'lu akışların kendi dönüş sayfaları
//   - SetMsr : thread başına TEB tabanına GS/FS base'i taşıma
// ============================================================================
#pragma once
#include "format/binary.h"
#include "format/image.h"
#include "mapper/mapper.h"
#include "emulate/apishim.h"
#include <unicorn/unicorn.h>
#include <capstone/capstone.h>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace gt {

struct TraceEntry {
    u64 addr = 0;
    std::string text;        // "mov rax, rbx"
    u64 rsp = 0, retAddr = 0;
};

struct MemAccess {
    u64 addr = 0;
    u64 size = 0;
    u64 value = 0;
    bool write = false;
    bool invalid = false;    // unmapped erişim
};

struct EmuConfig {
    u64 stackTop    = 0x7FF000000000ull;
    u64 stackSize   = 0x100000;              // 1 MB
    u64 heapBase    = 0x500000000000ull;
    u64 heapSize    = 0x1000000;             // 16 MB
    size_t traceLimit = 100000;
    bool  traceEnabled = true;
    size_t apiCallLimit = 4096;
    // v8 (devirt tier-3): toplu emülasyon modu — konsol sessiz + sadece
    // komut sayacı (capstone trace maliyeti yok)
    bool  quiet = false;
    bool  insCountOnly = false;
    // v9.2 (WinInit Tier-5a): x86-32 stdcall argüman temizliği — Win32
    // API'leri yığıttan kendi söker; shim tablo+probe ile taklit edilir.
    // Varsayılan KAPALI (mevcut davranış bit-bitiye korunur); yalnız WinInit açar.
    bool  strictStdcall = false;
};

class Emulator {
public:
    Emulator();
    ~Emulator();
    Emulator(const Emulator&) = delete;
    Emulator& operator=(const Emulator&) = delete;

    // MappedImage + MapReport ile emülatör kur (görüntü, shadow IAT, stack, heap)
    bool Setup(const Binary& bin, const MappedImage& img, const MapReport& mapRep,
               Arch arch, const EmuConfig& cfg = {});
    bool Ok() const { return uc_ != nullptr; }

    // Çalıştırma modları
    bool Run(u64 startVa, u64 untilVa = 0, u64 timeoutUs = 0, size_t maxIns = 0);
    // v9.2 (WinInit): argümanlı giriş — x86: yığında ([sp]=ret, [sp+4..])
    // x64: rcx/rdx/r8/r9 + 5. arg yığında. DLL DllMain / TLS callback çağrıları için.
    bool RunWithArgs(u64 startVa, const std::vector<u64>& args,
                     u64 timeoutUs = 0, size_t maxIns = 0);
    bool Step(size_t n = 1);                  // son Run start'ından devam
    void Stop();
    u64  CurrentPc() const;
    Arch GetArch() const { return arch_; }   // v9.2: shim ptr-boyutu için

    // v9.2: TEB/PEB adresleri (WinInit gerçek NT düzenini üstüne yazar)
    u64  TebVa() const { return tebVa_; }
    u64  PebVa() const { return pebVa_; }

    // Register erişimi
    u64  GetReg(int ucReg) const;
    void SetReg(int ucReg, u64 v);
    struct RegDump {
        u64 rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, r8, r9, r10, r11, r12, r13, r14, r15, rip, eflags;
    };
    RegDump DumpRegs() const;
    static void PrintRegs(const RegDump& r);

    // Veri
    const std::vector<TraceEntry>& Trace() const { return trace_; }
    const std::vector<MemAccess>&  MemLog() const { return memLog_; }
    const std::vector<ApiCall>&    ApiCalls() const { return api_.Calls(); }
    const std::vector<MemAccess>&  Faults() const { return faults_; }
    std::string LastError() const { return lastErr_; }
    // v8 (devirt tier-3): pass'ler arası kirli-takip günlüğünü sıfırla
    void ClearMemLog() { memLog_.clear(); }

    // Bellek (GUI/CLI için)
    bool ReadMem(u64 va, u8* out, size_t n) const;
    bool WriteMem(u64 va, const u8* p, size_t n);
    u64  AllocHeap(size_t size);              // shim'in HeapAlloc'u bunu kullanır
    u64  HeapBase() const { return cfg_.heapBase; }
    // v8 (devirt tier-3): genel amaçlı bölge map'i (sentetik nesne sayfası gibi)
    bool MapRegion(u64 base, size_t size);
    // SIM: API dağıtım ortak yolu (shadow IAT + dyn stub — HookCode kullanır)
    void DispatchApi(uc_engine* uc, const std::string& dll, const std::string& func);
    // v8: çalıştırılan komut sayacı (insCountOnly modu)
    size_t Executed() const { return executed_; }
    void ResetExecuted() { executed_ = 0; }

    // API shim'e erişim (yeni API tanımlamak için)
    ApiShim& Shim() { return api_; }

    // v9.2 (WinInit): GetProcAddress'a ÇAĞRILABİLİR dinamik stub ver
    // (stub bölgesi 0x76000000; HookCode yakalar → shim işler)
    u64  MakeDynApiStub(const std::string& dll, const std::string& func);

    // Emülasyon bitti mi? (ExitProcess shim'i ya da ret ile ana akış bitti)
    bool Finished() const { return finished_; }
    const EmuConfig& Config() const { return cfg_; }

    // ------------------------------------------------------------------
    //  MVP_GOD_SSS_TIER_SIMULATION: sim katmanına açılan kapılar
    // ------------------------------------------------------------------
    // API çağrı yönlendirme kaydı: HookCode içinde doldurulur, önce simApi
    // callback'ine verilir; handled=false kalırsa stok ApiShim çalışır.
    struct ApiRoute {
        std::string dll, func;   // "kernel32.dll", "CreateFileA"
        u64 args[4] = {};        // rcx/rdx/r8/r9 (x64) | [esp+4..] (x86)
        u64 rsp = 0;             // çağrı anındaki yığın işaretçisi
        u64 retAddr = 0;         // [rsp] üzerinden çözülür (0 = çöz)
        u64 retVal = 0;          // RAX/EAX'e yazılacak dönüş
        u32 cleanupBytes = 0;    // x86 stdcall: çağrılanın söktüğü bayt
        bool handled = false;    // sim katmanı halletti (stok shim atlanır)
        bool stop = false;       // emülasyonu durdur (ExitProcess ailesi)
        bool yieldThread = false;// kooperatif geçiş (Sleep/Wait/bloklayan recv)
    };
    std::function<void(ApiRoute&)> simApi;   // sim katmanı (process.cpp kurar)

    // her komut öncesi tam iz (addr, boy) — trace2 FullTracer bağlanır
    std::function<void(u64 addr, u32 size)> onInsn;

    // kooperatif zamanlayıcı desteği
    bool  YieldRequested() const { return yieldReq_; }
    void  RequestYield() { yieldReq_ = true; if (uc_) uc_emu_stop(uc_); }
    // yığını/registerları bozmadan devam: zamanlayıcı Restore sonrası bunu çağırır
    bool  RunCont(u64 startVa, u64 timeoutUs = 0, size_t maxIns = 0);
    // thread başına TEB'e GS/FS base taşıma
    void  SetMsr(u32 rid, u64 val);
    // ham unicorn motoru (context save/load, uc_mem_* için)
    uc_engine* Raw() { return uc_; }

    // CreateThread'lu akışların "ret ile bitti" sihirli sayfaları:
    // her thread kendi dönüş sayfasına ret edince akış o thread için ölür.
    // v4 (x1): x86-32 süreçlerde thread magic alanı 4 GB altındadır
    // (32-bit kod ESP üzerinden yüksek adrese ulaşamaz) — iki pencere de
    // "thread magic" sayılır.
    static const u64 THREAD_MAGIC_BASE = 0x7FD000000000ull;
    static const u64 THREAD_MAGIC_SIZE = 0x00100000ull;   // 256 sayfa alanı
    static const u64 THREAD_MAGIC_BASE32 = 0x7A000000ull; // v4: x86-32 penceresi
    static bool InThreadMagic(u64 a) {
        return (a >= THREAD_MAGIC_BASE && a < THREAD_MAGIC_BASE + THREAD_MAGIC_SIZE) ||
               (a >= THREAD_MAGIC_BASE32 && a < THREAD_MAGIC_BASE32 + THREAD_MAGIC_SIZE);
    }
    u64 MagicPage() const { return finishedMagic_; }

    bool  Faulted() const { return !faults_.empty(); }

    // sim: dinamik API stub bölgesi (region sınıflandırma için public)
    static const u64 DYN_STUB_BASE = 0x76000000ull;
    static const u64 DYN_STUB_SIZE = 0x00100000ull;

private:
    static void HookCode(uc_engine* uc, uint64_t address, uint32_t size, void* ud);
    static void HookMemInvalid(uc_engine* uc, uc_mem_type type, uint64_t address,
                               int size, int64_t value, void* ud);
    static void HookMemAccess(uc_engine* uc, uc_mem_type type, uint64_t address,
                              int size, int64_t value, void* ud);
    bool MapShadowIat();
    bool SetupStackAndPeb();

    uc_engine* uc_ = nullptr;
    Arch arch_ = Arch::X86_64;
    EmuConfig cfg_;
    const MapReport* mapRep_ = nullptr;
    u64 startVa_ = 0;
    bool finished_ = false;
    bool running_ = false;
    bool yieldReq_ = false;     // sim: kooperatif geçiş isteği
    u64 finishedMagic_ = 0;      // ana akış ret'i buraya düşerse emülasyon bitti
    u64 tebVa_ = 0, pebVa_ = 0;  // v9.2: SetupStackAndPeb doldurur
    u64 heapCursor_ = 0;         // bump allocator imleci
    size_t executed_ = 0;        // v8: komut sayacı (insCountOnly)
    std::string lastErr_;
    std::vector<TraceEntry> trace_;
    std::vector<MemAccess> memLog_;
    std::vector<MemAccess> faults_;
    ApiShim api_;
    // v9.2: dinamik API stub'ları (GetProcAddress yoluyla)
    u64 dynStubCursor_ = 0;
    std::map<u64, std::pair<std::string, std::string>> dynStubs_;
    // komut metni için mini disassembler (capstone handle)
    csh cs_ = 0;
};

} // namespace gt
