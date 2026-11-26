// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/scheduler.h
//  KOOPERATİF THREAD ZAMANLAYICI (Qiling modeli):
//   - tek unicorn motoru + her thread kendi uc_context bağlamı (kayıtlar
//     FPU/SIMD dahil kaydedilir), kendi TEB'i, kendi yığını
//   - geçiş yalnız tanımlı noktalarda (Sleep/Wait/ExitThread/thread-sonu)
//     → DETERMİNİSTİK, tekrarlanabilir (analiz için doğru model)
//   - sanal saat: Sleep(ms) tick ilerletir; zaman aşımı denetimleri buna göre
// ============================================================================
#pragma once
#include "sim/simtypes.h"
#include "emulate/emulator.h"
#include "sim/handles.h"
#include <deque>
#include <functional>
#include <memory>
#include <vector>

namespace gt {

// thread bellek alanları (deterministik bölgeler)
constexpr u64 kThreadStackArea = 0x7FE000000000ull;   // thread yığınları (yukarı) [x64]
constexpr u64 kThreadTebArea   = 0x7FE100000000ull;   // thread TEB sayfaları [x64]
constexpr u64 kThreadStackSize = 0x100000ull;         // 1 MB reserve
// v4 (x1): x86-32 alanları — 32-bit kod 4 GB üstü adresleyemez; thread
// yığınları/TEB'leri/magic sayfaları 4 GB ALTINDA deterministik bölgelerde
constexpr u64 kThreadStackArea32 = 0x7B000000ull;     // 32 × 1 MB → 0x7B..0x7D
constexpr u64 kThreadTebArea32   = 0x7E000000ull;     // 256 TEB sayfası
constexpr u64 kThreadMagicArea32 = 0x7A000000ull;     // 256 magic sayfası

struct ThreadCtx {
    u32 tid = 0;
    u64 teb = 0;
    u64 stackBase = 0, stackSize = 0;    // [base, base+size)
    u64 stackLimit = 0;                  // commit alt sınırı (TEB'e yazılır)
    u64 magicPage = 0;                   // thread'in "ret = ölüm" sayfası
    u64 startAddr = 0, param = 0;
    bool isMain = false;
    bool neverRan = true;
    bool exited = false;
    int  exitCode = 0;
    u64 tlsSlotArray = 0;                // TEB->ThreadLocalStoragePointer
    enum class State { Ready, Running, Waiting, Terminated } state = State::Ready;
    u64 waitHandle = 0;                  // 0 = süreli bekleme (Sleep)
    u64 wakeAtTick = 0;                  // sanal saat: uyanma anı
    uc_context* ctx = nullptr;           // kayıtlı CPU bağlamı (koşarken null)
    std::shared_ptr<KernelObject> selfObj;  // handle tablosundaki Thread nesnesi
};

class Scheduler {
public:
    explicit Scheduler(Emulator& emu) : emu_(emu) {
        // v4 (x1): 32-bit süreçlerde thread alanları 4 GB altında —
        // x86 kod ESP ile yüksek adreslere ulaşamaz, yığın erişimleri HATA olurdu
        if (emu_.GetArch() == Arch::X86_32) {
            nextStack_ = kThreadStackArea32;
            nextTeb_   = kThreadTebArea32;
            nextMagic_ = kThreadMagicArea32;
        }
    }
    ~Scheduler();

    // yeni thread ctx (yığın + TEB + magic sayfa map'lenmiş gelir)
    ThreadCtx* NewThread(u64 start, u64 param, size_t stackSize, u32 tid,
                         std::shared_ptr<KernelObject> selfObj);
    // ana thread ctx (yığını/TEB'i emulator kurulumundan gelir)
    ThreadCtx* NewMainThread(u32 tid, std::shared_ptr<KernelObject> selfObj);

    ThreadCtx* Current() { return current_; }
    void SetCurrent(ThreadCtx* t) { current_ = t; }
    ThreadCtx* Main() { return main_; }

    // hazır kuyruğu
    void PushReady(ThreadCtx* t) {
        if (t && t->state == ThreadCtx::State::Terminated) return;
        ready_.push_back(t);
    }
    ThreadCtx* PopReady();
    bool HasReady() const { return !ready_.empty(); }

    // bağlam kaydet / geri yükle
    bool SaveCurrent();                 // current_->ctx'e (ilk seferde alloc)
    bool LoadCtx(ThreadCtx* t);

    // sanal saat
    u64  Tick() const { return tick_; }
    void AdvanceTick(u64 ms) { tick_ += ms; }
    u64  NextWakeTick() const;          // beklemede olan en yakın uyanma
    void WakeDue(std::vector<ThreadCtx*>& woken);
    // bir handle'ı bekleyen thread'leri hazır hale getir
    void WakeWaiters(u64 handle, std::vector<ThreadCtx*>& woken);

    // durum
    const std::vector<ThreadCtx*>& All() const { return all_; }
    size_t LiveCount() const;
    size_t TerminatedCount() const;

    // thread TEB alanından sayfa (pebteb.cpp ile aynı sabit)
    static constexpr u64 kTebArea = kThreadTebArea;

private:
    Emulator& emu_;
    ThreadCtx* main_ = nullptr;
    ThreadCtx* current_ = nullptr;
    std::deque<ThreadCtx*> ready_;
    std::vector<ThreadCtx*> all_;
    u64 tick_ = 0;
    u64 nextMagic_ = Emulator::THREAD_MAGIC_BASE;
    u64 nextTeb_   = kThreadTebArea;
    u64 nextStack_ = kThreadStackArea;
    bool threadMagic32_ = false;          // v4: x86 magic penceresi açık mı
};

} // namespace gt
