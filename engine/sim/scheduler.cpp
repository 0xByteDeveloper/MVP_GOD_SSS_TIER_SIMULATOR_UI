// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/scheduler.cpp
// ============================================================================
#include "sim/scheduler.h"
#include "core/log.h"
#include <algorithm>

namespace gt {

Scheduler::~Scheduler() {
    for (auto* t : all_) {
        if (t->ctx) {
            uc_context_free(t->ctx);
            t->ctx = nullptr;
        }
        delete t;
    }
}

ThreadCtx* Scheduler::NewThread(u64 start, u64 param, size_t stackSize,
                                u32 tid, std::shared_ptr<KernelObject> selfObj) {
    auto* t = new ThreadCtx();
    t->tid = tid;
    t->startAddr = start;
    t->param = param;
    t->selfObj = selfObj;

    // 1) yığın (1 MB varsayılan — Windows default reserve)
    if (stackSize == 0) stackSize = kThreadStackSize;
    t->stackBase = nextStack_;
    nextStack_ += (stackSize + 0xFFF) & ~0xFFFull;
    t->stackSize = stackSize;
    if (!emu_.MapRegion(t->stackBase, stackSize)) {
        delete t;
        return nullptr;
    }
    // yığın sıfırlı (Windows yeni sayfaları sıfırlı verir)
    {
        std::vector<u8> z((size_t)stackSize, 0);
        emu_.WriteMem(t->stackBase, z.data(), (size_t)stackSize);
    }
    t->stackLimit = t->stackBase + stackSize - 0x1000;   // commit üstü (gösterim)

    // 2) TEB sayfası
    t->teb = nextTeb_;
    nextTeb_ += 0x1000;
    if (!emu_.MapRegion(t->teb & ~0xFFFull, 0x1000)) {
        delete t;
        return nullptr;
    }

    // 3) magic sayfa (thread ret'i buraya düşerse o thread ölür)
    t->magicPage = nextMagic_;
    nextMagic_ += 0x1000;
    // v4 (x1): mimariye uygun tavan — x86-32 alanı 4 GB altında
    u64 magicLo = (emu_.GetArch() == Arch::X86_32) ? 0x7A000000ull
                                                    : Emulator::THREAD_MAGIC_BASE;
    if (t->magicPage >= magicLo + Emulator::THREAD_MAGIC_SIZE) {
        delete t;
        return nullptr;                     // magic alanı doldu
    }
    emu_.MapRegion(t->magicPage, 0x1000);

    t->state = ThreadCtx::State::Ready;
    all_.push_back(t);
    return t;
}

ThreadCtx* Scheduler::NewMainThread(u32 tid, std::shared_ptr<KernelObject> selfObj) {
    auto* t = new ThreadCtx();
    t->tid = tid;
    t->isMain = true;
    t->selfObj = selfObj;
    // yığını ve TEB'i Emulator kurulumundan alır (cfg_.stackTop/stackSize)
    t->stackBase = emu_.Config().stackTop - emu_.Config().stackSize;
    t->stackSize = emu_.Config().stackSize;
    t->stackLimit = t->stackBase;
    t->teb = emu_.TebVa();
    t->magicPage = emu_.MagicPage();
    t->state = ThreadCtx::State::Ready;
    all_.push_back(t);
    main_ = t;
    current_ = t;
    return t;
}

ThreadCtx* Scheduler::PopReady() {
    while (!ready_.empty()) {
        ThreadCtx* t = ready_.front();
        ready_.pop_front();
        if (t->state != ThreadCtx::State::Terminated) return t;
    }
    return nullptr;
}

bool Scheduler::SaveCurrent() {
    if (!current_ || current_->exited) return false;
    if (!current_->ctx) {
        if (uc_context_alloc(emu_.Raw(), &current_->ctx) != UC_ERR_OK)
            return false;
    }
    return uc_context_save(emu_.Raw(), current_->ctx) == UC_ERR_OK;
}

bool Scheduler::LoadCtx(ThreadCtx* t) {
    if (!t || !t->ctx) return false;
    return uc_context_restore(emu_.Raw(), t->ctx) == UC_ERR_OK;
}

u64 Scheduler::NextWakeTick() const {
    u64 best = ~0ull;
    for (auto* t : all_) {
        if (t->state == ThreadCtx::State::Waiting && t->wakeAtTick)
            best = std::min(best, t->wakeAtTick);
    }
    return best;
}

void Scheduler::WakeDue(std::vector<ThreadCtx*>& woken) {
    for (auto* t : all_) {
        if (t->state == ThreadCtx::State::Waiting && t->wakeAtTick &&
            tick_ >= t->wakeAtTick) {
            t->state = ThreadCtx::State::Ready;
            t->wakeAtTick = 0;
            t->waitHandle = 0;
            woken.push_back(t);
            ready_.push_back(t);
        }
    }
}

void Scheduler::WakeWaiters(u64 handle, std::vector<ThreadCtx*>& woken) {
    for (auto* t : all_) {
        if (t->state == ThreadCtx::State::Waiting && t->waitHandle == handle) {
            t->state = ThreadCtx::State::Ready;
            t->waitHandle = 0;
            t->wakeAtTick = 0;
            woken.push_back(t);
            ready_.push_back(t);
        }
    }
}

size_t Scheduler::LiveCount() const {
    size_t n = 0;
    for (auto* t : all_) if (!t->exited) n++;
    return n;
}

size_t Scheduler::TerminatedCount() const {
    size_t n = 0;
    for (auto* t : all_) if (t->exited) n++;
    return n;
}

} // namespace gt
