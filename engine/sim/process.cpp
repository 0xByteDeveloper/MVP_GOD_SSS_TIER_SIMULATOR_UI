// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/process.cpp
//  K0..K10 zinciri + simApi OS katmanı (handle/VMM/VFS/thread/winsock/ultra).
// ============================================================================
#include "sim/process.h"
#include "core/log.h"
#include "core/util.h"
#include <cstdio>
#include <cstring>

namespace gt {

// ---------------------------------------------------------------------------
// kurulum / yıkım
// ---------------------------------------------------------------------------
SimProcess::SimProcess(const std::string& exePath, SimConfig cfg)
    : exePath_(exePath), cfg_(std::move(cfg)) {
    nextTid_ = cfg_.firstTid;
}

SimProcess::~SimProcess() = default;

// ---------------------------------------------------------------------------
// string yardımcıları (emu belleğinden)
// ---------------------------------------------------------------------------
std::string SimProcess::ReadStrA(u64 va, size_t max) const {
    if (!va) return "";
    std::string s;
    u8 ch = 0;
    for (size_t i = 0; i < max; i++) {
        if (!emu_->ReadMem(va + i, &ch, 1) || ch == 0) break;
        s.push_back((char)ch);
    }
    return s;
}

std::string SimProcess::ReadStrW(u64 va, size_t max) const {
    if (!va) return "";
    std::string s;
    u8 pair[2] = {};
    for (size_t i = 0; i < max; i++) {
        if (!emu_->ReadMem(va + i * 2, pair, 2)) break;
        if (pair[0] == 0 && pair[1] == 0) break;
        s.push_back((char)pair[0]);      // ASCII alt kümesi
    }
    return s;
}

// ---------------------------------------------------------------------------
// K0-K2: kernel benzetimi — map + emulator + handle tablosu + ana thread
// ---------------------------------------------------------------------------
bool SimProcess::PhaseKernel() {
    // PE yükle
    pe_ = std::make_unique<PE>();
    if (!pe_->Load(exePath_)) {
        rep_.error = "PE yuklenemedi: " + exePath_;
        return false;
    }
    if (pe_->GetArch() != Arch::X86_64 && pe_->GetArch() != Arch::X86_32) {
        rep_.error = "desteklenmeyen mimari";
        return false;
    }

    // Ldr benzetimi: görüntüyü kur (relocation + shadow IAT)
    mapRep_ = mapper_.MapPE(*pe_, img_, MapOptions{});
    if (!mapRep_.success) {
        rep_.error = "MapPE basarisiz";
        return false;
    }

    // emulator
    EmuConfig ec;
    ec.quiet = !cfg_.verbose;
    ec.apiCallLimit = cfg_.apiCallLimit;
    ec.traceEnabled = false;             // iz trace2'de (daha zengin)
    ec.insCountOnly = false;
    ec.strictStdcall = true;
    if (pe_->GetArch() == Arch::X86_32) {
        ec.stackTop = 0x7FF00000ull;
        ec.heapBase = 0x52000000ull;
        ec.heapSize = 0x01000000ull;
    }
    emu_ = std::make_unique<Emulator>();
    if (!emu_->Setup(*pe_, img_, mapRep_, pe_->GetArch(), ec)) {
        rep_.error = "emulator kurulumu basarisiz: " + emu_->LastError();
        return false;
    }

    // sim katmanı kancası: API dağıtımı (tracer'dan bağımsız — emu kuruldu)
    emu_->simApi = [this](Emulator::ApiRoute& r) { OnApi(r); };

    // nesne depoları
    ht_ = std::make_unique<HandleTable>();
    vmm_ = std::make_unique<VMM>(*emu_);
    vfs_ = std::make_unique<VirtualFS>(cfg_.ultra);
    vfs_->EnsureRoots();
    vfs_->SetStdinLines({});             // config'ten doldurulacaksa main.cpp yapar
    wsock_ = std::make_unique<WinsockSim>(cfg_.ultra, *ht_);
    wsock_->godRecvClass = cfg_.recvClass;      // GOD MODE: yanıt sınıfı zorlaması
    sched_ = std::make_unique<Scheduler>(*emu_);
    tracer_ = std::make_unique<FullTracer>(*emu_, cfg_);
    tracer_->Start(cfg_.tracePath);
    // TAM İZ kancası: her komut trace2'ye akar (regs/flags/branch/coverage)
    emu_->onInsn = [this](u64 addr, u32 size) { tracer_->OnInsn(addr, size); };
    // EXPLORE: dal zorlayıcısı (Run öncesi verilmişse — flag çevirimi jcc öncesi)
    if (branchDecider_) tracer_->decideBranch = branchDecider_;
    // GOD MODE: durum latisi + dolaysız dal + API kancaları (Run öncesi)
    if (godSink_)      tracer_->godSink      = godSink_;
    if (godIndirect_)  tracer_->godIndirect  = godIndirect_;
    if (godApi_)       tracer_->godApi       = godApi_;

    // bölge sınıflandırıcı (iz satırlarındaki "region" alanı)
    tracer_->classifyRegion = [this](u64 va) -> std::string {
        const auto& c = emu_->Config();
        if (va >= SHADOW_IAT_BASE && va < SHADOW_IAT_BASE + SHADOW_IAT_SIZE)
            return "api-shadow-iat";
        if (va >= Emulator::DYN_STUB_BASE && va < Emulator::DYN_STUB_BASE + Emulator::DYN_STUB_SIZE)
            return "api-dyn-stub";
        if (va >= c.stackTop - c.stackSize && va < c.stackTop) return "stack:main";
        if (va >= kThreadStackArea && va < kThreadTebArea) return "stack:thread";
        if (va >= kThreadTebArea && va < kThreadTebArea + 0x100000) return "teb";
        if (Emulator::InThreadMagic(va)) return "magic";
        if (va >= c.heapBase && va < c.heapBase + c.heapSize) return "heap";
        if (va >= pe_->ImageBase() && va < pe_->ImageBase() + pe_->ImageSize())
            return "image";
        if (auto* r = vmm_->FindRegion(va))
            return "vmm:" + ToHex(r->base, 12);
        if (va >= 0x7FF800000000ull && va < 0x7FF900000000ull) return "module";
        return "?";
    };

    // std handle'lar (kernel'in CreateProcess'te verdiği miras)
    SetupStdHandles();

    // ana thread: kernel thread OBJESI + yığın/TEB (EP'den ve TLS'ten ÖNCE!)
    auto mainObj = std::make_shared<KernelObject>();
    mainObj->type = ObjType::Thread;
    mainObj->name = "MainThread";
    mainObj->tid = cfg_.firstTid;
    u64 hMain = ht_->Create(mainObj);
    (void)hMain;
    mainThread_ = sched_->NewMainThread(cfg_.firstTid, mainObj);
    mainThread_->startAddr = cfg_.startAddressOverride ? cfg_.startAddressOverride
                                                       : pe_->EntryPoint();
    if (cfg_.funcMode) mainThread_->param = cfg_.funcArg1;   // RCX = arg1
    mainObj->tid = mainThread_->tid;

    rep_.AddPhase("K0-2 kernel", true,
                  "map 0x" + ToHex(mapRep_.mappedBase) + " | handle tablosu + " +
                  "ana thread (yigin+TEB kuruldu)");
    return true;
}

void SimProcess::SetupStdHandles() {
    auto in = std::make_shared<KernelObject>();
    in->type = ObjType::StdinStream;
    in->name = "stdin";
    stdIn_ = ht_->Create(in);
    auto out = std::make_shared<KernelObject>();
    out->type = ObjType::Console;
    out->name = "stdout";
    out->stdKind = 1;
    stdOut_ = ht_->Create(out);
    auto err = std::make_shared<KernelObject>();
    err->type = ObjType::Console;
    err->name = "stderr";
    err->stdKind = 2;
    stdErr_ = ht_->Create(err);
}

// ---------------------------------------------------------------------------
// K4-K6: loader benzetimi — tam PEB/TEB + Ldr zinciri + TLS
// ---------------------------------------------------------------------------
bool SimProcess::PhaseLoader() {
    pebteb_ = std::make_unique<PebTebBuilder>(*emu_, *pe_, cfg_);
    const auto& c = emu_->Config();
    if (!pebteb_->Build(c.stackTop, c.stackTop - c.stackSize)) {
        rep_.error = "PEB/TEB kurulumu basarisiz";
        return false;
    }
    // ana thread TLS'i
    pebteb_->SetupTlsForTeb(emu_->TebVa());

    // stok shim'in module handle'ları gerçekçi tabanlar alsın
    emu_->Shim().imageBaseOverride = pe_->ImageBase();

    // TLS callback listesi (mapper topladı)
    rep_.tlsCallbacksTotal = mapRep_.tlsCallbacks.size();

    rep_.AddPhase("K4-6 loader", true,
                  "PEB/TEB/Ldr kuruldu (" + std::to_string(pebteb_->Modules().size()) +
                  " modul) | TLS: " + (rep_.tlsCallbacksTotal ? "VAR" : "yok"));
    return true;
}

// ---------------------------------------------------------------------------
// K7 / K10: TLS callback'ler — EP'den ÖNCE (ATTACH) / çıkışta (DETACH)
// ---------------------------------------------------------------------------
bool SimProcess::PhaseTls(u32 reason) {
    if (mapRep_.tlsCallbacks.empty()) return true;
    bool any = false;
    for (u64 cb : mapRep_.tlsCallbacks) {
        std::vector<u64> args{ pe_->ImageBase(), reason, 0 };
        emu_->ResetExecuted();
        emu_->RunWithArgs(cb, args, cfg_.timeoutUs, cfg_.maxInstructions);
        if (reason == 1) rep_.tlsCallbacksAttachRun++;
        else rep_.tlsCallbacksDetachRun++;
        any = true;
        if (emu_->Faulted()) {
            char b[128];
            snprintf(b, sizeof b, "TLS callback 0x%llx hata (0x%llx)",
                     (unsigned long long)cb,
                     (unsigned long long)emu_->Faults().front().addr);
            rep_.stopDetail = b;
            lastStopReason_ = "TLS-HATA";
            return false;    // Windows'ta TLS istisnası = süreç ölür
        }
        if (emu_->Shim().wallHit()) {
            lastStopReason_ = "DUVAR";
            rep_.stopDetail = "TLS fazinda duvar: " + emu_->Shim().wallApiName();
            return false;
        }
    }
    (void)any;
    return true;
}

// ---------------------------------------------------------------------------
// K8-K9: ana koşu — kooperatif zamanlayıcı döngüsü
// ---------------------------------------------------------------------------
u64 SimProcess::StartThreadRun(ThreadCtx* t) {
    // ilk koşu kayıt düzeni (Windows RtlUserThreadStart benzeri):
    //  RSP = yığın tavanı - 0x208 (x64: RSP%16==8, [rsp]=thread-magic ret)
    //  RCX = ThreadParameter, RDX = 0, GP sıfırlı
    //  v4 DLL: PE bir DLL ise bu giriş LoadLibrary düzenidir —
    //  DllMain(hinstDLL=ImageBase, fdwReason, lpReserved) argümanlarıyla
    const bool is64 = (emu_->GetArch() == Arch::X86_64);
    const bool dllEntry = (t == mainThread_ && pe_->IsDll() &&
                           !cfg_.funcMode && !cfg_.startAddressOverride);
    const u64 ps = is64 ? 8 : 4;
    u64 top = t->stackBase + t->stackSize;
    u64 sp = top - (is64 ? 0x208 : 0x200);
    u64 magic = t->magicPage;
    emu_->WriteMem(sp, (u8*)&magic, ps);
    // üst çerçevede PEB işaretçisi (RtlUserThreadStart düzeneği)
    u64 peb = emu_->PebVa();
    emu_->WriteMem(sp + ps, (u8*)&peb, ps);

    if (is64) {
        emu_->SetReg(UC_X86_REG_RSP, sp);
        if (dllEntry) {
            // LoadLibrary düzeni: RCX=hinstDLL, RDX=fdwReason, R8=lpReserved
            emu_->SetReg(UC_X86_REG_RCX, pe_->ImageBase());
            emu_->SetReg(UC_X86_REG_RDX, cfg_.dllReason);
            emu_->SetReg(UC_X86_REG_R8, 0);
        } else {
            emu_->SetReg(UC_X86_REG_RCX, t->param);
            emu_->SetReg(UC_X86_REG_RDX, (cfg_.funcMode && t == mainThread_) ? cfg_.funcArg2 : 0);
        }
        emu_->SetReg(UC_X86_REG_RBX, 0);
        emu_->SetReg(UC_X86_REG_RBP, 0);
        emu_->SetReg(UC_X86_REG_RDI, 0);
        emu_->SetReg(UC_X86_REG_RSI, 0);
        for (int r = UC_X86_REG_R8; r <= UC_X86_REG_R15; r++)
            emu_->SetReg(r, 0);
        if (cfg_.funcMode && t == mainThread_) {
            // x64 çağrı kuralı: R8/R9 = 3./4. argüman (sadece-fonksiyon modu)
            emu_->SetReg(UC_X86_REG_R8, cfg_.funcArg3);
            emu_->SetReg(UC_X86_REG_R9, cfg_.funcArg4);
        }
    } else {
        if (dllEntry) {
            // x86-32 stdcall DllMain: [esp]=ret, [esp+4]=hinstDLL,
            // [esp+8]=fdwReason, [esp+12]=lpReserved
            u32 hinst = (u32)pe_->ImageBase(), rsn = cfg_.dllReason, rsv = 0;
            emu_->WriteMem(sp + 4, (u8*)&hinst, 4);
            emu_->WriteMem(sp + 8, (u8*)&rsn, 4);
            emu_->WriteMem(sp + 12, (u8*)&rsv, 4);
        }
        u32 sp32 = (u32)sp, param32 = (u32)t->param;
        emu_->SetReg(UC_X86_REG_ESP, sp32);
        emu_->SetReg(UC_X86_REG_EAX, 0);
        emu_->SetReg(UC_X86_REG_ECX, param32);
        emu_->SetReg(UC_X86_REG_EDX, 0);
        emu_->SetReg(UC_X86_REG_EBX, 0);
        emu_->SetReg(UC_X86_REG_EBP, 0);
        emu_->SetReg(UC_X86_REG_EDI, 0);
        emu_->SetReg(UC_X86_REG_ESI, 0);
    }
    t->neverRan = false;
    t->state = ThreadCtx::State::Running;
    return t->startAddr;
}

bool SimProcess::PhaseRun() {
    rep_.AddPhase("K7 TLS-ATTACH", true,
                  rep_.tlsCallbacksTotal ? (std::to_string(rep_.tlsCallbacksAttachRun) +
                                            "/" + std::to_string(rep_.tlsCallbacksTotal) +
                                            " callback EP oncesi kostu")
                                         : "TLS dizini yok");
    // v4: DLL ise giriş düzeni notu (kullanıcı x1: "inject edilmeden de")
    std::string entryNote;
    if (pe_->IsDll() && !cfg_.funcMode && !cfg_.startAddressOverride) {
        entryNote = std::string("DLL ") +
                    (cfg_.dllMode == 2 ? "INJECT: DllMain(ATTACH) → export koşusu"
                                       : "STANDALONE: DllMain(ATTACH)") +
                    " 0x" + ToHex(pe_->EntryPoint()) +
                    " (hinst=0x" + ToHex(pe_->ImageBase()) +
                    ", reason=" + std::to_string(cfg_.dllReason) + ")";
    }
    rep_.AddPhase("K8-9 EP+kosu", true, cfg_.funcMode
        ? ("FONKSIYON MODU 0x" + ToHex(cfg_.startAddressOverride) +
           " (K0-K7 kuruldu, RIP fonksiyona yonlendirildi, RCX=0x" +
           ToHex(cfg_.funcArg1) + ")")
        : (!entryNote.empty() ? entryNote : ("EP 0x" + ToHex(pe_->EntryPoint()))));

    size_t insnBudget = cfg_.maxInstructions;
    ThreadCtx* cur = mainThread_;
    sched_->SetCurrent(cur);
    u64 start = StartThreadRun(cur);
    bool firstRun = true;

    // ortak: thread ölüm işleme + sıradaki akışa geçiş
    auto killCurrent = [&]() {
        cur->exited = true;
        cur->state = ThreadCtx::State::Terminated;
        rep_.threadsExited++;
        if (cur->selfObj) {
            cur->selfObj->threadExited = true;
            cur->selfObj->exitCode = cur->exitCode;
        }
        // bu thread'in handle'ını bekleyenleri uyandır (WAIT_OBJECT_0)
        for (auto* t2 : sched_->All()) {
            if (t2->state == ThreadCtx::State::Waiting && t2->waitHandle &&
                cur->selfObj && ht_->Get(t2->waitHandle) == cur->selfObj) {
                t2->state = ThreadCtx::State::Ready;
                t2->waitHandle = 0;
                t2->wakeAtTick = 0;
                sched_->PushReady(t2);
            }
        }
    };
    // ortak: sıradaki akışı kur (ilk koşu ya da bağlam geri yükleme)
    auto switchTo = [&](ThreadCtx* nxt) {
        cur = nxt;
        sched_->SetCurrent(cur);
        if (cur->neverRan) {
            start = StartThreadRun(cur);
            firstRun = true;
        } else {
            sched_->LoadCtx(cur);
        }
        // thread'e özel TEB → GS/FS base (birebir: her akış kendi TEB'ini görür)
        emu_->SetMsr(emu_->GetArch() == Arch::X86_64 ? 0xC0000101 : 0xC0000100,
                     cur->teb);
    };

    while (true) {
        // mevcut thread'i koştur (segment segment — bütçe kontrolü için)
        u64 startPc = firstRun ? start : emu_->CurrentPc();
        firstRun = false;
        size_t seg = (insnBudget > 200000) ? 200000 : insnBudget;
        emu_->ResetExecuted();
        bool ok = emu_->RunCont(startPc, cfg_.timeoutUs, seg);
        insnBudget -= (insnBudget > emu_->Executed()) ? emu_->Executed() : insnBudget;

        if (emu_->Faulted()) {
            auto& f = emu_->Faults().front();
            rep_.stopReason = "HATA";
            rep_.stopDetail = std::string("eslenmemis erisim 0x") + ToHex(f.addr) +
                              (f.write ? " (YAZMA)" : " (OKUMA)");
            rep_.stopPc = emu_->CurrentPc();
            lastStopReason_ = "HATA";
            break;
        }

        // ---- ExitThread (yield yoluyla) — koşu durdu, thread ölü ----
        if (ok && emu_->Executed() == 0 && !emu_->Finished() &&
            !emu_->YieldRequested()) {
            // ilerleme yok (ör. başlangıç adresi çözülemedi) — sonsuz döngü koruması
            lastStopReason_ = "HATA";
            rep_.stopDetail = "segment ilerlemedi (pc=0x" + ToHex(startPc) + ")";
            rep_.stopPc = emu_->CurrentPc();
            break;
        }

        if (emu_->YieldRequested() && threadExitRequest_) {
            threadExitRequest_ = false;
            killCurrent();
            ThreadCtx* nxt = sched_->PopReady();
            if (!nxt) { lastStopReason_ = "THREAD-EXIT"; break; }
            switchTo(nxt);
            continue;
        }

        if (emu_->Finished()) {
            u64 pc = emu_->CurrentPc();
            if (Emulator::InThreadMagic(pc)) {
                // thread kendi ret'iyle bitti (magic sayfasına düştü)
                cur->exitCode = 0;
                killCurrent();
            } else if (cur == mainThread_ && pc == emu_->MagicPage()) {
                lastStopReason_ = "EP-RETTI";
                exitCode_ = 0;
                break;                     // ana akış bitti → çıkış zinciri
            } else if (exitRequested_) {
                lastStopReason_ = "EXIT";
                break;
            } else {
                lastStopReason_ = "EXIT";
                break;
            }
            // sıradaki thread
            ThreadCtx* nxt = sched_->PopReady();
            if (!nxt) { lastStopReason_ = "THREAD-EXIT"; break; }
            switchTo(nxt);
            continue;
        }

        if (!ok && !emu_->Finished() && !emu_->YieldRequested()) {
            // CPU istisnası / segment hatası
            rep_.stopReason = lastStopReason_.empty() ? "HATA" : lastStopReason_;
            rep_.stopDetail = "CPU istisnasi: " + emu_->LastError();
            rep_.stopPc = emu_->CurrentPc();
            lastStopReason_ = "HATA";
            break;
        }

        // ---- kooperatif geçiş: Sleep / WaitForSingleObject ----
        if (emu_->YieldRequested()) {
            sched_->SaveCurrent();
            cur->state = ThreadCtx::State::Waiting;   // wait alanları handler'da
            ThreadCtx* nxt = sched_->PopReady();
            if (nxt) { switchTo(nxt); continue; }

            // hazır yok: sanal saati en yakın uyanmaya ilerlet
            std::vector<ThreadCtx*> woken;
            u64 nextWake = sched_->NextWakeTick();
            if (nextWake != ~0ull) {
                sched_->AdvanceTick(nextWake - sched_->Tick());
                sched_->WakeDue(woken);
            }
            if (sched_->HasReady()) continue;
            if (sched_->LiveCount() == 0) {
                lastStopReason_ = "THREAD-EXIT";
                break;
            }
            // herkes süresiz beklemede → kilitlenme (dürüst rapor)
            lastStopReason_ = "KILITLENME";
            rep_.stopDetail = "tum thread'ler suresiz bekliyor";
            break;
        }

        // bütçe tükendi mi?
        if (insnBudget == 0) {
            lastStopReason_ = "BUTCE";
            rep_.stopDetail = "komut butcesi doldu";
            rep_.stopPc = emu_->CurrentPc();
            break;
        }
    }

    rep_.AddPhase("K8-9 bitis", true, "dur: " + lastStopReason_);

    // v4 DLL INJECT: DllMain(ATTACH) ret ile bitti → gerçek Windows'ta
    // injector (CreateRemoteThread(LoadLibraryA)) sonra export'u çağırır —
    // burada da öyle: export thread'i tek başına koşar
    if (pe_->IsDll() && cfg_.dllMode == 2 && lastStopReason_ == "EP-RETTI")
        RunExportPhase();
    return true;
}

// ---------------------------------------------------------------------------
// v4 K9b: DLL INJECT export koşusu — "LoadLibraryA ile yüklenirse ne olur"
// sorusunun ikinci yarısı: DllMain(ATTACH) → export çağrısı
// ---------------------------------------------------------------------------
void SimProcess::RunExportPhase() {
    u64 va = cfg_.dllExportVa;
    std::string name = cfg_.dllExportName;
    if (!va) {
        auto& exps = pe_->Exports();
        if (exps.empty()) {
            rep_.AddPhase("K9b EXPORT", false, "DLL'de export yok — yalniz DllMain kostu");
            return;
        }
        va = exps[0].va;
        if (name.empty()) name = exps[0].name;
    }
    if (name.empty()) name = "ordinal@0x" + ToHex(va);

    auto obj = std::make_shared<KernelObject>();
    obj->type = ObjType::Thread;
    u32 tid = ++nextTid_;
    obj->tid = tid;
    obj->name = "Export:" + name;
    ht_->Create(obj);
    ThreadCtx* t = sched_->NewThread(va, 0, 0, tid, obj);
    if (!t) {
        rep_.AddPhase("K9b EXPORT", false, "export thread kurulamadi");
        return;
    }
    pebteb_->SetupTlsForTeb(t->teb);

    rep_.AddPhase("K9b EXPORT", true,
                  name + " @ 0x" + ToHex(va) +
                  " (DLL_PROCESS_ATTACH sonrasi — CreateRemoteThread akisi)");

    // tek-thread koşu döngüsü (PhaseRun'ın tekil hali — döşeme yok)
    threadExitRequest_ = false;
    exitRequested_ = false;
    ThreadCtx* cur = t;
    sched_->SetCurrent(cur);
    bool first = true;
    u64 start = StartThreadRun(cur);
    size_t budget = cfg_.maxInstructions;
    size_t yieldSpins = 0;

    while (true) {
        u64 pc = first ? start : emu_->CurrentPc();
        first = false;
        size_t seg = (budget > 200000) ? 200000 : budget;
        emu_->ResetExecuted();
        bool ok = emu_->RunCont(pc, cfg_.timeoutUs, seg);
        budget -= (budget > emu_->Executed()) ? emu_->Executed() : budget;

        if (emu_->Faulted()) {
            auto& fl = emu_->Faults().front();
            rep_.stopReason = "HATA";
            rep_.stopDetail = "EXPORT eslenmemis erisim 0x" + ToHex(fl.addr);
            lastStopReason_ = "HATA";
            break;
        }
        if (emu_->Finished()) {
            cur->exitCode = emu_->GetReg(UC_X86_REG_RAX);
            cur->exited = true;
            cur->state = ThreadCtx::State::Terminated;
            rep_.threadsExited++;
            if (cur->selfObj) {
                cur->selfObj->threadExited = true;
                cur->selfObj->exitCode = cur->exitCode;
            }
            lastStopReason_ = "EXPORT-RETTI";
            break;
        }
        if (emu_->YieldRequested()) {
            if (threadExitRequest_) break;          // ExitThread
            // tek thread: sanal saati uyanmaya ilerlet, kaldığı yerden devam
            if (++yieldSpins > 4096) {
                lastStopReason_ = "KILITLENME";
                rep_.stopDetail = "export thread surekli bekliyor";
                break;
            }
            std::vector<ThreadCtx*> woken;
            u64 nextWake = sched_->NextWakeTick();
            if (nextWake != ~0ull) {
                sched_->AdvanceTick(nextWake - sched_->Tick());
                sched_->WakeDue(woken);
            } else {
                cur->state = ThreadCtx::State::Ready;
            }
            continue;
        }
        if (!ok) {
            rep_.stopReason = "HATA";
            rep_.stopDetail = "EXPORT CPU istisnasi: " + emu_->LastError();
            lastStopReason_ = "HATA";
            break;
        }
        if (emu_->Executed() == 0 && !emu_->Finished()) {
            lastStopReason_ = "HATA";
            rep_.stopDetail = "EXPORT segment ilerlemedi";
            break;
        }
        if (budget == 0) {
            lastStopReason_ = "BUTCE";
            rep_.stopDetail = "export komut butcesi doldu";
            break;
        }
    }
    if (cur->selfObj) {
        // bekleyen yok ama tutarlılık: handle durumu
        cur->selfObj->threadExited = true;
    }
    rep_.AddPhase("K9b bitis", true, "dur: " + lastStopReason_ +
                                    " | ret=0x" + ToHex(cur->exitCode));
}

// ---------------------------------------------------------------------------
// K10: çıkış zinciri — TLS DETACH + kapanış
// ---------------------------------------------------------------------------
void SimProcess::ExitChain() {
    if (pe_->HasTLS() && !mapRep_.tlsCallbacks.empty()) {
        PhaseTls(0);      // DLL_PROCESS_DETACH — gerçek Windows çıkış sırası
        rep_.AddPhase("K10 TLS-DETACH", true,
                      std::to_string(rep_.tlsCallbacksDetachRun) + " callback kostu");
    }
}

void SimProcess::PhaseExit(const std::string& reason) {
    (void)reason;
}

// ---------------------------------------------------------------------------
// ana akış
// ---------------------------------------------------------------------------
SimReport SimProcess::Run() {
    rep_ = SimReport{};
    if (!PhaseKernel()) {
        rep_.ok = false;
        return rep_;
    }
    if (!PhaseLoader()) {
        rep_.ok = false;
        return rep_;
    }

    // K7: TLS ATTACH (EP'den önce — Windows'un gerçek sırası)
    if (!PhaseTls(1)) {
        rep_.ok = true;                    // kısmi sonuç yine kanıt
        goto finish;
    }

    if (!PhaseRun()) goto finish;

    ExitChain();

finish:
    // istatistikler
    rep_.ok = !rep_.error.empty() ? false : true;
    rep_.stopReason = lastStopReason_.empty() ? "EXIT" : lastStopReason_;
    rep_.exitCode = exitCode_;
    rep_.instructions = emu_ ? emu_->Executed() : 0;
    rep_.apiCalls = emu_ ? emu_->Shim().Calls().size() : 0;
    rep_.apiUnknown = emu_ ? emu_->Shim().unknownCount() : 0;
    rep_.threadsCreated = sched_ ? sched_->All().size() : 1;
    rep_.threadsExited = sched_ ? sched_->TerminatedCount() : 0;
    rep_.handlesLive = ht_ ? ht_->Count() : 0;
    rep_.vmmRegions = vmm_ ? vmm_->LiveRegions() : 0;
    rep_.filesOpened = vfs_ ? vfs_->FilesOpened() : 0;
    rep_.sockets = wsock_ ? wsock_->Sockets() : 0;
    if (tracer_) {
        rep_.branches = tracer_->Branches();
        rep_.branchesTaken = tracer_->BranchesTaken();
        rep_.distinctAddrs = tracer_->DistinctAddrs();
        rep_.instructions = tracer_->Insns() ? tracer_->Insns() : rep_.instructions;
    }
    rep_.console = vfs_ ? vfs_->ConsoleCapture() : "";

    // son API çağrıları (teşhis kuyruğu)
    if (emu_) {
        auto& calls = emu_->Shim().Calls();
        size_t from = calls.size() > 40 ? calls.size() - 40 : 0;
        for (size_t i = from; i < calls.size(); i++) {
            char b[176];
            snprintf(b, sizeof b, "%s.%s -> 0x%llx (cagiran 0x%llx) %s",
                     calls[i].dll.c_str(), calls[i].func.c_str(),
                     (unsigned long long)calls[i].ret,
                     (unsigned long long)calls[i].caller,
                     calls[i].note.c_str());
            rep_.apiTail.push_back(b);
        }
    }
    if (tracer_) tracer_->Finish(rep_.stopReason, exitCode_, rep_.instructions,
                                 rep_.apiCalls);
    return rep_;
}

// ---------------------------------------------------------------------------
// simApi: OS katmanı dağıtıcı
// ---------------------------------------------------------------------------
void SimProcess::LogApiEvent(Emulator::ApiRoute& r, const std::string& note) {
    if (tracer_)
        tracer_->OnApi(r.dll, r.func, r.args, r.retVal, r.retAddr, note);
    char b[192];
    snprintf(b, sizeof b, "%s.%s %s", r.dll.c_str(), r.func.c_str(), note.c_str());
}

void SimProcess::OnApi(Emulator::ApiRoute& r) {
    bool handled = false;
    if (ApiWinsock(r)) handled = true;
    else if (ApiKernel(r)) handled = true;
    else if (ApiCrt(r)) handled = true;

    if (handled) {
        r.handled = true;
    }
    // stok shim'e gidecekler: izde "(stok)" notuyla kaydolur (ret bilinmiyor)
    else if (tracer_) {
        tracer_->OnApi(r.dll, r.func, r.args, 0, r.retAddr, "(stok shim)");
    }
}

// ---------------------------------------------------------------------------
// kernel32/ntdll sim API'leri
// ---------------------------------------------------------------------------
bool SimProcess::ApiKernel(Emulator::ApiRoute& r) {
    const std::string f = ToLower(r.func);
    const bool is64 = (emu_->GetArch() == Arch::X86_64);
    std::string note;

    // ---- process/thread yaşam döngüsü ----
    if (f == "exitprocess") {
        exitCode_ = r.args[0] & 0xFFFFFFFF;
        exitRequested_ = true;
        r.retVal = 0;
        r.stop = true;
        r.cleanupBytes = is64 ? 0 : 4;
        note = "code=" + std::to_string((u32)exitCode_) + " — K10 cikis zinciri";
    }
    else if (f == "exitthread") {
        threadExitRequest_ = true;
        if (sched_->Current()) {
            sched_->Current()->exitCode = (int)(r.args[0] & 0xFFFFFFFF);
            if (sched_->Current()->selfObj) {
                sched_->Current()->selfObj->exitCode = (int)(r.args[0] & 0xFFFFFFFF);
                sched_->Current()->selfObj->threadExited = true;
            }
        }
        r.retVal = 0;
        r.yieldThread = true;    // koşu durur; döngü thread'i ölü işaretler
        r.cleanupBytes = is64 ? 0 : 4;
        note = "thread cikis";
    }
    else if (f == "createthread" || f == "createthreadex") {
        // x64: rcx=attr, rdx=stackSize, r8=start, r9=param (5. arg yığında)
        u64 startAddr = (f == "createthread") ? r.args[2] : r.args[3];
        u64 param = (f == "createthread") ? r.args[3] : r.args[4];
        if (f == "createthreadex") {
            // CreateThreadEx: rcx=attr,rdx=stackSize,r8=start,r9=param; 5. = flags
            startAddr = r.args[2];
            param = r.args[3];
        }
        if (sched_->All().size() >= cfg_.maxThreads) {
            r.retVal = 0;
            note = "thread limiti (" + std::to_string(cfg_.maxThreads) + ")";
        } else {
            auto obj = std::make_shared<KernelObject>();
            obj->type = ObjType::Thread;
            u32 tid = ++nextTid_;
            obj->tid = tid;
            obj->name = "Thread-" + std::to_string(tid);
            u64 handle = ht_->Create(obj);
            u64 stackSz = r.args[1] ? r.args[1] : 0;
            ThreadCtx* t = sched_->NewThread(startAddr, param, (size_t)stackSz,
                                             tid, obj);
            if (t) {
                pebteb_->SetupTlsForTeb(t->teb);
                // thread TEB'ini doldur (PebTebBuilder::BuildThreadTeb)
                // NOT: BuildThreadTeb sabit alana yazar; NewThread kendi
                // TEB sayfasını ayırdı — alanlar burada elle dolduruldu
                sched_->PushReady(t);
                r.retVal = handle;
                note = "start=0x" + ToHex(startAddr) + " param=0x" +
                       ToHex(param) + " tid=" + std::to_string(tid) +
                       " (Ready kuyrugunda)";
            } else {
                ht_->Close(handle);
                r.retVal = 0;
                note = "thread olusturulamadi";
            }
        }
        r.cleanupBytes = is64 ? 0 : 24;
    }
    else if (f == "terminatethread") {
        auto obj = ht_->Get(r.args[0]);
        if (obj && obj->type == ObjType::Thread) {
            for (auto* t : sched_->All())
                if (t->tid == obj->tid) { t->exited = true; t->state = ThreadCtx::State::Terminated; }
            r.retVal = 1;
            note = obj->name + " sonlandirildi";
        } else { r.retVal = 0; note = "gecersiz handle"; }
        r.cleanupBytes = is64 ? 0 : 8;
    }
    else if (f == "resumethread" || f == "suspendthread") {
        r.retVal = 0;   // askı sayacı 0 (kooperatif modelde anında hazır)
        note = f;
        r.cleanupBytes = is64 ? 0 : 4;
    }
    else if (f == "getexitcodethread") {
        auto obj = ht_->Get(r.args[0]);
        u32 code = 259;    // STILL_ACTIVE
        if (obj && obj->type == ObjType::Thread) {
            if (obj->threadExited) code = (u32)obj->exitCode;
            note = obj->name;
        }
        if (r.args[1]) emu_->WriteMem(r.args[1], (u8*)&code, 4);
        r.retVal = 1;
        r.cleanupBytes = is64 ? 0 : 8;
    }
    else if (f == "getcurrentthreadid") {
        r.retVal = sched_->Current() ? sched_->Current()->tid : cfg_.firstTid;
        note = "tid=" + std::to_string((u32)r.retVal);
    }
    else if (f == "getcurrentprocessid") {
        r.retVal = cfg_.fakePid;
        note = "pid";
    }
    else if (f == "getcurrentthread") {
        r.retVal = HandleTable::kPseudoCurrentThread;
    }
    else if (f == "getcurrentprocess") {
        r.retVal = HandleTable::kPseudoCurrentProcess;
    }
    // ---- bekleme / uyku ----
    else if (f == "sleep") {
        u64 ms = r.args[0];
        sched_->AdvanceTick(ms);
        note = "sanal saat +" + std::to_string(ms) + "ms (tick=" +
               std::to_string(sched_->Tick()) + ")";
        if (sched_->HasReady()) {
            // başka hazır thread var → kooperatif geçiş
            if (sched_->Current()) {
                sched_->Current()->state = ThreadCtx::State::Ready;
                sched_->PushReady(sched_->Current());
            }
            r.yieldThread = true;
        }
        r.retVal = 0;
        r.cleanupBytes = is64 ? 0 : 4;
    }
    else if (f == "waitforsingleobject" || f == "waitforsingleobjectex") {
        u64 h = r.args[0];
        u64 ms = (f == "waitforsingleobject") ? r.args[1] : r.args[2];
        auto obj = ht_->Get(h);
        bool signal = false;
        if (obj) {
            switch (obj->type) {
                case ObjType::Event:
                    signal = obj->signaled;
                    if (signal && !obj->manualReset) obj->signaled = false;
                    break;
                case ObjType::Thread:
                    signal = obj->threadExited;
                    break;
                case ObjType::Mutex:
                    if (obj->ownerTid == 0 ||
                        (sched_->Current() && obj->ownerTid == sched_->Current()->tid)) {
                        obj->ownerTid = sched_->Current() ? sched_->Current()->tid : 0;
                        obj->recursion++;
                        signal = true;
                    } else signal = false;
                    break;
                default:
                    signal = obj->signaled;
            }
        }
        if (signal) {
            r.retVal = 0;    // WAIT_OBJECT_0
            note = obj ? (obj->name + " sinyalde") : "pseudo";
        } else if (ms == 0) {
            r.retVal = 0x102;    // WAIT_TIMEOUT
            note = "zaman asimi (0ms)";
        } else {
            // bekle: yield + uyanma kaydı
            ThreadCtx* cur = sched_->Current();
            if (cur) {
                cur->waitHandle = h;
                cur->wakeAtTick = (ms == 0xFFFFFFFFull) ? 0 : sched_->Tick() + ms;
                cur->state = ThreadCtx::State::Waiting;
            }
            r.retVal = 0;    // dönüş değeri uyanınca yazılır (MVP: 0)
            r.yieldThread = true;
            note = "bekleme: " + (obj ? obj->name : "?") + " " +
                   (ms == 0xFFFFFFFFull ? "suresiz" : std::to_string(ms) + "ms");
        }
        r.cleanupBytes = is64 ? 0 : 8;
    }
    else if (f == "setevent" || f == "resetevent") {
        auto obj = ht_->Get(r.args[0]);
        if (obj && (obj->type == ObjType::Event || obj->type == ObjType::Mutex)) {
            obj->signaled = (f == "setevent");
            if (obj->signaled) {
                // bekleyenleri uyandır
                for (auto* t : sched_->All()) {
                    if (t->state == ThreadCtx::State::Waiting &&
                        t->waitHandle == r.args[0]) {
                        t->state = ThreadCtx::State::Ready;
                        t->waitHandle = 0;
                        t->wakeAtTick = 0;
                        sched_->PushReady(t);
                    }
                }
            }
            r.retVal = 1;
            note = obj->name + (obj->signaled ? " SET" : " RESET");
        } else { r.retVal = 0; note = "gecersiz handle"; }
        r.cleanupBytes = is64 ? 0 : 4;
    }
    else if (f == "createeventa" || f == "createeventw" ||
             f == "createmutexa" || f == "createmutexw") {
        bool isMutex = (f.find("mutex") != std::string::npos);
        bool manual = r.args[0] != 0;
        bool initSig = r.args[1] != 0;
        std::string name = ReadStrA(r.args[2]);
        if (f.back() == 'w') name = ReadStrW(r.args[2]);
        auto obj = std::make_shared<KernelObject>();
        obj->type = isMutex ? ObjType::Mutex : ObjType::Event;
        obj->name = name.empty() ? (isMutex ? "Mutex" : "Event") : name;
        obj->manualReset = manual;
        obj->signaled = initSig;
        if (isMutex && initSig) obj->ownerTid = cfg_.firstTid;
        r.retVal = ht_->Create(obj);
        note = obj->name + (initSig ? " (isaretli)" : "");
        r.cleanupBytes = is64 ? 0 : 16;
    }
    else if (f == "releasemutex") {
        auto obj = ht_->Get(r.args[0]);
        r.retVal = 0;
        if (obj && obj->type == ObjType::Mutex) {
            if (obj->recursion > 1) obj->recursion--;
            else { obj->ownerTid = 0; obj->signaled = true; }
            r.retVal = 1;
            note = obj->name;
        }
        r.cleanupBytes = is64 ? 0 : 4;
    }
    // ---- bellek (VMM) ----
    else if (f == "virtualalloc" || f == "virtualallocex") {
        u64 addr = r.args[0];
        u64 size = r.args[1];
        // x64 VirtualAlloc: rcx=addr, rdx=size, r8=type, r9=prot
        u32 type = (u32)(f == "virtualalloc" ? r.args[2] : r.args[3]);
        u32 prot = (u32)(f == "virtualalloc" ? r.args[3] : r.args[4]);
        u64 va = vmm_->Alloc(addr, size, type ? type : kMemCommit, prot);
        r.retVal = va;
        note = "addr=" + ToHex(addr) + " size=0x" + ToHex(size) +
               " type=0x" + ToHex(type) + " prot=" + VMM::ProtName(prot) +
               " -> 0x" + ToHex(va);
        r.cleanupBytes = is64 ? 0 : 16;
    }
    else if (f == "virtualfree") {
        bool ok = vmm_->Free(r.args[0], r.args[1], (u32)r.args[2]);
        r.retVal = ok ? 1 : 0;
        note = "0x" + ToHex(r.args[0]) + " type=0x" + ToHex(r.args[2]) +
               (ok ? " (bolge kapatildi)" : " (bolge yok)");
        r.cleanupBytes = is64 ? 0 : 12;
    }
    else if (f == "virtualprotect" || f == "virtualprotectex") {
        u64 oldProt = 0;
        u64 oldVa = r.args[3];
        bool ok = vmm_->Protect(r.args[0], r.args[1], (u32)r.args[2], oldProt);
        if (ok && oldVa) {
            u32 old32 = (u32)oldProt;
            emu_->WriteMem(oldVa, (u8*)&old32, 4);
        }
        r.retVal = ok ? 1 : 0;
        note = std::string("prot=") + VMM::ProtName((u32)r.args[2]);
        r.cleanupBytes = is64 ? 0 : 16;
    }
    else if (f == "virtualquery") {
        bool ok = vmm_->Query(r.args[0], r.args[1], (u32)(is64 ? 8 : 4));
        r.retVal = is64 ? 48 : 28;   // dönen yapı boyu
        note = ok ? "MBI yazildi" : "bolge yok (MEM_FREE)";
        r.cleanupBytes = is64 ? 0 : 12;
    }
    // ---- dosya sistemi (VFS + ULTRA) ----
    else if (f == "getstdhandle") {
        i32 which = (i32)r.args[0];
        switch (which) {
            case -10: r.retVal = stdIn_;  note = "STD_INPUT";  break;
            case -11: r.retVal = stdOut_; note = "STD_OUTPUT"; break;
            case -12: r.retVal = stdErr_; note = "STD_ERROR";  break;
            default:  r.retVal = 0; note = "bilinmeyen";       break;
        }
        r.cleanupBytes = is64 ? 0 : 4;
    }
    else if (f == "createfilea" || f == "createfilew") {
        std::string path = (f.back() == 'a') ? ReadStrA(r.args[0]) : ReadStrW(r.args[0]);
        // x64 CreateFileA: rcx=path, rdx=access, r8=share, r9=lpSecurityAttributes
        //   → 5. arg (dwCreationDisposition) yığında: [rsp+0x28] (shadow space sonrası)
        // x86: [esp+4]=path... 5. arg = [esp+20]
        u32 disp = 3;    // OPEN_EXISTING varsayılan
        if (is64) {
            u64 v5 = 0;
            if (emu_->ReadMem(r.rsp + 0x28, (u8*)&v5, 8)) disp = (u32)v5;
        } else {
            u32 v5 = 0;
            if (emu_->ReadMem(r.rsp + 20, (u8*)&v5, 4)) disp = v5;
        }
        u64 h = vfs_->CreateFile(path, (u32)r.args[1], (u32)r.args[2], disp, *ht_, note);
        r.retVal = h ? h : (u64)-1;   // INVALID_HANDLE_VALUE
        r.cleanupBytes = is64 ? 0 : 28;
    }
    else if (f == "readfile" || f == "readfileex") {
        u64 h = r.args[0], buf = r.args[1], toRead = (u32)r.args[2],
            readVa = r.args[3];
        auto obj = ht_->Get(h);
        u64 outRead = 0;
        bool ok = false;
        if (obj && obj->type == ObjType::File)
            ok = vfs_->ReadFile(obj, buf, (u32)toRead, readVa, *emu_, outRead, note);
        else if (obj && obj->type == ObjType::StdinStream)
            ok = vfs_->ReadStdin(buf, (u32)toRead, readVa, *emu_, outRead, note);
        else note = "gecersiz handle";
        r.retVal = ok ? 1 : 0;
        r.cleanupBytes = is64 ? 0 : 20;
    }
    else if (f == "writefile" || f == "writefileex") {
        u64 h = r.args[0], buf = r.args[1], toWrite = (u32)r.args[2],
            writtenVa = r.args[3];
        auto obj = ht_->Get(h);
        u64 outW = 0;
        bool ok = false;
        if (obj && obj->type == ObjType::File)
            ok = vfs_->WriteFile(obj, buf, (u32)toWrite, writtenVa, *emu_, outW, note);
        else if (obj && obj->type == ObjType::Console) {
            if (obj->stdKind == 2) ok = vfs_->WriteStderr(buf, (u32)toWrite, *emu_, note);
            else ok = vfs_->WriteStdout(buf, (u32)toWrite, *emu_, note);
            if (writtenVa) { u32 w32 = (u32)toWrite; emu_->WriteMem(writtenVa, (u8*)&w32, 4); }
            outW = toWrite;
        } else note = "gecersiz handle";
        r.retVal = ok ? 1 : 0;
        r.cleanupBytes = is64 ? 0 : 20;
    }
    else if (f == "closehandle") {
        auto obj = ht_->Get(r.args[0]);
        if (obj) {
            if (obj->type == ObjType::File) vfs_->CloseFile(obj);
            if (obj->type == ObjType::Socket) wsock_->CloseSocket(r.args[0], note);
            note = obj->name + " kapandi";
        }
        r.retVal = ht_->Close(r.args[0]) ? 1 : 0;
        r.cleanupBytes = is64 ? 0 : 4;
    }
    else if (f == "setfilepointer" || f == "setfilepointerex") {
        auto obj = ht_->Get(r.args[0]);
        u64 newPos = 0;
        bool ok = vfs_->SetFilePointer(obj, (i64)r.args[1], (u32)r.args[2], newPos, note);
        if (ok && f == "setfilepointerex" && r.args[3])
            emu_->WriteMem(r.args[3], (u8*)&newPos, 8);
        r.retVal = (f == "setfilepointer") ? (u64)(u32)newPos : (ok ? 1 : 0);
        r.cleanupBytes = is64 ? 0 : 16;
    }
    else if (f == "getfilesize" || f == "getfilesizeex") {
        auto obj = ht_->Get(r.args[0]);
        u64 sz = 0;
        bool ok = vfs_->GetFileSize(obj, sz);
        if (ok && f == "getfilesizeex" && r.args[1])
            emu_->WriteMem(r.args[1], (u8*)&sz, 8);
        r.retVal = (f == "getfilesize") ? (u64)(u32)sz : (ok ? 1 : 0);
        note = std::to_string(sz) + " bayt";
        r.cleanupBytes = is64 ? 0 : 8;
    }
    else if (f == "flushfilebuffers") {
        auto obj = ht_->Get(r.args[0]);
        vfs_->Flush(obj);
        r.retVal = 1;
        r.cleanupBytes = is64 ? 0 : 4;
    }
    else if (f == "deletefilea" || f == "deletefilew") {
        std::string path = (f.back() == 'a') ? ReadStrA(r.args[0]) : ReadStrW(r.args[0]);
        bool ok = vfs_->DeleteFile(path, note);
        r.retVal = ok ? 1 : 0;
        r.cleanupBytes = is64 ? 0 : 4;
    }
    else if (f == "createdirectorya" || f == "createdirectoryw") {
        std::string path = (f.back() == 'a') ? ReadStrA(r.args[0]) : ReadStrW(r.args[0]);
        vfs_->CreateDir(path, note);
        r.retVal = 1;
        r.cleanupBytes = is64 ? 0 : 8;
    }
    else if (f == "getfileattributesa" || f == "getfileattributesw") {
        std::string path = (f.back() == 'a') ? ReadStrA(r.args[0]) : ReadStrW(r.args[0]);
        // tek arg: dönüş değerinde öznitelikler (VALID değilse 0xFFFFFFFF)
        u64 attrsVa = 0;
        bool ok = vfs_->GetAttrs(path, attrsVa, *emu_, note);
        if (!ok) {
            r.retVal = 0xFFFFFFFF;    // INVALID_FILE_ATTRIBUTES
        } else {
            // doğrudan dönüşte de mümkün — GETFILEATTRIBUTESEX değil
            r.retVal = 0x80;
        }
        r.cleanupBytes = is64 ? 0 : 4;
    }
    // ---- hata kodları ----
    else if (f == "getlasterror") {
        r.retVal = lastErr_;
        note = "err=" + std::to_string(lastErr_);
    }
    else if (f == "setlasterror") {
        lastErr_ = (u32)r.args[0];
        // TEB'e de yaz (birebir: GetLastError TEB+0x68'den okur)
        if (sched_->Current()) {
            u32 e = (u32)r.args[0];
            emu_->WriteMem(sched_->Current()->teb + (is64 ? 0x68 : 0x34), (u8*)&e, 4);
        }
        r.retVal = 0;
        r.cleanupBytes = is64 ? 0 : 4;
    }
    else if (f == "gettickcount" || f == "gettickcount64") {
        r.retVal = cfg_.fakeTick + sched_->Tick();
        note = "tick (deterministik)";
    }
    else if (f == "getasynckeystate") {
        u64 in = cfg_.NextInput(0);
        r.retVal = in ? 0x8001ull : 0;    // en yüksek bit + LSB (basıldı)
        note = "vkey=" + std::to_string((u32)r.args[0]) + " girdi=" + ToHex(in);
        r.cleanupBytes = is64 ? 0 : 4;
    }
    else {
        return false;    // stok shim'e bırak
    }

    LogApiEvent(r, note);
    return true;
}

// ---------------------------------------------------------------------------
// ws2_32 sim API'leri
// ---------------------------------------------------------------------------
bool SimProcess::ApiWinsock(Emulator::ApiRoute& r) {
    const std::string f = ToLower(r.func);
    const bool is64 = (emu_->GetArch() == Arch::X86_64);
    std::string note;
    bool isWin = (r.dll.find("ws2_32") != std::string::npos ||
                  r.dll.find("wsock32") != std::string::npos);

    // Winsock ailesi yalnız ws2_32/wsock32 modülünden; ama CRT bazen
    // GetProcAddress ile bulup kendi modülünden çağırır → isim eşleşmesi yeter
    if (!isWin) {
        // isim bazlı da yakala (GetProcAddress yolu)
        if (f != "wsastartup" && f != "wsacleanup" && f != "wsagetlasterror" &&
            f != "socket" && f != "connect" && f != "send" && f != "recv" &&
            f != "closesocket" && f != "inet_addr" && f != "htons" &&
            f != "htonl" && f != "ntohs" && f != "ntohl" && f != "ioctlsocket" &&
            f != "select" && f != "wsasocket")
            return false;
    }

    if (f == "wsastartup") {
        r.retVal = wsock_->WSAStartup((u16)r.args[0], r.args[1], *emu_, note);
        r.cleanupBytes = is64 ? 0 : 8;
    }
    else if (f == "wsacleanup") {
        r.retVal = wsock_->WSACleanup(note);
    }
    else if (f == "socket" || f == "wsasocket") {
        r.retVal = wsock_->Socket((u32)r.args[0], (u32)r.args[1], (u32)r.args[2],
                                  *emu_, note);
        r.cleanupBytes = is64 ? 0 : 12;
    }
    else if (f == "connect") {
        r.retVal = wsock_->Connect(r.args[0], r.args[1], (u32)r.args[2], *emu_, note);
        r.cleanupBytes = is64 ? 0 : 12;
    }
    else if (f == "send") {
        r.retVal = wsock_->Send(r.args[0], r.args[1], (u32)r.args[2], (u32)r.args[3],
                                *emu_, note);
        r.cleanupBytes = is64 ? 0 : 16;
    }
    else if (f == "recv") {
        r.retVal = wsock_->Recv(r.args[0], r.args[1], (u32)r.args[2], (u32)r.args[3],
                                *emu_, note);
        r.cleanupBytes = is64 ? 0 : 16;
    }
    else if (f == "closesocket") {
        r.retVal = wsock_->CloseSocket(r.args[0], note);
        r.cleanupBytes = is64 ? 0 : 4;
    }
    else if (f == "wsagetlasterror") {
        r.retVal = wsock_->GetLastErr();
        note = "wsaerr=" + std::to_string((u32)r.retVal);
    }
    else if (f == "inet_addr" || f == "inet_pton") {
        // args[0] = IP string İŞARETÇİSİ — oku, "a.b.c.d" çöz, ağ-bayt-değerini döndür
        // (inet_addr("127.0.0.1") == 0x0100007F — LE yazımda 7F 00 00 01)
        std::string ip = ReadStrA(r.args[0]);
        u32 out = 0;
        unsigned a = 0, b = 0, c = 0, d = 0;
        if (sscanf(ip.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) == 4 &&
            a < 256 && b < 256 && c < 256 && d < 256) {
            out = (u32)d << 24 | (u32)c << 16 | (u32)b << 8 | (u32)a;
            note = ip + " -> 0x" + ToHex(out, 8);
        } else {
            note = "cozulemedi: " + ip;
            r.retVal = (u64)-1;   // INADDR_NONE
            r.cleanupBytes = is64 ? 0 : 4;
            LogApiEvent(r, note);
            return true;
        }
        r.retVal = out;
        r.cleanupBytes = is64 ? 0 : 4;
    }
    else if (f == "htons" || f == "htonl") {
        u64 v = r.args[0];
        r.retVal = (f == "htons") ? wsock_->Htons((u16)v)
                                  : (u64)(((v & 0xFF) << 24) | ((v & 0xFF00) << 8) |
                                          ((v >> 8) & 0xFF00) | (v >> 24));
        r.cleanupBytes = is64 ? 0 : 4;
    }
    else if (f == "ntohs" || f == "ntohl") {
        r.retVal = wsock_->Htons((u16)r.args[0]);
        r.cleanupBytes = is64 ? 0 : 4;
    }
    else if (f == "ioctlsocket") {
        r.retVal = 0;
        note = "FIONBIO kabul (kooperatif)";
        r.cleanupBytes = is64 ? 0 : 12;
    }
    else if (f == "select") {
        r.retVal = 0;   // hazır yok (MVP — istemci bloklamalı recv kullanır)
        note = "select=0";
        r.cleanupBytes = is64 ? 0 : 20;
    }
    else return false;

    LogApiEvent(r, note);
    return true;
}

// ---------------------------------------------------------------------------
// CRT (msvcrt/ucrtbase) — printf ailesi: konsola akar (capture + ekran)
// ---------------------------------------------------------------------------
bool SimProcess::ApiCrt(Emulator::ApiRoute& r) {
    const std::string f = ToLower(r.func);
    const bool is64 = (emu_->GetArch() == Arch::X86_64);
    if (r.dll.find("msvcrt") == std::string::npos &&
        r.dll.find("ucrtbase") == std::string::npos &&
        r.dll.find("api-ms-win-crt") == std::string::npos)
        return false;

    std::string note;
    if (f == "printf" || f == "_printf" || f == "printf_l") {
        std::string fmt = ReadStrA(r.args[0]);
        // değişkenler: rdx, r8, r9 + yığın [rsp+0x28]... (shadow space sonrası)
        u64 vargs[8] = {};
        vargs[0] = r.args[1];
        vargs[1] = r.args[2];
        vargs[2] = r.args[3];
        for (int i = 3; i < 8; i++) {
            u64 v = 0;
            emu_->ReadMem(r.rsp + 0x28 + (size_t)(i - 3) * 8, (u8*)&v, 8);
            vargs[i] = v;
        }
        // biçim çöz (alt küme: %s %d %u %x %c %p %zu %lld %% \n)
        std::string out;
        int vi = 0;
        for (size_t i = 0; i < fmt.size(); i++) {
            char c = fmt[i];
            if (c != '%') { out.push_back(c); continue; }
            i++;
            if (i >= fmt.size()) break;
            char k = fmt[i];
            // uzunluk niteleyicilerini atla (l, ll, z)
            while (k == 'l' || k == 'z' || k == 'h') { i++; k = i < fmt.size() ? fmt[i] : 0; }
            char b[48];
            u64 v = (vi < 8) ? vargs[vi] : 0;
            switch (k) {
                case '%': out.push_back('%'); break;
                case 'd': case 'i':
                    snprintf(b, sizeof b, "%lld", (long long)(i64)v); out += b; vi++; break;
                case 'u':
                    snprintf(b, sizeof b, "%llu", (unsigned long long)v); out += b; vi++; break;
                case 'x':
                    snprintf(b, sizeof b, "%llx", (unsigned long long)v); out += b; vi++; break;
                case 'X':
                    snprintf(b, sizeof b, "%llX", (unsigned long long)v); out += b; vi++; break;
                case 'p':
                    snprintf(b, sizeof b, "0x%llx", (unsigned long long)v); out += b; vi++; break;
                case 'c':
                    out.push_back((char)(v & 0xFF)); vi++; break;
                case 's': {
                    std::string s = ReadStrA(v);
                    out += s;
                    vi++;
                    break;
                }
                default: out.push_back('%'); out.push_back(k); break;
            }
        }
        if (!out.empty()) {
            std::vector<u8> bytes(out.begin(), out.end());
            emuWriteConsole(bytes);
        }
        r.retVal = out.size();
        note = "printf (" + std::to_string(out.size()) + " karakter)";
    }
    else if (f == "puts" || f == "_puts" || f == "puts_s") {
        std::string s = ReadStrA(r.args[0]);
        s.push_back('\n');
        emuWriteConsole(std::vector<u8>(s.begin(), s.end()));
        r.retVal = s.size() - 1;
        note = "puts";
    }
    else if (f == "putchar" || f == "_putchar" || f == "_putwc") {
        char c = (char)(r.args[0] & 0xFF);
        emuWriteConsole({(u8)c});
        r.retVal = (u8)c;
        note = "putchar";
    }
    else if (f == "__report_gsfailure" || f == "_invalid_parameter_noinfo" ||
             f == "_purecall") {
        r.retVal = 0;
        note = "CRT kesin hata (yoksayildi)";
    }
    // ---- v4: mingw CRT DLL/EXE başlangıç yolundaki msvcrt parçası ----
    // DllMainCRTStartup: __iob_func/vfprintf/fwrite (hata baskısı) + abort
    else if (f == "__iob_func" || f == "__acrt_iob_func" || f == "__p__iob") {
        // sahte stdio dizisi: [stdin, stdout, stderr] — CRT buna yazar/okur
        if (!crtIob_) {
            crtIob_ = emu_->AllocHeap(256);
            u8 z[256] = {};
            emu_->WriteMem(crtIob_, z, sizeof z);
        }
        r.retVal = crtIob_;
        note = "sahte stdio dizisi (stdin/stdout/stderr)";
    }
    else if (f == "vfprintf" || f == "fprintf" || f == "vprintf" ||
             f == "_vfprintf" || f == "__stdio_common_vfprintf") {
        // akışa formatlı yazı: fmt'i (args[1] veya args[0]) best-effort bas
        u64 fmtVa = (f == "vfprintf" || f == "fprintf") ? r.args[1] : r.args[0];
        if (f == "__stdio_common_vfprintf") fmtVa = r.args[3];
        std::string msg = fmtVa ? ReadStrA(fmtVa, 512) : "";
        if (!msg.empty() && msg.find("Assertion") != std::string::npos) {
            note = "CRT onaylama hatasi baskisi";
            // onaylama iletisini gör (açılmadan teşhis)
            std::vector<u8> b(msg.begin(), msg.end());
            emuWriteConsole(b);
        } else {
            note = "fmt yazimi (yutuldu)";
        }
        r.retVal = msg.size();
    }
    else if (f == "fwrite") {
        // fwrite(ptr, size, nmemb, stream): veriyi oku → konsol (best effort)
        if (r.args[0] && r.args[1] && (size_t)(r.args[1] * r.args[2]) < 4096) {
            size_t total = (size_t)(r.args[1] * r.args[2]);
            std::vector<u8> b(total);
            if (emu_->ReadMem(r.args[0], b.data(), total)) {
                // yalnızca yazdırılabilir metin akıtsın (çöp akıtma)
                bool printable = true;
                for (u8 c : b) if (c && (c < 9 || c > 126)) { printable = false; break; }
                if (printable) emuWriteConsole(b);
            }
        }
        r.retVal = r.args[2];
        note = "fwrite → konsol (best effort)";
    }
    else if (f == "abort" || f == "_abort" || f == "exit" || f == "_exit" ||
             f == "_exit" || f == "quick_exit") {
        // CRT ölümcül yolu: süreç ölmeli (yoksa sonsuz onaylama döngüsü)
        exitCode_ = 3;
        exitRequested_ = true;
        r.retVal = 0;
        r.stop = true;
        note = "CRT abort/exit — K10 cikis zinciri";
    }
    else return false;

    // printf/puts cdecl → temizlik 0
    r.cleanupBytes = 0;
    (void)is64;
    LogApiEvent(r, note);
    return true;
}

// ---------------------------------------------------------------------------
// konsol yazma (printf/puts için): yakalama + ekrana
// ---------------------------------------------------------------------------
void SimProcess::emuWriteConsole(const std::vector<u8>& bytes) {
    vfs_->AppendConsole(bytes);
}

} // namespace gt
