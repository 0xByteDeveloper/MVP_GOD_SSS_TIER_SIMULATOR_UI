// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/process.h
//  SimProcess: Windows process yaşam döngüsünün TAM benzetimi (K0..K10):
//
//   [K0-2] kernel: PE map (mapper), emulator kurulumu, handle tablosu,
//          ana thread (yığın + TEB + PEB alanları)   ← handle/thread ÖNCE
//   [K4-6] loader: tam PEB/TEB/Ldr modül zinciri, ProcessParameters,
//          TLS index + slot dizisi                    ← EP'den ÖNCE
//   [K7]   TLS callback'ler (Reason=DLL_PROCESS_ATTACH) ← EP'den ÖNCE koşar
//   [K8-9] EP (CRT-init → WinMain...) + kooperatif thread zamanlayıcı;
//          CreateThread'ler kendi TEB/yığınıyla koşar; Sleep/Wait gerçek
//          bekleme semantiğiyle (sanal saat) yönetilir
//   [K10]  çıkış: ExitProcess / EP-ret → TLS DETACH callback'ler → rapor
//
//  ULTRA MOD: policy.netReal/fileReal + confirm — etkiler UltraPolicy.effects
//  listesine yazılır (dry-run raporu) ve ULTRA'da GERÇEKLEŞİR.
// ============================================================================
#pragma once
#include "sim/simtypes.h"
#include "sim/handles.h"
#include "sim/vmm.h"
#include "sim/vfs.h"
#include "sim/pebteb.h"
#include "sim/scheduler.h"
#include "sim/winsock.h"
#include "sim/trace2.h"
#include "format/pe.h"
#include "format/image.h"
#include "mapper/mapper.h"
#include "emulate/emulator.h"
#include <memory>
#include <string>

namespace gt {

class SimProcess {
public:
    SimProcess(const std::string& exePath, SimConfig cfg);
    ~SimProcess();

    // tam zincir: K0..K10 — rapor döner
    SimReport Run();

    // erişimler (explore/main için)
    Emulator& emu() { return *emu_; }
    Scheduler& sched() { return *sched_; }
    FullTracer& tracer() { return *tracer_; }
    UltraPolicy& policy() { return cfg_.ultra; }    // ULTRA etki raporu
    const SimConfig& config() const { return cfg_; }
    SimReport& report() { return rep_; }
    // EXPLORE: dal kararı zorlayıcısı — Run()'dan ÖNCE verilir (tracer kurulurken bağlanır)
    void SetBranchDecider(std::function<bool(u64 site, bool natural)> f) {
        branchDecider_ = std::move(f);
    }
    // GOD MODE: durum latisi + dolaysız dal + API kancaları — Run()'dan ÖNCE
    // verilir; tracer kurulurken bağlanır (dosyaya yazmadan bellek içi toplama)
    void SetGodHooks(std::function<void(const GodSnap&)> sink,
                     std::function<void(const GodIndirect&)> ind,
                     std::function<void(const GodApiEvent&)> api) {
        godSink_ = std::move(sink);
        godIndirect_ = std::move(ind);
        godApi_ = std::move(api);
    }

private:
    // fazlar
    bool PhaseKernel();               // K0-K2
    bool PhaseLoader();               // K4-K6
    bool PhaseTls(u32 reason);        // K7 (1) / K10 (0)
    bool PhaseRun();                  // K8-K9: zamanlayıcı döngüsü
    void RunExportPhase();            // v4 K9b: DLL inject — DllMain sonrası export koşusu
    void PhaseExit(const std::string& reason);   // K10
    void ExitChain();                 // TLS DETACH + kapanış

    // simApi dağıtıcı (Emulator::DispatchApi önce buraya gelir)
    void OnApi(Emulator::ApiRoute& r);
    bool ApiKernel(Emulator::ApiRoute& r);
    bool ApiWinsock(Emulator::ApiRoute& r);
    bool ApiCrt(Emulator::ApiRoute& r);
    void LogApiEvent(Emulator::ApiRoute& r, const std::string& note); // iz + kuyruk

    // yardımcılar
    std::string ReadStrA(u64 va, size_t max = 4096) const;
    std::string ReadStrW(u64 va, size_t max = 2048) const;
    std::string ThreadState(ThreadCtx* t) const;
    void SetupStdHandles();
    u64  StartThreadRun(ThreadCtx* t);          // ilk koşu registleri kur → RIP
    void emuWriteConsole(const std::vector<u8>& bytes);   // printf/puts yolu

    // ---- durum ----
    std::string exePath_;
    SimConfig cfg_;
    std::unique_ptr<PE> pe_;
    Mapper mapper_;
    MappedImage img_;
    MapReport mapRep_;
    std::unique_ptr<Emulator> emu_;
    std::unique_ptr<HandleTable> ht_;
    std::unique_ptr<VMM> vmm_;
    std::unique_ptr<VirtualFS> vfs_;
    std::unique_ptr<PebTebBuilder> pebteb_;
    std::unique_ptr<Scheduler> sched_;
    std::unique_ptr<WinsockSim> wsock_;
    std::unique_ptr<FullTracer> tracer_;
    SimReport rep_;

    ThreadCtx* mainThread_ = nullptr;
    u64 stdIn_ = 0, stdOut_ = 0, stdErr_ = 0;    // std handle DEĞERLERİ
    bool exitRequested_ = false;
    bool threadExitRequest_ = false;
    u64 exitCode_ = 0;
    u32 nextTid_ = 0;
    u32 lastErr_ = 0;                            // GetLastError simülasyonu
    u64 crtIob_ = 0;                             // v4: sahte msvcrt stdio dizisi
    std::string lastStopReason_;
    std::function<bool(u64 site, bool natural)> branchDecider_;   // explore
    // god mode kancaları (tracer kurulurken bağlanır)
    std::function<void(const GodSnap&)> godSink_;
    std::function<void(const GodIndirect&)> godIndirect_;
    std::function<void(const GodApiEvent&)> godApi_;
};

} // namespace gt
