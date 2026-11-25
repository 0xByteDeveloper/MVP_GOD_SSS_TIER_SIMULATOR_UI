// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/pebteb.h
//  BİREBİR katman: gerçek NT yapı ofsetleriyle tam TEB/PEB kurulumu.
//
//  TEB (x64): 0x00 ExceptionList, 0x08 StackBase, 0x10 StackLimit, 0x30 Self,
//             0x40 ClientId.Pid, 0x48 ClientId.Tid, 0x58 TLS dizisi, 0x60 PEB,
//             0x68 LastError
//  TEB (x86): 0x00 ExceptionList, 0x04 StackBase, 0x08 StackLimit, 0x18 Self,
//             0x20 Pid, 0x24 Tid, 0x2C TLS dizisi, 0x30 PEB, 0x34 LastError
//  PEB (x64): 0x02 BeingDebugged, 0x10 ImageBase, 0x18 Ldr, 0x20 Params,
//             0x30 ProcessHeap, 0xBC NtGlobalFlag
//  PEB (x86): 0x02 BeingDebugged, 0x08 ImageBase, 0x0C Ldr, 0x10 Params,
//             0x18 ProcessHeap, 0x68 NtGlobalFlag
//
//  LDR: InLoadOrderModuleList zinciri — ntdll/kernel32/... sahte modüllerle.
//  PIE/gezici kod "PEB→Ldr→InLoadOrder→BaseDllName" tararken GERÇEKTEN
//  çalışır (kernel32 araması yapan packer/shellcode sınıfı).
// ============================================================================
#pragma once
#include "sim/simtypes.h"
#include "format/pe.h"
#include "emulate/emulator.h"
#include <string>
#include <vector>

namespace gt {

struct LdrModuleInfo {
    std::string name;       // "ntdll.dll"
    u64 fakeBase = 0;       // emülatörde ayrılan sahte görüntü
    u64 sizeOfImage = 0;
    u64 entryVa = 0;
};

class PebTebBuilder {
public:
    PebTebBuilder(Emulator& emu, const PE& pe, const SimConfig& cfg);

    // ana thread TEB/PEB'i: Emulator'un kendi TEB/PEB sayfaları kullanılır
    // (GS/FS base zaten oraya bağlı) — içerik GERÇEK ofsetlerle doldurulur.
    // Ayrıca: PEB_LDR_DATA + modül zinciri + ProcessParameters + Environment.
    bool Build(u64 mainStackBase, u64 mainStackLimit);

    // yeni thread için TEB sayfası kur (kendi yığını/kimliğiyle)
    u64 BuildThreadTeb(u64 stackBase, u64 stackLimit, u32 tid);

    // TLS: __tls_index=0 yazımı + TEB->ThreadLocalStoragePointer + slot[0]
    // = TLS şablonu kopyası (loader'ın gerçek davranışı)
    bool SetupTlsForTeb(u64 teb);

    const std::vector<LdrModuleInfo>& Modules() const { return modules_; }
    u64 Params() const { return params_; }
    u64 Ldr() const { return ldr_; }
    u64 ProcessHeapHandle() const { return processHeapHandle_; }
    std::string Dump() const;

private:
    u64 WriteUtf16Heap(const std::string& ascii);      // heap'e UTF-16LE yazar
    u64 WriteZeroBlock(size_t n);                      // sıfırlı heap bloğu
    void FillTebCommon(u64 teb, u64 stackBase, u64 stackLimit, u32 tid);
    Emulator& emu_;
    const PE& pe_;
    const SimConfig& cfg_;
    std::vector<LdrModuleInfo> modules_;
    u64 params_ = 0;
    u64 ldr_ = 0;
    u64 processHeapHandle_ = 0;
    bool is64_ = true;
};

} // namespace gt
