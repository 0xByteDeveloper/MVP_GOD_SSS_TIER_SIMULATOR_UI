// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/handles.h
//  HANDLE tablosu: "process halindeki handle'ları dizip oluşturma" katmanı.
//  Windows'taki gibi: HANDLE → kernel nesnesi (process/thread/file/event/
//  mutex/socket/...), referans sayımı, CloseHandle, pseudo-handle'lar
//  (GetCurrentProcess = -1, GetCurrentThread = -2).
// ============================================================================
#pragma once
#include "sim/simtypes.h"
#include <map>
#include <memory>
#include <string>

namespace gt {

enum class ObjType {
    Process, Thread, File, Event, Mutex, Semaphore, Socket,
    Console, StdinStream, RegKey, Module
};

inline const char* ObjTypeName(ObjType t) {
    switch (t) {
        case ObjType::Process:     return "Process";
        case ObjType::Thread:      return "Thread";
        case ObjType::File:        return "File";
        case ObjType::Event:       return "Event";
        case ObjType::Mutex:       return "Mutex";
        case ObjType::Semaphore:   return "Semaphore";
        case ObjType::Socket:      return "Socket";
        case ObjType::Console:     return "Console";
        case ObjType::StdinStream: return "Stdin";
        case ObjType::RegKey:      return "RegKey";
        case ObjType::Module:      return "Module";
    }
    return "?";
}

// Kernel-vari nesne — handle tablosunun arkasındaki "gerçeklik".
// (Windows kernel objeleri gibi tek tablo + tür alanı; C++ kalıtım karmaşası yok)
struct KernelObject {
    ObjType type = ObjType::Event;
    std::string name;              // dosya yolu / event adı / "socket:4"
    u64 id = 0;

    // --- Event / Mutex / Semaphore ---
    bool signaled = false;
    bool manualReset = false;
    u64 ownerTid = 0;              // mutex sahibi (thread id)
    u32 recursion = 0;             // mutex özyineleme sayacı
    u32 semCount = 0;
    u32 semMax = 0;
    u32 waiters = 0;               // bu nesneyi bekleyen thread sayısı

    // --- Socket ---
    int sockFd = -1;               // real mod: host fd; virtual: -1
    int sockDomain = 2, sockType = 1, sockProto = 0;   // AF_INET, SOCK_STREAM
    bool connected = false;
    u64 virtualPeerId = 0;         // sanal mod: sim-içi eş kimliği

    // --- File ---
    void* filePtr = nullptr;       // FILE* (host)
    u64 filePos = 0;
    int stdKind = 0;               // 0=stdin 1=stdout 2=stderr (Console objesi)

    // --- Thread ---
    u32 tid = 0;
    int exitCode = 0;
    bool threadExited = false;
    u32 suspendCount = 0;
};

class HandleTable {
public:
    // Windows pseudo-handle sabitleri
    static constexpr u64 kPseudoCurrentProcess = 0xFFFFFFFFFFFFFFFFull;
    static constexpr u64 kPseudoCurrentThread  = 0xFFFFFFFFFFFFFFFEull;

    // yeni nesne → yeni HANDLE (küçük, 4'e hizalı — Windows alışkanlığı)
    u64 Create(std::shared_ptr<KernelObject> obj);
    // HANDLE → nesne (pseudo'lar null döner; çağıran özel ele alır)
    std::shared_ptr<KernelObject> Get(u64 h);
    // CloseHandle: tablodan çıkar (nesne shared_ptr ile yaşayabilir)
    bool Close(u64 h);

    size_t Count() const { return tab_.size(); }
    std::string Dump() const;      // rapor: "HANDLE → tür ad" tablosu

private:
    std::map<u64, std::shared_ptr<KernelObject>> tab_;
    u64 next_ = 0x00000104ull;     // Windows: küçük, 4'ün katı handle değerleri
};

} // namespace gt
