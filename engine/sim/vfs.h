// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/vfs.h
//  Sanal Dosya Sistemi (Qiling "rootfs" dersi):
//    "C:\sim\x" → <sanal-kök>/x
//  ULTRA file modunda kök ultraRoot olur ve yıkıcı işlemler (Delete/Move)
//  policy.confirm'e tabidir — her etki effects[] listesine yazılır.
//  Konsol: WriteFile(stdout) → ekrana + rapora yakalanır;
//          ReadFile(stdin)  → stdinFile satırlarından beslenir (girdi simülasyonu).
// ============================================================================
#pragma once
#include "sim/handles.h"
#include "sim/simtypes.h"
#include "emulate/emulator.h"
#include <cstdio>
#include <string>
#include <vector>

namespace gt {

class VirtualFS {
public:
    explicit VirtualFS(UltraPolicy& pol) : pol_(pol) {}     // ULTRA: etki
                                                             // günlüğü yazılır

    void EnsureRoots();                       // kök dizinleri yarat (host fs)
    std::string WinToHost(const std::string& winPath, bool ultraRoot) const;

    // --- dosya API yüzeyi (HANDLE tablosuyla birlikte çalışır) ---
    u64  CreateFile(const std::string& winPath, u32 desiredAccess, u32 shareMode,
                    u32 creationDisp, HandleTable& ht, std::string& note);
    bool ReadFile(std::shared_ptr<KernelObject> f, u64 bufVa, u32 toRead,
                  u64 bytesReadVa, Emulator& emu, u64& outRead, std::string& note);
    bool WriteFile(std::shared_ptr<KernelObject> f, u64 bufVa, u32 toWrite,
                   u64 bytesWrittenVa, Emulator& emu, u64& outW, std::string& note);
    bool SetFilePointer(std::shared_ptr<KernelObject> f, i64 dist, u32 method,
                        u64& newPos, std::string& note);
    bool GetFileSize(std::shared_ptr<KernelObject> f, u64& sz);
    bool Flush(std::shared_ptr<KernelObject> f);
    bool DeleteFile(const std::string& winPath, std::string& note);
    bool CreateDir(const std::string& winPath, std::string& note);
    bool GetAttrs(const std::string& winPath, u64 attrsVa, Emulator& emu,
                  std::string& note);
    void CloseFile(std::shared_ptr<KernelObject> f);

    // --- konsol (GetStdHandle'ın döndürdüğü nesneler) ---
    bool WriteStdout(u64 bufVa, u32 toWrite, Emulator& emu, std::string& note);
    bool WriteStderr(u64 bufVa, u32 toWrite, Emulator& emu, std::string& note);
    bool ReadStdin(u64 bufVa, u32 toRead, u64 readVa, Emulator& emu,
                   u64& outRead, std::string& note);
    void SetStdinLines(const std::vector<std::string>& lines) { stdinLines_ = lines; }

    const std::string& ConsoleCapture() const { return console_; }
    void AppendConsole(const std::vector<u8>& bytes);   // printf/puts yolu
    size_t FilesOpened() const { return opened_; }

private:
    UltraPolicy& pol_;
    std::string console_;                     // programın yazdığı her şey
    std::vector<std::string> stdinLines_;     // ReadFile(stdin) beslemesi
    size_t stdinIdx_ = 0;
    size_t opened_ = 0;
    FILE* OpenHost(const std::string& host, u32 disp, bool& created,
                   std::string& note);
    std::string SanitizeRelative(const std::string& winPath) const;
};

} // namespace gt
