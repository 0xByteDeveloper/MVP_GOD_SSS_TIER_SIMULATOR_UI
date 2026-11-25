// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/vfs.cpp
// ============================================================================
#include "sim/vfs.h"
#include "core/log.h"
#include "core/util.h"
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <cstring>
#include <filesystem>

namespace fs = std::filesystem;

namespace gt {

// ---------------------------------------------------------------------------
// yollar
// ---------------------------------------------------------------------------
void VirtualFS::EnsureRoots() {
    for (auto& root : { pol_.sandboxRoot, pol_.ultraRoot }) {
        if (!root.empty()) {
            std::error_code ec;
            fs::create_directories(root, ec);
        }
    }
}

// "C:\sim\Users\Public\a.txt" → "Users/Public/a.txt" (bağımsız bileşenlere ayır,
// ".." içeriği YASAK — sandbox kaçışı engellenir)
std::string VirtualFS::SanitizeRelative(const std::string& winPath) const {
    std::string p = winPath;
    std::replace(p.begin(), p.end(), '\\', '/');
    // sürücü harfi + önde gelen slash'leri at
    size_t i = 0;
    if (p.size() >= 2 && p[1] == ':') i = 2;
    while (i < p.size() && p[i] == '/') i++;
    p = p.substr(i);
    // bileşen bazlı süzme (".." yasak)
    std::string out;
    size_t pos = 0;
    while (pos < p.size()) {
        size_t nxt = p.find('/', pos);
        if (nxt == std::string::npos) nxt = p.size();
        std::string comp = p.substr(pos, nxt - pos);
        if (!comp.empty() && comp != "." && comp != "..") {
            if (!out.empty()) out += '/';
            out += comp;
        }
        pos = nxt + 1;
    }
    return out;
}

std::string VirtualFS::WinToHost(const std::string& winPath, bool ultraRoot) const {
    std::string rel = SanitizeRelative(winPath);
    const std::string& root = ultraRoot ? pol_.ultraRoot : pol_.sandboxRoot;
    return rel.empty() ? root : (root + "/" + rel);
}

// ---------------------------------------------------------------------------
// dosya aç
// ---------------------------------------------------------------------------
FILE* VirtualFS::OpenHost(const std::string& host, u32 disp, bool& created,
                          std::string& note) {
    created = false;
    // üst dizinleri yarat (CREATE_ALWAYS yolunda ihtiyaç olabilir)
    std::error_code ec;
    fs::create_directories(fs::path(host).parent_path(), ec);

    const char* mode = "r+b";                  // OPEN_EXISTING varsayılanı
    switch (disp) {
        case 1: mode = "rb";  break;           // CREATE_NEW → yalnızca yoksa
        case 2: mode = "wb";  created = true; break;   // CREATE_ALWAYS
        case 3: break;                          // OPEN_EXISTING
        case 4: mode = "ab";  created = true; break;   // OPEN_ALWAYS (yoksa yarat)
        default: break;
    }
    if (disp == 1) {                            // CREATE_NEW: varsa başarısız
        if (FileExists(host)) return nullptr;
        mode = "wb";
    }
    FILE* f = fopen(host.c_str(), mode);
    if (f && (disp == 1 || disp == 4)) {
        // CREATE_NEW / OPEN_ALWAYS "yoksa yarat" — varlık kontrolü
        struct stat st;
        created = (stat(host.c_str(), &st) == 0);
    }
    return f;
}

u64 VirtualFS::CreateFile(const std::string& winPath, u32 access, u32 share,
                          u32 disp, HandleTable& ht, std::string& note) {
    (void)access; (void)share;
    // cihaz yolları: konsol vs. → sadece isim notu; gerçek dosya değil
    if (ToLower(winPath).find("conin$") != std::string::npos ||
        ToLower(winPath).find("conout$") != std::string::npos) {
        note = "(konsol cihazi)";
        return 0;                               // INVALID_HANDLE_VALUE'ın 0 ile
                                                // karışmaması için çağıran -1 döner
    }
    bool ultraFile = pol_.fileReal;
    std::string host = WinToHost(winPath, ultraFile);
    bool created = false;
    FILE* f = OpenHost(host, disp, created, note);
    if (!f) {
        note = "acilamadi: " + winPath;
        return 0;
    }
    opened_++;
    auto obj = std::make_shared<KernelObject>();
    obj->type = ObjType::File;
    obj->name = winPath;
    obj->filePtr = f;
    note = winPath + (created ? " (yaratildi)" : "") +
           (ultraFile ? " [ULTRA]" : " [sanal]");
    if (ultraFile) {
        pol_.LogEffect("file", disp == 2 || disp == 4 ? "CREATE" : "OPEN",
                       winPath, true);
    }
    return ht.Create(std::move(obj));
}

// ---------------------------------------------------------------------------
// oku / yaz
// ---------------------------------------------------------------------------
bool VirtualFS::ReadFile(std::shared_ptr<KernelObject> f, u64 bufVa, u32 toRead,
                         u64 bytesReadVa, Emulator& emu, u64& outRead,
                         std::string& note) {
    if (!f || f->type != ObjType::File || !f->filePtr) {
        note = "gecersiz dosya handle";
        return false;
    }
    std::vector<u8> buf(toRead ? toRead : 1);
    size_t n = fread(buf.data(), 1, toRead, (FILE*)f->filePtr);
    if (n) emu.WriteMem(bufVa, buf.data(), n);
    outRead = n;
    if (bytesReadVa) emu.WriteMem(bytesReadVa, (u8*)&n, 4);
    f->filePos = ftell((FILE*)f->filePtr);
    note = std::to_string(n) + " bayt";
    return true;
}

bool VirtualFS::WriteFile(std::shared_ptr<KernelObject> f, u64 bufVa, u32 toWrite,
                          u64 bytesWrittenVa, Emulator& emu, u64& outW,
                          std::string& note) {
    if (!f || f->type != ObjType::File || !f->filePtr) {
        note = "gecersiz dosya handle";
        return false;
    }
    std::vector<u8> buf(toWrite ? toWrite : 1);
    if (toWrite && !emu.ReadMem(bufVa, buf.data(), toWrite)) {
        note = "kaynak tampon okunamadi";
        return false;
    }
    size_t n = fwrite(buf.data(), 1, toWrite, (FILE*)f->filePtr);
    outW = n;
    if (bytesWrittenVa) emu.WriteMem(bytesWrittenVa, (u8*)&n, 4);
    f->filePos = ftell((FILE*)f->filePtr);
    note = std::to_string(n) + " bayt";
    if (pol_.fileReal) {
        char b[96];
        snprintf(b, sizeof b, "%s'e %u bayt", f->name.c_str(), (unsigned)toWrite);
        pol_.LogEffect("file", "WRITE", b, true);
    }
    return true;
}

bool VirtualFS::SetFilePointer(std::shared_ptr<KernelObject> f, i64 dist,
                               u32 method, u64& newPos, std::string& note) {
    if (!f || !f->filePtr) return false;
    int whence = SEEK_SET;
    if (method == 1) whence = SEEK_CUR;
    if (method == 2) whence = SEEK_END;
    if (method == 0 && dist == 0) {           // dosya boyu soruluyor
        fseek((FILE*)f->filePtr, 0, SEEK_END);
        newPos = ftell((FILE*)f->filePtr);
        note = "boyu: " + std::to_string(newPos);
        return true;
    }
    fseek((FILE*)f->filePtr, (long)dist, whence);
    newPos = ftell((FILE*)f->filePtr);
    f->filePos = newPos;
    return true;
}

bool VirtualFS::GetFileSize(std::shared_ptr<KernelObject> f, u64& sz) {
    if (!f || !f->filePtr) return false;
    long cur = ftell((FILE*)f->filePtr);
    fseek((FILE*)f->filePtr, 0, SEEK_END);
    sz = ftell((FILE*)f->filePtr);
    fseek((FILE*)f->filePtr, cur, SEEK_SET);
    return true;
}

bool VirtualFS::Flush(std::shared_ptr<KernelObject> f) {
    if (f && f->filePtr) fflush((FILE*)f->filePtr);
    return true;
}

void VirtualFS::CloseFile(std::shared_ptr<KernelObject> f) {
    if (f && f->filePtr) {
        fclose((FILE*)f->filePtr);
        f->filePtr = nullptr;
    }
}

// ---------------------------------------------------------------------------
// yıkıcı / dizin işlemleri (ULTRA kategorisi)
// ---------------------------------------------------------------------------
bool VirtualFS::DeleteFile(const std::string& winPath, std::string& note) {
    bool ultraFile = pol_.fileReal;
    std::string host = WinToHost(winPath, ultraFile);
    bool exists = FileExists(host);
    if (!ultraFile) {
        note = winPath + " (SANAL kok — gercege etki yok)";
        if (exists) {
            remove(host.c_str());
            note += " [sanal silindi]";
        }
        return exists;                          // yoksa GetLastError=2 (dosya yok)
    }
    // ULTRA: yıkıcı işlem — confirm'e tabi
    if (!pol_.confirm) {
        note = winPath + " [ULTRA dry-run: SILINECEKTI]";
        pol_.LogEffect("file", "DELETE", winPath, false);
        return exists;
    }
    bool ok = exists && (remove(host.c_str()) == 0);
    note = winPath + (ok ? " [ULTRA: GERCEKTEN SILINDI]" : " (silinemedi/yok)");
    pol_.LogEffect("file", "DELETE", winPath, ok);
    return ok;
}

bool VirtualFS::CreateDir(const std::string& winPath, std::string& note) {
    std::string host = WinToHost(winPath, pol_.fileReal);
    std::error_code ec;
    bool ok = fs::create_directories(host, ec);
    note = winPath + (ok ? " (yaratildi)" : " (var/hata)");
    if (pol_.fileReal) pol_.LogEffect("file", "MKDIR", winPath, true);
    return true;
}

bool VirtualFS::GetAttrs(const std::string& winPath, u64 attrsVa, Emulator& emu,
                         std::string& note) {
    std::string host = WinToHost(winPath, pol_.fileReal);
    struct stat st;
    if (stat(host.c_str(), &st) != 0) {
        note = "yok";
        return false;                            // INVALID_FILE_ATTRIBUTES
    }
    u32 attrs = 0x80;                            // FILE_ATTRIBUTE_NORMAL
    if (S_ISDIR(st.st_mode)) attrs = 0x10;       // FILE_ATTRIBUTE_DIRECTORY
    emu.WriteMem(attrsVa, (u8*)&attrs, 4);
    note = winPath;
    return true;
}

// ---------------------------------------------------------------------------
// konsol
// ---------------------------------------------------------------------------
bool VirtualFS::WriteStdout(u64 bufVa, u32 toWrite, Emulator& emu, std::string& note) {
    std::vector<u8> buf(toWrite ? toWrite : 1);
    if (toWrite && !emu.ReadMem(bufVa, buf.data(), toWrite)) {
        note = "tampon okunamadi";
        return false;
    }
    console_.append((const char*)buf.data(), toWrite);
    fwrite(buf.data(), 1, toWrite, stdout);
    fflush(stdout);
    note = std::to_string(toWrite) + " bayt (konsol)";
    return true;
}

bool VirtualFS::WriteStderr(u64 bufVa, u32 toWrite, Emulator& emu, std::string& note) {
    std::vector<u8> buf(toWrite ? toWrite : 1);
    if (toWrite && !emu.ReadMem(bufVa, buf.data(), toWrite)) return false;
    fwrite(buf.data(), 1, toWrite, stderr);
    note = std::to_string(toWrite) + " bayt (stderr)";
    return true;
}

void VirtualFS::AppendConsole(const std::vector<u8>& bytes) {
    if (bytes.empty()) return;
    console_.append((const char*)bytes.data(), bytes.size());
    fwrite(bytes.data(), 1, bytes.size(), stdout);
    fflush(stdout);
}

bool VirtualFS::ReadStdin(u64 bufVa, u32 toRead, u64 readVa, Emulator& emu,
                          u64& outRead, std::string& note) {
    if (stdinIdx_ >= stdinLines_.size()) {
        outRead = 0;                             // EOF
        if (readVa) { u32 z = 0; emu.WriteMem(readVa, (u8*)&z, 4); }
        note = "EOF";
        return true;
    }
    const std::string& line = stdinLines_[stdinIdx_++];
    size_t n = line.size() + 2;                  // \r\n (Windows konsol alışkanlığı)
    if (n > toRead) n = toRead;
    std::vector<u8> buf(n);
    size_t copy = line.size() < n ? line.size() : n;
    memcpy(buf.data(), line.data(), copy);
    if (copy < n) { buf[copy] = '\r'; if (copy + 1 < n) buf[copy + 1] = '\n'; }
    emu.WriteMem(bufVa, buf.data(), n);
    outRead = n;
    if (readVa) { u32 nn = (u32)n; emu.WriteMem(readVa, (u8*)&nn, 4); }
    note = "satir: \"" + line + "\"";
    return true;
}

} // namespace gt
