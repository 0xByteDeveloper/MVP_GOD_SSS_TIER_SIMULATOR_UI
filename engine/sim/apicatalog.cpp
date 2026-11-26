// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — engine/sim/apicatalog.cpp
//  API SHIM KATALOĞU — 158 girişli korpus tablosu + PE kapsam raporu.
//  Durum fotoğrafı: process.cpp (sim katmanı, tam semantik), apishim.cpp
//  (stok gerçekçi shim), duvar kipi (bilinçli duruş) — v3 çekim.
// ============================================================================
#include "sim/apicatalog.h"
#include <algorithm>
#include <cstdio>
#include <map>

namespace gt {

const char* ApiCatalog::StatusName(ApiStatus s) {
    switch (s) {
        case ApiStatus::SimLayer:  return "SIM";
        case ApiStatus::StockShim: return "STOK";
        case ApiStatus::Wall:      return "DUVAR";
        default:                   return "BILINMIYOR";
    }
}

// ---------------------------------------------------------------------------
// Katalog — 158 API (kategori gruplu — v3)
//   SIM      : sim katmanında TAM semantik (handle tablosu, VMM, zamanlayıcı,
//              VirtualFS, winsock-sanal — K0-K10 zinciriyle bütünleşik)
//   STOK     : apishim.cpp gerçekçi shim (HeapAlloc gerçek ayırır, QPC deterministik...)
//   DUVAR    : duvar kipinde dürüst duruş (pencere/ağ beklemeleri — kilitlenme yok)
//   BILINMIYOR: zararsız 0 dönüşü (iz + sayaç; davranış yaklaşık)
// ---------------------------------------------------------------------------
const std::vector<ApiCatalogEntry>& ApiCatalog::Table() {
    static const std::vector<ApiCatalogEntry> t = {
        // ---- process / thread yaşam döngüsü ----
        {"kernel32.dll", "ExitProcess",        "process",  ApiStatus::SimLayer},
        {"kernel32.dll", "ExitThread",         "process",  ApiStatus::SimLayer},
        {"kernel32.dll", "CreateThread",       "process",  ApiStatus::SimLayer},
        {"kernel32.dll", "CreateThreadEx",     "process",  ApiStatus::SimLayer},
        {"kernel32.dll", "TerminateThread",    "process",  ApiStatus::SimLayer},
        {"kernel32.dll", "TerminateProcess",   "process",  ApiStatus::StockShim},
        {"kernel32.dll", "ResumeThread",       "process",  ApiStatus::SimLayer},
        {"kernel32.dll", "SuspendThread",      "process",  ApiStatus::SimLayer},
        {"kernel32.dll", "GetExitCodeThread",  "process",  ApiStatus::SimLayer},
        {"kernel32.dll", "GetExitCodeProcess", "process",  ApiStatus::StockShim},
        {"kernel32.dll", "GetCurrentProcessId","process",  ApiStatus::SimLayer},
        {"kernel32.dll", "GetCurrentThreadId", "process",  ApiStatus::SimLayer},
        {"kernel32.dll", "GetCurrentProcess",  "process",  ApiStatus::SimLayer},
        {"kernel32.dll", "GetCurrentThread",   "process",  ApiStatus::SimLayer},
        {"kernel32.dll", "GetStartupInfoA",    "process",  ApiStatus::StockShim},
        {"kernel32.dll", "GetStartupInfoW",    "process",  ApiStatus::StockShim},
        {"kernel32.dll", "SetThreadPriority",  "process",  ApiStatus::StockShim},
        // ---- bekleme / eşitleme ----
        {"kernel32.dll", "Sleep",              "sync",     ApiStatus::SimLayer},
        {"kernel32.dll", "SleepEx",            "sync",     ApiStatus::Wall},
        {"kernel32.dll", "WaitForSingleObject","sync",     ApiStatus::SimLayer},
        {"kernel32.dll", "WaitForSingleObjectEx","sync",   ApiStatus::SimLayer},
        {"kernel32.dll", "WaitForMultipleObjects","sync",  ApiStatus::Wall},
        {"kernel32.dll", "CreateEventA",       "sync",     ApiStatus::SimLayer},
        {"kernel32.dll", "CreateEventW",       "sync",     ApiStatus::SimLayer},
        {"kernel32.dll", "CreateMutexA",       "sync",     ApiStatus::SimLayer},
        {"kernel32.dll", "CreateMutexW",       "sync",     ApiStatus::SimLayer},
        {"kernel32.dll", "CreateSemaphoreA",   "sync",     ApiStatus::StockShim},
        {"kernel32.dll", "ReleaseMutex",       "sync",     ApiStatus::SimLayer},
        {"kernel32.dll", "ReleaseSemaphore",   "sync",     ApiStatus::StockShim},
        {"kernel32.dll", "SetEvent",           "sync",     ApiStatus::SimLayer},
        {"kernel32.dll", "ResetEvent",         "sync",     ApiStatus::SimLayer},
        {"kernel32.dll", "InitializeCriticalSection","sync",ApiStatus::StockShim},
        {"kernel32.dll", "EnterCriticalSection","sync",    ApiStatus::StockShim},
        {"kernel32.dll", "LeaveCriticalSection","sync",    ApiStatus::StockShim},
        {"kernel32.dll", "InitializeSRWLock",  "sync",     ApiStatus::StockShim},
        {"kernel32.dll", "AcquireSRWLockExclusive","sync", ApiStatus::StockShim},
        {"kernel32.dll", "ReleaseSRWLockExclusive","sync", ApiStatus::StockShim},
        {"kernel32.dll", "CloseHandle",        "sync",     ApiStatus::SimLayer},
        // ---- bellek ----
        {"kernel32.dll", "VirtualAlloc",       "memory",   ApiStatus::SimLayer},
        {"kernel32.dll", "VirtualAllocEx",     "memory",   ApiStatus::SimLayer},
        {"kernel32.dll", "VirtualFree",        "memory",   ApiStatus::SimLayer},
        {"kernel32.dll", "VirtualProtect",     "memory",   ApiStatus::SimLayer},
        {"kernel32.dll", "VirtualProtectEx",   "memory",   ApiStatus::SimLayer},
        {"kernel32.dll", "VirtualQuery",       "memory",   ApiStatus::SimLayer},
        {"kernel32.dll", "HeapCreate",         "memory",   ApiStatus::StockShim},
        {"kernel32.dll", "HeapAlloc",          "memory",   ApiStatus::StockShim},
        {"kernel32.dll", "HeapReAlloc",        "memory",   ApiStatus::StockShim},
        {"kernel32.dll", "HeapFree",           "memory",   ApiStatus::StockShim},
        {"kernel32.dll", "HeapDestroy",        "memory",   ApiStatus::StockShim},
        {"kernel32.dll", "HeapValidate",       "memory",   ApiStatus::StockShim},
        {"kernel32.dll", "GlobalAlloc",        "memory",   ApiStatus::StockShim},
        {"kernel32.dll", "GlobalFree",         "memory",   ApiStatus::StockShim},
        {"kernel32.dll", "GlobalLock",         "memory",   ApiStatus::StockShim},
        {"kernel32.dll", "LocalAlloc",         "memory",   ApiStatus::StockShim},
        {"kernel32.dll", "LocalFree",          "memory",   ApiStatus::StockShim},
        {"kernel32.dll", "GetProcessHeap",     "memory",   ApiStatus::StockShim},
        // ---- dosya / G/Ç ----
        {"kernel32.dll", "CreateFileA",        "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "CreateFileW",        "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "ReadFile",           "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "ReadFileEx",         "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "WriteFile",          "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "WriteFileEx",        "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "GetFileSize",        "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "GetFileSizeEx",      "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "SetFilePointer",     "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "SetFilePointerEx",   "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "FlushFileBuffers",   "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "GetFileAttributesA", "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "GetFileAttributesW", "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "GetFileType",        "file",     ApiStatus::StockShim},
        {"kernel32.dll", "DeleteFileA",        "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "DeleteFileW",        "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "CreateDirectoryA",   "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "CreateDirectoryW",   "file",     ApiStatus::SimLayer},
        {"kernel32.dll", "GetStdHandle",       "console",  ApiStatus::SimLayer},
        // ---- modül / Proc ----
        {"kernel32.dll", "GetModuleHandleA",   "module",   ApiStatus::StockShim},
        {"kernel32.dll", "GetModuleHandleW",   "module",   ApiStatus::StockShim},
        {"kernel32.dll", "GetModuleFileNameA", "module",   ApiStatus::StockShim},
        {"kernel32.dll", "GetModuleFileNameW", "module",   ApiStatus::StockShim},
        {"kernel32.dll", "GetProcAddress",     "module",   ApiStatus::StockShim},
        {"kernel32.dll", "LoadLibraryExA",     "module",   ApiStatus::StockShim},
        {"kernel32.dll", "LoadLibraryExW",     "module",   ApiStatus::StockShim},
        {"kernel32.dll", "FreeLibrary",        "module",   ApiStatus::StockShim},
        {"kernel32.dll", "GetCommandLineA",    "env",      ApiStatus::StockShim},
        {"kernel32.dll", "GetCommandLineW",    "env",      ApiStatus::StockShim},
        {"kernel32.dll", "GetEnvironmentVariableA","env",  ApiStatus::StockShim},
        {"kernel32.dll", "GetEnvironmentVariableW","env",  ApiStatus::StockShim},
        // ---- zaman ----
        {"kernel32.dll", "GetTickCount",       "time",     ApiStatus::SimLayer},
        {"kernel32.dll", "GetTickCount64",     "time",     ApiStatus::SimLayer},
        {"kernel32.dll", "GetSystemTime",      "time",     ApiStatus::StockShim},
        {"kernel32.dll", "GetSystemTimeAsFileTime","time", ApiStatus::StockShim},
        {"kernel32.dll", "GetLocalTime",       "time",     ApiStatus::StockShim},
        {"kernel32.dll", "QueryPerformanceCounter","time", ApiStatus::StockShim},
        {"kernel32.dll", "QueryPerformanceFrequency","time",ApiStatus::StockShim},
        {"winmm.dll",    "timeGetTime",        "time",     ApiStatus::StockShim},
        // ---- hata / tanılama ----
        {"kernel32.dll", "GetLastError",       "error",    ApiStatus::SimLayer},
        {"kernel32.dll", "SetLastError",       "error",    ApiStatus::SimLayer},
        {"kernel32.dll", "SetErrorMode",       "error",    ApiStatus::StockShim},
        {"kernel32.dll", "IsDebuggerPresent",  "detect",   ApiStatus::StockShim},
        {"kernel32.dll", "CheckRemoteDebuggerPresent","detect", ApiStatus::StockShim},
        {"kernel32.dll", "OutputDebugStringA", "debug",    ApiStatus::StockShim},
        {"kernel32.dll", "OutputDebugStringW", "debug",    ApiStatus::StockShim},
        {"kernel32.dll", "RtlAddFunctionTable", "seh",     ApiStatus::StockShim},
        {"kernel32.dll", "SetUnhandledExceptionFilter","seh",ApiStatus::StockShim},
        // ---- TLS ----
        {"kernel32.dll", "TlsAlloc",           "tls",      ApiStatus::StockShim},
        {"kernel32.dll", "TlsGetValue",        "tls",      ApiStatus::StockShim},
        {"kernel32.dll", "TlsSetValue",        "tls",      ApiStatus::StockShim},
        {"kernel32.dll", "TlsFree",            "tls",      ApiStatus::StockShim},
        {"kernel32.dll", "FlsAlloc",           "tls",      ApiStatus::StockShim},
        {"kernel32.dll", "FlsGetValue",        "tls",      ApiStatus::StockShim},
        {"kernel32.dll", "FlsSetValue",        "tls",      ApiStatus::StockShim},
        // ---- pencere (duvar) ----
        {"user32.dll",   "PeekMessageA",       "window",   ApiStatus::Wall},
        {"user32.dll",   "PeekMessageW",       "window",   ApiStatus::Wall},
        {"user32.dll",   "GetMessageA",        "window",   ApiStatus::Wall},
        {"user32.dll",   "GetMessageW",        "window",   ApiStatus::Wall},
        {"user32.dll",   "MessageBoxA",        "window",   ApiStatus::Wall},
        {"user32.dll",   "MessageBoxW",        "window",   ApiStatus::Wall},
        {"user32.dll",   "CreateWindowExA",    "window",   ApiStatus::Wall},
        {"user32.dll",   "CreateWindowExW",    "window",   ApiStatus::Wall},
        // ---- ağ ----
        {"ws2_32.dll",   "WSAStartup",         "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "WSACleanup",         "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "WSASocket",          "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "WSAGetLastError",    "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "socket",             "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "connect",            "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "send",               "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "recv",               "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "select",             "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "closesocket",        "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "ioctlsocket",        "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "htonl",              "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "htons",              "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "ntohl",              "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "ntohs",              "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "inet_addr",          "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "inet_pton",          "net",      ApiStatus::SimLayer},
        {"ws2_32.dll",   "bind",               "net",      ApiStatus::Wall},
        {"ws2_32.dll",   "listen",             "net",      ApiStatus::Wall},
        {"ws2_32.dll",   "accept",             "net",      ApiStatus::Wall},
        // ---- girdi (oyun döngüsü) ----
        {"user32.dll",   "GetAsyncKeyState",   "input",    ApiStatus::SimLayer},
        // ---- CRT (statik bağlanan MinGW/MSVC içleri) ----
        {"ucrtbase.dll", "_printf",            "crt",      ApiStatus::SimLayer},
        {"ucrtbase.dll", "_puts",              "crt",      ApiStatus::SimLayer},
        {"ucrtbase.dll", "_putchar",           "crt",      ApiStatus::SimLayer},
        {"ucrtbase.dll", "printf",             "crt",      ApiStatus::SimLayer},
        {"ucrtbase.dll", "puts",               "crt",      ApiStatus::SimLayer},
        {"ucrtbase.dll", "putchar",            "crt",      ApiStatus::SimLayer},
        {"ucrtbase.dll", "_strdup",            "crt",      ApiStatus::Unknown},
        {"ucrtbase.dll", "memcpy",             "crt",      ApiStatus::Unknown},
        {"ucrtbase.dll", "memset",             "crt",      ApiStatus::Unknown},
        // ---- kayıt defteri ----
        {"advapi32.dll", "RegOpenKeyExA",      "reg",      ApiStatus::StockShim},
        {"advapi32.dll", "RegOpenKeyExW",      "reg",      ApiStatus::StockShim},
        {"advapi32.dll", "RegQueryValueExA",   "reg",      ApiStatus::StockShim},
        {"advapi32.dll", "RegQueryValueExW",   "reg",      ApiStatus::StockShim},
        {"advapi32.dll", "RegSetValueExA",     "reg",      ApiStatus::StockShim},
        {"advapi32.dll", "RegCloseKey",        "reg",      ApiStatus::StockShim},
        // ---- dize ----
        {"kernel32.dll", "lstrlenA",           "string",   ApiStatus::StockShim},
        {"kernel32.dll", "lstrlenW",           "string",   ApiStatus::StockShim},
        {"shlwapi.dll",  "PathFileExistsA",    "string",   ApiStatus::Unknown},
    };
    return t;
}

// ---------------------------------------------------------------------------
// durum arama: önce dll+func, sonra sadece func (dll bilinmeyebilir)
// ---------------------------------------------------------------------------
static std::string ToLowerS(const std::string& s) {
    std::string o = s;
    std::transform(o.begin(), o.end(), o.begin(), ::tolower);
    return o;
}

ApiStatus ApiCatalog::StatusOf(const std::string& dllLower,
                               const std::string& funcLower) {
    (void)dllLower;   // dll katalogda bağlayıcı değil (belirsizlik nadir)
    static std::map<std::string, ApiStatus> byName;
    if (byName.empty()) {
        for (auto& e : Table()) byName[ToLowerS(e.name)] = e.status;
    }
    auto it = byName.find(funcLower);
    return it == byName.end() ? ApiStatus::Unknown : it->second;
}

// ---------------------------------------------------------------------------
// PE importlarıyla çapraz kapsam
// ---------------------------------------------------------------------------
ApiCatalog::CoverageReport ApiCatalog::CoverageForImports(
        const std::vector<ImportDll>& imports) {
    CoverageReport r;
    r.ok = true;
    r.dllCount = imports.size();

    for (auto& d : imports) {
        for (auto& fn : d.funcs) {
            if (fn.name.empty()) continue;      // ordinal import
            r.importedTotal++;
            ApiStatus st = StatusOf(ToLowerS(d.name), ToLowerS(fn.name));
            switch (st) {
                case ApiStatus::SimLayer:  r.simLayer++;  break;
                case ApiStatus::StockShim: r.stockShim++; break;
                case ApiStatus::Wall:      r.wall++;      break;
                default:                   r.unknown++;   break;
            }
            r.rows.push_back({d.name, fn.name, st});
        }
    }
    if (r.importedTotal) {
        r.coveragePct = 100.0 * (double)(r.simLayer + r.stockShim + r.wall) /
                        (double)r.importedTotal;
    }
    // eksikler önde: BILINMIYOR'lar başa, sonra ada göre
    auto rank = [](ApiStatus s) {
        switch (s) {
            case ApiStatus::Unknown:  return 0;
            case ApiStatus::Wall:     return 1;
            case ApiStatus::StockShim:return 2;
            default:                  return 3;
        }
    };
    std::sort(r.rows.begin(), r.rows.end(), [&](const CoverageReport::Row& a,
                                                const CoverageReport::Row& b) {
        int ra = rank(a.status), rb = rank(b.status);
        if (ra != rb) return ra < rb;
        if (a.dll != b.dll) return a.dll < b.dll;
        return a.func < b.func;
    });
    r.text = CoverageText(r);
    return r;
}

ApiCatalog::CoverageReport ApiCatalog::CoverageFor(const Binary& bin) {
    return CoverageForImports(bin.Imports());
}

std::string ApiCatalog::CoverageText(const CoverageReport& r) {
    std::string s;
    char b[256];
    if (!r.ok) return "katalog hatasi: " + r.error;
    s += "== API SHIM KATALOĞU — kapsam raporu ==\n";
    snprintf(b, sizeof b,
             "  import: %zu API / %zu dll | SIM(tam): %zu | STOK(gercekci): %zu | "
             "DUVAR(durus): %zu | BILINMIYOR: %zu\n",
             r.importedTotal, r.dllCount, r.simLayer, r.stockShim, r.wall, r.unknown);
    s += b;
    snprintf(b, sizeof b, "  kapsam: %.1f%% (tam+gercekci+duvar / toplam)\n",
             r.coveragePct);
    s += b;
    if (r.unknown) {
        s += "  ---- eksikler (önce bu) ----\n";
        size_t k = 0;
        for (auto& row : r.rows) {
            if (row.status != ApiStatus::Unknown) continue;
            if (k++ >= 24) { s += "  ... (liste kisaldi)\n"; break; }
            snprintf(b, sizeof b, "  %-14s %s\n", row.dll.c_str(), row.func.c_str());
            s += b;
        }
    } else {
        s += "  eksik yok — import edilen her API katalogda\n";
    }
    s += "  not: SIM=K0-K10 zinciriyle butunlesik; STOK=apishim gerceki;\n";
    s += "       DUVAR=bilincli durus (kilitlenme yok, izde gorunur).\n";
    return s;
}

} // namespace gt
