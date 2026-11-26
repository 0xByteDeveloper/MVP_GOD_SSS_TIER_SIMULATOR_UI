//  02_tls — TLS callback SIRA KANITI:
//  Windows gerçek sırası: TLS-ATTACH (EP'den ÖNCE) → EP → ... → exit →
//  TLS-DETACH. Çıktı sırası simülatörde de birebir bu olmalı.
//
//  NOT: bu toolchain (Debian mingw gcc 14) TLS'i emutls ile üretir; native
//  IMAGE_TLS_DIRECTORY üretmez. Bu yüzden callback kaydı elle yapılır:
//  scripts/patch_tls.py bu PE'ye TLS dizini + callback dizisi enjekte eder
//  (simülatörün "patch'li PE" okuma yetisi de böyle kanıtlanır).
#include <windows.h>

extern "C" void NTAPI TlsCallback(PVOID h, DWORD reason, PVOID p) {
    (void)h; (void)p;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD w = 0;
    if (reason == DLL_PROCESS_ATTACH) {
        const char m[] = "[TLS] ATTACH — EP'den ONCE calistim (reason=1)\n";
        WriteFile(out, m, (DWORD)(sizeof(m) - 1), &w, NULL);
    } else if (reason == DLL_PROCESS_DETACH) {
        const char m[] = "[TLS] DETACH — cikista calistim (reason=0)\n";
        WriteFile(out, m, (DWORD)(sizeof(m) - 1), &w, NULL);
    }
}

extern "C" void __attribute__((noreturn)) RawMain(void* peb) {
    (void)peb;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD w = 0;
    const char m[] = "[EP]  simdi ENTRY POINT calisti (TLS'ten SONRA)\n";
    WriteFile(out, m, (DWORD)(sizeof(m) - 1), &w, NULL);
    ExitProcess(0);
}
