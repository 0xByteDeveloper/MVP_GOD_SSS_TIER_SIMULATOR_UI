//  04_deneme — ULTRA MOD kanıtı:
//  Deneme() isimli fonksiyon bir "temizlik" yapar (ör. hedef dosyayı siler,
//  kanıt dosyası yazar). İSİMDEN işlev OKUNAMAZ — davranış = API çağrıları:
//    DeleteFileA + CreateFileA + WriteFile + CloseHandle
//  ULTRA dry-run: etkiler LİSTELENİR; --confirm ile GERÇEKLEŞİR (exe açılmadan).
#include <windows.h>

static void Deneme() {
    // "geri dönüşüm kutusu temizliği" rolü: hedefi sil (ULTRA'da gerçek silme)
    DeleteFileA("C:\\sim\\Users\\Public\\deneme_hedef.txt");

    // kanıt dosyası yaz
    HANDLE f = CreateFileA("C:\\sim\\Users\\Public\\kanit.txt",
                           GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        const char msg[] = "Deneme() ULTRA sim icinde gerceklesti — exe acilmadan\n";
        DWORD w = 0;
        WriteFile(f, msg, (DWORD)(sizeof(msg) - 1), &w, NULL);
        CloseHandle(f);
    }
}

extern "C" void __attribute__((noreturn)) RawMain(void* peb) {
    (void)peb;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD w = 0;
    const char m1[] = "Deneme() cagriliyor — davranisi API cagrilarinda gorunur\n";
    WriteFile(out, m1, (DWORD)(sizeof(m1) - 1), &w, NULL);
    Deneme();
    const char m2[] = "Deneme() bitti\n";
    WriteFile(out, m2, (DWORD)(sizeof(m2) - 1), &w, NULL);
    ExitProcess(0);
}
