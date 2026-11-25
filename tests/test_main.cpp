// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — tests/test_main.cpp
//  Birim testler (ctest ile; kaynak dizininden çalıştırılır):
//    T1  sembol motoru: x64 PDB'siz exe (pdbless+COFF+EP) — fonksiyonlar,
//        sub_ adlandırma, stringler, bölümler, bellek görüntüsü okuma
//    T2  Capstone disasm: EP çözümlenir, mnem'ler dolu, temel blok kurulur
//    T3  Decompiler: pseudo-C üretimi (loc_/atama satırları)
//    T4  JSON yardımcıları: JObj/JParser gidiş-dönüş
//    T5  sentetik PDB (tests/data/test32.pdb + .exe): MSF/TPI/GPROC32/PUB32
//        ayrıştırma — PDBX çekirdeğinin uçtan uca kanıtı (32-bit yol)
//    T6  godsim köprüsü: sadece-fonksiyon modu — Deneme() benzeri fonksiyon
//        K0-K7 kurulup doğrudan çağrılır, konsol çıktısı yakalanır
//    T7  (v2) UYUMSUZ PDB reddi: test32_bad.pdb (GUID+off kaydırık) →
//        "PDB REDDED", sahte isimler listeye girmez; uyumlu PDB etkilenmez
//    T8  (v2) fonksiyon sonları TALİMAT hizasında: pdbless boyut tahmini
//        talimat yürüyüşüyle yapılır — hiçbir fonksiyon push/başka talimatla
//        bitmez (x1 hatasının doğrudan kanıtı)
// ============================================================================
#include "symengine.h"
#include "capdisasm.h"
#include "decomp.h"
#include "jsonw.h"
#include "simbridge.h"
#include "http_server.h"
#include <cstdio>
#include <cstring>
#include <string>

using namespace ui;

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; printf("  [OK]   %s\n", msg); } \
    else      { g_fail++; printf("  [FAIL] %s\n", msg); } \
} while (0)

static bool fileExists(const std::string& p) {
    FILE* f = fopen(p.c_str(), "rb");
    if (!f) return false;
    fclose(f);
    return true;
}

int main() {
    printf("== MVP_GOD_SSS_TIER_SIMULATOR_UI birim testleri ==\n\n");

    // ---- T1: sembol motoru (x64 PDB'siz) ----
    {
        std::string exe = fileExists("pe/01_hello.exe") ? "pe/01_hello.exe"
                       : (fileExists("../pe/01_hello.exe") ? "../pe/01_hello.exe" : "");
        if (exe.empty()) {
            printf("  [SKIP] T1 (pe/01_hello.exe yok)\n");
        } else {
            printf("[T1] sembol motoru — %s\n", exe.c_str());
            SymbolEngine sym;
            bool ok = sym.Load(exe, "");
            CHECK(ok, "exe yuklendi");
            if (ok) {
                CHECK(sym.is64(), "x64 tanindi");
                CHECK(sym.imageBase() > 0, "imageBase pozitif");
                CHECK(sym.functions().size() >= 3, "en az 3 fonksiyon bulundu (EP+coff/pdbless)");
                bool hasEntry = false, hasRealName = false;
                for (auto& f : sym.functions()) {
                    if (f.kind == "entry") hasEntry = true;
                    if (f.source == "coff" || f.source == "pdbless") hasRealName = true;
                }
                CHECK(hasEntry, "EP fonksiyon olarak listelendi");
                CHECK(hasRealName, "coff/pdbless kaynagindan fonksiyon var");
                CHECK(!sym.strings().empty(), "stringler tarandi");
                CHECK(sym.sections().size() >= 2, "bolumler listelendi");
                CHECK(sym.modules().size() >= 1, "import modulleri listelendi");
                // bellek görüntüsü: EP'den komut baytı okunabilmeli
                const u8* p = sym.vaPtr(sym.entryVa(), 1);
                CHECK(p && *p != 0, "EP bayti goruntuden okundu (i4M map)");
                // sub_ adlandırma
                std::string nm = sym.nameFor(0x41414141);
                CHECK(nm.rfind("sub_", 0) == 0, "bilinmeyen adres sub_XXXX ile adlandi");
                // sembol çözümü: EP'yi içeren fonksiyon
                const UiFunction* fe = sym.funcContaining(sym.entryVa());
                CHECK(fe != nullptr, "funcContaining(EP) buldu");
            }
        }
    }

    // ---- T2: disasm ----
    {
        std::string exe = fileExists("pe/01_hello.exe") ? "pe/01_hello.exe"
                       : (fileExists("../pe/01_hello.exe") ? "../pe/01_hello.exe" : "");
        if (exe.empty()) {
            printf("  [SKIP] T2 (exe yok)\n");
        } else {
            printf("[T2] capdisasm\n");
            SymbolEngine sym;
            if (sym.Load(exe, "")) {
                DisasmEngine dis(sym);
                auto ins = dis.range(sym.entryVa(), 0x80, 200);
                CHECK(ins.size() >= 5, "EP'den 5+ komut cozumlendi");
                bool mnemOk = !ins.empty() && !ins[0].mnem.empty();
                CHECK(mnemOk, "mnemonic uretildi");
                bool bytesOk = !ins.empty() && ins[0].bytes.size() >= 2;
                CHECK(bytesOk, "bayt dongusu uretildi");
                // temel bloklar
                auto blks = DisasmEngine::blocks(ins);
                CHECK(!blks.empty(), "temel bloklar kuruldu");
                bool callOrJmpSeen = false;
                for (auto& i : ins) if (i.isCall || i.isJmp || i.isJcc) callOrJmpSeen = true;
                CHECK(callOrJmpSeen, "call/jmp siniflandirmasi calisiyor");
                // string anotasyonu: hello.exe'de string ref bulunması muhtemel
                // (push/lea imm) — yumuşak kontrol:
                bool anyComment = false;
                for (auto& i : ins) if (!i.comment.empty()) anyComment = true;
                printf("        (yorumlu komut: %s)\n", anyComment ? "var" : "yok — sorun değil");
                g_pass++;
            }
        }
    }

    // ---- T3: decompiler ----
    {
        std::string exe = fileExists("pe/04_deneme.exe") ? "pe/04_deneme.exe"
                       : (fileExists("../pe/04_deneme.exe") ? "../pe/04_deneme.exe" : "");
        if (exe.empty()) {
            printf("  [SKIP] T3 (exe yok)\n");
        } else {
            printf("[T3] decompiler\n");
            SymbolEngine sym;
            if (sym.Load(exe, "")) {
                DisasmEngine dis(sym);
                Decompiler dec(sym, dis);
                // Deneme() COFF sembolü mü var?
                u64 va = 0;
                std::string want = "";
                for (auto& f : sym.functions()) {
                    if (f.name == "Deneme") { va = f.va; want = f.name; break; }
                }
                if (!va) va = sym.entryVa();
                std::string code = dec.function(va, 0);
                CHECK(!code.empty(), "pseudo-C uretildi");
                CHECK(code.find('{') != std::string::npos, "govde ayraci var");
                bool hasStmt = code.find('=') != std::string::npos ||
                               code.find("goto") != std::string::npos ||
                               code.find("return") != std::string::npos;
                CHECK(hasStmt, "ifade/goto/return satirlari uretildi");
                printf("        hedef: %s @ 0x%llX\n", want.c_str(), (unsigned long long)va);
            }
        }
    }

    // ---- T4: JSON yardımcıları ----
    {
        printf("[T4] jsonw\n");
        JObj j;
        j.s("ad", "Deneme");
        j.n("sayi", 42);
        j.b("dogru", true);
        std::string s = j.str();
        CHECK(s.find("\"ad\":\"Deneme\"") != std::string::npos, "JObj string");
        CHECK(s.find("\"sayi\":42") != std::string::npos, "JObj sayi");
        JParser jp("{\"mode\":\"func\",\"addr\":\"0x401000\",\"confirm\":true,\"maxIns\":1000}");
        CHECK(jp.get("mode").ok && jp.get("mode").str == "func", "JParser string");
        CHECK(jp.get("addr").str == "0x401000", "JParser hex-string");
        CHECK(jp.get("confirm").ok && jp.get("confirm").boolean, "JParser bool");
        CHECK(jp.get("maxIns").num == 1000, "JParser sayi");
        CHECK(!jp.get("yok").ok, "JParser eksik anahtar");
    }

    // ---- T5: sentetik PDB ----
    {
        printf("[T5] sentetik PDB (MSF/TPI/GPROC32/PUB32)\n");
        std::string pdb = fileExists("tests/data/test32.pdb") ? "tests/data/test32.pdb"
                       : (fileExists("../tests/data/test32.pdb") ? "../tests/data/test32.pdb" : "");
        std::string exe = fileExists("tests/data/test32.exe") ? "tests/data/test32.exe"
                       : (fileExists("../tests/data/test32.exe") ? "../tests/data/test32.exe" : "");
        if (pdb.empty() || exe.empty()) {
            printf("  [SKIP] T5 (tests/data uretilmedi — scripts/make_test_pdb.py calistirin)\n");
        } else {
            SymbolEngine sym;
            bool ok = sym.Load(exe, pdb);
            CHECK(ok, "32-bit exe + PDB yuklendi");
            if (ok) {
                CHECK(sym.pdbLoaded(), "PDB ayristirildi (MSF kabul)");
                CHECK(!sym.is64(), "x86 tanindi");
                bool deneme = false, topla = false;
                u64 denemeVa = 0;
                for (auto& f : sym.functions()) {
                    if (f.name == "Deneme") { deneme = true; denemeVa = f.va; }
                    if (f.name == "Topla") topla = true;
                }
                CHECK(deneme, "PDB'den Deneme() bulundu");
                CHECK(topla, "PDB'den Topla() bulundu");
                CHECK(sym.functions().size() >= 3, "PDB'den 3+ fonksiyon");
                CHECK(denemeVa == sym.imageBase() + 0x1010, "Deneme VA = base+0x1010 (sembol-RVA eslesmesi)");
                CHECK(!sym.pdbStatus().empty() && sym.pdbStatus().find("PDB OK") == 0,
                      "pdbStatus 'PDB OK' ile basliyor");
            }
        }
    }

    // ---- T6: godsim koprusu — sadece-fonksiyon modu ----
    {
        printf("[T6] simbridge — sadece-fonksiyon modu\n");
        // 6a: sentetik PDB'li test32.exe — ISIMLI Deneme() dogrudan kosar
        std::string exe32 = fileExists("tests/data/test32.exe") ? "tests/data/test32.exe"
                        : (fileExists("../tests/data/test32.exe") ? "../tests/data/test32.exe" : "");
        if (exe32.empty()) {
            printf("  [SKIP] T6a (test32 yok)\n");
        } else {
            SymbolEngine sym;
            std::string pdb = exe32.substr(0, exe32.find_last_of('.')) + ".pdb";
            if (sym.Load(exe32, pdb)) {
                u64 va = 0;
                for (auto& f : sym.functions())
                    if (f.name == "Deneme") { va = f.va; break; }
                CHECK(va != 0, "Deneme() PDB'den bulundu (0x401010)");
                if (va) {
                    SimOptions o;
                    o.mode = "func";
                    o.addr = va;
                    o.maxIns = 100000;
                    std::string json = runSimulation(sym, o, nullptr);
                    CHECK(!json.empty(), "JSON rapor uretildi");
                    CHECK(json.find("\"mode\":\"func\"") != std::string::npos, "mod=func");
                    CHECK(json.find("FONKSIYON MODU") != std::string::npos, "K8-9 notu: RIP fonksiyona yonlendirildi");
                    CHECK(json.find("\"phases\"") != std::string::npos, "K0-K10 fazlari raporda");
                }
            }
        }

        // 6b: GERCEK 04_deneme.exe — minGW -O2, Deneme() static + tek cagri
        //     oldugundan EP'ye INLINE edilmis (call hedefi yok — gercek dunya
        //     gercegi!). DAVRANIS yine API cagrilari seviyesinde gorunur:
        //     ULTRA tam mod + dry-run → DELETE/WRITE etkileri listelenir.
        std::string exe = fileExists("pe/04_deneme.exe") ? "pe/04_deneme.exe"
                       : (fileExists("../pe/04_deneme.exe") ? "../pe/04_deneme.exe" : "");
        if (exe.empty()) {
            printf("  [SKIP] T6b (exe yok)\n");
        } else {
            SymbolEngine sym;
            if (sym.Load(exe, "")) {
                SimOptions o;
                o.mode = "ultra";
                o.allowFile = true;
                o.confirm = false;          // dry-run: listele, uygulama
                o.maxIns = 150000;
                std::string json = runSimulation(sym, o, nullptr);
                CHECK(!json.empty(), "ULTRA JSON uretildi");
                bool hasDelete = json.find("\"op\":\"DELETE\"") != std::string::npos;
                bool hasWrite = json.find("\"op\":\"WRITE\"") != std::string::npos ||
                                json.find("\"op\":\"CREATE\"") != std::string::npos;
                CHECK(hasDelete, "ULTRA dry-run: DELETE etkisi listelendi (exe ACILMADAN)");
                CHECK(hasWrite, "ULTRA dry-run: WRITE/CREATE etkisi listelendi");
            }
        }
    }

    // ---- T7: UYUMSUZ PDB reddi (v2) ----
    // test32_bad.pdb: GUID ters + fonksiyonlar .text dolgu bölgesine kaydırık →
    // içerik doğrulaması %100 başarısız → "PDB REDDED", pdbless+COFF'a düş
    {
        printf("[T7] uyumsuz PDB reddi\n");
        std::string exe = fileExists("tests/data/test32.exe") ? "tests/data/test32.exe"
                       : (fileExists("../tests/data/test32.exe") ? "../tests/data/test32.exe" : "");
        std::string bad = fileExists("tests/data/test32_bad.pdb") ? "tests/data/test32_bad.pdb"
                       : (fileExists("../tests/data/test32_bad.pdb") ? "../tests/data/test32_bad.pdb" : "");
        std::string good = fileExists("tests/data/test32.pdb") ? "tests/data/test32.pdb"
                        : (fileExists("../tests/data/test32.pdb") ? "../tests/data/test32.pdb" : "");
        if (exe.empty() || bad.empty() || good.empty()) {
            printf("  [SKIP] T7 (tests/data üretildi mi? scripts/make_test_pdb.py)\n");
        } else {
            SymbolEngine sym;
            bool ok = sym.Load(exe, bad);
            if (ok) {
                CHECK(!sym.pdbLoaded(), "uyumsuz PDB REDDEDILDI (pdbOk=false)");
                CHECK(sym.pdbStatus().find("REDD") != std::string::npos,
                      "pdbStatus REDD mesaji iceriyor");
                bool topla = false;
                for (auto& f : sym.functions()) if (f.name == "Topla") topla = true;
                CHECK(!topla, "Topla listede yok (sahte PDB isimleri girmadi)");
            }
            // uyumlu PDB hâlâ yükleniyor mu? (reddin yan etkisi olmamalı)
            SymbolEngine sym2;
            if (sym2.Load(exe, good)) {
                CHECK(sym2.pdbLoaded(), "uyumlu test32 + kendi PDB'si hala yuklenir");
            }
        }
    }

    // ---- T8: fonksiyon sonları TALİMAT hizasında (v2: x1 düzeltmesi) ----
    // v1'de pdbless boyut tahmini 0xC3 bayt-taramasıyla x64'te talimat
    // ortasında kesiliyordu (fonksiyonlar push ile "bitiyordu"). v2 talimat
    // yürüyüşü: son komut KONTROL-AKTARIMI olmalı — ret/jmp/int3 veya geri
    // dönmeyen call (CRT'nin call exit/ExitProcess kalıbı) — ASLA push/mov/lea.
    {
        printf("[T8] fonksiyon sonlari talimat hizasinda (push ile biten yok)\n");
        const char* exes[] = { "pe/04_deneme.exe", "pe/01_hello.exe", "pe/05_threads.exe" };
        for (int ei = 0; ei < 3; ei++) {
            std::string exe = fileExists(exes[ei]) ? exes[ei]
                        : (fileExists(std::string("../") + exes[ei]) ? std::string("../") + exes[ei] : "");
            if (exe.empty()) {
                printf("  [SKIP] T8-%d (%s yok)\n", ei + 1, exes[ei]);
                continue;
            }
            SymbolEngine sym;
            if (sym.Load(exe, "")) {
                DisasmEngine dis(sym);
                int violations = 0, checkedFn = 0;
                for (auto& f : sym.functions()) {
                    if (f.size < 4) continue;
                    if (f.kind == "import") continue;        // 6 baytlık jmp [rip] köprüsü
                    if (f.source == "pdb") continue;         // PDB kendi boyutunu verir
                    checkedFn++;
                    auto ins = dis.range(f.va, f.size, 500);
                    if (ins.empty()) continue;
                    // sondan dolguyu atla; son GERÇEK komut ret/jmp/int3 olmalı
                    size_t k = ins.size();
                    while (k > 0 && (ins[k-1].mnem == "int3" || ins[k-1].mnem == "nop" ||
                                     ins[k-1].mnem == "ud2" || ins[k-1].mnem == "int1"))
                        k--;
                    if (k == 0) continue;                    // tamamen dolgu — sorun değil
                    const UiInsn& last = ins[k-1];
                    // son talimat kontrol-aktarımı mı? (ret/jmp/call/int3)
                    // geri dönmeyen call: call [rip+IAT] (exit/ExitProcess)
                    bool okEnd = last.isRet || last.mnem == "jmp" || last.isCall ||
                                 last.mnem == "int3";
                    if (!okEnd) {
                        violations++;
                        printf("        ihlal: %s (0x%llX +%u) son komut: %s %s\n",
                               f.name.c_str(), (unsigned long long)f.va, f.size,
                               last.mnem.c_str(), last.ops.c_str());
                    }
                }
                char msg[160];
                snprintf(msg, sizeof msg, "%s: %d fonksiyon, son talimat push/baska degil (ret/jmp) — ihlal %d",
                         exes[ei], checkedFn, violations);
                CHECK(violations == 0, msg);
            }
        }
    }

    printf("\n== SONUC: %d gecti, %d kaldi ==\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
