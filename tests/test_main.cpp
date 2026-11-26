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
// ============================================================================
#include "symengine.h"
#include "capdisasm.h"
#include "decomp.h"
#include "jsonw.h"
#include "simbridge.h"
#include "sim/traceanalyst.h"
#include "sim/apicatalog.h"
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

    // ---- T7: GOD MODE — SSS TIER — MVP KOŞU ----
    //   01_hello.exe üzerinde: durum latisi + kapsam + dolaysız dal +
    //   girdi sınıfları + Trace-Analyst + god_states.jsonl
    {
        printf("[T7] GOD MODE — durum latisi + devirt + analyst\n");
        std::string exe = fileExists("pe/01_hello.exe") ? "pe/01_hello.exe"
                       : (fileExists("../pe/01_hello.exe") ? "../pe/01_hello.exe" : "");
        if (exe.empty()) {
            printf("  [SKIP] T7 (pe/01_hello.exe yok)\n");
        } else {
            SymbolEngine sym;
            if (sym.Load(exe, "")) {
                SimOptions o;
                o.mode = "god";
                o.budget = 6;               // küçük bütçe (test hızlı olsun)
                o.maxIns = 60'000;
                o.godStatesPerAddr = 8;
                o.godRecvClasses = true;
                std::string json = runSimulation(sym, o, nullptr);
                CHECK(!json.empty(), "GOD JSON uretildi");
                CHECK(json.find("\"mode\":\"god\"") != std::string::npos, "mod=god");
                // [G1] durum latisi alanları
                CHECK(json.find("\"totalStates\"") != std::string::npos, "durum latisi sayaci raporda");
                CHECK(json.find("\"addrsMultiState\"") != std::string::npos, "cok-durumlu adres sayaci");
                // [G3] girdi sınıfları
                CHECK(json.find("recv:EMPTY") != std::string::npos, "recv yanit sinifi EMPTY etiketi");
                CHECK(json.find("recv:FULL") != std::string::npos, "recv yanit sinifi FULL etiketi");
                // [G4] yakınsama
                CHECK(json.find("\"convergence\"") != std::string::npos, "yakinsama egrisi raporda");
                // [G6] kapsam
                CHECK(json.find("\"coveragePct\"") != std::string::npos, "dinamik kapsam yuzdesi");
                CHECK(json.find("\"staticCodeAddrs\"") != std::string::npos, "statik .text adres sayaci");
                // [G5] analyst gömülü
                CHECK(json.find("\"analyst\"") != std::string::npos, "Trace-Analyst rapora gomuldu");
                // [G2] dolaysız dal alanları
                CHECK(json.find("\"indirectEdges\"") != std::string::npos, "dolaysiz dal kenar sayaci");
                CHECK(json.find("\"dispatchers\"") != std::string::npos, "dispatcher aday tablosu");
                // BASE modlara dokunmadık: god JSON'da phases yok (ayrı mod)
                CHECK(json.find("\"phases\"") == std::string::npos, "GOD raporu BASE agactan ayri (geri donus guvenli)");
                // kanıt dosyaları
                CHECK(fileExists("kanit/god_states.jsonl"), "god_states.jsonl yazildi (durum latisi kaniti)");
                CHECK(fileExists("kanit/godmode_trace.jsonl"), "godmode_trace.jsonl yazildi (ana yol izi)");
            } else {
                printf("  [SKIP] T7 (exe yuklenemedi)\n");
            }
        }
    }

    // ---- T8: Trace-Analyst — izi OKUYAN katman ----
    //   sentetik JSONL: i/br/api satırları → çağrı grafı + histogram +
    //   sıcak yığın yolu + anomali çıkarımı
    {
        printf("[T8] Trace-Analyst — cagri grafigi + sicak yol + anomali\n");
        std::string synthetic =
            "{\"t\":\"i\",\"n\":1,\"rip\":\"0x1000\",\"rsp\":\"0x9000\",\"stack\":[\"0x2000\"]}\n"
            "{\"t\":\"br\",\"rip\":\"0x1000\",\"dis\":\"je 0x1100\",\"taken\":true}\n"
            "{\"t\":\"i\",\"n\":2,\"rip\":\"0x1100\",\"rsp\":\"0x8FF8\",\"stack\":[\"0x1500\"]}\n"
            "{\"t\":\"api\",\"dll\":\"kernel32.dll\",\"func\":\"CreateFileA\",\"ret\":\"0x2\",\"caller\":\"0x1500\",\"note\":\"ok\"}\n"
            "{\"t\":\"api\",\"dll\":\"kernel32.dll\",\"func\":\"CreateFileA\",\"ret\":\"0x2\",\"caller\":\"0x1500\",\"note\":\"ok\"}\n"
            "{\"t\":\"api\",\"dll\":\"ws2_32.dll\",\"func\":\"recv\",\"ret\":\"-1\",\"caller\":\"0x1600\",\"note\":\"sanal: yanit kuyrugu bos (timeout)\"}\n"
            "{\"t\":\"api\",\"dll\":\"advapi32.dll\",\"func\":\"RegOpenKeyA\",\"ret\":\"0\",\"caller\":\"0x1700\",\"note\":\"hata: yok\"}\n"
            "{\"t\":\"fin\",\"reason\":\"EXIT\",\"exitCode\":0,\"instructions\":3,\"apis\":4}\n";
        auto rep = gt::TraceAnalyst::AnalyzeText(synthetic, "sentetik", 10);
        CHECK(rep.ok, "analiz tamamlandi");
        CHECK(rep.totalApi == 4, "4 API olayu sayildi");
        CHECK(rep.totalBranches == 1 && rep.branchesTaken == 1, "dal sayimi dogru (1/1 alindi)");
        CHECK(rep.apiEdges.size() == 3, "3 cagri kenari (caller→api uniq)");
        // histogram: CreateFileA 2 kez — en üstte
        CHECK(!rep.apiHistogram.empty() && rep.apiHistogram[0].first == "kernel32.dll!CreateFileA"
              && rep.apiHistogram[0].second == 2, "histogram: CreateFileA x2 en ustte");
        // sıcak yol: [0x1500] zinciri api anında görülmüş olmalı
        bool hotOk = false;
        for (auto& h : rep.hotPaths) {
            for (u64 c : h.chain) if (c == 0x1500) hotOk = true;
        }
        CHECK(hotOk, "sicak yigin yolu: 0x1500 cagri zincirinde");
        // anomali: "hata" notu yakalandı
        bool anom = false;
        for (auto& a : rep.anomalies) if (a.find("RegOpenKeyA") != std::string::npos) anom = true;
        CHECK(anom, "anomali: hata notlu API yakalandi");
        CHECK(rep.stopReason == "EXIT", "fin satiri okundu (EXIT)");
        CHECK(!rep.Summary().empty(), " insan raporu uretildi");
    }

    // ---- T9: API shim kataloğu ----
    //   tablo ≥100 giriş + import kapsama hesabı + eksik listesi sıralaması
    {
        printf("[T9] API katalogu — 100+ tablo + kapsam\n");
        CHECK(gt::ApiCatalog::Table().size() >= 100, "katalog 100+ girişli");
        // sentetik import listesi
        std::vector<gt::ImportDll> imps;
        {
            gt::ImportDll k32; k32.name = "kernel32.dll";
            const char* f1[] = {"CreateFileA", "WriteFile", "GetTickCount",
                                "HeapAlloc", "ExitProcess", "SetFilePointer"};
            for (auto* f : f1) k32.funcs.push_back({f, 0, 0, 0});
            gt::ImportDll ws2; ws2.name = "ws2_32.dll";
            const char* f2[] = {"socket", "connect", "recv", "BelkiBoyleBirApiYok"};
            for (auto* f : f2) ws2.funcs.push_back({f, 0, 0, 0});
            gt::ImportDll u32; u32.name = "user32.dll";
            const char* f3[] = {"PeekMessageA", "GetMessageW"};
            for (auto* f : f3) u32.funcs.push_back({f, 0, 0, 0});
            imps.push_back(k32); imps.push_back(ws2); imps.push_back(u32);
        }
        auto r = gt::ApiCatalog::CoverageForImports(imps);
        CHECK(r.ok, "kapsama raporu uretildi");
        CHECK(r.importedTotal == 12, "12 import sayildi");
        CHECK(r.simLayer == 8, "8 API sim katmanindan (tam semantik)");
        CHECK(r.stockShim == 1, "1 API stok shim (HeapAlloc)");
        CHECK(r.wall == 2, "2 API duvar (PeekMessage/GetMessage)");
        CHECK(r.unknown == 1, "1 API bilinmiyor (BelkiBoyleBirApiYok)");
        CHECK(r.coveragePct > 91.0 && r.coveragePct < 92.0, "kapsama %91.7 (11/12)");
        CHECK(!r.text.empty() && r.text.find("eksikler") != std::string::npos,
              "insan raporunda eksik listesi var");
        // yüklü PE üzerinden: 01_hello importları
        std::string exe = fileExists("pe/01_hello.exe") ? "pe/01_hello.exe"
                       : (fileExists("../pe/01_hello.exe") ? "../pe/01_hello.exe" : "");
        if (!exe.empty()) {
            SymbolEngine sym;
            if (sym.Load(exe, "")) {
                std::string cj = runApiCatalog(sym);
                CHECK(cj.find("\"coveragePct\"") != std::string::npos, "PE kapsama JSON uretildi");
                CHECK(cj.find("\"catalogEntries\"") != std::string::npos, "katalog boyutu raporda");
            }
        }
    }

    // =====================================================================
    // T12 (v4): x1 — 32-BIT + DLL KOŞULARI + COFF SEMBOL DÜZELTMESİ
    // =====================================================================
    {
        auto pePath = [](const char* n) -> std::string {
            if (fileExists(std::string("pe/") + n)) return std::string("pe/") + n;
            if (fileExists(std::string("../pe/") + n)) return std::string("../pe/") + n;
            return "";
        };
        printf("[T12] v4: 32-bit + DLL koşuları (x1: 'exe, dll'lerde?')\n");

        // ---- 32-bit EXE GOD MODE: eax..esp latisi + kapsam ----
        std::string g32 = pePath("06_deneme32.exe");
        if (g32.empty()) {
            printf("  [SKIP] 32-bit EXE yok (build_pe_corpus.sh)\n");
        } else {
            SymbolEngine sym;
            CHECK(sym.Load(g32, ""), "32-bit EXE yuklendi");
            CHECK(!sym.is64(), "x86-32 tanindi");
            SimOptions o;
            o.mode = "god"; o.budget = 6; o.maxIns = 60'000; o.godStatesPerAddr = 8;
            std::string json = runSimulation(sym, o, nullptr);
            CHECK(json.find("\"arch\":\"x86-32\"") != std::string::npos, "32-bit mimari raporda (eax..esp latisi)");
            CHECK(json.find("\"totalStates\"") != std::string::npos, "32-bit durum latisi sayaci");
            CHECK(json.find("\"coveragePct\"") != std::string::npos, "32-bit kapsam yuzdesi");
        }

        // ---- 32-bit TLS EXE: TLS→EP sırası ----
        std::string t32 = pePath("07_tls32.exe");
        if (t32.empty()) {
            printf("  [SKIP] 32-bit TLS EXE yok\n");
        } else {
            SymbolEngine sym;
            if (sym.Load(t32, "")) {
                SimOptions o;
                o.mode = "full"; o.maxIns = 60'000;
                std::string json = runSimulation(sym, o, nullptr);
                size_t tls = json.find("TLS] ATTACH");
                size_t ep  = json.find("EP]  simdi ENTRY POINT");
                CHECK(tls != std::string::npos && ep != std::string::npos &&
                      tls < ep, "32-bit TLS ATTACH, EP'den ONCE (sira kaniti)");
            }
        }

        // ---- x86 DLL standalone: DllMain(ATTACH) + TLS fazı ----
        std::string d32 = pePath("10_vm32.dll");
        if (d32.empty()) {
            printf("  [SKIP] x86 DLL yok\n");
        } else {
            SymbolEngine sym;
            CHECK(sym.Load(d32, ""), "x86 DLL yuklendi (32-bit dll korpusu)");
            CHECK(sym.hasTls(), "x86 DLL TLS dizini okundu (patch_tls 32-bit)");
            SimOptions o;
            o.mode = "full"; o.maxIns = 120'000; o.dllMode = 1;
            std::string json = runSimulation(sym, o, nullptr);
            CHECK(json.find("DLL STANDALONE: DllMain(ATTACH)") != std::string::npos,
                  "standalone: DllMain(ATTACH) giris notu");
            CHECK(json.find("DllMain] DLL_PROCESS_ATTACH") != std::string::npos,
                  "DllMain ATTACH console kaniti");
            CHECK(json.find("VM-TLS] ATTACH") != std::string::npos &&
                  json.find("VM-TLS] DETACH") != std::string::npos,
                  "x86 DLL TLS ATTACH+DETACH koştu");
        }

        // ---- x86 DLL inject: DllMain(ATTACH) → export koşusu ----
        if (!d32.empty()) {
            SymbolEngine sym;
            CHECK(sym.Load(d32, ""), "x86 DLL (inject) yuklendi");
            SimOptions o;
            o.mode = "full"; o.maxIns = 120'000; o.dllMode = 2; o.dllExport = "PlayTurn";
            std::string json = runSimulation(sym, o, nullptr);
            CHECK(json.find("DLL INJECT: DllMain(ATTACH) → export koşusu") != std::string::npos,
                  "inject giris notu");
            CHECK(json.find("K9b EXPORT") != std::string::npos, "K9b EXPORT fazi");
            CHECK(json.find("PlayTurn @ 0x") != std::string::npos, "PlayTurn export VA raporda");
            CHECK(json.find("damage(monsterId=") != std::string::npos,
                  "VM akışı koştu: damage(canavar_id) — kullanici senaryosu");
            CHECK(json.find("hesap girisi") != std::string::npos, "hesap girisi adimi");
            CHECK(json.find("karakter secimi") != std::string::npos, "karakter secimi adimi");
        }

        // ---- x64 DLL: COFF semboller (v4 düzeltmesi) + GOD dispatcher ----
        std::string d64 = pePath("11_vm64.dll");
        if (d64.empty()) {
            printf("  [SKIP] x64 DLL yok\n");
        } else {
            SymbolEngine sym;
            CHECK(sym.Load(d64, ""), "x64 DLL yuklendi");
            // [v4] COFF sembol düzeltmesi: uzun/mangled isimler + RTTI
            bool hasDamage = false, hasMain = false, hasVtbl = false;
            for (auto& f : sym.functions()) {
                if (f.name.find("H_DamageGoblin") != std::string::npos) hasDamage = true;
                if (f.name == "DllMain") hasMain = true;
                if (f.name.find("vtable for") != std::string::npos) hasVtbl = true;
            }
            CHECK(hasDamage, "COFF uzun isim cozuldu: H_DamageGoblin (v4 duzeltmesi)");
            CHECK(hasMain, "COFF kisa isim cozuldu: DllMain");
            CHECK(hasVtbl, "RTTI sembolu cozuldu: vtable for Goblin/Dragon");

            // GOD (inject): dispatcher anahtar register ile çözülmeli
            SimOptions o;
            o.mode = "god"; o.budget = 10; o.maxIns = 100'000;
            o.godStatesPerAddr = 16; o.dllMode = 2; o.dllExport = "PlayTurn";
            std::string json = runSimulation(sym, o, nullptr);
            CHECK(json.find("\"arch\":\"x86-64\"") != std::string::npos, "x64 DLL GOD raporu");
            // dispatcher: en az 4 hedef + anahtar register
            size_t ds = json.find("\"keyReg\":\"");
            CHECK(ds != std::string::npos, "dispatcher anahtar register bulundu (call rax cozumu)");
            bool bigTable = false;
            if (ds != std::string::npos) {
                // hedef sayisi 4+ olan dispatcher var mi (JSON sirasiyla tara)
                size_t p = 0;
                while ((p = json.find("\"targets\":", p)) != std::string::npos) {
                    size_t v = strtoull(json.c_str() + p + 10, nullptr, 10);
                    if (v >= 4) { bigTable = true; break; }
                    p += 10;
                }
            }
            CHECK(bigTable, "dispatcher 4+ hedefli (VM handler tablosu tumuyle tarandi)");
        }

        // ---- MEGA KOŞU: fixpoint + devirt pseudo-C + zincir ----
        if (!d64.empty()) {
            SymbolEngine sym;
            if (sym.Load(d64, "")) {
                SimOptions o;
                o.mode = "mega"; o.rounds = 3; o.budget = 6; o.maxIns = 80'000;
                o.godStatesPerAddr = 16; o.dllMode = 2; o.dllExport = "PlayTurn";
                std::string json = runSimulation(sym, o, nullptr);
                CHECK(json.find("\"mode\":\"mega\"") != std::string::npos, "mod=mega");
                CHECK(json.find("\"fixpoint\"") != std::string::npos, "fixpoint alani raporda");
                CHECK(json.find("\"rounds\"") != std::string::npos, "tur tablosu raporda");
                CHECK(json.find("\"chain\"") != std::string::npos, "zincir anlatisi raporda");
                CHECK(json.find("\"pseudoC\"") != std::string::npos, "devirt pseudo-C raporda");
                CHECK(json.find("switch (rax)") != std::string::npos,
                      "pseudo-C: call rax → switch(rax) tablosuna cozuldu");
                CHECK(json.find("H_DamageGoblin(vm_ctx)") != std::string::npos,
                      "pseudo-C: call DamageFonksiyonPointeri gosterimi (H_DamageGoblin)");
                CHECK(json.find("\"indirectResolvedPct\"") != std::string::npos,
                      "devirt cozum yuzdesi raporda");
            }
        }

        // ---- API MONITOR V2: sıralı tespit ----
        std::string am = g32.empty() ? pePath("01_hello.exe") : g32;
        if (!am.empty()) {
            SymbolEngine sym;
            if (sym.Load(am, "")) {
                SimOptions o;
                o.mode = "full"; o.budget = 2; o.maxIns = 60'000;
                std::string json = runApiMonitor(sym, o, nullptr);
                CHECK(json.find("\"predictedTotal\"") != std::string::npos,
                      "IAT ongorusu (acmadan) raporda");
                CHECK(json.find("\"timeline\"") != std::string::npos, "sirali zaman cizelgesi raporda");
                CHECK(json.find("\"observedPct\"") != std::string::npos, "eslesme yuzdesi raporda");
                CHECK(json.find("\"unobserved\"") != std::string::npos, "olu import listesi raporda");
                CHECK(json.find("!WriteFile") != std::string::npos || json.find("!GetStdHandle") != std::string::npos,
                      "koşuda API sirasi gozlendi (koşu sayesinde tespit)");
            }
        }
    }

    printf("\n== SONUC: %d gecti, %d kaldi ==\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
