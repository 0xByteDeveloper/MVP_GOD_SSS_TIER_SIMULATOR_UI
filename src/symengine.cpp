// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/symengine.cpp
// ============================================================================
#include "symengine.h"
#include "capdisasm.h"          // v2: PDB içerik doğrulaması (fonksiyon sonları)
#include "vendor/pdbless.h"
#include <algorithm>
#include <cstring>
#include <cctype>
#include <cstdio>
#include <memory>

// godsim PE parser (COFF sembolleri + TLS dizini)
#include "format/pe.h"

namespace ui {

// IDA tarzı string etiketi: alnum karakterlerden 14 harfa kadar, 'a' öneki
static std::string strLabel14(const std::string& s) {
    std::string r = "a";
    int k = 0;
    for (char ch : s) {
        if (isalnum((unsigned char)ch)) { r += ch; if (++k >= 14) break; }
    }
    return r;
}

bool SymbolEngine::Load(const std::string& exePath, const std::string& pdbPath) {
    exePath_ = exePath;
    pdbPath_ = pdbPath;

    std::string err;
    if (!pe_.open(exePath, &err)) {
        err_ = "PE acilamadi: " + err;
        return false;
    }
    is64_ = pe_.is64();
    imageBase_ = pe_.imageBase();
    imageSize_ = pe_.sizeOfImage();
    entryVa_ = imageBase_ + pe_.entryPointRva();

    buildImage();
    loadTlsInfo();

    // ---- PDB yükleme (öncelik sırası: verilmiş yol > exe yanında .pdb > CV debug yolu)
    std::string tryPaths;
    if (!pdbPath_.empty()) tryPaths = pdbPath_;
    else {
        // exeAdi.pdb (yanında)
        std::string base = exePath_;
        size_t dot = base.find_last_of('.');
        if (dot != std::string::npos) base = base.substr(0, dot);
        tryPaths = base + ".pdb";
        // CV debug yolundaki dosya adı da aday
        if (pe_.cvDebug().found && !pe_.cvDebug().pdbPath.empty()) {
            std::string cv = pe_.cvDebug().pdbPath;
            size_t bs = cv.find_last_of("/\\");
            if (bs != std::string::npos) cv = cv.substr(bs + 1);
            size_t ds = exePath_.find_last_of("/\\");
            std::string dir = ds == std::string::npos ? "." : exePath_.substr(0, ds);
            tryPaths += "\n" + dir + "/" + cv;
        }
    }
    std::vector<u8> pdbRaw;
    std::string firstErr;
    for (size_t pos = 0; pos <= tryPaths.size(); ) {
        size_t nl = tryPaths.find('\n', pos);
        std::string one = tryPaths.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos);
        pos = nl == std::string::npos ? tryPaths.size() + 1 : nl + 1;
        if (one.empty()) continue;
        std::string e2;
        if (readFile(one.c_str(), pdbRaw, e2)) { pdbPath_ = one; break; }
        if (firstErr.empty()) firstErr = e2;
    }

    if (!pdbRaw.empty()) {
        std::string e3;
        if (pdb_.parse(pdbRaw, e3)) {
            // ---- v2: PDB-PE EŞLEŞME DOĞRULAMASI (uyumsuz PDB reddi) ----
            // v1 her ayrıştırılabilen PDB'yi kabul ediyordu; başka bir exe'ye
            // ait PDB verilince sahte isimler/fonksiyon sınırları listeye
            // giriyordu. Artık iki aşamalı doğrulama:
            //   A) exe'de RSDS CodeView kaydı varsa: GUID+age birebir eşleşmeli
            //   B) kayıt yoksa: içerik doğrulaması — PDB'deki BOYUTLU
            //      fonksiyonların son komutları exe'de gerçekten ret/jmp ile
            //      bitmeli (≥3 kontrol; >%25 başarısız → RED)
            resolvePdbVas();                    // pf.va = RVA tabanlı çözüm
            std::string reject;
            const auto& cv = pe_.cvDebug();
            if (cv.found && cv.isRsds) {
                char g[48];
                const u8* b = cv.guid;
                snprintf(g, sizeof g,
                    "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X%02X%02X",
                    b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6],
                    b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
                std::string cvGuid(g);
                if (cvGuid != pdb_.guidStr || cv.age != pdb_.age)
                    reject = "GUID/yas uyusmazligi (exe RSDS: " + cvGuid + "+" +
                             std::to_string(cv.age) + " | PDB: " + pdb_.guidStr + "+" +
                             std::to_string(pdb_.age) + ")";
            }
            if (reject.empty()) {
                DisasmEngine dis(*this);
                int checked = 0, badEnds = 0;
                for (auto& pf : pdb_.funcs) {
                    if (!pf.size || pf.size > 0x4000) continue;
                    u64 fva = imageBase_ + pf.va;
                    auto ins = dis.range(fva, pf.size, 40000);
                    // sondan doğru: int3/nop/ud2 dolgusunu atla, son GERÇEK komut ret/jmp mi?
                    size_t k = ins.size();
                    while (k > 0 && (ins[k-1].mnem == "int3" || ins[k-1].mnem == "nop" ||
                                     ins[k-1].mnem == "ud2" || ins[k-1].mnem == "int1"))
                        k--;
                    bool okEnd = k > 0 && (ins[k-1].isRet || ins[k-1].mnem == "jmp");
                    if (!okEnd) badEnds++;
                    checked++;
                }
                if (checked >= 3 && badEnds * 4 > checked)
                    reject = "icerik dogrulamasi basarisiz (" + std::to_string(badEnds) +
                             "/" + std::to_string(checked) +
                             " fonksiyon sonu ret/jmp degil)";
            }
            if (!reject.empty()) {
                pdbOk_ = false;
                pdbStatus_ = "PDB REDDED (bu exe'ye ait degil): " + reject +
                            " → pdbless+COFF moduna dusuldu";
            } else {
                pdbOk_ = true;
                pdbStatus_ = "PDB OK: " + pdbPath_ + " (" +
                             std::to_string(pdb_.funcs.size()) + " fonksiyon, " +
                             std::to_string(pdb_.globals.size()) + " global, GUID " +
                             pdb_.guidStr + ", age " + std::to_string(pdb_.age) + ")";
            }
        } else {
            pdbStatus_ = "PDB acilamadi: " + e3 + " → pdbless+COFF moduna dusuldu";
        }
    } else {
        pdbStatus_ = "PDB yok → PDBless tespit + COFF sembolleri (i4M yaklaşım: sub_XXXX)";
    }

    // ---- pdbless tarama (PDB olsa bile çalışır — çapraz doğrulama; PDB yoksa asıl kaynak)
    pdbless_ = std::make_unique<pdbscope::PdblessAnalyzer>();
    pdbscope::PdblessOpts po;
    std::string perr;
    pdbless_->analyze(pe_, po, &perr);

    discoverFunctions();
    scanStringsOwn();

    // ---- modüller (import DLL'leri)
    mods_.clear();
    {
        std::vector<pdbscope::ImportEntry> imports;
        std::string ie;
        if (pe_.readImports(imports, &ie)) {
            UiModule cur;
            for (auto& im : imports) {
                if (im.dll != cur.dll) {
                    if (!cur.dll.empty()) mods_.push_back(std::move(cur));
                    cur = UiModule();
                    cur.dll = im.dll;
                    // DLL adını büyük harfe (ıvır zıvır tutarlılık)
                }
                cur.funcs.push_back(im.name.empty()
                    ? ("ord#" + std::to_string(im.ordinal)) : im.name);
            }
            if (!cur.dll.empty()) mods_.push_back(std::move(cur));
        }
    }
    return true;
}

void SymbolEngine::buildImage() {
    // i4MConsoleLoader yaklaşımı: exe'yi AÇMADAN belleğe "process gibi" ser:
    //   image_[rva] = bayt. Bölümler raw→virtual, header 4KB'ye kopya.
    image_.assign(imageSize_, 0);
    const auto& raw = pe_.raw();
    size_t hdr = std::min<size_t>(0x1000, raw.size());
    if (hdr) memcpy(image_.data(), raw.data(), hdr);
    // bölümleri ham dosyadan RVA'ya ser (dosya ofseti rvaToOffset ile)
    for (auto& s : pe_.sections()) {
        u32 copy = std::min(s.sizeOfRawData, s.virtualSize);
        if (!copy) continue;
        if ((u64)s.virtualAddress + copy > imageSize_) copy = imageSize_ - s.virtualAddress;
        if (s.virtualAddress + copy <= imageSize_ && copy <= s.sizeOfRawData) {
            u32 fileOff = 0;
            if (pe_.rvaToOffset(s.virtualAddress, fileOff) && fileOff + copy <= raw.size())
                memcpy(image_.data() + s.virtualAddress, raw.data() + fileOff, copy);
        }
    }
    // bölümler (UI için)
    secs_.clear();
    for (auto& s : pe_.sections()) {
        UiSection u;
        u.name = s.name;
        u.va = imageBase_ + s.virtualAddress;
        u.vsize = s.virtualSize;
        u.rawsize = s.sizeOfRawData;
        u.chars = s.characteristics;
        u.exec = (s.characteristics & 0x20000000) != 0;
        u.write = (s.characteristics & 0x80000000) != 0;
        u.read = (s.characteristics & 0x40000000) != 0;
        secs_.push_back(u);
    }
}

void SymbolEngine::loadTlsInfo() {
    hasTls_ = false;
    tlsCallbacks_.clear();
    // godsim PE parser: TLS dizini + callback'ler
    gt::PE gpe;
    if (!gpe.Load(exePath_)) return;
    if (!gpe.HasTLS()) return;
    hasTls_ = true;
    tlsCallbacksVa_ = gpe.TlsCallbacksVa();
    u64 arr = tlsCallbacksVa_;
    if (!arr) return;
    for (int i = 0; i < 64; i++) {
        u64 cb = 0;
        u64 va = arr + (u64)i * (is64_ ? 8 : 4);
        if (!readVa(va, &cb, is64_ ? 8 : 4)) break;
        if (!cb) break;
        tlsCallbacks_.push_back(cb);
    }
}

std::string SymbolEngine::subName(u64 va) const {
    char b[32];
    snprintf(b, sizeof b, "sub_%08llX", (unsigned long long)va);
    return b;
}

void SymbolEngine::resolvePdbVas() {
    // PDBX PE yapısını EL YAPIMI kur (32-bit kısıtını atlat: imageBase=0 →
    // f.va = RVA olur; UI va = imageBase + rva)
    PE p32;
    p32.imageBase = 0;
    p32.sizeOfImage = imageSize_;
    p32.entryRva = pe_.entryPointRva();
    for (auto& s : pe_.sections()) {
        PESection ps;
        ps.name = s.name;
        ps.va = s.virtualAddress;
        ps.vsz = s.virtualSize;
        ps.raw = s.sizeOfRawData;   // (ham boyut — yalnız bilgi)
        ps.rsz = s.sizeOfRawData;
        ps.chars = s.characteristics;
        p32.secs.push_back(ps);
    }
    resolveVAs(pdb_, &p32);     // isim/prototip/kısa-ad düzenlenir (VA=RVA)
}

void SymbolEngine::discoverFunctions() {
    funcs_.clear();

    // 1) COFF sembol tablosu (MinGW üretimi — gerçek isimler!)
    //    öncelik: isim EŞLEŞMESİ pdbless fonksiyonlarını ADLANDIRIR
    std::unordered_map<u64, std::string> coffNames;
    {
        gt::PE gpe;
        if (gpe.Load(exePath_)) {
            for (auto& s : gpe.Symbols()) {
                if (!s.isFunction || !s.size) continue;
                if (coffNames.find(s.va) == coffNames.end())
                    coffNames[s.va] = s.name;
                // ayrıca fonksiyon listesine girer (boyutu varsa)
            }
        }
    }

    // 2) PDB (varsa) — en zengin kaynak: isim + tip + locals
    if (pdbOk_) {
        resolvePdbVas();     // v2: Load() içinde zaten çözülmiş olabilir — idempotent
        for (auto& pf : pdb_.funcs) {
            UiFunction f;
            f.va = imageBase_ + pf.va;
            f.size = pf.size;
            f.name = pf.shortName.empty() ? (pf.name.empty() ? subName(f.va) : pf.name) : pf.shortName;
            if (f.name.empty()) f.name = subName(f.va);
            f.kind = "func";
            f.cls = "PDB";
            f.source = "pdb";
            f.proto = pf.proto;
            // VA çakışması (ör. EP ile aynı adres): önceki kayıt korunur
            bool dup = false;
            for (auto& e : funcs_) if (e.va == f.va) { dup = true; break; }
            if (!dup) funcs_.push_back(f);
        }
    }

    // 3) pdbless fonksiyonlar (PDB yoksa ana kaynak; varsa çapraz doğrulama)
    if (pdbless_) {
        for (auto& pl : pdbless_->functions()) {
            u64 va = imageBase_ + pl.rva;
            // COFF ismi var mı? (sub_XXXX'i gerçek isimle değiştir)
            std::string nm = pl.name;
            auto cit = coffNames.find(va);
            if (cit != coffNames.end() && !cit->second.empty()) nm = cit->second;
            if (nm.rfind("sub_", 0) == 0) {
                auto cit2 = coffNames.find(va);
                if (cit2 != coffNames.end()) nm = cit2->second;
            }
            UiFunction f;
            f.va = va;
            f.size = pl.size;
            f.name = nm;
            f.kind = pl.kind;
            f.cls = pl.classStr();
            f.source = "pdbless";
            f.callerCount = (u32)pl.callerCount;
            // PDB'den zaten varsa ekleme (öncelik)
            bool dup = false;
            for (auto& e : funcs_) if (e.va == f.va) { dup = true; break; }
            if (!dup) funcs_.push_back(f);
        }
    }

    // 4) COFF sembolleri pdbless listesinde olmayan fonksiyonlar
    {
        gt::PE gpe;
        if (gpe.Load(exePath_)) {
            for (auto& s : gpe.Symbols()) {
                if (!s.isFunction) continue;
                bool exists = false;
                for (auto& e : funcs_) if (e.va == s.va) { exists = true; break; }
                if (exists) continue;
                UiFunction f;
                f.va = s.va;
                f.size = (u32)s.size;
                f.name = s.name.empty() ? subName(s.va) : s.name;
                f.kind = "func";
                f.cls = "COFF";
                f.source = "coff";
                funcs_.push_back(f);
            }
        }
    }

    // 0+TLS) EP ve TLS callback'ler — sembol isimleri zaten listeye girdiyse
    // VA çakışmasında isimli kayıt kazanır (ör. test32: EP = Topla'nın adresi)
    {
        bool dup = false;
        for (auto& e : funcs_) if (e.va == entryVa_) { dup = true; break; }
        if (!dup) {
            UiFunction f;
            f.va = entryVa_;
            f.name = "EntryMain";
            f.kind = "entry";
            f.cls = "ENTRY";
            f.source = "entry";
            funcs_.push_back(f);
        }
    }
    for (size_t ti = 0; ti < tlsCallbacks_.size(); ti++) {
        u64 cb = tlsCallbacks_[ti];
        bool dup = false;
        for (auto& e : funcs_) if (e.va == cb) { dup = true; break; }
        if (dup) continue;
        UiFunction f;
        f.va = cb;
        f.name = "TlsCallback_" + std::to_string(ti) + "_" + subName(cb).substr(4);
        f.kind = "tls";
        f.cls = "CERTAIN";
        f.source = "tls";
        funcs_.push_back(f);
    }

    // sırala + indeksle
    std::sort(funcs_.begin(), funcs_.end(), [](const UiFunction& a, const UiFunction& b) {
        return a.va < b.va;
    });
    funcByVa_.clear();
    for (size_t i = 0; i < funcs_.size(); i++) funcByVa_[funcs_[i].va] = i;
    sorted_ = funcs_;
}

void SymbolEngine::scanStringsOwn() {
    // IDA tarzı string tarama: başlatılmış veri bölümlerinde null-sonlu ASCII
    strs_.clear();
    if (image_.empty()) return;
    for (auto& s : pe_.sections()) {
        if (!(s.characteristics & 0x40)) continue;      // CNT_INITIALIZED_DATA
        u32 n = std::min(s.sizeOfRawData, s.virtualSize);
        if (n < 5) continue;
        u64 secVa = imageBase_ + s.virtualAddress;
        const u8* p = vaPtr(secVa, n);
        if (!p) continue;
        u32 i = 0;
        while (i < n && strs_.size() < 60000) {
            if (p[i] < 0x20 || p[i] > 0x7E) { i++; continue; }
            u32 j = i;
            while (j < n && p[j] >= 0x20 && p[j] <= 0x7E) j++;
            u32 len = j - i;
            if (j < n && p[j] == 0 && len >= 5 && len <= 4096) {
                UiString us;
                us.va = secVa + i;
                us.text.assign((const char*)p + i, std::min<size_t>(len, 200));
                us.label = strLabel14(us.text);
                // etiket çakışması → _2, _3...
                bool clash;
                int k = 1;
                do {
                    clash = false;
                    for (auto& e : strs_) if (e.label == us.label) { clash = true; break; }
                    if (clash) {
                        char b[24]; snprintf(b, sizeof b, "_%d", ++k);
                        us.label = strLabel14(us.text) + b;
                    }
                } while (clash && k < 999);
                strs_.push_back(std::move(us));
                i = j + 1;
            } else {
                i = j > i ? j : i + 1;
            }
        }
    }
}

const u8* SymbolEngine::vaPtr(u64 va, size_t len) const {
    if (image_.empty()) return nullptr;
    if (va < imageBase_) return nullptr;
    u64 rva = va - imageBase_;
    if (rva + len > image_.size()) return nullptr;
    return &image_[(size_t)rva];
}

bool SymbolEngine::readVa(u64 va, void* dst, size_t len) const {
    const u8* p = vaPtr(va, len);
    if (!p) return false;
    memcpy(dst, p, len);
    return true;
}

std::string SymbolEngine::stringAt(u64 va, size_t maxLen) const {
    std::string out;
    const u8* p = vaPtr(va, maxLen);
    if (!p) return out;
    for (size_t i = 0; i < maxLen && p[i]; i++) {
        if (p[i] < 0x20 || p[i] > 0x7E) return std::string();
        out += (char)p[i];
        if (out.size() >= maxLen) break;
    }
    return out.size() >= 4 ? out : std::string();
}

const UiFunction* SymbolEngine::funcExact(u64 va) const {
    auto it = funcByVa_.find(va);
    return it == funcByVa_.end() ? nullptr : &funcs_[it->second];
}

const UiFunction* SymbolEngine::funcContaining(u64 va) const {
    // sorted_ VA'ya göre; kapsayan: en küçük va <= hedef ve va+size > hedef
    size_t lo = 0, hi = sorted_.size();
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (sorted_[mid].va <= va) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return nullptr;
    const UiFunction* f = &sorted_[lo - 1];
    if (f->size && va < f->va + f->size) return f;
    // boyutu bilinmiyorsa: sonraki fonksiyona kadar kabul et (IDA da böyle yapar)
    if (!f->size && lo < sorted_.size() && va < sorted_[lo].va) return f;
    return nullptr;
}

std::string SymbolEngine::symbolAt(u64 va) const {
    const UiFunction* ex = funcExact(va);
    if (ex) return ex->name;
    const UiFunction* c = funcContaining(va);
    if (c) {
        char b[64];
        snprintf(b, sizeof b, "+%llX", (unsigned long long)(va - c->va));
        return c->name + b;
    }
    return "";
}

std::string SymbolEngine::nameFor(u64 va) const {
    std::string s = symbolAt(va);
    if (!s.empty() && s[0] != '+') return s;
    return subName(va);
}

} // namespace ui
