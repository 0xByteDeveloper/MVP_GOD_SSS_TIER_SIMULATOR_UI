// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/trace2.h
//  TAM İZ MOTORU — "antivirüs analizinde tüm stack koşuşunu görmeliyiz":
//   - her komut: RIP, baytlar, disasm, TÜM GPR'lar (rax..r15 + türev görünüm
//     eax/ax/al), EFLAGS + bit bit CF/PF/AF/ZF/SF/TF/IF/DF/OF, (isteğe)
//     XMM0-15 (128-bit hex), yığın penceresi, bölge sınıflandırması
//   - dallanma kararları: jcc → alındı mı, HANGİ FLAG karar verdi, hedef
//   - API olayları: dll.func(args) → dönüş
//   - kapsam: benzersiz adres sayısı (coverage ölçümü)
//   Çıktı: JSONL (satır satır — jq ile işlenebilir) + özet.
//   EXPLORE kancası: decideBranch(site, natural) → zorlanmış yön (flag flip).
// ============================================================================
#pragma once
#include "sim/simtypes.h"
#include "emulate/emulator.h"
#include <cstdio>
#include <functional>
#include <set>
#include <string>
#include <vector>

namespace gt {

class FullTracer {
public:
    FullTracer(Emulator& emu, const SimConfig& cfg);
    ~FullTracer();

    void Start(const std::string& path);          // dosyayı aç (hata sessiz)

    // Emulator::onInsn kancası — her komut ÖNCESİ
    void OnInsn(u64 addr, u32 size);
    // API olayı (process.cpp her çağrıdan sonra bildirir)
    void OnApi(const std::string& dll, const std::string& func,
               const u64 args[4], u64 ret, u64 caller, const std::string& note);
    // final satırı + özet
    void Finish(const std::string& reason, u64 exitCode, size_t instructions,
                size_t apis);

    // istatistikler (SimReport'a akar)
    size_t Insns() const { return insns_; }
    size_t Branches() const { return branches_; }
    size_t BranchesTaken() const { return branchesTaken_; }
    size_t DistinctAddrs() const { return seen_.size(); }
    const std::set<u64>& SeenAddrs() const { return seen_; }   // explore: kapsam birleşimi
    size_t ApiEvents() const { return apiEvents_; }
    std::string Summary() const;

    // EXPLORE: koşullu dallanmada doğal kararı değiştirme fırsatı.
    //   (site adresi, doğal sonuç) → istenen sonuç; doğal ile aynıysa dokunma
    std::function<bool(u64 site, bool natural)> decideBranch;

    // region sınıflandırma (iz satırlarında "region" alanı)
    std::function<std::string(u64 va)> classifyRegion;

private:
    void EmitInsn(u64 addr, u32 size);
    void ResolvePendingJcc(u64 nextAddr);        // bir önceki jcc yönünü çöz
    Emulator& emu_;
    SimConfig cfg_;
    FILE* f_ = nullptr;
    void* cs_ = nullptr;                          // csh (capstone handle)
    bool csOpen_ = false;

    u64 insns_ = 0, branches_ = 0, branchesTaken_ = 0, apiEvents_ = 0;
    u64 maxInsns_ = 4'000'000;                    // iz tavanı (dosya patlaması)

    // bekleyen jcc: yönü BİR SONRAKİ komut adresinden anlaşılır
    u64 pendingJccAddr_ = 0;
    u32 pendingJccSize_ = 0;
    std::string pendingJccMnem_, pendingJccOps_;
    JccCond pendingJccCond_ = JccCond::None;
    u64 pendingJccTarget_ = 0;
    u64 pendingJccFlags_ = 0;

    std::set<u64> seen_;
};

} // namespace gt
