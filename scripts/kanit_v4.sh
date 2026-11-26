#!/usr/bin/env bash
# ============================================================================
#  MVP_GOD_SSS_TIER_SIMULATOR_UI — scripts/kanit_v4.sh
#  v4 KANIT KOŞULARI (kullanıcı x1 + xHARDCORE + xHARDCOREMEGA):
#    - GOD MODE: TÜM korpus (x64 EXE + x86 EXE + x86 DLL + x64 DLL)
#      → "32 bit ve 64 bit de yapıldı mı, exe, dll'lerde?" sorusunun ÖLÇÜLMÜŞ cevabı
#    - DLL koşuları: standalone (inject'siz) + inject (export koşusu)
#    - API MONITOR V2: sıralı API tespiti (açmadan IAT öngörüsü + koşu gözlemi)
#    - MEGA KOŞU: fixpoint devirt (tur tur öğrenme + zincir + pseudo-C)
#  Kullanım: ./scripts/kanit_v4.sh [port] [çıktı_dizini]
# ============================================================================
set -e
cd "$(dirname "$0")/.."
PORT="${1:-27399}"
OUT="${2:-kanit}"
mkdir -p "$OUT"
export LD_LIBRARY_PATH="$PWD/third_party/lib:$LD_LIBRARY_PATH"

post() {  # $1=endpoint $2=json $3=dosya
    curl -s -m 600 -X POST "http://127.0.0.1:$PORT$1" \
        -H "Content-Type: application/json" -d "$2" > "$3"
}

run_case() {  # $1=exe $2=isim $3=mod $4=json-gövde $5=önek $6=endpoint
    ./build/bin/mvp_ui serve "$PORT" "$1" > /tmp/kanit_v4_srv.log 2>&1 &
    local SPID=$!
    sleep 2
    curl -s -m 20 "http://127.0.0.1:$PORT/api/open?exe=$1" > /dev/null
    post "${6:-/api/simulate}" "$4" "$OUT/${5}_$2.json"
    kill $SPID 2>/dev/null || true
    wait $SPID 2>/dev/null || true
    PORT=$((PORT+1))
    echo "  [x] $2 ($3)"
}

echo "== v4 KANIT KOŞULARI: x64+x86, EXE+DLL, GOD+MEGA+API MONITOR =="

# ---- [A] GOD MODE — x64 EXE'ler (BASE karşılaştırma) ----
for n in 01_hello 02_tls 03_packer 04_deneme 05_threads game_client; do
    run_case "pe/$n.exe" "$n" god \
        '{"mode":"god","budget":12,"maxIns":160000,"godStatesPerAddr":16}' god
done

# ---- [B] GOD MODE — x86 EXE'ler (x1: 32-bit) ----
for n in 06_deneme32 07_tls32 08_game32; do
    run_case "pe/$n.exe" "$n" god32 \
        '{"mode":"god","budget":12,"maxIns":160000,"godStatesPerAddr":16}' god
done

# ---- [C] GOD MODE — DLL'ler (x1: exe, dll'lerde?) ----
# x86 DLL: standalone + inject / x64 DLL: standalone + inject
run_case "pe/10_vm32.dll" "vm32_standalone" dll-standalone \
    '{"mode":"god","budget":10,"maxIns":120000,"godStatesPerAddr":16,"dllMode":1}' god
run_case "pe/10_vm32.dll" "vm32_inject" dll-inject \
    '{"mode":"god","budget":12,"maxIns":120000,"godStatesPerAddr":16,"dllMode":2,"dllExport":"PlayTurn"}' god
run_case "pe/11_vm64.dll" "vm64_standalone" dll-standalone \
    '{"mode":"god","budget":10,"maxIns":120000,"godStatesPerAddr":16,"dllMode":1}' god
run_case "pe/11_vm64.dll" "vm64_inject" dll-inject \
    '{"mode":"god","budget":12,"maxIns":120000,"godStatesPerAddr":16,"dllMode":2,"dllExport":"PlayTurn"}' god

# ---- [D] MEGA KOŞU — fixpoint devirt (xHARDCOREMEGA) ----
run_case "pe/11_vm64.dll" "vm64_inject" mega \
    '{"mode":"mega","rounds":5,"budget":8,"maxIns":120000,"godStatesPerAddr":16,"dllMode":2,"dllExport":"PlayTurn"}' mega
run_case "pe/10_vm32.dll" "vm32_inject" mega32 \
    '{"mode":"mega","rounds":5,"budget":8,"maxIns":120000,"godStatesPerAddr":16,"dllMode":2,"dllExport":"PlayTurn"}' mega
run_case "pe/game_client.exe" "gameclient" mega \
    '{"mode":"mega","rounds":6,"budget":10,"maxIns":200000,"godStatesPerAddr":16}' mega
run_case "pe/08_game32.exe" "game32" mega32 \
    '{"mode":"mega","rounds":5,"budget":10,"maxIns":160000,"godStatesPerAddr":16}' mega

# ---- [E] API MONITOR V2 — sıralı tespit (xHARDCORE) ----
run_case "pe/01_hello.exe" "hello" apimonitor \
    '{"budget":2,"maxIns":60000}' apimon /api/apimonitor
run_case "pe/06_deneme32.exe" "deneme32" apimonitor \
    '{"budget":2,"maxIns":60000}' apimon /api/apimonitor
run_case "pe/game_client.exe" "gameclient" apimonitor \
    '{"budget":3,"maxIns":120000}' apimon /api/apimonitor
run_case "pe/11_vm64.dll" "vm64_inject" apimonitor-dll \
    '{"budget":2,"maxIns":80000,"dllMode":2,"dllExport":"PlayTurn"}' apimon /api/apimonitor

# latis + iz örnekleri (son GOD koşusundan kalır)
cp -f kanit/god_states.jsonl "$OUT/god_states_ornek.jsonl" 2>/dev/null || true
head -c 200000 kanit/godmode_trace.jsonl > "$OUT/godmode_trace_ornek.jsonl" 2>/dev/null || true

# ---- insan özet tablosu ----
python3 - <<'PY'
import json, os
out = os.environ.get("OUT", "kanit")
L = []
L.append("== v4 KANIT ÖZETİ — x64+x86 / EXE+DLL / GOD+MEGA+API MONITOR ==\n")
L.append("[A/B/C] GOD MODE — mimari × tür matrisi (kullanıcı x1 cevabı):\n")
L.append(f"{'PE':<22}{'mimari':<10}{'yol':>5}{'kapsam%':>9}{'dal-çift%':>11}"
         f"{'latis':>8}{'çoklu':>7}{'nokta':>7}{'kenar':>7}")
rows = [("01_hello","god_01_hello.json","x64 EXE"),
        ("02_tls","god_02_tls.json","x64 EXE"),
        ("03_packer","god_03_packer.json","x64 EXE"),
        ("04_deneme","god_04_deneme.json","x64 EXE"),
        ("05_threads","god_05_threads.json","x64 EXE"),
        ("game_client","god_game_client.json","x64 EXE"),
        ("06_deneme32","god_06_deneme32.json","x86 EXE"),
        ("07_tls32","god_07_tls32.json","x86 EXE"),
        ("08_game32","god_08_game32.json","x86 EXE"),
        ("vm32 standalone","god_vm32_standalone.json","x86 DLL"),
        ("vm32 inject","god_vm32_inject.json","x86 DLL"),
        ("vm64 standalone","god_vm64_standalone.json","x64 DLL"),
        ("vm64 inject","god_vm64_inject.json","x64 DLL")]
for name, key, archn in rows:
    p = os.path.join(out, key)
    if not os.path.exists(p): continue
    j = json.load(open(p))
    disp = [d for d in j.get("dispatchers", []) if d.get("keyReg")]
    L.append(f"{name:<22}{archn:<10}{j['paths']:>5}{j['coveragePct']:>9}"
             f"{j['branchBothPct']:>11}{j['totalStates']:>8}{j['addrsMultiState']:>7}"
             f"{j['indirectSites']:>7}{j['indirectEdges']:>7}")
    for d in disp[:2]:
        L.append(f"   dispatcher {hex(d['site'])}: hedef {d['targets']}, anahtar {d['keyReg']}")
        for k in d.get("keyToTarget", [])[:5]:
            L.append(f"      {k}")
    L.append("")

L.append("[D] MEGA KOŞU — fixpoint devirt (xHARDCOREMEGA):\n")
L.append(f"{'hedef':<18}{'fixpoint':>9}{'tur':>5}{'yol':>5}{'kapsam%':>9}"
         f"{'nokta':>7}{'ÇÖZÜLEN':>9}{'çözüm%':>8}")
for name, key in [("vm64.dll inject","mega_vm64_inject.json"),
                  ("vm32.dll inject","mega_vm32_inject.json"),
                  ("game_client","mega_gameclient.json"),
                  ("game32","mega_game32.json")]:
    p = os.path.join(out, key)
    if not os.path.exists(p): continue
    j = json.load(open(p))
    L.append(f"{name:<18}{str(j.get('fixpoint')):>9}{len(j.get('rounds',[])):>5}"
             f"{j.get('paths',0):>5}{j['coveragePct']:>9}{j['indirectSites']:>7}"
             f"{j['resolvedSites']:>9}{j['indirectResolvedPct']:>8}")
L.append("")

L.append("[E] API MONITOR V2 — sıralı tespit (xHARDCORE):\n")
L.append(f"{'hedef':<16}{'mimari':<9}{'öngörü':>8}{'olay':>7}{'benzersiz':>10}{'eşleşme%':>10}")
for name, key in [("01_hello","apimon_hello.json"),
                  ("06_deneme32","apimon_deneme32.json"),
                  ("game_client","apimon_gameclient.json"),
                  ("vm64 inject","apimon_vm64_inject.json")]:
    p = os.path.join(out, key)
    if not os.path.exists(p): continue
    j = json.load(open(p))
    L.append(f"{name:<16}{j['arch']:<9}{j['predictedTotal']:>8}{j['timelineTotal']:>7}"
             f"{j['observedUniqueTotal']:>10}{j['observedPct']:>10}")

open(os.path.join(out, "V4_KANIT_OZETI.txt"), "w").write("\n".join(L))
print("\n".join(L))
PY
echo "kanıt yazıldı: $OUT/"
