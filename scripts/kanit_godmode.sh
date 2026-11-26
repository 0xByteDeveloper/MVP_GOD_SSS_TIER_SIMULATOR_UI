#!/usr/bin/env bash
# ============================================================================
#  MVP_GOD_SSS_TIER_SIMULATOR_UI — scripts/kanit_godmode.sh
#  GOD MODE kanıt koşuları: tüm korpus PE'leri koşar, JSON yanıtları
#  kanit/ altına yazar (kanıt ciktiları için).
#  Kullanım: ./scripts/kanit_godmode.sh [port] [hedef_dizin]
# ============================================================================
set -e
cd "$(dirname "$0")/.."
PORT="${1:-27199}"
OUT="${2:-kanit}"
mkdir -p "$OUT"
export LD_LIBRARY_PATH="$PWD/third_party/lib:$LD_LIBRARY_PATH"

run_god() {  # $1=exe $2=isim $3=bütçe $4=maxIns
    ./build/bin/mvp_ui serve $((PORT)) "$1" > /tmp/kanit_srv.log 2>&1 &
    local SPID=$!
    sleep 2
    curl -s -m 300 -X POST "http://127.0.0.1:$PORT/api/simulate" \
        -H "Content-Type: application/json" \
        -d "{\"mode\":\"god\",\"budget\":$3,\"maxIns\":$4,\"godStatesPerAddr\":16}" \
        > "$OUT/god_$2.json"
    curl -s -m 30 "http://127.0.0.1:$PORT/api/apicatalog" > "$OUT/apicatalog_$2.json"
    kill $SPID 2>/dev/null || true
    wait $SPID 2>/dev/null || true
    PORT=$((PORT+1))
    echo "  [x] $2"
}

echo "== GOD MODE kanit koşuları =="
run_god pe/01_hello.exe     hello      8  60000
run_god pe/02_tls.exe       tls        10 120000
run_god pe/03_packer.exe    packer     10 150000
run_god pe/04_deneme.exe    deneme     8  120000
run_god pe/05_threads.exe   threads    12 150000
run_god pe/game_client.exe  gameclient 14 200000

# latis + iz örnekleri (game_client koşusundan kalır — son koşu)
cp -f kanit/god_states.jsonl  "$OUT/god_states_ornek.jsonl" 2>/dev/null || true
head -c 200000 kanit/godmode_trace.jsonl > "$OUT/godmode_trace_ornek.jsonl" 2>/dev/null || true

# insan raporu
python3 - << 'PY'
import json, os
out = os.environ.get("OUT", "kanit")
lines = []
lines.append("== GOD MODE — SSS TIER — MVP KOSU: kanit ozeti ==\n")
rows = [("01_hello","hello"),("02_tls","tls"),("03_packer","packer"),
        ("04_deneme","deneme"),("05_threads","threads"),("game_client","gameclient")]
lines.append(f"{'PE':<14}{'yol':>5}{'kapsam%':>9}{'dal-cift%':>11}{'latis':>8}{'coklu':>7}{'kenar':>7}{'disp':>6}")
for name, key in rows:
    p = os.path.join(out, f"god_{key}.json")
    if not os.path.exists(p): continue
    j = json.load(open(p))
    lines.append(f"{name:<14}{j['paths']:>5}{j['coveragePct']:>9}{j['branchBothPct']:>11}"
                 f"{j['totalStates']:>8}{j['addrsMultiState']:>7}{j['indirectEdges']:>7}"
                 f"{len(j.get('dispatchers',[])):>6}")
    for d in j.get("dispatchers", [])[:2]:
        lines.append(f"   dispatcher {hex(d['site'])}: hedef {d['targets']}, "
                     f"durum {d['distinctStates']}, anahtar {d.get('keyReg') or '?'}")
        for k in d.get("keyToTarget", [])[:4]:
            lines.append(f"      {k}")
    ac = os.path.join(out, f"apicatalog_{key}.json")
    if os.path.exists(ac):
        c = json.load(open(ac))
        lines.append(f"   API kapsama: {c['coveragePct']}% ({c['simLayer']} SIM / "
                     f"{c['stockShim']} STOK / {c['wall']} DUVAR / {c['unknown']} BILINMIYOR / "
                     f"{c['importedTotal']} import)")
    lines.append("")
open(os.path.join(out, "GODMODE_KANIT_OZETI.txt"), "w").write("\n".join(lines))
print("\n".join(lines))
PY
echo "kanit yazildi: $OUT/god_*.json + GODMODE_KANIT_OZETI.txt"
