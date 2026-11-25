#!/usr/bin/env bash
# ============================================================================
#  MVP_GOD_SSS_TIER_SIMULATOR_UI — BAŞLIZ UÇTAN UCA DEMO (kanıt üretimi)
#  Sunucu açılır, tüm API uçları çağrılır, çıktılar kanit/ altına yazılır.
#  (WebGUI'nin kendisi için ./scripts/run.sh + tarayıcı)
# ============================================================================
set -e
cd "$(dirname "$0")/.."
export LD_LIBRARY_PATH="$PWD/third_party/lib:$LD_LIBRARY_PATH"
mkdir -p kanit

PORT="${PORT:-27044}"
echo "[demo] sunucu baslatiliyor (port $PORT)..."
./build/bin/mvp_ui serve "$PORT" pe/01_hello.exe > kanit/demo_server_log.txt 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null || true' EXIT
sleep 1.5
B="http://127.0.0.1:$PORT"

echo "[demo] 1) analiz: 01_hello (pdbless+COFF)"
curl -s "$B/api/open?exe=pe/01_hello.exe"              > kanit/api_open_hello.json
curl -s "$B/api/funcs?n=100"                           > kanit/api_funcs_hello.json
curl -s "$B/api/sections"                              > kanit/api_sections.json
curl -s "$B/api/modules"                               > kanit/api_modules.json
curl -s "$B/api/strings?n=50"                          > kanit/api_strings.json

echo "[demo] 2) PDB yolu: sentetik test32 (Topla/Deneme/Basla)"
curl -s "$B/api/open?exe=tests/data/test32.exe&pdb=tests/data/test32.pdb" > kanit/api_open_test32_pdb.json
curl -s "$B/api/disasm?addr=0x401010"                  > kanit/api_disasm_deneme32.json
curl -s "$B/api/decompile?addr=0x401010"               > kanit/api_decompile_deneme32.json

echo "[demo] 2b) UYUMSUZ PDB reddi (v2): test32.exe + test32_bad.pdb"
curl -s "$B/api/open?exe=tests/data/test32.exe&pdb=tests/data/test32_bad.pdb" | head -c 400; echo
curl -s "$B/api/open?exe=tests/data/test32.exe&pdb=tests/data/test32_bad.pdb" > kanit/api_open_test32_bad.json

echo "[demo] 3) TAM simülasyon: 02_tls (TLS EP'den önce koşar) + iz"
curl -s "$B/api/open?exe=pe/02_tls.exe"                > kanit/api_open_02tls.json
curl -s -X POST "$B/api/simulate" -H "Content-Type: application/json" \
     -d '{"mode":"full","trace":true,"maxIns":300000}' > kanit/api_simulate_full_02tls.json
curl -s "$B/api/trace?head=5"                          > kanit/api_trace_ornek.json

echo "[demo] 3b) TAM MODUL disassembly (v2): 02_tls .text basindan 40 komut"
curl -s "$B/api/disasmfull?addr=0x140001000&n=40&dir=after" | head -c 600; echo
curl -s "$B/api/disasmfull?addr=0x140001000&n=40&dir=after" > kanit/api_disasmfull_02tls.json
curl -s "$B/api/disasmfull?addr=0x140001000&n=10&dir=before" > kanit/api_disasmfull_geri.json

echo "[demo] 4) SADECE-FONKSIYON modu: Deneme() (K0-K7 kurulur, RIP 0x401010'a gider)"
curl -s -X POST "$B/api/simulate" -H "Content-Type: application/json" \
     -d '{"mode":"func","addr":"0x401010","arg1":3,"arg2":5,"maxIns":100000}' > kanit/api_simulate_func_deneme_pdb.json

echo "[demo] 4b) SONUC KAYDI (v2): full sim + iz → /api/save + /api/results"
curl -s -X POST "$B/api/simulate" -H "Content-Type: application/json" \
     -d '{"mode":"full","trace":true,"maxIns":300000}' > /dev/null
curl -s -X POST "$B/api/save" -H "Content-Type: application/json" \
     -d '{"label":"demo"}' > kanit/api_save.json
curl -s "$B/api/results" > kanit/api_results.json
cat kanit/api_save.json; echo
head -c 300 kanit/api_results.json; echo

echo "[demo] 5) ULTRA MOD: 04_deneme — dry-run → hedefi kur → onayla → GERÇEK silme"
curl -s "$B/api/open?exe=pe/04_deneme.exe" > /dev/null
curl -s -X POST "$B/api/simulate" -H "Content-Type: application/json" \
     -d '{"mode":"ultra","allowFile":true,"maxIns":150000}' > kanit/api_simulate_ultra_dryrun.json
mkdir -p ultra_root/sim/Users/Public
echo "SILINECEK_ICERIK" > ultra_root/sim/Users/Public/deneme_hedef.txt
curl -s -X POST "$B/api/simulate" -H "Content-Type: application/json" \
     -d '{"mode":"ultra","allowFile":true,"confirm":true,"maxIns":150000}' > kanit/api_simulate_ultra_confirm.json
if [ ! -f ultra_root/sim/Users/Public/deneme_hedef.txt ]; then
    echo "    → deneme_hedef.txt GERÇEKTEN silindi (exe hiç açılmadan)"
fi
cat ultra_root/sim/Users/Public/kanit.txt 2>/dev/null | head -1

echo "[demo] 6) TÜM OLASILIKLAR (explore): 04_deneme — INVALID_HANDLE dalı dahil"
curl -s -X POST "$B/api/simulate" -H "Content-Type: application/json" \
     -d '{"mode":"explore","budget":12,"maxIns":120000}' > kanit/api_simulate_explore.json

echo "[demo] 7) birim testler (51 kontrol)"
./build/bin/ui_tests > kanit/tests_output.txt 2>&1 && tail -1 kanit/tests_output.txt

echo
echo "== DEMO TAMAM — kanit/ altinda $(ls kanit | wc -l) dosya =="
