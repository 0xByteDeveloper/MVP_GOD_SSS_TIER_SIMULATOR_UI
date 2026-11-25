#!/usr/bin/env bash
# MVP_GOD_SSS_TIER_SIMULATOR_UI — hazır paket başlatıcı
#   ./CALISTIR.sh              → WebGUI http://127.0.0.1:27043 (01_hello ile)
#   ./CALISTIR.sh pe/02_tls.exe
set -e
cd "$(dirname "$0")"
export LD_LIBRARY_PATH="$PWD/third_party/lib:$LD_LIBRARY_PATH"
EXE="${1:-pe/01_hello.exe}"
exec ./bin/mvp_ui serve 27043 "$EXE"
