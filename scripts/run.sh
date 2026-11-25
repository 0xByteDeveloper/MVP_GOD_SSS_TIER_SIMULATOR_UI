#!/usr/bin/env bash
# ============================================================================
#  MVP_GOD_SSS_TIER_SIMULATOR_UI — WebGUI'yi başlat
#  Kullanım: ./scripts/run.sh [port] [exe] [--pdb dosya.pdb]
# ============================================================================
set -e
cd "$(dirname "$0")/.."
export LD_LIBRARY_PATH="$PWD/third_party/lib:$LD_LIBRARY_PATH"
PORT="${1:-27043}"
shift || true
exec ./build/bin/mvp_ui serve "$PORT" "$@"
