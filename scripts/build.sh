#!/usr/bin/env bash
# ============================================================================
#  MVP_GOD_SSS_TIER_SIMULATOR_UI — derleme
#  Gereksinim: cmake >= 3.16, g++ (C++17). (cmake yoksa: pip install cmake)
# ============================================================================
set -e
cd "$(dirname "$0")/.."
export PATH="/home/z/.venv/bin:$PATH"    # (sandbox pip cmake — normal kurulumda gereksiz)
mkdir -p build
cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build . -j"$(nproc)"
echo
echo "== DERLENDI =="
ls -la bin/
echo
echo "Calistirmak:  ./scripts/run.sh            (WebGUI, http://127.0.0.1:27043)"
echo "Baslizsiz :   ./build/bin/mvp_ui analyze pe/01_hello.exe"
