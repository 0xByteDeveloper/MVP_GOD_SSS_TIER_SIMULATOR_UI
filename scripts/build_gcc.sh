#!/usr/bin/env bash
# ============================================================================
#  MVP_GOD_SSS_TIER_SIMULATOR_UI — scripts/build_gcc.sh
#  cmake gerektirmeyen doğrudan g++ derlemesi (sandbox/taşınabilir).
#    ./scripts/build_gcc.sh            → build/bin/mvp_ui + ui_tests + game_server
#    ./scripts/build_gcc.sh release    → -O2
#    ./scripts/build_gcc.sh debug      → -O0 -g -fsanitize=address
# ============================================================================
set -e
cd "$(dirname "$0")/.."
MODE="${1:-release}"

CXXFLAGS="-std=c++17 -Wall -Wextra -Wno-unused-parameter -fvisibility=hidden"
if [ "$MODE" = "release" ]; then CXXFLAGS="$CXXFLAGS -O2"; fi
if [ "$MODE" = "debug" ]; then CXXFLAGS="$CXXFLAGS -O0 -g"; fi

INC="-Isrc -Isrc/vendor -Iengine -Ithird_party/include"
LIB="-Lthird_party/lib -Wl,-rpath,'$ORIGIN/../../third_party/lib' -lunicorn -lcapstone -lpthread -ldl"

ENGINE_SRC="engine/core/log.cpp engine/core/util.cpp \
 engine/format/pe.cpp engine/format/elf.cpp engine/format/image.cpp \
 engine/mapper/mapper.cpp \
 engine/emulate/emulator.cpp engine/emulate/apishim.cpp \
 engine/sim/simtypes.cpp engine/sim/handles.cpp engine/sim/vmm.cpp \
 engine/sim/vfs.cpp engine/sim/pebteb.cpp engine/sim/scheduler.cpp \
 engine/sim/winsock.cpp engine/sim/trace2.cpp engine/sim/process.cpp \
 engine/sim/explore.cpp"

UI_SRC="src/main.cpp src/http_server.cpp src/api.cpp src/symengine.cpp \
 src/capdisasm.cpp src/decomp.cpp src/simbridge.cpp \
 src/vendor/pdbx_core.cpp src/vendor/pdbless.cpp \
 src/vendor/pdbscope_pe.cpp src/vendor/pdbscope_util.cpp"

# v3: GOD MODE motoru (godmode + traceanalyst + apicatalog) — varsa ekle
GOD_SRC=""
for f in engine/sim/godmode.cpp engine/sim/traceanalyst.cpp engine/sim/apicatalog.cpp; do
    [ -f "$f" ] && GOD_SRC="$GOD_SRC $f"
done

mkdir -p build/bin
echo "[1/3] mvp_ui derleniyor..."
# shellcheck disable=SC2086
g++ $CXXFLAGS $INC -o build/bin/mvp_ui $UI_SRC $ENGINE_SRC $GOD_SRC $LIB

echo "[2/3] ui_tests derleniyor..."
TEST_SRC="tests/test_main.cpp src/symengine.cpp src/capdisasm.cpp src/decomp.cpp \
 src/http_server.cpp src/api.cpp src/simbridge.cpp \
 src/vendor/pdbx_core.cpp src/vendor/pdbless.cpp \
 src/vendor/pdbscope_pe.cpp src/vendor/pdbscope_util.cpp"
# shellcheck disable=SC2086
g++ $CXXFLAGS $INC -o build/bin/ui_tests $TEST_SRC $ENGINE_SRC $GOD_SRC $LIB

echo "[3/3] game_server derleniyor..."
g++ $CXXFLAGS -o build/bin/game_server engine/game/game_server.cpp -lpthread

echo "TAMAM: build/bin/{mvp_ui,ui_tests,game_server} ($MODE)"
