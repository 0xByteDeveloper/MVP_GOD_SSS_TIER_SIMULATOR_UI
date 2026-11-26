cmake_minimum_required(VERSION 3.16)
project(MVP_GOD_SSS_TIER_SIMULATOR_UI VERSION 1.0.0 LANGUAGES C CXX)

# ============================================================================
#  MVP_GOD_SSS_TIER_SIMULATOR_UI
#  GOD SSS TIER benzetim arayüzü: C++ arka uç + WebGUI (IDA tarzı)
#    - engine/        : godsim_core (MVP_GOD_SSS_TIER_SIMULATION motoru)
#    - src/vendor/    : PDBX PDB çekirdeği + PDBScope pdbless/PE
#    - src/           : HTTP sunucu + sembol füzyonu + Capstone disasm +
#                       pseudo-C decompiler + simülasyon köprüsü
#    - web/           : statik WebGUI (vanilla JS — derleme gerektirmez)
#    - third_party/   : unicorn + capstone (+ keystone) hazır kütüphaneleri
# ============================================================================

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
if (NOT MSVC)
    add_compile_options(-Wall -Wextra -Wno-unused-parameter)
endif()

set(_TP ${CMAKE_CURRENT_SOURCE_DIR}/third_party)
set(_GT_INC ${_TP}/include)
set(_GT_LIB
    ${_TP}/lib/libunicorn.so
    ${_TP}/lib/libcapstone.so)

# ----------------------------------------------------------------------------
# godsim motoru (engine/ — MVP_GOD_SSS_TIER_SIMULATION'dan taşınan çekirdek)
# v3: GOD MODE (godmode) + Trace-Analyst (traceanalyst) + API kataloğu (apicatalog)
# ----------------------------------------------------------------------------
set(ENGINE_SRC
    engine/core/log.cpp
    engine/core/util.cpp
    engine/format/pe.cpp
    engine/format/elf.cpp
    engine/format/image.cpp
    engine/mapper/mapper.cpp
    engine/emulate/emulator.cpp
    engine/emulate/apishim.cpp
    engine/sim/simtypes.cpp
    engine/sim/handles.cpp
    engine/sim/vmm.cpp
    engine/sim/vfs.cpp
    engine/sim/pebteb.cpp
    engine/sim/scheduler.cpp
    engine/sim/winsock.cpp
    engine/sim/trace2.cpp
    engine/sim/process.cpp
    engine/sim/explore.cpp
    engine/sim/godmode.cpp
    engine/sim/traceanalyst.cpp
    engine/sim/apicatalog.cpp
    engine/sim/apimonitor.cpp
    engine/sim/megamode.cpp
)

# ----------------------------------------------------------------------------
# UI ana ikili
# ----------------------------------------------------------------------------
add_executable(mvp_ui
    src/main.cpp
    src/http_server.cpp
    src/api.cpp
    src/symengine.cpp
    src/capdisasm.cpp
    src/decomp.cpp
    src/simbridge.cpp
    src/jsonw.h
    # vendor (PDBX + PDBScope)
    src/vendor/pdbx_core.cpp
    src/vendor/pdbless.cpp
    src/vendor/pdbscope_pe.cpp
    src/vendor/pdbscope_util.cpp
    ${ENGINE_SRC}
)
target_include_directories(mvp_ui PRIVATE
    src
    src/vendor
    engine
    ${_GT_INC}
)
target_link_libraries(mvp_ui PRIVATE ${_GT_LIB} pthread dl)
set_target_properties(mvp_ui PROPERTIES
    BUILD_RPATH "${_TP}/lib"
    INSTALL_RPATH "${_TP}/lib")

# ----------------------------------------------------------------------------
# oyun sunucusu (ULTRA ağ demosu — koşuyu simülatörden yürütür)
# ----------------------------------------------------------------------------
add_executable(game_server engine/game/game_server.cpp)
target_link_libraries(game_server PRIVATE pthread)

# ----------------------------------------------------------------------------
# testler
# ----------------------------------------------------------------------------
enable_testing()
add_executable(ui_tests tests/test_main.cpp
    src/symengine.cpp
    src/capdisasm.cpp
    src/decomp.cpp
    src/http_server.cpp
    src/api.cpp
    src/simbridge.cpp
    src/vendor/pdbx_core.cpp
    src/vendor/pdbless.cpp
    src/vendor/pdbscope_pe.cpp
    src/vendor/pdbscope_util.cpp
    ${ENGINE_SRC}
)
target_include_directories(ui_tests PRIVATE src src/vendor engine ${_GT_INC})
target_link_libraries(ui_tests PRIVATE ${_GT_LIB} pthread dl)
set_target_properties(ui_tests PROPERTIES BUILD_RPATH "${_TP}/lib")
add_test(NAME ui_tests COMMAND ui_tests)
