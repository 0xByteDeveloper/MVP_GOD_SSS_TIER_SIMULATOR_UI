// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/api.h
//  HTTP API uçları (hepsi JSON):
//    GET  /api/open?exe=&pdb=      analiz + oturum (tek exe)
//    GET  /api/funcs?o=&n=&q=      fonksiyon listesi (sayfalı, aranabilir)
//    GET  /api/disasm?addr=&size=  IDA tarzı disassembly
//    GET  /api/decompile?addr=     pseudo-C
//    GET  /api/sections | /api/strings | /api/modules | /api/info
//    GET  /api/symbol?va=          sembol çözümü (Ctrl+G)
//    POST /api/simulate            mod: full|ultra|func|explore
//    GET  /api/console?since=      WebGUI debug konsolu akışı
//    GET  /api/trace?head=         son iz dosyasının başı + meta
// ============================================================================
#pragma once
#include "http_server.h"
#include "symengine.h"

namespace ui {

void registerRoutes(HttpServer& srv);
void uiSetSession(SymbolEngine&& sym);
void uiSetConsole(ConsoleBuffer* c);

} // namespace ui
