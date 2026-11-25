// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/api.h  (v2)
//  HTTP API uçları (hepsi JSON):
//    GET  /api/open?exe=&pdb=        analiz + oturum (tek exe)
//    GET  /api/funcs?o=&n=&q=        fonksiyon listesi (sayfalı; q = isim VEYA
//                                    hex adres) + ayrı "imports" (IAT) dizisi
//    GET  /api/disasm?addr=&size=    IDA tarzı fonksiyon disassembly
//    GET  /api/disasmfull?sec=&addr=&n=&dir=   TAM MODÜL disassembly (v2)
//    GET  /api/decompile?addr=       pseudo-C
//    GET  /api/sections | /api/strings | /api/modules | /api/info
//    GET  /api/symbol?va=            sembol çözümü (Ctrl+G)
//    POST /api/simulate              mod: full|ultra|func|explore
//    POST /api/save                  son simülasyon sonucunu kaydet (v2)
//    GET  /api/results               kayıtlı sonuçları listele (v2)
//    GET  /api/result?name=[&raw=1]  kayıtlı sonucu oku (v2)
//    GET  /api/console?since=        WebGUI debug konsolu akışı
//    GET  /api/trace?head=           son iz dosyasının başı + meta
// ============================================================================
#pragma once
#include "http_server.h"
#include "symengine.h"

namespace ui {

void registerRoutes(HttpServer& srv);
void uiSetSession(SymbolEngine&& sym);
void uiSetConsole(ConsoleBuffer* c);

} // namespace ui
