// ============================================================================
//  i4M GodTier Engine — core/log.cpp  (SIMULATOR_UI sürümü)
//  Renkli konsol çıktısı + WebGUI sink kancası: TÜM log akışı (ANSI
//  temizlenmiş, satır bazlı) LogSetSink ile verilen callback'e mirror'lanır.
// ============================================================================
#include "core/log.h"
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <vector>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#endif

namespace gt {

static std::function<void(const std::string&)> g_sink;
static std::string g_lineBuf;          // sink için satır biriktirici (ANSI'siz)

void LogSetSink(std::function<void(const std::string&)> sink) { g_sink = sink; }

void LogInit() {
#ifdef _WIN32
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode)) {
        SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }
#endif
}

static const char* Code(LogColor c) {
    switch (c) {
        case LogColor::Gray:    return "\x1b[90m";
        case LogColor::White:   return "\x1b[97m";
        case LogColor::Green:   return "\x1b[92m";
        case LogColor::Red:     return "\x1b[91m";
        case LogColor::Cyan:    return "\x1b[96m";
        case LogColor::Yellow:  return "\x1b[93m";
        case LogColor::Magenta: return "\x1b[95m";
        default:                return "\x1b[0m";
    }
}

// ANSI escape temizleyici (WebGUI konsoluna HTML-güvenli düz metin gider)
static std::string StripAnsi(const std::string& s) {
    std::string r;
    r.reserve(s.size());
    bool esc = false;
    for (char c : s) {
        if (esc) {
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) esc = false;
            continue;
        }
        if (c == 0x1b) { esc = true; continue; }
        r += c;
    }
    return r;
}

// ham metni: stdout'a yaz + sink'e (satır tamamlanınca) akıt
static void Out(const char* txt, size_t n) {
    if (n == 0) return;
    std::fwrite(txt, 1, n, stdout);
    if (g_sink) {
        std::string clean = StripAnsi(std::string(txt, n));
        for (char c : clean) {
            if (c == '\n') {
                g_sink(g_lineBuf);
                g_lineBuf.clear();
            } else {
                g_lineBuf += c;
            }
        }
    }
}

static void vprintf_(const char* fmt, va_list ap) {
    char buf[4096];
    int n = std::vsnprintf(buf, sizeof buf, fmt, ap);
    if (n < 0) return;
    size_t len = (size_t)n;
    if (len >= sizeof buf) len = sizeof buf - 1;   // kesme güvenliği
    Out(buf, len);
}

void LogSetColor(LogColor c) { std::fputs(Code(c), stdout); }

void Log(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt); vprintf_(fmt, ap); va_end(ap);
}

void LogLine(LogColor c, const char* fmt, ...) {
    Out(Code(c), strlen(Code(c)));
    va_list ap; va_start(ap, fmt); vprintf_(fmt, ap); va_end(ap);
    Out("\x1b[0m\n", 6);
}

void LogInfo(const char* fmt, ...) {
    Out("\x1b[96m[*]\x1b[0m ", 11);
    va_list ap; va_start(ap, fmt); vprintf_(fmt, ap); va_end(ap);
    Out("\n", 1);
}

void LogOk(const char* fmt, ...) {
    Out("\x1b[92m[+]\x1b[0m ", 11);
    va_list ap; va_start(ap, fmt); vprintf_(fmt, ap); va_end(ap);
    Out("\n", 1);
}

void LogWarn(const char* fmt, ...) {
    Out("\x1b[93m[!]\x1b[0m ", 11);
    va_list ap; va_start(ap, fmt); vprintf_(fmt, ap); va_end(ap);
    Out("\n", 1);
}

void LogErr(const char* fmt, ...) {
    Out("\x1b[91m[x]\x1b[0m ", 11);
    va_list ap; va_start(ap, fmt); vprintf_(fmt, ap); va_end(ap);
    Out("\n", 1);
}

void LogStep(int step, int total, const std::string& msg) {
    char b[64];
    int n = snprintf(b, sizeof b, "\x1b[96m[%d/%d]\x1b[0m ", step, total);
    if (n > 0) Out(b, (size_t)n);
    Out(msg.c_str(), msg.size());
    Out("\n", 1);
}

// ham parça besleme (dışarıdan örn. program çıktısı için)
void LogSinkWrite(const std::string& chunk) {
    if (chunk.empty()) return;
    std::fwrite(chunk.data(), 1, chunk.size(), stdout);
    if (g_sink) {
        std::string clean = StripAnsi(chunk);
        for (char c : clean) {
            if (c == '\n') { g_sink(g_lineBuf); g_lineBuf.clear(); }
            else g_lineBuf += c;
        }
    }
}

} // namespace gt
