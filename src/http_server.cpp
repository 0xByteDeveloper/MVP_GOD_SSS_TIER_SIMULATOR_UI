// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATOR_UI — src/http_server.cpp
//  POSIX socket HTTP katmanı (PDBX pdbx_server.cpp tabanlı, genişletilmiş).
//  Yalnız 127.0.0.1 dinler — dışarıya kapalı (analiz aracı güvenliği).
// ============================================================================
#include "http_server.h"
#include "jsonw.h"
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <signal.h>
#include <sys/stat.h>

typedef int SOCKET;
#define INVALID_SOCKET (-1)
#define SOCKET_ERROR   (-1)
#define closesocket(s) close(s)

namespace ui {

// ------------------------------------------------- yardımcılar
static void sendAll(SOCKET s, const char* d, size_t n) {
    size_t off = 0;
    while (off < n) {
        int k = (int)send(s, d + off, (int)(n - off), 0);
        if (k <= 0) return;
        off += (size_t)k;
    }
}

static void sendRes(SOCKET s, const char* ctype, const std::string& body, int code = 200) {
    char h[256];
    snprintf(h, sizeof h,
             "HTTP/1.1 %d %s\r\nContent-Type: %s; charset=utf-8\r\nContent-Length: %zu\r\n"
             "Cache-Control: no-store\r\nConnection: close\r\n\r\n",
             code, code == 200 ? "OK" : "Not Found", ctype, body.size());
    sendAll(s, h, strlen(h));
    sendAll(s, body.data(), body.size());
}

static std::string urlDecode(const std::string& s) {
    std::string r; r.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '+') { r += ' '; continue; }
        if (s[i] == '%' && i + 2 < s.size() && isxdigit((unsigned char)s[i+1]) && isxdigit((unsigned char)s[i+2])) {
            auto hv = [](char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; };
            r += (char)(hv(s[i+1]) * 16 + hv(s[i+2]));
            i += 2;
            continue;
        }
        r += s[i];
    }
    return r;
}

static std::map<std::string, std::string> parseQuery(const std::string& q) {
    std::map<std::string, std::string> m;
    size_t p = 0;
    while (p < q.size()) {
        size_t e = q.find('&', p);
        if (e == std::string::npos) e = q.size();
        size_t eq = q.find('=', p);
        if (eq != std::string::npos && eq < e)
            m[urlDecode(q.substr(p, eq - p))] = urlDecode(q.substr(eq + 1, e - eq - 1));
        else if (e > p)
            m[urlDecode(q.substr(p, e - p))] = "";
        p = e + 1;
    }
    return m;
}

std::string HttpServer::readFileOr(const std::string& rel, std::string& ct) {
    // dizin gezinti güvenliği: .. ve mutlak yol engeli
    if (rel.find("..") != std::string::npos || (!rel.empty() && rel[0] == '/'))
        return std::string();
    std::string full = webRoot + (rel.empty() || rel[0] != '/' ? "/" : "") + rel;
    std::ifstream f(full, std::ios::binary);
    if (!f) return std::string();
    std::ostringstream ss;
    ss << f.rdbuf();
    if (rel.size() >= 5 && rel.compare(rel.size() - 5, 5, ".html") == 0) ct = "text/html";
    else if (rel.size() >= 3 && rel.compare(rel.size() - 3, 3, ".js") == 0) ct = "application/javascript";
    else if (rel.size() >= 4 && rel.compare(rel.size() - 4, 4, ".css") == 0) ct = "text/css";
    else if (rel.size() >= 4 && rel.compare(rel.size() - 4, 4, ".svg") == 0) ct = "image/svg+xml";
    else ct = "application/octet-stream";
    return ss.str();
}

bool HttpServer::serve(uint16_t port) {
    signal(SIGPIPE, SIG_IGN);

    SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls == INVALID_SOCKET) { printf("HATA: socket acilamadi\n"); return false; }
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (const char*)&one, sizeof one);
    sockaddr_in ad{};
    ad.sin_family = AF_INET;
    ad.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ad.sin_port = htons(port);
    if (bind(ls, (sockaddr*)&ad, sizeof ad) == SOCKET_ERROR) {
        printf("HATA: port %u kullanilamiyor\n", (unsigned)port);
        closesocket(ls);
        return false;
    }
    if (listen(ls, 16) == SOCKET_ERROR) { closesocket(ls); return false; }

    printf("Web GUI hazir : http://127.0.0.1:%u\n", (unsigned)port);
    printf("Tarayicida bu adresi acin. Durdurmak icin Ctrl+C\n");
    fflush(stdout);
    if (console) console->push("HTTP sunucusu 127.0.0.1:" + std::to_string((unsigned)port) + " hazir");

    for (;;) {
        sockaddr_in ca{};
        socklen_t cl = sizeof ca;
        SOCKET cs = accept(ls, (sockaddr*)&ca, &cl);
        if (cs == INVALID_SOCKET) continue;
        timeval tv{ 15, 0 };
        setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);

        std::string req;
        req.reserve(4096);
        char buf[8192];
        size_t contentLen = 0;
        bool headerDone = false;
        while (req.size() < 4 * 1024 * 1024) {
            int k = (int)recv(cs, buf, sizeof buf, 0);
            if (k <= 0) break;
            req.append(buf, (size_t)k);
            if (!headerDone) {
                size_t h = req.find("\r\n\r\n");
                if (h != std::string::npos) {
                    headerDone = true;
                    size_t clPos = req.find("Content-Length:");
                    if (clPos == std::string::npos) clPos = req.find("content-length:");
                    if (clPos != std::string::npos)
                        contentLen = strtoul(req.c_str() + clPos + 15, nullptr, 10);
                }
            }
            if (headerDone && req.size() >= contentLen) break;   // gövde tamam
            if (headerDone && contentLen == 0) break;
        }
        if (req.empty()) { closesocket(cs); continue; }

        size_t l1 = req.find("\r\n");
        std::string line = l1 == std::string::npos ? req : req.substr(0, l1);
        size_t p1 = line.find(' ');
        size_t p2 = line.find(' ', p1 + 1);
        std::string method = p1 == std::string::npos ? "" : line.substr(0, p1);
        std::string target = (p1 == std::string::npos || p2 == std::string::npos) ? "/" : line.substr(p1 + 1, p2 - p1 - 1);

        HttpRequest rq;
        rq.method = method;
        rq.path = target;
        rq.query = "";
        size_t qm = target.find('?');
        if (qm != std::string::npos) { rq.path = target.substr(0, qm); rq.query = target.substr(qm + 1); }
        rq.qp = parseQuery(rq.query);
        if (headerDone) {
            size_t hb = req.find("\r\n\r\n");
            if (hb != std::string::npos && contentLen)
                rq.body = req.substr(hb + 4, contentLen);
        }

        // --- statik dosyalar ---
        if (method == "GET" || method == "HEAD") {
            if (rq.path == "/" || rq.path == "/index.html") {
                std::string ct = "text/html";
                std::string body = readFileOr("index.html", ct);
                if (body.empty()) sendRes(cs, "text/html", "<h1>web/index.html bulunamadi</h1>", 404);
                else sendRes(cs, ct.c_str(), body);
                closesocket(cs);
                continue;
            }
            if (rq.path.size() > 1 && rq.path[0] == '/') {
                std::string ct = "text/plain";
                std::string body = readFileOr(rq.path.substr(1), ct);
                if (!body.empty()) { sendRes(cs, ct.c_str(), body); closesocket(cs); continue; }
            }
        }

        // --- API yolları ---
        auto it = routes.find(rq.path);
        if (it != routes.end()) {
            std::string out;
            try {
                out = it->second(rq);
            } catch (std::bad_alloc&) {
                out = "{\"err\":\"bellek yetersiz\"}";
                sendRes(cs, "application/json", out, 500);
                closesocket(cs);
                continue;
            } catch (std::exception& e) {
                out = std::string("{\"err\":\"") + e.what() + "\"}";
                sendRes(cs, "application/json", out, 500);
                closesocket(cs);
                continue;
            }
            sendRes(cs, "application/json", out);
        } else {
            sendRes(cs, "application/json", "{\"err\":\"bilinmeyen yol\"}", 404);
        }
        closesocket(cs);
    }
    return true;
}

} // namespace ui
