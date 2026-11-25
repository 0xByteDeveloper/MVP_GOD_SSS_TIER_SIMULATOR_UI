// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — src/game/game_server.cpp
//  ÇOK OYUNCULU OYUN SUNUCUSU (native derlenir; Linux + Windows uyumlu).
//
//  Protokol (simülatörün sanal winsock'u ile AYNI):
//    istemci → sunucu:  0x01 JOIN {adı\0}   0x02 MOVE {i8 dx, i8 dy}
//                        0x03 CHAT {metin\0}  0x04 BYE {}
//    sunucu → istemci:  0x81 WELCOME {u32 id}  0x82 UJOIN {u32 id, ad\0}
//                        0x83 POS {u32 id, i32 x, i32 y}
//                        0x84 CMSG {u32 id, ad\0, metin\0}   0x85 BYE_OK {}
//
//  HER olay zaman damgalı dosyaya + stdout'a loglanır → simülasyon demosunun
//  "kanıt dosyası" (sunucu, simüle edilen istemcinin GERÇEKTEN bağlandığını
//  böyle gösterir).
// ============================================================================
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <csignal>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <map>
#include <string>
#include <vector>

namespace {

struct Client {
    int fd;
    u_int32_t id;
    std::string name;
    int x = 0, y = 0;
};

std::vector<Client> g_clients;
u_int32_t g_nextId = 1;
FILE* g_log = nullptr;
volatile sig_atomic_t g_stop = 0;

void LogEvent(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char stamp[64];
    time_t t = time(nullptr);
    struct tm tmv;
    localtime_r(&t, &tmv);
    strftime(stamp, sizeof stamp, "%H:%M:%S", &tmv);
    char body[512];
    vsnprintf(body, sizeof body, fmt, ap);
    va_end(ap);
    printf("[%s] %s\n", stamp, body);
    fflush(stdout);
    if (g_log) {
        fprintf(g_log, "[%s] %s\n", stamp, body);
        fflush(g_log);
    }
}

void SendAll(const std::vector<u_char>& frame, int exceptFd = -1) {
    for (auto& c : g_clients) {
        if (c.fd == exceptFd) continue;
        ssize_t n = send(c.fd, frame.data(), frame.size(), 0);
        (void)n;
    }
}

std::vector<u_char> FrameWelcome(u_int32_t id) {
    std::vector<u_char> f{0x81};
    for (int i = 0; i < 4; i++) f.push_back((u_char)(id >> (i * 8)));
    return f;
}
std::vector<u_char> FrameUJoin(u_int32_t id, const std::string& name) {
    std::vector<u_char> f{0x82};
    for (int i = 0; i < 4; i++) f.push_back((u_char)(id >> (i * 8)));
    f.insert(f.end(), name.begin(), name.end());
    f.push_back(0);
    return f;
}
std::vector<u_char> FramePos(u_int32_t id, int x, int y) {
    std::vector<u_char> f{0x83};
    for (int i = 0; i < 4; i++) f.push_back((u_char)(id >> (i * 8)));
    for (int i = 0; i < 4; i++) f.push_back((u_char)(((u_int32_t)x) >> (i * 8)));
    for (int i = 0; i < 4; i++) f.push_back((u_char)(((u_int32_t)y) >> (i * 8)));
    return f;
}
std::vector<u_char> FrameChat(u_int32_t id, const std::string& name,
                              const std::string& text) {
    std::vector<u_char> f{0x84};
    for (int i = 0; i < 4; i++) f.push_back((u_char)(id >> (i * 8)));
    f.insert(f.end(), name.begin(), name.end());
    f.push_back(0);
    f.insert(f.end(), text.begin(), text.end());
    f.push_back(0);
    return f;
}

void HandleFrame(Client& c, const u_char* data, size_t len) {
    if (len < 1) return;
    switch (data[0]) {
        case 0x01: {   // JOIN
            std::string name((const char*)data + 1);
            c.name = name;
            char b[128];
            snprintf(b, sizeof b, "JOIN fd=%d id=%u adi=\"%s\"", c.fd, c.id, name.c_str());
            LogEvent("%s", b);
            send(c.fd, FrameWelcome(c.id).data(), 12, 0);
            SendAll(FrameUJoin(c.id, name), c.fd);
            // yeni oyuncuya mevcut konumları bildir
            for (auto& o : g_clients) {
                if (o.fd == c.fd) continue;
                send(c.fd, FramePos(o.id, o.x, o.y).data(), 13, 0);
            }
            break;
        }
        case 0x02: {   // MOVE
            if (len < 3) break;
            signed char dx = (signed char)data[1], dy = (signed char)data[2];
            c.x += dx;
            c.y += dy;
            if (c.x > 10) c.x = 10;
            if (c.x < -10) c.x = -10;
            if (c.y > 10) c.y = 10;
            if (c.y < -10) c.y = -10;
            char b[96];
            snprintf(b, sizeof b, "MOVE id=%u (%+d,%+d) -> konum (%d,%d) adi=\"%s\"",
                     c.id, (int)dx, (int)dy, c.x, c.y, c.name.c_str());
            LogEvent("%s", b);
            SendAll(FramePos(c.id, c.x, c.y));
            break;
        }
        case 0x03: {   // CHAT
            std::string text((const char*)data + 1);
            char trunc[80];
            snprintf(trunc, sizeof trunc, "%s", text.c_str());
            char b[160];
            snprintf(b, sizeof b, "CHAT id=%u adi=\"%s\": \"%s\"", c.id,
                     c.name.c_str(), trunc);
            LogEvent("%s", b);
            SendAll(FrameChat(c.id, c.name, text), c.fd);
            break;
        }
        case 0x04: {   // BYE
            LogEvent("BYE id=%u adi=\"%s\"", c.id, c.name.c_str());
            {
                const u_char ok[1] = {0x85};
                send(c.fd, ok, 1, 0);
            }
            close(c.fd);
            c.fd = -1;
            break;
        }
        default: break;
    }
}

} // namespace

int main(int argc, char** argv) {
    int port = 7777;
    if (argc > 1) port = atoi(argv[1]);
    g_log = fopen("game_server.log", "a");
    signal(SIGINT, [](int) { g_stop = 1; });
    signal(SIGPIPE, SIG_IGN);

    int ls = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u_short)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ls, (sockaddr*)&addr, sizeof addr) < 0) {
        printf("bind hatasi (port %d)\n", port);
        return 1;
    }
    listen(ls, 16);
    LogEvent("SUNUCU ACILDI 127.0.0.1:%d — lobi hazir", port);

    std::vector<u_char> buf(4096);
    while (!g_stop) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(ls, &rfds);
        int maxFd = ls;
        for (auto& c : g_clients) {
            if (c.fd < 0) continue;
            FD_SET(c.fd, &rfds);
            if (c.fd > maxFd) maxFd = c.fd;
        }
        timeval tv {1, 0};
        int n = select(maxFd + 1, &rfds, nullptr, nullptr, &tv);
        if (n <= 0) continue;

        if (FD_ISSET(ls, &rfds)) {
            int fd = accept(ls, nullptr, nullptr);
            if (fd >= 0) {
                Client c;
                c.fd = fd;
                c.id = g_nextId++;
                g_clients.push_back(c);
                // makul alım zaman aşımı (istemci koparsa takılmasın)
                timeval tvo {2, 0};
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tvo, sizeof tvo);
                LogEvent("BAGLANTI fd=%d (id=%u atandi)", fd, c.id);
            }
        }
        for (auto& c : g_clients) {
            if (c.fd < 0 || !FD_ISSET(c.fd, &rfds)) continue;
            ssize_t r = recv(c.fd, buf.data(), buf.size(), 0);
            if (r <= 0) {
                LogEvent("KOPUS id=%u adi=\"%s\"", c.id, c.name.c_str());
                close(c.fd);
                c.fd = -1;
                continue;
            }
            HandleFrame(c, buf.data(), (size_t)r);
        }
        // ölü bağlantıları temizle
        g_clients.erase(std::remove_if(g_clients.begin(), g_clients.end(),
                                       [](const Client& c) { return c.fd < 0; }),
                        g_clients.end());
    }
    LogEvent("SUNUCU KAPANDI");
    if (g_log) fclose(g_log);
    return 0;
}
