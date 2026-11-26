// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/winsock.cpp
//  ws2_32 shim: VIRTUAL (sim-içi takit oyun sunucusu) + REAL/ULTRA (host BSD).
//
//  Oyun protokolü (game_server/game_client ile ORTAK):
//    istemci → sunucu:  0x01 JOIN {adı\0}   0x02 MOVE {i8 dx, i8 dy}
//                        0x03 CHAT {metin\0}  0x04 BYE {}
//    sunucu → istemci:  0x81 WELCOME {u32 id}  0x82 UJOIN {u32 id, ad\0}
//                        0x83 POS {u32 id, i32 x, i32 y}
//                        0x84 CMSG {u32 id, ad\0, metin\0}   0x85 BYE_OK {}
// ============================================================================
#include "sim/winsock.h"
#include "core/log.h"
#include "core/util.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <cstring>

namespace gt {

// WSA hata kodları (winsock2 gerçek değerleri)
constexpr u64 kWsaeTimedout = 10060;
constexpr u64 kWsaeWouldblock = 10035;
constexpr u64 kWsaeConnRefused = 10061;

// ---------------------------------------------------------------------------
u64 WinsockSim::WSAStartup(u16 ver, u64 dataVa, Emulator& emu, std::string& note) {
    wsaStarted_ = true;
    // WSADATA: u16 versiyon alanları + açıklama alanları (2+2+2+2+2+2+... 400B)
    if (dataVa) {
        u16 w[8] = {};
        w[0] = ver;                  // wVersion
        w[1] = 0x0202;               // wHighVersion
        w[2] = 2;                    // iMaxSockets (kısa historical)
        emu.WriteMem(dataVa, (u8*)w, 16);
        const char* desc = "MVP_GOD_SSS_TIER winsock shim";
        emu.WriteMem(dataVa + 16, (const u8*)desc, strlen(desc) + 1);
    }
    note = ToHex(ver, 4);
    return 0;                        // NO_ERROR
}

u64 WinsockSim::WSACleanup(std::string& note) {
    note = "";
    return 0;
}

u64 WinsockSim::Socket(u32 af, u32 type, u32 proto, Emulator& emu,
                       std::string& note) {
    (void)emu;
    if (!wsaStarted_) {
        lastErr_ = 10093;            // WSANOTINITIALISED
        note = "WSAStartup yapilmadi";
        return (u64)-1;              // INVALID_SOCKET
    }
    auto obj = std::make_shared<KernelObject>();
    obj->type = ObjType::Socket;
    obj->sockDomain = (int)af;
    obj->sockType = (int)type;
    obj->sockProto = (int)proto;

    if (pol_.netReal) {
        int fd = ::socket(af, type, proto);
        if (fd < 0) {
            lastErr_ = 10036;        // WSAEAFNOSUPPORT yaklaşık
            note = "host socket() basarisiz";
            return (u64)-1;
        }
        obj->sockFd = fd;
        // alıcı timeout (kooperatif modelde bloklanma riskine karşı)
        struct timeval tv {};
        tv.tv_sec = 0;
        tv.tv_usec = 300 * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    obj->name = "socket:" + std::to_string(obj->id = ++sockets_);
    note = obj->name + (pol_.netReal ? " [ULTRA-gercek]" : " [sanal]");
    return ht_.Create(std::move(obj));
}

bool WinsockSim::ResolveSockAddr(u64 addrVa, u32 len, Emulator& emu,
                                 u32& ipv4, u16& port, std::string& note) {
    u8 buf[32] = {};
    if (len > 32 || !emu.ReadMem(addrVa, buf, len)) {
        note = "sockaddr okunamadi";
        return false;
    }
    u16 fam = 0, bePort = 0;
    memcpy(&fam, buf, 2);
    memcpy(&bePort, buf + 2, 2);
    port = ntohs(bePort);
    memcpy(&ipv4, buf + 4, 4);
    char ip[32];
    inet_ntop(AF_INET, buf + 4, ip, sizeof ip);
    note = std::string(ip) + ":" + std::to_string(port);
    return fam == 2;                 // AF_INET
}

u64 WinsockSim::Connect(u64 s, u64 addrVa, u32 len, Emulator& emu, std::string& note) {
    auto sk = ht_.Get(s);
    if (!sk || sk->type != ObjType::Socket) {
        lastErr_ = 10038;            // WSAENOTSOCK
        note = "gecersiz socket";
        return (u64)-1;
    }
    u32 ipv4 = 0;
    u16 port = 0;
    std::string addrNote;
    if (!ResolveSockAddr(addrVa, len, emu, ipv4, port, addrNote)) {
        lastErr_ = 10047;            // WSAEAFNOSUPPORT
        note = "sockaddr cozumlenemedi";
        return (u64)-1;
    }
    note = addrNote;

    if (pol_.netReal) {
        sockaddr_in sa {};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        sa.sin_addr.s_addr = ipv4;
        if (::connect(sk->sockFd, (sockaddr*)&sa, sizeof sa) < 0) {
            lastErr_ = kWsaeConnRefused;
            note = addrNote + " — GERCEK baglanti REDDEDILDI";
            pol_.LogEffect("net", "CONNECT", note, true);
            return (u64)-1;
        }
        sk->connected = true;
        pol_.LogEffect("net", "CONNECT", note + " [ULTRA: GERCEK]", true);
        note += " [ULTRA: gercek baglanti kuruldu]";
    } else {
        // sanal mod: hedef "gerçek" görünür ama etkisi yok — sanal eş ataması
        sk->connected = true;
        sk->virtualPeerId = 1;
        note += " [sanal: sim-ici es]";
    }
    return 0;
}

u64 WinsockSim::Send(u64 s, u64 bufVa, u32 len, u32 flags, Emulator& emu,
                     std::string& note) {
    auto sk = ht_.Get(s);
    if (!sk || sk->type != ObjType::Socket || !sk->connected) {
        lastErr_ = 10057;            // WSAENOTCONN
        note = "bagli degil";
        return (u64)-1;
    }
    std::vector<u8> buf(len ? len : 1);
    if (len && !emu.ReadMem(bufVa, buf.data(), len)) {
        note = "gonderme tamponu okunamadi";
        return (u64)-1;
    }

    if (pol_.netReal) {
        ssize_t n = ::send(sk->sockFd, buf.data(), len, flags);
        if (n < 0) {
            lastErr_ = kWsaeWouldblock;
            note = "send hatasi";
            return (u64)-1;
        }
        char b[96];
        char preview[24] = {};
        memcpy(preview, buf.data(), len < 16 ? len : 16);
        for (auto& c : preview) if (c < 0x20 || c > 0x7E) c = '.';
        snprintf(b, sizeof b, "%u bayt -> %s [ULTRA: GERCEK GONDERIM] \"%s\"",
                 (unsigned)len, sk->name.c_str(), preview);
        pol_.LogEffect("net", "SEND", b, true);
        note = b;
        return (u64)n;
    }

    // sanal mod: sim-içi eş işler, "yanıtı" hazır (recv oradan okur)
    bool closed = false;
    std::vector<u8> resp = VirtualPeer(buf, sk->virtualPeerId, closed);
    sk->name += "";
    // yanıtı alıcı tamponuna kuyruğa koy (recv kullanacak)
    recvQueue_[s].insert(recvQueue_[s].end(), resp.begin(), resp.end());
    char b[96];
    char preview[24] = {};
    memcpy(preview, buf.data(), len < 16 ? len : 16);
    for (auto& c : preview) if (c < 0x20 || c > 0x7E) c = '.';
    snprintf(b, sizeof b, "%u bayt (sanal) \"%s\"", (unsigned)len, preview);
    note = b;
    return (u64)len;
}

u64 WinsockSim::Recv(u64 s, u64 bufVa, u32 len, u32 flags, Emulator& emu,
                     std::string& note) {
    (void)flags;
    auto sk = ht_.Get(s);
    if (!sk || sk->type != ObjType::Socket || !sk->connected) {
        lastErr_ = 10057;
        note = "bagli degil";
        return (u64)-1;
    }

    // ---- GOD MODE: yanıt sınıfı zorlaması (yalnız sanal modda) ----
    // Dış dünya VERİSİDİR: register'a/yığına yazmaz, sadece tamponu doldurur
    // ya da hata kodu döner — gözlemlenebilir sınıf sayısı buradan gelir.
    if (!pol_.netReal && godRecvClass >= 0) {
        switch (godRecvClass) {
        case 0:   // EMPTY: karşı taraf sessiz
            note = "GOD sinif EMPTY (0 bayt)";
            return 0;
        case 1:   // ERROR: bağlantı sıfırlandı
            lastErr_ = 10054;          // WSAECONNRESET
            note = "GOD sinif ERROR (WSAECONNRESET)";
            return (u64)-1;
        case 2: { // SHORT: 8 bayt kesik yanıt
            u8 pat[8] = {0x47, 0x4F, 0x44, 0x03, 0x53, 0x53, 0x53, 0x21};
            size_t n = std::min<size_t>(len, 8);
            if (n) emu.WriteMem(bufVa, pat, n);
            note = "GOD sinif SHORT (8 bayt kesik)";
            return (u64)n;
        }
        case 3: { // FULL: tamponu dolduran desenli yanıt
            std::vector<u8> pat(len ? len : 1);
            for (size_t i = 0; i < pat.size(); i++)
                pat[i] = (u8)(0x30 + (i % 60));
            emu.WriteMem(bufVa, pat.data(), pat.size());
            note = "GOD sinif FULL (" + std::to_string(pat.size()) + " bayt desen)";
            return (u64)pat.size();
        }
        default: break;
        }
    }

    // sanal kuyrukta yanıt var mı?
    auto qit = recvQueue_.find(s);
    if (qit != recvQueue_.end() && !qit->second.empty()) {
        size_t n = std::min<size_t>(len, qit->second.size());
        emu.WriteMem(bufVa, qit->second.data(), n);
        qit->second.erase(qit->second.begin(), qit->second.begin() + (long)n);
        note = std::to_string(n) + " bayt (sanal yanit)";
        return (u64)n;
    }

    if (pol_.netReal) {
        std::vector<u8> buf(len ? len : 1);
        ssize_t n = ::recv(sk->sockFd, buf.data(), len, 0);
        if (n < 0) {
            lastErr_ = kWsaeTimedout;
            note = "zaman asimi (300ms) [ULTRA]";
            return (u64)-1;           // SOCKET_ERROR
        }
        if (n == 0) {
            note = "karsi taraf baglantiyi kapatti";
            return 0;
        }
        emu.WriteMem(bufVa, buf.data(), (size_t)n);
        char b[96];
        char preview[24] = {};
        memcpy(preview, buf.data(), (size_t)n < 16 ? (size_t)n : 16);
        for (auto& c : preview) if (c < 0x20 || c > 0x7E) c = '.';
        snprintf(b, sizeof b, "%u bayt [ULTRA: GERCEK ALIM] \"%s\"",
                 (unsigned)n, preview);
        pol_.LogEffect("net", "RECV", b, true);
        note = b;
        return (u64)n;
    }

    // sanal ve kuyruk boş → "timeout" (istemci döngüsü buna dayanıklı)
    lastErr_ = kWsaeTimedout;
    note = "sanal: yanit kuyrugu bos (timeout)";
    return (u64)-1;
}

u64 WinsockSim::CloseSocket(u64 s, std::string& note) {
    auto sk = ht_.Get(s);
    if (!sk || sk->type != ObjType::Socket) {
        lastErr_ = 10038;
        return (u64)-1;
    }
    if (sk->sockFd >= 0) {
        ::close(sk->sockFd);
        sk->sockFd = -1;
        pol_.LogEffect("net", "CLOSE", sk->name, true);
    }
    sk->connected = false;
    recvQueue_.erase(s);
    note = sk->name;
    return 0;
}

u64 WinsockSim::InetAddr(u32 hostOrderIp, std::string& note) {
    // inet_addr("127.0.0.1") → 0x0100007F (ağ bayt düzeni = little-endian
    // makinede 127.0.0.1 yazımının ham u32 yorumu). Kısa yol: değeri geç.
    note = "inet_addr";
    return hostOrderIp;
}

u64 WinsockSim::Htons(u16 v) const {
    return (u64)(((v & 0xFF) << 8) | (v >> 8));
}

// ---------------------------------------------------------------------------
// sanal eş: oyun protokolünü BİLEN takit sunucu (tam çevrimdışı analiz için)
// ---------------------------------------------------------------------------
std::vector<u8> WinsockSim::VirtualPeer(const std::vector<u8>& req, u64 peerId,
                                        bool& closed) {
    (void)peerId;
    (void)closed;
    std::vector<u8> out;
    if (req.empty()) return out;
    u8 type = req[0];

    auto putU32 = [&](u32 v) {
        for (int i = 0; i < 4; i++) out.push_back((u8)(v >> (i * 8)));
    };
    auto putI32 = [&](i32 v) {
        u32 u = (u32)v;
        for (int i = 0; i < 4; i++) out.push_back((u8)(u >> (i * 8)));
    };
    auto putCStr = [&](const std::string& s) {
        out.insert(out.end(), s.begin(), s.end());
        out.push_back(0);
    };

    auto readCStr = [&](size_t off) {
        std::string s;
        for (size_t i = off; i < req.size() && req[i]; i++) s.push_back((char)req[i]);
        return s;
    };

    switch (type) {
        case 0x01: {  // JOIN {adı}
            std::string name = readCStr(1);
            if (!vpeer_.joined) {
                vpeer_.joined = true;
                vpeer_.clientId = vpeer_.nextClientId++;
            }
            out.push_back(0x81); putU32(vpeer_.clientId);            // WELCOME
            break;
        }
        case 0x02: {  // MOVE {i8 dx, i8 dy}
            if (req.size() >= 3) {
                i8 dx = (i8)req[1], dy = (i8)req[2];
                vpeer_.x += dx;
                vpeer_.y += dy;
                if (vpeer_.x > 10) vpeer_.x = 10;
                if (vpeer_.x < -10) vpeer_.x = -10;
                if (vpeer_.y > 10) vpeer_.y = 10;
                if (vpeer_.y < -10) vpeer_.y = -10;
            }
            out.push_back(0x83);                                      // POS
            putU32(vpeer_.clientId);
            putI32(vpeer_.x);
            putI32(vpeer_.y);
            break;
        }
        case 0x03: {  // CHAT {metin}
            std::string text = readCStr(1);
            out.push_back(0x84);                                      // CMSG
            putU32(vpeer_.clientId);
            putCStr("SimOyuncu");
            putCStr(text);
            break;
        }
        case 0x04: {  // BYE
            out.push_back(0x85);
            closed = true;
            break;
        }
        default:
            // bilinmeyen çerçeve → boş yanıt (echo değil — dürüst sessizlik)
            break;
    }
    vpeer_.msgCount++;
    return out;
}

} // namespace gt
