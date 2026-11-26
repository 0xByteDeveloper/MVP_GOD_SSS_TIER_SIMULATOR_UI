// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — sim/winsock.h
//  ws2_32 emülasyonu — iki mod:
//   VIRTUAL: sim-içi sanal eş (VirtualPeer): oyun protokolünü BİLEN bir takit
//            sunucu (JOIN→WELCOME, MOVE→POS, CHAT→CHATMSG) → tam çevrimdışı
//            analiz; ağ trafiği izlenir ama gerçeğe HİÇ dokunulmaz.
//   REAL (ULTRA): host BSD socket'leri — gerçek connect/send/recv.
//            Oyun demosunun kalbi: exe hiç açılmadan gerçek sunucuya giriş.
// ============================================================================
#pragma once
#include "sim/simtypes.h"
#include "sim/handles.h"
#include "emulate/emulator.h"
#include <map>
#include <string>
#include <vector>

namespace gt {

class WinsockSim {
public:
    WinsockSim(UltraPolicy& pol, HandleTable& ht) : pol_(pol), ht_(ht) {}

    // API yüzeyi — dönüş değeri RAX'e yazılır; not çağrı günlüğüne gider
    u64  WSAStartup(u16 ver, u64 dataVa, Emulator& emu, std::string& note);
    u64  WSACleanup(std::string& note);
    u64  Socket(u32 af, u32 type, u32 proto, Emulator& emu, std::string& note);
    u64  Connect(u64 s, u64 addrVa, u32 len, Emulator& emu, std::string& note);
    u64  Send(u64 s, u64 bufVa, u32 len, u32 flags, Emulator& emu, std::string& note);
    u64  Recv(u64 s, u64 bufVa, u32 len, u32 flags, Emulator& emu, std::string& note);
    u64  CloseSocket(u64 s, std::string& note);
    u64  GetLastErr() const { return lastErr_; }
    u64  InetAddr(u32 hostOrderIp, std::string& note);      // inet_addr
    u64  Htons(u16 v) const;
    size_t Sockets() const { return sockets_; }

    // GOD MODE (v3): sanal recv yanıt sınıfı zorlaması (SimConfig.recvClass)
    //   -1 doğal | 0 EMPTY | 1 ERROR | 2 SHORT | 3 FULL — process.cpp kurar
    int godRecvClass = -1;

private:
    UltraPolicy& pol_;
    HandleTable& ht_;
    u64 lastErr_ = 0;
    size_t sockets_ = 0;
    bool wsaStarted_ = false;
    // sanal mod: her socket'in bekleyen "sunucu yanıtları" (recv buradan okur)
    std::map<u64, std::vector<u8>> recvQueue_;

    // sanal eş durumu (oyun protokolü takidi)
    struct VirtualSession {
        bool joined = false;
        u32 clientId = 0;
        int x = 0, y = 0;
        u32 nextClientId = 1;
        u64 msgCount = 0;
    };
    VirtualSession vpeer_;
    // sanal eş: istek → yanıt (oyun protokol farkındalıklı)
    std::vector<u8> VirtualPeer(const std::vector<u8>& req, u64 peerId, bool& closed);
    // gerçek mod: sockaddr_in çözümle (emu belleğinden)
    bool ResolveSockAddr(u64 addrVa, u32 len, Emulator& emu,
                         u32& ipv4, u16& port, std::string& note);
};

} // namespace gt
