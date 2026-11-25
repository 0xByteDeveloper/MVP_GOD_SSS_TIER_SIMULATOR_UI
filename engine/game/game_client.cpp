// ============================================================================
//  MVP_GOD_SSS_TIER_SIMULATION — src/game/game_client.cpp
//  OYUN İSTEMCİSİ (mingw ile Windows PE derlenir → simülatöre sokulur).
//
//  -nostartfiles + kendi giriş noktası: CRT-init yükü yok → saf Win32/
//  ws2_32 akışı. ULTRA MOD demosu: bu exe HİÇ çalıştırılmaz; simülatör
//  koşutur, winsock shim'i GERÇEK socket açar → gerçek sunucuya giriş.
//
//  Otomatik pilot: JOIN → hareket turu (W/A/S/D deseni) → sohbet → BYE.
//  Her adımda sunucu yanıtları WriteFile(stdout) ile basılır.
// ============================================================================
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <cstdint>
#include <xmmintrin.h>

// ---- protokol (game_server ile ortak) ----
enum Frame : uint8_t {
    C_JOIN = 0x01, C_MOVE = 0x02, C_CHAT = 0x03, C_BYE = 0x04,
    S_WELCOME = 0x81, S_UJOIN = 0x82, S_POS = 0x83, S_CMSG = 0x84, S_BYE_OK = 0x85
};

static HANDLE g_out = NULL;

static void WriteStr(const char* s) {
    DWORD w = 0;
    WriteFile(g_out, s, (DWORD)lstrlenA(s), &w, NULL);
}

static void WriteStrLn(const char* s) {
    WriteStr(s);
    WriteStr("\r\n");
}

static void WriteHex(uint32_t v) {
    char b[16];
    const char* hex = "0123456789ABCDEF";
    b[0] = '0'; b[1] = 'x';
    for (int i = 0; i < 8; i++) b[2 + i] = hex[(v >> (28 - i * 4)) & 0xF];
    b[10] = 0;
    WriteStr(b);
}

static void WriteInt(int32_t v) {
    char b[16];
    int p = 0;
    if (v < 0) { b[p++] = '-'; v = -v; }
    if (v == 0) b[p++] = '0';
    char rev[12];
    int q = 0;
    while (v > 0) { rev[q++] = '0' + (char)(v % 10); v /= 10; }
    while (q > 0) b[p++] = rev[--q];
    b[p] = 0;
    WriteStr(b);
}

// sunucu çerçevesini insan-okur metne çevir + bas
static void DumpFrame(const uint8_t* d, int n) {
    if (n < 1) return;
    switch (d[0]) {
        case S_WELCOME:
            if (n >= 5) {
                uint32_t id = d[1] | (d[2] << 8) | ((uint32_t)d[3] << 16) | ((uint32_t)d[4] << 24);
                WriteStr("  [SUNUCU] WELCOME — oyuncu id="); WriteHex(id); WriteStrLn("");
            }
            break;
        case S_UJOIN: {
            WriteStr("  [SUNUCU] USERJOIN — ");
            if (n > 5) {
                uint32_t id = d[1] | (d[2] << 8) | ((uint32_t)d[3] << 16) | ((uint32_t)d[4] << 24);
                WriteHex(id); WriteStr(" ");
                WriteStr((const char*)d + 5);
            }
            WriteStrLn("");
            break;
        }
        case S_POS: {
            if (n >= 13) {
                uint32_t id = d[1] | (d[2] << 8) | ((uint32_t)d[3] << 16) | ((uint32_t)d[4] << 24);
                int32_t x = (int32_t)(d[5] | (d[6] << 8) | ((uint32_t)d[7] << 16) | ((uint32_t)d[8] << 24));
                int32_t y = (int32_t)(d[9] | (d[10] << 8) | ((uint32_t)d[11] << 16) | ((uint32_t)d[12] << 24));
                WriteStr("  [SUNUCU] POS — id="); WriteHex(id);
                WriteStr(" konum=(");
                WriteInt(x);
                WriteStr(",");
                WriteInt(y);
                WriteStrLn(")");
            }
            break;
        }
        case S_CMSG: {
            WriteStr("  [SUNUCU] SOHBET — ");
            if (n > 5) {
                uint32_t id = d[1] | (d[2] << 8) | ((uint32_t)d[3] << 16) | ((uint32_t)d[4] << 24);
                WriteHex(id); WriteStr(": ");
                WriteStr((const char*)d + 5);   // adı\0metin
            }
            WriteStrLn("");
            break;
        }
        case S_BYE_OK:
            WriteStrLn("  [SUNUCU] BYE_OK — guvenli cikis");
            break;
        default:
            WriteStrLn("  [SUNUCU] bilinmeyen cerceve");
    }
}

static int RecvFrame(SOCKET s, uint8_t* buf, int cap) {
    int n = recv(s, (char*)buf, cap, 0);
    return n;    // <0 hata / 0 kapandı
}

static void SendFrame(SOCKET s, const uint8_t* d, int n) {
    send(s, (const char*)d, n, 0);
}

// ham XMM/SSE kullanımı: koşu izinde görülmesi için elle SIMD koşusu
// (2 vektörü toplar — trace2 --xmm altında XMM0/XMM1 kayıtları dolu görünür)
static void SimdAdd(const float* a, const float* b, float* out) {
    __m128 va = _mm_loadu_ps(a);
    __m128 vb = _mm_loadu_ps(b);
    __m128 vc = _mm_add_ps(va, vb);
    _mm_storeu_ps(out, vc);
}

extern "C" void __attribute__((noreturn)) SimMain(void* peb) {
    (void)peb;
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);

    WriteStrLn("=== MVP_GOD oyun istemcisi (simulator icinden) ===");

    // SSE kanıtı (izde xmm0 dolacak)
    float a[4] = {1.f, 2.f, 3.f, 4.f};
    float b[4] = {10.f, 20.f, 30.f, 40.f};
    float c[4];
    SimdAdd(a, b, c);
    WriteStr("SSE toplam: c[0]="); WriteHex((uint32_t)c[0]); WriteStrLn("");

    WSADATA wsa;
    if (WSAStartup(0x0202, &wsa) != 0) {
        WriteStrLn("WSAStartup hatasi");
        ExitProcess(1);
    }
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        WriteStrLn("socket hatasi");
        ExitProcess(1);
    }
    sockaddr_in sa;
    sa.sin_family = AF_INET;
    sa.sin_port = htons(7777);
    sa.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (connect(s, (sockaddr*)&sa, sizeof sa) == SOCKET_ERROR) {
        WriteStrLn("connect hatasi — sunucu acik mi?");
        closesocket(s);
        ExitProcess(1);
    }
    WriteStrLn("baglanti kuruldu: 127.0.0.1:7777");

    // JOIN
    {
        uint8_t f[64] = {C_JOIN};
        const char* name = "SimulasyonPilotu";
        for (int i = 0; name[i]; i++) f[1 + i] = (uint8_t)name[i];
        f[1 + 17] = 0;
        SendFrame(s, f, 19);
        WriteStr("GONDER: JOIN \""); WriteStr(name); WriteStrLn("\"");
    }

    uint8_t rbuf[256];
    int rn = RecvFrame(s, rbuf, sizeof rbuf);
    if (rn > 0) DumpFrame(rbuf, rn);

    // hareket turu: W/A/S/D deseni (8 adım)
    const int8_t moves[8][2] = {
        {0, 1}, {-1, 0}, {0, -1}, {1, 0},   // W, A, S, D
        {0, 1}, {1, 0}, {0, -1}, {-1, 0},
    };
    for (int i = 0; i < 8; i++) {
        uint8_t f[3] = {C_MOVE, (uint8_t)moves[i][0], (uint8_t)moves[i][1]};
        SendFrame(s, f, 3);
        WriteStr("GONDER: MOVE (");
        WriteInt(moves[i][0]);
        WriteStr(",");
        WriteInt(moves[i][1]);
        WriteStrLn(")");
        rn = RecvFrame(s, rbuf, sizeof rbuf);
        if (rn > 0) DumpFrame(rbuf, rn);
        Sleep(50);
    }

    // sohbet
    {
        uint8_t f[96] = {C_CHAT};
        const char* msg = "Merhaba! Bu mesaj EXE CALISTIRILMADAN gonderildi — ULTRA mod";
        for (int i = 0; msg[i] && i < 80; i++) f[1 + i] = (uint8_t)msg[i];
        int len = 1;
        for (; msg[len - 1]; len++) {}
        SendFrame(s, f, len);
        WriteStr("GONDER: CHAT \""); WriteStr(msg); WriteStrLn("\"");
        rn = RecvFrame(s, rbuf, sizeof rbuf);
        if (rn > 0) DumpFrame(rbuf, rn);
    }

    // çıkış
    {
        uint8_t f[1] = {C_BYE};
        SendFrame(s, f, 1);
        WriteStrLn("GONDER: BYE");
        rn = RecvFrame(s, rbuf, sizeof rbuf);
        if (rn > 0) DumpFrame(rbuf, rn);
    }

    closesocket(s);
    WSACleanup();
    WriteStrLn("=== istemci bitti (ExitProcess 0) ===");
    ExitProcess(0);
}
