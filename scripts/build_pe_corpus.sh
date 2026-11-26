#!/usr/bin/env bash
# ============================================================================
#  MVP_GOD_SSS_TIER_SIMULATOR_UI — scripts/build_pe_corpus.sh
#  TAM KORPUS: x64 EXE + x86 EXE + x64 DLL + x86 DLL (kullanıcı x1 sorusu:
#  "32 bit ve 64 bit de yapıldı mı, exe, dll'lerde?" — cevap: EVET, artık
#  her ikisinde de; bu script hepsini yeniden üretir).
#
#  Toolchain'ler (sandbox-local):
#    x64: work/mingw/usr/bin/x86_64-w64-mingw32-g++-posix
#    x86: work/mingw32/usr/bin/i686-w64-mingw32-g++-posix
# ============================================================================
set -e
cd "$(dirname "$0")/.."

MG64="${MG64:-/home/z/my-project/work/mingw/usr/bin/x86_64-w64-mingw32-g++-posix}"
MG32="${MG32:-/home/z/my-project/work/mingw32/usr/bin/i686-w64-mingw32-g++-posix}"
NM64="$(dirname "$MG64")/x86_64-w64-mingw32-nm"
NM32="$(dirname "$MG32")/i686-w64-mingw32-nm"

C=engine/game/corpus
mkdir -p pe

echo "[*] x64 DLL: 11_vm64.dll (VM dispatcher + vtable + jump-table devirt)"
# -nostartfiles: EP = DllMain (CRT pseudo-reloc YOK — saf Win32 akışı);
# semboller kalir (devirt kaniti: call DamageFonksiyonPointeri adları)
"$MG64" -O1 -shared -nostartfiles -Wl,-e,DllMain -o pe/11_vm64.dll \
    "$C/dll_vm.cpp" -lkernel32 -luser32
CB=$("$(dirname "$MG64")/x86_64-w64-mingw32-nm" pe/11_vm64.dll | grep " T VmTlsCallback" | awk '{print $1}')
python3 scripts/patch_tls.py pe/11_vm64.dll "$CB"
echo "    pe/11_vm64.dll (TLS dizinli)"

echo "[*] x86 DLL: 10_vm32.dll (aynı kaynak, 32-bit — call dword ptr deseni)"
"$MG32" -O1 -shared -nostartfiles -Wl,-e,_DllMain@12 -o pe/10_vm32.dll \
    "$C/dll_vm.cpp" -lkernel32 -luser32
CB2=$("$NM32" pe/10_vm32.dll | grep " T _\?VmTlsCallback" | awk '{print $1}')
python3 scripts/patch_tls.py pe/10_vm32.dll "$CB2"
echo "    pe/10_vm32.dll (TLS dizinli, 32-bit)"

echo "[*] x86 EXE: 06_deneme32.exe (ULTRA dosya etkisi, 32-bit)"
"$MG32" -O2 -nostartfiles -Wl,-e,_RawMain -o pe/06_deneme32.exe "$C/04_deneme.cpp" -lkernel32 -s
echo "    pe/06_deneme32.exe"

echo "[*] x86 EXE: 07_tls32.exe (TLS dizini elle enjekte edilir)"
# NOT: -s YOK — patch_tls.py TlsCallback'i sembol tablosundan bulur
"$MG32" -O2 -nostartfiles -Wl,-e,_RawMain -o pe/07_tls32.exe "$C/02_tls.cpp" -lkernel32
CB=$("$NM32" pe/07_tls32.exe | grep " T _\?TlsCallback" | awk '{print $1}' | tr -d ' ')
python3 scripts/patch_tls.py pe/07_tls32.exe "$CB"
echo "    pe/07_tls32.exe (TLS dizinli, 32-bit)"

echo "[*] x86 EXE: 08_game32.exe (oyun istemcisi 32-bit — switch dispatcher)"
"$MG32" -O2 -msse2 -nostartfiles -Wl,-e,_SimMain -o pe/08_game32.exe \
    engine/game/game_client.cpp -lws2_32 -lkernel32 -s
echo "    pe/08_game32.exe"

echo "[+] korpus tamam: pe/ (x64 exe, x86 exe, x64 dll, x86 dll)"
ls -la pe/
