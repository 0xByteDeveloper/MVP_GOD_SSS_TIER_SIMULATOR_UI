#!/usr/bin/env bash
# ============================================================================
#  MVP_GOD_SSS_TIER_SIMULATOR_UI — GitHub'a push
#  Hedef: https://github.com/0xByteDeveloper/MVP_GOD_SSS_TIER_SIMULATOR_UI
#
#  KULLANIM (token'i SOHBETE YAPIŞTIRMADAN, lokal ortam değişkeniyle):
#    export GH_TOKEN="ghp_yeni_fine_grained_token"   # sadece bu repo için
#    ./PUSH.sh
#
#  GÜVENLİK: sohbete yapıştırdığın eski token'i REVOKE et; yeni token'i
#  yalnız lokalinde tut. Token asla dosyaya/commite girmemeli.
# ============================================================================
set -e
cd "$(dirname "$0")"

REPO_URL="https://github.com/0xByteDeveloper/MVP_GOD_SSS_TIER_SIMULATOR_UI.git"
BRANCH="main"

if [ -z "$GH_TOKEN" ]; then
    echo "HATA: GH_TOKEN tanimli degil."
    echo "  1) GitHub → Settings → Developer settings → Personal access tokens"
    echo "     → Fine-grained token uret (yalniz MVP_GOD_SSS_TIER_SIMULATOR_UI repo, Contents:write)"
    echo "  2) export GH_TOKEN=...   (komut satirinda YAZMA — .bashrc'e koy)"
    echo "  3) ./PUSH.sh"
    exit 1
fi

# repo henüz yoksa once GitHub'da bos repo ac (web'den), sonra:
if [ ! -d .git ]; then
    git init -b "$BRANCH"
    git remote add origin "$REPO_URL"
fi
git add -A
git -c user.name="0xByteDeveloper" -c user.email="0xbytedeveloper@users.noreply.github.com" \
    commit -m "v4+v5-rehber: 32/64-bit EXE+DLL matrisi + DLL inject/standalone + API MONITOR V2 + MEGA fixpoint devirt (117/117 test) + V5 REHBER: Windows EXE-Process tam simülasyon kılavuzu (P1-P9 iş paketleri, M-1..M-14 eksik matrisi, R0 gerçek-değer toplayıcı)" || true

# token yalniz process ortaminda kullanilir — diske YAZILMAZ
git push "https://x-access-token:${GH_TOKEN}@github.com/0xByteDeveloper/MVP_GOD_SSS_TIER_SIMULATOR_UI.git" "$BRANCH"
echo
echo "PUSH TAMAM: https://github.com/0xByteDeveloper/MVP_GOD_SSS_TIER_SIMULATOR_UI"
