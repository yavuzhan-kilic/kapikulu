#!/bin/bash
# CI: dış DNS engellenince internet gitmiyor mu? Kurulu .deb ile, root olarak
# ve sadece CI makinesinde çalıştırılmalı (servisi kurar, DNS'i engeller).
set -euo pipefail

engelle() {
    nft -f - <<'NFT'
table inet ci_engel {
    chain cikis {
        type filter hook output priority 0; policy accept;
        meta l4proto { tcp, udp } th dport { 853, 1253 } drop
        ip daddr { 1.1.1.1, 1.0.0.1, 8.8.8.8, 77.88.8.8 } drop
    }
}
NFT
}
engeli_kaldir() { nft delete table inet ci_engel 2>/dev/null || true; }

bitis() {
    kod=$?
    engeli_kaldir
    if [ "$kod" != 0 ]; then
        journalctl -u kapikulu --no-pager -n 60
        # Açık kalırsa sonraki CI adımlarının bağlantılarını da etkiler.
        systemctl stop kapikulu || true
    fi
    exit "$kod"
}
trap bitis EXIT

# $1: beklenen durumlar (regex), $2: en fazla kaç saniye
bekle() {
    for _ in $(seq "$2"); do
        if grep -Eqx "$1" /run/kapikulu.dns 2>/dev/null; then
            echo "DNS durumu: $(cat /run/kapikulu.dns)"
            return 0
        fi
        sleep 1
    done
    echo "HATA: beklenen durum '$1', olan '$(cat /run/kapikulu.dns 2>/dev/null)'"
    return 1
}
internet_var() {
    resolvectl flush-caches
    curl -sS --retry 2 --max-time 15 -o /dev/null -w "$1: HTTP %{http_code}\n" https://example.com/
}

echo "== 1. Dış DNS baştan engelli"
engelle
# "hafif": burada DNS deneniyor. CI makinesi sunuculara çok yakın olduğu için
# diğer profillerin sahte paketi bazen sunucuya ulaşıp bağlantıyı bozuyor.
kapikulu service install --preset hafif -v
sleep 6
bekle ag 5
internet_var "engelliyken"

echo "== 2. Engel yok"
engeli_kaldir
systemctl restart kapikulu
bekle 'sifreli|yonlendirme' 20
internet_var "engelsizken"

echo "== 3. Çalışırken engelleniyor"
engelle
bekle ag 60
internet_var "sonradan engellenince"
engeli_kaldir

echo "== 4. Zorla öldürülünce ayar kalmıyor"
systemctl restart kapikulu
bekle 'sifreli|yonlendirme' 20
systemctl kill -s KILL kapikulu
sleep 8
bekle 'sifreli|yonlendirme' 20
internet_var "yeniden başlayınca"

echo "== 5. Durunca temizleniyor"
kapikulu service autostart off
[ "$(systemctl is-enabled kapikulu || true)" = disabled ]
kapikulu service stop
[ ! -e /run/kapikulu.dns ]
[ ! -e /run/systemd/resolved.conf.d/kapikulu.conf ]
if nft list table inet kapikulu 2>/dev/null; then
    echo "HATA: tablo kalmış"
    exit 1
fi
internet_var "durunca"
echo "hepsi tamam"
