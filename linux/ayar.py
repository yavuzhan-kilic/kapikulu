"""Arayüzün pencereyle ilgisi olmayan kısmı: ayarları okuma ve komut hazırlama.

GTK gerektirmiyor, testleri her yerde çalışıyor (test_ayar.py).
"""

import json
import os
import shlex
from dataclasses import asdict, dataclass

KAPIKULU = "/usr/bin/kapikulu"
BIRIM = "kapikulu.service"
BIRIM_DOSYASI = "/etc/systemd/system/kapikulu.service"
DNS_DURUMU = "/run/kapikulu.dns"
KABLOLU_PROFIL = "Kapıkulu kablolu"

# Komut satırındaki ad, görünen ad, açıklama.
PROFILLER = [
    ("turkey", "Türkiye (önerilen)", "Çoğu bağlantıda çalışan ayar"),
    ("hafif", "Hafif", "Sahte paket göndermez, en az müdahale"),
    ("guclu", "Güçlü", "Diğerleri işe yaramazsa deneyin"),
]
PROFIL_ADLARI = [p[0] for p in PROFILLER]


@dataclass
class Ayar:
    # None: servis komut satırından, arayüzün gösteremediği seçeneklerle kurulmuş.
    profil: str | None = "turkey"
    sifreli_dns: bool = True
    otomatik: bool = True
    hotspot: bool = False


def birimden_oku(metin, otomatik):
    """Servis dosyasındaki ExecStart satırını ayara çevirir."""
    satir = next(
        (s[len("ExecStart=") :] for s in metin.splitlines() if s.startswith("ExecStart=")),
        None,
    )
    ozel = Ayar(profil=None, otomatik=otomatik)
    if satir is None:
        return ozel
    try:
        args = shlex.split(satir)[1:]
    except ValueError:
        return ozel
    ayar = Ayar(otomatik=otomatik)
    while args:
        a = args.pop(0)
        if a == "--preset" and args and args[0] in PROFIL_ADLARI:
            ayar.profil = args.pop(0)
        elif a == "--doh":
            ayar.sifreli_dns = True
        elif a == "--no-doh":
            ayar.sifreli_dns = False
        elif a == "--hotspot":
            ayar.hotspot = True
        else:
            return ozel
    return ayar


def kur_komutu(ayar):
    """Servisi bu ayarla kurup başlatan komut."""
    return [
        "service",
        "install",
        *([] if ayar.otomatik else ["--no-autostart"]),
        "--preset",
        ayar.profil or "turkey",
        "--doh" if ayar.sifreli_dns else "--no-doh",
        *(["--hotspot"] if ayar.hotspot else []),
    ]


def ac_komutu(istenen, kurulu):
    """'Aç' düğmesi: ayar değişmediyse servisi başlatmak yeterli.

    `kurulu`: servisin şu anki ayarı, servis yoksa None.
    """
    if kurulu is not None and (istenen.profil is None or istenen == kurulu):
        return ["service", "start"]
    return kur_komutu(istenen)


def systemctl_oku(metin):
    """`systemctl show -p ...` çıktısı ("Ad=değer" satırları)."""
    return dict(s.split("=", 1) for s in metin.splitlines() if "=" in s)


def kablolu_aygit(metin):
    """Kablolu ağ kartının adı, yoksa None. Birden fazlaysa kablosu takılı olan.

    `metin`: `LC_ALL=C nmcli -t -f DEVICE,TYPE,STATE device` çıktısı.
    """
    takili_degil = None
    for s in metin.splitlines():
        ad, tur, durum = (s.split(":", 2) + ["", ""])[:3]
        # Sanal kartları (konteyner, sanal makine) NetworkManager yönetmiyor.
        if tur != "ethernet" or durum in ("unmanaged", "connected (externally)"):
            continue
        if durum != "unavailable":
            return ad
        takili_degil = takili_degil or ad
    return takili_degil


def kablo_takili(aygit):
    try:
        with open(f"/sys/class/net/{aygit}/carrier", encoding="ascii") as f:
            return f.read().strip() == "1"
    except OSError:
        return False


def kablolu_ekle_komutu(aygit):
    """Adresi ağdan (DHCP) alan, açılışta kendiliğinden bağlanan profil.

    Bazı kurulumlarda sistemin kendi kablolu profili adres istemiyor: "bağlı"
    görünüyor ama internet yok. Öncelik, bizimki onun yerine seçilsin diye.
    """
    return [
        *("nmcli", "connection", "add", "type", "ethernet"),
        *("ifname", aygit, "con-name", KABLOLU_PROFIL),
        *("ipv4.method", "auto", "ipv6.method", "auto"),
        *("connection.autoconnect", "yes", "connection.autoconnect-priority", "100"),
    ]


def hata_metni(stderr):
    """Komutun hata çıktısından kullanıcıya gösterilecek kısım."""
    satirlar = [s.strip() for s in stderr.splitlines() if s.strip()]
    for s in reversed(satirlar):
        if s.startswith("hata: "):
            return s[len("hata: ") :]
    return satirlar[-1] if satirlar else "bilinmeyen hata"


def bekleyen_yolu():
    kok = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(kok, "kapikulu", "arayuz.json")


def bekleyen_yaz(ayar):
    """Kapıkulu kapalıyken değiştirilen ayarı saklar; 'Aç' deyince uygulanıyor."""
    yol = bekleyen_yolu()
    os.makedirs(os.path.dirname(yol), exist_ok=True)
    with open(yol, "w", encoding="utf-8") as f:
        json.dump(asdict(ayar), f)


def bekleyen_oku():
    try:
        with open(bekleyen_yolu(), encoding="utf-8") as f:
            d = json.load(f)
        if d["profil"] not in PROFIL_ADLARI:
            return None
        return Ayar(d["profil"], bool(d["sifreli_dns"]), bool(d["otomatik"]), bool(d.get("hotspot")))
    except (OSError, ValueError, KeyError, TypeError):
        return None


def bekleyen_sil():
    try:
        os.remove(bekleyen_yolu())
    except OSError:
        pass
