import os
import tempfile
import unittest
from unittest import mock

import ayar
from ayar import Ayar


def birim(args):
    return f"[Service]\nType=simple\nExecStart=/usr/bin/kapikulu{args}\nRestart=on-failure\n"


class AyarTesti(unittest.TestCase):
    def test_birim_okuma(self):
        self.assertEqual(ayar.birimden_oku(birim(""), True), Ayar())
        self.assertEqual(
            ayar.birimden_oku(birim(" --preset hafif --no-doh"), False),
            Ayar("hafif", False, False),
        )
        # Arayüzün bilmediği seçenekler: üzerine yazmayalım.
        for a in (" --preset turkey --set-ttl 4", ' --blacklist "/etc/a b.txt"', " -5"):
            self.assertIsNone(ayar.birimden_oku(birim(a), True).profil)
        self.assertIsNone(ayar.birimden_oku("", True).profil)

    def test_kur_komutu_geri_okunuyor(self):
        for p in ayar.PROFIL_ADLARI:
            for dns, hotspot in ((True, False), (False, True)):
                a = Ayar(p, dns, True, hotspot)
                args = " " + " ".join(ayar.kur_komutu(a)[2:])
                self.assertEqual(ayar.birimden_oku(birim(args), True), a)
        self.assertIn("--no-autostart", ayar.kur_komutu(Ayar(otomatik=False)))

    def test_ac(self):
        baslat = ["service", "start"]
        self.assertEqual(ayar.ac_komutu(Ayar(), Ayar()), baslat)
        ozel = Ayar(profil=None)
        self.assertEqual(ayar.ac_komutu(ozel, ozel), baslat)
        self.assertEqual(ayar.ac_komutu(Ayar(), None)[:2], ["service", "install"])
        self.assertEqual(ayar.ac_komutu(Ayar("guclu"), Ayar())[:2], ["service", "install"])

    def test_metinler(self):
        d = ayar.systemctl_oku("LoadState=loaded\nActiveState=active\nUnitFileState=\n")
        self.assertEqual(d["ActiveState"], "active")
        self.assertEqual(d["UnitFileState"], "")
        self.assertEqual(ayar.hata_metni("x\nhata: nft bulunamadı\n"), "nft bulunamadı")
        self.assertEqual(ayar.hata_metni(""), "bilinmeyen hata")

    def test_kablolu(self):
        a = ayar.kablolu_aygit
        self.assertIsNone(a(""))
        self.assertIsNone(a("wlo1:wifi:connected\nlo:loopback:connected (externally)\n"))
        self.assertIsNone(a("veth1:ethernet:unmanaged\n"))
        self.assertEqual(a("eno1:ethernet:unavailable\n"), "eno1")
        self.assertEqual(a("eno1:ethernet:unavailable\nenp2s0:ethernet:connected\n"), "enp2s0")
        self.assertFalse(ayar.kablo_takili("olmayan0"))
        k = ayar.kablolu_ekle_komutu("eno1")
        self.assertEqual(k[k.index("ifname") + 1], "eno1")
        self.assertEqual(k[k.index("connection.autoconnect") + 1], "yes")

    def test_bekleyen(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(
            os.environ, {"XDG_CONFIG_HOME": d}
        ):
            self.assertIsNone(ayar.bekleyen_oku())
            a = Ayar("guclu", False, False, True)
            ayar.bekleyen_yaz(a)
            self.assertEqual(ayar.bekleyen_oku(), a)
            with open(ayar.bekleyen_yolu(), "w", encoding="utf-8") as f:
                f.write('{"profil": "yok"}')
            self.assertIsNone(ayar.bekleyen_oku())
            ayar.bekleyen_sil()
            ayar.bekleyen_sil()


if __name__ == "__main__":
    unittest.main()
