"""Kapıkulu'nun Linux arayüzü (GTK 4 + libadwaita).

Pencere normal kullanıcı olarak çalışıyor ve sadece durumu gösteriyor. Asıl işi
systemd servisi yapıyor; açma, kapama ve ayar değiştirme `pkexec` ile
`kapikulu service ...` komutlarını çalıştırıyor, şifreyi sistem soruyor.
Kablolu ağ anahtarı servisten bağımsız, `nmcli` ile çalışıyor.

Ubuntu 22.04'teki libadwaita 1.1 ile de çalışsın diye daha yeni parçalar
(SwitchRow, ToolbarView...) kullanılmıyor.
"""

import dataclasses
import sys

import ayar

try:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gio, GLib, Gtk
except (ImportError, ValueError):
    sys.exit(
        "Arayüz için gereken paketler eksik. Kurmak için:\n"
        "  sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1"
    )

UYGULAMA_ID = "io.github.yavuzhan_kilic.Kapikulu"
YENILEME_SN = 2

DNS_METNI = {
    "sifreli": "DNS şifreli",
    "yonlendirme": "DNS yönlendiriliyor",
    "ag": "Ağın kendi DNS'i kullanılıyor",
}


def calistir(argv, bitince):
    """Komutu arayüzü dondurmadan çalıştırır; `bitince(kod, çıktı, hata)`."""
    try:
        p = Gio.Subprocess.new(
            argv, Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE
        )
    except GLib.Error as e:
        bitince(-1, "", e.message)
        return

    def tamam(p, sonuc):
        try:
            _, cikti, hata = p.communicate_utf8_finish(sonuc)
        except GLib.Error as e:
            bitince(-1, "", e.message)
            return
        kod = p.get_exit_status() if p.get_if_exited() else -1
        bitince(kod, cikti or "", hata or "")

    p.communicate_utf8_async(None, None, tamam)


class Pencere(Adw.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="Kapıkulu")
        self.set_default_size(440, 640)
        self.acik = False
        self.mesgul = False
        self.kurulu = None  # servisin şu anki ayarı; servis yoksa None
        # Kapalıyken değiştirilmiş, henüz uygulanmamış ayar var mı?
        saklanan = ayar.bekleyen_oku()
        self.bekleyen = saklanan is not None
        self.istenen = saklanan or ayar.Ayar()
        self.doluyor = False  # satırları biz doldururken sinyalleri yok say
        self.kablolu_aygit = None
        self.kablolu_mesgul = False

        baslik = Adw.HeaderBar()
        gunluk = Gtk.Button(
            icon_name="utilities-terminal-symbolic", tooltip_text="Günlüğü göster"
        )
        gunluk.connect("clicked", lambda _: GunlukPenceresi(self).present())
        baslik.pack_end(gunluk)

        self.simge = Gtk.Image(icon_name="kapikulu", pixel_size=112)
        self.durum = Gtk.Label(css_classes=["title-1"])
        self.ayrinti = Gtk.Label(
            css_classes=["dim-label"], wrap=True, justify=Gtk.Justification.CENTER
        )
        self.dugme = Gtk.Button(
            css_classes=["pill", "suggested-action"], halign=Gtk.Align.CENTER, margin_top=12
        )
        self.dugme.connect("clicked", self.dugmeye_basildi)
        ust = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin_bottom=24)
        for w in (self.simge, self.durum, self.ayrinti, self.dugme):
            ust.append(w)

        self.profil = Adw.ComboRow(title="Profil")
        self.profil.connect("notify::selected", self.ayar_degisti)
        self.dns = self.anahtar("Şifreli DNS", "Ağ engelliyorsa kendiliğinden devre dışı kalır")
        self.otomatik = self.anahtar("Açılışta başlat", "Bilgisayar açılınca kendiliğinden çalışır")
        self.hotspot = self.anahtar(
            "Hotspot modu", "Paketler telefonun kendi paketleri gibi görünür (TTL 65)"
        )
        self.grup = Adw.PreferencesGroup(title="Ayarlar")
        for satir in (self.profil, self.dns.satir, self.hotspot.satir, self.otomatik.satir):
            self.grup.add(satir)
        self.kablolu = self.anahtar("Kablolu ağa otomatik bağlan", "", self.kablolu_degisti)
        self.ag_grubu = Adw.PreferencesGroup(title="Ağ", margin_top=24, visible=False)
        self.ag_grubu.add(self.kablolu.satir)

        icerik = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL,
            margin_top=24,
            margin_bottom=24,
            margin_start=12,
            margin_end=12,
        )
        icerik.append(ust)
        icerik.append(self.grup)
        icerik.append(self.ag_grubu)
        kaydir = Gtk.ScrolledWindow(
            hscrollbar_policy=Gtk.PolicyType.NEVER,
            vexpand=True,
            child=Adw.Clamp(maximum_size=480, child=icerik),
        )
        self.bildirim = Adw.ToastOverlay(child=kaydir)
        kutu = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        kutu.append(baslik)
        kutu.append(self.bildirim)
        self.set_content(kutu)

        self.ciz("inactive")
        self.yenile()
        self.zamanlayici = GLib.timeout_add_seconds(YENILEME_SN, self.yenile)
        self.connect("close-request", self.kapaniyor)
        # Ağ ayarları dışarıdan da değişebilir; pencereye dönünce yeniden bak.
        self.connect("notify::is-active", lambda *_: self.is_active() and self.kablolu_yenile())
        self.kablolu_yenile()

    def anahtar(self, baslik, aciklama, degisince=None):
        dugme = Gtk.Switch(valign=Gtk.Align.CENTER)
        dugme.satir = Adw.ActionRow(title=baslik, subtitle=aciklama, activatable_widget=dugme)
        dugme.satir.add_suffix(dugme)
        dugme.connect("notify::active", degisince or self.ayar_degisti)
        return dugme

    def kapaniyor(self, _):
        GLib.source_remove(self.zamanlayici)
        return False

    # ---- Durum ----

    def yenile(self):
        if not self.mesgul:
            calistir(
                ["systemctl", "show", ayar.BIRIM, "-p", "ActiveState,UnitFileState"],
                self.durum_geldi,
            )
        return True

    def durum_geldi(self, _kod, cikti, _hata):
        if self.mesgul:
            return  # bu arada bir işlem başladı, eski bilgi
        d = ayar.systemctl_oku(cikti)
        etkinlik = d.get("ActiveState", "")
        try:
            with open(ayar.BIRIM_DOSYASI, encoding="utf-8") as f:
                self.kurulu = ayar.birimden_oku(f.read(), d.get("UnitFileState") == "enabled")
        except OSError:
            self.kurulu = None
        if self.bekleyen and etkinlik == "active":
            # Komut satırından başlatılmış; çalışan ayarı gösterelim.
            self.bekleyen = False
            ayar.bekleyen_sil()
        if self.kurulu is not None and not self.bekleyen:
            self.istenen = dataclasses.replace(self.kurulu)
        self.ciz(etkinlik)

    def ciz(self, etkinlik):
        self.acik = etkinlik in ("active", "reloading")
        if self.mesgul or etkinlik in ("activating", "deactivating"):
            durum, ayrinti = "Bekleyin…", ""
        elif self.acik:
            durum, ayrinti = "Açık", self.dns_metni()
        elif etkinlik == "failed":
            durum, ayrinti = "Başlatılamadı", "Nedeni için sağ üstteki günlüğe bakın"
        else:
            durum, ayrinti = "Kapalı", "Bağlantınıza dokunulmuyor"
        self.durum.set_label(durum)
        self.ayrinti.set_label(ayrinti)
        self.simge.set_opacity(1.0 if self.acik else 0.35)
        self.dugme.set_label("Kapat" if self.acik else "Aç")
        self.dugme.set_sensitive(not self.mesgul)
        self.grup.set_sensitive(not self.mesgul)
        if self.acik:
            self.dugme.remove_css_class("suggested-action")
        else:
            self.dugme.add_css_class("suggested-action")
        self.ayarlari_doldur()

    def dns_metni(self):
        try:
            with open(ayar.DNS_DURUMU, encoding="utf-8") as f:
                return DNS_METNI.get(f.read().strip(), "")
        except OSError:
            return ""

    def ayarlari_doldur(self):
        self.doluyor = True
        adlar = [p[1] for p in ayar.PROFILLER]
        ozel = self.istenen.profil is None
        if ozel:
            adlar.append("Özel (komut satırından)")
        # Liste her yenilemede değişirse açık menü kapanırdı.
        model = self.profil.get_model()
        if model is None or model.get_n_items() != len(adlar):
            self.profil.set_model(Gtk.StringList.new(adlar))
        sira = len(ayar.PROFILLER) if ozel else ayar.PROFIL_ADLARI.index(self.istenen.profil)
        self.profil.set_selected(sira)
        self.profil.set_subtitle(
            "Servis elle verilen seçeneklerle kurulmuş" if ozel else ayar.PROFILLER[sira][2]
        )
        self.dns.set_active(self.istenen.sifreli_dns)
        self.dns.satir.set_sensitive(not ozel)
        self.hotspot.set_active(self.istenen.hotspot)
        self.hotspot.satir.set_sensitive(not ozel)
        self.otomatik.set_active(self.istenen.otomatik)
        self.doluyor = False

    # ---- İşlemler ----

    def dugmeye_basildi(self, _):
        if self.acik:
            self.uygula(["service", "stop"])
        else:
            self.uygula(ayar.ac_komutu(self.istenen, self.kurulu))

    def ayar_degisti(self, kaynak, _):
        if self.doluyor:
            return
        if kaynak is self.otomatik:
            self.istenen.otomatik = self.otomatik.get_active()
            # Çalışan servisi yeniden başlatmaya gerek yok.
            if self.kurulu is not None and not self.bekleyen:
                self.uygula(["service", "autostart", "on" if self.istenen.otomatik else "off"])
                return
        elif kaynak is self.dns:
            self.istenen.sifreli_dns = self.dns.get_active()
        elif kaynak is self.hotspot:
            self.istenen.hotspot = self.hotspot.get_active()
        else:
            sira = self.profil.get_selected()
            if sira >= len(ayar.PROFILLER):
                return
            self.istenen.profil = ayar.PROFIL_ADLARI[sira]
        if self.acik:
            self.uygula(ayar.kur_komutu(self.istenen))
            return
        self.bekleyen = True
        try:
            ayar.bekleyen_yaz(self.istenen)
        except OSError as e:
            self.bildir(f"Ayar saklanamadı: {e.strerror}")
        self.ayarlari_doldur()

    def uygula(self, args):
        self.mesgul = True
        self.ciz("")

        def bitti(kod, _cikti, hata):
            self.mesgul = False
            if kod == 0 and args[1] == "install":
                self.bekleyen = False
                ayar.bekleyen_sil()
            elif kod not in (0, 126):  # 126: kullanıcı şifre penceresini kapattı
                self.bildir(ayar.hata_metni(hata))
            # Vazgeçildiyse satırlar servisin gerçek ayarına geri dönüyor.
            self.yenile()

        calistir(["pkexec", ayar.KAPIKULU, *args], bitti)

    # ---- Kablolu ağ ----

    def kablolu_yenile(self):
        if self.kablolu_mesgul:
            return

        def aygitlar_geldi(kod, cikti, _hata):
            # nmcli yoksa ya da kablolu kart yoksa bölüm hiç görünmüyor.
            self.kablolu_aygit = ayar.kablolu_aygit(cikti) if kod == 0 else None
            calistir(["nmcli", "-t", "-f", "NAME", "connection", "show"], profiller_geldi)

        def profiller_geldi(_kod, cikti, _hata):
            if not self.kablolu_mesgul:
                self.kablolu_ciz(ayar.KABLOLU_PROFIL in cikti.splitlines())

        calistir(
            ["env", "LC_ALL=C", "nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device"],
            aygitlar_geldi,
        )

    def kablolu_ciz(self, acik):
        self.ag_grubu.set_visible(self.kablolu_aygit is not None or acik)
        self.kablolu.set_sensitive(not self.kablolu_mesgul)
        self.kablolu.satir.set_subtitle(
            "Bekleyin…"
            if self.kablolu_mesgul
            else "Kablo takılı ama internet yoksa açın; her açılışta kendiliğinden bağlanır"
        )
        self.doluyor = True
        self.kablolu.set_active(acik)
        self.doluyor = False

    def kablolu_degisti(self, *_):
        if self.doluyor:
            return
        acik = self.kablolu.get_active()
        self.kablolu_mesgul = True
        self.kablolu_ciz(acik)

        def bitti(kod, _cikti, hata):
            self.kablolu_mesgul = False
            if kod != 0:
                self.bildir(ayar.hata_metni(hata))
            self.kablolu_yenile()

        def eklendi(kod, cikti, hata):
            if kod != 0 or not ayar.kablo_takili(self.kablolu_aygit):
                bitti(kod, cikti, hata)  # kablo takılınca kendiliğinden bağlanacak
                return
            calistir(["nmcli", "connection", "up", "id", ayar.KABLOLU_PROFIL], bitti)

        if acik:
            calistir(ayar.kablolu_ekle_komutu(self.kablolu_aygit), eklendi)
        else:
            calistir(["nmcli", "connection", "delete", "id", ayar.KABLOLU_PROFIL], bitti)

    def bildir(self, metin):
        self.bildirim.add_toast(Adw.Toast(title=GLib.markup_escape_text(metin), timeout=6))


class GunlukPenceresi(Adw.Window):
    def __init__(self, ust):
        super().__init__(transient_for=ust, title="Günlük", modal=True)
        self.set_default_size(760, 480)
        self.metin = Gtk.TextView(
            editable=False,
            monospace=True,
            cursor_visible=False,
            wrap_mode=Gtk.WrapMode.WORD_CHAR,
            top_margin=12,
            bottom_margin=12,
            left_margin=12,
            right_margin=12,
        )
        yenile = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Yenile")
        yenile.connect("clicked", lambda _: self.oku())
        kopyala = Gtk.Button(icon_name="edit-copy-symbolic", tooltip_text="Kopyala")
        kopyala.connect("clicked", lambda _: self.kopyala())
        baslik = Adw.HeaderBar()
        baslik.pack_start(yenile)
        baslik.pack_start(kopyala)
        kutu = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        kutu.append(baslik)
        kutu.append(Gtk.ScrolledWindow(vexpand=True, child=self.metin))
        self.set_content(kutu)
        self.oku()

    def oku(self):
        calistir(
            ["journalctl", "-u", ayar.BIRIM, "-n", "300", "--no-pager", "-o", "cat"],
            self.geldi,
        )

    def geldi(self, _kod, cikti, hata):
        tampon = self.metin.get_buffer()
        tampon.set_text(cikti.strip() or hata.strip() or "Günlük boş.")
        # Son satırlar en yenisi; oraya in.
        son = tampon.create_mark(None, tampon.get_end_iter(), False)
        self.metin.scroll_to_mark(son, 0, False, 0, 0)

    def kopyala(self):
        t = self.metin.get_buffer()
        self.get_clipboard().set(t.get_text(t.get_start_iter(), t.get_end_iter(), False))


class Uygulama(Adw.Application):
    def __init__(self):
        super().__init__(application_id=UYGULAMA_ID)

    def do_activate(self):
        # İkinci kez açılırsa var olan pencereyi öne getir.
        (self.get_active_window() or Pencere(self)).present()


def kendini_dene():
    """`--self-test`: pencereleri açıp kapatır; CI bununla deniyor."""
    hatalar = []

    def hata(tur, deger, iz):
        hatalar.append(deger)
        sys.__excepthook__(tur, deger, iz)

    sys.excepthook = hata
    app = Uygulama()

    def ac(app):
        p = app.get_active_window()
        for d in ("active", "failed", "activating", "inactive"):
            p.ciz(d)
        for acik in (True, False):
            p.kablolu_ciz(acik)
        GunlukPenceresi(p).present()

    app.connect_after("activate", ac)
    GLib.timeout_add_seconds(3, app.quit)
    app.run([])
    return 1 if hatalar else 0


if __name__ == "__main__":
    GLib.set_prgname(UYGULAMA_ID)
    GLib.set_application_name("Kapıkulu")
    if "--self-test" in sys.argv[1:]:
        sys.exit(kendini_dene())
    sys.exit(Uygulama().run(sys.argv))
