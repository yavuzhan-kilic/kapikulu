//! Komut satırı seçenekleri (clap, Türkçe yardım) ve çalışma ayarları.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::path::PathBuf;

use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};

/// Hotspot modunda bilgisayardan çıkan paketlerin TTL'i: telefondan geçerken
/// bir azalıp telefonun kendi paketleri gibi 64 oluyor.
pub const HOTSPOT_TTL: u8 = 65;

const HELP_TEMPLATE: &str = "\
{before-help}{name} {version}
{about}

Kullanım: {usage}

{all-args}{after-help}";

const AFTER_HELP: &str = "\
Hiçbir teknik bayrağı verilmezse --preset turkey kullanılır.
Profil verildiğinde ayrıca verilen bayraklar profile eklenir/üzerine yazılır.
Ayrıntılar ve sorun giderme için README.md dosyasına bakın.";

#[derive(Parser, Debug)]
#[command(
    name = "kapikulu",
    version,
    about = "Kapıkulu — yerel çalışan DPI atlatma aracı (Windows ve Linux)",
    override_usage = "kapikulu [SEÇENEKLER]\n           kapikulu service <KOMUT>",
    help_template = HELP_TEMPLATE,
    after_help = AFTER_HELP,
    disable_help_flag = true,
    disable_version_flag = true,
    disable_help_subcommand = true,
    args_conflicts_with_subcommands = true,
    subcommand_help_heading = "Komutlar",
    subcommand_value_name = "KOMUT"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub opts: RunOpts,

    #[arg(short = 'h', long = "help", action = ArgAction::Help, global = true,
          help = "Bu yardım metnini göster", help_heading = "Genel")]
    help: Option<bool>,

    #[arg(short = 'V', long = "version", action = ArgAction::Version,
          help = "Sürüm bilgisini göster", help_heading = "Genel")]
    version: Option<bool>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Servis olarak kurma/kaldırma/başlatma/durdurma (Windows servisi ya da systemd)
    #[command(
        help_template = HELP_TEMPLATE,
        subcommand_help_heading = "Komutlar",
        subcommand_value_name = "KOMUT",
        disable_help_subcommand = true,
        override_usage = "kapikulu service <KOMUT>"
    )]
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
}

#[derive(Subcommand, Debug)]
pub enum ServiceAction {
    /// Servisi verilen seçeneklerle kur (otomatik başlar)
    #[command(
        help_template = HELP_TEMPLATE,
        override_usage = "kapikulu service install [SEÇENEKLER]"
    )]
    Install {
        #[command(flatten)]
        opts: RunOpts,
        /// Kur ve başlat, ama bilgisayar açılınca kendiliğinden başlamasın
        #[cfg(target_os = "linux")]
        #[arg(long, help_heading = "Servis")]
        no_autostart: bool,
    },
    /// Açılışta otomatik başlatmayı aç ya da kapat
    #[cfg(target_os = "linux")]
    #[command(help_template = HELP_TEMPLATE, override_usage = "kapikulu service autostart <on|off>")]
    Autostart {
        #[arg(value_name = "on|off", value_parser = ["on", "off"])]
        state: String,
    },
    /// Servisi durdur ve kaldır
    #[command(help_template = HELP_TEMPLATE, override_usage = "kapikulu service uninstall")]
    Uninstall,
    /// Servisi başlat
    #[command(help_template = HELP_TEMPLATE, override_usage = "kapikulu service start")]
    Start,
    /// Servisi durdur
    #[command(help_template = HELP_TEMPLATE, override_usage = "kapikulu service stop")]
    Stop,
    /// (Servis yöneticisi tarafından çağrılır)
    #[command(hide = true)]
    Run {
        #[command(flatten)]
        opts: RunOpts,
    },
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresetName {
    /// Türkiye için makul bir kombinasyon (README'ye bakın)
    #[value(alias = "turkiye", alias = "tr")]
    Turkey,
    /// turkey'in sahte paket göndermeyen hali; en az müdahale
    #[value(name = "hafif", alias = "light")]
    Light,
    /// turkey + yanlış sequence numaralı ikinci sahte paket
    #[value(name = "guclu", alias = "strong")]
    Strong,
}

impl PresetName {
    /// Menüde ve otomatik testte bu sırayla gösteriliyor. Eşit sonuçta öndeki seçiliyor.
    pub const ALL: [PresetName; 3] = [PresetName::Turkey, PresetName::Light, PresetName::Strong];

    /// Kayıt defterinde ve komut satırında kullanılan ad.
    pub fn key(self) -> &'static str {
        match self {
            PresetName::Turkey => "turkey",
            PresetName::Light => "hafif",
            PresetName::Strong => "guclu",
        }
    }

    pub fn from_key(s: &str) -> Option<PresetName> {
        Self::ALL.into_iter().find(|p| p.key() == s)
    }

    /// Menüde görünen ad.
    pub fn label(self) -> &'static str {
        match self {
            PresetName::Turkey => "Türkiye (önerilen)",
            PresetName::Light => "Hafif (sahte paket yok)",
            PresetName::Strong => "Güçlü",
        }
    }
}

#[derive(Args, Debug, Clone, Default)]
pub struct RunOpts {
    // ---- Profiller ----
    #[arg(
        short = '1',
        group = "profile",
        help_heading = "Profiller",
        help = "-p -r -s --http-frag 2 --https-frag 2"
    )]
    pub p1: bool,
    #[arg(
        short = '2',
        group = "profile",
        help_heading = "Profiller",
        help = "-p -r -s --http-frag 2 --https-frag 40"
    )]
    pub p2: bool,
    #[arg(
        short = '3',
        group = "profile",
        help_heading = "Profiller",
        help = "-p -r -s --https-frag 40"
    )]
    pub p3: bool,
    #[arg(
        short = '4',
        group = "profile",
        help_heading = "Profiller",
        help = "-p -r -s"
    )]
    pub p4: bool,
    #[arg(
        short = '5',
        group = "profile",
        help_heading = "Profiller",
        help = "-p --http-frag 2 --https-frag 2 --auto-ttl --reverse-frag"
    )]
    pub p5: bool,
    #[arg(
        short = '6',
        group = "profile",
        help_heading = "Profiller",
        help = "-p --http-frag 2 --https-frag 2 --wrong-seq --reverse-frag"
    )]
    pub p6: bool,
    #[arg(
        short = '7',
        group = "profile",
        help_heading = "Profiller",
        help = "-p --http-frag 2 --https-frag 2 --wrong-chksum --reverse-frag"
    )]
    pub p7: bool,
    #[arg(
        short = '8',
        group = "profile",
        help_heading = "Profiller",
        help = "-p --http-frag 2 --https-frag 2 --wrong-seq --wrong-chksum --reverse-frag"
    )]
    pub p8: bool,
    #[arg(
        short = '9',
        group = "profile",
        help_heading = "Profiller",
        help = "-8 ile aynı + --block-quic"
    )]
    pub p9: bool,
    #[arg(
        long,
        value_enum,
        value_name = "AD",
        group = "profile",
        help_heading = "Profiller",
        help = "Hazır profil (turkey, hafif, guclu)"
    )]
    pub preset: Option<PresetName>,

    // ---- Pasif ----
    #[arg(
        short = 'p',
        long,
        help_heading = "Pasif DPI",
        help = "DPI'ın enjekte ettiği sahte 302 yönlendirme ve RST paketlerini düşür"
    )]
    pub passive: bool,

    // ---- Parçalama ----
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..),
          help_heading = "TCP parçalama",
          help = "HTTP isteğinin ilk paketini N. bayttan böl")]
    pub http_frag: Option<u16>,
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..),
          help_heading = "TCP parçalama",
          help = "TLS ClientHello'yu N. bayttan böl")]
    pub https_frag: Option<u16>,
    #[arg(
        long,
        help_heading = "TCP parçalama",
        help = "ClientHello'yu SNI alan adının ortasından böl (bulunamazsa --https-frag)"
    )]
    pub split_at_sni: bool,
    #[arg(
        long,
        help_heading = "TCP parçalama",
        help = "Parçaları ters sırada gönder (önce ikinci parça)"
    )]
    pub reverse_frag: bool,

    // ---- Host başlığı ----
    #[arg(
        short = 'r',
        long,
        help_heading = "HTTP Host başlığı",
        help = "\"Host:\" başlığını \"hoSt:\" yap"
    )]
    pub host_replace: bool,
    #[arg(
        short = 'm',
        long,
        help_heading = "HTTP Host başlığı",
        help = "Host değerinin harflerini karıştır (ör. ExAmPlE.cOm)"
    )]
    pub host_mixcase: bool,
    #[arg(
        short = 's',
        long,
        help_heading = "HTTP Host başlığı",
        help = "\"Host:\" sonrasındaki boşluğu kaldır (boşluk değerin sonuna taşınır)"
    )]
    pub host_remove_space: bool,
    #[arg(
        short = 'a',
        long,
        help_heading = "HTTP Host başlığı",
        help = "Metot ile URI arasına fazladan boşluk ekle (Host: sonrasındaki boşluk kullanılır)"
    )]
    pub additional_space: bool,

    // ---- Sahte paket ----
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u8).range(1..),
          help_heading = "Sahte paket",
          help = "Sahte paketi TTL=N ile gönder (sunucuya ulaşmasın, DPI görsün)")]
    pub set_ttl: Option<u8>,
    #[arg(
        long,
        help_heading = "Sahte paket",
        help = "Sahte paket TTL'ini sunucuya hop sayısından otomatik tahmin et"
    )]
    pub auto_ttl: bool,
    #[arg(
        long,
        value_name = "N",
        help_heading = "Sahte paket",
        help = "--auto-ttl: tahmini hop sayısından çıkarılacak değer [varsayılan: 2]"
    )]
    pub auto_ttl_delta: Option<u8>,
    #[arg(
        long,
        value_name = "N",
        help_heading = "Sahte paket",
        help = "--auto-ttl: bundan küçük TTL hesaplanırsa TTL'li sahte paket gönderme [varsayılan: 3]"
    )]
    pub min_ttl: Option<u8>,
    #[arg(
        long,
        value_name = "N",
        help_heading = "Sahte paket",
        help = "--auto-ttl: sahte paket TTL üst sınırı [varsayılan: 10]"
    )]
    pub max_ttl: Option<u8>,
    #[arg(
        long,
        help_heading = "Sahte paket",
        help = "Bozuk TCP checksum'lı sahte paket gönder"
    )]
    pub wrong_chksum: bool,
    #[arg(
        long,
        help_heading = "Sahte paket",
        help = "Yanlış sequence numaralı sahte paket gönder"
    )]
    pub wrong_seq: bool,

    // ---- Diğer ----
    #[arg(
        short = 'q',
        long,
        help_heading = "Diğer",
        help = "QUIC'i (UDP 443) engelle; tarayıcı TCP'ye düşer ve teknikler uygulanabilir"
    )]
    pub block_quic: bool,

    // ---- DNS ----
    #[arg(
        long,
        help_heading = "DNS yönlendirme",
        help = "DNS sorgularını şifreli sor (1.1.1.1, olmazsa 8.8.8.8; Windows'ta DNS over HTTPS, \
                Linux'ta systemd-resolved ile DNS over TLS). Ulaşılamazsa --dns-addr/--dnsv6-addr \
                ile verilen sunucuya yönlendirir"
    )]
    pub doh: bool,
    /// Profildeki şifreli DNS'i kapatır. Teknik sayılmıyor: tek başına
    /// verilirse varsayılan profil DoH'suz çalışıyor.
    #[arg(
        long,
        conflicts_with = "doh",
        help_heading = "DNS yönlendirme",
        help = "Profildeki şifreli DNS'i kapat (DoH sunucularını engelleyen ağlar için)"
    )]
    pub no_doh: bool,
    #[arg(
        long,
        value_name = "IPv4",
        help_heading = "DNS yönlendirme",
        help = "Giden IPv4 DNS (UDP 53) isteklerini bu sunucuya yönlendir"
    )]
    pub dns_addr: Option<Ipv4Addr>,
    #[arg(
        long,
        value_name = "PORT",
        requires = "dns_addr",
        help_heading = "DNS yönlendirme",
        help = "IPv4 DNS sunucusunun portu [varsayılan: 53]"
    )]
    pub dns_port: Option<u16>,
    #[arg(
        long,
        value_name = "IPv6",
        help_heading = "DNS yönlendirme",
        help = "Giden IPv6 DNS isteklerini bu sunucuya yönlendir"
    )]
    pub dnsv6_addr: Option<Ipv6Addr>,
    #[arg(
        long,
        value_name = "PORT",
        requires = "dnsv6_addr",
        help_heading = "DNS yönlendirme",
        help = "IPv6 DNS sunucusunun portu [varsayılan: 53]"
    )]
    pub dnsv6_port: Option<u16>,

    // ---- Hotspot ----
    /// Teknik sayılmıyor: tek başına verilirse varsayılan profille çalışıyor.
    #[arg(
        long,
        help_heading = "Hotspot",
        help = "Çıkan paketlerin TTL'ini 65 yap; telefon hotspot'undan geçince telefonunkiler gibi 64 olur"
    )]
    pub hotspot: bool,

    // ---- Kara liste ----
    #[arg(
        long,
        value_name = "DOSYA",
        help_heading = "Kara liste",
        help = "Teknikleri yalnızca bu dosyadaki alan adlarına (ve alt alan adlarına) uygula; birden çok kez verilebilir"
    )]
    pub blacklist: Vec<PathBuf>,

    // ---- Genel ----
    #[arg(
        short = 'v',
        long,
        help_heading = "Genel",
        help = "Ayrıntılı günlük: hangi pakete hangi teknik uygulandı"
    )]
    pub verbose: bool,
    #[arg(
        long,
        help_heading = "Genel",
        help = "Oluşturulan filtreyi (Windows: WinDivert, Linux: nftables) yazdır, doğrula ve çık"
    )]
    pub print_filter: bool,
}

/// Çalışma ayarları. CLI'den bağımsız, testlerde elle kurulabiliyor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub passive: bool,
    pub http_frag: Option<u16>,
    pub https_frag: Option<u16>,
    pub split_at_sni: bool,
    pub reverse_frag: bool,
    pub host_replace: bool,
    pub host_mixcase: bool,
    pub host_remove_space: bool,
    pub additional_space: bool,
    pub set_ttl: Option<u8>,
    pub auto_ttl: bool,
    pub auto_ttl_delta: u8,
    pub min_ttl: u8,
    pub max_ttl: u8,
    pub wrong_chksum: bool,
    pub wrong_seq: bool,
    pub block_quic: bool,
    /// DNS'i HTTPS üzerinden sor. `dns_v4`/`dns_v6` varsa ulaşılamadığında onlara düşülür.
    pub doh: bool,
    pub dns_v4: Option<SocketAddrV4>,
    pub dns_v6: Option<SocketAddrV6>,
    /// Çıkan paketlerin TTL'i `HOTSPOT_TTL` olsun.
    pub hotspot: bool,
    pub blacklist: Vec<PathBuf>,
    pub verbose: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            passive: false,
            http_frag: None,
            https_frag: None,
            split_at_sni: false,
            reverse_frag: false,
            host_replace: false,
            host_mixcase: false,
            host_remove_space: false,
            additional_space: false,
            set_ttl: None,
            auto_ttl: false,
            auto_ttl_delta: 2,
            min_ttl: 3,
            max_ttl: 10,
            wrong_chksum: false,
            wrong_seq: false,
            block_quic: false,
            doh: false,
            dns_v4: None,
            dns_v6: None,
            hotspot: false,
            blacklist: Vec::new(),
            verbose: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Legacy(u8),
    Preset(PresetName),
}

impl Profile {
    /// Varsayılan profil (hiçbir teknik bayrağı verilmediğinde).
    pub const DEFAULT: Profile = Profile::Preset(PresetName::Turkey);
}

impl Profile {
    pub fn config(self) -> Config {
        let mut c = Config::default();
        match self {
            Profile::Legacy(n @ 1..=4) => {
                c.passive = true;
                c.host_replace = true;
                c.host_remove_space = true;
                match n {
                    1 => {
                        c.http_frag = Some(2);
                        c.https_frag = Some(2);
                    }
                    2 => {
                        c.http_frag = Some(2);
                        c.https_frag = Some(40);
                    }
                    3 => c.https_frag = Some(40),
                    _ => {}
                }
            }
            Profile::Legacy(n) => {
                c.passive = true;
                c.http_frag = Some(2);
                c.https_frag = Some(2);
                c.reverse_frag = true;
                match n {
                    5 => c.auto_ttl = true,
                    6 => c.wrong_seq = true,
                    7 => c.wrong_chksum = true,
                    _ => {
                        c.wrong_seq = true;
                        c.wrong_chksum = true;
                        c.block_quic = n >= 9;
                    }
                }
            }
            Profile::Preset(p) => {
                c.passive = true;
                c.http_frag = Some(2);
                c.https_frag = Some(2);
                c.split_at_sni = true;
                c.reverse_frag = true;
                c.host_replace = true;
                c.host_remove_space = true;
                // --wrong-chksum hiçbirinde yok. Bazı ağlarda (mesela telefon
                // hotspot'u) yoldaki NAT checksum'ı yeniden hesaplıyor; bozuk
                // checksum'lı sahte paket düzelip sunucuya varıyor ve sunucu
                // bağlantıyı kesiyor. TTL'i düşük sahte paketler yetiyor.
                match p {
                    PresetName::Turkey => {
                        c.auto_ttl = true;
                        c.set_ttl = Some(5);
                    }
                    PresetName::Light => {}
                    PresetName::Strong => {
                        c.auto_ttl = true;
                        c.set_ttl = Some(5);
                        c.wrong_seq = true;
                    }
                }
                c.block_quic = true;
                // DNS önce şifreli (DoH) soruluyor; DoH sunucularına
                // ulaşılamazsa Yandex'in standart dışı portuna düşülüyor.
                c.doh = true;
                c.dns_v4 = Some(SocketAddrV4::new(Ipv4Addr::new(77, 88, 8, 8), 1253));
                c.dns_v6 = Some(SocketAddrV6::new(
                    Ipv6Addr::new(0x2a02, 0x06b8, 0, 0, 0, 0, 0xfeed, 0x0ff),
                    1253,
                    0,
                    0,
                ));
            }
        }
        c
    }
}

impl RunOpts {
    pub fn profile(&self) -> Option<Profile> {
        let nums = [
            self.p1, self.p2, self.p3, self.p4, self.p5, self.p6, self.p7, self.p8, self.p9,
        ];
        if let Some(i) = nums.iter().position(|&b| b) {
            return Some(Profile::Legacy(i as u8 + 1));
        }
        self.preset.map(Profile::Preset)
    }

    fn any_technique(&self) -> bool {
        self.passive
            || self.http_frag.is_some()
            || self.https_frag.is_some()
            || self.split_at_sni
            || self.reverse_frag
            || self.host_replace
            || self.host_mixcase
            || self.host_remove_space
            || self.additional_space
            || self.set_ttl.is_some()
            || self.auto_ttl
            || self.wrong_chksum
            || self.wrong_seq
            || self.block_quic
            || self.doh
            || self.dns_addr.is_some()
            || self.dnsv6_addr.is_some()
    }
}

impl Config {
    /// CLI seçeneklerinden ayarları çıkarır. Önce profil uygulanır (profil yoksa ve
    /// hiç teknik seçilmemişse turkey), sonra elle verilen bayraklar üstüne yazılır.
    pub fn from_opts(o: &RunOpts) -> Result<Config, String> {
        let mut c = match o.profile() {
            Some(p) => p.config(),
            None if !o.any_technique() => Profile::DEFAULT.config(),
            None => Config::default(),
        };
        c.passive |= o.passive;
        c.http_frag = o.http_frag.or(c.http_frag);
        c.https_frag = o.https_frag.or(c.https_frag);
        c.split_at_sni |= o.split_at_sni;
        c.reverse_frag |= o.reverse_frag;
        c.host_replace |= o.host_replace;
        c.host_mixcase |= o.host_mixcase;
        c.host_remove_space |= o.host_remove_space;
        c.additional_space |= o.additional_space;
        c.set_ttl = o.set_ttl.or(c.set_ttl);
        c.auto_ttl |= o.auto_ttl;
        c.auto_ttl_delta = o.auto_ttl_delta.unwrap_or(c.auto_ttl_delta);
        c.min_ttl = o.min_ttl.unwrap_or(c.min_ttl);
        c.max_ttl = o.max_ttl.unwrap_or(c.max_ttl);
        c.wrong_chksum |= o.wrong_chksum;
        c.wrong_seq |= o.wrong_seq;
        c.block_quic |= o.block_quic;
        c.doh = (c.doh || o.doh) && !o.no_doh;
        if let Some(a) = o.dns_addr {
            c.dns_v4 = Some(SocketAddrV4::new(a, o.dns_port.unwrap_or(53)));
        }
        if let Some(a) = o.dnsv6_addr {
            c.dns_v6 = Some(SocketAddrV6::new(a, o.dnsv6_port.unwrap_or(53), 0, 0));
        }
        c.hotspot = o.hotspot;
        c.blacklist.extend(o.blacklist.iter().cloned());
        c.verbose = o.verbose;

        if c.min_ttl == 0 || c.min_ttl > c.max_ttl {
            return Err(format!(
                "--min-ttl ({}) 1 ile --max-ttl ({}) arasında olmalı",
                c.min_ttl, c.max_ttl
            ));
        }
        if c.dns_v4.is_some_and(|a| a.ip().is_loopback())
            || c.dns_v6.is_some_and(|a| a.ip().is_loopback())
        {
            return Err(
                "DNS yönlendirmede loopback (127.0.0.1 / ::1) adresi desteklenmiyor".into(),
            );
        }
        Ok(c)
    }

    pub fn fake_enabled(&self) -> bool {
        self.set_ttl.is_some() || self.auto_ttl || self.wrong_chksum || self.wrong_seq
    }

    pub fn host_mangle_enabled(&self) -> bool {
        self.host_replace || self.host_mixcase || self.host_remove_space || self.additional_space
    }

    /// Giden HTTP (80) isteklerini yakalamak gerekiyor mu?
    pub fn wants_http(&self) -> bool {
        self.http_frag.is_some() || self.host_mangle_enabled() || self.fake_enabled()
    }

    /// Giden TLS (443) ClientHello'larını yakalamak gerekiyor mu?
    pub fn wants_https(&self) -> bool {
        self.https_frag.is_some() || self.split_at_sni || self.fake_enabled()
    }

    /// Gelen SYN-ACK'lerin TTL'ini izlemek gerekiyor mu?
    pub fn wants_synack(&self) -> bool {
        self.passive || self.auto_ttl
    }

    /// Başlangıçta günlüğe yazılan kısa özet.
    pub fn summary(&self) -> String {
        let mut v: Vec<String> = Vec::new();
        if self.passive {
            v.push("pasif".into());
        }
        if let Some(n) = self.http_frag {
            v.push(format!("http-frag={n}"));
        }
        if let Some(n) = self.https_frag {
            v.push(format!("https-frag={n}"));
        }
        for (on, name) in [
            (self.split_at_sni, "split-at-sni"),
            (self.reverse_frag, "reverse-frag"),
            (self.host_replace, "host-replace"),
            (self.host_mixcase, "host-mixcase"),
            (self.host_remove_space, "host-remove-space"),
            (self.additional_space, "additional-space"),
            (self.auto_ttl, "auto-ttl"),
            (self.wrong_chksum, "wrong-chksum"),
            (self.wrong_seq, "wrong-seq"),
            (self.block_quic, "block-quic"),
            (self.doh, "doh"),
            (self.hotspot, "hotspot"),
        ] {
            if on {
                v.push(name.into());
            }
        }
        if let Some(t) = self.set_ttl {
            v.push(format!("set-ttl={t}"));
        }
        if let Some(a) = self.dns_v4 {
            v.push(format!("dns={a}"));
        }
        if let Some(a) = self.dns_v6 {
            v.push(format!("dnsv6={a}"));
        }
        if !self.blacklist.is_empty() {
            v.push(format!("kara-liste({} dosya)", self.blacklist.len()));
        }
        v.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("kapikulu").chain(args.iter().copied()))
    }

    #[test]
    fn clap_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn help_is_turkish() {
        let h = Cli::command().render_help().to_string();
        assert!(h.contains("Kullanım:"), "{h}");
        assert!(h.contains("Profiller"), "{h}");
        assert!(h.contains("Bu yardım metnini göster"), "{h}");
        assert!(!h.contains("Usage:"), "{h}");
        assert!(!h.contains("Options:"), "{h}");
    }

    #[test]
    fn default_is_turkey() {
        let cli = parse(&[]).unwrap();
        let c = Config::from_opts(&cli.opts).unwrap();
        assert_eq!(c, Profile::DEFAULT.config());
        // Sadece -v ya da kara liste vermek varsayılan profili değiştirmemeli
        let cli = parse(&["-v", "--blacklist", "x.txt"]).unwrap();
        let c = Config::from_opts(&cli.opts).unwrap();
        assert!(c.block_quic && c.dns_v4.is_some() && c.verbose && c.blacklist.len() == 1);
    }

    #[test]
    fn no_doh_turns_off_profile_doh() {
        // Tek başına: varsayılan profil, DoH'suz.
        let c = Config::from_opts(&parse(&["--no-doh"]).unwrap().opts).unwrap();
        let expected = Config {
            doh: false,
            ..Profile::DEFAULT.config()
        };
        assert_eq!(c, expected);
        // Profille birlikte, yedek DNS yönlendirmesi kalıyor.
        let c =
            Config::from_opts(&parse(&["--preset", "guclu", "--no-doh"]).unwrap().opts).unwrap();
        assert!(!c.doh && c.wrong_seq && c.dns_v4.is_some());
        assert!(parse(&["--doh", "--no-doh"]).is_err());
    }

    #[test]
    fn hotspot_keeps_default_profile() {
        let c = Config::from_opts(&parse(&["--hotspot"]).unwrap().opts).unwrap();
        let expected = Config {
            hotspot: true,
            ..Profile::DEFAULT.config()
        };
        assert_eq!(c, expected);
        assert!(!Profile::DEFAULT.config().hotspot);
    }

    #[test]
    fn numeric_profiles_parse() {
        for n in 1..=9u8 {
            let flag = format!("-{n}");
            let cli = parse(&[&flag]).unwrap();
            assert_eq!(cli.opts.profile(), Some(Profile::Legacy(n)));
        }
        assert!(
            parse(&["-1", "-2"]).is_err(),
            "profiller birbirini dışlamalı"
        );
        assert!(parse(&["-1", "--preset", "turkey"]).is_err());
    }

    #[test]
    fn explicit_flags_override_preset() {
        let cli = parse(&[
            "--preset",
            "turkey",
            "--https-frag",
            "7",
            "--dns-addr",
            "1.1.1.1",
        ])
        .unwrap();
        let c = Config::from_opts(&cli.opts).unwrap();
        assert_eq!(c.https_frag, Some(7));
        assert_eq!(c.dns_v4, Some("1.1.1.1:53".parse().unwrap()));
        assert!(c.split_at_sni && c.auto_ttl && c.set_ttl.is_some());
        // Bazı ağlarda bütün HTTPS'i bozduğu için turkey'de yok.
        assert!(!c.wrong_chksum);
        assert!(c.dns_v6.is_some());
    }

    #[test]
    fn single_flag_disables_default_profile() {
        let cli = parse(&["--https-frag", "3"]).unwrap();
        let c = Config::from_opts(&cli.opts).unwrap();
        assert_eq!(c.https_frag, Some(3));
        assert!(!c.passive && !c.block_quic && !c.fake_enabled());
        assert!(c.wants_https() && !c.wants_http());
    }

    #[test]
    fn validation() {
        assert!(parse(&["--dns-port", "5353"]).is_err());
        assert!(parse(&["--http-frag", "0"]).is_err());
        let cli = parse(&["--auto-ttl", "--min-ttl", "9", "--max-ttl", "4"]).unwrap();
        assert!(Config::from_opts(&cli.opts).is_err());
        let cli = parse(&["--dns-addr", "127.0.0.1"]).unwrap();
        assert!(Config::from_opts(&cli.opts).is_err());
    }

    #[test]
    fn service_install_takes_options() {
        let cli = parse(&["service", "install", "--preset", "turkey", "-v"]).unwrap();
        match cli.command {
            Some(Command::Service {
                action: ServiceAction::Install { opts, .. },
            }) => assert_eq!(opts.profile(), Some(Profile::DEFAULT)),
            other => panic!("{other:?}"),
        }
        assert!(parse(&["service", "uninstall"]).is_ok());
    }
}
