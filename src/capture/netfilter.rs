//! Linux tarafının ayar metinleri: nftables kural seti ve systemd-resolved
//! ayarı. Sadece metin üretiyor, sisteme dokunmuyor; bu yüzden her platformda
//! test edilebiliyor. Uygulayan kod `linux.rs`'de.
//!
//! Windows'taki WinDivert filtresinin (`filter.rs`) karşılığı. Farklar:
//! - nftables TCP verisinin ilk baytına bakamıyor ("TLS handshake mi?").
//!   Onun yerine her bağlantının ilk birkaç paketini yakalıyoruz; içinde site
//!   adı olmayanları Kapıkulu zaten dokunmadan geri veriyor.
//! - QUIC engeli ve DNS yönlendirmesi paket döngüsüne hiç uğramıyor, doğrudan
//!   nftables'ta yapılıyor (`drop` ve `dnat`). Hem daha hızlı hem daha sağlam.
//! - Şifreli DNS için paket enjekte etmiyoruz, systemd-resolved'a DNS-over-TLS
//!   ayarı veriyoruz.

use std::fmt::Write as _;

use crate::config::{Config, HOTSPOT_TTL};

/// nftables tablosunun adı (`inet kapikulu`).
pub const TABLE: &str = "kapikulu";
/// Paketlerin bize geldiği NFQUEUE numarası.
pub const QUEUE_NUM: u16 = 200;
/// Kendi gönderdiğimiz paketlerin işareti (SO_MARK). Bu işaretli paketler
/// tekrar yakalanmıyor, yoksa sonsuz döngüye girerdik. Windows'taki
/// `!impostor`'ın karşılığı.
pub const MARK: u32 = 0x2000_0000;
/// Bir bağlantının ilk kaç paketi yakalansın. TLS ClientHello ve HTTP isteği
/// en geç 3-4. pakette gidiyor; biraz pay bırakıyoruz.
const FIRST_PACKETS: u32 = 6;

/// systemd-resolved ek ayar dosyası. `/run` her açılışta sıfırlanıyor; Kapıkulu
/// düzgün kapanamasa bile ayar yeniden başlatınca kendiliğinden gidiyor.
pub const RESOLVED_DROPIN: &str = "/run/systemd/resolved.conf.d/kapikulu.conf";

/// Kullandığımız DNS yolunu yazdığımız dosya; arayüz bunu gösteriyor.
pub const DNS_STATUS: &str = "/run/kapikulu.dns";

/// Şifreli DNS (853. port) sunucuları: adres ve sertifikada beklenen ad.
pub const DOT_SERVERS: [(&str, &str); 5] = [
    ("1.1.1.1", "cloudflare-dns.com"),
    ("1.0.0.1", "cloudflare-dns.com"),
    ("8.8.8.8", "dns.google"),
    ("2606:4700:4700::1111", "cloudflare-dns.com"),
    ("2001:4860:4860::8888", "dns.google"),
];

/// Paket döngüsüne (NFQUEUE) gelmesi gereken bir şey var mı? Sadece QUIC
/// engeli ya da DNS yönlendirmesi açıksa döngüye gerek yok, nftables yetiyor.
pub fn needs_queue(cfg: &Config) -> bool {
    cfg.wants_http() || cfg.wants_https() || cfg.wants_synack() || cfg.passive
}

/// Kural setini oluşturur. Yapılacak bir şey yoksa `None`.
///
/// Çıktı `nft -f -` ile yükleniyor. Başta tabloyu silip yeniden oluşturuyoruz:
/// önceki çalışmadan kalmış (çökmüş) bir tablo varsa o da temizleniyor.
pub fn ruleset(cfg: &Config) -> Option<String> {
    let q = format!("queue num {QUEUE_NUM} bypass");
    let mut out_rules: Vec<String> = Vec::new();
    let mut in_rules: Vec<String> = Vec::new();
    let nat_rules = dns_rules(cfg, true, true);

    if cfg.block_quic {
        out_rules.push("udp dport 443 drop".into());
    }
    if cfg.wants_http() {
        out_rules.push(format!(
            "tcp dport 80 ct original packets 1-{FIRST_PACKETS} {q}"
        ));
    }
    if cfg.wants_https() {
        out_rules.push(format!(
            "tcp dport 443 ct original packets 1-{FIRST_PACKETS} {q}"
        ));
    }
    if cfg.wants_synack() {
        in_rules.push(format!(
            "tcp sport {{ 80, 443 }} tcp flags & (syn | ack) == syn | ack {q}"
        ));
    }
    if cfg.passive {
        in_rules.push(format!(
            "tcp sport {{ 80, 443 }} tcp flags & rst == rst {q}"
        ));
        // Sahte "302 yönlendirme" sayfaları küçük IP ID'siyle geliyor (bkz. passive.rs).
        in_rules.push(format!("tcp sport 80 ip id 0-15 {q}"));
    }

    if out_rules.is_empty() && in_rules.is_empty() && nat_rules.is_empty() && !cfg.hotspot {
        return None;
    }

    // "add table" + "delete table": tablo yoksa silme hata verirdi, önce
    // boş bir tane ekleyip sonra siliyoruz. Bütün dosya tek seferde (atomik)
    // uygulanıyor.
    let mut s = String::new();
    let _ = writeln!(s, "add table inet {TABLE}");
    let _ = writeln!(s, "delete table inet {TABLE}");
    let _ = writeln!(s, "table inet {TABLE} {{");
    let mark = format!("meta mark & {MARK:#x} == {MARK:#x} return");
    if cfg.hotspot {
        // Kuyruktan önce çalışmalı: böldüğümüz parçalar TTL'i asıl paketten
        // alıyor. Kendi gönderdiklerimize bir daha dokunmuyoruz, yoksa sahte
        // paketin TTL'i de değişirdi. Aralık, işletim sisteminin ya da ağın verdiği olağan
        // değerler için; komşu keşfi (IPv6, 255) ve yerel ağ yayınları (1)
        // bozulursa ağ kopar, traceroute'un küçük değerleri de kalsın.
        s.push_str(
            "\tchain hotspot {\n\t\ttype filter hook output priority mangle - 1; policy accept;\n",
        );
        let _ = writeln!(s, "\t\toifname \"lo\" return");
        let _ = writeln!(s, "\t\t{mark}");
        let _ = writeln!(s, "\t\tip ttl 33-128 ip ttl set {HOTSPOT_TTL}");
        let _ = writeln!(s, "\t\tip6 hoplimit 33-128 ip6 hoplimit set {HOTSPOT_TTL}");
        s.push_str("\t}\n");
    }
    if !out_rules.is_empty() {
        s.push_str(
            "\tchain cikis {\n\t\ttype filter hook output priority mangle; policy accept;\n",
        );
        let _ = writeln!(s, "\t\toifname \"lo\" return");
        let _ = writeln!(s, "\t\t{mark}");
        for r in &out_rules {
            let _ = writeln!(s, "\t\t{r}");
        }
        s.push_str("\t}\n");
    }
    if !in_rules.is_empty() {
        s.push_str("\tchain giris {\n\t\ttype filter hook input priority mangle; policy accept;\n");
        let _ = writeln!(s, "\t\tiifname \"lo\" return");
        for r in &in_rules {
            let _ = writeln!(s, "\t\t{r}");
        }
        s.push_str("\t}\n");
    }
    if !nat_rules.is_empty() {
        s.push_str("\tchain dns {\n\t\ttype nat hook output priority -100; policy accept;\n");
        for r in &nat_rules {
            let _ = writeln!(s, "\t\t{r}");
        }
        s.push_str("\t}\n");
    }
    s.push_str("}\n");
    Some(s)
}

/// DNS yönlendirme kuralları. `v4`/`v6`: o ailenin sunucusu cevap veriyor mu?
///
/// IPv4 çalışıyorsa IPv6 kuralını da koyuyoruz: yoksa modemin IPv6 DNS'ine
/// giden sorgular yönlendirmeden kaçardı.
fn dns_rules(cfg: &Config, v4: bool, v6: bool) -> Vec<String> {
    let mut rules = Vec::new();
    let v4 = v4 && cfg.dns_v4.is_some();
    if let Some(a) = cfg.dns_v4.filter(|_| v4) {
        for proto in ["udp", "tcp"] {
            rules.push(format!(
                "ip daddr != 127.0.0.0/8 {proto} dport 53 dnat ip to {}:{}",
                a.ip(),
                a.port()
            ));
        }
    }
    if let Some(a) = cfg.dns_v6.filter(|_| v4 || v6) {
        for proto in ["udp", "tcp"] {
            rules.push(format!(
                "ip6 daddr != ::1 {proto} dport 53 dnat ip6 to [{}]:{}",
                a.ip(),
                a.port()
            ));
        }
    }
    rules
}

/// Yüklü tablodaki DNS yönlendirmesini değiştirir. Zinciri boşaltıp çalışan
/// kuralları koyuyor; tek seferde uygulandığı için arada boşluk olmuyor.
/// DNS yönlendirmesi hiç istenmediyse boş dönüyor (zincir de yok).
pub fn dns_update(cfg: &Config, v4: bool, v6: bool) -> String {
    if cfg.dns_v4.is_none() && cfg.dns_v6.is_none() {
        return String::new();
    }
    let mut s = format!("flush chain inet {TABLE} dns\n");
    for r in dns_rules(cfg, v4, v6) {
        let _ = writeln!(s, "add rule inet {TABLE} dns {r}");
    }
    s
}

/// `/proc/net/route` ve `/proc/net/ipv6_route` içinden varsayılan yolların
/// özeti (arayüz ve ağ geçidi). Değişmesi başka bir ağa geçildiğini, boş
/// olması ağ olmadığını gösteriyor. Sayaç sütunlarını almıyoruz, onlar sürekli
/// değişiyor.
pub fn default_routes(v4: &str, v6: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for l in v4.lines().skip(1) {
        let c: Vec<&str> = l.split_whitespace().collect();
        if c.len() > 7 && c[1] == "00000000" && c[7] == "00000000" {
            out.push(format!("{} {}", c[0], c[2]));
        }
    }
    for l in v6.lines() {
        let c: Vec<&str> = l.split_whitespace().collect();
        // Çekirdek "ulaşılamaz" varsayılan yolu lo üzerinde tutuyor; o ağ değil.
        if c.len() > 9 && c[1] == "00" && c[0].bytes().all(|b| b == b'0') && c[9] != "lo" {
            out.push(format!("{} {}", c[9], c[4]));
        }
    }
    out.sort();
    out.dedup();
    out.join("\n")
}

/// Kapıkulu durunca tabloyu silen komut dosyası.
pub fn cleanup() -> String {
    format!("add table inet {TABLE}\ndelete table inet {TABLE}\n")
}

/// systemd-resolved için şifreli DNS ayarı.
///
/// - `Domains=~.`: bütün sorgular buradaki sunuculara gitsin, ağın (modemin,
///   internet sağlayıcısının) verdiği DNS'e değil.
/// - `DNSOverTLS=opportunistic`: TLS olmazsa (853. port kapalıysa) düz DNS'e
///   düşüyor. O sorgular da nftables'ın DNS yönlendirmesine takılıyor. "yes"
///   deseydik 853'ü engelleyen bir ağda internet tamamen giderdi.
///
/// `servers`: `DOT_SERVERS` içinden, ulaşılabilen sunucuların sırası. Kapalı
/// olanları yazarsak resolved her seferinde önce onları bekliyor.
pub fn resolved_conf(servers: &[usize]) -> String {
    let list: Vec<String> = servers
        .iter()
        .filter_map(|&i| DOT_SERVERS.get(i))
        .map(|(ip, name)| format!("{ip}#{name}"))
        .collect();
    format!(
        "# Kapıkulu tarafından eklendi; Kapıkulu durunca silinir.\n\
         [Resolve]\n\
         DNS={}\n\
         DNSOverTLS=opportunistic\n\
         Domains=~.\n",
        list.join(" ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PresetName, Profile};

    fn balanced(s: &str) -> bool {
        s.matches('{').count() == s.matches('}').count()
    }

    #[test]
    fn empty_config_has_no_rules() {
        assert!(ruleset(&Config::default()).is_none());
        assert!(!needs_queue(&Config::default()));
    }

    #[test]
    fn turkey_ruleset() {
        let c = Profile::DEFAULT.config();
        assert!(needs_queue(&c));
        let r = ruleset(&c).unwrap();
        assert!(balanced(&r), "{r}");
        for needle in [
            "add table inet kapikulu\ndelete table inet kapikulu\n",
            "type filter hook output priority mangle",
            "meta mark & 0x20000000 == 0x20000000 return",
            "udp dport 443 drop",
            "tcp dport 80 ct original packets 1-6 queue num 200 bypass",
            "tcp dport 443 ct original packets 1-6 queue num 200 bypass",
            "tcp flags & (syn | ack) == syn | ack queue num 200 bypass",
            "tcp flags & rst == rst queue num 200 bypass",
            "ip daddr != 127.0.0.0/8 udp dport 53 dnat ip to 77.88.8.8:1253",
            "ip daddr != 127.0.0.0/8 tcp dport 53 dnat ip to 77.88.8.8:1253",
            "ip6 daddr != ::1 udp dport 53 dnat ip6 to [2a02:6b8::feed:ff]:1253",
        ] {
            assert!(r.contains(needle), "{needle} yok:\n{r}");
        }
        // Loopback'e (127.0.0.53'teki resolved dahil) hiç dokunulmuyor.
        assert!(r.contains("oifname \"lo\" return"));
        assert!(r.contains("iifname \"lo\" return"));
    }

    #[test]
    fn only_needed_chains() {
        let c = Config {
            https_frag: Some(2),
            ..Config::default()
        };
        let r = ruleset(&c).unwrap();
        assert!(r.contains("tcp dport 443"));
        assert!(!r.contains("chain giris"), "{r}");
        assert!(!r.contains("chain dns"), "{r}");
        assert!(!r.contains("udp dport 443 drop"), "{r}");

        // Sadece QUIC engeli: kural var, paket döngüsüne gerek yok.
        let c = Config {
            block_quic: true,
            ..Config::default()
        };
        assert!(!needs_queue(&c));
        assert!(ruleset(&c).unwrap().contains("udp dport 443 drop"));
    }

    #[test]
    fn all_profiles_balanced() {
        for n in 1..=9 {
            let r = ruleset(&Profile::Legacy(n).config()).unwrap();
            assert!(balanced(&r), "-{n}: {r}");
        }
        for p in PresetName::ALL {
            let r = ruleset(&Profile::Preset(p).config()).unwrap();
            assert!(balanced(&r), "{p:?}: {r}");
        }
    }

    #[test]
    fn hotspot_chain_runs_before_queue() {
        let c = Config {
            hotspot: true,
            ..Profile::DEFAULT.config()
        };
        let r = ruleset(&c).unwrap();
        assert!(balanced(&r), "{r}");
        assert!(r.contains("priority mangle - 1;"));
        assert!(r.contains("ip ttl 33-128 ip ttl set 65"));
        // Sahte paketin TTL'i değişmesin: işaretliler TTL kuralından önce çıkıyor.
        let chain = &r[r.find("chain hotspot").unwrap()..];
        assert!(
            chain.find("0x20000000 return") < chain.find("ip ttl"),
            "{r}"
        );
        assert!(r.contains("ip6 hoplimit 33-128 ip6 hoplimit set 65"));
        assert!(
            !ruleset(&Profile::DEFAULT.config())
                .unwrap()
                .contains("hotspot")
        );
        // Tek başına da çalışıyor, paket döngüsü gerekmeden.
        let c = Config {
            hotspot: true,
            ..Config::default()
        };
        assert!(!needs_queue(&c) && ruleset(&c).is_some());
    }

    #[test]
    fn dns_update_only_working_servers() {
        let c = Profile::DEFAULT.config();
        assert_eq!(
            dns_update(&c, false, false),
            "flush chain inet kapikulu dns\n",
            "hiçbiri çalışmıyorsa ağın kendi DNS'i kalmalı"
        );
        let all = dns_update(&c, true, false);
        assert!(all.contains("add rule inet kapikulu dns ip daddr"));
        assert!(all.contains("add rule inet kapikulu dns ip6 daddr"));
        let v6 = dns_update(&c, false, true);
        assert!(!v6.contains("dnat ip to") && v6.contains("dnat ip6 to"));
        assert!(dns_update(&Config::default(), true, true).is_empty());
    }

    #[test]
    fn default_route_summary() {
        let v4 = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\n\
                  wlp2s0\t00000000\t0101A8C0\t0003\t0\t7\t600\t00000000\t0\n\
                  wlp2s0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\n";
        let z = "0".repeat(32);
        let gw = "fe800000000000000000000000000001";
        let v6 = format!(
            "{z} 00 {z} 00 {gw} 00000258 00000004 00000000 00000003 wlp2s0\n\
             {z} 00 {z} 00 {z} ffffffff 00000001 00000000 00200200 lo\n"
        );
        assert_eq!(
            default_routes(v4, &v6),
            format!("wlp2s0 0101A8C0\nwlp2s0 {gw}")
        );
        assert_eq!(default_routes("Iface\n", ""), "");
    }

    #[test]
    fn resolved_routes_everything() {
        let c = resolved_conf(&[0, 2]);
        assert!(c.contains("[Resolve]"));
        assert!(c.contains("Domains=~."));
        assert!(c.contains("DNS=1.1.1.1#cloudflare-dns.com 8.8.8.8#dns.google\n"));
        assert!(c.contains("DNSOverTLS=opportunistic"));
        assert!(cleanup().ends_with("delete table inet kapikulu\n"));
    }
}
