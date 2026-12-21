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

use crate::config::Config;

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
    let mut nat_rules: Vec<String> = Vec::new();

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
    if let Some(a) = cfg.dns_v4 {
        for proto in ["udp", "tcp"] {
            nat_rules.push(format!(
                "ip daddr != 127.0.0.0/8 {proto} dport 53 dnat ip to {}:{}",
                a.ip(),
                a.port()
            ));
        }
    }
    if let Some(a) = cfg.dns_v6 {
        for proto in ["udp", "tcp"] {
            nat_rules.push(format!(
                "ip6 daddr != ::1 {proto} dport 53 dnat ip6 to [{}]:{}",
                a.ip(),
                a.port()
            ));
        }
    }

    if out_rules.is_empty() && in_rules.is_empty() && nat_rules.is_empty() {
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
pub fn resolved_conf() -> String {
    "# Kapıkulu tarafından eklendi; Kapıkulu durunca silinir.\n\
     [Resolve]\n\
     DNS=1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com 8.8.8.8#dns.google \
     2606:4700:4700::1111#cloudflare-dns.com 2001:4860:4860::8888#dns.google\n\
     DNSOverTLS=opportunistic\n\
     Domains=~.\n"
        .to_string()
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
    fn resolved_routes_everything() {
        let c = resolved_conf();
        assert!(c.contains("[Resolve]"));
        assert!(c.contains("Domains=~."));
        assert!(c.contains("1.1.1.1#cloudflare-dns.com"));
        assert!(c.contains("DNSOverTLS=opportunistic"));
        assert!(cleanup().ends_with("delete table inet kapikulu\n"));
    }
}
