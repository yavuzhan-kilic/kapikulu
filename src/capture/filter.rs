//! Açık olan özelliklere göre WinDivert filtresini oluşturur (Windows; Linux'taki
//! karşılığı `netfilter`). Sadece gereken
//! trafik yakalanıyor, gerisi çekirdekte kalıyor ve hiç kopyalanmıyor.

use crate::config::Config;

/// Filtreyi oluşturur. Yakalanacak trafik yoksa `None` döner.
///
/// `payload_match` açıksa TLS tarafında sadece ilk baytı 0x16 (TLS handshake)
/// olan segmentleri alıyoruz. Böylece HTTPS trafiğinin büyük kısmı kullanıcı
/// alanına hiç gelmiyor.
pub fn build(cfg: &Config, payload_match: bool) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();

    if cfg.wants_http() {
        parts.push("(outbound and tcp.DstPort == 80 and tcp.PayloadLength > 0)".into());
    }
    if cfg.wants_https() {
        let extra = if payload_match {
            " and tcp.Payload[0] == 0x16"
        } else {
            ""
        };
        parts.push(format!(
            "(outbound and tcp.DstPort == 443 and tcp.PayloadLength > 0{extra})"
        ));
    }
    if cfg.wants_synack() {
        parts.push(
            "(inbound and tcp.Syn and tcp.Ack and (tcp.SrcPort == 80 or tcp.SrcPort == 443))"
                .into(),
        );
    }
    if cfg.passive {
        parts.push(
            "(inbound and (tcp.SrcPort == 80 or tcp.SrcPort == 443) and (tcp.Rst or \
             (ip and ip.Id <= 0xF and tcp.SrcPort == 80 and tcp.PayloadLength > 0)))"
                .into(),
        );
    }
    // DoH açıksa bütün DNS sorguları yakalanıyor; yedek sunucu verilmişse onun
    // cevapları da (DoH'a ulaşılamadığında sorgular oraya yönlendiriliyor).
    if cfg.doh || cfg.dns_v4.is_some() {
        parts.push("(outbound and ip and udp.DstPort == 53)".into());
    }
    if cfg.doh || cfg.dns_v6.is_some() {
        parts.push("(outbound and ipv6 and udp.DstPort == 53)".into());
    }
    // TCP ile sorulan DNS doğrudan yedek sunucuya yönlendiriliyor.
    if let Some(a) = cfg.dns_v4 {
        parts.push("(outbound and ip and tcp.DstPort == 53)".into());
        parts.push(format!(
            "(inbound and ip and ip.SrcAddr == {} and (udp.SrcPort == {p} or tcp.SrcPort == {p}))",
            a.ip(),
            p = a.port()
        ));
    }
    if let Some(a) = cfg.dns_v6 {
        parts.push("(outbound and ipv6 and tcp.DstPort == 53)".into());
        parts.push(format!(
            "(inbound and ipv6 and ipv6.SrcAddr == {} and (udp.SrcPort == {p} or tcp.SrcPort == {p}))",
            a.ip(),
            p = a.port()
        ));
    }
    if cfg.block_quic {
        parts.push("(outbound and udp.DstPort == 443)".into());
    }

    if parts.is_empty() {
        return None;
    }
    Some(format!(
        "!loopback and !impostor and ({})",
        parts.join(" or ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Profile;

    fn balanced(s: &str) -> bool {
        let mut d = 0i32;
        for c in s.chars() {
            match c {
                '(' => d += 1,
                ')' => d -= 1,
                _ => {}
            }
            if d < 0 {
                return false;
            }
        }
        d == 0
    }

    #[test]
    fn empty_config_has_no_filter() {
        assert!(build(&Config::default(), true).is_none());
    }

    #[test]
    fn only_needed_parts() {
        let c = Config {
            https_frag: Some(2),
            ..Config::default()
        };
        let f = build(&c, true).unwrap();
        assert!(f.contains("tcp.DstPort == 443"));
        assert!(f.contains("tcp.Payload[0] == 0x16"));
        assert!(!f.contains("DstPort == 80"));
        assert!(!f.contains("udp"));
        assert!(!f.contains("tcp.Syn"));
        assert!(!build(&c, false).unwrap().contains("Payload[0]"));
    }

    #[test]
    fn turkey_profile_filter() {
        let f = build(&Profile::DEFAULT.config(), true).unwrap();
        assert!(balanced(&f), "{f}");
        for needle in [
            "tcp.DstPort == 80",
            "tcp.DstPort == 443",
            "tcp.Syn and tcp.Ack",
            "tcp.Rst",
            "ip.SrcAddr == 77.88.8.8 and (udp.SrcPort == 1253 or tcp.SrcPort == 1253)",
            "ipv6.SrcAddr == 2a02:6b8::feed:ff and (udp.SrcPort == 1253 or tcp.SrcPort == 1253)",
            "outbound and ip and tcp.DstPort == 53",
            "outbound and ipv6 and tcp.DstPort == 53",
            "outbound and udp.DstPort == 443",
        ] {
            assert!(f.contains(needle), "{needle} yok: {f}");
        }
        assert!(f.starts_with("!loopback and !impostor and ("));
    }

    #[test]
    fn all_profiles_balanced() {
        for n in 1..=9 {
            let f = build(&Profile::Legacy(n).config(), true).unwrap();
            assert!(balanced(&f), "-{n}: {f}");
        }
        for p in crate::config::PresetName::ALL {
            let f = build(&Profile::Preset(p).config(), true).unwrap();
            assert!(balanced(&f), "{p:?}: {f}");
        }
    }

    #[test]
    fn doh_alone_captures_dns() {
        let c = Config {
            doh: true,
            ..Config::default()
        };
        let f = build(&c, true).unwrap();
        assert!(f.contains("outbound and ip and udp.DstPort == 53"), "{f}");
        assert!(f.contains("outbound and ipv6 and udp.DstPort == 53"), "{f}");
        assert!(!f.contains("inbound"), "{f}");
        // Yedek sunucu varsa yakalama tekrarlanmıyor
        let f = build(&Profile::DEFAULT.config(), true).unwrap();
        assert_eq!(f.matches("ip and udp.DstPort == 53").count(), 1, "{f}");
    }

    /// Filtrelerin söz dizimini gerçek WinDivert.dll ile kontrol eder. Yönetici
    /// izni gerekmez ama DLL'in PATH'te olması lazım:
    /// `$env:PATH="$PWD\target\release;$env:PATH"; cargo test -- --ignored`
    #[test]
    #[cfg(windows)]
    #[ignore = "WinDivert.dll gerektirir"]
    fn windivert_accepts_all_filters() {
        use crate::capture::windows::windivert::compile_filter;
        let mut cfgs: Vec<(String, Config)> = (1..=9)
            .map(|n| (format!("-{n}"), Profile::Legacy(n).config()))
            .collect();
        for p in crate::config::PresetName::ALL {
            cfgs.push((p.key().into(), Profile::Preset(p).config()));
        }
        for (name, c) in &cfgs {
            for pm in [true, false] {
                let f = build(c, pm).unwrap();
                if let Err(e) = compile_filter(&f) {
                    panic!("{name} (payload={pm}): {e}\n{f}");
                }
            }
        }
    }
}
