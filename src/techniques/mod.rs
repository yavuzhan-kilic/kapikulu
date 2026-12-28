//! DPI atlatma teknikleri ve hepsini sırayla uygulayan paket işleme hattı.
//!
//! `Pipeline::process` sadece baytları ve yönü alıp bir `Verdict` döndürüyor.
//! WinDivert'e hiç dokunmadığı için uçtan uca test edilebiliyor.

pub mod autottl;
pub mod fake;
pub mod fragment;
pub mod host_mangle;
pub mod passive;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use tracing::{debug, trace};

use crate::blacklist::Blacklist;
use crate::config::Config;
use crate::conntrack::ConnTrack;
use crate::dns::{DnsAction, DnsRedirect};
use crate::parse::{Packet, TcpHeader, Transport, checksum, http, tcp, tls};
use autottl::TtlKey;
use fake::FakeKind;
use host_mangle::MangleOpts;

/// Bir paket için verilen karar.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Paketi olduğu gibi geri gönder.
    Pass,
    /// Paketi düşür.
    Drop,
    /// Paketin yerine bunları gönder (sırayla, checksum'ları hazır).
    Replace(Vec<Vec<u8>>),
    /// DNS sorgusu: düşür ve DoH ile sor, cevabı sonra enjekte et.
    Resolve,
}

/// UDP yükü bir DNS sorgusu mu (başlık tam, QR biti kapalı)?
fn is_dns_query(p: &[u8]) -> bool {
    p.len() >= 12 && p[2] & 0x80 == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Http,
    Tls,
}

pub struct Pipeline {
    cfg: Config,
    mangle: MangleOpts,
    blacklist: Option<Blacklist>,
    dns: Option<Arc<DnsRedirect>>,
    ttl: ConnTrack<TtlKey, u8>,
    fake_http: Vec<u8>,
    fake_tls: Vec<u8>,
}

impl Pipeline {
    pub fn new(cfg: Config, blacklist: Option<Blacklist>) -> Self {
        let dns = (cfg.dns_v4.is_some() || cfg.dns_v6.is_some())
            .then(|| Arc::new(DnsRedirect::new(cfg.dns_v4, cfg.dns_v6)));
        let mangle = MangleOpts {
            replace: cfg.host_replace,
            mixcase: cfg.host_mixcase,
            remove_space: cfg.host_remove_space,
            additional_space: cfg.additional_space,
        };
        Pipeline {
            cfg,
            mangle,
            blacklist,
            dns,
            ttl: autottl::new_tracker(),
            fake_http: fake::fake_http_payload(),
            fake_tls: fake::fake_tls_payload(),
        }
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// DoH'a ulaşılamadığında yedek olarak kullanılan DNS yönlendirmesi.
    pub fn dns_redirect(&self) -> Option<Arc<DnsRedirect>> {
        self.dns.clone()
    }

    /// Paketi işler. Ayrıştırıcılarda beklenmedik bir panic olsa bile paket
    /// olduğu gibi geçer.
    pub fn process(&self, buf: &[u8], outbound: bool) -> Verdict {
        match catch_unwind(AssertUnwindSafe(|| self.process_inner(buf, outbound))) {
            Ok(v) => v,
            Err(_) => {
                tracing::warn!("paket işlenirken beklenmedik hata; paket olduğu gibi geçirildi");
                Verdict::Pass
            }
        }
    }

    fn process_inner(&self, buf: &[u8], outbound: bool) -> Verdict {
        let Some(pkt) = Packet::parse(buf) else {
            return Verdict::Pass;
        };
        match (&pkt.transport, outbound) {
            (Transport::Tcp(t), true) if t.dst_port == 53 => self
                .dns
                .as_ref()
                .and_then(|d| d.outbound_tcp(buf, &pkt))
                .map_or(Verdict::Pass, |out| Verdict::Replace(vec![out])),
            (Transport::Tcp(t), true) => self.outbound_tcp(buf, &pkt, t),
            (Transport::Tcp(t), false) => {
                match self.dns.as_ref().and_then(|d| d.inbound_tcp(buf, &pkt)) {
                    Some(out) => Verdict::Replace(vec![out]),
                    None => self.inbound_tcp(buf, &pkt, t),
                }
            }
            (Transport::Udp(u), true) => {
                if self.cfg.doh && u.dst_port == 53 && is_dns_query(pkt.payload(buf)) {
                    trace!("dns: {} -> DoH", pkt.ip.dst);
                    return Verdict::Resolve;
                }
                if let Some(d) = &self.dns
                    && let Some(action) = d.outbound(buf, &pkt)
                {
                    return match action {
                        DnsAction::Redirect(out) => {
                            debug!("dns: {} -> yönlendirildi", pkt.ip.dst);
                            Verdict::Replace(vec![out])
                        }
                        DnsAction::Drop => {
                            debug!(
                                "dns: {} -> yönlendirilemiyor (yerel IPv6 adresi), düşürüldü",
                                pkt.ip.dst
                            );
                            Verdict::Drop
                        }
                    };
                }
                if self.cfg.block_quic && u.dst_port == 443 {
                    trace!("quic engellendi: {}", pkt.ip.dst);
                    return Verdict::Drop;
                }
                Verdict::Pass
            }
            (Transport::Udp(_), false) => match &self.dns {
                Some(d) => d
                    .inbound(buf, &pkt)
                    .map_or(Verdict::Pass, |out| Verdict::Replace(vec![out])),
                None => Verdict::Pass,
            },
            (Transport::Other, _) => Verdict::Pass,
        }
    }

    fn inbound_tcp(&self, buf: &[u8], pkt: &Packet, t: &TcpHeader) -> Verdict {
        if !matches!(t.src_port, 80 | 443) {
            return Verdict::Pass;
        }
        let key: TtlKey = (pkt.ip.src, t.src_port, t.dst_port);
        if t.has(tcp::SYN | tcp::ACK) {
            if self.cfg.wants_synack() {
                trace!("syn-ack {}:{} ttl={}", pkt.ip.src, t.src_port, pkt.ip.ttl);
                self.ttl.insert(key, pkt.ip.ttl);
            }
            return Verdict::Pass;
        }
        if self.cfg.passive
            && let Some(reason) = passive::check(pkt, pkt.payload(buf), self.ttl.get(&key))
        {
            debug!(
                "pasif: {}:{} paketi düşürüldü ({reason})",
                pkt.ip.src, t.src_port
            );
            return Verdict::Drop;
        }
        Verdict::Pass
    }

    fn outbound_tcp(&self, buf: &[u8], pkt: &Packet, t: &TcpHeader) -> Verdict {
        // SYN ya da FIN taşıyan veri paketini bölersek bayrak iki parçada da
        // kalıyor ve bağlantı bozuluyor. Çok nadir, hiç dokunmuyoruz.
        if t.payload_len == 0 || t.flags & (tcp::SYN | tcp::FIN) != 0 {
            return Verdict::Pass;
        }
        let payload = pkt.payload(buf);
        let kind = match t.dst_port {
            80 if self.cfg.wants_http() && http::is_request(payload) => Kind::Http,
            443 if self.cfg.wants_https() && tls::is_client_hello(payload) => Kind::Tls,
            _ => return Verdict::Pass,
        };
        let host = match kind {
            Kind::Http => http::find_host(payload).and_then(|h| http::host_name(payload, &h)),
            Kind::Tls => tls::find_sni(payload).and_then(|s| tls::sni_str(payload, &s)),
        };
        // Tarayıcıların ilk TLS mesajı iki pakete bölünebiliyor. Site adı ikinci
        // pakete kaldıysa hangi site olduğunu bilemiyoruz; listedeki bir siteyi
        // kaçırmaktansa tekniği uyguluyoruz.
        let unknown = kind == Kind::Tls && host.is_none() && tls::is_truncated(payload);
        if let Some(bl) = &self.blacklist
            && !unknown
            && !host.is_some_and(|h| bl.contains(h))
        {
            trace!("kara listede değil: {:?}", host);
            return Verdict::Pass;
        }
        let host = host.unwrap_or("?").to_owned();
        let mut applied: Vec<String> = Vec::new();

        let Some(mut work) = buf.get(..pkt.ip.total_len).map(<[u8]>::to_vec) else {
            return Verdict::Pass;
        };
        if kind == Kind::Http && self.mangle.any() {
            let range = t.payload_offset..t.payload_offset + t.payload_len;
            let a = host_mangle::apply(&mut work[range], &self.mangle);
            applied.extend(a.into_iter().map(String::from));
        }

        let mut out: Vec<Vec<u8>> = Vec::new();
        for fk in self.fake_kinds(pkt, t, &host) {
            let fp = match kind {
                Kind::Http => &self.fake_http,
                Kind::Tls => &self.fake_tls,
            };
            if let Some(f) = fake::build(&work, pkt, fp, fk) {
                applied.push(match fk {
                    FakeKind::Ttl(x) => format!("sahte(ttl={x})"),
                    _ => fk.name().to_owned(),
                });
                out.push(f);
            }
        }

        let work_payload = &work[t.payload_offset..t.payload_offset + t.payload_len];
        let at = match kind {
            Kind::Http => fragment::http_split_point(t.payload_len, self.cfg.http_frag),
            Kind::Tls => {
                fragment::tls_split_point(work_payload, self.cfg.https_frag, self.cfg.split_at_sni)
            }
        };
        match at.and_then(|at| fragment::split_tcp(&work, pkt, at).map(|p| (at, p))) {
            Some((at, (a, b))) => {
                if self.cfg.reverse_frag {
                    applied.push("ters-parça".into());
                    out.push(b);
                    out.push(a);
                } else {
                    out.push(a);
                    out.push(b);
                }
                debug!(
                    "{} {} ({}:{}): parçalandı @{at} [{}]",
                    kind_name(kind),
                    host,
                    pkt.ip.dst,
                    t.dst_port,
                    applied.join(", ")
                );
            }
            None => {
                // Yük değişmemiş olsa bile checksum'ı hesaplıyoruz: ağ kartı
                // hesaplayacaksa (offload) paket bize yarım checksum'la geliyor.
                if applied.is_empty() || !checksum::recompute(&mut work) {
                    return Verdict::Pass;
                }
                out.push(work);
                debug!(
                    "{} {} ({}:{}): [{}]",
                    kind_name(kind),
                    host,
                    pkt.ip.dst,
                    t.dst_port,
                    applied.join(", ")
                );
            }
        }
        Verdict::Replace(out)
    }

    fn fake_kinds(&self, pkt: &Packet, t: &TcpHeader, host: &str) -> Vec<FakeKind> {
        let mut v = Vec::new();
        let mut ttl = self.cfg.set_ttl;
        if self.cfg.auto_ttl {
            let key: TtlKey = (pkt.ip.dst, t.dst_port, t.src_port);
            match self.ttl.get(&key) {
                Some(obs) => match autottl::fake_ttl(
                    obs,
                    self.cfg.auto_ttl_delta,
                    self.cfg.min_ttl,
                    self.cfg.max_ttl,
                ) {
                    Some(x) => ttl = Some(x),
                    None => {
                        trace!("{host}: sunucu çok yakın (ttl={obs}), ttl'li sahte paket yok");
                        ttl = None;
                    }
                },
                None => trace!("{host}: syn-ack ttl'i bilinmiyor, --set-ttl kullanılıyor"),
            }
        }
        if let Some(x) = ttl {
            v.push(FakeKind::Ttl(x));
        }
        if self.cfg.wrong_chksum {
            v.push(FakeKind::WrongChecksum);
        }
        if self.cfg.wrong_seq {
            v.push(FakeKind::WrongSeq);
        }
        v
    }
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Http => "http",
        Kind::Tls => "tls",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::testutil;

    fn cfg() -> Config {
        Config::default()
    }

    fn hello_pkt(sni: &str) -> Vec<u8> {
        let h = tls::build_client_hello(sni, [3; 32]);
        testutil::ipv4_tcp([10, 0, 0, 2], [1, 2, 3, 4], 50000, 443, 1000, 0x18, &h)
    }

    fn replace(v: Verdict) -> Vec<Vec<u8>> {
        match v {
            Verdict::Replace(p) => p,
            other => panic!("Replace bekleniyordu: {other:?}"),
        }
    }

    fn payloads(pkts: &[Vec<u8>]) -> Vec<Vec<u8>> {
        pkts.iter()
            .map(|p| Packet::parse(p).unwrap().payload(p).to_vec())
            .collect()
    }

    #[test]
    fn no_technique_passes() {
        let p = Pipeline::new(cfg(), None);
        assert_eq!(p.process(&hello_pkt("a.com"), true), Verdict::Pass);
    }

    #[test]
    fn tls_split_at_sni_reverse() {
        let c = Config {
            https_frag: Some(2),
            split_at_sni: true,
            reverse_frag: true,
            ..cfg()
        };
        let p = Pipeline::new(c, None);
        let orig = hello_pkt("engelli.com");
        let out = replace(p.process(&orig, true));
        assert_eq!(out.len(), 2);
        let pl = payloads(&out);
        // ters sıra: önce ikinci parça
        let mut joined = pl[1].clone();
        joined.extend(&pl[0]);
        assert_eq!(joined, Packet::parse(&orig).unwrap().payload(&orig));
        assert!(out.iter().all(|x| checksum::verify(x)));
        assert!(
            !pl.iter()
                .any(|x| x.windows(11).any(|w| w == b"engelli.com"))
        );
    }

    #[test]
    fn fakes_come_first_with_their_properties() {
        let c = Config {
            https_frag: Some(2),
            set_ttl: Some(4),
            wrong_chksum: true,
            wrong_seq: true,
            ..cfg()
        };
        let p = Pipeline::new(c, None);
        let out = replace(p.process(&hello_pkt("engelli.com"), true));
        assert_eq!(out.len(), 5);
        let parsed: Vec<_> = out.iter().map(|x| Packet::parse(x).unwrap()).collect();
        assert_eq!(parsed[0].ip.ttl, 4);
        assert!(!checksum::verify(&out[1]));
        assert_eq!(
            parsed[2].tcp().unwrap().seq,
            1000u32.wrapping_sub(fake::WRONG_SEQ_OFFSET)
        );
        for f in &out[..3] {
            assert_eq!(Packet::parse(f).unwrap().payload(f), p.fake_tls.as_slice());
        }
        assert_eq!(parsed[3].tcp().unwrap().seq, 1000);
        assert_eq!(parsed[4].tcp().unwrap().seq, 1002);
    }

    #[test]
    fn auto_ttl_uses_synack() {
        let c = Config {
            auto_ttl: true,
            ..cfg()
        };
        let p = Pipeline::new(c, None);
        // TTL'i bilinmiyor ve --set-ttl yok: sahte paket yok => Pass
        assert_eq!(p.process(&hello_pkt("x.com"), true), Verdict::Pass);
        // Sunucudan SYN-ACK, TTL 52 (12 hop)
        let mut sa = testutil::ipv4_tcp(
            [1, 2, 3, 4],
            [10, 0, 0, 2],
            443,
            50000,
            0,
            tcp::SYN | tcp::ACK,
            b"",
        );
        sa[8] = 52;
        checksum::recompute(&mut sa);
        assert_eq!(p.process(&sa, false), Verdict::Pass);
        let out = replace(p.process(&hello_pkt("x.com"), true));
        assert_eq!(out.len(), 2);
        assert_eq!(Packet::parse(&out[0]).unwrap().ip.ttl, 10); // min(12-2, 10)
    }

    #[test]
    fn http_mangle_and_split() {
        let c = Config {
            http_frag: Some(2),
            host_replace: true,
            host_remove_space: true,
            ..cfg()
        };
        let p = Pipeline::new(c, None);
        let orig = testutil::ipv4_tcp(
            [10, 0, 0, 2],
            [1, 2, 3, 4],
            50000,
            80,
            1,
            0x18,
            testutil::HTTP_GET,
        );
        let out = replace(p.process(&orig, true));
        let pl = payloads(&out);
        assert_eq!(pl[0], b"GE");
        let joined: Vec<u8> = pl.concat();
        assert_eq!(joined.len(), testutil::HTTP_GET.len());
        assert!(
            std::str::from_utf8(&joined)
                .unwrap()
                .contains("hoSt:engelli.example.com \r\n")
        );
        assert!(out.iter().all(|x| checksum::verify(x)));
    }

    #[test]
    fn mangle_without_split_recomputes_checksum() {
        let c = Config {
            host_mixcase: true,
            ..cfg()
        };
        let p = Pipeline::new(c, None);
        let orig = testutil::ipv6_tcp(1, 2, 50000, 80, 1, 0x18, testutil::HTTP_GET);
        let out = replace(p.process(&orig, true));
        assert_eq!(out.len(), 1);
        assert!(checksum::verify(&out[0]));
        assert_ne!(out[0], orig);
    }

    #[test]
    fn blacklist_filters() {
        let c = Config {
            https_frag: Some(2),
            ..cfg()
        };
        let p = Pipeline::new(c, Some(Blacklist::from_text("engelli.com\n")));
        assert!(matches!(
            p.process(&hello_pkt("www.engelli.com"), true),
            Verdict::Replace(_)
        ));
        assert_eq!(p.process(&hello_pkt("serbest.com"), true), Verdict::Pass);
    }

    #[test]
    fn blacklist_applies_when_sni_is_in_next_segment() {
        let c = Config {
            https_frag: Some(2),
            ..cfg()
        };
        let p = Pipeline::new(c, Some(Blacklist::from_text("engelli.com\n")));
        let pkt =
            |pl: &[u8]| testutil::ipv4_tcp([10, 0, 0, 2], [1, 2, 3, 4], 50000, 443, 1000, 0x10, pl);
        let h = tls::build_client_hello("serbest.com", [3; 32]);
        let sni = tls::find_sni(&h).unwrap();
        // Ad hiç yok ya da yarım: bilemiyoruz, teknik uygulanıyor.
        for cut in [sni.start - 5, sni.start + 3] {
            let v = p.process(&pkt(&h[..cut]), true);
            assert!(matches!(v, Verdict::Replace(_)), "{cut}: {v:?}");
        }
        // Mesaj yarım ama ad tam görünüyor: liste geçerli.
        let v = p.process(&pkt(&h[..sni.start + sni.len + 4]), true);
        assert_eq!(v, Verdict::Pass);
    }

    #[test]
    fn syn_and_fin_data_untouched() {
        let c = Config {
            https_frag: Some(2),
            set_ttl: Some(4),
            ..cfg()
        };
        let p = Pipeline::new(c, None);
        let h = tls::build_client_hello("engelli.com", [3; 32]);
        for flags in [tcp::SYN, tcp::FIN | tcp::ACK | tcp::PSH] {
            let k = testutil::ipv4_tcp([10, 0, 0, 2], [1, 2, 3, 4], 50000, 443, 1, flags, &h);
            assert_eq!(p.process(&k, true), Verdict::Pass);
        }
    }

    #[test]
    fn offloaded_checksum_completed_without_split() {
        let c = Config {
            set_ttl: Some(4),
            ..cfg()
        };
        let p = Pipeline::new(c, None);
        let good = hello_pkt("engelli.com");
        let mut half = good.clone();
        half[36] ^= 0x55; // TCP checksum'ı: ağ kartı tamamlayacaktı
        assert!(!checksum::verify(&half));
        let out = replace(p.process(&half, true));
        assert_eq!(out.len(), 2);
        assert_eq!(out[1], good);
    }

    #[test]
    fn passive_drops_injected_rst() {
        let c = Config {
            passive: true,
            ..cfg()
        };
        use crate::parse::ip::{IpVersion, set_ttl};
        let p = Pipeline::new(c, None);
        // Sunucunun SYN-ACK'i TTL 52 ile geliyor.
        let mut synack = testutil::ipv4_tcp(
            [1, 2, 3, 4],
            [10, 0, 0, 2],
            443,
            50000,
            1,
            tcp::SYN | tcp::ACK,
            b"",
        );
        set_ttl(&mut synack, IpVersion::V4, 52);
        assert_eq!(p.process(&synack, false), Verdict::Pass);
        // Sunucunun kendi RST'si (ID 0, aynı TTL): geçmeli.
        let mut rst = testutil::ipv4_tcp([1, 2, 3, 4], [10, 0, 0, 2], 443, 50000, 1, tcp::RST, b"");
        rst[4] = 0;
        rst[5] = 0;
        set_ttl(&mut rst, IpVersion::V4, 52);
        assert_eq!(p.process(&rst, false), Verdict::Pass);
        // Yoldaki bir cihazın bastığı RST (TTL farklı): düşmeli.
        set_ttl(&mut rst, IpVersion::V4, 61);
        assert_eq!(p.process(&rst, false), Verdict::Drop);
        // Giden yönde dokunulmaz
        assert_eq!(p.process(&rst, true), Verdict::Pass);
    }

    #[test]
    fn quic_and_dns() {
        let c = Config {
            block_quic: true,
            dns_v4: Some("9.9.9.9:9953".parse().unwrap()),
            ..cfg()
        };
        let p = Pipeline::new(c, None);
        let quic = testutil::ipv4_udp([10, 0, 0, 2], [1, 2, 3, 4], 5000, 443, &[0xc0; 64]);
        assert_eq!(p.process(&quic, true), Verdict::Drop);
        let mut q = vec![0x12, 0x34];
        q.extend_from_slice(&[0; 10]);
        let dq = testutil::ipv4_udp([10, 0, 0, 2], [1, 1, 1, 1], 5000, 53, &q);
        let out = replace(p.process(&dq, true));
        assert_eq!(
            Packet::parse(&out[0]).unwrap().udp().unwrap().dst_port,
            9953
        );
        let resp = testutil::ipv4_udp([9, 9, 9, 9], [10, 0, 0, 2], 9953, 5000, &q);
        let back = replace(p.process(&resp, false));
        assert_eq!(Packet::parse(&back[0]).unwrap().udp().unwrap().src_port, 53);
    }

    #[test]
    fn every_prefix_and_garbage_passes_without_panic() {
        let c = Profile9::cfg();
        let p = Pipeline::new(c, None);
        let samples = [
            hello_pkt("engelli.com"),
            testutil::ipv4_tcp(
                [10, 0, 0, 2],
                [1, 2, 3, 4],
                50000,
                80,
                1,
                0x18,
                testutil::HTTP_GET,
            ),
            testutil::ipv6_tcp(1, 2, 50000, 443, 1, 0x18, &testutil::CLIENT_HELLO_MIN),
        ];
        for s in &samples {
            for n in 0..s.len() {
                // catch_unwind panikleri yutmasın diye iç fonksiyonu çağırıyoruz
                let _ = p.process_inner(&s[..n], true);
                let _ = p.process_inner(&s[..n], false);
            }
            // Bayt bayt bozma
            for i in 0..s.len() {
                let mut m = s.clone();
                m[i] ^= 0xff;
                let _ = p.process_inner(&m, true);
                let _ = p.process_inner(&m, false);
            }
        }
    }

    struct Profile9;
    impl Profile9 {
        fn cfg() -> Config {
            let mut c = crate::config::Profile::Legacy(9).config();
            c.split_at_sni = true;
            c.set_ttl = Some(3);
            c.host_mixcase = true;
            c.additional_space = true;
            c
        }
    }
}
