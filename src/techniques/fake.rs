//! Sahte paket üretimi.
//!
//! Gerçek ilk veri paketinden hemen önce, aynı bağlantı üzerinden zararsız bir
//! alan adı taşıyan sahte bir istek yolluyoruz. Bu paket DPI'dan geçiyor ama
//! sunucuya ya hiç ulaşmıyor ya da sunucu onu görmezden geliyor:
//!
//! * **TTL**: TTL, DPI'a yetecek ama sunucuya yetmeyecek kadar küçük.
//! * **Bozuk checksum**: Sunucu paketi atıyor (yoldaki yönlendiricilerin çoğu
//!   checksum'a bakmıyor). Checksum kontrol etmeyen DPI ise paketi işliyor.
//! * **Yanlış sequence**: Paket sunucunun alma penceresinin dışında kaldığı için
//!   atılıyor. Sequence takibi yapmayan DPI ise yine işliyor.
//!
//! DPI sahte alan adını görünce bağlantıyı "temiz" sayıp gerçek isteğe
//! bakmayı bırakabiliyor.

use crate::parse::{Packet, checksum, ip, tcp, tls};

/// Sahte HTTP isteğinde kullandığımız zararsız alan adı.
pub const FAKE_HOST: &str = "www.w3.org";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeKind {
    Ttl(u8),
    WrongChecksum,
    WrongSeq,
}

impl FakeKind {
    pub fn name(&self) -> &'static str {
        match self {
            FakeKind::Ttl(_) => "sahte(ttl)",
            FakeKind::WrongChecksum => "sahte(wrong-chksum)",
            FakeKind::WrongSeq => "sahte(wrong-seq)",
        }
    }
}

/// Yanlış sequence yönteminde gerçek sequence'tan çıkardığımız miktar.
pub const WRONG_SEQ_OFFSET: u32 = 10_000;

pub fn fake_http_payload() -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: {FAKE_HOST}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n")
        .into_bytes()
}

pub fn fake_tls_payload() -> Vec<u8> {
    let mut random = [0u8; 32];
    for (i, b) in random.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(73).wrapping_add(19);
    }
    tls::build_client_hello(FAKE_HOST, random)
}

/// Asıl paketin IP+TCP başlıklarını kopyalar, yükü `fake_payload` ile değiştirir
/// ve `kind`'a göre bozar.
pub fn build(buf: &[u8], pkt: &Packet, fake_payload: &[u8], kind: FakeKind) -> Option<Vec<u8>> {
    let t = pkt.tcp()?;
    let mut f = Vec::with_capacity(t.payload_offset + fake_payload.len());
    f.extend_from_slice(buf.get(..t.payload_offset)?);
    f.extend_from_slice(fake_payload);
    let v = pkt.ip.version;
    let flen = f.len();
    if !ip::set_total_len(&mut f, v, flen) {
        return None;
    }
    match kind {
        FakeKind::Ttl(ttl) => {
            ip::set_ttl(&mut f, v, ttl);
        }
        FakeKind::WrongSeq => {
            tcp::set_seq(&mut f, t.offset, t.seq.wrapping_sub(WRONG_SEQ_OFFSET));
        }
        FakeKind::WrongChecksum => {}
    }
    if !checksum::recompute(&mut f) {
        return None;
    }
    if kind == FakeKind::WrongChecksum && !checksum::corrupt_transport(&mut f) {
        return None;
    }
    Some(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::{http, testutil};

    fn orig() -> Vec<u8> {
        testutil::ipv4_tcp(
            [10, 0, 0, 2],
            [1, 2, 3, 4],
            5000,
            443,
            5000,
            0x18,
            &testutil::CLIENT_HELLO_MIN,
        )
    }

    #[test]
    fn fake_payloads_are_parseable() {
        let h = fake_http_payload();
        assert!(http::is_request(&h));
        let hh = http::find_host(&h).unwrap();
        assert_eq!(http::host_name(&h, &hh), Some(FAKE_HOST));
        let t = fake_tls_payload();
        let s = tls::find_sni(&t).unwrap();
        assert_eq!(tls::sni_str(&t, &s), Some(FAKE_HOST));
    }

    #[test]
    fn ttl_fake() {
        let o = orig();
        let pkt = Packet::parse(&o).unwrap();
        let f = build(&o, &pkt, &fake_tls_payload(), FakeKind::Ttl(4)).unwrap();
        let fp = Packet::parse(&f).unwrap();
        assert_eq!(fp.ip.ttl, 4);
        assert_eq!(fp.tcp().unwrap().seq, 5000);
        assert_eq!(fp.tcp().unwrap().dst_port, 443);
        assert!(checksum::verify(&f));
        assert_eq!(fp.payload(&f), fake_tls_payload());
    }

    #[test]
    fn wrong_checksum_fake() {
        let o = orig();
        let pkt = Packet::parse(&o).unwrap();
        let f = build(&o, &pkt, &fake_tls_payload(), FakeKind::WrongChecksum).unwrap();
        assert!(!checksum::verify(&f));
        assert_eq!(Packet::parse(&f).unwrap().ip.ttl, 64);
    }

    #[test]
    fn wrong_seq_fake_ipv6() {
        let o = testutil::ipv6_tcp(1, 2, 5000, 80, 100, 0x18, testutil::HTTP_GET);
        let pkt = Packet::parse(&o).unwrap();
        let f = build(&o, &pkt, &fake_http_payload(), FakeKind::WrongSeq).unwrap();
        let fp = Packet::parse(&f).unwrap();
        assert_eq!(fp.tcp().unwrap().seq, 100u32.wrapping_sub(WRONG_SEQ_OFFSET));
        assert!(checksum::verify(&f));
    }
}
