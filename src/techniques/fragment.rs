//! TCP parçalama: ilk veri paketini iki TCP segmentine bölüyoruz.
//!
//! DPI, Host/SNI'yi tek bir segmentte görmeyi bekliyor. Segmentleri birleştirmeyen
//! DPI'lar böylece alan adını göremiyor. Sunucu ise segmentleri TCP katmanında
//! zaten kendisi birleştiriyor.

use crate::parse::{Packet, checksum, ip, tcp, tls};

/// Paketi yükün `at`. baytından ikiye böler. İki paketin de checksum'ı
/// hesaplanmış oluyor, ikincinin sequence numarası `seq + at`.
pub fn split_tcp(buf: &[u8], pkt: &Packet, at: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    let t = pkt.tcp()?;
    if at == 0 || at >= t.payload_len {
        return None;
    }
    let hdr = buf.get(..t.payload_offset)?;
    let payload = buf.get(t.payload_offset..t.payload_offset + t.payload_len)?;

    let mut a = Vec::with_capacity(hdr.len() + at);
    a.extend_from_slice(hdr);
    a.extend_from_slice(&payload[..at]);

    let mut b = Vec::with_capacity(hdr.len() + payload.len() - at);
    b.extend_from_slice(hdr);
    b.extend_from_slice(&payload[at..]);

    let v = pkt.ip.version;
    let (la, lb) = (a.len(), b.len());
    let ok = ip::set_total_len(&mut a, v, la)
        && ip::set_total_len(&mut b, v, lb)
        && tcp::set_seq(&mut b, t.offset, t.seq.wrapping_add(at as u32))
        && checksum::recompute(&mut a)
        && checksum::recompute(&mut b);
    ok.then_some((a, b))
}

/// Bölme noktasını seçer; geçersizse `None`.
pub fn http_split_point(payload_len: usize, http_frag: Option<u16>) -> Option<usize> {
    valid(usize::from(http_frag?), payload_len)
}

/// TLS için bölme noktası. `split_at_sni` açıksa SNI'nin ortası, kapalıysa ya da
/// SNI bulunamazsa `https_frag`.
pub fn tls_split_point(
    payload: &[u8],
    https_frag: Option<u16>,
    split_at_sni: bool,
) -> Option<usize> {
    if split_at_sni
        && let Some(s) = tls::find_sni(payload)
        && let Some(at) = valid(s.start + s.len / 2, payload.len())
    {
        return Some(at);
    }
    valid(usize::from(https_frag?), payload.len())
}

fn valid(at: usize, len: usize) -> Option<usize> {
    (at > 0 && at < len).then_some(at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::testutil;

    fn payload_of(p: &[u8]) -> Vec<u8> {
        let pk = Packet::parse(p).unwrap();
        pk.payload(p).to_vec()
    }

    #[test]
    fn split_ipv4_preserves_stream() {
        let p = testutil::ipv4_tcp(
            [10, 0, 0, 2],
            [1, 2, 3, 4],
            5000,
            80,
            1000,
            0x18,
            testutil::HTTP_GET,
        );
        let pkt = Packet::parse(&p).unwrap();
        let (a, b) = split_tcp(&p, &pkt, 2).unwrap();
        assert!(checksum::verify(&a) && checksum::verify(&b));
        let (pa, pb) = (Packet::parse(&a).unwrap(), Packet::parse(&b).unwrap());
        assert_eq!(pa.tcp().unwrap().seq, 1000);
        assert_eq!(pb.tcp().unwrap().seq, 1002);
        let mut joined = payload_of(&a);
        joined.extend(payload_of(&b));
        assert_eq!(joined, testutil::HTTP_GET);
        assert_eq!(payload_of(&a), b"GE");
    }

    #[test]
    fn split_ipv6() {
        let p = testutil::ipv6_tcp(
            1,
            2,
            5000,
            443,
            u32::MAX - 1,
            0x18,
            &testutil::CLIENT_HELLO_MIN,
        );
        let pkt = Packet::parse(&p).unwrap();
        let (a, b) = split_tcp(&p, &pkt, 10).unwrap();
        assert!(checksum::verify(&a) && checksum::verify(&b));
        // seq sarması
        assert_eq!(Packet::parse(&b).unwrap().tcp().unwrap().seq, 8);
        assert_eq!(a.len() + b.len(), p.len() + 60);
    }

    #[test]
    fn invalid_split_points() {
        let p = testutil::ipv4_tcp([1, 1, 1, 1], [2, 2, 2, 2], 1, 80, 0, 0x18, b"ab");
        let pkt = Packet::parse(&p).unwrap();
        assert!(split_tcp(&p, &pkt, 0).is_none());
        assert!(split_tcp(&p, &pkt, 2).is_none());
        assert!(split_tcp(&p, &pkt, 1).is_some());
        assert_eq!(http_split_point(2, Some(2)), None);
        assert_eq!(http_split_point(100, None), None);
    }

    #[test]
    fn split_at_sni_middle() {
        let h = &testutil::CLIENT_HELLO_MIN;
        // SNI "ornek.com" 61..70 => orta 61 + 4 = 65
        assert_eq!(tls_split_point(h, Some(2), true), Some(65));
        assert_eq!(tls_split_point(h, Some(2), false), Some(2));
        // SNI yoksa https_frag'a düş
        assert_eq!(tls_split_point(&h[..40], Some(2), true), Some(2));
        assert_eq!(tls_split_point(&h[..40], None, true), None);
        // SNI'nin ortasında böl: DPI hiçbir parçada tam alan adını görmez
        let (a, b) = h.split_at(65);
        assert!(!a.windows(9).any(|w| w == b"ornek.com"));
        assert!(!b.windows(9).any(|w| w == b"ornek.com"));
    }
}
