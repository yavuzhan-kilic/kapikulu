//! IPv4/IPv6 başlıklarını ayrıştırma ve alanlara yazma yardımcıları.
//!
//! Hepsi sınır kontrolü yapıyor: bozuk ya da kısa bir tamponda `None` veya
//! `false` dönüyorlar, asla panic etmiyorlar.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

const IPV6_HEADER_LEN: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpVersion {
    V4,
    V6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpHeader {
    pub version: IpVersion,
    /// IP başlığının toplam uzunluğu (IPv6'da uzantı başlıkları da dahil).
    pub header_len: usize,
    /// Başlıkta yazan toplam paket uzunluğu (hiçbir zaman tampondan uzun değil).
    pub total_len: usize,
    /// Taşınan üst katman protokolü (TCP=6, UDP=17, ...).
    pub protocol: u8,
    /// IPv4 TTL / IPv6 Hop Limit.
    pub ttl: u8,
    /// IPv4 Identification alanı (IPv6'da yok).
    pub id: Option<u16>,
    /// Bu bir IP parçası (fragment) mı? Parçalara dokunmuyoruz.
    pub fragmented: bool,
    pub src: IpAddr,
    pub dst: IpAddr,
}

#[inline]
pub(crate) fn be16(buf: &[u8], at: usize) -> Option<u16> {
    let b = buf.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

#[inline]
pub(crate) fn be32(buf: &[u8], at: usize) -> Option<u32> {
    let b = buf.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// `buf[at..at+bytes.len()]` aralığına yazar, sınır dışına taşarsa `false`.
#[inline]
pub(crate) fn put(buf: &mut [u8], at: usize, bytes: &[u8]) -> bool {
    match at
        .checked_add(bytes.len())
        .and_then(|end| buf.get_mut(at..end))
    {
        Some(dst) => {
            dst.copy_from_slice(bytes);
            true
        }
        None => false,
    }
}

pub fn parse(buf: &[u8]) -> Option<IpHeader> {
    match buf.first()? >> 4 {
        4 => parse_v4(buf),
        6 => parse_v6(buf),
        _ => None,
    }
}

fn parse_v4(buf: &[u8]) -> Option<IpHeader> {
    if buf.len() < 20 {
        return None;
    }
    let ihl = usize::from(buf[0] & 0x0f) * 4;
    if ihl < 20 || buf.len() < ihl {
        return None;
    }
    let total = usize::from(be16(buf, 2)?);
    if total < ihl || total > buf.len() {
        return None;
    }
    let frag = be16(buf, 6)?;
    Some(IpHeader {
        version: IpVersion::V4,
        header_len: ihl,
        total_len: total,
        protocol: buf[9],
        ttl: buf[8],
        id: Some(be16(buf, 4)?),
        // MF bayrağı varsa ya da offset sıfır değilse bu bir parça
        fragmented: frag & 0x3fff != 0,
        src: IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15])),
        dst: IpAddr::V4(Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19])),
    })
}

fn parse_v6(buf: &[u8]) -> Option<IpHeader> {
    if buf.len() < IPV6_HEADER_LEN {
        return None;
    }
    let total = IPV6_HEADER_LEN + usize::from(be16(buf, 4)?);
    if total > buf.len() {
        return None;
    }
    let mut next = buf[6];
    let mut off = IPV6_HEADER_LEN;
    let mut fragmented = false;
    // Uzantı başlıklarını geziyoruz (sonsuz döngü olmasın diye sınırlı).
    for _ in 0..8 {
        match next {
            // Hop-by-Hop, Routing, Destination Options
            0 | 43 | 60 => {
                let n = *buf.get(off)?;
                let len = (usize::from(*buf.get(off + 1)?) + 1) * 8;
                off = off.checked_add(len)?;
                next = n;
            }
            // Authentication Header
            51 => {
                let n = *buf.get(off)?;
                let len = (usize::from(*buf.get(off + 1)?) + 2) * 4;
                off = off.checked_add(len)?;
                next = n;
            }
            // Fragment
            44 => {
                fragmented = true;
                break;
            }
            _ => break,
        }
        if off > total {
            return None;
        }
    }
    if off > total {
        return None;
    }
    let mut s = [0u8; 16];
    let mut d = [0u8; 16];
    s.copy_from_slice(&buf[8..24]);
    d.copy_from_slice(&buf[24..40]);
    Some(IpHeader {
        version: IpVersion::V6,
        header_len: off,
        total_len: total,
        protocol: next,
        ttl: buf[7],
        id: None,
        fragmented,
        src: IpAddr::V6(Ipv6Addr::from(s)),
        dst: IpAddr::V6(Ipv6Addr::from(d)),
    })
}

/// TTL / Hop Limit yazar.
pub fn set_ttl(buf: &mut [u8], version: IpVersion, ttl: u8) -> bool {
    let at = match version {
        IpVersion::V4 => 8,
        IpVersion::V6 => 7,
    };
    put(buf, at, &[ttl])
}

/// Toplam uzunluk alanını günceller (IPv6'da Payload Length = toplam - 40).
pub fn set_total_len(buf: &mut [u8], version: IpVersion, total: usize) -> bool {
    match version {
        IpVersion::V4 => match u16::try_from(total) {
            Ok(v) => put(buf, 2, &v.to_be_bytes()),
            Err(_) => false,
        },
        IpVersion::V6 => match total
            .checked_sub(IPV6_HEADER_LEN)
            .and_then(|v| u16::try_from(v).ok())
        {
            Some(v) => put(buf, 4, &v.to_be_bytes()),
            None => false,
        },
    }
}

/// Kaynak adresi yazar; adres ailesi paketle uyuşmazsa `false`.
pub fn set_src(buf: &mut [u8], addr: IpAddr) -> bool {
    match (buf.first().map(|b| b >> 4), addr) {
        (Some(4), IpAddr::V4(a)) => put(buf, 12, &a.octets()),
        (Some(6), IpAddr::V6(a)) => put(buf, 8, &a.octets()),
        _ => false,
    }
}

/// Hedef adresi yazar; adres ailesi paketle uyuşmazsa `false`.
pub fn set_dst(buf: &mut [u8], addr: IpAddr) -> bool {
    match (buf.first().map(|b| b >> 4), addr) {
        (Some(4), IpAddr::V4(a)) => put(buf, 16, &a.octets()),
        (Some(6), IpAddr::V6(a)) => put(buf, 24, &a.octets()),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::testutil;

    #[test]
    fn parses_ipv4() {
        let p = testutil::ipv4_tcp([10, 0, 0, 1], [1, 2, 3, 4], 5000, 80, 1, 0x18, b"abc");
        let h = parse(&p).unwrap();
        assert_eq!(h.version, IpVersion::V4);
        assert_eq!(h.header_len, 20);
        assert_eq!(h.total_len, p.len());
        assert_eq!(h.protocol, PROTO_TCP);
        assert_eq!(h.dst, IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
        assert!(!h.fragmented);
    }

    #[test]
    fn parses_ipv6() {
        let p = testutil::ipv6_tcp(1, 2, 5000, 443, 1, 0x18, b"hello");
        let h = parse(&p).unwrap();
        assert_eq!(h.version, IpVersion::V6);
        assert_eq!(h.header_len, 40);
        assert_eq!(h.total_len, p.len());
        assert_eq!(h.protocol, PROTO_TCP);
    }

    #[test]
    fn rejects_garbage_and_truncation() {
        assert!(parse(&[]).is_none());
        assert!(parse(&[0x45; 10]).is_none());
        assert!(parse(&[0x60; 39]).is_none());
        let p = testutil::ipv4_tcp([10, 0, 0, 1], [1, 2, 3, 4], 5000, 80, 1, 0x18, b"abc");
        // Toplam uzunluk tampondan büyükse reddet
        assert!(parse(&p[..p.len() - 1]).is_none());
        // Geçersiz IHL
        let mut bad = p.clone();
        bad[0] = 0x43;
        assert!(parse(&bad).is_none());
    }

    #[test]
    fn setters_work_and_respect_family() {
        let mut p = testutil::ipv4_tcp([10, 0, 0, 1], [1, 2, 3, 4], 5000, 80, 1, 0x18, b"");
        assert!(set_ttl(&mut p, IpVersion::V4, 3));
        assert!(set_dst(&mut p, IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))));
        assert!(!set_dst(&mut p, IpAddr::V6(Ipv6Addr::LOCALHOST)));
        let h = parse(&p).unwrap();
        assert_eq!(h.ttl, 3);
        assert_eq!(h.dst, IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)));
        assert!(!set_ttl(&mut [], IpVersion::V4, 1));
    }
}
