//! IPv4 başlığı ve TCP/UDP (sözde başlıkla) için internet checksum hesabı.
//!
//! WinDivertHelperCalcChecksums yerine düz Rust kullanıyoruz. Hem sürücü olmadan
//! test edilebiliyor hem de `--wrong-chksum` için checksum'ı bilerek bozabiliyoruz.

use super::ip::{self, IpHeader, IpVersion, PROTO_TCP, PROTO_UDP};

fn sum_words(data: &[u8], mut acc: u64) -> u64 {
    let (pairs, rest) = data.as_chunks::<2>();
    for c in pairs {
        acc += u64::from(u16::from_be_bytes(*c));
    }
    if let [last] = rest {
        acc += u64::from(*last) << 8;
    }
    acc
}

fn fold(mut acc: u64) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// Verilen veri için internet checksum'ı (RFC 1071).
pub fn internet_checksum(data: &[u8]) -> u16 {
    fold(sum_words(data, 0))
}

fn pseudo_header_sum(buf: &[u8], ip: &IpHeader, proto: u8, l4_len: usize) -> u64 {
    let mut acc = 0u64;
    match ip.version {
        IpVersion::V4 => {
            acc = sum_words(&buf[12..20], acc);
            acc += u64::from(proto);
            acc += l4_len as u64;
        }
        IpVersion::V6 => {
            acc = sum_words(&buf[8..40], acc);
            acc += l4_len as u64;
            acc += u64::from(proto);
        }
    }
    acc
}

/// IPv4 başlık checksum'ını yeniden hesaplar.
fn fix_ipv4_header(buf: &mut [u8], ip: &IpHeader) -> bool {
    if ip.version != IpVersion::V4 || buf.len() < ip.header_len {
        return false;
    }
    buf[10] = 0;
    buf[11] = 0;
    let c = internet_checksum(&buf[..ip.header_len]);
    ip::put(buf, 10, &c.to_be_bytes())
}

/// TCP/UDP checksum alanının paketteki yeri.
fn transport_checksum_offset(ip: &IpHeader) -> Option<usize> {
    match ip.protocol {
        PROTO_TCP => Some(ip.header_len + 16),
        PROTO_UDP => Some(ip.header_len + 6),
        _ => None,
    }
}

fn compute_transport(buf: &[u8], ip: &IpHeader) -> Option<u16> {
    let l4 = buf.get(ip.header_len..ip.total_len)?;
    let csum_at = transport_checksum_offset(ip)? - ip.header_len;
    let min = if ip.protocol == PROTO_TCP { 20 } else { 8 };
    if l4.len() < min {
        return None;
    }
    let mut acc = pseudo_header_sum(buf, ip, ip.protocol, l4.len());
    acc = sum_words(&l4[..csum_at], acc);
    acc = sum_words(&l4[csum_at + 2..], acc);
    let mut c = fold(acc);
    if ip.protocol == PROTO_UDP && c == 0 {
        c = 0xffff;
    }
    Some(c)
}

/// Paketin bütün checksum'larını (IPv4 başlık, TCP/UDP) yeniden hesaplar.
/// IP parçalarında ya da tanımadığı paketlerde `false` döner.
pub fn recompute(buf: &mut [u8]) -> bool {
    let Some(ip) = ip::parse(buf) else {
        return false;
    };
    if ip.fragmented {
        return false;
    }
    if ip.version == IpVersion::V4 && !fix_ipv4_header(buf, &ip) {
        return false;
    }
    let (Some(at), Some(c)) = (transport_checksum_offset(&ip), compute_transport(buf, &ip)) else {
        // IP başlığını düzelttik ama taşıma katmanı yok ya da tanınmıyor.
        return ip.protocol != PROTO_TCP && ip.protocol != PROTO_UDP;
    };
    ip::put(buf, at, &c.to_be_bytes())
}

/// TCP/UDP checksum'ını `delta` kadar bozar (`--wrong-chksum` için).
pub fn corrupt_transport(buf: &mut [u8]) -> bool {
    let Some(ip) = ip::parse(buf) else {
        return false;
    };
    let Some(at) = transport_checksum_offset(&ip) else {
        return false;
    };
    let Some(cur) = ip::be16(buf, at) else {
        return false;
    };
    ip::put(buf, at, &cur.wrapping_sub(1).to_be_bytes())
}

/// Testler için: IPv4 başlık ve taşıma checksum'ları doğru mu?
pub fn verify(buf: &[u8]) -> bool {
    let Some(ip) = ip::parse(buf) else {
        return false;
    };
    if ip.version == IpVersion::V4 && internet_checksum(&buf[..ip.header_len]) != 0 {
        return false;
    }
    match (transport_checksum_offset(&ip), compute_transport(buf, &ip)) {
        (Some(at), Some(c)) => ip::be16(buf, at) == Some(c),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::testutil;

    #[test]
    fn rfc1071_example() {
        // RFC 1071 örneği: 0001 f203 f4f5 f6f7 => toplam ddf2, checksum 220d
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(internet_checksum(&data), 0x220d);
    }

    #[test]
    fn known_ipv4_header() {
        // Wikipedia'daki örnek IPv4 başlığı, checksum = 0xb861
        let mut h = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        let c = internet_checksum(&h);
        assert_eq!(c, 0xb861);
        h[10..12].copy_from_slice(&c.to_be_bytes());
        assert_eq!(internet_checksum(&h), 0);
    }

    #[test]
    fn recompute_and_verify_all_kinds() {
        for mut p in [
            testutil::ipv4_tcp([1, 1, 1, 1], [2, 2, 2, 2], 1, 2, 3, 0x18, b"odd"),
            testutil::ipv6_tcp(1, 2, 1, 2, 3, 0x18, b"even"),
            testutil::ipv4_udp([1, 1, 1, 1], [2, 2, 2, 2], 1, 53, b"q"),
            testutil::ipv6_udp(1, 2, 1, 53, b"qq"),
        ] {
            assert!(verify(&p));
            assert!(corrupt_transport(&mut p));
            assert!(!verify(&p));
            assert!(recompute(&mut p));
            assert!(verify(&p));
        }
    }

    #[test]
    fn garbage_is_rejected() {
        assert!(!recompute(&mut []));
        assert!(!recompute(&mut [0x45, 0, 0]));
        assert!(!corrupt_transport(&mut [0x60; 12]));
    }
}
