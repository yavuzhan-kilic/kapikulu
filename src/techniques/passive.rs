//! Pasif DPI engelleme: DPI'ın araya soktuğu sahte paketleri tanıyıp düşürür.
//!
//! Pasif DPI bağlantıyı kesmek için, gerçek cevaptan önce sunucu adına sahte
//! bir TCP RST ya da "HTTP/1.1 302" yönlendirmesi yolluyor. Bunları
//! düşürürsek gerçek cevap yerine ulaşıyor.
//!
//! Kurallar (sadece uzak port 80/443'ten gelen RST ve 302 paketlerine bakıyoruz):
//!
//! 1. **IPv4 ID ≤ 0x000F**: Gerçek işletim sistemleri IP ID'yi rastgele ya da
//!    sayaçla üretiyor. Birçok DPI cihazı ise sahte paketleri 0 ya da çok küçük
//!    bir ID ile basıyor. Böyle bir RST/302 gelirse düşürüyoruz.
//! 2. **TTL tutarsızlığı**: Bağlantının SYN-ACK'inde gördüğümüz TTL biliniyorsa
//!    ve RST/302'nin TTL'i bundan `TTL_TOLERANCE`'tan fazla farklıysa, paket
//!    sunucudan değil yoldaki bir cihazdan geliyor demektir. IPv6'da ID alanı
//!    olmadığı için orada sadece bu kural işliyor.
//!
//! **Yanlış alarm riski:** Gerçek bir RST'nin ID'si nadiren de olsa 0–15 olabilir
//! ya da yol bağlantının ortasında değişip TTL kayabilir. O zaman bağlantı RST
//! yerine zaman aşımıyla kapanır, büyük bir zararı yok.

use crate::parse::{Packet, http, tcp};

/// SYN-ACK TTL'iyle aradaki farkın en fazla bu kadar olmasına izin veriyoruz.
pub const TTL_TOLERANCE: u8 = 2;
/// Bu değer ve altındaki IPv4 ID'leri şüpheli.
pub const SUSPICIOUS_MAX_ID: u16 = 0x000F;

/// Paket DPI'ın araya soktuğu bir paket gibi görünüyorsa sebebini döndürür.
pub fn check(pkt: &Packet, payload: &[u8], synack_ttl: Option<u8>) -> Option<&'static str> {
    let t = pkt.tcp()?;
    if !matches!(t.src_port, 80 | 443) {
        return None;
    }
    let is_rst = t.has(tcp::RST);
    let is_302 = !is_rst && t.src_port == 80 && http::is_redirect_response(payload);
    if !is_rst && !is_302 {
        return None;
    }
    if pkt.ip.id.is_some_and(|id| id <= SUSPICIOUS_MAX_ID) {
        return Some(if is_rst {
            "RST, IP ID ≤ 0xF"
        } else {
            "302, IP ID ≤ 0xF"
        });
    }
    if let Some(exp) = synack_ttl
        && pkt.ip.ttl.abs_diff(exp) > TTL_TOLERANCE
    {
        return Some(if is_rst {
            "RST, TTL tutarsız"
        } else {
            "302, TTL tutarsız"
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::{checksum, ip, testutil};

    fn with_id(mut p: Vec<u8>, id: u16) -> Vec<u8> {
        p[4..6].copy_from_slice(&id.to_be_bytes());
        checksum::recompute(&mut p);
        p
    }

    fn chk(p: &[u8], ttl: Option<u8>) -> Option<&'static str> {
        let pk = Packet::parse(p).unwrap();
        check(&pk, pk.payload(p), ttl)
    }

    #[test]
    fn rst_with_small_id_dropped() {
        let p = with_id(
            testutil::ipv4_tcp(
                [1, 2, 3, 4],
                [10, 0, 0, 2],
                443,
                5000,
                1,
                tcp::RST | tcp::ACK,
                b"",
            ),
            0,
        );
        assert!(chk(&p, None).is_some());
        let p = with_id(p, 0x4a21);
        assert!(chk(&p, None).is_none());
    }

    #[test]
    fn redirect_with_small_id_dropped() {
        let body = b"HTTP/1.1 302 Found\r\nLocation: http://uyari.example/\r\n\r\n";
        let p = with_id(
            testutil::ipv4_tcp([1, 2, 3, 4], [10, 0, 0, 2], 80, 5000, 1, 0x18, body),
            1,
        );
        assert_eq!(chk(&p, None), Some("302, IP ID ≤ 0xF"));
        // Normal 200 yanıtı dokunulmaz
        let p = with_id(
            testutil::ipv4_tcp(
                [1, 2, 3, 4],
                [10, 0, 0, 2],
                80,
                5000,
                1,
                0x18,
                b"HTTP/1.1 200 OK\r\n",
            ),
            1,
        );
        assert!(chk(&p, None).is_none());
    }

    #[test]
    fn ttl_mismatch() {
        let mut p = testutil::ipv6_tcp(2, 1, 443, 5000, 1, tcp::RST, b"");
        ip::set_ttl(&mut p, ip::IpVersion::V6, 60);
        assert!(chk(&p, Some(50)).is_some());
        assert!(chk(&p, Some(59)).is_none());
        assert!(chk(&p, None).is_none());
    }

    #[test]
    fn other_ports_ignored() {
        let p = with_id(
            testutil::ipv4_tcp([1, 2, 3, 4], [10, 0, 0, 2], 22, 5000, 1, tcp::RST, b""),
            0,
        );
        assert!(chk(&p, None).is_none());
    }
}
