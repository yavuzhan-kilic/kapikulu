//! Otomatik TTL. Sunucuya kaç hop olduğunu gelen SYN-ACK'in TTL'inden tahmin
//! edip sahte paket için uygun bir TTL seçiyoruz.
//!
//! İşletim sistemleri giden paketlere genelde 64 (Linux/macOS), 128 (Windows)
//! ya da 255 (bazı ağ cihazları) TTL ile başlıyor. Gözlenen TTL'den büyük ilk
//! değeri başlangıç kabul ediyoruz:
//! `hop = başlangıç - gözlenen`.
//!
//! Sahte paketin TTL'i `hop - delta` oluyor. DPI genelde ISS ağının ilk birkaç
//! hop'unda durduğu için sahte paket DPI'a ulaşıyor ama sunucuya varamıyor.
//! Sonuç `max_ttl` ile sınırlanıyor. `min_ttl`'den küçük çıkarsa (sunucu çok
//! yakınsa) TTL'li sahte paketi hiç göndermiyoruz.

use std::net::IpAddr;
use std::time::Duration;

use crate::conntrack::ConnTrack;

/// (uzak adres, uzak port, yerel port) -> SYN-ACK'te gözlenen TTL
pub type TtlKey = (IpAddr, u16, u16);

pub fn new_tracker() -> ConnTrack<TtlKey, u8> {
    ConnTrack::new(Duration::from_secs(120), 16_384)
}

/// Gözlenen TTL'den sunucuya kaç hop olduğunu tahmin eder.
pub fn estimate_hops(observed: u8) -> u8 {
    let initial: u8 = match observed {
        0..=64 => 64,
        65..=128 => 128,
        _ => 255,
    };
    initial - observed
}

/// Sahte paket için TTL; uygun bir değer yoksa `None`.
pub fn fake_ttl(observed: u8, delta: u8, min_ttl: u8, max_ttl: u8) -> Option<u8> {
    let hops = estimate_hops(observed);
    let t = hops.checked_sub(delta)?;
    if t < min_ttl {
        return None;
    }
    Some(t.min(max_ttl))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hops() {
        assert_eq!(estimate_hops(52), 12);
        assert_eq!(estimate_hops(64), 0);
        assert_eq!(estimate_hops(115), 13);
        assert_eq!(estimate_hops(240), 15);
    }

    #[test]
    fn fake_ttl_values() {
        assert_eq!(fake_ttl(57, 2, 3, 10), Some(5)); // 7 hop
        assert_eq!(fake_ttl(40, 2, 3, 10), Some(10)); // 24 hop -> üst sınır
        assert_eq!(fake_ttl(60, 2, 3, 10), None); // 4 hop -> 2 < 3
        assert_eq!(fake_ttl(64, 2, 3, 10), None); // 0 hop
    }
}
