//! Hotspot modu (Windows): sistemin varsayılan TTL'ini 65 yapar.
//!
//! Telefonun kendi paketleri 64 ile çıkıyor. Windows 128 ile başladığı için
//! telefondan geçen paketler 127 kalıyor ve bilgisayardan geldiği belli
//! oluyor. 65 ile başlarsak telefondan 64 olarak çıkıyor.
//!
//! Paketleri tek tek değiştirmek yerine Windows'un ayarını değiştiriyoruz:
//! bütün trafiği yakalamak bağlantıyı yavaşlatırdı. Sahte paketler kendi
//! TTL'ini kullandığı için etkilenmiyor.

use tracing::{debug, info, warn};
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetIpStatisticsEx, MIB_IPSTATS_LH, MIB_IPSTATS_LH_0, MIB_USE_CURRENT_FORWARDING,
    SetIpStatisticsEx,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use crate::config::HOTSPOT_TTL;

/// Windows'un kendi varsayılanı.
const WINDOWS_TTL: u32 = 128;

const FAMILIES: [(u32, &str); 2] = [(AF_INET as u32, "IPv4"), (AF_INET6 as u32, "IPv6")];

fn get(family: u32) -> Option<u32> {
    // SAFETY: düz bir C yapısı, sıfırla başlatmak geçerli; çağrı dolduruyor.
    let mut s: MIB_IPSTATS_LH = unsafe { std::mem::zeroed() };
    // SAFETY: çıktı yapısı çağrı boyunca geçerli.
    let r = unsafe { GetIpStatisticsEx(&mut s, family) };
    (r == NO_ERROR && s.dwDefaultTTL != 0).then_some(s.dwDefaultTTL)
}

fn set(family: u32, ttl: u32) -> Result<(), u32> {
    let s = MIB_IPSTATS_LH {
        // Yönlendirme ayarına dokunma, sadece TTL.
        Anonymous: MIB_IPSTATS_LH_0 {
            dwForwarding: MIB_USE_CURRENT_FORWARDING,
        },
        dwDefaultTTL: ttl,
        // SAFETY: kalan alanlar sayaç; bu çağrıda okunmuyor.
        ..unsafe { std::mem::zeroed() }
    };
    // SAFETY: yapı çağrı boyunca geçerli.
    match unsafe { SetIpStatisticsEx(&s, family) } {
        NO_ERROR => Ok(()),
        e => Err(e),
    }
}

/// Bırakılınca eski TTL'i geri koyuyor.
pub struct HopLimit {
    old: Vec<(u32, &'static str, u32)>,
}

impl HopLimit {
    pub fn apply() -> HopLimit {
        let ttl = u32::from(HOTSPOT_TTL);
        let mut old = Vec::new();
        for (family, name) in FAMILIES {
            let Some(before) = get(family) else {
                debug!("hotspot: {name} TTL'i okunamadı, atlanıyor");
                continue;
            };
            if before == ttl {
                // Geçen sefer zorla kapatılmışız, 65 öyle kalmış.
                old.push((family, name, WINDOWS_TTL));
                continue;
            }
            match set(family, ttl) {
                Ok(()) => {
                    info!("hotspot modu: {name} TTL {before} -> {ttl}");
                    old.push((family, name, before));
                }
                Err(e) => warn!("hotspot modu: {name} TTL'i değiştirilemedi (hata {e})"),
            }
        }
        HopLimit { old }
    }
}

impl Drop for HopLimit {
    fn drop(&mut self) {
        for &(family, name, before) in &self.old {
            match set(family, before) {
                Ok(()) => debug!("hotspot modu: {name} TTL {before} geri kondu"),
                Err(e) => warn!("hotspot modu: {name} TTL'i geri konamadı (hata {e})"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_current_ttl() {
        let t = get(AF_INET as u32).unwrap();
        assert!((1..=255).contains(&t), "{t}");
    }

    /// Sistemin TTL'ini kısa süreliğine değiştirir:
    /// yönetici olarak `cargo test hoplimit -- --ignored`
    #[test]
    #[ignore = "yönetici yetkisi gerektirir"]
    fn live_set_and_restore() {
        let before = FAMILIES.map(|(f, _)| get(f));
        let guard = HopLimit::apply();
        let during = FAMILIES.map(|(f, _)| get(f));
        let ping = std::process::Command::new(r"C:\Windows\System32\ping.exe")
            .args(["-n", "1", "127.0.0.1"])
            .output()
            .unwrap();
        drop(guard);
        assert_eq!(FAMILIES.map(|(f, _)| get(f)), before);
        assert_eq!(during, [Some(65), Some(65)]);
        assert!(String::from_utf8_lossy(&ping.stdout).contains("TTL=65"));
    }
}
