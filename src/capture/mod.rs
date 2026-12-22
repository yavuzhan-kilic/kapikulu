//! Paket yakalama. Teknikler (`techniques`) platformdan bağımsız; burada sadece
//! paketlerin işletim sisteminden nasıl alınıp geri verildiği var:
//!
//! - Windows: WinDivert sürücüsü (`windows`).
//! - Linux: nftables kuralları paketleri NFQUEUE ile bize yolluyor, değiştirilen
//!   paketler raw socket ile gönderiliyor (`linux`).
//!
//! İki taraf da aynı adları dışarı veriyor: `Engine`, `ShutdownHandle`,
//! `is_elevated`, `flush_dns_cache`, `print_filter`.

#[cfg(any(target_os = "linux", test))]
mod dnsguard;
pub mod filter;
pub mod netfilter;

#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
pub use windows::*;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

use anyhow::{Result, bail};
use tracing::info;

use crate::blacklist::Blacklist;
use crate::config::Config;

/// Kara liste verildiyse yükler; dosyalar boşsa hata (hiçbir şeye teknik
/// uygulanmazdı, kullanıcı bunu fark etmeyebilirdi).
pub(crate) fn load_blacklist(cfg: &Config) -> Result<Option<Blacklist>> {
    if cfg.blacklist.is_empty() {
        return Ok(None);
    }
    let bl = Blacklist::load(&cfg.blacklist)?;
    if bl.is_empty() {
        bail!("kara liste dosyaları boş; hiçbir alan adına teknik uygulanmaz");
    }
    info!("kara liste: {} alan adı yüklendi", bl.len());
    Ok(Some(bl))
}
