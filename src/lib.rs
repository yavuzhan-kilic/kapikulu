//! Kapıkulu: yerel çalışan DPI atlatma aracı (Windows: WinDivert, Linux: nftables + NFQUEUE).
//!
//! Platforma bağlı olmayan her şey (`parse`, `techniques`, `dns`, `blacklist`,
//! `config`, `capture::filter`, `capture::netfilter`, `service::systemd`)
//! sürücü ya da root olmadan, her platformda test edilebiliyor.

pub mod blacklist;
pub mod capture;
pub mod config;
pub mod conntrack;
pub mod dns;
pub mod logging;
pub mod parse;
pub mod service;
pub mod techniques;

// Sadece Windows: DoH enjeksiyonu (WinHTTP), kayıt defteri ayarları, kurulum,
// ağ değişikliği bildirimi ve tepsi uygulaması. Linux'ta şifreli DNS'i
// systemd-resolved, kurulumu .deb paketi, açılışta başlatmayı systemd yapıyor.
#[cfg(windows)]
pub mod doh;
#[cfg(windows)]
mod hoplimit;
#[cfg(windows)]
pub mod icon_art;
#[cfg(windows)]
pub mod install;
#[cfg(windows)]
pub mod netwatch;
#[cfg(windows)]
pub mod settings;
#[cfg(windows)]
pub mod systool;
#[cfg(all(windows, feature = "tray"))]
pub mod tray;
#[cfg(windows)]
pub mod winhttp;
