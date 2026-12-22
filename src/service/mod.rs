//! Servis olarak kurma: Windows'ta Windows servisi, Linux'ta systemd birimi.
//! İkisi de `kapikulu service install/uninstall/start/stop` komutlarını
//! aynı şekilde karşılıyor (`handle`).

pub mod systemd;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// `service install`'dan sonra gelen ham argümanlar. Servis başka bir
/// klasörde çalıştığı için `--blacklist` yollarını mutlak yola çeviriyoruz.
/// `--no-autostart` kurulumun kendi seçeneği, servise geçmiyor.
pub(crate) fn install_args(raw: &[OsString]) -> Result<Vec<OsString>> {
    let pos = raw
        .iter()
        .position(|a| a == "install")
        .context("argümanlarda 'install' bulunamadı")?;
    let mut out = Vec::new();
    let mut it = raw[pos + 1..].iter();
    while let Some(a) = it.next() {
        let s = a.to_string_lossy();
        if s == "--no-autostart" {
            continue;
        }
        if s == "--blacklist" {
            out.push(a.clone());
            if let Some(p) = it.next() {
                out.push(absolute(Path::new(p))?.into_os_string());
            }
        } else if let Some(p) = s.strip_prefix("--blacklist=") {
            let mut v = OsString::from("--blacklist=");
            v.push(absolute(Path::new(p))?);
            out.push(v);
        } else {
            out.push(a.clone());
        }
    }
    Ok(out)
}

fn absolute(p: &Path) -> Result<PathBuf> {
    std::fs::canonicalize(p)
        .with_context(|| format!("kara liste dosyası bulunamadı: {}", p.display()))
        .map(|p| {
            // Windows'ta canonicalize "\\?\C:\..." gibi bir yol döndürüyor, o öneki atıyoruz.
            let s = p.to_string_lossy();
            PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_args_pass_through() {
        let raw: Vec<OsString> = [
            "kapikulu.exe",
            "service",
            "install",
            "--no-autostart",
            "--preset",
            "turkey",
            "-v",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        assert_eq!(
            install_args(&raw).unwrap(),
            ["--preset", "turkey", "-v"].map(OsString::from)
        );
    }

    #[test]
    fn blacklist_made_absolute() {
        let raw: Vec<OsString> = ["k", "service", "install", "--blacklist", "Cargo.toml"]
            .iter()
            .map(OsString::from)
            .collect();
        let a = install_args(&raw).unwrap();
        let p = PathBuf::from(&a[1]);
        assert!(p.is_absolute() && p.ends_with("Cargo.toml"), "{p:?}");
        let raw: Vec<OsString> = ["k", "service", "install", "--blacklist=yok.txt"]
            .iter()
            .map(OsString::from)
            .collect();
        assert!(install_args(&raw).is_err());
    }
}
