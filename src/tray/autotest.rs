//! "Bağlantımı test et": her profili sırayla kısa süre çalıştırıp birkaç
//! siteye bağlanmayı deniyor, en çok siteyi açanı seçiyor.
//!
//! Siteleri Windows'la gelen `curl.exe` ile deniyoruz. Hem ek kütüphane
//! gerekmiyor hem de istekler sıradan bir uygulamanınki gibi Windows'un DNS'inden
//! ve ağ yığınından geçiyor, yani Kapıkulu'nun yakaladığı trafik bu.

use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Duration;

use tracing::{info, warn};

use crate::capture::{self, Engine};
use crate::config::{PresetName, Profile};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SITE_TIMEOUT_SECS: u32 = 6;

/// Denenen siteler. Bazıları Türkiye'de zaman zaman engelleniyor, bazıları da
/// hiçbir zaman engellenmiyor; ikincilerin açılması "bu ayar interneti bozmuyor"
/// demek.
pub const SITES: &[&str] = &[
    "https://www.google.com",
    "https://www.youtube.com",
    "https://github.com",
    "https://www.wikipedia.org",
    "https://discord.com",
];

#[derive(Debug, Clone)]
pub struct Report {
    /// Kapıkulu kapalıyken hangi siteler açıldı.
    pub baseline: Vec<bool>,
    /// Her profil için hangi siteler açıldı (motor başlatılamadıysa hata).
    pub results: Vec<(PresetName, Result<Vec<bool>, String>)>,
    /// Seçilen profil. Hiçbir şey açılmadıysa (internet yok) `None`.
    pub best: Option<PresetName>,
}

fn count(v: &[bool]) -> usize {
    v.iter().filter(|&&b| b).count()
}

/// En çok site açan profil; eşitlikte listede önce gelen.
fn choose(results: &[(PresetName, Result<Vec<bool>, String>)]) -> Option<PresetName> {
    let mut best: Option<(PresetName, usize)> = None;
    for (p, r) in results {
        let n = r.as_ref().map_or(0, |v| count(v));
        if n > 0 && best.is_none_or(|(_, b)| n > b) {
            best = Some((*p, n));
        }
    }
    best.map(|(p, _)| p)
}

/// Bütün siteleri aynı anda dener.
fn check_sites() -> Vec<bool> {
    let Some(curl) = crate::systool::path("curl.exe") else {
        return vec![false; SITES.len()];
    };
    let children: Vec<_> = SITES
        .iter()
        .map(|url| {
            Command::new(&curl)
                .args(["-s", "-o", "NUL", "--ssl-no-revoke", "--max-time"])
                .arg(SITE_TIMEOUT_SECS.to_string())
                .args(["-w", "%{http_code}"])
                .arg(url)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
        })
        .collect();
    children
        .into_iter()
        .map(|c| {
            let Ok(c) = c else { return false };
            let Ok(out) = c.wait_with_output() else {
                return false;
            };
            let code: u16 = String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse()
                .unwrap_or(0);
            out.status.success() && (200..400).contains(&code)
        })
        .collect()
}

/// Profili kısa süre çalıştırıp siteleri dener.
fn try_profile(p: PresetName, verbose: bool) -> Result<Vec<bool>, String> {
    let mut cfg = Profile::Preset(p).config();
    cfg.verbose = verbose;
    cfg.hotspot = crate::settings::hotspot();
    let engine = Engine::new(cfg).map_err(|e| format!("{e:#}"))?;
    let handle = engine.shutdown_handle();
    let thread = std::thread::spawn(move || engine.run());
    // Motor ve DNS önbelleği temizliği otursun.
    std::thread::sleep(Duration::from_millis(800));
    let r = check_sites();
    handle.shutdown();
    let _ = thread.join();
    Ok(r)
}

/// Testi çalıştırır. Uzun sürer (yaklaşık yarım dakika); UI thread'inde çağırma.
/// Çağırmadan önce çalışan motor durdurulmuş olmalı.
pub fn run(verbose: bool) -> Report {
    info!("bağlantı testi başladı");
    capture::flush_dns_cache();
    std::thread::sleep(Duration::from_millis(300));
    let baseline = check_sites();
    info!("test: kapalıyken {}/{}", count(&baseline), SITES.len());

    let mut results = Vec::new();
    for p in PresetName::ALL {
        let r = try_profile(p, verbose);
        match &r {
            Ok(v) => info!("test: {} {}/{}", p.key(), count(v), SITES.len()),
            Err(e) => warn!("test: {} başlatılamadı: {e}", p.key()),
        }
        results.push((p, r));
    }
    // Son profilden kalan DNS cevapları karışmasın.
    capture::flush_dns_cache();
    let best = choose(&results);
    info!("test bitti, seçilen: {:?}", best.map(PresetName::key));
    Report {
        baseline,
        results,
        best,
    }
}

/// Kullanıcıya gösterilecek özet.
pub fn summary(r: &Report) -> String {
    let total = SITES.len();
    let mut s = format!(
        "Bağlantı testi bitti.\n\nKapıkulu kapalıyken: {}/{} site açıldı\n",
        count(&r.baseline),
        total
    );
    for (p, res) in &r.results {
        match res {
            Ok(v) => s.push_str(&format!("{}: {}/{}\n", p.label(), count(v), total)),
            Err(e) => s.push_str(&format!("{}: başlatılamadı ({e})\n", p.label())),
        }
    }
    match r.best {
        Some(best) => {
            s.push_str(&format!("\nSeçilen ayar: {}", best.label()));
            if let Some((_, Ok(v))) = r.results.iter().find(|(p, _)| *p == best) {
                let failed: Vec<&str> = SITES
                    .iter()
                    .zip(v)
                    .filter(|(_, ok)| !**ok)
                    .map(|(u, _)| u.trim_start_matches("https://"))
                    .collect();
                if !failed.is_empty() {
                    s.push_str(&format!("\nYine de açılmayanlar: {}", failed.join(", ")));
                }
            }
        }
        None => s.push_str(
            "\nHiçbir ayarla site açılamadı. İnternet bağlantınızı kontrol edin; \
             ayar değiştirilmedi.",
        ),
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chooses_most_sites_then_earliest() {
        use PresetName::*;
        let r = vec![
            (Turkey, Ok(vec![true, true, false])),
            (Light, Ok(vec![true, true, false])),
            (Strong, Ok(vec![true, true, true])),
        ];
        assert_eq!(choose(&r), Some(Strong));
        let r = vec![
            (Turkey, Ok(vec![true, false])),
            (Light, Ok(vec![true, false])),
            (Strong, Err("x".into())),
        ];
        assert_eq!(choose(&r), Some(Turkey));
        let r = vec![(Turkey, Ok(vec![false, false])), (Light, Err("x".into()))];
        assert_eq!(choose(&r), None);
    }

    #[test]
    fn summary_lists_failures() {
        let mut v = vec![true; SITES.len()];
        v[SITES.len() - 1] = false;
        let r = Report {
            baseline: vec![false; SITES.len()],
            results: vec![(PresetName::Turkey, Ok(v))],
            best: Some(PresetName::Turkey),
        };
        let s = summary(&r);
        assert!(s.contains("Seçilen ayar: Türkiye"), "{s}");
        assert!(s.contains("Yine de açılmayanlar: discord.com"), "{s}");
    }
}
