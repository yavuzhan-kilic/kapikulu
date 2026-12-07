//! Güncelleme kontrolü: açılıştan biraz sonra GitHub'daki son sürüme bakıyor,
//! daha yenisi varsa haber veriyor. Kendi kendine bir şey indirip kurmuyor;
//! sadece sürüm sayfasını açıyor, indirmeyi kullanıcı yapıyor.

use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::winhttp::Client;

/// `Cargo.toml`'daki `repository`'den "sahip/depo".
pub fn repo() -> &'static str {
    env!("CARGO_PKG_REPOSITORY").trim_start_matches("https://github.com/")
}

pub fn releases_url() -> String {
    format!("https://github.com/{}/releases/latest", repo())
}

/// "v1.2.3" ya da "1.2.3" → (1, 2, 3). Sonunda "-beta" gibi bir ek varsa yok sayar.
fn parse_version(s: &str) -> Option<(u32, u32, u32)> {
    let s = s.trim().trim_start_matches(['v', 'V']);
    let s = s.split(['-', '+']).next()?;
    let mut it = s.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next().unwrap_or("0").parse().ok()?;
    let patch = it.next().unwrap_or("0").parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// JSON'dan `"tag_name"` alanını çeker. Bütün bir JSON kütüphanesi eklemeye
/// değmez; tek bir düz metin alanı lazım.
fn tag_name(json: &str) -> Option<String> {
    let i = json.find("\"tag_name\"")? + "\"tag_name\"".len();
    let rest = json[i..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    let tag = &rest[..end];
    (!tag.is_empty() && tag.len() <= 64 && !tag.contains('\\')).then(|| tag.to_string())
}

/// `latest` şu anki sürümden yeniyse `true`.
fn is_newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

/// Yeni sürüm varsa etiketini döner (ör. "v0.3.0"), yoksa `None`.
pub fn check() -> Result<Option<String>> {
    // Proxy'li: kullanıcının sistem proxy ayarı neyse onu kullansın.
    let client = Client::new("api.github.com", 443, Duration::from_secs(10), true)?;
    let path = format!("/repos/{}/releases/latest", repo());
    let (status, body) = client.request(
        "GET",
        &path,
        "Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28",
        &[],
        256 * 1024,
    )?;
    if status == 404 {
        return Ok(None); // henüz sürüm yok
    }
    if status != 200 {
        bail!("GitHub {status} döndürdü");
    }
    let body = String::from_utf8_lossy(&body);
    let tag = tag_name(&body).context("cevapta sürüm etiketi yok")?;
    Ok(is_newer(&tag, env!("CARGO_PKG_VERSION")).then_some(tag))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("v0.2.1"), Some((0, 2, 1)));
        assert_eq!(parse_version("1.0"), Some((1, 0, 0)));
        assert_eq!(parse_version("v1.2.3-beta"), Some((1, 2, 3)));
        assert_eq!(parse_version("abc"), None);
        assert_eq!(parse_version("1.2.3.4"), None);
        assert!(is_newer("v0.3.0", "0.2.1"));
        assert!(is_newer("v0.2.10", "0.2.9"));
        assert!(!is_newer("v0.2.1", "0.2.1"));
        assert!(!is_newer("v0.1.9", "0.2.1"));
        assert!(!is_newer("garip", "0.2.1"));
    }

    #[test]
    fn tag_from_json() {
        let j = r#"{"url":"x","tag_name" : "v0.3.0","name":"Sürüm"}"#;
        assert_eq!(tag_name(j).as_deref(), Some("v0.3.0"));
        assert_eq!(tag_name(r#"{"name":"x"}"#), None);
        assert_eq!(tag_name(r#"{"tag_name":""}"#), None);
    }

    /// İnternet ister: `cargo test --features tray live_check -- --ignored`
    #[test]
    #[ignore]
    fn live_check() {
        println!("{:?}", check().expect("GitHub'a ulaşılamadı"));
    }

    #[test]
    fn repo_from_manifest() {
        assert_eq!(repo(), "yavuzhan-kilic/kapikulu");
    }
}
