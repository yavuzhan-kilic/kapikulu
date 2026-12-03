//! Kara liste. Teknikler sadece listedeki alan adlarına ve onların alt alan
//! adlarına uygulanır. a.b.c için sırayla a.b.c, b.c ve c'ye bakıyoruz, yani
//! arama etiket sayısı kadar sürüyor.

use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Default, Clone)]
pub struct Blacklist {
    domains: HashSet<String>,
}

/// Bir satırı temiz bir alan adına çevirir. İşe yaramayan satırda `None` döner.
fn normalize(line: &str) -> Option<String> {
    let mut s = line.split('#').next()?.trim();
    for prefix in ["http://", "https://"] {
        if let Some(r) = s.strip_prefix(prefix) {
            s = r;
        }
    }
    let s = s.split(['/', ' ', '\t']).next()?;
    let s = s
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.');
    if s.is_empty() || s.contains(':') {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

impl Blacklist {
    pub fn from_text(text: &str) -> Blacklist {
        Blacklist {
            domains: text.lines().filter_map(normalize).collect(),
        }
    }

    pub fn load(paths: &[impl AsRef<Path>]) -> std::io::Result<Blacklist> {
        let mut bl = Blacklist::default();
        for p in paths {
            let text = std::fs::read_to_string(p.as_ref()).map_err(|e| {
                std::io::Error::new(
                    e.kind(),
                    format!("kara liste okunamadı ({}): {e}", p.as_ref().display()),
                )
            })?;
            bl.domains.extend(text.lines().filter_map(normalize));
        }
        Ok(bl)
    }

    pub fn len(&self) -> usize {
        self.domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// `host` ya da üst alan adlarından biri listede var mı?
    pub fn contains(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.');
        if host.is_empty() {
            return false;
        }
        let lower;
        let mut h: &str = if host.bytes().any(|b| b.is_ascii_uppercase()) {
            lower = host.to_ascii_lowercase();
            &lower
        } else {
            host
        };
        loop {
            if self.domains.contains(h) {
                return true;
            }
            match h.split_once('.') {
                Some((_, rest)) if !rest.is_empty() => h = rest,
                _ => return false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "\
# yorum
engelli.com
  *.wildcard.org
https://url.net/yol
.nokta.tr
BUYUK.COM   # satır sonu yorumu

";

    #[test]
    fn parses_and_matches() {
        let b = Blacklist::from_text(LIST);
        assert_eq!(b.len(), 5);
        assert!(b.contains("engelli.com"));
        assert!(b.contains("www.engelli.com"));
        assert!(b.contains("a.b.engelli.com."));
        assert!(b.contains("WWW.Engelli.COM"));
        assert!(b.contains("x.wildcard.org"));
        assert!(b.contains("url.net"));
        assert!(b.contains("nokta.tr"));
        assert!(b.contains("buyuk.com"));
        assert!(!b.contains("engelli.com.tr"));
        assert!(!b.contains("baskaengelli.com"));
        assert!(!b.contains("com"));
        assert!(!b.contains(""));
    }

    #[test]
    fn load_missing_file_errors() {
        assert!(Blacklist::load(&["olmayan-dosya-kapikulu.txt"]).is_err());
    }
}
