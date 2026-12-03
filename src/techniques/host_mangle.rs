//! HTTP `Host:` başlığıyla oynayan teknikler.
//!
//! Hiçbiri yükün uzunluğunu değiştirmiyor. Bir segmentin boyu değişirse işletim
//! sisteminin sonraki segmentlerdeki sequence numaraları kayar ve bağlantı
//! bozulur. O yüzden sildiğimiz her baytı aslında başka bir yere taşıyoruz.

use crate::parse::http;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MangleOpts {
    /// `Host:` -> `hoSt:`
    pub replace: bool,
    /// Host değerindeki harfleri karışık büyük/küçük yap.
    pub mixcase: bool,
    /// `Host: x` -> `Host:x ` (boşluk değerin sonuna taşınıyor).
    pub remove_space: bool,
    /// `GET /` -> `GET  /` (boşluğu `Host:`'un arkasından alıyoruz).
    pub additional_space: bool,
}

impl MangleOpts {
    pub fn any(&self) -> bool {
        self.replace || self.mixcase || self.remove_space || self.additional_space
    }
}

/// HTTP isteğini yerinde değiştirir ve uygulanan tekniklerin adlarını döndürür.
/// Host başlığı yoksa hiçbir şeye dokunmaz.
pub fn apply(p: &mut [u8], o: &MangleOpts) -> Vec<&'static str> {
    let mut applied = Vec::new();
    let Some(h) = http::find_host(p) else {
        return applied;
    };

    if o.replace {
        p[h.name_start..h.colon].copy_from_slice(b"hoSt");
        applied.push("host-replace");
    }

    if o.mixcase {
        let mut changed = false;
        for (i, b) in p[h.value_start..h.value_end].iter_mut().enumerate() {
            if b.is_ascii_alphabetic() {
                let nb = if i % 2 == 0 {
                    b.to_ascii_lowercase()
                } else {
                    b.to_ascii_uppercase()
                };
                changed |= nb != *b;
                *b = nb;
            }
        }
        if changed {
            applied.push("host-mixcase");
        }
    }

    // ':' işaretinden sonra taşıyabileceğimiz bir boşluk var mı?
    let space_at = h.colon + 1;
    let has_space = space_at < h.value_start && p[space_at] == b' ';

    if o.additional_space {
        if has_space && let Some(ms) = http::method_space(p) {
            // Boşluğu `space_at`'ten alıp metottan sonraki boşluğun yanına taşıyoruz,
            // yani [ms ..= space_at] aralığını bir sağa döndürüyoruz.
            p[ms..=space_at].rotate_right(1);
            applied.push("additional-space");
        }
    } else if o.remove_space && has_space && h.value_end > h.value_start {
        // Boşluğu değerin sonuna taşı: "Host: abc\r\n" -> "Host:abc \r\n"
        p[space_at..h.value_end].rotate_left(1);
        applied.push("host-remove-space");
    }
    applied
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::testutil::HTTP_GET;

    fn run(o: MangleOpts) -> (Vec<u8>, Vec<&'static str>) {
        let mut p = HTTP_GET.to_vec();
        let a = apply(&mut p, &o);
        assert_eq!(p.len(), HTTP_GET.len(), "uzunluk korunmalı");
        (p, a)
    }

    fn s(v: &[u8]) -> &str {
        std::str::from_utf8(v).unwrap()
    }

    #[test]
    fn replace() {
        let (p, a) = run(MangleOpts {
            replace: true,
            ..Default::default()
        });
        assert!(s(&p).contains("\r\nhoSt: engelli.example.com\r\n"));
        assert_eq!(a, ["host-replace"]);
    }

    #[test]
    fn mixcase() {
        let (p, _) = run(MangleOpts {
            mixcase: true,
            ..Default::default()
        });
        assert!(s(&p).contains("Host: eNgElLi.eXaMpLe.cOm\r\n"), "{}", s(&p));
    }

    #[test]
    fn remove_space() {
        let (p, a) = run(MangleOpts {
            remove_space: true,
            ..Default::default()
        });
        assert!(
            s(&p).contains("\r\nHost:engelli.example.com \r\nUser-Agent"),
            "{}",
            s(&p)
        );
        assert_eq!(a, ["host-remove-space"]);
        // Sonuç hâlâ ayrıştırılabilir olmalı
        let h = http::find_host(&p).unwrap();
        assert_eq!(http::host_name(&p, &h), Some("engelli.example.com"));
    }

    #[test]
    fn additional_space() {
        let (p, a) = run(MangleOpts {
            additional_space: true,
            remove_space: true,
            ..Default::default()
        });
        assert!(
            s(&p).starts_with("GET  /index.html HTTP/1.1\r\nHost:engelli.example.com\r\n"),
            "{}",
            s(&p)
        );
        assert_eq!(a, ["additional-space"]);
    }

    #[test]
    fn all_together() {
        let (p, a) = run(MangleOpts {
            replace: true,
            mixcase: true,
            remove_space: true,
            additional_space: true,
        });
        assert!(
            s(&p).starts_with("GET  /index.html HTTP/1.1\r\nhoSt:eNgElLi.eXaMpLe.cOm\r\n"),
            "{}",
            s(&p)
        );
        assert_eq!(a.len(), 3);
    }

    #[test]
    fn no_host_or_no_space_is_noop() {
        let mut p = b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n".to_vec();
        let orig = p.clone();
        assert!(
            apply(
                &mut p,
                &MangleOpts {
                    replace: true,
                    remove_space: true,
                    ..Default::default()
                }
            )
            .is_empty()
        );
        assert_eq!(p, orig);
        let mut p = b"GET / HTTP/1.1\r\nHost:x.com\r\n\r\n".to_vec();
        assert!(
            apply(
                &mut p,
                &MangleOpts {
                    additional_space: true,
                    ..Default::default()
                }
            )
            .is_empty()
        );
    }
}
