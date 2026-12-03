//! HTTP/1.x istek ve cevaplarını ayrıştırır, ama sadece işimize yarayan kadarını.

const METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"CONNECT ",
    b"PATCH ",
    b"TRACE ",
];

/// Yük bir HTTP isteğiyle mi başlıyor?
pub fn is_request(p: &[u8]) -> bool {
    METHODS.iter().any(|m| p.starts_with(m))
}

/// Metotla URI arasındaki boşluğun yeri ("GET /" için 3).
pub fn method_space(p: &[u8]) -> Option<usize> {
    METHODS
        .iter()
        .find(|m| p.starts_with(m))
        .map(|m| m.len() - 1)
}

/// `HTTP/1.x 302 ` ile başlayan bir yönlendirme cevabı mı?
pub fn is_redirect_response(p: &[u8]) -> bool {
    (p.starts_with(b"HTTP/1.1 302") || p.starts_with(b"HTTP/1.0 302"))
        && matches!(p.get(12), Some(b' ') | Some(b'\r'))
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

/// `Host` başlığının yük içindeki konumları.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostHeader {
    /// Başlık adının ("Host") ilk baytı.
    pub name_start: usize,
    /// ':' karakterinin yeri.
    pub colon: usize,
    /// Değerin ilk baytı (baştaki boşluklar atlanmış halde).
    pub value_start: usize,
    /// Değerin bittiği yer (kendisi dahil değil, sondaki boşluklar hariç).
    /// Hemen arkasından boşluklar ve "\r\n" geliyor.
    pub value_end: usize,
    /// Satır sonundaki "\r\n"nin yeri.
    pub line_end: usize,
}

/// İlk satırdan sonraki başlıklarda `Host:` başlığını arar. Satır "\r\n" ile
/// tam bitmiyorsa (paket ortada kesilmişse) `None` döner.
pub fn find_host(p: &[u8]) -> Option<HostHeader> {
    let headers_end = find(p, b"\r\n\r\n", 0).map_or(p.len(), |i| i + 2);
    let mut line = find(p, b"\r\n", 0)? + 2;
    while line < headers_end {
        let line_end = find(p, b"\r\n", line)?;
        let l = &p[line..line_end];
        if l.len() >= 5 && l[..5].eq_ignore_ascii_case(b"host:") {
            let colon = line + 4;
            let mut vs = colon + 1;
            while vs < line_end && matches!(p[vs], b' ' | b'\t') {
                vs += 1;
            }
            let mut ve = line_end;
            while ve > vs && matches!(p[ve - 1], b' ' | b'\t') {
                ve -= 1;
            }
            return Some(HostHeader {
                name_start: line,
                colon,
                value_start: vs,
                value_end: ve,
                line_end,
            });
        }
        line = line_end + 2;
    }
    None
}

/// Host değerinden portu ve köşeli parantezleri atıp alan adını döndürür.
pub fn host_name<'a>(p: &'a [u8], h: &HostHeader) -> Option<&'a str> {
    let v = std::str::from_utf8(p.get(h.value_start..h.value_end)?).ok()?;
    if v.is_empty() {
        return None;
    }
    if let Some(rest) = v.strip_prefix('[') {
        return rest.split(']').next();
    }
    match v.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => Some(name),
        _ => Some(v),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::testutil::HTTP_GET;

    #[test]
    fn detects_requests() {
        assert!(is_request(HTTP_GET));
        assert!(is_request(b"POST / HTTP/1.1\r\n"));
        assert!(!is_request(b"GETX / HTTP/1.1"));
        assert!(!is_request(b""));
        assert_eq!(method_space(HTTP_GET), Some(3));
        assert_eq!(method_space(b"OPTIONS * HTTP/1.1"), Some(7));
    }

    #[test]
    fn finds_host() {
        let h = find_host(HTTP_GET).unwrap();
        assert_eq!(&HTTP_GET[h.name_start..h.colon], b"Host");
        assert_eq!(host_name(HTTP_GET, &h), Some("engelli.example.com"));
    }

    #[test]
    fn host_variants() {
        let p = b"GET / HTTP/1.1\r\nUser-Agent: x\r\nhOsT:example.org:8080  \r\n\r\n";
        let h = find_host(p).unwrap();
        assert_eq!(host_name(p, &h), Some("example.org"));
        let p = b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n";
        let h = find_host(p).unwrap();
        assert_eq!(host_name(p, &h), Some("2001:db8::1"));
    }

    #[test]
    fn host_missing_or_truncated() {
        assert!(find_host(b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n").is_none());
        assert!(find_host(b"GET / HTTP/1.1\r\nHost: yarim.com").is_none());
        // Gövdedeki "Host:" başlık sayılmamalı
        assert!(find_host(b"POST / HTTP/1.1\r\nA: b\r\n\r\nHost: x\r\n").is_none());
        assert!(find_host(b"").is_none());
    }

    #[test]
    fn redirect_detection() {
        assert!(is_redirect_response(
            b"HTTP/1.1 302 Found\r\nLocation: x\r\n"
        ));
        assert!(!is_redirect_response(b"HTTP/1.1 200 OK\r\n"));
        assert!(!is_redirect_response(b"HTTP/1.1 3021"));
    }
}
