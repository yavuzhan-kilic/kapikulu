//! TLS ClientHello'yu tanıma, SNI bulma ve sahte paketler için ClientHello üretme.

/// Yük, TLS el sıkışma kaydındaki bir ClientHello ile mi başlıyor?
pub fn is_client_hello(p: &[u8]) -> bool {
    p.len() >= 6 && p[0] == 0x16 && p[1] == 0x03 && p[5] == 0x01
}

/// ClientHello bu pakete sığmamış mı (devamı sonraki TCP segmentinde mi)?
pub fn is_truncated(p: &[u8]) -> bool {
    is_client_hello(p) && p.len() < 5 + usize::from(u16::from_be_bytes([p[3], p[4]]))
}

/// SNI host adının yükteki yeri.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sni {
    pub start: usize,
    pub len: usize,
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let v = self.b.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_be_bytes([v[0], v[1]]))
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        let np = self.pos.checked_add(n)?;
        if np > self.b.len() {
            return None;
        }
        self.pos = np;
        Some(())
    }
}

/// ClientHello'daki server_name uzantısını bulur. Kayıt birden çok TCP
/// segmentine bölünmüşse ve SNI bu segmentte tam değilse `None` döner.
pub fn find_sni(p: &[u8]) -> Option<Sni> {
    if !is_client_hello(p) {
        return None;
    }
    let mut r = Reader { b: p, pos: 5 };
    if r.u8()? != 0x01 {
        return None;
    }
    r.skip(3)?; // handshake uzunluğu
    r.skip(2)?; // legacy_version
    r.skip(32)?; // random
    let sid = r.u8()?;
    r.skip(usize::from(sid))?;
    let cs = r.u16()?;
    r.skip(usize::from(cs))?;
    let cm = r.u8()?;
    r.skip(usize::from(cm))?;
    let ext_total = usize::from(r.u16()?);
    let ext_end = (r.pos + ext_total).min(p.len());
    while r.pos + 4 <= ext_end {
        let ty = r.u16()?;
        let len = usize::from(r.u16()?);
        let body_end = r.pos.checked_add(len)?;
        if ty == 0x0000 {
            let list_len = usize::from(r.u16()?);
            let list_end = (r.pos + list_len).min(body_end);
            while r.pos + 3 <= list_end {
                let name_type = r.u8()?;
                let name_len = usize::from(r.u16()?);
                if name_type == 0 {
                    let start = r.pos;
                    if name_len == 0 || start + name_len > p.len() {
                        return None;
                    }
                    return Some(Sni {
                        start,
                        len: name_len,
                    });
                }
                r.skip(name_len)?;
            }
            return None;
        }
        r.skip(len)?;
    }
    None
}

pub fn sni_str<'a>(p: &'a [u8], sni: &Sni) -> Option<&'a str> {
    std::str::from_utf8(p.get(sni.start..sni.start + sni.len)?).ok()
}

fn push_u16(v: &mut Vec<u8>, x: usize) {
    v.extend_from_slice(&(x as u16).to_be_bytes());
}

fn push_ext(v: &mut Vec<u8>, ty: u16, body: &[u8]) {
    v.extend_from_slice(&ty.to_be_bytes());
    push_u16(v, body.len());
    v.extend_from_slice(body);
}

/// Gerçeğine benzeyen bir TLS 1.3 ClientHello üretir (sahte paket yükü için).
pub fn build_client_hello(sni: &str, random: [u8; 32]) -> Vec<u8> {
    let host = sni.as_bytes();
    let mut ext = Vec::new();

    // server_name
    let mut sn = Vec::new();
    push_u16(&mut sn, host.len() + 3);
    sn.push(0);
    push_u16(&mut sn, host.len());
    sn.extend_from_slice(host);
    push_ext(&mut ext, 0x0000, &sn);
    // extended_master_secret
    push_ext(&mut ext, 0x0017, &[]);
    // renegotiation_info
    push_ext(&mut ext, 0xff01, &[0x00]);
    // supported_groups: x25519, secp256r1, secp384r1
    push_ext(
        &mut ext,
        0x000a,
        &[0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
    );
    // ec_point_formats: uncompressed
    push_ext(&mut ext, 0x000b, &[0x01, 0x00]);
    // ALPN: h2, http/1.1
    push_ext(
        &mut ext,
        0x0010,
        &[
            0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        ],
    );
    // signature_algorithms
    push_ext(
        &mut ext,
        0x000d,
        &[
            0x00, 0x0c, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
        ],
    );
    // key_share: x25519 (32 baytlık sabit anahtar, sahte paket için yeter)
    let mut ks = Vec::new();
    push_u16(&mut ks, 36);
    ks.extend_from_slice(&[0x00, 0x1d, 0x00, 0x20]);
    ks.extend_from_slice(&random);
    push_ext(&mut ext, 0x0033, &ks);
    // psk_key_exchange_modes: psk_dhe_ke
    push_ext(&mut ext, 0x002d, &[0x01, 0x01]);
    // supported_versions: TLS1.3, TLS1.2
    push_ext(&mut ext, 0x002b, &[0x04, 0x03, 0x04, 0x03, 0x03]);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&random.map(|b| b ^ 0x5a));
    let suites: [u16; 7] = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030];
    push_u16(&mut body, suites.len() * 2);
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]);
    push_u16(&mut body, ext.len());
    body.extend_from_slice(&ext);

    let mut hs = vec![0x01];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);

    let mut rec = vec![0x16, 0x03, 0x01];
    push_u16(&mut rec, hs.len());
    rec.extend_from_slice(&hs);
    rec
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::testutil::CLIENT_HELLO_MIN;

    #[test]
    fn finds_sni_in_handwritten_hello() {
        assert!(is_client_hello(&CLIENT_HELLO_MIN));
        let s = find_sni(&CLIENT_HELLO_MIN).unwrap();
        assert_eq!(s, Sni { start: 61, len: 9 });
        assert_eq!(sni_str(&CLIENT_HELLO_MIN, &s), Some("ornek.com"));
    }

    #[test]
    fn finds_sni_in_built_hello() {
        let h = build_client_hello("www.engelli-site.com.tr", [7; 32]);
        assert!(is_client_hello(&h));
        assert_eq!(usize::from(u16::from_be_bytes([h[3], h[4]])) + 5, h.len());
        let s = find_sni(&h).unwrap();
        assert_eq!(sni_str(&h, &s), Some("www.engelli-site.com.tr"));
    }

    #[test]
    fn truncated_hello_never_panics() {
        let h = build_client_hello("example.com", [1; 32]);
        let full = find_sni(&h).unwrap();
        for n in 0..h.len() {
            let r = find_sni(&h[..n]);
            if n < full.start + full.len {
                assert!(r.is_none(), "n={n}");
            } else {
                assert_eq!(r, Some(full));
            }
        }
    }

    #[test]
    fn not_a_hello() {
        assert!(!is_client_hello(b"GET / HTTP/1.1"));
        assert!(find_sni(&[0x17, 0x03, 0x03, 0, 5, 1, 2, 3]).is_none());
        // SNI uzantısı yok
        let mut h = CLIENT_HELLO_MIN;
        h[52] = 0x00;
        h[53] = 0x2b; // tür artık supported_versions
        assert!(find_sni(&h).is_none());
    }
}
