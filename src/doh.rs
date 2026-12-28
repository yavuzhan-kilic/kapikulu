//! DNS over HTTPS (RFC 8484). Uygulamaların düz UDP ile sorduğu DNS
//! sorgularını şifreli olarak Cloudflare'e (olmazsa Google'a) soruyoruz.
//!
//! Sunuculara IP adresiyle bağlanıyoruz (`https://1.1.1.1/dns-query`). Böylece
//! DoH sunucusunun adını çözmek için DNS gerekmiyor, kendi kendimizi
//! beklediğimiz bir döngüye girmiyoruz. İki sunucunun sertifikasında da IP
//! adresi yazılı, Windows doğrulamayı normal şekilde yapıyor.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use tracing::{debug, warn};

use crate::winhttp::Client;

/// (ad, adres). Sırayla deneniyor; en son çalışan öne alınıyor.
const SERVERS: &[(&str, &str)] = &[("Cloudflare", "1.1.1.1"), ("Google", "8.8.8.8")];
const TIMEOUT: Duration = Duration::from_millis(2500);
/// Hiçbir sunucuya ulaşılamazsa bu süre boyunca denemeyip hemen yedeğe düşüyoruz.
const BACKOFF: Duration = Duration::from_secs(30);
/// DNS cevabı UDP'de 64 KB'ı geçemiyor.
const MAX_ANSWER: usize = 65_000;
const DNS_HEADER_LEN: usize = 12;

type Clients = Arc<Vec<(&'static str, Client)>>;

pub struct Resolver {
    /// `reset` bunları yenisiyle değiştiriyor. Süren sorgular eski kopyayı
    /// (Arc) bitirene kadar tutuyor, sonra eski bağlantılar kapanıyor.
    clients: Mutex<Clients>,
    preferred: AtomicUsize,
    down_until: Mutex<Option<Instant>>,
}

fn connect() -> Result<Clients> {
    let v = SERVERS
        .iter()
        .map(|(name, ip)| Ok((*name, Client::new(ip, 443, TIMEOUT, false)?)))
        .collect::<Result<Vec<_>>>()?;
    Ok(Arc::new(v))
}

impl Resolver {
    pub fn new() -> Result<Resolver> {
        Ok(Resolver {
            clients: Mutex::new(connect()?),
            preferred: AtomicUsize::new(0),
            down_until: Mutex::new(None),
        })
    }

    /// Ağ değişti: eski HTTPS bağlantılarını bırakıp baştan başlıyoruz. Ağ
    /// yokken alınan hatalar yüzünden kurulan bekleme de siliniyor.
    pub fn reset(&self) {
        match connect() {
            Ok(c) => *self.clients.lock().unwrap_or_else(|e| e.into_inner()) = c,
            Err(e) => warn!("DoH istemcisi yenilenemedi: {e:#}"),
        }
        *self.down_until.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.preferred.store(0, Ordering::Relaxed);
    }

    /// Ham DNS sorgusunu (UDP yükü) sorar, aynı işlem kimliğiyle ham cevabı döndürür.
    pub fn query(&self, q: &[u8]) -> Result<Vec<u8>> {
        if q.len() < DNS_HEADER_LEN {
            bail!("DNS sorgusu çok kısa");
        }
        {
            let down = self.down_until.lock().unwrap_or_else(|e| e.into_inner());
            if down.is_some_and(|t| Instant::now() < t) {
                bail!("DoH sunucularına şu an ulaşılamıyor");
            }
        }
        // RFC 8484: önbelleğe uygun olsun diye işlem kimliği 0 gönderiliyor.
        let mut body = q.to_vec();
        body[0] = 0;
        body[1] = 0;

        let clients = Arc::clone(&self.clients.lock().unwrap_or_else(|e| e.into_inner()));
        let first = self.preferred.load(Ordering::Relaxed);
        let n = clients.len();
        let mut last_err = None;
        for i in 0..n {
            let idx = (first + i) % n;
            let (name, client) = &clients[idx];
            match ask(client, &body) {
                Ok(mut ans) => {
                    ans[0] = q[0];
                    ans[1] = q[1];
                    if idx != first {
                        debug!("doh: {name} kullanılıyor");
                        self.preferred.store(idx, Ordering::Relaxed);
                    }
                    return Ok(ans);
                }
                Err(e) => {
                    debug!("doh: {name}: {e:#}");
                    last_err = Some(e);
                }
            }
        }
        self.mark_down(&clients);
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("DoH sunucusu yok")))
    }

    /// `used` bağlantılarıyla sunuculara ulaşılamadı: bir süre denemeyelim.
    ///
    /// Bu arada ağ değişip `reset` çağrıldıysa hata eski ağa ait, yeni ağda
    /// DoH çalışıyor olabilir; o zaman bir şey yapmıyoruz. `clients` kilidini
    /// işin sonuna kadar tutuyoruz ki `reset` araya giremesin.
    fn mark_down(&self, used: &Clients) {
        let current = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if !Arc::ptr_eq(&current, used) {
            debug!("doh: hata eski ağdan kaldı, sayılmıyor");
            return;
        }
        warn!(
            "DoH sunucularına ulaşılamadı; {} sn boyunca yedek DNS kullanılacak",
            BACKOFF.as_secs()
        );
        *self.down_until.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now() + BACKOFF);
    }
}

fn ask(client: &Client, body: &[u8]) -> Result<Vec<u8>> {
    let (status, ans) = client.request(
        "POST",
        "/dns-query",
        "Content-Type: application/dns-message\r\nAccept: application/dns-message",
        body,
        MAX_ANSWER,
    )?;
    if status != 200 {
        bail!("HTTP {status}");
    }
    check_answer(&ans)?;
    Ok(ans)
}

/// Cevap gerçekten bir DNS cevabı mı (başlık var, QR biti açık)?
fn check_answer(ans: &[u8]) -> Result<()> {
    if ans.len() < DNS_HEADER_LEN {
        bail!("DNS cevabı çok kısa ({} bayt)", ans.len());
    }
    if ans[2] & 0x80 == 0 {
        bail!("DNS cevabı değil (QR biti kapalı)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answer_validation() {
        assert!(check_answer(&[0; 11]).is_err());
        let mut a = [0u8; 12];
        assert!(check_answer(&a).is_err(), "sorgu, cevap değil");
        a[2] = 0x81;
        assert!(check_answer(&a).is_ok());
    }

    #[test]
    fn stale_failure_does_not_disable_doh() {
        let r = Resolver::new().unwrap();
        let clients = || Arc::clone(&r.clients.lock().unwrap());
        let down = || r.down_until.lock().unwrap().is_some();
        // Sorgu eski ağda başladı, bitmeden ağ değişti.
        let old = clients();
        r.reset();
        r.mark_down(&old);
        assert!(!down());
        r.mark_down(&clients());
        assert!(down());
        r.reset();
        assert!(!down());
    }

    /// Gerçek ağda Cloudflare'e sorar. Yönetici izni gerekmez:
    /// `cargo test doh -- --ignored`
    #[test]
    #[ignore = "internet gerektirir"]
    fn live_query() {
        let r = Resolver::new().unwrap();
        let mut q = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        let a = r.query(&q).unwrap();
        assert_eq!(&a[..2], &[0xab, 0xcd], "işlem kimliği geri konmalı");
        assert!(a[2] & 0x80 != 0);
        let answers = u16::from_be_bytes([a[6], a[7]]);
        assert!(answers > 0, "cevap yok: {a:?}");
    }
}
