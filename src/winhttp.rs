//! Windows'un kendi HTTP istemcisi (WinHTTP) üzerine küçük, eşzamanlı bir
//! sarmalayıcı. TLS'i ve sertifika doğrulamasını Windows yapıyor, ek bir
//! kütüphaneye gerek kalmıyor. DoH ve güncelleme kontrolü bunu kullanıyor.

use std::ffi::c_void;
use std::time::Duration;

use anyhow::{Result, bail};
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_FLAG_SECURE,
    WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2, WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
    WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, WINHTTP_OPTION_SECURE_PROTOCOLS,
    WINHTTP_PROTOCOL_FLAG_HTTP2, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpSetOption, WinHttpSetTimeouts,
};

/// WinHTTP tutamacı; düşünce kapanıyor.
struct Handle(*mut c_void);

// SAFETY: WinHTTP oturum ve bağlantı tutamaçları birden çok thread'den aynı
// anda istek açmak için kullanılabiliyor. İstek tutamaçları ise tek bir
// fonksiyonun içinde açılıp kapanıyor.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: tutamacı biz açtık, bir kez kapatıyoruz.
            unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn last_error(what: &str) -> anyhow::Error {
    // SAFETY: düz Win32 çağrısı.
    let code = unsafe { GetLastError() };
    anyhow::anyhow!("{what} başarısız (WinHTTP hata kodu {code})")
}

fn handle(h: *mut c_void, what: &str) -> Result<Handle> {
    if h.is_null() {
        return Err(last_error(what));
    }
    Ok(Handle(h))
}

fn ok(r: i32, what: &str) -> Result<()> {
    if r == 0 {
        return Err(last_error(what));
    }
    Ok(())
}

/// Tek bir sunucuya (HTTPS) bağlanan istemci. Bağlantılar WinHTTP içinde
/// açık tutulup tekrar kullanılıyor.
pub struct Client {
    // Bırakma sırası önemli: önce bağlantı, sonra oturum kapanmalı.
    connect: Handle,
    _session: Handle,
}

impl Client {
    /// `use_proxy` açıksa Windows'un proxy ayarları kullanılır.
    pub fn new(host: &str, port: u16, timeout: Duration, use_proxy: bool) -> Result<Client> {
        let agent = wide(concat!("Kapikulu/", env!("CARGO_PKG_VERSION")));
        let access = if use_proxy {
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
        } else {
            WINHTTP_ACCESS_TYPE_NO_PROXY
        };
        // SAFETY: dizeler çağrı süresince yaşıyor; proxy parametreleri boş.
        let session = handle(
            unsafe {
                WinHttpOpen(
                    agent.as_ptr(),
                    access,
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                )
            },
            "WinHttpOpen",
        )?;
        // HTTP/2'yi aç. Asıl amaç TLS el sıkışmasında ALPN göndermek: bazı
        // ağların güvenlik duvarları ALPN'siz TLS bağlantılarını
        // kesiyor (curl'ün geçip WinHTTP'nin 12030 ile kesildiği görüldü).
        // Eski Windows'ta desteklenmiyorsa sorun değil, HTTP/1.1 kullanılır.
        let h2 = WINHTTP_PROTOCOL_FLAG_HTTP2;
        // SAFETY: geçerli oturum, değer ve boyutu doğru.
        unsafe {
            WinHttpSetOption(
                session.0,
                WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL,
                (&raw const h2).cast(),
                size_of::<u32>() as u32,
            )
        };
        // TLS 1.3'ü de aç. WinHTTP varsayılanda yalnızca 1.2'ye kadar gidiyor.
        // TLS 1.2'de sunucu sertifikası açık gittiği için bazı ağlar DoH
        // sunucularını sertifikadan tanıyıp kesiyor (curl --tls-max 1.2 de
        // kesildi, 1.3 geçti). 1.3'ü bilmeyen eski Windows'ta ayar reddedilir,
        // o zaman varsayılanla devam ediyoruz.
        let tls = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
        // SAFETY: geçerli oturum, değer ve boyutu doğru.
        unsafe {
            WinHttpSetOption(
                session.0,
                WINHTTP_OPTION_SECURE_PROTOCOLS,
                (&raw const tls).cast(),
                size_of::<u32>() as u32,
            )
        };
        let ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        // SAFETY: geçerli oturum tutamacı.
        ok(
            unsafe { WinHttpSetTimeouts(session.0, ms, ms, ms, ms) },
            "WinHttpSetTimeouts",
        )?;
        let h = wide(host);
        // SAFETY: geçerli oturum, null ile biten ad.
        let connect = handle(
            unsafe { WinHttpConnect(session.0, h.as_ptr(), port, 0) },
            "WinHttpConnect",
        )?;
        Ok(Client {
            connect,
            _session: session,
        })
    }

    /// HTTPS isteği gönderir, durum kodunu ve gövdeyi döndürür. `headers`
    /// "Ad: değer" satırları ("\r\n" ile ayrılmış). Gövde `max` baytı
    /// geçerse hata verir.
    pub fn request(
        &self,
        method: &str,
        path: &str,
        headers: &str,
        body: &[u8],
        max: usize,
    ) -> Result<(u16, Vec<u8>)> {
        let (m, p) = (wide(method), wide(path));
        // SAFETY: geçerli bağlantı tutamacı; dizeler çağrı süresince yaşıyor.
        let req = handle(
            unsafe {
                WinHttpOpenRequest(
                    self.connect.0,
                    m.as_ptr(),
                    p.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    WINHTTP_FLAG_SECURE,
                )
            },
            "WinHttpOpenRequest",
        )?;
        let h = wide(headers);
        let (hp, hl) = if headers.is_empty() {
            (std::ptr::null(), 0)
        } else {
            (h.as_ptr(), u32::MAX) // null ile biten dize
        };
        let blen = u32::try_from(body.len())?;
        let bp = if body.is_empty() {
            std::ptr::null()
        } else {
            body.as_ptr().cast()
        };
        // SAFETY: tampon ve uzunluklar doğru; istek eşzamanlı.
        ok(
            unsafe { WinHttpSendRequest(req.0, hp, hl, bp, blen, blen, 0) },
            "istek gönderilemedi",
        )?;
        // SAFETY: geçerli istek tutamacı.
        ok(
            unsafe { WinHttpReceiveResponse(req.0, std::ptr::null_mut()) },
            "cevap alınamadı",
        )?;

        let mut status: u32 = 0;
        let mut len = size_of::<u32>() as u32;
        // SAFETY: durum kodu sayı olarak 4 baytlık tampona yazılıyor.
        ok(
            unsafe {
                WinHttpQueryHeaders(
                    req.0,
                    WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                    std::ptr::null(),
                    (&raw mut status).cast(),
                    &mut len,
                    std::ptr::null_mut(),
                )
            },
            "durum kodu okunamadı",
        )?;

        let mut out = Vec::new();
        loop {
            let mut avail: u32 = 0;
            // SAFETY: geçerli istek tutamacı.
            ok(
                unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) },
                "cevap okunamadı",
            )?;
            if avail == 0 {
                break;
            }
            let start = out.len();
            if start + avail as usize > max {
                bail!("cevap çok büyük (en fazla {max} bayt)");
            }
            out.resize(start + avail as usize, 0);
            let mut read: u32 = 0;
            // SAFETY: tamponda `avail` bayt yer var.
            ok(
                unsafe {
                    WinHttpReadData(req.0, out[start..].as_mut_ptr().cast(), avail, &mut read)
                },
                "cevap okunamadı",
            )?;
            out.truncate(start + read as usize);
            if read == 0 {
                break;
            }
        }
        Ok((u16::try_from(status).unwrap_or(0), out))
    }
}
