//! Bilgisayarda aynı anda tek motor çalışsın diye kilit.
//!
//! Tepsi uygulaması, servis ve komut satırı aynı anda çalışırsa her paket iki
//! kez işleniyor. Motor çalıştığı sürece adı belli bir mutex'i açık tutuyor;
//! program çökse bile Windows onu kendiliğinden kapatıyor.

use anyhow::{Result, bail};
use tracing::warn;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HANDLE,
};
use windows_sys::Win32::System::Threading::CreateMutexW;

use crate::systool::wide;

/// `Global\`: servis başka bir oturumda çalışıyor, onu da görmemiz lazım.
const NAME: &str = r"Global\KapikuluMotor";

/// Motor çalışırken tutulan kilit; bırakılınca açılıyor.
pub struct EngineLock(HANDLE);

// SAFETY: tutamacı sadece Drop'ta, bir kez kapatıyoruz; hangi thread olduğu önemsiz.
unsafe impl Send for EngineLock {}

impl EngineLock {
    /// Kilidi alır. Başka bir Kapıkulu çalışıyorsa hata döner.
    pub fn acquire() -> Result<EngineLock> {
        Self::acquire_named(NAME)
    }

    fn acquire_named(name: &str) -> Result<EngineLock> {
        let w = wide(name);
        // SAFETY: ad null ile bitiyor; GetLastError hemen ardından okunuyor.
        let (h, code) = unsafe {
            let h = CreateMutexW(std::ptr::null(), 0, w.as_ptr());
            (h, GetLastError())
        };
        // Servisin (SYSTEM) açtığı mutex'e yönetici bile erişemiyor; "erişim
        // reddedildi" de çalışan biri var demek.
        let busy = if h.is_null() {
            code == ERROR_ACCESS_DENIED
        } else {
            code == ERROR_ALREADY_EXISTS
        };
        let lock = EngineLock(h);
        if busy {
            bail!(
                "Kapıkulu zaten çalışıyor (tepsi uygulaması, servis ya da komut satırı). \
                 İkisi birden çalışırsa paketler iki kez işlenir. Önce çalışanı kapatın; \
                 servisi durdurmak için: kapikulu.exe service stop"
            );
        }
        if h.is_null() {
            // Kilit olmadan da çalışır; bu yüzden interneti kesmeye değmez.
            warn!("motor kilidi oluşturulamadı (hata {code})");
        }
        Ok(lock)
    }
}

impl Drop for EngineLock {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: tutamacı biz açtık, bir kez kapatıyoruz.
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_engine_at_a_time() {
        let name = format!(r"Local\KapikuluTest{}", std::process::id());
        let first = EngineLock::acquire_named(&name).unwrap();
        assert!(EngineLock::acquire_named(&name).is_err());
        // Başarısız deneme çalışanın kilidini bozmamalı.
        assert!(EngineLock::acquire_named(&name).is_err());
        drop(first);
        assert!(EngineLock::acquire_named(&name).is_ok());
    }
}
