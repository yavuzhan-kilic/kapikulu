//! Windows için küçük yardımcılar: `wide` ve Windows'un kendi araçlarını
//! (ipconfig, schtasks) güvenli şekilde bulmak.
//!
//! `Command::new("ipconfig")` deseydik Rust programı önce exe'nin kendi
//! klasöründe arardı. Biz yönetici yetkisiyle çalıştığımız için oraya konmuş
//! sahte bir `ipconfig.exe` de yönetici olarak çalışırdı. O yüzden aracı her
//! zaman System32'den, tam yoluyla çağırıyoruz.

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

/// Win32 çağrılarına verilecek, null ile biten UTF-16 dize.
pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// System32 klasörü (ör. `C:\Windows\System32`). Ortam değişkenlerine
/// güvenmiyoruz, çünkü onları kullanıcı değiştirebilir.
pub fn system32() -> Option<PathBuf> {
    let mut buf = [0u16; 260];
    // SAFETY: tampon ve uzunluğu doğru veriliyor.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    (n > 0 && n < buf.len()).then(|| PathBuf::from(OsString::from_wide(&buf[..n])))
}

/// System32 içindeki bir aracın tam yolu.
pub fn path(exe: &str) -> Option<PathBuf> {
    system32().map(|d| d.join(exe))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_ends_with_null() {
        assert_eq!(wide("aı"), [0x61, 0x131, 0]);
        assert_eq!(wide(""), [0]);
    }

    #[test]
    fn finds_system_tools() {
        let p = path("ipconfig.exe").unwrap();
        assert!(p.is_absolute());
        assert!(p.exists(), "{}", p.display());
        assert!(path("schtasks.exe").unwrap().exists());
    }
}
