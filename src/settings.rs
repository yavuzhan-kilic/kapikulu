//! Kalıcı ayarlar: `HKLM\SOFTWARE\Kapikulu`.
//!
//! Neden HKLM? Kapıkulu yönetici yetkisiyle çalışıyor. Ayarları herkesin
//! yazabildiği bir yerde tutsaydık, yönetici olmayan bir program yönetici
//! yetkisiyle çalışan bir sürecin ayarlarını değiştirebilirdi. HKLM'ye sadece
//! yöneticiler yazabiliyor.

use anyhow::{Result, bail};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
    RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW,
    RegGetValueW, RegSetValueExW,
};

use crate::config::PresetName;

const KEY: &str = r"SOFTWARE\Kapikulu";
const PROFILE: &str = "Profil";
const HOTSPOT: &str = "Hotspot";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn get_string(name: &str) -> Option<String> {
    let (k, v) = (wide(KEY), wide(name));
    let mut buf = [0u16; 128];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: tampon ve boyutu doğru veriliyor.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            k.as_ptr(),
            v.as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if r != ERROR_SUCCESS {
        return None;
    }
    let n = (size as usize / 2).saturating_sub(1).min(buf.len());
    Some(String::from_utf16_lossy(&buf[..n]))
}

fn set_string(name: &str, value: &str) -> Result<()> {
    let k = wide(KEY);
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: çıktı tutamacı yerel değişkene yazılıyor, sonra kapatılıyor.
    let r = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            k.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_WOW64_64KEY,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        )
    };
    if r != ERROR_SUCCESS {
        bail!("ayar kaydedilemedi (kayıt defteri hatası {r})");
    }
    let (n, v) = (wide(name), wide(value));
    // SAFETY: anahtar açık, veri null ile biten UTF-16.
    let r = unsafe {
        RegSetValueExW(
            key,
            n.as_ptr(),
            0,
            REG_SZ,
            v.as_ptr().cast(),
            (v.len() * 2) as u32,
        )
    };
    // SAFETY: anahtarı biz açtık.
    unsafe { RegCloseKey(key) };
    if r != ERROR_SUCCESS {
        bail!("ayar kaydedilemedi (kayıt defteri hatası {r})");
    }
    Ok(())
}

/// Kaydedilmiş profil. Hiç seçilmemişse ya da tanınmayan bir değerse `None`.
pub fn profile() -> Option<PresetName> {
    get_string(PROFILE).and_then(|s| PresetName::from_key(&s))
}

pub fn set_profile(p: PresetName) -> Result<()> {
    set_string(PROFILE, p.key())
}

/// Hotspot modu açık mı? Hiç seçilmemişse kapalı.
pub fn hotspot() -> bool {
    get_string(HOTSPOT).as_deref() == Some("1")
}

pub fn set_hotspot(on: bool) -> Result<()> {
    set_string(HOTSPOT, if on { "1" } else { "0" })
}

/// Kaldırırken bütün ayarları siler.
pub fn remove_all() {
    let k = wide(KEY);
    // SAFETY: düz Win32 çağrısı; anahtar yoksa hata döner, sorun değil.
    unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, k.as_ptr()) };
}
