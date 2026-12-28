//! Bilgisayara kurma ve kaldırma: dosyaları `C:\Program Files\Kapikulu`
//! klasörüne kopyalar, kısayolları ve "Uygulamalar" kaydını oluşturur.
//!
//! Neden Program Files? Kapıkulu yönetici yetkisiyle (servis olarak SYSTEM
//! yetkisiyle) çalışıyor. Exe, kullanıcının yazabildiği bir klasörde dursaydı
//! yönetici olmayan bir zararlı program onu değiştirip bir sonraki açılışta
//! yönetici yetkisi kazanabilirdi. Program Files'a sadece yöneticiler yazabiliyor.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE,
    REG_SZ, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW,
    RegGetValueW, RegSetValueExW,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramFiles, FOLDERID_PublicDesktop, SHGetKnownFolderPath,
};
use windows_sys::core::GUID;

use crate::systool::wide;

/// Kurulum klasörünün adı (Program Files altında).
pub const DIR_NAME: &str = "Kapikulu";
/// Kopyalanan dosyalar: (ad, zorunlu mu).
pub const FILES: &[(&str, bool)] = &[
    ("kapikulu-tray.exe", true),
    ("kapikulu.exe", false),
    ("WinDivert.dll", true),
    ("WinDivert64.sys", true),
    ("BENIOKU.txt", false),
    ("WinDivert-LISANS.txt", false),
];
const UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Kapikulu";
const SHORTCUT_NAME: &str = "Kapıkulu.lnk";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Windows'un bilinen bir klasörünün yolu. Ortam değişkenine değil Windows'un
/// kendisine soruyoruz.
fn known_folder(id: &GUID) -> Option<PathBuf> {
    let mut p: *mut u16 = std::ptr::null_mut();
    // SAFETY: Windows'un ayırdığı dizeyi okuyup CoTaskMemFree ile bırakıyoruz.
    unsafe {
        let hr = SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p);
        if hr < 0 || p.is_null() {
            if !p.is_null() {
                CoTaskMemFree(p.cast());
            }
            return None;
        }
        let len = (0..).take_while(|&i| *p.add(i) != 0).count();
        let s = OsString::from_wide(std::slice::from_raw_parts(p, len));
        CoTaskMemFree(p.cast());
        Some(PathBuf::from(s))
    }
}

/// `C:\Program Files`.
pub fn program_files() -> Option<PathBuf> {
    known_folder(&FOLDERID_ProgramFiles)
}

/// Ortak masaüstünde Kapıkulu kısayolu var mı?
pub fn desktop_shortcut_exists() -> bool {
    known_folder(&FOLDERID_PublicDesktop).is_some_and(|d| d.join(SHORTCUT_NAME).exists())
}

pub fn install_dir() -> Option<PathBuf> {
    program_files().map(|p| p.join(DIR_NAME))
}

pub fn installed_exe() -> Option<PathBuf> {
    install_dir().map(|d| d.join("kapikulu-tray.exe"))
}

pub(crate) fn norm(p: &Path) -> String {
    // canonicalize "\\?\" önekli yol döndürüyor; karşılaştırma için atıyoruz.
    let c = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let s = c.to_string_lossy().to_lowercase();
    s.strip_prefix(r"\\?\")
        .unwrap_or(&s)
        .trim_end_matches('\\')
        .to_string()
}

/// `path` korumalı bir yerde mi, yani Program Files'ın altında mı?
pub fn is_protected(path: &Path) -> bool {
    let Some(pf) = program_files() else {
        return false;
    };
    let (p, pf) = (norm(path), norm(&pf));
    p.starts_with(&(pf + "\\"))
}

/// Bir komut satırının başındaki exe yolunu ayırır. Yol tırnaklıysa tırnak
/// içini, değilse ilk boşluğa kadarını alır.
pub fn command_exe(cmd: &str) -> PathBuf {
    let cmd = cmd.trim();
    let exe = match cmd.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or(rest),
        None => cmd.split_whitespace().next().unwrap_or(cmd),
    };
    PathBuf::from(exe)
}

/// Şu an çalışan exe, kurulu kopya mı?
pub fn running_installed() -> bool {
    let (Ok(cur), Some(dir)) = (std::env::current_exe(), install_dir()) else {
        return false;
    };
    cur.parent().is_some_and(|p| norm(p) == norm(&dir))
}

/// Kurulu sürüm ("Uygulamalar" kaydından). Kurulu değilse `None`.
pub fn installed_version() -> Option<String> {
    if !installed_exe().is_some_and(|p| p.exists()) {
        return None;
    }
    let (key, val) = (wide(UNINSTALL_KEY), wide("DisplayVersion"));
    let mut buf = [0u16; 64];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: tampon ve boyutu doğru veriliyor.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            val.as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if r != ERROR_SUCCESS {
        return Some("?".into());
    }
    let n = (size as usize / 2).saturating_sub(1).min(buf.len());
    Some(String::from_utf16_lossy(&buf[..n]))
}

/// Dosya kilitliyse (program yeni kapandıysa bir süre öyle kalabiliyor) kaç kez,
/// yarım saniye arayla denensin.
const LOCK_TRIES: u32 = if cfg!(test) { 1 } else { 20 };

fn retry(what: &str, mut f: impl FnMut() -> std::io::Result<()>) -> std::io::Result<()> {
    let mut tries = 0;
    loop {
        match f() {
            Err(e) if tries < LOCK_TRIES => {
                tries += 1;
                tracing::debug!("{what} yazılamadı ({e}), tekrar denenecek");
                std::thread::sleep(Duration::from_millis(500));
            }
            r => return r,
        }
    }
}

/// Dosya yazmaya açılabiliyor mu? Çalışan bir exe açılamıyor. Dosya henüz
/// yoksa sorun yok.
fn check_writable(p: &Path) -> std::io::Result<()> {
    match std::fs::OpenOptions::new().write(true).open(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Dosyaları `src_dir`'den kurulum klasörüne kopyalar, içeriği zaten aynı
/// olanları atlar. Yazmaya başlamadan önce hepsinin yazılabildiğine bakıyoruz:
/// biri kilitliyse hiçbirine dokunmadan duruyoruz, yeni ve eski dosyalar
/// karışmıyor. `progress` her dosyadan önce (sıra, toplam, ad) ile çağrılıyor.
pub fn copy_files(
    src_dir: &Path,
    dest: &Path,
    progress: &mut dyn FnMut(usize, usize, &str),
) -> Result<u64> {
    std::fs::create_dir_all(dest).with_context(|| format!("{} oluşturulamadı", dest.display()))?;
    let mut total = 0;
    let mut changed = Vec::new();
    for (name, required) in FILES {
        let src = src_dir.join(name);
        if !src.exists() {
            if *required {
                bail!(
                    "{name} bulunamadı. Zip'teki bütün dosyaları aynı klasöre çıkardığınızdan emin olun."
                );
            }
            continue;
        }
        let dst = dest.join(name);
        let data = std::fs::read(&src).with_context(|| format!("{name} okunamadı"))?;
        total += data.len() as u64;
        if !std::fs::read(&dst).is_ok_and(|old| old == data) {
            changed.push((name, dst, data));
        }
    }
    for (name, dst, _) in &changed {
        retry(name, || check_writable(dst)).with_context(|| {
            format!(
                "{name} kullanımda. Çalışan Kapıkulu'yu (komut satırı dahil) kapatıp tekrar deneyin"
            )
        })?;
    }
    for (i, (name, dst, data)) in changed.iter().enumerate() {
        progress(i, changed.len(), name);
        retry(name, || std::fs::write(dst, data))
            .with_context(|| format!("{name} kopyalanamadı"))?;
    }
    Ok(total)
}

fn set_sz(key: HKEY, name: &str, value: &str) {
    let (n, v) = (wide(name), wide(value));
    // SAFETY: anahtar açık, veri null ile biten UTF-16.
    unsafe {
        RegSetValueExW(
            key,
            n.as_ptr(),
            0,
            REG_SZ,
            v.as_ptr().cast(),
            (v.len() * 2) as u32,
        );
    }
}

fn set_dword(key: HKEY, name: &str, value: u32) {
    let n = wide(name);
    let v = value.to_le_bytes();
    // SAFETY: anahtar açık, veri 4 bayt.
    unsafe {
        RegSetValueExW(key, n.as_ptr(), 0, REG_DWORD, v.as_ptr(), 4);
    }
}

/// Windows Ayarları → Uygulamalar listesine kaydeder.
pub fn register(dir: &Path, size_bytes: u64) -> Result<()> {
    let exe = dir.join("kapikulu-tray.exe");
    let exe_q = format!("\"{}\"", exe.display());
    let k = wide(UNINSTALL_KEY);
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
        bail!("kayıt defterine yazılamadı (hata {r})");
    }
    set_sz(key, "DisplayName", "Kapıkulu");
    set_sz(key, "DisplayVersion", env!("CARGO_PKG_VERSION"));
    set_sz(key, "Publisher", "Yavuzhan Kılıç");
    set_sz(key, "DisplayIcon", &format!("{},0", exe.display()));
    set_sz(key, "InstallLocation", &dir.display().to_string());
    set_sz(key, "UninstallString", &format!("{exe_q} --uninstall"));
    set_sz(
        key,
        "QuietUninstallString",
        &format!("{exe_q} --uninstall --yes --quiet"),
    );
    set_dword(key, "NoModify", 1);
    set_dword(key, "NoRepair", 1);
    set_dword(key, "EstimatedSize", (size_bytes / 1024) as u32);
    // SAFETY: anahtarı biz açtık.
    unsafe { RegCloseKey(key) };
    Ok(())
}

pub fn unregister() {
    let k = wide(UNINSTALL_KEY);
    // SAFETY: düz Win32 çağrısı; anahtar yoksa hata döner, sorun değil.
    unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, k.as_ptr()) };
}

/// PowerShell betiğini penceresiz çalıştırır. Betik `-EncodedCommand` ile
/// gidiyor, böylece yollardaki boşluk ya da tırnaklar sorun çıkarmıyor.
fn powershell(script: &str, wait: bool) -> Result<()> {
    let ps = crate::systool::path(r"WindowsPowerShell\v1.0\powershell.exe")
        .context("PowerShell bulunamadı")?;
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut cmd = Command::new(ps);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
    ])
    .arg("-EncodedCommand")
    .arg(base64(&bytes))
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .creation_flags(CREATE_NO_WINDOW);
    if let Some(sys) = crate::systool::system32() {
        cmd.current_dir(sys);
    }
    if wait {
        let st = cmd.status().context("PowerShell çalıştırılamadı")?;
        if !st.success() {
            bail!("PowerShell betiği başarısız oldu ({st})");
        }
    } else {
        cmd.spawn().context("PowerShell çalıştırılamadı")?;
    }
    Ok(())
}

/// PowerShell'de tek tırnaklı dize.
fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

const PROGRAMS_PS: &str = "[Environment]::GetFolderPath('CommonPrograms')";
const DESKTOP_PS: &str = "[Environment]::GetFolderPath('CommonDesktopDirectory')";

fn shortcut_dirs_ps() -> String {
    format!("@({PROGRAMS_PS}, {DESKTOP_PS})")
}

/// Başlat menüsüne (tüm kullanıcılar için) kısayol koyar. `desktop` ise
/// masaüstüne de koyar, değilse masaüstünde eskiden kalan kısayolu siler.
pub fn create_shortcuts(dir: &Path, desktop: bool) -> Result<()> {
    let exe = dir.join("kapikulu-tray.exe");
    let name = ps_quote(SHORTCUT_NAME);
    let dirs = if desktop {
        shortcut_dirs_ps()
    } else {
        format!("@({PROGRAMS_PS})")
    };
    let cleanup = if desktop {
        String::new()
    } else {
        format!(
            "Remove-Item -LiteralPath (Join-Path {DESKTOP_PS} {name}) -Force -ErrorAction SilentlyContinue\n"
        )
    };
    let script = format!(
        "$ErrorActionPreference = 'Stop'\n\
         $sh = New-Object -ComObject WScript.Shell\n\
         foreach ($d in {dirs}) {{\n\
           $l = $sh.CreateShortcut((Join-Path $d {name}))\n\
           $l.TargetPath = {exe}\n\
           $l.WorkingDirectory = {dir}\n\
           $l.Description = 'Kapıkulu DPI atlatma'\n\
           $l.Save()\n\
         }}\n\
         {cleanup}",
        exe = ps_quote(&exe.display().to_string()),
        dir = ps_quote(&dir.display().to_string()),
    );
    powershell(&script, true).context("kısayollar oluşturulamadı")
}

pub fn remove_shortcuts() {
    let script = format!(
        "foreach ($d in {dirs}) {{ Remove-Item -LiteralPath (Join-Path $d {name}) -Force -ErrorAction SilentlyContinue }}",
        dirs = shortcut_dirs_ps(),
        name = ps_quote(SHORTCUT_NAME),
    );
    let _ = powershell(&script, true);
}

/// Kurulum klasörünü siler. Çalışan exe kendini silemediği için silme işini
/// arka planda bir PowerShell'e bırakıyoruz: biz kapandıktan sonra birkaç
/// saniye deneyip klasörü kaldırıyor.
pub fn delete_dir_later(dir: &Path) -> Result<()> {
    let d = ps_quote(&dir.display().to_string());
    let script = format!(
        "for ($i = 0; $i -lt 30; $i++) {{\n\
           Start-Sleep -Seconds 1\n\
           Remove-Item -LiteralPath {d} -Recurse -Force -ErrorAction SilentlyContinue\n\
           if (-not (Test-Path -LiteralPath {d})) {{ break }}\n\
         }}"
    );
    powershell(&script, false)
}

/// Standart base64 (PowerShell `-EncodedCommand` için).
fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }

    #[test]
    fn powershell_runs_encoded_script() {
        // Yolda tırnak, boşluk ve Türkçe karakter: kodlama uçtan uca doğru mu?
        let dir = std::env::temp_dir().join(format!("kapıkulu test'{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("çıktı.txt");
        let script = format!(
            "Set-Content -LiteralPath {} -Value 'tamam' -Encoding ASCII",
            ps_quote(&file.display().to_string())
        );
        powershell(&script, true).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap().trim(), "tamam");
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(powershell("exit 3", true).is_err());
    }

    #[test]
    fn locked_file_stops_copy_before_anything_changes() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!("kapikulu-kopya-{}", std::process::id()));
        let (src, dst) = (dir.join("yeni"), dir.join("eski"));
        let _ = std::fs::remove_dir_all(&dir);
        for d in [&src, &dst] {
            std::fs::create_dir_all(d).unwrap();
            for (name, _) in FILES {
                std::fs::write(d.join(name), d.display().to_string()).unwrap();
            }
        }
        let read = |name: &str| std::fs::read_to_string(dst.join(name)).unwrap();
        // Servis kapikulu.exe'yi kullanıyor: başka hiçbir dosya değişmemeli.
        let locked = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1) // sadece okumaya izin (FILE_SHARE_READ)
            .open(dst.join("kapikulu.exe"))
            .unwrap();
        let e = copy_files(&src, &dst, &mut |_, _, _| {}).unwrap_err();
        assert!(
            format!("{e:#}").contains("kapikulu.exe kullanımda"),
            "{e:#}"
        );
        assert_eq!(read("kapikulu-tray.exe"), dst.display().to_string());
        drop(locked);
        copy_files(&src, &dst, &mut |_, _, _| {}).unwrap();
        for (name, _) in FILES {
            assert_eq!(read(name), src.display().to_string());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ps_quote_escapes() {
        assert_eq!(ps_quote(r"C:\Ali'nin\x"), r"'C:\Ali''nin\x'");
    }

    #[test]
    fn command_exe_splits_path() {
        assert_eq!(
            command_exe(r#""C:\Users\a b\k.exe" service run -v"#),
            PathBuf::from(r"C:\Users\a b\k.exe")
        );
        assert_eq!(
            command_exe(r"C:\x\k.exe service run"),
            PathBuf::from(r"C:\x\k.exe")
        );
        assert_eq!(command_exe(r#" "C:\k.exe" "#), PathBuf::from(r"C:\k.exe"));
    }

    #[test]
    fn protected_paths() {
        let pf = program_files().unwrap();
        assert!(is_protected(&pf.join("Kapikulu").join("kapikulu.exe")));
        assert!(!is_protected(&pf));
        assert!(!is_protected(Path::new(r"C:\Users\x\Downloads\Kapikulu")));
        // "Program Files2" gibi benzer adlı bir klasör sayılmamalı
        let mut fake = pf.clone().into_os_string();
        fake.push("2");
        assert!(!is_protected(&PathBuf::from(fake).join("a.exe")));
        assert!(install_dir().unwrap().ends_with(DIR_NAME));
    }
}
