//! Günlük ayarı: konsola ya da (servis ve tepsi için) dosyaya yazar.

use std::fs::File;
use std::path::Path;
use std::sync::Mutex;

use tracing::Level;

fn level(verbose: bool) -> Level {
    if verbose { Level::DEBUG } else { Level::INFO }
}

pub fn init_console(verbose: bool) {
    let _ = tracing_subscriber::fmt()
        .with_max_level(level(verbose))
        .with_target(false)
        .with_ansi(enable_ansi())
        .with_writer(std::io::stderr)
        .try_init();
}

/// Eski konsollar (Windows PowerShell 5, conhost) ANSI renk kodlarını anlamıyor
/// ve ekrana `←[2m` gibi çöpler basıyor. Önce sanal terminal modunu açmayı
/// deniyoruz, olmazsa renkleri kapatıyoruz.
#[cfg(windows)]
fn enable_ansi() -> bool {
    use windows_sys::Win32::System::Console::{
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_ERROR_HANDLE,
        SetConsoleMode,
    };
    // SAFETY: düz Win32 çağrıları, geçersiz tutamaçta 0 dönüyorlar.
    unsafe {
        let h = GetStdHandle(STD_ERROR_HANDLE);
        let mut mode = 0;
        if GetConsoleMode(h, &mut mode) == 0 {
            return false; // konsol değil, dosyaya yönlendirilmiş
        }
        mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0
            || SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

/// Terminale yazıyorsak renkli; systemd günlüğüne (journald) ya da dosyaya
/// yönlendirilmişse renk kodları çöp olarak görünmesin.
#[cfg(not(windows))]
fn enable_ansi() -> bool {
    use std::io::IsTerminal;
    std::io::stderr().is_terminal()
}

/// Servis ve tepsi modunda konsol yok. Günlük bir dosyaya gidiyor. Her açılışta
/// yeni dosya başlıyor ama bir öncekini `.old.log` olarak saklıyoruz: sorun
/// açılışta çıkıp kullanıcı programı yeniden başlatınca ilgili kayıt
/// kaybolmasın.
pub fn init_file(path: &Path, verbose: bool) -> std::io::Result<()> {
    if path.exists() {
        let _ = std::fs::rename(path, path.with_extension("old.log"));
    }
    let f = File::create(path)?;
    let _ = tracing_subscriber::fmt()
        .with_max_level(level(verbose))
        .with_target(false)
        .with_ansi(false)
        .with_writer(Mutex::new(f))
        .try_init();
    Ok(())
}
