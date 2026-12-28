//! Kurulum, güncelleme ve kaldırma pencereleri (tepsi uygulaması için).
//!
//! Akış:
//! - Zip'ten açılan exe'ye çift tıklanınca kurulmak isteyip istemediğini sorar.
//!   Kurulursa dosyaları Program Files'a kopyalar, kurulu kopyayı başlatır.
//! - Zaten kuruluysa güncellemeyi ya da kurulu olanı açmayı önerir.
//! - `--uninstall` (Ayarlar → Uygulamalar → Kaldır buradan geçer) her şeyi siler.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tracing::{info, warn};
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Threading::OpenMutexW;
use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW, WM_CLOSE};

use super::{Answer, CLASS_NAME, MUTEX_NAME, ask, autostart, message_box, wide};
use crate::install;

const SYNCHRONIZE: u32 = 0x0010_0000;

/// Çalışan bir tepsi uygulaması varsa kapanmasını ister ve tamamen kapanana
/// kadar (en fazla 15 sn) bekler. Exe dosyası ancak program kapanınca
/// üzerine yazılabiliyor.
pub fn close_running_instance() {
    let class = wide(CLASS_NAME);
    let mutex = wide(MUTEX_NAME);
    // SAFETY: düz Win32 çağrıları; tutamaçlar hemen kapatılıyor.
    unsafe {
        let hwnd = FindWindowW(class.as_ptr(), std::ptr::null());
        if !hwnd.is_null() {
            info!("çalışan Kapıkulu kapatılıyor");
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(15) {
            let h = OpenMutexW(SYNCHRONIZE, 0, mutex.as_ptr());
            if h.is_null() {
                return; // kimse çalışmıyor
            }
            CloseHandle(h);
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    warn!("çalışan Kapıkulu 15 saniyede kapanmadı");
}

/// Eski sürümlerden kalmış, kullanıcının yazabildiği bir klasördeki exe'yi
/// yönetici ya da SYSTEM yetkisiyle başlatan görev ve servisi siler.
///
/// 0.1.0 "Windows ile başlat"ı ve servisi exe nerede duruyorsa oradan
/// kuruyordu (örneğin İndirilenler). O klasöre yönetici olmayan bir program da
/// yazabildiği için, exe'yi değiştiren bir zararlı bir sonraki açılışta UAC
/// sormadan yönetici olurdu. Yeni sürüm bunları sadece Program Files için
/// kuruyor; eskilerden kalanları burada temizliyoruz.
pub fn remove_unsafe_leftovers() {
    let mut removed = Vec::new();
    if let Some(exe) = autostart::target()
        && !install::is_protected(&exe)
    {
        warn!(
            "güvensiz yerdeki otomatik başlatma görevi siliniyor: {}",
            exe.display()
        );
        match autostart::disable() {
            Ok(()) => removed.push(format!("• Otomatik başlatma görevi ({})", exe.display())),
            Err(e) => warn!("görev silinemedi: {e:#}"),
        }
    }
    if let Some(exe) = crate::service::installed_exe()
        && !install::is_protected(&exe)
    {
        warn!("güvensiz yerdeki servis kaldırılıyor: {}", exe.display());
        crate::service::remove_if_installed();
        if crate::service::installed_exe().is_none() {
            removed.push(format!("• Kapıkulu servisi ({})", exe.display()));
        }
    }
    if !removed.is_empty() {
        message_box(
            &format!(
                "Eski bir Kapıkulu sürümünden kalan şu ayarlar güvenlik nedeniyle kaldırıldı:\n\n{}\n\n\
                 Bu ayarlar, programı herkesin değiştirebileceği bir klasörden yönetici \
                 yetkisiyle başlatıyordu. Kapıkulu'yu kurup \"Windows ile başlat\"ı \
                 menüden yeniden açabilirsiniz.",
                removed.join("\n")
            ),
            false,
        );
    }
}

fn launch(exe: &Path) -> Result<()> {
    let mut cmd = Command::new(exe);
    if let Some(dir) = exe.parent() {
        cmd.current_dir(dir);
    }
    cmd.spawn().context("Kapıkulu başlatılamadı")?;
    Ok(())
}

/// Kurulumda kullanıcının seçtikleri.
#[derive(Debug, Clone, Copy)]
pub struct InstallOpts {
    pub desktop: bool,
    pub autostart: bool,
}

/// Kurulumun bütün adımları. `progress(yüzde, durum, ayrıntı)` ile ilerlemeyi
/// bildirir ve kurulu exe'nin yolunu döndürür. Başka bir thread'den de
/// çağrılabilir (sihirbaz öyle yapıyor).
pub fn install_steps(
    opts: &InstallOpts,
    progress: &mut dyn FnMut(u32, &str, &str),
) -> Result<PathBuf> {
    let src = std::env::current_exe().context("exe yolu bulunamadı")?;
    let src_dir = src.parent().context("exe klasörü bulunamadı")?;
    let dir = install::install_dir().context("Program Files bulunamadı")?;
    let exe = dir.join("kapikulu-tray.exe");

    progress(5, "Çalışan Kapıkulu kapatılıyor...", "");
    close_running_instance();

    let size = if install::running_installed() {
        0
    } else {
        let _paused = crate::service::pause_for_update()?;
        install::copy_files(src_dir, &dir, &mut |i, n, name| {
            let pct = 10 + (60 * i / n.max(1)) as u32;
            progress(pct, "Dosyalar kopyalanıyor...", name);
        })?
    };

    progress(72, "Uygulamalar listesine kaydediliyor...", "");
    install::register(&dir, size)?;

    progress(80, "Kısayollar oluşturuluyor...", "");
    if let Err(e) = install::create_shortcuts(&dir, opts.desktop) {
        // Kısayol olmadan da çalışır; kurulumu yarıda bırakmıyoruz.
        warn!("{e:#}");
    }

    progress(92, "Otomatik başlatma ayarlanıyor...", "");
    if opts.autostart {
        autostart::enable(&exe, &[])?;
    } else if autostart::is_enabled() {
        let _ = autostart::disable();
    }

    progress(100, "Tamamlandı.", "");
    info!("kuruldu: {}", dir.display());
    Ok(exe)
}

/// Kurulum sihirbazını açar ve sonucuna göre davranır. Sihirbaz açılamazsa
/// eski soru kutularına düşer. `true` dönerse kurmadan (taşınabilir olarak)
/// çalışmaya devam edilir.
pub fn offer_install() -> Result<bool> {
    run_wizard(true)
}

/// Tepsi menüsündeki "Bilgisayara kur..." (`--install`) için.
pub fn install_command() -> Result<()> {
    run_wizard(false).map(|_| ())
}

fn run_wizard(allow_portable: bool) -> Result<bool> {
    let installed = install::installed_version();
    let Some(outcome) = super::wizard::run(installed, allow_portable) else {
        return if allow_portable {
            offer_install_basic()
        } else {
            install_flow_basic(true).map(|()| false)
        };
    };
    match outcome {
        super::wizard::Outcome::Installed { launch: true }
        | super::wizard::Outcome::OpenInstalled => {
            launch(&install::installed_exe().context("kurulum yolu bulunamadı")?)?;
            Ok(false)
        }
        super::wizard::Outcome::Installed { launch: false } | super::wizard::Outcome::Cancelled => {
            Ok(false)
        }
        super::wizard::Outcome::Portable => Ok(true),
    }
}

/// Sihirbaz açılamazsa kullanılan basit (soru kutulu) kurulum.
fn offer_install_basic() -> Result<bool> {
    let cur = env!("CARGO_PKG_VERSION");
    if let Some(v) = install::installed_version() {
        let ans = ask(
            &format!(
                "Kapıkulu bu bilgisayarda zaten kurulu (sürüm {v}).\n\n\
                 Bu dosyadaki sürümle ({cur}) güncellensin mi?\n\n\
                 Evet: güncelle\nHayır: kurulu olanı aç\nİptal: çık"
            ),
            true,
        );
        match ans {
            Answer::Yes => install_flow_basic(false)?,
            Answer::No => launch(&install::installed_exe().context("kurulum yolu bulunamadı")?)?,
            Answer::Cancel => {}
        }
        return Ok(false);
    }
    let dir = install::install_dir().context("Program Files bulunamadı")?;
    let ans = ask(
        &format!(
            "Kapıkulu bu bilgisayara kurulsun mu?\n\n\
             Program {} klasörüne kurulur, Başlat menüsüne ve masaüstüne kısayol eklenir. \
             İstediğiniz zaman Ayarlar → Uygulamalar bölümünden kaldırabilirsiniz.\n\n\
             Evet: kur\nHayır: kurmadan bu seferlik çalıştır\nİptal: çık",
            dir.display()
        ),
        true,
    );
    match ans {
        Answer::Yes => {
            install_flow_basic(true)?;
            Ok(false)
        }
        Answer::No => Ok(true),
        Answer::Cancel => Ok(false),
    }
}

/// Soru kutulu kurulum: `fresh` ise otomatik başlatmayı sorar, güncellemede
/// mevcut ayarı korur. Sonunda kurulu kopyayı başlatır.
fn install_flow_basic(fresh: bool) -> Result<()> {
    let autostart = if fresh {
        ask(
            "Kapıkulu bilgisayar açılınca kendiliğinden başlasın mı?\n\n\
             Bunu sonradan simgenin menüsündeki \"Windows ile başlat\" ile değiştirebilirsiniz.",
            false,
        ) == Answer::Yes
    } else {
        autostart::is_enabled()
    };
    let opts = InstallOpts {
        desktop: fresh || install::desktop_shortcut_exists(),
        autostart,
    };
    let exe = install_steps(&opts, &mut |_, _, _| {})?;
    launch(&exe)
}

/// Her şeyi kaldırır. `yes` ise onay sormaz, `quiet` ise sondaki
/// "kaldırıldı" mesajını da göstermez (sessiz kaldırma).
pub fn uninstall_flow(yes: bool, quiet: bool) -> Result<()> {
    if !yes && ask("Kapıkulu bilgisayardan kaldırılsın mı?", false) != Answer::Yes {
        return Ok(());
    }
    close_running_instance();
    if autostart::is_enabled() {
        let _ = autostart::disable();
    }
    crate::service::remove_if_installed();
    install::remove_shortcuts();
    install::unregister();
    crate::settings::remove_all();

    let Some(dir) = install::install_dir() else {
        return Ok(());
    };
    crate::service::unload_driver(&dir);
    if install::running_installed() {
        // Kendi exe'mizi silemiyoruz; biz kapandıktan sonra silinecek.
        if !quiet {
            message_box("Kapıkulu kaldırıldı.", false);
        }
        install::delete_dir_later(&dir)?;
    } else {
        if dir.exists() {
            std::fs::remove_dir_all(&dir)
                .with_context(|| format!("{} silinemedi", dir.display()))?;
        }
        if !quiet {
            message_box("Kapıkulu kaldırıldı.", false);
        }
    }
    Ok(())
}
