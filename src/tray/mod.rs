//! Bildirim alanı (tepsi) uygulaması, yani `kapikulu-tray.exe`.
//!
//! Konsol penceresi açmıyor, saatin yanında bir simge gösteriyor. Simgeye
//! tıklayınca pencere (`panel`), sağ tıklayınca menü açılıyor. İkisinden de motoru
//! açıp kapatabiliyor, ayarı (profili) seçebiliyor, bağlantı testini
//! çalıştırabiliyor, "Windows ile başlat"ı ayarlayabiliyor, günlüğü
//! açabiliyorsun. Argümansız açılırsa menüden seçilen profili (ilk açılışta
//! `turkey`) kullanıyor, argüman verilirse `kapikulu.exe` ile aynı seçenekleri
//! kabul ediyor ve profil menüsü kapanıyor.
//!
//! Yapısı şöyle: tek bir UI thread'i (gizli pencere ve mesaj döngüsü) ve motor
//! çalışırken bir de motor thread'i var. Motor beklenmedik şekilde durursa
//! (mesela WinDivert hata verirse) motor thread'i pencereye haber veriyor.
//! Bağlantı testi ve güncelleme kontrolü de kendi thread'lerinde çalışıp
//! bitince pencereye mesaj bırakıyor.

pub mod autostart;
mod autotest;
pub mod icon;
mod panel;
pub mod setup;
mod update;
mod wizard;
mod wizard_ids;

use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use anyhow::{Context, Result, bail};
use clap::Parser;
use tracing::{debug, error, info, warn};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, POINT, WPARAM,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_ERROR, NIIF_INFO, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    ASFW_ANY, AllowSetForegroundWindow, AppendMenuW, ChangeWindowMessageFilterEx, CreatePopupMenu,
    CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW,
    FindWindowW, GetCursorPos, GetMessageW, HICON, IDCANCEL, IDYES, KillTimer, MB_ICONERROR,
    MB_ICONINFORMATION, MB_ICONQUESTION, MB_OK, MB_SETFOREGROUND, MB_YESNO, MB_YESNOCANCEL,
    MF_CHECKED, MF_GRAYED, MF_POPUP, MF_SEPARATOR, MF_STRING, MFT_RADIOCHECK, MSG, MSGFLT_ALLOW,
    MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
    SW_SHOWNORMAL, SetForegroundWindow, SetMenuDefaultItem, SetTimer, TPM_BOTTOMALIGN,
    TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WM_APP, WM_CONTEXTMENU,
    WM_DESTROY, WM_ENDSESSION, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WM_TIMER, WNDCLASSW,
};

use crate::capture::{self, Engine, ShutdownHandle};
use crate::config::{Config, PresetName, Profile, RunOpts};
use crate::systool::wide;
use crate::{logging, settings};

const APP_NAME: &str = "Kapıkulu";
const WM_TRAY: u32 = WM_APP + 1;
const WM_ENGINE_DONE: u32 = WM_APP + 2;
const WM_TEST_DONE: u32 = WM_APP + 3;
const WM_UPDATE: u32 = WM_APP + 4;
/// İkinci kez açılan kopya, çalışan kopyadan penceresini göstermesini istiyor.
const WM_SHOW_PANEL: u32 = WM_APP + 5;
/// Pencere açılmadan, sadece simgeyle başla ("Windows ile başlat" görevi veriyor).
const TRAY_ONLY: &str = "--sadece-simge";
const TRAY_ID: u32 = 1;
/// Kullanıcı balon bildirimine tıkladı (WM_USER + 5).
const NIN_BALLOONUSERCLICK: u32 = 0x0405;
/// Güncelleme kontrolü açılıştan ne kadar sonra yapılsın. Hemen yapmıyoruz,
/// motor yeni başlamışken ve ağ daha oturmamışken istek atmanın anlamı yok.
const UPDATE_DELAY: std::time::Duration = std::time::Duration::from_secs(15);
/// Kontrol başarısız olursa (ağ yoksa) ne kadar sonra tekrar denensin.
const UPDATE_RETRY: std::time::Duration = std::time::Duration::from_secs(5 * 60);

const ID_TOGGLE: usize = 1;
const ID_AUTOSTART: usize = 2;
const ID_LOG: usize = 3;
const ID_EXIT: usize = 4;
const ID_INSTALL: usize = 5;
const ID_TEST: usize = 7;
const ID_UPDATE: usize = 8;
const ID_HOTSPOT: usize = 9;
const ID_PANEL: usize = 10;
/// Profil menüsü: `ID_PROFILE_BASE + PresetName::ALL içindeki sıra`.
const ID_PROFILE_BASE: usize = 100;

/// Test thread'inin sonucu, WM_TEST_DONE gelince UI thread'i alıyor.
static TEST_REPORT: Mutex<Option<autotest::Report>> = Mutex::new(None);
/// Güncelleme thread'inin bulduğu sürüm etiketi.
static UPDATE_TAG: Mutex<Option<String>> = Mutex::new(None);

/// Gizli pencerenin sınıf adı (kurulum, çalışan kopyayı bununla bulup kapatıyor).
pub(crate) const CLASS_NAME: &str = "KapikuluTrayWindow";
/// Aynı anda tek kopya çalışsın diye kullanılan mutex.
pub(crate) const MUTEX_NAME: &str = "Local\\KapikuluTray";

/// Explorer yeniden başlarsa simgeyi tekrar eklemek için.
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
/// Simge eklenemezse tekrar denemek için zamanlayıcı.
const ICON_TIMER: usize = 1;
const ICON_RETRY_MS: u32 = 2000;
/// 2 sn arayla 60 deneme: görev çubuğuna 2 dakika süre tanıyoruz.
const ICON_MAX_RETRIES: u32 = 60;
static ICON_RETRIES: AtomicU32 = AtomicU32::new(0);

#[derive(Parser, Debug)]
#[command(
    name = "kapikulu-tray",
    about = "Kapıkulu tepsi uygulaması",
    disable_help_flag = true,
    disable_version_flag = true
)]
struct TrayCli {
    #[command(flatten)]
    opts: RunOpts,
}

/// Metni sabit boyutlu UTF-16 alana sığdığı kadar kopyalar (sonuna null koyar).
fn copy_wstr(dst: &mut [u16], s: &str) {
    let max = dst.len().saturating_sub(1);
    let mut n = 0;
    for u in s.encode_utf16().take(max) {
        dst[n] = u;
        n += 1;
    }
    if let Some(z) = dst.get_mut(n) {
        *z = 0;
    }
}

pub fn message_box(text: &str, error: bool) {
    let flags = MB_OK
        | MB_SETFOREGROUND
        | if error {
            MB_ICONERROR
        } else {
            MB_ICONINFORMATION
        };
    let (t, c) = (wide(text), wide(APP_NAME));
    // SAFETY: dizeler null ile bitiyor, sahip pencere yok.
    unsafe { MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), flags) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    Yes,
    No,
    Cancel,
}

/// Evet/Hayır (`cancel` ise Evet/Hayır/İptal) sorusu sorar.
pub(crate) fn ask(text: &str, cancel: bool) -> Answer {
    let buttons = if cancel { MB_YESNOCANCEL } else { MB_YESNO };
    let (t, c) = (wide(text), wide(APP_NAME));
    // SAFETY: dizeler null ile bitiyor, sahip pencere yok.
    let r = unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            t.as_ptr(),
            c.as_ptr(),
            buttons | MB_ICONQUESTION | MB_SETFOREGROUND,
        )
    };
    match r {
        IDYES => Answer::Yes,
        IDCANCEL => Answer::Cancel,
        _ => Answer::No,
    }
}

fn exe_path() -> Result<PathBuf> {
    std::env::current_exe().context("exe yolu bulunamadı")
}

struct Running {
    handle: ShutdownHandle,
    thread: JoinHandle<()>,
    generation: usize,
}

struct App {
    hwnd: HWND,
    cfg: Config,
    args: Vec<String>,
    log_path: PathBuf,
    icon_on: HICON,
    icon_off: HICON,
    engine: Option<Running>,
    generation: usize,
    last_error: Arc<Mutex<Option<String>>>,
    autostart: bool,
    /// Program Files'taki kurulu kopya mı? Değilse otomatik başlatma
    /// yerine "Bilgisayara kur" gösteriliyor.
    installed: bool,
    /// Menüden seçilen profil. Komut satırından özel ayar verildiyse `None`,
    /// o zaman profil menüsü ve bağlantı testi kapalı.
    profile: Option<PresetName>,
    /// Bağlantı testi sürüyor mu?
    testing: bool,
    /// Yeni sürüm bulunduysa etiketi.
    update: Option<String>,
    /// Son gösterilen balon güncelleme balonu muydu? (Tıklanınca sayfayı açmak için.)
    update_balloon: bool,
}

/// Menüyü çizmek için gereken durum. Menü modal olduğu için `App`'i ödünç
/// almadan, kopyası üzerinden çalışıyoruz.
#[derive(Clone)]
struct MenuState {
    running: bool,
    autostart: bool,
    installed: bool,
    profile: Option<PresetName>,
    hotspot: bool,
    testing: bool,
    update: Option<String>,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

/// Uygulama durumuna kısa süreliğine erişmek için. Menü ve mesaj kutusu gibi
/// modal pencereler kendi mesaj döngülerini çalıştırıp pencere yordamına
/// tekrar giriyor. O yüzden bu kapanışın içinde asla modal bir şey açmıyoruz.
/// Tekrar girişte durum zaten ödünç alınmışsa panic yerine `None` dönüyor.
fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|a| {
        let mut g = a.try_borrow_mut().ok()?;
        g.as_mut().map(f)
    })
}

impl App {
    fn running(&self) -> bool {
        self.engine.is_some()
    }

    fn menu_state(&self) -> MenuState {
        MenuState {
            running: self.running(),
            autostart: self.autostart,
            installed: self.installed,
            profile: self.profile,
            hotspot: self.cfg.hotspot,
            testing: self.testing,
            update: self.update.clone(),
        }
    }

    fn notify_data(&self) -> NOTIFYICONDATAW {
        // SAFETY: düz bir C yapısı, sıfırla başlatmak geçerli.
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_ID;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY;
        nid.hIcon = if self.running() {
            self.icon_on
        } else {
            self.icon_off
        };
        let tip = if self.testing {
            format!("{APP_NAME}: bağlantı test ediliyor")
        } else if self.running() {
            format!("{APP_NAME}: etkin")
        } else {
            format!("{APP_NAME}: durduruldu")
        };
        copy_wstr(&mut nid.szTip, &tip);
        nid
    }

    /// Simgeyi ekler. Görev çubuğu henüz hazır değilse (açılışta olabiliyor)
    /// birkaç saniye arayla tekrar deniyoruz; TaskbarCreated'a güvenip
    /// beklemek yetmiyor, bazen hiç gelmiyor.
    fn add_icon(&self) {
        let nid = self.notify_data();
        // SAFETY: nid tamamen dolu.
        let added = unsafe {
            Shell_NotifyIconW(NIM_ADD, &nid) != 0
                // Zaten ekliyse ADD başarısız olur ama MODIFY geçer; o da olur.
                || Shell_NotifyIconW(NIM_MODIFY, &nid) != 0
        };
        if added {
            if ICON_RETRIES.swap(0, Ordering::Relaxed) > 0 {
                info!("tepsi simgesi eklendi");
            }
            return;
        }
        let tries = ICON_RETRIES.fetch_add(1, Ordering::Relaxed);
        if tries == 0 {
            warn!("tepsi simgesi eklenemedi, görev çubuğu hazır olunca tekrar denenecek");
        }
        if tries < ICON_MAX_RETRIES {
            // SAFETY: kendi penceremiz; zamanlayıcı WM_TIMER olarak bize gelir.
            unsafe { SetTimer(self.hwnd, ICON_TIMER, ICON_RETRY_MS, None) };
        } else {
            warn!("tepsi simgesi eklenemedi, denemekten vazgeçildi");
        }
    }

    fn update_icon(&self) {
        let nid = self.notify_data();
        // SAFETY: nid tamamen dolu.
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
        panel::refresh();
    }

    fn remove_icon(&self) {
        let nid = self.notify_data();
        // SAFETY: nid tamamen dolu.
        unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
    }

    /// Simgenin üstünde balon bildirimi gösterir (modal değil). Pencere açıksa
    /// sadece hatalar gösteriliyor, gerisi zaten pencerede görünüyor.
    fn balloon(&mut self, title: &str, text: &str, error: bool) {
        if !error && panel::is_visible() {
            return;
        }
        let mut nid = self.notify_data();
        nid.uFlags |= NIF_INFO;
        nid.dwInfoFlags = if error { NIIF_ERROR } else { NIIF_INFO };
        copy_wstr(&mut nid.szInfoTitle, title);
        copy_wstr(&mut nid.szInfo, text);
        // SAFETY: nid tamamen dolu.
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
        self.update_balloon = false;
    }

    fn on_update(&mut self, tag: String) {
        info!("yeni sürüm var: {tag}");
        self.balloon(
            &format!("Kapıkulu {tag} çıktı"),
            "İndirme sayfasını açmak için tıklayın.",
            false,
        );
        self.update_balloon = true;
        self.update = Some(tag);
        panel::refresh();
    }

    /// Profili kaydeder ve uygular. Motor çalışıyorsa yeni ayarla yeniden başlar.
    fn set_profile(&mut self, p: PresetName) -> Result<()> {
        settings::set_profile(p)?;
        self.cfg = preset_config(p, self.cfg.verbose);
        self.profile = Some(p);
        info!("tepsi: profil {}", p.key());
        if self.running() {
            self.stop();
            self.start()?;
        }
        Ok(())
    }

    /// Hotspot modunu kaydeder ve uygular; yeni durumu döner.
    fn toggle_hotspot(&mut self) -> Result<bool> {
        let on = !self.cfg.hotspot;
        settings::set_hotspot(on)?;
        self.cfg.hotspot = on;
        info!("tepsi: hotspot modu {}", if on { "açık" } else { "kapalı" });
        if self.running() {
            self.stop();
            self.start()?;
        }
        Ok(on)
    }

    /// Bağlantı testini arka planda başlatır. Test kendi motorlarını
    /// çalıştırdığı için önce bizimkini durduruyoruz.
    fn begin_test(&mut self) -> Result<()> {
        if self.testing {
            return Ok(());
        }
        self.stop();
        // Servis çalışıyorsa test motorları açılamaz; baştan söyleyelim.
        drop(capture::EngineLock::acquire()?);
        let hwnd = self.hwnd as usize;
        let verbose = self.cfg.verbose;
        std::thread::Builder::new()
            .name("kapikulu-test".into())
            .spawn(move || {
                let report = autotest::run(verbose);
                if let Ok(mut g) = TEST_REPORT.lock() {
                    *g = Some(report);
                }
                // SAFETY: bkz. start().
                unsafe { PostMessageW(hwnd as HWND, WM_TEST_DONE, 0, 0) };
            })
            .context("test thread'i başlatılamadı")?;
        self.testing = true;
        self.update_icon();
        self.balloon(
            "Bağlantı test ediliyor",
            "Ayarlar tek tek deneniyor, yarım dakika kadar sürer.",
            false,
        );
        Ok(())
    }

    /// Test bitti: en iyi profili kaydedip motoru başlatır. Gösterilecek özeti
    /// döner (mesaj kutusu modal, burada açamayız).
    fn finish_test(&mut self, report: &autotest::Report) -> String {
        self.testing = false;
        let mut text = autotest::summary(report);
        if let Some(best) = report.best
            && let Err(e) = settings::set_profile(best)
        {
            text.push_str(&format!("\n\nAyar kaydedilemedi: {e:#}"));
        }
        if let Some(best) = report.best {
            self.cfg = preset_config(best, self.cfg.verbose);
            self.profile = Some(best);
        }
        if let Err(e) = self.start() {
            error!("başlatılamadı: {e:#}");
            text.push_str(&format!("\n\nKapıkulu başlatılamadı: {e:#}"));
        }
        self.update_icon();
        text
    }

    fn start(&mut self) -> Result<()> {
        if self.running() {
            return Ok(());
        }
        let engine = Engine::new(self.cfg.clone())?;
        let handle = engine.shutdown_handle();
        self.generation += 1;
        let generation = self.generation;
        let hwnd = self.hwnd as usize;
        let last_error = Arc::clone(&self.last_error);
        let thread = std::thread::Builder::new()
            .name("kapikulu-motor".into())
            .spawn(move || {
                if let Err(e) = engine.run() {
                    error!("motor durdu: {e:#}");
                    if let Ok(mut g) = last_error.lock() {
                        *g = Some(format!("{e:#}"));
                    }
                }
                // SAFETY: pencere UI thread'inde yaşıyor. PostMessage thread'ler arasında
                // güvenli, pencere yoksa sadece başarısız oluyor.
                unsafe { PostMessageW(hwnd as HWND, WM_ENGINE_DONE, generation, 0) };
            })
            .context("motor thread'i başlatılamadı")?;
        self.engine = Some(Running {
            handle,
            thread,
            generation,
        });
        self.update_icon();
        info!("tepsi: motor başlatıldı");
        Ok(())
    }

    fn stop(&mut self) {
        if let Some(r) = self.engine.take() {
            r.handle.shutdown();
            let _ = r.thread.join();
            info!("tepsi: motor durduruldu");
        }
        self.update_icon();
    }

    /// Motor thread'i bitti. Kullanıcı durdurmadıysa beklenmedik bir şey olmuş.
    fn on_engine_done(&mut self, generation: usize) {
        if self
            .engine
            .as_ref()
            .is_none_or(|r| r.generation != generation)
        {
            return; // zaten stop() ile durdurulmuş
        }
        if let Some(r) = self.engine.take() {
            let _ = r.thread.join();
        }
        self.update_icon();
        let msg = self
            .last_error
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .unwrap_or_else(|| "motor beklenmedik şekilde durdu".into());
        self.balloon("Kapıkulu durdu", &msg, true);
    }

    fn set_autostart(&mut self, on: bool) -> Result<()> {
        if on {
            autostart::enable(&exe_path()?, &self.args)?;
        } else {
            autostart::disable()?;
        }
        self.autostart = autostart::is_enabled();
        Ok(())
    }
}

/// Modal menüyü gösterir. Uygulama durumunu ödünç almadan çağırmak lazım.
fn show_menu(hwnd: HWND, s: &MenuState) -> usize {
    // SAFETY: menüler bu fonksiyonda oluşturulup burada siliniyor (alt menü
    // ana menüyle birlikte gidiyor), dizeler çağrı bitene kadar yaşıyor.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return 0;
        }
        let item = |m, flags: u32, id: usize, text: &str| {
            let t = wide(text);
            AppendMenuW(m, flags, id, t.as_ptr());
        };
        let check = |b: bool| if b { MF_CHECKED } else { 0 };
        let gray = |b: bool| if b { MF_GRAYED } else { 0 };
        item(menu, MF_STRING, ID_PANEL, "Pencereyi aç");
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        if let Some(tag) = &s.update {
            item(
                menu,
                MF_STRING,
                ID_UPDATE,
                &format!("Yeni sürümü indir ({tag})"),
            );
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        }
        if s.testing {
            item(menu, MF_STRING | MF_GRAYED, 0, "Bağlantı test ediliyor...");
        } else {
            item(menu, MF_STRING | check(s.running), ID_TOGGLE, "Etkin");
        }
        // Özel komut satırı ayarıyla açıldıysa profil seçimi ve test kapalı:
        // kullanıcının verdiği ayarı sessizce değiştirmeyelim.
        let custom = s.profile.is_none();
        let sub = CreatePopupMenu();
        if !sub.is_null() {
            for (i, p) in PresetName::ALL.iter().enumerate() {
                item(
                    sub,
                    MF_STRING | MFT_RADIOCHECK | check(s.profile == Some(*p)) | gray(s.testing),
                    ID_PROFILE_BASE + i,
                    p.label(),
                );
            }
            let label = if custom {
                "Ayar (komut satırından)"
            } else {
                "Ayar"
            };
            item(menu, MF_POPUP | gray(custom), sub as usize, label);
        }
        item(
            menu,
            MF_STRING | check(s.hotspot) | gray(custom || s.testing),
            ID_HOTSPOT,
            "Hotspot modu",
        );
        item(
            menu,
            MF_STRING | gray(custom || s.testing),
            ID_TEST,
            "Bağlantımı test et",
        );
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        if s.installed {
            item(
                menu,
                MF_STRING | check(s.autostart),
                ID_AUTOSTART,
                "Windows ile başlat",
            );
        } else {
            // Otomatik başlatma sadece kurulu kopyada: kurulmamış exe kullanıcının
            // yazabildiği bir klasörde duruyor (bkz. install.rs).
            item(menu, MF_STRING, ID_INSTALL, "Bilgisayara kur...");
        }
        item(menu, MF_STRING, ID_LOG, "Günlüğü aç");
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        item(menu, MF_STRING, ID_EXIT, "Çıkış");
        SetMenuDefaultItem(menu, ID_PANEL as u32, 0);

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        // Menü dışına tıklayınca kapanması için pencerenin önde olması gerekiyor.
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
        usize::try_from(cmd).unwrap_or(0)
    }
}

/// Sürüm sayfasını açar. Explorer üzerinden açıyoruz ki tarayıcı bizim
/// yönetici yetkimizle değil, kullanıcının normal yetkisiyle çalışsın.
fn open_releases_page() {
    let url = update::releases_url();
    let explorer = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("explorer.exe");
    if let Err(e) = std::process::Command::new(explorer).arg(&url).spawn() {
        message_box(&format!("Sayfa açılamadı:\n{url}\n\n{e}"), true);
    }
}

fn show_panel(hwnd: HWND) {
    if let Err(e) = panel::show(hwnd) {
        error!("pencere açılamadı: {e:#}");
        message_box(
            &format!(
                "Pencere açılamadı:\n\n{e:#}\n\nSimgeye sağ tıklayıp menüyü kullanabilirsiniz."
            ),
            true,
        );
    }
}

fn handle_command(hwnd: HWND, cmd: usize) {
    match cmd {
        ID_PANEL => show_panel(hwnd),
        ID_PROFILE_BASE.. => {
            let Some(&p) = PresetName::ALL.get(cmd - ID_PROFILE_BASE) else {
                return;
            };
            match with_app(|a| {
                if a.testing || a.profile.is_none() || a.profile == Some(p) {
                    return Ok(false);
                }
                a.set_profile(p).map(|()| true)
            }) {
                Some(Ok(true)) => {
                    with_app(|a| a.balloon("Ayar değişti", p.label(), false));
                }
                Some(Err(e)) => {
                    error!("profil değiştirilemedi: {e:#}");
                    message_box(&format!("Ayar uygulanamadı:\n\n{e:#}"), true);
                }
                _ => {}
            }
        }
        ID_TEST => {
            if with_app(|a| a.profile.is_none()) == Some(true) {
                return;
            }
            let go = ask(
                "Bağlantı testi her ayarı sırayla birkaç saniye deneyip en çok siteyi \
                 açanı seçer. Test sırasında internet kısa süre kesilip gelebilir.\n\n\
                 Başlatılsın mı?",
                false,
            );
            if go != Answer::Yes {
                return;
            }
            if let Some(Err(e)) = with_app(App::begin_test) {
                message_box(&format!("Test başlatılamadı:\n\n{e:#}"), true);
            }
        }
        ID_HOTSPOT => {
            let r = with_app(|a| {
                if a.testing || a.profile.is_none() {
                    return Ok(None);
                }
                a.toggle_hotspot().map(Some)
            });
            match r {
                Some(Ok(Some(on))) => {
                    let text = if on {
                        "Açık. Telefonun hotspot'una yeniden bağlanın."
                    } else {
                        "Kapalı."
                    };
                    with_app(|a| a.balloon("Hotspot modu", text, false));
                }
                Some(Err(e)) => {
                    error!("hotspot modu değiştirilemedi: {e:#}");
                    message_box(&format!("Hotspot modu değiştirilemedi:\n\n{e:#}"), true);
                }
                _ => {}
            }
        }
        ID_UPDATE => open_releases_page(),
        ID_TOGGLE => {
            let r = with_app(|a| {
                if a.testing {
                    Ok(())
                } else if a.running() {
                    a.stop();
                    Ok(())
                } else {
                    a.start()
                }
            });
            if let Some(Err(e)) = r {
                error!("başlatılamadı: {e:#}");
                message_box(&format!("Kapıkulu başlatılamadı:\n\n{e:#}"), true);
            }
        }
        ID_AUTOSTART => {
            let r = with_app(|a| {
                let on = !a.autostart;
                a.set_autostart(on).map(|()| on)
            });
            match r {
                Some(Ok(true)) => {
                    with_app(|a| {
                        a.balloon(
                            "Windows ile başlat",
                            "Oturum açtığınızda Kapıkulu otomatik başlayacak.",
                            false,
                        );
                    });
                }
                Some(Err(e)) => {
                    error!("otomatik başlatma ayarlanamadı: {e:#}");
                    message_box(&format!("Otomatik başlatma ayarlanamadı:\n\n{e:#}"), true);
                }
                _ => {}
            }
        }
        ID_LOG => {
            if let Some(p) = with_app(|a| a.log_path.clone()) {
                let (op, file) = (wide("open"), wide(&p));
                // SAFETY: dizeler null ile bitiyor.
                let r = unsafe {
                    ShellExecuteW(
                        hwnd,
                        op.as_ptr(),
                        file.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        SW_SHOWNORMAL,
                    )
                };
                if (r as isize) <= 32 {
                    message_box(&format!("Günlük açılamadı:\n{}", p.display()), true);
                }
            }
        }
        ID_INSTALL => {
            // İşi yeni bir kopyaya bırakıp kapanıyoruz; o kopya bizim kapanmamızı
            // bekleyip dosyaları kopyalıyor.
            match exe_path().and_then(|exe| {
                std::process::Command::new(exe)
                    .arg("--install")
                    .spawn()
                    .context("başlatılamadı")
            }) {
                Ok(_) => handle_command(hwnd, ID_EXIT),
                Err(e) => message_box(&format!("İşlem başlatılamadı:\n\n{e:#}"), true),
            }
        }
        ID_EXIT => {
            with_app(|a| {
                a.stop();
                a.remove_icon();
            });
            // SAFETY: kendi penceremiz.
            unsafe { DestroyWindow(hwnd) };
        }
        _ => {}
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY => {
            let ev = (lp as u32) & 0xFFFF;
            if ev == NIN_BALLOONUSERCLICK {
                if with_app(|a| std::mem::take(&mut a.update_balloon)) == Some(true) {
                    open_releases_page();
                }
            } else if ev == WM_LBUTTONUP {
                show_panel(hwnd);
            } else if matches!(ev, WM_RBUTTONUP | WM_CONTEXTMENU)
                && let Some(state) = with_app(|a| a.menu_state())
            {
                let cmd = show_menu(hwnd, &state);
                handle_command(hwnd, cmd);
                panel::refresh();
            }
            0
        }
        WM_ENGINE_DONE => {
            with_app(|a| a.on_engine_done(wp));
            0
        }
        WM_TEST_DONE => {
            let report = TEST_REPORT.lock().ok().and_then(|mut g| g.take());
            if let Some(report) = report
                && let Some(text) = with_app(|a| a.finish_test(&report))
            {
                // Modal kutuyu App'i bıraktıktan sonra açıyoruz.
                message_box(&text, report.best.is_none());
            }
            0
        }
        WM_UPDATE => {
            if let Some(tag) = UPDATE_TAG.lock().ok().and_then(|mut g| g.take()) {
                with_app(|a| a.on_update(tag));
            }
            0
        }
        WM_SHOW_PANEL => {
            show_panel(hwnd);
            0
        }
        WM_ENDSESSION => {
            if wp != 0 {
                with_app(App::stop);
            }
            0
        }
        WM_DESTROY => {
            // SAFETY: düz Win32 çağrısı.
            unsafe { PostQuitMessage(0) };
            0
        }
        WM_TIMER if wp == ICON_TIMER => {
            // SAFETY: kendi zamanlayıcımız; tek seferlik kullanıyoruz.
            unsafe { KillTimer(hwnd, ICON_TIMER) };
            with_app(|a| a.add_icon());
            0
        }
        m if m != 0 && m == TASKBAR_CREATED.load(Ordering::Relaxed) => {
            debug!("görev çubuğu yeniden oluştu, simge ekleniyor");
            ICON_RETRIES.store(0, Ordering::Relaxed);
            with_app(|a| a.add_icon());
            0
        }
        // SAFETY: varsayılan işleyiciye olduğu gibi aktarıyoruz.
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

/// Menüden seçilen profil ve kayıtlı hotspot ayarıyla çalışma ayarları.
fn preset_config(p: PresetName, verbose: bool) -> Config {
    Config {
        verbose,
        hotspot: settings::hotspot(),
        ..Profile::Preset(p).config()
    }
}

/// Argüman yoksa kayıtlı profil (yoksa `turkey`). Sadece `-v` verildiyse de
/// profil kullanılıyor; günlüğü ayrıntılı tutmak ayarı değiştirmesin.
fn parse_config(args: Vec<String>) -> Result<(Config, Vec<String>, Option<PresetName>)> {
    let only_verbose = args.iter().all(|a| a == "-v" || a == "--verbose");
    if only_verbose {
        let p = settings::profile().unwrap_or(PresetName::Turkey);
        return Ok((preset_config(p, !args.is_empty()), args, Some(p)));
    }
    let opts = TrayCli::try_parse_from(std::iter::once("kapikulu-tray".into()).chain(args.clone()))
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .opts;
    let cfg = Config::from_opts(&opts).map_err(anyhow::Error::msg)?;
    Ok((cfg, args, None))
}

/// Açılıştan biraz sonra yeni sürüm var mı diye bakar. Hata olursa sessizce
/// günlüğe yazıp geçiyor; internet yoksa kullanıcıyı rahatsız etmeyelim.
fn spawn_update_check(hwnd: HWND) {
    let hwnd = hwnd as usize;
    let _ = std::thread::Builder::new()
        .name("kapikulu-update".into())
        .spawn(move || {
            std::thread::sleep(UPDATE_DELAY);
            // Bilgisayar yeni açılmışken ağ çoğu zaman henüz yok. Bir kere
            // başarılı olana kadar arada bekleyip tekrar deniyoruz.
            for attempt in 0.. {
                match update::check() {
                    Ok(Some(tag)) => {
                        if let Ok(mut g) = UPDATE_TAG.lock() {
                            *g = Some(tag);
                        }
                        // SAFETY: bkz. App::start().
                        unsafe { PostMessageW(hwnd as HWND, WM_UPDATE, 0, 0) };
                        return;
                    }
                    Ok(None) => {
                        info!("güncelleme yok");
                        return;
                    }
                    // Günlük her denemede dolmasın; ilk hatayı yazmak yeterli.
                    Err(e) if attempt == 0 => warn!(
                        "güncelleme kontrolü yapılamadı, {} dk sonra tekrar denenecek: {e:#}",
                        UPDATE_RETRY.as_secs() / 60
                    ),
                    Err(e) => debug!("güncelleme kontrolü yine yapılamadı: {e:#}"),
                }
                std::thread::sleep(UPDATE_RETRY);
            }
        });
}

/// Aynı anda iki tepsi uygulaması çalışıp paketleri iki kez işlemesin.
fn single_instance() -> bool {
    let name = wide(MUTEX_NAME);
    // SAFETY: tutamacı program kapanana kadar bilerek açık bırakıyoruz.
    unsafe {
        let h = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        !(h.is_null() || GetLastError() == ERROR_ALREADY_EXISTS)
    }
}

/// Çalışan kopyaya penceresini açtırır. Bulunamazsa `false`.
fn show_running_instance() -> bool {
    let class = wide(CLASS_NAME);
    // SAFETY: dize null ile bitiyor; mesajın parametresi yok.
    unsafe {
        let hwnd = FindWindowW(class.as_ptr(), std::ptr::null());
        if hwnd.is_null() {
            return false;
        }
        // Şu an önde olan biziz; pencereyi öne getirme hakkını ona veriyoruz.
        AllowSetForegroundWindow(ASFW_ANY);
        PostMessageW(hwnd, WM_SHOW_PANEL, 0, 0) != 0
    }
}

/// Program kapanana kadar gelen mesajları dağıtır.
fn message_loop() {
    // SAFETY: standart mesaj döngüsü.
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            if !panel::dialog_message(&msg) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

fn create_window() -> Result<HWND> {
    let class = wide(CLASS_NAME);
    let title = wide(APP_NAME);
    // SAFETY: sınıf ve pencere sadece bu thread'de kullanılıyor, dizeler
    // çağrılar bitene kadar yaşıyor.
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: hinst,
            lpszClassName: class.as_ptr(),
            ..std::mem::zeroed()
        };
        if RegisterClassW(&wc) == 0 {
            bail!("pencere sınıfı kaydedilemedi ({})", GetLastError());
        }
        TASKBAR_CREATED.store(
            RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()),
            Ordering::Relaxed,
        );
        // Görünmez bir üst düzey pencere. Sadece mesaj alan pencereler TaskbarCreated
        // yayınını almıyor, o yüzden onları kullanamıyoruz.
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            bail!("pencere oluşturulamadı ({})", GetLastError());
        }
        // Yönetici olarak çalışıyoruz; Windows (UIPI) normal yetkideki
        // Explorer'ın yayınını varsayılan olarak bize iletmiyor. İzin
        // vermezsek görev çubuğu geç hazırlandığında ya da Explorer yeniden
        // başladığında simge geri gelmiyor.
        ChangeWindowMessageFilterEx(
            hwnd,
            TASKBAR_CREATED.load(Ordering::Relaxed),
            MSGFLT_ALLOW,
            std::ptr::null_mut(),
        );
        Ok(hwnd)
    }
}

/// Tepsi uygulamasının giriş noktası.
pub fn run() -> Result<()> {
    let exe = exe_path()?;
    let log_path = exe.with_file_name("kapikulu-tray.log");
    let mut raw: Vec<String> = std::env::args().skip(1).collect();
    let tray_only = raw.iter().any(|a| a == TRAY_ONLY);
    raw.retain(|a| a != TRAY_ONLY);
    let verbose = raw.iter().any(|a| a == "-v" || a == "--verbose");
    // Günlük açılmasa da çalışmaya devam edebiliriz.
    let _ = logging::init_file(&log_path, verbose);
    // Geliştirirken sihirbazın görünüşüne yönetici izni olmadan bakmak için.
    // Release derlemede yok. "Kur"a basılırsa kurulum yetki hatasıyla durur.
    #[cfg(debug_assertions)]
    if raw.first().map(String::as_str) == Some("--wizard-preview") {
        let update = std::env::var("KAPIKULU_WIZARD_UPDATE").ok();
        info!("önizleme sonucu: {:?}", wizard::run(update, true));
        return Ok(());
    }
    #[cfg(debug_assertions)]
    if raw.first().map(String::as_str) == Some("--panel-preview") {
        return panel::preview();
    }
    if !capture::is_elevated() {
        bail!("Yönetici yetkisi gerekli. Exe'ye sağ tıklayıp 'Yönetici olarak çalıştır' deyin.");
    }
    setup::remove_unsafe_leftovers();

    // Kurma / kaldırma komutları (Ayarlar → Uygulamalar → Kaldır da buraya gelir).
    match raw.first().map(String::as_str) {
        Some("--install") => return setup::install_command(),
        Some("--uninstall") => {
            let has = |f: &str| raw.iter().any(|a| a == f);
            return setup::uninstall_flow(has("--yes"), has("--quiet"));
        }
        _ => {}
    }
    let installed = crate::install::running_installed();
    // Zip'ten argümansız açıldıysa önce kurulum öner.
    if raw.is_empty() && !tray_only && !installed && !setup::offer_install()? {
        return Ok(());
    }
    let plain = raw.is_empty();
    let (cfg, args, profile) = parse_config(raw)?;
    if !single_instance() {
        if tray_only || (plain && show_running_instance()) {
            return Ok(());
        }
        message_box(
            "Kapıkulu zaten çalışıyor.\nSaatin yanındaki simgeye tıklayarak yönetebilirsiniz.",
            false,
        );
        return Ok(());
    }
    info!("tepsi uygulaması başladı");

    let hwnd = create_window()?;
    let app = App {
        hwnd,
        cfg,
        args,
        log_path,
        icon_on: icon::create(icon::GREEN),
        icon_off: icon::create(icon::GRAY),
        engine: None,
        generation: 0,
        last_error: Arc::new(Mutex::new(None)),
        autostart: autostart::is_enabled(),
        installed,
        profile,
        testing: false,
        update: None,
        update_balloon: false,
    };
    app.add_icon();
    APP.with(|a| *a.borrow_mut() = Some(app));
    spawn_update_check(hwnd);

    if !tray_only {
        show_panel(hwnd);
    }
    let started = with_app(App::start);
    match started {
        Some(Ok(())) => {
            with_app(|a| {
                a.balloon(
                    "Kapıkulu etkin",
                    "Ayarlar için saatin yanındaki simgeye tıklayın.",
                    false,
                );
            });
        }
        Some(Err(e)) => {
            error!("başlatılamadı: {e:#}");
            message_box(
                &format!(
                    "Kapıkulu başlatılamadı:\n\n{e:#}\n\nSimge tepside duruyor; oradan tekrar deneyebilirsiniz."
                ),
                true,
            );
        }
        None => {}
    }

    message_loop();

    // Çıkarken motoru durdur, simgeyi kaldır, kaynakları bırak.
    APP.with(|a| {
        if let Some(mut app) = a.borrow_mut().take() {
            app.stop();
            app.remove_icon();
            // SAFETY: simgeler bizim ve artık kullanılmıyor.
            unsafe {
                DestroyIcon(app.icon_on);
                DestroyIcon(app.icon_off);
            }
        }
    });
    info!("tepsi uygulaması kapandı");
    Ok(())
}
