//! Bildirim alanı (tepsi) uygulaması, yani `kapikulu-tray.exe`.
//!
//! Konsol penceresi açmıyor, saatin yanında bir simge gösteriyor. Menüden motoru
//! açıp kapatabiliyor, "Windows ile başlat"ı ayarlayabiliyor, günlüğü
//! açabiliyorsun. Argümansız açılırsa `--preset turkey` kullanıyor, argüman
//! verilirse `kapikulu.exe` ile aynı seçenekleri kabul ediyor.
//!
//! Yapısı şöyle: tek bir UI thread'i (gizli pencere ve mesaj döngüsü) ve motor
//! çalışırken bir de motor thread'i var. Motor beklenmedik şekilde durursa
//! (mesela WinDivert hata verirse) motor thread'i pencereye haber veriyor.

pub mod autostart;
pub mod icon;
pub mod setup;
mod wizard;
mod wizard_ids;

use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use anyhow::{Context, Result, bail};
use clap::Parser;
use tracing::{error, info, warn};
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
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu,
    DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, HICON, IDCANCEL, IDYES,
    MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION, MB_OK, MB_SETFOREGROUND, MB_YESNO,
    MB_YESNOCANCEL, MF_CHECKED, MF_SEPARATOR, MF_STRING, MSG, MessageBoxW, PostMessageW,
    PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SW_SHOWNORMAL, SetForegroundWindow,
    SetMenuDefaultItem, TPM_BOTTOMALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu,
    TranslateMessage, WM_APP, WM_CONTEXTMENU, WM_DESTROY, WM_ENDSESSION, WM_LBUTTONUP, WM_NULL,
    WM_RBUTTONUP, WNDCLASSW,
};

use crate::capture::{self, Engine, ShutdownHandle};
use crate::config::{Config, PresetName, RunOpts};
use crate::logging;

const APP_NAME: &str = "Kapıkulu";
const WM_TRAY: u32 = WM_APP + 1;
const WM_ENGINE_DONE: u32 = WM_APP + 2;
const TRAY_ID: u32 = 1;

const ID_TOGGLE: usize = 1;
const ID_AUTOSTART: usize = 2;
const ID_LOG: usize = 3;
const ID_EXIT: usize = 4;
const ID_INSTALL: usize = 5;
const ID_UNINSTALL: usize = 6;

/// Gizli pencerenin sınıf adı (kurulum, çalışan kopyayı bununla bulup kapatıyor).
pub(crate) const CLASS_NAME: &str = "KapikuluTrayWindow";
/// Aynı anda tek kopya çalışsın diye kullanılan mutex.
pub(crate) const MUTEX_NAME: &str = "Local\\KapikuluTray";

/// Explorer yeniden başlarsa simgeyi tekrar eklemek için.
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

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

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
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
        let tip = if self.running() {
            format!("{APP_NAME}: etkin")
        } else {
            format!("{APP_NAME}: durduruldu")
        };
        copy_wstr(&mut nid.szTip, &tip);
        nid
    }

    fn add_icon(&self) {
        let nid = self.notify_data();
        // SAFETY: nid tamamen dolu.
        if unsafe { Shell_NotifyIconW(NIM_ADD, &nid) } == 0 {
            warn!("tepsi simgesi eklenemedi");
        }
    }

    fn update_icon(&self) {
        let nid = self.notify_data();
        // SAFETY: nid tamamen dolu.
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
    }

    fn remove_icon(&self) {
        let nid = self.notify_data();
        // SAFETY: nid tamamen dolu.
        unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
    }

    /// Simgenin üstünde balon bildirimi gösterir (modal değil).
    fn balloon(&self, title: &str, text: &str, error: bool) {
        let mut nid = self.notify_data();
        nid.uFlags |= NIF_INFO;
        nid.dwInfoFlags = if error { NIIF_ERROR } else { NIIF_INFO };
        copy_wstr(&mut nid.szInfoTitle, title);
        copy_wstr(&mut nid.szInfo, text);
        // SAFETY: nid tamamen dolu.
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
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
fn show_menu(hwnd: HWND, running: bool, autostart: bool, installed: bool) -> usize {
    // SAFETY: menü bu fonksiyonda oluşturulup burada siliniyor, dizeler çağrı
    // bitene kadar yaşıyor.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return 0;
        }
        let item = |flags: u32, id: usize, text: &str| {
            let t = wide(text);
            AppendMenuW(menu, flags, id, t.as_ptr());
        };
        let check = |b: bool| if b { MF_CHECKED } else { 0 };
        item(MF_STRING | check(running), ID_TOGGLE, "Etkin");
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        if installed {
            item(
                MF_STRING | check(autostart),
                ID_AUTOSTART,
                "Windows ile başlat",
            );
        } else {
            // Otomatik başlatma sadece kurulu kopyada: kurulmamış exe kullanıcının
            // yazabildiği bir klasörde duruyor (bkz. install.rs).
            item(MF_STRING, ID_INSTALL, "Bilgisayara kur...");
        }
        item(MF_STRING, ID_LOG, "Günlüğü aç");
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        if installed {
            item(MF_STRING, ID_UNINSTALL, "Kaldır...");
        }
        item(MF_STRING, ID_EXIT, "Çıkış");
        SetMenuDefaultItem(menu, ID_TOGGLE as u32, 0);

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

fn handle_command(hwnd: HWND, cmd: usize) {
    match cmd {
        ID_TOGGLE => {
            let r = with_app(|a| {
                if a.running() {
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
                let (op, file) = (wide("open"), wide(&p.to_string_lossy()));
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
        ID_INSTALL | ID_UNINSTALL => {
            if cmd == ID_UNINSTALL
                && ask("Kapıkulu bilgisayardan kaldırılsın mı?", false) != Answer::Yes
            {
                return;
            }
            // İşi yeni bir kopyaya bırakıp kapanıyoruz; o kopya bizim kapanmamızı
            // bekleyip dosyaları kopyalıyor ya da siliyor.
            let args: &[&str] = if cmd == ID_INSTALL {
                &["--install"]
            } else {
                &["--uninstall", "--yes"]
            };
            match exe_path().and_then(|exe| {
                std::process::Command::new(exe)
                    .args(args)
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
            if matches!(ev, WM_LBUTTONUP | WM_RBUTTONUP | WM_CONTEXTMENU)
                && let Some((running, auto, inst)) =
                    with_app(|a| (a.running(), a.autostart, a.installed))
            {
                let cmd = show_menu(hwnd, running, auto, inst);
                handle_command(hwnd, cmd);
            }
            0
        }
        WM_ENGINE_DONE => {
            with_app(|a| a.on_engine_done(wp));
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
        m if m != 0 && m == TASKBAR_CREATED.load(Ordering::Relaxed) => {
            with_app(|a| a.add_icon());
            0
        }
        // SAFETY: varsayılan işleyiciye olduğu gibi aktarıyoruz.
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

fn parse_config() -> Result<(Config, Vec<String>)> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = if args.is_empty() {
        RunOpts {
            preset: Some(PresetName::Turkey),
            ..RunOpts::default()
        }
    } else {
        TrayCli::try_parse()
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .opts
    };
    let cfg = Config::from_opts(&opts).map_err(anyhow::Error::msg)?;
    Ok((cfg, args))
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
        Ok(hwnd)
    }
}

/// Tepsi uygulamasının giriş noktası.
pub fn run() -> Result<()> {
    let exe = exe_path()?;
    let log_path = exe.with_file_name("kapikulu-tray.log");
    let raw: Vec<String> = std::env::args().skip(1).collect();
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
    if raw.is_empty() && !installed && !setup::offer_install()? {
        return Ok(());
    }
    let (cfg, args) = parse_config()?;
    if !single_instance() {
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
    };
    app.add_icon();
    APP.with(|a| *a.borrow_mut() = Some(app));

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
                    "Kapıkulu başlatılamadı:\n\n{e:#}\n\nSimge tepside duruyor; menüden \"Etkin\" ile tekrar deneyebilirsiniz."
                ),
                true,
            );
        }
        None => {}
    }

    // SAFETY: standart mesaj döngüsü.
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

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
