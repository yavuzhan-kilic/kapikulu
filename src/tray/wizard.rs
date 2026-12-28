//! Kurulum sihirbazı. Windows'un kendi "Aero Wizard" penceresini kullanıyor,
//! yani gördüğün pencere diğer Windows kurulumlarındakiyle aynı.
//!
//! Üç sayfa var:
//! 1. Karşılama: ne kurulacağı, nereye kurulacağı ve iki seçenek.
//! 2. İlerleme: dosyalar kopyalanırken ilerleme çubuğu. İş ayrı bir thread'de
//!    yapılıyor, pencere donmasın diye.
//! 3. Bitiş: "şimdi başlat" seçeneği.
//!
//! Sayfaların düzeni exe'ye gömülü (bkz. build.rs). Yazıların hepsini burada,
//! pencere açılırken koyuyoruz.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use tracing::{error, warn};
use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{
    BST_CHECKED, BST_UNCHECKED, CheckDlgButton, ICC_PROGRESS_CLASS, INITCOMMONCONTROLSEX,
    InitCommonControlsEx, IsDlgButtonChecked, NMHDR, PBM_SETPOS, PROPSHEETHEADERW_V2,
    PROPSHEETPAGEW, PSBTN_CANCEL, PSH_AEROWIZARD, PSH_PROPSHEETPAGE, PSH_USEHICON, PSH_WIZARD,
    PSM_ENABLEWIZBUTTONS, PSM_PRESSBUTTON, PSM_SETBUTTONTEXT, PSM_SETCURSEL, PSM_SETNEXTTEXTW,
    PSM_SETWIZBUTTONS, PSM_SHOWWIZBUTTONS, PSN_QUERYCANCEL, PSN_SETACTIVE, PSN_WIZFINISH,
    PSN_WIZNEXT, PSP_USEHEADERTITLE, PSWIZB_CANCEL, PSWIZB_FINISH, PSWIZB_NEXT, PropertySheetW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BN_CLICKED, DWLP_MSGRESULT, DestroyIcon, GetDlgItem, GetParent, PostMessageW, SW_HIDE,
    SendDlgItemMessageW, SendMessageW, SetDlgItemTextW, SetWindowLongPtrW, ShowWindow, WM_APP,
    WM_COMMAND, WM_INITDIALOG, WM_NOTIFY,
};

use super::setup::{self, InstallOpts};
use super::wizard_ids::*;
use super::{autostart, icon, wide};
use crate::install;

/// Sihirbazın sonucu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Kuruldu; `launch` ise kurulu kopya başlatılmalı.
    Installed { launch: bool },
    /// "Kurmadan çalıştır" seçildi.
    Portable,
    /// Güncelleme yerine kurulu olan açılmak istendi.
    OpenInstalled,
    /// İptal edildi (ya da kurulum hata verdi).
    Cancelled,
}

struct State {
    /// Güncelleniyorsa kurulu sürüm.
    update_from: Option<String>,
    allow_portable: bool,
    opts: InstallOpts,
    outcome: Outcome,
    pct: u32,
    status: String,
    detail: String,
    error: Option<String>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);
/// Kurulum sürerken iptal düğmesi çalışmasın.
static INSTALLING: AtomicBool = AtomicBool::new(false);

const WM_PROGRESS: u32 = WM_APP + 10;
const WM_DONE: u32 = WM_APP + 11;

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> Option<R> {
    let mut g = STATE.lock().unwrap_or_else(|e| e.into_inner());
    g.as_mut().map(f)
}

/// Sihirbazı gösterir. Pencere hiç açılamazsa `None` döner; o zaman eski
/// soru kutularıyla kurulum yapılabilir.
pub fn run(update_from: Option<String>, allow_portable: bool) -> Option<Outcome> {
    let updating = update_from.is_some();
    *STATE.lock().unwrap_or_else(|e| e.into_inner()) = Some(State {
        update_from,
        allow_portable,
        opts: InstallOpts {
            desktop: true,
            autostart: false,
        },
        outcome: Outcome::Cancelled,
        pct: 0,
        status: String::new(),
        detail: String::new(),
        error: None,
    });

    let caption = wide("Kapıkulu Kurulumu");
    let titles = [
        wide(if updating {
            "Kapıkulu'yu güncelle"
        } else {
            "Kapıkulu'yu bu bilgisayara kur"
        }),
        wide(if updating {
            "Güncelleniyor..."
        } else {
            "Kuruluyor..."
        }),
        wide(if updating {
            "Güncelleme tamamlandı"
        } else {
            "Kurulum tamamlandı"
        }),
    ];
    type Proc = unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> isize;
    let pages: [(u16, Proc); 3] = [
        (PAGE_WELCOME, welcome_proc),
        (PAGE_PROGRESS, progress_proc),
        (PAGE_FINISH, finish_proc),
    ];

    // SAFETY: Bütün dizeler ve dizi PropertySheetW (modal) dönene kadar yaşıyor.
    // Sayfa şablonları exe'ye gömülü kaynaklar.
    let result = unsafe {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_PROGRESS_CLASS,
        };
        InitCommonControlsEx(&icc);
        let hinst = GetModuleHandleW(std::ptr::null());
        let mut psp: Vec<PROPSHEETPAGEW> = pages
            .iter()
            .zip(&titles)
            .map(|((id, proc), title)| {
                let mut p = PROPSHEETPAGEW {
                    dwSize: size_of::<PROPSHEETPAGEW>() as u32,
                    dwFlags: PSP_USEHEADERTITLE,
                    hInstance: hinst,
                    pfnDlgProc: Some(*proc),
                    pszHeaderTitle: title.as_ptr(),
                    ..Default::default()
                };
                p.Anonymous1.pszTemplate = usize::from(*id) as *const u16;
                p
            })
            .collect();
        let hicon = icon::create(icon::GREEN);
        let mut hdr = PROPSHEETHEADERW_V2 {
            dwSize: size_of::<PROPSHEETHEADERW_V2>() as u32,
            dwFlags: PSH_WIZARD | PSH_AEROWIZARD | PSH_PROPSHEETPAGE | PSH_USEHICON,
            hInstance: hinst,
            pszCaption: caption.as_ptr(),
            nPages: psp.len() as u32,
            ..Default::default()
        };
        hdr.Anonymous1.hIcon = hicon;
        hdr.Anonymous3.ppsp = psp.as_mut_ptr();
        // Geliştirirken sayfalara bakmak için (sadece debug derlemede).
        #[cfg(debug_assertions)]
        if let Some(n) = std::env::var("KAPIKULU_WIZARD_PAGE")
            .ok()
            .and_then(|s| s.parse().ok())
        {
            hdr.Anonymous2.nStartPage = n;
        }
        let r = PropertySheetW(&mut hdr);
        if !hicon.is_null() {
            DestroyIcon(hicon);
        }
        r
    };
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner()).take();
    if result < 0 {
        warn!("kurulum sihirbazı açılamadı");
        return None;
    }
    state.map(|s| s.outcome)
}

// ---------------------------------------------------------------------------
// Küçük yardımcılar
// ---------------------------------------------------------------------------

fn set_text(hdlg: HWND, id: i32, text: &str) {
    let w = wide(text);
    // SAFETY: dize null ile bitiyor, çağrı süresince yaşıyor.
    unsafe { SetDlgItemTextW(hdlg, id, w.as_ptr()) };
}

fn set_checked(hdlg: HWND, id: i32, on: bool) {
    // SAFETY: düz Win32 çağrısı.
    unsafe { CheckDlgButton(hdlg, id, if on { BST_CHECKED } else { BST_UNCHECKED }) };
}

fn is_checked(hdlg: HWND, id: i32) -> bool {
    // SAFETY: düz Win32 çağrısı.
    unsafe { IsDlgButtonChecked(hdlg, id) == BST_CHECKED }
}

fn sheet(hdlg: HWND) -> HWND {
    // SAFETY: sayfanın üstü sihirbaz penceresi.
    unsafe { GetParent(hdlg) }
}

fn send(hdlg: HWND, msg: u32, wp: usize, lp: isize) {
    // SAFETY: sihirbaz penceresine belgelenmiş PSM_* mesajları gidiyor.
    unsafe { SendMessageW(sheet(hdlg), msg, wp, lp) };
}

fn set_button_text(hdlg: HWND, button: u32, text: &str) {
    let w = wide(text);
    send(
        hdlg,
        PSM_SETBUTTONTEXT,
        button as usize,
        w.as_ptr() as isize,
    );
}

/// Bildirim cevabını sayfaya yazar ve "işledim" der.
fn reply(hdlg: HWND, value: isize) -> isize {
    // SAFETY: diyalog penceresinin sonuç alanı.
    unsafe { SetWindowLongPtrW(hdlg, DWLP_MSGRESULT as i32, value) };
    1
}

/// WM_NOTIFY'daki bildirim kodu.
fn notify_code(lp: LPARAM) -> u32 {
    // SAFETY: WM_NOTIFY'da lParam her zaman geçerli bir NMHDR gösteriyor.
    unsafe { (*(lp as *const NMHDR)).code }
}

// ---------------------------------------------------------------------------
// 1. Karşılama
// ---------------------------------------------------------------------------

unsafe extern "system" fn welcome_proc(hdlg: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    match msg {
        WM_INITDIALOG => {
            let (update_from, allow_portable) =
                with_state(|s| (s.update_from.clone(), s.allow_portable)).unwrap_or((None, false));
            let cur = env!("CARGO_PKG_VERSION");
            let intro = match &update_from {
                Some(v) => format!(
                    "Bu bilgisayarda Kapıkulu {v} kurulu. Devam ederseniz {cur} sürümüne \
                     güncellenecek. Ayarlarınız korunur."
                ),
                None => "Kapıkulu, internet servis sağlayıcılarının uyguladığı DPI tabanlı \
                         engelleri aşmanıza yardım eden küçük bir araçtır. Saatin yanında bir \
                         simge olarak çalışır."
                    .to_string(),
            };
            set_text(hdlg, IDC_INTRO, &intro);
            set_text(hdlg, IDC_PATH_LABEL, "Kurulum klasörü:");
            let dir = install::install_dir()
                .map(|d| d.display().to_string())
                .unwrap_or_default();
            set_text(hdlg, IDC_PATH, &dir);
            set_text(hdlg, IDC_DESKTOP, "Masaüstüne kısayol ekle");
            set_text(hdlg, IDC_AUTOSTART, "Windows açılınca Kapıkulu'yu başlat");
            set_text(
                hdlg,
                IDC_NOTE,
                "Kapıkulu açık kaynaklıdır ve MIT lisansıyla, hiçbir garanti verilmeden sunulur. \
                 İstediğiniz zaman Ayarlar → Uygulamalar bölümünden kaldırabilirsiniz.",
            );
            let updating = update_from.is_some();
            set_checked(
                hdlg,
                IDC_DESKTOP,
                !updating || install::desktop_shortcut_exists(),
            );
            set_checked(hdlg, IDC_AUTOSTART, updating && autostart::is_enabled());
            if updating {
                set_text(hdlg, IDC_PORTABLE, "Kurulu olanı aç");
            } else if allow_portable {
                set_text(hdlg, IDC_PORTABLE, "Kurmadan çalıştır");
            } else {
                // SAFETY: kendi kontrolümüz.
                unsafe { ShowWindow(GetDlgItem(hdlg, IDC_PORTABLE), SW_HIDE) };
            }
            1
        }
        WM_COMMAND => {
            let id = (wp & 0xFFFF) as i32;
            let code = ((wp >> 16) & 0xFFFF) as u32;
            if id == IDC_PORTABLE && code == BN_CLICKED {
                with_state(|s| {
                    s.outcome = if s.update_from.is_some() {
                        Outcome::OpenInstalled
                    } else {
                        Outcome::Portable
                    };
                });
                // SAFETY: sihirbaza "İptal"e basılmış gibi kapanmasını söylüyoruz.
                unsafe { PostMessageW(sheet(hdlg), PSM_PRESSBUTTON, PSBTN_CANCEL as usize, 0) };
                return 1;
            }
            0
        }
        WM_NOTIFY => match notify_code(lp) {
            PSN_SETACTIVE => {
                send(hdlg, PSM_SETWIZBUTTONS, 0, PSWIZB_NEXT as isize);
                let updating = with_state(|s| s.update_from.is_some()).unwrap_or(false);
                let next = wide(if updating { "Güncelle" } else { "Kur" });
                send(hdlg, PSM_SETNEXTTEXTW, 0, next.as_ptr() as isize);
                reply(hdlg, 0)
            }
            PSN_WIZNEXT => {
                let opts = InstallOpts {
                    desktop: is_checked(hdlg, IDC_DESKTOP),
                    autostart: is_checked(hdlg, IDC_AUTOSTART),
                };
                with_state(|s| s.opts = opts);
                reply(hdlg, 0)
            }
            _ => 0,
        },
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// 2. İlerleme
// ---------------------------------------------------------------------------

fn start_install(hdlg: HWND) {
    let Some(opts) = with_state(|s| s.opts) else {
        return;
    };
    INSTALLING.store(true, Ordering::SeqCst);
    // HWND bir işaretçi ve thread'ler arasında taşınamıyor; sayı olarak geçiriyoruz.
    let page = hdlg as usize;
    std::thread::spawn(move || {
        let post = |msg: u32| {
            // SAFETY: pencere yaşıyor (kurulum bitmeden kapanamıyor), PostMessageW
            // başka thread'den çağrılabilir.
            unsafe { PostMessageW(page as HWND, msg, 0, 0) };
        };
        let r = setup::install_steps(&opts, &mut |pct, status, detail| {
            with_state(|s| {
                s.pct = pct;
                s.status = status.to_string();
                s.detail = detail.to_string();
            });
            post(WM_PROGRESS);
        });
        if let Err(e) = &r {
            error!("kurulum başarısız: {e:#}");
            with_state(|s| s.error = Some(format!("{e:#}")));
        }
        post(WM_DONE);
    });
}

unsafe extern "system" fn progress_proc(hdlg: HWND, msg: u32, _wp: WPARAM, lp: LPARAM) -> isize {
    match msg {
        WM_INITDIALOG => 1,
        WM_PROGRESS => {
            if let Some((pct, status, detail)) =
                with_state(|s| (s.pct, s.status.clone(), s.detail.clone()))
            {
                // SAFETY: kendi ilerleme çubuğumuz.
                unsafe { SendDlgItemMessageW(hdlg, IDC_PROGRESS, PBM_SETPOS, pct as usize, 0) };
                set_text(hdlg, IDC_STATUS, &status);
                set_text(hdlg, IDC_DETAIL, &detail);
            }
            1
        }
        WM_DONE => {
            INSTALLING.store(false, Ordering::SeqCst);
            match with_state(|s| s.error.clone()).flatten() {
                Some(err) => {
                    set_text(hdlg, IDC_STATUS, "Kurulum tamamlanamadı.");
                    set_text(hdlg, IDC_DETAIL, &err);
                    send(
                        hdlg,
                        PSM_ENABLEWIZBUTTONS,
                        PSWIZB_CANCEL as usize,
                        PSWIZB_CANCEL as isize,
                    );
                    set_button_text(hdlg, PSWIZB_CANCEL, "Kapat");
                }
                None => send(hdlg, PSM_SETCURSEL, 2, 0),
            }
            1
        }
        WM_NOTIFY => match notify_code(lp) {
            PSN_SETACTIVE => {
                send(hdlg, PSM_SETWIZBUTTONS, 0, 0);
                send(hdlg, PSM_ENABLEWIZBUTTONS, 0, PSWIZB_CANCEL as isize);
                set_text(hdlg, IDC_STATUS, "Hazırlanıyor...");
                start_install(hdlg);
                reply(hdlg, 0)
            }
            // Kurulum sürerken kapatılmasın; yarım kurulum bırakmayalım.
            PSN_QUERYCANCEL => reply(hdlg, isize::from(INSTALLING.load(Ordering::SeqCst))),
            _ => 0,
        },
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// 3. Bitiş
// ---------------------------------------------------------------------------

unsafe extern "system" fn finish_proc(hdlg: HWND, msg: u32, _wp: WPARAM, lp: LPARAM) -> isize {
    match msg {
        WM_INITDIALOG => {
            set_text(
                hdlg,
                IDC_DONE,
                "Kapıkulu kullanıma hazır. Başlatınca saatin yanındaki bildirim alanında \
                 Kapıkulu simgesini göreceksiniz. Ayarlar için simgeye tıklayın.\n\n\
                 Simge görünmüyorsa saatin yanındaki ^ okuna bakın.",
            );
            set_text(hdlg, IDC_LAUNCH, "Kapıkulu'yu şimdi başlat");
            set_checked(hdlg, IDC_LAUNCH, true);
            1
        }
        WM_NOTIFY => match notify_code(lp) {
            PSN_SETACTIVE => {
                send(hdlg, PSM_SETWIZBUTTONS, 0, PSWIZB_FINISH as isize);
                send(hdlg, PSM_SHOWWIZBUTTONS, 0, PSWIZB_CANCEL as isize);
                set_button_text(hdlg, PSWIZB_FINISH, "Bitir");
                reply(hdlg, 0)
            }
            PSN_WIZFINISH => {
                let launch = is_checked(hdlg, IDC_LAUNCH);
                with_state(|s| s.outcome = Outcome::Installed { launch });
                reply(hdlg, 0)
            }
            _ => 0,
        },
        _ => 0,
    }
}
