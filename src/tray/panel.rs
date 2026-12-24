//! Kapıkulu penceresi: durum, açma kapama düğmesi ve ayarlar.
//!
//! Pencereyi kapatmak programı kapatmıyor, sadece gizliyor; simge saatin
//! yanında kalıyor. Yapılan her iş menüdekiyle aynı koda (`handle_command`)
//! gidiyor, burada sadece görünüş var.
//!
//! Satırlar aslında kendi çizdiğimiz Windows düğmeleri. Böylece klavyeyle
//! gezinme ve ekran okuyucu desteği hazır geliyor.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use anyhow::{Result, bail};
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CLEARTYPE_QUALITY, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW,
    CreateSolidBrush, DEFAULT_CHARSET, DT_CENTER, DT_END_ELLIPSIS, DT_NOPREFIX, DT_SINGLELINE,
    DT_VCENTER, DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect, HDC, InvalidateRect,
    PAINTSTRUCT, SRCCOPY, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
};
use windows_sys::Win32::Graphics::GdiPlus::{
    FillModeAlternate, GdipAddPathArc, GdipClosePathFigure, GdipCreateFromHDC, GdipCreatePath,
    GdipCreatePen1, GdipCreateSolidFill, GdipDeleteBrush, GdipDeleteGraphics, GdipDeletePath,
    GdipDeletePen, GdipDrawLine, GdipDrawPath, GdipFillPath, GdipSetSmoothingMode, GdiplusStartup,
    GdiplusStartupInput, GpGraphics, SmoothingModeAntiAlias, UnitPixel,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::UI::Controls::{
    DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_NOFOCUSRECT, ODS_SELECTED, WM_MOUSELEAVE,
};
use windows_sys::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForWindow};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, GetFocus, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent,
};
use windows_sys::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, BN_CLICKED, BN_DOUBLECLICKED, BS_OWNERDRAW, CW_USEDEFAULT, CreatePopupMenu,
    CreateWindowExW, DI_NORMAL, DefWindowProcW, DestroyIcon, DestroyMenu, DrawIconEx,
    GetClientRect, GetDlgItem, GetWindowRect, IDC_ARROW, IDCANCEL, IDOK, IsDialogMessageW,
    IsIconic, IsWindowVisible, LoadCursorW, LoadIconW, MF_CHECKED, MF_STRING, MFT_RADIOCHECK, MSG,
    PostMessageW, RegisterClassW, SW_HIDE, SW_RESTORE, SW_SHOW, SWP_NOACTIVATE, SWP_NOMOVE,
    SWP_NOZORDER, SetForegroundWindow, SetWindowPos, SetWindowTextW, ShowWindow, TPM_RETURNCMD,
    TPM_RIGHTALIGN, TrackPopupMenu, WM_APP, WM_CLOSE, WM_COMMAND, WM_DPICHANGED, WM_DRAWITEM,
    WM_ERASEBKGND, WM_MOUSEMOVE, WM_PAINT, WM_SETTINGCHANGE, WNDCLASSW, WS_CAPTION, WS_CHILD,
    WS_CLIPCHILDREN, WS_MINIMIZEBOX, WS_SYSMENU, WS_TABSTOP,
};

use super::{
    APP_NAME, ID_AUTOSTART, ID_HOTSPOT, ID_INSTALL, ID_LOG, ID_PROFILE_BASE, ID_TEST, ID_TOGGLE,
    ID_UPDATE, MenuState, handle_command, icon, wide, with_app,
};
use crate::config::PresetName;

const CLASS: &str = "KapikuluPanel";
const WM_REFRESH: u32 = WM_APP + 1;
const STYLE: u32 = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;

/// Profil listesini açan satır; menüde karşılığı yok.
const ID_PROFILES: usize = 50;
/// Düğme numaraları bunun üstüne ekleniyor. 1 ve 2'yi Windows, Enter ve Esc
/// için kullanıyor; menü numaralarıyla karışmasın.
const CTRL_BASE: usize = 1000;
/// Penceredeki bütün düğmeler, yukarıdan aşağı (Tab sırası da bu).
const CONTROLS: [usize; 8] = [
    ID_TOGGLE,
    ID_UPDATE,
    ID_PROFILES,
    ID_HOTSPOT,
    ID_AUTOSTART,
    ID_INSTALL,
    ID_TEST,
    ID_LOG,
];

// Ölçüler %100 ölçeklemeye göre.
const WIDTH: i32 = 440;
const MARGIN: i32 = 16;
const HEADER_H: i32 = 88;
const ROW_H: i32 = 60;
const ROW_GAP: i32 = 4;
const GROUP_GAP: i32 = 16;
const TOGGLE_W: i32 = 96;
const TOGGLE_H: i32 = 34;

/// Farenin üstünde durduğu düğme (`HWND`), yoksa 0.
static HOT: AtomicUsize = AtomicUsize::new(0);
static VISIBLE: AtomicBool = AtomicBool::new(false);

#[derive(Clone)]
struct Panel {
    hwnd: HWND,
    /// Tepsi simgesinin gizli penceresi; komutlar ona gidiyor.
    tray: HWND,
    state: MenuState,
    dark: bool,
}

thread_local! {
    static PANEL: RefCell<Option<Panel>> = const { RefCell::new(None) };
}

/// Durumun kopyası. Pencere işlemleri bizi tekrar çağırabildiği için ödünç
/// alınmış halde hiçbir Win32 çağrısı yapmıyoruz.
fn snapshot() -> Option<Panel> {
    PANEL.with(|p| p.try_borrow().ok()?.clone())
}

// ---------------------------------------------------------------------------
// İçerik
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Switch(bool),
    /// Liste açıyor.
    List,
    /// Bir iş yapıyor ya da başka pencere açıyor.
    Link,
}

struct Row {
    cmd: usize,
    title: String,
    sub: String,
    kind: Kind,
    enabled: bool,
    /// Üstünde boşluk var mı (yeni grup)?
    group: bool,
}

fn rows(s: &MenuState) -> Vec<Row> {
    let row = |cmd, title: &str, sub: &str, kind| Row {
        cmd,
        title: title.into(),
        sub: sub.into(),
        kind,
        enabled: true,
        group: false,
    };
    let editable = s.profile.is_some() && !s.testing;
    let mut v = Vec::new();
    if let Some(tag) = &s.update {
        v.push(row(
            ID_UPDATE,
            &format!("Yeni sürüm var: {tag}"),
            "İndirme sayfasını açar",
            Kind::Link,
        ));
    }
    v.push(Row {
        enabled: editable,
        group: s.update.is_some(),
        ..row(
            ID_PROFILES,
            "Profil",
            s.profile
                .map_or("Komut satırından verilen özel ayar", PresetName::label),
            Kind::List,
        )
    });
    v.push(Row {
        enabled: editable,
        ..row(
            ID_HOTSPOT,
            "Hotspot modu",
            if s.hotspot {
                "Açtıktan sonra telefonun hotspot'una yeniden bağlanın"
            } else {
                "Telefonun hotspot'unu kullanırken açın"
            },
            Kind::Switch(s.hotspot),
        )
    });
    v.push(if s.installed {
        row(
            ID_AUTOSTART,
            "Windows ile başlat",
            "Oturum açınca kendiliğinden çalışır",
            Kind::Switch(s.autostart),
        )
    } else {
        row(
            ID_INSTALL,
            "Bilgisayara kur",
            "Windows ile başlaması için kurulu olması gerekiyor",
            Kind::Link,
        )
    });
    v.push(Row {
        enabled: editable,
        group: true,
        ..row(
            ID_TEST,
            "Bağlantımı test et",
            "Profilleri dener, en iyisini seçer; yarım dakika sürer",
            Kind::Link,
        )
    });
    v.push(row(
        ID_LOG,
        "Günlüğü aç",
        "Bir sorun olursa nedeni burada yazar",
        Kind::Link,
    ));
    v
}

/// Üstteki durum yazısı ve açıklaması.
fn status(s: &MenuState) -> (&'static str, &'static str) {
    if s.testing {
        ("Test ediliyor", "Profiller tek tek deneniyor…")
    } else if s.running {
        ("Açık", "Kapıkulu çalışıyor")
    } else {
        ("Kapalı", "Bağlantınıza dokunulmuyor")
    }
}

fn toggle_text(s: &MenuState) -> &'static str {
    if s.running { "Kapat" } else { "Aç" }
}

/// Komut, x, y, genişlik, yükseklik.
type Place = (usize, i32, i32, i32, i32);

/// Düğmelerin yeri ve pencerenin yüksekliği.
fn layout(rows: &[Row]) -> (Vec<Place>, i32) {
    let mut v = vec![(
        ID_TOGGLE,
        WIDTH - MARGIN - TOGGLE_W,
        (HEADER_H - TOGGLE_H) / 2,
        TOGGLE_W,
        TOGGLE_H,
    )];
    let mut y = HEADER_H;
    for r in rows {
        if r.group {
            y += GROUP_GAP - ROW_GAP;
        }
        v.push((r.cmd, MARGIN, y, WIDTH - 2 * MARGIN, ROW_H));
        y += ROW_H + ROW_GAP;
    }
    (v, y - ROW_GAP + MARGIN)
}

// ---------------------------------------------------------------------------
// Çizim
// ---------------------------------------------------------------------------

/// Renkler 0xRRGGBB.
struct Theme {
    bg: u32,
    card: u32,
    hover: u32,
    border: u32,
    text: u32,
    dim: u32,
    off: u32,
    accent: u32,
    on_accent: u32,
}

const LIGHT: Theme = Theme {
    bg: 0xF3F3F3,
    card: 0xFFFFFF,
    hover: 0xF7F7F7,
    border: 0xE3E3E3,
    text: 0x1B1B1B,
    dim: 0x5D5D5D,
    off: 0xA6A6A6,
    accent: 0x1B7F3A,
    on_accent: 0xFFFFFF,
};

const DARK: Theme = Theme {
    bg: 0x202020,
    card: 0x2B2B2B,
    hover: 0x333333,
    border: 0x3A3A3A,
    text: 0xFFFFFF,
    dim: 0xC2C2C2,
    off: 0x757575,
    accent: 0x4CC26D,
    on_accent: 0x0B1F11,
};

fn theme(dark: bool) -> &'static Theme {
    if dark { &DARK } else { &LIGHT }
}

fn system_is_dark() -> bool {
    #[cfg(debug_assertions)]
    if let Ok(t) = std::env::var("KAPIKULU_PANEL_THEME") {
        return t == "koyu";
    }
    let key = wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let name = wide("AppsUseLightTheme");
    let (mut v, mut size) = (1u32, 4u32);
    // SAFETY: 4 baytlık çıktı alanı ve boyutu doğru veriliyor.
    let r = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&raw mut v).cast(),
            &mut size,
        )
    };
    r == ERROR_SUCCESS && v == 0
}

/// 0xRRGGBB → GDI'ın 0x00BBGGRR'si.
fn gdi_color(c: u32) -> u32 {
    (c & 0xFF) << 16 | (c & 0xFF00) | c >> 16
}

/// Bellekte çizip tek seferde ekrana basan tuval (titreme olmasın diye).
struct Canvas {
    hdc: HDC,
    graphics: *mut GpGraphics,
    scale: f32,
}

impl Canvas {
    fn paint(target: HDC, w: i32, h: i32, scale: f32, bg: u32, draw: impl FnOnce(&Canvas)) {
        // SAFETY: burada açılan her nesne burada kapanıyor; bitmap silinmeden
        // önce DC'den çıkarılıyor.
        unsafe {
            let hdc = CreateCompatibleDC(target);
            let bmp = CreateCompatibleBitmap(target, w, h);
            let old = SelectObject(hdc, bmp);
            let brush = CreateSolidBrush(gdi_color(bg));
            let all = RECT {
                left: 0,
                top: 0,
                right: w,
                bottom: h,
            };
            FillRect(hdc, &all, brush);
            DeleteObject(brush);
            SetBkMode(hdc, TRANSPARENT as i32);
            let mut graphics = std::ptr::null_mut();
            GdipCreateFromHDC(hdc, &mut graphics);
            GdipSetSmoothingMode(graphics, SmoothingModeAntiAlias);
            draw(&Canvas {
                hdc,
                graphics,
                scale,
            });
            GdipDeleteGraphics(graphics);
            BitBlt(target, 0, 0, w, h, hdc, 0, 0, SRCCOPY);
            SelectObject(hdc, old);
            DeleteObject(bmp);
            DeleteDC(hdc);
        }
    }

    /// Yuvarlak köşeli kutu. Ölçüler ölçeklenmemiş; `fill`/`stroke` 0xRRGGBB.
    #[allow(clippy::too_many_arguments)]
    fn rounded(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        fill: Option<u32>,
        stroke: Option<(u32, f32)>,
    ) {
        let s = self.scale;
        // Kenar çizgisi piksele tam otursun.
        let (x, y, w, h) = (x * s + 0.5, y * s + 0.5, w * s - 1.0, h * s - 1.0);
        let d = (radius * 2.0 * s).min(w).min(h);
        // SAFETY: GDI+ nesneleri burada açılıp kapanıyor.
        unsafe {
            let mut path = std::ptr::null_mut();
            GdipCreatePath(FillModeAlternate, &mut path);
            GdipAddPathArc(path, x, y, d, d, 180.0, 90.0);
            GdipAddPathArc(path, x + w - d, y, d, d, 270.0, 90.0);
            GdipAddPathArc(path, x + w - d, y + h - d, d, d, 0.0, 90.0);
            GdipAddPathArc(path, x, y + h - d, d, d, 90.0, 90.0);
            GdipClosePathFigure(path);
            if let Some(c) = fill {
                let mut b = std::ptr::null_mut();
                GdipCreateSolidFill(0xFF00_0000 | c, &mut b);
                GdipFillPath(self.graphics, b.cast(), path);
                GdipDeleteBrush(b.cast());
            }
            if let Some((c, width)) = stroke {
                let mut p = std::ptr::null_mut();
                GdipCreatePen1(0xFF00_0000 | c, width * s, UnitPixel, &mut p);
                GdipDrawPath(self.graphics, p, path);
                GdipDeletePen(p);
            }
            GdipDeletePath(path);
        }
    }

    fn line(&self, pts: &[(f32, f32)], color: u32) {
        let s = self.scale;
        // SAFETY: kalem burada açılıp kapanıyor.
        unsafe {
            let mut p = std::ptr::null_mut();
            GdipCreatePen1(0xFF00_0000 | color, 1.4 * s, UnitPixel, &mut p);
            for w in pts.windows(2) {
                let ((x1, y1), (x2, y2)) = (w[0], w[1]);
                GdipDrawLine(self.graphics, p, x1 * s, y1 * s, x2 * s, y2 * s);
            }
            GdipDeletePen(p);
        }
    }

    /// Tek satır yazı; sığmazsa sonuna üç nokta geliyor.
    fn text(&self, s: &str, rect: (i32, i32, i32, i32), px: i32, bold: bool, c: u32, center: bool) {
        let f = |v: i32| (v as f32 * self.scale).round() as i32;
        let mut r = RECT {
            left: f(rect.0),
            top: f(rect.1),
            right: f(rect.0 + rect.2),
            bottom: f(rect.1 + rect.3),
        };
        let face = wide("Segoe UI");
        let mut t = wide(s);
        let align = if center { DT_CENTER } else { 0 };
        // SAFETY: yazı tipi silinmeden önce DC'den çıkarılıyor, dizeler null ile bitiyor.
        unsafe {
            let font = CreateFontW(
                -f(px),
                0,
                0,
                0,
                if bold { 600 } else { 400 },
                0,
                0,
                0,
                DEFAULT_CHARSET.into(),
                0,
                0,
                CLEARTYPE_QUALITY.into(),
                0,
                face.as_ptr(),
            );
            let old = SelectObject(self.hdc, font);
            SetTextColor(self.hdc, gdi_color(c));
            DrawTextW(
                self.hdc,
                t.as_mut_ptr(),
                -1,
                &mut r,
                DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS | align,
            );
            SelectObject(self.hdc, old);
            DeleteObject(font);
        }
    }

    fn switch(&self, x: f32, y: f32, on: bool, enabled: bool, t: &Theme) {
        let (w, h) = (40.0, 20.0);
        let (fill, stroke, knob) = match (on, enabled) {
            (true, true) => (Some(t.accent), None, t.on_accent),
            (true, false) => (Some(t.off), None, t.card),
            (false, true) => (None, Some((t.dim, 1.0)), t.dim),
            (false, false) => (None, Some((t.off, 1.0)), t.off),
        };
        self.rounded(x, y, w, h, h / 2.0, fill, stroke);
        let kx = if on { x + w - 16.0 } else { x + 4.0 };
        self.rounded(kx, y + 4.0, 12.0, 12.0, 6.0, Some(knob), None);
    }
}

fn scale_of(hwnd: HWND) -> f32 {
    // SAFETY: düz Win32 çağrısı.
    let dpi = unsafe { GetDpiForWindow(hwnd) };
    if dpi == 0 { 1.0 } else { dpi as f32 / 96.0 }
}

fn draw_header(p: &Panel, hdc: HDC) {
    let scale = scale_of(p.hwnd);
    let t = theme(p.dark);
    let mut rc = RECT::default();
    // SAFETY: çıktı yapısı geçerli.
    unsafe { GetClientRect(p.hwnd, &mut rc) };
    Canvas::paint(hdc, rc.right, rc.bottom, scale, t.bg, |c| {
        let f = |v: i32| (v as f32 * scale).round() as i32;
        let size = f(48);
        let color = if p.state.running {
            icon::GREEN
        } else {
            icon::GRAY
        };
        let ico = icon::create_sized(size, color);
        // SAFETY: simge burada çizilip siliniyor.
        unsafe {
            DrawIconEx(
                c.hdc,
                f(MARGIN + 4),
                f((HEADER_H - 48) / 2),
                ico,
                size,
                size,
                0,
                std::ptr::null_mut(),
                DI_NORMAL,
            );
            DestroyIcon(ico);
        }
        let (title, sub) = status(&p.state);
        let x = MARGIN + 4 + 48 + 16;
        let w = WIDTH - x - MARGIN - TOGGLE_W - 12;
        c.text(title, (x, 20, w, 28), 20, true, t.text, false);
        c.text(sub, (x, 47, w, 20), 13, false, t.dim, false);
    });
}

fn draw_button(p: &Panel, d: &DRAWITEMSTRUCT) {
    let t = theme(p.dark);
    let scale = scale_of(p.hwnd);
    let (pw, ph) = (d.rcItem.right, d.rcItem.bottom);
    let (w, h) = (pw as f32 / scale, ph as f32 / scale);
    let has = |f| d.itemState & f != 0;
    let enabled = !has(ODS_DISABLED);
    let hot = enabled && HOT.load(Ordering::Relaxed) == d.hwndItem as usize;
    let pressed = has(ODS_SELECTED);
    let focus = has(ODS_FOCUS) && !has(ODS_NOFOCUSRECT);
    let cmd = (d.CtlID as usize).wrapping_sub(CTRL_BASE);
    Canvas::paint(d.hDC, pw, ph, scale, t.bg, |c| {
        let card = if hot || pressed { t.hover } else { t.card };
        if cmd == ID_TOGGLE {
            // "Aç" öne çıksın, "Kapat" sakin dursun.
            let primary = enabled && !p.state.running;
            let (fill, border, text) = if primary {
                (t.accent, t.accent, t.on_accent)
            } else {
                (card, t.border, if enabled { t.text } else { t.off })
            };
            c.rounded(0.0, 0.0, w, h, 5.0, Some(fill), Some((border, 1.0)));
            c.text(
                toggle_text(&p.state),
                (0, 0, w as i32, h as i32),
                14,
                primary,
                text,
                true,
            );
        } else if let Some(r) = rows(&p.state).into_iter().find(|r| r.cmd == cmd) {
            c.rounded(0.0, 0.0, w, h, 6.0, Some(card), Some((t.border, 1.0)));
            let (title, sub) = if enabled {
                (t.text, t.dim)
            } else {
                (t.off, t.off)
            };
            let tw = w as i32 - 16 - 68;
            c.text(&r.title, (16, 10, tw, 20), 14, false, title, false);
            c.text(&r.sub, (16, 30, tw, 18), 12, false, sub, false);
            let mid = h / 2.0;
            let x = w - 28.0;
            match r.kind {
                Kind::Switch(on) => c.switch(w - 56.0, mid - 10.0, on, enabled, t),
                Kind::List => c.line(
                    &[(x, mid - 2.5), (x + 5.0, mid + 2.5), (x + 10.0, mid - 2.5)],
                    sub,
                ),
                Kind::Link => c.line(
                    &[(x + 3.0, mid - 5.0), (x + 8.0, mid), (x + 3.0, mid + 5.0)],
                    sub,
                ),
            }
        }
        if focus {
            c.rounded(1.0, 1.0, w - 2.0, h - 2.0, 5.0, None, Some((t.text, 2.0)));
        }
    });
}

// ---------------------------------------------------------------------------
// Pencere
// ---------------------------------------------------------------------------

/// Pencereyi gösterir (ilk seferde oluşturur) ve öne getirir.
pub fn show(tray: HWND) -> Result<()> {
    let Some(state) = with_app(|a| a.menu_state()) else {
        return Ok(());
    };
    show_with(tray, state)
}

pub fn show_with(tray: HWND, state: MenuState) -> Result<()> {
    let hwnd = match snapshot() {
        Some(p) => p.hwnd,
        None => {
            let hwnd = create()?;
            PANEL.with(|p| {
                *p.borrow_mut() = Some(Panel {
                    hwnd,
                    tray,
                    state: state.clone(),
                    dark: system_is_dark(),
                });
            });
            apply_theme();
            hwnd
        }
    };
    apply(state);
    // SAFETY: kendi penceremiz.
    unsafe {
        let cmd = if IsIconic(hwnd) != 0 {
            SW_RESTORE
        } else {
            SW_SHOW
        };
        ShowWindow(hwnd, cmd);
        SetForegroundWindow(hwnd);
    }
    VISIBLE.store(true, Ordering::Relaxed);
    Ok(())
}

/// Pencere açık mı? Açıksa durum zaten orada göründüğü için bildirim göstermiyoruz.
pub fn is_visible() -> bool {
    VISIBLE.load(Ordering::Relaxed)
        // SAFETY: düz Win32 çağrıları.
        && snapshot().is_some_and(|p| unsafe { IsWindowVisible(p.hwnd) != 0 && IsIconic(p.hwnd) == 0 })
}

/// Durum değişti; pencere sıradaki mesajda kendini yeniler. Mesaj bıraktığımız
/// için `App` ödünç alınmışken de çağrılabilir.
pub fn refresh() {
    if let Some(p) = snapshot() {
        // SAFETY: kendi penceremiz.
        unsafe { PostMessageW(p.hwnd, WM_REFRESH, 0, 0) };
    }
}

/// Tab, boşluk, Enter ve Esc için; mesajı işlediyse `true`.
pub fn dialog_message(msg: &MSG) -> bool {
    // SAFETY: mesaj az önce GetMessageW'den geldi.
    snapshot().is_some_and(|p| unsafe { IsDialogMessageW(p.hwnd, msg) != 0 })
}

fn create() -> Result<HWND> {
    // SAFETY: dizeler çağrılar bitene kadar yaşıyor. GDI+ program kapanana
    // kadar açık kalıyor, kapatmaya gerek yok.
    unsafe {
        let mut token = 0usize;
        let input = GdiplusStartupInput {
            GdiplusVersion: 1,
            ..Default::default()
        };
        if GdiplusStartup(&mut token, &input, std::ptr::null_mut()) != 0 {
            bail!("GDI+ başlatılamadı");
        }
        let hinst = GetModuleHandleW(std::ptr::null());
        let class = wide(CLASS);
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: hinst,
            hIcon: LoadIconW(hinst, std::ptr::without_provenance(1)), // exe'nin kendi simgesi
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            lpszClassName: class.as_ptr(),
            ..std::mem::zeroed()
        };
        // Önceki deneme yarıda kaldıysa sınıf zaten kayıtlı; sorun değil.
        RegisterClassW(&wc);
        let title = wide(APP_NAME);
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            STYLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            WIDTH,
            400,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            bail!("pencere oluşturulamadı");
        }
        let button = wide("BUTTON");
        for cmd in CONTROLS {
            let b = CreateWindowExW(
                0,
                button.as_ptr(),
                std::ptr::null(),
                WS_CHILD | WS_TABSTOP | BS_OWNERDRAW as u32,
                0,
                0,
                0,
                0,
                hwnd,
                (CTRL_BASE + cmd) as *mut _,
                hinst,
                std::ptr::null(),
            );
            SetWindowSubclass(b, Some(hover_proc), 1, 0);
        }
        Ok(hwnd)
    }
}

/// Temayı okuyup başlık çubuğuna da uygular.
fn apply_theme() {
    let dark = system_is_dark();
    let hwnd = PANEL.with(|p| {
        p.try_borrow_mut().ok()?.as_mut().map(|p| {
            p.dark = dark;
            p.hwnd
        })
    });
    if let Some(hwnd) = hwnd {
        let v = i32::from(dark);
        // SAFETY: 4 baytlık BOOL; eski Windows'ta hata döner, önemsiz.
        unsafe {
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                (&raw const v).cast(),
                4,
            )
        };
    }
}

/// Yeni durumu kaydedip düğmeleri yerleştirir ve pencereyi yeniden çizdirir.
fn apply(state: MenuState) {
    let hwnd = PANEL.with(|p| {
        p.try_borrow_mut().ok()?.as_mut().map(|p| {
            p.state = state.clone();
            p.hwnd
        })
    });
    let Some(hwnd) = hwnd else { return };
    let rows = rows(&state);
    let (places, height) = layout(&rows);
    let scale = scale_of(hwnd);
    let f = |v: i32| (v as f32 * scale).round() as i32;
    let flags = SWP_NOZORDER | SWP_NOACTIVATE;
    // SAFETY: kendi penceremiz ve düğmelerimiz; dizeler çağrı süresince yaşıyor.
    unsafe {
        for cmd in CONTROLS {
            let b = GetDlgItem(hwnd, (CTRL_BASE + cmd) as i32);
            let Some(&(_, x, y, w, h)) = places.iter().find(|p| p.0 == cmd) else {
                ShowWindow(b, SW_HIDE);
                continue;
            };
            // Düğmenin metni ekranda görünmüyor, ekran okuyucu için.
            let (name, enabled) = match rows.iter().find(|r| r.cmd == cmd) {
                Some(r) => {
                    let name = match r.kind {
                        Kind::Switch(on) => {
                            format!("{}: {}", r.title, if on { "açık" } else { "kapalı" })
                        }
                        Kind::List => format!("{}: {}", r.title, r.sub),
                        Kind::Link => r.title.clone(),
                    };
                    (name, r.enabled)
                }
                None => (toggle_text(&state).to_string(), !state.testing),
            };
            SetWindowTextW(b, wide(&name).as_ptr());
            EnableWindow(b, i32::from(enabled));
            SetWindowPos(b, std::ptr::null_mut(), f(x), f(y), f(w), f(h), flags);
            ShowWindow(b, SW_SHOW);
            InvalidateRect(b, std::ptr::null(), 0);
        }
        let mut rc = RECT {
            left: 0,
            top: 0,
            right: f(WIDTH),
            bottom: f(height),
        };
        AdjustWindowRectExForDpi(&mut rc, STYLE, 0, 0, GetDpiForWindow(hwnd));
        SetWindowPos(
            hwnd,
            std::ptr::null_mut(),
            0,
            0,
            rc.right - rc.left,
            rc.bottom - rc.top,
            flags | SWP_NOMOVE,
        );
        InvalidateRect(hwnd, std::ptr::null(), 0);
    }
}

fn hide(hwnd: HWND) {
    VISIBLE.store(false, Ordering::Relaxed);
    // SAFETY: kendi penceremiz.
    unsafe { ShowWindow(hwnd, SW_HIDE) };
}

/// Profil listesini satırın altında açar.
fn choose_profile(p: &Panel) {
    // SAFETY: menü burada açılıp siliniyor, dizeler eklerken kopyalanıyor.
    let cmd = unsafe {
        let menu = CreatePopupMenu();
        for (i, name) in PresetName::ALL.iter().enumerate() {
            let checked = if p.state.profile == Some(*name) {
                MF_CHECKED
            } else {
                0
            };
            let label = wide(name.label());
            AppendMenuW(
                menu,
                MF_STRING | MFT_RADIOCHECK | checked,
                ID_PROFILE_BASE + i,
                label.as_ptr(),
            );
        }
        let mut rc = RECT::default();
        GetWindowRect(
            GetDlgItem(p.hwnd, (CTRL_BASE + ID_PROFILES) as i32),
            &mut rc,
        );
        let at = POINT {
            x: rc.right,
            y: rc.bottom,
        };
        let cmd = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTALIGN,
            at.x,
            at.y,
            0,
            p.hwnd,
            std::ptr::null(),
        );
        DestroyMenu(menu);
        cmd
    };
    if cmd > 0 {
        handle_command(p.tray, cmd as usize);
    }
}

fn click(cmd: usize) {
    let Some(p) = snapshot() else { return };
    if cmd == ID_PROFILES {
        choose_profile(&p);
    } else {
        handle_command(p.tray, cmd);
    }
    refresh();
}

/// Fare düğmenin üstüne gelince rengi değişsin diye.
unsafe extern "system" fn hover_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
    _id: usize,
    _data: usize,
) -> LRESULT {
    let me = hwnd as usize;
    // SAFETY: kendi düğmemiz; mesajı sonunda asıl işleyiciye veriyoruz.
    unsafe {
        if msg == WM_MOUSEMOVE && HOT.swap(me, Ordering::Relaxed) != me {
            let mut t = TRACKMOUSEEVENT {
                cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                dwFlags: TME_LEAVE,
                hwndTrack: hwnd,
                dwHoverTime: 0,
            };
            TrackMouseEvent(&mut t);
            InvalidateRect(hwnd, std::ptr::null(), 0);
        } else if msg == WM_MOUSELEAVE {
            let _ = HOT.compare_exchange(me, 0, Ordering::Relaxed, Ordering::Relaxed);
            InvalidateRect(hwnd, std::ptr::null(), 0);
        }
        DefSubclassProc(hwnd, msg, wp, lp)
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_COMMAND => {
            let (id, code) = (wp & 0xFFFF, (wp >> 16) as u32 & 0xFFFF);
            if id == IDCANCEL as usize {
                hide(hwnd);
            } else if id == IDOK as usize {
                // Enter: odaktaki düğmeye basılmış say.
                // SAFETY: düz Win32 çağrısı.
                let focus = unsafe { GetFocus() };
                for cmd in CONTROLS {
                    // SAFETY: kendi düğmelerimiz.
                    if unsafe { GetDlgItem(hwnd, (CTRL_BASE + cmd) as i32) } == focus {
                        click(cmd);
                        break;
                    }
                }
            } else if id >= CTRL_BASE && (code == BN_CLICKED || code == BN_DOUBLECLICKED) {
                click(id - CTRL_BASE);
            }
            0
        }
        WM_DRAWITEM => {
            if let Some(p) = snapshot() {
                // SAFETY: WM_DRAWITEM'da lParam geçerli bir DRAWITEMSTRUCT gösteriyor.
                draw_button(&p, unsafe { &*(lp as *const DRAWITEMSTRUCT) });
            }
            1
        }
        WM_PAINT => {
            // SAFETY: BeginPaint/EndPaint çifti.
            unsafe {
                let mut ps: PAINTSTRUCT = std::mem::zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                if let Some(p) = snapshot() {
                    draw_header(&p, hdc);
                }
                EndPaint(hwnd, &ps);
            }
            0
        }
        WM_ERASEBKGND => 1,
        WM_REFRESH => {
            if let Some(s) = with_app(|a| a.menu_state()) {
                apply(s);
            }
            0
        }
        WM_SETTINGCHANGE => {
            apply_theme();
            if let Some(p) = snapshot() {
                apply(p.state);
            }
            0
        }
        WM_DPICHANGED => {
            // SAFETY: lParam Windows'un önerdiği yeni konumu gösteriyor.
            unsafe {
                let r = &*(lp as *const RECT);
                let (w, h) = (r.right - r.left, r.bottom - r.top);
                SetWindowPos(
                    hwnd,
                    std::ptr::null_mut(),
                    r.left,
                    r.top,
                    w,
                    h,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
            if let Some(p) = snapshot() {
                apply(p.state);
            }
            0
        }
        WM_CLOSE => {
            hide(hwnd);
            0
        }
        // SAFETY: varsayılan işleyiciye olduğu gibi aktarıyoruz.
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

/// Geliştirirken pencerenin görünüşüne yönetici izni ve motor olmadan bakmak
/// için. Düğmeler bir şey yapmıyor.
#[cfg(debug_assertions)]
pub fn preview() -> Result<()> {
    let var = |n: &str| std::env::var(n).is_ok();
    let state = MenuState {
        running: !var("KAPIKULU_PANEL_OFF"),
        autostart: true,
        installed: !var("KAPIKULU_PANEL_PORTABLE"),
        profile: (!var("KAPIKULU_PANEL_CUSTOM")).then_some(PresetName::Turkey),
        hotspot: false,
        testing: var("KAPIKULU_PANEL_TEST"),
        update: std::env::var("KAPIKULU_PANEL_UPDATE").ok(),
    };
    show_with(std::ptr::null_mut(), state)?;
    super::message_loop();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> MenuState {
        MenuState {
            running: true,
            autostart: false,
            installed: true,
            profile: Some(PresetName::Turkey),
            hotspot: true,
            testing: false,
            update: None,
        }
    }

    #[test]
    fn rows_follow_state() {
        let ids = |s: &MenuState| rows(s).iter().map(|r| r.cmd).collect::<Vec<_>>();
        let s = state();
        assert_eq!(
            ids(&s),
            [ID_PROFILES, ID_HOTSPOT, ID_AUTOSTART, ID_TEST, ID_LOG]
        );
        assert_eq!(rows(&s)[1].kind, Kind::Switch(true));

        // Kurulu değilse otomatik başlatma yerine kurulum, güncelleme en üstte.
        let s = MenuState {
            installed: false,
            update: Some("v9.9.9".into()),
            ..state()
        };
        assert_eq!(
            ids(&s),
            [
                ID_UPDATE,
                ID_PROFILES,
                ID_HOTSPOT,
                ID_INSTALL,
                ID_TEST,
                ID_LOG
            ]
        );

        // Test sürerken ve özel ayarda profil, hotspot ve test kapalı.
        for s in [
            MenuState {
                testing: true,
                ..state()
            },
            MenuState {
                profile: None,
                ..state()
            },
        ] {
            for r in rows(&s) {
                let locked = [ID_PROFILES, ID_HOTSPOT, ID_TEST].contains(&r.cmd);
                assert_eq!(r.enabled, !locked, "{}", r.title);
            }
        }
    }

    #[test]
    fn layout_fits_small_screens() {
        let s = MenuState {
            update: Some("v9.9.9".into()),
            ..state()
        };
        let r = rows(&s);
        let (places, height) = layout(&r);
        // Bütün satırların bir düğmesi var ve üst üste binmiyorlar.
        assert!(places.iter().all(|p| CONTROLS.contains(&p.0)));
        for w in places[1..].windows(2) {
            assert!(w[0].2 + w[0].4 <= w[1].2);
        }
        assert!(height <= 520, "{height}");
    }

    #[test]
    fn color_order() {
        assert_eq!(gdi_color(0x112233), 0x332211);
    }
}
