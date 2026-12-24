//! Tepsi simgesi. Dosyaya gerek kalmadan çalışırken çiziliyor (çizim
//! `crate::icon_art`'ta), boyutu da DPI'a göre seçiliyor.

use std::ffi::c_void;

use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
    DeleteObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, GetSystemMetrics, HICON, ICONINFO, SM_CXSMICON,
};

use crate::icon_art::pixels;
pub use crate::icon_art::{GRAY, GREEN};

/// Sistemin küçük simge boyutunda bir HICON üretir. Olmazsa null döner.
pub fn create(rgb: [u8; 3]) -> HICON {
    // SAFETY: düz Win32 çağrısı.
    let size = unsafe { GetSystemMetrics(SM_CXSMICON) }.clamp(16, 256);
    create_sized(size, rgb)
}

/// Verilen boyutta (piksel) bir HICON üretir. Olmazsa null döner.
pub fn create_sized(size: i32, rgb: [u8; 3]) -> HICON {
    let size = size.clamp(16, 256);
    let px = pixels(size as usize, rgb);
    // SAFETY: BITMAPINFO düzgün dolduruluyor, DIB belleğine tam px.len() bayt
    // yazıyoruz. CreateIconIndirect bitmap'leri kopyaladıktan sonra onları
    // siliyoruz.
    unsafe {
        let mut bi: BITMAPINFO = std::mem::zeroed();
        bi.bmiHeader = BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: size,
            biHeight: -size, // yukarıdan aşağı
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..std::mem::zeroed()
        };
        let mut bits: *mut c_void = std::ptr::null_mut();
        let color = CreateDIBSection(
            std::ptr::null_mut(),
            &bi,
            DIB_RGB_COLORS,
            &mut bits,
            std::ptr::null_mut(),
            0,
        );
        if color.is_null() || bits.is_null() {
            return std::ptr::null_mut();
        }
        std::ptr::copy_nonoverlapping(px.as_ptr(), bits.cast::<u8>(), px.len());
        let mask = CreateBitmap(size, size, 1, 1, std::ptr::null());
        let info = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask,
            hbmColor: color,
        };
        let icon = CreateIconIndirect(&info);
        DeleteObject(color);
        if !mask.is_null() {
            DeleteObject(mask);
        }
        icon
    }
}
