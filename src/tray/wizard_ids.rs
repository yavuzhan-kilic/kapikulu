//! Kurulum sihirbazının sayfa ve kontrol numaraları. `build.rs` de bu dosyayı
//! kullanıyor, böylece .rc dosyasındaki numaralarla koddakiler hep aynı kalıyor.

pub const PAGE_WELCOME: u16 = 101;
pub const PAGE_PROGRESS: u16 = 102;
pub const PAGE_FINISH: u16 = 103;

pub const IDC_INTRO: i32 = 1001;
pub const IDC_PATH_LABEL: i32 = 1002;
pub const IDC_PATH: i32 = 1003;
pub const IDC_DESKTOP: i32 = 1004;
pub const IDC_AUTOSTART: i32 = 1005;
pub const IDC_NOTE: i32 = 1006;
pub const IDC_PORTABLE: i32 = 1007;

pub const IDC_STATUS: i32 = 1101;
pub const IDC_PROGRESS: i32 = 1102;
pub const IDC_DETAIL: i32 = 1103;

pub const IDC_DONE: i32 = 1201;
pub const IDC_LAUNCH: i32 = 1202;
