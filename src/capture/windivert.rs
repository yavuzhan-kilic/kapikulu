//! WinDivert 2.x için elle yazılmış küçük bir FFI.
//!
//! `WinDivert.dll` derlerken değil, çalışırken `LoadLibraryW` ile yükleniyor.
//! Bu sayede `cargo build` ve `cargo test` için WinDivert SDK'sı ya da sürücü
//! gerekmiyor.

use std::ffi::{CStr, CString, c_char, c_void};
use std::fmt;
use std::os::windows::ffi::OsStrExt;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

pub const LAYER_NETWORK: u32 = 0;
const SHUTDOWN_RECV: u32 = 0x1;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_NO_DATA: u32 = 232;
const ERROR_INVALID_IMAGE_HASH: u32 = 577;
const ERROR_DRIVER_FAILED_PRIOR_UNLOAD: u32 = 654;
const ERROR_DRIVER_BLOCKED: u32 = 1275;
const EPT_S_NOT_REGISTERED: u32 = 1753;

type Handle = *mut c_void;

/// `WINDIVERT_ADDRESS` (80 bayt). `flags` içindeki bit alanları:
/// Layer:8 Event:8 Sniffed:1 Outbound:1 Loopback:1 Impostor:1 IPv6:1
/// IPChecksum:1 TCPChecksum:1 UDPChecksum:1 Reserved:8
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Address {
    pub timestamp: i64,
    pub flags: u32,
    reserved2: u32,
    data: [u8; 64],
}

const _: () = assert!(std::mem::size_of::<Address>() == 80);

const BIT_OUTBOUND: u32 = 1 << 17;
const BIT_IP_CSUM: u32 = 1 << 21;
const BIT_TCP_CSUM: u32 = 1 << 22;
const BIT_UDP_CSUM: u32 = 1 << 23;

impl Default for Address {
    fn default() -> Self {
        Address {
            timestamp: 0,
            flags: 0,
            reserved2: 0,
            data: [0; 64],
        }
    }
}

impl Address {
    pub fn outbound(&self) -> bool {
        self.flags & BIT_OUTBOUND != 0
    }

    /// Paketin yönünü değiştirir. Giden bir sorgu için cevabı "gelen" olarak
    /// enjekte ederken kullanılıyor; arayüz bilgisi aynı kalıyor.
    pub fn set_outbound(&mut self, outbound: bool) {
        if outbound {
            self.flags |= BIT_OUTBOUND;
        } else {
            self.flags &= !BIT_OUTBOUND;
        }
    }

    /// Checksum'ları zaten kendimiz hesapladık. Sürücü ya da ağ kartı "offload"
    /// ile yeniden hesaplamasın, yoksa --wrong-chksum bir işe yaramaz.
    pub fn mark_checksums_valid(&mut self) {
        self.flags |= BIT_IP_CSUM | BIT_TCP_CSUM | BIT_UDP_CSUM;
    }
}

type OpenFn = unsafe extern "C" fn(*const c_char, u32, i16, u64) -> Handle;
type RecvFn = unsafe extern "C" fn(Handle, *mut c_void, u32, *mut u32, *mut Address) -> i32;
type SendFn = unsafe extern "C" fn(Handle, *const c_void, u32, *mut u32, *const Address) -> i32;
type ShutdownFn = unsafe extern "C" fn(Handle, u32) -> i32;
type CloseFn = unsafe extern "C" fn(Handle) -> i32;
type CompileFn =
    unsafe extern "C" fn(*const c_char, u32, *mut c_char, u32, *mut *const c_char, *mut u32) -> i32;

struct Api {
    open: OpenFn,
    recv: RecvFn,
    send: SendFn,
    shutdown: ShutdownFn,
    close: CloseFn,
    compile: CompileFn,
}

#[derive(Debug, Clone)]
pub enum Error {
    DllNotFound(u32),
    MissingSymbol(&'static str),
    Open(u32),
    Filter(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::DllNotFound(code) => write!(
                f,
                "WinDivert.dll yüklenemedi (Windows hata kodu {code}). WinDivert.dll ve \
                 WinDivert64.sys dosyalarını kapikulu.exe ile aynı klasöre koyun (README'ye bakın)."
            ),
            Error::MissingSymbol(s) => write!(
                f,
                "WinDivert.dll içinde '{s}' bulunamadı; WinDivert 2.x sürümü gerekli."
            ),
            Error::Open(code) => f.write_str(&open_error_message(*code)),
            Error::Filter(m) => write!(f, "WinDivert filtresi geçersiz: {m}"),
        }
    }
}

impl std::error::Error for Error {}

fn open_error_message(code: u32) -> String {
    let m = match code {
        ERROR_FILE_NOT_FOUND => {
            "WinDivert64.sys bulunamadı. Sürücü dosyasını kapikulu.exe ile aynı klasöre koyun."
        }
        ERROR_ACCESS_DENIED => {
            "Erişim reddedildi. Programı yönetici olarak çalıştırın (sağ tık > Yönetici olarak çalıştır)."
        }
        ERROR_INVALID_PARAMETER => "WinDivert filtre veya parametreleri geçersiz.",
        ERROR_INVALID_IMAGE_HASH => {
            "WinDivert sürücüsünün imzası doğrulanamadı. Resmi WinDivert sürümünü kullanın; \
             Secure Boot/HVCI politikaları imzalı sürücüleri de engelleyebilir."
        }
        ERROR_DRIVER_FAILED_PRIOR_UNLOAD => {
            "Uyumsuz bir WinDivert sürücüsü zaten yüklü (başka bir program farklı sürüm kullanıyor). \
             Diğer WinDivert kullanan programları kapatın veya 'sc stop WinDivert' çalıştırın."
        }
        ERROR_DRIVER_BLOCKED => {
            "Sürücü güvenlik yazılımı veya sistem politikası tarafından engellendi."
        }
        EPT_S_NOT_REGISTERED => {
            "Base Filtering Engine (BFE) servisi çalışmıyor. 'sc start BFE' ile başlatın."
        }
        _ => "WinDivert açılamadı.",
    };
    format!("{m} (Windows hata kodu {code})")
}

static API: OnceLock<Result<Api, Error>> = OnceLock::new();

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn load() -> Result<&'static Api, Error> {
    let r = API.get_or_init(|| {
        // DLL'i sadece exe'nin yanından, tam yoluyla yüklüyoruz. Windows'un
        // standart arama yoluna (geçerli klasör, PATH) bırakırsak, oraya
        // konmuş sahte bir WinDivert.dll yönetici yetkisiyle çalışabilir.
        let mut module = std::ptr::null_mut();
        let mut code = ERROR_FILE_NOT_FOUND;
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            let p = dir.join("WinDivert.dll");
            if p.exists() {
                // SAFETY: null ile biten geniş dize veriyoruz.
                module = unsafe { LoadLibraryW(wide(p.as_os_str()).as_ptr()) };
                if module.is_null() {
                    // SAFETY: düz Win32 çağrısı.
                    code = unsafe { GetLastError() };
                }
            }
        }
        if module.is_null() && cfg!(test) {
            // Sadece testlerde: test exe'si başka klasörde olduğu için DLL'i
            // PATH'ten buluyoruz (bkz. filter.rs'deki `--ignored` test).
            // SAFETY: null ile biten geniş dize.
            module = unsafe { LoadLibraryW(wide("WinDivert.dll".as_ref()).as_ptr()) };
        }
        if module.is_null() {
            return Err(Error::DllNotFound(code));
        }
        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                // SAFETY: modül geçerli, isim null ile bitiyor.
                let p = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) };
                match p {
                    // SAFETY: fonksiyon tipi WinDivert 2.x imzasıyla birebir aynı.
                    Some(f) => unsafe {
                        std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(f)
                    },
                    None => return Err(Error::MissingSymbol($name)),
                }
            }};
        }
        Ok(Api {
            open: sym!("WinDivertOpen", OpenFn),
            recv: sym!("WinDivertRecv", RecvFn),
            send: sym!("WinDivertSend", SendFn),
            shutdown: sym!("WinDivertShutdown", ShutdownFn),
            close: sym!("WinDivertClose", CloseFn),
            compile: sym!("WinDivertHelperCompileFilter", CompileFn),
        })
    });
    r.as_ref().map_err(Clone::clone)
}

/// Filtre dizesini WinDivert'in kendi derleyicisiyle kontrol eder. Sürücü ya
/// da yönetici izni gerekmez, DLL yeterli.
pub fn compile_filter(filter: &str) -> Result<(), Error> {
    let api = load()?;
    let c = CString::new(filter).map_err(|_| Error::Filter("filtrede NUL karakteri".into()))?;
    let mut err: *const c_char = std::ptr::null();
    let mut pos: u32 = 0;
    // SAFETY: obj=NULL verince sadece doğrulama yapılıyor. err, WinDivert'in¦statik bir dizesini gösteriyor.
    let ok = unsafe {
        (api.compile)(
            c.as_ptr(),
            LAYER_NETWORK,
            std::ptr::null_mut(),
            0,
            &mut err,
            &mut pos,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let msg = if err.is_null() {
        "bilinmeyen hata".to_owned()
    } else {
        // SAFETY: WinDivert null ile biten statik bir dize döndürüyor.
        unsafe { CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned()
    };
    Err(Error::Filter(format!("{msg} (konum {pos})")))
}

/// Açık bir WinDivert tutamacı. `Drop` olunca kapanıyor.
pub struct Divert {
    api: &'static Api,
    handle: Handle,
}

// SAFETY: WinDivert tutamaçları birden fazla thread'den aynı anda
// kullanılabiliyor (Recv, Send ve Shutdown thread-safe).
unsafe impl Send for Divert {}
unsafe impl Sync for Divert {}

pub enum RecvError {
    /// Kapatıldıktan sonra kuyruk boşaldı.
    Shutdown,
    /// Paket tampona sığmadı, atlanıyor.
    TooBig,
    Other(u32),
}

impl Divert {
    pub fn open(filter: &str, priority: i16) -> Result<Divert, Error> {
        let api = load()?;
        compile_filter(filter)?;
        let c = CString::new(filter).map_err(|_| Error::Filter("filtrede NUL karakteri".into()))?;
        // SAFETY: filtre dizesi geçerli ve null ile bitiyor.
        let h = unsafe { (api.open)(c.as_ptr(), LAYER_NETWORK, priority, 0) };
        if h.is_null() || h as isize == -1 {
            // SAFETY: düz Win32 çağrısı.
            return Err(Error::Open(unsafe { GetLastError() }));
        }
        Ok(Divert { api, handle: h })
    }

    pub fn recv(&self, buf: &mut [u8], addr: &mut Address) -> Result<usize, RecvError> {
        let mut n: u32 = 0;
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: tampon ve adres geçerli, uzunluklar doğru.
        let ok =
            unsafe { (self.api.recv)(self.handle, buf.as_mut_ptr().cast(), len, &mut n, addr) };
        if ok != 0 {
            return Ok((n as usize).min(buf.len()));
        }
        // SAFETY: düz Win32 çağrısı.
        match unsafe { GetLastError() } {
            ERROR_NO_DATA => Err(RecvError::Shutdown),
            ERROR_INSUFFICIENT_BUFFER => Err(RecvError::TooBig),
            e => Err(RecvError::Other(e)),
        }
    }

    pub fn send(&self, pkt: &[u8], addr: &Address) -> Result<(), u32> {
        let len = u32::try_from(pkt.len()).map_err(|_| ERROR_INVALID_PARAMETER)?;
        // SAFETY: paket ve adres geçerli.
        let ok = unsafe {
            (self.api.send)(
                self.handle,
                pkt.as_ptr().cast(),
                len,
                std::ptr::null_mut(),
                addr,
            )
        };
        if ok != 0 {
            Ok(())
        } else {
            // SAFETY: düz Win32 çağrısı.
            Err(unsafe { GetLastError() })
        }
    }

    /// Yeni paket yakalamayı durdurur. Kuyrukta kalanlar hâlâ `recv` ile alınıp
    /// geri gönderilebiliyor; kuyruk boşalınca `recv` `Shutdown` döndürüyor.
    pub fn shutdown_recv(&self) {
        // SAFETY: tutamaç Drop'a kadar geçerli.
        unsafe { (self.api.shutdown)(self.handle, SHUTDOWN_RECV) };
    }
}

impl Drop for Divert {
    fn drop(&mut self) {
        // SAFETY: tutamacı sadece bir kez kapatıyoruz.
        unsafe { (self.api.close)(self.handle) };
    }
}

/// Program yönetici izniyle mi çalışıyor?
pub fn is_elevated() -> bool {
    // SAFETY: parametresiz Win32 çağrısı.
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}
