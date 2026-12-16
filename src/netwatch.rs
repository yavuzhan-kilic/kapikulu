//! Ağ değişikliklerini izler: Wi-Fi'ye bağlanmak, ethernet takıp çıkarmak gibi.
//!
//! Neden lazım? Kapıkulu ağ yokken (mesela bilgisayar yeni açılmışken)
//! başlarsa ya da ağ sonradan değişirse, motorun ağa bağlı durumu bayatlıyor:
//! DoH'un açık HTTPS bağlantıları eski ağda kalıyor, ağ yokken alınan
//! hatalar yüzünden DoH bir süre devre dışı kalıyor. Sonuç: yeni ağda DNS
//! çalışmıyor, Kapıkulu'yu kapatıp açana kadar internet yok. Burada ağ
//! değişince bu durumu kendimiz sıfırlıyoruz.
//!
//! Windows bir bağlantıda birkaç bildirim art arda gönderiyor (IPv4, IPv6,
//! yerel adresler). Hepsi için ayrı ayrı sıfırlamamak için son bildirimden
//! sonra kısa bir süre sessizlik bekliyoruz.

use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use tracing::debug;
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, MibAddInstance,
    MibDeleteInstance, NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

/// Son bildirimden sonra bu kadar sessizlik olunca sıfırlıyoruz.
const QUIET: Duration = Duration::from_secs(2);

#[derive(Default)]
struct State {
    /// Son bildirimin zamanı; işlenmemiş bildirim yoksa `None`.
    pending: Option<Instant>,
    stop: bool,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    cv: Condvar,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Bıraktığında (drop) izleme duruyor.
pub struct NetWatch {
    handle: HANDLE,
    /// Windows'a verdiğimiz bağlam işaretçisi; izleme bitene kadar yaşamalı.
    ctx: *const Shared,
    thread: Option<JoinHandle<()>>,
}

// SAFETY: HANDLE ve ctx sadece Drop'ta kullanılıyor; ikisi de thread'ler
// arasında taşınabilir (Shared zaten Sync).
unsafe impl Send for NetWatch {}
unsafe impl Sync for NetWatch {}

unsafe extern "system" fn on_change(
    ctx: *const core::ffi::c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    kind: MIB_NOTIFICATION_TYPE,
) {
    // Sadece adres eklenip silinmesi ağın değiştiği anlamına geliyor; diğerleri
    // (parametre değişikliği, ilk bildirim) değil.
    if kind != MibAddInstance && kind != MibDeleteInstance {
        return;
    }
    // SAFETY: ctx, NetWatch yaşadığı sürece geçerli bir Shared işaretçisi.
    // CancelMibChangeNotify2 dönene kadar NetWatch onu serbest bırakmıyor.
    let shared = unsafe { &*ctx.cast::<Shared>() };
    shared.lock().pending = Some(Instant::now());
    shared.cv.notify_all();
}

/// Sessizlik bekleyip `action`'ı çağıran thread.
fn debounce(shared: &Shared, action: &(dyn Fn() + Send + Sync)) {
    let mut st = shared.lock();
    loop {
        if st.stop {
            return;
        }
        match st.pending {
            None => {
                st = shared.cv.wait(st).unwrap_or_else(|e| e.into_inner());
            }
            Some(t) => {
                let left = QUIET.saturating_sub(t.elapsed());
                if left.is_zero() {
                    st.pending = None;
                    drop(st);
                    action();
                    st = shared.lock();
                } else {
                    st = shared
                        .cv
                        .wait_timeout(st, left)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            }
        }
    }
}

impl NetWatch {
    /// Ağ değiştiğinde (sessizlik bekledikten sonra) `action`'ı ayrı bir
    /// thread'de çağırır.
    pub fn start(action: impl Fn() + Send + Sync + 'static) -> Result<NetWatch> {
        let shared = Arc::new(Shared::default());
        let thread = {
            let shared = Arc::clone(&shared);
            std::thread::Builder::new()
                .name("kapikulu-ag".into())
                .spawn(move || debounce(&shared, &action))?
        };
        let ctx = Arc::into_raw(Arc::clone(&shared));
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: geri çağırma işlevi ve bağlam, CancelMibChangeNotify2'ye kadar geçerli.
        let r = unsafe {
            NotifyUnicastIpAddressChange(AF_UNSPEC, Some(on_change), ctx.cast(), 0, &mut handle)
        };
        let mut watch = NetWatch {
            handle: std::ptr::null_mut(),
            ctx,
            thread: Some(thread),
        };
        if r != NO_ERROR {
            drop(watch); // thread'i durdurur, ctx'i serbest bırakır
            bail!("ağ değişiklikleri izlenemiyor (hata kodu {r})");
        }
        watch.handle = handle;
        debug!("ağ değişiklikleri izleniyor");
        Ok(watch)
    }
}

impl Drop for NetWatch {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: tutamaç bizim; bu çağrı devam eden geri çağırmaların
            // bitmesini bekliyor, sonrasında ctx'e kimse dokunmuyor.
            unsafe { CancelMibChangeNotify2(self.handle) };
        }
        // SAFETY: ctx, start()'ta Arc::into_raw ile oluşturuldu ve sadece burada geri alınıyor.
        let shared = unsafe { Arc::from_raw(self.ctx) };
        shared.lock().stop = true;
        shared.cv.notify_all();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn bursts_collapse_into_one_call() {
        let shared = Arc::new(Shared::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let t = {
            let (shared, calls) = (Arc::clone(&shared), Arc::clone(&calls));
            std::thread::spawn(move || {
                debounce(&shared, &move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                })
            })
        };
        for _ in 0..5 {
            shared.lock().pending = Some(Instant::now());
            shared.cv.notify_all();
            std::thread::sleep(Duration::from_millis(100));
        }
        std::thread::sleep(QUIET + Duration::from_millis(500));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        shared.lock().stop = true;
        shared.cv.notify_all();
        t.join().unwrap();
    }

    #[test]
    fn start_and_stop() {
        // Gerçek Windows API'siyle kayıt olup bırakabiliyor muyuz (yönetici izni gerekmez).
        let w = NetWatch::start(|| {}).unwrap();
        drop(w);
    }
}
