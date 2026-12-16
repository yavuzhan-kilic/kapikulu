//! DoH işçileri. Paket döngüsü bir DNS sorgusunu düşürüp buraya bırakıyor;
//! işçiler sorguyu HTTPS ile soruyor ve cevabı, asıl DNS sunucusundan
//! geliyormuş gibi uygulamaya geri enjekte ediyor.
//!
//! Paket döngüsü hiç beklemiyor. DoH isteğinin kendi paketleri de aynı
//! döngüden geçiyor, döngü dursaydı kendi kendimizi kilitlerdik.

use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};

use tracing::{debug, trace};

use super::windivert::{Address, Divert};
use crate::dns::{DnsAction, DnsRedirect};
use crate::doh::Resolver;
use crate::parse::Packet;

const WORKERS: usize = 4;
const QUEUE: usize = 128;

struct Job {
    pkt: Vec<u8>,
    addr: Address,
}

/// İşçiler arasında paylaşılan şeyler.
struct Shared {
    divert: Arc<Divert>,
    resolver: Resolver,
    fallback: Option<Arc<DnsRedirect>>,
}

pub struct DohPool {
    tx: SyncSender<Job>,
    shared: Arc<Shared>,
}

impl DohPool {
    pub fn new(
        divert: Arc<Divert>,
        resolver: Resolver,
        fallback: Option<Arc<DnsRedirect>>,
    ) -> std::io::Result<DohPool> {
        let shared = Arc::new(Shared {
            divert,
            resolver,
            fallback,
        });
        let (tx, rx) = sync_channel::<Job>(QUEUE);
        let rx = Arc::new(Mutex::new(rx));
        for i in 0..WORKERS {
            let (rx, shared) = (Arc::clone(&rx), Arc::clone(&shared));
            std::thread::Builder::new()
                .name(format!("kapikulu-doh-{i}"))
                .spawn(move || worker(&rx, &shared))?;
        }
        Ok(DohPool { tx, shared })
    }

    /// Ağ değişince çağrılacak sıfırlama işlevi (bkz. `netwatch`).
    pub fn resetter(&self) -> impl Fn() + Send + Sync + 'static {
        let shared = Arc::clone(&self.shared);
        move || shared.resolver.reset()
    }

    /// Sorguyu kuyruğa bırakır. Kuyruk doluysa beklemeden yedek yola gider.
    pub fn submit(&self, pkt: &[u8], addr: &Address) {
        let job = Job {
            pkt: pkt.to_vec(),
            addr: *addr,
        };
        if let Err(TrySendError::Full(job) | TrySendError::Disconnected(job)) =
            self.tx.try_send(job)
        {
            trace!("doh: kuyruk dolu, yedek yol");
            fallback(&self.shared, &job);
        }
    }
}

/// Kanal kapanınca (motor durunca) işçiler kendiliğinden çıkıyor.
fn worker(rx: &Mutex<Receiver<Job>>, shared: &Shared) {
    loop {
        let job = {
            let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
            guard.recv()
        };
        let Ok(job) = job else { return };
        handle(shared, &job);
    }
}

fn handle(shared: &Shared, job: &Job) {
    let Some(pkt) = Packet::parse(&job.pkt) else {
        return;
    };
    match shared.resolver.query(pkt.payload(&job.pkt)) {
        Ok(answer) => {
            let Some(reply) = DnsRedirect::build_reply(&pkt, &answer) else {
                return;
            };
            let mut a = job.addr;
            a.set_outbound(false);
            a.mark_checksums_valid();
            if let Err(code) = shared.divert.send(&reply, &a) {
                debug!("doh: cevap enjekte edilemedi (hata kodu {code})");
            }
        }
        Err(_) => fallback(shared, job),
    }
}

/// DoH olmadı: yedek sunucu verilmişse sorguyu oraya yönlendirip gönderiyoruz.
/// Cevabı paket döngüsü her zamanki gibi geri çeviriyor. Yedek yoksa sorgu
/// cevapsız kalıyor, uygulama birazdan tekrar soruyor.
fn fallback(shared: &Shared, job: &Job) {
    let Some(redirect) = &shared.fallback else {
        return;
    };
    let Some(pkt) = Packet::parse(&job.pkt) else {
        return;
    };
    if let Some(DnsAction::Redirect(out)) = redirect.outbound(&job.pkt, &pkt) {
        let mut a = job.addr;
        a.mark_checksums_valid();
        if let Err(code) = shared.divert.send(&out, &a) {
            debug!("dns: yönlendirilen sorgu gönderilemedi (hata kodu {code})");
        }
    }
}
