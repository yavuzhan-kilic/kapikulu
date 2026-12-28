//! Windows paket döngüsü: WinDivert'ten al, `Pipeline` ile işle, geri gönder.

mod doh_pool;
mod lock;
pub mod windivert;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use anyhow::{Context, Result};
use tracing::{debug, info, warn};

use super::{filter, load_blacklist};
use crate::config::Config;
use crate::dns::DnsRedirect;
use crate::hoplimit::HopLimit;
use crate::netwatch::NetWatch;
use crate::techniques::{Pipeline, Verdict};
use doh_pool::DohPool;
use windivert::{Address, Divert, RecvError};

pub use lock::EngineLock;
pub use windivert::is_elevated;

const MAX_PACKET: usize = 0xFFFF + 40;
const PRIORITY: i16 = 0;

/// Döngüyü başka bir thread'den (Ctrl+C, servis yöneticisi) durdurmak için.
#[derive(Clone)]
pub struct ShutdownHandle {
    divert: Arc<Divert>,
    stopping: Arc<AtomicBool>,
}

impl ShutdownHandle {
    pub fn shutdown(&self) {
        if !self.stopping.swap(true, Ordering::SeqCst) {
            info!("kapatılıyor: kuyruktaki paketler geri gönderiliyor...");
            self.divert.shutdown_recv();
        }
    }
}

pub struct Engine {
    divert: Arc<Divert>,
    stopping: Arc<AtomicBool>,
    pipeline: Pipeline,
    doh: Option<DohPool>,
    /// Görülen paket sayısı. Ağ değişince günlüğe yazılıyor: motor paket
    /// almıyorsa bu sayı artmaz, sorunun nerede olduğunu buradan anlıyoruz.
    seen: Arc<AtomicU64>,
    /// Ağ değişince DNS tarafını sıfırlıyor; motorla birlikte duruyor.
    _netwatch: Option<NetWatch>,
    /// Hotspot modu: sistemin TTL'i; motor durunca eski haline dönüyor.
    _hop_limit: Option<HopLimit>,
    /// Aynı anda ikinci bir motor çalışmasın.
    _lock: EngineLock,
}

/// Filtreyi açar. WinDivert yük eşleştirmesini kabul etmezse daha basit
/// filtreye geçer.
fn open(cfg: &Config) -> Result<Divert> {
    let full =
        filter::build(cfg, true).context("hiçbir teknik etkin değil; yakalanacak trafik yok")?;
    debug!("filtre: {full}");
    match Divert::open(&full, PRIORITY) {
        Ok(d) => Ok(d),
        Err(windivert::Error::Filter(e)) => {
            warn!("filtre reddedildi ({e}); yük eşleştirmesiz filtre deneniyor");
            let simple = filter::build(cfg, false).context("filtre üretilemedi")?;
            Ok(Divert::open(&simple, PRIORITY)?)
        }
        Err(e) => Err(e.into()),
    }
}

impl Engine {
    pub fn new(cfg: Config) -> Result<Engine> {
        let blacklist = load_blacklist(&cfg)?;
        let lock = EngineLock::acquire()?;
        let divert = open(&cfg)?;
        info!("etkin teknikler: {}", cfg.summary());
        let touches_dns = cfg.doh || cfg.dns_v4.is_some() || cfg.dns_v6.is_some();
        if touches_dns {
            // Yönlendirme başlamadan önce önbellekteki DNS cevaplarını (ISS'nin sahte
            // cevapları dahil) atıyoruz. Yoksa uygulamalar engel sayfasına gitmeye devam eder.
            flush_dns_cache();
        }
        let (doh_enabled, hotspot) = (cfg.doh, cfg.hotspot);
        let divert = Arc::new(divert);
        let pipeline = Pipeline::new(cfg, blacklist);
        let doh = if doh_enabled {
            let resolver = crate::doh::Resolver::new().context("DoH istemcisi kurulamadı")?;
            let pool = DohPool::new(Arc::clone(&divert), resolver, pipeline.dns_redirect())
                .context("DoH işçileri başlatılamadı")?;
            Some(pool)
        } else {
            None
        };
        let seen = Arc::new(AtomicU64::new(0));
        if let Some(r) = pipeline.dns_redirect() {
            probe_tcp_dns(r);
        }
        let netwatch = if touches_dns {
            let reset_doh = doh.as_ref().map(DohPool::resetter);
            let redirect = pipeline.dns_redirect();
            let seen = Arc::clone(&seen);
            let watch = NetWatch::start(move || {
                info!(
                    "ağ değişti (şu ana kadar {} paket); DNS önbelleği ve DoH bağlantıları sıfırlanıyor",
                    seen.load(Ordering::Relaxed)
                );
                if let Some(reset) = &reset_doh {
                    reset();
                }
                if let Some(r) = &redirect {
                    r.reset_health();
                    probe_tcp_dns(Arc::clone(r));
                }
                flush_dns_cache();
            });
            // İzleyemezsek de çalışmaya devam ediyoruz; sadece ağ değişince
            // kapatıp açmak gerekebilir.
            watch.map_err(|e| warn!("{e:#}")).ok()
        } else {
            None
        };
        Ok(Engine {
            divert,
            stopping: Arc::new(AtomicBool::new(false)),
            pipeline,
            doh,
            seen,
            _netwatch: netwatch,
            _hop_limit: hotspot.then(HopLimit::apply),
            _lock: lock,
        })
    }

    pub fn shutdown_handle(&self) -> ShutdownHandle {
        ShutdownHandle {
            divert: Arc::clone(&self.divert),
            stopping: Arc::clone(&self.stopping),
        }
    }

    /// Ctrl+C gelince ya da konsol kapanınca düzgünce kapanır.
    pub fn install_ctrlc_handler(&self) -> Result<()> {
        let sh = self.shutdown_handle();
        ctrlc::set_handler(move || sh.shutdown()).context("Ctrl+C işleyicisi kurulamadı")
    }

    /// Kapatma isteği gelene kadar paketleri işler. Kapanırken önce kuyruktaki
    /// paketler geri gönderiliyor, sonra tutamaç kapanıyor (Drop).
    pub fn run(self) -> Result<()> {
        let mut buf = vec![0u8; MAX_PACKET];
        let mut addr = Address::default();
        let (mut changed, mut dropped) = (0u64, 0u64);
        info!("çalışıyor. Durdurmak için Ctrl+C.");
        let result = loop {
            let n = match self.divert.recv(&mut buf, &mut addr) {
                Ok(n) => n,
                Err(RecvError::Shutdown) => break Ok(()),
                Err(RecvError::TooBig) => {
                    warn!("tampona sığmayan paket atlandı");
                    continue;
                }
                Err(RecvError::Other(code)) => {
                    if self.stopping.load(Ordering::SeqCst) {
                        break Ok(());
                    }
                    break Err(anyhow::anyhow!(
                        "WinDivertRecv başarısız (Windows hata kodu {code})"
                    ));
                }
            };
            self.seen.fetch_add(1, Ordering::Relaxed);
            let pkt = &buf[..n];
            match self.pipeline.process(pkt, addr.outbound()) {
                Verdict::Pass => self.send(pkt, &addr),
                Verdict::Resolve => match &self.doh {
                    Some(d) => d.submit(pkt, &addr),
                    None => self.send(pkt, &addr),
                },
                Verdict::Drop => dropped += 1,
                Verdict::Replace(pkts) => {
                    changed += 1;
                    let mut a = addr;
                    a.mark_checksums_valid();
                    for p in &pkts {
                        self.send(p, &a);
                    }
                }
            }
        };
        let seen = self.seen.load(Ordering::Relaxed);
        info!("durdu. paket: {seen}, değiştirilen: {changed}, düşürülen: {dropped}");
        result
    }

    fn send(&self, pkt: &[u8], addr: &Address) {
        if let Err(code) = self.divert.send(pkt, addr) {
            debug!(
                "WinDivertSend başarısız (hata kodu {code}), {} bayt",
                pkt.len()
            );
        }
    }
}

/// Yedek DNS sunucusunu TCP için arka planda yoklar. Thread açılamazsa sorun
/// değil, TCP sorguları ağın kendi DNS'inde kalır.
fn probe_tcp_dns(redirect: Arc<DnsRedirect>) {
    let _ = std::thread::Builder::new()
        .name("kapikulu-dns-yokla".into())
        .spawn(move || redirect.probe_tcp());
}

/// Windows DNS önbelleğini temizler (`ipconfig /flushdns`, pencere açmadan).
pub fn flush_dns_cache() {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Some(ipconfig) = crate::systool::path("ipconfig.exe") else {
        warn!("System32 bulunamadı; DNS önbelleği temizlenmedi");
        return;
    };
    match Command::new(ipconfig)
        .arg("/flushdns")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
    {
        Ok(s) if s.success() => info!("DNS önbelleği temizlendi"),
        Ok(s) => {
            warn!("DNS önbelleği temizlenemedi ({s}); gerekirse 'ipconfig /flushdns' çalıştırın")
        }
        Err(e) => warn!("ipconfig çalıştırılamadı: {e}"),
    }
}

/// `--print-filter`: filtreyi yazdırır, DLL varsa bir de doğrular.
pub fn print_filter(cfg: &Config) -> Result<()> {
    let full = filter::build(cfg, true).context("hiçbir teknik etkin değil")?;
    println!("{full}");
    match windivert::compile_filter(&full) {
        Ok(()) => eprintln!("filtre geçerli (WinDivert derleyicisi ile doğrulandı)"),
        Err(windivert::Error::Filter(e)) => {
            eprintln!("UYARI: tam filtre reddedildi: {e}");
            let simple = filter::build(cfg, false).context("filtre üretilemedi")?;
            println!("{simple}");
            windivert::compile_filter(&simple)?;
            eprintln!("basit filtre geçerli; çalışırken bu kullanılacak");
        }
        Err(e) => eprintln!("filtre doğrulanamadı: {e}"),
    }
    Ok(())
}
