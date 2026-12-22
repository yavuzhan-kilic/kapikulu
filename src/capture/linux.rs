//! Linux paket döngüsü.
//!
//! nftables kuralları (bkz. `netfilter.rs`) gereken paketleri NFQUEUE ile bize
//! yolluyor. Her paket için çekirdeğe bir karar veriyoruz:
//! - dokunulmayacaksa: geçir,
//! - tek bir pakete dönüştüyse (ör. Host başlığı değişti): yeni haliyle geçir,
//! - birden çok pakete bölündüyse (parçalama, sahte paket): asıl paketi düşür,
//!   parçaları raw socket ile kendimiz gönder. Bu paketleri işaretliyoruz
//!   (`MARK`), nftables onları tekrar bize yollamıyor.
//!
//! Kapıkulu kapanınca (ya da Ctrl+C, `systemctl stop`) kurallar siliniyor.
//! Kurallarda `bypass` olduğu için Kapıkulu beklenmedik şekilde ölse bile
//! paketler kuyrukta kalmıyor, normal yoluna devam ediyor.

use std::io::{ErrorKind, Write as _};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, bail};
use nfq::{Queue, Verdict as NfVerdict};
use tracing::{debug, info, warn};

use super::dnsguard::{self, Paths};
use super::{load_blacklist, netfilter};
use crate::config::Config;
use crate::techniques::{Pipeline, Verdict};

/// Kapanma isteğini kaç milisaniyede bir kontrol ediyoruz.
const POLL_MS: i32 = 200;
/// Çekirdek kuyruğu dolarsa paketleri bekletmeden geçirsin diye üst sınır.
const QUEUE_MAX_LEN: u32 = 4096;
/// netfilter kanca numaraları (linux/netfilter.h).
const NF_INET_LOCAL_OUT: u8 = 3;
const NF_INET_POST_ROUTING: u8 = 4;

pub fn is_elevated() -> bool {
    // SAFETY: parametresiz sistem çağrısı.
    unsafe { libc::geteuid() == 0 }
}

/// Sistem araçlarını sabit klasörlerde arıyoruz. PATH'e güvenmiyoruz: root
/// olarak çalışırken PATH'teki sahte bir `nft` çalıştırılmasın.
fn tool(name: &str) -> Option<PathBuf> {
    ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
}

/// `nft -f -` ile bir komut dosyası çalıştırır.
fn nft(script: &str, check_only: bool) -> Result<()> {
    let exe = tool("nft").context("nft bulunamadı. Kurmak için: sudo apt install nftables")?;
    let mut cmd = Command::new(exe);
    if check_only {
        cmd.arg("-c");
    }
    let mut child = cmd
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("nft çalıştırılamadı")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .context("nft'ye kurallar yazılamadı")?;
    }
    let out = child.wait_with_output().context("nft beklenemedi")?;
    if !out.status.success() {
        bail!(
            "nft kuralları reddetti: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Çalışırken nftables tablosunu tutuyor, bırakılınca siliyor.
struct Rules;

impl Rules {
    fn apply(script: &str) -> Result<Rules> {
        nft(script, false)?;
        debug!("nftables kuralları yüklendi:\n{script}");
        Ok(Rules)
    }
}

impl Drop for Rules {
    fn drop(&mut self) {
        match nft(&netfilter::cleanup(), false) {
            Ok(()) => debug!("nftables kuralları silindi"),
            Err(e) => warn!(
                "nftables kuralları silinemedi ({e:#}); elle: sudo nft delete table inet {}",
                netfilter::TABLE
            ),
        }
    }
}

fn systemctl(args: &[&str]) -> bool {
    tool("systemctl").is_some_and(|exe| {
        Command::new(exe)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// DNS bekçisinin kararlarını sisteme uyguluyor: nftables yönlendirmesi ve
/// systemd-resolved'un şifreli DNS ayarı.
struct SystemDns {
    cfg: Config,
}

impl SystemDns {
    fn set_dot(servers: &[usize]) {
        let path = Path::new(netfilter::RESOLVED_DROPIN);
        let changed = if servers.is_empty() {
            std::fs::remove_file(path)
        } else {
            path.parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| std::fs::write(path, netfilter::resolved_conf(servers)))
        };
        if let Err(e) = changed {
            warn!(
                "şifreli DNS ayarı değiştirilemedi ({}): {e}",
                path.display()
            );
        }
        if !systemctl(&["restart", "systemd-resolved"]) {
            warn!("systemd-resolved yeniden başlatılamadı; DNS ayarı hemen geçerli olmayabilir");
        }
    }

    fn write_status(word: &str) {
        if let Err(e) = std::fs::write(netfilter::DNS_STATUS, word) {
            debug!("DNS durumu yazılamadı: {e}");
        }
    }
}

impl dnsguard::Apply for SystemDns {
    fn apply(&mut self, old: &Paths, new: &Paths) {
        if (old.v4, old.v6) != (new.v4, new.v6) {
            let script = netfilter::dns_update(&self.cfg, new.v4, new.v6);
            if !script.is_empty()
                && let Err(e) = nft(&script, false)
            {
                warn!("DNS yönlendirmesi değiştirilemedi: {e:#}");
            }
        }
        if old.dot != new.dot {
            Self::set_dot(&new.dot);
        }
        // Eski yoldan gelen (belki sahte) cevaplar önbellekte kalmasın.
        flush_dns_cache();
        Self::write_status(new.label());
    }

    fn dot_available(&self) -> bool {
        systemctl(&["is-active", "--quiet", "systemd-resolved"])
    }

    fn routes(&self) -> String {
        let v4 = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
        let v6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
        netfilter::default_routes(&v4, &v6)
    }
}

/// DNS bekçisinin thread'i. Bırakılınca durup açtığı ayarları geri alıyor.
struct DnsGuard {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DnsGuard {
    fn start(cfg: &Config) -> Result<DnsGuard> {
        // Önceki çalışma düzgün kapanamadıysa (kill -9) resolved ayarı
        // kalmış olabilir; temiz bir durumdan başlayalım.
        if Path::new(netfilter::RESOLVED_DROPIN).exists() {
            SystemDns::set_dot(&[]);
        }
        SystemDns::write_status(Paths::default().label());
        let stop = Arc::new(AtomicBool::new(false));
        let (flag, cfg) = (Arc::clone(&stop), cfg.clone());
        let thread = std::thread::Builder::new()
            .name("kapikulu-dns".into())
            .spawn(move || {
                let sys = SystemDns { cfg: cfg.clone() };
                dnsguard::run(cfg, sys, &flag);
            })
            .context("DNS thread'i başlatılamadı")?;
        Ok(DnsGuard {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for DnsGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = std::fs::remove_file(netfilter::DNS_STATUS);
    }
}

/// Önbellekteki (internet sağlayıcısının sahte cevapları dahil) DNS kayıtlarını siler.
pub fn flush_dns_cache() {
    let flushed = tool("resolvectl").is_some_and(|exe| {
        Command::new(exe)
            .arg("flush-caches")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    });
    if flushed {
        info!("DNS önbelleği temizlendi");
    } else {
        debug!("DNS önbelleği temizlenemedi (systemd-resolved yok olabilir)");
    }
}

/// Değiştirilmiş paketleri göndermek için raw socket'ler. IP başlığını biz
/// veriyoruz (sahte paketin TTL'i gibi alanlar bizim elimizde olsun diye).
struct RawSender {
    v4: OwnedFd,
    v6: Option<OwnedFd>,
}

fn raw_socket(family: libc::c_int) -> std::io::Result<OwnedFd> {
    // SAFETY: düz sistem çağrısı; dönen fd'yi hemen OwnedFd'ye veriyoruz.
    let fd = unsafe {
        libc::socket(
            family,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::IPPROTO_RAW,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd geçerli ve sahibi biziz.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    setsockopt_int(
        &fd,
        libc::SOL_SOCKET,
        libc::SO_MARK,
        netfilter::MARK as libc::c_int,
    )?;
    if family == libc::AF_INET6 {
        // IPPROTO_RAW zaten başlığı bizden bekliyor; eski çekirdekler için açıkça söylüyoruz.
        let _ = setsockopt_int(&fd, libc::IPPROTO_IPV6, libc::IPV6_HDRINCL, 1);
    }
    Ok(fd)
}

fn setsockopt_int(
    fd: &OwnedFd,
    level: libc::c_int,
    name: libc::c_int,
    v: libc::c_int,
) -> std::io::Result<()> {
    // SAFETY: değer ve boyutu doğru veriliyor.
    let r = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (&raw const v).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

impl RawSender {
    fn new() -> Result<RawSender> {
        let v4 = raw_socket(libc::AF_INET).context("raw socket açılamadı")?;
        let v6 = raw_socket(libc::AF_INET6)
            .map_err(|e| debug!("IPv6 raw socket açılamadı: {e}"))
            .ok();
        Ok(RawSender { v4, v6 })
    }

    fn send(&self, pkt: &[u8]) -> std::io::Result<()> {
        let bad = || std::io::Error::from(ErrorKind::InvalidInput);
        let r = match pkt.first().map(|b| b >> 4) {
            Some(4) if pkt.len() >= 20 => {
                // SAFETY: düz bir C yapısı, sıfırla başlatmak geçerli.
                let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_addr.s_addr = u32::from_ne_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
                // SAFETY: tampon ve adres yapısı çağrı boyunca geçerli.
                unsafe {
                    libc::sendto(
                        self.v4.as_raw_fd(),
                        pkt.as_ptr().cast(),
                        pkt.len(),
                        0,
                        (&raw const sa).cast(),
                        size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            }
            Some(6) if pkt.len() >= 40 => {
                let fd = self.v6.as_ref().ok_or_else(bad)?;
                // SAFETY: düz bir C yapısı, sıfırla başlatmak geçerli.
                let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_addr.s6_addr.copy_from_slice(&pkt[24..40]);
                // SAFETY: tampon ve adres yapısı çağrı boyunca geçerli.
                unsafe {
                    libc::sendto(
                        fd.as_raw_fd(),
                        pkt.as_ptr().cast(),
                        pkt.len(),
                        0,
                        (&raw const sa).cast(),
                        size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
            }
            _ => return Err(bad()),
        };
        if r < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Döngüyü başka bir thread'den (Ctrl+C, SIGTERM) durdurmak için.
#[derive(Clone)]
pub struct ShutdownHandle {
    stopping: Arc<AtomicBool>,
}

impl ShutdownHandle {
    pub fn shutdown(&self) {
        if !self.stopping.swap(true, Ordering::SeqCst) {
            info!("kapatılıyor...");
        }
    }
}

pub struct Engine {
    queue: Option<Queue>,
    pipeline: Pipeline,
    raw: RawSender,
    stopping: Arc<AtomicBool>,
    // Sıra önemli: alanlar yukarıdan aşağı bırakılıyor. DNS bekçisi tablodaki
    // zinciri değiştirdiği için tablodan önce durmalı.
    _dns: Option<DnsGuard>,
    _rules: Rules,
}

fn open_queue() -> Result<Queue> {
    let mut q = Queue::open()
        .context("NFQUEUE açılamadı (çekirdekte nfnetlink_queue modülü yok olabilir)")?;
    q.bind(netfilter::QUEUE_NUM).with_context(|| {
        format!(
            "NFQUEUE {} bağlanamadı (başka bir program kullanıyor olabilir)",
            netfilter::QUEUE_NUM
        )
    })?;
    // Kuyruk dolarsa paketler düşmesin, dokunulmadan geçsin.
    let _ = q.set_fail_open(netfilter::QUEUE_NUM, true);
    let _ = q.set_queue_max_len(netfilter::QUEUE_NUM, QUEUE_MAX_LEN);
    q.set_nonblocking(true);
    Ok(q)
}

impl Engine {
    pub fn new(cfg: Config) -> Result<Engine> {
        let blacklist = load_blacklist(&cfg)?;
        let script = netfilter::ruleset(&cfg)
            .context("hiçbir teknik etkin değil; yakalanacak trafik yok")?;
        info!("etkin teknikler: {}", cfg.summary());

        // Önce kuyruğu açıyoruz, sonra kuralları: kural yüklendiği anda
        // paketleri alacak biri hazır olsun.
        let queue = if netfilter::needs_queue(&cfg) {
            Some(open_queue()?)
        } else {
            None
        };
        let raw = RawSender::new()?;
        // DNS yönlendirmesi kapalı başlıyor; bekçi sunucuların cevap verdiğini
        // görünce açıyor. Yoksa dış DNS'i engelleyen ağlarda internet giderdi.
        let rules = Rules::apply(&(script + &netfilter::dns_update(&cfg, false, false)))?;
        let dns = if cfg.doh || cfg.dns_v4.is_some() || cfg.dns_v6.is_some() {
            Some(DnsGuard::start(&cfg)?)
        } else {
            None
        };

        // QUIC engeli ve DNS işleri nftables'ta; paket döngüsü bunlarla uğraşmasın.
        let pipeline_cfg = Config {
            block_quic: false,
            doh: false,
            dns_v4: None,
            dns_v6: None,
            ..cfg
        };
        Ok(Engine {
            queue,
            pipeline: Pipeline::new(pipeline_cfg, blacklist),
            raw,
            stopping: Arc::new(AtomicBool::new(false)),
            _dns: dns,
            _rules: rules,
        })
    }

    pub fn shutdown_handle(&self) -> ShutdownHandle {
        ShutdownHandle {
            stopping: Arc::clone(&self.stopping),
        }
    }

    /// Ctrl+C ya da SIGTERM (`systemctl stop`) gelince düzgünce kapanır.
    pub fn install_ctrlc_handler(&self) -> Result<()> {
        let sh = self.shutdown_handle();
        ctrlc::set_handler(move || sh.shutdown()).context("sinyal işleyicisi kurulamadı")
    }

    pub fn run(mut self) -> Result<()> {
        info!("çalışıyor. Durdurmak için Ctrl+C.");
        let Some(mut queue) = self.queue.take() else {
            // Sadece nftables kuralları var (QUIC engeli, DNS); beklemek yeterli.
            while !self.stopping.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(POLL_MS as u64));
            }
            info!("durdu.");
            return Ok(());
        };
        let (mut seen, mut changed, mut dropped) = (0u64, 0u64, 0u64);
        let fd = queue.as_raw_fd();
        let result = 'outer: loop {
            if self.stopping.load(Ordering::SeqCst) {
                break Ok(());
            }
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: tek bir pollfd, çağrı boyunca geçerli.
            let r = unsafe { libc::poll(&mut pfd, 1, POLL_MS) };
            if r < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == ErrorKind::Interrupted {
                    continue;
                }
                break Err(anyhow::Error::new(e).context("poll başarısız"));
            }
            // Bekleyen bütün paketleri işle.
            loop {
                let mut msg = match queue.recv() {
                    Ok(m) => m,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                        warn!("çekirdek kuyruğu taştı; bazı paketler dokunulmadan geçti");
                        continue;
                    }
                    Err(e) => break 'outer Err(anyhow::Error::new(e).context("NFQUEUE okunamadı")),
                };
                seen += 1;
                let outbound = matches!(msg.get_hook(), NF_INET_LOCAL_OUT | NF_INET_POST_ROUTING);
                let verdict = self.pipeline.process(msg.get_payload(), outbound);
                let nf = match verdict {
                    Verdict::Pass | Verdict::Resolve => NfVerdict::Accept,
                    Verdict::Drop => {
                        dropped += 1;
                        NfVerdict::Drop
                    }
                    Verdict::Replace(mut pkts) if pkts.len() == 1 => {
                        changed += 1;
                        msg.set_payload(pkts.pop().unwrap_or_default());
                        NfVerdict::Accept
                    }
                    Verdict::Replace(pkts) if outbound => {
                        changed += 1;
                        self.send_all(&pkts)
                    }
                    // Gelen bir paketi bölmek anlamsız; olmamalı ama olursa dokunmuyoruz.
                    Verdict::Replace(_) => NfVerdict::Accept,
                };
                msg.set_verdict(nf);
                if let Err(e) = queue.verdict(msg) {
                    debug!("karar gönderilemedi: {e}");
                }
            }
        };
        info!("durdu. paket: {seen}, değiştirilen: {changed}, düşürülen: {dropped}");
        result
    }

    /// Parçaları gönderir, asıl paket düşürülür. İlk parça bile gönderilemezse
    /// asıl paketi olduğu gibi geçiriyoruz: teknik uygulanmasın ama bağlantı
    /// da kopmasın.
    fn send_all(&self, pkts: &[Vec<u8>]) -> NfVerdict {
        for (i, p) in pkts.iter().enumerate() {
            if let Err(e) = self.raw.send(p) {
                debug!("raw socket ile gönderilemedi ({e}), {} bayt", p.len());
                if i == 0 {
                    return NfVerdict::Accept;
                }
            }
        }
        NfVerdict::Drop
    }
}

/// `--print-filter`: nftables kurallarını (ve şifreli DNS ayarını) yazdırır.
/// Root olarak çalıştırılırsa kuralları `nft -c` ile uygulamadan doğrular.
pub fn print_filter(cfg: &Config) -> Result<()> {
    let script = netfilter::ruleset(cfg).context("hiçbir teknik etkin değil")?;
    println!("{script}");
    if cfg.doh {
        println!(
            "# {}\n{}",
            netfilter::RESOLVED_DROPIN,
            netfilter::resolved_conf(&[0, 1, 2, 3, 4])
        );
    }
    if is_elevated() {
        let update = netfilter::dns_update(cfg, true, true);
        match nft(&(script + &update), true) {
            Ok(()) => eprintln!("kurallar geçerli (nft -c ile doğrulandı)"),
            Err(e) => eprintln!("UYARI: {e:#}"),
        }
    } else {
        eprintln!("(kuralları doğrulamak için sudo ile çalıştırın)");
    }
    Ok(())
}
