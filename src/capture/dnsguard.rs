//! Linux'ta DNS bekçisi: hangi DNS yolunun gerçekten çalıştığını yoklar ve
//! sadece çalışanı açar.
//!
//! Bazı ağlar dışarıdaki DNS sunucularını engelliyor. Şifreli DNS'i ve
//! yönlendirmeyi körlemesine açarsak o ağlarda hiçbir ad çözülmüyor, yani
//! Kapıkulu açıkken internet tamamen gidiyor. Bu yüzden ağın kendi DNS'iyle
//! başlıyoruz, yolları yokluyoruz ve cevap verenleri devreye alıyoruz. Ağ
//! değişince ya da bir yol sonradan bozulunca yeniden yokluyoruz.
//!
//! Burada yoklama ve karar kısmı var; ayarı sisteme uygulayan kod `linux.rs`'de
//! (`Apply`). Böylece kararlar her platformda test edilebiliyor.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tracing::{debug, info, warn};

use super::netfilter::DOT_SERVERS;
use crate::config::Config;

const UDP_TIMEOUT: Duration = Duration::from_millis(1200);
const UDP_TRIES: u32 = 2;
const TCP_TIMEOUT: Duration = Duration::from_millis(1500);
/// systemd-resolved üzerinden sorarken daha sabırlıyız: önce TLS kuracak.
const STUB_TIMEOUT: Duration = Duration::from_millis(3000);
/// Her şey yolundayken ne sıklıkta kontrol edelim.
const CHECK_EVERY: Duration = Duration::from_secs(20);
/// Dış DNS tamamen engelliyken ne sıklıkta yeniden deneyelim.
const RETRY_EVERY: Duration = Duration::from_secs(60);
/// Şifreli DNS bağlanıyor görünüp çalışmadıysa ne kadar uzak duralım.
const DOT_PAUSE: Duration = Duration::from_secs(300);
/// Ağ (varsayılan yol) değişti mi diye bakma aralığı.
const ROUTE_EVERY: Duration = Duration::from_secs(1);
/// systemd-resolved'un yerel adresi.
const STUB: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)), 53);

/// Açık olan (ya da yoklamada cevap veren) DNS yolları.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Paths {
    /// 853. portu açık olan şifreli DNS sunucuları (`DOT_SERVERS` sırası).
    pub dot: Vec<usize>,
    /// IPv4 yönlendirme sunucusu cevap veriyor.
    pub v4: bool,
    /// IPv6 yönlendirme sunucusu cevap veriyor.
    pub v6: bool,
}

impl Paths {
    /// Arayüzün okuduğu durum sözcüğü.
    pub fn label(&self) -> &'static str {
        if !self.dot.is_empty() {
            "sifreli"
        } else if self.v4 || self.v6 {
            "yonlendirme"
        } else {
            "ag"
        }
    }

    /// İki yoklamadan birinde bile cevap veren yol çalışıyor sayılır.
    fn union(mut self, other: &Paths) -> Paths {
        self.dot.extend(&other.dot);
        self.dot.sort_unstable();
        self.dot.dedup();
        self.v4 |= other.v4;
        self.v6 |= other.v6;
        self
    }

    /// Şu an açık olan bir yol yeni yoklamada cevap vermemiş mi?
    fn loses(&self, new: &Paths) -> bool {
        self.dot.iter().any(|i| !new.dot.contains(i))
            || (self.v4 && !new.v4)
            || (self.v6 && !new.v6)
    }
}

/// Sunucu listesi değişince systemd-resolved'u yeniden başlatmak gerekiyor.
/// Kullandıklarımızın hepsi hâlâ çalışıyorsa, sırf bir sunucu daha açıldı
/// diye bunu yapmıyoruz.
fn settle(current: &Paths, mut new: Paths) -> Paths {
    if !current.dot.is_empty() && current.dot.iter().all(|i| new.dot.contains(i)) {
        new.dot.clone_from(&current.dot);
    }
    new
}

/// Kararları sisteme uygulayan taraf.
pub trait Apply {
    /// `new`'deki yolları açar, diğerlerini kapatır.
    fn apply(&mut self, old: &Paths, new: &Paths);
    /// Şifreli DNS kullanılabilir mi (systemd-resolved çalışıyor mu)?
    fn dot_available(&self) -> bool;
    /// Varsayılan yolların özeti. Boşsa ağ yok demektir.
    fn routes(&self) -> String;
}

/// A kaydı soran bir DNS sorgusu.
fn query(id: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(name.len() + 18);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

/// Bu sorgunun işe yarar bir cevabı mı? "Böyle bir ad yok" da olur: sunucu
/// çalışıyor demektir. SERVFAIL ve REFUSED ise çalışmıyor.
fn answers(q: &[u8], a: &[u8]) -> bool {
    a.len() >= 12 && a[..2] == q[..2] && a[2] & 0x80 != 0 && matches!(a[3] & 0x0F, 0 | 3)
}

fn next_id() -> u16 {
    static N: AtomicU16 = AtomicU16::new(0);
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_micros());
    (t as u16) ^ N.fetch_add(0x9E37, Ordering::Relaxed)
}

fn ask_once(server: SocketAddr, name: &str, timeout: Duration) -> std::io::Result<bool> {
    let any: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let s = UdpSocket::bind(any)?;
    s.connect(server)?;
    let q = query(next_id(), name);
    s.send(&q)?;
    let end = Instant::now() + timeout;
    let mut buf = [0u8; 1500];
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        s.set_read_timeout(Some(left))?;
        let n = s.recv(&mut buf)?;
        // Kimliği tutmayan cevapları atlayıp beklemeye devam.
        if n >= 2 && buf[..2] == q[..2] {
            return Ok(answers(&q, &buf[..n]));
        }
    }
}

fn ask(server: SocketAddr, name: &str, timeout: Duration) -> bool {
    (0..UDP_TRIES).any(|_| ask_once(server, name, timeout).unwrap_or(false))
}

/// Bütün yolları aynı anda yoklar; en fazla birkaç saniye sürer.
fn probe(cfg: &Config, with_dot: bool) -> Paths {
    std::thread::scope(|s| {
        let dot: Vec<_> = DOT_SERVERS
            .iter()
            .enumerate()
            .filter(|_| with_dot)
            .map(|(i, (ip, _))| {
                s.spawn(move || {
                    let ip: IpAddr = ip.parse().ok()?;
                    TcpStream::connect_timeout(&(ip, 853).into(), TCP_TIMEOUT)
                        .ok()
                        .map(|_| i)
                })
            })
            .collect();
        let udp =
            |a: Option<SocketAddr>| a.map(|a| s.spawn(move || ask(a, "example.com", UDP_TIMEOUT)));
        let v4 = udp(cfg.dns_v4.map(Into::into));
        let v6 = udp(cfg.dns_v6.map(Into::into));
        Paths {
            dot: dot
                .into_iter()
                .filter_map(|h| h.join().ok().flatten())
                .collect(),
            v4: v4.is_some_and(|h| h.join().unwrap_or(false)),
            v6: v6.is_some_and(|h| h.join().unwrap_or(false)),
        }
    })
}

/// systemd-resolved gerçekten ad çözüyor mu? Önbellekten cevaplayamasın diye
/// her seferinde var olmayan rastgele bir ad soruyoruz.
fn stub_works() -> bool {
    let name = format!("k{:04x}{:04x}.example.com", next_id(), next_id());
    ask(STUB, &name, STUB_TIMEOUT)
}

struct Guard<A: Apply> {
    cfg: Config,
    sys: A,
    current: Paths,
    dot_paused_until: Option<Instant>,
    announced: Option<&'static str>,
}

impl<A: Apply> Guard<A> {
    fn new(cfg: Config, sys: A) -> Guard<A> {
        Guard {
            cfg,
            sys,
            current: Paths::default(),
            dot_paused_until: None,
            announced: None,
        }
    }

    fn wants_dot(&self) -> bool {
        self.cfg.doh
            && self.dot_paused_until.is_none_or(|t| Instant::now() >= t)
            && self.sys.dot_available()
    }

    fn switch(&mut self, new: Paths) {
        if new != self.current {
            debug!("dns: {:?} -> {new:?}", self.current);
            self.sys.apply(&self.current, &new);
            self.current = new;
        }
    }

    /// Yolları yoklayıp çalışanlara geçer.
    fn evaluate(&mut self) {
        let dot = self.wants_dot();
        let mut found = probe(&self.cfg, dot);
        if self.current.loses(&found) {
            // Tek bir kayıp paket yüzünden yolu kapatmayalım; bir daha bak.
            std::thread::sleep(Duration::from_millis(500));
            found = found.union(&probe(&self.cfg, dot));
        }
        self.switch(settle(&self.current, found));

        // 853'e bağlanabilmek yetmiyor: bazı ağlar bağlantıyı kabul edip
        // TLS'i kesiyor. Asıl ölçü, sistemin gerçekten ad çözebilmesi.
        if !self.current.dot.is_empty() && !stub_works() {
            warn!("şifreli DNS bağlanıyor ama cevap vermiyor; bir süre kapatılıyor");
            self.dot_paused_until = Some(Instant::now() + DOT_PAUSE);
            self.switch(Paths {
                dot: Vec::new(),
                ..self.current.clone()
            });
        }
        self.announce();
    }

    fn announce(&mut self) {
        let label = self.current.label();
        if self.announced == Some(label) {
            return;
        }
        self.announced = Some(label);
        match label {
            "sifreli" => info!("DNS: şifreli (DNS-over-TLS) devrede"),
            "yonlendirme" => info!("DNS: yönlendirme devrede"),
            _ => warn!(
                "DNS: dış DNS sunucularına ulaşılamıyor (ağ engelliyor olabilir); \
                 ağın kendi DNS'i kullanılıyor"
            ),
        }
    }

    /// İstenen her yol açık mı? Değilse arada yeniden deniyoruz.
    fn complete(&self) -> bool {
        (!self.current.dot.is_empty() || !self.wants_dot())
            && (self.cfg.dns_v4.is_none() || self.current.v4)
    }

    /// Kullandığımız yol hâlâ çalışıyor mu? (Hafif kontrol, tek sorgu.)
    fn healthy(&self) -> bool {
        if !self.current.dot.is_empty() {
            return stub_works();
        }
        match (self.cfg.dns_v4, self.cfg.dns_v6) {
            (Some(a), _) if self.current.v4 => ask(a.into(), "example.com", UDP_TIMEOUT),
            (_, Some(a)) if self.current.v6 => ask(a.into(), "example.com", UDP_TIMEOUT),
            _ => true,
        }
    }

    fn run(&mut self, stop: &AtomicBool) {
        let mut routes = String::new();
        let mut next_check = Instant::now();
        let mut next_route = Instant::now();
        while !stop.load(Ordering::SeqCst) {
            if Instant::now() >= next_route {
                next_route = Instant::now() + ROUTE_EVERY;
                let r = self.sys.routes();
                if r != routes {
                    debug!("ağ değişti, DNS yolları yeniden yoklanacak");
                    routes = r;
                    self.dot_paused_until = None;
                    // Ağ yokken yoklamanın anlamı yok; ayarlar olduğu gibi kalsın.
                    if !routes.is_empty() {
                        self.evaluate();
                        next_check = self.next_check();
                    }
                }
            }
            if !routes.is_empty() && Instant::now() >= next_check {
                if !self.complete() || !self.healthy() {
                    self.evaluate();
                }
                next_check = self.next_check();
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn next_check(&self) -> Instant {
        // Ağın kendi DNS'indeyken bozulacak bir yolumuz yok, acelemiz de yok.
        let every = if self.current == Paths::default() {
            RETRY_EVERY
        } else {
            CHECK_EVERY
        };
        Instant::now() + every
    }
}

/// Bekçiyi `stop` gelene kadar çalıştırır; çıkarken açtığı her şeyi kapatır.
pub fn run(cfg: Config, sys: impl Apply, stop: &AtomicBool) {
    let mut g = Guard::new(cfg, sys);
    g.run(stop);
    g.switch(Paths::default());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn paths(dot: &[usize], v4: bool, v6: bool) -> Paths {
        Paths {
            dot: dot.to_vec(),
            v4,
            v6,
        }
    }

    #[test]
    fn query_and_answer() {
        let q = query(0xABCD, "example.com");
        assert_eq!(&q[..2], &[0xAB, 0xCD]);
        assert_eq!(&q[12..], b"\x07example\x03com\x00\x00\x01\x00\x01");
        let mut a = q.clone();
        assert!(!answers(&q, &a), "sorgunun kendisi cevap sayılmaz");
        a[2] = 0x81;
        assert!(answers(&q, &a));
        a[3] = 0x83; // NXDOMAIN
        assert!(answers(&q, &a));
        a[3] = 0x82; // SERVFAIL
        assert!(!answers(&q, &a));
        a[3] = 0x80;
        a[0] = 0;
        assert!(!answers(&q, &a), "kimlik tutmuyor");
        assert!(!answers(&q, &[]));
    }

    #[test]
    fn dot_list_is_stable() {
        // Yeni sunucu açıldı diye değişmiyor.
        let cur = paths(&[2], true, false);
        assert_eq!(settle(&cur, paths(&[0, 2], true, false)), cur);
        // Kullanılan sunucu gittiyse çalışanlara geçiyor.
        let cur = paths(&[0, 2], true, false);
        assert_eq!(settle(&cur, paths(&[2], true, false)).dot, [2]);
        assert!(settle(&cur, paths(&[], true, false)).dot.is_empty());
    }

    #[test]
    fn loses_and_union() {
        let cur = paths(&[0, 1], true, false);
        assert!(!cur.loses(&paths(&[0, 1, 2], true, true)));
        assert!(cur.loses(&paths(&[0], true, false)));
        assert!(cur.loses(&paths(&[0, 1], false, false)));
        assert_eq!(
            paths(&[2], false, true).union(&paths(&[0, 2], true, false)),
            paths(&[0, 2], true, true)
        );
    }

    #[derive(Clone, Default)]
    struct Fake(Arc<Mutex<Vec<Paths>>>);

    impl Apply for Fake {
        fn apply(&mut self, _old: &Paths, new: &Paths) {
            self.0.lock().unwrap().push(new.clone());
        }
        fn dot_available(&self) -> bool {
            false
        }
        fn routes(&self) -> String {
            "wlp2s0 0101A8C0".into()
        }
    }

    /// `replies` açıkken her sorguya cevap veren yerel bir DNS sunucusu.
    fn server(replies: Arc<AtomicBool>) -> std::net::SocketAddrV4 {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(addr) = s.local_addr().unwrap() else {
            unreachable!()
        };
        std::thread::spawn(move || {
            let mut b = [0u8; 512];
            while let Ok((n, from)) = s.recv_from(&mut b) {
                if replies.load(Ordering::SeqCst) {
                    b[2] |= 0x80;
                    let _ = s.send_to(&b[..n], from);
                }
            }
        });
        addr
    }

    #[test]
    fn redirect_follows_server_health() {
        let up = Arc::new(AtomicBool::new(false));
        let cfg = Config {
            dns_v4: Some(server(Arc::clone(&up))),
            ..Config::default()
        };
        let sys = Fake::default();
        let mut g = Guard::new(cfg, sys.clone());
        // Sunucu cevap vermiyor: ağın kendi DNS'inde kalıyoruz.
        g.evaluate();
        assert!(sys.0.lock().unwrap().is_empty());
        assert!(!g.complete());
        // Açılınca devreye giriyor.
        up.store(true, Ordering::SeqCst);
        g.evaluate();
        assert_eq!(*sys.0.lock().unwrap(), [paths(&[], true, false)]);
        assert!(g.complete() && g.healthy());
        // Bozulunca geri dönüyoruz.
        up.store(false, Ordering::SeqCst);
        assert!(!g.healthy());
        g.evaluate();
        assert_eq!(sys.0.lock().unwrap().last(), Some(&Paths::default()));
    }

    #[test]
    fn run_opens_and_closes() {
        let cfg = Config {
            dns_v4: Some(server(Arc::new(AtomicBool::new(true)))),
            ..Config::default()
        };
        let sys = Fake::default();
        let log = Arc::clone(&sys.0);
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let t = std::thread::spawn(move || run(cfg, sys, &flag));
        let end = Instant::now() + Duration::from_secs(10);
        while log.lock().unwrap().is_empty() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        stop.store(true, Ordering::SeqCst);
        t.join().unwrap();
        assert_eq!(
            *log.lock().unwrap(),
            [paths(&[], true, false), Paths::default()]
        );
    }
}
