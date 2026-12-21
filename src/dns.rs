//! DNS yönlendirme. Giden UDP/53 sorgularını kullanıcının verdiği sunucuya ve
//! porta gönderiyoruz, gelen cevapların kaynağını da asıl sunucuya geri
//! yazıyoruz. Uygulama, cevabın sorduğu adresten geldiğini sanıyor.
//!
//! Hangi sorgunun nereye gittiğini (istemci adresi, istemci portu, DNS işlem
//! kimliği) anahtarıyla, zaman aşımlı bir tabloda tutuyoruz.

use std::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::conntrack::ConnTrack;
use crate::parse::{IpVersion, Packet, checksum, ip, udp};

const DNS_PORT: u16 = 53;
const DNS_HEADER_LEN: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    client: IpAddr,
    client_port: u16,
    txid: u16,
}

pub struct DnsRedirect {
    v4: Option<SocketAddr>,
    v6: Option<SocketAddr>,
    track: ConnTrack<Key, SocketAddr>,
    health: Mutex<Health>,
}

/// Bu kadar sorgu art arda cevapsız kalırsa...
const DEAD_AFTER_QUERIES: u32 = 3;
/// ...ve ilki en az bu kadar önce gönderildiyse yedek sunucu ölü sayılıyor.
const DEAD_AFTER: Duration = Duration::from_secs(3);
/// Ölü sayılan sunucu bu süre sonra yeniden deneniyor.
const RETRY_AFTER: Duration = Duration::from_secs(60);

/// Yönlendirdiğimiz sunucu cevap veriyor mu?
///
/// Bazı ağlar dışarıdaki DNS sunucularını engelliyor. O zaman
/// yönlendirdiğimiz her sorgu cevapsız kalıyor ve hiçbir ad çözülmüyor: Kapıkulu
/// açıkken internet tamamen gidiyor. Bunu cevapları sayarak anlıyoruz; sunucu
/// ölüyse sorgulara dokunmuyoruz, ağın kendi DNS'ine gidiyorlar. Engelli
/// sitelerin adı yanlış çözülebilir ama en azından internet çalışır.
#[derive(Debug, Default)]
struct Health {
    /// Son cevaptan beri gönderilen sorgu sayısı.
    unanswered: u32,
    /// Bunların ilkinin zamanı.
    since: Option<Instant>,
    /// Ölü sayıldıysa ne zamana kadar.
    dead_until: Option<Instant>,
}

impl Health {
    /// Sunucu şu an kullanılabilir mi? Ölü olduğuna burada karar veriliyor.
    fn alive(&mut self, now: Instant) -> bool {
        if let Some(t) = self.dead_until {
            if now < t {
                return false;
            }
            self.dead_until = None;
            tracing::info!("yedek DNS sunucusu yeniden deneniyor");
        }
        if self.unanswered >= DEAD_AFTER_QUERIES
            && self
                .since
                .is_some_and(|s| now.duration_since(s) >= DEAD_AFTER)
        {
            tracing::warn!(
                "yedek DNS sunucusu cevap vermiyor (ağ engelliyor olabilir); {} sn boyunca \
                 sorgular ağın kendi DNS'ine bırakılıyor",
                RETRY_AFTER.as_secs()
            );
            *self = Health {
                dead_until: Some(now + RETRY_AFTER),
                ..Health::default()
            };
            return false;
        }
        true
    }

    fn sent(&mut self, now: Instant) {
        self.since.get_or_insert(now);
        self.unanswered += 1;
    }

    fn answered(&mut self) {
        *self = Health::default();
    }
}

/// Giden DNS sorgusu için yapılacak iş.
#[derive(Debug, PartialEq, Eq)]
pub enum DnsAction {
    /// Bu paketi (hedefi değiştirilmiş sorgu) gönder.
    Redirect(Vec<u8>),
    /// Sorgu yönlendirilemiyor; düşür.
    Drop,
}

/// Sadece yerel ağda geçerli bir IPv6 adresi mi (fe80::/10 ya da fc00::/7)?
fn is_local_v6(a: IpAddr) -> bool {
    match a {
        IpAddr::V6(v6) => {
            let s = v6.segments()[0];
            (s & 0xffc0) == 0xfe80 || (s & 0xfe00) == 0xfc00
        }
        IpAddr::V4(_) => false,
    }
}

/// `src` adresinden çıkan bir paket `dst`'ye varabilir mi? Yerel IPv6
/// adresinden internetteki bir adrese giden paket yolda atılıyor.
fn routable_from(src: IpAddr, dst: IpAddr) -> bool {
    !is_local_v6(src) || is_local_v6(dst)
}

fn txid(payload: &[u8]) -> Option<u16> {
    if payload.len() < DNS_HEADER_LEN {
        return None;
    }
    Some(u16::from_be_bytes([payload[0], payload[1]]))
}

impl DnsRedirect {
    pub fn new(v4: Option<SocketAddrV4>, v6: Option<SocketAddrV6>) -> Self {
        DnsRedirect {
            v4: v4.map(SocketAddr::V4),
            v6: v6.map(SocketAddr::V6),
            track: ConnTrack::new(Duration::from_secs(30), 65_536),
            health: Mutex::new(Health::default()),
        }
    }

    fn health(&self) -> std::sync::MutexGuard<'_, Health> {
        self.health.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ağ değişti: yeni ağda sunucuya ulaşılabilir olabilir, baştan başla.
    pub fn reset_health(&self) {
        self.health().answered();
    }

    fn target(&self, v: IpVersion) -> Option<SocketAddr> {
        match v {
            IpVersion::V4 => self.v4,
            IpVersion::V6 => self.v6,
        }
    }

    /// Giden DNS sorgusunu yönlendirir. Yönlendirilemeyecek bir sorguysa
    /// düşürülmesini ister. İlgilenmediğimiz bir paketse ya da yedek sunucu
    /// cevap vermiyorsa `None` döner: sorgu olduğu gibi gitsin.
    pub fn outbound(&self, buf: &[u8], pkt: &Packet) -> Option<DnsAction> {
        self.outbound_at(buf, pkt, Instant::now())
    }

    fn outbound_at(&self, buf: &[u8], pkt: &Packet, now: Instant) -> Option<DnsAction> {
        let u = pkt.udp()?;
        if u.dst_port != DNS_PORT {
            return None;
        }
        let target = self.target(pkt.ip.version)?;
        if pkt.ip.dst == target.ip() && target.port() == DNS_PORT {
            return None; // zaten hedefe gidiyor
        }
        let id = txid(pkt.payload(buf))?;
        if !self.health().alive(now) {
            return None;
        }
        if !routable_from(pkt.ip.src, target.ip()) {
            // Mesela telefonun hotspot'u DNS sunucusu olarak fe80:: ile başlayan
            // yerel bir adres veriyor; Windows sorguyu da yerel adresinden
            // yolluyor. Böyle bir paketi internetteki sunucuya yönlendirirsek
            // hiçbir yere varmaz. Olduğu gibi geçirirsek de ISS'nin DNS'ine
            // gidip sahte cevap alır. Düşürüyoruz: Windows bir saniye sonra
            // diğer (IPv4) sunucuyu deniyor, o sorgu da yönlendiriliyor.
            return Some(DnsAction::Drop);
        }
        let mut out = buf.get(..pkt.ip.total_len)?.to_vec();
        if !(ip::set_dst(&mut out, target.ip())
            && udp::set_dst_port(&mut out, u.offset, target.port())
            && checksum::recompute(&mut out))
        {
            return None;
        }
        self.track.insert(
            Key {
                client: pkt.ip.src,
                client_port: u.src_port,
                txid: id,
            },
            SocketAddr::new(pkt.ip.dst, u.dst_port),
        );
        self.health().sent(now);
        Some(DnsAction::Redirect(out))
    }

    /// Gelen DNS cevabının kaynağını asıl sunucuya geri çevirir.
    pub fn inbound(&self, buf: &[u8], pkt: &Packet) -> Option<Vec<u8>> {
        let u = pkt.udp()?;
        let target = self.target(pkt.ip.version)?;
        if pkt.ip.src != target.ip() || u.src_port != target.port() {
            return None;
        }
        let id = txid(pkt.payload(buf))?;
        let orig = self.track.take(&Key {
            client: pkt.ip.dst,
            client_port: u.dst_port,
            txid: id,
        })?;
        self.health().answered();
        let mut out = buf.get(..pkt.ip.total_len)?.to_vec();
        if !(ip::set_src(&mut out, orig.ip())
            && udp::set_src_port(&mut out, u.offset, orig.port())
            && checksum::recompute(&mut out))
        {
            return None;
        }
        Some(out)
    }

    /// Yakalanmış bir sorgu paketine, sorulduğu sunucudan geliyormuş gibi
    /// görünen bir cevap paketi üretir (DoH cevabını uygulamaya geri vermek için).
    /// Adresler ve portlar yer değiştiriyor, yük `answer` oluyor.
    pub fn build_reply(query: &Packet, answer: &[u8]) -> Option<Vec<u8>> {
        let u = query.udp()?;
        if answer.len() < DNS_HEADER_LEN {
            return None;
        }
        let udp_len = u16::try_from(8 + answer.len()).ok()?;
        let mut out = match (query.ip.dst, query.ip.src) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let total = u16::try_from(20 + usize::from(udp_len)).ok()?;
                let mut h = vec![0x45, 0];
                h.extend_from_slice(&total.to_be_bytes());
                h.extend_from_slice(&[answer[0], answer[1], 0x40, 0, 64, 17, 0, 0]);
                h.extend_from_slice(&src.octets());
                h.extend_from_slice(&dst.octets());
                h
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let mut h = vec![0x60, 0, 0, 0];
                h.extend_from_slice(&udp_len.to_be_bytes());
                h.extend_from_slice(&[17, 64]);
                h.extend_from_slice(&src.octets());
                h.extend_from_slice(&dst.octets());
                h
            }
            _ => return None,
        };
        out.extend_from_slice(&u.dst_port.to_be_bytes());
        out.extend_from_slice(&u.src_port.to_be_bytes());
        out.extend_from_slice(&udp_len.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(answer);
        checksum::recompute(&mut out).then_some(out)
    }

    pub fn tracked(&self) -> usize {
        self.track.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::testutil;
    use std::net::Ipv4Addr;

    fn redirect(d: &DnsRedirect, q: &[u8]) -> Vec<u8> {
        match d.outbound(q, &Packet::parse(q).unwrap()) {
            Some(DnsAction::Redirect(p)) => p,
            other => panic!("yönlendirme bekleniyordu: {other:?}"),
        }
    }

    #[test]
    fn reply_mirrors_query() {
        let mut ans = query(0x1234);
        ans[2] |= 0x80;
        // IPv4
        let q = testutil::ipv4_udp(
            [172, 20, 10, 2],
            [172, 20, 10, 1],
            51000,
            53,
            &query(0x1234),
        );
        let qp = Packet::parse(&q).unwrap();
        let r = DnsRedirect::build_reply(&qp, &ans).unwrap();
        let rp = Packet::parse(&r).unwrap();
        assert_eq!(rp.ip.src, qp.ip.dst);
        assert_eq!(rp.ip.dst, qp.ip.src);
        let u = rp.udp().unwrap();
        assert_eq!((u.src_port, u.dst_port), (53, 51000));
        assert_eq!(rp.payload(&r), &ans[..]);
        assert!(checksum::verify(&r));
        // IPv6 (yerel adresli sunucu dahil; cevap enjekte edildiği için sorun yok)
        let mut q6 = testutil::ipv6_udp(2, 1, 4000, 53, &query(0x1234));
        q6[24..26].copy_from_slice(&[0xfe, 0x80]);
        checksum::recompute(&mut q6);
        let qp6 = Packet::parse(&q6).unwrap();
        let r6 = DnsRedirect::build_reply(&qp6, &ans).unwrap();
        let rp6 = Packet::parse(&r6).unwrap();
        assert_eq!(rp6.ip.src, qp6.ip.dst);
        assert_eq!(rp6.ip.dst, qp6.ip.src);
        assert_eq!(rp6.udp().unwrap().dst_port, 4000);
        assert_eq!(rp6.payload(&r6), &ans[..]);
        assert!(checksum::verify(&r6));
    }

    #[test]
    fn unanswered_server_is_bypassed_then_retried() {
        let d = DnsRedirect::new(Some("77.88.8.8:1253".parse().unwrap()), None);
        let q = testutil::ipv4_udp([10, 37, 103, 161], [194, 27, 18, 21], 5000, 53, &query(7));
        let p = Packet::parse(&q).unwrap();
        let t0 = Instant::now();
        let redirected = |t| matches!(d.outbound_at(&q, &p, t), Some(DnsAction::Redirect(_)));

        // Cevapsız 3 sorgu ama henüz 3 saniye geçmedi: hâlâ yönlendiriliyor.
        for i in 0..3 {
            assert!(redirected(t0 + Duration::from_millis(i * 100)));
        }
        assert!(redirected(t0 + Duration::from_secs(1)));
        // İlk sorgudan 3 sn sonra hâlâ cevap yok: sunucu ölü, sorgular ağın DNS'ine.
        assert_eq!(d.outbound_at(&q, &p, t0 + Duration::from_secs(3)), None);
        assert_eq!(d.outbound_at(&q, &p, t0 + Duration::from_secs(50)), None);
        // 60 sn sonra yeniden deneniyor.
        assert!(redirected(t0 + Duration::from_secs(64)));

        // Ağ değişince hemen yeniden deneniyor.
        for i in 0..4 {
            d.outbound_at(&q, &p, t0 + Duration::from_secs(70 + i));
        }
        assert_eq!(d.outbound_at(&q, &p, t0 + Duration::from_secs(75)), None);
        d.reset_health();
        assert!(redirected(t0 + Duration::from_secs(76)));
    }

    #[test]
    fn answers_keep_server_alive() {
        let d = DnsRedirect::new(Some("77.88.8.8:1253".parse().unwrap()), None);
        let t0 = Instant::now();
        for i in 0..10u16 {
            let q = testutil::ipv4_udp([10, 0, 0, 2], [10, 0, 0, 1], 5000, 53, &query(i));
            let t = t0 + Duration::from_secs(u64::from(i) * 2);
            let p = Packet::parse(&q).unwrap();
            assert!(
                matches!(d.outbound_at(&q, &p, t), Some(DnsAction::Redirect(_))),
                "{i}. sorgu yönlendirilmeliydi"
            );
            // Yandex cevap veriyor.
            let mut a = query(i);
            a[2] |= 0x80;
            let r = testutil::ipv4_udp([77, 88, 8, 8], [10, 0, 0, 2], 1253, 5000, &a);
            assert!(d.inbound(&r, &Packet::parse(&r).unwrap()).is_some());
        }
    }

    #[test]
    fn link_local_query_dropped_not_redirected() {
        let d = DnsRedirect::new(None, Some(SocketAddrV6::new(testutil::v6(99), 1253, 0, 0)));
        // Kaynak ve hedef fe80:: (hotspot'un verdiği yerel DNS sunucusu).
        let mut q = testutil::ipv6_udp(1, 53, 4000, 53, &query(9));
        q[8..10].copy_from_slice(&[0xfe, 0x80]);
        q[24..26].copy_from_slice(&[0xfe, 0x80]);
        checksum::recompute(&mut q);
        assert_eq!(
            d.outbound(&q, &Packet::parse(&q).unwrap()),
            Some(DnsAction::Drop)
        );
        assert_eq!(d.tracked(), 0);
        // fd00:: (ULA) kaynak da internete çıkamaz.
        q[8..10].copy_from_slice(&[0xfd, 0x00]);
        checksum::recompute(&mut q);
        assert_eq!(
            d.outbound(&q, &Packet::parse(&q).unwrap()),
            Some(DnsAction::Drop)
        );
        // IPv4 her zaman yönlendirilir.
        let d4 = DnsRedirect::new(Some("77.88.8.8:1253".parse().unwrap()), None);
        let q4 = testutil::ipv4_udp([172, 20, 10, 2], [172, 20, 10, 1], 5000, 53, &query(3));
        redirect(&d4, &q4);
    }

    fn query(id: u16) -> Vec<u8> {
        let mut q = id.to_be_bytes().to_vec();
        q.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        q
    }

    #[test]
    fn roundtrip_ipv4() {
        let d = DnsRedirect::new(Some("77.88.8.8:1253".parse().unwrap()), None);
        let q = testutil::ipv4_udp(
            [192, 168, 1, 5],
            [192, 168, 1, 1],
            50000,
            53,
            &query(0xabcd),
        );
        let out = redirect(&d, &q);
        let op = Packet::parse(&out).unwrap();
        assert_eq!(op.ip.dst, IpAddr::V4(Ipv4Addr::new(77, 88, 8, 8)));
        assert_eq!(op.udp().unwrap().dst_port, 1253);
        assert!(checksum::verify(&out));
        assert_eq!(d.tracked(), 1);

        // Sunucudan yanıt
        let r = testutil::ipv4_udp(
            [77, 88, 8, 8],
            [192, 168, 1, 5],
            1253,
            50000,
            &query(0xabcd),
        );
        let back = d.inbound(&r, &Packet::parse(&r).unwrap()).unwrap();
        let bp = Packet::parse(&back).unwrap();
        assert_eq!(bp.ip.src, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(bp.udp().unwrap().src_port, 53);
        assert!(checksum::verify(&back));
        assert_eq!(d.tracked(), 0);

        // Aynı yanıt ikinci kez eşleşmez; farklı txid hiç eşleşmez
        assert!(d.inbound(&r, &Packet::parse(&r).unwrap()).is_none());
    }

    #[test]
    fn roundtrip_ipv6_and_family_mismatch() {
        let d = DnsRedirect::new(None, Some(SocketAddrV6::new(testutil::v6(99), 5353, 0, 0)));
        let q4 = testutil::ipv4_udp([10, 0, 0, 2], [8, 8, 8, 8], 4000, 53, &query(1));
        assert!(
            d.outbound(&q4, &Packet::parse(&q4).unwrap()).is_none(),
            "v4 hedefi yok"
        );

        let q = testutil::ipv6_udp(1, 53, 4000, 53, &query(7));
        let out = redirect(&d, &q);
        assert_eq!(
            Packet::parse(&out).unwrap().ip.dst,
            IpAddr::V6(testutil::v6(99))
        );
        let r = testutil::ipv6_udp(99, 1, 5353, 4000, &query(7));
        let back = d.inbound(&r, &Packet::parse(&r).unwrap()).unwrap();
        let bp = Packet::parse(&back).unwrap();
        assert_eq!(bp.ip.src, IpAddr::V6(testutil::v6(53)));
        assert!(checksum::verify(&back));
    }

    #[test]
    fn ignores_non_dns() {
        let d = DnsRedirect::new(Some("1.1.1.1:53".parse().unwrap()), None);
        let p = testutil::ipv4_udp([10, 0, 0, 2], [8, 8, 8, 8], 4000, 123, &query(1));
        assert!(d.outbound(&p, &Packet::parse(&p).unwrap()).is_none());
        let short = testutil::ipv4_udp([10, 0, 0, 2], [8, 8, 8, 8], 4000, 53, b"kisa");
        assert!(
            d.outbound(&short, &Packet::parse(&short).unwrap())
                .is_none()
        );
    }
}
