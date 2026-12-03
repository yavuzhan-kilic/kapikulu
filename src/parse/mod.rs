//! Paket ayrıştırıcıları. Hiçbiri WinDivert'e bağlı değil, bozuk girdide
//! panic etmek yerine `None` dönüyorlar.

pub mod checksum;
pub mod http;
pub mod ip;
pub mod tcp;
pub mod tls;
pub mod udp;

#[cfg(test)]
pub(crate) mod testutil;

pub use ip::{IpHeader, IpVersion};
pub use tcp::TcpHeader;
pub use udp::UdpHeader;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    Tcp(TcpHeader),
    Udp(UdpHeader),
    Other,
}

/// Ayrıştırılmış paketin başlıklarına bir bakış (tampondaki offset'ler).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub ip: IpHeader,
    pub transport: Transport,
}

impl Packet {
    pub fn parse(buf: &[u8]) -> Option<Packet> {
        let ip = ip::parse(buf)?;
        let transport = if ip.fragmented {
            Transport::Other
        } else {
            match ip.protocol {
                ip::PROTO_TCP => tcp::parse(buf, &ip).map_or(Transport::Other, Transport::Tcp),
                ip::PROTO_UDP => udp::parse(buf, &ip).map_or(Transport::Other, Transport::Udp),
                _ => Transport::Other,
            }
        };
        Some(Packet { ip, transport })
    }

    pub fn tcp(&self) -> Option<&TcpHeader> {
        match &self.transport {
            Transport::Tcp(t) => Some(t),
            _ => None,
        }
    }

    pub fn udp(&self) -> Option<&UdpHeader> {
        match &self.transport {
            Transport::Udp(u) => Some(u),
            _ => None,
        }
    }

    /// Taşıma katmanının yükü (yoksa boş dilim).
    pub fn payload<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        let (off, len) = match &self.transport {
            Transport::Tcp(t) => (t.payload_offset, t.payload_len),
            Transport::Udp(u) => (u.payload_offset, u.payload_len),
            Transport::Other => return &[],
        };
        buf.get(off..off + len).unwrap_or(&[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_and_random_bytes_never_panic() {
        let samples = [
            testutil::ipv4_tcp(
                [1, 1, 1, 1],
                [2, 2, 2, 2],
                1,
                443,
                9,
                0x18,
                &testutil::CLIENT_HELLO_MIN,
            ),
            testutil::ipv6_tcp(1, 2, 1, 80, 9, 0x18, testutil::HTTP_GET),
            testutil::ipv4_udp([1, 1, 1, 1], [2, 2, 2, 2], 1, 53, b"abcdefghijklmnop"),
        ];
        for s in &samples {
            for n in 0..=s.len() {
                if let Some(p) = Packet::parse(&s[..n]) {
                    let _ = p.payload(&s[..n]);
                }
            }
        }
        // Basit bir LCG ile rastgele baytlar
        let mut x: u32 = 12345;
        for _ in 0..5000 {
            let len = (x % 200) as usize;
            let mut buf: Vec<u8> = (0..len)
                .map(|_| {
                    x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                    (x >> 16) as u8
                })
                .collect();
            // Ayrıştırıcının derinlerine inebilmek için sürüm alanını geçerli yapıyoruz
            if let Some(b) = buf.first_mut() {
                *b = if x & 1 == 0 { 0x45 } else { 0x60 };
            }
            if let Some(p) = Packet::parse(&buf) {
                let pl = p.payload(&buf);
                let _ = tls::find_sni(pl);
                let _ = http::find_host(pl);
            }
            x = x.wrapping_add(7);
        }
    }
}
