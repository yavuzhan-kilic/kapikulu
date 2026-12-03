//! UDP başlık ayrıştırma.

use super::ip::{self, IpHeader};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpHeader {
    pub offset: usize,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload_offset: usize,
    pub payload_len: usize,
}

pub fn parse(buf: &[u8], ip: &IpHeader) -> Option<UdpHeader> {
    let off = ip.header_len;
    let end = ip.total_len.min(buf.len());
    if end < off.checked_add(8)? {
        return None;
    }
    let len = usize::from(ip::be16(buf, off + 4)?);
    if len < 8 || off + len > end {
        return None;
    }
    Some(UdpHeader {
        offset: off,
        src_port: ip::be16(buf, off)?,
        dst_port: ip::be16(buf, off + 2)?,
        payload_offset: off + 8,
        payload_len: len - 8,
    })
}

pub fn set_src_port(buf: &mut [u8], udp_offset: usize, port: u16) -> bool {
    ip::put(buf, udp_offset, &port.to_be_bytes())
}

pub fn set_dst_port(buf: &mut [u8], udp_offset: usize, port: u16) -> bool {
    ip::put(buf, udp_offset + 2, &port.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::testutil;

    #[test]
    fn parses_udp_and_rejects_bad_len() {
        let mut p = testutil::ipv4_udp([1, 1, 1, 1], [8, 8, 8, 8], 5555, 53, b"dnsq");
        let ip = ip::parse(&p).unwrap();
        let u = parse(&p, &ip).unwrap();
        assert_eq!((u.src_port, u.dst_port, u.payload_len), (5555, 53, 4));
        p[20 + 5] = 200; // UDP uzunluğu paketten büyük
        assert!(parse(&p, &ip).is_none());
    }
}
