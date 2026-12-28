//! TCP başlık ayrıştırma.

use super::ip::{self, IpHeader};

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpHeader {
    /// TCP başlığının paketteki başlangıcı.
    pub offset: usize,
    pub header_len: usize,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    /// Yükün paketteki başlangıcı.
    pub payload_offset: usize,
    pub payload_len: usize,
}

impl TcpHeader {
    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag == flag
    }
}

pub fn parse(buf: &[u8], ip: &IpHeader) -> Option<TcpHeader> {
    let off = ip.header_len;
    let end = ip.total_len.min(buf.len());
    if end < off.checked_add(20)? {
        return None;
    }
    let header_len = usize::from(buf[off + 12] >> 4) * 4;
    if header_len < 20 || off + header_len > end {
        return None;
    }
    Some(TcpHeader {
        offset: off,
        header_len,
        src_port: ip::be16(buf, off)?,
        dst_port: ip::be16(buf, off + 2)?,
        seq: ip::be32(buf, off + 4)?,
        ack: ip::be32(buf, off + 8)?,
        flags: buf[off + 13],
        payload_offset: off + header_len,
        payload_len: end - off - header_len,
    })
}

pub fn set_src_port(buf: &mut [u8], tcp_offset: usize, port: u16) -> bool {
    ip::put(buf, tcp_offset, &port.to_be_bytes())
}

pub fn set_dst_port(buf: &mut [u8], tcp_offset: usize, port: u16) -> bool {
    ip::put(buf, tcp_offset + 2, &port.to_be_bytes())
}

/// Sıra numarasını yazar.
pub fn set_seq(buf: &mut [u8], tcp_offset: usize, seq: u32) -> bool {
    ip::put(buf, tcp_offset + 4, &seq.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::testutil;

    #[test]
    fn parses_tcp() {
        let p = testutil::ipv4_tcp([1, 1, 1, 1], [2, 2, 2, 2], 4321, 443, 77, PSH | ACK, b"xyz");
        let ip = ip::parse(&p).unwrap();
        let t = parse(&p, &ip).unwrap();
        assert_eq!((t.src_port, t.dst_port, t.seq), (4321, 443, 77));
        assert!(t.has(ACK) && t.has(PSH) && !t.has(SYN));
        assert_eq!(
            &p[t.payload_offset..t.payload_offset + t.payload_len],
            b"xyz"
        );
    }

    #[test]
    fn rejects_bad_data_offset() {
        let mut p = testutil::ipv4_tcp([1, 1, 1, 1], [2, 2, 2, 2], 1, 2, 3, ACK, b"");
        p[20 + 12] = 0xf0; // 60 baytlık başlık var diyor ama yok
        let ip = ip::parse(&p).unwrap();
        assert!(parse(&p, &ip).is_none());
        p[20 + 12] = 0x10; // 4 bayt: geçersiz
        assert!(parse(&p, &ip).is_none());
    }
}
