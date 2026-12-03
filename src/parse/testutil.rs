//! Testler için yapay paket üreticileri (sadece `cfg(test)`).

use super::checksum;

fn tcp_header(sport: u16, dport: u16, seq: u32, flags: u8) -> Vec<u8> {
    let mut t = vec![0u8; 20];
    t[0..2].copy_from_slice(&sport.to_be_bytes());
    t[2..4].copy_from_slice(&dport.to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&1000u32.to_be_bytes());
    t[12] = 5 << 4;
    t[13] = flags;
    t[14..16].copy_from_slice(&64240u16.to_be_bytes());
    t
}

fn udp_header(sport: u16, dport: u16, payload_len: usize) -> Vec<u8> {
    let mut u = vec![0u8; 8];
    u[0..2].copy_from_slice(&sport.to_be_bytes());
    u[2..4].copy_from_slice(&dport.to_be_bytes());
    u[4..6].copy_from_slice(&((8 + payload_len) as u16).to_be_bytes());
    u
}

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> Vec<u8> {
    let total = 20 + l4.len();
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    p[6] = 0x40; // DF
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p.extend_from_slice(l4);
    assert!(checksum::recompute(&mut p));
    p
}

fn v6addr(last: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = 0x20;
    a[1] = 0x01;
    a[2] = 0x0d;
    a[3] = 0xb8;
    a[15] = last;
    a
}

fn ipv6(src: [u8; 16], dst: [u8; 16], proto: u8, l4: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(l4.len() as u16).to_be_bytes());
    p[6] = proto;
    p[7] = 64;
    p[8..24].copy_from_slice(&src);
    p[24..40].copy_from_slice(&dst);
    p.extend_from_slice(l4);
    assert!(checksum::recompute(&mut p));
    p
}

pub fn ipv4_tcp(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut l4 = tcp_header(sport, dport, seq, flags);
    l4.extend_from_slice(payload);
    ipv4(src, dst, 6, &l4)
}

/// Adresler `2001:db8::<src_last>` ve `2001:db8::<dst_last>` oluyor.
pub fn ipv6_tcp(
    src_last: u8,
    dst_last: u8,
    sport: u16,
    dport: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut l4 = tcp_header(sport, dport, seq, flags);
    l4.extend_from_slice(payload);
    ipv6(v6addr(src_last), v6addr(dst_last), 6, &l4)
}

pub fn ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut l4 = udp_header(sport, dport, payload.len());
    l4.extend_from_slice(payload);
    ipv4(src, dst, 17, &l4)
}

pub fn ipv6_udp(src_last: u8, dst_last: u8, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut l4 = udp_header(sport, dport, payload.len());
    l4.extend_from_slice(payload);
    ipv6(v6addr(src_last), v6addr(dst_last), 17, &l4)
}

pub fn v6(last: u8) -> std::net::Ipv6Addr {
    std::net::Ipv6Addr::from(v6addr(last))
}

/// Örnek bir HTTP isteği.
pub const HTTP_GET: &[u8] = b"GET /index.html HTTP/1.1\r\nHost: engelli.example.com\r\nUser-Agent: test\r\nAccept: */*\r\n\r\n";

/// Elle yazılmış, sadece SNI uzantısı olan en küçük TLS ClientHello.
/// SNI "ornek.com", 61..70 baytları arasında.
pub const CLIENT_HELLO_MIN: [u8; 70] = [
    0x16, 0x03, 0x01, 0x00, 0x41, // record: handshake, TLS1.0, len 65
    0x01, 0x00, 0x00, 0x3d, // ClientHello, len 61
    0x03, 0x03, // legacy_version TLS1.2
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
    0x1f, // random
    0x00, // session id len
    0x00, 0x02, 0x13, 0x01, // cipher suites: TLS_AES_128_GCM_SHA256
    0x01, 0x00, // compression: null
    0x00, 0x12, // extensions len 18
    0x00, 0x00, 0x00, 0x0e, // server_name, len 14
    0x00, 0x0c, // server_name_list len 12
    0x00, 0x00, 0x09, // host_name, len 9
    b'o', b'r', b'n', b'e', b'k', b'.', b'c', b'o', b'm',
];
