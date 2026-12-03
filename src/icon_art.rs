//! Kapıkulu simgesi: renkli bir dairenin ortasında beyaz bir kapı kemeri.
//! Kenarlar yumuşatılıyor.
//!
//! Dosyanın hiçbir bağımlılığı yok, çünkü iki yerde kullanılıyor: tepsi simgesi
//! çalışırken buradan çiziliyor, `build.rs` de exe'ye gömülecek `.ico` dosyasını
//! buradan üretiyor (dosyayı `#[path]` ile doğrudan içeri alıyor).

pub const GREEN: [u8; 3] = [0x2E, 0xA0, 0x4F];
pub const GRAY: [u8; 3] = [0x80, 0x80, 0x80];

fn clamp01(v: f32) -> f32 {
    v.clamp(0.0, 1.0)
}

/// `size`×`size` boyutundaki simgenin BGRA pikselleri, yukarıdan aşağı satır satır.
/// Alfa önceden çarpılmamış (straight alpha).
pub fn pixels(size: usize, rgb: [u8; 3]) -> Vec<u8> {
    let s = size as f32;
    let c = s / 2.0;
    let r = s / 2.0 - 0.5;
    // Kapı: alt kısmı dikdörtgen, üstü yarım daire.
    let half_w = s * 0.18;
    let top = c - s * 0.02;
    let bottom = c + s * 0.30;

    let mut out = Vec::with_capacity(size * size * 4);
    for y in 0..size {
        for x in 0..size {
            let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
            let circle = clamp01(r - ((px - c).powi(2) + (py - c).powi(2)).sqrt() + 0.5);
            let door_d = if py >= top {
                ((px - c).abs() - half_w).max(py - bottom)
            } else {
                ((px - c).powi(2) + (py - top).powi(2)).sqrt() - half_w
            };
            let door = clamp01(0.5 - door_d);
            let mix = |ch: u8| (f32::from(ch) + (255.0 - f32::from(ch)) * door).round() as u8;
            out.extend_from_slice(&[
                mix(rgb[2]),
                mix(rgb[1]),
                mix(rgb[0]),
                (circle * 255.0).round() as u8,
            ]);
        }
    }
    out
}

/// Birkaç boyutu bir arada tutan bir `.ico` dosyası üretir (32 bit BMP).
/// Boyutlar 1 ile 256 arasında olmalı.
pub fn ico_file(sizes: &[usize], rgb: [u8; 3]) -> Vec<u8> {
    let images: Vec<Vec<u8>> = sizes.iter().map(|&s| ico_bmp(s, rgb)).collect();
    let mut out = Vec::new();
    // ICONDIR
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // tür: simge
    out.extend_from_slice(&(sizes.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * sizes.len();
    for (&s, img) in sizes.iter().zip(&images) {
        let dim = if s >= 256 { 0 } else { s as u8 }; // 0 = 256
        out.extend_from_slice(&[dim, dim, 0, 0]);
        out.extend_from_slice(&1u16.to_le_bytes()); // düzlem
        out.extend_from_slice(&32u16.to_le_bytes()); // bit/piksel
        out.extend_from_slice(&(img.len() as u32).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += img.len();
    }
    for img in images {
        out.extend(img);
    }
    out
}

/// Tek bir ICO girdisi: BITMAPINFOHEADER, aşağıdan yukarı BGRA ve AND maskesi.
fn ico_bmp(size: usize, rgb: [u8; 3]) -> Vec<u8> {
    let px = pixels(size, rgb);
    let mask_row = size.div_ceil(32) * 4; // 1 bit/piksel, 4 bayta hizalı
    let mut out = Vec::with_capacity(40 + px.len() + mask_row * size);
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(size as i32).to_le_bytes());
    out.extend_from_slice(&(2 * size as i32).to_le_bytes()); // renk + maske
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&[0; 24]); // sıkıştırma yok, geri kalanı 0
    for row in px.chunks_exact(size * 4).rev() {
        out.extend_from_slice(row);
    }
    // Alfa kanalı zaten var, o yüzden maskeyi tamamen sıfır bırakıyoruz.
    out.resize(out.len() + mask_row * size, 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(px: &[u8], size: usize, x: usize, y: usize) -> [u8; 4] {
        let i = (y * size + x) * 4;
        [px[i], px[i + 1], px[i + 2], px[i + 3]]
    }

    #[test]
    fn shape() {
        for size in [16, 20, 24, 32, 64] {
            let px = pixels(size, GREEN);
            assert_eq!(px.len(), size * size * 4);
            // Köşeler saydam (daire dışında)
            assert_eq!(at(&px, size, 0, 0)[3], 0);
            assert_eq!(at(&px, size, size - 1, size - 1)[3], 0);
            // Merkez: kapı (beyaz, opak)
            assert_eq!(at(&px, size, size / 2, size / 2 + 1), [255, 255, 255, 255]);
            // Kapının yanı: yeşil (BGRA), opak
            let side = at(&px, size, size / 8 + 1, size / 2);
            assert_eq!(side, [GREEN[2], GREEN[1], GREEN[0], 255], "boyut {size}");
        }
    }

    #[test]
    fn ico_layout() {
        let sizes = [16, 32, 256];
        let ico = ico_file(&sizes, GREEN);
        let u16_at = |i: usize| u16::from_le_bytes([ico[i], ico[i + 1]]);
        let u32_at = |i: usize| u32::from_le_bytes(ico[i..i + 4].try_into().unwrap());
        assert_eq!((u16_at(0), u16_at(2), u16_at(4)), (0, 1, 3));
        let mut expected_off = 6 + 16 * 3;
        for (i, &s) in sizes.iter().enumerate() {
            let e = 6 + 16 * i;
            assert_eq!(ico[e], if s == 256 { 0 } else { s as u8 });
            let len = u32_at(e + 8) as usize;
            let off = u32_at(e + 12) as usize;
            assert_eq!(off, expected_off);
            assert_eq!(len, 40 + s * s * 4 + s.div_ceil(32) * 4 * s);
            // BITMAPINFOHEADER: yükseklik = 2 × boyut
            assert_eq!(u32_at(off + 8) as usize, 2 * s);
            expected_off += len;
        }
        assert_eq!(ico.len(), expected_off);
    }
}
