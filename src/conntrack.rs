//! Küçük, thread-safe ve zaman aşımlı bir bağlantı tablosu.¦DNS ve TTL takibinde kullanılıyor.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub struct ConnTrack<K, V> {
    map: Mutex<HashMap<K, (V, Instant)>>,
    ttl: Duration,
    max_entries: usize,
}

impl<K: Eq + Hash + Clone, V: Clone> ConnTrack<K, V> {
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        ConnTrack {
            map: Mutex::new(HashMap::new()),
            ttl,
            max_entries,
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<K, (V, Instant)>> {
        // Başka bir thread panic ettiyse kilit zehirlenir, biz yine de kullanmaya devam ediyoruz.
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn insert(&self, k: K, v: V) {
        self.insert_at(k, v, Instant::now());
    }

    pub(crate) fn insert_at(&self, k: K, v: V, now: Instant) {
        let mut m = self.lock();
        if m.len() >= self.max_entries && !m.contains_key(&k) {
            let ttl = self.ttl;
            m.retain(|_, (_, t)| now.saturating_duration_since(*t) < ttl);
            if m.len() >= self.max_entries {
                // Hâlâ yer yoksa en eski 1/8'i tek seferde atıyoruz. Her eklemede
                // tek kayıt atsaydık tablo dolu kaldıkça her paket bütün tabloyu
                // tarardı; sahte paket seliyle paket döngüsü kilitlenebilirdi.
                let evict = (self.max_entries / 8).max(1);
                let mut times: Vec<Instant> = m.values().map(|(_, t)| *t).collect();
                let (_, cutoff, _) = times.select_nth_unstable(evict - 1);
                let cutoff = *cutoff;
                let mut left = evict;
                m.retain(|_, (_, t)| {
                    if left > 0 && *t <= cutoff {
                        left -= 1;
                        false
                    } else {
                        true
                    }
                });
            }
        }
        m.insert(k, (v, now));
    }

    pub fn get(&self, k: &K) -> Option<V> {
        self.get_at(k, Instant::now())
    }

    pub(crate) fn get_at(&self, k: &K, now: Instant) -> Option<V> {
        let mut m = self.lock();
        match m.get(k) {
            Some((v, t)) if now.saturating_duration_since(*t) < self.ttl => Some(v.clone()),
            Some(_) => {
                m.remove(k);
                None
            }
            None => None,
        }
    }

    /// Kaydı alır ve tablodan siler.
    pub fn take(&self, k: &K) -> Option<V> {
        self.take_at(k, Instant::now())
    }

    pub(crate) fn take_at(&self, k: &K, now: Instant) -> Option<V> {
        let (v, t) = self.lock().remove(k)?;
        (now.saturating_duration_since(t) < self.ttl).then_some(v)
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn expires() {
        let t = ConnTrack::new(Duration::from_secs(10), 100);
        let now = Instant::now();
        t.insert_at(1u32, "a", now);
        assert_eq!(t.get_at(&1, now + Duration::from_secs(5)), Some("a"));
        assert_eq!(t.get_at(&1, now + Duration::from_secs(11)), None);
        assert!(t.is_empty());
        t.insert_at(2, "b", now);
        assert_eq!(t.take_at(&2, now + Duration::from_secs(20)), None);
        t.insert_at(3, "c", now);
        assert_eq!(t.take_at(&3, now), Some("c"));
        assert_eq!(t.take_at(&3, now), None);
    }

    #[test]
    fn bounded() {
        let t = ConnTrack::new(Duration::from_secs(10), 3);
        let now = Instant::now();
        for i in 0..10u32 {
            t.insert_at(i, i, now + Duration::from_millis(u64::from(i)));
        }
        assert_eq!(t.len(), 3);
        // En yeniler kalmalı
        assert_eq!(t.get_at(&9, now), Some(9));
        assert_eq!(t.get_at(&0, now), None);
    }

    #[test]
    fn full_table_evicts_in_batches() {
        // Dolu tabloya eklemek, her seferinde bütün tabloyu taramamalı: bir
        // taşmada 1/8 boşalıyor, sonraki eklemeler tarama yapmadan giriyor.
        let t = ConnTrack::new(Duration::from_secs(120), 64);
        let now = Instant::now();
        for i in 0..64u32 {
            t.insert_at(i, i, now + Duration::from_millis(u64::from(i)));
        }
        t.insert_at(1000, 0, now + Duration::from_secs(1));
        assert_eq!(t.len(), 64 - 8 + 1);
        // Atılanlar en eskiler olmalı.
        assert_eq!(t.get_at(&7, now), None);
        assert_eq!(t.get_at(&8, now), Some(8));
    }

    #[test]
    #[ignore]
    fn full_table_insert_cost() {
        let t = ConnTrack::new(Duration::from_secs(120), 16_384);
        for i in 0..16_384u32 {
            t.insert(i, 0u8);
        }
        let start = Instant::now();
        for i in 0..5_000u32 {
            t.insert(100_000 + i, 0u8);
        }
        let took = start.elapsed();
        eprintln!("5000 inserts into a full table took {took:?}");
        assert!(took < Duration::from_millis(100), "{took:?}");
    }

    #[test]
    fn thread_safe() {
        let t = Arc::new(ConnTrack::new(Duration::from_secs(10), 10_000));
        let hs: Vec<_> = (0..4u32)
            .map(|n| {
                let t = Arc::clone(&t);
                std::thread::spawn(move || {
                    for i in 0..1000u32 {
                        t.insert(n * 1000 + i, i);
                        let _ = t.get(&(n * 1000 + i));
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(t.len(), 4000);
    }
}
