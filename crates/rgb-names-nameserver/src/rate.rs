//! Counts what each client address uses.
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

/// One client: an IPv4 address, or an IPv6 network of 64 bits, which one party has as a whole.
pub fn client(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => {
            let [a, b, c, d, ..] = address.segments();
            Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0).into()
        }
        v4 => v4,
    }
}

/// Counts events in windows of a fixed length.
pub struct Rate {
    start: Instant,
    /// Seconds.
    length: u64,
    limit: u32,
    window: Mutex<(u64, HashMap<IpAddr, u32>)>,
}

impl Rate {
    pub fn new(length: u64, limit: u32) -> Self {
        Rate { start: Instant::now(), length, limit, window: Mutex::default() }
    }

    /// Counts one event, or gives the seconds until the next window.
    pub fn count(&self, client: IpAddr) -> Result<(), u64> {
        self.count_at(client, self.start.elapsed().as_secs())
    }

    fn count_at(&self, client: IpAddr, time: u64) -> Result<(), u64> {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        let number = time / self.length;
        if window.0 != number {
            *window = (number, HashMap::new());
        }
        let count = window.1.entry(client).or_default();
        if *count >= self.limit {
            return Err(self.length - time % self.length);
        }
        *count += 1;
        Ok(())
    }
}

/// Counts what runs at the same time.
#[derive(Clone, Default)]
pub struct Places(Arc<Mutex<HashMap<IpAddr, u32>>>);

/// A place that a client has until this value is dropped.
pub struct Place {
    places: Places,
    client: IpAddr,
}

impl Places {
    /// None if the client has `limit` places.
    pub fn take(&self, client: IpAddr, limit: u32) -> Option<Place> {
        let mut places = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = places.entry(client).or_default();
        if *count >= limit {
            return None;
        }
        *count += 1;
        Some(Place { places: self.clone(), client })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut places = self.places.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = places.get_mut(&self.client) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                places.remove(&self.client);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        client(text.parse().unwrap())
    }

    #[test]
    fn the_client_of_an_address() {
        assert_eq!(ip("2001:db8:1:2:3:4:5:6"), ip("2001:db8:1:2:ffff::1"));
        assert_ne!(ip("2001:db8:1:2::1"), ip("2001:db8:1:3::1"));
        assert_ne!(ip("192.0.2.1"), ip("192.0.2.2"));
        assert_eq!(ip("::ffff:192.0.2.1"), ip("192.0.2.1"));
    }

    #[test]
    fn a_window_counts_each_client() {
        let rate = Rate::new(60, 2);
        let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
        assert_eq!([0, 59, 59].map(|time| rate.count_at(a, time)), [Ok(()), Ok(()), Err(1)]);
        assert_eq!(rate.count_at(b, 59), Ok(()));
        assert_eq!([60, 61, 62].map(|time| rate.count_at(a, time)), [Ok(()), Ok(()), Err(58)]);
        assert_eq!(Rate::new(60, 0).count_at(a, 0), Err(60));
    }

    #[test]
    fn a_place_comes_back() {
        let places = Places::default();
        let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
        let first = places.take(a, 2);
        let second = places.take(a, 2);
        assert!(first.is_some() && second.is_some() && places.take(a, 2).is_none() && places.take(b, 2).is_some());
        drop(first);
        assert!(places.take(a, 2).is_some());
        drop(second);
        assert!(places.0.lock().unwrap().is_empty());
    }
}
