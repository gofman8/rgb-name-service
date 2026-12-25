//! Random numbers that follow from a seed.
use std::time::{SystemTime, UNIX_EPOCH};

/// The variable with the seed of a check that ran before.
const SEED: &str = "RNS_SEED";

#[derive(Clone, Debug)]
pub struct Dice(pub u64);

impl Dice {
    /// The seed of `RNS_SEED`, or a new one. The check prints it.
    pub fn seed() -> u64 {
        let given = std::env::var(SEED).ok().map(|text| text.parse().expect("the seed is a number"));
        let clock = || SystemTime::now().duration_since(UNIX_EPOCH).expect("a clock").as_nanos() as u64;
        given.unwrap_or_else(clock)
    }

    /// The next 32 random bits, of a linear congruential generator.
    fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 32) as u32
    }

    /// A number below `n`.
    pub fn below(&mut self, n: u32) -> u32 {
        self.next() % n
    }

    /// True once in `n` times.
    pub fn one_in(&mut self, n: u32) -> bool {
        self.below(n) == 0
    }

    pub fn wide(&mut self) -> u64 {
        u64::from(self.next()) << 32 | u64::from(self.next())
    }

    pub fn bytes(&mut self) -> [u8; 32] {
        std::array::from_fn(|_| self.below(256) as u8)
    }

    pub fn pick<T: Clone>(&mut self, of: &[T]) -> T {
        of[self.below(of.len() as u32) as usize].clone()
    }
}
