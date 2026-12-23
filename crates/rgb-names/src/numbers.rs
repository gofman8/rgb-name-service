//! The numbers that the genesis of a paid root fixes.

/// Heights and terms in blocks, amounts in satoshis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Numbers {
    pub min_label: u8,
    pub max_label: u8,
    /// Item `i` is the price of a term unit for the length `min_label + i`; the last item holds for every longer label.
    pub prices: Vec<u64>,
    pub term_unit: u64,
    pub grace: u64,
    pub max_ahead: u64,
    pub commit_min: u64,
    pub commit_max: u64,
    pub premium: u64,
    pub premium_half: u64,
    pub premium_window: u64,
    pub confirmations: u64,
    pub start_height: u64,
}

impl Numbers {
    /// The numbers of a root on regtest.
    pub fn regtest() -> Self {
        Numbers {
            min_label: 1,
            max_label: 63,
            prices: vec![4_000, 4_000, 3_000, 2_000, 1_000],
            term_unit: 20,
            grace: 8,
            max_ahead: 55,
            commit_min: 3,
            commit_max: 10,
            premium: 4_000,
            premium_half: 4,
            premium_window: 16,
            confirmations: 2,
            start_height: 150,
        }
    }

    /// The numbers of a root on signet.
    pub fn signet(start_height: u64) -> Self {
        Numbers {
            min_label: 1,
            max_label: 63,
            prices: vec![16_000, 16_000, 8_000, 4_000, 1_000],
            term_unit: 52_560,
            grace: 4_032,
            max_ahead: 105_120,
            commit_min: 6,
            commit_max: 144,
            premium: 100_000,
            premium_half: 144,
            premium_window: 2_448,
            confirmations: 6,
            start_height,
        }
    }

    /// Numbers with more halvings inside the premium window than an amount has bits.
    pub fn unit_tests() -> Self {
        Numbers {
            min_label: 1,
            max_label: 63,
            prices: vec![330],
            term_unit: 5,
            grace: 4,
            max_ahead: 5,
            commit_min: 1,
            commit_max: 2,
            premium: 5_001,
            premium_half: 1,
            premium_window: 100,
            confirmations: 1,
            start_height: 100,
        }
    }

    /// The price of one term unit for a label of the root.
    pub fn price(&self, label: &str) -> u64 {
        let item = label.len().saturating_sub(usize::from(self.min_label));
        self.prices.get(item).or(self.prices.last()).copied().unwrap_or(u64::MAX)
    }

    /// Both bounds of the commit age are inclusive.
    pub fn is_commit_age(&self, age: u64) -> bool {
        (self.commit_min..=self.commit_max).contains(&age)
    }

    /// The release premium of a claim that confirms `free_blocks` blocks after the name became free.
    pub fn premium_after(&self, free_blocks: u64) -> u64 {
        if free_blocks >= self.premium_window {
            return 0;
        }
        let halvings = free_blocks.checked_div(self.premium_half).unwrap_or(0);
        u32::try_from(halvings).ok().and_then(|n| self.premium.checked_shr(n)).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rgb_names_check::{equal, holds};

    fn prices(numbers: &Numbers, lengths: impl IntoIterator<Item = usize>) -> Vec<u64> {
        lengths.into_iter().map(|n| numbers.price(&"a".repeat(n))).collect()
    }

    #[test]
    fn the_price_follows_the_length() {
        let regtest = Numbers::regtest();
        let short = prices(&regtest, 1..=5);
        equal("REQ-19", "price-by-length", &short, &vec![4_000, 4_000, 3_000, 2_000, 1_000], format!("{short:?}"));
        let long = prices(&regtest, 6..=63);
        let fact = format!("lengths 6 to {}: {} sat", long.len() + 5, long[0]);
        holds("REQ-19", "last-price-for-longer-labels", long.iter().all(|p| *p == 1_000), fact);

        let from_three = Numbers { min_label: 3, prices: vec![900, 800, 700], ..regtest };
        let found = prices(&from_three, [3, 4, 5, 6, 63]);
        let fact = format!("lengths 3, 4, 5, 6, 63: {found:?}");
        equal("REQ-19", "root-that-starts-at-length-3", found, vec![900, 800, 700, 700, 700], fact);
    }

    /// The premium by the words of the rule: one halving for each full interval.
    fn halved(numbers: &Numbers, free_blocks: u64) -> u64 {
        let halve = |amount, _| amount / 2;
        (0..free_blocks / numbers.premium_half).fold(numbers.premium, halve)
    }

    #[test]
    fn the_premium_falls_in_steps() {
        let regtest = Numbers::regtest();
        let steps: Vec<_> = (0..16).map(|d| regtest.premium_after(d)).collect();
        let expected = [[4_000; 4], [2_000; 4], [1_000; 4], [500; 4]].concat();
        let sets = [regtest, Numbers::signet(200_000), Numbers::unit_tests()];
        let (mut count, mut wrong) = (0, vec![]);
        for set in &sets {
            count += set.premium_window;
            wrong.extend((0..set.premium_window).filter(|d| set.premium_after(*d) != halved(set, *d)));
        }
        let fact = format!("{count} heights of {} roots, differences {wrong:?}", sets.len());
        equal("REQ-26", "steps-equal-rules", (steps, count > 0, wrong), (expected, true, vec![]), fact);
    }

    #[test]
    fn the_premium_ends_with_the_window() {
        // an interval as long as the window keeps the full amount until the last block
        let flat = Numbers { premium_half: 100, ..Numbers::unit_tests() };
        let found = [99, 100, 101, u64::MAX].map(|d| flat.premium_after(d));
        let fact = format!("{} sat after 99 blocks, {} sat after 100 blocks", found[0], found[1]);
        equal("REQ-26", "zero-from-window", found, [5_001, 0, 0, 0], fact);
    }

    #[test]
    fn a_premium_of_64_halvings_is_zero() {
        let found = [12, 13, 63, 64, 65, 99].map(|d| Numbers::unit_tests().premium_after(d));
        let fact = format!("after 12, 13, 63, 64, 65 and 99 halvings: {found:?}");
        equal("REQ-26", "shift-of-64-gives-0", found, [1, 0, 0, 0, 0, 0], fact);
    }

    #[test]
    fn numbers_that_no_root_has_do_not_panic() {
        let numbers = Numbers { prices: vec![], premium_half: 0, min_label: 9, ..Numbers::regtest() };
        assert_eq!((numbers.price("alice"), numbers.premium_after(3)), (u64::MAX, 4_000));
    }
}
