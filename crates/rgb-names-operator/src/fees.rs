//! What an append and a link pay. A size is in virtual bytes, and a rate in satoshis for one of them.

/// The most appends that wait in one line. Bitcoin Core refuses a larger cluster.
pub const MAX_WAITING: u64 = 64;
/// Bitcoin Core does not relay an output of a Taproot address below this value.
pub const DUST: u64 = 330;
/// The virtual size of an append whose only input is the log coin.
pub const APPEND: u64 = 214;
/// The virtual size of each more input of an append.
pub const REFILL: u64 = 116;
/// The rate that a replacement pays on top for its own size.
const RELAY: u64 = 1;

/// The waiting transactions that a new one spends from, all together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Waiting {
    pub count: u64,
    pub size: u64,
    pub fees: u64,
}

impl Waiting {
    /// The line with a transaction of this size and fee pays more than the rate.
    pub fn pays_above(&self, size: u64, fee: u64, rate: u64) -> bool {
        self.fees.saturating_add(fee) > rate.saturating_mul(self.size.saturating_add(size))
    }

    /// The fee of the next transaction: its own size pays the rate, and so does the whole line.
    pub fn fee(&self, size: u64, rate: u64) -> u64 {
        let line = rate.saturating_mul(self.size.saturating_add(size)).saturating_sub(self.fees);
        line.max(rate.saturating_mul(size))
    }

    /// So many more appends can a log coin of this value pay at the rate, one after the other.
    pub fn appends(&self, value: u64, rate: u64) -> u64 {
        let missing = rate.saturating_mul(self.size).saturating_sub(self.fees);
        value.saturating_sub(DUST).saturating_sub(missing) / rate.saturating_mul(APPEND).max(1)
    }
}

/// The fee of a transaction in the place of the same one with a lower fee. `needed` is the fee that it should have.
pub fn replacement(old: u64, size: u64, needed: u64) -> u64 {
    needed.max(old.saturating_add(size.saturating_mul(RELAY)))
}

/// What a transaction has to outbid that takes the place of waiting ones.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rivals {
    /// The fees of the transactions that go, with everything behind them.
    pub fees: u64,
    /// The highest rate of a chunk of their clusters.
    pub rate: f64,
}

impl Rivals {
    /// The lowest fee of a transaction with this size that takes their place. The lines in front of it stay, and Bitcoin
    /// Core wants no part of the new cluster to pay less than before. So they pay the highest rate together with it.
    pub fn fee(&self, lines: &[Waiting], size: u64) -> u64 {
        let sum = |part: fn(&Waiting) -> u64| lines.iter().map(part).fold(0, u64::saturating_add);
        let all = sum(|line| line.size).saturating_add(size);
        // a rate of the node is above 0 and no number of satoshis reaches 2^53, so the cast is exact enough
        let by_rate = ((self.rate * all as f64).ceil() as u64).saturating_sub(sum(|line| line.fees));
        self.fees.max(by_rate).saturating_add(size.saturating_mul(RELAY))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fee_of_an_append() {
        let nothing = Waiting::default();
        assert_eq!((nothing.fee(APPEND, 2), nothing.fee(APPEND, 1)), (428, 214));
        // the line pays 1 sat/vB, so the next append pays the difference too
        let low = Waiting { count: 3, size: 642, fees: 642 };
        assert_eq!(low.fee(APPEND, 10), 10 * 856 - 642);
        // a line that pays more than the rate gives nothing back
        let high = Waiting { count: 3, size: 642, fees: 64_200 };
        assert_eq!(high.fee(APPEND, 10), 2_140);
        for (line, rate) in [(nothing, 2), (low, 10), (high, 10)] {
            assert!(line.fees + line.fee(APPEND, rate) >= rate * (line.size + APPEND));
        }
        assert_eq!(low.fee(APPEND, 10), 7_918);
        assert!(!low.pays_above(APPEND, 7_918, 10) && low.pays_above(APPEND, 7_919, 10));
        assert_eq!(Waiting { size: u64::MAX, ..low }.fee(u64::MAX, u64::MAX), u64::MAX);
    }

    #[test]
    fn a_replacement_pays_for_its_own_relay() {
        assert_eq!(replacement(428, APPEND, 500), 642);
        assert_eq!(replacement(428, APPEND, 900), 900);
    }

    #[test]
    fn the_appends_that_a_coin_pays() {
        let nothing = Waiting::default();
        assert_eq!([DUST + 427, DUST + 428, DUST + 4_280].map(|value| nothing.appends(value, 2)), [0, 1, 10]);
        let low = Waiting { count: 1, size: 214, fees: 214 };
        assert_eq!((low.appends(DUST + 428, 2), low.appends(DUST + 428 + 214, 2)), (0, 1));
        assert_eq!((nothing.appends(0, 2), nothing.appends(100, 0)), (0, 0));
    }

    #[test]
    fn a_link_outbids_the_waiting_transactions() {
        assert_eq!(Rivals::default().fee(&[], 322), 322);
        // two transactions of 214 vB with 5,000 sat each
        assert_eq!(Rivals { fees: 10_000, rate: 5_000.0 / 214.0 }.fee(&[], 322), 10_322);
        // one transaction that burns its coin has the higher rate
        assert_eq!(Rivals { fees: 100_000, rate: 1_000.0 }.fee(&[], 322), 322_322);
    }

    #[test]
    fn a_link_lifts_the_lines_in_front_of_it() {
        let line = Waiting { count: 9, size: 1_926, fees: 3_852 };
        let (burned, size) = (900_000, 180);
        let rate = (line.fees + burned) as f64 / (line.size + size) as f64;
        let rivals = Rivals { fees: burned, rate };
        for lines in [&[line][..], &[line, line]] {
            let fee = rivals.fee(lines, 322);
            let (in_front, paid) = (line.size * lines.len() as u64, line.fees * lines.len() as u64);
            let new = |fee: u64| (paid + fee) as f64 / (in_front + 322) as f64;
            // a rate for the size of the link alone is too low
            assert!(new(fee) >= rate && new(rivals.fee(&[], 322)) < rate);
        }
        // the lines alone cost nothing
        assert_eq!(Rivals::default().fee(&[line], 322), 322);
    }
}
