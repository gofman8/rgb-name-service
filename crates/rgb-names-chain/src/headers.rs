//! The chain of block headers from the first block or from a checkpoint on, checked by the rules of Bitcoin.
use bitcoin::block::{Header, ValidationError};
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::consensus::Params;
use bitcoin::pow::Work;
use bitcoin::{BlockHash, CompactTarget, Network};

use crate::checkpoint::Checkpoint;

/// A header is later than the median time of this number of headers before it.
pub(crate) const MEDIAN_SPAN: u64 = 11;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HeaderError {
    #[error("the header at the height {0} does not follow the header before it")]
    Link(u64),
    #[error("the header at the height {0} does not have the target that the retarget rule requires")]
    Target(u64),
    #[error("the header at the height {0} does not have the proof of work for its target")]
    Work(u64),
    #[error("the header at the height {0} is not later than the median of the headers before it")]
    Time(u64),
    #[error("the header at the height {0} is no checkpoint: it starts no difficulty period or has no proof of work")]
    Checkpoint(u64),
    #[error("the server shows a chain with less work than the chain that it showed before")]
    LessWork,
}

/// The known chain with the most work.
pub struct Headers {
    params: Params,
    /// The height of the first header: 0, or that of a checkpoint.
    base: u64,
    /// The times of the blocks before a checkpoint, the next one first.
    before: Vec<u32>,
    first: Header,
    /// The headers behind the first one.
    later: Vec<Header>,
}

impl Headers {
    /// None for a network with blocks of the lowest difficulty between its other blocks.
    pub fn new(network: Network) -> Option<Self> {
        match network {
            Network::Bitcoin | Network::Signet | Network::Regtest => {
                Some(Self::with_params(network.into(), genesis_block(network).header))
            }
            _ => None,
        }
    }

    fn with_params(params: Params, first: Header) -> Self {
        Headers { params, base: 0, before: vec![], first, later: vec![] }
    }

    /// A chain of the same network from a checkpoint on. The first header of a difficulty period is enough to check the
    /// target of each later header.
    pub fn start_at(self, checkpoint: &Checkpoint) -> Result<Self, HeaderError> {
        let Checkpoint { height, header, times } = *checkpoint;
        let is_start = height.is_multiple_of(self.params.difficulty_adjustment_interval());
        if !is_start || header.validate_pow(header.target()).is_err() {
            return Err(HeaderError::Checkpoint(height));
        }
        Ok(Headers { params: self.params, base: height, before: times.to_vec(), first: header, later: vec![] })
    }

    /// The height of the first header.
    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn height(&self) -> u64 {
        self.base + self.later.len() as u64
    }

    pub fn tip(&self) -> &Header {
        self.later.last().unwrap_or(&self.first)
    }

    pub fn at(&self, height: u64) -> Option<&Header> {
        match height.checked_sub(self.base)?.checked_sub(1) {
            None => Some(&self.first),
            Some(place) => self.later.get(usize::try_from(place).ok()?),
        }
    }

    pub fn hash_at(&self, height: u64) -> Option<BlockHash> {
        self.at(height).map(Header::block_hash)
    }

    /// Starts a branch behind the known header at `height`.
    pub fn branch(&mut self, height: u64) -> Branch<'_> {
        let height = height.clamp(self.base, self.height());
        Branch { known: self, height, headers: vec![] }
    }
}

/// Checked headers that can replace the known headers above `height`.
pub struct Branch<'a> {
    known: &'a mut Headers,
    height: u64,
    headers: Vec<Header>,
}

impl Branch<'_> {
    fn tip_height(&self) -> u64 {
        self.height + self.headers.len() as u64
    }

    fn at(&self, height: u64) -> Option<&Header> {
        match height.checked_sub(self.height + 1) {
            Some(place) => self.headers.get(usize::try_from(place).ok()?),
            None => self.known.at(height),
        }
    }

    /// The target of the next header.
    fn required(&self, last: &Header) -> CompactTarget {
        let params = &self.known.params;
        let (next, interval) = (self.tip_height() + 1, params.difficulty_adjustment_interval());
        let first = next.checked_sub(interval).filter(|_| next.is_multiple_of(interval)).and_then(|h| self.at(h));
        match first {
            Some(first) if !params.no_pow_retargeting => {
                CompactTarget::from_header_difficulty_adjustment(*first, *last, params)
            }
            _ => last.bits,
        }
    }

    /// The time of a known block, also of one of the last blocks before a checkpoint.
    fn time_at(&self, height: u64) -> Option<u32> {
        match self.known.base.checked_sub(height + 1) {
            Some(back) => self.known.before.get(usize::try_from(back).ok()?).copied(),
            None => self.at(height).map(|header| header.time),
        }
    }

    fn median_time(&self) -> Option<u32> {
        let tip = self.tip_height();
        let mut times: Vec<_> = (0..MEDIAN_SPAN).filter_map(|back| self.time_at(tip.checked_sub(back)?)).collect();
        times.sort_unstable();
        times.get(times.len() / 2).copied()
    }

    /// Checks the next header and adds it.
    pub fn push(&mut self, header: Header) -> Result<(), HeaderError> {
        let height = self.tip_height() + 1;
        let last = *self.headers.last().or(self.known.at(self.height)).unwrap_or(&self.known.first);
        if header.prev_blockhash != last.block_hash() {
            return Err(HeaderError::Link(height));
        }
        let required = self.required(&last);
        if header.bits != required {
            return Err(HeaderError::Target(height));
        }
        header.validate_pow(required.into()).map_err(|e| match e {
            ValidationError::BadTarget => HeaderError::Target(height),
            _ => HeaderError::Work(height),
        })?;
        if self.median_time().is_some_and(|median| header.time <= median) {
            return Err(HeaderError::Time(height));
        }
        self.headers.push(header);
        Ok(())
    }

    /// Replaces the known headers above the start of the branch, but never by less work.
    pub fn adopt(self) -> Result<(), HeaderError> {
        let start = usize::try_from(self.height - self.known.base).unwrap_or(usize::MAX).min(self.known.later.len());
        let replaced = self.known.later.split_at(start).1;
        if work(&self.headers) < work(replaced) {
            return Err(HeaderError::LessWork);
        }
        self.known.later.truncate(start);
        self.known.later.extend(self.headers);
        Ok(())
    }
}

fn work(headers: &[Header]) -> Option<Work> {
    headers.iter().map(Header::work).reduce(|sum, more| sum + more)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::TIMES;
    use bitcoin::hashes::Hash;
    use rgb_names_check::equal;

    const LIMIT: u32 = 0x1f3f_ffff;
    const INTERVAL: u64 = 16;

    /// The retarget rule of mainnet with an easy limit, 10 s for a block and a short interval.
    fn chain() -> Headers {
        let mut params = Params::MAINNET;
        params.pow_target_spacing = 10;
        params.pow_target_timespan = 10 * INTERVAL;
        params.max_attainable_target = CompactTarget::from_consensus(LIMIT).into();
        let bits = CompactTarget::from_consensus(LIMIT);
        Headers::with_params(params, Header { bits, ..genesis_block(Network::Regtest).header })
    }

    fn mined(mut header: Header) -> Header {
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        header
    }

    fn after(last: &Header, seconds: u32, bits: CompactTarget) -> Header {
        mined(Header { prev_blockhash: last.block_hash(), time: last.time + seconds, bits, nonce: 0, ..*last })
    }

    /// Adds headers with the target of the header before them.
    fn grow(headers: &mut Headers, count: u64, seconds: u32) {
        let height = headers.height();
        let mut last = *headers.tip();
        let mut branch = headers.branch(height);
        for _ in 0..count {
            last = after(&last, seconds, last.bits);
            branch.push(last).expect("a good header");
        }
        branch.adopt().expect("more work");
    }

    fn next(headers: &mut Headers, header: Header) -> Result<(), HeaderError> {
        let height = headers.height();
        let mut branch = headers.branch(height);
        branch.push(header)?;
        branch.adopt()
    }

    #[test]
    fn the_target_follows_the_retarget_rule() {
        let bits = CompactTarget::from_consensus;
        let mut headers = chain();
        // ten times faster than the rule wants, so the next target falls to the lowest allowed quarter
        grow(&mut headers, INTERVAL - 1, 1);
        let last = *headers.tip();
        let refused = next(&mut headers, after(&last, 1, bits(LIMIT)));
        assert_eq!(next(&mut headers, after(&last, 1, bits(0x1f0f_ffff))), Ok(()));
        assert_eq!(headers.height(), INTERVAL);
        let fact = format!("target {LIMIT:x} after a fast period: {refused:?}");
        equal("REQ-49", "forged-header-refused", refused, Err(HeaderError::Target(INTERVAL)), fact);

        // a slow period makes the target at most four times easier
        grow(&mut headers, INTERVAL - 1, 100);
        let last = *headers.tip();
        for wrong in [0x1f0f_ffff, LIMIT] {
            assert_eq!(next(&mut headers, after(&last, 1, bits(wrong))), Err(HeaderError::Target(2 * INTERVAL)));
        }
        assert_eq!(next(&mut headers, after(&last, 1, bits(0x1f3f_fffc))), Ok(()));
        // and never easier than the limit
        grow(&mut headers, INTERVAL - 1, 100);
        let last = *headers.tip();
        assert_eq!(next(&mut headers, after(&last, 1, bits(0x1f40_0000))), Err(HeaderError::Target(3 * INTERVAL)));
        assert_eq!(next(&mut headers, after(&last, 1, bits(LIMIT))), Ok(()));
    }

    #[test]
    fn the_retarget_equals_the_formula_of_bitcoin() {
        let mut headers = chain();
        grow(&mut headers, INTERVAL - 1, 6);
        let last = *headers.tip();
        // 15 steps of 6 s instead of 160 s
        let bits = CompactTarget::from_consensus(0x1f00_0000 | (0x3f_ffff * 90 / 160));
        assert_eq!(next(&mut headers, after(&last, 6, bits)), Ok(()));
    }

    #[test]
    fn headers_that_break_a_rule() {
        let mut headers = Headers::new(Network::Regtest).expect("rules of regtest");
        grow(&mut headers, 20, 1);
        let last = *headers.tip();
        let good = after(&last, 1, last.bits);
        let too_easy = after(&last, 1, CompactTarget::from_consensus(0x2100_ffff));
        let other_parent = mined(Header { prev_blockhash: BlockHash::all_zeros(), ..good });
        let mut no_work = good;
        while no_work.validate_pow(no_work.target()).is_ok() {
            no_work.nonce += 1;
        }
        // the median of the heights 10 to 20 is the time of the height 15
        let old = mined(Header { time: last.time - 5, ..good });
        for (header, error) in [
            (too_easy, HeaderError::Target(21)),
            (other_parent, HeaderError::Link(21)),
            (no_work, HeaderError::Work(21)),
            (old, HeaderError::Time(21)),
        ] {
            let refused = next(&mut headers, header);
            let fact = format!("a header at the height 21: {refused:?}");
            equal("REQ-49", "forged-header-refused", refused, Err(error), fact);
        }
        assert_eq!(next(&mut headers, good), Ok(()));
        assert_eq!(next(&mut headers, good), Err(HeaderError::Link(22)));
        assert_eq!(headers.hash_at(21), Some(good.block_hash()));
        assert_eq!((headers.hash_at(22), headers.hash_at(u64::MAX)), (None, None));
    }

    #[test]
    fn a_branch_needs_the_most_work() {
        let mut headers = Headers::new(Network::Regtest).expect("rules of regtest");
        grow(&mut headers, 10, 1);
        let old = headers.hash_at(10);
        let fork = |headers: &mut Headers, count: usize| {
            let mut last = *headers.at(7).expect("a header");
            let mut branch = headers.branch(7);
            for _ in 0..count {
                last = after(&last, 9, last.bits);
                branch.push(last)?;
            }
            branch.adopt()
        };
        assert_eq!(fork(&mut headers, 0), Err(HeaderError::LessWork));
        assert_eq!(fork(&mut headers, 2), Err(HeaderError::LessWork));
        assert_eq!((headers.height(), headers.hash_at(10)), (10, old));
        assert_eq!(fork(&mut headers, 3), Ok(()));
        assert!(headers.height() == 10 && headers.hash_at(10) != old);
        assert_eq!(fork(&mut headers, 9), Ok(()));
        assert_eq!(headers.height(), 16);
    }

    /// A chain of a bit more than three periods, one faster, one slower and one a little faster than the rule wants.
    fn whole() -> Headers {
        let mut whole = chain();
        for (count, seconds) in [(INTERVAL, 5), (INTERVAL, 12), (INTERVAL + 12, 9)] {
            for _ in 0..count {
                let (height, last) = (whole.height(), *whole.tip());
                let bits = whole.branch(height).required(&last);
                next(&mut whole, after(&last, seconds, bits)).expect("a good header");
            }
        }
        whole
    }

    /// Adds the headers of `whole` up to the height.
    fn follow(headers: &mut Headers, whole: &Headers, height: u64) {
        for height in headers.height() + 1..=height {
            next(headers, *whole.at(height).expect("a header")).expect("a good header");
        }
    }

    fn checkpoint(headers: &Headers, height: u64) -> Checkpoint {
        let time = |back| Some(headers.at(height.checked_sub(back as u64 + 1)?)?.time);
        let times = std::array::from_fn(|back| time(back).unwrap_or_default());
        Checkpoint { height, header: *headers.at(height).expect("a header"), times }
    }

    /// Headers for one height: the good one, then one for each rule that a header can break.
    fn candidates(whole: &Headers, height: u64) -> [Header; 7] {
        let good = *whole.at(height).expect("a header");
        let from = height.saturating_sub(MEDIAN_SPAN);
        let mut times: Vec<_> = (from..height).filter_map(|h| whole.at(h)).map(|h| h.time).collect();
        times.sort_unstable();
        let median = times[times.len() / 2];
        let mut no_work = good;
        while no_work.validate_pow(no_work.target()).is_ok() {
            no_work.nonce += 1;
        }
        let easy = CompactTarget::from_consensus(good.bits.to_consensus() + 1);
        let hard = CompactTarget::from_consensus(good.bits.to_consensus() - 1);
        [
            good,
            mined(Header { time: median + 1, ..good }),
            mined(Header { time: median, ..good }),
            mined(Header { bits: easy, ..good }),
            mined(Header { bits: hard, ..good }),
            mined(Header { prev_blockhash: good.block_hash(), ..good }),
            no_work,
        ]
    }

    #[test]
    fn a_checkpoint_gives_the_same_answers_as_the_first_block() {
        let whole = whole();
        let all: Vec<_> = (1..=whole.height()).map(|height| (height, candidates(&whole, height))).collect();
        let (mut found, mut expected, mut forks) = (vec![], vec![], [0, 0]);
        for base in [INTERVAL, 2 * INTERVAL, 3 * INTERVAL] {
            let start = checkpoint(&whole, base);
            let mut from_first = chain();
            let mut from_checkpoint = chain().start_at(&start).expect("a checkpoint");
            for (height, candidates) in all.iter().filter(|(height, _)| *height > base) {
                follow(&mut from_first, &whole, height - 1);
                follow(&mut from_checkpoint, &whole, height - 1);
                for candidate in candidates {
                    expected.push(from_first.branch(height - 1).push(*candidate));
                    found.push(from_checkpoint.branch(height - 1).push(*candidate));
                }
            }
            for height in 0..=whole.height() + 1 {
                let known = from_first.at(height).filter(|_| height >= base);
                assert_eq!(from_checkpoint.at(height), known);
            }
            // the most work wins in both chains
            for (at, count) in [base, base + 3].into_iter().flat_map(|at| [(at, 2), (at, whole.height() - at + 3)]) {
                let fork = |mut headers: Headers| {
                    follow(&mut headers, &whole, whole.height());
                    let (mut branch, mut last) = (headers.branch(at), *whole.at(at).expect("a header"));
                    for n in 0..count {
                        last = after(&last, if n == 0 { 10 } else { 9 }, branch.required(&last));
                        branch.push(last)?;
                    }
                    branch.adopt()
                };
                let verdict = fork(chain());
                forks[usize::from(verdict.is_ok())] += 1;
                expected.push(verdict);
                found.push(fork(chain().start_at(&start).expect("a checkpoint")));
            }
        }
        let accepted = found.iter().filter(|verdict| verdict.is_ok()).count();
        let fact = format!(
            "{} headers and branches behind 3 checkpoints: {accepted} accepted, {} refused",
            found.len(),
            found.len() - accepted
        );
        assert_eq!(forks, [6, 6]);
        equal("REQ-52", "same-headers-as-from-the-first-block", found, expected, fact);
    }

    #[test]
    fn an_easy_target_behind_a_checkpoint() {
        let (whole, base) = (whole(), 2 * INTERVAL);
        let mut headers = chain().start_at(&checkpoint(&whole, base)).expect("a checkpoint");
        let mut refused = vec![];
        for height in base + 1..=whole.height() {
            let good = *whole.at(height).expect("a header");
            let easy = mined(Header { bits: CompactTarget::from_consensus(LIMIT), ..good });
            assert!(easy.target() > good.target());
            refused.push(headers.branch(height - 1).push(easy));
            assert_eq!(next(&mut headers, good), Ok(()));
        }
        // the period of the checkpoint, the retarget behind it and the next period
        let expected: Vec<_> = (base + 1..=whole.height()).map(|height| Err(HeaderError::Target(height))).collect();
        let fact = format!("target {LIMIT:x} at the {} heights behind {base}, first {:?}", refused.len(), refused[0]);
        equal("REQ-52", "easy-target-behind-it-refused", refused, expected, fact);
        assert!(whole.height() > base + INTERVAL);
    }

    #[test]
    fn a_checkpoint_starts_a_period() {
        let whole = whole();
        let start = |height| chain().start_at(&checkpoint(&whole, height)).map(|headers| headers.height());
        for height in 1..=whole.height() {
            let is_start = height % INTERVAL == 0;
            assert_eq!(start(height), if is_start { Ok(height) } else { Err(HeaderError::Checkpoint(height)) });
        }
        // the period of the network
        let (header, times) = (genesis_block(Network::Bitcoin).header, [0; TIMES]);
        let start = |height| {
            let headers = Headers::new(Network::Bitcoin).expect("rules");
            headers.start_at(&Checkpoint { height, header, times }).map(|headers| headers.height())
        };
        assert_eq!([start(2_016), start(4_032)], [Ok(2_016), Ok(4_032)]);
        let inside = [2_015, 2_017, 3_024, 4_031];
        let refused = inside.map(start);
        let fact = format!("mainnet, heights {inside:?}: {:?}", refused[0]);
        let expected = inside.map(|height| Err(HeaderError::Checkpoint(height)));
        equal("REQ-52", "checkpoint-inside-a-period-refused", refused, expected, fact);
        // a header without its work is no checkpoint
        let mut headers = Headers::new(Network::Bitcoin).expect("rules");
        headers = headers.start_at(&Checkpoint { height: 2_016, header, times }).expect("a checkpoint");
        let no_work = Checkpoint { height: 2_016, header: Header { nonce: 0, ..header }, times };
        assert_eq!(headers.start_at(&no_work).err(), Some(HeaderError::Checkpoint(2_016)));
    }

    #[test]
    fn networks_without_rules() {
        assert!(Headers::new(Network::Testnet).is_none() && Headers::new(Network::Testnet4).is_none());
        for network in [Network::Bitcoin, Network::Signet, Network::Regtest] {
            let headers = Headers::new(network).expect("rules");
            assert_eq!((headers.height(), headers.hash_at(0)), (0, Some(genesis_block(network).block_hash())));
        }
    }
}
