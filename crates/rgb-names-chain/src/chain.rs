//! What a reader of a log asks the chain, all at one newest block.
use bitcoin::block::Header;
use bitcoin::{BlockHash, OutPoint, Transaction};

use crate::source::{READS, Running, Source, SourceError, Tip};

pub trait Chain {
    /// The height of the newest block.
    fn tip(&self) -> u32;
    /// The newest block does not count: it is too old or too new for the clock, or the source still loads blocks.
    fn old(&self) -> bool;
    /// The header of the active chain at this height.
    fn header(&self, height: u32) -> Result<Option<Header>, SourceError>;
    /// The output exists and nothing spends it. `waiting`: also transactions without a block make and spend outputs.
    fn unspent(&self, coin: OutPoint, waiting: bool) -> Result<bool, SourceError>;
    /// The hash of the newest block.
    fn newest_block(&self) -> Result<Option<BlockHash>, SourceError> {
        Ok(self.header(self.tip())?.map(|header| header.block_hash()))
    }
    /// The reader has this transaction, so the source does not have to load it. It says nothing about its place.
    fn keep(&self, _tx: &Transaction) {}
}

/// A source at its newest block. [`at_newest_block`] makes it.
pub struct ChainAt<'a> {
    source: &'a dyn Source,
    newest: Tip,
    height: u32,
    fault: Option<SourceError>,
}

impl<'a> ChainAt<'a> {
    /// Asks the source for its newest block. `now` is the clock in Unix seconds.
    fn new(source: &'a dyn Source, now: u64) -> Result<Self, SourceError> {
        let (newest, fault) = source.newest(now)?;
        let height =
            u32::try_from(newest.height).map_err(|_| SourceError::Form("a height above every block".into()))?;
        Ok(ChainAt { source, newest, height, fault })
    }

    pub fn newest(&self) -> &Tip {
        &self.newest
    }

    /// Why the newest block does not count, if [`Chain::old`] is true.
    pub fn fault(&self) -> Option<&SourceError> {
        self.fault.as_ref()
    }
}

impl Chain for ChainAt<'_> {
    fn tip(&self) -> u32 {
        self.height
    }

    fn old(&self) -> bool {
        self.fault.is_some()
    }

    fn header(&self, height: u32) -> Result<Option<Header>, SourceError> {
        if height > self.height { Ok(None) } else { self.source.header(height.into(), &self.newest) }
    }

    fn unspent(&self, coin: OutPoint, waiting: bool) -> Result<bool, SourceError> {
        self.source.is_unspent(&coin, waiting, &self.newest)
    }

    fn newest_block(&self) -> Result<Option<BlockHash>, SourceError> {
        Ok(Some(self.newest.hash))
    }

    fn keep(&self, tx: &Transaction) {
        self.source.keep(tx);
    }
}

/// Runs `read` again until the newest block is the same before and after it. `open` gives a view of the chain at the
/// newest block. An error of `read` counts only with an unchanged newest block.
pub fn at_one_block<C: Chain, T, E: From<SourceError>>(
    mut open: impl FnMut() -> Result<C, SourceError>,
    mut read: impl FnMut(&C) -> Result<T, E>,
) -> Result<T, E> {
    let mut chain = open()?;
    let mut block = (chain.tip(), chain.newest_block()?);
    for _ in 0..READS {
        let result = read(&chain);
        chain = open()?;
        let after = (chain.tip(), chain.newest_block()?);
        if after == block {
            return result;
        }
        block = after;
    }
    Err(SourceError::NewBlocks.into())
}

/// [`at_one_block`] with a source. After an error the answer of the caller is "unknown". `now` is the clock in Unix
/// seconds.
pub fn at_newest_block<T, E: From<SourceError>>(
    source: &dyn Source,
    now: u64,
    read: impl FnMut(&ChainAt) -> Result<T, E>,
) -> Result<T, E> {
    let _running = Running::start();
    at_one_block(|| ChainAt::new(source, now), read)
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use bitcoin::blockdata::constants::genesis_block;
    use bitcoin::consensus::encode::serialize_hex;
    use bitcoin::hashes::Hash;
    use bitcoin::{BlockHash, Network, Txid};
    use rgb_names_testkit::server;
    use serde_json::{Value, json};

    use super::*;
    use crate::Core;
    use crate::source::{Limits, MAX_TIP_AGE, MAX_TIP_LEAD, at_one_tip};

    const TIME: u64 = 1_800_000_000;

    fn coin() -> OutPoint {
        OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 1 }
    }

    fn hash(height: u32) -> BlockHash {
        BlockHash::hash(&height.to_le_bytes())
    }

    fn core(url: &str, network: Network, limits: Limits) -> Core {
        Core::new(url, "user", "password", network, limits)
    }

    /// A node at a height with these fields in its state. As long as `blocks` are left, a new one comes behind each
    /// answer about an output. An output is unspent at each even height.
    fn node(network: Network, height: u32, blocks: u32, state: Value) -> Core {
        let (height, left) = (AtomicU32::new(height), AtomicU32::new(blocks));
        let url = server::node(move |method, _| {
            let now = height.load(Ordering::SeqCst);
            Ok(match method {
                "getblockchaininfo" => {
                    let mut info = json!({
                        "chain": network.to_core_arg(), "blocks": now, "headers": now, "bestblockhash": hash(now),
                        "time": TIME, "initialblockdownload": false,
                    });
                    let state = state.as_object().expect("fields").clone();
                    info.as_object_mut().expect("fields").extend(state);
                    info
                }
                "getblockhash" => json!(genesis_block(network).block_hash()),
                "getblockheader" => json!(serialize_hex(&genesis_block(network).header)),
                "gettxout" => {
                    if left.load(Ordering::SeqCst) > 0 {
                        left.fetch_sub(1, Ordering::SeqCst);
                        height.fetch_add(1, Ordering::SeqCst);
                    }
                    if now % 2 == 0 { json!({ "bestblock": hash(now) }) } else { Value::Null }
                }
                method => panic!("{method}"),
            })
        });
        core(&url, network, Limits::default())
    }

    /// Asks twice for an output in each read. Gives the last result and the answers of all reads.
    #[expect(clippy::type_complexity)]
    fn twice(node: &Core) -> (Result<(u32, bool, bool), SourceError>, Vec<Result<bool, SourceError>>) {
        let mut seen = vec![];
        let result = at_newest_block(node, TIME, |chain| {
            let answers = [(); 2].map(|()| chain.unspent(coin(), false));
            seen.extend(answers.clone());
            let [first, second] = answers;
            Ok((chain.tip(), first?, second?))
        });
        (result, seen)
    }

    #[test]
    fn a_new_block_during_a_read_repeats_it() {
        let regtest = |height, blocks| node(Network::Regtest, height, blocks, json!({}));
        assert_eq!(twice(&regtest(10, 0)), (Ok((10, true, true)), vec![Ok(true); 2]));
        // the second answer has the block of the first read, and the third one shows that it is not the newest
        let first = [Ok(true), Ok(false)];
        assert_eq!(twice(&regtest(10, 1)), (Ok((11, false, false)), [first, [Ok(false), Ok(false)]].concat()));
        // an answer of a later block is an error, which does not count
        let first = [Ok(false), Err(SourceError::OtherTip)];
        assert_eq!(twice(&regtest(9, 1)), (Ok((10, true, true)), [first, [Ok(true), Ok(true)]].concat()));
        let (result, seen) = twice(&regtest(10, u32::MAX));
        assert_eq!((result, seen.len()), (Err(SourceError::NewBlocks), 2 * READS));
    }

    #[test]
    fn failures_of_the_source() {
        let regtest = node(Network::Regtest, 10, 0, json!({}));
        let mut reads = 0;
        let result = at_newest_block(&regtest, TIME, |_| {
            reads += 1;
            Err::<(), _>(SourceError::Cut)
        });
        assert_eq!((result, reads), (Err(SourceError::Cut), 1));
        assert_eq!(twice(&node(Network::Regtest, 10, 0, json!({ "chain": "main" }))).0, Err(SourceError::Network));
        assert!(matches!(
            twice(&node(Network::Regtest, 10, 0, json!({ "blocks": 1_u64 << 32 }))).0,
            Err(SourceError::Form(_))
        ));
        // a server that takes the question and never answers
        let silent = TcpListener::bind("127.0.0.1:0").expect("a port");
        let url = format!("http://{}", silent.local_addr().expect("an address"));
        let limits = Limits { call: Duration::from_millis(100), ..Limits::default() };
        assert_eq!(twice(&core(&url, Network::Regtest, limits)).0, Err(SourceError::TimeOut));
    }

    #[test]
    fn a_newest_block_that_does_not_count() {
        let ask = |network, now, state: Value| {
            let node = node(network, 10, 0, state);
            let found = at_newest_block(&node, now, |chain| {
                // the reader gets its answers all the same
                assert_eq!((chain.tip(), chain.unspent(coin(), true)?), (10, true));
                assert_eq!((chain.header(0)?, chain.header(11)?), (Some(genesis_block(network).header), None));
                assert_eq!(chain.old(), chain.fault().is_some());
                Ok::<_, SourceError>(chain.fault().cloned())
            });
            let fault = found.expect("an answer");
            // a program that needs a newest block that counts gets the reason as the error
            let tip = at_one_tip(&node, now, |tip| Ok::<_, SourceError>(tip.height)).map(|(_, height)| height);
            assert_eq!(tip, fault.clone().map_or(Ok(10), Err));
            fault
        };
        let good = json!({});
        for now in [TIME, TIME + MAX_TIP_AGE, TIME - MAX_TIP_LEAD] {
            assert_eq!(ask(Network::Bitcoin, now, good.clone()), None);
        }
        let late = SourceError::OldTip(MAX_TIP_AGE + 1);
        assert_eq!(ask(Network::Bitcoin, TIME + MAX_TIP_AGE + 1, good.clone()), Some(late));
        let early = SourceError::FutureTip(MAX_TIP_LEAD + 1);
        assert_eq!(ask(Network::Bitcoin, TIME - MAX_TIP_LEAD - 1, good.clone()), Some(early));
        let (loads, behind) = (json!({ "initialblockdownload": true }), json!({ "headers": 11 }));
        assert_eq!(ask(Network::Bitcoin, TIME, loads.clone()), Some(SourceError::InitialDownload));
        let missing = SourceError::MissingBlocks { blocks: 10, headers: 11 };
        assert_eq!(ask(Network::Bitcoin, TIME, behind.clone()), Some(missing));
        // nothing of this counts on regtest
        for (now, state) in [(0, good.clone()), (2 * TIME, good), (TIME, loads), (TIME, behind)] {
            assert_eq!(ask(Network::Regtest, now, state), None);
        }
    }
}
