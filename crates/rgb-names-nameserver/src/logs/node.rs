//! What the nameserver of a log asks its Bitcoin Core node. The node needs no index, and it may prune.
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use bitcoin::block::Header;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::{BlockHash, Network, OutPoint, Transaction, Txid};
use rgb_names_chain::{Core, Limits, Source, SourceError, block_proof};
use rgbstd::containers::SpvProof;
use serde::Deserialize;
use serde_json::json;

use super::state::BLOCKS;
use crate::chain::open_core;

/// The error of the node for a block that it has deleted.
const NO_BLOCK: i64 = -1;
/// Its error for bytes that are no transaction for it.
const NO_TRANSACTION: i64 = -22;
/// The reasons of the node for a transaction that waits there already, also with another witness, and for one that has a
/// block.
const WAITS: &str = "txn-already-in-mempool";
const HAS_OTHER_WITNESS: &str = "txn-same-nonwitness-data-in-mempool";
const HAS_BLOCK: &str = "txn-already-known";
/// The fee is no question of a nameserver.
const ANY_FEE_RATE: u32 = 0;
/// The nameserver asks about so many outputs in one call.
const OUTPUTS: usize = 1_000;

/// The node of the configuration. It gets a new connection for each piece of work, because it writes a new login file
/// at each start.
#[derive(Clone, Debug)]
pub struct Node {
    pub url: String,
    pub login_file: PathBuf,
    pub network: Network,
}

impl Node {
    pub fn open(&self) -> Result<Core, SourceError> {
        open_core(&self.url, &self.login_file, self.network, Limits::default())
    }
}

/// What the node says about a transaction that somebody offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Offered {
    /// The node takes it. It can take the place of others that wait.
    Good,
    /// It waits there already, perhaps with this other witness, which the node has checked.
    Waits(Option<Box<Transaction>>),
    HasBlock,
    Refused(String),
}

#[derive(Deserialize)]
struct Accept {
    allowed: Option<bool>,
    #[serde(rename = "reject-reason")]
    reason: Option<String>,
}

pub fn offer(core: &Core, tx: &Transaction) -> Result<Offered, SourceError> {
    let answer: Result<[Accept; 1], _> = core.call("testmempoolaccept", json!([[serialize_hex(tx)], ANY_FEE_RATE]));
    let [Accept { allowed, reason }] = match answer {
        Err(SourceError::Refused { code: NO_TRANSACTION, message }) => return Ok(Offered::Refused(message)),
        answer => answer?,
    };
    Ok(match reason.as_deref() {
        _ if allowed == Some(true) => Offered::Good,
        Some(WAITS) => Offered::Waits(None),
        Some(HAS_OTHER_WITNESS) => match core.transaction(&tx.compute_txid())? {
            Some(other) => Offered::Waits(Some(Box::new(other))),
            None => Offered::Refused(HAS_OTHER_WITNESS.into()),
        },
        Some(HAS_BLOCK) => Offered::HasBlock,
        reason => Offered::Refused(reason.unwrap_or("the node gives no reason").into()),
    })
}

/// The transactions of a block. None: the node has deleted it.
pub fn block(core: &Core, hash: &BlockHash) -> Result<Option<bitcoin::Block>, SourceError> {
    match core.block(hash) {
        Err(SourceError::Refused { code: NO_BLOCK, .. }) => Ok(None),
        block => block.map(|(_, block)| Some(block)),
    }
}

/// The hashes of the last [`BLOCKS`] blocks up to this one, by their headers.
pub fn last_blocks(core: &Core, height: u32, tip: BlockHash) -> Result<BTreeMap<u32, BlockHash>, SourceError> {
    let mut found = BTreeMap::from([(height, tip)]);
    let mut hash = tip;
    for height in (0..height).rev().take(BLOCKS - 1) {
        let header: String = core.call("getblockheader", json!([hash, false]))?;
        let header: Header = deserialize_hex(&header).map_err(|e| SourceError::Form(format!("a header: {e}")))?;
        hash = header.prev_blockhash;
        found.insert(height, hash);
    }
    Ok(found)
}

#[derive(Deserialize)]
struct Spent {
    txid: Txid,
    vout: u32,
    spendingtxid: Option<Txid>,
}

/// Those of these outputs that a waiting transaction spends.
pub fn spent_by_waiting(core: &Core, outputs: &[OutPoint]) -> Result<HashSet<OutPoint>, SourceError> {
    let mut found = HashSet::new();
    for part in outputs.chunks(OUTPUTS) {
        let part: Vec<_> = part.iter().map(|coin| json!({ "txid": coin.txid, "vout": coin.vout })).collect();
        let spent: Vec<Spent> = core.call("gettxspendingprevout", json!([part]))?;
        let spent = spent.into_iter().filter(|output| output.spendingtxid.is_some());
        found.extend(spent.map(|output| OutPoint::new(output.txid, output.vout)));
    }
    Ok(found)
}

#[derive(Deserialize)]
struct Output {
    bestblock: BlockHash,
    confirmations: u32,
}

#[derive(Deserialize)]
struct Place {
    height: u32,
}

/// True if a waiting transaction spends a coin of this one.
pub fn has_rival(core: &Core, tx: &Transaction) -> Result<bool, SourceError> {
    let coins: Vec<_> = tx.input.iter().map(|input| input.previous_output).collect();
    Ok(!spent_by_waiting(core, &coins)?.is_empty())
}

/// The block proof of a transaction whose output is unspent. None: the output is spent, or the node has no such block.
pub fn find(core: &Core, output: OutPoint) -> Result<Option<SpvProof>, SourceError> {
    let found: Option<Output> = core.call("gettxout", json!([output.txid, output.vout, false]))?;
    let Some(Output { bestblock, confirmations }) = found else { return Ok(None) };
    let Place { height } = core.call("getblockheader", json!([bestblock]))?;
    let Some(height) = (height + 1).checked_sub(confirmations) else { return Ok(None) };
    let Some(block) = block(core, &core.block_hash(height.into())?)? else { return Ok(None) };
    let ids: Vec<_> = block.txdata.iter().map(Transaction::compute_txid).collect();
    Ok(block_proof(height, &ids, &output.txid))
}
