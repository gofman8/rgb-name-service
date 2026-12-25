//! What the publisher of a log asks its Bitcoin Core node. The node needs no index, and it may prune.
use std::collections::{BTreeMap, HashSet};
use std::num::NonZeroU32;
use std::path::PathBuf;

use amplify::confinement::Confined;
use bitcoin::block::Header;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::{Hash, HashEngine, sha256d};
use bitcoin::{BlockHash, Network, OutPoint, Transaction, TxMerkleNode, Txid};
use rgb_names_chain::{Core, Limits, SourceError};
use rgbstd::containers::SpvProof;
use serde::Deserialize;
use serde_json::json;

use super::state::BLOCKS;
use crate::chain::open_core;

/// The error of the node for a block that it has deleted.
const NO_BLOCK: i64 = -1;
/// Its error for bytes that are no transaction for it.
const NO_TRANSACTION: i64 = -22;
/// The reason of the node for a transaction that waits there already, and for one that has a block.
const WAITS: &str = "txn-already-in-mempool";
const HAS_BLOCK: &str = "txn-already-known";
/// The fee is no question of a publisher.
const ANY_FEE_RATE: u32 = 0;
/// The publisher asks about so many outputs in one call.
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
    /// The node takes it, or it waits there already.
    Good,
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
        Some(WAITS) => Offered::Good,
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

/// The block proof of a transaction whose output is unspent. None: the output is spent, or the node has no such block.
pub fn find(core: &Core, output: OutPoint) -> Result<Option<SpvProof>, SourceError> {
    let found: Option<Output> = core.call("gettxout", json!([output.txid, output.vout, false]))?;
    let Some(Output { bestblock, confirmations }) = found else { return Ok(None) };
    let Place { height } = core.call("getblockheader", json!([bestblock]))?;
    let Some(height) = (height + 1).checked_sub(confirmations) else { return Ok(None) };
    let Some(block) = block(core, &core.block_hash(height.into())?)? else { return Ok(None) };
    let ids: Vec<_> = block.txdata.iter().map(Transaction::compute_txid).collect();
    Ok(ids.iter().position(|id| *id == output.txid).and_then(|place| proof(height, &ids, place)))
}

/// The block proof of the transaction at this place among all transactions of a block.
pub fn proof(height: u32, ids: &[Txid], place: usize) -> Option<SpvProof> {
    let mut row: Vec<_> = ids.iter().map(|id| id.to_raw_hash()).collect();
    let (mut at, mut merkle) = (place, vec![]);
    while row.len() > 1 {
        // a row with an odd length repeats its last hash
        if row.len() % 2 == 1 {
            row.push(*row.last()?);
        }
        merkle.push(TxMerkleNode::from_raw_hash(*row.get(at ^ 1)?));
        row = row.as_chunks().0.iter().map(parent).collect();
        at /= 2;
    }
    let (block_height, merkle) = (NonZeroU32::new(height)?, Confined::try_from(merkle).ok()?);
    Some(SpvProof { block_height, pos: u32::try_from(place).ok()?, merkle })
}

fn parent(pair: &[sha256d::Hash; 2]) -> sha256d::Hash {
    let mut engine = sha256d::Hash::engine();
    pair.iter().for_each(|hash| engine.input(hash.as_byte_array()));
    sha256d::Hash::from_engine(engine)
}
