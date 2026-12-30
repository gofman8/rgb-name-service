//! What the writer and the signers ask their Bitcoin Core node about the coins of a log.
use std::collections::HashMap;
use std::num::NonZeroU32;

use amplify::confinement::Confined;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::{Hash, sha256d};
use bitcoin::{Amount, Block, BlockHash, OutPoint, ScriptBuf, Transaction, TxMerkleNode, TxOut, Txid};
use rgb_names_chain::{Core, Source, SourceError};
use rgbstd::containers::SpvProof;
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::json;

use crate::fees::{Rivals, Waiting};
use crate::journal::Place;

/// The error code of Bitcoin Core for a transaction or a block that it does not have.
const UNKNOWN: i64 = -5;
/// The error code of Bitcoin Core for a height above its newest block.
const NO_HEIGHT: i64 = -8;
/// The answers of Bitcoin Core for a transaction that waits, also with another witness, and for one with a block.
const IN_MEMPOOL: [&str; 2] = ["txn-already-in-mempool", "txn-same-nonwitness-data-in-mempool"];
const IN_CHAIN: &str = "txn-already-known";
/// Its answer if too many transactions wait around this one. The next block shortens their line.
pub const LONG_LINE: &str = "too-large-cluster";
/// Bitcoin Core shows a transaction with its block.
const WITH_BLOCK: u8 = 1;
/// And with the outputs that it spends.
const WITH_SPENT: u8 = 2;
/// The index of transactions of Bitcoin Core.
const TX_INDEX: &str = "txindex";
/// The weight of a virtual byte.
const WEIGHT: f64 = 4.0;
/// The person or the settings limit each fee, so the node does not need to.
const ANY_FEE: u32 = 0;
/// All bitcoin. A payer can burn some of its own on an output that nobody can spend.
const ANY_BURN: u32 = 21_000_000;

/// An output that exists, with the confirmations of its transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coin {
    pub output: TxOut,
    pub confirmations: u32,
}

/// A transaction that waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub fee: u64,
    pub size: u64,
    /// This transaction and all waiting ones that it spends from.
    pub line: Waiting,
    /// The fees of this transaction and of everything behind it.
    pub behind: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CoinForm {
    confirmations: u32,
    #[serde(with = "bitcoin::amount::serde::as_btc")]
    value: Amount,
    script_pub_key: ScriptForm,
}

#[derive(Deserialize)]
struct ScriptForm {
    hex: ScriptBuf,
}

#[derive(Deserialize)]
struct EntryForm {
    vsize: u64,
    ancestorcount: u64,
    ancestorsize: u64,
    fees: FeesForm,
}

#[derive(Deserialize)]
struct FeesForm {
    #[serde(with = "bitcoin::amount::serde::as_btc")]
    base: Amount,
    #[serde(with = "bitcoin::amount::serde::as_btc")]
    ancestor: Amount,
    #[serde(with = "bitcoin::amount::serde::as_btc")]
    descendant: Amount,
}

#[derive(Deserialize)]
struct ClusterForm {
    chunks: Vec<ChunkForm>,
}

#[derive(Deserialize)]
struct ChunkForm {
    #[serde(with = "bitcoin::amount::serde::as_btc")]
    chunkfee: Amount,
    chunkweight: f64,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct AcceptForm {
    allowed: bool,
    reject_reason: Option<String>,
    vsize: Option<u64>,
    fees: Option<BaseForm>,
}

#[derive(Deserialize)]
struct BaseForm {
    #[serde(with = "bitcoin::amount::serde::as_btc")]
    base: Amount,
}

#[derive(Deserialize)]
struct HeightForm {
    height: u32,
}

#[derive(Deserialize)]
struct IdsForm {
    tx: Vec<Txid>,
}

#[derive(Deserialize)]
struct PlaceForm {
    /// A waiting transaction has none.
    confirmations: Option<u32>,
}

#[derive(Deserialize)]
struct SpendingForm {
    vin: Vec<InputForm>,
}

#[derive(Deserialize)]
struct InputForm {
    /// Only the first transaction of a block has it, and spends nothing.
    coinbase: Option<String>,
    prevout: Option<PrevoutForm>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PrevoutForm {
    script_pub_key: ScriptForm,
}

/// What the node says to a transaction that it can take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Judgement {
    Good {
        fee: u64,
        size: u64,
    },
    /// The node has it in a block.
    InChain,
    Refused(String),
}

/// None for the error about an unknown transaction.
fn known<T>(answer: Result<T, SourceError>) -> Result<Option<T>, SourceError> {
    match answer {
        Err(SourceError::Refused { code: UNKNOWN, .. }) => Ok(None),
        answer => answer.map(Some),
    }
}

/// The output, if it exists and nothing spends it. `waiting`: transactions without a block make and spend outputs too.
pub fn coin(node: &Core, coin: OutPoint, waiting: bool) -> Result<Option<Coin>, SourceError> {
    let found: Option<CoinForm> = node.call("gettxout", json!([coin.txid, coin.vout, waiting]))?;
    Ok(found.map(|found| Coin {
        output: TxOut { value: found.value, script_pubkey: found.script_pub_key.hex },
        confirmations: found.confirmations,
    }))
}

/// True if a transaction with a block has spent the output. An output is also missing if its own transaction has lost its
/// block. A node without an index of transactions cannot tell these two apart, and then the output counts as spent.
pub fn is_spent(node: &Core, output: OutPoint) -> Result<bool, SourceError> {
    if coin(node, output, false)?.is_some() {
        return Ok(false);
    }
    if let Some(found) = known(node.call::<PlaceForm>("getrawtransaction", json!([output.txid, WITH_BLOCK])))? {
        return Ok(found.confirmations.is_some_and(|confirmations| confirmations > 0));
    }
    let indexes: HashMap<String, IgnoredAny> = node.call("getindexinfo", json!([TX_INDEX]))?;
    Ok(!indexes.contains_key(TX_INDEX))
}

/// The entry of a waiting transaction. None: it does not wait.
pub fn entry(node: &Core, tx: Txid) -> Result<Option<Entry>, SourceError> {
    let found = known(node.call::<EntryForm>("getmempoolentry", json!([tx])))?;
    Ok(found.map(|found| Entry {
        fee: found.fees.base.to_sat(),
        size: found.vsize,
        line: Waiting { count: found.ancestorcount, size: found.ancestorsize, fees: found.fees.ancestor.to_sat() },
        behind: found.fees.descendant.to_sat(),
    }))
}

/// What a transaction has to outbid that spends these coins.
pub fn rivals(node: &Core, coins: &[OutPoint]) -> Result<Rivals, SourceError> {
    let (mut found, mut rivals) = (vec![], Rivals::default());
    for coin in coins {
        let Some(tx) = node.spender(coin)?.filter(|tx| !found.contains(tx)) else { continue };
        found.push(tx);
        let Some(entry) = entry(node, tx)? else { continue };
        let cluster: ClusterForm = node.call("getmempoolcluster", json!([tx]))?;
        let rates = cluster.chunks.iter().map(|chunk| chunk.chunkfee.to_sat() as f64 * WEIGHT / chunk.chunkweight);
        rivals.fees = rivals.fees.saturating_add(entry.behind);
        rivals.rate = rates.filter(|rate| rate.is_finite()).fold(rivals.rate, f64::max);
    }
    Ok(rivals)
}

/// Why the node would not take the transaction. None: it would, or it has it.
pub fn refusal(node: &Core, tx: &Transaction) -> Result<Option<String>, SourceError> {
    let answer = ask(node, tx)?;
    let reason = answer.reject_reason.unwrap_or_else(|| "no reason".into());
    Ok((!answer.allowed && !IN_MEMPOOL.contains(&&*reason) && reason != IN_CHAIN).then_some(reason))
}

fn ask(node: &Core, tx: &Transaction) -> Result<AcceptForm, SourceError> {
    let [answer]: [AcceptForm; 1] = node.call("testmempoolaccept", json!([[serialize_hex(tx)], ANY_FEE]))?;
    Ok(answer)
}

/// Asks the node about a payment without sending it.
pub fn judge(node: &Core, tx: &Transaction) -> Result<Judgement, SourceError> {
    let answer = ask(node, tx)?;
    let reason = answer.reject_reason.unwrap_or_else(|| "no reason".into());
    Ok(match (answer.allowed, answer.fees, answer.vsize) {
        (true, Some(fees), Some(size)) => Judgement::Good { fee: fees.base.to_sat(), size },
        _ if IN_MEMPOOL.contains(&&*reason) => match entry(node, tx.compute_txid())? {
            Some(entry) => Judgement::Good { fee: entry.fee, size: entry.size },
            None => Judgement::InChain,
        },
        _ if reason == IN_CHAIN => Judgement::InChain,
        _ => Judgement::Refused(reason),
    })
}

/// The height and the hash of the newest block.
pub fn newest(node: &Core) -> Result<(u32, BlockHash), SourceError> {
    let hash: BlockHash = node.call("getbestblockhash", json!([]))?;
    let header: HeightForm = node.call("getblockheader", json!([hash]))?;
    Ok((header.height, hash))
}

/// The hash of the block of the active chain at the height. None: the chain ends below it.
pub fn hash_at(node: &Core, height: u32) -> Result<Option<BlockHash>, SourceError> {
    match node.block_hash(height.into()) {
        Err(SourceError::Refused { code: NO_HEIGHT, .. }) => Ok(None),
        answer => answer.map(Some),
    }
}

/// The hash of the block of the active chain at the height, if it holds the transaction.
pub fn block_with(node: &Core, height: u32, tx: Txid) -> Result<Option<BlockHash>, SourceError> {
    let Some(hash) = hash_at(node, height)? else { return Ok(None) };
    let block: IdsForm = node.call("getblock", json!([hash, 1]))?;
    Ok(block.tx.contains(&tx).then_some(hash))
}

/// The scripts of the outputs that a transaction of this block spends. None: the node does not have them any more.
pub fn spent_scripts(node: &Core, tx: Txid, block: BlockHash) -> Result<Option<Vec<ScriptBuf>>, SourceError> {
    let found: SpendingForm = node.call("getrawtransaction", json!([tx, WITH_SPENT, block]))?;
    let inputs = found.vin.into_iter().filter(|input| input.coinbase.is_none());
    Ok(inputs.map(|input| Some(input.prevout?.script_pub_key.hex)).collect())
}

/// Gives a transaction to the network.
pub fn send(node: &Core, tx: &Transaction) -> Result<(), SourceError> {
    node.call::<Txid>("sendrawtransaction", json!([serialize_hex(tx), ANY_FEE, ANY_BURN])).map(|_| ())
}

/// The block of the active chain at this height.
pub fn block(node: &Core, height: u32) -> Result<(BlockHash, Block), SourceError> {
    let hash = node.block_hash(height.into())?;
    Ok((hash, node.block(&hash)?.1))
}

/// The place of the transaction with this position in a block.
pub fn place(hash: BlockHash, block: &Block, height: u32, position: usize) -> Option<Place> {
    let mut level: Vec<_> = block.txdata.iter().map(|tx| tx.compute_txid().to_raw_hash()).collect();
    let (mut at, mut branch) = (position, vec![]);
    while level.len() > 1 {
        // a level with an odd length repeats its last node
        level.extend((level.len() % 2 == 1).then(|| level.last().copied()).flatten());
        branch.push(TxMerkleNode::from_raw_hash(*level.get(at ^ 1)?));
        level = level.as_chunks::<2>().0.iter().map(|[left, right]| parent(*left, *right)).collect();
        at /= 2;
    }
    let merkle = Confined::try_from(branch).ok()?;
    let proof = SpvProof { block_height: NonZeroU32::new(height)?, pos: position.try_into().ok()?, merkle };
    Some(Place { block: hash, proof })
}

fn parent(left: sha256d::Hash, right: sha256d::Hash) -> sha256d::Hash {
    sha256d::Hash::hash(&[left.to_byte_array(), right.to_byte_array()].concat())
}

#[cfg(test)]
mod tests {
    use bitcoin::absolute::LockTime;
    use bitcoin::blockdata::constants::genesis_block;
    use bitcoin::transaction::Version;
    use bitcoin::{Network, TxIn, merkle_tree};
    use rgb_names_chain::proof::check_branch;

    use super::*;

    #[test]
    fn a_place_proves_each_transaction() {
        for count in 1..=9_u32 {
            let tx = |n| Transaction {
                version: Version::TWO,
                lock_time: LockTime::from_consensus(n),
                input: vec![TxIn::default()],
                output: vec![],
            };
            let txdata: Vec<_> = (0..count).map(tx).collect();
            let root = merkle_tree::calculate_root(txdata.iter().map(|tx| tx.compute_txid().to_raw_hash())).unwrap();
            let block = Block { header: genesis_block(Network::Regtest).header, txdata };
            for (n, tx) in block.txdata.iter().enumerate() {
                let place = place(block.block_hash(), &block, 7, n).unwrap();
                let root = TxMerkleNode::from_raw_hash(root);
                assert_eq!(
                    check_branch(&tx.compute_txid(), n as u32, &place.proof.merkle, &root),
                    Ok(()),
                    "{n} {count}"
                );
                assert_eq!((place.height(), place.proof.pos), (7, n as u32));
            }
        }
    }
}
