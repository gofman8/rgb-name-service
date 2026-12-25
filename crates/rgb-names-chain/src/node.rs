//! Bitcoin Core as the source. The node checks the chain itself, so its user trusts it.
use std::io::BufReader;
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::block::Header;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Amount, Block, BlockHash, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use rgb_names::address::NameAddresses;
use rgb_names::replay::{Payment, payments};
use serde::Deserialize;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde_json::{Value, json};

use crate::answer::{Answer, Limited, Question, from_hex, io_error, json_error, known, printable};
use crate::proof::{ProofError, check_block, check_id};
use crate::source::{
    Limits, OutputState, Place, Source, SourceError, Tip, Unspent, check_age, counted, fee_rate, spendable,
};

/// The error code of Bitcoin Core for a scan while another one runs.
const SCAN_RUNS: i64 = -8;
const SCAN_WAIT: Duration = Duration::from_millis(200);
const NEXT_BLOCK: u32 = 1;

/// A node. [`Source::newest`], [`Source::header`] and [`Source::is_unspent`] need no index and no block, so the node may
/// prune. The questions for transactions need `-txindex`, and the one for payments `-blockfilterindex`.
pub struct Core {
    agent: ureq::Agent,
    url: String,
    login: String,
    network: Network,
    limits: Limits,
}

#[derive(Deserialize)]
struct ChainInfo {
    chain: String,
    blocks: u64,
    headers: u64,
    bestblockhash: BlockHash,
    time: u64,
    initialblockdownload: bool,
}

#[derive(Deserialize)]
struct BlockScan {
    to_height: u64,
    relevant_blocks: Vec<BlockHash>,
    completed: bool,
}

#[derive(Deserialize)]
struct OutputScan {
    success: bool,
    bestblock: BlockHash,
    unspents: Vec<ScannedOutput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScannedOutput {
    txid: Txid,
    vout: u32,
    script_pub_key: ScriptBuf,
    #[serde(with = "bitcoin::amount::serde::as_btc")]
    amount: Amount,
    height: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SingleOutput {
    bestblock: BlockHash,
    confirmations: u64,
    #[serde(with = "bitcoin::amount::serde::as_btc")]
    value: Amount,
    script_pub_key: OutputScript,
}

/// What `gettxout` tells about each output that it finds.
#[derive(Deserialize)]
struct FoundOutput {
    bestblock: BlockHash,
}

#[derive(Deserialize)]
struct OutputScript {
    hex: ScriptBuf,
}

#[derive(Deserialize)]
struct BlockHeight {
    height: u64,
}

#[derive(Deserialize)]
struct KnownTransaction {
    blockhash: Option<BlockHash>,
    confirmations: Option<u64>,
}

#[derive(Deserialize)]
struct Spend {
    spendingtxid: Option<Txid>,
    /// Only a confirmed spend has a block.
    blockhash: Option<BlockHash>,
}

#[derive(Deserialize)]
struct Estimate {
    feerate: Option<f64>,
}

impl Core {
    /// `url` is `http://host:port` of the RPC interface.
    pub fn new(url: &str, user: &str, password: &str, network: Network, limits: Limits) -> Self {
        // the node closes idle connections, so each call opens its own
        let agent = ureq::AgentBuilder::new().max_idle_connections(0).redirects(0).build();
        let login = format!("Basic {}", BASE64_STANDARD.encode(format!("{user}:{password}")));
        Core { agent, url: url.into(), login, network, limits }
    }

    /// Calls a method of the RPC interface.
    pub fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T, SourceError> {
        self.call_within(self.limits.call, method, &params)
    }

    fn call_within<T: DeserializeOwned>(&self, time: Duration, method: &str, params: &Value) -> Result<T, SourceError> {
        let request = self.agent.post(&self.url).timeout(time).set("Authorization", &self.login);
        let question = Question { jsonrpc: "1.0", id: 1, method, params };
        let (status, response) = match request.send_json(question) {
            Ok(response) => (response.status(), response),
            // the node sends its own errors with an HTTP error
            Err(ureq::Error::Status(status, response)) => (status, response),
            Err(ureq::Error::Transport(e)) => return Err(transport_error(&e)),
        };
        let body = BufReader::new(Limited { inner: response.into_reader(), left: self.limits.answer });
        match serde_json::from_reader::<_, Answer<T>>(body) {
            Ok(answer) => answer.result(),
            Err(_) if status != 200 => {
                Err(SourceError::Refused { code: status.into(), message: "the HTTP status of the node".into() })
            }
            Err(e) => Err(json_error(&e)),
        }
    }

    /// Runs a scan. The node runs one at a time and can already work for another program.
    fn scan<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T, SourceError> {
        let end = Instant::now() + self.limits.busy;
        loop {
            match self.call_within(self.limits.scan, method, &params) {
                Err(SourceError::Refused { code: SCAN_RUNS, message }) if message.contains("already in progress") => {
                    if Instant::now() + SCAN_WAIT > end {
                        return Err(SourceError::ScanBusy);
                    }
                    thread::sleep(SCAN_WAIT);
                }
                result => return result,
            }
        }
    }

    /// A block of the active chain with its height.
    pub fn block(&self, hash: &BlockHash) -> Result<(u64, Block), SourceError> {
        let block: Block = from_hex(&self.call::<String>("getblock", json!([hash, 0]))?)?;
        check_block(&block, hash)?;
        let BlockHeight { height } = self.call("getblockheader", json!([hash]))?;
        if self.block_hash(height)? != *hash {
            return Err(ProofError::Height.into());
        }
        Ok((height, block))
    }

    /// The hash of the block of the active chain at the height.
    pub fn block_hash(&self, height: u64) -> Result<BlockHash, SourceError> {
        self.call("getblockhash", json!([height]))
    }
}

fn transport_error(e: &ureq::Transport) -> SourceError {
    // the text of the error itself holds the address
    match std::error::Error::source(e).and_then(|e| e.downcast_ref()) {
        Some(e) => io_error(e),
        None => SourceError::Connection(printable(&e.kind().to_string())),
    }
}

/// The descriptors of a scan.
fn raw<'a>(scripts: impl IntoIterator<Item = &'a ScriptBuf>) -> Vec<String> {
    scripts.into_iter().map(|script| format!("raw({})", script.to_hex_string())).collect()
}

impl Source for Core {
    fn network(&self) -> Network {
        self.network
    }

    fn server(&self) -> Option<&str> {
        None
    }

    fn is_trusted(&self) -> bool {
        true
    }

    fn tip(&self, now: u64) -> Result<Tip, SourceError> {
        self.newest(now).and_then(counted)
    }

    fn newest(&self, now: u64) -> Result<(Tip, Option<SourceError>), SourceError> {
        let info: ChainInfo = self.call("getblockchaininfo", json!([]))?;
        if info.chain != self.network.to_core_arg() {
            return Err(SourceError::Network);
        }
        let tip = Tip { hash: info.bestblockhash, height: info.blocks, time: info.time };
        let fault = if self.network == Network::Regtest {
            None
        } else if info.initialblockdownload {
            Some(SourceError::InitialDownload)
        } else if info.blocks < info.headers {
            Some(SourceError::MissingBlocks { blocks: info.blocks, headers: info.headers })
        } else {
            check_age(&tip, now).err()
        };
        Ok((tip, fault))
    }

    fn header(&self, height: u64, _tip: &Tip) -> Result<Option<Header>, SourceError> {
        let hash = self.block_hash(height)?;
        let header: Header = from_hex(&self.call::<String>("getblockheader", json!([hash, false]))?)?;
        if header.block_hash() == hash { Ok(Some(header)) } else { Err(ProofError::Block.into()) }
    }

    fn payments(&self, addresses: &NameAddresses, from: u64, tip: &Tip) -> Result<Vec<Payment>, SourceError> {
        // the node refuses a scan that starts above its tip
        if tip.height < from {
            return Ok(vec![]);
        }
        // the call waits for the index; without it a scan leaves out the blocks that have no filter yet
        self.call::<IgnoredAny>("getblockfilter", json!([tip.hash])).map_err(|e| match e {
            SourceError::Refused { message, .. } => SourceError::FilterIndex(message),
            e => e,
        })?;
        let descriptors = raw([&addresses.claim, &addresses.renewal]);
        let scan: BlockScan = self.scan("scanblocks", json!(["start", descriptors, from, tip.height]))?;
        if !scan.completed || scan.to_height != tip.height {
            return Err(SourceError::ScanCut);
        }
        let mut found = vec![];
        for hash in &scan.relevant_blocks {
            let (height, block) = self.block(hash)?;
            for (index, tx) in (0..).zip(&block.txdata) {
                found.extend(payments(tx, height, index, addresses));
            }
        }
        Ok(found)
    }

    fn transaction(&self, txid: &Txid) -> Result<Option<Transaction>, SourceError> {
        let Some(text) = known(self.call::<String>("getrawtransaction", json!([txid, 0])))? else {
            return Ok(None);
        };
        let tx = from_hex(&text)?;
        check_id(&tx, txid)?;
        Ok(Some(tx))
    }

    fn place(&self, txid: &Txid, _tip: &Tip) -> Result<Option<Place>, SourceError> {
        let found = known(self.call("getrawtransaction", json!([txid, 1])))?;
        // a transaction of a block that left the chain has no confirmation
        let Some(KnownTransaction { blockhash: Some(hash), confirmations: Some(1..) }) = found else {
            return Ok(None);
        };
        let (height, block) = self.block(&hash)?;
        let index = (0..).zip(&block.txdata).find(|(_, tx)| tx.compute_txid() == *txid).map(|(index, _)| index);
        Ok(Some(Place { height, index: index.ok_or(ProofError::Branch)? }))
    }

    fn unspent(&self, scripts: &[ScriptBuf], _gap: usize, tip: &Tip) -> Result<Vec<Unspent>, SourceError> {
        let scan: OutputScan = self.scan("scantxoutset", json!(["start", raw(scripts)]))?;
        if !scan.success {
            return Err(SourceError::ScanCut);
        }
        if scan.bestblock != tip.hash {
            return Err(SourceError::OtherTip);
        }
        let unspent = |o: ScannedOutput| Unspent {
            outpoint: OutPoint { txid: o.txid, vout: o.vout },
            output: TxOut { value: o.amount, script_pubkey: o.script_pub_key },
            height: o.height,
        };
        Ok(scan.unspents.into_iter().map(unspent).collect())
    }

    fn output(&self, outpoint: &OutPoint, tip: &Tip) -> Result<OutputState, SourceError> {
        let found: Option<SingleOutput> = self.call("gettxout", json!([outpoint.txid, outpoint.vout, false]))?;
        let Some(found) = found else {
            let Some(tx) = self.transaction(&outpoint.txid)? else {
                return Ok(OutputState::NotConfirmed);
            };
            if spendable(&tx, outpoint.vout).is_none() {
                return Ok(OutputState::NoOutput);
            }
            let place = self.place(&outpoint.txid, tip)?;
            return Ok(place.map_or(OutputState::NotConfirmed, |_| OutputState::Spent(None)));
        };
        if found.bestblock != tip.hash {
            return Err(SourceError::OtherTip);
        }
        let height = tip.height_of(found.confirmations)?;
        let output = TxOut { value: found.value, script_pubkey: found.script_pub_key.hex };
        Ok(OutputState::Unspent(Unspent { outpoint: *outpoint, output, height }))
    }

    fn spender(&self, outpoint: &OutPoint) -> Result<Option<Txid>, SourceError> {
        let output = json!({ "txid": outpoint.txid, "vout": outpoint.vout });
        let [spend]: [Spend; 1] = self.call("gettxspendingprevout", json!([[output]]))?;
        Ok(spend.spendingtxid.filter(|_| spend.blockhash.is_none()))
    }

    fn is_unspent(&self, outpoint: &OutPoint, waiting: bool, tip: &Tip) -> Result<bool, SourceError> {
        let found: Option<FoundOutput> = self.call("gettxout", json!([outpoint.txid, outpoint.vout, waiting]))?;
        match found {
            Some(found) if found.bestblock != tip.hash => Err(SourceError::OtherTip),
            found => Ok(found.is_some()),
        }
    }

    fn fee_rate(&self) -> Result<Option<FeeRate>, SourceError> {
        let estimate: Estimate = self.call("estimatesmartfee", json!([NEXT_BLOCK, "conservative"]))?;
        estimate.feerate.map(fee_rate).transpose()
    }

    fn broadcast(&self, tx: &Transaction) -> Result<(), SourceError> {
        let txid: Txid = self.call("sendrawtransaction", json!([serialize_hex(tx)]))?;
        Ok(check_id(tx, &txid)?)
    }
}
