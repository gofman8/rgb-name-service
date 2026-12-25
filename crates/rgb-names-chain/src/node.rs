//! Bitcoin Core as the source. The node checks the chain itself, so its user trusts it.
use std::io::BufReader;

use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::block::Header;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Amount, Block, BlockHash, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use rgbcore::validation::SpvProof;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::answer::{Answer, Limited, Question, from_hex, io_error, json_error, known, printable};
use crate::proof::{ProofError, block_proof, check_block, check_id};
use crate::source::{Limits, OutputState, Source, SourceError, Tip, Unspent, check_age, counted, fee_rate, spendable};

const NEXT_BLOCK: u32 = 1;

/// A node. [`Source::newest`], [`Source::header`] and [`Source::is_unspent`] need no index and no block, so the node may
/// prune. The questions for transactions need `-txindex`.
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
        let request = self.agent.post(&self.url).timeout(self.limits.call).set("Authorization", &self.login);
        let question = Question { jsonrpc: "1.0", id: 1, method, params: &params };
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

    fn transaction(&self, txid: &Txid) -> Result<Option<Transaction>, SourceError> {
        let Some(text) = known(self.call::<String>("getrawtransaction", json!([txid, 0])))? else {
            return Ok(None);
        };
        let tx = from_hex(&text)?;
        check_id(&tx, txid)?;
        Ok(Some(tx))
    }

    fn block_proof(&self, txid: &Txid, _tip: &Tip) -> Result<Option<SpvProof>, SourceError> {
        let found = known(self.call("getrawtransaction", json!([txid, 1])))?;
        // a transaction of a block that left the chain has no confirmation
        let Some(KnownTransaction { blockhash: Some(hash), confirmations: Some(1..) }) = found else {
            return Ok(None);
        };
        let (height, block) = self.block(&hash)?;
        let height = height.try_into().map_err(|_| ProofError::Height)?;
        let ids: Vec<_> = block.txdata.iter().map(Transaction::compute_txid).collect();
        Ok(Some(block_proof(height, &ids, txid).ok_or(ProofError::Branch)?))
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
            let height = self.height(&outpoint.txid, tip)?;
            return Ok(height.map_or(OutputState::NotConfirmed, |_| OutputState::Spent(None)));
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
