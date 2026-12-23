//! What the publisher reads from Bitcoin.
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bitcoin::block::Header;
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::{Block, BlockHash, Network, OutPoint, ScriptBuf};
use rgb_names::replay::NameState;
use rgb_names::root::{ChainNet, PaidRoot, RootError};
use rgb_names::token::name_token_id;
use rgb_names_chain::electrum::script_hash;
use rgb_names_chain::source::{MAX_TIP_AGE, MAX_TIP_LEAD};
use rgb_names_chain::{Core, Electrum, Limits, Reading, Source, SourceError, Tip};
use rgb_names_verify::{
    Held, Proof, Reason, Refusal, TokenFault, Verified, check, check_token, read_state, verify_under,
};

use serde_json::{Value, json};

use crate::config::{SourceConfig, read_text};
use crate::store::hash_of;

/// So many questions go to an Electrum server at one time.
const TOGETHER: usize = 100;
/// One connection asks for so many names, because a server gets slower with each script that a connection follows.
const NAMES: usize = 1_000;

/// A name whose proof was good at an earlier tip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Known {
    pub label: String,
    /// The owner output of the claim.
    pub owner: OutPoint,
    /// The output that holds the token.
    pub output: OutPoint,
}

/// The state of a known name at a later tip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fate {
    /// The proof is still good.
    Held { expiry: u64, tip: u64 },
    /// The proof is no longer good.
    Gone { why: String, tip: u64 },
    /// The proof is not good, because a transaction that it needs is not confirmed or not deep enough. Each later block
    /// can bring it back, and no payment shows this block.
    Waits { why: String, tip: u64 },
    /// The source does not tell it.
    Unknown(String),
}

/// A proof that passed the six checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proved {
    pub owner: OutPoint,
    pub output: OutPoint,
    /// The script of `output`.
    pub script: ScriptBuf,
    pub expiry: u64,
    pub tip: (u64, BlockHash),
}

impl From<Verified> for Proved {
    fn from(verified: Verified) -> Self {
        let Verified { held, output, .. } = verified;
        let tip = (held.reading.tip.height, held.reading.tip.hash);
        let (owner, expiry) = (held.holder.owner.outpoint, held.holder.expiry);
        Proved { owner, output: output.outpoint, script: output.output.script_pubkey, expiry, tip }
    }
}

/// Why a proof does not count.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NotProved {
    /// The number of the first check that fails, and its reason.
    #[error("check {check}: {why}")]
    Refused { check: u8, why: String },
    /// This check has no result, and a later try can pass.
    #[error("check {check}: {why}")]
    Unknown { check: u8, why: String },
}

impl From<Refusal> for NotProved {
    fn from(refusal: Refusal) -> Self {
        let (check, why) = (refusal.check, refusal.reason.to_string());
        if refusal.is_unknown() { NotProved::Unknown { check, why } } else { NotProved::Refused { check, why } }
    }
}

/// The scripts of a name whose histories hold every payment to the name and every spend of its token.
pub type Scripts = [ScriptBuf; 3];

/// The source of Bitcoin data. Every call can wait for the network, but only a reading or a check of a name waits for
/// another one.
pub trait Chain: Send + Sync {
    fn tip(&self, now: u64) -> Result<Tip, SourceError>;

    /// The hash of the block at this height, which is not above the tip.
    fn block_hash(&self, height: u64) -> Result<BlockHash, SourceError>;

    /// False for a server that knows only the histories of scripts. The watch then asks for their marks.
    fn gives_blocks(&self) -> bool;

    fn block(&self, hash: &BlockHash) -> Result<Block, SourceError>;

    /// A value for each name that changes with the histories of its scripts up to this tip. None if the server refuses
    /// a history.
    fn marks(&self, tip: &Tip, names: &[Scripts]) -> Result<Vec<Option<[u8; 32]>>, SourceError>;

    /// Reads the state of a name again. `consignment` gives the file that the checks accepted. The hash is the one of
    /// the tip. It is missing if the tip changed during the reading.
    fn read(
        &self,
        root: &PaidRoot,
        known: &Known,
        consignment: &dyn Fn() -> Option<Vec<u8>>,
        now: u64,
    ) -> (Fate, Option<BlockHash>);

    /// The six checks.
    fn verify(&self, root: &PaidRoot, proof: &Proof, now: u64) -> Result<Proved, NotProved>;
}

/// The source of the configuration. It connects when it is needed, so the publisher also starts without it.
pub struct Remote {
    config: SourceConfig,
    network: Network,
    /// The connection to an Electrum server, which keeps the headers.
    electrum: Mutex<Option<Arc<Electrum>>>,
}

enum Open {
    Core(Core),
    Electrum(Arc<Electrum>),
}

impl Open {
    fn source(&self) -> &dyn Source {
        match self {
            Open::Core(core) => core,
            Open::Electrum(electrum) => electrum.as_ref(),
        }
    }
}

/// The network in the form of a source.
fn chain_network(network: ChainNet) -> Result<Network, RootError> {
    match network {
        ChainNet::BitcoinMainnet => Ok(Network::Bitcoin),
        ChainNet::BitcoinTestnet3 => Ok(Network::Testnet),
        ChainNet::BitcoinTestnet4 => Ok(Network::Testnet4),
        ChainNet::BitcoinSignet => Ok(Network::Signet),
        ChainNet::BitcoinRegtest => Ok(Network::Regtest),
        other => Err(RootError::UnknownNetwork(other)),
    }
}

fn open_core(url: &str, login_file: &Path, network: Network, limits: Limits) -> Result<Core, SourceError> {
    // the node writes a new cookie at each start
    let login = read_text(login_file);
    let login = login.map_err(|_| SourceError::Connection("the login file cannot be read".into()))?;
    let (user, password) = login.trim_end().split_once(':').unwrap_or_default();
    Ok(Core::new(url, user, password, network, limits))
}

/// Opens a source for one check, for example that of a wallet.
pub fn open_source(config: &SourceConfig, network: ChainNet) -> Result<Box<dyn Source>, SourceError> {
    let (network, limits) = (chain_network(network).map_err(|_| SourceError::Network)?, Limits::default());
    Ok(match config {
        SourceConfig::Core { url, login_file } => Box::new(open_core(url, login_file, network, limits)?),
        SourceConfig::Electrum { address, trusted } => Box::new(Electrum::connect(address, *trusted, network, limits)?),
    })
}

impl Remote {
    pub fn new(config: SourceConfig, network: ChainNet) -> Result<Self, RootError> {
        Ok(Remote { config, network: chain_network(network)?, electrum: Mutex::default() })
    }

    /// `limits` hold for the node, and for a new connection to an Electrum server.
    fn open(&self, limits: Limits) -> Result<Open, SourceError> {
        match &self.config {
            SourceConfig::Core { url, login_file } => Ok(Open::Core(open_core(url, login_file, self.network, limits)?)),
            SourceConfig::Electrum { address, trusted } => {
                let mut kept = self.electrum.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(electrum) = kept.as_ref() {
                    return Ok(Open::Electrum(electrum.clone()));
                }
                let electrum = Arc::new(Electrum::connect(address, *trusted, self.network, limits)?);
                *kept = Some(electrum.clone());
                Ok(Open::Electrum(electrum))
            }
        }
    }
}

/// The limits of the watch. Many uploads can ask the node for a scan at the same time, and the watch must get its turn.
fn patient() -> Limits {
    let limits = Limits::default();
    Limits { busy: limits.scan, ..limits }
}

impl Remote {
    /// The reason goes to strangers, so it does not name the server.
    fn without_server(&self, reason: NotProved) -> NotProved {
        match (reason, &self.config) {
            (NotProved::Unknown { check, why }, SourceConfig::Electrum { address, .. }) => {
                NotProved::Unknown { check, why: why.replace(address, "of the publisher") }
            }
            (reason, _) => reason,
        }
    }
}

/// Reads until a fixed time.
struct Timed<'a> {
    stream: &'a TcpStream,
    limit: Duration,
    end: Instant,
}

impl Read for Timed<'_> {
    fn read(&mut self, part: &mut [u8]) -> io::Result<usize> {
        let left = self.end.saturating_duration_since(Instant::now()).min(self.limit);
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(part)
    }
}

fn lost(e: io::Error) -> SourceError {
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => SourceError::TimeOut,
        _ => SourceError::Connection(e.to_string()),
    }
}

fn form(what: impl ToString) -> SourceError {
    SourceError::Form(what.to_string())
}

/// Asks an Electrum server short questions over an own connection, because a reading can hold the other one for minutes.
/// An answer is None if the server refuses the question. The answers only say which names to read again, so nothing
/// checks them here.
fn ask(address: &str, questions: &[(&str, Value)]) -> Result<Vec<Option<Value>>, SourceError> {
    let limits = Limits::default();
    let mut stream = Err(ErrorKind::NotFound.into());
    for address in address.strip_prefix("tcp://").unwrap_or(address).to_socket_addrs().map_err(lost)? {
        stream = stream.or_else(|_| TcpStream::connect_timeout(&address, limits.call));
    }
    let stream = stream.map_err(lost)?;
    stream.set_nodelay(true).and_then(|()| stream.set_write_timeout(Some(limits.call))).map_err(lost)?;
    let timed = Timed { stream: &stream, limit: limits.call, end: Instant::now() + limits.read };
    let mut lines = BufReader::new(timed.take(0));
    let version = [("server.version", json!(["", ["1.4", "1.4"]]))];
    let mut answers = vec![];
    for part in [&version[..]].into_iter().chain(questions.chunks(TOGETHER)) {
        let line = |(id, (method, params)): (usize, &(&str, Value))| {
            format!("{}\n", json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
        };
        let text: String = part.iter().enumerate().map(line).collect();
        (&stream).write_all(text.as_bytes()).map_err(lost)?;
        lines.get_mut().set_limit(limits.answer as u64);
        let mut found = vec![None; part.len()];
        while found.contains(&None) {
            let mut line = String::new();
            if lines.read_line(&mut line).map_err(lost)? == 0 {
                return Err(SourceError::Cut);
            }
            let mut answer: Value = serde_json::from_str(&line).map_err(form)?;
            // a notification has no ID
            let id = answer["id"].as_u64().and_then(|id| usize::try_from(id).ok());
            if let Some(place) = id.and_then(|id| found.get_mut(id)) {
                *place = Some(answer["error"].is_null().then(|| answer["result"].take()));
            }
        }
        answers.extend(found.into_iter().flatten());
    }
    let mut answers = answers.into_iter();
    answers.next().flatten().ok_or_else(|| form("the server refuses the version of the protocol"))?;
    Ok(answers.collect())
}

const TIP: &str = "blockchain.headers.subscribe";

fn tip_of(answer: Option<&Option<Value>>) -> Result<Tip, SourceError> {
    let answer = answer.and_then(Option::as_ref).ok_or_else(|| form("no tip"))?;
    let (height, header) = (answer["height"].as_u64(), answer["hex"].as_str().unwrap_or_default());
    let header: Header = deserialize_hex(header).map_err(form)?;
    Ok(Tip { hash: header.block_hash(), height: height.ok_or_else(|| form("no height"))?, time: header.time.into() })
}

/// The same limits as for the tip of a reading.
fn check_age(tip: &Tip, now: u64) -> Result<(), SourceError> {
    match (now.saturating_sub(tip.time), tip.time.saturating_sub(now)) {
        (age, _) if age > MAX_TIP_AGE => Err(SourceError::OldTip(age)),
        (_, lead) if lead > MAX_TIP_LEAD => Err(SourceError::FutureTip(lead)),
        _ => Ok(()),
    }
}

/// The questions for the statuses of the scripts stand between two for the tip.
fn marks(address: &str, tip: &Tip, names: &[Scripts]) -> Result<Vec<Option<[u8; 32]>>, SourceError> {
    let statuses =
        names.iter().flatten().map(|script| ("blockchain.scripthash.subscribe", json!([script_hash(script)])));
    let questions: Vec<_> = [(TIP, json!([]))].into_iter().chain(statuses).chain([(TIP, json!([]))]).collect();
    let answers = ask(address, &questions)?;
    for answer in [answers.first(), answers.last()] {
        if tip_of(answer)?.hash != tip.hash {
            return Err(SourceError::NewBlocks);
        }
    }
    let statuses = answers.get(1..answers.len().saturating_sub(1)).unwrap_or_default();
    let mark = |statuses: &[Option<Value>]| {
        let whole = statuses.iter().cloned().collect::<Option<Vec<_>>>();
        whole.map(|whole| hash_of(Value::Array(whole).to_string().as_bytes()))
    };
    Ok(statuses.chunks(3).map(mark).collect())
}

impl Chain for Remote {
    fn tip(&self, now: u64) -> Result<Tip, SourceError> {
        let SourceConfig::Electrum { address, .. } = &self.config else {
            return self.open(patient())?.source().tip(now);
        };
        let tip = tip_of(ask(address, &[(TIP, json!([]))])?.first())?;
        // regtest makes no blocks for hours
        if self.network != Network::Regtest {
            check_age(&tip, now)?;
        }
        Ok(tip)
    }

    fn block_hash(&self, height: u64) -> Result<BlockHash, SourceError> {
        let address = match &self.config {
            SourceConfig::Core { url, login_file } => {
                return open_core(url, login_file, self.network, patient())?.block_hash(height);
            }
            SourceConfig::Electrum { address, .. } => address,
        };
        let answers = ask(address, &[("blockchain.block.header", json!([height]))])?;
        let header = answers.first().and_then(Option::as_ref).and_then(Value::as_str).ok_or(SourceError::Cut)?;
        Ok(deserialize_hex::<Header>(header).map_err(form)?.block_hash())
    }

    fn gives_blocks(&self) -> bool {
        matches!(self.config, SourceConfig::Core { .. })
    }

    fn block(&self, hash: &BlockHash) -> Result<Block, SourceError> {
        match self.open(patient())? {
            Open::Core(core) => core.block(hash).map(|(_, block)| block),
            Open::Electrum(_) => Err(SourceError::Connection("the server gives no blocks".into())),
        }
    }

    fn marks(&self, tip: &Tip, names: &[Scripts]) -> Result<Vec<Option<[u8; 32]>>, SourceError> {
        match &self.config {
            SourceConfig::Electrum { address, .. } => {
                let parts = names.chunks(NAMES).map(|part| marks(address, tip, part));
                Ok(parts.collect::<Result<Vec<_>, _>>()?.concat())
            }
            SourceConfig::Core { .. } => Ok(vec![None; names.len()]),
        }
    }

    fn read(
        &self,
        root: &PaidRoot,
        known: &Known,
        consignment: &dyn Fn() -> Option<Vec<u8>>,
        now: u64,
    ) -> (Fate, Option<BlockHash>) {
        match self.open(patient()) {
            Ok(open) => read(open.source(), root, known, consignment, now),
            Err(e) => (Fate::Unknown(e.to_string()), None),
        }
    }

    fn verify(&self, root: &PaidRoot, proof: &Proof, now: u64) -> Result<Proved, NotProved> {
        // the first check that reads the chain
        let closed = |e: SourceError| NotProved::Unknown { check: check::PAYMENTS, why: e.to_string() };
        let open = self.open(Limits::default()).map_err(|e| self.without_server(closed(e)))?;
        let verified = verify_under(open.source(), root, proof, now);
        Ok(verified.map_err(|refusal| self.without_server(refusal.into()))?.into())
    }
}

fn read(
    source: &dyn Source,
    root: &PaidRoot,
    known: &Known,
    consignment: &dyn Fn() -> Option<Vec<u8>>,
    now: u64,
) -> (Fate, Option<BlockHash>) {
    let reading = match read_state(source, root, &known.label, now) {
        Ok(reading) => reading,
        Err(refusal) => return (Fate::Unknown(refusal.to_string()), None),
    };
    let hash = reading.tip.hash;
    let fate = fate(source, root, known, reading, consignment, now);
    // the state of the output can come from a later block, which can leave the chain before the watch sees it
    let same = source.tip(now).is_ok_and(|after| after.hash == hash);
    (fate, same.then_some(hash))
}

fn fate(
    source: &dyn Source,
    root: &PaidRoot,
    known: &Known,
    reading: Reading,
    consignment: &dyn Fn() -> Option<Vec<u8>>,
    now: u64,
) -> Fate {
    let tip = reading.tip;
    let holder = match (reading.standing.state, &reading.standing.settled.state.holder) {
        (NameState::Held, Some(holder)) if holder.owner.outpoint == known.owner => holder.clone(),
        (NameState::Held, _) => return Fate::Gone { why: "a later claim holds the name".into(), tip: tip.height },
        (state, _) => return Fate::Gone { why: Reason::NotHeld(state).to_string(), tip: tip.height },
    };
    let (expiry, tip) = (holder.expiry, tip.height);
    if known.output == known.owner {
        match source.unspent_output(&known.output, &reading.tip) {
            // the reading has counted the claim, and a token that never moved needs no other transaction
            Ok(Some(_)) => return Fate::Held { expiry, tip },
            // the check of the token says why the output does not count
            Ok(None) => {}
            Err(e) => return Fate::Unknown(e.to_string()),
        }
    }
    let Ok(token) = name_token_id(root, &known.label, known.owner) else {
        return Fate::Unknown("the ID of the name token cannot be computed".into());
    };
    let Some(consignment) = consignment() else {
        return Fate::Unknown("the database does not give the consignment".into());
    };
    // The token can have moved to an output that is older than the transfer. So the state of the output does not show
    // that the transfer is still in the chain.
    match check_token(source, root, &known.label, &Held { reading, holder, token }, &consignment, now) {
        Ok(_) => Fate::Held { expiry, tip },
        Err(refusal) if refusal.is_unknown() => Fate::Unknown(refusal.to_string()),
        Err(refusal) if waits(&refusal.reason) => Fate::Waits { why: refusal.to_string(), tip },
        Err(refusal) => Fate::Gone { why: refusal.to_string(), tip },
    }
}

/// True if only a transaction or its depth is missing.
fn waits(reason: &Reason) -> bool {
    use TokenFault::{NoOutput, NotConfirmed, Shallow};
    matches!(reason, Reason::Token(NotConfirmed(_) | Shallow { .. } | NoOutput(_)))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use bitcoin::consensus::encode::serialize_hex;
    use bitcoin::hashes::Hash;
    use bitcoin::{Amount, FeeRate, Transaction, TxOut, Txid};
    use rgb_names::address::NameAddresses;
    use rgb_names::commit;
    use rgb_names::replay::{self, Payment};
    use rgb_names_chain::{OutputState, Place, Unspent};

    use super::*;
    use crate::test_parts::{FIRST, Holder, NOW, outpoint, roots, spend};

    const NAME: &str = "alice";

    /// A node that knows only the transactions of one name, with their heights.
    struct Node {
        transactions: Vec<(u64, Transaction)>,
        height: u64,
        /// The answer to every question for an output.
        fault: Option<SourceError>,
        /// A question for an output shows a block that came after the reading of the payments.
        moves: bool,
        moved: AtomicBool,
    }

    impl Node {
        fn find(&self, txid: &Txid) -> Option<&(u64, Transaction)> {
            self.transactions.iter().find(|(_, tx)| tx.compute_txid() == *txid)
        }
    }

    impl Source for Node {
        fn network(&self) -> Network {
            Network::Regtest
        }

        fn server(&self) -> Option<&str> {
            None
        }

        fn is_trusted(&self) -> bool {
            true
        }

        fn tip(&self, _: u64) -> Result<Tip, SourceError> {
            let hash = BlockHash::from_byte_array([self.moved.load(Ordering::Relaxed).into(); 32]);
            Ok(Tip { hash, height: self.height, time: NOW })
        }

        fn payments(&self, addresses: &NameAddresses, _: u64, _: &Tip) -> Result<Vec<Payment>, SourceError> {
            let payments = |(height, tx): &(u64, Transaction)| replay::payments(tx, *height, 1, addresses);
            Ok(self.transactions.iter().flat_map(payments).collect())
        }

        fn transaction(&self, txid: &Txid) -> Result<Option<Transaction>, SourceError> {
            Ok(self.find(txid).map(|(_, tx)| tx.clone()))
        }

        fn place(&self, txid: &Txid, _: &Tip) -> Result<Option<Place>, SourceError> {
            Ok(self.find(txid).map(|(height, _)| Place { height: *height, index: 1 }))
        }

        fn output(&self, outpoint: &OutPoint, _: &Tip) -> Result<OutputState, SourceError> {
            self.moved.store(self.moves, Ordering::Relaxed);
            if let Some(fault) = &self.fault {
                return Err(fault.clone());
            }
            let spends = |(_, tx): &(u64, Transaction)| tx.input.iter().any(|input| input.previous_output == *outpoint);
            Ok(match self.find(&outpoint.txid) {
                None => OutputState::NotConfirmed,
                Some(_) if self.transactions.iter().any(spends) => OutputState::Spent(None),
                Some((height, tx)) => {
                    let output = tx.output[outpoint.vout as usize].clone();
                    OutputState::Unspent(Unspent { outpoint: *outpoint, output, height: *height })
                }
            })
        }

        fn unspent(&self, _: &[ScriptBuf], _: usize, _: &Tip) -> Result<Vec<Unspent>, SourceError> {
            unreachable!("a reading does not ask for scripts")
        }

        fn spender(&self, _: &OutPoint) -> Result<Option<Txid>, SourceError> {
            unreachable!("a reading does not ask for the mempool")
        }

        fn fee_rate(&self) -> Result<Option<FeeRate>, SourceError> {
            unreachable!("a reading does not ask for a fee")
        }

        fn broadcast(&self, _: &Transaction) -> Result<(), SourceError> {
            unreachable!("a reading sends nothing")
        }
    }

    /// A name with a claim that counts. Its token never moved.
    fn claimed(root: &PaidRoot) -> (Node, Known) {
        let (numbers, holder) = (root.numbers(), Holder::paid(NAME, 2).script);
        let value = commit::value(&root.contract_id(), NAME, &holder);
        let commit = spend(outpoint(50), commit::script(&value));
        let addresses = NameAddresses::new(root.key(), &root.contract_id(), NAME).unwrap();
        let mut claim = spend(OutPoint::new(commit.compute_txid(), 0), addresses.claim);
        claim.output[0].value = Amount::from_sat(numbers.price(NAME));
        claim.output.push(TxOut { value: Amount::from_sat(1_000), script_pubkey: holder });
        let height = FIRST + numbers.commit_min;
        let owner = OutPoint::new(claim.compute_txid(), 1);
        let transactions = vec![(FIRST, commit), (height, claim)];
        let node = Node {
            transactions,
            height: height + numbers.confirmations - 1,
            fault: None,
            moves: false,
            moved: false.into(),
        };
        (node, Known { label: NAME.into(), owner, output: owner })
    }

    #[test]
    fn the_state_of_a_known_name() {
        let root = roots().paid.unwrap();
        let (mut node, known) = claimed(&root);
        let nothing = || None;
        let garbage = || Some(b"no consignment".to_vec());
        let whole = |node: &Node| read(node, &root, &known, &nothing, NOW).0;
        let expiry = FIRST + root.numbers().commit_min + root.numbers().term_unit;
        assert_eq!(whole(&node), Fate::Held { expiry, tip: node.height });
        // the name has another owner output than the known holder
        let former = Known { owner: outpoint(60), output: outpoint(60), ..known.clone() };
        let later = Fate::Gone { why: "a later claim holds the name".into(), tip: node.height };
        assert_eq!(read(&node, &root, &former, &nothing, NOW).0, later);
        // the output alone does not show that the transfer counts
        let output = OutPoint { vout: 0, ..known.owner };
        let moved = Known { output, ..known.clone() };
        let Fate::Unknown(why) = read(&node, &root, &moved, &nothing, NOW).0 else { panic!("not unknown") };
        assert_eq!(why, "the database does not give the consignment");
        let Fate::Gone { why, .. } = read(&node, &root, &moved, &garbage, NOW).0 else { panic!("not gone") };
        assert!(why.starts_with("check 5"), "{why}");

        // a result of two tips has no block to which it belongs
        let block = |node: &Node| read(node, &root, &known, &nothing, NOW).1;
        assert_eq!(block(&node), Some(BlockHash::all_zeros()));
        node.moves = true;
        assert_eq!(block(&node), None);
        (node.moves, node.moved) = (false, false.into());

        node.fault = Some(SourceError::TimeOut);
        assert_eq!(whole(&node), Fate::Unknown(SourceError::TimeOut.to_string()));
        node.fault = None;
        node.height = expiry + 1;
        let grace = Reason::NotHeld(NameState::Grace).to_string();
        assert_eq!(whole(&node), Fate::Gone { why: grace, tip: expiry + 1 });
    }

    #[test]
    fn a_missing_transaction_can_come_back() {
        let txid = Txid::all_zeros();
        let shallow = TokenFault::Shallow { txid, confirmations: 1, depth: 2 };
        for fault in [TokenFault::NotConfirmed(txid), shallow, TokenFault::NoOutput(outpoint(2))] {
            assert!(waits(&Reason::Token(fault)));
        }
        for fault in [TokenFault::Spent(outpoint(2)), TokenFault::Hidden, TokenFault::Invalid(String::new())] {
            assert!(!waits(&Reason::Token(fault)));
        }
    }

    /// A server with this tip that gives 1 as the status of every script. It refuses the script of `refuses`, and its
    /// second answer for the tip in a connection is `later`. It sends its answers in the reverse order, and it closes a
    /// connection that asks for too many scripts.
    fn electrum(tip: Header, later: Header, refuses: ScriptBuf) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let tip_of = |header: &Header| json!({ "height": 7, "hex": serialize_hex(header) });
        let (tip, later, refused) = (tip_of(&tip), tip_of(&later), script_hash(&refuses));
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let (mut lines, mut tips, mut scripts) = (BufReader::new(stream.try_clone().unwrap()), 0, 0);
                while scripts <= 3 * NAMES {
                    let mut line = String::new();
                    if lines.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let mut asked: Vec<Value> = vec![serde_json::from_str(&line).unwrap()];
                    // everything that came in one message
                    while !lines.buffer().is_empty() {
                        line.clear();
                        lines.read_line(&mut line).unwrap();
                        asked.push(serde_json::from_str(&line).unwrap());
                    }
                    let mut answers = vec![json!({ "method": TIP, "params": [later] })];
                    for request in asked {
                        let result = match request["method"].as_str().unwrap() {
                            TIP => {
                                tips += 1;
                                if tips == 1 { tip.clone() } else { later.clone() }
                            }
                            "blockchain.block.header" => tip["hex"].clone(),
                            _ => {
                                scripts += 1;
                                json!(1)
                            }
                        };
                        let error = (request["params"][0] == refused).then(|| json!({ "code": 1, "message": "long" }));
                        answers.push(json!({ "id": request["id"], "result": result, "error": error }));
                    }
                    let text: String = answers.iter().rev().map(|answer| format!("{answer}\n")).collect();
                    stream.write_all(text.as_bytes()).unwrap();
                }
            }
        });
        address
    }

    #[test]
    fn many_questions_go_to_an_electrum_server_at_one_time() {
        let header = |time| Header {
            version: bitcoin::block::Version::ONE,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: bitcoin::TxMerkleNode::all_zeros(),
            time,
            bits: bitcoin::CompactTarget::from_consensus(0),
            nonce: 0,
        };
        let script = |byte: u8| ScriptBuf::from_bytes(vec![byte]);
        let remote = |address| {
            let config = SourceConfig::Electrum { address, trusted: true };
            Remote::new(config, ChainNet::BitcoinRegtest).unwrap()
        };
        let (first, later) = (header(1), header(2));
        let server = remote(electrum(first, first, script(1)));
        assert!(!server.gives_blocks());
        let tip = server.tip(NOW).unwrap();
        assert_eq!((tip.height, tip.hash, tip.time), (7, first.block_hash(), 1));
        assert_eq!(server.block_hash(7).unwrap(), first.block_hash());
        // more names than one connection takes, and the server refuses a script of the last one
        let mut names = vec![[script(2), script(3), script(4)]; 2 * NAMES + 1];
        names[2 * NAMES][2] = script(1);
        let marks = server.marks(&tip, &names).unwrap();
        assert_eq!((marks.len(), marks.iter().position(Option::is_none)), (names.len(), Some(2 * NAMES)));
        assert_eq!(server.marks(&tip, &[]), Ok(vec![]));
        // a block arrives between the first and the last question
        let server = remote(electrum(first, later, script(1)));
        assert_eq!(server.marks(&tip, &names), Err(SourceError::NewBlocks));
        // the connection ends, and nobody listens
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = remote(listener.local_addr().unwrap().to_string());
        std::thread::spawn(move || drop(listener.accept()));
        assert!(matches!(server.tip(NOW), Err(SourceError::Cut | SourceError::Connection(_))));
        assert!(matches!(server.tip(NOW), Err(SourceError::Connection(_))));
    }

    #[test]
    fn a_tip_has_a_limit_for_its_age() {
        let check = |time| check_age(&Tip { hash: BlockHash::all_zeros(), height: 7, time }, NOW);
        for time in [NOW - MAX_TIP_AGE, NOW, NOW + MAX_TIP_LEAD] {
            assert_eq!(check(time), Ok(()));
        }
        assert_eq!(check(NOW - MAX_TIP_AGE - 1), Err(SourceError::OldTip(MAX_TIP_AGE + 1)));
        assert_eq!(check(NOW + MAX_TIP_LEAD + 1), Err(SourceError::FutureTip(MAX_TIP_LEAD + 1)));
    }

    #[test]
    fn strangers_do_not_learn_the_server() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let message = format!("{address} is busy");
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut line = String::new();
                BufReader::new(stream.try_clone().unwrap()).read_line(&mut line).unwrap();
                let id = serde_json::from_str::<serde_json::Value>(&line).unwrap()["id"].clone();
                let answer = serde_json::json!({ "id": id, "error": { "code": 1, "message": message } });
                writeln!(stream, "{answer}").unwrap();
            }
        });
        let config = SourceConfig::Electrum { address, trusted: true };
        let remote = Remote::new(config, ChainNet::BitcoinRegtest).unwrap();
        let result = remote.verify(&roots().paid.unwrap(), &Holder::paid(NAME, 2).proof(&[]), NOW);
        let why = "the source answers with the error 1: of the publisher is busy".into();
        assert_eq!(result, Err(NotProved::Unknown { check: check::PAYMENTS, why }));
    }
}
