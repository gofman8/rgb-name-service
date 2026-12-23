//! What the publisher reads from Bitcoin.
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use bitcoin::{Block, BlockHash, Network, OutPoint, ScriptBuf};
use rgb_names::replay::NameState;
use rgb_names::root::{ChainNet, PaidRoot, RootError};
use rgb_names::token::name_token_id;
use rgb_names_chain::{Core, Electrum, Limits, Source, SourceError, Tip};
use rgb_names_verify::{
    Held, Proof, Reason, Refusal, TokenFault, Verified, check, check_token, read_state, verify_under,
};

use crate::config::{SourceConfig, read_text};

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

/// The source of Bitcoin data. Every call can wait for the network.
pub trait Chain: Send + Sync {
    fn tip(&self, now: u64) -> Result<Tip, SourceError>;

    /// The hash of the block at this height below the tip. None if the source gives no blocks.
    fn block_hash(&self, height: u64) -> Result<Option<BlockHash>, SourceError>;

    fn block(&self, hash: &BlockHash) -> Result<Block, SourceError>;

    /// Reads the state of a name again. `consignment` gives the file that the checks accepted.
    fn read(&self, root: &PaidRoot, known: &Known, consignment: &dyn Fn() -> Option<Vec<u8>>, now: u64) -> Fate;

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

impl Chain for Remote {
    fn tip(&self, now: u64) -> Result<Tip, SourceError> {
        self.open(patient())?.source().tip(now)
    }

    fn block_hash(&self, height: u64) -> Result<Option<BlockHash>, SourceError> {
        match self.open(patient())? {
            Open::Core(core) => core.block_hash(height).map(Some),
            Open::Electrum(_) => Ok(None),
        }
    }

    fn block(&self, hash: &BlockHash) -> Result<Block, SourceError> {
        match self.open(patient())? {
            Open::Core(core) => core.block(hash).map(|(_, block)| block),
            Open::Electrum(_) => Err(SourceError::Connection("the server gives no blocks".into())),
        }
    }

    fn read(&self, root: &PaidRoot, known: &Known, consignment: &dyn Fn() -> Option<Vec<u8>>, now: u64) -> Fate {
        match self.open(patient()) {
            Ok(open) => read(open.source(), root, known, consignment, now),
            Err(e) => Fate::Unknown(e.to_string()),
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
) -> Fate {
    let reading = match read_state(source, root, &known.label, now) {
        Ok(reading) => reading,
        Err(refusal) => return Fate::Unknown(refusal.to_string()),
    };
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
            Ok(Tip { hash: BlockHash::all_zeros(), height: self.height, time: NOW })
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
        let node = Node { transactions, height: height + numbers.confirmations - 1, fault: None };
        (node, Known { label: NAME.into(), owner, output: owner })
    }

    #[test]
    fn the_state_of_a_known_name() {
        let root = roots().paid.unwrap();
        let (mut node, known) = claimed(&root);
        let nothing = || None;
        let garbage = || Some(b"no consignment".to_vec());
        let whole = |node: &Node| read(node, &root, &known, &nothing, NOW);
        let expiry = FIRST + root.numbers().commit_min + root.numbers().term_unit;
        assert_eq!(whole(&node), Fate::Held { expiry, tip: node.height });
        // the name has another owner output than the known holder
        let former = Known { owner: outpoint(60), output: outpoint(60), ..known.clone() };
        let later = Fate::Gone { why: "a later claim holds the name".into(), tip: node.height };
        assert_eq!(read(&node, &root, &former, &nothing, NOW), later);
        // the output alone does not show that the transfer counts
        let output = OutPoint { vout: 0, ..known.owner };
        let moved = Known { output, ..known.clone() };
        let Fate::Unknown(why) = read(&node, &root, &moved, &nothing, NOW) else { panic!("not unknown") };
        assert_eq!(why, "the database does not give the consignment");
        let Fate::Gone { why, .. } = read(&node, &root, &moved, &garbage, NOW) else { panic!("not gone") };
        assert!(why.starts_with("check 5"), "{why}");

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

    #[test]
    fn strangers_do_not_learn_the_server() {
        use std::io::{BufRead, BufReader, Write};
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
