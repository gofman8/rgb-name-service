//! What the publisher reads from Bitcoin.
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use bitcoin::{Block, BlockHash, Network, OutPoint, ScriptBuf};
use rgb_names::replay::NameState;
use rgb_names::root::{ChainNet, PaidRoot, RootError};
use rgb_names::token::name_token_id;
use rgb_names_chain::{Core, Electrum, Limits, Source, SourceError, Tip};
use rgb_names_verify::{Held, Proof, Reason, Refusal, Verified, check, check_token, read_state, verify_under};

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
        let verified = verify_under(self.open(Limits::default()).map_err(closed)?.source(), root, proof, now);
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
    let expiry = holder.expiry;
    // every transaction of the consignment is an ancestor of this output, so its depth is enough for all of them
    let deepest = tip.height.saturating_add(1).saturating_sub(root.numbers().confirmations);
    match source.unspent_output(&known.output, &tip) {
        Ok(Some(output)) if output.height <= deepest => Fate::Held { expiry, tip: tip.height },
        // the check of the token says why the output does not count
        Ok(_) => {
            let Ok(token) = name_token_id(root, &known.label, known.owner) else {
                return Fate::Unknown("the ID of the name token cannot be computed".into());
            };
            let (held, consignment) = (Held { reading, holder, token }, consignment().unwrap_or_default());
            match check_token(source, root, &known.label, &held, &consignment, now) {
                Ok(_) => Fate::Held { expiry, tip: tip.height },
                Err(refusal) if refusal.is_unknown() => Fate::Unknown(refusal.to_string()),
                Err(refusal) => Fate::Gone { why: refusal.to_string(), tip: tip.height },
            }
        }
        Err(e) => Fate::Unknown(e.to_string()),
    }
}
