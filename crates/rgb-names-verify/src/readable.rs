//! The six checks of a readable name: the root, the label, the log, the answer of the log, the token and the record.
use rgb_names::audit_log::Id;
use rgb_names::label::{self, MAX_LABEL};
use rgb_names::root::RootError;
use rgb_names::select::{Context, Selected};
use rgb_names::token::token_genesis;
use rgb_names_chain::chain::{ChainAt, at_newest_block};
use rgb_names_chain::{Source, SourceError, Tip, Unspent};
use rgbstd::{ChainNet, ContractId, Operation};

use crate::history::check_network;
use crate::holder::{self, token_output};
use crate::logs::{self, Copy, Held, Known, ReadError, Says};
use crate::{Proof, Reason, Refusal, check, record};

/// The root that the user names, and the logs that the program has of it.
#[derive(Clone, Copy, Debug)]
pub struct Logs<'a> {
    pub network: ChainNet,
    /// The root ID.
    pub root: ContractId,
    /// The hash of the rule set that the root has to name.
    pub rule_set: &'a Id,
    pub copy: &'a Copy,
    pub known: &'a Known,
}

/// The holder of a readable name at one newest block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holder {
    /// The unspent output that has the token. Its owner holds the name.
    pub output: Unspent,
    pub token: ContractId,
    /// The sale and the end of the term.
    pub held: Held,
    /// No later link can take back this term.
    pub is_final: bool,
    pub newest: Tip,
    /// The server that can hide a spend or a newer block. None if the source is an own node.
    pub on_trust_of: Option<String>,
}

/// A readable name that passed the six checks.
#[derive(Clone, Debug)]
pub struct Verified {
    pub holder: Holder,
    pub selected: Selected,
}

/// Runs the six checks. `now` is the clock in Unix seconds.
pub fn verify(source: &dyn Source, logs: &Logs, proof: &Proof, now: u64) -> Result<Verified, Refusal> {
    let holder = holder(source, logs, proof, now)?;
    let Unspent { outpoint, output, .. } = &holder.output;
    let root = logs.root.to_byte_array();
    let context = Context::readable(root, logs.network, &proof.name, *outpoint, output.script_pubkey.clone());
    let selected = record::select(&context, &proof.texts, now).map_err(|e| e.by(source))?;
    Ok(Verified { holder, selected })
}

/// Runs the checks 1 to 5, which do not look at the texts of the proof.
pub fn holder(source: &dyn Source, logs: &Logs, proof: &Proof, now: u64) -> Result<Holder, Refusal> {
    check_root(logs, proof.root).map_err(|e| Refusal::new(check::ROOT, e))?;
    // without the log of the root the numbers of its rules are not known
    let rules = logs.copy.logs.get(&logs.root).map(|log| log.rules());
    let (min, max) = rules.map_or((1, MAX_LABEL as u8), |rules| (rules.smallest_label, rules.largest_label));
    label::check(&proof.name, min, max).map_err(|e| Refusal::new(check::LABEL, e))?;
    let holder = check_network(source, logs.network)
        .map_err(Refusal::from)
        .and_then(|()| at_newest_block(source, now, |chain| holder_at(source, chain, logs, proof)));
    holder.map_err(|e| e.by(source))
}

/// The history of a token with the block proof that the source shows for each transaction. With these proofs a verifier
/// needs no index of the transactions.
pub fn prove(source: &dyn Source, consignment: &[u8], now: u64) -> Result<Vec<u8>, Refusal> {
    holder::prove(source, consignment, now).map_err(|e| Refusal::new(check::TOKEN, e).by(source))
}

fn check_root(logs: &Logs, found: [u8; 32]) -> Result<(), RootError> {
    let expected = logs.root.to_byte_array();
    if found != expected {
        return Err(RootError::ContractId { found, expected });
    }
    // a missing log is a fault of check 3
    let Some(log) = logs.copy.logs.get(&logs.root) else { return Ok(()) };
    if log.network() != logs.network {
        return Err(RootError::OtherNetwork { found: log.network(), expected: logs.network });
    }
    let (found, expected) = (log.rules().rule_set, *logs.rule_set);
    if found != expected {
        return Err(RootError::RuleSet { found, expected });
    }
    if log.is_first() { Ok(()) } else { Err(RootError::NextLog(log.name().into())) }
}

fn holder_at(source: &dyn Source, chain: &ChainAt, logs: &Logs, proof: &Proof) -> Result<Holder, Refusal> {
    if let Some(fault) = chain.fault() {
        return Err(fault.clone().into());
    }
    let Logs { network, root, rule_set, copy, known } = *logs;
    let label = proof.name.as_bytes();
    let names = logs::read(network, root, rule_set, copy, Some(label), known, chain).map_err(|e| match e {
        ReadError::NoRoot => Refusal::new(check::LOG, Reason::NoLog),
        ReadError::Source(e) => e.into(),
    })?;
    let held = match names.says(label) {
        Says::Held(held) => held,
        says => return Err(Refusal::new(check::HELD, Reason::Log(says.into()))),
    };
    let in_token = |reason: Reason| Refusal::new(check::TOKEN, reason);
    let genesis = token_genesis(&root.to_byte_array(), network, &proof.name, &held.first);
    let genesis = genesis.map_err(|e| in_token(e.into()))?;
    let depth = names.depth.into();
    let output = token_output(source, chain, &genesis, held.first.first_coin, proof.consignment.as_deref(), depth);
    Ok(Holder {
        output: output.map_err(in_token)?,
        token: genesis.contract_id(),
        held,
        is_final: names.is_final(label),
        newest: *chain.newest(),
        on_trust_of: source.server().map(str::to_owned),
    })
}

/// The first question to the source belongs to the log.
impl From<SourceError> for Refusal {
    fn from(e: SourceError) -> Self {
        Refusal::new(check::LOG, e)
    }
}
