//! The checks 2 to 4: the label, the payments and the replay.
use bitcoin::Network;
use rgb_lib::BitcoinNetwork;
use rgb_names::replay::{Holder, NameState};
use rgb_names::root::{ChainNet, PaidRoot};
use rgb_names::token::name_token_id;
use rgb_names_chain::{Reading, Source, SourceError, Unknown};

use crate::{Reason, Refusal, check};

/// A name in the state `held` at one chain tip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    pub reading: Reading,
    /// The owner output of the last claim and the expiry height. The token can have moved to another output.
    pub holder: Holder,
    /// The contract ID of the name token.
    pub token: [u8; 32],
}

/// The chain of another network says nothing about a name of this root.
pub(crate) fn check_network(source: &dyn Source, root: ChainNet) -> Result<(), SourceError> {
    let network = BitcoinNetwork::try_from(root).map(Network::from);
    if network.is_ok_and(|network| network == source.network()) { Ok(()) } else { Err(SourceError::Network) }
}

/// The state of a name whose label the root accepts.
pub fn read_name(source: &dyn Source, root: &PaidRoot, label: &str, now: u64) -> Result<Reading, Unknown> {
    check_network(source, root.network())?;
    rgb_names_chain::read_name(source, root.key(), &root.contract_id(), root.numbers(), label, now)
}

/// The state of a name, whatever it is: the checks 2 and 3.
pub fn read_state(source: &dyn Source, root: &PaidRoot, label: &str, now: u64) -> Result<Reading, Refusal> {
    root.check_label(label).map_err(|e| Refusal::new(check::LABEL, e))?;
    read_name(source, root, label, now).map_err(|e| match e {
        // the payments pass, and the state that follows from them does not count
        Unknown::Untrusted(_) => Refusal::new(check::REPLAY, e).by(source),
        _ => Refusal::new(check::PAYMENTS, e).by(source),
    })
}

/// The checks 2 to 4.
pub fn check_name(source: &dyn Source, root: &PaidRoot, label: &str, now: u64) -> Result<Held, Refusal> {
    let reading = read_state(source, root, label, now)?;
    let standing = &reading.standing;
    let holder = match (standing.state, &standing.settled.state.holder) {
        (NameState::Held, Some(holder)) => holder.clone(),
        (state, _) => return Err(Refusal::new(check::REPLAY, Reason::NotHeld(state)).by(source)),
    };
    let token = name_token_id(root, label, holder.owner.outpoint);
    let token = token.map_err(|e| Refusal::new(check::TOKEN, e).by(source))?;
    Ok(Held { reading, holder, token })
}
