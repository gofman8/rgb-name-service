//! Reads the state of a name from a source, or the reason why the state is unknown.
use bitcoin::Txid;
use rgb_names::address::{AddressError, NameAddresses, RootKey};
use rgb_names::commit;
use rgb_names::numbers::Numbers;
use rgb_names::replay::{NameState, Payment, Standing, fill_commit_ages, standing};

use crate::source::{Source, SourceError, Tip, at_one_tip};

/// Why the state of a name is unknown.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unknown {
    #[error(transparent)]
    Source(#[from] SourceError),
    #[error(transparent)]
    Address(#[from] AddressError),
    #[error(transparent)]
    Commit(#[from] commit::Missing),
    #[error("the name looks free, but the user does not trust the server {0}")]
    Untrusted(String),
}

/// The state of a name at one chain tip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reading {
    pub tip: Tip,
    /// Every confirmed payment from the start height on, in the order of the chain.
    pub payments: Vec<Payment>,
    pub standing: Standing,
    /// The server that the state rests on, for the words "on trust of". It can hide a payment, and outside of regtest
    /// also invent one.
    pub on_trust_of: Option<String>,
}

/// Reads the history of the two addresses and replays it. `now` is the clock in Unix seconds.
pub fn read_name(
    source: &dyn Source,
    root: &RootKey,
    contract_id: &[u8; 32],
    numbers: &Numbers,
    label: &str,
    now: u64,
) -> Result<Reading, Unknown> {
    let addresses = NameAddresses::new(root, contract_id, label)?;
    let (tip, payments) = at_one_tip(source, now, |tip| {
        let mut payments = source.payments(&addresses, numbers.start_height, tip)?;
        fill_commit_ages(numbers, label, &mut payments, |claim| {
            let height = |txid: &Txid| Ok(given(source.place(txid, tip))?.map(|place| place.height));
            commit::ages(contract_id, numbers, label, claim, |txid| given(source.transaction(txid)), height)
        })?;
        Ok::<_, Unknown>(payments)
    })?;
    let standing = standing(numbers, label, &payments, tip.height);
    let on_trust_of = source.server().map(str::to_owned);
    if standing.state == NameState::Free && !source.is_trusted() {
        return Err(Unknown::Untrusted(on_trust_of.unwrap_or_default()));
    }
    Ok(Reading { tip, payments, standing, on_trust_of })
}

/// None if the source refuses the answer, so that the refusal for one parent does not hide the commit of another input.
fn given<T>(answer: Result<Option<T>, SourceError>) -> Result<Option<T>, Unknown> {
    match answer {
        Err(SourceError::Refused { .. }) => Ok(None),
        answer => Ok(answer?),
    }
}
