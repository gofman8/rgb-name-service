//! Reads the state of a name from a source, or the reason why the state is unknown.
use std::collections::BTreeSet;

use bitcoin::Txid;
use rgb_names::address::{AddressError, NameAddresses, RootKey};
use rgb_names::commit;
use rgb_names::numbers::Numbers;
use rgb_names::replay::{Kind, NameState, Payment, Standing, fill_commit_ages, standing};

use crate::proof::ProofError;
use crate::source::{Source, SourceError, Tip, at_one_tip};

/// Why the state of a name is unknown.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unknown {
    #[error(transparent)]
    Source(#[from] SourceError),
    #[error(transparent)]
    Address(#[from] AddressError),
    #[error("the source does not give the transaction {0} that a claim spends")]
    NoParent(Txid),
    #[error("the source does not prove the height of the commit {0}")]
    NoCommitHeight(Txid),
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
    /// The server that can hide a payment. The program shows the state "on trust of" it.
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
            commit_ages(source, contract_id, numbers, label, claim, tip)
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

/// The ages of the commits that the claim spends. Only a parent with the expected value needs a proven height.
fn commit_ages(
    source: &dyn Source,
    contract_id: &[u8; 32],
    numbers: &Numbers,
    label: &str,
    claim: &Payment,
    tip: &Tip,
) -> Result<Vec<u64>, Unknown> {
    let Kind::Claim { owner: Some(owner), .. } = &claim.kind else {
        return Ok(vec![]);
    };
    let tx = source.transaction(&claim.txid)?.ok_or(SourceError::NoTransaction(claim.txid))?;
    if tx.is_coinbase() {
        return Ok(vec![]);
    }
    let value = commit::value(contract_id, label, &owner.script);
    let parents: BTreeSet<_> = tx.input.iter().map(|input| input.previous_output.txid).collect();
    let (mut ages, mut missing) = (vec![], None);
    for txid in parents {
        // the refusal of one parent does not hide a good commit of another input
        let place = match source.transaction(&txid) {
            Ok(Some(parent)) if !commit::carries(&parent, &value) => continue,
            Ok(Some(_)) => source.place(&txid, tip),
            Ok(None) | Err(SourceError::Refused { .. }) => {
                missing.get_or_insert(Unknown::NoParent(txid));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        match place {
            Ok(Some(place)) => {
                let age = claim.at.height.checked_sub(place.height).ok_or(SourceError::Proof(ProofError::Height))?;
                if numbers.is_commit_age(age) {
                    return Ok(vec![age]);
                }
                ages.push(age);
            }
            Ok(None) | Err(SourceError::Refused { .. }) => {
                missing.get_or_insert(Unknown::NoCommitHeight(txid));
            }
            Err(e) => return Err(e.into()),
        }
    }
    match missing {
        Some(missing) => Err(missing),
        None => Ok(ages),
    }
}
