//! Check 5: the output that has the token of a sale now.
use std::cell::RefCell;
use std::collections::HashMap;

use bitcoin::{OutPoint, Transaction, Txid};
use rgb_names::audit_log::file;
use rgb_names_chain::chain::ChainAt;
use rgb_names_chain::proof::BlockProof;
use rgb_names_chain::{OutputState, Source, SourceError, Unspent, at_one_tip};
use rgbstd::containers::{SpvProof, UniversalFile};
use rgbstd::{Genesis, Operation};

use crate::history::{History, Witnesses, left_out, load};
use crate::{Reason, TokenFault};

/// The transactions of a history, each with the block proofs that the file has for it. Any of them can be false.
type Proofs<'a> = HashMap<Txid, (&'a Transaction, Vec<&'a SpvProof>)>;

/// Check 5 for the token with this genesis and this first coin. Without a consignment the token never moved.
pub(crate) fn token_output(
    source: &dyn Source,
    chain: &ChainAt,
    genesis: &Genesis,
    first_coin: OutPoint,
    consignment: Option<&[u8]>,
    depth: u64,
) -> Result<Unspent, Reason> {
    let moved = consignment.map(|file| end_of_history(source, chain, genesis, file, depth)).transpose()?;
    open_output(source, chain, moved.flatten().unwrap_or(first_coin), depth)
}

/// The consignment with the block proof of each transaction that the source shows in a block.
pub(crate) fn prove(source: &dyn Source, consignment: &[u8], now: u64) -> Result<Vec<u8>, Reason> {
    let UniversalFile::Transfer(mut history) = load(consignment)? else { return Ok(consignment.into()) };
    at_one_tip(source, now, |tip| {
        for witness in &mut history.bundles {
            witness.spv_proof = source.block_proof(&witness.witness_id(), tip)?;
        }
        Ok::<_, SourceError>(())
    })?;
    // a file with no room for the proofs is good without them
    Ok(file::save(&history).unwrap_or_else(|_| consignment.into()))
}

/// The output that the history puts the token on. None if the file has only the genesis.
fn end_of_history(
    source: &dyn Source,
    chain: &ChainAt,
    genesis: &Genesis,
    consignment: &[u8],
    depth: u64,
) -> Result<Option<OutPoint>, Reason> {
    let file = load(consignment)?;
    let history = History::of_file(&file, genesis)?;
    let proofs = proofs(&file);
    let find = |txid: &Txid| {
        let (tx, proofs) = proofs.get(txid).ok_or(TokenFault::NotConfirmed(*txid))?;
        for proof in proofs {
            match BlockProof::from(*proof).confirmations(tx, chain) {
                Ok(_) => return Ok(((*tx).clone(), proof.block_height.get().into())),
                // somebody else can have put it beside a good transaction, so it counts as no proof
                Err(SourceError::Proof(_)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let height = source.height(txid, chain.newest())?;
        let height = height.ok_or_else(|| left_out(source, TokenFault::NotConfirmed(*txid)))?;
        Ok(((*tx).clone(), height))
    };
    let (tip, network) = (chain.newest(), genesis.chain_net);
    let witnesses = Witnesses { source, tip, network, depth, find, fault: RefCell::default() };
    witnesses.validate(consignment, genesis.contract_id())?;
    match history {
        History::Unmoved => Ok(None),
        History::Moved(output) => Ok(Some(output.ok_or(TokenFault::Hidden)?)),
    }
}

fn proofs(file: &UniversalFile) -> Proofs<'_> {
    let mut proofs = Proofs::new();
    // RGB validation refuses a contract file with a transaction
    let UniversalFile::Transfer(transfer) = file else { return proofs };
    for witness in &transfer.bundles {
        proofs.entry(witness.witness_id()).or_insert((&witness.tx, vec![])).1.extend(&witness.spv_proof);
    }
    proofs
}

/// The output exists with the confirmation depth, and nothing spends it, also no transaction that waits.
fn open_output(source: &dyn Source, chain: &ChainAt, outpoint: OutPoint, depth: u64) -> Result<Unspent, Reason> {
    let tip = chain.newest();
    // A node without an index of transactions answers only this question about an output that is gone. A server that
    // the user does not trust answers it with an error, but it can prove a fault before.
    if source.is_trusted() {
        for waiting in [true, false] {
            if !source.is_unspent(&outpoint, waiting, tip)? {
                return Err(TokenFault::Gone(outpoint).into());
            }
        }
    }
    let output = match source.output(&outpoint, tip)? {
        OutputState::Unspent(output) => output,
        // the source has proven the transaction that spends it
        OutputState::Spent(Some(_)) => return Err(TokenFault::Spent(outpoint).into()),
        OutputState::Spent(None) => return Err(left_out(source, TokenFault::Spent(outpoint))),
        // the transaction ID proves it
        OutputState::NoOutput => return Err(TokenFault::NoOutput(outpoint).into()),
        OutputState::NotConfirmed => return Err(left_out(source, TokenFault::NoOutput(outpoint))),
    };
    if !source.is_trusted() && !source.is_unspent(&outpoint, true, tip)? {
        return Err(TokenFault::Gone(outpoint).into());
    }
    let confirmations = tip.height.saturating_add(1).saturating_sub(output.height);
    if confirmations < depth {
        return Err(TokenFault::ShallowOutput { output: outpoint, confirmations, depth }.into());
    }
    Ok(output)
}
