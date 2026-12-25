//! The file of a log: an RGB transfer with the genesis, the operations and the block proofs.
use amplify::confinement::Confined;
use bitcoin::Txid;
use rgbstd::Genesis;
use rgbstd::containers::{ConsignmentVer, FileContent, Transfer, WitnessBundle};
use strict_encoding::{StrictEncode, StrictWriter};

/// The bytes that name the kind of an RGB file.
const FILE_KIND: usize = 7;
/// The most bytes of a log: every size that an RGB file can have.
pub const MAX_FILE: usize = FILE_KIND + (64 << 20);
/// The room for a block proof that comes later: a block has fewer than 2^14 transactions of the smallest size.
const PROOF: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FileError {
    #[error("the file has {size} bytes, and the limit is {limit}")]
    TooLarge { size: usize, limit: usize },
    #[error("the file is no RGB transfer: {0}")]
    Form(String),
    #[error("{0} bytes follow the transfer")]
    BytesAfter(usize),
}

/// Reads a file of at most `limit` bytes. It checks only the form; `Log::read` checks the content.
pub fn load(bytes: &[u8], limit: usize) -> Result<Transfer, FileError> {
    if bytes.len() > limit {
        return Err(FileError::TooLarge { size: bytes.len(), limit });
    }
    let mut rest = bytes;
    let file = Transfer::load(&mut rest).map_err(|e| FileError::Form(e.to_string()))?;
    if rest.is_empty() { Ok(file) } else { Err(FileError::BytesAfter(rest.len())) }
}

/// The file with these operations behind the genesis.
pub fn assemble(genesis: &Genesis, bundles: Vec<WitnessBundle>) -> Result<Transfer, FileError> {
    let bundles = Confined::try_from(bundles).map_err(|e| FileError::Form(e.to_string()))?;
    Ok(Transfer { version: ConsignmentVer::V1, transfer: true, genesis: genesis.clone(), bundles })
}

pub fn save(file: &Transfer) -> Result<Vec<u8>, FileError> {
    let mut bytes = Vec::new();
    file.save(&mut bytes).map_err(|e| FileError::Form(e.to_string()))?;
    Ok(bytes)
}

/// The bytes that a transaction with its operations takes in a file, with the room for a block proof.
pub fn size(witness: &WitnessBundle) -> usize {
    let count = |witness: &WitnessBundle| {
        let counted = witness.strict_encode(StrictWriter::counter::<{ usize::MAX }>());
        counted.map_or(usize::MAX, |writer| writer.unbox().unconfine().count)
    };
    let bare = WitnessBundle { spv_proof: None, ..witness.clone() };
    count(&bare).saturating_add(PROOF).max(count(witness))
}

/// The genesis and at most `most` transactions behind this one, or from the first one on. None: the file does not hold
/// the transaction.
pub fn part(file: &Transfer, after: Option<Txid>, most: usize) -> Option<Transfer> {
    let start = match after {
        Some(txid) => file.bundles.iter().rposition(|witness| witness.witness_id() == txid)? + 1,
        None => 0,
    };
    let bundles = file.bundles.iter().skip(start).take(most).cloned().collect();
    assemble(&file.genesis, bundles).ok()
}
