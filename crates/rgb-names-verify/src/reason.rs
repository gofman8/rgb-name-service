//! Why a name is refused, and at which check.
use rgb_names::alias::AliasError;
use rgb_names::label::LabelError;
use rgb_names::replay::NameState;
use rgb_names::root::RootError;
use rgb_names::token::TokenError;
use rgb_names_chain::{SourceError, Unknown};

use crate::check;
use crate::record::NoRecord;
use crate::token::TokenFault;

/// The first check that fails and its reason.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("check {check} ({}): {reason}", name_of(*.check))]
pub struct Refusal {
    /// From [`check::ROOT`] to [`check::RECORD`].
    pub check: u8,
    pub reason: Reason,
}

impl Refusal {
    pub(crate) fn new(check: u8, reason: impl Into<Reason>) -> Self {
        Refusal { check, reason: reason.into() }
    }

    /// True if the check has no result. The name and its proof can be good, and a later try can pass.
    pub fn is_unknown(&self) -> bool {
        matches!(self.reason, Reason::Unknown(_) | Reason::NoFile(_))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Reason {
    #[error(transparent)]
    Root(#[from] RootError),
    #[error(transparent)]
    Label(#[from] LabelError),
    #[error(transparent)]
    Alias(#[from] AliasError),
    #[error("the state is unknown: {0}")]
    Unknown(#[from] Unknown),
    #[error("the name is not held: {}", state(*.0))]
    NotHeld(NameState),
    #[error(transparent)]
    Issue(#[from] TokenError),
    #[error("this program cannot write the consignment to a temporary file: {0}")]
    NoFile(String),
    #[error(transparent)]
    Token(#[from] TokenFault),
    #[error(transparent)]
    Record(#[from] NoRecord),
}

impl From<SourceError> for Reason {
    fn from(e: SourceError) -> Self {
        Reason::Unknown(e.into())
    }
}

fn name_of(number: u8) -> &'static str {
    match number {
        check::ROOT => "root",
        check::LABEL => "label",
        check::PAYMENTS => "payments",
        check::REPLAY => "replay",
        check::TOKEN => "token",
        check::RECORD => "record",
        _ => "other",
    }
}

fn state(state: NameState) -> &'static str {
    match state {
        NameState::Held => "a holder has it",
        NameState::Grace => "its term has ended and only a renewal takes effect",
        NameState::Pending => "a payment waits for the confirmation depth, or the root has not started",
        NameState::Free => "it is free",
    }
}
