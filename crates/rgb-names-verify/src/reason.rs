//! Why a name is refused, and at which check.
use rgb_names::alias::AliasError;
use rgb_names::label::LabelError;
use rgb_names::replay::NameState;
use rgb_names::root::RootError;
use rgb_names::token::TokenError;
use rgb_names_chain::{Source, SourceError, Unknown};

use crate::check;
use crate::history::TokenFault;
use crate::logs::Says;
use crate::record::NoRecord;

/// The first check that fails and its reason.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("check {check} ({}{}): {reason}", name_of(*.check), trust(.on_trust_of))]
pub struct Refusal {
    /// From [`check::ROOT`] to [`check::RECORD`].
    pub check: u8,
    pub reason: Reason,
    /// The server whose answers this check and the checks before it used. None if they used no source or an own node.
    pub on_trust_of: Option<String>,
}

impl Refusal {
    /// A refusal that rests on no source.
    pub(crate) fn new(check: u8, reason: impl Into<Reason>) -> Self {
        Refusal { check, reason: reason.into(), on_trust_of: None }
    }

    pub(crate) fn by(self, source: &dyn Source) -> Self {
        Refusal { on_trust_of: source.server().map(str::to_owned), ..self }
    }

    /// True if the check has no result. The name and its proof can be good, and a later try can pass.
    pub fn is_unknown(&self) -> bool {
        matches!(self.reason, Reason::Unknown(_) | Reason::Unproven(_) | Reason::NoFile(_))
    }

    /// The answer for a payer. None if the root, the label or the record is the fault.
    pub fn says(&self) -> Option<Says> {
        match &self.reason {
            Reason::Log(says) => Some(**says),
            Reason::NoLog | Reason::Token(_) | Reason::Issue(_) => Some(Says::NotProven),
            _ => self.is_unknown().then_some(Says::Unknown),
        }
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
    /// The answer of a server that can leave out what exists. Only a user who trusts the server takes it as a fault.
    #[error("the state is unknown: {0}, and the user does not trust the server")]
    Unproven(TokenFault),
    #[error("the name is not held: {}", state(*.0))]
    NotHeld(NameState),
    #[error("the copy of the logs does not hold the log of the root")]
    NoLog,
    #[error("the name is not held: the log says {0}")]
    Log(Box<Says>),
    #[error(transparent)]
    Issue(#[from] TokenError),
    /// A failure of this program, for example no space for a temporary file. It says nothing about the proof.
    #[error("this program cannot check the consignment: {0}")]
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

fn trust(server: &Option<String>) -> String {
    server.as_ref().map(|server| format!(", on trust of {server}")).unwrap_or_default()
}

fn name_of(number: u8) -> &'static str {
    match number {
        check::ROOT => "root",
        check::LABEL => "label",
        check::LOG => "log",
        check::HELD => "held",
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
