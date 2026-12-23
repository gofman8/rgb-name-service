//! Check 6: the record that counts for the holder.
use std::fmt;

use rgb_names::root::PaidRoot;
use rgb_names::select::{Context, NoAnswer, Refused, Selected};
use rgb_names::text::{Signed, TextError};
use rgb_names_chain::Unspent;

use crate::{Refusal, check};

/// Why there is no record, and why each text that does not count is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoRecord {
    pub why: NoAnswer,
    /// The place of the text in the list, from 0, and its fault.
    pub texts: Vec<(usize, TextFault)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TextFault {
    #[error(transparent)]
    Form(#[from] TextError),
    #[error(transparent)]
    Refused(#[from] Refused),
}

impl fmt::Display for NoRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.why)?;
        self.texts.iter().try_for_each(|(place, fault)| write!(f, "; text {place}: {fault}"))
    }
}

impl std::error::Error for NoRecord {}

/// Check 6: the selection for the output that [`crate::check_token`] gives. A refusal does not name the server of the
/// output, because this check asks no source.
pub fn check_record<T: AsRef<str>>(
    root: &PaidRoot,
    label: &str,
    output: &Unspent,
    texts: &[T],
    now: u64,
) -> Result<Selected, Refusal> {
    let script = output.output.script_pubkey.clone();
    select(&Context::paid(root.contract_id(), root.network(), label, output.outpoint, script), texts, now)
}

pub(crate) fn select<T: AsRef<str>>(context: &Context, texts: &[T], now: u64) -> Result<Selected, Refusal> {
    context.select(texts, now).map_err(|why| {
        let texts = faults(context, texts, now);
        Refusal::new(check::RECORD, NoRecord { why, texts })
    })
}

fn faults<T: AsRef<str>>(context: &Context, texts: &[T], now: u64) -> Vec<(usize, TextFault)> {
    let parsed: Vec<_> = texts.iter().map(|text| Signed::parse(text.as_ref())).collect();
    let in_force = context.delegation_in_force(parsed.iter().flatten(), now);
    let fault = |text: &Result<Signed, TextError>| -> Option<TextFault> {
        let text = match text {
            Ok(text) => text,
            Err(e) => return Some((*e).into()),
        };
        let checked = match text.statement().is_record() {
            true => context.check_record(in_force, text),
            false => context.check_delegation(text),
        };
        checked.err().map(TextFault::from)
    };
    parsed.iter().enumerate().filter_map(|(place, text)| Some((place, fault(text)?))).collect()
}
