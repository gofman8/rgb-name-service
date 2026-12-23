//! The record that counts for one root, name and holder, and the numbers of the texts that a wallet signs next.
use crate::alias;
use crate::bip322;
use crate::text::{Body, MAX_NUMBER, RecordKey, SignatureError, Signed, Signer, Statement, verify_bip340};
use crate::uri::{self, Invoice, UriError};
use bitcoin::{OutPoint, ScriptBuf, XOnlyPublicKey};
use rgbcore::ChainNet;
use std::cmp::Reverse;
use std::collections::HashSet;

/// The most texts that one selection reads. A publisher stores a few for each holder.
pub const MAX_TEXTS: usize = 256;
/// A larger step from the last number of the wallet needs a confirmation of the user.
pub const MAX_STEP: u64 = 1_000;

/// Who holds the name, from the other checks of the verifier and never from the signed text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Holder {
    /// The unspent output that holds the name token.
    Output { outpoint: OutPoint, script: ScriptBuf },
    /// The key of a free name.
    NameKey(XOnlyPublicKey),
}

/// One name of one root and its holder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    root: [u8; 32],
    network: ChainNet,
    name: String,
    holder: Holder,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("the text is not a record")]
    NotRecord,
    #[error("the text is not a delegation")]
    NotDelegation,
    #[error("the text is for another root")]
    OtherRoot,
    #[error("the text is for another name")]
    OtherName,
    #[error("the text names another holder")]
    OtherHolder,
    #[error("the record names a delegation that is not in force")]
    NotInForce,
    #[error(transparent)]
    Signature(#[from] SignatureError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NoAnswer {
    #[error("there are more than {} texts", MAX_TEXTS)]
    TooManyTexts,
    #[error("no record verifies for this root, name and holder")]
    NoRecord,
    #[error("the record that counts has expired")]
    Expired,
    #[error("the record that counts has no valid invoice: {0}")]
    Invoice(#[from] UriError),
    #[error("the invoice of the record that counts is for another network")]
    OtherNetwork,
    #[error("the invoice of the record that counts has expired")]
    InvoiceExpired,
}

/// The record that counts, its delegation if a record key signed it, and its invoice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selected {
    pub record: Signed,
    pub delegation: Option<Signed>,
    pub uri: String,
    pub invoice: Invoice,
}

/// The order of two texts of one kind and signer: the greater one counts.
/// It has the higher sequence number, or with one number the lower digest.
pub fn rank(statement: &Statement) -> (u64, Reverse<[u8; 32]>) {
    (statement.seq, Reverse(statement.digest()))
}

/// The texts that parse. The selection ignores every other text.
pub fn parse_all<T: AsRef<str>>(texts: &[T]) -> Result<Vec<Signed>, NoAnswer> {
    if texts.len() > MAX_TEXTS {
        return Err(NoAnswer::TooManyTexts);
    }
    Ok(texts.iter().filter_map(|text| Signed::parse(text.as_ref()).ok()).collect())
}

/// The text with the highest rank among those that pass the check, which runs only as often as needed.
fn highest<'a>(
    texts: impl IntoIterator<Item = &'a Signed>,
    check: impl Fn(&Signed) -> Result<(), Refused>,
) -> Option<&'a Signed> {
    let mut texts: Vec<_> = texts.into_iter().map(|text| (rank(text.statement()), text)).collect();
    texts.sort_by_key(|(rank, _)| Reverse(*rank));
    texts.into_iter().map(|(_, text)| text).find(|text| check(text).is_ok())
}

impl Context {
    /// A readable name and the output that holds its token.
    pub fn paid(root: [u8; 32], network: ChainNet, label: &str, outpoint: OutPoint, script: ScriptBuf) -> Self {
        Self { root, network, name: label.to_owned(), holder: Holder::Output { outpoint, script } }
    }

    /// A free name, which its key holds for ever.
    pub fn free(root: [u8; 32], network: ChainNet, key: XOnlyPublicKey) -> Self {
        Self { root, network, name: alias::encode(&key), holder: Holder::NameKey(key) }
    }

    pub fn root(&self) -> &[u8; 32] {
        &self.root
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn holder(&self) -> &Holder {
        &self.holder
    }

    /// The signer line of a text that the holder signs.
    pub fn signer(&self) -> Signer {
        match self.holder {
            Holder::Output { outpoint, .. } => Signer::Output(outpoint),
            Holder::NameKey(key) => Signer::NameKey(key),
        }
    }

    fn check_name(&self, statement: &Statement) -> Result<(), Refused> {
        if statement.root != self.root {
            return Err(Refused::OtherRoot);
        }
        if statement.name != self.name {
            return Err(Refused::OtherName);
        }
        Ok(())
    }

    fn check_holder(&self, text: &Signed) -> Result<(), Refused> {
        let statement = text.statement();
        if statement.signer != self.signer() {
            return Err(Refused::OtherHolder);
        }
        match &self.holder {
            Holder::Output { script, .. } => {
                let signed = statement.text();
                bip322::verify(script, signed.as_bytes(), text.signature()).map_err(SignatureError::Bip322)?;
            }
            Holder::NameKey(key) => verify_bip340(key, &statement.digest(), text.signature())?,
        }
        Ok(())
    }

    /// Checks that the holder signed this delegation. The rank and the expiry are not checked.
    pub fn check_delegation(&self, text: &Signed) -> Result<(), Refused> {
        if text.statement().is_record() {
            return Err(Refused::NotDelegation);
        }
        self.check_name(text.statement())?;
        self.check_holder(text)
    }

    /// Checks that the holder signed this record, or the record key of the delegation in force, which
    /// [`Context::delegation_in_force`] gives. The rank, the expiry and the invoice are not checked.
    pub fn check_record(&self, in_force: Option<&Signed>, text: &Signed) -> Result<(), Refused> {
        let statement = text.statement();
        if !statement.is_record() {
            return Err(Refused::NotRecord);
        }
        self.check_name(statement)?;
        let Signer::Delegation(digest) = statement.signer else { return self.check_holder(text) };
        let delegation = in_force.map(Signed::statement).filter(|d| d.digest() == digest).ok_or(Refused::NotInForce)?;
        let Body::Delegation { record_key } = &delegation.body else { return Err(Refused::NotInForce) };
        Ok(record_key.verify(&statement.digest(), text.signature())?)
    }

    /// The delegation that counts. After its expiry there is none: an older one does not take its place.
    pub fn delegation_in_force<'a>(&self, texts: impl IntoIterator<Item = &'a Signed>, now: u64) -> Option<&'a Signed> {
        let delegations = texts.into_iter().filter(|text| !text.statement().is_record());
        highest(delegations, |text| self.check_delegation(text)).filter(|text| now < text.statement().expires)
    }

    /// The answer for the name at the time `now`, or the reason why there is none.
    pub fn select<T: AsRef<str>>(&self, texts: &[T], now: u64) -> Result<Selected, NoAnswer> {
        let texts = parse_all(texts)?;
        let in_force = self.delegation_in_force(&texts, now);
        let records = texts.iter().filter(|text| text.statement().is_record());
        let record = highest(records, |text| self.check_record(in_force, text)).ok_or(NoAnswer::NoRecord)?;
        let statement = record.statement();
        let Body::Record { uri } = &statement.body else { return Err(NoAnswer::NoRecord) };
        if now >= statement.expires {
            return Err(NoAnswer::Expired);
        }
        let invoice = uri::invoice(uri)?;
        if invoice.network != self.network {
            return Err(NoAnswer::OtherNetwork);
        }
        if invoice.is_expired(now) {
            return Err(NoAnswer::InvoiceExpired);
        }
        let delegation = in_force.filter(|_| matches!(statement.signer, Signer::Delegation(_))).cloned();
        Ok(Selected { record: record.clone(), delegation, uri: uri.clone(), invoice })
    }
}

/// What the wallet knows before it signs.
#[derive(Clone, Copy, Debug)]
pub struct Known<'a> {
    /// The texts that this wallet signed, from its data folder. After a restore from the seed there are none.
    pub own: &'a [Signed],
    /// The texts of this name from every publisher that the wallet uses. They are not trusted.
    pub published: &'a [Signed],
    /// The record keys whose secret this wallet has.
    pub record_keys: &'a [RecordKey],
}

/// The text that the wallet signs next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Text {
    /// The holder signs a delegation to the new record key at this index, and the wallet asks again.
    Delegation { index: u32 },
    /// This record key signs a record under the delegation with this digest.
    Record { delegation: [u8; 32], record_key: RecordKey },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Next {
    pub text: Text,
    pub seq: u64,
    /// The number is more than [`MAX_STEP`] above the last one of this wallet, so the user confirms it first.
    pub confirm: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NoNumber {
    #[error("the holder signed a record with the last sequence number, so no later record counts")]
    Record,
    #[error("the holder signed a delegation with the last sequence number, so no later delegation counts")]
    Delegation,
}

impl Context {
    /// The number of the next text and its signer. Only a text whose signature verifies gives a number.
    ///
    /// A delegation that has ended at `now` is not used: a wallet that needs a longer life passes a later time.
    /// `index` comes from [`crate::keys::random_index`]; a new delegation never names a key that was in use.
    pub fn next(&self, known: &Known, now: u64, index: u32) -> Result<Next, NoNumber> {
        let own: HashSet<[u8; 32]> = known.own.iter().map(|text| text.statement().digest()).collect();
        let is_own = |text: &Signed| own.contains(&text.statement().digest());
        let texts = || known.own.iter().chain(known.published);
        let in_force = self.delegation_in_force(texts(), now);

        let records: Vec<&Signed> = texts().filter(|text| self.check_record(in_force, text).is_ok()).collect();
        let by_holder = |text: &Signed| text.statement().signer == self.signer();
        if last(records.iter().copied().filter(|text| by_holder(text))) >= MAX_NUMBER {
            return Err(NoNumber::Record);
        }
        // a record under the delegation that this wallet did not sign shows that another party has the record key
        let shared = records.iter().any(|text| !by_holder(text) && !is_own(text));
        let highest = last(records.iter().copied());
        if let Some(delegation) = in_force.map(Signed::statement)
            && let Body::Delegation { record_key } = delegation.body
            && known.record_keys.contains(&record_key)
            && !shared
            && highest < MAX_NUMBER
        {
            let text = Text::Record { delegation: delegation.digest(), record_key };
            return Ok(step(text, highest, last(records.iter().copied().filter(|text| is_own(text)))));
        }

        let delegations: Vec<&Signed> = texts().filter(|text| self.check_delegation(text).is_ok()).collect();
        let highest = last(delegations.iter().copied());
        if highest >= MAX_NUMBER {
            return Err(NoNumber::Delegation);
        }
        let own = last(delegations.iter().copied().filter(|text| is_own(text)));
        Ok(step(Text::Delegation { index }, highest, own))
    }
}

/// The highest sequence number, or 0 without a text.
fn last<'a>(texts: impl Iterator<Item = &'a Signed>) -> u64 {
    texts.map(|text| text.statement().seq).max().unwrap_or(0)
}

fn step(text: Text, highest: u64, own: u64) -> Next {
    let seq = highest.saturating_add(1);
    Next { text, seq, confirm: seq.saturating_sub(own) > MAX_STEP }
}
