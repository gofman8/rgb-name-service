//! Which records and delegations the publisher keeps.
//!
//! For each holder of a name it keeps the delegation that counts most, and for each signer of records the record that
//! counts most. A signer is the holder or one delegation. These texts stay for ever, so an old text never comes back.
use rgb_names::select::{Context, Refused, rank};
use rgb_names::text::{Body, Signed, Signer, TextError};
use rgb_names::uri::{self, UriError};
use rusqlite::{Connection, OptionalExtension, params};

use crate::plan;
use crate::store::{ChainState, NotStored, Rules, StoreError, Tx, changed, int, name, number};

const DAY: u64 = 24 * 60 * 60;

/// Why a text cannot count for the name, whatever the time is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    #[error(transparent)]
    Form(#[from] TextError),
    #[error(transparent)]
    Refused(#[from] Refused),
    #[error("the URI is longer than the limit of this publisher")]
    LongUri,
    #[error("the URI has no valid invoice: {0}")]
    Invoice(#[from] UriError),
    #[error("the invoice is for another network")]
    OtherNetwork,
}

/// What the publisher does with one text of an upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The publisher keeps the text, also if it had it before.
    Kept,
    /// The publisher has a text of the same signer that counts more.
    Lower,
    /// The signer sent too many texts. The next one can come after this time in seconds.
    TooOften(u64),
    Refused(Fault),
}

/// One text of an upload and its outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    /// None if the text has a wrong form.
    pub digest: Option<[u8; 32]>,
    pub outcome: Outcome,
}

/// Stores the texts of the present holder. The delegations come first, so the order in the upload does not matter.
pub fn add(
    tx: &Tx,
    rules: &Rules,
    chain: ChainState,
    label: &str,
    texts: &[String],
    now: u64,
) -> Result<Vec<Report>, NotStored> {
    let row = name(tx, label)?.ok_or(NotStored::NoName)?;
    let context = row.context(&rules.roots)?;
    let parsed: Vec<_> = texts.iter().map(|text| Signed::parse(text)).collect();
    let mut reports: Vec<_> = parsed
        .iter()
        .map(|text| match text {
            Ok(text) => Report { digest: Some(text.statement().digest()), outcome: Outcome::Lower },
            Err(e) => Report { digest: None, outcome: Outcome::Refused((*e).into()) },
        })
        .collect();
    for records in [false, true] {
        for (text, report) in parsed.iter().zip(&mut reports) {
            if let Ok(text) = text
                && text.statement().is_record() == records
            {
                report.outcome = add_one(tx, rules, &context, text, now)?;
            }
        }
    }
    let planned = plan::planned(tx, label)?;
    plan::renew(tx, rules, chain, label, now)?;
    // a record that the zone cannot show now must not look published
    if !plan::is_known(&row, chain) && plan::shows_other(tx, rules, label, planned.as_ref(), now)? {
        return Err(NotStored::Unknown);
    }
    Ok(reports)
}

fn add_one(tx: &Tx, rules: &Rules, context: &Context, text: &Signed, now: u64) -> Result<Outcome, StoreError> {
    let holder = context.signer().to_string();
    if let Err(fault) = check(tx, rules, context, &holder, text, now)? {
        return Ok(Outcome::Refused(fault));
    }
    let statement = text.statement();
    let (record, signer) = (statement.is_record(), statement.signer.to_string());
    let sql = "SELECT * FROM texts WHERE name = ?1 AND holder = ?2 AND record = ?3 AND signer = ?4";
    let mut query = tx.prepare_cached(sql)?;
    let stored = query.query_row(params![context.name(), holder, record, signer], |row| {
        let text: String = row.get("text")?;
        Ok((text, number(row, "accepted")?, number(row, "day")?, number(row, "count")?))
    });
    let (today, limits) = (now / DAY, &rules.limits);
    let mut count = 0;
    if let Some((stored, accepted, day, before)) = stored.optional()? {
        let stored = Signed::parse(&stored).map_err(|_| StoreError::Broken("a text"))?;
        if stored.statement().digest() == statement.digest() {
            return Ok(Outcome::Kept);
        }
        if rank(statement) < rank(stored.statement()) {
            return Ok(Outcome::Lower);
        }
        let next = accepted.saturating_add(limits.text_seconds);
        // a clock that went back does not lock the signer out
        if now < next && now >= accepted {
            return Ok(Outcome::TooOften(next - now));
        }
        if day == today {
            count = before;
        }
        if count >= limits.texts_per_day.into() {
            return Ok(Outcome::TooOften(DAY - now % DAY));
        }
    }
    tx.prepare_cached("INSERT OR REPLACE INTO texts VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)")?.execute(params![
        context.name(),
        holder,
        record,
        signer,
        text.encode(),
        int(now),
        int(today),
        int(count.saturating_add(1)),
    ])?;
    changed(tx, context.name())?;
    Ok(Outcome::Kept)
}

/// Checks the signature and everything else that does not change with the time, except a delegation that has ended.
fn check(
    tx: &Tx,
    rules: &Rules,
    context: &Context,
    holder: &str,
    text: &Signed,
    now: u64,
) -> Result<Result<(), Fault>, StoreError> {
    let Body::Record { uri } = &text.statement().body else {
        return Ok(context.check_delegation(text).map_err(Fault::from));
    };
    let delegation = stored(tx, context.name(), holder, false, holder)?;
    let in_force = context.delegation_in_force(&delegation, now);
    Ok(context.check_record(in_force, text).map_err(Fault::from).and_then(|()| {
        if uri.len() > rules.limits.uri_bytes {
            return Err(Fault::LongUri);
        }
        // an invoice that has expired counts: else an older record would come back
        if uri::invoice(uri)?.network != rules.roots.network {
            return Err(Fault::OtherNetwork);
        }
        Ok(())
    }))
}

fn stored(db: &Connection, name: &str, holder: &str, record: bool, signer: &str) -> Result<Option<Signed>, StoreError> {
    let sql = "SELECT text FROM texts WHERE name = ?1 AND holder = ?2 AND record = ?3 AND signer = ?4";
    let text: Option<String> =
        db.prepare_cached(sql)?.query_row(params![name, holder, record, signer], |row| row.get(0)).optional()?;
    text.map(|text| Signed::parse(&text).map_err(|_| StoreError::Broken("a text"))).transpose()
}

/// The texts of the present holder that can count: the delegation, the record of the holder and the record under this
/// delegation.
pub fn current(db: &Connection, name: &str, holder: &str) -> Result<Vec<Signed>, StoreError> {
    let delegation = stored(db, name, holder, false, holder)?;
    let under = match &delegation {
        Some(text) => stored(db, name, holder, true, &Signer::Delegation(text.statement().digest()).to_string())?,
        None => None,
    };
    Ok([delegation, stored(db, name, holder, true, holder)?, under].into_iter().flatten().collect())
}

#[cfg(test)]
mod tests {
    use bitcoin::BlockHash;
    use bitcoin::hashes::Hash;
    use rgb_names::text::MAX_NUMBER;

    use super::*;
    use crate::chain::Fate;
    use crate::store::Store;
    use crate::test_parts::{DAY, FIRST, Holder, NOW, digest, limits, store, uri};

    const LATER: u64 = NOW + 10 * DAY;

    fn outcomes(result: Result<Vec<Report>, NotStored>) -> Vec<Outcome> {
        result.unwrap().iter().map(|report| report.outcome).collect()
    }

    fn put(store: &mut Store, holder: &Holder, text: &str) -> Outcome {
        put_at(store, holder, text, NOW)
    }

    fn put_at(store: &mut Store, holder: &Holder, text: &str, now: u64) -> Outcome {
        outcomes(store.add_texts(&holder.name, &[text.to_owned()], now))[0]
    }

    /// The digest of the record that counts.
    fn counts(store: &Store, holder: &Holder) -> Option<[u8; 32]> {
        store.name(&holder.name).unwrap().unwrap().record
    }

    /// Brings the token of the name to this holder.
    fn sell(store: &mut Store, holder: &Holder, texts: &[&String]) -> Vec<Outcome> {
        store.set_chain(ChainState::Known, NOW).unwrap();
        let proof = holder.proof(texts);
        let proved = holder.proved(FIRST + 100, (FIRST, BlockHash::all_zeros()));
        outcomes(store.add_proof(&holder.name, &proved, &proof.consignment.unwrap(), &proof.texts, NOW))
    }

    #[test]
    fn the_text_that_counts_most_stays_in_any_order() {
        let holder = Holder::free(7);
        let mut texts: Vec<_> = (0..3).map(|part| holder.record(5, LATER, &uri(&format!("p{part}"), None))).collect();
        texts.sort_by_key(|text| digest(text));
        let [first, second, third] = &texts[..] else { panic!() };
        let higher = holder.record(6, LATER, &uri("higher", None));

        let mut store = store();
        assert_eq!(put(&mut store, &holder, second), Outcome::Kept);
        assert_eq!(put(&mut store, &holder, second), Outcome::Kept);
        assert_eq!(put(&mut store, &holder, third), Outcome::Lower);
        assert_eq!(put(&mut store, &holder, first), Outcome::Kept);
        assert_eq!(put(&mut store, &holder, second), Outcome::Lower);
        assert_eq!(counts(&store, &holder), Some(digest(first)));
        assert_eq!(put(&mut store, &holder, &higher), Outcome::Kept);
        assert_eq!(put(&mut store, &holder, first), Outcome::Lower);
        assert_eq!(counts(&store, &holder), Some(digest(&higher)));

        // the same for the delegations
        let mut texts: Vec<_> = (20..22).map(|key| holder.delegation(5, LATER, key)).collect();
        texts.sort_by_key(|text| digest(text));
        assert_eq!(put(&mut store, &holder, &texts[1]), Outcome::Kept);
        assert_eq!(put(&mut store, &holder, &texts[0]), Outcome::Kept);
        assert_eq!(put(&mut store, &holder, &texts[1]), Outcome::Lower);
        let upload = [holder.delegation(4, LATER, 23), texts[0].clone(), "no text".into()];
        assert_eq!(
            outcomes(store.add_texts(&holder.name, &upload, NOW)),
            [Outcome::Lower, Outcome::Kept, Outcome::Refused(TextError::NoSignature.into())]
        );
    }

    #[test]
    fn a_new_holder_and_a_new_delegation_start_at_any_number() {
        let (seller, buyer) = (Holder::paid("alice", 2), Holder::paid("alice", 3));
        let mut store = store();
        let last = seller.record(MAX_NUMBER, LATER, &uri("seller", None));
        let delegation = seller.delegation(MAX_NUMBER, LATER, 20);
        assert_eq!(sell(&mut store, &seller, &[&last, &delegation]), [Outcome::Kept; 2]);
        assert_eq!(counts(&store, &seller), Some(digest(&last)));
        let next = seller.record(1, LATER, &uri("next", None));
        assert_eq!(put(&mut store, &seller, &next), Outcome::Lower);

        let first = buyer.record(1, LATER, &uri("buyer", None));
        assert_eq!(sell(&mut store, &buyer, &[&first]), [Outcome::Kept]);
        assert_eq!(counts(&store, &buyer), Some(digest(&first)));
        // the texts of the seller do not count any more
        assert_eq!(put(&mut store, &buyer, &last), Outcome::Refused(Refused::OtherHolder.into()));
        assert_eq!(store.proof("alice").unwrap().unwrap().texts, [first]);

        // a thief of the record key uses the last number, and a new delegation makes it void
        let old = buyer.delegation(1, LATER, 20);
        let stolen = buyer.delegated(&old, 20, MAX_NUMBER, LATER, &uri("thief", None));
        assert_eq!([&old, &stolen].map(|text| put(&mut store, &buyer, text)), [Outcome::Kept; 2]);
        assert_eq!(counts(&store, &buyer), Some(digest(&stolen)));
        let new = buyer.delegation(2, LATER, 21);
        let record = buyer.delegated(&new, 21, 2, LATER, &uri("again", None));
        assert_eq!([&new, &record].map(|text| put(&mut store, &buyer, text)), [Outcome::Kept; 2]);
        assert_eq!(counts(&store, &buyer), Some(digest(&record)));
        assert_eq!(put(&mut store, &buyer, &stolen), Outcome::Refused(Refused::NotInForce.into()));
    }

    #[test]
    fn a_record_needs_its_delegation_in_force() {
        let holder = Holder::free(7);
        let mut store = store();
        let own = holder.record(1, LATER, &uri("own", None));
        let delegation = holder.delegation(1, NOW + 100, 20);
        let record = holder.delegated(&delegation, 20, 5, LATER, &uri("key", None));
        assert_eq!(put(&mut store, &holder, &own), Outcome::Kept);
        let not_in_force = Outcome::Refused(Refused::NotInForce.into());
        assert_eq!(put(&mut store, &holder, &record), not_in_force);
        assert_eq!(put(&mut store, &holder, &delegation), Outcome::Kept);
        assert_eq!(put_at(&mut store, &holder, &record, NOW + 100), not_in_force);
        assert_eq!(put_at(&mut store, &holder, &record, NOW + 99), Outcome::Kept);
        // one upload brings both, in the wrong order
        let new = holder.delegation(2, LATER, 21);
        let upload = [holder.delegated(&new, 21, 6, LATER, &uri("new", None)), new];
        assert_eq!(outcomes(store.add_texts(&holder.name, &upload, NOW)), [Outcome::Kept; 2]);
        // the highest delegation has expired, and no older one takes its place
        let ended = holder.delegation(3, NOW, 22);
        assert_eq!(put(&mut store, &holder, &ended), Outcome::Kept);
        assert_eq!(put(&mut store, &holder, &upload[0]), not_in_force);
        assert_eq!(counts(&store, &holder), Some(digest(&own)));
    }

    #[test]
    fn a_number_stays_for_ever() {
        let holder = Holder::paid("alice", 2);
        let mut store = store();
        let [old, new] = [1, 2].map(|seq| holder.record(seq, LATER, &uri("a", None)));
        assert_eq!(sell(&mut store, &holder, &[&new]), [Outcome::Kept]);
        let known = store.due(u64::MAX).unwrap().remove(0);
        store.set_fate(&known, &Fate::Gone { why: "spent".into(), tip: FIRST + 1 }, NOW).unwrap();
        assert_eq!(counts(&store, &holder), None);
        assert!(matches!(store.add_texts("alice", std::slice::from_ref(&new), NOW), Err(NotStored::NoName)));
        store.set_fate(&known, &Fate::Held { expiry: FIRST + 100, tip: FIRST + 2 }, NOW).unwrap();
        assert_eq!(put(&mut store, &holder, &old), Outcome::Lower);
        assert_eq!(counts(&store, &holder), Some(digest(&new)));
    }

    #[test]
    fn a_withdrawal_and_an_expired_invoice_leave_no_record() {
        let holder = Holder::free(7);
        let mut store = store();
        let good = holder.record(1, LATER, &uri("a", Some(LATER)));
        assert_eq!(put(&mut store, &holder, &good), Outcome::Kept);
        for (seq, expires, invoice) in [(2, 0, LATER), (3, LATER, NOW)] {
            let text = holder.record(seq, expires, &uri("a", Some(invoice)));
            assert_eq!(put(&mut store, &holder, &text), Outcome::Kept);
            assert_eq!(counts(&store, &holder), None);
            assert_eq!(put(&mut store, &holder, &good), Outcome::Lower);
        }
        // a wrong network never becomes right
        let mainnet = uri("a", None).replace("bcrt", "bc");
        let text = holder.record(4, LATER, &mainnet);
        assert_eq!(put(&mut store, &holder, &text), Outcome::Refused(Fault::OtherNetwork));
        let long = uri(&"x".repeat(900), None);
        assert_eq!(put(&mut store, &holder, &holder.record(4, LATER, &long)), Outcome::Refused(Fault::LongUri));
        let changed = holder.record(4, LATER, &uri("a", None)).replace("seq:4", "seq:5");
        assert!(matches!(put(&mut store, &holder, &changed), Outcome::Refused(Fault::Refused(Refused::Signature(_)))));
    }

    #[test]
    fn each_signer_has_its_own_limits() {
        let holder = Holder::free(7);
        let mut store = store();
        store.rules.limits = crate::config::Limits { text_seconds: 10, texts_per_day: 3, ..limits() };
        let start = NOW / DAY * DAY;
        let delegation = holder.delegation(1, LATER, 20);
        assert_eq!(put_at(&mut store, &holder, &holder.record(1, LATER, &uri("a", None)), start), Outcome::Kept);
        assert_eq!(put_at(&mut store, &holder, &delegation, start), Outcome::Kept);
        let by_key = |seq| holder.delegated(&delegation, 20, seq, LATER, &uri("key", None));
        assert_eq!(put_at(&mut store, &holder, &by_key(1), start), Outcome::Kept);
        assert_eq!(put_at(&mut store, &holder, &by_key(2), start + 4), Outcome::TooOften(6));
        // a text that the publisher has or that counts less uses nothing up
        assert_eq!(put_at(&mut store, &holder, &by_key(1), start + 4), Outcome::Kept);
        assert_eq!(put_at(&mut store, &holder, &by_key(2), start + 10), Outcome::Kept);
        assert_eq!(put_at(&mut store, &holder, &by_key(1), start + 11), Outcome::Lower);
        assert_eq!(put_at(&mut store, &holder, &by_key(3), start + 20), Outcome::Kept);
        assert_eq!(put_at(&mut store, &holder, &by_key(4), start + 40), Outcome::TooOften(DAY - 40));
        // the record key cannot use up the limit of the holder
        let own = holder.record(9, LATER, &uri("own", None));
        assert_eq!(put_at(&mut store, &holder, &own, start + 40), Outcome::Kept);
        assert_eq!(put_at(&mut store, &holder, &holder.delegation(2, LATER, 21), start + 40), Outcome::Kept);
        assert_eq!(put_at(&mut store, &holder, &holder.record(10, LATER, &uri("b", None)), start + DAY), Outcome::Kept);
    }

    #[test]
    fn an_unknown_state_publishes_nothing_new() {
        let holder = Holder::paid("alice", 2);
        let mut store = store();
        let first = holder.record(1, LATER, &uri("first", None));
        sell(&mut store, &holder, &[&first]);
        store.set_chain(ChainState::Unknown, NOW).unwrap();
        let second = holder.record(2, LATER, &uri("second", None));
        let refused = store.add_texts("alice", std::slice::from_ref(&second), NOW);
        assert!(matches!(refused, Err(NotStored::Unknown)));
        assert_eq!(put(&mut store, &holder, &first), Outcome::Kept);
        assert_eq!(counts(&store, &holder), Some(digest(&first)));
        // a withdrawal counts at once
        assert_eq!(put(&mut store, &holder, &holder.record(3, 0, &uri("a", None))), Outcome::Kept);
        assert_eq!(counts(&store, &holder), None);
        assert!(!store.zone("alice").unwrap().unwrap().0.shown);
        store.set_chain(ChainState::Known, NOW).unwrap();
        assert_eq!(put(&mut store, &holder, &second), Outcome::Lower);
        // a free name needs no chain
        store.set_chain(ChainState::Unknown, NOW).unwrap();
        let free = Holder::free(7);
        assert_eq!(put(&mut store, &free, &free.record(1, LATER, &uri("a", None))), Outcome::Kept);
    }
}
