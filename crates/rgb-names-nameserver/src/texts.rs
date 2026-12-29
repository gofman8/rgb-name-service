//! Which records and delegations the nameserver keeps.
//!
//! For each holder of a name it keeps the delegation that counts most, and for each signer of records the record that
//! counts most. A signer is the holder or one delegation. These texts stay for ever, so an old text never comes back.
use rgb_names::root::ChainNet;
use rgb_names::select::{Context, Refused, Selected, rank};
use rgb_names::text::{Body, Signed, Signer, TextError};
use rgb_names::uri::{self, UriError};
use rusqlite::{Connection, OptionalExtension, params};

use crate::plan;
use crate::store::{ChainState, NotStored, Rules, StoreError, Tx, changed, int, name, number};

const DAY: u64 = 24 * 60 * 60;
/// The most texts of a proof that a nameserver gives; see [`current`].
pub const KEPT_TEXTS: usize = 3;

/// Why a text cannot count for the name, whatever the time is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    #[error(transparent)]
    Form(#[from] TextError),
    #[error(transparent)]
    Refused(#[from] Refused),
    #[error("the URI is longer than the limit of this nameserver")]
    LongUri,
    #[error("the URI has no valid invoice: {0}")]
    Invoice(#[from] UriError),
    #[error("the invoice is for another network")]
    OtherNetwork,
}

/// What the nameserver does with one text of an upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The nameserver keeps the text, also if it had it before.
    Kept,
    /// The nameserver has a text of the same signer that counts more.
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

/// The texts of an upload after every check that does not change with the time. The checks of the signatures take long,
/// so nobody makes this value while the store is locked.
pub struct Checked {
    /// The signer line of the holder that the signatures were checked for.
    holder: String,
    texts: Vec<CheckedText>,
}

struct CheckedText {
    /// None if the text has a wrong form.
    digest: Option<[u8; 32]>,
    text: Result<Signed, Fault>,
}

impl Checked {
    /// A record of a record key names the delegation that the nameserver has, or one of the same upload.
    pub fn new(
        context: &Context,
        delegation: Option<Signed>,
        network: ChainNet,
        uri_bytes: usize,
        texts: &[String],
    ) -> Self {
        let read = |text: &String| match Signed::parse(text) {
            Ok(text) => CheckedText { digest: Some(text.statement().digest()), text: Ok(text) },
            Err(e) => CheckedText { digest: None, text: Err(e.into()) },
        };
        let mut texts: Vec<_> = texts.iter().map(read).collect();
        let mut delegations: Vec<Signed> = delegation.into_iter().collect();
        for records in [false, true] {
            for CheckedText { text, .. } in &mut texts {
                let Ok(signed) = text else { continue };
                if signed.statement().is_record() != records {
                    continue;
                }
                match check(context, &delegations, network, uri_bytes, signed) {
                    Err(fault) => *text = Err(fault),
                    Ok(()) if !records => delegations.push(signed.clone()),
                    Ok(()) => {}
                }
            }
        }
        Checked { holder: context.signer().to_string(), texts }
    }
}

fn check(
    context: &Context,
    delegations: &[Signed],
    network: ChainNet,
    uri_bytes: usize,
    text: &Signed,
) -> Result<(), Fault> {
    let statement = text.statement();
    let Body::Record { uri } = &statement.body else { return Ok(context.check_delegation(text)?) };
    let named = delegations.iter().find(|d| statement.signer == Signer::Delegation(d.statement().digest()));
    context.check_record(named, text)?;
    if uri.len() > uri_bytes {
        return Err(Fault::LongUri);
    }
    // an invoice that has expired counts: else an older record would come back
    if uri::invoice(uri)?.network != network { Err(Fault::OtherNetwork) } else { Ok(()) }
}

/// Stores the texts of the present holder. The delegations come first, so the order in the upload does not matter.
pub fn add(
    tx: &Tx,
    rules: &Rules,
    chain: ChainState,
    label: &str,
    upload: &Checked,
    now: u64,
) -> Result<Vec<Report>, NotStored> {
    let row = name(tx, label)?.ok_or(NotStored::NoName)?;
    // the name got a new holder during the check
    if row.holder != upload.holder {
        return Err(NotStored::Moved);
    }
    let report = |CheckedText { digest, text }: &CheckedText| Report {
        digest: *digest,
        outcome: text.as_ref().map_or_else(|fault| Outcome::Refused(*fault), |_| Outcome::Lower),
    };
    let mut reports: Vec<_> = upload.texts.iter().map(report).collect();
    for records in [false, true] {
        for (CheckedText { text, .. }, report) in upload.texts.iter().zip(&mut reports) {
            if let Ok(text) = text
                && text.statement().is_record() == records
            {
                report.outcome = add_one(tx, rules, label, &row.holder, text, now)?;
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

fn add_one(tx: &Tx, rules: &Rules, label: &str, holder: &str, text: &Signed, now: u64) -> Result<Outcome, StoreError> {
    let statement = text.statement();
    if let Signer::Delegation(digest) = statement.signer {
        let delegation = delegation(tx, label, holder)?;
        let in_force = delegation.as_ref().map(Signed::statement).filter(|delegation| now < delegation.expires);
        if in_force.is_none_or(|delegation| delegation.digest() != digest) {
            return Ok(Outcome::Refused(Refused::NotInForce.into()));
        }
    }
    let (record, signer) = (statement.is_record(), statement.signer.to_string());
    let sql = "SELECT * FROM texts WHERE name = ?1 AND holder = ?2 AND record = ?3 AND signer = ?4";
    let mut query = tx.prepare_cached(sql)?;
    let stored = query.query_row(params![label, holder, record, signer], |row| {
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
        label,
        holder,
        record,
        signer,
        text.encode(),
        int(now),
        int(today),
        int(count.saturating_add(1)),
    ])?;
    changed(tx, label)?;
    Ok(Outcome::Kept)
}

fn stored(db: &Connection, name: &str, holder: &str, record: bool, signer: &str) -> Result<Option<Signed>, StoreError> {
    let sql = "SELECT text FROM texts WHERE name = ?1 AND holder = ?2 AND record = ?3 AND signer = ?4";
    let text: Option<String> =
        db.prepare_cached(sql)?.query_row(params![name, holder, record, signer], |row| row.get(0)).optional()?;
    text.map(|text| Signed::parse(&text).map_err(|_| StoreError::Broken("a text"))).transpose()
}

/// The delegation of this holder that counts most.
pub fn delegation(db: &Connection, name: &str, holder: &str) -> Result<Option<Signed>, StoreError> {
    stored(db, name, holder, false, holder)
}

/// The texts of the present holder that can count: the delegation, the record of the holder and the record under this
/// delegation.
pub fn current(db: &Connection, name: &str, holder: &str) -> Result<Vec<Signed>, StoreError> {
    let delegation = delegation(db, name, holder)?;
    let under = match &delegation {
        Some(text) => stored(db, name, holder, true, &Signer::Delegation(text.statement().digest()).to_string())?,
        None => None,
    };
    Ok([delegation, stored(db, name, holder, true, holder)?, under].into_iter().flatten().collect())
}

/// The answer of [`Context::select`] for the texts of [`current`], and the end of the delegation in force.
///
/// It checks no signature again, because the store is locked and holds only texts that passed [`Checked::new`].
pub fn select(texts: &[Signed], network: ChainNet, now: u64) -> (Option<Selected>, Option<u64>) {
    let is_record = |text: &&Signed| text.statement().is_record();
    let in_force = texts.iter().find(|text| !is_record(text) && now < text.statement().expires);
    let by_key = |text: &Signed| matches!(text.statement().signer, Signer::Delegation(_));
    let records = texts.iter().filter(is_record).filter(|text| in_force.is_some() || !by_key(text));
    let selected = || {
        let record = records.max_by_key(|text| rank(text.statement())).filter(|text| now < text.statement().expires)?;
        let Body::Record { uri } = &record.statement().body else { return None };
        let invoice =
            uri::invoice(uri).ok().filter(|invoice| invoice.network == network && !invoice.is_expired(now))?;
        let delegation = in_force.filter(|_| by_key(record)).cloned();
        Some(Selected { record: record.clone(), delegation, uri: uri.clone(), invoice })
    };
    (selected(), in_force.map(|text| text.statement().expires))
}

#[cfg(test)]
mod tests {
    use bitcoin::BlockHash;
    use bitcoin::hashes::Hash;
    use rgb_names::text::MAX_NUMBER;

    use super::*;
    use crate::names::Look;
    use crate::store::Store;
    use crate::test_parts::{DAY, FIRST, Holder, NETWORK, NOW, digest, limits, store, uri};

    const LATER: u64 = NOW + 10 * DAY;

    fn outcomes(result: Result<Vec<Report>, NotStored>) -> Vec<Outcome> {
        result.unwrap().iter().map(|report| report.outcome).collect()
    }

    fn put(store: &mut Store, holder: &Holder, text: &str) -> Outcome {
        put_at(store, holder, text, NOW)
    }

    fn put_at(store: &mut Store, holder: &Holder, text: &str, now: u64) -> Outcome {
        outcomes(store.put_texts(&holder.name, &[text.to_owned()], now))[0]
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
        outcomes(store.put_proof(&proof, &proved, NOW))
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
            outcomes(store.put_texts(&holder.name, &upload, NOW)),
            [Outcome::Lower, Outcome::Kept, Outcome::Refused(TextError::NoSignature.into())]
        );
    }

    #[test]
    fn a_new_holder_and_a_new_delegation_start_at_any_number() {
        let (seller, buyer) = (Holder::sold("alice", 2), Holder::sold("alice", 3));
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
        assert_eq!(outcomes(store.put_texts(&holder.name, &upload, NOW)), [Outcome::Kept; 2]);
        // the highest delegation has expired, and no older one takes its place
        let ended = holder.delegation(3, NOW, 22);
        assert_eq!(put(&mut store, &holder, &ended), Outcome::Kept);
        assert_eq!(put(&mut store, &holder, &upload[0]), not_in_force);
        assert_eq!(counts(&store, &holder), Some(digest(&own)));
    }

    #[test]
    fn a_new_holder_during_the_check() {
        let (seller, buyer) = (Holder::sold("alice", 2), Holder::sold("alice", 3));
        let mut store = store();
        let [first, second] = [1, 2].map(|seq| seller.record(seq, LATER, &uri("seller", None)));
        assert_eq!(sell(&mut store, &seller, &[&first]), [Outcome::Kept]);
        let old = store.holder("alice").unwrap().unwrap();
        let checked = store.check(&old, &[second]);
        let bought = buyer.record(1, LATER, &uri("buyer", None));
        assert_eq!(sell(&mut store, &buyer, &[&bought]), [Outcome::Kept]);
        assert!(matches!(store.add_texts("alice", &checked, NOW), Err(NotStored::Moved)));
        assert_eq!(store.proof("alice").unwrap().unwrap().texts, [bought]);
    }

    #[test]
    fn the_plan_and_a_wallet_select_the_same() {
        let holder = Holder::free(7);
        let context = store().holder(&holder.name).unwrap().unwrap();
        let delegations = [NOW + 1, NOW + 100].map(|expires| holder.delegation(1, expires, 20));
        // the number, the end and the URI of a record
        let records = [
            (2, LATER, uri("a", None)),
            (3, LATER, uri("b", Some(LATER))),
            (4, NOW + 1, uri("c", None)),
            (4, LATER, uri("d", Some(NOW + 1))),
            (4, LATER, uri("e", None).replace("bcrt", "bc")),
        ];
        let some = |texts: Vec<String>| texts.into_iter().map(Some).chain([None]).collect::<Vec<_>>();
        let own = some(records.iter().map(|(seq, end, uri)| holder.record(*seq, *end, uri)).collect());
        let mut found = 0;
        for delegation in some(delegations.to_vec()) {
            let by_key = |delegation: &String| {
                records.iter().map(|(seq, end, uri)| holder.delegated(delegation, 20, *seq, *end, uri)).collect()
            };
            for by_key in some(delegation.as_ref().map(by_key).unwrap_or_default()) {
                for own in &own {
                    let texts: Vec<String> = [&delegation, own, &by_key].into_iter().flatten().cloned().collect();
                    let signed: Vec<_> = texts.iter().map(|text| Signed::parse(text).unwrap()).collect();
                    for now in [NOW, NOW + 1, NOW + 100] {
                        let end = context.delegation_in_force(&signed, now).map(|text| text.statement().expires);
                        let wallet = context.select(&texts, now).ok();
                        found += usize::from(wallet.is_some());
                        assert_eq!(select(&signed, NETWORK, now), (wallet, end), "{now} {texts:?}");
                    }
                }
            }
        }
        assert!(found > 50, "{found}");
    }

    #[test]
    fn a_withdrawn_alias_leaves_the_count() {
        let mut store = store();
        store.rules.limits.aliases = 1;
        let days = store.rules.limits.alias_days * DAY;
        let (first, second) = (Holder::free(7), Holder::free(8));
        let end = NOW + 20 * DAY;
        assert_eq!(put(&mut store, &first, &first.record(1, end, &uri("a", None))), Outcome::Kept);
        assert_eq!(put(&mut store, &first, &first.record(2, 0, &uri("a", None))), Outcome::Kept);
        let record = second.record(1, NOW + 100 * DAY, &uri("b", None));
        let mut add = |now| store.put_texts(&second.name, std::slice::from_ref(&record), now);
        assert!(matches!(add(NOW + days - 1), Err(NotStored::Aliases)));
        assert_eq!(outcomes(add(NOW + days)), [Outcome::Kept]);
    }

    #[test]
    fn a_number_stays_for_ever() {
        let holder = Holder::sold("alice", 2);
        let mut store = store();
        let [old, new] = [1, 2].map(|seq| holder.record(seq, LATER, &uri("a", None)));
        assert_eq!(sell(&mut store, &holder, &[&new]), [Outcome::Kept]);
        let look = |store: &mut Store, look| {
            let name = store.watched().unwrap().remove(0);
            store.add_looks(&[(name, look)], FIRST, NOW).unwrap();
        };
        look(&mut store, Look::Gone("ended".into()));
        assert_eq!(counts(&store, &holder), None);
        assert!(matches!(store.put_texts("alice", std::slice::from_ref(&new), NOW), Err(NotStored::NoName)));
        look(&mut store, Look::Held(FIRST + 100));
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
        // a text that the nameserver has or that counts less uses nothing up
        assert_eq!(put_at(&mut store, &holder, &by_key(1), start + 4), Outcome::Kept);
        assert_eq!(put_at(&mut store, &holder, &by_key(2), start + 10), Outcome::Kept);
        assert_eq!(put_at(&mut store, &holder, &by_key(1), start + 11), Outcome::Lower);
        assert_eq!(put_at(&mut store, &holder, &by_key(3), start + 20), Outcome::Kept);
        assert_eq!(put_at(&mut store, &holder, &by_key(4), start + 40), Outcome::TooOften(DAY - 40));
        // a clock that was ahead locks nobody out
        assert_eq!(put_at(&mut store, &holder, &by_key(4), start - DAY), Outcome::Kept);
        // the record key cannot use up the limit of the holder
        let own = holder.record(9, LATER, &uri("own", None));
        assert_eq!(put_at(&mut store, &holder, &own, start + 40), Outcome::Kept);
        assert_eq!(put_at(&mut store, &holder, &holder.delegation(2, LATER, 21), start + 40), Outcome::Kept);
        assert_eq!(put_at(&mut store, &holder, &holder.record(10, LATER, &uri("b", None)), start + DAY), Outcome::Kept);
    }

    #[test]
    fn an_unknown_state_publishes_nothing_new() {
        let holder = Holder::sold("alice", 2);
        let mut store = store();
        let first = holder.record(1, LATER, &uri("first", None));
        sell(&mut store, &holder, &[&first]);
        store.set_chain(ChainState::Unknown, NOW).unwrap();
        let second = holder.record(2, LATER, &uri("second", None));
        let refused = store.put_texts("alice", std::slice::from_ref(&second), NOW);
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
