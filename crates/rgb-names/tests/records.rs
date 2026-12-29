//! Records and delegations: the texts of `spec/free-v1/records.json`, the selection and the numbers of the wallet.
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::{Network, NetworkKind, OutPoint, ScriptBuf, Txid, hashes::Hash};
use ed25519_dalek::{SigningKey, Verifier, VerifyingKey};
use rgb_names::alias::AliasError;
use rgb_names::keys::NameKeys;
use rgb_names::label::LabelError;
use rgb_names::offer::{Currency, Offer, OfferError, SignedOffer};
use rgb_names::select::{Context, Known, MAX_STEP, NoAnswer, NoNumber, Refused, Selected, Text, parse_all};
use rgb_names::text::{Body, MAX_NUMBER, RecordKey, SignatureError, Signed, Signer, Statement, TextError};
use rgb_names::uri::{self, UriError};
use rgb_names_check::{equal, holds, refused};
use rgbcore::ChainNet;
use serde_json::Value;
use std::collections::BTreeSet;

const RECORDS: &str = include_str!("../../../spec/free-v1/records.json");
const ALIASES: &str = include_str!("../../../spec/free-v1/aliases.json");
const NOW: u64 = 1_800_000_000;
const LATER: u64 = NOW + 1000;

fn golden() -> Value {
    serde_json::from_str(RECORDS).unwrap()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_else(|| panic!("no text {key}"))
}

fn keys() -> NameKeys {
    let aliases: Value = serde_json::from_str(ALIASES).unwrap();
    NameKeys::from_mnemonic(text(&aliases, "mnemonic"), Network::Regtest).unwrap()
}

fn invoice_uri(mark: &str) -> String {
    let invoice = "rgb:~/~/~/bcrt:wvout:BfutFPs~-_XgZzYO-VAdHtna-nSrsnnF-NbvQHLx-fuKe27m-Akl1dSg";
    uri::from_invoice(&format!("{invoice}?expiry={LATER}&endpoints=rpcs://proxy.example/{mark}")).unwrap()
}

/// A name with the key of its holder. A record key is a BIP 340 key of the seed.
#[derive(Clone)]
struct Party {
    context: Context,
    holder: Keypair,
}

fn output(byte: u8, vout: u32) -> OutPoint {
    OutPoint { txid: Txid::from_byte_array([byte; 32]), vout }
}

fn script(key: &Keypair) -> ScriptBuf {
    ScriptBuf::new_p2tr(&Secp256k1::new(), key.x_only_public_key().0, None)
}

fn paid() -> Party {
    let holder = Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[7; 32]).unwrap());
    let context = Context::readable([1; 32], ChainNet::BitcoinRegtest, "alice", output(9, 1), script(&holder));
    Party { context, holder }
}

fn free() -> Party {
    let holder = keys().name(0).unwrap();
    Party { context: Context::free([2; 32], ChainNet::BitcoinRegtest, holder.x_only_public_key().0), holder }
}

impl Party {
    fn statement(&self, signer: Signer, seq: u64, expires: u64, body: Body) -> Statement {
        let (root, name) = (*self.context.root(), self.context.name().to_owned());
        Statement { root, name, signer, seq, expires, body }
    }

    fn sign(&self, statement: Statement) -> Signed {
        match statement.signer {
            Signer::Output(_) => statement.sign_bip322(&script(&self.holder), &self.holder.secret_key()).unwrap(),
            _ => statement.sign_bip340(&self.holder).unwrap(),
        }
    }

    fn record(&self, seq: u64, expires: u64, mark: &str) -> Signed {
        self.sign(self.statement(self.context.signer(), seq, expires, Body::Record { uri: invoice_uri(mark) }))
    }

    fn delegation(&self, seq: u64, expires: u64, key: &Keypair) -> Signed {
        let record_key = RecordKey::Bip340(key.x_only_public_key().0);
        self.sign(self.statement(self.context.signer(), seq, expires, Body::Delegation { record_key }))
    }

    fn delegated(&self, delegation: &Signed, seq: u64, mark: &str, key: &Keypair) -> Signed {
        let signer = Signer::Delegation(delegation.statement().digest());
        let body = Body::Record { uri: invoice_uri(mark) };
        self.statement(signer, seq, LATER, body).sign_bip340(key).unwrap()
    }

    fn select(&self, texts: &[&Signed]) -> Result<Selected, NoAnswer> {
        self.context.select(&texts.iter().map(|t| t.encode()).collect::<Vec<_>>(), NOW)
    }

    /// The selection gives this record, in each of two orders of the texts.
    #[track_caller]
    fn wins(&self, record: &Signed, texts: &[&Signed]) -> bool {
        let backwards: Vec<&Signed> = texts.iter().rev().copied().collect();
        let wins = |found: &Selected| found.record == *record && found.uri == uri_of(record);
        [self.select(texts), self.select(&backwards)].iter().all(|found| found.as_ref().is_ok_and(wins))
    }

    fn gives_none(&self, texts: &[&Signed], why: NoAnswer) -> bool {
        self.select(texts) == Err(why)
    }
}

fn uri_of(record: &Signed) -> &str {
    match &record.statement().body {
        Body::Record { uri } => uri,
        Body::Delegation { .. } => panic!("not a record"),
    }
}

fn short(digest: [u8; 32]) -> String {
    digest[..4].to_lower_hex_string()
}

// The golden texts

fn golden_context(golden: &Value, holder: &str) -> Context {
    let holder = &golden["holders"][holder];
    let root = <[u8; 32]>::from_hex(text(holder, "root")).unwrap();
    let signer = text(holder, "signer");
    if let Some(outpoint) = signer.strip_prefix("utxo:") {
        let script = ScriptBuf::from_hex(text(holder, "script")).unwrap();
        Context::readable(root, ChainNet::BitcoinRegtest, text(holder, "name"), outpoint.parse().unwrap(), script)
    } else {
        Context::free(root, ChainNet::BitcoinRegtest, signer.strip_prefix("key:").unwrap().parse().unwrap())
    }
}

/// The secret key at the path that the file names.
fn golden_secret(path: &str) -> SecretKey {
    let aliases: Value = serde_json::from_str(ALIASES).unwrap();
    let seed = bip39::Mnemonic::parse(text(&aliases, "mnemonic")).unwrap().to_seed("");
    let master = bitcoin::bip32::Xpriv::new_master(NetworkKind::Test, &seed).unwrap();
    let path: bitcoin::bip32::DerivationPath = path.parse().unwrap();
    master.derive_priv(&Secp256k1::new(), &path).unwrap().private_key
}

#[test]
fn texts_of_the_rule_set() {
    let golden = golden();
    let (mut written, mut different) = (0, vec![]);
    for entry in golden["texts"].as_array().unwrap() {
        let context = golden_context(&golden, text(entry, "holder"));
        let read = Signed::parse(text(entry, "signed")).unwrap();
        // the same statement from its values, written and signed by this crate
        let s = read.statement();
        if let Body::Record { uri } = &s.body {
            match uri::invoice(uri).and_then(|invoice| uri::from_invoice(&invoice.text)) {
                Ok(again) => assert!(uri.ends_with(again.strip_prefix(uri::SCHEME).unwrap())),
                Err(e) => assert!(e == UriError::Invoice && text(entry, "name").contains("without an invoice")),
            }
        }
        let signer = if matches!(s.signer, Signer::Delegation(_)) { s.signer } else { context.signer() };
        let name = context.name().to_owned();
        let built =
            Statement { root: *context.root(), name, signer, seq: s.seq, expires: s.expires, body: s.body.clone() };
        let digest = built.digest().to_lower_hex_string();
        let signed = match (text(entry, "signed_by"), signer) {
            ("ed25519", _) => {
                let secret = <[u8; 32]>::from_hex(text(&golden["record_keys"]["ed25519"], "secret")).unwrap();
                built.sign_ed25519(&SigningKey::from_bytes(&secret)).unwrap()
            }
            ("holder", Signer::Output(_)) => {
                let holder = &golden["holders"][text(entry, "holder")];
                let script = ScriptBuf::from_hex(text(holder, "script")).unwrap();
                built.sign_bip322(&script, &golden_secret(text(holder, "path"))).unwrap()
            }
            ("holder", _) => built.sign_bip340(&keys().name(0).unwrap()).unwrap(),
            (key, _) => {
                let index = key.strip_prefix("bip340 ").unwrap().parse().unwrap();
                built.sign_bip340(&keys().record(index).unwrap()).unwrap()
            }
        };
        if (signed.encode().as_str(), digest.as_str()) != (text(entry, "signed"), text(entry, "digest")) {
            different.push(text(entry, "name"));
        }
        written += 1;
    }
    equal(
        "REQ-56",
        "golden-texts-equal",
        (written, different, golden["now"].as_u64()),
        (40, vec![], Some(NOW)),
        format!("{written} texts of records.json written and signed again with the same bytes"),
    );
}

/// The reason for each text that the parser refuses. Each one differs from a golden text in one place.
const REFUSALS: &[(TextError, &[&str])] = &[
    (TextError::NoSignature, &["no signature line"]),
    (TextError::SignatureForm, &["empty signature", "signature of more than 512 characters", "line feed at the end"]),
    (TextError::Byte, &["CR LF line ends", "tab", "NUL", "letter outside of ASCII"]),
    (TextError::Lines, &["empty first line", "field missing", "field twice", "unknown field"]),
    (TextError::Tag, &["unknown type tag", "type tag in upper case"]),
    (TextError::Field("record-key"), &["type tag of the other kind"]),
    (TextError::Field("seq"), &["fields in another order"]),
    (TextError::Hex, &["root in upper case", "root with the prefix rgb:", "transaction ID in upper case"]),
    (
        TextError::Number,
        &[
            "space after the colon",
            "space at the end of a line",
            "plus sign",
            "minus sign",
            "exponent",
            "leading zero",
            "empty number",
            "sequence number 2^53",
            "sequence number 2^64 + 1",
            "expiry 2^53",
            "output index 2^32",
            "output index with a leading zero",
            "no output index",
        ],
    ),
    (TextError::SequenceZero, &["sequence number 0"]),
    (TextError::Label(LabelError::Empty), &["empty label"]),
    (TextError::Label(LabelError::TooLong), &["label of 64 bytes"]),
    (TextError::Label(LabelError::Character), &["label in upper case", "label with the domain"]),
    (TextError::Label(LabelError::Punycode), &["label that starts with xn--"]),
    (TextError::Alias(AliasError::Checksum), &["label with the form of an alias"]),
    (TextError::SignerKind, &["unknown kind of signer"]),
    (TextError::KeyOfLabel, &["name key as the signer of a label"]),
    (TextError::OutputOfAlias, &["output as the signer of an alias"]),
    (TextError::KeyOfOtherAlias, &["key of another alias"]),
    (TextError::DelegationOfDelegation, &["delegation by a delegation"]),
    (
        TextError::RecordKey,
        &[
            "unknown type of record key",
            "record key without a type",
            "BIP 340 record key that is no point",
            "Ed25519 record key of small order",
            "Ed25519 record key that is not canonical",
        ],
    ),
    (TextError::Uri(UriError::TooLong), &["URI of more than 2048 bytes"]),
    (TextError::Uri(UriError::Scheme), &["scheme in upper case", "address in the path"]),
    (TextError::Uri(UriError::Parameter), &["empty rgb parameter", "empty parameter", "parameter without a value"]),
    (TextError::Uri(UriError::Key), &["key in upper case"]),
    (
        TextError::Uri(UriError::Address),
        &[
            "address of mainnet as a parameter",
            "address of a test network as a parameter",
            "address of regtest as a parameter",
        ],
    ),
    (TextError::Uri(UriError::Required), &["required parameter"]),
    (TextError::Uri(UriError::Character), &["space in the URI", "fragment"]),
    (TextError::Uri(UriError::Escape), &["escape in lower case", "escape that is cut off"]),
    (TextError::Uri(UriError::RgbValue), &["escape of an unreserved byte", "colon that is not escaped"]),
    (TextError::Uri(UriError::NoRgb), &["no rgb parameter"]),
    (TextError::Uri(UriError::SecondRgb), &["two rgb parameters"]),
];

#[test]
fn one_text_for_one_content() {
    let golden = golden();
    let texts: Vec<_> = golden["texts"].as_array().unwrap().iter().map(|entry| text(entry, "signed")).collect();
    let written = |signed: &str| Signed::parse(signed).map(|read| read.encode());
    let mut different: Vec<_> = texts.iter().map(|t| (t.to_string(), written(t))).collect();
    different.retain(|(signed, written)| written.as_ref() != Ok(signed));
    // each other byte at each place: the parser refuses the text, or it writes the same text
    let (mut taken, mut left) = (0, 0);
    for name in ["record 1", "delegation 1"] {
        let entry = golden["texts"].as_array().unwrap().iter().find(|t| t["name"] == name).unwrap();
        let signed = text(entry, "signed").as_bytes();
        for place in 0..signed.len() {
            for byte in (0..128).filter(|b| *b != signed[place]) {
                let mut changed = signed.to_vec();
                changed[place] = byte;
                let changed = String::from_utf8(changed).unwrap();
                match written(&changed) {
                    Ok(same) if same == changed => taken += 1,
                    Ok(other) => different.push((changed, Ok(other))),
                    Err(_) => left += 1,
                }
            }
        }
    }
    let fact =
        format!("{} texts; of all changes of one byte {taken} are written the same, {left} are refused", texts.len());
    let found = (different.first(), texts.len(), taken > 0 && left > taken);
    equal("REQ-56", "parse-and-write-equal", found, (None, 40, true), fact);

    let refusals = golden["refused"].as_object().unwrap();
    let answer = |(why, signed): (&String, &Value)| (why.clone(), Signed::parse(signed.as_str().unwrap()).err());
    let found: BTreeSet<_> = refusals.iter().map(answer).map(|answer| format!("{answer:?}")).collect();
    let reasons = REFUSALS.iter().flat_map(|(error, texts)| texts.iter().map(move |why| (why, Some(error))));
    let expected: BTreeSet<_> = reasons.map(|answer| format!("{answer:?}")).collect();
    let differences: Vec<_> = found.symmetric_difference(&expected).collect();
    let long = format!("{}{}", text(&golden["texts"][0], "signed"), "A".repeat(4096));
    assert_eq!(Signed::parse(&long), Err(TextError::TooLong));
    let zero = refusals["leading zero"].as_str().unwrap();
    assert_eq!(Signed::parse(zero), Err(TextError::Number));
    assert!(Signed::parse(&zero.replace("seq:01", "seq:1")).is_ok());
    let fact = format!("{} other forms, each refused for its own reason of {}", found.len(), REFUSALS.len());
    equal("REQ-56", "non-canonical-refused", (found.len(), differences), (68, vec![]), fact);
}

#[test]
fn selections_of_the_rule_set() {
    let golden = golden();
    let entries = golden["texts"].as_array().unwrap();
    let selections = golden["selection"].as_array().unwrap();
    for selection in selections {
        let holder = &selection["holder"];
        let signed = |name: &Value| {
            text(entries.iter().find(|t| t["holder"] == *holder && t["name"] == *name).unwrap(), "signed")
        };
        let mut texts: Vec<&str> = selection["texts"].as_array().unwrap().iter().map(signed).collect();
        let context = golden_context(&golden, holder.as_str().unwrap());
        let answer = selection["answer"].as_str().map(|_| signed(&selection["answer"]).to_owned());
        for _ in 0..2 {
            let found = context.select(&texts, NOW).ok().map(|s| s.record.encode());
            assert_eq!(found, answer, "{selection}");
            texts.reverse();
        }
    }
    assert_eq!(selections.len(), 34);
}

// Record keys

#[test]
fn record_keys_sign_records() {
    let (first, second) = (keys().record(7).unwrap(), SigningKey::from_bytes(&[5; 32]));
    let digest = |text: &Signed| short(text.statement().digest());
    for party in [paid(), free()] {
        let delegation = party.delegation(1, LATER, &first);
        let record = party.delegated(&delegation, 1, "a", &first);
        assert!(party.gives_none(&[&record], NoAnswer::NoRecord));
        let forged = party.delegated(&delegation, 1, "a", &party.holder);
        assert!(party.gives_none(&[&delegation, &forged], NoAnswer::NoRecord));
        let fact = format!("record {} under delegation {}", digest(&record), digest(&delegation));
        holds("REQ-58", "bip340-record-key-ok", party.wins(&record, &[&delegation, &record]), fact);

        let body = Body::Delegation { record_key: RecordKey::Ed25519(second.verifying_key().to_bytes()) };
        let next = party.sign(party.statement(party.context.signer(), 2, LATER, body));
        let statement = |seq, mark| {
            let signer = Signer::Delegation(next.statement().digest());
            party.statement(signer, seq, LATER, Body::Record { uri: invoice_uri(mark) })
        };
        let by_ed25519 = statement(1, "b").sign_ed25519(&second).unwrap();
        let forged = statement(3, "d").sign_ed25519(&SigningKey::from_bytes(&[6; 32])).unwrap();
        let fact = format!("record {} under delegation {}", digest(&by_ed25519), digest(&next));
        let wins = party.wins(&by_ed25519, &[&next, &by_ed25519, &forged]);
        holds("REQ-58", "ed25519-record-key-ok", wins, fact);

        // the same holder in the same context: no output moves for the new record key and the new record
        let rotated = statement(2, "c").sign_ed25519(&second).unwrap();
        let earlier = [&delegation, &record, &next, &by_ed25519];
        let steps = [
            party.wins(&record, &earlier[..2]),
            party.wins(&by_ed25519, &earlier),
            party.wins(&rotated, &[&earlier[..], &[&rotated]].concat()),
        ];
        let fact = format!(
            "records {}, {}, {} for {}",
            digest(&record),
            digest(&by_ed25519),
            digest(&rotated),
            next.statement().signer
        );
        equal("REQ-58", "rotation-without-transaction", steps, [true; 3], fact);
    }
}

#[test]
fn an_ed25519_signature_that_is_not_strict_is_refused() {
    let golden = golden();
    let entry = &golden["not_strict"];
    let read = |name: &str| {
        let texts = golden["texts"].as_array().unwrap();
        let found = texts.iter().find(|t| t["holder"] == entry["holder"] && t["name"] == *name).unwrap();
        Signed::parse(text(found, "signed")).unwrap()
    };
    let (delegation, good) = (read("other delegation 2"), read(text(entry, "text")));
    let signature = text(entry, "signature");
    let same = Signed::new(good.statement().clone(), signature.into()).unwrap();
    let context = golden_context(&golden, text(entry, "holder"));
    assert_eq!(context.check_record(Some(&delegation), &good), Ok(()));
    assert_eq!(context.check_record(Some(&delegation), &same), Err(Refused::Signature(SignatureError::Key)));
    // the equation of the signature holds
    let Body::Delegation { record_key: RecordKey::Ed25519(key) } = delegation.statement().body else { panic!() };
    let signature = <[u8; 64]>::from_hex(signature).unwrap().into();
    VerifyingKey::from_bytes(&key).unwrap().verify(&same.statement().digest(), &signature).unwrap();
}

// The selection

#[test]
fn the_highest_delegation_counts() {
    let (first, second) = (keys().record(1).unwrap(), keys().record(2).unwrap());
    for party in [paid(), free()] {
        let (d1, d2) = (party.delegation(1, LATER, &first), party.delegation(2, LATER, &second));
        let (r1, r2) = (party.delegated(&d1, 9, "old", &first), party.delegated(&d2, 1, "new", &second));
        assert!(party.wins(&r1, &[&d1, &r1]));
        let unsigned = party.delegation(3, LATER, &first).statement().clone();
        let forged = Signed::new(unsigned, d2.signature().into()).unwrap();
        holds(
            "REQ-59",
            "highest-delegation-counts",
            party.wins(&r2, &[&d1, &r1, &d2, &r2, &forged]),
            format!("seq 2 of 1, 2 and a forged 3: record {} with seq 1 counts", short(r2.statement().digest())),
        );

        let last = party.delegated(&d1, MAX_NUMBER, "last", &first);
        assert!(party.wins(&last, &[&d1, &last]));
        assert!(party.gives_none(&[&d1, &d2, &last], NoAnswer::NoRecord));
        refused(
            "REQ-59",
            "record-under-replaced-delegation-refused",
            party.context.check_record(Some(&d2), &last),
            "delegation that is not in force",
        );

        let ended = party.delegation(3, NOW, &second);
        let under = party.delegated(&ended, MAX_NUMBER, "ended", &second);
        assert!(party.context.delegation_in_force([&d1, &ended], NOW - 1) == Some(&ended));
        assert!(party.context.delegation_in_force([&d1, &ended], NOW).is_none());
        equal(
            "REQ-59",
            "expired-highest-leaves-none",
            (party.select(&[&d1, &r1]).is_ok(), party.select(&[&d1, &r1, &ended, &under])),
            (true, Err(NoAnswer::NoRecord)),
            format!("delegations 1 and 3 with the expiry {NOW} at {NOW}: no answer"),
        );
        let own = party.record(1, LATER, "own");
        holds(
            "REQ-59",
            "own-record-counts-after-delegation-expired",
            party.wins(&own, &[&d1, &r1, &ended, &under, &own]),
            format!("record {} of the holder with seq 1 counts", short(own.statement().digest())),
        );

        let mut equals = [(first, d1.clone()), (second, party.delegation(1, LATER, &second))];
        equals.sort_by_key(|(_, d)| d.statement().digest());
        let [(low_key, low), (high_key, high)] = &equals;
        let (a, b) = (party.delegated(low, 1, "low", low_key), party.delegated(high, 9, "high", high_key));
        assert!(party.wins(&b, &[high, &b, &a]));
        let digests = [low, high].map(|d| short(d.statement().digest()));
        let fact = format!("{} before {}", digests[0], digests[1]);
        holds(
            "REQ-59",
            "equal-delegations-lower-digest-wins",
            digests[0] < digests[1] && party.wins(&a, &[low, high, &a, &b]),
            fact,
        );
    }
}

#[test]
fn the_highest_record_counts() {
    for party in [paid(), free()] {
        let (r1, r2) = (party.record(1, LATER, "a"), party.record(2, LATER, "b"));
        // the sequence number of the selected record, and whether the answer has its URI
        let sequence = |texts: &[&Signed], now| {
            let texts: Vec<_> = texts.iter().map(|text| text.encode()).collect();
            let selected = party.context.select(&texts, now)?;
            Ok((selected.record.statement().seq, selected.uri == uri_of(&selected.record)))
        };
        // the signature of another record
        let forged = Signed::new(party.record(3, LATER, "c").statement().clone(), r2.signature().into()).unwrap();
        let found = [&[&r1][..], &[&r1, &r2], &[&r2, &r1], &[&r1, &r2, &forged]].map(|texts| sequence(texts, NOW));
        let fact = format!("of 1; of 1 and 2 in both orders; of 1, 2 and a forged 3: {found:?}");
        equal("REQ-60", "highest-record-counts", found, [1, 2, 2, 2].map(|seq| Ok((seq, true))), fact);
        let ended = party.record(3, NOW, "c");
        let found = [NOW - 1, NOW].map(|now| sequence(&[&r1, &r2, &ended], now));
        let fact = format!("record 3 with the expiry {NOW}, one second before and then: {found:?}");
        equal("REQ-60", "expired-highest-leaves-none", found, [Ok((3, true)), Err(NoAnswer::Expired)], fact);
        let mut equals = [r2, party.record(2, LATER, "d")];
        equals.sort_by_key(|r| r.statement().digest());
        let [low, high] = &equals;
        let digests = [low, high].map(|d| short(d.statement().digest()));
        let wins = party.wins(low, &[&r1, high, low]) && party.wins(high, &[&r1, high]);
        let fact = format!("{} before {}", digests[0], digests[1]);
        holds("REQ-60", "equal-sequence-lower-digest-wins", digests[0] < digests[1] && wins, fact);
    }
}

#[test]
fn the_invoice_of_the_winner_is_checked_and_no_other_takes_its_place() {
    let party = paid();
    let good = party.record(1, LATER, "a");
    let with = |invoice: String| {
        let body = Body::Record { uri: format!("bitcoin:?rgb={invoice}") };
        party.sign(party.statement(party.context.signer(), 2, LATER, body))
    };
    let escaped = uri_of(&good).strip_prefix("bitcoin:?rgb=").unwrap();
    assert!(party.select(&[&good, &with(escaped.into())]).is_ok());
    for (invoice, why) in [
        (escaped.replace("bcrt%3A", "bc%3A"), NoAnswer::OtherNetwork),
        (escaped.replace(&LATER.to_string(), &NOW.to_string()), NoAnswer::InvoiceExpired),
        ("no-invoice".into(), NoAnswer::Invoice(UriError::Invoice)),
    ] {
        assert!(party.gives_none(&[&good, &with(invoice)], why), "{why}");
    }
}

// Texts for another name, root, output or kind

#[test]
fn texts_for_another_name_are_refused() {
    let (party, key) = (paid(), keys().record(1).unwrap());
    let (record, delegation) = (party.record(1, LATER, "a"), party.delegation(1, LATER, &key));
    let check = |context: &Context| (context.check_record(None, &record), context.check_delegation(&delegation));
    let digests = [&record, &delegation].map(|text| short(text.statement().digest()));
    let fact = format!("record {} and delegation {} for {}", digests[0], digests[1], party.context.signer());
    equal("REQ-116", "own-texts-ok", check(&party.context), (Ok(()), Ok(())), fact);
    let paid = |root: u8, label: &str, vout: u32, holder: &Keypair| {
        Context::readable([root; 32], ChainNet::BitcoinRegtest, label, output(9, vout), script(holder))
    };
    assert_eq!(check(&paid(1, "alice", 1, &party.holder)), (Ok(()), Ok(())));
    for (case, context, why) in [
        ("other-label-refused", paid(1, "alicf", 1, &party.holder), Refused::OtherName),
        ("other-root-refused", paid(3, "alice", 1, &party.holder), Refused::OtherRoot),
        ("other-output-refused", paid(1, "alice", 2, &party.holder), Refused::OtherHolder),
    ] {
        let (of_record, of_delegation) = check(&context);
        equal("REQ-116", case, of_delegation, Err(why), format!("delegation refused: {why}"));
        refused("REQ-116", case, of_record, &why.to_string());
        let selected = context.select(&[record.encode(), delegation.encode()], NOW);
        assert_eq!(selected, Err(NoAnswer::NoRecord));
    }
    // the named output has another script
    let other_script = check(&paid(1, "alice", 1, &key));
    assert!(matches!(other_script, (Err(Refused::Signature(_)), Err(Refused::Signature(_)))), "{other_script:?}");
}

#[test]
fn a_changed_byte_is_refused() {
    let key = keys().record(1).unwrap();
    for party in [paid(), free()] {
        let delegation = party.delegation(1, LATER, &key);
        let texts = [party.record(1, LATER, "a"), delegation.clone(), party.delegated(&delegation, 1, "b", &key)];
        let check = |text: &str| {
            let read = Signed::parse(text).map_err(|e| e.to_string())?;
            let checked = match read.statement().is_record() {
                true => party.context.check_record(Some(&delegation), &read),
                false => party.context.check_delegation(&read),
            };
            checked.map_err(|e| e.to_string())
        };
        let (mut parse, mut verify, mut accepted) = (0, 0, vec![]);
        for signed in texts.map(|t| t.encode()) {
            assert_eq!(check(&signed), Ok(()));
            for place in 0..signed.len() {
                // the next digit or letter, so that many of the changed texts still parse
                let byte = signed.as_bytes()[place];
                let next = match byte {
                    b'9' => b'8',
                    b'f' | b'z' | b'Z' => byte - 1,
                    _ => byte + 1,
                };
                let mut changed = signed.clone().into_bytes();
                changed[place] = next;
                let changed = String::from_utf8(changed).unwrap();
                accepted.extend(check(&changed).is_ok().then(|| changed.clone()));
                if Signed::parse(&changed).is_ok() { verify += 1 } else { parse += 1 }
            }
        }
        let fact =
            format!("each byte of 3 texts: {parse} refused by the parser, {verify} by the signature or the name");
        let found = (accepted.first(), parse > 0 && verify > 300);
        equal("REQ-116", "changed-byte-refused", found, (None, true), fact);
    }
}

/// An offer for the name `alice` of the root, signed with this key.
fn offer(root: [u8; 32], key: &Keypair) -> SignedOffer {
    let (label, currency) = ("alice".to_owned(), Currency::Bitcoin);
    let (pay_to, refund, promise) = ("bcrt1qregistrar".to_owned(), Some("bcrt1qbuyer".to_owned()), None);
    let (end, amount, pay_until, append_until) = (256, 20_000, 206, 212);
    let token = [3; 32];
    let offer = Offer { root, label, token, end, currency, amount, pay_to, refund, pay_until, append_until, promise };
    offer.sign(key).unwrap()
}

/// One key signs a text of each kind for one root, so only the kind can be the reason of a refusal.
#[test]
fn a_text_of_one_kind_is_no_other_kind() {
    let paid = paid();
    let (root, key, network) = (*paid.context.root(), paid.holder, ChainNet::BitcoinRegtest);
    let public = key.x_only_public_key().0;
    let free = Party { context: Context::free(root, network, public), holder: key };
    let (record, delegation) = (|p: &Party| p.record(1, LATER, "a"), |p: &Party| p.delegation(1, LATER, &key));
    let (of_paid, of_free, to_key, offer) = (record(&paid), record(&free), delegation(&paid), offer(root, &key));
    let texts = [of_paid.encode(), of_free.encode(), to_key.encode(), delegation(&free).encode(), offer.write()];

    // reads a signed text as the kind with this place in `texts`
    let read = |signed: &str, kind: usize| -> Result<(), String> {
        if kind == 4 {
            let offer = SignedOffer::parse(signed).map_err(|e| e.to_string())?;
            return offer.verify(&public.serialize()).map_err(|e| e.to_string());
        }
        let text = Signed::parse(signed).map_err(|e| e.to_string())?;
        let context = if kind.is_multiple_of(2) { &paid.context } else { &free.context };
        let found = if kind < 2 { context.check_record(None, &text) } else { context.check_delegation(&text) };
        found.map_err(|e| e.to_string())
    };
    let kinds = |text: &dyn Fn(usize, usize) -> (String, usize)| -> [Vec<usize>; 5] {
        let accepted = |i: usize, j: usize| {
            let (signed, kind) = text(i, j);
            read(&signed, kind).is_ok()
        };
        std::array::from_fn(|i| (0..5).filter(|j| accepted(i, *j)).collect())
    };
    let parts = texts.each_ref().map(|signed| signed.rsplit_once("\nsig:").unwrap());
    let found = (
        kinds(&|text, kind| (texts[text].clone(), kind)),
        kinds(&|text, signature| (format!("{}\nsig:{}", parts[text].0, parts[signature].1), text)),
    );
    let itself: [Vec<usize>; 5] = std::array::from_fn(|i| vec![i]);
    let fact = format!(
        "a readable record, a free record, their delegations and an offer, by number: read as {:?}, signature of {:?}",
        found.0, found.1
    );
    equal("REQ-61", "each-kind-as-itself-ok", found, (itself.clone(), itself), fact);

    // the readable name has the text of the alias as its label
    let as_paid = Context::readable(root, network, free.context.name(), output(9, 1), script(&key));
    refused("REQ-61", "free-record-as-paid-refused", as_paid.check_record(None, &of_free), "names another holder");
    let relabeled = Statement { name: "alice".into(), ..of_free.statement().clone() };
    refused("REQ-61", "free-record-as-paid-refused", relabeled.sign_bip340(&key), "of a readable name is a name key");

    refused("REQ-61", "paid-record-as-free-refused", free.context.check_record(None, &of_paid), "for another name");
    let as_free = Statement { name: free.context.name().into(), ..of_paid.statement().clone() };
    let signed = format!("{}\nsig:{}", as_free.text(), of_paid.signature());
    refused("REQ-61", "paid-record-as-free-refused", Signed::parse(&signed), "the signer of a free name is an output");

    for party in [&paid, &free] {
        let delegation = delegation(party);
        refused(
            "REQ-61",
            "delegation-as-record-refused",
            party.context.check_record(None, &delegation),
            "not a record",
        );
        assert_eq!(party.context.check_delegation(&record(party)), Err(Refused::NotDelegation));
        assert!(party.gives_none(&[&delegation], NoAnswer::NoRecord));

        let mixed = Signed::new(record(party).statement().clone(), offer.signature().into()).unwrap();
        let found = party.context.check_record(None, &mixed);
        assert!(matches!(found, Err(Refused::Signature(_))), "{found:?}");
        // the lines of a record under the tag of an offer
        let tagged = record(party).encode().replacen("rgb-names/1/record", "rgb-names/1/offer", 1);
        refused("REQ-61", "offer-as-record-refused", Signed::parse(&tagged), "not the type tag of a record");
    }
    refused("REQ-61", "offer-as-record-refused", Signed::parse(&offer.write()), "does not have seven lines");
    assert_eq!(SignedOffer::parse(&of_paid.encode()), Err(OfferError::Tag));
}

// The numbers of the wallet

/// A wallet with its data folder, and the texts that a nameserver stores.
struct Wallet {
    party: Party,
    own: Vec<Signed>,
    indices: Vec<u32>,
    published: Vec<String>,
}

impl Wallet {
    fn new(party: Party) -> Self {
        Self { party, own: vec![], indices: vec![], published: vec![] }
    }

    fn next(&self) -> Result<rgb_names::select::Next, NoNumber> {
        let key = |i: &u32| RecordKey::Bip340(keys().record(*i).unwrap().x_only_public_key().0);
        let record_keys: Vec<RecordKey> = self.indices.iter().map(key).collect();
        let published = parse_all(&self.published);
        let known = Known { own: &self.own, published: &published, record_keys: &record_keys };
        self.party.context.next(&known, NOW)
    }

    fn keep(&mut self, text: Signed) {
        self.published.push(text.encode());
        self.own.push(text);
    }

    /// Signs what `next` asks for, up to and including one record, and returns the numbers.
    fn publish(&mut self, mark: &str) -> (Vec<u64>, Signed) {
        let mut numbers = vec![];
        loop {
            let next = self.next().unwrap();
            assert!(!next.confirm && numbers.len() < 2);
            numbers.push(next.seq);
            match next.text {
                Text::Delegation { index } => {
                    self.indices.push(index);
                    let delegation = self.party.delegation(next.seq, LATER, &keys().record(index).unwrap());
                    self.keep(delegation);
                }
                Text::Record { delegation, record_key } => {
                    let key = keys().record(*self.indices.last().unwrap()).unwrap();
                    assert_eq!(record_key, RecordKey::Bip340(key.x_only_public_key().0));
                    let body = Body::Record { uri: invoice_uri(mark) };
                    let statement = self.party.statement(Signer::Delegation(delegation), next.seq, LATER, body);
                    let record = statement.sign_bip340(&key).unwrap();
                    self.keep(record.clone());
                    return (numbers, record);
                }
            }
        }
    }

    fn in_force(&self) -> Signed {
        let texts = parse_all(&self.published);
        self.party.context.delegation_in_force(&texts, NOW).unwrap().clone()
    }

    fn selected(&self) -> Signed {
        self.party.context.select(&self.published, NOW).unwrap().record
    }
}

#[test]
fn a_thief_of_a_record_key_is_shut_out() {
    let digest = |text: &Signed| short(text.statement().digest());
    for party in [paid(), free()] {
        let mut wallet = Wallet::new(party.clone());
        assert_eq!(wallet.publish("first").0, [1, 1]);
        assert_eq!(wallet.publish("second").0, [2]);
        let mut stolen: Vec<Keypair> = vec![];
        // the last theft has the next number of the wallet, so the number alone does not end the delegation
        for (round, number) in [MAX_NUMBER, MAX_NUMBER, MAX_NUMBER, MAX_NUMBER, 2].into_iter().enumerate() {
            let old = wallet.in_force();
            stolen.push(keys().record(*wallet.indices.last().unwrap()).unwrap());
            let theft = party.delegated(&old, number, "thief", stolen.last().unwrap());
            wallet.published.push(theft.encode());
            assert_eq!(wallet.selected(), theft);
            if round % 2 == 1 {
                // a restore from the seed: the data folder is gone
                (wallet.own, wallet.indices) = (vec![], vec![]);
            }
            let (numbers, record) = wallet.publish("user");
            let new = wallet.in_force();
            let Body::Delegation { record_key } = new.statement().body else { panic!("no delegation") };
            let is_stolen = stolen.iter().any(|key| record_key == RecordKey::Bip340(key.x_only_public_key().0));
            let (theft, delegation) = (round + 1, round as u64 + 2);
            equal(
                "REQ-59",
                "stolen-key-shut-out",
                (numbers, is_stolen, digest(&wallet.selected())),
                (vec![delegation, 1], false, digest(&record)),
                format!("theft {theft} with {number}: delegation {delegation} to a new record key, record 1 counts"),
            );
            for (key, delegation) in stolen.iter().flat_map(|key| [(key, &old), (key, &new)]) {
                wallet.published.push(party.delegated(delegation, MAX_NUMBER, "thief-again", key).encode());
            }
            assert_eq!(wallet.next().unwrap().seq, 2);
            let fact = format!("record 1 also counts after {} later thefts with {MAX_NUMBER}", 2 * theft);
            equal("REQ-59", "stolen-key-shut-out", digest(&wallet.selected()), digest(&record), fact);
        }
        // with the same record key the thief wins again
        let same = party.delegation(9, LATER, &stolen[0]);
        let (user, thief) =
            (party.delegated(&same, 1, "user", &stolen[0]), party.delegated(&same, 2, "thief", &stolen[0]));
        assert!(party.wins(&thief, &[&same, &user, &thief]));
    }
}

#[test]
fn numbers_come_only_from_texts_that_verify_and_a_jump_needs_a_confirmation() {
    let party = free();
    let other = paid();
    let mut wallet = Wallet::new(party.clone());
    let is_delegation = |text: Text| matches!(text, Text::Delegation { .. });

    // texts of another key and of another name give no number
    let forged = party.statement(party.context.signer(), 5000, LATER, Body::Record { uri: invoice_uri("x") });
    wallet.published =
        vec![forged.sign_bip340(&other.holder).unwrap().encode(), other.record(6000, LATER, "x").encode()];
    assert_eq!(wallet.publish("a").0, [1, 1]);

    // a record of the holder that this wallet did not sign
    wallet.published.push(party.record(MAX_STEP, LATER, "b").encode());
    let next = wallet.next().unwrap();
    assert_eq!((next.seq, next.confirm, is_delegation(next.text)), (MAX_STEP + 1, false, false));
    wallet.published.push(party.record(MAX_STEP + 1, LATER, "c").encode());
    let next = wallet.next().unwrap();
    assert_eq!((next.seq, next.confirm, is_delegation(next.text)), (MAX_STEP + 2, true, false));

    // the same for a delegation of the holder
    let key = keys().record(3).unwrap();
    wallet.published.push(party.delegation(MAX_STEP + 1, LATER, &key).encode());
    let next = wallet.next().unwrap();
    assert_eq!((next.seq, next.confirm, is_delegation(next.text)), (MAX_STEP + 2, true, true));

    // nothing can follow a last number of the holder
    let mut blocked = Wallet::new(party.clone());
    blocked.published = vec![party.record(MAX_NUMBER, LATER, "d").encode()];
    assert_eq!(blocked.next(), Err(NoNumber::Record));
    blocked.published = vec![party.delegation(MAX_NUMBER, LATER, &key).encode()];
    assert_eq!(blocked.next(), Err(NoNumber::Delegation));
}

#[test]
fn a_new_delegation_comes_first_without_a_usable_one() {
    let party = paid();
    let mut wallet = Wallet::new(party.clone());
    wallet.publish("a");
    let key = keys().record(wallet.indices[0]).unwrap();
    let is_delegation = |wallet: &Wallet| matches!(wallet.next().unwrap().text, Text::Delegation { .. });
    assert!(!is_delegation(&wallet));
    // the wallet does not know the record key
    let indices = std::mem::take(&mut wallet.indices);
    assert!(is_delegation(&wallet));
    wallet.indices = indices;
    // the own record has the last number
    let last = party.delegated(&wallet.in_force(), MAX_NUMBER, "b", &key);
    wallet.keep(last);
    assert_eq!((is_delegation(&wallet), wallet.next().unwrap().seq), (true, 2));
    // the delegation has ended
    let mut ended = Wallet::new(party.clone());
    ended.indices = vec![1];
    ended.keep(party.delegation(4, NOW, &keys().record(1).unwrap()));
    assert_eq!((is_delegation(&ended), ended.next().unwrap().seq), (true, 5));
}

// Many texts and hostile texts

#[test]
fn no_number_of_texts_takes_the_answer_away() {
    let party = free();
    let (old_key, new_key) = (keys().record(1).unwrap(), keys().record(2).unwrap());
    // a nameserver keeps the last record under each earlier delegation
    let mut own: Vec<Signed> = (1..=400)
        .flat_map(|seq| {
            let delegation = party.delegation(seq, LATER, &old_key);
            let record = party.delegated(&delegation, MAX_NUMBER, "old", &old_key);
            [delegation, record]
        })
        .collect();
    let delegation = party.delegation(401, LATER, &new_key);
    let record = party.delegated(&delegation, 1, "new", &new_key);
    own.extend([delegation.clone(), record.clone()]);
    // a stranger adds texts of the holder and of the record key with wrong signatures and the last number
    let mut texts: Vec<String> = own.iter().map(Signed::encode).collect();
    for number in 0..400 {
        let uri = invoice_uri(&format!("stranger/{number}"));
        for signer in [party.context.signer(), Signer::Delegation(delegation.statement().digest())] {
            let statement = party.statement(signer, MAX_NUMBER, LATER, Body::Record { uri: uri.clone() });
            texts.push(statement.sign_bip340(&old_key).unwrap().encode());
        }
        texts.push(format!("no text {number}"));
    }
    // three nameservers give the same texts
    let texts = [&texts[..], &texts[..], &texts[..]].concat();
    assert_eq!(party.context.select(&texts, NOW).unwrap().record, record);
    let published = parse_all(&texts);
    assert_eq!(published.len(), own.len() + 800);
    let record_keys = [RecordKey::Bip340(new_key.x_only_public_key().0)];
    let next = party.context.next(&Known { own: &own, published: &published, record_keys: &record_keys }, NOW).unwrap();
    assert_eq!((next.seq, next.confirm, matches!(next.text, Text::Record { .. })), (2, false, true));

    // a record under a replaced delegation is dropped before its signature is read
    let replaced = party.delegated(&own[0], 1, "old", &party.holder);
    assert_eq!(party.context.check_record(Some(&delegation), &replaced), Err(Refused::NotInForce));
}

#[test]
fn hostile_texts_give_an_answer_or_a_reason() {
    let party = paid();
    let record = party.record(1, LATER, "a");

    // changes at random places, with a fixed generator
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % below as u64) as usize
    };
    let golden: Vec<String> = golden()["texts"].as_array().unwrap().iter().map(|t| text(t, "signed").into()).collect();
    let (mut parsed, mut invoices) = (0, 0);
    for round in 0..20_000 {
        let mut bytes = golden[random(golden.len())].clone().into_bytes();
        for _ in 0..=random(4) {
            let (place, length) = (random(bytes.len()), random(40));
            let end = (place + length).min(bytes.len());
            match random(4) {
                0 => bytes[place] = random(256) as u8,
                1 => drop(bytes.drain(place..end)),
                2 => bytes.splice(place..place, bytes[place..end].to_vec()).for_each(drop),
                _ => bytes[place] = b"%:~/?&=0aA\n"[random(11)],
            }
            if bytes.is_empty() {
                bytes.push(b'x');
            }
        }
        let changed = String::from_utf8_lossy(&bytes).into_owned();
        parsed += usize::from(Signed::parse(&changed).is_ok());
        if let Some(at) = changed.find("bitcoin:?") {
            let uri = changed[at..].lines().next().unwrap();
            invoices += usize::from(uri::invoice(uri).is_ok());
            // the same bytes as an invoice, without the rule for the escapes
            let _ = uri::from_invoice(&uri[9..]);
        }
        if round % 20 == 0 {
            let selected = party.context.select(&[changed, record.encode()], NOW).unwrap();
            assert_eq!(selected.record, record);
        }
    }
    assert!(parsed > 500 && invoices > 500, "{parsed} {invoices}");
}
