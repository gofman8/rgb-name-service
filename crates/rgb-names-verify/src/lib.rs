//! The state of a name and the six checks. Only the given source reaches the network.
mod history;
mod holder;
pub mod log_files;
pub mod logs;
mod name;
mod proof;
pub mod readable;
mod reason;
mod record;
#[cfg(test)]
mod test_name;
mod token;

use rgb_names::alias;
use rgb_names::root::{ChainNet, PaidRoot, RootError};
use rgb_names::select::{Context, Selected};
use rgb_names::spec::free_root_id;
use rgb_names_chain::{Source, SourceError, Unknown, Unspent};

pub use history::{MAX_CONSIGNMENT, TokenFault};
pub use name::{Held, check_name, read_name, read_state};
pub use proof::{MAX_PROOF, MAX_TEXTS, Proof, ProofFormError};
pub use reason::{Reason, Refusal};
pub use record::{NoRecord, TextFault, check_record};
pub use token::check_token;

/// The numbers of the six checks, in the order in which they run.
pub mod check {
    pub const ROOT: u8 = 1;
    pub const LABEL: u8 = 2;
    pub const LOG: u8 = 3;
    pub const HELD: u8 = 4;
    pub const TOKEN: u8 = 5;
    pub const RECORD: u8 = 6;
    /// The numbers 3 and 4 for the payments to a name.
    pub const PAYMENTS: u8 = LOG;
    pub const REPLAY: u8 = HELD;
}

/// How often the checks start again after a new block between two of them.
const READS: usize = 3;

/// A readable name that passed the six checks.
#[derive(Clone, Debug)]
pub struct Verified {
    pub held: Held,
    /// The unspent output that holds the token. Its owner holds the name.
    pub output: Unspent,
    pub selected: Selected,
    /// The server that can hide a payment or a spend. None if the source is an own node.
    pub on_trust_of: Option<String>,
}

/// Runs the six checks for a proof under the root with this contract ID. `now` is the clock in Unix seconds.
pub fn verify_paid(
    source: &dyn Source,
    root_file: &[u8],
    contract_id: &[u8; 32],
    network: ChainNet,
    proof: &Proof,
    now: u64,
) -> Result<Verified, Refusal> {
    let root = PaidRoot::read(root_file, contract_id, network).map_err(|e| Refusal::new(check::ROOT, e))?;
    verify_under(source, &root, proof, now)
}

/// The six checks under a root that the caller has read from its file.
pub fn verify_under(source: &dyn Source, root: &PaidRoot, proof: &Proof, now: u64) -> Result<Verified, Refusal> {
    if proof.root != root.contract_id() {
        let other = RootError::ContractId { found: proof.root, expected: root.contract_id() };
        return Err(Refusal::new(check::ROOT, other));
    }
    let (held, output) = held_token(source, root, proof, now)?;
    let selected = check_record(root, &proof.name, &output, &proof.texts, now).map_err(|e| e.by(source))?;
    Ok(Verified { held, output, selected, on_trust_of: source.server().map(str::to_owned) })
}

/// The checks 2 to 5 at one chain tip. The wallet of a buyer runs them on the token that it received.
pub fn held_token(source: &dyn Source, root: &PaidRoot, proof: &Proof, now: u64) -> Result<(Held, Unspent), Refusal> {
    let mut last = Refusal::new(check::TOKEN, Unknown::from(SourceError::NewBlocks)).by(source);
    for _ in 0..READS {
        let held = check_name(source, root, &proof.name, now)?;
        let consignment = proof.consignment.as_deref().unwrap_or_default();
        match check_token(source, root, &proof.name, &held, consignment, now) {
            Err(refusal) if refusal.reason == Unknown::from(SourceError::OtherTip).into() => last = refusal,
            result => return result.map(|output| (held, output)),
        }
    }
    Err(last)
}

/// Checks a free name: the root of the network, the alias and the record. The answer rests on no other party.
pub fn verify_free<T: AsRef<str>>(network: ChainNet, name: &str, texts: &[T], now: u64) -> Result<Selected, Refusal> {
    let root = free_root_id(network).ok_or_else(|| Refusal::new(check::ROOT, RootError::UnknownNetwork(network)))?;
    let key = alias::decode(name).map_err(|e| Refusal::new(check::LABEL, e))?;
    record::select(&Context::free(root, network, key), texts, now)
}

#[cfg(test)]
mod tests {
    use bitcoin::Network;
    use bitcoin::key::Keypair;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use rgb_names::alias::AliasError;
    use rgb_names::label::LabelError;
    use rgb_names::replay::NameState;
    use rgb_names::select::{NoAnswer, Refused};
    use rgb_names::text::{RecordKey, SignatureError, Signed, Signer, Statement, TextError};

    use super::*;
    use crate::test_name::{Call, Key, NAME, NETWORK, NOW, TestName, record, root};

    /// A name whose token moved once, from the first key to the second one.
    fn sold() -> (TestName, Key, Key) {
        let (seller, buyer) = (Key::new(2), Key::new(3));
        let mut name = TestName::new(&seller);
        let tx = name.transfer(&buyer);
        name.chain.add(&tx);
        name.chain.height += 1;
        (name, seller, buyer)
    }

    fn key_pair(byte: u8) -> Keypair {
        Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
    }

    fn verify(name: &TestName, proof: &Proof) -> Result<Verified, Refusal> {
        verify_paid(&name.chain, &name.root_file, &name.root.contract_id(), NETWORK, proof, NOW)
    }

    /// The refusal of a check that asks no server.
    #[track_caller]
    fn fails<T: std::fmt::Debug>(result: Result<T, Refusal>, check: u8, reason: impl Into<Reason>) {
        assert_eq!(result.unwrap_err(), Refusal::new(check, reason));
    }

    const SERVER: &str = "server:50002";

    /// The refusal of a check that rests on the answers of the server.
    #[track_caller]
    fn fails_by_server<T: std::fmt::Debug>(result: Result<T, Refusal>, check: u8, reason: impl Into<Reason>) {
        let expected = Refusal { on_trust_of: Some(SERVER.into()), ..Refusal::new(check, reason) };
        assert_eq!(result.unwrap_err(), expected);
    }

    #[test]
    fn a_proof_that_passes_the_six_checks() {
        let (mut name, _, buyer) = sold();
        let signed = name.record(&buyer, 1);
        let proof = name.proof(&[&signed]);
        let verified = verify(&name, &proof).unwrap();
        assert_eq!(verified.selected.record, signed);
        assert_eq!((verified.output.outpoint, &verified.output.output.script_pubkey), (name.output, &buyer.1));
        assert_eq!(verified.held.holder.owner.outpoint, name.owner);
        assert_eq!(verified.held.token, name.contract_id().to_byte_array());
        assert_eq!(verified.held.holder.expiry, name.chain.height + name.root.numbers().term_unit - 3);
        assert_eq!(verified.on_trust_of, None);
        name.chain.server = Some(SERVER.into());
        assert_eq!(verify(&name, &proof).unwrap().on_trust_of.as_deref(), Some(SERVER));
    }

    #[test]
    fn a_source_of_another_network_gives_no_state() {
        let (mut name, _, buyer) = sold();
        let good = name.proof(&[&name.record(&buyer, 1)]);
        for network in [Network::Bitcoin, Network::Testnet, Network::Testnet4, Network::Signet] {
            name.chain.network = Some(network);
            let unknown = verify(&name, &good);
            assert!(unknown.as_ref().unwrap_err().is_unknown());
            fails(unknown, check::PAYMENTS, SourceError::Network);
        }
        assert!(name.chain.asked.lock().unwrap().is_empty(), "the source gets no question");
        name.chain.network = Some(Network::Regtest);
        assert!(verify(&name, &good).is_ok());
    }

    #[test]
    fn each_refusal_names_the_server_that_it_rests_on() {
        let (mut name, seller, buyer) = sold();
        let good = name.proof(&[&name.record(&buyer, 1)]);
        let by_seller = name.proof(&[&name.record(&seller, 2)]);
        name.chain.server = Some(SERVER.into());
        assert_eq!(verify(&name, &good).unwrap().on_trust_of.as_deref(), Some(SERVER));

        fails(
            verify(&name, &Proof { root: [1; 32], ..good.clone() }),
            check::ROOT,
            RootError::ContractId { found: [1; 32], expected: name.root.contract_id() },
        );
        fails(verify(&name, &Proof { name: "xn--a".into(), ..good.clone() }), check::LABEL, LabelError::Punycode);
        name.chain.fault = Some((Call::Payments, SourceError::HistoryCut));
        fails_by_server(verify(&name, &good), check::PAYMENTS, SourceError::HistoryCut);
        name.chain.fault = None;
        fails_by_server(
            verify(&name, &Proof { name: "bobby".into(), ..good.clone() }),
            check::REPLAY,
            Unknown::Untrusted(SERVER.into()),
        );
        fails_by_server(verify(&name, &Proof { consignment: None, ..good.clone() }), check::TOKEN, TokenFault::None);
        let genesis = Some(TestName::new(&seller).consignment());
        let former = verify(&name, &Proof { consignment: genesis, ..good.clone() });
        fails_by_server(former, check::TOKEN, TokenFault::Spent(name.owner));
        let record = verify(&name, &by_seller).unwrap_err();
        assert_eq!((record.check, record.on_trust_of.as_deref()), (check::RECORD, Some(SERVER)));
        assert!(record.to_string().starts_with("check 6 (record, on trust of server:50002): no record verifies"));

        // a server that hides a renewal gives the same answer
        name.chain.height = verify(&name, &good).unwrap().held.holder.expiry + 1;
        fails_by_server(verify(&name, &good), check::REPLAY, Reason::NotHeld(NameState::Grace));
    }

    #[test]
    fn each_check_refuses_a_proof_that_passes_the_checks_before_it() {
        let (mut name, seller, buyer) = sold();
        let good = name.proof(&[&name.record(&buyer, 1)]);
        assert!(verify(&name, &good).is_ok());

        let (other, other_file) = root(9);
        let (found, expected) = (other.contract_id(), name.root.contract_id());
        let other_id = RootError::ContractId { found, expected };
        fails(verify_paid(&name.chain, &other_file, &expected, NETWORK, &good, NOW), check::ROOT, other_id.clone());
        fails(verify(&name, &Proof { root: found, ..good.clone() }), check::ROOT, other_id);
        let signet = verify_paid(&name.chain, &name.root_file, &expected, ChainNet::BitcoinSignet, &good, NOW);
        let other_network = RootError::OtherNetwork { found: NETWORK, expected: ChainNet::BitcoinSignet };
        fails(signet, check::ROOT, other_network);

        fails(verify(&name, &Proof { name: "xn--a".into(), ..good.clone() }), check::LABEL, LabelError::Punycode);

        name.chain.fault = Some((Call::Payments, SourceError::HistoryCut));
        let unknown = verify(&name, &good);
        assert!(unknown.as_ref().unwrap_err().is_unknown());
        fails(unknown, check::PAYMENTS, SourceError::HistoryCut);
        name.chain.fault = None;

        fails(
            verify(&name, &Proof { name: "bobby".into(), ..good.clone() }),
            check::REPLAY,
            Reason::NotHeld(NameState::Free),
        );
        name.chain.server = Some(SERVER.into());
        let unknown = verify(&name, &Proof { name: "bobby".into(), ..good.clone() });
        assert!(unknown.as_ref().unwrap_err().is_unknown());
        fails_by_server(unknown, check::REPLAY, Unknown::Untrusted(SERVER.into()));
        name.chain.server = None;

        fails(verify(&name, &Proof { consignment: None, ..good.clone() }), check::TOKEN, TokenFault::None);
        let genesis = TestName::new(&seller).consignment();
        fails(
            verify(&name, &Proof { consignment: Some(genesis), ..good.clone() }),
            check::TOKEN,
            TokenFault::Spent(name.owner),
        );

        let by_seller = name.proof(&[&name.record(&seller, 2)]);
        let refused = verify(&name, &by_seller).unwrap_err();
        assert!(matches!(&refused.reason, Reason::Record(no) if no.why == NoAnswer::NoRecord), "{refused}");
        assert!(
            refused
                .to_string()
                .starts_with("check 6 (record): no record verifies for this root, name and holder; text 0: ")
        );
        assert_eq!((refused.check, refused.is_unknown()), (check::RECORD, false));

        let height = name.chain.height;
        let expiry = verify(&name, &good).unwrap().held.holder.expiry;
        name.chain.height = expiry;
        assert!(verify(&name, &good).is_ok());
        name.chain.height += 1;
        fails(verify(&name, &good), check::REPLAY, Reason::NotHeld(NameState::Grace));
        name.chain.height = height;
        assert!(verify(&name, &good).is_ok());
    }

    #[test]
    fn a_new_block_between_two_checks_starts_them_again() {
        let (mut name, _, buyer) = sold();
        let good = name.proof(&[&name.record(&buyer, 1)]);
        // each read takes the tip twice, and the checks read the payments first
        name.chain.arrivals = vec![3];
        assert_eq!(verify(&name, &good).unwrap().held.reading.tip.height, name.chain.height + 1);
        let (mut name, _, _) = sold();
        name.chain.arrivals = vec![3, 7, 11];
        let unknown = verify(&name, &good);
        assert!(unknown.as_ref().unwrap_err().is_unknown());
        fails(unknown, check::TOKEN, SourceError::OtherTip);
    }

    #[test]
    fn each_text_that_does_not_count_has_its_reason() {
        let (name, seller, buyer) = sold();
        let key =
            Keypair::from_secret_key(&Secp256k1::new(), &bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap());
        let record_key = RecordKey::Bip340(key.x_only_public_key().0);
        let at_first = TestName::new(&seller);
        let old = at_first.delegation(&seller, 1, record_key);
        let under = |delegation: &Signed| {
            let signer = Signer::Delegation(delegation.statement().digest());
            name.statement(signer, 5, record()).sign_bip340(&key).unwrap()
        };
        let texts = [&old, &under(&old), &at_first.record(&seller, 9)];
        let mut proof = name.proof(&texts);
        proof.texts.push("no text".into());
        let refused: [TextFault; 4] = [
            Refused::OtherHolder.into(),
            Refused::NotInForce.into(),
            Refused::OtherHolder.into(),
            TextError::NoSignature.into(),
        ];
        let no = NoRecord { why: NoAnswer::NoRecord, texts: refused.into_iter().enumerate().collect() };
        fails(verify(&name, &proof), check::RECORD, no);

        let new = name.delegation(&buyer, 1, record_key);
        let signed = under(&new);
        let proof = name.proof(&[&old, &new, &signed]);
        let selected = verify(&name, &proof).unwrap().selected;
        assert_eq!((selected.record, selected.delegation), (signed, Some(new.clone())));
        // after its end a delegation gives no record, also one that lives longer
        let later = NOW + 1;
        let mut ending = new.statement().clone();
        ending.expires = later;
        let ending = buyer.sign(ending);
        let signed = under(&ending);
        assert!(signed.statement().expires > later);
        let proof_of_ending = name.proof(&[&ending, &signed]);
        let at =
            |now| verify_paid(&name.chain, &name.root_file, &name.root.contract_id(), NETWORK, &proof_of_ending, now);
        assert_eq!(at(NOW).unwrap().selected.delegation, Some(ending));
        let no = NoRecord { why: NoAnswer::NoRecord, texts: vec![(1, Refused::NotInForce.into())] };
        fails(at(later), check::RECORD, no);
        // the texts of a stranger do not take the answer away
        let junk = (0..1_000).map(|n| n.to_string());
        let many = Proof { texts: junk.chain(proof.texts.iter().cloned()).collect(), ..proof.clone() };
        assert_eq!(verify(&name, &many).unwrap().selected, verify(&name, &proof).unwrap().selected);
    }

    #[test]
    fn a_free_name_needs_no_source() {
        let (key, other) = (key_pair(5), key_pair(6));
        let public = key.x_only_public_key().0;
        let name = alias::encode(&public);
        let root = free_root_id(NETWORK).unwrap();
        let statement = || Statement {
            root,
            name: name.clone(),
            signer: Signer::NameKey(public),
            seq: 1,
            expires: NOW + 1,
            body: record(),
        };
        let signed = statement().sign_bip340(&key).unwrap();
        let texts = [signed.encode()];
        assert_eq!(verify_free(NETWORK, &name, &texts, NOW).unwrap().record, signed);

        let custom = ChainNet::BitcoinSignetCustom;
        fails(verify_free(custom, &name, &texts, NOW), check::ROOT, RootError::UnknownNetwork(custom));
        fails(verify_free(NETWORK, NAME, &texts, NOW), check::LABEL, AliasError::Length);
        let refused = |fault: Refused| NoRecord { why: NoAnswer::NoRecord, texts: vec![(0, fault.into())] };
        let other_name = alias::encode(&other.x_only_public_key().0);
        fails(verify_free(NETWORK, &other_name, &texts, NOW), check::RECORD, refused(Refused::OtherName));
        let by_other = [statement().sign_bip340(&other).unwrap().encode()];
        fails(verify_free(NETWORK, &name, &by_other, NOW), check::RECORD, refused(SignatureError::Key.into()));
        fails(verify_free(ChainNet::BitcoinSignet, &name, &texts, NOW), check::RECORD, refused(Refused::OtherRoot));
        fails(
            verify_free(NETWORK, &name, &texts, NOW + 1),
            check::RECORD,
            NoRecord { why: NoAnswer::Expired, texts: vec![] },
        );
    }
}
