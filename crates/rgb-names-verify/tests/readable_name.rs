//! The six checks of a readable name on a made-up chain.
use bitcoin::Network;
use bitcoin::hex::DisplayHex;
use rgb_names::audit_log::file;
use rgb_names::label::LabelError;
use rgb_names::root::RootError;
use rgb_names::select::{NoAnswer, Refused};
use rgb_names::text::{RecordKey, Signed, Signer, Statement, TextError};
use rgb_names_chain::SourceError;
use rgb_names_check::{equal, holds, refused};
use rgb_names_testkit::registrar::{Takes, key_pair};
use rgb_names_testkit::token::{NOW, pay};
use rgb_names_testkit::{Asked, NETWORK, Owner, RULE_SET, Registrar, SoldName, TestSource, entry, regtest_rules, sale};
use rgb_names_verify::logs::{Copy, Says};
use rgb_names_verify::readable::{Logs, prove, verify};
use rgb_names_verify::{NoRecord, Proof, Reason, Refusal, TextFault, TokenFault, check};
use rgbstd::{ChainNet, Operation};

const START: u32 = 1_000;
const END: u32 = START + 50;
const DEPTH: u8 = 2;
const SERVER: &str = "server:50002";

/// `alice` with the holder 1, and `bobby` in a later append, so no log coin decides about `alice`.
fn sold() -> SoldName {
    let registrar = Registrar::new(regtest_rules(DEPTH), START - 1);
    let mut name = SoldName::new(registrar, "alice", Owner::new(21), END);
    name.registrar.append(&[entry(&[sale("bobby", 1, END)])]);
    name.settle();
    name
}

/// The token moved twice, to the holders 2 and 3.
fn moved() -> SoldName {
    let mut name = sold();
    name.move_to(Owner::new(22));
    name.move_to(Owner::new(23));
    name
}

fn without_proofs(name: &SoldName) -> Proof {
    let bundles = name.token.bundles.clone();
    let history = file::assemble(&name.token.genesis, bundles).unwrap();
    Proof { consignment: Some(file::save(&history).unwrap()), ..name.proof() }
}

/// The source that a check changes before it runs.
fn source(name: &SoldName, change: impl FnOnce(&mut TestSource)) -> TestSource {
    let mut source = name.source();
    change(&mut source);
    source
}

fn server(name: &SoldName, no_trust: bool) -> TestSource {
    source(name, |s| (s.server, s.no_trust) = (Some(SERVER.into()), no_trust))
}

#[test]
fn a_name_that_passes_the_six_checks() {
    let last_append = SoldName::new(Registrar::new(regtest_rules(DEPTH), START - 1), "alice", Owner::new(21), END);
    // a link can still drop the last append
    assert!(!last_append.verify(&last_append.source(), &last_append.proof()).unwrap().holder.is_final);
    let name = sold();
    let proof = name.proof();
    assert_eq!(proof.consignment, None);
    let found = name.verify(&name.source(), &proof).unwrap();
    let fact = format!("without a history the first coin {} of the log has the token", found.holder.output.outpoint);
    let coin = found.holder.output.outpoint;
    equal("REQ-112", "unmoved-token-needs-no-consignment", coin, name.first.first_coin, &fact);
    equal("REQ-113", "good-coin-resolves", found.selected.record, name.record(1), &fact);

    let name = moved();
    let found = name.verify(&name.source(), &name.proof()).unwrap();
    let holder = &found.holder;
    let fact = format!("2 moves from {} to {}", name.first.first_coin, holder.output.outpoint);
    equal("REQ-112", "moved-token-ok", holder.output.outpoint, name.token.coin, fact);
    let script = holder.output.output.script_pubkey.clone();
    let fact = format!("the output {} pays {script}", holder.output.outpoint);
    equal("REQ-114", "holder-output-shown", script, name.owner.script.clone(), fact);

    assert_eq!(holder.token, name.token.genesis.contract_id());
    assert_eq!((holder.held.first, holder.held.end, holder.is_final), (name.first, END, true));
    assert_eq!(holder.newest.height, u64::from(name.registrar.chain.height()));
    assert_eq!((found.selected.record, &holder.on_trust_of), (name.record(1), &None));
    // the checks 1 to 5 give the same holder and do not look at the texts
    let no_texts = Proof { texts: vec!["no text".into()], ..name.proof() };
    assert_eq!(name.holder(&name.source(), &no_texts).unwrap(), *holder);
    assert_eq!(name.verify(&server(&name, false), &name.proof()).unwrap().holder.on_trust_of.as_deref(), Some(SERVER));
}

#[test]
fn each_check_fails_alone_with_its_number() {
    let (name, good, source) = (moved(), moved().proof(), moved().source());
    assert!(name.verify(&source, &good).is_ok() && !source.asked().is_empty());
    let refusal = |changed: Proof| name.verify(&source, &changed).unwrap_err();
    let of_logs = |change: &dyn Fn(&mut Logs)| {
        name.with_logs(|logs| {
            let mut logs = *logs;
            change(&mut logs);
            verify(&source, &logs, &good, NOW).unwrap_err()
        })
    };
    let expected = name.registrar.root().to_byte_array();
    let root = |fault: RootError| (check::ROOT, Reason::Root(fault), None);
    let found = |refusal: Refusal| (refusal.check, refusal.reason.clone(), refusal.says());

    let other = refusal(Proof { root: [1; 32], ..good.clone() });
    assert_eq!(other.to_string().split(':').next(), Some("check 1 (root)"));
    assert_eq!(found(other), root(RootError::ContractId { found: [1; 32], expected }));
    let signet = found(of_logs(&|logs| logs.network = ChainNet::BitcoinSignet));
    assert_eq!(signet, root(RootError::OtherNetwork { found: NETWORK, expected: ChainNet::BitcoinSignet }));
    let rule_set = found(of_logs(&|logs| logs.rule_set = &[0x12; 32]));
    assert_eq!(rule_set, root(RootError::RuleSet { found: RULE_SET, expected: [0x12; 32] }));

    // the copy holds the log behind the link, and somebody shows it as the root
    let mut linked = moved();
    linked.registrar.link(Takes::Right);
    let (first, next) = (linked.registrar.root(), linked.registrar.log().id());
    let refusal_of_next = linked.with_logs(|logs| {
        let proof = Proof { root: next.to_byte_array(), ..linked.proof() };
        verify(&source, &Logs { root: next, ..*logs }, &proof, NOW).unwrap_err()
    });
    assert_eq!(found(refusal_of_next), root(RootError::NextLog(first.to_byte_array().to_lower_hex_string())));

    let label = |fault: LabelError| (check::LABEL, Reason::Label(fault), None);
    let punycode = refusal(Proof { name: "xn--a".into(), ..good.clone() });
    assert_eq!(punycode.to_string().split(':').next(), Some("check 2 (label)"));
    assert_eq!(found(punycode), label(LabelError::Punycode));
    let mut rules = regtest_rules(DEPTH);
    rules.smallest_label = 6;
    let short = SoldName::new(Registrar::new(rules, START - 1), "alice", Owner::new(21), END);
    assert_eq!(found(short.verify(&short.source(), &short.proof()).unwrap_err()), label(LabelError::BelowMinimum));

    assert!(source.asked().is_empty(), "the checks 1 and 2 ask nothing");

    let empty = Copy::default();
    let missing = name.with_logs(|logs| verify(&source, &Logs { copy: &empty, ..*logs }, &good, NOW)).unwrap_err();
    assert_eq!(missing.to_string(), "check 3 (log): the copy of the logs does not hold the log of the root");
    assert_eq!(found(missing), (check::LOG, Reason::NoLog, Some(Says::NotProven)));

    let free = refusal(Proof { name: "carol".into(), ..good.clone() });
    assert_eq!(free.to_string(), "check 4 (held): the name is not held: the log says free");
    assert_eq!(found(free), (check::HELD, Reason::Log(Says::Free.into()), Some(Says::Free)));

    let spent = refusal(Proof { consignment: None, ..good.clone() });
    assert_eq!(spent.to_string().split(':').next(), Some("check 5 (token)"));
    let gone = TokenFault::Gone(name.first.first_coin);
    assert_eq!(found(spent), (check::TOKEN, gone.into(), Some(Says::NotProven)));

    // the holder before this one signs for the output of the holder
    let other = SoldName { owner: Owner::new(22), ..name.clone() };
    let no_record = refusal(Proof { texts: vec![other.record(1).encode()], ..good.clone() });
    assert!(no_record.to_string().starts_with("check 6 (record): no record verifies"), "{no_record}");
    assert_eq!((no_record.check, no_record.says()), (check::RECORD, None));
    let late = name.record(1).statement().expires;
    let at = |now: u64| name.with_logs(|logs| verify(&source, logs, &good, now));
    assert!(at(late - 1).is_ok());
    let expired = at(late).unwrap_err().to_string();
    assert!(expired.starts_with("check 6 (record): the record that counts has expired"), "{expired}");
}

/// The answer that a program shows for a name.
fn answer(name: &SoldName, source: &TestSource) -> Says {
    match name.holder(source, &name.proof()) {
        Ok(holder) => Says::Held(holder.held),
        Err(refusal) => refusal.says().unwrap(),
    }
}

#[test]
fn a_program_reads_each_answer_of_the_log() {
    let mut name = sold();
    assert!(matches!(answer(&name, &name.source()), Says::Held(held) if held.end == END));
    let at = |name: &mut SoldName, height: u32| {
        name.registrar.chain.mine_to(height);
        answer(name, &name.source())
    };
    let old = source(&name, |s| s.chain.get_mut().unwrap().is_old = true);
    let refusal = name.holder(&old, &name.proof()).unwrap_err();
    assert_eq!((refusal.check, refusal.reason.clone()), (check::LOG, SourceError::InitialDownload.into()));
    assert_eq!((refusal.says(), refusal.is_unknown()), (Some(Says::Unknown), true));

    let mut waits = name.clone();
    waits.label = "carol".into();
    assert_eq!(answer(&waits, &waits.source()), Says::Free);
    waits.registrar.append(&[entry(&[sale("carol", 2, END)])]);
    assert_eq!(answer(&waits, &waits.source()), Says::Pending);

    assert!(matches!(at(&mut name, END), Says::Held(_)));
    let last = END + name.registrar.rules.grace.first;
    assert_eq!([END + 1, last - 1, last].map(|height| at(&mut name, height)), [Says::Ended, Says::Ended, Says::Free]);
    // the append behind the copy of the reader spent the log coin
    let stale = name.registrar.files().copy();
    name.registrar.append(&[entry(&[sale("dave", 3, last + 20)])]);
    let source = name.source();
    let refusal = name.with_logs(|logs| verify(&source, &Logs { copy: &stale, ..*logs }, &name.proof(), NOW));
    assert_eq!(refusal.unwrap_err().says(), Some(Says::NotProven));
}

#[test]
fn an_error_at_any_question_is_the_answer_unknown() {
    let (sold, moved) = (sold(), moved());
    let mut open = SoldName::new(Registrar::new(regtest_rules(DEPTH), START - 1), "alice", Owner::new(21), END);
    open.move_to(Owner::new(22));
    let cases =
        [(&sold, sold.proof()), (&moved, moved.proof()), (&moved, without_proofs(&moved)), (&open, open.proof())];
    for (n, (name, proof)) in cases.iter().enumerate() {
        let good = name.source();
        let expected = name.holder(&good, proof).unwrap();
        let asked = good.asked();
        let mut checks = vec![];
        for (number, question) in asked.iter().enumerate() {
            let refusal = name.verify(&source(name, |s| s.fails_at = Some(number)), proof).unwrap_err();
            assert_eq!(refusal.reason, SourceError::TimeOut.into(), "case {n}, {question:?}");
            assert_eq!((refusal.is_unknown(), refusal.says()), (true, Some(Says::Unknown)));
            checks.push(refusal.check);
        }
        assert!(checks.contains(&check::LOG) && checks.contains(&check::TOKEN), "case {n}: {checks:?} {asked:?}");
        let more = source(name, |s| s.fails_at = Some(asked.len()));
        assert_eq!(name.verify(&more, proof).unwrap().holder, expected);
    }
}

#[test]
fn a_new_block_between_two_questions_starts_again() {
    let name = moved();
    let (good, proof) = (name.source(), name.proof());
    let expected = name.holder(&good, &proof).unwrap();
    let questions = good.asked().len();
    let spend = pay(name.token.coin, &Owner::new(9).script);
    for number in 0..questions - 1 {
        let empty = source(&name, |s| s.blocks_behind = vec![number]);
        let found = name.verify(&empty, &proof).unwrap().holder;
        assert_eq!((found.newest.height, found.output), (expected.newest.height + 1, expected.output.clone()));
        // the block that comes behind a question spends the output of the holder
        let spent = source(&name, |s| (s.blocks_behind, s.next) = (vec![number], vec![spend.clone()]));
        let refusal = name.verify(&spent, &proof).unwrap_err();
        assert_eq!(refusal.reason, TokenFault::Gone(name.token.coin).into(), "question {number}");
    }
    let every = source(&name, |s| s.blocks_behind = (0..10_000).collect());
    let refusal = name.verify(&every, &proof).unwrap_err();
    assert_eq!((refusal.check, refusal.says()), (check::LOG, Some(Says::Unknown)));
    assert_eq!(refusal.reason, SourceError::NewBlocks.into());
}

#[test]
fn a_pruned_node_answers_every_question() {
    let mut name = moved();
    let pruned = |name: &SoldName| source(name, |s| s.pruned = true);
    let node = pruned(&name);
    let found = name.verify(&node, &name.proof()).unwrap().holder;
    assert_eq!(found.output.outpoint, name.token.coin);
    let asked = node.asked();
    let of_output = |asked: &&Asked| !matches!(asked, Asked::Newest | Asked::Header(_));
    let coin = name.token.coin;
    let expected =
        [Asked::Unspent { coin, waiting: true }, Asked::Unspent { coin, waiting: false }, Asked::Output(coin)];
    assert_eq!(asked.iter().filter(of_output).copied().collect::<Vec<_>>(), expected);
    // the headers of the last append and of the two moves
    assert_eq!(asked.iter().filter(|asked| matches!(asked, Asked::Header(_))).count(), 3, "{asked:?}");

    let unknown = name.verify(&pruned(&name), &without_proofs(&name)).unwrap_err();
    assert_eq!((unknown.check, unknown.says()), (check::TOKEN, Some(Says::Unknown)));
    // the node says that an output is gone without an index
    name.registrar.mine(&pay(coin, &Owner::new(9).script));
    let refusal = name.verify(&pruned(&name), &name.proof()).unwrap_err();
    assert_eq!((refusal.reason.clone(), refusal.says()), (TokenFault::Gone(coin).into(), Some(Says::NotProven)));
}

#[test]
fn a_history_with_the_proofs_of_the_holder_needs_no_index() {
    let name = moved();
    let bare = without_proofs(&name).consignment.unwrap();
    let pruned = source(&name, |s| s.pruned = true);
    let holder = |consignment| name.verify(&pruned, &Proof { consignment: Some(consignment), ..name.proof() });
    assert_eq!(holder(bare.clone()).unwrap_err().check, check::TOKEN);
    let of_node = prove(&name.source(), &bare, NOW).unwrap();
    assert_eq!(Some(&of_node), name.consignment().as_ref());
    assert_eq!(holder(of_node.clone()).unwrap().holder.output.outpoint, name.token.coin);
    // a server of a holder gives the same, and a new block starts again
    assert_eq!(prove(&server(&name, true), &bare, NOW), Ok(of_node.clone()));
    assert_eq!(prove(&source(&name, |s| s.blocks_behind = vec![1]), &bare, NOW), Ok(of_node.clone()));

    // a source that does not show the block takes an old proof away
    let first = name.token.bundles[0].tx.compute_txid();
    let part = prove(&source(&name, |s| s.hidden = Some(first)), &of_node, NOW).unwrap();
    let proofs = |bytes: &[u8]| {
        let history = file::load(bytes, bytes.len()).unwrap();
        history.bundles.iter().map(|witness| witness.spv_proof.is_some()).collect::<Vec<_>>()
    };
    assert_eq!([&bare, &of_node, &part].map(|file| proofs(file)), [[false; 2], [true; 2], [false, true]]);
    let refusal = prove(&source(&name, |s| s.fails_at = Some(1)), &bare, NOW).unwrap_err();
    assert_eq!((refusal.check, refusal.reason), (check::TOKEN, SourceError::TimeOut.into()));
    assert!(prove(&name.source(), &bare[1..], NOW).unwrap_err().to_string().contains("no RGB file"));
}

#[test]
fn a_server_without_trust_proves_a_fault_and_no_holder() {
    let mut name = moved();
    let proof = name.proof();
    let found = |name: &SoldName, change: &dyn Fn(&mut TestSource)| {
        let mut server = server(name, true);
        change(&mut server);
        let refusal = name.verify(&server, &proof).unwrap_err();
        assert_eq!((refusal.check, refusal.on_trust_of.as_deref()), (check::TOKEN, Some(SERVER)));
        (refusal.reason.clone(), refusal.says().unwrap())
    };
    let no_trust = SourceError::NoTrust(SERVER.into());
    assert_eq!(found(&name, &|_| {}), (no_trust.into(), Says::Unknown));
    let coin = name.token.coin;
    let hidden = Reason::Unproven(TokenFault::NoOutput(coin));
    assert_eq!(found(&name, &|s| s.hidden = Some(coin.txid)), (hidden, Says::Unknown));
    let spend = pay(coin, &Owner::new(9).script);
    name.registrar.mine(&spend);
    assert_eq!(found(&name, &|_| {}), (Reason::Unproven(TokenFault::Spent(coin)), Says::Unknown));
    let proven = (TokenFault::Spent(coin).into(), Says::NotProven);
    assert_eq!(found(&name, &|s| s.spender = Some(spend.compute_txid())), proven);
}

#[test]
fn a_source_of_another_network_gets_no_question() {
    let name = moved();
    for network in [Network::Bitcoin, Network::Testnet, Network::Testnet4, Network::Signet] {
        let other = source(&name, |s| s.network = network);
        let refusal = name.verify(&other, &name.proof()).unwrap_err();
        assert_eq!((refusal.check, refusal.reason.clone()), (check::LOG, SourceError::Network.into()));
        assert!(refusal.is_unknown() && other.asked().is_empty());
    }
}

#[test]
fn each_text_that_does_not_count_has_its_reason() {
    let mut name = sold();
    let key = key_pair(31);
    let record_key = RecordKey::Bip340(key.x_only_public_key().0);
    let under = |name: &SoldName, delegation: &Signed| {
        let signer = Signer::Delegation(delegation.statement().digest());
        let body = name.record(5).statement().body.clone();
        Statement { signer, ..name.statement(5, body) }.sign_bip340(&key).unwrap()
    };
    // the first holder signed these texts
    let (old, record) = (name.delegation(1, record_key), name.record(9));
    let of_old = under(&name, &old);
    name.move_to(Owner::new(22));
    let source = name.source();
    let with = |texts: &[&Signed], more: &[String]| {
        let texts = texts.iter().map(|text| text.encode()).chain(more.iter().cloned()).collect();
        name.verify(&source, &Proof { texts, ..name.proof() })
    };
    let expected: [TextFault; 4] = [
        Refused::OtherHolder.into(),
        Refused::NotInForce.into(),
        Refused::OtherHolder.into(),
        TextError::NoSignature.into(),
    ];
    let expected = NoRecord { why: NoAnswer::NoRecord, texts: expected.into_iter().enumerate().collect() };
    let refusal = with(&[&old, &of_old, &record], &["no text".into()]).unwrap_err();
    assert_eq!((refusal.check, refusal.reason), (check::RECORD, expected.into()));

    let new = name.delegation(1, record_key);
    let signed = under(&name, &new);
    let good = with(&[&old, &new, &signed], &[]).unwrap().selected;
    assert_eq!((&good.record, &good.delegation), (&signed, &Some(new.clone())));
    // the texts of a stranger do not take the answer away
    let junk: Vec<_> = (0..1_000).map(|n| n.to_string()).collect();
    assert_eq!(with(&[&old, &new, &signed], &junk).unwrap().selected, good);
    // a delegation that has ended gives no record, also one that lives longer
    let ended = Statement { expires: NOW, ..new.statement().clone() };
    let ended = name.owner.sign(ended);
    let signed = under(&name, &ended);
    assert!(signed.statement().expires > NOW);
    let expected = NoRecord { why: NoAnswer::NoRecord, texts: vec![(1, Refused::NotInForce.into())] };
    assert_eq!(with(&[&ended, &signed], &[]).unwrap_err().reason, expected.into());
}

#[test]
fn a_text_counts_only_for_its_root_label_and_output() {
    let name = moved();
    let key = key_pair(31);
    let record_key = RecordKey::Bip340(key.x_only_public_key().0);
    let source = name.source();
    let with = |texts: Vec<String>| name.verify(&source, &Proof { texts, ..name.proof() });
    let (record, delegation) = (name.record(1), name.delegation(1, record_key));
    let selected = with(vec![record.encode(), delegation.encode()]).unwrap().selected;
    let fact = format!("the holder of {} signed the text that counts: {}", name.token.coin, selected.record.encode());
    equal("REQ-116", "own-texts-ok", selected.record, record.clone(), fact);

    let mut other_label = name.clone();
    other_label.label = "alicf".into();
    let other_root = SoldName::new(Registrar::new(regtest_rules(3), START - 1), "alice", Owner::new(23), END);
    assert_ne!(other_root.registrar.root(), name.registrar.root());
    let mut root = name.clone();
    root.registrar = other_root.registrar;
    let mut output = name.clone();
    output.token.coin.vout = 0;
    for (case, other, why) in [
        ("other-label-refused", &other_label, "the text is for another name"),
        ("other-root-refused", &root, "the text is for another root"),
        ("other-output-refused", &output, "the text names another holder"),
    ] {
        // the holder signs both texts, so only the changed line is the reason
        for text in [other.record(1), other.delegation(1, record_key)] {
            let result = with(vec![text.encode()]);
            assert_eq!(result.as_ref().unwrap_err().check, check::RECORD);
            refused("REQ-116", case, result, why);
        }
    }

    let good = record.encode();
    let places = (0..good.len()).step_by(7);
    let mut accepted = vec![];
    for place in places.clone() {
        let mut changed = good.clone().into_bytes();
        changed[place] = if changed[place] == b'1' { b'2' } else { b'1' };
        let result = with(vec![String::from_utf8(changed).unwrap()]);
        accepted.extend(result.is_ok().then_some(place));
    }
    let fact = format!("{} records with one other byte, accepted: {accepted:?}", places.len());
    holds("REQ-116", "changed-byte-refused", accepted.is_empty(), fact);

    let mut sold = name.clone();
    sold.move_to(Owner::new(24));
    let old = Proof { texts: vec![record.encode(), delegation.encode()], ..sold.proof() };
    let result = sold.verify(&sold.source(), &old);
    assert_eq!(result.as_ref().unwrap_err().check, check::RECORD);
    refused(
        "REQ-116",
        "refused-after-transfer",
        result,
        "text 0: the text names another holder; text 1: the text names",
    );
    assert!(sold.verify(&sold.source(), &sold.proof()).is_ok());
}
