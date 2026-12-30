//! Check 5: the token of a sale, its history and the output at its end, on a made-up chain.
use amplify::confinement::Confined;
use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, ScriptBuf, TxMerkleNode, TxOut};
use rgb_names::audit_log::{FirstCoin, Line, file, writer};
use rgb_names_check::{equal, holds, refused};
use rgb_names_testkit::token::{NOW, own, pay};
use rgb_names_testkit::{Asked, Owner, Registrar, SoldName, TestSource, Token, entry, first_coin, regtest_rules, sale};
use rgb_names_verify::logs::Says;
use rgb_names_verify::readable::Holder;
use rgb_names_verify::{MAX_CONSIGNMENT, Proof, Reason, Refusal, TokenFault, check};
use rgbstd::containers::{Contract, FileContent, Transfer, WitnessBundle};
use rgbstd::contract::IssuerWrapper;
use rgbstd::stl::AssetSpec;
use rgbstd::{BuilderSeal, Genesis, GraphSeal, Operation, Opout, Precision, Transition, TypedAssigns};
use schemata::{GS_NOMINAL, OS_ASSET, UniqueDigitalAsset};
use strict_encoding::StrictSerialize;

const START: u32 = 1_000;
const END: u32 = START + 50;
const DEPTH: u8 = 2;

/// `alice` with this number of moves behind the sale, each with the confirmation depth.
fn moved(times: u8) -> SoldName {
    let registrar = Registrar::new(regtest_rules(DEPTH), START - 1);
    let mut name = SoldName::new(registrar, "alice", Owner::new(21), END);
    // behind a later append no log coin decides about `alice`
    name.registrar.append(&[entry(&[sale("bobby", 1, END)])]);
    (0..times).for_each(|n| name.move_to(Owner::new(22 + n)));
    name
}

/// The checks 1 to 5 for the name with this history.
fn check(name: &SoldName, source: &TestSource, history: &Transfer) -> Result<Holder, Refusal> {
    let consignment = Some(file::save(history).unwrap());
    let result = name.holder(source, &Proof { consignment, texts: vec![], ..name.proof() });
    result.inspect_err(|refusal| assert_eq!(refusal.check, check::TOKEN, "{refusal}"))
}

fn history(name: &SoldName) -> Transfer {
    name.token.history(&name.registrar.chain)
}

/// The history with other bundles.
fn with(name: &SoldName, bundles: Vec<WitnessBundle>) -> Transfer {
    file::assemble(&name.token.genesis, bundles).unwrap()
}

/// The history of a changed genesis.
fn of_genesis(genesis: &Genesis) -> Transfer {
    file::assemble(genesis, vec![]).unwrap()
}

/// One transaction with these operations. The chain takes it, and it gets the confirmation depth.
fn mine(name: &mut SoldName, operations: Vec<Transition>, coins: &[OutPoint], to: &ScriptBuf) -> Vec<WitnessBundle> {
    let output = TxOut { value: bitcoin::Amount::from_sat(1_000), script_pubkey: to.clone() };
    let bundles = writer::transaction(operations, coins, vec![output], LockTime::ZERO).unwrap();
    name.registrar.mine(&bundles[0].tx);
    name.settle();
    bundles
}

/// A token with the text, the coin and the values of the sale, if `change` leaves them.
fn token(name: &SoldName, label: &str, change: impl Fn(&mut FirstCoin)) -> Token {
    let mut first = name.first;
    change(&mut first);
    Token::new(name.registrar.root(), label, &first)
}

fn with_ticker(name: &SoldName, ticker: &str) -> Token {
    let mut token = name.token.clone();
    let details = rgb_names::token::details(&name.registrar.root().to_byte_array(), &name.label);
    let spec = AssetSpec::with(ticker, "RGB name", Precision::Indivisible, Some(&details)).unwrap();
    token.genesis.globals.remove(&GS_NOMINAL).unwrap();
    let spec = spec.to_strict_serialized::<65_535>().unwrap();
    token.genesis.globals.add_state(GS_NOMINAL, spec.into()).unwrap();
    token.last = Opout::new(token.genesis.id(), OS_ASSET, 0);
    token
}

#[test]
fn only_the_token_of_the_sale_counts() {
    let mut name = moved(0);
    assert_eq!(with_ticker(&name, "NAME").genesis, name.token.genesis);
    let others = [
        ("other-time-refused", token(&name, "alice", |first| first.time += 1)),
        ("other-random-number-refused", token(&name, "alice", |first| first.random_number += 1)),
        ("other-details-refused", token(&name, "alicf", |_| {})),
        ("other-ticker-refused", with_ticker(&name, "NAMF")),
        (
            "second-token-of-the-coin-refused",
            token(&name, "alice", |first| (first.time, first.random_number) = (first.time + 60, 8)),
        ),
    ];
    // one transaction moves the token of the sale and all others from the first coin to the buyer
    let tokens = [&name.token].into_iter().chain(others.iter().map(|(_, token)| token));
    let operations = tokens.map(|token| token.transfer(token.last, own(1))).collect();
    let (coin, buyer) = (name.first.first_coin, Owner::new(22).script);
    let bundles = mine(&mut name, operations, &[coin], &buyer);
    let history = |token: &Token| {
        let id = token.genesis.contract_id();
        let own = bundles.iter().find(|witness| witness.bundle.known_transitions[0].transition.contract_id == id);
        file::assemble(&token.genesis, vec![own.unwrap().clone()]).unwrap()
    };
    let source = name.source();
    let good = check(&name, &source, &history(&name.token)).unwrap();
    let fact = format!("the token {} of the sale is on {}", good.token, good.output.outpoint);
    let expected = (name.token.genesis.contract_id(), OutPoint::new(bundles[0].tx.compute_txid(), 1));
    equal("REQ-21", "token-of-the-sale-ok", (good.token, good.output.outpoint), expected, fact);
    for (case, other) in &others {
        assert_ne!(other.genesis.contract_id(), name.token.genesis.contract_id());
        refused("REQ-21", case, check(&name, &source, &history(other)), "the consignment is for the contract");
    }
    let mut hidden = name.token.genesis.clone();
    let seals = hidden.assignments.values_mut().flat_map(|assigned| assigned.seals_mut());
    seals.for_each(|seal| *seal = BuilderSeal::Concealed(seal.to_secret_seal()));
    assert_eq!(hidden.contract_id(), name.token.genesis.contract_id());
    let shown = Transfer { genesis: hidden, ..history(&name.token) };
    refused("REQ-21", "hidden-first-coin-refused", check(&name, &source, &shown), "differs from the computed genesis");
}

#[test]
fn no_changed_bit_of_a_file_moves_the_token() {
    let name = moved(2);
    let (source, good) = (name.source(), file::save(&history(&name)).unwrap());
    let genesis = file::save(&of_genesis(&name.token.genesis)).unwrap().len();
    let expected = check(&name, &source, &history(&name)).unwrap();
    let (mut accepted, mut n) = (0, 0);
    name.with_logs(|logs| {
        // each fifth byte, and in it another bit each time
        for place in (0..good.len()).step_by(5) {
            n += 1;
            let mut bad = good.clone();
            bad[place] ^= 1 << (n % 8);
            let proof = Proof { consignment: Some(bad), ..name.proof() };
            match rgb_names_verify::readable::holder(&source, logs, &proof, NOW) {
                // a wrong block proof counts as none
                Ok(found) => {
                    assert!(found == expected && place + 4 > genesis, "byte {place}: {found:?}");
                    accepted += 1;
                }
                Err(refusal) => assert_eq!(refusal.says(), Some(Says::NotProven), "byte {place}: {refusal}"),
            }
        }
    });
    // the two block proofs have less than 100 bytes
    assert!((1..=20).contains(&accepted), "{accepted} of {n}");
}

#[test]
fn only_a_complete_rgb_file_is_a_history() {
    let name = moved(1);
    let source = name.source();
    let check = |consignment: Vec<u8>| {
        let proof = Proof { consignment: Some(consignment), ..name.proof() };
        name.holder(&source, &proof).map_err(|refusal| (refusal.check, refusal.reason))
    };
    let good = file::save(&history(&name)).unwrap();
    assert!(check(good.clone()).is_ok());
    let fault = |fault: TokenFault| Err((check::TOKEN, Reason::Token(fault)));
    assert_eq!(check(vec![]), fault(TokenFault::None));
    assert_eq!(check([&good[..], &[0]].concat()), fault(TokenFault::BytesAfter(1)));
    assert_eq!(check(vec![0; MAX_CONSIGNMENT + 1]), fault(TokenFault::TooLarge(MAX_CONSIGNMENT + 1)));
    let cut = check(good[..good.len() - 1].to_vec());
    assert!(matches!(cut, Err((check::TOKEN, Reason::Token(TokenFault::File(_))))), "{cut:?}");
    let mut schema = vec![];
    UniqueDigitalAsset::schema_definition().save(&mut schema).unwrap();
    assert_eq!(check(schema), fault(TokenFault::Schema));
    // a contract file has no history
    let contract = |name: &SoldName| {
        let (Transfer { version, genesis, bundles, .. }, mut file) = (history(name), vec![]);
        Contract { version, transfer: false, genesis, bundles }.save(&mut file).unwrap();
        file
    };
    let refused = check(contract(&name));
    assert!(matches!(refused, Err((check::TOKEN, Reason::Token(TokenFault::Invalid(_))))), "{refused:?}");
    let name = moved(0);
    let proof = Proof { consignment: Some(contract(&name)), ..name.proof() };
    assert_eq!(name.holder(&name.source(), &proof).unwrap().output.outpoint, name.first.first_coin);
}

#[test]
fn every_transaction_of_a_history_needs_its_own_place() {
    let name = moved(2);
    let first = name.token.bundles[0].tx.compute_txid();
    let source = |change: &dyn Fn(&mut TestSource)| {
        let mut source = name.source();
        change(&mut source);
        source
    };
    let shows_no_place = source(&|s| s.hidden = Some(first));
    let expected = check(&name, &shows_no_place, &history(&name)).unwrap();
    assert_eq!(expected.output.outpoint, name.token.coin);
    let asks_for_proof = |source: &TestSource| source.asked().contains(&Asked::BlockProof(first));
    assert!(!asks_for_proof(&shows_no_place), "a good block proof is enough");

    let good = name.registrar.chain.proof(&first).unwrap();
    let forged = |change: &dyn Fn(&mut rgbstd::containers::SpvProof)| {
        let mut proof = good.clone();
        change(&mut proof);
        assert_ne!(proof, good);
        Some(proof)
    };
    let height = good.block_height.get();
    let at = |height: u32| forged(&|proof| proof.block_height = height.try_into().unwrap());
    let branch = |nodes: Vec<TxMerkleNode>| forged(&|proof| proof.merkle = Confined::try_from(nodes.clone()).unwrap());
    let other = TxMerkleNode::from_byte_array([7; 32]);
    let tip = name.registrar.chain.height();
    let cases = [
        ("no proof", None),
        ("another branch", branch(vec![other])),
        ("an empty branch", branch(vec![])),
        ("a longer branch", branch(vec![good.merkle[0], other])),
        ("the block before", at(height - 1)),
        ("the block behind", at(height + 1)),
        ("a block above the newest one", at(tip + 1)),
        ("the largest height", at(u32::MAX)),
        ("the other position", forged(&|proof| proof.pos ^= 1)),
        ("a position outside of the block", forged(&|proof| proof.pos += 2)),
    ];
    for (what, proof) in cases {
        let mut bundles = history(&name).bundles.to_vec();
        bundles[0].spv_proof = proof;
        let forged = with(&name, bundles);
        let result = check(&name, &shows_no_place, &forged);
        assert!(asks_for_proof(&shows_no_place));
        let refusal = result.unwrap_err();
        let is_refused = refusal.reason == TokenFault::NotConfirmed(first).into();
        holds("REQ-49", "token-transactions-checked", is_refused, format!("{what}: {refusal}"));
        // a source that has the place gives the right answer
        assert_eq!(check(&name, &name.source(), &forged).unwrap(), expected, "{what}");
        let unknown = check(&name, &source(&|s| s.pruned = true), &forged).unwrap_err();
        assert_eq!(unknown.says(), Some(Says::Unknown), "{what}");
        let server = source(&|s| (s.server, s.no_trust, s.hidden) = (Some("server".into()), true, Some(first)));
        let result = name.holder(&server, &Proof { consignment: Some(file::save(&forged).unwrap()), ..name.proof() });
        assert_eq!(result.unwrap_err().reason, Reason::Unproven(TokenFault::NotConfirmed(first)), "{what}");
    }
}

#[test]
fn every_transaction_of_a_history_needs_the_confirmation_depth() {
    let mut name = moved(1);
    let tx = name.token.move_to(&Owner::new(30).script);
    let height = name.registrar.mine(&tx);
    let shallow = format!("the transaction {} of the consignment has 1 of the 2 confirmations", tx.compute_txid());
    let result = check(&name, &name.source(), &history(&name));
    refused("REQ-112", "shallow-transaction-refused", result, &shallow);
    // a block proof of the seller does not make it deeper
    let mut bundles = history(&name).bundles.to_vec();
    bundles[1].spv_proof.as_mut().unwrap().block_height = (height - 1).try_into().unwrap();
    let result = check(&name, &name.source(), &with(&name, bundles));
    refused("REQ-112", "shallow-transaction-refused", result, &shallow);
    name.settle();
    assert_eq!(check(&name, &name.source(), &history(&name)).unwrap().output.outpoint, name.token.coin);

    // the token moves to an output that has the depth already
    let coin = name.registrar.coin(name.owner.script.clone());
    let payment = pay(coin, &name.owner.script);
    name.registrar.mine(&payment);
    name.settle();
    let deep = OutPoint::new(payment.compute_txid(), 1);
    let seal = BuilderSeal::Revealed(GraphSeal::with_blinding(deep.txid, deep.vout, 0));
    let next = name.token.transfer(name.token.last, seal);
    let witness = name.token.commit(vec![next], &[name.token.coin], &ScriptBuf::new());
    name.registrar.mine(&witness.tx);
    name.token.bundles.push(witness.clone());
    let shallow = format!("the transaction {} of the consignment has 1 of the 2", witness.tx.compute_txid());
    let result = check(&name, &name.source(), &history(&name));
    refused("REQ-112", "shallow-transaction-refused", result, &shallow);
    name.settle();
    assert_eq!(check(&name, &name.source(), &history(&name)).unwrap().output.outpoint, deep);
}

#[test]
fn a_history_that_rgb_refuses_is_refused() {
    let name = moved(3);
    let source = name.source();
    let changed = |reason: &str, change: &dyn Fn(&mut Vec<WitnessBundle>)| {
        let mut bundles = history(&name).bundles.to_vec();
        change(&mut bundles);
        let result = check(&name, &source, &with(&name, bundles));
        assert!(matches!(result.as_ref().unwrap_err().reason, Reason::Token(TokenFault::Invalid(_))));
        refused("REQ-112", "invalid-consignment-refused", result, reason);
    };
    changed("references previous state", &|bundles| drop(bundles.remove(0)));
    changed("references previous state", &|bundles| bundles.swap(0, 2));
    changed("doesn't close seal with the witness", &|bundles| bundles[1].tx = bundles[0].tx.clone());
}

/// The registrar sells `alice` with this first coin.
fn sold_with(mut registrar: Registrar, first: FirstCoin) -> SoldName {
    registrar.append(&[entry(&[Line::Sale { label: "alice".into(), first, end: END }])]);
    let token = Token::new(registrar.root(), "alice", &first);
    let mut name = SoldName { registrar, label: "alice".into(), first, token, owner: Owner::new(21) };
    name.settle();
    name
}

fn registrar() -> Registrar {
    Registrar::new(regtest_rules(DEPTH), START - 1)
}

/// The refusal of a token that never moved. A pruned node has to be enough for it.
fn unmoved(name: &SoldName) -> Refusal {
    let mut pruned = name.source();
    pruned.pruned = true;
    let refusal = name.holder(&pruned, &name.proof()).unwrap_err();
    assert_eq!(name.holder(&name.source(), &name.proof()).unwrap_err(), refusal);
    assert_eq!(refusal.check, check::TOKEN);
    refusal
}

#[test]
fn a_name_whose_first_coin_is_gone_is_not_proven() {
    let not_proven = |case: &str, name: &SoldName| {
        let refusal = unmoved(name);
        let fact = format!("{}: {refusal}", refusal.says().unwrap());
        let found = (refusal.reason.clone(), refusal.says());
        let expected = (TokenFault::Gone(name.first.first_coin).into(), Some(Says::NotProven));
        equal("REQ-113", case, found, expected, fact);
    };
    let never = "first-coin-that-never-existed-not-proven";
    let values = first_coin(5);
    not_proven(never, &sold_with(registrar(), values));
    // a transaction without this output, and one that still waits
    for (output, is_mined) in [(2, true), (1, false)] {
        let mut registrar = registrar();
        let coin = registrar.coin(Owner::new(21).script);
        let tx = pay(coin, &Owner::new(21).script);
        if is_mined {
            registrar.mine(&tx);
        }
        let mut name =
            sold_with(registrar, FirstCoin { first_coin: OutPoint::new(tx.compute_txid(), output), ..values });
        if !is_mined {
            name.registrar.send(&tx);
        }
        not_proven(never, &name);
    }

    let spent = "first-coin-spent-without-a-move-not-proven";
    let mut name = moved(0);
    assert!(name.holder(&name.source(), &name.proof()).is_ok());
    let spend = pay(name.first.first_coin, &Owner::new(9).script);
    name.registrar.send(&spend);
    not_proven(spent, &name);
    name.registrar.chain.mine();
    not_proven(spent, &name);
    name.settle();
    not_proven(spent, &name);
}

#[test]
fn a_name_without_a_token_is_blocked_until_its_last_grace_block() {
    let bad = sold_with(registrar(), first_coin(5));
    let last = END + bad.registrar.rules.grace.first;
    // the registrar sells the name again at this height, to a coin that exists
    let sold_again = |height: u32| {
        let mut name = bad.clone();
        let coin = name.registrar.coin(name.owner.script.clone());
        let tx = pay(coin, &name.owner.script);
        name.registrar.mine(&tx);
        let first = FirstCoin { first_coin: OutPoint::new(tx.compute_txid(), 1), ..first_coin(6) };
        name.registrar.append_at(height, &[entry(&[Line::Sale { label: "alice".into(), first, end: height + 20 }])]);
        name.settle();
        let found = name.holder(&name.source(), &name.proof()).map(|holder| holder.output.outpoint);
        (found.map_err(|refusal| refusal.says().unwrap()), first.first_coin)
    };
    let blocked = [START + 10, END, END + 1, last].map(|height| sold_again(height).0);
    let (found, coin) = sold_again(last + 1);
    let fact = format!("blocked up to {last}, and the sale at {} gives the holder {found:?}", last + 1);
    // behind the last grace block the answer is that of a free name
    let expected = [Says::NotProven, Says::Ended, Says::Ended, Says::Free].map(Err);
    equal("REQ-113", "blocked-until-the-grace-period-ends", (blocked, found), (expected, Ok(coin)), fact);
}

#[test]
fn a_spent_output_has_no_token() {
    let mut name = moved(2);
    let former = Token { bundles: name.token.bundles[..1].to_vec(), ..name.token.clone() };
    let of_former = former.history(&name.registrar.chain);
    let first_buyer = OutPoint::new(former.bundles[0].tx.compute_txid(), 1);
    let gone = |outpoint: OutPoint| format!("the output {outpoint} does not have the token");
    refused("REQ-114", "former-holder-refused", check(&name, &name.source(), &of_former), &gone(first_buyer));
    let genesis = of_genesis(&name.token.genesis);
    let seller = gone(name.first.first_coin);
    refused("REQ-114", "former-holder-refused", check(&name, &name.source(), &genesis), &seller);

    assert!(check(&name, &name.source(), &history(&name)).is_ok());
    name.registrar.send(&pay(name.token.coin, &Owner::new(9).script));
    let spent = gone(name.token.coin);
    // the first block of the transaction and a deeper one change nothing
    for _ in 0..3 {
        refused("REQ-114", "spent-output-refused", check(&name, &name.source(), &history(&name)), &spent);
        name.registrar.chain.mine();
    }
}

/// The refusal of a history that somebody made up.
#[track_caller]
fn fails(name: &SoldName, bundles: Vec<WitnessBundle>, reason: &str) {
    let refusal = check(name, &name.source(), &with(name, bundles)).unwrap_err();
    assert!(refusal.to_string().contains(reason), "{refusal}");
    assert_eq!(refusal.says(), Some(Says::NotProven));
}

#[test]
fn a_fork_of_the_history_gives_no_second_holder() {
    let mut name = moved(1);
    let (thief, from, coin) = (Owner::new(40).script, name.token.last, name.token.coin);
    // another blinding gives another operation
    let fork = name.token.transfer(from, GraphSeal::with_blinded_vout(1_u32, 5).into());
    let fork = name.token.commit(vec![fork], &[coin], &thief);
    let first = name.token.bundles[0].clone();
    name.move_to(Owner::new(23));
    let real = name.token.bundles[1].clone();
    let expected = check(&name, &name.source(), &history(&name)).unwrap();
    let not_in_chain = format!("no confirmed transaction {}", fork.tx.compute_txid());
    fails(&name, vec![first.clone(), fork.clone()], &not_in_chain);
    for bundles in [vec![first.clone(), real.clone(), fork.clone()], vec![first.clone(), fork.clone(), real.clone()]] {
        fails(&name, bundles, "references previous state");
    }
    // the operation of the fork in the transaction of the real move
    let mut mixed = fork.clone();
    (mixed.tx, mixed.anchor) = (real.tx.clone(), real.anchor.clone());
    fails(&name, vec![first.clone(), mixed.clone()], "commitment doesn't match the message");
    fails(&name, vec![first, real, mixed], "commitment doesn't match the message");
    assert_eq!(check(&name, &name.source(), &history(&name)).unwrap(), expected);
}

#[test]
fn two_operations_of_one_transaction_cannot_both_move_the_token() {
    let mut name = moved(1);
    let coin = name.registrar.coin(name.owner.script.clone());
    let to_coin = BuilderSeal::Revealed(GraphSeal::with_blinding(coin.txid, coin.vout, 0));
    let from = name.token.last;
    let operations = [own(1), to_coin].map(|seal| name.token.transfer(from, seal));
    let (token_coin, buyer) = (name.token.coin, Owner::new(23).script);
    let witness = mine(&mut name, operations.to_vec(), &[token_coin], &buyer).remove(0);
    let first = name.token.bundles[0].clone();
    // the input map names one of them, and only this one counts
    let named = *witness.bundle.input_map.values().next().unwrap();
    fails(&name, vec![first.clone(), witness.clone()], "input map does not include operation");
    for operation in operations {
        let mut shown = witness.clone();
        let known = witness.bundle.known_transitions.iter().find(|known| known.opid == operation.id()).unwrap();
        shown.bundle.known_transitions = Confined::try_from(vec![known.clone()]).unwrap();
        if operation.id() == named {
            let bundles = vec![first.clone(), shown];
            let found = check(&name, &name.source(), &with(&name, bundles)).unwrap_err();
            // the coin of this operation has no transaction in the made-up chain
            assert_eq!(found.reason, TokenFault::NoOutput(coin).into());
        } else {
            fails(&name, vec![first.clone(), shown], "input map does not include operation");
        }
    }
}

/// Moves the token to an output that the same transaction spends, and from there to its output 1.
fn moved_through(name: &mut SoldName) -> (OutPoint, WitnessBundle) {
    let seller = name.owner.script.clone();
    let coin = name.registrar.coin(seller.clone());
    let tx = pay(coin, &seller);
    name.registrar.mine(&tx);
    let through = OutPoint::new(tx.compute_txid(), 1);
    let seal = BuilderSeal::Revealed(GraphSeal::with_blinding(through.txid, through.vout, 0));
    let to_through = name.token.transfer(name.token.last, seal);
    let on = name.token.transfer(Opout::new(to_through.id(), OS_ASSET, 0), own(1));
    let (coins, buyer) = ([name.token.coin, through], Owner::new(23).script);
    (through, mine(name, vec![to_through, on], &coins, &buyer).remove(0))
}

#[test]
fn a_hidden_operation_cannot_leave_the_token_with_the_seller() {
    let mut name = moved(1);
    let (through, witness) = moved_through(&mut name);
    let first = name.token.bundles[0].clone();
    let complete = with(&name, vec![first.clone(), witness.clone()]);
    let found = check(&name, &name.source(), &complete).unwrap();
    assert_eq!(found.output.outpoint, OutPoint::new(witness.tx.compute_txid(), 1));
    let gone = format!("the output {through} does not have the token");
    for (hidden, reason) in [(0, "references previous state"), (1, gone.as_str())] {
        let mut shown = witness.clone();
        let mut known = shown.bundle.known_transitions.to_vec();
        known.remove(hidden);
        shown.bundle.known_transitions = Confined::try_from(known).unwrap();
        fails(&name, vec![first.clone(), shown], reason);
    }
}

#[test]
fn an_input_map_of_a_seller_takes_no_token_from_the_buyer() {
    let mut name = moved(1);
    // the map also names a hidden operation that spends the output of the buyer
    let to_buyer = name.token.transfer(name.token.last, own(1));
    let back = Opout::new(to_buyer.id(), OS_ASSET, 0);
    let hidden = name.token.transfer(back, own(0));
    let (coin, buyer) = (name.token.coin, Owner::new(23));
    let mut witness = mine(&mut name, vec![to_buyer.clone(), hidden], &[coin], &buyer.script).remove(0);
    let known = witness.bundle.known_transitions.iter().find(|known| known.opid == to_buyer.id()).cloned();
    witness.bundle.known_transitions = Confined::try_from(vec![known.unwrap()]).unwrap();
    assert_eq!(witness.bundle.input_map.len(), 2);
    (name.token.last, name.token.coin) = (back, OutPoint::new(witness.tx.compute_txid(), 1));
    name.token.bundles.push(witness);
    name.owner = buyer;
    for _ in 0..2 {
        assert_eq!(check(&name, &name.source(), &history(&name)).unwrap().output.outpoint, name.token.coin);
        name.move_to(Owner::new(24));
    }
}

#[test]
fn a_history_does_not_go_on_behind_a_spent_output() {
    let mut name = moved(1);
    let lost = pay(name.token.coin, &Owner::new(9).script);
    name.registrar.mine(&lost);
    let coin = name.registrar.coin(name.owner.script.clone());
    // the next operation stands in a transaction that spends another coin, or the output behind the lost one
    for coin in [coin, OutPoint::new(lost.compute_txid(), 1)] {
        let next = name.token.transfer(name.token.last, own(1));
        let witness = mine(&mut name, vec![next], &[coin], &Owner::new(9).script).remove(0);
        fails(&name, vec![name.token.bundles[0].clone(), witness], "doesn't close seal with the witness");
    }
    // the transaction that spent the output has no commitment
    let mut witness = name.token.bundles[0].clone();
    let next = name.token.transfer(name.token.last, own(1));
    witness.bundle = name.token.commit(vec![next], &[name.token.coin], &ScriptBuf::new()).bundle;
    witness.tx = lost;
    fails(&name, vec![name.token.bundles[0].clone(), witness], "doesn't match the provided proof type");
}

#[test]
fn one_operation_cannot_give_the_token_to_two_holders() {
    let mut name = moved(1);
    let operation = name.token.transfer(name.token.last, own(1));
    let (coin, buyer) = (name.token.coin, Owner::new(23).script);
    let mut two = operation.clone();
    let other = name.token.transfer(name.token.last, own(0));
    let of = |operation: &Transition| operation.assignments[&OS_ASSET].as_structured().to_vec();
    let both = Confined::try_from([of(&operation), of(&other)].concat()).unwrap();
    *two.assignments.get_mut(&OS_ASSET).unwrap() = TypedAssigns::Structured(both.into());
    let witness = mine(&mut name, vec![two], &[coin], &buyer).remove(0);
    fails(&name, vec![name.token.bundles[0].clone(), witness], "from 1 to 1 elements, while 2 were provided");
}

#[test]
fn a_transaction_of_64_bytes_proves_nothing() {
    let mut name = moved(1);
    let mut small = pay(name.token.coin, &ScriptBuf::from_bytes(vec![0x51; 4]));
    small.output.truncate(1);
    assert_eq!(small.base_size(), 64);
    name.registrar.mine(&small);
    name.settle();
    let next = name.token.transfer(name.token.last, own(0));
    let mut witness = name.token.commit(vec![next], &[name.token.coin], &ScriptBuf::new());
    witness.tx = small;
    name.token.bundles.push(witness);
    assert!(history(&name).bundles[1].spv_proof.is_some());
    fails(&name, history(&name).bundles.to_vec(), "has no taproot or OP_RETURN output");
}

#[test]
fn one_good_block_proof_of_a_transaction_is_enough() {
    let mut name = moved(1);
    let (_, witness) = moved_through(&mut name);
    let first = history(&name).bundles[0].clone();
    // the same transaction stands in the file twice, and each time the file shows one of its two operations
    let good = name.registrar.chain.proof(&witness.tx.compute_txid());
    let mut wrong = good.clone().unwrap();
    wrong.pos ^= 1;
    let parts = |proofs: [_; 2]| {
        let known = witness.bundle.known_transitions.to_vec();
        let parts = known.into_iter().zip(proofs).map(|(known, spv_proof)| {
            let mut part = WitnessBundle { spv_proof, ..witness.clone() };
            part.bundle.known_transitions = Confined::try_from(vec![known]).unwrap();
            part
        });
        with(&name, [first.clone()].into_iter().chain(parts).collect())
    };
    let mut pruned = name.source();
    pruned.pruned = true;
    let (wrong, end) = (Some(wrong), OutPoint::new(witness.tx.compute_txid(), 1));
    for proofs in [[&good, &good], [&good, &wrong], [&wrong, &good], [&None, &good]] {
        assert_eq!(check(&name, &pruned, &parts(proofs.map(Clone::clone))).unwrap().output.outpoint, end);
    }
    let unknown = check(&name, &pruned, &parts([wrong, None])).unwrap_err();
    assert_eq!(unknown.says(), Some(Says::Unknown), "{unknown}");
    // the same operation twice
    let twice = history(&name).bundles.to_vec();
    fails(&name, [twice.clone(), twice].concat(), "references previous state");
}

#[test]
fn a_block_proof_of_a_block_that_left_the_chain_counts_as_none() {
    let mut name = moved(2);
    let old = history(&name);
    let tx = name.token.coin.txid;
    let height = name.registrar.chain.place(&tx).unwrap();
    name.registrar.chain.remove(height);
    let not_confirmed = TokenFault::NotConfirmed(tx);
    let refusal = check(&name, &name.source(), &old).unwrap_err();
    assert_eq!((refusal.reason.clone(), refusal.says()), (not_confirmed.into(), Some(Says::NotProven)));
    // the transaction comes into a later block
    let waiting = name.token.bundles[1].tx.clone();
    name.registrar.chain.forget();
    name.registrar.chain.mine_to(height + 1);
    name.registrar.mine(&waiting);
    name.settle();
    assert_eq!(name.registrar.chain.place(&tx), Some(height + 2));
    assert_eq!(check(&name, &name.source(), &old).unwrap().output.height, u64::from(height) + 2);
    let mut pruned = name.source();
    pruned.pruned = true;
    assert_eq!(check(&name, &pruned, &old).unwrap_err().says(), Some(Says::Unknown));
    assert!(check(&name, &pruned, &history(&name)).is_ok());
}

#[test]
fn the_output_of_a_buyer_can_stand_in_another_transaction() {
    let mut name = moved(1);
    let buyer = Owner::new(23);
    let coin = name.registrar.coin(buyer.script.clone());
    let payment = pay(coin, &buyer.script);
    let mine_of_buyer = OutPoint::new(payment.compute_txid(), 1);
    let seal = GraphSeal::with_blinding(mine_of_buyer.txid, mine_of_buyer.vout, 9);
    let next = name.token.transfer(name.token.last, BuilderSeal::Concealed(seal.to_secret_seal()));
    let token_coin = name.token.coin;
    let witness = mine(&mut name, vec![next], &[token_coin], &Owner::new(9).script).remove(0);
    let first = name.token.bundles[0].clone();
    fails(&name, vec![first.clone(), witness.clone()], "does not show the output that holds the token");
    let mut shown = witness;
    let known = &mut shown.bundle.known_transitions[0];
    let assigned = known.transition.assignments.values_mut().flat_map(|assigned| assigned.seals_mut());
    assigned.for_each(|hidden| *hidden = BuilderSeal::Revealed(seal));
    let bundles = vec![first, shown];
    let gone = format!("the output {mine_of_buyer} does not have the token");
    fails(&name, bundles.clone(), &gone);
    name.registrar.send(&payment);
    fails(&name, bundles.clone(), &gone);
    name.registrar.chain.mine();
    fails(&name, bundles.clone(), "with the token has 1 of the 2 confirmations");
    name.settle();
    let found = check(&name, &name.source(), &with(&name, bundles.clone())).unwrap();
    assert_eq!((found.output.outpoint, found.output.output.script_pubkey), (mine_of_buyer, buyer.script));
}

#[test]
fn an_operation_of_another_contract_takes_no_place_in_the_history() {
    let mut name = moved(1);
    // the operation of the other token names the last operation of this one as its input
    let other = token(&name, "alicf", |_| {});
    let foreign = other.transfer(name.token.last, own(1));
    let coin = name.registrar.coin(name.owner.script.clone());
    let witness = mine(&mut name, vec![foreign], &[coin], &Owner::new(9).script).remove(0);
    fails(&name, vec![name.token.bundles[0].clone(), witness], "is not properly anchored");
}

#[test]
fn a_token_on_an_output_that_never_existed_has_no_holder() {
    let mut name = moved(1);
    let (next, coin) = (name.token.transfer(name.token.last, own(2)), name.token.coin);
    let witness = mine(&mut name, vec![next], &[coin], &Owner::new(23).script).remove(0);
    let lost = OutPoint::new(witness.tx.compute_txid(), 2);
    let bundles = vec![name.token.bundles[0].clone(), witness];
    fails(&name, bundles.clone(), &format!("the output {lost} does not have the token"));
    let mut server = name.source();
    (server.server, server.no_trust) = (Some("server".into()), true);
    let refusal = check(&name, &server, &with(&name, bundles)).unwrap_err();
    assert_eq!(refusal.reason, TokenFault::NoOutput(lost).into(), "the transaction ID proves it");
}

#[test]
fn a_long_history_asks_for_one_header_for_each_transaction() {
    let mut name = moved(0);
    let before = name.source();
    for n in 1..=300 {
        let tx = name.token.move_to(&name.owner.script.clone());
        name.registrar.send(&tx);
        if n % 100 == 0 {
            name.registrar.chain.mine();
        }
    }
    name.settle();
    let mut pruned = name.source();
    pruned.pruned = true;
    assert_eq!(check(&name, &pruned, &history(&name)).unwrap().output.outpoint, name.token.coin);
    let asked = pruned.asked();
    let headers = asked.iter().filter(|asked| matches!(asked, Asked::Header(_))).count();
    // one more for the log, and the newest block twice and the output three times
    assert_eq!((headers, asked.len()), (301, 306));
    // a source with none of the transactions gets only one question about them
    let refusal = check(&name, &before, &history(&name)).unwrap_err();
    assert!(matches!(refusal.reason, Reason::Token(TokenFault::NotConfirmed(_))), "{refusal}");
    assert_eq!(before.asked().iter().filter(|asked| matches!(asked, Asked::BlockProof(_))).count(), 1);
}
