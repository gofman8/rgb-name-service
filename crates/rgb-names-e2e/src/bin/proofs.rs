//! The checks of the token and of the record, with real transfers of rgb-lib and with both sources of Bitcoin data.
use bitcoin::block::Header;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::Hash;
use bitcoin::key::{Keypair, Secp256k1};
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Amount, Block, Network, OutPoint, Script, Sequence, Transaction, Txid};
use rgb_names::numbers::Numbers;
use rgb_names::replay::NameState;
use rgb_names::root::{ChainNet, PaidRoot};
use rgb_names::select::{NoAnswer, Refused};
use rgb_names::text::{Body, RecordKey, Signed, Signer, Statement};
use rgb_names::token::{details, name_token};
use rgb_names_chain::electrum::script_hash;
use rgb_names_chain::{Electrum, Limits, Source, SourceError, Unknown};
use rgb_names_check::holds;
use rgb_names_e2e::proxy::ElectrumLine;
use rgb_names_e2e::stack::{core_at, now};
use rgb_names_e2e::test_rgb::{Owner, RgbWallet, asset_id, contract_file, issue_root, mine};
use rgb_names_e2e::test_wallet::{FEE, output};
use rgb_names_e2e::{Coin, Proxy, Reply, Stack, TestRoot, TestWallet};
use rgb_names_verify::{
    Held, NoRecord, Proof, Reason, Refusal, TokenFault, check, check_name, check_token, verify_paid,
};
use rgbstd::containers::{Contract, FileContent, Transfer, WitnessBundle};
use rgbstd::contract::{ContractBuilder, IssuerWrapper};
use rgbstd::stl::Details;
use rgbstd::validation::Failure;
use rgbstd::{Allocation, BuilderSeal, GenesisSeal, GraphSeal, KnownTransition, Operation, OwnedFraction, Proof as _};
use schemata::UniqueDigitalAsset;
use serde_json::{Value, json};

const NETWORK: ChainNet = ChainNet::BitcoinRegtest;
const DAY: u64 = 86_400;
const HEADER_DIGITS: usize = 160;
/// The questions for the history of a script, and the answer of a server to which it is too long.
const HISTORY: [&str; 2] = ["blockchain.scripthash.subscribe", "blockchain.scripthash.get_history"];
const TOO_LONG: &str = "history too large";

const SOLD: &str = "sold-name";
const ISSUED: &str = "other-issue";
const LAPSED: &str = "lapsed-name";

type Answer = Result<Value, Value>;

/// The answer of the verifier with one source.
struct Outcome {
    server: Option<String>,
    is_trusted: bool,
    result: Result<OutPoint, Refusal>,
}

impl Outcome {
    fn new(source: &dyn Source, result: Result<OutPoint, Refusal>) -> Self {
        Outcome { server: source.server().map(str::to_owned), is_trusted: source.is_trusted(), result }
    }
}

struct Scenario {
    stack: Stack,
    test: TestRoot,
    root: PaidRoot,
    root_file: Vec<u8>,
    payer: TestWallet,
    coins: Vec<Coin>,
    record_key: Keypair,
}

/// The token of a name on the owner output of its claim.
struct Token {
    owner: Coin,
    contract: Contract,
    file: Vec<u8>,
    asset: String,
}

/// The proofs of one case, each with both sources.
struct Case {
    id: &'static str,
    name: &'static str,
    good: bool,
    found: Vec<String>,
}

impl Case {
    fn new(id: &'static str, name: &'static str) -> Self {
        Case { id, name, good: true, found: vec![] }
    }

    /// Every refusal of this program rests on the source, so it has to name the server.
    fn add(&mut self, what: &str, outcomes: &[Outcome], good: impl Fn(&Outcome) -> bool) {
        let names_server = |outcome: &Outcome| match &outcome.result {
            Ok(_) => true,
            Err(refusal) => refusal.on_trust_of == outcome.server,
        };
        self.good &= !outcomes.is_empty() && outcomes.iter().all(|outcome| names_server(outcome) && good(outcome));
        let texts = outcomes.iter().map(|outcome| match &outcome.result {
            Ok(output) => format!("passes with the holder {output}"),
            Err(refusal) => refusal.to_string(),
        });
        let mut texts: Vec<_> = texts.collect();
        texts.dedup();
        self.found.push(format!("{what}: {}", texts.join(" | ")));
    }

    fn passes(&mut self, what: &str, outcomes: &[Outcome], holder: OutPoint) {
        self.add(what, outcomes, |outcome| outcome.result == Ok(holder));
    }

    fn fails(&mut self, what: &str, outcomes: &[Outcome], check: u8, reason: impl Into<Reason>) {
        let reason = reason.into();
        let fits = |refusal: &Refusal| refusal.check == check && refusal.reason == reason;
        self.add(what, outcomes, |outcome| outcome.result.as_ref().is_err_and(fits));
    }

    /// The source leaves something out. From a server without the trust of the user this is no fault of the token.
    fn left_out(&mut self, what: &str, outcomes: &[Outcome], fault: TokenFault) {
        let [known, unknown] = [Reason::Token(fault.clone()), Reason::Unproven(fault)];
        self.add(what, outcomes, |outcome| {
            let reason = if outcome.is_trusted { &known } else { &unknown };
            outcome.result.as_ref().is_err_and(|refusal| {
                (refusal.check, &refusal.reason) == (check::TOKEN, reason) && refusal.is_unknown() != outcome.is_trusted
            })
        });
    }

    /// For a reason with a text of another program.
    fn fails_with(&mut self, what: &str, outcomes: &[Outcome], check: u8, words: &str) {
        let fits = |refusal: &Refusal| refusal.check == check && refusal.reason.to_string().contains(words);
        self.add(what, outcomes, |outcome| outcome.result.as_ref().is_err_and(fits));
    }

    fn report(self) {
        holds(self.id, self.name, self.good && !self.found.is_empty(), self.found.join("; "));
    }
}

fn main() {
    let mut scenario = Scenario::new();
    let stack = &scenario.stack;
    let [mut seller, mut buyer, mut last] = [(); 3].map(|()| RgbWallet::new(stack));
    let [mut issuer, mut loser, mut winner] = [(); 3].map(|()| RgbWallet::without_spare(stack));
    // every name is free from the start height on, and a claim soon after it costs the release premium
    stack.mine_until(scenario.test.numbers.start_height + scenario.test.numbers.premium_window);

    let owners = [seller.owner(), issuer.owner(), loser.owner()];
    let price = scenario.root.numbers().price(SOLD);
    let names = [(SOLD, &owners[0], 2 * price), (ISSUED, &owners[1], price), (LAPSED, &owners[2], price)];
    let [sold, issued, lapsed] = scenario.register(names);

    other_contracts(&scenario, &mut issuer, &owners[1], &issued);
    loser.take(&owners[2]);
    seller.take(&owners[0]);
    sale(&scenario, [&mut seller, &mut buyer, &mut last], &sold);
    new_claim(&mut scenario, [&mut loser, &mut winner], &lapsed);
}

impl Scenario {
    fn new() -> Self {
        let stack = Stack::from_env();
        let mut test = TestRoot::new(0x71, Numbers::regtest());
        let (root, root_file) = issue_root(&mut test);
        let payer = TestWallet::new(0x41);
        let coins = payer.fund(&stack, 5, 100_000);
        let record_key = SecretKey::from_slice(&[0x42; 32]).expect("a key");
        let record_key = Keypair::from_secret_key(&Secp256k1::new(), &record_key);
        Scenario { stack, test, root, root_file, payer, coins, record_key }
    }

    /// Claims the names in one block, which gets the confirmation depth.
    fn register<const N: usize>(&mut self, names: [(&str, &Owner, u64); N]) -> [Token; N] {
        let commits = names.map(|(label, owner, _)| {
            let coin = self.coins.pop().expect("a coin");
            self.payer.commit(&coin, &self.test.commit_value(label, &owner.script))
        });
        self.stack.block(&commits.each_ref().map(|(tx, _)| tx));
        self.stack.mine(self.test.numbers.commit_min - 1);
        let mut coins = commits.iter().map(|(_, coin)| coin);
        let claims = names.map(|(label, owner, paid)| {
            let coin = coins.next().expect("a commit");
            self.payer.claim(coin, &self.test.addresses(label), paid, &owner.script)
        });
        self.stack.block(&claims.each_ref());
        mine(&self.stack, self.test.numbers.confirmations - 1);
        let mut claims = claims.iter();
        names.map(|(label, _, _)| {
            let claim = claims.next().expect("a claim");
            let outpoint = OutPoint::new(claim.compute_txid(), 1);
            let contract = name_token(&self.root, label, outpoint).expect("a token").into_consignment();
            Token {
                owner: Coin { outpoint, output: claim.output[1].clone() },
                file: contract_file(&contract),
                asset: asset_id(contract.genesis.contract_id().to_byte_array()),
                contract,
            }
        })
    }

    fn proof(&self, label: &str, consignment: &[u8], texts: &[&Signed]) -> Proof {
        let texts = texts.iter().map(|text| text.encode()).collect();
        Proof { root: self.root.contract_id(), name: label.into(), consignment: Some(consignment.into()), texts }
    }

    fn transaction(&self, txid: &Txid) -> Transaction {
        let raw = self.stack.rpc("getrawtransaction", json!([txid]));
        deserialize_hex(raw.as_str().expect("a transaction")).expect("a transaction")
    }

    fn coin(&self, outpoint: OutPoint) -> Coin {
        Coin { outpoint, output: self.transaction(&outpoint.txid).output[outpoint.vout as usize].clone() }
    }

    /// Sends the proof through its JSON form and checks it with the node and with the Electrum server.
    fn outcomes(&self, proof: &Proof) -> [Outcome; 2] {
        let proof = Proof::from_json(proof.to_json().expect("the JSON form").as_bytes()).expect("the JSON form");
        let (node, server) = (self.stack.core(), self.stack.electrum(false));
        [&node as &dyn Source, &server].map(|source| self.outcome(source, &proof))
    }

    fn outcome(&self, source: &dyn Source, proof: &Proof) -> Outcome {
        let verified = verify_paid(source, &self.root_file, &self.root.contract_id(), NETWORK, proof, now());
        let result = verified.map(|verified| {
            assert_eq!(verified.on_trust_of.as_deref(), source.server());
            verified.output.outpoint
        });
        Outcome::new(source, result)
    }

    fn statement(&self, label: &str, signer: Signer, seq: u64, body: Body) -> Statement {
        Statement { root: self.root.contract_id(), name: label.into(), signer, seq, expires: now() + DAY, body }
    }

    /// A record of the holder, a delegation of the holder, and a record that the record key signs under it.
    fn texts(&self, label: &str, wallet: &mut RgbWallet, holder: &Coin) -> [Signed; 3] {
        let (signer, uri) = (Signer::Output(holder.outpoint), wallet.uri());
        let record_key = RecordKey::Bip340(self.record_key.x_only_public_key().0);
        let sign = |body| wallet.sign(&holder.output.script_pubkey, self.statement(label, signer, 1, body));
        let (record, delegation) = (sign(Body::Record { uri: uri.clone() }), sign(Body::Delegation { record_key }));
        let under = Signer::Delegation(delegation.statement().digest());
        let delegated = self.statement(label, under, 2, Body::Record { uri }).sign_bip340(&self.record_key);
        [record, delegation, delegated.expect("a record")]
    }
}

fn no_record(faults: &[Refused]) -> NoRecord {
    let texts = faults.iter().map(|fault| (*fault).into()).enumerate().collect();
    NoRecord { why: NoAnswer::NoRecord, texts }
}

/// Other tokens on the same owner output: one changed field, and the normal issue call of rgb-lib.
fn other_contracts(s: &Scenario, issuer: &mut RgbWallet, owner: &Owner, token: &Token) {
    issuer.take(owner);
    let [record, _, _] = s.texts(ISSUED, issuer, &token.owner);
    let check_file = |file: &[u8]| s.outcomes(&s.proof(ISSUED, file, &[&record]));
    let expected = token.contract.genesis.contract_id();
    let template = s.root.token();
    let own_details = details(&s.root.contract_id(), ISSUED);
    let issue = |timestamp: i64, blinding: u64, details: &str| {
        let mut spec = template.spec.clone();
        spec.details = Some(details.parse::<Details>().expect("details"));
        let seal = GenesisSeal::with_blinding(token.owner.outpoint.txid, token.owner.outpoint.vout, blinding);
        let whole = Allocation::with(template.token.index, OwnedFraction::from(1));
        let issuer = template.issuer.as_str().parse().expect("an issuer");
        let contract = ContractBuilder::with(issuer, UniqueDigitalAsset::schema_rules(), NETWORK)
            .add_global_state("spec", spec)
            .and_then(|b| b.add_global_state("terms", template.terms.clone()))
            .and_then(|b| b.add_global_state("tokens", template.token.clone()))
            .and_then(|b| b.add_data("assetOwner", seal, whole))
            .and_then(|b| b.issue_contract_raw(timestamp));
        contract.expect("a contract").into_consignment()
    };
    let (timestamp, blinding) = (template.timestamp, template.blinding);
    let report = |name, what: &str, contract: &Contract| {
        let found = contract.genesis.contract_id();
        let [seal] = seals(contract)[..] else { panic!("not one owned state") };
        assert_eq!(seal, token.owner.outpoint);
        let mut case = Case::new("REQ-39", name);
        case.fails(
            what,
            &check_file(&contract_file(contract)),
            check::TOKEN,
            TokenFault::OtherContract { found, expected },
        );
        // the same call with every field of the template
        let same = contract_file(&issue(timestamp, blinding, &own_details));
        case.passes("computed contract", &check_file(&same), token.owner.outpoint);
        case.report();
    };
    let other = timestamp + 1;
    report("other-timestamp-refused", &format!("timestamp {other}"), &issue(other, blinding, &own_details));
    let other = blinding + 1;
    report("other-blinding-refused", &format!("blinding {other}"), &issue(timestamp, other, &own_details));
    let other = details(&s.root.contract_id(), SOLD);
    report("other-details-refused", &format!("details {other}"), &issue(timestamp, blinding, &other));
    let standard = Contract::load(&issuer.issue(&own_details)[..]).expect("a contract");
    report("standard-issue-refused", &format!("issue call with the details {own_details}"), &standard);
}

/// The revealed outputs of the genesis.
fn seals(contract: &Contract) -> Vec<OutPoint> {
    let seals = contract.genesis.assignments.values().flat_map(|assigned| assigned.seals());
    seals.filter_map(|seal| seal.revealed().map(|seal| seal.to_outpoint())).collect()
}

/// The seller gives the token to an output of the payment, and the buyer gives it on to an output that it hides.
fn sale(s: &Scenario, [seller, buyer, last]: [&mut RgbWallet; 3], token: &Token) {
    let asset = &seller.import(&token.file);
    assert_eq!(*asset, token.asset);
    let first = token.owner.outpoint;
    let old = s.texts(SOLD, seller, &token.owner);
    let [record, delegation, delegated] = &old;
    let unmoved = s.proof(SOLD, &token.file, &[record]);
    let mut before = Case::new("REQ-49", "refused-after-transfer");
    before.passes("record before the transfer", &s.outcomes(&unmoved), first);
    let by_key = s.proof(SOLD, &token.file, &[delegation, delegated]);
    before.passes("delegation before the transfer", &s.outcomes(&by_key), first);

    // the buyer signs for the output as soon as the transaction exists
    let invoice = buyer.buy(&token.file, asset, false);
    let (tx, consignment) = seller.sell(&s.stack, asset, &invoice, buyer);
    let txid = tx.compute_txid();
    let seal = seal_of(&consignment, txid).expect("a revealed output");
    let holder = Coin { outpoint: seal, output: tx.output[seal.vout as usize].clone() };
    let new = s.texts(SOLD, buyer, &holder);
    let moved = s.proof(SOLD, &consignment, &[&new[0]]);
    let depth = s.root.numbers().confirmations;
    let mut shallow = Case::new("REQ-41", "shallow-transaction-refused");
    shallow.left_out("mempool", &s.outcomes(&moved), TokenFault::NotConfirmed(txid));
    for confirmations in 1..depth {
        mine(&s.stack, 1);
        let fault = TokenFault::Shallow { txid, confirmations, depth };
        shallow.fails(&format!("confirmation {confirmations}"), &s.outcomes(&moved), check::TOKEN, fault);
    }
    mine(&s.stack, 1);
    shallow.passes(&format!("{depth} blocks"), &s.outcomes(&moved), holder.outpoint);
    shallow.report();
    let mut confirmed = Case::new("REQ-41", "confirmed-consignment-ok");
    let what = format!("{} bytes with the transaction {txid} in {depth} blocks", consignment.len());
    confirmed.passes(&what, &s.outcomes(&moved), holder.outpoint);
    confirmed.report();
    broken_consignments(s, &consignment, &new[0], &token.owner, &holder);
    witness_transactions(s, &moved, &tx);

    let mut after = before;
    let old_texts = |texts: &[&Signed]| s.outcomes(&s.proof(SOLD, &consignment, texts));
    after.fails("old record", &old_texts(&[record]), check::RECORD, no_record(&[Refused::OtherHolder]));
    let faults = no_record(&[Refused::OtherHolder, Refused::NotInForce]);
    after.fails("old delegation and its record", &old_texts(&[delegation, delegated]), check::RECORD, faults);
    after.passes("new record", &old_texts(&[record, delegation, delegated, &new[0]]), holder.outpoint);
    after.passes("new delegation", &old_texts(&[delegation, delegated, &new[1], &new[2]]), holder.outpoint);
    after.report();

    seller.refresh();
    buyer.refresh();
    let mut shown = Case::new("REQ-42", "holder-output-shown");
    let in_wallet = buyer.holding(asset).expect("the buyer has the token");
    shown.passes("output of the payment, as the wallet of the buyer lists it", &s.outcomes(&moved), in_wallet);
    let mut former = Case::new("REQ-42", "former-holder-refused");
    former.fails("contract of the seller", &s.outcomes(&unmoved), check::TOKEN, TokenFault::Spent(first));

    let invoice = last.buy(&token.file, asset, true);
    let (tx, hidden) = buyer.sell(&s.stack, asset, &invoice, last);
    mine(&s.stack, depth);
    buyer.refresh();
    last.refresh();
    former.fails(
        "consignment of the first buyer",
        &s.outcomes(&moved),
        check::TOKEN,
        TokenFault::Spent(holder.outpoint),
    );
    assert_eq!(seal_of(&hidden, tx.compute_txid()), None);
    let in_wallet = last.holding(asset).expect("the last buyer has the token");
    assert_ne!(in_wallet.txid, tx.compute_txid());
    let last_holder = s.coin(in_wallet);
    let [record, _, _] = s.texts(SOLD, last, &last_holder);
    let by_seller = s.proof(SOLD, &hidden, &[&record]);
    shown.fails(
        "consignment that the seller of a blind receive has",
        &s.outcomes(&by_seller),
        check::TOKEN,
        TokenFault::Hidden,
    );
    let exported = s.proof(SOLD, &last.allocation_proof(asset), &[&record]);
    shown.passes("consignment that the holder exports", &s.outcomes(&exported), in_wallet);
    shown.report();
    former.passes("consignment of the last buyer", &s.outcomes(&exported), in_wallet);
    former.report();

    let mut spent = Case::new("REQ-42", "spent-output-refused");
    spent.passes("before", &s.outcomes(&exported), in_wallet);
    let server = Proxy::electrum(s.stack.port(), s.stack.electrs());
    let electrum = || Electrum::connect(&server.address(), false, Network::Regtest, Limits::default());
    let by_server = || [s.outcome(&electrum().expect("a server"), &exported)];
    let script = json!(script_hash(&last_holder.output.script_pubkey));
    let change = |methods: &'static [&'static str], reply: fn() -> Reply| {
        let script = script.clone();
        server.change(
            move |method, params, answer| {
                if methods.contains(&method) && params[0] == script { reply() } else { answer.into() }
            },
        );
    };
    let refuse_history = || change(&HISTORY, || Reply::Error(1, TOO_LONG.into()));
    let source_error = |error: SourceError| Reason::from(Unknown::from(error));
    change(&["blockchain.scripthash.listunspent"], || Reply::Result(json!([])));
    let no_spender = source_error(SourceError::NoSpender(in_wallet));
    spent.fails("a server hides that it is unspent", &by_server(), check::TOKEN, no_spender);
    stranger_payments(s, &last_holder.output.script_pubkey);
    spent.passes("after payments of a stranger to its script", &s.outcomes(&exported), in_wallet);
    refuse_history();
    spent.passes("a server refuses the longer history", &by_server(), in_wallet);

    let payment = last.spend(&last_holder, &s.payer.script());
    s.stack.block(&[&payment]);
    s.stack.wait_electrs();
    let what = format!("after the payment {} spends it", payment.compute_txid());
    spent.fails(&what, &s.outcomes(&exported), check::TOKEN, TokenFault::Spent(in_wallet));
    refuse_history();
    let why = Box::new(SourceError::Refused { code: 1, message: TOO_LONG.into() });
    let long_history = source_error(SourceError::LongHistory { output: in_wallet, why });
    spent.fails("a server refuses the longer history", &by_server(), check::TOKEN, long_history);
    spent.report();
}

/// Payments to the script of the holder, which make the history of the script longer.
fn stranger_payments(s: &Scenario, script: &Script) {
    let count = 20;
    let rest = s.coins[0].output.value.to_sat() - FEE - count * 1_000;
    let mut outputs = vec![output(1_000, script.into()); count as usize];
    outputs.push(output(rest, s.payer.script()));
    s.stack.block(&[&s.payer.sign(2, &[(&s.coins[0], Sequence::MAX)], outputs)]);
    s.stack.wait_electrs();
}

/// The output that the transfer in this transaction reveals.
fn seal_of(consignment: &[u8], txid: Txid) -> Option<OutPoint> {
    let transfer = Transfer::load(consignment).expect("a transfer");
    let bundle = transfer.bundles.iter().find(|bundle| bundle.witness_id() == txid).expect("the transaction");
    let known = bundle.bundle.known_transitions.iter();
    let seal =
        known.flat_map(|known| known.transition.assignments.values()).flat_map(|assigned| assigned.seals()).next();
    seal.expect("a seal").revealed().map(|seal| seal.resolve(txid).to_outpoint())
}

/// Changes to a good consignment that RGB validation refuses, each with its own reason.
fn broken_consignments(s: &Scenario, consignment: &[u8], record: &Signed, owner: &Coin, holder: &Coin) {
    let check_transfer = |transfer: &Transfer| {
        let mut file = Vec::new();
        transfer.save(&mut file).expect("a file");
        s.outcomes(&s.proof(SOLD, &file, &[record]))
    };
    let transfer = Transfer::load(consignment).expect("a transfer");
    let mut case = Case::new("REQ-41", "invalid-consignment-refused");
    let mut refused = |what: &str, change: &dyn Fn(&mut WitnessBundle) -> Failure| {
        let mut transfer = transfer.clone();
        let failure = change(&mut transfer.bundles[0]);
        case.fails(what, &check_transfer(&transfer), check::TOKEN, TokenFault::Invalid(failure.to_string()));
    };
    let thief = GraphSeal::with_blinding(s.coins[0].outpoint.txid, s.coins[0].outpoint.vout, 0);
    let move_to_thief = |known: &mut KnownTransition| {
        let seals = known.transition.assignments.values_mut().flat_map(|assigned| assigned.seals_mut());
        seals.for_each(|seal| *seal = BuilderSeal::Revealed(thief));
    };
    refused("another output", &|witness| {
        let known = &mut witness.bundle.known_transitions[0];
        move_to_thief(known);
        assert_ne!(known.opid, known.transition.id());
        Failure::TransitionIdMismatch(known.opid, known.transition.id())
    });
    refused("another output with its own transition ID", &|witness| {
        let known = &mut witness.bundle.known_transitions[0];
        move_to_thief(known);
        known.opid = known.transition.id();
        let (opid, input) = (known.opid, *known.transition.inputs.iter().next().expect("an input"));
        Failure::InputMapTransitionMismatch(witness.bundle.bundle_id(), opid, input)
    });
    let claim = s.transaction(&owner.outpoint.txid);
    refused("another confirmed transaction", &|witness| {
        witness.tx = claim.clone();
        Failure::InvalidProofType(claim.compute_txid(), witness.anchor.dbc_proof.method())
    });
    case.passes("without a change", &check_transfer(&transfer), holder.outpoint);
    case.report();
}

/// Changes the results of one method.
fn edit(
    method: &'static str,
    mut edit: impl FnMut(&Value, &mut Value) + Send + 'static,
) -> impl FnMut(&str, &Value, Answer) -> Reply + Send + 'static {
    move |found, params, mut answer| {
        if let (true, Ok(result)) = (found == method, &mut answer) {
            edit(params, result);
        }
        answer.into()
    }
}

/// Changes the block with this hash that a node gives.
fn edit_block(hash: Value, change: impl Fn(&mut Block) + Send + 'static) -> impl FnMut(&str, &Value, Answer) -> Reply {
    edit("getblock", move |params, result| {
        if params[0] == hash {
            let mut block: Block = deserialize_hex(result.as_str().expect("a block")).expect("a block");
            change(&mut block);
            *result = json!(serialize_hex(&block));
        }
    })
}

/// The same header with a later time and a good proof of work.
fn later(header: Header) -> Header {
    let mut header = Header { time: header.time + 1, ..header };
    while header.validate_pow(header.target()).is_err() {
        header.nonce += 1;
    }
    header
}

/// False answers about the transaction in the consignment. The payments of the name are read before without a fault.
fn witness_transactions(s: &Scenario, proof: &Proof, tx: &Transaction) {
    let txid = tx.compute_txid();
    let node = Proxy::core(s.stack.port(), s.stack.core_url().trim_start_matches("http://"));
    let server = Proxy::electrum(s.stack.port(), s.stack.electrs());
    let limits = Limits::default;
    let core = || core_at(&format!("http://{}", node.address()), Network::Regtest, limits());
    // each new source reads every header again
    let connect = |trusted| Electrum::connect(&server.address(), trusted, Network::Regtest, limits());
    let electrum = || connect(false).expect("a server");
    let held: Held = check_name(&core(), &s.root, SOLD, now()).expect("a held name");
    let consignment = proof.consignment.as_ref().expect("a consignment");
    let run = |source: &dyn Source| -> [Outcome; 1] {
        let output = check_token(source, &s.root, SOLD, &held, consignment, now());
        [Outcome::new(source, output.map(|output| output.outpoint))]
    };

    let info = s.stack.rpc("getrawtransaction", json!([txid, true]));
    let block = info["blockhash"].clone();
    let height = s.stack.rpc("getblockheader", json!([block]))["height"].as_u64().expect("a height");
    let holder = seal_of(consignment, txid).expect("a revealed output");
    let mut case = Case::new("REQ-32", "consignment-transactions-checked");
    node.honest();
    server.honest();
    let [by_node, by_server] = [run(&core()), run(&electrum())];
    let blocks = node.calls().iter().filter(|(method, params)| method == "getblock" && params[0] == block).count();
    let branches = "blockchain.transaction.get_merkle";
    let branches = server.calls().iter().filter(|(m, params)| m == branches && params[0] == json!(txid)).count();
    case.good &= blocks > 0 && branches > 0;
    let what = format!("node, asked {blocks} times for the block {height} of the transaction {txid}");
    case.passes(&what, &by_node, holder);
    case.passes(&format!("server, asked {branches} times for the Merkle branch"), &by_server, holder);

    server.change(edit("blockchain.transaction.get_merkle", move |params, result| {
        if params[0] == json!(txid) {
            result["merkle"][0] = json!(Txid::from_byte_array([7; 32]));
        }
    }));
    case.fails_with("server, forged branch", &run(&electrum()), check::TOKEN, "Merkle branch does not lead");
    node.change(edit_block(block.clone(), move |block| {
        let tx = block.txdata.iter_mut().find(|tx| tx.compute_txid() == txid).expect("the transaction");
        tx.output[0].value += Amount::ONE_SAT;
    }));
    case.fails_with("node, forged transaction", &run(&core()), check::TOKEN, "transactions that its header names");

    let later_block = s.stack.rpc("getblockhash", json!([height + 1]));
    let branch = {
        let mut line = ElectrumLine::open(s.stack.electrs()).expect("a connection");
        line.call("blockchain.transaction.get_merkle", &json!([txid, height])).expect("a branch")
    };
    server.change(move |method, params, answer| match (method, answer) {
        ("blockchain.transaction.get", Ok(mut result)) if params == &json!([txid, true]) => {
            result["confirmations"] = json!(result["confirmations"].as_u64().expect("a count") - 1);
            result["blockhash"] = later_block.clone();
            Reply::Result(result)
        }
        ("blockchain.transaction.get_merkle", _) if params[0] == json!(txid) => Reply::Result(branch.clone()),
        (_, answer) => answer.into(),
    });
    case.fails_with("server, forged height", &run(&electrum()), check::TOKEN, "Merkle branch does not lead");
    let forged = block.clone();
    node.change(edit("getblockheader", move |params, result| {
        if params[0] == forged {
            result["height"] = json!(height + 1);
        }
    }));
    case.fails_with("node, forged height", &run(&core()), check::TOKEN, "not at the height");

    let place = usize::try_from(height).expect("a height") * HEADER_DIGITS;
    server.change(edit("blockchain.block.headers", move |_, result| {
        let text = result["hex"].as_str().expect("headers");
        if let Some(header) = text.get(place..place + HEADER_DIGITS) {
            let forged = serialize_hex(&later(deserialize_hex(header).expect("a header")));
            result["hex"] = json!(text.replace(header, &forged));
        }
    }));
    case.fails_with("server, forged header", &run(&electrum()), check::TOKEN, "does not follow");
    node.change(edit_block(block, |block| block.header = later(block.header)));
    case.fails_with("node, forged header", &run(&core()), check::TOKEN, "does not have the hash");

    // the source does not know the transaction, or does not name its block
    let unknown = move |method: &str, params: &Value, answer: Answer| match method {
        "blockchain.transaction.get" | "getrawtransaction" if params[0] == json!(txid) => {
            Reply::Error(-5, "No such mempool or blockchain transaction".into())
        }
        _ => answer.into(),
    };
    let missing = || TokenFault::NotConfirmed(txid);
    server.change(unknown);
    case.left_out("server, no transaction", &run(&electrum()), missing());
    case.left_out("trusted server, no transaction", &run(&connect(true).expect("a server")), missing());
    node.change(unknown);
    case.left_out("node, no transaction", &run(&core()), missing());
    server.change(edit("blockchain.transaction.get", move |params, result| {
        if params == &json!([txid, true]) {
            result.as_object_mut().expect("the verbose form").remove("blockhash");
        }
    }));
    case.left_out("server, no block hash", &run(&electrum()), missing());
    server.honest();
    case.passes("server, true answers again", &run(&electrum()), holder);
    case.report();
}

/// A name that lapses and that another wallet claims.
fn new_claim(s: &mut Scenario, [loser, winner]: [&mut RgbWallet; 2], old: &Token) {
    assert_eq!(loser.import(&old.file), old.asset);
    let texts = s.texts(LAPSED, loser, &old.owner);
    let [record, delegation, delegated] = &texts;
    let by_record = s.proof(LAPSED, &old.file, &[record]);
    let by_key = s.proof(LAPSED, &old.file, &[delegation, delegated]);
    let [mut token, mut old_record, mut old_delegation] =
        ["old-token-refused", "old-record-refused", "old-delegation-refused"].map(|name| Case::new("REQ-43", name));
    let before = "before the end of the term";
    token.passes(before, &s.outcomes(&by_record), old.owner.outpoint);
    old_record.passes(before, &s.outcomes(&by_record), old.owner.outpoint);
    old_delegation.passes(before, &s.outcomes(&by_key), old.owner.outpoint);

    let held = check_name(&s.stack.core(), &s.root, LAPSED, now()).expect("a held name");
    let numbers = s.root.numbers().clone();
    let lapse = held.holder.expiry + numbers.grace + 1;
    s.stack.mine_until(held.holder.expiry + 1);
    s.stack.wait_electrs();
    token.fails("in the grace period", &s.outcomes(&by_record), check::REPLAY, Reason::NotHeld(NameState::Grace));
    let owner = winner.owner();
    s.stack.mine_until(lapse - numbers.commit_min - 1);
    let [new] = s.register([(LAPSED, &owner, numbers.premium_after(0) + numbers.price(LAPSED))]);
    winner.take(&owner);
    assert_eq!(winner.import(&new.file), new.asset);

    let [new_record, _, _] = s.texts(LAPSED, winner, &new.owner);
    let [found, expected] = [old, &new].map(|token| token.contract.genesis.contract_id());
    let after = format!("after the new claim at the height {lapse}");
    let other = TokenFault::OtherContract { found, expected };
    token.fails(&format!("{after}, the old token"), &s.outcomes(&by_record), check::TOKEN, other);
    let new_token = |texts: &[&Signed]| s.outcomes(&s.proof(LAPSED, &new.file, texts));
    let fault = no_record(&[Refused::OtherHolder]);
    old_record.fails(
        &format!("{after}, the new token and the old record"),
        &new_token(&[record]),
        check::RECORD,
        fault,
    );
    let faults = no_record(&[Refused::OtherHolder, Refused::NotInForce]);
    let what = format!("{after}, the new token, the old delegation and its record");
    old_delegation.fails(&what, &new_token(&[delegation, delegated]), check::RECORD, faults);
    for mut case in [token, old_record, old_delegation] {
        let texts = [record, delegation, delegated, &new_record];
        case.passes("the record of the new holder", &new_token(&texts), new.owner.outpoint);
        case.report();
    }
}
