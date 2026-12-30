//! The token of a sale with its moves as an RGB transfer file, and a name with its holder. No transaction of a token
//! has a signature, because the made-up chain checks none.
use std::sync::LazyLock;

use bitcoin::absolute::LockTime;
use bitcoin::key::{Keypair, Secp256k1, TapTweak};
use bitcoin::secp256k1::SecretKey;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut};
use rgb_names::audit_log::{FirstCoin, Line, file, writer};
use rgb_names::text::{Body, RecordKey, Signed, Signer, Statement};
use rgb_names::token::token_genesis;
use rgb_names_verify::readable::{self, Holder, Logs, Verified};
use rgb_names_verify::{Proof, Refusal, logs::Known};
use rgbstd::containers::{Transfer, WitnessBundle};
use rgbstd::contract::{AllocatedState, IssuerWrapper, TransitionBuilder};
use rgbstd::validation::SchemaRules;
use rgbstd::{
    Allocation, BuilderSeal, ContractId, Genesis, GraphSeal, Operation, Opout, OwnedFraction, TokenIndex, Transition,
};
use schemata::{OS_ASSET, UniqueDigitalAsset};
use strict_encoding::StrictSerialize;

use crate::chain::TestChain;
use crate::registrar::{self, Registrar};
use crate::source::TestSource;
use crate::{NETWORK, entry};

/// The clock of the checks. It is before the end of each text.
pub const NOW: u64 = 1_800_000_000;
/// The value of every output of a holder. The chain checks no value.
const VALUE: Amount = Amount::from_sat(1_000);
/// An invoice of regtest without an end.
const URI: &str =
    "bitcoin:?rgb=rgb%3A~%2F~%2F~%2Fbcrt%3Awvout%3ABfutFPs~-_XgZzYO-VAdHtna-nSrsnnF-NbvQHLx-fuKe27m-Akl1dSg";

static RULES: LazyLock<SchemaRules> = LazyLock::new(UniqueDigitalAsset::schema_rules);

/// A holder with one test key and its P2TR script.
#[derive(Clone, Debug)]
pub struct Owner {
    secret: SecretKey,
    pub script: ScriptBuf,
}

impl Owner {
    /// The secret key repeats this byte.
    pub fn new(byte: u8) -> Self {
        let (secp, pair): (_, Keypair) = (Secp256k1::new(), registrar::key_pair(byte));
        let key = pair.tap_tweak(&secp, None).to_keypair().x_only_public_key().0;
        Owner { secret: pair.secret_key(), script: ScriptBuf::new_p2tr_tweaked(key.dangerous_assume_tweaked()) }
    }

    pub fn sign(&self, statement: Statement) -> Signed {
        statement.sign_bip322(&self.script, &self.secret).expect("the key of the script")
    }
}

/// A transaction without an operation. It spends this coin, and its output 1 pays the script.
pub fn pay(coin: OutPoint, script: &ScriptBuf) -> Transaction {
    let output = TxOut { value: VALUE, script_pubkey: script.clone() };
    let input = vec![TxIn { previous_output: coin, ..Default::default() }];
    Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input, output: vec![output.clone(), output] }
}

/// The seal on this output of the own transaction.
pub fn own(output: u32) -> BuilderSeal<GraphSeal> {
    GraphSeal::with_blinded_vout(output, 0).into()
}

/// The token of a sale as its holder has it.
#[derive(Clone, Debug)]
pub struct Token {
    pub genesis: Genesis,
    /// The moves in their order.
    pub bundles: Vec<WitnessBundle>,
    /// The last assignment of the token, and the output that holds it.
    pub last: Opout,
    pub coin: OutPoint,
}

impl Token {
    pub fn new(root: ContractId, label: &str, first: &FirstCoin) -> Self {
        let genesis = token_genesis(&root.to_byte_array(), NETWORK, label, first).expect("a good label");
        Token { last: Opout::new(genesis.id(), OS_ASSET, 0), genesis, bundles: vec![], coin: first.first_coin }
    }

    /// The operation that moves the token from this assignment to the seal.
    pub fn transfer(&self, from: Opout, seal: BuilderSeal<GraphSeal>) -> Transition {
        let whole = Allocation::with(TokenIndex::from(0), OwnedFraction::from(1));
        let state = AllocatedState::Data(whole.to_strict_serialized::<65_535>().expect("a few bytes").into());
        let (schema, types) = (RULES.schema().clone(), RULES.types().clone());
        TransitionBuilder::named_transition(self.genesis.contract_id(), schema, "transfer", types)
            .and_then(|b| b.add_input(from, state.clone()))
            .and_then(|b| b.add_owned_state_raw(OS_ASSET, seal, state))
            .and_then(|b| b.complete_transition())
            .expect("a transfer of the whole token")
    }

    /// One transaction with these operations. It spends the coins, and its output 1 pays the script.
    pub fn commit(&self, operations: Vec<Transition>, coins: &[OutPoint], script: &ScriptBuf) -> WitnessBundle {
        let output = TxOut { value: VALUE, script_pubkey: script.clone() };
        let bundles = writer::transaction(operations, coins, vec![output], LockTime::ZERO);
        bundles.expect("operations of the token").remove(0)
    }

    /// Moves the token to output 1 of the transaction that it gives.
    pub fn move_to(&mut self, script: &ScriptBuf) -> Transaction {
        let operation = self.transfer(self.last, own(1));
        let id = operation.id();
        let witness = self.commit(vec![operation], &[self.coin], script);
        (self.last, self.coin) = (Opout::new(id, OS_ASSET, 0), OutPoint::new(witness.tx.compute_txid(), 1));
        self.bundles.push(witness.clone());
        witness.tx
    }

    /// The history with the block proofs of this chain.
    pub fn history(&self, chain: &TestChain) -> Transfer {
        let mut bundles = self.bundles.clone();
        bundles.iter_mut().for_each(|witness| witness.spv_proof = chain.proof(&witness.tx.compute_txid()));
        file::assemble(&self.genesis, bundles).expect("the file has room")
    }
}

/// A name that a registrar sold, with its token and its holder.
#[derive(Clone, Debug)]
pub struct SoldName {
    pub registrar: Registrar,
    pub label: String,
    pub first: FirstCoin,
    pub token: Token,
    pub owner: Owner,
}

impl SoldName {
    /// The registrar pays the first coin to this owner and sells the name up to the height `end`. Both have the
    /// confirmation depth.
    pub fn new(mut registrar: Registrar, label: &str, owner: Owner, end: u32) -> Self {
        let coin = registrar.coin(owner.script.clone());
        let tx = pay(coin, &owner.script);
        registrar.mine(&tx);
        let first =
            FirstCoin { first_coin: OutPoint::new(tx.compute_txid(), 1), time: 1_800_000_000, random_number: 7 };
        registrar.append(&[entry(&[Line::Sale { label: label.into(), first, end }])]);
        let token = Token::new(registrar.root(), label, &first);
        let mut name = SoldName { registrar, label: label.into(), first, token, owner };
        name.settle();
        name
    }

    /// The transactions of the last block get the confirmation depth.
    pub fn settle(&mut self) {
        let height = self.registrar.chain.height() + u32::from(self.registrar.rules.smallest_depth) - 1;
        self.registrar.chain.mine_to(height);
    }

    /// The token moves to this owner in the next block and gets the confirmation depth.
    pub fn move_to(&mut self, owner: Owner) {
        let tx = self.token.move_to(&owner.script);
        self.registrar.mine(&tx);
        self.owner = owner;
        self.settle();
    }

    /// The file of the history. None for a token that never moved.
    pub fn consignment(&self) -> Option<Vec<u8>> {
        let is_moved = !self.token.bundles.is_empty();
        is_moved.then(|| file::save(&self.token.history(&self.registrar.chain)).expect("a file"))
    }

    pub fn statement(&self, seq: u64, body: Body) -> Statement {
        let signer = Signer::Output(self.token.coin);
        let root = self.registrar.root().to_byte_array();
        Statement { root, name: self.label.clone(), signer, seq, expires: NOW + 1_000, body }
    }

    /// A record that the holder signs.
    pub fn record(&self, seq: u64) -> Signed {
        self.owner.sign(self.statement(seq, Body::Record { uri: URI.into() }))
    }

    /// The holder gives this key the right to sign records.
    pub fn delegation(&self, seq: u64, record_key: RecordKey) -> Signed {
        self.owner.sign(self.statement(seq, Body::Delegation { record_key }))
    }

    /// The proof of the holder with one record.
    pub fn proof(&self) -> Proof {
        Proof {
            root: self.registrar.root().to_byte_array(),
            name: self.label.clone(),
            consignment: self.consignment(),
            texts: vec![self.record(1).encode()],
        }
    }

    pub fn source(&self) -> TestSource {
        TestSource::new(&self.registrar.chain)
    }

    /// Runs the six checks with the files of the registrar.
    pub fn verify(&self, source: &TestSource, proof: &Proof) -> Result<Verified, Refusal> {
        self.with_logs(|logs| readable::verify(source, logs, proof, NOW))
    }

    /// Runs the checks 1 to 5 with the files of the registrar.
    pub fn holder(&self, source: &TestSource, proof: &Proof) -> Result<Holder, Refusal> {
        self.with_logs(|logs| readable::holder(source, logs, proof, NOW))
    }

    pub fn with_logs<T>(&self, run: impl FnOnce(&Logs) -> T) -> T {
        let (files, known) = (self.registrar.files(), Known::default());
        let (network, root) = (files.network, files.root);
        run(&Logs { network, root, rule_set: &files.rule_set, copy: &files.copy(), known: &known })
    }
}
