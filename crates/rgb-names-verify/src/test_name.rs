//! A name on a made-up chain, and transfers of its token without a wallet.
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

use amplify::confinement::Confined;
use bitcoin::hashes::Hash;
use bitcoin::key::{Keypair, Secp256k1, TapTweak};
use bitcoin::opcodes::all::OP_RETURN;
use bitcoin::secp256k1::SecretKey;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, BlockHash, FeeRate, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, absolute,
};
use rgb_names::address::NameAddresses;
use rgb_names::commit;
use rgb_names::numbers::Numbers;
use rgb_names::replay::{self, Payment};
use rgb_names::root::{ChainNet, PaidRoot, Parameters};
use rgb_names::text::{Body, RecordKey, Signed, Signer, Statement};
use rgb_names::token::name_token;
use rgb_names_chain::{OutputState, Place, Source, SourceError, Tip, Unspent};
use rgbstd::containers::{ConsignmentVer, Contract, FileContent, Transfer, WitnessBundle};
use rgbstd::contract::{AllocatedState, IssuerWrapper, TransitionBuilder};
use rgbstd::rgbcore::commit_verify::{CommitId, EmbedCommitVerify, TryCommitVerify, mpc};
use rgbstd::validation::SchemaRules;
use rgbstd::{
    Allocation, Anchor, BuilderSeal, ContractId, GraphSeal, KnownTransition, OpId, Operation, Opout, OwnedFraction,
    TransitionBundle,
};
use schemata::{OS_ASSET, UniqueDigitalAsset};
use strict_encoding::StrictSerialize;

use crate::Proof;

pub const NETWORK: ChainNet = ChainNet::BitcoinRegtest;
pub const NAME: &str = "alice";
pub const NOW: u64 = 1_800_000_000;
static RULES: LazyLock<SchemaRules> = LazyLock::new(UniqueDigitalAsset::schema_rules);
const FIRST: u64 = 200;
const URI: &str =
    "bitcoin:?rgb=rgb%3A~%2F~%2F~%2Fbcrt%3Awvout%3ABfutFPs~-_XgZzYO-VAdHtna-nSrsnnF-NbvQHLx-fuKe27m-Akl1dSg";

/// Blocks with only the transactions of the test. A call can fail or answer with nothing.
#[derive(Default)]
pub struct TestChain {
    pub blocks: BTreeMap<u64, Vec<Transaction>>,
    pub height: u64,
    /// The name of a server that the user does not trust. None is an own node.
    pub server: Option<String>,
    /// Regtest, if the test does not choose another network.
    pub network: Option<Network>,
    /// The source does not show this transaction.
    pub hidden: Option<Txid>,
    pub fault: Option<(Call, SourceError)>,
    /// The readings of the tip, counted from 1, before which a new block arrives.
    pub arrivals: Vec<usize>,
    tips: AtomicUsize,
    pub asked: Mutex<Vec<(Call, Txid)>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    Tip,
    Payments,
    Transaction,
    Place,
    Output,
}

impl TestChain {
    pub fn add(&mut self, tx: &Transaction) {
        self.height += 1;
        self.blocks.entry(self.height).or_default().push(tx.clone());
    }

    fn find(&self, txid: &Txid) -> Option<(Place, &Transaction)> {
        if self.hidden.as_ref() == Some(txid) {
            return None;
        }
        self.blocks.iter().find_map(|(&height, txs)| {
            let index = txs.iter().position(|tx| tx.compute_txid() == *txid)?;
            Some((Place { height, index: index as u32 }, &txs[index]))
        })
    }

    fn ask(&self, call: Call, txid: Option<&Txid>) -> Result<(), SourceError> {
        self.asked.lock().unwrap().extend(txid.map(|txid| (call, *txid)));
        match &self.fault {
            Some((faulty, e)) if *faulty == call => Err(e.clone()),
            _ => Ok(()),
        }
    }
}

impl Source for TestChain {
    fn network(&self) -> Network {
        self.network.unwrap_or(Network::Regtest)
    }

    fn server(&self) -> Option<&str> {
        self.server.as_deref()
    }

    fn is_trusted(&self) -> bool {
        self.server.is_none()
    }

    fn tip(&self, _: u64) -> Result<Tip, SourceError> {
        self.ask(Call::Tip, None)?;
        let reading = self.tips.fetch_add(1, Ordering::Relaxed) + 1;
        let height = self.height + self.arrivals.iter().filter(|at| **at <= reading).count() as u64;
        let hash = BlockHash::hash(&height.to_le_bytes());
        Ok(Tip { hash, height, time: NOW })
    }

    fn payments(&self, addresses: &NameAddresses, from: u64, _: &Tip) -> Result<Vec<Payment>, SourceError> {
        self.ask(Call::Payments, None)?;
        let blocks = self.blocks.range(from..);
        Ok(blocks
            .flat_map(|(&height, txs)| (0..).zip(txs).map(move |(index, tx)| (height, index, tx)))
            .flat_map(|(height, index, tx)| replay::payments(tx, height, index, addresses))
            .collect())
    }

    fn transaction(&self, txid: &Txid) -> Result<Option<Transaction>, SourceError> {
        self.ask(Call::Transaction, Some(txid))?;
        Ok(self.find(txid).map(|(_, tx)| tx.clone()))
    }

    fn place(&self, txid: &Txid, _: &Tip) -> Result<Option<Place>, SourceError> {
        self.ask(Call::Place, Some(txid))?;
        Ok(self.find(txid).map(|(place, _)| place))
    }

    fn unspent(&self, _: &[ScriptBuf], _: usize, _: &Tip) -> Result<Vec<Unspent>, SourceError> {
        unreachable!("a check does not ask for scripts")
    }

    fn output(&self, outpoint: &OutPoint, _: &Tip) -> Result<OutputState, SourceError> {
        self.ask(Call::Output, Some(&outpoint.txid))?;
        let Some((place, tx)) = self.find(&outpoint.txid) else {
            return Ok(OutputState::NotConfirmed);
        };
        let Some(output) = tx.output.get(outpoint.vout as usize) else {
            return Ok(OutputState::NoOutput);
        };
        let spends = |tx: &&Transaction| tx.input.iter().any(|input| input.previous_output == *outpoint);
        Ok(match self.blocks.values().flatten().find(spends) {
            // a node does not name the transaction
            Some(by) => OutputState::Spent(self.server.as_ref().map(|_| by.compute_txid())),
            None => OutputState::Unspent(Unspent { outpoint: *outpoint, output: output.clone(), height: place.height }),
        })
    }

    fn spender(&self, _: &OutPoint) -> Result<Option<Txid>, SourceError> {
        unreachable!("a check does not ask for the mempool")
    }

    fn fee_rate(&self) -> Result<Option<FeeRate>, SourceError> {
        unreachable!("a check does not ask for a fee")
    }

    fn broadcast(&self, _: &Transaction) -> Result<(), SourceError> {
        unreachable!("a check sends nothing")
    }
}

/// A key and its P2TR script.
pub struct Key(SecretKey, pub ScriptBuf);

impl Key {
    pub fn new(byte: u8) -> Self {
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[byte; 32]).unwrap();
        let key = Keypair::from_secret_key(&secp, &secret).tap_tweak(&secp, None).to_keypair();
        let output = key.x_only_public_key().0.dangerous_assume_tweaked();
        Key(secret, ScriptBuf::new_p2tr_tweaked(output))
    }

    pub fn sign(&self, statement: Statement) -> Signed {
        statement.sign_bip322(&self.1, &self.0).unwrap()
    }
}

/// The root, the chain and the token of one name.
pub struct TestName {
    pub root: PaidRoot,
    pub root_file: Vec<u8>,
    pub chain: TestChain,
    pub contract: Contract,
    pub bundles: Vec<WitnessBundle>,
    pub owner: OutPoint,
    /// The last output with a revealed seal, and its place in the history of the token.
    pub output: OutPoint,
    last: Opout,
}

pub fn root(byte: u8) -> (PaidRoot, Vec<u8>) {
    let secret = SecretKey::from_slice(&[byte; 32]).unwrap();
    let key = secret.x_only_public_key(&Secp256k1::new()).0.serialize();
    PaidRoot::issue(&Parameters::new(NETWORK, NOW as i64, key, Numbers::regtest()), NETWORK).unwrap()
}

fn output(value: u64, script: ScriptBuf) -> TxOut {
    TxOut { value: Amount::from_sat(value), script_pubkey: script }
}

pub fn spend(outpoint: OutPoint, output: Vec<TxOut>) -> Transaction {
    let input = TxIn { previous_output: outpoint, sequence: Sequence::MAX, ..Default::default() };
    Transaction { version: Version::TWO, lock_time: absolute::LockTime::ZERO, input: vec![input], output }
}

impl TestName {
    /// The holder claims the name, and the claim has the confirmation depth.
    pub fn new(holder: &Key) -> Self {
        let (root, root_file) = root(1);
        let mut chain = TestChain { height: FIRST, ..Default::default() };
        let value = commit::value(&root.contract_id(), NAME, &holder.1);
        let commit = spend(OutPoint::new(Txid::hash(b"a coin"), 0), vec![output(0, commit::script(&value))]);
        chain.add(&commit);
        chain.height += root.numbers().commit_min - 1;
        let addresses = NameAddresses::new(root.key(), &root.contract_id(), NAME).unwrap();
        let price = root.numbers().price(NAME);
        let outputs = vec![output(price, addresses.claim), output(1_000, holder.1.clone())];
        let claim = spend(OutPoint::new(commit.compute_txid(), 0), outputs);
        chain.add(&claim);
        chain.height += root.numbers().confirmations - 1;
        let owner = OutPoint::new(claim.compute_txid(), 1);
        let contract = name_token(&root, NAME, owner).unwrap().into_consignment();
        let last = Opout::new(contract.genesis.id(), OS_ASSET, 0);
        TestName { root, root_file, chain, contract, bundles: vec![], owner, output: owner, last }
    }

    pub fn contract_id(&self) -> ContractId {
        self.contract.genesis.contract_id()
    }

    /// Moves the token to the second output of the transaction that it gives.
    pub fn transfer(&mut self, to: &Key) -> Transaction {
        self.transfer_to(GraphSeal::with_blinded_vout(1u32, self.bundles.len() as u64).into(), to)
    }

    /// Moves the token to any seal. Only a seal with a revealed output can move on.
    pub fn transfer_to(&mut self, seal: BuilderSeal<GraphSeal>, to: &Key) -> Transaction {
        self.transfer_with(seal, to, |_| vec![])
    }

    /// The seller also puts entries for other operations into the input map. They can depend on its own operation ID.
    pub fn transfer_with(
        &mut self,
        seal: BuilderSeal<GraphSeal>,
        to: &Key,
        more: impl Fn(OpId) -> Vec<(Opout, OpId)>,
    ) -> Transaction {
        let contract_id = self.contract_id();
        let whole = Allocation::with(self.root.token().token.index, OwnedFraction::from(1));
        let state = AllocatedState::Data(whole.to_strict_serialized::<65_535>().unwrap().into());
        let transition =
            TransitionBuilder::named_transition(contract_id, RULES.schema().clone(), "transfer", RULES.types().clone())
                .and_then(|b| b.add_input(self.last, state.clone()))
                .and_then(|b| b.add_owned_state_raw(OS_ASSET, seal, state))
                .and_then(|b| b.complete_transition())
                .unwrap();
        let opid = transition.id();
        let bundle = TransitionBundle {
            input_map: Confined::from_iter_checked([(self.last, opid)].into_iter().chain(more(opid))),
            known_transitions: Confined::from_iter_checked([KnownTransition::new(opid, transition)]),
        };
        let protocol = mpc::ProtocolId::from(contract_id);
        let mut source = mpc::MultiSource { static_entropy: Some(0), ..Default::default() };
        source.messages.insert(protocol, bundle.bundle_id().into()).unwrap();
        let tree = mpc::MerkleTree::try_commit(&source).unwrap();
        let empty = ScriptBuf::from_bytes(vec![OP_RETURN.to_u8()]);
        let mut tx = spend(self.output, vec![output(0, empty), output(1_000, to.1.clone())]);
        let proof = tx.embed_commit(&tree.commit_id()).unwrap();
        let anchor = Anchor::new(mpc::MerkleBlock::from(tree).into_merkle_proof(protocol).unwrap(), proof.into());
        self.bundles.push(WitnessBundle::with(tx.clone(), anchor, bundle));
        self.last = Opout::new(opid, OS_ASSET, 0);
        self.output = OutPoint::new(tx.compute_txid(), 1);
        tx
    }

    /// The consignment file with the genesis alone or with every transfer.
    pub fn consignment(&self) -> Vec<u8> {
        let mut file = Vec::new();
        match self.bundles.is_empty() {
            true => self.contract.save(&mut file).unwrap(),
            false => self.history().save(&mut file).unwrap(),
        }
        file
    }

    pub fn history(&self) -> Transfer {
        let genesis = self.contract.genesis.clone();
        let bundles = Confined::from_iter_checked(self.bundles.iter().cloned());
        Transfer { version: ConsignmentVer::V1, transfer: true, genesis, bundles }
    }

    pub fn proof(&self, texts: &[&Signed]) -> Proof {
        Proof {
            root: self.root.contract_id(),
            name: NAME.into(),
            consignment: Some(self.consignment()),
            texts: texts.iter().map(|text| text.encode()).collect(),
        }
    }

    pub fn statement(&self, signer: Signer, seq: u64, body: Body) -> Statement {
        Statement { root: self.root.contract_id(), name: NAME.into(), signer, seq, expires: NOW + 1_000, body }
    }

    /// A record that the present holder signs.
    pub fn record(&self, holder: &Key, seq: u64) -> Signed {
        holder.sign(self.statement(Signer::Output(self.output), seq, record()))
    }

    pub fn delegation(&self, holder: &Key, seq: u64, record_key: RecordKey) -> Signed {
        holder.sign(self.statement(Signer::Output(self.output), seq, Body::Delegation { record_key }))
    }
}

pub fn record() -> Body {
    Body::Record { uri: URI.into() }
}
