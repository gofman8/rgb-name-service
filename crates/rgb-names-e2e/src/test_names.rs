//! Names with keys of the test: readable names that a test wallet claims under a paid root, and free names.
use bitcoin::key::{Keypair, Secp256k1};
use bitcoin::secp256k1::SecretKey;
use bitcoin::{OutPoint, ScriptBuf, Sequence};
use rgb_names::numbers::Numbers;
use rgb_names::root::{ChainNet, PaidRoot};
use rgb_names::text::{Body, RecordKey, Signed, Signer, Statement};
use rgb_names::token::name_token;
use rgb_names::{alias, spec};
use rgb_names_verify::Proof;
use rgbstd::{ContractId, Operation};

use crate::test_rgb::{contract_file, issue_root, mine};
use crate::test_wallet::{FEE, OWNER_VALUE, output};
use crate::{Coin, Stack, TestRoot, TestWallet};

pub const NETWORK: ChainNet = ChainNet::BitcoinRegtest;

/// A paid root and a payer who claims names of it.
pub struct TestNames {
    pub test: TestRoot,
    pub root: PaidRoot,
    /// The file of the root.
    pub file: Vec<u8>,
    payer: TestWallet,
    coins: Vec<Coin>,
}

/// A name whose token never moved. One key holds it and signs its texts.
pub struct Name {
    pub label: &'static str,
    pub root: [u8; 32],
    pub wallet: TestWallet,
    pub key: SecretKey,
    pub claimed: Claimed,
}

/// What a claim gives: the owner output with the token of the name.
pub struct Claimed {
    pub owner: Coin,
    /// The contract file of the token.
    pub token: Vec<u8>,
    pub id: ContractId,
    pub height: u64,
}

impl Name {
    pub fn sign(&self, seq: u64, expires: u64, body: Body) -> Signed {
        let signer = Signer::Output(self.claimed.owner.outpoint);
        let statement = Statement { root: self.root, name: self.label.into(), signer, seq, expires, body };
        statement.sign_bip322(&self.claimed.owner.output.script_pubkey, &self.key).expect("a signature")
    }

    pub fn record(&self, seq: u64, expires: u64, uri: &str) -> Signed {
        self.sign(seq, expires, Body::Record { uri: uri.into() })
    }

    pub fn proof(&self, texts: &[&Signed]) -> Proof {
        let consignment = Some(self.claimed.token.clone());
        Proof { root: self.root, name: self.label.into(), consignment, texts: encoded(texts) }
    }
}

impl TestNames {
    /// Issues the root. The payer has the secret key that repeats the byte, and coins for so many transactions.
    pub fn new(stack: &Stack, numbers: Numbers, payer: u8, coins: usize) -> Self {
        let mut test = TestRoot::new(0x71, numbers);
        let (root, file) = issue_root(&mut test);
        let payer = TestWallet::new(payer);
        let coins = payer.fund(stack, coins, 100_000);
        TestNames { test, root, file, payer, coins }
    }

    /// The first height at which a new name costs no premium.
    pub fn open(&self) -> u64 {
        self.test.numbers.start_height + self.test.numbers.premium_window
    }

    /// Claims the names in one block, which gets the confirmation depth.
    pub fn claim(&mut self, stack: &Stack, names: &[(&str, ScriptBuf)]) -> Vec<Claimed> {
        let commits: Vec<_> = names
            .iter()
            .map(|(label, owner)| {
                let coin = self.coins.pop().expect("a coin");
                self.payer.commit(&coin, &self.test.commit_value(label, owner))
            })
            .collect();
        stack.block(&commits.iter().map(|(tx, _)| tx).collect::<Vec<_>>());
        stack.mine(self.test.numbers.commit_min - 1);
        let claims: Vec<_> = names
            .iter()
            .zip(&commits)
            .map(|((label, owner), (_, coin))| {
                self.payer.claim(coin, &self.test.addresses(label), self.root.numbers().price(label), owner)
            })
            .collect();
        let height = stack.block(&claims.iter().collect::<Vec<_>>());
        mine(stack, self.test.numbers.confirmations - 1);
        let claimed = names.iter().zip(&claims).map(|((label, _), claim)| {
            let outpoint = OutPoint::new(claim.compute_txid(), 1);
            let contract = name_token(&self.root, label, outpoint).expect("a token").into_consignment();
            let id = contract.genesis.contract_id();
            let owner = Coin { outpoint, output: claim.output[1].clone() };
            Claimed { owner, token: contract_file(&contract), id, height }
        });
        claimed.collect()
    }

    /// Claims names for keys of the scenario.
    pub fn register(&mut self, stack: &Stack, labels: &[&'static str]) -> Vec<Name> {
        let owners = (1..).zip(labels).map(|(byte, label)| (*label, TestWallet::new(byte).script()));
        let claimed = self.claim(stack, &owners.collect::<Vec<_>>());
        let names = (1..).zip(labels.iter().zip(claimed)).map(|(byte, (label, claimed))| Name {
            label,
            root: self.root.contract_id(),
            wallet: TestWallet::new(byte),
            key: secret(byte),
            claimed,
        });
        names.collect()
    }

    /// Pays one more term for the name in its own block.
    pub fn renew(&mut self, stack: &Stack, label: &str) {
        let coin = self.coins.pop().expect("a coin");
        let paid = self.root.numbers().price(label);
        stack.block(&[&self.payer.renewal(&coin, &self.test.addresses(label), paid)]);
    }

    /// Spends the output that holds the token of the name, in its own block.
    pub fn spend(&self, stack: &Stack, name: &Name) {
        let outputs = vec![output(OWNER_VALUE - FEE / 2, self.payer.script())];
        stack.block(&[&name.wallet.sign(2, &[(&name.claimed.owner, Sequence::MAX)], outputs)]);
        stack.wait_electrs();
    }
}

/// A free name with its key.
pub struct FreeName {
    pub alias: String,
    key: Keypair,
}

impl FreeName {
    /// The secret key repeats one byte.
    pub fn new(byte: u8) -> Self {
        let key = key_pair(byte);
        FreeName { alias: alias::encode(&key.x_only_public_key().0), key }
    }

    pub fn sign(&self, seq: u64, expires: u64, body: Body) -> Signed {
        let statement = Statement {
            root: spec::free_root_id(NETWORK).expect("the free root"),
            name: self.alias.clone(),
            signer: Signer::NameKey(self.key.x_only_public_key().0),
            seq,
            expires,
            body,
        };
        statement.sign_bip340(&self.key).expect("a signature")
    }

    pub fn record(&self, seq: u64, expires: u64, uri: &str) -> Signed {
        self.sign(seq, expires, Body::Record { uri: uri.into() })
    }

    pub fn proof(&self, texts: &[&Signed]) -> Proof {
        let root = spec::free_root_id(NETWORK).expect("the free root");
        Proof { root, name: self.alias.clone(), consignment: None, texts: encoded(texts) }
    }
}

/// The body of a delegation to this key.
pub fn delegation_to(key: &Keypair) -> Body {
    Body::Delegation { record_key: RecordKey::Bip340(key.x_only_public_key().0) }
}

/// A record of the key that the delegation names.
pub fn record_by(key: &Keypair, delegation: &Signed, seq: u64, expires: u64, uri: &str) -> Signed {
    let signer = Signer::Delegation(delegation.statement().digest());
    let body = Body::Record { uri: uri.into() };
    let statement = Statement { signer, seq, expires, body, ..delegation.statement().clone() };
    statement.sign_bip340(key).expect("a record")
}

pub fn encoded(texts: &[&Signed]) -> Vec<String> {
    texts.iter().map(|text| text.encode()).collect()
}

fn secret(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).expect("a key")
}

/// The key pair whose secret key repeats one byte.
pub fn key_pair(byte: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &secret(byte))
}
