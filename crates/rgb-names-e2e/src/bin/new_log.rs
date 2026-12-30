//! What the registrar program and our token code make, against Bitcoin Core and the released rgb-lib: the addresses of
//! six keys, a log from one payment to them, the keys that spend its coins, and the token of a sale.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::key::Keypair;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid, Witness};
use rgb_lib_released::keys::{WitnessVersion, generate_keys};
use rgb_lib_released::wallet::{
    DatabaseType, IndexerConfig, OnlineOptions, RgbWalletOpsOffline, SinglesigKeys, Wallet, WalletData,
};
use rgb_lib_released::{AssetSchema, BitcoinNetwork};
use rgb_names::audit_log::{Leaf, Log, LogKeys, Rules, file};
use rgb_names::spec::RULE_SET;
use rgb_names::token::{NAME, TICKER, details, sale_of, sold_token};
use rgb_names_chain::at_newest_block;
use rgb_names_check::{equal, refused};
use rgb_names_e2e::servers::script;
use rgb_names_e2e::stack::{Node, PASSWORD, USER, now, secret_file};
use rgb_names_e2e::{Stack, program};
use rgb_names_testkit::registrar::key_pair;
use rgb_names_testkit::{NETWORK, OFFER_KEY, TestKeys, public_key};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_verify::logs::{Known, Says, read};
use rgbstd::containers::{ConsignmentExt, FileContent};
use serde_json::json;
use tempfile::TempDir;

/// The secret keys repeat these bytes.
const DAILY: [u8; 3] = [1, 2, 3];
const OFFLINE: [u8; 3] = [4, 5, 6];
/// The point of BIP 341 whose private key nobody knows.
const NO_KEY: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
const LOG_COIN: Amount = Amount::from_sat(2_000_000);
const LINK_COIN: Amount = Amount::from_sat(3_000_000);
const ONE_SAT: Amount = Amount::from_sat(1);
const FEE: Amount = Amount::from_sat(1_000);
/// The reasons of Bitcoin Core.
const TOO_FEW: &str = "Script evaluated without error but finished with a false/empty top stack element";
const WRONG_KEY: &str = "Invalid Schnorr signature";
const OTHER_SCRIPT: &str = "Witness program hash mismatch";
/// The labels of the tokens: the longest one, the shortest one and each kind of character.
const LABELS: [&str; 3] = ["a23456789-b23456789-c23456789-d23456789-e23456789-f23456789-g23", "a", "-9-z"];

/// The addresses that the registrar program prints for the six keys, and the commands with these keys.
struct Maker<'a> {
    stack: &'a Stack,
    folder: TempDir,
    rules: String,
    log: ScriptBuf,
    link: ScriptBuf,
}

/// The arguments with the six public keys.
fn key_words() -> Vec<String> {
    let of = |name: &str, keys: [u8; 3]| [vec![name.to_owned()], keys.map(|key| public_key(key).to_string()).to_vec()];
    let network = vec!["--network".to_owned(), "regtest".to_owned()];
    [vec![network], of("--daily", DAILY).to_vec(), of("--offline", OFFLINE).to_vec()].concat().concat()
}

fn registrar(arguments: &[String]) -> Result<String, String> {
    program::registrar(&arguments.iter().map(String::as_str).collect::<Vec<_>>())
}

/// The address that Bitcoin Core derives from a descriptor.
fn derived(stack: &Stack, descriptor: &str) -> String {
    let descriptor = stack.rpc("getdescriptorinfo", json!([descriptor]))["descriptor"].clone();
    stack.rpc("deriveaddresses", json!([descriptor]))[0].as_str().expect("an address").to_owned()
}

impl<'a> Maker<'a> {
    fn new(stack: &'a Stack) -> Self {
        let printed = registrar(&[vec!["addresses".to_owned()], key_words()].concat()).expect("the addresses");
        let printed = ["log address", "link address"].map(|name| program::field(&printed, name).expect("an address"));
        let two_of = |keys: [u8; 3]| format!("multi_a(2,{})", keys.map(|key| public_key(key).to_string()).join(","));
        let (daily, offline) = (two_of(DAILY), two_of(OFFLINE));
        let descriptors = [format!("tr({NO_KEY},{{{daily},{offline}}})"), format!("tr({NO_KEY},{offline})")];
        let expected = descriptors.map(|descriptor| derived(stack, &descriptor));
        let expected = expected.each_ref().map(String::as_str);
        let fact = format!("log address {}, link address {}", expected[0], expected[1]);
        equal("REQ-64", "addresses-equal-in-bitcoin-core", printed, expected, fact);

        let numbers = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/regtest.json");
        let key = public_key(OFFER_KEY).to_string();
        let rules = program::registrar(&["rules", "--numbers", numbers, "--offer-key", &key]).expect("a rules field");
        let folder = tempfile::tempdir().expect("a folder");
        secret_file(folder.path().join("login"), &format!("{USER}:{PASSWORD}"));
        let [log, link] = printed.map(script);
        Maker { stack, folder, rules, log, link }
    }

    /// Makes a log from a payment with this node. Gives the output of the program and the bytes of the file.
    fn log(&self, payment: &Transaction, node: &Node, name: &str) -> Result<(String, Vec<u8>), String> {
        let path = |name: &str| self.folder.path().join(name).to_str().expect("a path in UTF-8").to_owned();
        let (out, payment) = (path(name), payment.compute_txid().to_string());
        let command = ["new-log", "--rules", &self.rules, "--payment", &payment, "--node", node.core_url()];
        let files = ["--node-login", &path("login"), "--out", &out].map(str::to_owned).to_vec();
        let answer = registrar(&[command.map(str::to_owned).to_vec(), files, key_words()].concat());
        assert_eq!(answer.is_ok(), Path::new(&out).exists(), "a refused log leaves no file");
        answer.map(|text| (text, fs::read(out).expect("the file of the log")))
    }
}

/// The output of a transaction that pays the script.
fn coin(tx: &Transaction, script: &ScriptBuf) -> (OutPoint, TxOut) {
    let (vout, output) = (0..).zip(&tx.output).find(|(_, output)| output.script_pubkey == *script).expect("a payment");
    (OutPoint { txid: tx.compute_txid(), vout }, output.clone())
}

/// The first log, and the payments and coins that make none. Gives the good payment.
fn first_log(maker: &Maker) -> Transaction {
    let Maker { stack, rules: field, log, link, .. } = maker;
    let rules = Rules::read(&Vec::from_hex(field).expect("hexadecimal digits"), &RULE_SET).expect("a rules field");
    let depth = u64::from(rules.smallest_depth);
    let good = stack.pay_all(&[(log, LOG_COIN), (link, LINK_COIN)]);
    let equal_coins = stack.pay_all(&[(log, LOG_COIN), (link, LOG_COIN)]);
    let small_link = stack.pay_all(&[(log, LOG_COIN + ONE_SAT), (link, LOG_COIN)]);
    let no_link = stack.pay(log, LOG_COIN);
    let waiting = maker.log(&good, stack, "waiting").expect_err("a payment in no block");
    assert!(waiting.contains("no unspent output at the log address in a block"), "{waiting}");
    stack.mine(depth - 1);
    let young = maker.log(&good, stack, "young");
    let reason = format!("has {} confirmations, and the rules field asks for {depth}", depth - 1);
    refused("REQ-63", "unconfirmed-coins-refused", young, &reason);
    stack.mine(1);
    stack.wait_same_tip();

    let (text, bytes) = maker.log(&good, stack, "first").expect("a log at the confirmation depth");
    let genesis = file::load(&bytes, file::MAX_FILE).expect("the file of a log").genesis;
    let paid = stack.rpc("getrawtransaction", json!([good.compute_txid(), 1]));
    let fact = "the time of the block that Bitcoin Core gives for the payment";
    equal("REQ-63", "creation-time-of-the-block", Some(genesis.timestamp), paid["blocktime"].as_i64(), fact);
    let made = Log::new(NETWORK, &RULE_SET, &genesis).expect("a log of this rule set");
    let id = made.id();
    let mut files = LogFiles::new(NETWORK, RULE_SET, id, 1);
    files.add_log(&genesis).expect("the first log");
    let names = at_newest_block(&stack.core(), now(), |chain| {
        read(NETWORK, id, &RULE_SET, files.copy(), None, &Known::default(), chain)
    });
    let names = names.expect("a reader takes the log");
    let coins = [log, link].map(|script| coin(&good, script));
    let line = |name: &str, (coin, output): &(OutPoint, TxOut)| {
        format!("{name} coin: {coin} with {} sat", output.value.to_sat())
    };
    let found = (
        text.lines().map(str::to_owned).collect::<Vec<_>>(),
        (*made.rules(), made.address(), made.link_coin()),
        (names.coin, names.says(b"alice")),
    );
    let hex = id.to_byte_array().to_lower_hex_string();
    let expected = (
        vec![format!("contract ID: {hex}"), line("log", &coins[0]), line("link", &coins[1])],
        (rules, log, Some(coins[1].0)),
        (Some(coins[0].0), Says::Free),
    );
    let fact = format!("root {hex} with the log coin {} and the link coin {}", coins[0].0, coins[1].0);
    equal("REQ-63", "root-made", found, expected, fact);

    let again = maker.log(&good, stack.second(), "again").expect("the same log");
    let fact = format!("another node of the network gives {hex} and the same {} bytes", bytes.len());
    equal("REQ-63", "same-input-same-root", again, (text, bytes), fact);
    let missing = maker.log(&no_link, stack, "no-link");
    refused("REQ-63", "payment-without-a-link-coin-refused", missing, "no unspent output at the link address");
    maker.log(&equal_coins, stack, "equal").expect("a link coin that holds as much as the log coin");
    let small = maker.log(&small_link, stack, "small");
    let reason = "the link coin holds 0.02000000 BTC, less than the log coin with 0.02000001 BTC";
    refused("REQ-63", "small-link-coin-refused", small, reason);
    good
}

/// A coin at one of the two addresses.
struct Coin {
    outpoint: OutPoint,
    output: TxOut,
}

impl Coin {
    /// A transaction that pays the coin to its own address, without a witness.
    fn spend(&self) -> Transaction {
        let input = TxIn { previous_output: self.outpoint, ..Default::default() };
        let output = TxOut { value: self.output.value - FEE, script_pubkey: self.output.script_pubkey.clone() };
        Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: vec![input], output: vec![output] }
    }

    fn signature(&self, tx: &Transaction, leaf: Leaf, key: &Keypair) -> Signature {
        let hash = keys().signature_hash(tx, std::slice::from_ref(&self.output), 0, leaf).expect("an input");
        Secp256k1::new().sign_schnorr_no_aux_rand(&hash, key)
    }

    /// The spend with the script of the leaf and the signatures of two of its keys.
    fn good(&self, leaf: Leaf, signers: [u8; 2]) -> Transaction {
        let mut tx = self.spend();
        let signatures = signers.map(|key| self.signature(&tx, leaf, &key_pair(key)));
        let hash = keys().signature_hash(&tx, std::slice::from_ref(&self.output), 0, leaf).expect("an input");
        tx.input[0].witness = keys().witness(leaf, &hash, &signatures).expect("two signatures");
        tx
    }

    /// The same script, and in the place of its three keys the signatures of these keys.
    fn bad(&self, leaf: Leaf, signers: [Option<u8>; 3]) -> Transaction {
        let mut tx = self.good(leaf, if leaf == Leaf::Daily { [DAILY[0], DAILY[1]] } else { [OFFLINE[0], OFFLINE[1]] });
        let signature =
            |key: Option<u8>| key.map_or(vec![], |key| self.signature(&tx, leaf, &key_pair(key)).serialize().to_vec());
        // the first key takes its signature from the top of the stack
        let mut parts: Vec<_> = signers.map(signature).into_iter().rev().collect();
        parts.extend(tx.input[0].witness.iter().skip(signers.len()).map(<[u8]>::to_vec));
        tx.input[0].witness = Witness::from_slice(&parts);
        tx
    }
}

fn keys() -> LogKeys {
    TestKeys::new(DAILY, OFFLINE).public()
}

/// The reasons of Bitcoin Core if its mempool and its next block refuse the transaction.
fn refusal(stack: &Stack, tx: &Transaction) -> Result<(), String> {
    let found = &stack.rpc("testmempoolaccept", json!([[serialize_hex(tx)]]))[0];
    let to = rgb_names_e2e::stack::address(&tx.output[0].script_pubkey).to_string();
    // a block that is not submitted changes nothing
    let block = stack.try_rpc("generateblock", json!([to, [serialize_hex(tx)], false]));
    match (found["reject-reason"].as_str(), block) {
        (None, Ok(_)) if found["allowed"] == true => Ok(()),
        (Some(reason), Err(block)) => {
            let why = reason.split_once(" (").map_or(reason, |(_, why)| why.trim_end_matches(')'));
            assert!(block.contains(why), "{reason} in the mempool, {block} in a block");
            Err(why.to_owned())
        }
        (_, block) => panic!("the mempool answers {found}, and a block {block:?}"),
    }
}

/// Every two keys of each script spend its coin, and no other keys do.
fn spenders(stack: &Stack, maker: &Maker, payment: &Transaction) {
    let of = |script| {
        let (outpoint, output) = coin(payment, script);
        Coin { outpoint, output }
    };
    let (mut log, mut link) = (of(&maker.log), of(&maker.link));
    let mut signed: BTreeMap<(&str, u8), usize> = BTreeMap::new();
    let spends = [
        ("two-daily-keys-spend-the-log-coin", "log", Leaf::Daily, DAILY),
        ("two-offline-keys-spend-the-log-coin", "log", Leaf::Offline, OFFLINE),
        ("two-offline-keys-spend-the-link-coin", "link", Leaf::Link, OFFLINE),
    ];
    for (case, name, leaf, keys) in spends {
        let coin = if name == "log" { &mut log } else { &mut link };
        let mut spent = vec![];
        for left_out in 0..keys.len() {
            let pair: Vec<u8> = (0..keys.len()).filter(|n| *n != left_out).map(|n| keys[n]).collect();
            let tx = coin.good(leaf, [pair[0], pair[1]]);
            assert_eq!(refusal(stack, &tx), Ok(()));
            stack.block(&[&tx]);
            let txid = tx.compute_txid();
            // the last key has the first place in the witness
            let witness = &stack.transaction(&txid).input[0].witness;
            for (key, _) in keys.iter().rev().zip(witness.iter()).filter(|(_, signature)| !signature.is_empty()) {
                *signed.entry((name, *key)).or_default() += 1;
            }
            spent.push((txid, stack.confirmations(&txid)));
            *coin = Coin { outpoint: OutPoint { txid, vout: 0 }, output: tx.output[0].clone() };
        }
        let ids: Vec<Txid> = spent.iter().map(|(txid, _)| *txid).collect();
        let fact = format!("each two of the three keys in a block: {ids:?}");
        equal("REQ-64", case, spent, ids.iter().map(|txid| (*txid, 1)).collect(), fact);
    }
    let expected = [("log", DAILY), ("log", OFFLINE), ("link", OFFLINE)];
    let expected = expected.into_iter().flat_map(|(coin, keys)| keys.map(|key| ((coin, key), 2))).collect();
    let fact = format!("signatures of each key in the witnesses of the chain: {signed:?}");
    equal("REQ-64", "each-key-signs", signed, expected, fact);

    // the same transactions with two signatures pass
    for (coin, leaf, [first, second, _]) in
        [(&log, Leaf::Daily, DAILY), (&log, Leaf::Offline, OFFLINE), (&link, Leaf::Link, OFFLINE)]
    {
        assert_eq!(refusal(stack, &coin.good(leaf, [first, second])), Ok(()));
        assert_eq!(refusal(stack, &coin.bad(leaf, [Some(first), Some(second), None])), Ok(()));
    }
    let refuses = |case: &str, txs: Vec<Transaction>, reasons: &[&str]| {
        let found: BTreeSet<_> = txs.iter().map(|tx| refusal(stack, tx).expect_err("a refusal")).collect();
        let fact = format!("{} transactions refused in the mempool and in a block: {found:?}", txs.len());
        equal("REQ-64", case, found, reasons.iter().map(|reason| (*reason).to_owned()).collect(), fact);
    };
    let scripts = [(&log, Leaf::Daily, DAILY), (&log, Leaf::Offline, OFFLINE), (&link, Leaf::Link, OFFLINE)];
    let alone = |(coin, leaf, keys): (&Coin, Leaf, [u8; 3])| {
        let one = |at: usize| coin.bad(leaf, std::array::from_fn(|n| (n == at).then_some(keys[n])));
        (0..keys.len()).map(one).collect::<Vec<_>>()
    };
    // the last ones have the signature of one key in the places of two keys
    let mut one_key: Vec<_> = scripts.into_iter().flat_map(alone).collect();
    one_key.extend(scripts.map(|(coin, leaf, [key, ..])| coin.bad(leaf, [Some(key), Some(key), None])));
    refuses("one-key-refused", one_key, &[TOO_FEW, WRONG_KEY]);
    let [(daily, offline), (other_daily, other_offline)] = [(DAILY[0], OFFLINE[0]), (DAILY[1], OFFLINE[1])];
    let mixed = vec![
        log.bad(Leaf::Daily, [Some(daily), Some(other_offline), None]),
        log.bad(Leaf::Offline, [Some(offline), Some(other_daily), None]),
        link.bad(Leaf::Link, [Some(offline), Some(other_daily), None]),
    ];
    refuses("one-key-of-each-kind-refused", mixed, &[WRONG_KEY]);
    refuses("daily-keys-at-the-link-coin-refused", vec![link.good(Leaf::Daily, [daily, other_daily])], &[OTHER_SCRIPT]);
}

/// The contract files of tokens that the released rgb-lib issues with the details of our tokens.
fn released_tokens(stack: &Stack, root: &[u8; 32]) -> Vec<Vec<u8>> {
    let folder = tempfile::tempdir().expect("a folder");
    let path = folder.path().to_str().expect("a path in UTF-8");
    let data = WalletData {
        data_dir: path.into(),
        bitcoin_network: BitcoinNetwork::Regtest,
        database_type: DatabaseType::Sqlite,
        max_allocations_per_utxo: 1,
        supported_schemas: vec![AssetSchema::Uda],
        allow_reckless_schemas: false,
        address_reuse_vanilla: false,
        address_reuse_colored_auto: false,
    };
    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let mut wallet = Wallet::new(data, SinglesigKeys::from_keys(&keys, None)).expect("a wallet");
    stack.pay(&script(&wallet.get_address().expect("an address")), Amount::from_sat(100_000));
    stack.mine(1);
    stack.wait_electrs();
    let options = OnlineOptions {
        indexer_config: IndexerConfig::Electrum { url: format!("tcp://{}", stack.electrs()) },
        skip_consistency_check: false,
        vanilla_sync_lookback: 20,
        failed_witness_receive_grace_secs: 3_600,
        proxy_auth_keys: HashMap::new(),
        evm_chains: HashMap::new(),
    };
    let online = wallet.go_online(options).expect("the consistency check passes");
    wallet.create_utxos(online, false, Some(LABELS.len() as u8), Some(1_000), 2, false).expect("free outputs");
    let issue = |label: &str| {
        let details = Some(details(root, label));
        let token = wallet.issue_asset_uda(TICKER.into(), NAME.into(), details, 0, None, vec![]).expect("a token");
        let file = wallet.export_contract(token.asset_id, path.into()).expect("a contract file");
        fs::read(file).expect("a contract file")
    };
    LABELS.map(issue).to_vec()
}

/// Our code makes the same contract file from the root, the label and the three values of the sale.
fn tokens(stack: &Stack, root: [u8; 32]) {
    let released = released_tokens(stack, &root);
    let own = |(label, file): (&str, &Vec<u8>)| {
        let sale = sale_of(file).expect("the values of a sale");
        let token = sold_token(&root, NETWORK, label, &sale).expect("a token");
        let mut bytes = vec![];
        token.save(&mut bytes).expect("the bytes of a contract file");
        (token.contract_id().to_byte_array().to_lower_hex_string(), bytes)
    };
    let (ids, own): (Vec<_>, Vec<_>) = LABELS.into_iter().zip(&released).map(own).unzip();
    let sizes: Vec<_> = own.iter().map(Vec::len).collect();
    equal("REQ-20", "bytes-equal-the-issue-call", own, released, format!("contract files of {sizes:?} bytes: {ids:?}"));
}

fn main() {
    let stack = Stack::from_env();
    let maker = Maker::new(&stack);
    let payment = first_log(&maker);
    spenders(&stack, &maker, &payment);
    tokens(&stack, [0x5a; 32]);
}
