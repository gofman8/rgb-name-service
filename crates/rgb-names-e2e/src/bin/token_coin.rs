//! The coin of the token of a name on regtest: the wallet holds the token from its issue on, no payment of the wallet
//! spends this coin, and wallets with the crate rgb-lib of crates.io buy a name.
use std::collections::HashMap;
use std::fs;

use bitcoin::{Amount, OutPoint, Transaction, Txid};
use rgb_lib::Assignment as Units;
use rgb_lib_released::keys::{WitnessVersion, generate_keys};
use rgb_lib_released::no_wallet::script_buf_from_recipient_id;
use rgb_lib_released::wallet::{
    DatabaseType, IndexerConfig, Invoice, Online, OnlineOptions, Recipient, RgbWalletOpsOffline, RgbWalletOpsOnline,
    SinglesigKeys, Wallet, WalletData, WitnessData,
};
use rgb_lib_released::{AssetSchema, Assignment, BitcoinNetwork, ReceiveAmountPolicy};
use rgb_names::offer::{Currency, SignedOffer};
use rgb_names::token::{self, Sale, details, sale_of, sold_token};
use rgb_names_check::{equal, holds};
use rgb_names_e2e::asset_wallet::endpoint;
use rgb_names_e2e::servers::script;
use rgb_names_e2e::stack::{Stack, now, wait};
use rgb_names_e2e::test_service::world::{BITCOIN, Buyer, DEPTH, SATS, STOCK, UNITS, World};
use rgb_names_e2e::test_service::{ORDER, Word};
use rgb_names_e2e::test_shop::{self, CONFIRMATIONS, asset_text};
use rgb_names_e2e::{Servers, TestShop};
use rgb_names_testkit::NETWORK;
use rgb_names_wallet::rgb::sale::transaction_of;
use rgb_names_wallet::service::{Ordered as Wished, Question, Said, Service};
use rgbstd::containers::FileContent;
use tempfile::TempDir;

const DAY: u64 = 24 * 60 * 60;
/// How long an invoice for a refund is valid. The registrar asks for 30 days.
const REFUND_TIME: u64 = 60 * DAY;
/// The value of a free output, and the satoshis on an output that takes units.
const OUTPUT: u32 = 3_000;
const DUST: u64 = 600;
const RATE: u64 = 2;
/// The bitcoin that a payment of nearly everything leaves for its fee.
const FOR_THE_FEE: u64 = 3_000;
/// The units of an asset that has nothing to do with names.
const OTHER: u64 = 50;

/// A wallet with the crate rgb-lib as crates.io has it, without the patch of this repository.
struct Released {
    wallet: Wallet,
    online: Online,
    proxy: String,
    folder: TempDir,
}

impl Released {
    /// A new wallet with bitcoin and so many free outputs. One output takes so many assets.
    fn new(stack: &Stack, servers: &Servers, outputs: u8, assets: u32) -> Self {
        let folder = tempfile::tempdir().expect("a folder");
        let data = WalletData {
            data_dir: folder.path().to_str().expect("a path in UTF-8").into(),
            bitcoin_network: BitcoinNetwork::Regtest,
            database_type: DatabaseType::Sqlite,
            max_allocations_per_utxo: assets,
            supported_schemas: vec![AssetSchema::Uda, AssetSchema::Nia],
            allow_reckless_schemas: false,
            address_reuse_vanilla: false,
            address_reuse_colored_auto: false,
        };
        let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
        let mut wallet = Wallet::new(data, SinglesigKeys::from_keys(&keys, None)).expect("a wallet");
        stack.pay(&script(&wallet.get_address().expect("an address")), Amount::from_sat(100_000));
        stack.mine(1);
        stack.wait_same_tip();
        let options = OnlineOptions {
            indexer_config: IndexerConfig::Electrum { url: format!("tcp://{}", servers.electrum) },
            skip_consistency_check: false,
            vanilla_sync_lookback: 20,
            failed_witness_receive_grace_secs: 3_600,
            proxy_auth_keys: HashMap::new(),
            evm_chains: HashMap::new(),
        };
        let online = wallet.go_online(options).expect("the consistency check passes");
        let made = wallet.create_utxos(online, false, Some(outputs), Some(OUTPUT), RATE, false);
        assert_eq!(made.expect("free outputs"), outputs);
        stack.mine(1);
        stack.wait_same_tip();
        Released { wallet, online, proxy: endpoint(servers), folder }
    }

    fn refresh(&mut self) {
        let result = self.wallet.refresh(self.online, None, vec![], false).expect("a refresh");
        assert!(result.values().all(|transfer| transfer.failure.is_none()), "{result:?}");
    }

    fn settled(&self, asset: &str) -> u64 {
        self.wallet.get_asset_balance(asset.into()).expect("a balance").settled
    }

    /// The outputs with an asset.
    fn outputs_of(&mut self, asset: &str) -> Vec<OutPoint> {
        let mut found = self.wallet.list_unspents(Some(self.online), false, false).expect("the outputs");
        found.retain(|output| output.rgb_allocations.iter().any(|held| held.asset_id.as_deref() == Some(asset)));
        found.iter().map(|output| output.utxo.outpoint.to_string().parse().expect("an output")).collect()
    }

    /// An invoice for the token of a used name, whose contract file the seller or the log gives.
    fn invoice_for_token(&mut self, contract: &str, asset: &str) -> String {
        self.wallet.import_contract(contract.to_owned(), vec![]).expect("the contract");
        let (online, proxy) = (Some(self.online), vec![self.proxy.clone()]);
        let (what, policy) = (Assignment::NonFungible, ReceiveAmountPolicy::Whatever);
        let (asset, end) = (Some(asset.to_owned()), now() + DAY);
        let receive = self.wallet.witness_receive(online, asset, what, policy, end, proxy, 1, None, Some(1), None);
        receive.expect("an invoice").invoice
    }

    /// An invoice for any asset on a free output of the wallet.
    fn hidden_invoice(&mut self) -> String {
        let (online, proxy) = (Some(self.online), vec![self.proxy.clone()]);
        let (any, policy) = (Assignment::Any, ReceiveAmountPolicy::Whatever);
        let receive = self.wallet.blind_receive(online, None, any, policy, now() + DAY, proxy, 1, None, None);
        receive.expect("an invoice").invoice
    }

    /// Makes a token for a name and gives its asset ID and its three values.
    fn make_token(&self, text: &str) -> (String, Sale) {
        let (ticker, name) = (token::TICKER.to_owned(), token::NAME.to_owned());
        let made = self.wallet.issue_asset_uda(ticker, name, Some(text.to_owned()), 0, None, vec![]);
        let asset = made.expect("a token").asset_id;
        let folder = self.folder.path().to_str().expect("a path in UTF-8").to_owned();
        let file = self.wallet.export_contract(asset.clone(), folder).expect("a contract file");
        (asset, sale_of(&fs::read(file).expect("a file")).expect("the contract of a token"))
    }

    /// A payment in an asset without an RGB proxy: the transaction and the transfer file. Nobody has it yet.
    fn payment(&mut self, asset: &str, units: u64, invoice: &str) -> (Transaction, Vec<u8>) {
        let to = recipient(invoice, units);
        let to = HashMap::from([(asset.to_owned(), vec![to])]);
        let begun = self.wallet.send_begin(self.online, to, false, RATE, DEPTH, now() + DAY, None, false);
        let signed = self.wallet.sign_psbt(begun.expect("a payment").psbt, None).expect("a signature");
        let txid = self.wallet.send_end(self.online, signed.clone()).expect("a payment").txid;
        let file = fs::read(self.wallet.get_send_consignment_path(asset, &txid)).expect("a transfer file");
        (transaction_of(&signed).expect("a transaction"), file)
    }

    /// Orders a name for units and makes the payment, which nobody has yet.
    fn order(&mut self, shop: &TestShop, registrar: &Service, name: &str) -> Ordered {
        let root = shop.root.to_byte_array();
        let (_, sale) = self.make_token(&details(&root, name));
        let (asset, policy) = (Some(shop.asset.clone()), ReceiveAmountPolicy::Whatever);
        let (units, end) = (Assignment::Fungible(test_shop::UNITS), now() + REFUND_TIME);
        let refund = self.wallet.witness_receive(None, asset, units, policy, end, vec![], DEPTH, None, None, None);
        let refund = refund.expect("an invoice").invoice;
        let question = Question { root: &root, name, term: test_shop::UNIT };
        let currency = Currency::parse(&asset_text(&shop.asset)).expect("a currency");
        let offer =
            registrar.order(question, currency, Wished::Sale { first: &sale, refund: &refund }).expect("an answer");
        let offer = offer.expect("an offer");
        let (transaction, file) = self.payment(&shop.asset, test_shop::UNITS, &offer.offer().pay_to);
        Ordered { first: sale.first_coin, offer, transaction, file }
    }

    /// The registrar has accepted the payment.
    fn accepted(&mut self, ordered: &Ordered) {
        let to = recipient(&ordered.offer.offer().pay_to, test_shop::UNITS).recipient_id;
        self.wallet.provide_out_of_band_ack(self.online, to).expect("a sent payment");
    }

    /// Takes the transfer file of a refund.
    fn take(&mut self, file: &[u8]) {
        let path = self.folder.path().join("refund");
        fs::write(&path, file).expect("a file");
        let path = path.to_str().expect("a path in UTF-8").to_owned();
        self.wallet.provide_out_of_band_consignment(self.online, path, vec![]).expect("a good transfer file");
    }
}

/// An order with its payment.
struct Ordered {
    first: OutPoint,
    offer: SignedOffer,
    transaction: Transaction,
    file: Vec<u8>,
}

fn recipient(invoice: &str, units: u64) -> Recipient {
    let data = Invoice::new(invoice.to_owned()).expect("an invoice").invoice_data();
    let is_visible = script_buf_from_recipient_id(data.recipient_id.clone()).expect("a receiver").is_some();
    Recipient {
        recipient_id: data.recipient_id,
        witness_data: is_visible.then_some(WitnessData { amount_sat: DUST, blinding: None }),
        assignment: Assignment::Fungible(units),
        transport_endpoints: data.transport_endpoints,
        public_key: data.public_key,
        encryption: data.encryption,
        expiration_timestamp: data.expiration_timestamp,
    }
}

/// The program is stopped behind its issue call. It goes on, and later a buyer gets the token.
fn token_from_the_issue_on(w: &mut World, alice: &Buyer) {
    w.next_offer(Word::Yes);
    w.service.change(|script| script.held = Some(ORDER));
    let mut program = alice.start(&Buyer::order("buy", "anna", BITCOIN, &[]));
    wait("the order arrives", || !w.service.asked(ORDER).is_empty());
    program.kill().expect("the program is killed");
    program.wait().expect("the program ends");
    w.service.go_on();
    let first = w.last_order().first();
    let token = w.token(&w.last_order());
    let rgb = alice.rgb();
    let balance = rgb.units(&token).expect("a balance");
    let fact = format!("{token} on {}, before the wallet has an offer", first.first_coin);
    equal("REQ-111", "balance-1-after-issue", balance, (1, 1), fact);
    drop(rgb);
    let mut rgb = alice.rgb();
    rgb.online().expect("the consistency check passes");
    let balance = rgb.units(&token).expect("a balance");
    let output = rgb.token_output(&token).expect("the outputs");
    let fact = format!("{token} after a restart and the consistency check");
    equal("REQ-111", "balance-1-after-restart", (balance, output), ((1, 1), Some(first.first_coin)), fact);
    drop(rgb);

    alice.advance();
    w.enter(alice);
    assert!(alice.ok(&["names"]).contains(&token));
    let mut contract = vec![];
    sold_token(&w.root(), NETWORK, "anna", &first).expect("a token").save(&mut contract).expect("a contract");
    let file = w.path("anna.rgb");
    fs::write(&file, contract).expect("a file");
    let mut buyer = Released::new(&w.stack, &w.servers, 1, 1);
    w.publish();
    let invoice = buyer.invoice_for_token(&file, &token);
    let sent = alice.ok(&["name", "sell", "anna", &invoice, "--fee-rate", "2"]);
    for _ in 0..=DEPTH {
        buyer.refresh();
        alice.advance();
        w.blocks(1);
    }
    buyer.refresh();
    let fact =
        format!("{token} with the calls of the released rgb-lib, sent with {}", sent.lines().next().unwrap_or(""));
    equal("REQ-111", "balance-1-at-buyer", buyer.settled(&token), 1, fact);
    assert!(!alice.ok(&["names"]).contains("anna"));
}

/// Fails if a coin is spent, also in the mempool, or if the wallet has another output for the token.
fn stays(w: &World, buyer: &Buyer, case: &str, coins: &[(String, OutPoint)], fact: &str) {
    let mut rgb = buyer.rgb();
    let is_there =
        |(token, coin): &(String, OutPoint)| Ok(Some(*coin)) == rgb.token_output(token) && w.stack.is_unspent(coin);
    let is_good = !coins.is_empty() && coins.iter().all(is_there);
    let coins: Vec<String> = coins.iter().map(|(_, coin)| coin.to_string()).collect();
    holds("REQ-102", case, is_good, format!("{fact}, and still unspent: {}", coins.join(", ")));
}

/// Every kind of payment of a wallet that holds tokens. Gives the tokens and their first coins.
fn payments(w: &mut World, bob: &Buyer) -> Vec<(String, OutPoint)> {
    let asset = w.asset.clone();
    w.give(bob, &asset, Units::Fungible(STOCK));
    let mut coins = vec![];
    let units = w.units.clone();
    let mut buy = |w: &mut World, name: &str, currency: &str| {
        let coin = w.sell(bob, name, currency);
        coins.push((w.token(&w.last_order()), coin));
        (coins.clone(), w.payment().transaction().compute_txid())
    };
    let (known, payment) = buy(w, "bella", &units);
    let left = bob.units(&asset).0;
    assert_eq!(left, STOCK - UNITS);
    stays(w, bob, "asset-payment-leaves-the-token", &known, &format!("{payment} paid {UNITS} of {STOCK} units"));

    w.service.change(|script| _ = script.prices.insert(units.clone(), left));
    let (known, payment) = buy(w, "berta", &units);
    assert_eq!(bob.units(&asset), (0, 0));
    stays(w, bob, "payment-of-all-units-leaves-the-token", &known, &format!("{payment} paid all {left} units"));

    // the first order makes the token and its output, so that the second one only pays
    w.next_offer(Word::No("late"));
    bob.buy("bianca", BITCOIN, &[]).expect("an order");
    w.blocks(1);
    let all = bob.satoshis();
    let price = all - FOR_THE_FEE;
    w.service.change(|script| _ = script.prices.insert(BITCOIN.into(), price));
    let (known, payment) = buy(w, "bianca", BITCOIN);
    let left = bob.satoshis();
    assert!(left < FOR_THE_FEE);
    let fact = format!("{payment} paid {price} of {all} sat, and {left} sat are left");
    stays(w, bob, "bitcoin-payment-leaves-the-token", &known, &fact);
    w.service.change(|script| script.prices = [(BITCOIN.into(), SATS), (units, UNITS)].into());

    bob.fund(&w.stack);
    let other = w.issuer.issue(&[OTHER, OTHER]);
    w.give(bob, &other, Units::Fungible(OTHER));
    let sent = send_back(w, bob, &other, OTHER);
    stays(w, bob, "other-asset-leaves-token", &known, &format!("{sent} sent all {OTHER} units of {other} away"));
    known
}

/// The wallet sends units back to the issuer. Gives the transaction.
fn send_back(w: &mut World, buyer: &Buyer, asset: &str, units: u64) -> Txid {
    let before = w.issuer.balance(asset);
    let invoice = w.issuer.invoice_for(asset, units, DAY);
    let sent = buyer.ok(&["send-asset", &invoice, "--fee-rate", "2"]);
    for _ in 0..DEPTH {
        w.issuer.refresh();
        buyer.advance();
        w.blocks(1);
    }
    w.issuer.refresh();
    buyer.advance();
    assert_eq!(w.issuer.balance(asset), before + units);
    sent.lines().next().and_then(|line| line.parse().ok()).expect("an ID")
}

/// The first send of a wallet that has only its seed. The units come to an output that the wallet has already.
fn first_send_after_a_restore(w: &mut World, bob: &Buyer, coins: &[(String, OutPoint)]) {
    let (again, output) = w.restore(bob, "again", None);
    let output = output.expect("a restored wallet");
    assert_eq!(output.matches("the wallet has the token").count(), coins.len(), "{output}");
    // the empty outputs of the old wallet can hold an asset that the seed does not show
    let loss = again.ok(&["accept-loss"]);
    let asset = w.issuer.issue(&[OTHER]);
    let invoice = again.ok(&["receive", "--blind", "--fee-rate", "2"]);
    w.issuer.send(&asset, Units::Fungible(OTHER), &invoice);
    for _ in 0..DEPTH {
        again.advance();
        w.issuer.refresh();
        w.blocks(1);
    }
    again.advance();
    w.issuer.refresh();
    assert_eq!(again.units(&asset).0, OTHER);
    let sent = send_back(w, &again, &asset, OTHER);
    let fact = format!("{sent} is the first send after the restore ({} free outputs)", loss.lines().count() - 1);
    stays(w, &again, "send-after-restore-leaves-token", coins, &fact);
}

/// Another wallet program puts the units and the token on one coin and buys from the real registrar. With two coins the
/// same program gets its name.
fn two_assets_on_a_coin(stack: Stack) {
    let mut shop = TestShop::on(stack, |_| {});
    let servers = Servers::of(&shop.stack);
    let registrar = Service::new(shop.doors.service.parse().expect("an address"));
    let asset = shop.asset.clone();
    let (mut found, mut facts) = (vec![], vec![]);
    for (name, outputs, assets) in [("clara", 2, 1), ("cora", 1, 2)] {
        let mut wallet = Released::new(&shop.stack, &servers, outputs, assets);
        let invoice = wallet.hidden_invoice();
        shop.issuer.send(&asset, Units::Fungible(test_shop::UNITS), &invoice);
        for _ in 0..CONFIRMATIONS {
            wallet.refresh();
            shop.issuer.refresh();
            shop.mine(1);
        }
        wallet.refresh();
        shop.issuer.refresh();
        assert_eq!(wallet.settled(&asset), test_shop::UNITS);
        let units = wallet.outputs_of(&asset);
        let ordered = wallet.order(&shop, &registrar, name);
        assert_eq!(units.contains(&ordered.first), assets == 2);
        let digest = ordered.offer.offer().digest();
        let ask = || registrar.pay(&digest, &ordered.transaction, Some(&ordered.file), None).expect("an answer");

        let is_yes = ask() == Said { no: None, append: None, refund: None, transaction: None };
        wallet.accepted(&ordered);
        shop.mine(CONFIRMATIONS + test_shop::DEPTH);
        let said = ask();
        let is_unspent = shop.stack.is_unspent(&ordered.first);
        if let Some(file) = said.refund.and_then(|refund| refund.consignment) {
            wallet.take(&file);
        }
        shop.mine(test_shop::DEPTH);
        wallet.refresh();
        let (lines, back) = (shop.sales_of(name).len(), wallet.settled(&asset));
        let coin = if is_unspent { "unspent" } else { "spent" };
        facts.push(format!(
            "the first coin of {name} is {coin}: {lines} line in the log and {back} units in the wallet"
        ));
        found.push((is_yes, is_unspent, said.append.is_some(), lines, back));
    }
    let wanted = vec![(true, true, true, 1, 0), (true, false, false, 0, test_shop::UNITS)];
    equal("REQ-102", "two-assets-on-a-coin-give-a-refund", found, wanted, facts.join("; "));
}

fn main() {
    let mut world = World::new();
    let w = &mut world;
    let [alice, bob] = ["alice", "bob"].map(|name| w.buyer(name));
    w.blocks(1);
    token_from_the_issue_on(w, &alice);
    let coins = payments(w, &bob);
    first_send_after_a_restore(w, &bob, &coins);
    two_assets_on_a_coin(world.stack);
}
