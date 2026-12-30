//! Names that their holders sell for a price, with the real wallets. The buyer builds one transaction with the token and
//! the price, and the seller signs last.
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::{Address, Amount, OutPoint, Transaction, Txid, Witness};
use rgb_names_check::{holds, refused};
use rgb_names_e2e::TestShop;
use rgb_names_e2e::test_service::Buyer;
use rgb_names_e2e::test_service::world::BITCOIN;
use rgb_names_e2e::test_shop::{CONFIRMATIONS, DEPTH, UNIT, asset_text};
use rgb_names_testkit::Dice;
use serde_json::{Value, json};

/// The units of a buyer at the start.
const STOCK: u64 = 1_000;
/// A price in units, and one in satoshis.
const PRICES: [u64; 2] = [70, 40_000];
/// The blocks in which a seller signs.
const BLOCKS: u32 = 6;
/// The first maximum term of the log.
const LARGEST: u32 = 5 * UNIT;
/// The least number of kills at random moments.
const KILLS: usize = 12;

struct World {
    shop: TestShop,
    asset: String,
}

/// What both wallets have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Money {
    seller: u64,
    buyer: u64,
}

fn main() {
    let shop = TestShop::new(|settings| {
        settings["sales"]["exchange"] =
            json!({ "openOrders": 9, "openOrdersPerClient": 9, "payBlocks": 8, "largestTerm": LARGEST });
    });
    let asset = asset_text(&shop.asset);
    let mut w = World { shop, asset };
    let [anna, ben, carl] = ["anna", "ben", "carl"].map(|name| w.shop.wallet(name, &[]));
    w.shop.mine(1);
    for wallet in [&ben, &carl] {
        w.shop.give(wallet, STOCK);
    }
    // the later entries make the one of bob final
    w.buy("buy", &anna, &["bob"], LARGEST);
    w.buy("exchange", &anna, &["alice", "emma", "fred"], LARGEST);
    w.are_final(&anna, &["bob", "alice", "emma", "fred"]);

    w.refused_files(&anna, &ben);
    w.sale("token-that-never-moved", "bob", [&anna, &ben], false);
    let old = w.sale("moved-token-for-units", "alice", [&anna, &ben], true);
    w.sold_name(&old, &anna, &carl);
    w.sale("sold-on-for-bitcoin", "alice", [&ben, &carl], false);
    w.two_buyers(&anna, [&ben, &carl]);
    w.silent_seller(&anna, &ben);
    w.sale("sold-behind-a-late-signature", "fred", [&anna, &ben], true);
    // each side can be the buyer of many sales
    for wallet in [&anna, &ben] {
        wallet.fund(&w.shop.stack);
    }
    w.buy("exchange", &anna, &["gina"], LARGEST);
    w.are_final(&anna, &["gina"]);
    w.kills(&anna, &ben);
}

impl World {
    /// A wallet gets names from the registrar.
    fn buy(&self, way: &str, wallet: &Buyer, names: &[&str], term: u32) {
        let term = term.to_string();
        for name in names {
            let words = Buyer::order(way, name, BITCOIN, &["--term", &term, "--fee-rate", "5"]);
            wallet.ok(&words);
        }
        for _ in 0..4 {
            self.shop.settle();
            self.shop.mine(DEPTH);
            wallet.advance();
        }
        self.shop.mine(CONFIRMATIONS);
        wallet.advance();
    }

    fn are_final(&self, wallet: &Buyer, names: &[&str]) {
        for name in names {
            let line = wallet.name(name);
            assert!(line.contains(", final, "), "{name}: {line}");
        }
    }

    fn currency(&self, in_units: bool) -> (&str, u64) {
        if in_units { (&self.asset, PRICES[0]) } else { (BITCOIN, PRICES[1]) }
    }

    /// The settled units of a wallet, which can know the asset or not, and those that it can send.
    fn units(&self, wallet: &Buyer) -> (u64, u64) {
        if wallet.ok(&["assets"]).contains(&self.shop.asset) { wallet.units(&self.shop.asset) } else { (0, 0) }
    }

    fn money(&self, wallets: [&Buyer; 2]) -> Money {
        let [seller, buyer] = wallets.map(|wallet| self.units(wallet).0);
        Money { seller, buyer }
    }

    /// The seller writes a file for its buyer.
    fn offer(&self, seller: &Buyer, name: &str, in_units: bool) -> PathBuf {
        let (file, (currency, price)) = (seller.folder.join(format!("{name}-offer.json")), self.currency(in_units));
        let (price, blocks) = (price.to_string(), BLOCKS.to_string());
        let words = ["name", "offer", name, "--price", &price, "--currency", currency, "--blocks", &blocks, "--out"];
        seller.ok(&[&words[..], &[text(&file)]].concat());
        file
    }

    /// What a buyer writes to pay for a file in the currency that it knows from the seller.
    fn words<'a>(&'a self, offer: &'a Path, in_units: bool, most: &'a str, out: &'a Path) -> Vec<&'a str> {
        let currency = self.currency(in_units).0;
        let words = ["name", "buy", text(offer), "--currency", currency, "--at-most", most, "--fee-rate", "5", "--out"];
        [&words[..], &[text(out)]].concat()
    }

    /// The buyer writes a payment for a file. Another file each time.
    fn pay(&self, buyer: &Buyer, offer: &Path, in_units: bool) -> Result<PathBuf, String> {
        let name = offer.file_stem().expect("a name").to_string_lossy().into_owned();
        let file = buyer.folder.join(format!("{name}-payment.json"));
        buyer.run(&self.words(offer, in_units, "40000", &file)).map(|_| file)
    }

    /// One whole sale. Gives the file of the seller.
    fn sale(&self, case: &str, name: &str, [seller, buyer]: [&Buyer; 2], in_units: bool) -> PathBuf {
        let before = self.money([seller, buyer]);
        let offer = self.offer(seller, name, in_units);
        let pays = read(&offer);
        let payment = self.pay(buyer, &offer, in_units).expect("a payment");
        let again = fs::read(&payment).expect("a file")
            == fs::read(self.pay(buyer, &offer, in_units).expect("the same one")).expect("a file");
        let waits = buyer.advance();
        let signed = seller.ok(&["name", "sign", text(&payment)]);
        let txid: Txid = signed.lines().next().unwrap_or_default().parse().expect("an ID");
        let tx = self.shop.stack.transaction(&txid);
        let token: OutPoint = serde_json::from_value(pays["coin"].clone()).expect("an output");
        let moves_token = tx.input.iter().any(|input| input.previous_output == token);
        self.shop.mine(CONFIRMATIONS);
        let said = [seller.advance(), buyer.advance()];
        let after = self.money([seller, buyer]);
        let is_paid = if in_units {
            after == Money { seller: before.seller + PRICES[0], buyer: before.buyer - PRICES[0] }
        } else {
            let to: Address<_> = pays["payTo"].as_str().expect("an address").parse().expect("an address");
            let to = to.assume_checked().script_pubkey();
            // the output of the token brings its value along
            let wanted = self.shop.output(token).value + Amount::from_sat(PRICES[1]);
            after == before && tx.output.iter().any(|output| output.script_pubkey == to && output.value == wanted)
        };
        let end = self.shop.end_of(name).expect("the log has the name");
        let line = buyer.name(name);
        let is_holder = line.starts_with(&format!("{name}: until height {end}")) && seller.name(name).is_empty();
        let holder = self.shop.holder(&buyer.proof(name));
        let fact = format!(
            "{txid} takes the coin {token}, units before {before:?} and after {after:?}; the buyer has {line}, the \
             token is on {holder:?}; {waits}; {said:?}"
        );
        let is_there = holder.is_ok_and(|coin| coin.txid == txid);
        holds("RUN-17", case, again && moves_token && is_paid && is_holder && is_there, fact);
        offer
    }

    /// Files that somebody changed, and payments that a seller does not sign.
    fn refused_files(&self, anna: &Buyer, ben: &Buyer) {
        let before = self.money([anna, ben]);
        let offer = self.offer(anna, "alice", true);
        let unused = ben.folder.join("unused.json");
        let high = ben.run(&self.words(&offer, true, "69", &unused));
        refused("RUN-17", "price-above-the-limit-refused", high, "the price is 70, and your limit is 69");
        let other = ben.run(&self.words(&offer, false, "40000", &unused));
        refused("RUN-17", "price-in-another-currency-refused", other, "the price is in another currency");
        let other = changed(&offer, "other-root", |file| file["root"] = json!("ab".repeat(32)));
        refused("RUN-17", "file-of-another-registrar-refused", self.pay(ben, &other, true), "another registrar");
        let other = changed(&offer, "other-coin", |file| file["coin"] = json!(format!("{}:0", "ab".repeat(32))));
        let other = self.pay(ben, &other, true);
        refused("RUN-17", "other-output-refused", other, "not on the output that the file names");
        let late = changed(&offer, "late", |file| file["until"] = json!(self.shop.stack.height()));
        refused("RUN-17", "ended-file-refused", self.pay(ben, &late, true), "the sale ended with block");

        // the buyer writes a lower price into the file, and the wallet pays that one
        let less = changed(&offer, "less", |file| file["amount"] = json!("69"));
        let less = self.pay(ben, &less, true).expect("a payment");
        let sign = |payment: &Path| anna.run(&["name", "sign", text(payment)]);
        refused("RUN-17", "lower-price-refused", sign(&less), "the payment does not give the price");
        // the file of the seller is another one for the wallet
        let running = "the purchase of the name is not finished";
        refused("RUN-17", "changed-file-refused", self.pay(ben, &offer, true), running);
        // a new offer with the price that the payment has
        let words = ["name", "offer", "alice", "--price", "69", "--currency", &self.asset, "--out"];
        let second = anna.folder.join("second.json");
        anna.ok(&[&words[..], &[text(&second)]].concat());
        refused("RUN-17", "payment-for-an-older-offer-refused", sign(&less), "the payment does not give the price");
        let other = changed(&less, "other-name", |file| file["name"] = json!("emma"));
        refused("RUN-17", "name-without-a-price-refused", sign(&other), "asks no price");
        refused("RUN-17", "second-purchase-refused", self.pay(ben, &second, true), running);

        let locked = self.units(ben).1;
        let given_up = ben.ok(&["give-up", "alice"]);
        let said = self.comes_back(ben, "alice");
        let holds_it = !anna.name("alice").is_empty() && ben.name("alice").is_empty();
        let is_back = holds_it && locked < before.buyer && self.money([anna, ben]) == before;
        let fact = format!("{given_up}; {said:?}; the units {before:?} are {:?}", self.money([anna, ben]));
        holds("RUN-17", "given-up-payment-comes-back", is_back, fact);
        anna.advance();
    }

    /// The wallet takes back a payment that the seller did not sign. Gives what it says before and behind the block.
    fn comes_back(&self, buyer: &Buyer, name: &str) -> [String; 2] {
        let waits = buyer.advance();
        assert!(waits.contains(&format!("{name}: waits: the payment ")), "{waits}");
        assert!(waits.contains("has no signature of the seller"), "{waits}");
        let (units, free) = self.units(buyer);
        assert_eq!(units, free, "the units are free again");
        let mut said = String::new();
        for _ in 0..=CONFIRMATIONS {
            self.shop.mine(1);
            said += &buyer.advance();
        }
        assert!(said.contains("so the wallet keeps its money and does not get the name"), "{said}");
        assert!(said.contains("brought the bitcoin of a payment back"), "{said}");
        [waits, said]
    }

    /// The file of a name that has another holder now.
    fn sold_name(&self, old: &Path, anna: &Buyer, carl: &Buyer) {
        refused("RUN-17", "sold-name-refused", self.pay(carl, old, true), "or a transaction spends it");
        let unused = anna.folder.join("unused.json");
        let words = ["name", "offer", "alice", "--price", "1", "--currency", BITCOIN, "--out", text(&unused)];
        let refusal = anna.run(&words);
        refused(
            "RUN-17",
            "seller-without-the-name-refused",
            refusal,
            "this wallet does not hold the token of the name",
        );
    }

    /// Two buyers pay for the same file, and only one gets the name.
    fn two_buyers(&self, anna: &Buyer, [ben, carl]: [&Buyer; 2]) {
        let before = [ben, carl].map(|buyer| self.units(buyer));
        let offer = self.offer(anna, "emma", true);
        let payments = [ben, carl].map(|buyer| self.pay(buyer, &offer, true).expect("a payment"));
        let bare = changed(&payments[0], "bare", |file| {
            let mut tx: Transaction = deserialize_hex(file["transaction"].as_str().expect("hex")).expect("one");
            tx.input.iter_mut().for_each(|input| input.witness = Witness::new());
            file["transaction"] = json!(serialize_hex(&tx));
        });
        self.shop.mine(1);
        let unsigned = anna.run(&["name", "sign", text(&bare)]);
        refused("RUN-17", "payment-without-signature-refused", unsigned, "lacks a good signature of the buyer");
        anna.ok(&["name", "sign", text(&payments[0])]);
        let second = anna.run(&["name", "sign", text(&payments[1])]);
        self.shop.mine(CONFIRMATIONS);
        let said = [anna.advance(), ben.advance(), carl.advance()];
        // the wallet counts from the block in which it sees the other sale for the first time
        self.shop.mine(DEPTH - 1);
        let ended = carl.advance();
        let after = [ben, carl].map(|buyer| self.units(buyer));
        let paid = before[0].0 - after[0].0;
        let is_right = second.is_err()
            && [!ben.name("emma").is_empty(), carl.name("emma").is_empty()] == [true; 2]
            && (paid, after[1]) == (PRICES[0], before[1])
            && said[2].contains("another transaction has spent a coin of the payment")
            && ended.contains("so the wallet keeps its money and does not get the name");
        let fact =
            format!("the second payment: {second:?}; units before {before:?} and after {after:?}; {said:?}, {ended}");
        holds("RUN-17", "second-buyer-pays-nothing", is_right, fact);
    }

    /// The seller gets a payment and signs it only when the wallet of the buyer has taken the money back.
    fn silent_seller(&self, anna: &Buyer, ben: &Buyer) {
        let before = self.money([anna, ben]);
        let offer = self.offer(anna, "fred", true);
        let payment = self.pay(ben, &offer, true).expect("a payment");
        let locked = self.units(ben).1;
        let waits = ben.advance();
        assert!(waits.contains("the seller has time before block"), "{waits}");
        self.shop.mine(BLOCKS);
        ben.advance();
        let late = anna.run(&["name", "sign", text(&payment)]);
        refused("RUN-17", "late-signature-refused", late, "the sale ended with block");
        // a seller with another program signs it now
        let tx: Transaction = deserialize_hex(read(&payment)["transaction"].as_str().expect("hex")).expect("one");
        let spent: Vec<_> = tx.input.iter().map(|input| self.shop.output(input.previous_output)).collect();
        let whole = serialize_hex(&anna.rgb().sign_exchange(&tx, &spent).expect("a signature"));
        let sent = self.shop.stack.try_rpc("sendrawtransaction", json!([whole]));
        refused("RUN-17", "late-payment-replaces-nothing", sent, "insufficient fee");
        let said = self.comes_back(ben, "fred");
        let ended = anna.advance();
        let is_right = locked < before.buyer
            && self.money([anna, ben]) == before
            && ended.contains("nobody paid the price")
            && !anna.name("fred").is_empty();
        let fact = format!("units before {before:?}, with the payment {locked}; {said:?}; the seller: {ended}");
        holds("RUN-17", "silent-seller-gets-nothing", is_right, fact);
    }

    /// Sales whose programs are killed at random moments.
    fn kills(&self, anna: &Buyer, ben: &Buyer) {
        let seed = Dice::seed();
        println!("RNS_SEED={seed}");
        let (mut dice, mut sides, mut stages, mut facts, mut is_good) = (Dice(seed), [anna, ben], vec![], vec![], true);
        while stages.len() < KILLS {
            let in_units = self.units(sides[1]).0 >= PRICES[0] && dice.below(2) == 0;
            let (is_right, fact) = self.killed(sides, in_units, &mut dice, &mut stages);
            is_good &= is_right;
            facts.push(fact);
            sides.reverse();
        }
        let fact = format!("seed {seed}, {} kills at {stages:?}: {}", stages.len(), facts.join("; "));
        holds("RUN-17", "killed-programs", is_good, fact);
    }

    /// One sale of `gina` with kills of both wallets.
    fn killed(
        &self,
        [seller, buyer]: [&Buyer; 2],
        in_units: bool,
        dice: &mut Dice,
        stages: &mut Vec<&'static str>,
    ) -> (bool, String) {
        let before = self.money([seller, buyer]);
        let offer = self.offer(seller, "gina", in_units);
        let payment = buyer.folder.join("gina-offer-payment.json");
        fs::remove_file(&payment).ok();
        let buy = self.words(&offer, in_units, "40000", &payment);
        let mut longest = 1_500;
        let mut run = |wallet: &Buyer, words: &[&str], what: &'static str| {
            let mut program = wallet.start(words);
            thread::sleep(Duration::from_millis(dice.below(longest).into()));
            let runs = program.try_wait().expect("the program").is_none();
            program.kill().expect("the program is killed");
            program.wait().expect("the program ends");
            longest += longest / 3;
            if runs {
                stages.push(what);
            }
            runs
        };
        while run(buyer, &buy, "buy") {}
        let payment = self.pay(buyer, &offer, in_units).expect("the same payment");
        self.shop.mine(1);
        while run(seller, &["name", "sign", text(&payment)], "sign") {}
        let signed = seller.run(&["name", "sign", text(&payment)]);
        run(buyer, &["advance"], "advance");
        self.shop.mine(CONFIRMATIONS);
        run(buyer, &["advance"], "advance");
        run(seller, &["advance"], "advance");
        let said = [seller.advance(), buyer.advance()];
        let after = self.money([seller, buyer]);
        let price = if in_units { PRICES[0] } else { 0 };
        let is_paid = after == Money { seller: before.seller + price, buyer: before.buyer - price };
        let is_moved = seller.name("gina").is_empty() && !buyer.name("gina").is_empty();
        let fact = format!("{price} units, before {before:?}, after {after:?}, {signed:?}, {said:?}");
        (is_paid && is_moved, fact)
    }
}

fn text(path: &Path) -> &str {
    path.to_str().expect("a path in UTF-8")
}

fn read(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).expect("a file")).expect("JSON")
}

/// Another file with a change.
fn changed(path: &Path, name: &str, change: impl FnOnce(&mut Value)) -> PathBuf {
    let (mut file, new) = (read(path), path.with_file_name(format!("{name}.json")));
    change(&mut file);
    fs::write(&new, file.to_string()).expect("a file");
    new
}
