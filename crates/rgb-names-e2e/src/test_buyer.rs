//! A buyer of a scenario: a wallet of rgb-lib with bitcoin and units, which makes tokens, orders and payments and sends
//! nothing itself.
use std::collections::HashMap;

use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hex::DisplayHex;
use bitcoin::{Amount, Transaction, Txid};
use rgb_lib::{BitcoinNetwork, TransferStatus};
use rgb_names::offer::{Currency, Offer, SignedOffer};
use rgb_names::token::{Sale, details};
use rgb_names_resolver::logs::id_text;
use rgb_names_wallet::rgb::check::SaleInvoice;
use rgb_names_wallet::rgb::sale::{PaymentOrder, transaction_of};
use rgb_names_wallet::rgb::{Rgb, new_mnemonic};
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::servers::script;
use crate::stack::now;
use crate::test_shop::{CONFIRMATIONS, Doors, TestShop, asset_text};

/// The value of a coloured output in satoshis.
const OUTPUT_VALUE: u32 = 3_000;
/// The free coloured outputs for tokens and refunds.
const FREE_OUTPUTS: u8 = 12;
/// The fee rate of the payments.
pub const FEE_RATE: u64 = 6;
/// The fee rate of a transaction in the place of a payment, and more satoshis than it needs.
const HIGH_RATE: u64 = 40;
const HIGH_FEE: u64 = 15_000;

pub struct TestBuyer {
    pub rgb: Rgb,
    /// The asset that pays, as rgb-lib writes its ID.
    pub asset: String,
    root: [u8; 32],
    /// The receives of the wallet by their invoices.
    receives: HashMap<String, i32>,
    _folder: TempDir,
}

/// A signed payment that nobody has sent.
#[derive(Clone)]
pub struct Paying {
    pub offer: SignedOffer,
    pub transaction: Transaction,
    pub file: Option<Vec<u8>>,
}

impl Paying {
    /// The address or the invoice of the buyer for a refund.
    pub fn refund_to(&self) -> &str {
        self.offer.offer().refund.as_deref().expect("a refund")
    }

    /// The body of the question about it.
    pub fn question(&self) -> Value {
        let offer = self.offer.offer().digest().to_lower_hex_string();
        let mut question = json!({ "offer": offer, "transaction": serialize_hex(&self.transaction) });
        if let Some(file) = &self.file {
            question["consignment"] = BASE64_STANDARD.encode(file).into();
        }
        question
    }

    pub fn txid(&self) -> Txid {
        self.transaction.compute_txid()
    }
}

/// The fields of an order for a token.
pub fn first_of(token: &Sale) -> Value {
    let (coin, random) = (token.first_coin, token.random_number.to_string());
    json!({ "txid": coin.txid, "vout": coin.vout, "time": token.time, "random": random })
}

impl TestBuyer {
    /// A buyer with one output for each of these amounts in satoshis and in units. All have confirmations.
    pub fn new(shop: &mut TestShop, satoshis: &[u64], units: &[u64]) -> Self {
        Self::with(shop, satoshis, units, CONFIRMATIONS)
    }

    /// The same with units that have so many confirmations.
    pub fn with(shop: &mut TestShop, satoshis: &[u64], units: &[u64], confirmations: u32) -> Self {
        let folder = tempfile::tempdir().expect("a folder");
        let network = BitcoinNetwork::Regtest;
        let mut rgb =
            Rgb::open(folder.path(), network, &new_mnemonic(network), shop.stack.electrs()).expect("a wallet");
        rgb.import_contract(&shop.contract).expect("the wallet takes the asset");
        let reserve = u64::from(OUTPUT_VALUE) * 2 * u64::from(FREE_OUTPUTS);
        let pay = |shop: &TestShop, rgb: &mut Rgb, value: u64| {
            shop.stack.pay(&script(&rgb.address().expect("an address")), Amount::from_sat(value));
        };
        pay(shop, &mut rgb, reserve);
        shop.mine(1);
        // this spends every bitcoin output of the wallet and leaves one
        rgb.add_outputs(FREE_OUTPUTS, OUTPUT_VALUE, false, FEE_RATE).expect("free outputs");
        satoshis.iter().for_each(|value| pay(shop, &mut rgb, *value));
        for value in units {
            let (invoice, receive) = rgb.sale_invoice(&shop.asset, *value, 1, now()).expect("an invoice");
            let file = shop.issuer.give(&shop.asset, *value, &invoice);
            rgb.take_transfer(&file, receive).expect("the wallet takes the units");
        }
        shop.mine(confirmations);
        rgb.follow().expect("the wallet follows");
        shop.issuer.refresh();
        assert_eq!(rgb.units(&shop.asset).expect("a balance").0, units.iter().sum::<u64>());
        TestBuyer {
            rgb,
            asset: shop.asset.clone(),
            root: shop.root.to_byte_array(),
            receives: HashMap::new(),
            _folder: folder,
        }
    }

    /// Makes a token for the name.
    pub fn token(&self, name: &str) -> Sale {
        self.token_with_id(name).1
    }

    /// The same with the asset ID that rgb-lib gives to the token.
    pub fn token_with_id(&self, name: &str) -> (String, Sale) {
        let id = self.rgb.make_token(&details(&self.root, name)).expect("a token");
        let values = self.rgb.token_values(&id).expect("the values of the token");
        (id, values)
    }

    /// An address or an invoice for a refund of this many units.
    pub fn refund(&mut self, currency: &str, units: u64) -> String {
        if currency == "bitcoin" {
            return self.rgb.address().expect("an address");
        }
        let (invoice, receive) = self.rgb.sale_invoice(&self.asset, units, 1, now()).expect("an invoice");
        self.receives.insert(invoice.clone(), receive);
        invoice
    }

    /// The word for bitcoin or for the asset in an order.
    pub fn currency(&self, is_asset: bool) -> String {
        if is_asset { asset_text(&self.asset) } else { "bitcoin".into() }
    }

    /// An order for the name with this token.
    pub fn order_with(&mut self, name: &str, term: u32, is_asset: bool, token: &Sale) -> Value {
        let currency = self.currency(is_asset);
        let refund = self.refund(&currency, u64::from(term));
        json!({
            "root": self.root.to_lower_hex_string(), "name": name, "term": term, "currency": currency,
            "refund": refund, "first": first_of(token),
        })
    }

    /// An order for the name with a new token.
    pub fn order(&mut self, name: &str, term: u32, is_asset: bool) -> Value {
        let token = self.token(name);
        self.order_with(name, term, is_asset, &token)
    }

    /// An order for a longer term of the token with this ID.
    pub fn renewal(&mut self, name: &str, term: u32, is_asset: bool, token: &str) -> Value {
        let currency = self.currency(is_asset);
        let refund = self.refund(&currency, u64::from(term));
        json!({
            "root": self.root.to_lower_hex_string(), "name": name, "term": term, "currency": currency,
            "refund": refund, "token": token,
        })
    }

    /// Pays exactly what the offer says.
    pub fn pay(&mut self, offer: &SignedOffer) -> Paying {
        let Offer { pay_to, amount, .. } = offer.offer();
        self.pay_to(offer, pay_to, *amount, FEE_RATE)
    }

    /// Pays another amount, another receiver or another fee for an offer.
    pub fn pay_to(&mut self, offer: &SignedOffer, receiver: &str, amount: u64, fee_rate: u64) -> Paying {
        if offer.offer().currency == Currency::Bitcoin {
            let signed = self.rgb.begin_bitcoin(receiver, amount, fee_rate).expect("a payment");
            let transaction = transaction_of(&signed).expect("a transaction");
            return Paying { offer: offer.clone(), transaction, file: None };
        }
        let order = PaymentOrder {
            asset_id: &self.asset,
            units: amount,
            invoice: receiver,
            confirmations: 1,
            fee_rate,
            at_once: false,
        };
        let signed = self.rgb.begin_payment(&order, now()).expect("a payment");
        self.rgb.end_payment(&signed).expect("a transfer file");
        let to = SaleInvoice::parse(receiver).expect("an invoice").recipient_id;
        let sent = self.rgb.payment_to(&to).expect("the payments").expect("the payment");
        let files = self.rgb.payment_files(&self.asset, &sent).expect("the files of the payment");
        Paying { offer: offer.clone(), transaction: files.transaction, file: Some(files.consignment) }
    }

    /// The wallet frees the units or the bitcoin of a payment that nobody else has.
    pub fn forget(&mut self, paying: &Paying) {
        let offer = paying.offer.offer();
        if offer.currency == Currency::Bitcoin {
            return self.rgb.free_bitcoin(paying.txid()).expect("the wallet frees the bitcoin");
        }
        let to = SaleInvoice::parse(&offer.pay_to).expect("an invoice").recipient_id;
        let sent = self.rgb.payment_to(&to).expect("the payments").expect("the payment");
        assert!(self.rgb.end_unsent(sent.batch).expect("the wallet frees the units"));
    }

    /// A transaction in the place of a payment in bitcoin that this wallet has not sent: it spends all bitcoin of the
    /// wallet with a higher fee, and the wallet has the rest.
    pub fn instead_of(&mut self, paying: &Paying) -> Transaction {
        self.forget(paying);
        let own = self.rgb.address().expect("an address");
        let all = self.rgb.balance().expect("a balance").vanilla.spendable;
        let signed = self.rgb.begin_bitcoin(&own, all - HIGH_FEE, HIGH_RATE).expect("a payment");
        let instead = transaction_of(&signed).expect("a transaction");
        let spends = |tx: &Transaction, coin| tx.input.iter().any(|input| input.previous_output == coin);
        assert!(paying.transaction.input.iter().any(|input| spends(&instead, input.previous_output)), "one coin");
        instead
    }

    /// The registrar has accepted the payment.
    pub fn accepted(&mut self, paying: &Paying) {
        let offer = paying.offer.offer();
        if offer.currency != Currency::Bitcoin {
            let to = SaleInvoice::parse(&offer.pay_to).expect("an invoice").recipient_id;
            self.rgb.accepted(&to).expect("the wallet sends the payment too");
        }
    }

    /// Takes the transfer file of a refund for the invoice, and gives the state of its receive.
    pub fn take_refund(&mut self, invoice: &str, file: &[u8]) -> Option<TransferStatus> {
        let receive = *self.receives.get(invoice).expect("an invoice of this wallet");
        self.rgb.take_transfer(file, receive).expect("the wallet takes the refund")
    }

    /// Takes the units of the refund in the answer about a payment. A refund without a block gets one. Gives how many
    /// more settled units the wallet has then.
    pub fn units_back(&mut self, shop: &TestShop, paying: &Paying) -> u64 {
        let refund = shop.ask_as("192.0.2.1", "payment", &paying.question()).1["refund"].clone();
        let file = BASE64_STANDARD.decode(refund["consignment"].as_str().expect("a transfer file")).expect("Base64");
        let id: Txid = refund["txid"].as_str().expect("an ID").parse().expect("an ID");
        let before = self.units();
        self.take_refund(paying.refund_to(), &file);
        if shop.stack.confirmations(&id) == 0 {
            shop.block(&[&shop.stack.transaction(&id)]);
        }
        self.units() - before
    }

    /// The settled units of the asset.
    pub fn units(&mut self) -> u64 {
        self.rgb.follow().expect("the wallet follows");
        self.rgb.units(&self.asset).expect("a balance").0
    }
}

impl Doors {
    /// Sends an order and gives the signed offer, or the no.
    pub fn offer(&self, order: &Value) -> Result<SignedOffer, String> {
        let answer = self.ask("order", order)?;
        let offer = SignedOffer::parse(answer["offer"].as_str().expect("an offer")).expect("a signed offer");
        assert_eq!(id_text(self.root), offer.offer().root.to_lower_hex_string());
        Ok(offer)
    }

    /// Hands in a payment.
    pub fn hand_in(&self, paying: &Paying) -> Result<Value, String> {
        self.ask("payment", &paying.question())
    }
}
