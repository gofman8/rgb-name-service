//! A buyer who builds exchanges with the wallet library of the names.
use std::fs;

use bitcoin::{OutPoint, Transaction};
use rgb_lib::{BitcoinNetwork, ConsignmentExt, FileContent, TransferStatus};
use rgb_names::clock::now;
use rgb_names::offer::{Currency, SignedOffer};
use rgb_names::root::ChainNet;
use rgb_names::token::{Sale, sold_token};
use rgb_names_testkit::bitcoin_core::TestCore;
use rgb_names_wallet::rgb::check::asset_id;
use rgb_names_wallet::rgb::exchange::{ExchangeOrder, Price};
use rgb_names_wallet::rgb::sale::{PaymentOrder, transaction_of};
use rgb_names_wallet::rgb::{Rgb, new_mnemonic};
use rgb_names_wallet::transactions::Coin;
use serde_json::Value;
use tempfile::TempDir;

use super::pays;
use super::stand::{CONFIRMATIONS, Part, Payer, Paying, Stand, address, script};

/// The new coloured outputs of a buyer.
const OUTPUTS: u8 = 5;

pub struct Buyer {
    pub rgb: Rgb,
    folder: TempDir,
}

/// An exchange that the buyer has signed.
pub struct Begun {
    pub paying: Paying,
    pub token: String,
    invoices: Vec<String>,
    receive: i32,
}

/// What the buyer puts into an exchange, where a check can put something wrong.
#[derive(Clone)]
pub struct Terms {
    pub token: String,
    pub coin: OutPoint,
    pub amount: u64,
    pub pay_to: String,
    pub fee_rate: u64,
}

impl Terms {
    /// What the offer asks for.
    pub fn of(stand: &Stand, offer: &SignedOffer) -> Self {
        let (offer, first) = (offer.offer(), first_of(&stand.entry(offer)));
        Terms {
            token: asset_id(&offer.token),
            coin: first.first_coin,
            amount: offer.amount,
            pay_to: offer.pay_to.clone(),
            fee_rate: 2,
        }
    }
}

/// The first coin of the token that the registrar made for this offer.
pub fn first_of(entry: &Value) -> Sale {
    let first = &entry["token"]["first"];
    Sale {
        first_coin: OutPoint::new(
            first["txid"].as_str().unwrap().parse().unwrap(),
            first["vout"].as_u64().unwrap() as u32,
        ),
        time: first["time"].as_i64().unwrap(),
        random_number: first["random"].as_str().unwrap().parse().unwrap(),
    }
}

impl Buyer {
    /// A buyer with bitcoin in three coins, and with coloured outputs, which pay the fees.
    pub fn new(core: &TestCore) -> Self {
        let (folder, network) = (tempfile::tempdir().unwrap(), BitcoinNetwork::Regtest);
        let mut rgb = Rgb::open(folder.path(), network, &new_mnemonic(network), &core.electrum()).unwrap();
        for _ in 0..3 {
            let own = rgb.address().unwrap();
            core.pay(&[pays(&script(&own), 100_000)]);
        }
        assert_eq!(rgb.add_outputs(OUTPUTS, 3_000, false, 2).unwrap(), OUTPUTS);
        core.mine();
        Buyer { rgb, folder }
    }

    /// The buyer also has units of the test asset.
    pub fn with_units(stand: &Stand, payer: &mut Payer, units: u64) -> Self {
        let mut buyer = Buyer::new(stand.core());
        buyer.rgb.import_contract(payer.contract().as_ref()).unwrap();
        let (invoice, receive) = buyer.rgb.sale_invoice(&payer.asset(), units, 1, now()).unwrap();
        let gift = payer.send(&[Part { invoice: &invoice, units, is_other: false }]);
        buyer.rgb.take_transfer(gift.file.as_ref().unwrap(), receive).unwrap();
        stand.core().mine_these(std::slice::from_ref(&gift.transaction));
        stand.core().mine_to(stand.core().height() + CONFIRMATIONS);
        buyer.rgb.refresh().unwrap();
        assert_eq!(buyer.rgb.status(receive).unwrap(), Some(TransferStatus::Settled));
        buyer
    }

    /// An ordinary payment of these units for an offer. The network does not have it yet.
    pub fn pay(&mut self, asset_id: &str, offer: &SignedOffer) -> Paying {
        let (units, invoice) = (offer.offer().amount, &offer.offer().pay_to);
        let order = PaymentOrder { asset_id, units, invoice, confirmations: 1, fee_rate: 2, at_once: false };
        let signed = self.rgb.begin_payment(&order, now()).unwrap();
        self.rgb.end_payment(&signed).unwrap();
        let to = rgb_lib::wallet::Invoice::new(invoice.clone()).unwrap().invoice_data().recipient_id;
        let sent = self.rgb.payment_to(&to).unwrap().unwrap();
        let payment = self.rgb.payment_files(asset_id, &sent).unwrap();
        Paying { file: Some(payment.consignment), ..payment.transaction.into() }
    }

    /// The wallet learns the token from the values in the log.
    pub fn learn(&self, stand: &Stand, offer: &SignedOffer) {
        let (root, first) = (stand.office.lab.log().id(), first_of(&stand.entry(offer)));
        let label = &offer.offer().label;
        let token = sold_token(&root.to_byte_array(), ChainNet::BitcoinRegtest, label, &first).unwrap();
        assert_eq!(token.contract_id().to_byte_array(), offer.offer().token);
        let path = self.folder.path().join(format!("{label}.rgb"));
        let mut content = vec![];
        token.save(&mut content).unwrap();
        fs::write(&path, content).unwrap();
        self.rgb.import_contract(&path).unwrap();
    }

    /// The exchange that the offer asks for.
    pub fn build(&mut self, stand: &Stand, offer: &SignedOffer) -> Begun {
        self.learn(stand, offer);
        self.build_with(stand, offer, &Terms::of(stand, offer))
    }

    pub fn build_with(&mut self, stand: &Stand, offer: &SignedOffer, terms: &Terms) -> Begun {
        let (invoice, receive) = self.rgb.any_invoice(1, now()).unwrap();
        let held = Coin::of(&stand.transaction(terms.coin.txid), terms.coin.vout).unwrap();
        let asset = match offer.offer().currency {
            Currency::Asset(id) => Some(asset_id(&id)),
            Currency::Bitcoin => None,
        };
        let to = script_or_empty(&terms.pay_to, asset.is_some());
        let from = self.rgb.all_coins().unwrap();
        let price = match &asset {
            Some(asset_id) => Price::Units { asset_id, units: terms.amount, invoice: &terms.pay_to, back: &from[0] },
            None => Price::Satoshis { to: &to, amount: terms.amount, from: &from },
        };
        let (token, coin, fee_rate) = (&terms.token, &held, terms.fee_rate);
        let order = ExchangeOrder { token, coin, invoice: &invoice, price, confirmations: 1, fee_rate };
        let signed = self.rgb.begin_exchange(&order, now()).unwrap();
        self.rgb.end_payment(&signed).unwrap();
        let transaction = transaction_of(&signed).unwrap();
        let mut invoices = vec![invoice];
        let file = asset.as_ref().map(|asset| {
            invoices.push(terms.pay_to.clone());
            self.rgb.exchange_file(asset, &transaction.compute_txid()).unwrap()
        });
        Begun { paying: Paying { file, ..transaction.into() }, token: token.clone(), invoices, receive }
    }

    /// The buyer uses the coins of an exchange again that nobody has sent.
    pub fn end(&mut self, begun: &Begun) {
        let own = rgb_lib::wallet::Invoice::new(begun.invoices[0].clone()).unwrap().invoice_data().recipient_id;
        let sent = self.rgb.payment_to(&own).unwrap().unwrap();
        self.rgb.end_unsent(sent.batch).unwrap();
        assert_eq!(self.rgb.status(sent.batch).unwrap(), Some(TransferStatus::Failed));
    }

    /// Another transaction with the coins of the buyer in this exchange. Its fee is so high that the exchange cannot take
    /// its place.
    pub fn spends_again(&self, stand: &Stand, begun: &Begun, offer: &SignedOffer) -> Transaction {
        let coins = begun.paying.transaction.input.iter().map(|input| input.previous_output);
        let own = coins.filter(|coin| *coin != Terms::of(stand, offer).coin);
        let own: Vec<_> = own.map(|coin| Coin::of(&stand.transaction(coin.txid), coin.vout).unwrap()).collect();
        transaction_of(&self.rgb.send_on(&own, &script(&address(3)), 100).unwrap().unwrap()).unwrap()
    }

    /// The buyer has the transaction with every signature.
    pub fn complete(&mut self, begun: &Begun, whole: &Transaction) {
        let invoices: Vec<_> = begun.invoices.iter().map(String::as_str).collect();
        for _ in 0..2 {
            self.rgb.complete_exchange(whole, &begun.token, &invoices, begun.receive).unwrap();
        }
    }

    /// The output of the wallet with the token.
    pub fn holds(&mut self, token: &str) -> Option<OutPoint> {
        self.rgb.refresh().unwrap();
        self.rgb.token_output(token).unwrap()
    }
}

fn script_or_empty(address: &str, is_asset: bool) -> bitcoin::ScriptBuf {
    if is_asset { bitcoin::ScriptBuf::new() } else { script(address) }
}
