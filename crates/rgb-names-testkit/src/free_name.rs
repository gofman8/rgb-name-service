//! A free name with a test key, and invoices for its records.
use bitcoin::key::Keypair;
use rgb_names::spec::free_root_id;
use rgb_names::text::{Body, RecordKey, Signer, Statement};
use rgb_names::{alias, uri};
use rgb_names_verify::Proof;

use crate::NETWORK;
use crate::registrar::key_pair;

/// The URI of a regtest invoice with this expiry in Unix seconds. `mark` tells two URIs apart.
pub fn marked_uri(mark: &str, expiry: Option<u64>) -> String {
    let invoice = "rgb:~/~/~/bcrt:wvout:BfutFPs~-_XgZzYO-VAdHtna-nSrsnnF-NbvQHLx-fuKe27m-Akl1dSg";
    let expiry = expiry.map(|expiry| format!("?expiry={expiry}")).unwrap_or_default();
    let uri = uri::from_invoice(&format!("{invoice}{expiry}")).expect("an invoice");
    uri.replace("?rgb=", &format!("?lno={mark}&rgb="))
}

pub struct FreeName {
    pub alias: String,
    /// The ID of the free root of the test network.
    pub root: [u8; 32],
    key: Keypair,
}

impl FreeName {
    /// The secret key repeats this byte.
    pub fn new(byte: u8) -> Self {
        let key = key_pair(byte);
        let root = free_root_id(NETWORK).expect("a free root");
        FreeName { alias: alias::encode(&key.x_only_public_key().0), root, key }
    }

    fn statement(&self, signer: Signer, seq: u64, expires: u64, body: Body) -> Statement {
        Statement { root: self.root, name: self.alias.clone(), signer, seq, expires, body }
    }

    /// A record that the name key signs.
    pub fn record(&self, seq: u64, expires: u64, uri: &str) -> String {
        let signer = Signer::NameKey(self.key.x_only_public_key().0);
        let statement = self.statement(signer, seq, expires, Body::Record { uri: uri.into() });
        statement.sign_bip340(&self.key).expect("the name key").encode()
    }

    /// A delegation to a record key, and a record of this key.
    pub fn delegated(&self, delegation_expires: u64, record_expires: u64, uri: &str) -> [String; 2] {
        let record_key = key_pair(99);
        let body = Body::Delegation { record_key: RecordKey::Bip340(record_key.x_only_public_key().0) };
        let delegation = self.statement(Signer::NameKey(self.key.x_only_public_key().0), 1, delegation_expires, body);
        let signer = Signer::Delegation(delegation.digest());
        let record = self.statement(signer, 1, record_expires, Body::Record { uri: uri.into() });
        let signed = [delegation.sign_bip340(&self.key), record.sign_bip340(&record_key)];
        signed.map(|text| text.expect("the key of the signer").encode())
    }

    pub fn proof(&self, texts: &[String]) -> Proof {
        Proof { root: self.root, name: self.alias.clone(), consignment: None, texts: texts.into() }
    }
}
