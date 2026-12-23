//! Names that move from wallet to wallet with the real program, and the check of the proof that a wallet exports.
use std::fs;

use bitcoin::{OutPoint, Txid};
use rgb_lib::{ConsignmentExt, FileContent};
use rgb_names::replay::NameState;
use rgb_names::select::Context;
use rgb_names::token::name_token;
use rgb_names::uri;
use rgb_names_verify::held_token;
use rgb_names_wallet::Proof;
use rgb_names_wallet::store::Record;

use crate::home::{Home, IssuedRoot};
use crate::stack::{Stack, now};

/// A proof that shows the token on an unspent output.
pub struct Checked {
    pub proof: Proof,
    pub output: OutPoint,
    pub context: Context,
}

impl IssuedRoot {
    /// The owner output of the last claim, if the name resolves.
    pub fn claim(&self, stack: &Stack, label: &str) -> OutPoint {
        let standing = self.test.read(&stack.core(), label).expect("a known state").standing;
        assert_eq!(standing.state, NameState::Held, "{label}");
        standing.settled.state.holder.expect("a holder").owner.outpoint
    }

    /// The ID and the contract file of the token of a name.
    pub fn token(&self, stack: &Stack, label: &str) -> (String, Vec<u8>) {
        let (token, mut file) = (name_token(&self.root, label, self.claim(stack, label)).expect("a token"), vec![]);
        token.save(&mut file).expect("a file");
        (token.contract_id().to_string(), file)
    }

    /// Runs the checks of a verifier on a proof, without its texts.
    pub fn check_proof(&self, stack: &Stack, proof: Proof) -> Checked {
        let checked = held_token(&stack.core(), &self.root, &proof, now());
        let (_, holding) = checked.unwrap_or_else(|refusal| panic!("{}: {refusal}", proof.name));
        let script = holding.output.script_pubkey;
        let context = Context::paid(proof.root, self.root.network(), &proof.name, holding.outpoint, script);
        Checked { proof, output: holding.outpoint, context }
    }
}

/// The published record of a name in the state of the wallet.
pub fn record(home: &Home, name: &str) -> Record {
    home.open().state().records[name].clone()
}

/// The URI with the last invoice of a record.
pub fn last_uri(record: &Record) -> String {
    uri::from_invoice(&record.invoices.last().expect("an invoice").text).expect("a URI")
}

impl Home {
    /// The buyer asks for the token of a name. Gives the invoice.
    pub fn ask_for(&self, label: &str, options: &[&str]) -> Result<String, String> {
        Ok(self.call("name invoice", &[&[label], options].concat())?.trim().into())
    }

    /// The seller sends the token of a name to an invoice. The transaction waits for the buyer.
    pub fn offer(&self, label: &str, invoice: &str) -> Result<Txid, String> {
        let printed = self.call("name sell", &[label, invoice, "--fee-rate", "2"])?;
        Ok(printed.lines().next().expect("a line").parse().expect("an ID"))
    }

    /// Sells a name to the invoice of another wallet of the program, up to the confirmation depth.
    pub fn sell_to(&self, stack: &Stack, buyer: &Home, label: &str, invoice: &str) -> Txid {
        let txid = self.offer(label, invoice).expect("a transfer");
        buyer.call("advance", &[]).expect("the buyer accepts the transfer");
        self.call("advance", &[]).expect("the seller sends the transaction");
        assert!(stack.mempool().contains(&txid), "{txid} is not in the mempool");
        for _ in 0..2 {
            stack.mine(1);
            stack.wait_electrs();
            for home in [buyer, self] {
                home.call("advance", &[]).expect("the wallet sees the block");
            }
        }
        txid
    }

    /// The proof of a name, as the program writes it.
    pub fn proof(&self, name: &str) -> Proof {
        let file = self.files().join("proof.json");
        self.call("name proof", &[name, "--out", file.to_str().expect("a path in UTF-8")]).expect("a proof");
        Proof::from_json(&fs::read(file).expect("a file")).expect("a proof")
    }
}
