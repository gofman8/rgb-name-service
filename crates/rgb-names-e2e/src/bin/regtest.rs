//! What only a test chain has: blocks and coins on demand, an issuer of a test asset and a recursive DNS server.
//! `scripts/demo.sh` uses it.
use std::process::Command;
use std::{env, thread};

use rgb_lib::Assignment::Fungible;
use rgb_names_e2e::home::script;
use rgb_names_e2e::{AssetWallet, DnsProxy, Servers, Stack};

fn wallet(folder: &str, command: &[&str]) -> String {
    let output = Command::new("rgb-names").arg("wallet").args(command).args(["--wallet", folder]).output();
    String::from_utf8(output.expect("the program rgb-names").stdout).expect("text")
}

fn main() {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let stack = Stack::from_env();
    match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["mine", blocks] => {
            stack.mine(blocks.parse().expect("a number of blocks"));
            stack.wait_electrs();
            println!("the chain has the height {}", stack.height());
        }
        ["coins", address, value] => {
            let payment = stack.pay(&script(address), format!("{value} sat").parse().expect("a number of satoshis"));
            println!("sent {value} sat with {}", payment.compute_txid());
        }
        ["asset", folder, units] => {
            let units = units.parse().expect("a number of units");
            let mut issuer = AssetWallet::new(&stack, &Servers::of(&stack));
            let asset = issuer.issue(&[units]);
            issuer.send(&asset, Fungible(units), wallet(folder, &["receive"]).trim());
            wallet(folder, &["advance"]);
            issuer.refresh();
            stack.mine(1);
            stack.wait_electrs();
            // a payment needs a free output for the rest, and the wallet creates one after the first refusal
            wallet(folder, &["receive", "--blind", "--fee-rate", "2"]);
            wallet(folder, &["advance"]);
            stack.mine(1);
            stack.wait_electrs();
            println!("{asset}");
        }
        ["dns", port, server] => {
            let _server = DnsProxy::recursive(port.parse().expect("a port"), server.parse().expect("HOST:PORT"));
            loop {
                thread::park();
            }
        }
        _ => panic!("usage: regtest mine BLOCKS | coins ADDRESS SAT | asset FOLDER UNITS | dns PORT SERVER"),
    }
}
