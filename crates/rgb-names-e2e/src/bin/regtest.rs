//! What `scripts/demo.sh` needs from a test chain beside its services: an issuer of a test asset and a recursive DNS
//! server.
use std::path::Path;
use std::{env, thread};

use rgb_names_e2e::test_shop::asset_text;
use rgb_names_e2e::{AssetWallet, DnsProxy, Servers, Stack};

fn main() {
    let arguments: Vec<String> = env::args().skip(1).collect();
    match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["issue", folder, units] => {
            let stack = Stack::from_env();
            let folder = Path::new(folder);
            let issuer = AssetWallet::create(&stack, &Servers::of(&stack), folder);
            // each amount is an output of its own, so that no payment waits for the one before
            let asset = issuer.issue(&[units.parse().expect("a number of units"); 5]);
            let contract = issuer.contract(&asset, folder);
            println!("asset: {asset}\nhex: {}\ncontract file: {}", asset_text(&asset), contract.display());
        }
        ["give", folder, asset, units, invoice] => {
            let stack = Stack::from_env();
            let mut issuer = AssetWallet::open(&Servers::of(&stack), Path::new(folder));
            let txid = issuer.send_at_once(asset, units.parse().expect("a number of units"), invoice);
            println!("sent {units} units with {txid}");
        }
        ["dns", port, server] => {
            let _server = DnsProxy::recursive(port.parse().expect("a port"), server.parse().expect("HOST:PORT"));
            loop {
                thread::park();
            }
        }
        _ => panic!("usage: regtest issue FOLDER UNITS | give FOLDER ASSET UNITS INVOICE | dns PORT SERVER"),
    }
}
