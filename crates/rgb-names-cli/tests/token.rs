//! The program `rgb-names token` in separate processes.
use std::path::Path;
use std::process::{Child, Command, Stdio};

use bitcoin::hex::{DisplayHex, FromHex};
use rgb_names::numbers::Numbers;
use rgb_names::root::{ChainNet, PaidRoot, Parameters};
use rgb_names::token::name_token;
use rgb_names_check::{equal, holds};
use rgbstd::Operation;

const KEY: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

fn start(root: &Path, label: &str, owner: &str) -> Child {
    let mut program = Command::new(env!("CARGO_BIN_EXE_rgb-names"));
    program.args(["token", "id", "--root"]).arg(root).args(["--label", label, "--owner", owner]);
    program.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()
}

fn finish(process: Child) -> Result<String, String> {
    let output = process.wait_with_output().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap().trim().to_owned();
    if output.status.success() { Ok(text(output.stdout)) } else { Err(text(output.stderr)) }
}

#[test]
fn two_processes_compute_one_contract_id() {
    let folder = tempfile::tempdir().unwrap();
    let key = FromHex::from_hex(KEY).unwrap();
    let network = ChainNet::BitcoinRegtest;
    let parameters = Parameters::new(network, 1_798_000_000, key, Numbers::regtest());
    let file = |name: &str, parameters: &Parameters| {
        let path = folder.path().join(name);
        let (root, file) = PaidRoot::issue(parameters, network).unwrap();
        std::fs::write(&path, file).unwrap();
        (path, root)
    };
    let (root, paid) = file("root", &parameters);
    let output = format!("{}:1", "4b".repeat(32));
    let token = name_token(&paid, "alice", output.parse().unwrap()).unwrap();
    let expected = token.genesis.contract_id().to_byte_array().to_lower_hex_string();

    let (first, second) = (start(&root, "alice", &output), start(&root, "alice", &output));
    let processes = (first.id(), second.id());
    let (first, second) = (finish(first).unwrap(), finish(second).unwrap());
    assert_ne!(processes.0, processes.1);
    let fact = format!("{first} from the genesis and from the processes {} and {}", processes.0, processes.1);
    equal("REQ-37", "same-id-in-two-processes", [&first, &second], [&expected; 2], fact);

    let id = |root: &Path, label: &str, owner: &str| finish(start(root, label, owner)).unwrap();
    let label = id(&root, "alicf", &output);
    holds("REQ-37", "other-label-other-id", label != first, format!("alicf {label}, alice {first}"));
    let (index, transaction) = (format!("{}:2", "4b".repeat(32)), format!("{}:1", "4c".repeat(32)));
    let ids = [id(&root, "alice", &index), id(&root, "alice", &transaction)];
    let fact = format!("output 2 {}, other transaction {}, output 1 {first}", ids[0], ids[1]);
    holds("REQ-37", "other-output-other-id", !ids.contains(&first) && ids[0] != ids[1], fact);

    let mut later = parameters;
    later.numbers.start_height += 1;
    assert_ne!(id(&file("other", &later).0, "alice", &output), first);
    assert_eq!(
        finish(start(&root, "Alice", &output)).unwrap_err(),
        "error: the label has a character other than a-z, 0-9 and hyphen"
    );
}
