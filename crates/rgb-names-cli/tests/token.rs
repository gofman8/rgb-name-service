//! The program `rgb-names token` in separate processes.
use std::process::{Child, Command, Stdio};

use rgb_names_check::{equal, holds};

/// Root ID, label, first coin, time and random number of a sale on regtest.
type Values<'a> = [&'a str; 5];

fn start([root, label, coin, time, random]: Values) -> Child {
    let mut program = Command::new(env!("CARGO_BIN_EXE_rgb-names"));
    program.args(["token", "id", "--network", "regtest", "--root-id", root, "--label", label]);
    program.args(["--first-coin", coin, "--time", time, "--random-number", random]);
    program.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()
}

fn finish(process: Child) -> Result<String, String> {
    let output = process.wait_with_output().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap().trim().to_owned();
    if output.status.success() { Ok(text(output.stdout)) } else { Err(text(output.stderr)) }
}

#[test]
fn two_processes_compute_one_contract_id() {
    let root = "bc9af1ad2273e9a816125eb0bbeb92f53a8e282d4252ebf35c779df798fb4d19";
    let transaction = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100";
    let coin = format!("{transaction}:1");
    let sale = [root, "alice", &coin, "1800000000", "72623859790382856"];
    // computed by another program with the RGB libraries
    let expected = "3271a6863bf42b74046411729322280560607283820c9bea786de319f295d167";

    let (first, second) = (start(sale), start(sale));
    let processes = (first.id(), second.id());
    let (first, second) = (finish(first).unwrap(), finish(second).unwrap());
    assert_ne!(processes.0, processes.1);
    let fact = format!("{first} from the processes {} and {}", processes.0, processes.1);
    equal("REQ-19", "same-id-in-two-processes", [&first[..], &second], [expected; 2], fact);

    let (index, other_root) = (format!("{transaction}:2"), root.replace("bc9a", "bc9b"));
    let other_transaction = coin.replace("1f1e", "1f1f");
    let mut ids = vec![first.clone()];
    for (case, place, value) in [
        ("other-label-other-id", 1, "alicf"),
        ("other-output-other-id", 2, &index),
        ("other-output-other-id", 2, &other_transaction),
        ("other-time-other-id", 3, "1800000001"),
        ("other-random-number-other-id", 4, "72623859790382857"),
        ("other-root-other-id", 0, &other_root),
    ] {
        let mut other = sale;
        other[place] = value;
        let id = finish(start(other)).unwrap();
        holds("REQ-19", case, !ids.contains(&id), format!("{value} {id}, {} {first}", sale[place]));
        ids.push(id);
    }

    let [_, _, coin, time, random] = sale;
    let refusal = finish(start([root, "Alice", coin, time, random])).unwrap_err();
    assert_eq!(refusal, "error: the label has a character other than a-z, 0-9 and hyphen");
}
