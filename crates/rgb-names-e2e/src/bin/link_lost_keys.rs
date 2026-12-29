//! The registrar cannot sign any more: its daily keys are lost, or its two signers have recorded different appends for
//! one log coin. Two offline keys end the log with a link, and the registrar goes on in the next log with new daily
//! keys.
use bitcoin::OutPoint;
use rgb_names_check::{equal, holds};
use rgb_names_e2e::Stack;
use rgb_names_e2e::test_office::{DEPTH, LOG_COINS, NEXT_COINS, TestOffice};
use rgb_names_testkit::{public_key, sale};
use rgbstd::ContractId;

/// The secret offer keys of the lines of a person repeat these bytes.
const FIRST_KEY: u8 = 71;
const SECOND_KEY: u8 = 72;
/// The blocks until the end of each name.
const TERM: u32 = 50;

fn main() {
    let stack = Stack::from_env();
    lost_daily_keys(&stack);
    two_different_records(&stack);
}

/// A registrar with a sold name and a key line in the chain, and with a next log.
fn office(stack: &Stack) -> (TestOffice<'_>, ContractId) {
    let mut office = TestOffice::new(stack, LOG_COINS);
    let next = office.next_log(1, NEXT_COINS);
    office.sell(sale("alice", 1, stack.height() as u32 + TERM));
    office.key_line(FIRST_KEY);
    assert_eq!(office.sent().len(), 1);
    office.mine(DEPTH);
    (office, next)
}

fn lost_daily_keys(stack: &Stack) {
    let (mut office, next) = office(stack);
    let (before, appends) = (office.held("alice"), office.operations(office.root));
    assert!(before.is_some() && appends[0].len() == 2);
    [0, 1].iter().for_each(|signer| office.lose_signer(*signer));
    office.order_key(SECOND_KEY);
    let step = office.step();
    assert!(step.starts_with("waits: "), "{step}");
    assert_eq!(stack.mempool(), []);

    let link = office.link("link");
    assert!(link.text.lines().any(|line| line == "It keeps every append."), "{}", link.text);
    office.mine(1);
    office.go_on(next, 1);
    let dropped = office.step();
    assert!(dropped.contains("its append is lost, and a person has to order it again"), "{dropped}");
    office.key_line(SECOND_KEY);
    let sent = office.sent();
    let money = OutPoint::new(link.tx, 1);
    let inputs: Vec<_> = stack.transaction(&sent[0]).input.iter().map(|input| input.previous_output).collect();
    let (old, new) = (office.output(money).value.to_sat(), office.output(OutPoint::new(sent[0], 1)).value.to_sat());
    let text = format!("{} spends the {old} sat of the link, and the log coin has {new} sat then", sent[0]);
    holds("REQ-97", "money-of-the-old-log-used-in-the-next", sent.len() == 1 && inputs[1..] == [money], text);

    office.mine(DEPTH);
    let names = office.names(1);
    let found = (names.links, names.log, names.key, office.held("alice"), office.operations(next));
    let first = appends[0].iter().chain([&link.tx]).copied().collect::<Vec<_>>();
    assert_eq!(office.operations(office.root), [first.clone(), first]);
    let expected = (1, Some(next), public_key(SECOND_KEY).serialize(), before, [sent.clone(), sent]);
    let text = format!("the link {} keeps two appends, and the next log has a new key line", link.tx);
    equal("REQ-97", "link-after-lost-daily-keys", found, expected, text);
}

/// The folder of the registrar comes back from an old copy, so each signer signs another append on the last log coin.
fn two_different_records(stack: &Stack) {
    let (mut office, next) = office(stack);
    let before = office.held("alice");
    office.save_folder("copy");
    for (signer, key) in [(0, FIRST_KEY + 10), (1, SECOND_KEY + 10)] {
        office.stop_signer(1 - signer);
        office.order_key(key);
        office.allow_key(signer, key);
        let step = office.step();
        assert!(step.starts_with("waits: "), "{step}");
        office.start_signer(1 - signer);
        if signer == 0 {
            office.load_folder("copy");
        }
    }
    let step = office.step();
    assert!(step.contains("signed another append"), "{step}");
    assert_eq!(stack.mempool(), []);

    let link = office.link("link");
    office.mine(1);
    office.go_on(next, 1);
    office.step();
    office.key_line(SECOND_KEY);
    let sent = office.sent();
    office.mine(DEPTH);
    let names = office.names(1);
    let found = (names.links, names.log, names.key, office.held("alice"), office.operations(next));
    let expected = (1, Some(next), public_key(SECOND_KEY).serialize(), before, [sent.clone(), sent]);
    let text = format!("{step}. The link {} has a block, and the next log has a new key line", link.tx);
    equal("REQ-97", "link-after-two-different-records", found, expected, text);
}
