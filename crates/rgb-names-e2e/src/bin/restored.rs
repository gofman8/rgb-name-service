//! A wallet that comes back on regtest: from its seed with the log, or from a backup file, with the real program
//! `rgb-names`.
use bitcoin::OutPoint;
use rgb_lib::Assignment::Fungible;
use rgb_names_check::{equal, holds, refused};
use rgb_names_e2e::test_service::Word;
use rgb_names_e2e::test_service::world::{BITCOIN, Buyer, DEPTH, STOCK, UNITS, World};

const DAY: u64 = 24 * 60 * 60;
const LOCKED: &str = "each of these outputs can hold an asset that the wallet does not know";

/// The line of an output that starts with a name.
fn line_of<'a>(output: &'a str, name: &str) -> &'a str {
    output.lines().find(|line| line.starts_with(&format!("{name}: "))).unwrap_or_default()
}

/// The seed of the first owner brings back two names, one of them in its grace period, and not the one that moved.
/// Gives the buyer of that one, who has used it since.
fn from_the_seed(w: &mut World, alice: &Buyer, dora: &Buyer) {
    let mut bought = vec![];
    for name in ["gina", "alice", "sold"] {
        let coin = w.sell(alice, name, BITCOIN);
        bought.push((name, w.token(&w.last_order()), coin, w.service.offer().end));
    }
    w.resell(alice, dora, "sold");
    let [gina, own, sold] = &bought[..] else { panic!("three names") };
    if w.newest() <= gina.3 {
        w.blocks_until(gina.3 + 1);
    }
    let tip = w.newest();
    assert!(tip > gina.3 && tip < own.3 && tip < sold.3, "{tip} {bought:?}");
    let order = w.restore_order(alice, None).join(" ");
    let (again, output) = w.restore(alice, "again", None);
    let output = output.expect("a restored wallet");
    let imported = |name: &(&str, String, OutPoint, u32)| {
        let line = format!(
            "{}: the wallet has the token {} of the name again, whose term ends at height {}",
            name.0, name.1, name.3
        );
        let place = again.rgb().token_output(&name.1).expect("the outputs");
        output.contains(&line) && place == Some(name.2) && w.stack.is_unspent(&name.2)
    };
    let is_first = w.stack.mempool().is_empty();
    let fact = format!("{}; the wallet has sent nothing", line_of(&output, "alice"));
    holds("RUN-09", "unmoved-name-restored-from-seed-and-log", imported(own) && is_first, fact);
    let fact = format!("at height {tip}: {}", line_of(&output, "gina"));
    holds("RUN-09", "name-in-the-grace-period-restored", imported(gina), fact);
    let is_untyped = bought.iter().all(|(name, ..)| !order.contains(&format!(" {name} ")));
    let nameservers = order.matches("--nameserver").count();
    holds("RUN-09", "no-label-typed", is_untyped && nameservers == 1, format!("{nameservers} nameserver, no name"));
    let names = again.ok(&["names"]);
    let fact = format!("the restore ends well without the token {}: {}", sold.1, names.replace('\n', "; "));
    holds("RUN-09", "moved-name-does-not-block", !names.contains("sold") && names.contains("alice: until"), fact);
}

/// The backup file brings the used name back, and the log a later one.
fn from_a_backup(w: &mut World, dora: &Buyer) {
    let file = w.backup(dora, "with-the-used-name");
    w.sell(dora, "later", BITCOIN);
    let token = w.token(&w.last_order());
    let (again, output) = w.restore(dora, "dora-again", Some(&file));
    let output = output.expect("a restored wallet");
    let before = dora.ok(&["names"]);
    let names = again.ok(&["names"]);
    let is_imported =
        line_of(&output, "later").contains(&format!("the wallet has the token {token} of the name again"));
    holds("RUN-09", "later-name-imported-after-backup", is_imported, line_of(&output, "later"));
    let fact = format!("{} (the lost wallet and the new one say the same)", names.replace('\n', "; "));
    let is_there = names == before && line_of(&names, "sold").contains(": until height");
    holds("RUN-09", "bought-name-restored-from-backup", is_there, fact);
    let seed_only = w.restore(dora, "dora-without-a-file", None);
    assert!(!seed_only.0.ok(&["names"]).contains("sold"));
}

/// Sends units from a wallet back to the issuer and mines them.
fn send(w: &mut World, buyer: &Buyer, units: u64) -> Result<String, String> {
    let invoice = w.issuer.invoice_for(&w.asset, units, DAY);
    let sent = buyer.run(&["send-asset", &invoice, "--fee-rate", "2"])?;
    for _ in 0..DEPTH {
        w.issuer.refresh();
        buyer.advance();
        w.blocks(1);
    }
    w.issuer.refresh();
    buyer.advance();
    Ok(sent)
}

/// A backup file and a send of units after it, and then a wallet from the seed alone.
fn units(w: &mut World, erik: &Buyer) {
    let asset = w.asset.clone();
    w.give(erik, &asset, Fungible(STOCK));
    let old = w.backup(erik, "before-the-send");
    send(w, erik, UNITS).expect("a send");
    let new = w.backup(erik, "after-the-send");
    let (_, output) = w.restore(erik, "erik-from-the-old-file", Some(&old));
    let says = "the backup file is older than a send of an asset: restore a newer file into a new folder";
    refused("RUN-09", "older-backup-refused", output, says);
    let (again, output) = w.restore(erik, "erik-from-the-new-file", Some(&new));
    output.expect("a restored wallet");
    assert_eq!(again.units(&asset), (STOCK - UNITS, STOCK - UNITS));

    let (again, _) = w.restore(erik, "erik-from-the-seed", None);
    w.give(&again, &asset, Fungible(UNITS));
    let refusal = send(w, &again, UNITS);
    refused("RUN-09", "unknown-output-locks-sends", refusal, LOCKED);
    let accepted = again.ok(&["accept-loss"]);
    let sent = send(w, &again, UNITS).expect("a send");
    assert!(accepted.contains("the wallet moves assets again") && !sent.is_empty(), "{accepted}");
    assert_eq!(again.units(&asset), (0, 0));
}

/// The wallet is lost between its payment and the append.
fn open_purchase(w: &mut World, carol: &Buyer) {
    w.next_offer(Word::Yes);
    carol.buy("clara", BITCOIN, &[]).expect("a purchase");
    w.blocks(DEPTH.into());
    let (first, token) = (w.last_order().first().first_coin, w.token(&w.last_order()));
    let (again, output) = w.restore(carol, "carol-again", None);
    let output = output.expect("a restored wallet");
    let waits = output.lines().find(|line| line.contains(LOCKED)).unwrap_or_default().to_owned();
    assert!(waits.contains(&first.to_string()) && again.ok(&["names"]).is_empty(), "{output}");
    let asset = w.asset.clone();
    w.give(&again, &asset, Fungible(UNITS));
    let refusal = send(w, &again, UNITS).expect_err("a locked wallet");
    assert!(refusal.contains(LOCKED), "{refusal}");
    w.write(&[w.line()]);
    w.blocks(DEPTH.into());
    let output = again.advance();
    let names = again.ok(&["names"]);
    let place = again.rgb().token_output(&token).expect("the outputs");
    let fact = format!("before the append: {waits}; after it: {}", line_of(&names, "clara"));
    assert!(output.contains(&format!("clara: the wallet has the token {token} of the name again")), "{output}");
    let found = (place, w.stack.is_unspent(&first), names.contains(&token));
    equal("RUN-09", "open-purchase-survives-a-restore", found, (Some(first), true, true), fact);
}

fn main() {
    let mut world = World::new();
    let w = &mut world;
    let [alice, dora, erik, carol] = ["alice", "dora", "erik", "carol"].map(|name| w.buyer(name));
    w.blocks(1);
    from_the_seed(w, &alice, &dora);
    from_a_backup(w, &dora);
    units(w, &erik);
    open_purchase(w, &carol);
}
