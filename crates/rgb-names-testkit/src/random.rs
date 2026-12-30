//! Random registrars that use every part of the rules, and random copies of their logs with the answers of the Rust
//! reader, for the comparison with the reader in the other language.
use std::collections::{BTreeMap, HashMap};
use std::io::{self, Write};

use amplify::ByteArray;
use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use rgb_names::audit_log::schema::{APPEND, FORMAT};
use rgb_names::audit_log::writer::{self, Step};
use rgb_names::audit_log::{FirstCoin, Limits, Line, Rules, Tx, file, write_entry};
use rgb_names::token::token_genesis;
use rgb_names_verify::logs::{Copy, Held, Known, MAX_HEIGHTS, MAX_WAITING, Names, Says};
use rgbstd::containers::SpvProof;
use rgbstd::{ChainNet, ContractId, Operation, Transition};

use crate::chain::TestChain;
use crate::dice::Dice;
use crate::export::{Shared, Taken, answers, input, line};
use crate::files::Files;
use crate::forge::put_state;
use crate::registrar::{Form, Next, OwnLog, Registrar, Takes, TestKeys, put_next_right};
use crate::stranger::change;
use crate::{first_coin, regtest_rules};

/// The turns of one registrar, and the most copies that a look at its logs gives.
const TURNS: u32 = 26;
const COPIES: u32 = 7;
/// The last names of the list are false for every root, and some others for a root with a small range of lengths.
const LABELS: [&str; 16] = [
    "alice",
    "bob",
    "carol",
    "dave",
    "x",
    "-7-",
    "a-label-of-22-letters",
    "k1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "63aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "Alice",
    "a.b",
    "",
    "xn--a",
    "al ice",
    "k1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "64aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
];
const GOOD: usize = 9;

/// How often each thing happened.
#[derive(Clone, Debug, Default)]
pub struct Counts(pub BTreeMap<String, u64>);

impl Counts {
    pub fn add(&mut self, what: &str) {
        *self.0.entry(what.to_owned()).or_default() += 1;
    }
}

/// What stands behind the last append of a log in the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Behind {
    Nothing,
    /// A transaction that looks like an append and that no file shows.
    Unreadable,
    /// Another payment.
    Payment,
}

struct Play<'a, W> {
    dice: Dice,
    registrar: Registrar,
    /// Each log as it was before its first operation.
    empty: HashMap<ContractId, OwnLog>,
    /// The log that goes on.
    live: ContractId,
    /// The links that lead to another log: the log, the transaction and the next log.
    links: Vec<(ContractId, Txid, ContractId)>,
    /// A link has ended the list.
    is_over: bool,
    /// A transaction got its block later than the ones behind it.
    is_late: bool,
    /// Transactions that spent a log coin and that no file shows.
    hidden: Vec<Transaction>,
    /// Transactions that a later block takes, each with the least height of the block before it.
    later: Vec<(u32, Transaction)>,
    /// Transactions that have nothing to do with the logs.
    strange: Vec<Transaction>,
    /// Files from before a reorganization, and files with operations that nobody sent.
    old: Vec<Files>,
    /// The blocks with transactions of the registrar.
    blocks: Vec<(u32, Vec<Transaction>)>,
    sales: Vec<(String, FirstCoin)>,
    /// The names and the maximum term at the last look.
    sold: Vec<(String, Held)>,
    term: u32,
    tokens: HashMap<(String, FirstCoin), [u8; 32]>,
    shared: Shared,
    /// The number of the state of the chain. Each new block and each reorganization gives another one.
    state: u64,
    states: u64,
    past: Vec<(u64, TestChain)>,
    /// The token that a copy gave a name at a state of the chain.
    holders: HashMap<(u64, String), FirstCoin>,
    number: u64,
    copies: u64,
    /// The copies that name another holder than an older copy at the same state of the chain.
    two: Vec<String>,
    out: &'a mut W,
    counts: &'a mut Counts,
}

/// Plays one registrar and writes a line for each copy. Gives the names that two copies give to two tokens.
pub fn play(seed: u64, number: u64, out: &mut impl Write, counts: &mut Counts) -> io::Result<Vec<String>> {
    let start = crate::hash(seed ^ number.rotate_left(32));
    let mut dice = Dice(u64::from_le_bytes(std::array::from_fn(|n| start[n])));
    let (smallest_label, largest_label) = dice.pick(&[(1, 63), (1, 63), (2, 63), (1, 8), (3, 59)]);
    let grace = Limits { first: 4 + dice.below(12), ..regtest_rules(1).grace };
    let rules = Rules { smallest_label, largest_label, grace, ..regtest_rules(1 + dice.below(4) as u8) };
    let mut registrar = Registrar::new(rules, 1_000 + dice.below(2_000));
    registrar.signs = dice.one_in(8);
    let live = registrar.root();
    let mut play = Play {
        dice,
        empty: HashMap::from([(live, registrar.log().clone())]),
        registrar,
        live,
        links: vec![],
        is_over: false,
        is_late: false,
        hidden: vec![],
        later: vec![],
        strange: vec![],
        old: vec![],
        blocks: vec![],
        sales: vec![],
        sold: vec![],
        term: rules.term.first,
        tokens: HashMap::new(),
        shared: Shared::default(),
        state: 0,
        states: 0,
        past: vec![],
        holders: HashMap::new(),
        number,
        copies: 0,
        two: vec![],
        out,
        counts,
    };
    play.run()?;
    Ok(play.two)
}

impl<W: Write> Play<'_, W> {
    fn run(&mut self) -> io::Result<()> {
        self.counts.add("registrars");
        // some registrars have more waiting appends or more blocks than a reader looks at
        let (crowd, flood) = (self.dice.below(12 * TURNS), self.dice.below(20 * TURNS));
        let mut over = 0;
        for turn in 0..TURNS {
            self.wait();
            if !self.is_over {
                self.turn();
            }
            if turn == crowd {
                self.many_waiting()?;
            }
            self.block();
            if turn == flood {
                self.many_heights()?;
            }
            over += u32::from(self.is_over);
            if std::mem::take(&mut self.is_late) || self.dice.one_in(3) || over == 4 || turn + 1 == TURNS {
                self.look()?;
            }
            if over == 4 {
                break;
            }
        }
        Ok(())
    }

    // The chain.

    fn height(&self) -> u32 {
        self.registrar.chain.height()
    }

    fn new_state(&mut self) -> u64 {
        self.states += 1;
        self.states
    }

    fn mine_to(&mut self, height: u32) {
        if height > self.height() {
            self.registrar.chain.mine_to(height);
            self.state = self.new_state();
        }
    }

    /// Empty blocks.
    fn wait(&mut self) {
        let blocks = match self.dice.below(10) {
            0..6 => self.dice.below(3),
            6..9 => self.dice.below(12),
            _ => self.dice.below(60),
        };
        self.mine_to(self.height() + blocks);
    }

    /// Every transaction of the registrar.
    fn own(&self) -> impl Iterator<Item = &Transaction> {
        let bundles = self.registrar.logs.iter().flat_map(|log| &log.bundles).map(|witness| &witness.tx);
        bundles.chain(&self.registrar.others).chain(&self.hidden)
    }

    /// Mostly a block with all waiting transactions.
    fn block(&mut self) {
        let height = self.height();
        for (at, tx) in std::mem::take(&mut self.later) {
            if at <= height && self.registrar.chain.send(&tx).is_ok() {
                self.is_late = true;
            } else if height < at + 9 {
                self.later.push((at, tx));
            }
        }
        // the transactions of other people stand in front of them or behind them
        for _ in 0..if self.dice.one_in(3) { 1 + self.dice.below(3) } else { 0 } {
            let coin = self.registrar.coin(ScriptBuf::new());
            let tx = self.registrar.pay(&[coin], &ScriptBuf::new());
            self.registrar.others.pop();
            self.registrar.send(&tx);
            self.strange.push(tx);
        }
        if self.dice.one_in(5) {
            return;
        }
        let in_no_block = |tx: &&Transaction| self.registrar.chain.place(&tx.compute_txid()).is_none();
        let new: Vec<_> = self.own().filter(in_no_block).cloned().collect();
        let height = self.registrar.chain.mine();
        self.state = self.new_state();
        let new: Vec<_> =
            new.into_iter().filter(|tx| self.registrar.chain.place(&tx.compute_txid()).is_some()).collect();
        if !new.is_empty() {
            self.blocks.push((height, new));
        }
        if self.dice.one_in(10) {
            self.reorganize();
        }
    }

    /// The newest blocks leave the chain.
    fn reorganize(&mut self) {
        let (height, last) = (self.height(), self.blocks.len().saturating_sub(1 + self.dice.below(2) as usize));
        let Some(from) = self.blocks.get(last).map(|(at, _)| *at).filter(|from| from + 7 > height) else { return };
        self.keep_files();
        let removed = self.blocks.split_off(last);
        self.registrar.chain.remove(from);
        self.registrar.chain.forget();
        self.state = self.new_state();
        let is_deep = height + 1 - from >= self.registrar.rules.smallest_depth.into();
        self.counts.add(if is_deep { "deep reorganization" } else { "reorganization" });
        if self.dice.one_in(2) {
            // new blocks take the same transactions
            let more = self.dice.below(3);
            let again = removed.into_iter().flat_map(|(at, txs)| txs.into_iter().map(move |tx| (at - 1 + more, tx)));
            self.later.splice(0..0, again);
        } else {
            self.later.clear();
            self.recover();
        }
        let more = self.dice.below(6);
        self.mine_to(from + more);
    }

    // The registrar.

    fn log(&self, id: ContractId) -> &OwnLog {
        self.registrar.logs.iter().find(|log| log.id() == id).expect("a log of the registrar")
    }

    fn log_mut(&mut self, id: ContractId) -> &mut OwnLog {
        self.registrar.logs.iter_mut().find(|log| log.id() == id).expect("a log of the registrar")
    }

    fn keep_files(&mut self) {
        self.old.push(self.registrar.files());
        let first = self.old.len().saturating_sub(4);
        self.old.drain(..first);
    }

    /// The registrar goes on from the operations that the chain has or will have.
    fn recover(&mut self) {
        let later: Vec<_> = self.later.iter().map(|(_, tx)| tx.compute_txid()).collect();
        let chain = &self.registrar.chain;
        let has = |id: &Txid| later.contains(id) || chain.has(id);
        let has_tx = |tx: &Transaction| has(&tx.compute_txid());
        self.hidden.retain(has_tx);
        self.registrar.others.retain(has_tx);
        self.links.retain(|(_, tx, _)| has(tx));
        for log in &mut self.registrar.logs {
            let bundles = std::mem::replace(log, self.empty[&log.id()].clone()).bundles;
            bundles.into_iter().filter(|witness| has_tx(&witness.tx)).for_each(|witness| log.take(witness));
        }
        self.live = self.registrar.root();
        self.follow_links();
        self.follow();
    }

    /// The live log is the one behind the last link.
    fn follow_links(&mut self) {
        while let Some((_, _, next)) = self.links.iter().find(|(log, _, _)| *log == self.live) {
            self.live = *next;
        }
    }

    /// The log coin of the live log is output 1 of the newest transaction that looks like an append.
    fn follow(&mut self) {
        let address = self.log(self.live).address();
        loop {
            let coin = self.log(self.live).log_coin;
            let spends = |tx: &&Transaction| tx.input.iter().any(|input| input.previous_output == coin);
            let pays = |tx: &&Transaction| tx.output.get(1).is_some_and(|output| output.script_pubkey == address);
            let is_next = |tx: &&Transaction| self.registrar.chain.has(&tx.compute_txid());
            let next = self.own().filter(spends).filter(pays).find(is_next).map(Transaction::compute_txid);
            let Some(next) = next else { return };
            self.log_mut(self.live).log_coin = OutPoint::new(next, 1);
        }
    }

    fn behind(&mut self) -> Behind {
        let own = self.log(self.live);
        let (address, coins) = (own.address(), (own.log_coin, own.right_coin));
        let pays_other = |tx: &Transaction| tx.output.get(1).is_some_and(|output| output.script_pubkey != address);
        let bad = own.bundles.iter().any(|witness| {
            let mut known = witness.bundle.known_transitions.iter();
            pays_other(&witness.tx) && known.any(|known| known.transition.transition_type == APPEND)
        });
        if bad || !self.registrar.chain.lives(&coins.0) {
            Behind::Payment
        } else if coins.0 != coins.1 {
            Behind::Unreadable
        } else {
            Behind::Nothing
        }
    }

    /// The transaction with these operations. One coin can hold both rights of a log.
    fn commit(&mut self, operations: Vec<Transition>, coins: &[OutPoint], to: &ScriptBuf, form: &Form) -> Transaction {
        let mut once: Vec<OutPoint> = vec![];
        coins.iter().for_each(|coin| {
            if !once.contains(coin) {
                once.push(*coin)
            }
        });
        self.registrar.commit(operations, &once, to, form)
    }

    /// Sends the transaction. False: nobody has it, and the registrar goes on without it.
    fn send(&mut self, tx: &Transaction) -> bool {
        if self.dice.one_in(16) {
            self.counts.add("operation that nobody sent");
            self.keep_files();
        } else if self.registrar.chain.send(tx).is_ok() {
            return true;
        }
        self.recover();
        false
    }

    fn turn(&mut self) {
        let own = self.log(self.live);
        let has_link_right = own.rights.link.is_some() && self.registrar.chain.lives(&own.link_coin);
        let behind = self.behind();
        // no link can repair this log
        self.is_over = behind != Behind::Nothing && !has_link_right;
        if behind == Behind::Nothing {
            match self.dice.below(40) {
                0..10 => self.append_at_a_limit(),
                10..15 if has_link_right => self.link(),
                15 | 16 => self.pay(),
                17..20 if has_link_right => self.move_link(),
                20 => {
                    self.keep_files();
                    self.registrar.chain.forget();
                    self.recover();
                }
                21 => {}
                _ => self.append(self.live, None),
            }
        } else {
            match self.dice.below(12) {
                0..9 if has_link_right => self.link(),
                9 => self.pay(),
                10 => self.append(self.live, None),
                _ => {}
            }
        }
        self.follow();
    }

    /// Another log: one that can follow, or one with a genesis that ends the list.
    fn new_log(&mut self, before: ContractId, can_follow: bool) -> ContractId {
        if self.dice.one_in(2) {
            let byte = 10 + 6 * self.dice.below(30) as u8;
            self.registrar.keys = TestKeys::new([byte, byte + 1, byte + 2], [byte + 3, byte + 4, byte + 5]);
        }
        let rules = self.registrar.rules;
        let kind = if can_follow { 9 } else { self.dice.below(6) };
        let before = match kind {
            4 => None,
            5 => Some(self.dice.pick(&self.registrar.logs).id()).filter(|other| *other != before),
            _ => Some(before),
        };
        let mut log = self.registrar.new_log_behind(
            before,
            &match kind {
                0 => Rules { rule_set: [0x12; 32], ..rules },
                1 => Rules { term: Limits { first: rules.term.first + 1, ..rules.term }, ..rules },
                _ => rules,
            },
        );
        match kind {
            2 => put_state(&mut log.genesis.globals, FORMAT, 1, b"rgb-names/2"),
            3 => log.genesis.chain_net = ChainNet::BitcoinSignet,
            _ => {}
        }
        log = OwnLog::of(log.genesis, log.keys, log.log_coin, log.link_coin);
        let id = log.id();
        self.empty.insert(id, log.clone());
        self.registrar.logs.push(log);
        id
    }

    // The entries.

    fn token(&mut self, label: &str, first: &FirstCoin) -> [u8; 32] {
        let root = self.registrar.root().to_byte_array();
        let token = || token_genesis(&root, crate::NETWORK, label, first).map(|genesis| genesis.contract_id());
        let place = self.tokens.entry((label.to_owned(), *first));
        *place.or_insert_with(|| token().map_or([7; 32], |id| id.to_byte_array()))
    }

    /// An end near the height of the next append, near the maximum term or near the present end.
    fn end(&mut self, old: Option<u32>) -> u32 {
        let next = self.height() + 1;
        match (self.dice.below(20), old) {
            (0..3, _) => next - 1 + self.dice.below(3),
            (3..6, _) => next + self.term - 1 + self.dice.below(3),
            (6, _) => next + 100 + self.dice.below(200),
            (7, _) => u32::MAX,
            (8..11, Some(old)) => old - 1 + self.dice.below(3),
            _ => next + 1 + self.dice.below(30),
        }
    }

    fn sale(&mut self, label: &str) -> Line {
        let mut first = first_coin(self.number << 20 | self.sales.len() as u64);
        match self.dice.below(30) {
            0 => first.first_coin = OutPoint::null(),
            1 => first.first_coin.txid = Txid::all_zeros(),
            2 => first.time = -1,
            _ => {}
        }
        // a token that was sold before can be sold again
        let again = self.dice.one_in(20).then(|| self.sales.iter().find(|(sold, _)| sold == label)).flatten();
        first = again.map_or(first, |(_, first)| *first);
        self.sales.push((label.to_owned(), first));
        Line::Sale { label: label.into(), first, end: self.end(None) }
    }

    fn renewal(&mut self, label: &str, held: Option<Held>) -> Line {
        let first = match held.filter(|_| !self.dice.one_in(10)) {
            Some(held) => held.first,
            None if self.sales.is_empty() => first_coin(0),
            None => self.dice.pick(&self.sales).1,
        };
        let (token, end) = (self.token(label, &first), self.end(held.map(|held| held.end)));
        Line::Renewal { label: label.into(), token, end }
    }

    fn label(&mut self) -> String {
        let one_of = if self.dice.one_in(8) { LABELS.len() } else { GOOD };
        LABELS[self.dice.below(one_of as u32) as usize].to_owned()
    }

    /// An entry with lines of one kind.
    fn entry(&mut self) -> Vec<u8> {
        let count = match self.dice.below(12) {
            0..8 => 1,
            8..11 => 2 + self.dice.below(3),
            _ => 5 + self.dice.below(12),
        };
        let kind = self.dice.below(21);
        let mut line = |_| match kind {
            0..10 => {
                let label = self.label();
                self.sale(&label)
            }
            10..16 if !self.sold.is_empty() => {
                let (label, held) = self.dice.pick(&self.sold);
                self.renewal(&label, Some(held))
            }
            10..16 => {
                let label = self.label();
                self.renewal(&label, None)
            }
            16 | 17 => Line::Key(self.dice.bytes()),
            20 => Line::Zone { label: self.label().into(), root: self.dice.bytes() },
            // both sides of each limit
            _ => Line::Settings {
                term: self.dice.pick(&[10, 11, 12, 30, 55, 80, 109, 110, 111]),
                grace: self.dice.pick(&[3, 4, 5, 8, 12, 25, 26, 27]),
                terms: self.dice.bytes(),
            },
        };
        let lines: Vec<_> = (0..count).map(&mut line).collect();
        let mut entry = write_entry(&lines).expect("lines of one kind");
        match self.dice.below(60) {
            0 => {
                entry.truncate(1 + self.dice.below(entry.len() as u32 - 1) as usize);
                self.counts.add("broken entry");
            }
            1 | 2 => {
                entry.push(self.dice.below(256) as u8);
                self.counts.add("broken entry");
            }
            3 | 4 => {
                entry[0] = self.dice.pick(&[0, 6, 9, 255]);
                self.counts.add("unknown kind");
            }
            5 => {
                entry.truncate(1);
                self.counts.add("entry without a line");
            }
            _ => {
                let kinds = ["sale", "renewal", "key line", "settings line", "zone line"];
                self.counts.add(kinds[usize::from(entry[0]) - 1]);
            }
        }
        entry
    }

    fn entries(&mut self) -> Vec<Vec<u8>> {
        let count = match self.dice.below(12) {
            0..7 => 1,
            7..11 => 2 + self.dice.below(3),
            _ => 5 + self.dice.below(8),
        };
        (0..count).map(|_| self.entry()).collect()
    }

    // The transactions.

    /// Waits until the end or the last grace block of a name, and renews or sells it there.
    fn append_at_a_limit(&mut self) {
        let height = u64::from(self.height());
        let near: Vec<_> = self.sold.iter().filter(|(_, held)| height + 1 < held.last).cloned().collect();
        if near.is_empty() {
            return self.append(self.live, None);
        }
        let (label, held) = self.dice.pick(&near);
        let limit = if self.dice.one_in(3) { held.end } else { held.last as u32 };
        let to = (limit + self.dice.below(4)).saturating_sub(2);
        self.mine_to(to.min(self.height() + 150));
        let line = if self.dice.one_in(2) { self.renewal(&label, Some(held)) } else { self.sale(&label) };
        self.counts.add("line at a limit");
        self.append(self.live, Some(write_entry(&[line]).expect("one line")));
    }

    /// The lock time of the next append, and true if Bitcoin does not enforce it.
    fn lock(&mut self) -> (u32, bool) {
        let height = self.height();
        match self.dice.below(24) {
            0 | 1 => (height - self.dice.below(20), false),
            2 => (0, false),
            // seconds
            3 => (self.dice.pick(&[500_000_000, 1_600_000_000]), false),
            4 | 5 => (self.dice.pick(&[height, height + 30, 499_999_999, 500_000_000]), true),
            _ => (height, false),
        }
    }

    fn append(&mut self, log: ContractId, line: Option<Vec<u8>>) {
        // a link has taken the append right
        if self.log(log).rights.append.is_none() {
            return;
        }
        let mut entries = if line.is_some() && self.dice.one_in(2) { vec![] } else { self.entries() };
        let at = self.dice.below(entries.len() as u32 + 1) as usize;
        entries.splice(at..at, line);
        let (lock, is_final) = self.lock();
        let final_inputs = if is_final { self.dice.pick(&[1, usize::MAX]) } else { 0 };
        let mut form = Form { lock: Some(LockTime::from_consensus(lock)), final_inputs, ..Form::default() };
        if is_final || lock != self.height() {
            self.counts.add("append with another lock time");
        }
        match self.dice.below(60) {
            0 => form.next = Next::Own(0),
            1 => form.next = Next::Coin(self.registrar.coin(ScriptBuf::new())),
            2 => form.to = Some(ScriptBuf::new()),
            _ => {}
        }
        if form.next != Next::Own(1) || form.to.is_some() {
            self.counts.add("append that does not count");
        }
        let own = self.log(log).clone();
        let (mut operation, address) = (own.operation(&Step::Append(&entries)), own.address());
        // behind an append that nobody can read RGB refuses the next one
        let coin = if own.right_coin != own.log_coin && self.dice.one_in(2) { own.log_coin } else { own.right_coin };
        put_next_right(&mut operation, form.next);
        let tx = self.commit(vec![operation], &[coin], &address, &form);
        self.counts.add("append");
        if self.send(&tx) && self.dice.one_in(14) {
            self.counts.add("append that nobody can read");
            self.log_mut(log).bundles.pop();
            let of = if self.dice.one_in(4) { &mut self.hidden } else { &mut self.registrar.others };
            of.push(tx);
            self.recover();
        }
    }

    /// A transaction without an append of the live log spends its last log coin.
    fn pay(&mut self) {
        let own = self.log(self.live);
        let (coin, address, other) = (own.log_coin, own.address(), ScriptBuf::new());
        if !self.registrar.chain.lives(&coin) {
            return;
        }
        let looks_like_an_append = self.dice.one_in(4);
        let to = if looks_like_an_append { &address } else { &other };
        let tx = match self.dice.below(8) {
            0..3 => {
                // the transaction holds an operation of another log
                let can_follow = self.dice.one_in(3);
                let log = self.new_log(self.live, can_follow);
                let log = self.log(log);
                let (operation, coins) = (log.operation(&Step::Move(None)), [log.link_coin, coin]);
                self.counts.add("payment with an operation of another log");
                self.commit(vec![operation], &coins, to, &Form::default())
            }
            3 => {
                self.counts.add("payment of 64 bytes");
                let output = TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from_bytes(vec![0x51; 4]) };
                let input = vec![TxIn { previous_output: coin, ..Default::default() }];
                let tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input, output: vec![output] };
                assert_eq!(tx.base_size(), 64);
                self.registrar.others.push(tx.clone());
                tx
            }
            _ => self.registrar.pay(&[coin], to),
        };
        self.counts.add(if looks_like_an_append { "payment to the log address" } else { "wrong payment" });
        if self.send(&tx) && self.registrar.others.last() == Some(&tx) && self.dice.one_in(6) {
            self.hidden.extend(self.registrar.others.pop());
        }
    }

    /// Moves the link right of the live log.
    fn move_link(&mut self) {
        let to = self.dice.one_in(2).then(|| self.registrar.link_coin());
        let own = self.log(self.live);
        let (id, address, log_coin, link_coin) = (own.id(), own.address(), own.log_coin, own.link_coin);
        let link_address = own.keys.public().link_address();
        let moved = own.operation(&Step::Move(to));
        self.counts.add("move");
        match self.dice.below(6) {
            0 => {
                // beside an append
                let entries = self.entries();
                let append = self.log(id).operation(&Step::Append(&entries));
                let form = Form { lock: Some(self.registrar.lock()), ..Form::default() };
                let operations = if self.dice.one_in(2) { vec![moved, append] } else { vec![append, moved] };
                let tx = self.commit(operations, &[link_coin, log_coin], &address, &form);
                self.send(&tx);
            }
            1 => {
                // it looks like an append
                let tx = self.commit(vec![moved], &[link_coin, log_coin], &address, &Form::default());
                self.send(&tx);
            }
            2 | 3 if to.is_some() => {
                // the link stands in the chain before the move, or without it
                let tx = self.commit(vec![moved], &[link_coin], &link_address, &Form::default());
                let blocks = if self.dice.one_in(3) { 1_000 } else { 1 + self.dice.below(4) };
                self.later.push((self.height() + blocks, tx));
                self.counts.add("move behind its link");
                self.link();
            }
            _ => {
                let tx = self.commit(vec![moved], &[link_coin], &link_address, &Form::default());
                self.send(&tx);
            }
        }
    }

    /// The next log has a link of its own before a link leads to it.
    fn link_in_front(&mut self, log: ContractId) {
        let own = self.log(log).clone();
        if own.rights.append.is_none() || own.right_coin != own.log_coin {
            return;
        }
        let next = self.new_log(log, true);
        let link = own.operation(&Step::Link { next, takes_append_right: true });
        let to = self.log(next).keys.public().link_address();
        let tx = self.commit(vec![link], &[own.link_coin, own.right_coin], &to, &Form::default());
        if self.send(&tx) {
            self.counts.add("link in front of the link before it");
            self.links.push((log, tx.compute_txid(), next));
            // appends behind both links that have more confirmations than the link before them will have
            self.append(next, None);
            self.block();
            let more = self.dice.below(4);
            self.mine_to(self.height() + more);
            self.is_late = true;
        }
    }

    /// A link of the live log, mostly the one that its state asks for.
    fn link(&mut self) {
        if self.dice.one_in(5) {
            // the link then spends an output of a move and one of an append
            let own = self.log(self.live);
            let (moved, coin, to) = (own.operation(&Step::Move(None)), own.link_coin, own.keys.public().link_address());
            let tx = self.commit(vec![moved], &[coin], &to, &Form::default());
            self.counts.add("move in front of a link");
            if !self.send(&tx) {
                return;
            }
        }
        let (behind, own) = (self.behind(), self.log(self.live));
        let has_appends = own.right_coin != self.empty[&own.id()].right_coin;
        let takes = match behind {
            // the first log coin of a genesis is no output of an append
            Behind::Nothing if !has_appends && !self.dice.one_in(4) => Takes::Right,
            Behind::Nothing => self.dice.pick(&[Takes::Right, Takes::Coin, Takes::Nothing]),
            Behind::Unreadable if !self.dice.one_in(6) => Takes::Coin,
            _ => Takes::Nothing,
        };
        // the next log, or the ID of one that ends the list
        let can_follow = !self.dice.one_in(10);
        let next = match self.dice.below(4) {
            0 if !can_follow => ContractId::from_byte_array(self.dice.bytes()),
            1 if !can_follow => self.dice.pick(&self.registrar.logs).id(),
            _ => self.new_log(self.live, can_follow),
        };
        let is_new = self.registrar.logs.last().is_some_and(|log| log.id() == next) && next != self.live;
        if is_new && self.dice.one_in(4) {
            self.counts.add("append in front of the link");
            self.append(next, None);
            if self.dice.one_in(2) {
                self.block();
            }
        }
        if is_new && can_follow && self.dice.one_in(5) {
            self.link_in_front(next);
        }
        if self.behind() != behind || self.log(self.live).rights.link.is_none() {
            return;
        }
        let own = self.log(self.live).clone();
        let (address, mut coins) = (own.address(), vec![own.link_coin]);
        let mut rights = own.rights;
        let mut operations = vec![];
        let mut moved_to = None;
        if self.dice.one_in(8) {
            let coin = self.registrar.link_coin();
            let moved = own.operation(&Step::Move(Some(coin)));
            (rights, moved_to) = (rights.after(&moved), Some(coin));
            operations.push(moved);
            self.counts.add("move and link in one transaction");
        }
        coins.extend(moved_to);
        coins.extend(match takes {
            Takes::Right => Some(own.right_coin),
            Takes::Coin => Some(own.log_coin),
            Takes::Nothing => None,
        });
        let step = Step::Link { next, takes_append_right: takes == Takes::Right };
        operations.push(writer::operation(own.id(), &rights, &step).expect("the log has both rights"));
        let next_log = is_new.then(|| self.log(next).clone());
        let mut to = next_log.as_ref().map_or_else(ScriptBuf::new, OwnLog::address);
        let mut form = Form::default();
        if to == address {
            to = own.keys.public().link_address();
        } else if let Some(next_log) =
            next_log.filter(|log| log.rights.append.is_some() && log.right_coin == log.log_coin && self.dice.one_in(6))
        {
            // the first append of the next log stands in the transaction of the link
            let entries = self.entries();
            operations.push(next_log.operation(&Step::Append(&entries)));
            coins.push(next_log.right_coin);
            form.lock = Some(self.registrar.lock());
            self.counts.add("link and append in one transaction");
        }
        let pays_the_log = self.dice.one_in(12);
        if pays_the_log {
            to = address;
            self.counts.add("link that pays the log address");
        }
        let mut has_effect = match (takes, behind) {
            (Takes::Right, _) => behind == Behind::Nothing,
            (Takes::Coin, _) => has_appends || behind == Behind::Unreadable,
            (Takes::Nothing, _) => behind == Behind::Payment,
        };
        let tx = self.commit(operations, &coins, &to, &form);
        self.counts.add("link");
        let id = tx.compute_txid();
        if !self.send(&tx) {
            return;
        }
        if takes == Takes::Nothing && behind == Behind::Nothing && !self.dice.one_in(3) {
            // the payment that ends the log comes behind the link
            let payment = self.registrar.pay(&[own.log_coin], &ScriptBuf::new());
            self.later.push((self.height() + 1 + self.dice.below(6), payment));
            self.counts.add("payment behind the link");
            has_effect = true;
        }
        if has_effect && !pays_the_log {
            if is_new && can_follow {
                self.links.push((own.id(), id, next));
                self.follow_links();
            } else {
                self.is_over = true;
            }
        }
    }

    // The copies.

    /// More waiting appends than a reader looks at, or nearly so many.
    fn many_waiting(&mut self) -> io::Result<()> {
        if self.is_over || self.behind() != Behind::Nothing {
            return Ok(());
        }
        self.counts.add("registrar with many waiting appends");
        for _ in 0..MAX_WAITING as u32 - 3 + self.dice.below(8) {
            let label = self.label();
            let entry = write_entry(&[self.sale(&label)]).expect("one line");
            let own = self.log(self.live);
            let (address, coin) = (own.address(), own.right_coin);
            let operation = own.operation(&Step::Append(&[entry]));
            let form = Form { lock: Some(self.registrar.lock()), ..Form::default() };
            let tx = self.commit(vec![operation], &[coin], &address, &form);
            self.registrar.send(&tx);
        }
        let (files, chain) = (self.registrar.files(), self.registrar.chain.clone());
        self.read(&files, &chain, self.state, "many waiting appends")?;
        // the reader looks at the first ones only, also if a file ends there
        let mut cut = files.clone();
        for log in &mut cut.logs {
            let mut bundles = log.bundles.to_vec();
            bundles.truncate(bundles.len().saturating_sub(self.dice.below(6) as usize));
            *log = file::assemble(&log.genesis, bundles).expect("a short file");
        }
        self.read(&cut, &chain, self.state, "many waiting appends, file cut")?;
        Ok(())
    }

    /// Block proofs at about so many heights as a reader looks at.
    fn many_heights(&mut self) -> io::Result<()> {
        let Some(tx) = self.strange.last().cloned() else { return Ok(()) };
        self.counts.add("registrar with many heights");
        let base = self.height();
        for _ in 0..4 {
            let mut files = self.registrar.files();
            let count = MAX_HEIGHTS as u32 - 5 + self.dice.below(7);
            // some of the heights can have less than the confirmation depth
            let (state, mut chain) = (self.new_state(), self.registrar.chain.clone());
            chain.mine_to(base + count + self.dice.pick(&[0, 1, 2, 50]));
            files.others.extend((1..=count).map(|n| {
                let block_height = (base + n).try_into().expect("a height");
                Tx::new(tx.clone(), Some(SpvProof { block_height, pos: 0, merkle: Default::default() }))
            }));
            self.read(&files, &chain, state, "many heights")?;
        }
        Ok(())
    }

    /// Some copies of the logs at the present state of the chain, at an older one and at one with more empty blocks.
    fn look(&mut self) -> io::Result<()> {
        let files = self.registrar.files();
        let chain = self.registrar.chain.clone();
        chain.asked();
        let names = self.read(&files, &chain, self.state, "all files")?;
        self.term = names.later.term;
        let label = |label: &Vec<u8>| String::from_utf8(label.clone()).expect("a good label");
        self.sold = names.later.names.iter().map(|(name, held)| (label(name), *held)).collect();
        self.sold.sort_by(|a, b| a.0.cmp(&b.0));
        let mut later = chain.clone();
        let blocks = match self.dice.below(3) {
            0 => 1 + self.dice.below(4),
            _ if self.sold.is_empty() => 1,
            _ => {
                let held = self.dice.pick(&self.sold).1;
                let limit = if self.dice.one_in(2) { held.end } else { held.last as u32 };
                (limit + self.dice.below(3)).saturating_sub(chain.height() + 1).clamp(1, 150)
            }
        };
        later.mine_to(chain.height() + blocks);
        let later = (self.new_state(), later);
        let strange: Vec<_> = self.strange.iter().rev().take(4).collect();
        let strange: Vec<_> =
            strange.into_iter().map(|tx| Tx::new(tx.clone(), chain.proof(&tx.compute_txid()))).collect();
        for _ in 0..1 + self.dice.below(COPIES) {
            let is_old = !self.old.is_empty() && self.dice.one_in(5);
            let mut copy = if is_old { self.dice.pick(&self.old) } else { files.clone() };
            let mut changes = if is_old { vec!["old files"] } else { vec![] };
            for _ in 0..self.dice.pick(&[0, 1, 1, 1, 1, 2, 2, 3]) {
                changes.extend(change(&mut self.dice, &mut copy, &self.old, &strange));
            }
            changes.iter().for_each(|change| self.counts.add(change));
            copy.depth = self.dice.below(9) as u8;
            let (state, mut at) = match self.dice.below(10) {
                0..3 => later.clone(),
                3 | 4 if !self.past.is_empty() => self.dice.pick(&self.past),
                _ => (self.state, chain.clone()),
            };
            at.is_old = self.dice.one_in(60);
            self.read(&copy, &at, state, &changes.join(", "))?;
        }
        self.past.push((self.state, chain));
        let first = self.past.len().saturating_sub(3);
        self.past.drain(..first);
        Ok(())
    }

    /// Reads one copy, compares its holders with those of the other copies, and writes its line.
    fn read(&mut self, files: &Files, chain: &TestChain, state: u64, what: &str) -> io::Result<Names> {
        let taken = Taken::new(files, &mut self.shared);
        let names = taken.read(files, &self.shared, chain);
        self.copies += 1;
        if self.copies.is_multiple_of(16) {
            assert!(taken.copy.logs == files.copy().logs, "a genesis that is checked once gives another copy");
        }
        self.counts.add("copies");
        if taken.copy.depth > self.registrar.rules.smallest_depth {
            self.counts.add("reader with a larger depth");
        }
        let height = chain.height();
        let name = format!("registrar {} copy {} state {state} height {height}: {what}", self.number, self.copies);
        for label in names.now.names.keys() {
            let Says::Held(held) = names.says(label) else { continue };
            if names.now.zones.contains_key(label) {
                self.counts.add("name with a zone");
            }
            let label = String::from_utf8(label.clone()).expect("a good label");
            match self.holders.insert((state, label.clone()), held.first) {
                Some(other) if other != held.first => self.two.push(format!("{name}: {label}")),
                Some(_) => self.counts.add("holders compared"),
                None => {}
            }
        }
        if self.copies.is_multiple_of(4) {
            let label = self.dice.pick(&LABELS);
            let alone = files.read_copy(&taken.copy, Some(label), &Known::default(), chain).expect("the same files");
            let (alone, all) = (alone.says(label.as_bytes()), names.says(label.as_bytes()));
            assert_eq!(alone, all, "{name}: {label:?} read alone, and with all names");
            self.counts.add("name read alone");
        }
        let answers = answers(&names, &LABELS);
        for answer in answers["names"].as_object().expect("the names").values() {
            self.counts.add(answer.as_str().unwrap_or("held"));
        }
        self.count_links(&taken.copy, &names);
        writeln!(self.out, "{}", line(&name, input(files, &taken, &mut self.shared, chain), answers))?;
        Ok(names)
    }

    /// Counts the links of the list by their case, and a link of the last log that has no effect.
    fn count_links(&mut self, copy: &Copy, names: &Names) {
        let mut log = copy.logs.get(&names.root);
        for _ in 0..names.links {
            let Some((own, link)) = log.and_then(|own| Some((own, own.link()?))) else { return };
            let tx = &own.txs()[link.at];
            let looks_like_an_append = |coin: &OutPoint| {
                let all = own.txs().iter().chain(&copy.others).chain(copy.logs.values().flat_map(|log| log.txs()));
                coin.vout == 1 && all.into_iter().any(|other| other.id() == coin.txid && other.pays(own.address()))
            };
            self.counts.add(if link.takes.is_some() {
                "link that keeps the last append"
            } else if own.appends().iter().any(|append| tx.spends(append.coin())) {
                "link that drops a good append"
            } else if tx.inputs().any(|coin| looks_like_an_append(&coin)) {
                "link that drops an unreadable append"
            } else {
                "link behind a payment"
            });
            log = copy.logs.get(&link.next_log);
        }
        if names.log.and_then(|id| copy.logs.get(&id)).is_some_and(|log| log.link().is_some()) {
            self.counts.add("link without effect");
        }
        self.counts.add(if names.log.is_none() { "ended list" } else { "list that goes on" });
    }
}
