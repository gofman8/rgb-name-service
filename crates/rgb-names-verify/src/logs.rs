//! The logs of a root, read with a source of Bitcoin data: root ID, copy and chain in, the state of the names out.
use std::cmp::Reverse;
use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use bitcoin::block::Header;
use bitcoin::{OutPoint, Txid};
use rgb_names::audit_log::{Append, FirstCoin, Id, Link, Log, LogError, OfferKey, Rules, State, Tx, read_entry};
use rgb_names::label::label_ok;
use rgb_names::token::{TokenError, token_genesis};
use rgb_names_chain::SourceError;
use rgb_names_chain::chain::Chain;
use rgb_names_chain::proof::BlockProof;
use rgbstd::containers::Transfer;
use rgbstd::{ChainNet, ContractId, Operation};

pub use rgb_names::audit_log::Held;

/// The waiting appends of a log that a reader looks at, the first ones.
pub const MAX_WAITING: usize = 100;
/// The heights at which a reader looks at the block proofs of a copy.
pub const MAX_HEIGHTS: usize = 1_000;

/// What a reader has. All of it can come from anybody.
#[derive(Clone, Debug, Default)]
pub struct Copy {
    pub logs: HashMap<ContractId, Log>,
    /// Transactions that spent a log coin and that no log shows, with their block proofs.
    pub others: Vec<Tx>,
    /// The confirmation depth that the reader wants. It comes from the reader alone.
    pub depth: u8,
}

impl Copy {
    /// The confirmation depth of the reader, and never less than the root allows.
    pub fn depth(&self, rules: &Rules) -> u8 {
        self.depth.max(rules.smallest_depth)
    }

    /// Takes the file of a log. The first file with an ID counts, and a further one gives nothing.
    pub fn add(&mut self, net: ChainNet, rule_set: &Id, file: &Transfer) -> Result<(), LogError> {
        if !self.logs.contains_key(&file.genesis.contract_id()) {
            let log = Log::read(net, rule_set, file)?;
            self.logs.insert(log.id(), log);
        }
        Ok(())
    }

    /// So many transactions of each log of this root, from the first one on, have the confirmation depth. A log with
    /// such a link that does not count gives none: the copy can lack an operation in front of the link.
    pub(crate) fn settled(&self, root: &Log, chain: &impl Chain) -> Result<HashMap<ContractId, usize>, SourceError> {
        let reader = Reader::new(self, root, chain)?;
        let depth = Some(u32::from(self.depth(root.rules())));
        let settled = |log: &Log| {
            let deep = log.txs().iter().take_while(|tx| reader.confirmed.get(tx.id()) >= depth).count();
            let appends = reader.in_chain(log).count();
            let counts = |link: &Link| link.at >= deep || reader.count(log, link, appends).is_some();
            if log.link().is_none_or(counts) { deep } else { 0 }
        };
        Ok(reader.logs.iter().map(|(id, log)| (*id, settled(log))).collect())
    }
}

/// Why a read gives no state of the names.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    #[error("the copy does not hold a first log of the network and the rule set with the root ID")]
    NoRoot,
    #[error(transparent)]
    Source(#[from] SourceError),
}

/// The root, the label and the three values that make a token.
type Sold = (ContractId, Vec<u8>, FirstCoin);

/// The token IDs that a program has computed.
#[derive(Debug, Default)]
pub struct Known(Mutex<HashMap<Sold, Id>>);

impl Known {
    fn token(&self, net: ChainNet, root: ContractId, label: &[u8], first: &FirstCoin) -> Option<Id> {
        let place = (root, label.to_vec(), *first);
        let mut known = self.0.lock().unwrap_or_else(|lock| lock.into_inner());
        if let Some(id) = known.get(&place) {
            return Some(*id);
        }
        let id = token_id(net, root, label, first).ok()?.to_byte_array();
        known.insert(place, id);
        Some(id)
    }
}

/// The contract ID of the token of a sale.
fn token_id(net: ChainNet, root: ContractId, label: &[u8], first: &FirstCoin) -> Result<ContractId, TokenError> {
    let genesis = token_genesis(&root.to_byte_array(), net, &String::from_utf8_lossy(label), first)?;
    Ok(genesis.contract_id())
}

/// The confirmations of the transactions that stand in the chain. The count stops at the confirmation depth, because
/// no rule asks for more.
struct Confirmed(HashMap<Txid, u32>);

impl Confirmed {
    fn read(txs: &[&Tx], depth: u8, chain: &impl Chain) -> Result<Self, SourceError> {
        let known: HashMap<Txid, &Tx> = txs.iter().map(|tx| (tx.id(), *tx)).collect();
        let proofs = txs.iter().filter_map(|tx| Some((*tx, tx.proof.as_ref()?)));
        let mut proofs: Vec<_> = proofs.filter(|(_, proof)| proof.block_height.get() <= chain.tip()).collect();
        let confirmations = |height: u32| (chain.tip() - height).saturating_add(1).min(depth.into());
        // the most confirmations first, and of these the newest: one good proof covers all appends before it
        proofs.sort_by_key(|(_, proof)| {
            let height = proof.block_height.get();
            (Reverse(confirmations(height)), Reverse(height))
        });
        let mut found = Confirmed(HashMap::new());
        // the header at the last height, and the number of heights
        let (mut header, mut heights): (Option<(u32, Option<Header>)>, _) = (None, 0);
        for (tx, proof) in proofs {
            let (height, confirmations) = (proof.block_height.get(), confirmations(proof.block_height.get()));
            if found.get(tx.id()) >= Some(confirmations) {
                continue;
            }
            if header.is_none_or(|(last, _)| last != height) {
                heights += 1;
                if heights > MAX_HEIGHTS {
                    break;
                }
                header = Some((height, chain.header(height)?));
            }
            if header
                .and_then(|(_, header)| header)
                .is_some_and(|header| BlockProof::from(proof).check(tx.tx(), &header).is_ok())
            {
                found.spread(tx.id(), confirmations, &known);
            }
        }
        Ok(found)
    }

    fn get(&self, tx: Txid) -> Option<u32> {
        self.0.get(&tx).copied()
    }

    /// A transaction gives its confirmations to those whose outputs it spends.
    fn spread(&mut self, start: Txid, confirmations: u32, known: &HashMap<Txid, &Tx>) {
        let mut next = vec![start];
        while let Some(id) = next.pop() {
            let Some(tx) = known.get(&id) else { continue };
            if self.get(id) < Some(confirmations) {
                self.0.insert(id, confirmations);
                next.extend(tx.inputs().map(|input| input.txid));
            }
        }
    }
}

/// The list of a copy.
struct List<'a> {
    /// The appends in the chain, each with the confirmations that count for it.
    appends: Vec<(&'a Append, u32)>,
    /// The appends behind them that do not stand in the chain.
    waiting: &'a [Append],
    /// The log that goes on, and its last log coin. None: the list has ended.
    end: Option<(&'a Log, Option<OutPoint>)>,
    /// The last append counts only while its log coin is unspent.
    is_open: bool,
    links: usize,
    /// So many appends have a link or another transaction of their log behind them that has the confirmation depth.
    settled: usize,
}

struct Reader<'a> {
    logs: HashMap<ContractId, &'a Log>,
    confirmed: Confirmed,
    /// The transactions of the copy that spend an output.
    spenders: HashMap<OutPoint, Vec<&'a Tx>>,
    depth: u8,
}

impl<'a> Reader<'a> {
    fn new(copy: &'a Copy, root: &Log, chain: &impl Chain) -> Result<Self, SourceError> {
        // a log of another network or rule set gives nothing, also no transactions
        let logs = copy
            .logs
            .values()
            .filter(|log| log.network() == root.network() && log.rules().rule_set == root.rules().rule_set);
        let logs: HashMap<_, _> = logs.map(|log| (log.id(), log)).collect();
        let depth = copy.depth(root.rules());
        let txs: Vec<&Tx> = logs.values().flat_map(|log| log.txs()).chain(&copy.others).collect();
        let mut spenders: HashMap<OutPoint, Vec<&Tx>> = HashMap::new();
        for tx in &txs {
            for input in tx.inputs() {
                spenders.entry(input).or_default().push(tx);
            }
        }
        Ok(Reader { confirmed: Confirmed::read(&txs, depth, chain)?, logs, spenders, depth })
    }

    fn spending(&self, coin: OutPoint) -> impl Iterator<Item = &'a Tx> {
        self.spenders.get(&coin).into_iter().flatten().copied()
    }

    /// The appends of a log that stand in the chain, each with its confirmations.
    fn in_chain<'b>(&self, log: &'b Log) -> impl Iterator<Item = (&'b Append, u32)> {
        log.appends().iter().map_while(|append| Some((append, self.confirmed.get(append.tx)?)))
    }

    /// The confirmations that a link gives to the appends behind it, and true if it drops the last append. None: it
    /// does not count. `appends`: so many appends of the log stand in the chain.
    fn count(&self, log: &Log, link: &Link, appends: usize) -> Option<(u32, bool)> {
        let tx = log.txs().get(link.at)?;
        if tx.pays(log.address()) {
            return None;
        }
        let mut confirmations = self.confirmed.get(tx.id())?;
        for moved in log.moves() {
            confirmations = confirmations.min(self.confirmed.get(*moved)?);
        }
        let (right, coin) = log.last(appends);
        // the link keeps the last append
        if link.takes == Some(right) {
            return Some((confirmations, false));
        }
        let coin = coin?;
        if link.takes.is_none() {
            // the link drops the last append
            if appends > 0 && tx.spends(coin) {
                return Some((confirmations, true));
            }
            // the link drops a transaction behind it that looks like an append
            let mut alike = self.spending(coin).filter(|other| other.pays(log.address()));
            if alike.any(|other| tx.spends(OutPoint::new(other.id(), 1))) {
                return Some((confirmations, false));
            }
        }
        // a wrong payment ended the log
        let mut wrong = self.spending(coin).filter(|other| other.id() != tx.id() && !other.pays(log.address()));
        let paid = wrong.find_map(|other| self.confirmed.get(other.id()))?;
        Some((confirmations.min(paid), false))
    }

    fn list(&self, root: &'a Log) -> List<'a> {
        let depth = u32::from(self.depth);
        let mut list = List { appends: vec![], waiting: &[], end: None, is_open: false, links: 0, settled: 0 };
        let (mut log, mut least) = (root, u32::MAX);
        loop {
            let before = list.appends.len();
            for (append, confirmations) in self.in_chain(log) {
                least = least.min(confirmations);
                if least >= depth {
                    list.settled = list.appends.len();
                }
                list.appends.push((append, least));
            }
            let count = list.appends.len() - before;
            let link = log.link().and_then(|link| Some((link, self.count(log, link, count)?)));
            let Some((link, (confirmations, drops))) = link else {
                let (_, coin) = log.last(count);
                let looks_alike = |tx: &Tx| tx.pays(log.address()) && self.confirmed.get(tx.id()).is_some();
                let is_spent = coin.is_some_and(|coin| self.spending(coin).any(looks_alike));
                list.is_open = count > 0 && !is_spent;
                (list.waiting, list.end) = (log.appends().get(count..).unwrap_or_default(), Some((log, coin)));
                return list;
            };
            if drops {
                list.appends.pop();
            }
            list.links += 1;
            least = least.min(confirmations);
            if least >= depth {
                list.settled = list.appends.len();
            }
            let next = self.logs.get(&link.next_log).filter(|next| log.leads_to(next, root));
            // each next log holds the ID of the log before it, so no log comes twice
            match next {
                Some(next) => log = next,
                None => return list,
            }
        }
    }
}

/// What the log says about a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Says {
    /// This token has the name. The history of the token and its output are the next question.
    Held(Held),
    Pending,
    Free,
    Ended,
    NotProven,
    /// The newest block does not count.
    Unknown,
}

impl fmt::Display for Says {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Says::Held(_) => "held",
            Says::Pending => "pending",
            Says::Free => "free",
            Says::Ended => "ended",
            Says::NotProven => "not proven",
            Says::Unknown => "unknown",
        })
    }
}

/// An append behind which the names are as wanted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reached {
    pub append: Txid,
    /// Its height `r`.
    pub height: u32,
    pub is: Place,
}

/// Where an append stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// In the list, with the confirmation depth.
    Deep,
    /// Only in the longer list.
    Later,
    /// It is the last append of the copy. Something spent its log coin, and the copy does not show if a link dropped it.
    Undecided,
}

/// The names of one root at one newest block.
#[derive(Clone, Debug)]
pub struct Names {
    net: ChainNet,
    pub root: ContractId,
    /// The height of the newest block.
    pub tip: u32,
    /// The newest block does not count.
    pub old: bool,
    pub rules: Rules,
    /// The confirmation depth that the reader took.
    pub depth: u8,
    /// The state behind the appends with the confirmation depth.
    pub now: State,
    /// The state behind the longer list.
    pub later: State,
    /// The offer key: the last one of the appends in the chain. It can be no valid key.
    pub key: Id,
    /// Each offer key that the list ever had. The last one is `key`.
    pub keys: Vec<OfferKey>,
    /// The log that goes on. None: the list has ended.
    pub log: Option<ContractId>,
    /// Its last log coin, if nothing spends it.
    pub coin: Option<OutPoint>,
    /// The numbers of appends with the confirmation depth and in the chain, and of links.
    pub deep: usize,
    pub all: usize,
    pub links: usize,
    settled: usize,
    /// The appends of the longer list without the confirmation depth.
    behind: Vec<Txid>,
    /// The last append, if no list has it because something spent its log coin.
    lost: Option<Txid>,
    /// The only name that the read looked at.
    only: Option<Vec<u8>>,
}

/// Reads the logs of a root. `only`: the answer is wanted for this name alone. The read then asks for a log coin only
/// if the answer needs it, and no field but the answer of `says` for this name counts.
pub fn read(
    net: ChainNet,
    root: ContractId,
    rule_set: &Id,
    copy: &Copy,
    only: Option<&[u8]>,
    known: &Known,
    chain: &impl Chain,
) -> Result<Names, ReadError> {
    let first = copy.logs.get(&root).ok_or(ReadError::NoRoot)?;
    if first.id() != root || first.network() != net || first.rules().rule_set != *rule_set || !first.is_first() {
        return Err(ReadError::NoRoot);
    }
    let rules = *first.rules();
    let depth = copy.depth(&rules);
    let mut list = Reader::new(copy, first, chain)?.list(first);

    let token = |label: &[u8], first: &FirstCoin| known.token(net, root, label, first);
    let apply = |state: &mut State, append: &Append| state.apply(append, &rules, only, &token);
    let deep_state = |appends: &[(&Append, u32)]| {
        let mut state = State::new(&rules);
        let deep = appends.iter().take_while(|(_, confirmations)| *confirmations >= depth.into());
        deep.for_each(|(append, _)| apply(&mut state, append));
        state
    };

    // a held name whose newest line stands in an older append needs no log coin
    let held_without_a_coin = only.is_some_and(|name| {
        let undecided = list.appends.last().filter(|_| list.is_open);
        !undecided.is_some_and(|(append, _)| has_line_of(append, name))
            && deep_state(&list.appends).names.get(name).is_some_and(|held| held.end >= chain.tip())
    });
    let unspent = |coin: OutPoint, waiting| {
        let known = list.end.and_then(|(log, _)| log.txs().iter().rfind(|tx| tx.id() == coin.txid));
        known.iter().for_each(|tx| chain.keep(tx.tx()));
        chain.unspent(coin, waiting)
    };
    let (mut lost, mut coin, mut waiting) = (None, None, 0);
    if !held_without_a_coin {
        let last = list.end.and_then(|(_, coin)| coin);
        if list.is_open && !last.map_or(Ok(false), |last| unspent(last, false))? {
            lost = list.appends.pop();
        }
        for (n, append) in list.waiting.iter().take(MAX_WAITING).enumerate().rev() {
            if unspent(append.coin(), true)? {
                (coin, waiting) = (Some(append.coin()), n + 1);
                break;
            }
        }
        if let (0, None, Some(last)) = (waiting, lost, last) {
            coin = unspent(last, true)?.then_some(last);
        }
    }

    let now = deep_state(&list.appends);
    let mut state = now.clone();
    let mut behind = vec![];
    let mut go_on = |state: &mut State, append: &Append| {
        apply(state, append);
        behind.push(append.tx);
    };
    list.appends.iter().skip(now.appends).for_each(|(append, _)| go_on(&mut state, append));
    let keys = state.keys.clone();
    if waiting > 0 {
        lost.iter().for_each(|(append, _)| go_on(&mut state, append));
        list.waiting.iter().take(waiting).for_each(|append| go_on(&mut state, append));
    }
    Ok(Names {
        net,
        root,
        tip: chain.tip(),
        old: chain.old(),
        rules,
        depth,
        deep: now.appends,
        now,
        later: state,
        key: keys.last().map_or(rules.offer_key.serialize(), |offer| offer.key),
        keys,
        log: list.end.map(|(log, _)| log.id()),
        coin,
        all: list.appends.len(),
        links: list.links,
        settled: list.settled,
        behind,
        lost: lost.filter(|_| waiting == 0).map(|(append, _)| append.tx),
        only: only.map(<[u8]>::to_vec),
    })
}

/// The append holds a sale or a renewal of this name, with or without an effect.
fn has_line_of(append: &Append, name: &[u8]) -> bool {
    let mut lines = append.entries.iter().filter_map(|entry| read_entry(entry)).flatten();
    lines.any(|line| line.label() == Some(name))
}

impl Names {
    /// The answer for a label. A read of another name alone proves nothing about it.
    pub fn says(&self, label: &[u8]) -> Says {
        if self.old {
            return Says::Unknown;
        }
        if self.only.as_ref().is_some_and(|only| only != label) {
            return Says::NotProven;
        }
        let next = u64::from(self.tip) + 1;
        let runs = |state: &State| state.names.get(label).filter(|held| held.end >= self.tip).copied();
        if let Some(held) = runs(&self.now) {
            return Says::Held(held);
        }
        if runs(&self.later).is_some() {
            return Says::Pending;
        }
        let is_label = label_ok(label, self.rules.smallest_label, self.rules.largest_label);
        match (self.coin, self.now.is_free(label, next), self.later.is_free(label, next)) {
            (Some(_), true, true) if is_label => Says::Free,
            (Some(_), false, false) => Says::Ended,
            _ => Says::NotProven,
        }
    }

    /// The contract ID of the token that has the name.
    pub fn token(&self, label: &[u8], held: &Held) -> Result<ContractId, TokenError> {
        token_id(self.net, self.root, label, &held.first)
    }

    /// The first append of the list behind which the names are right. `is_right` gets the names behind an append and its
    /// transaction. The copy and the chain are those of this read.
    pub fn first_append(
        &self,
        copy: &Copy,
        chain: &impl Chain,
        is_right: impl Fn(&State, Txid) -> bool,
    ) -> Result<Option<Reached>, ReadError> {
        let first = copy.logs.get(&self.root).ok_or(ReadError::NoRoot)?;
        let (list, known) = (Reader::new(copy, first, chain)?.list(first), Known::default());
        let token = |label: &[u8], first: &FirstCoin| known.token(self.net, self.root, label, first);
        let all = || list.appends.iter().map(|(append, _)| *append).chain(list.waiting);
        let later = |append: &&Append| self.behind.contains(&append.tx) || self.lost == Some(append.tx);
        let mut state = State::new(&self.rules);
        for append in all().take(self.deep).chain(all().skip(self.deep).filter(later)) {
            state.apply(append, &self.rules, None, &token);
            if is_right(&state, append.tx) {
                let is = match state.appends <= self.deep {
                    true => Place::Deep,
                    false if self.lost == Some(append.tx) => Place::Undecided,
                    false => Place::Later,
                };
                return Ok(Some(Reached { append: append.tx, height: state.height, is }));
            }
        }
        Ok(None)
    }

    /// No link can take back the term that `now` gives this name: another append or a link stands behind its newest
    /// line with the confirmation depth.
    pub fn is_final(&self, label: &[u8]) -> bool {
        self.now.names.get(label).is_some_and(|held| held.append < self.settled)
    }
}
