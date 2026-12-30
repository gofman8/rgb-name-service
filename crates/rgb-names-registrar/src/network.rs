//! Finds where the operations of the journal stand: in the chain, in the network, or nowhere, and who else spent a coin
//! of the log. It keeps the files of the logs as they stand there.
use std::collections::{BTreeSet, HashMap};

use bitcoin::{Amount, OutPoint, Transaction, Txid};
use rgb_names::audit_log::schema::{APPEND, LINK, MOVE};
use rgb_names::audit_log::{Append, LogError, Tx};
use rgb_names::clock::now;
use rgb_names::spec::RULE_SET;
use rgb_names_chain::{Core, Source, SourceError, at_newest_block};
use rgb_names_resolver::logs::id_text;
use rgb_names_verify::log_files::{LogFiles, LogFilesError};
use rgb_names_verify::logs::{Known, Names, ReadError, read};
use rgbstd::{ChainNet, ContractId, TransitionType};

use crate::journal::{Built, Entry, Journal, JournalError, OwnLog, Place, height};
use crate::node;

/// How often a look starts again because a new block came.
const LOOKS: usize = 5;
/// A look asks again for each block of the journal that is less deep than this.
const RECHECKED: u32 = 100;

#[derive(Debug, thiserror::Error)]
pub enum NetworkError {
    #[error(transparent)]
    Source(#[from] SourceError),
    #[error(transparent)]
    Journal(#[from] JournalError),
    #[error(transparent)]
    Files(#[from] LogFilesError),
    #[error(transparent)]
    Log(#[from] LogError),
    #[error(transparent)]
    Read(#[from] ReadError),
    #[error("the journal does not hold the log {0}")]
    NoLog(String),
    #[error("the node knows neither the coin {0} nor a transaction that spends it")]
    NoCoin(OutPoint),
    #[error("the newest block of the node does not count")]
    OldTip,
}

/// What somebody else did with a coin of the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// This transaction spends the last log coin and has no block yet.
    Waiting { tx: Txid, coin: OutPoint },
    /// A payment to another address spent the last log coin.
    Payment { tx: Txid },
    /// A transaction that looks like an append spent the last log coin, and nobody can read it.
    Unreadable { tx: Txid },
    /// Two such transactions stand in the chain, the second one at this height.
    TwoUnknown { first: Txid, second: Txid, height: u32 },
    /// This transaction spends the link coin. None: it has no block yet.
    LinkCoin { tx: Txid, height: Option<u32> },
}

impl Trouble {
    /// The height of the block that ends the log for good.
    pub fn end(&self) -> Option<u32> {
        match self {
            Trouble::TwoUnknown { height, .. } => Some(*height),
            Trouble::LinkCoin { height, .. } => *height,
            _ => None,
        }
    }
}

impl std::fmt::Display for Trouble {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Trouble::Waiting { tx, coin } => {
                write!(
                    f,
                    "the unconfirmed transaction {tx}, which this program did not make, spends the log coin {coin}"
                )
            }
            Trouble::Payment { tx } => write!(f, "the payment {tx}, which is no append, spent the last log coin"),
            Trouble::Unreadable { tx } => {
                write!(f, "the transaction {tx} looks like an append, and nobody can read it")
            }
            Trouble::TwoUnknown { first, second, .. } => {
                write!(f, "two unknown transactions stand in the chain behind the last append: {first} and {second}")
            }
            Trouble::LinkCoin { tx, height: None } => {
                write!(f, "the unconfirmed transaction {tx}, which this program did not make, spends the link coin")
            }
            Trouble::LinkCoin { tx, .. } => {
                write!(f, "the transaction {tx}, which this program did not make, spent the link coin")
            }
        }
    }
}

/// Where the last log ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// The last log coin exists, and nothing spends it.
    Open {
        coin: OutPoint,
        value: Amount,
    },
    /// This link of the registrar waits for its first block.
    Link(Txid),
    Trouble(Trouble),
}

/// The logs at one newest block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    /// The height of the newest block.
    pub tip: u32,
    /// The log that goes on.
    pub log: ContractId,
    /// Its newest append in the network. None: it has none.
    pub last: Option<Txid>,
    pub end: End,
    /// The coin of the newest link right.
    pub link_coin: OutPoint,
    /// A link or a move that the offline keys signed and that is not in the network.
    pub lost: Option<Txid>,
    /// Output 1 of the link that leads to this log.
    pub money: Option<OutPoint>,
}

/// A block at this height has the confirmation depth.
pub fn is_deep(names: &Names, height: u32) -> bool {
    names.tip.saturating_add(1) >= height.saturating_add(names.depth.into())
}

/// Where an operation stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stand {
    Chain,
    Waits,
    Nowhere,
}

/// What can still become of an append that does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    /// It waits for a block, or a reorganization can bring it back.
    Open,
    /// Anybody can still send it, this transaction first.
    Missing(Txid),
    /// It never counts: another transaction with the confirmation depth took its coin, or nobody has signed it.
    Gone,
}

/// The journal, the node, and the files of the logs.
pub struct Network {
    pub journal: Journal,
    pub files: LogFiles,
    pub node: Core,
    network: ChainNet,
    root: ContractId,
    known: Known,
}

impl Network {
    pub fn new(journal: Journal, node: Core, network: ChainNet, root: ContractId, depth: u8) -> Self {
        let files = LogFiles::new(network, RULE_SET, root, depth);
        Network { journal, files, node, network, root, known: Known::default() }
    }

    pub fn log(&self, id: ContractId) -> Result<&OwnLog, NetworkError> {
        self.journal.log(id).ok_or_else(|| NetworkError::NoLog(id_text(id)))
    }

    /// Reads where everything stands, and the names there.
    pub fn look(&mut self) -> Result<(View, Names), NetworkError> {
        for _ in 0..LOOKS {
            self.journal.refresh()?;
            let view = self.view()?;
            let copy = self.files.copy();
            let names = at_newest_block(&self.node, now(), |chain| {
                read(self.network, self.root, &RULE_SET, copy, None, &self.known, chain)
            })?;
            if names.old {
                return Err(NetworkError::OldTip);
            }
            if names.tip == view.tip {
                return Ok((view, names));
            }
        }
        Err(SourceError::NewBlocks.into())
    }

    fn view(&mut self) -> Result<View, NetworkError> {
        // a node that still loads blocks does not have the blocks of the journal
        let tip = u32::try_from(self.node.tip(now())?.height).unwrap_or(u32::MAX);
        self.drop_old_places(tip)?;
        let (mut log, mut money) = (self.root, None);
        // each log has another ID, so the links end
        loop {
            let (link, lost) = self.newest(log, LINK, tip)?;
            let Some((link, stand)) = link else { return self.open_log(tip, log, lost, money) };
            let last = self.journal.operation(&link).and_then(|link| link.behind);
            self.keep(log, last, Some(link), stand)?;
            let link_coin = OutPoint::new(link, 1);
            if stand == Stand::Waits {
                return Ok(View { tip, log, last, end: End::Link(link), link_coin, lost: None, money });
            }
            let next = self.files.log(log).and_then(|log| log.link()).map(|link| link.next_log);
            (log, money) = (self.log(next.unwrap_or(log))?.id(), Some(link_coin));
        }
    }

    /// The log without a link in the network.
    fn open_log(
        &mut self,
        tip: u32,
        log: ContractId,
        lost_link: Option<Txid>,
        money: Option<OutPoint>,
    ) -> Result<View, NetworkError> {
        let (moved, lost_move) = self.newest(log, MOVE, tip)?;
        let moved = moved.map(|(moved, _)| moved);
        let own = self.log(log)?;
        let [(first, _), (first_link, _)] = own.coins.clone();
        let link_coin = moved.map_or(first_link, |moved| OutPoint::new(moved, 1));
        let last = self.last_append(log, first)?;
        let (last, end) = match last {
            Some((last, coin, value)) => (last, End::Open { coin, value }),
            None => {
                let (last, trouble) = self.trouble(log, tip)?;
                (last, End::Trouble(trouble))
            }
        };
        let foreign = self.foreign_link(log, link_coin, tip)?;
        self.keep(log, last, moved, Stand::Waits)?;
        // one that spends another coin than the link coin can never come again
        let can_come = |tx: &Txid| self.journal.operation(tx).is_some_and(|built| built.first_input() == link_coin);
        let lost = [lost_link, lost_move].into_iter().flatten().find(can_come);
        let end = foreign.map_or(end, End::Trouble);
        Ok(View { tip, log, last, end, link_coin, lost, money })
    }

    /// Forgets the blocks that a reorganization took away, and everything above them. The journal keeps this, so it
    /// also holds after the next start.
    fn drop_old_places(&mut self, tip: u32) -> Result<(), NetworkError> {
        let others = self.journal.others.iter().map(|(tx, block)| (height(tx), *block));
        let blocks = self.journal.places.values().map(|place| (place.height(), place.block)).chain(others);
        let blocks: BTreeSet<_> = blocks.collect();
        let mut lost = None;
        for (height, block) in blocks.iter().rev() {
            if !self.is_active(*height, block)? {
                lost = Some(*height);
            } else if height.saturating_add(RECHECKED) <= tip {
                break;
            }
        }
        lost.map_or(Ok(()), |from| Ok(self.journal.add(Entry::Gone { from })?))
    }

    fn is_active(&self, height: u32, block: &bitcoin::BlockHash) -> Result<bool, SourceError> {
        match self.node.block_hash(height.into()) {
            // the chain is shorter now
            Err(SourceError::Refused { .. }) => Ok(false),
            found => Ok(found? == *block),
        }
    }

    /// Where a link or a move of the journal stands.
    fn stand(&mut self, tx: Txid, coin: OutPoint, from: u32, tip: u32) -> Result<Stand, NetworkError> {
        let is_placed = self.journal.places.contains_key(&tx);
        if is_placed || node::coin(&self.node, OutPoint::new(tx, 1), false)?.is_some() {
            return Ok(Stand::Chain);
        }
        if node::entry(&self.node, tx)?.is_some() {
            return Ok(Stand::Waits);
        }
        if !self.is_spent_in_chain(coin)? {
            return Ok(Stand::Nowhere);
        }
        // its own output 1 can be spent too
        match self.spender(coin, from, tip) {
            Ok((spender, _)) if spender.compute_txid() == tx => Ok(Stand::Chain),
            Ok(_) | Err(NetworkError::NoCoin(_)) => Ok(Stand::Nowhere),
            Err(e) => Err(e),
        }
    }

    /// No block of the chain leaves the coin unspent, and its transaction does not wait.
    fn is_spent_in_chain(&self, coin: OutPoint) -> Result<bool, NetworkError> {
        Ok(node::coin(&self.node, coin, false)?.is_none() && node::entry(&self.node, coin.txid)?.is_none())
    }

    /// The newest operation of this kind in the network, and the newest one of all if it is not there.
    #[expect(clippy::type_complexity)]
    fn newest(
        &mut self,
        log: ContractId,
        kind: TransitionType,
        tip: u32,
    ) -> Result<(Option<(Txid, Stand)>, Option<Txid>), NetworkError> {
        let kinds = [kind];
        let all = self.journal.newest(log, &kinds).map(|built| (built.id(), built.first_input(), built.height));
        let all: Vec<_> = all.collect();
        for (tx, coin, from) in &all {
            let stand = self.stand(*tx, *coin, *from, tip)?;
            if stand != Stand::Nowhere {
                return Ok((Some((*tx, stand)), all.first().map(|first| first.0).filter(|first| first != tx)));
            }
        }
        Ok((None, all.first().map(|first| first.0)))
    }

    /// The newest append whose log coin nothing spends, or the first log coin. None: something spends each of them.
    fn last_append(
        &self,
        log: ContractId,
        first: OutPoint,
    ) -> Result<Option<(Option<Txid>, OutPoint, Amount)>, NetworkError> {
        for built in self.journal.newest(log, &[APPEND]) {
            if let Some(coin) = node::coin(&self.node, built.coin(), true)? {
                return Ok(Some((Some(built.id()), built.coin(), coin.output.value)));
            }
            // every coin before an append in the chain is spent
            if self.journal.places.contains_key(&built.id()) {
                return Ok(None);
            }
        }
        Ok(node::coin(&self.node, first, true)?.map(|coin| (None, first, coin.output.value)))
    }

    /// Follows the log coin from the newest append in the chain to the transaction of somebody else. Gives also the
    /// last append of the registrar.
    fn trouble(&mut self, log: ContractId, tip: u32) -> Result<(Option<Txid>, Trouble), NetworkError> {
        let own = self.log(log)?;
        let address = own.keys.log_address();
        let placed = self.journal.newest(log, &[APPEND]).find(|built| self.journal.places.contains_key(&built.id()));
        let mut last = placed.map(Built::id);
        let mut coin = last.map_or(own.coins[0].0, |last| OutPoint::new(last, 1));
        let mut from = last.and_then(|last| self.journal.places.get(&last)).map_or(own.height, Place::height);
        loop {
            let (tx, height) = if self.is_spent_in_chain(coin)? {
                let (tx, height) = self.spender(coin, from, tip)?;
                (tx.compute_txid(), Some((tx, height)))
            } else {
                (self.node.spender(&coin)?.ok_or(NetworkError::NoCoin(coin))?, None)
            };
            if self.journal.operation(&tx).is_some() {
                (last, coin) = (Some(tx), OutPoint::new(tx, 1));
                from = height.map_or(from, |(_, height)| height);
                continue;
            }
            let Some((found, height)) = height else { return Ok((last, Trouble::Waiting { tx, coin })) };
            if found.output.get(1).is_none_or(|output| output.script_pubkey != address) {
                return Ok((last, Trouble::Payment { tx }));
            }
            let next = OutPoint::new(tx, 1);
            if !self.is_spent_in_chain(next)? {
                return Ok((last, Trouble::Unreadable { tx }));
            }
            let (second, height) = self.spender(next, height, tip)?;
            let trouble = Trouble::TwoUnknown { first: tx, second: second.compute_txid(), height };
            return Ok((last, trouble));
        }
    }

    /// Somebody else spends the link coin.
    fn foreign_link(&mut self, log: ContractId, coin: OutPoint, tip: u32) -> Result<Option<Trouble>, NetworkError> {
        if node::coin(&self.node, coin, true)?.is_some() {
            return Ok(None);
        }
        if !self.is_spent_in_chain(coin)? {
            let tx = self.node.spender(&coin)?.ok_or(NetworkError::NoCoin(coin))?;
            return Ok(Some(Trouble::LinkCoin { tx, height: None }));
        }
        let from = match self.journal.operation(&coin.txid) {
            Some(moved) => moved.height,
            None => self.log(log)?.height,
        };
        let (tx, height) = self.spender(coin, from, tip)?;
        Ok(Some(Trouble::LinkCoin { tx: tx.compute_txid(), height: Some(height) }))
    }

    /// The transaction in the blocks that spends the coin, with its height. The journal keeps it, so the next look does
    /// not search for it again.
    fn spender(&mut self, coin: OutPoint, from: u32, to: u32) -> Result<(Transaction, u32), NetworkError> {
        if let Some((built, place)) = self.journal.placed_spender(coin) {
            return Ok((built.tx().clone(), place.height()));
        }
        let known = self.journal.others.iter().find(|(tx, _)| tx.spends(coin));
        if let Some((tx, proof)) = known.and_then(|(tx, _)| Some((tx.tx().clone(), tx.proof.as_ref()?))) {
            return Ok((tx, proof.block_height.get()));
        }
        for height in from..=to {
            let (hash, block) = node::block(&self.node, height)?;
            let spends = |tx: &Transaction| tx.input.iter().any(|input| input.previous_output == coin);
            let Some(position) = block.txdata.iter().position(spends) else { continue };
            let tx = block.txdata[position].clone();
            let place = node::place(hash, &block, height, position).ok_or(SourceError::NewBlocks)?;
            if self.journal.operation(&tx.compute_txid()).is_some() {
                self.journal.add(Entry::Place { tx: tx.compute_txid(), place })?;
            } else {
                self.journal.add_other(&Tx::new(tx.clone(), Some(place.proof)), place.block)?;
            }
            return Ok((tx, height));
        }
        Err(NetworkError::NoCoin(coin))
    }

    /// Brings the file of a log to these operations: the appends up to `last`, and the link or the newest move.
    /// `stand` is the place of the link.
    fn keep(
        &mut self,
        log: ContractId,
        last: Option<Txid>,
        other: Option<Txid>,
        stand: Stand,
    ) -> Result<(), NetworkError> {
        let mut path = [self.journal.line(last), self.journal.line(other)].concat();
        path.sort_by_key(|tx| self.journal.order(tx));
        self.find_places(&path, stand != Stand::Waits)?;
        self.write_file(log, &path)
    }

    /// Finds the blocks of the operations that have one and writes them into the journal.
    fn find_places(&mut self, path: &[Txid], is_closed: bool) -> Result<(), NetworkError> {
        let open = path.iter().filter(|tx| !self.journal.places.contains_key(*tx));
        let open: Vec<Built> = open.filter_map(|tx| self.journal.operation(tx)).cloned().collect();
        let mut wanted: HashMap<Txid, u32> = HashMap::new();
        for kinds in [&[APPEND][..], &[LINK, MOVE]] {
            let is_wanted = |built: &&Built| built.kind().is_some_and(|kind| kinds.contains(&kind));
            let line: Vec<_> = open.iter().filter(is_wanted).collect();
            // everything in front of a link with a block has one, and else everything in front of a coin in the chain
            let mut count = line.len();
            while !is_closed
                && let Some(built) = count.checked_sub(1).and_then(|n| line.get(n))
                && node::coin(&self.node, built.coin(), false)?.is_none()
            {
                count -= 1;
            }
            wanted.extend(line.iter().take(count).map(|built| (built.id(), built.height)));
        }
        let Some(from) = wanted.values().min() else { return Ok(()) };
        let mut height = *from;
        while !wanted.is_empty() {
            height += 1;
            let (hash, block) = node::block(&self.node, height)?;
            for (position, tx) in block.txdata.iter().enumerate() {
                let tx = tx.compute_txid();
                if wanted.remove(&tx).is_some() {
                    let place = node::place(hash, &block, height, position).ok_or(SourceError::NewBlocks)?;
                    self.journal.add(Entry::Place { tx, place })?;
                }
            }
        }
        Ok(())
    }

    /// Makes the file of a log hold exactly these operations of the journal, with their block proofs.
    pub fn write_file(&mut self, log: ContractId, path: &[Txid]) -> Result<(), NetworkError> {
        let genesis = self.log(log)?.genesis.clone();
        self.files.add_log(&genesis)?;
        let bundles = self.files.file(log).map(|file| &file.bundles[..]).unwrap_or_default();
        let same = |(bundle, tx): (&rgbstd::containers::WitnessBundle, &Txid)| {
            self.journal.operation(tx).is_some_and(|built| *built.tx() == bundle.tx)
        };
        let count = bundles.iter().zip(path).take_while(|pair| same(*pair)).count();
        self.files.cut(log, count);
        for tx in path.iter().skip(count) {
            if let Some(built) = self.journal.operation(tx) {
                self.files.add(log, &built.witness)?;
            }
        }
        for (at, tx) in path.iter().enumerate() {
            let proof = self.journal.places.get(tx).map(|place| place.proof.clone());
            let old = self.files.log(log).and_then(|log| log.txs().get(at)).and_then(|tx| tx.proof.as_ref());
            if old != proof.as_ref() {
                self.files.prove(log, at, proof);
            }
        }
        let old: Vec<_> = self.files.copy().others.iter().map(Tx::id).collect();
        old.into_iter().for_each(|other| self.files.remove_other(other));
        self.journal.others.iter().try_for_each(|(other, _)| self.files.add_other(other.clone()))?;
        // the next log belongs to the link that names it
        let next = self.files.log(log).and_then(|log| log.link()).map(|link| link.next_log);
        if let Some(next) = next {
            let genesis = self.log(next)?.genesis.clone();
            self.files.add_log(&genesis)?;
        }
        Ok(())
    }

    /// Puts a link or a move of the journal at the end of the file of its log. A link stands behind the append that it
    /// keeps or drops, and no later one.
    pub fn put_last(&mut self, built: &Built) -> Result<(), NetworkError> {
        let (log, tx) = (built.log(), built.id());
        let mut path = if built.kind() == Some(LINK) {
            [self.journal.line(built.behind), self.journal.line(Some(tx))].concat()
        } else {
            self.path(log)
        };
        path.retain(|other| *other != tx);
        path.sort_by_key(|tx| self.journal.order(tx));
        path.push(tx);
        self.write_file(log, &path)
    }

    /// The appends of all logs in the order of the list, without those that a link drops.
    pub fn appends(&self) -> Vec<&Append> {
        let mut found: Vec<&Append> = vec![];
        for log in self.files.chain().into_iter().filter_map(|log| self.files.log(log)) {
            found.extend(log.appends());
            // the link drops the append whose log coin it spends without the append right
            let link = log.txs().last().filter(|_| log.link().is_some_and(|link| link.takes.is_none()));
            found.pop_if(|last| link.is_some_and(|link| link.spends(last.coin())));
        }
        found
    }

    /// What can still become of an append that the list does not count.
    pub fn fate(&mut self, tx: Txid, names: &Names) -> Result<Fate, NetworkError> {
        if node::entry(&self.node, tx)?.is_some() {
            return Ok(Fate::Open);
        }
        let mut missing = None;
        for tx in self.journal.line(Some(tx)) {
            if !self.journal.places.contains_key(&tx) && node::entry(&self.node, tx)?.is_none() {
                missing = self.journal.operation(&tx).map(|built| (built.first_input(), tx));
                break;
            }
        }
        // the first missing one lost its coin, or the append stands in the chain and lost the log coin behind it
        let (coin, first) = missing.unwrap_or((OutPoint::new(tx, 1), tx));
        if !self.is_spent_in_chain(coin)? {
            let is_signed = self.journal.operation(&tx).is_some_and(Built::is_signed);
            return Ok(if is_signed { Fate::Missing(first) } else { Fate::Gone });
        }
        let log = self.journal.operation(&tx).and_then(|built| self.journal.log(built.log()));
        let start = log.map_or(0, |log| log.height);
        let from = self.journal.places.get(&coin.txid).map_or(start, Place::height);
        let (_, height) = self.spender(coin, from, names.tip)?;
        Ok(if is_deep(names, height) { Fate::Gone } else { Fate::Open })
    }

    /// An append with a payment and without a block that can end a link on this log coin. Behind the last append `last`
    /// its payer can still take the money back. And one that gave way on the coin is good again as soon as its payer
    /// frees its coins.
    pub fn open_payment(&self, last: Option<Txid>, coin: OutPoint) -> Result<Option<Txid>, NetworkError> {
        let is_open = |built: &&Built| built.holds_payment() && !self.journal.places.contains_key(&built.id());
        let line = self.journal.line(last);
        if let Some(built) = line.iter().filter_map(|tx| self.journal.operation(tx)).find(is_open) {
            return Ok(Some(built.id()));
        }
        let on_coin = |built: &&Built| built.first_input() == coin && built.is_signed();
        for built in self.journal.operations.iter().filter(on_coin).filter(is_open) {
            if self.has_its_coins(built)? {
                return Ok(Some(built.id()));
            }
        }
        Ok(None)
    }

    /// No block has spent a coin of the payer of this append.
    fn has_its_coins(&self, built: &Built) -> Result<bool, NetworkError> {
        for input in built.tx().input.iter().skip(1) {
            if self.is_spent_in_chain(input.previous_output)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The operations of the file of a log.
    pub fn path(&self, log: ContractId) -> Vec<Txid> {
        let txs = self.files.log(log).map(|log| log.txs()).unwrap_or_default();
        txs.iter().map(Tx::id).collect()
    }
}

#[cfg(test)]
mod tests {
    use rgb_names_testkit::bitcoin_core::TestCore;

    use super::*;
    use crate::settings::connect;

    /// A node that loads its blocks lacks the last ones of the journal, and no reorganization took them away.
    #[test]
    fn a_node_that_loads_blocks() {
        let (folder, core) = (tempfile::tempdir().unwrap(), TestCore::new(9));
        let mut journal = Journal::open(folder.path(), None).unwrap();
        let block = core.block(9);
        let (tx, place) = (block.txdata[0].compute_txid(), node::place(block.block_hash(), &block, 9, 0).unwrap());
        journal.add(Entry::Place { tx, place: place.clone() }).unwrap();
        core.remove(8);
        core.load_blocks("signet");
        let node = connect(&core.url, "user:word", bitcoin::Network::Signet).unwrap();
        let mut network = Network::new(journal, node, ChainNet::BitcoinSignet, ContractId::from([1; 32]), 1);
        let found = network.look().unwrap_err();
        assert!(matches!(found, NetworkError::Source(SourceError::InitialDownload)), "{found}");
        assert_eq!(network.journal.places.get(&tx), Some(&place));
    }
}
