//! The reader of a log with each source of the stack. All sources have to give the same answers.
use std::collections::BTreeMap;
use std::time::Duration;

use bitcoin::{Network, OutPoint};
use rgb_names::audit_log::State;
use rgb_names_chain::{Chain, Core, Electrum, Limits, Source, at_newest_block};
use rgb_names_testkit::{NETWORK, RULE_SET};
use rgb_names_verify::logs::{Copy, Known, ReadError, Says, read};
use rgbstd::ContractId;

use crate::proxy::Proxy;
use crate::stack::{Stack, core_at, now};

/// The time for one answer of a source.
pub const TIME: Duration = Duration::from_secs(30);

/// The token that has a name, and the output that had it first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Holder {
    pub token: ContractId,
    pub coin: OutPoint,
    pub is_unspent: bool,
}

/// The answer for one name. A held name has a holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub says: Says,
    pub holder: Option<Holder>,
}

/// Everything that a reader gets from a copy at one newest block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answers {
    pub tip: u32,
    pub names: BTreeMap<String, Answer>,
    /// The states behind the first list and behind the longer one.
    pub states: [State; 2],
    /// The log that goes on, and its last log coin if nothing spends it.
    pub log: Option<ContractId>,
    pub coin: Option<OutPoint>,
    /// The numbers of appends with the confirmation depth and in the chain.
    pub deep: usize,
    pub all: usize,
    pub links: usize,
}

impl Answers {
    /// The answer in words. A held name has the number of its token, which is the random number, and the end.
    pub fn word(&self, name: &str) -> String {
        match self.names[name].says {
            Says::Held(held) => format!("{} until {}", held.first.random_number, held.end),
            says => says.to_string(),
        }
    }
}

/// Reads the logs of a root with a source, once for all names and once for each name of `alone`, as a payer does.
pub fn ask(
    source: &dyn Source,
    now: u64,
    root: ContractId,
    copy: &Copy,
    names: &[&str],
    alone: &[&str],
) -> Result<Answers, ReadError> {
    let (answers, pairs) = at_newest_block(source, now, |chain| {
        let read = |only: Option<&str>| {
            read(NETWORK, root, &RULE_SET, copy, only.map(str::as_bytes), &Known::default(), chain)
        };
        let (all, mut answers, mut pairs) = (read(None)?, BTreeMap::new(), vec![]);
        for name in names {
            let says = all.says(name.as_bytes());
            let mut holder = None;
            if let Says::Held(held) = &says {
                let token = all.token(name.as_bytes(), held).expect("a held name has a token");
                let coin = held.first.first_coin;
                holder = Some(Holder { token, coin, is_unspent: chain.unspent(coin, true)? });
            }
            answers.insert((*name).to_owned(), Answer { says, holder });
        }
        for name in alone {
            pairs.push((all.says(name.as_bytes()), read(Some(name))?.says(name.as_bytes())));
        }
        let answers = Answers {
            tip: all.tip,
            names: answers,
            states: [all.now, all.later],
            log: all.log,
            coin: all.coin,
            deep: all.deep,
            all: all.all,
            links: all.links,
        };
        Ok::<_, ReadError>((answers, pairs))
    })?;
    for (says, alone) in pairs {
        assert_eq!(says, alone, "a read of one name alone");
    }
    Ok(answers)
}

pub struct Readers {
    /// In front of the second node.
    pub node: Proxy,
    /// In front of the Electrum server.
    pub server: Proxy,
    first: Core,
    /// A connection that stays open and keeps its transactions.
    open: Electrum,
}

impl Readers {
    pub fn new(stack: &Stack) -> Self {
        let node = Proxy::core(stack.port(), stack.second().core_url().trim_start_matches("http://"));
        let server = Proxy::electrum(stack.port(), stack.electrs());
        Readers { node, server, first: stack.core(), open: stack.electrum(true) }
    }

    /// The second node through its proxy. `call` is the time for one answer.
    pub fn core(&self, network: Network, call: Duration) -> Core {
        core_at(&format!("http://{}", self.node.address()), network, Limits { call, ..Limits::default() })
    }

    /// A new connection to the Electrum server through its proxy.
    pub fn electrum(&self, call: Duration) -> Electrum {
        let limits = Limits { call, ..Limits::default() };
        let source = Electrum::connect(&self.server.address(), true, Network::Regtest, limits);
        source.expect("the Electrum server answers")
    }

    /// The answers with the first node, the second node, the Electrum server and the open connection to it.
    pub fn each(&self, root: ContractId, copy: &Copy, names: &[&str], alone: &[&str]) -> [Answers; 4] {
        let sources: [&dyn Source; 4] =
            [&self.first, &self.core(Network::Regtest, TIME), &self.electrum(TIME), &self.open];
        let mut reader = 0;
        sources.map(|source| {
            reader += 1;
            ask(source, now(), root, copy, names, alone).unwrap_or_else(|e| panic!("reader {reader}: {e}"))
        })
    }

    /// The answers that every source gives.
    pub fn all(&self, root: ContractId, copy: &Copy, names: &[&str], alone: &[&str]) -> Answers {
        let [first, others @ ..] = self.each(root, copy, names, alone);
        for (n, other) in others.iter().enumerate() {
            assert_eq!(*other, first, "reader {}", n + 2);
        }
        first
    }
}
