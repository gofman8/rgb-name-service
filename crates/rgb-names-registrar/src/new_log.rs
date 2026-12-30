//! Makes a log from one payment to its two addresses. The same input gives the same genesis on every computer.
use std::collections::BTreeSet;

use bitcoin::{Address, Amount, OutPoint, ScriptBuf, Txid};
use rgb_names::audit_log::writer::{self, WriteError};
use rgb_names::audit_log::{LogKeys, Rules};
use rgb_names::root::{ChainNet, bitcoin_network};
use rgb_names_chain::{OutputState, Source, SourceError, Tip, Unspent, at_one_tip};
use rgbstd::{ContractId, Genesis};

/// The first outputs of the payment, among which the coins have to stand.
const OUTPUTS: u32 = 100;

/// One of the two coins of a new log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coin {
    Log,
    Link,
}

impl std::fmt::Display for Coin {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(if *self == Coin::Log { "log" } else { "link" })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NewLogError {
    #[error("one key stands twice among the six keys")]
    SameKey,
    #[error("no address belongs to this network")]
    Network,
    #[error("the payment has no unspent output at the {0} address in a block")]
    NoCoin(Coin),
    #[error("the payment has more than one output at the {0} address")]
    TwoCoins(Coin),
    #[error("the {coin} coin has {found} confirmations, and the rules field asks for {needed}")]
    Young { coin: Coin, found: u64, needed: u8 },
    #[error("the node does not show the block of the payment")]
    NoBlock,
    #[error("the link coin holds {link}, less than the log coin with {log}")]
    SmallLinkCoin { link: Amount, log: Amount },
    #[error(transparent)]
    Source(#[from] SourceError),
    #[error(transparent)]
    Write(#[from] WriteError),
}

/// Refuses six keys with a repeated one: with it one person could sign for two.
pub fn check_keys(keys: &LogKeys) -> Result<(), NewLogError> {
    let all: BTreeSet<_> = keys.daily.iter().chain(&keys.offline).collect();
    if all.len() == keys.daily.len() + keys.offline.len() { Ok(()) } else { Err(NewLogError::SameKey) }
}

/// The address of a script on the network.
pub fn address(script: &ScriptBuf, network: ChainNet) -> Result<Address, NewLogError> {
    let network = bitcoin_network(network).ok_or(NewLogError::Network)?;
    Address::from_script(script, network).map_err(|_| NewLogError::Network)
}

/// The log coin and the link coin that a payment made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coins {
    pub log: Unspent,
    pub link: Unspent,
    /// The time of their block in Unix seconds.
    pub time: u32,
}

/// Finds both coins among the outputs of the payment and checks their confirmations and their values. `now` is the clock
/// in Unix seconds.
pub fn coins(source: &dyn Source, keys: &LogKeys, depth: u8, payment: Txid, now: u64) -> Result<Coins, NewLogError> {
    let (_, coins) = at_one_tip(source, now, |tip| {
        let mut outputs = vec![];
        for vout in 0..OUTPUTS {
            let coin = OutPoint { txid: payment, vout };
            // a node without an index of transactions cannot say why an output is not there
            if source.is_trusted() && !source.is_unspent(&coin, false, tip)? {
                continue;
            }
            if let OutputState::Unspent(output) = source.output(&coin, tip)? {
                outputs.push(output);
            }
        }
        let log = coin(Coin::Log, &outputs, &keys.log_address(), depth, tip)?;
        let link = coin(Coin::Link, &outputs, &keys.link_address(), depth, tip)?;
        let time = source.header(log.height, tip)?.ok_or(NewLogError::NoBlock)?.time;
        Ok::<_, NewLogError>(Coins { log, link, time })
    })?;
    let (link, log) = (coins.link.output.value, coins.log.output.value);
    if link < log {
        return Err(NewLogError::SmallLinkCoin { link, log });
    }
    Ok(coins)
}

fn coin(name: Coin, outputs: &[Unspent], script: &ScriptBuf, depth: u8, tip: &Tip) -> Result<Unspent, NewLogError> {
    let mut found = outputs.iter().filter(|unspent| unspent.output.script_pubkey == *script);
    let coin = found.next().ok_or(NewLogError::NoCoin(name))?;
    if found.next().is_some() {
        return Err(NewLogError::TwoCoins(name));
    }
    let confirmations = (tip.height + 1).saturating_sub(coin.height);
    if confirmations < depth.into() {
        return Err(NewLogError::Young { coin: name, found: confirmations, needed: depth });
    }
    Ok(coin.clone())
}

/// The genesis of the log on these coins. `before` is the log that it can follow, or none for a root. Its creation time
/// is the time of the block with the payment, so it does not depend on the clock of the computer.
pub fn genesis(
    network: ChainNet,
    rules: &Rules,
    before: Option<ContractId>,
    keys: &LogKeys,
    coins: &Coins,
) -> Result<Genesis, NewLogError> {
    let (log, link) = (coins.log.outpoint, coins.link.outpoint);
    Ok(writer::genesis(network, rules, before, &keys.log_address(), log, link, coins.time.into())?)
}
