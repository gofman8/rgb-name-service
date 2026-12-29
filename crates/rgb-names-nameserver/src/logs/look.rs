//! The readable names at the last block: the six checks of a proof, and the look at every published name.
use std::collections::HashSet;
use std::sync::atomic::Ordering;

use bitcoin::{BlockHash, OutPoint};
use rgb_names::audit_log::Id;
use rgb_names_chain::{Chain, Core, SourceError, at_newest_block};
use rgb_names_verify::logs::{self, Copy, Names, ReadError, Says};
use rgb_names_verify::readable::{self, Logs};
use rgb_names_verify::{Proof, Reason, check};
use rgbstd::{ChainNet, ContractId};

use super::{Follower, NotTaken, node};
use crate::names::{Look, NotProved, Proved, Reader, Watched, sale_text};
use crate::nameserver::Shared;

/// How often a look starts again after a new block between the reading of the blocks and the look.
const READS: usize = 3;

/// What the checks need of the state, which can change meanwhile.
struct View {
    network: ChainNet,
    root: ContractId,
    rule_set: Id,
    copy: Copy,
    last: Option<(u32, BlockHash)>,
}

impl Reader for Follower {
    fn follow(&self, shared: &Shared) -> Result<u32, NotTaken> {
        let _work = self.work();
        let core = self.node.open()?;
        for _ in 0..READS {
            let height = self.read_blocks(shared, &core)?;
            match self.look(shared, &core) {
                Err(NotTaken::Unknown(SourceError::NewBlocks)) => {}
                looked => return looked.map(|()| height),
            }
        }
        Err(SourceError::NewBlocks.into())
    }

    fn verify(&self, shared: &Shared, proof: &Proof) -> Result<Proved, NotProved> {
        let unknown = |why: NotTaken| NotProved::Unknown { check: check::LOG, why: why.to_string() };
        // a check does not wait for a long reading, and the log can still come from another nameserver
        if !self.has_root() {
            return Err(unknown(NotTaken::NoRoot));
        }
        if !self.is_ready.load(Ordering::Relaxed) {
            return Err(unknown(NotTaken::NotRead));
        }
        let core = self.node.open().map_err(|e| unknown(e.into()))?;
        {
            let _work = self.work();
            self.read_blocks(shared, &core).map_err(unknown)?;
        }
        let View { network, root, rule_set, copy, .. } = &self.view();
        let logs = Logs { network: *network, root: *root, rule_set, copy, known: &self.known };
        let holder = readable::verify(&core, &logs, proof, self.clock.now())?.holder;
        let (output, first) = (holder.output, holder.held.first);
        let depth = copy.logs.get(root).map_or(0, |log| u64::from(copy.depth(log.rules())));
        // each transaction of a token that moved has the confirmation depth
        let made = match output.outpoint == first.first_coin {
            true => output.height,
            false => (holder.newest.height + 1).saturating_sub(depth),
        };
        Ok(Proved {
            output: output.outpoint,
            script: output.output.script_pubkey,
            sale: sale_text(&first),
            end: holder.held.end.into(),
            made,
            tip: (holder.newest.height, holder.newest.hash),
        })
    }
}

impl Follower {
    fn view(&self) -> View {
        let state = self.state();
        let files = state.files();
        let (network, root, rule_set) = (files.network(), files.root(), *files.rule_set());
        View { network, root, rule_set, copy: files.copy().clone(), last: state.last() }
    }

    fn has_root(&self) -> bool {
        let state = self.state();
        state.files().file(state.files().root()).is_some()
    }

    /// The confirmation depth of the readable names, if the nameserver has the first log.
    pub fn confirmations(&self) -> Option<u8> {
        let state = self.state();
        let files = state.files();
        Some(files.copy().depth(files.log(files.root())?.rules()))
    }

    /// Looks at every name at the last block that the nameserver has read. Only the holder of `work` calls it.
    pub(super) fn look(&self, shared: &Shared, core: &Core) -> Result<(), NotTaken> {
        let watched = shared.lock().watched()?;
        if watched.is_empty() {
            return Ok(());
        }
        let View { network, root, rule_set, copy, last } = &self.view();
        let outputs: Vec<_> = watched.iter().map(|name| name.output).collect();
        let (height, looks) = at_newest_block(core, self.clock.now(), |chain| -> Result<_, NotTaken> {
            if let Some(fault) = chain.fault() {
                return Err(fault.clone().into());
            }
            // the database has the spends up to the last block
            if *last != Some((chain.tip(), chain.newest().hash)) {
                return Err(SourceError::NewBlocks.into());
            }
            let names = logs::read(*network, *root, rule_set, copy, None, &self.known, chain).map_err(|e| match e {
                ReadError::NoRoot => NotTaken::NoLog,
                ReadError::Source(e) => e.into(),
            })?;
            let waiting = node::spent_by_waiting(core, &outputs)?;
            let looks = watched.iter().map(|name| look_at(name, &names, &waiting, chain));
            Ok((chain.newest().height, looks.collect::<Result<Vec<_>, SourceError>>()?))
        })?;
        let looks: Vec<_> = watched.into_iter().zip(looks).collect();
        if shared.lock().add_looks(&looks, height, self.clock.now())? {
            shared.wake();
        }
        Ok(())
    }
}

fn look_at(
    name: &Watched,
    names: &Names,
    waiting: &HashSet<OutPoint>,
    chain: &impl Chain,
) -> Result<Look, SourceError> {
    if name.due && !chain.unspent(name.output, false)? {
        return Ok(Look::Spent);
    }
    let gone = |why: &str| Ok(Look::Gone(why.into()));
    Ok(match names.says(name.name.as_bytes()) {
        Says::Held(held) if sale_text(&held.first) != name.sale => return gone("a later sale has the name"),
        Says::Held(_) if waiting.contains(&name.output) => {
            return gone("a transaction that waits for a block spends the output that holds the token");
        }
        Says::Held(_) if u64::from(names.tip) + 1 < name.made + u64::from(names.depth) => {
            return gone("a transaction of the token has too few confirmations");
        }
        Says::Held(held) => Look::Held(held.end.into()),
        says => Look::Gone(Reason::Log(says.into()).to_string()),
    })
}
