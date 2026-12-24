//! The registration of a name: commit, claim or cancel, import of the token.
use bitcoin::{Amount, FeeRate, OutPoint, Script, TxOut, Txid};
use rgb_lib::ConsignmentExt;
use rgb_names::address::NameAddresses;
use rgb_names::commit;
use rgb_names::replay::{Holder, Kind, NameState, Standing};
use rgb_names::token::name_token;
use rgb_names_chain::{OutputState, Reading, Source, SourceError, Unknown, at_one_tip};
use rgb_names_verify::read_name;

use crate::decide::{Reason, Sight, Spender, Step, decide};
use crate::error::WalletError;
use crate::payments::{confirmed, placeholder};
use crate::report::{Deed, End, News, Wait};
use crate::rules::highest_claim_value;
use crate::store::{Attempt, Fate, Importing, Name, Sent, Spare, Token};
use crate::transactions::{self, BuildError, COMMIT_OUTPUT, Claim, Coin, PAID_OUTPUTS};
use crate::wallet::Wallet;

/// What the source shows about a commit at one tip.
struct Look {
    tip: u64,
    reading: Result<Reading, Unknown>,
    /// The confirmed version of the commit and its height.
    commit: Option<(Txid, u64)>,
    spend: Option<(Spender, u64)>,
}

impl Look {
    fn standing(&self) -> Option<&Standing> {
        self.reading.as_ref().ok().map(|reading| &reading.standing)
    }

    /// The holder with the confirmation depth whose term or grace period runs.
    fn holder(&self) -> Option<&Holder> {
        self.standing()?.settled.state.holder_at(self.tip)
    }

    /// The last claim, also below the confirmation depth, if it names the owner script.
    fn claimed(&self, owner: &Script) -> Option<&Holder> {
        self.standing()?.confirmed.state.holder_at(self.tip).filter(|holder| *holder.owner.script == *owner)
    }
}

impl Wallet {
    /// Orders the registration of a name that is free now, and gives the highest payment of the claim in satoshis.
    /// [`Wallet::advance`] does the work. For a registration that runs, it only sets the fee rate and gives None.
    pub fn register(&mut self, label: &str, fee_rate: Option<u64>, now: u64) -> Result<Option<u64>, WalletError> {
        self.root.check_label(label)?;
        Self::check_fee_rate(fee_rate)?;
        let known = self.state.names.get(label).cloned().unwrap_or_default();
        if known.wanted || known.attempt.is_some() {
            fee_rate.ok_or(WalletError::Known)?;
            self.change_name(label, |name| {
                name.fee_rate = fee_rate;
                // the name starts again when the given up commit is over
                name.wanted |= name.attempt.as_ref().is_some_and(|attempt| attempt.reason == Some(Reason::User));
            })?;
            return Ok(None);
        }
        let source = self.source()?;
        let standing = read_name(&*source, &self.root, label, now)?.standing;
        match (standing.state, &standing.settled.state.holder) {
            // the next call of `advance` ends a renewal, which buys nothing now
            (NameState::Free, _) => (),
            _ if known.renewal.is_some() => return Err(WalletError::RenewalRuns),
            (NameState::Held | NameState::Grace, Some(holder)) => {
                if known.token.is_some_and(|token| token.holder == holder.owner.outpoint) {
                    return Err(WalletError::Known);
                }
                let free_since = standing.settled.state.free_since;
                return Err(WalletError::Held { expiry: holder.expiry, free_since });
            }
            _ => return Err(WalletError::Pending),
        }
        let state = &standing.confirmed.state;
        let payment = highest_claim_value(self.root.numbers(), label, state, standing.tip);
        let payment = payment.ok_or(BuildError::Amount)?;
        // the token of an earlier term is worthless
        let renewal = known.renewal;
        let name = Name { wanted: true, free_since: state.free_since, fee_rate, renewal, ..Name::default() };
        self.change_name(label, |old| *old = name)?;
        Ok(Some(payment))
    }

    /// Ends a registration. [`Wallet::advance`] takes the bitcoin of its commit back.
    pub fn give_up(&mut self, label: &str, fee_rate: Option<u64>) -> Result<(), WalletError> {
        Self::check_fee_rate(fee_rate)?;
        let name = self.state.names.get(label).cloned().unwrap_or_default();
        if name.attempt.is_none() {
            return if name.wanted {
                self.end_name(label, End::GivenUp).map(|_| ())
            } else {
                Err(WalletError::NotOpen)
            };
        }
        self.change_name(label, |name| {
            (name.wanted, name.fee_rate) = (false, fee_rate.or(name.fee_rate));
            if let Some(attempt) = &mut name.attempt {
                attempt.reason = Some(Reason::User);
            }
        })
    }

    pub(crate) fn advance_registration(&mut self, label: &str, now: u64) -> Result<Vec<News>, WalletError> {
        let Some(name) = self.state.names.get(label).cloned() else {
            return Ok(vec![]);
        };
        let Some(mut attempt) = name.attempt.clone() else {
            return if name.wanted { self.start(label, &name, now) } else { Ok(vec![]) };
        };
        let source = self.source()?;
        let look = self.look(&*source, label, &attempt, now)?;
        if let Some((txid, _)) = look.commit
            && txid != attempt.commit.txid()
        {
            let tx = source.transaction(&txid)?.ok_or(SourceError::NoTransaction(txid))?;
            // the version that gives the commit up has only a change
            let paid = Coin::of(&tx, COMMIT_OUTPUT).map_or(0, |_| PAID_OUTPUTS);
            let replaced = attempt.commit.versions().filter(|version| *version != txid).collect();
            let commit = Sent { tx, paid, replaced, ..attempt.commit };
            attempt = Attempt { commit, claim: None, cancel: None, ..attempt };
            self.change_name(label, |name| name.attempt = Some(attempt.clone()))?;
        }
        let attempt = &attempt;
        let mut news = vec![];
        let own = look.holder().filter(|holder| holder.owner.script == attempt.owner).cloned();
        if look.reading.is_ok() {
            self.forget_import(label, own.as_ref().map(|own| own.owner.outpoint))?;
        }
        if let Some(own) = &own
            && name.token.as_ref().is_none_or(|token| token.holder != own.owner.outpoint)
        {
            match self.import(label, Some(attempt.receive), own)? {
                Some(asset_id) => news.push(News::Did(Deed::Import { asset_id, expiry: own.expiry })),
                None => {
                    let owner = own.owner.outpoint;
                    let output = at_one_tip(&*source, now, |tip| source.output(&owner, tip))?.1;
                    // a server that shows no such transaction proves nothing
                    if !matches!(output, OutputState::Spent(_)) {
                        return Ok(vec![News::Waits(Wait::OwnerOutput)]);
                    }
                    // another copy of this wallet moved the token
                    self.forget_import(label, None)?;
                    self.drop_attempt(label, attempt, false)?;
                    return self.end_name(label, End::Moved);
                }
            }
        }
        let sight = Sight {
            tip: look.tip,
            standing: look.standing(),
            owner: &attempt.owner,
            commit: look.commit.map(|(_, height)| height),
            spend: look.spend,
            claim: attempt.claim.as_ref().and_then(|claim| Some(claim.tx.output.first()?.value.to_sat())),
            cancel: attempt.reason,
        };
        let step = match decide(self.root.numbers(), label, &sight) {
            Step::Commit => self.repeat_commit(label, &name, attempt, look.tip, now)?,
            Step::WaitForAge { from } => vec![News::Waits(Wait::Age { from })],
            Step::WaitForState => vec![News::Waits(state_of(&look.reading))],
            Step::Claim { value } => self.claim(label, &name, attempt, value, look.tip)?.into_iter().collect(),
            Step::RepeatClaim => vec![self.repeat_claim(label, &name, attempt, look.tip, now)?],
            Step::Cancel(reason) => vec![self.cancel(label, &name, attempt, reason, look.tip, now)?],
            Step::WaitForDepth { at, .. } => {
                self.keep_claim(label, attempt, &look)?;
                vec![News::Waits(Wait::Depth { at })]
            }
            Step::End(by) => match &look.reading {
                Err(_) => vec![News::Waits(state_of(&look.reading))],
                Ok(reading) => self.end(label, &name, attempt, by, reading, own.is_some())?,
            },
        };
        news.extend(step);
        // a registration that has to start again does so at once
        if self.state.names.get(label).is_some_and(|name| name.wanted && name.attempt.is_none()) {
            news.extend(self.start(label, &name, now)?);
        }
        Ok(news)
    }

    fn look(&self, source: &dyn Source, label: &str, attempt: &Attempt, now: u64) -> Result<Look, WalletError> {
        let (tip, (reading, commit, spend)) = at_one_tip(source, now, |tip| {
            let commit = confirmed(source, &attempt.commit, tip)?;
            let mut spend = None;
            for (by, sent) in [(Spender::Claim, &attempt.claim), (Spender::Cancel, &attempt.cancel)] {
                let place = sent.as_ref().map(|sent| confirmed(source, sent, tip)).transpose()?.flatten();
                spend = place.map(|(_, height)| (by, height)).or(spend);
            }
            if let Some((txid, height)) = commit.filter(|_| spend.is_none()) {
                spend = match source.output(&OutPoint { txid, vout: COMMIT_OUTPUT }, tip) {
                    // the nodes refuse a claim or a cancel whose output is spent, so an unknown state costs nothing
                    Ok(OutputState::Unspent(_)) | Err(SourceError::LongHistory { .. }) => None,
                    // the version that gives the commit up has no such output
                    Ok(OutputState::NoOutput) => Some((Spender::Cancel, height)),
                    // the height of a spend by another program is not known
                    Ok(_) => Some((Spender::Other, height)),
                    Err(e) => return Err(e),
                };
            }
            Ok::<_, SourceError>((read_name(source, &self.root, label, now), commit, spend))
        })?;
        let mut look = Look { tip: tip.height, reading, commit, spend };
        // another copy of this wallet can have sent the claim, such as the lost one after its backup
        if matches!(look.spend, Some((Spender::Other, _)))
            && let Some(claim) = look.claimed(&attempt.owner)
        {
            look.spend = Some((Spender::Claim, claim.claimed_at.height));
        }
        Ok(look)
    }

    /// Writes the claim of another copy of this wallet to the disk.
    fn keep_claim(&mut self, label: &str, attempt: &Attempt, look: &Look) -> Result<(), WalletError> {
        let known: Vec<Txid> = attempt.claim.iter().flat_map(Sent::versions).collect();
        let claim = look.claimed(&attempt.owner).map(|claim| claim.owner.outpoint.txid);
        let (Some(txid), Some(coin)) = (claim.filter(|txid| !known.contains(txid)), attempt.coin()) else {
            return Ok(());
        };
        let tx = self.source()?.transaction(&txid)?.ok_or(SourceError::NoTransaction(txid))?;
        // a stranger can send a claim with the same owner script
        if tx.input.iter().all(|input| input.previous_output != coin.outpoint) {
            return Ok(());
        }
        let fee = transactions::fee(&tx, &self.coins_of(&tx.input)?).ok_or(BuildError::Amount)?;
        let version = Sent { fee, paid: PAID_OUTPUTS, tip: look.tip, shared_fee: fee, ..Sent::of_rgb_lib(tx) };
        let claim = Some(Sent { replaced: known, ..version });
        self.change_name(label, |name| name.attempt = Some(Attempt { claim, ..attempt.clone() }))
    }

    /// Starts with a new commit if the name is free.
    fn start(&mut self, label: &str, name: &Name, now: u64) -> Result<Vec<News>, WalletError> {
        let source = self.source()?;
        let reading = read_name(&*source, &self.root, label, now);
        let standing = match &reading {
            Ok(Reading { standing, .. }) if standing.state == NameState::Free => standing,
            Ok(Reading { standing, .. }) if matches!(standing.state, NameState::Held | NameState::Grace) => {
                let expiry = standing.settled.state.holder.as_ref().map(|holder| holder.expiry).unwrap_or_default();
                return self.end_name(label, End::Held { expiry });
            }
            _ => return Ok(vec![News::Waits(state_of(&reading))]),
        };
        let state = &standing.confirmed.state;
        if state.free_since != name.free_since {
            return self.end_name(label, End::Released);
        }
        let payment = highest_claim_value(self.root.numbers(), label, state, standing.tip);
        let payment = payment.ok_or(BuildError::Amount)?;
        let Some(rate) = self.fee_rate(name.fee_rate)? else {
            return Ok(vec![News::Waits(Wait::FeeRate)]);
        };
        self.before_building()?;
        let to_claim = Amount::from_sat(transactions::commit_output_value(payment, rate)?);
        let to_claim = |script_pubkey| TxOut { value: to_claim, script_pubkey };
        let outputs = transactions::commit_outputs(&[0; 32], to_claim(placeholder()));
        let coins = match self.coins_for(&outputs, Some(rate), vec![], None) {
            Err(WalletError::Build(BuildError::Funds { needed, available })) => {
                return Ok(vec![News::Waits(Wait::Money { needed, available })]);
            }
            coins => coins?,
        };

        // the calls from here to the claim send no request with the owner script or its hash
        let index = self.state.next_key;
        let to_claim = to_claim(transactions::key_script(&self.keys.commit(index)?));
        let (owner, receive) = self.rgb.owner_script(now)?;
        let value = commit::value(&self.root.contract_id(), label, &owner);
        let outputs = transactions::commit_outputs(&value, to_claim);
        let tx = transactions::payment(&coins, &outputs, &self.script()?, Some(rate), None)?;
        let commit = self.sign(tx, outputs.len(), &coins, None, standing.tip, None)?;
        let deed = Deed::Commit { txid: commit.txid(), fee: commit.fee };
        let tx = commit.tx.clone();
        let attempt = Attempt {
            key: index,
            receive,
            owner,
            change: self.script()?,
            commit,
            claim: None,
            cancel: None,
            reason: None,
        };
        let next_key = index.checked_add(1).ok_or(BuildError::Amount)?;
        self.change(|state| {
            state.next_key = next_key;
            state.names.entry(label.to_owned()).or_default().attempt = Some(attempt);
        })?;
        self.broadcast(&tx)?;
        Ok(vec![News::Did(deed)])
    }

    /// The script of a new address of the wallet.
    pub(crate) fn script(&mut self) -> Result<bitcoin::ScriptBuf, WalletError> {
        let address: bitcoin::Address<_> = self.rgb.address()?.parse().map_err(|_| WalletError::Network)?;
        Ok(address.assume_checked().script_pubkey())
    }

    /// Sends the commit again. Its next version has a higher fee, or takes the bitcoin back after the user gave up.
    fn repeat_commit(
        &mut self,
        label: &str,
        name: &Name,
        attempt: &Attempt,
        tip: u64,
        now: u64,
    ) -> Result<Vec<News>, WalletError> {
        let commit = &attempt.commit;
        let coin = attempt.coin();
        let gives_up = attempt.reason == Some(Reason::User) && coin.is_some();
        let mut waits = vec![News::Waits(Wait::Commit(commit.txid()))];
        let rate = if gives_up {
            Some(name.fee_rate.and_then(FeeRate::from_sat_per_vb))
        } else {
            // a version that gives the commit up saves nothing more
            let most = coin.map_or(0, |coin| coin.output.value.to_sat());
            self.raised(name.fee_rate, commit, most).map(|rate| rate.map(Some)).unwrap_or_else(|wait| {
                waits = vec![News::Waits(wait)];
                None
            })
        };
        if let Some(rate) = rate {
            let outputs = if gives_up { &[] } else { commit.outputs() };
            match self.next_version(outputs, rate, tip, commit) {
                Err(WalletError::Build(BuildError::Funds { needed, available })) => {
                    waits.push(News::Waits(Wait::Money { needed, available }));
                }
                next => {
                    if let Some(next) = next? {
                        return self.send_commit(label, attempt, next);
                    }
                }
            }
        }
        match self.repeat(commit, now)? {
            Fate::Open => return Ok(waits),
            Fate::Rebuild => {
                let next = self.rebuild(commit, tip)?;
                self.evict(commit)?;
                return self.send_commit(label, attempt, next);
            }
            // the commit can still confirm, and only the attempt shows its bitcoin then
            Fate::Unknown if name.wanted => return Ok(vec![News::Waits(Wait::Unseen(commit.txid()))]),
            fate => {
                self.evict(commit)?;
                self.drop_attempt(label, attempt, false)?;
                if fate == Fate::Unknown {
                    return self.end_name(label, End::UnseenCommit(commit.txid()));
                }
            }
        }
        if commit.old {
            return self.end_name(label, End::OldOrder);
        }
        let end = End::Commit(commit.txid());
        if name.wanted { Ok(vec![News::Ended(end)]) } else { self.end_name(label, end) }
    }

    /// Sends the next version of a commit. Only the one that gives the commit up has no output for a claim.
    fn send_commit(&mut self, label: &str, attempt: &Attempt, next: Sent) -> Result<Vec<News>, WalletError> {
        let (tx, txid, fee) = (next.tx.clone(), next.txid(), next.fee);
        let attempt = Attempt { commit: next, claim: None, cancel: None, ..attempt.clone() };
        let deed = match attempt.coin() {
            Some(_) => Deed::Commit { txid, fee },
            None => Deed::Cancel { txid, fee, reason: Reason::User },
        };
        self.change_name(label, |name| name.attempt = Some(attempt))?;
        self.broadcast(&tx)?;
        Ok(vec![News::Did(deed)])
    }

    /// Sends the claim again, with a higher fee if the fee rate rose.
    fn repeat_claim(
        &mut self,
        label: &str,
        name: &Name,
        attempt: &Attempt,
        tip: u64,
        now: u64,
    ) -> Result<News, WalletError> {
        let claim = attempt.claim.as_ref().ok_or(WalletError::Psbt)?;
        let paid = claim.tx.output.first().ok_or(WalletError::Psbt)?.value.to_sat();
        // a claim has a deadline, so its fee follows each estimate
        if self.raised(name.fee_rate, claim, u64::MAX).is_ok_and(|rate| rate.is_some())
            && let Some(news) = self.claim(label, name, attempt, paid, tip)?
        {
            return Ok(news);
        }
        self.repeat_spend(label, attempt, claim, now)?;
        Ok(News::Waits(Wait::Claim(claim.txid())))
    }

    /// Sends a claim or a cancel again. If it can never confirm, the next one spends only the output of the commit.
    fn repeat_spend(&mut self, label: &str, attempt: &Attempt, sent: &Sent, now: u64) -> Result<(), WalletError> {
        if self.repeat(sent, now)? != Fate::Open {
            self.evict(sent)?;
            let next = Attempt { claim: None, cancel: None, ..attempt.clone() };
            self.change_name(label, |name| name.attempt = Some(next))?;
        }
        Ok(())
    }

    /// The inputs of the next spend of a commit: those of the version before, if all of them still exist.
    fn inputs_after(&mut self, before: Option<&Sent>, attempt: &Attempt) -> Result<Vec<Coin>, WalletError> {
        match before.map(|before| self.coins_of(&before.tx.input)) {
            None | Some(Err(WalletError::Source(SourceError::NoTransaction(_)))) => {
                Ok(vec![attempt.coin().ok_or(WalletError::Psbt)?])
            }
            Some(coins) => coins,
        }
    }

    /// Signs and sends a claim. None if the wallet cannot pay more than the claim before with the same payment.
    fn claim(
        &mut self,
        label: &str,
        name: &Name,
        attempt: &Attempt,
        value: u64,
        tip: u64,
    ) -> Result<Option<News>, WalletError> {
        // a claim has a deadline, so it does not wait for an estimate
        let rate = self.fee_rate(name.fee_rate)?.unwrap_or(attempt.commit.rate());
        let addresses = NameAddresses::new(self.root.key(), &self.root.contract_id(), label).map_err(Unknown::from)?;
        let claim = Claim {
            payment: TxOut { value: Amount::from_sat(value), script_pubkey: addresses.claim },
            owner: &attempt.owner,
            change: &attempt.change,
            lock: self.root.numbers().commit_min,
        };
        let before = attempt.claim.as_ref();
        let replaced = before.map(|before| before.fee);
        let inputs = self.inputs_after(before, attempt)?;
        let build = |inputs: &[Coin], capped| transactions::claim(inputs, &claim, rate, replaced, capped);
        let more = if build(&inputs, false).is_ok() { vec![] } else { self.free_coins()? };
        let (inputs, capped) =
            match transactions::select(inputs.clone(), more, Some(rate), |inputs| build(inputs, false)) {
                Err(BuildError::Funds { .. }) => (inputs, true),
                chosen => (chosen?, false),
            };
        let tx = match build(&inputs, capped) {
            Err(BuildError::Funds { needed, available }) => {
                return Ok(Some(News::Waits(Wait::Money { needed, available })));
            }
            tx => tx?,
        };
        let sent = self.sign(tx, PAID_OUTPUTS, &inputs, Some(attempt.key), tip, before)?;
        if before.is_some_and(|b| b.tx.output.first() == sent.tx.output.first() && !b.yields_to(&sent)) {
            return Ok(None);
        }
        let news = News::Did(Deed::Claim { txid: sent.txid(), value, fee: sent.fee });
        let tx = sent.tx.clone();
        let next = Attempt { claim: Some(sent), ..attempt.clone() };
        self.change_name(label, |name| name.attempt = Some(next))?;
        self.broadcast(&tx)?;
        Ok(Some(news))
    }

    /// Spends the output of the commit. While a claim is on its way, the fee rises with each block.
    fn cancel(
        &mut self,
        label: &str,
        name: &Name,
        attempt: &Attempt,
        reason: Reason,
        tip: u64,
        now: u64,
    ) -> Result<News, WalletError> {
        let coin = attempt.coin().ok_or(WalletError::Psbt)?;
        let value = coin.output.value.to_sat();
        let before = attempt.cancel.as_ref().or(attempt.claim.as_ref());
        let user = name.fee_rate.and_then(FeeRate::from_sat_per_vb);
        // the bitcoin that a claim with more inputs adds does not count
        let loss =
            |claim: &Sent| claim.tx.output.first().map_or(0, |paid| claim.fee.saturating_add(paid.value.to_sat()));
        let loss = attempt.claim.as_ref().map(loss);
        let all = transactions::highest_cancel_fee(std::slice::from_ref(&coin));
        let highest = if user.is_some() { all.max(loss.unwrap_or(0)) } else { loss.unwrap_or(all) };
        let rate = match loss {
            // the smallest step takes the place of the claim, and the next block brings the next one
            Some(_) => user,
            None => {
                let estimate = self.fee_rate(None)?.unwrap_or(attempt.commit.rate());
                Some(user.unwrap_or(transactions::cancel_rate(estimate, value)))
            }
        };
        if let Some(cancel) = &attempt.cancel {
            let mut wait = Wait::Cancel(cancel.txid());
            let raise = match loss {
                Some(_) => true,
                None => match self.raised(name.fee_rate, cancel, transactions::most_for_cancel(value)) {
                    Ok(rate) => rate.is_some(),
                    Err(high) => {
                        wait = high;
                        false
                    }
                },
            };
            if tip <= cancel.tip || !raise || !transactions::replaces(highest, cancel.tx.weight(), cancel.fee) {
                self.repeat_spend(label, attempt, cancel, now)?;
                return Ok(News::Waits(wait));
            }
        }
        let inputs = self.inputs_after(before, attempt)?;
        let tx = transactions::cancel(&inputs, &attempt.change, rate, before.map(|before| before.fee))?;
        let sent = self.sign(tx, 0, &inputs, Some(attempt.key), tip, attempt.cancel.as_ref())?;
        let (tx, txid, fee) = (sent.tx.clone(), sent.txid(), sent.fee);
        let next = Attempt { cancel: Some(sent), reason: Some(reason), ..attempt.clone() };
        self.change_name(label, |name| name.attempt = Some(next))?;
        self.broadcast(&tx)?;
        Ok(News::Did(Deed::Cancel { txid, fee, reason }))
    }

    /// Closes an attempt whose commit output is spent for good.
    fn end(
        &mut self,
        label: &str,
        name: &Name,
        attempt: &Attempt,
        by: Spender,
        reading: &Reading,
        own: bool,
    ) -> Result<Vec<News>, WalletError> {
        self.drop_attempt(label, attempt, own)?;
        if own {
            return Ok(vec![]);
        }
        if by != Spender::Claim {
            // only an old commit starts again
            return match attempt.reason {
                Some(Reason::Rival) => self.end_name(label, End::Rival),
                _ if !name.wanted => self.end_name(label, End::GivenUp),
                _ => Ok(vec![]),
            };
        }
        let claims: Vec<Txid> = attempt.claim.iter().flat_map(Sent::versions).collect();
        let at = reading
            .payments
            .iter()
            .find(|payment| claims.contains(&payment.txid) && matches!(payment.kind, Kind::Claim { .. }));
        let effects = &reading.standing.settled.effects;
        let effect = at.and_then(|payment| effects.iter().find(|(position, _)| *position == payment.at));
        match effect {
            Some((_, Err(why))) => self.end_name(label, End::Claim(*why)),
            _ => self.end_name(label, End::Over),
        }
    }

    /// Ends a registration whose attempt is over.
    pub(crate) fn drop_attempt(&mut self, label: &str, attempt: &Attempt, own: bool) -> Result<(), WalletError> {
        self.change(|state| {
            if !own {
                state.old_receives.push(attempt.receive);
            }
            if let Some(name) = state.names.get_mut(label) {
                name.attempt = None;
            }
        })
    }

    pub(crate) fn end_name(&mut self, label: &str, end: End) -> Result<Vec<News>, WalletError> {
        self.change_name(label, |name| (name.wanted, name.end) = (false, Some(end.to_string())))?;
        Ok(vec![News::Ended(end)])
    }

    /// Drops a started import whose output is not the present owner output. After a reorganization it can be another
    /// one, and an import that never ends would block every payment.
    pub(crate) fn forget_import(&mut self, label: &str, owner: Option<OutPoint>) -> Result<(), WalletError> {
        let other = |importing: &Importing| importing.label == label && owner != Some(importing.token.holder);
        if self.state.importing.as_ref().is_some_and(other) {
            self.change(|state| state.importing = None)?;
        }
        Ok(())
    }

    /// Imports the token on the owner output and gives its ID, or None if the Electrum server does not show it yet.
    pub(crate) fn import(
        &mut self,
        label: &str,
        receive: Option<i32>,
        own: &Holder,
    ) -> Result<Option<String>, WalletError> {
        let holder = own.owner.outpoint;
        let asset_id = name_token(&self.root, label, holder)?.contract_id().to_string();
        let token = Token { holder, asset_id: asset_id.clone() };
        let importing = Importing { label: label.to_owned(), receive, token };
        self.change(|state| state.importing = Some(importing))?;
        Ok(self.finish_import()?.then_some(asset_id))
    }

    /// Finishes the import that is on the disk. False if the Electrum server does not show the output yet.
    pub(crate) fn finish_import(&mut self) -> Result<bool, WalletError> {
        let Some(Importing { label, receive, token }) = self.state.importing.clone() else {
            return Ok(true);
        };
        let contract = name_token(&self.root, &label, token.holder)?.contract_id();
        if !self.rgb.knows(contract)? {
            if !self.rgb.has_output(&token.holder)? {
                return Ok(false);
            }
            let path = self.write_contract(&label, token.holder)?;
            // between these two calls the output is free for every transaction of rgb-lib
            match receive {
                Some(receive) => self.rgb.end_receive(receive)?,
                None => self.rgb.end_expired()?,
            }
            self.rgb.import(&path)?;
        }
        self.change(|state| {
            let name = state.names.entry(label).or_default();
            (name.wanted, name.token, name.end) = (false, Some(token), None);
            let restored = state.restore.as_ref().and_then(|restore| restore.fee_rate);
            state.spare = Some(Spare { fee_rate: name.fee_rate.or(restored), value: None });
            state.importing = None;
        })?;
        Ok(true)
    }
}

fn state_of(reading: &Result<Reading, Unknown>) -> Wait {
    match reading {
        Ok(reading) => Wait::State(reading.standing.state),
        Err(e) => Wait::Unknown(e.to_string()),
    }
}
