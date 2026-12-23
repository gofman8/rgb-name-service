//! The registration of a name: commit, claim or cancel, import of the token.
use bitcoin::{Amount, OutPoint, TxOut, Txid};
use rgb_lib::ConsignmentExt;
use rgb_names::address::NameAddresses;
use rgb_names::commit;
use rgb_names::replay::{Holder, Kind, NameState, Standing};
use rgb_names::token::name_token;
use rgb_names_chain::{Reading, Source, SourceError, Unknown, at_one_tip};
use rgb_names_verify::read_name;

use crate::decide::{Reason, Sight, Spender, Step, decide};
use crate::error::WalletError;
use crate::report::{Deed, End, News, Wait};
use crate::rules::highest_claim_value;
use crate::store::{Attempt, Importing, Name, Sent, Spare, Token};
use crate::transactions::{self, BuildError, COMMIT_OUTPUT, Claim};
use crate::wallet::Wallet;

/// What the source shows about a commit at one tip.
struct Look {
    tip: u64,
    reading: Result<Reading, Unknown>,
    commit: Option<u64>,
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
            self.change_name(label, |name| name.fee_rate = fee_rate)?;
            return Ok(None);
        }
        if known.renewal.is_some() {
            return Err(WalletError::RenewalRuns);
        }
        let source = self.source()?;
        let standing = read_name(&*source, &self.root, label, now)?.standing;
        match (standing.state, &standing.settled.state.holder) {
            (NameState::Free, _) => (),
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
        let name = Name { wanted: true, free_since: state.free_since, fee_rate, ..Name::default() };
        self.change_name(label, |old| *old = name)?;
        Ok(Some(payment))
    }

    pub(crate) fn advance_registration(&mut self, label: &str, now: u64) -> Result<Vec<News>, WalletError> {
        let Some(name) = self.state.names.get(label).cloned() else {
            return Ok(vec![]);
        };
        let Some(attempt) = &name.attempt else {
            return if name.wanted { self.start(label, &name, now) } else { Ok(vec![]) };
        };
        let source = self.source()?;
        let look = self.look(&*source, label, attempt, now)?;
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
                None => return Ok(vec![News::Waits(Wait::OwnerOutput)]),
            }
        }
        let sight = Sight {
            tip: look.tip,
            standing: look.standing(),
            owner: &attempt.owner,
            commit: look.commit,
            spend: look.spend,
            claim: attempt.claim.as_ref().and_then(|claim| Some(claim.tx.output.first()?.value.to_sat())),
            cancel: attempt.reason,
        };
        let step = match decide(self.root.numbers(), label, &sight) {
            Step::Commit => self.repeat_commit(&*source, label, attempt, now)?,
            Step::WaitForAge { from } => vec![News::Waits(Wait::Age { from })],
            Step::WaitForState => vec![News::Waits(state_of(&look.reading))],
            Step::Claim { value } => vec![self.claim(label, &name, attempt, value, look.tip)?],
            Step::RepeatClaim => {
                let claim = attempt.claim.as_ref().ok_or(WalletError::Psbt)?;
                self.broadcast(&claim.tx)?;
                vec![News::Waits(Wait::Claim(claim.txid()))]
            }
            Step::Cancel(reason) => vec![self.cancel(label, &name, attempt, reason, look.tip)?],
            Step::WaitForDepth { at, .. } => vec![News::Waits(Wait::Depth { at })],
            Step::End(by) => match &look.reading {
                Err(_) => vec![News::Waits(state_of(&look.reading))],
                Ok(reading) => self.end(label, attempt, by, reading, own.is_some())?,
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
        let coin = OutPoint { txid: attempt.commit.txid(), vout: COMMIT_OUTPUT };
        let (tip, (reading, commit, spend)) = at_one_tip(source, now, |tip| {
            let height = |txid: Txid| Ok::<_, SourceError>(source.place(&txid, tip)?.map(|place| place.height));
            let commit = height(coin.txid)?;
            let mut spend = None;
            if let Some(commit) = commit
                && source.unspent_output(&coin, tip)?.is_none()
            {
                // the height of a spend by another program is not known
                spend = Some((Spender::Other, commit));
                for (by, sent) in [(Spender::Claim, &attempt.claim), (Spender::Cancel, &attempt.cancel)] {
                    for txid in sent.iter().flat_map(Sent::versions) {
                        spend = height(txid)?.map(|height| (by, height)).or(spend);
                    }
                }
            }
            Ok::<_, SourceError>((read_name(source, &self.root, label, now), commit, spend))
        })?;
        Ok(Look { tip: tip.height, reading, commit, spend })
    }

    /// Starts with a new commit if the name is free.
    fn start(&mut self, label: &str, name: &Name, now: u64) -> Result<Vec<News>, WalletError> {
        let source = self.source()?;
        let reading = read_name(&*source, &self.root, label, now);
        let standing = match &reading {
            Ok(Reading { standing, .. }) if standing.state == NameState::Free => standing,
            Ok(Reading { standing, .. }) if matches!(standing.state, NameState::Held | NameState::Grace) => {
                let expiry = standing.settled.state.holder.as_ref().map(|holder| holder.expiry).unwrap_or_default();
                return self.give_up(label, End::Held { expiry });
            }
            _ => return Ok(vec![News::Waits(state_of(&reading))]),
        };
        let state = &standing.confirmed.state;
        if state.free_since != name.free_since {
            return self.give_up(label, End::Released);
        }
        let payment = highest_claim_value(self.root.numbers(), label, state, standing.tip);
        let payment = payment.ok_or(BuildError::Amount)?;
        let Some(rate) = self.fee_rate(name.fee_rate)? else {
            return Ok(vec![News::Waits(Wait::FeeRate)]);
        };
        self.before_building()?;
        let used = self.used_coins()?;
        let coins = self.rgb.coins(1)?.into_iter().filter(|coin| !used.contains(&coin.outpoint)).collect();
        let to_claim = transactions::commit_output_value(payment, rate)?;
        let coins = match transactions::select(coins, to_claim, rate) {
            Err(BuildError::Funds { needed, available }) => {
                return Ok(vec![News::Waits(Wait::Money { needed, available })]);
            }
            coins => coins?,
        };

        // the calls from here to the claim send no request with the owner script or its hash
        let index = self.state.next_key;
        let to_claim = TxOut {
            value: Amount::from_sat(to_claim),
            script_pubkey: transactions::key_script(&self.keys.commit(index)?),
        };
        let (owner, receive) = self.rgb.owner_script(now)?;
        let value = commit::value(&self.root.contract_id(), label, &owner);
        let tx = transactions::commit(&coins, &value, to_claim, &self.script()?, rate)?;
        let fee = transactions::fee(&tx, &coins).ok_or(BuildError::Amount)?;
        let outputs: Vec<_> = coins.iter().map(|coin| coin.output.clone()).collect();
        let tx = self.rgb.sign(tx, &outputs)?;
        let attempt = Attempt {
            key: index,
            receive,
            owner,
            change: self.script()?,
            coins: coins.iter().map(|coin| coin.outpoint).collect(),
            commit: Sent::replacing(tx.clone(), fee, standing.tip, None),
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
        Ok(vec![News::Did(Deed::Commit(tx.compute_txid()))])
    }

    /// The script of a new address of the wallet.
    pub(crate) fn script(&mut self) -> Result<bitcoin::ScriptBuf, WalletError> {
        let address: bitcoin::Address<_> = self.rgb.address()?.parse().map_err(|_| WalletError::Network)?;
        Ok(address.assume_checked().script_pubkey())
    }

    fn repeat_commit(
        &mut self,
        source: &dyn Source,
        label: &str,
        attempt: &Attempt,
        now: u64,
    ) -> Result<Vec<News>, WalletError> {
        let txid = attempt.commit.txid();
        let Err(refused) = self.broadcast(&attempt.commit.tx) else {
            return Ok(vec![News::Waits(Wait::Commit(txid))]);
        };
        if !matches!(refused, WalletError::Source(SourceError::Refused { .. })) {
            return Err(refused);
        }
        // the commit is lost if a confirmed transaction spends one of its inputs
        let tip = source.tip(now)?;
        for coin in &attempt.coins {
            if source.place(&coin.txid, &tip)?.is_some() && source.unspent_output(coin, &tip)?.is_none() {
                self.drop_attempt(label, attempt, false)?;
                return Ok(vec![News::Ended(End::Commit(txid))]);
            }
        }
        Err(refused)
    }

    fn claim(
        &mut self,
        label: &str,
        name: &Name,
        attempt: &Attempt,
        value: u64,
        tip: u64,
    ) -> Result<News, WalletError> {
        let Some(rate) = self.fee_rate(name.fee_rate)? else {
            return Ok(News::Waits(Wait::FeeRate));
        };
        let coin = attempt.coin().ok_or(WalletError::Psbt)?;
        let addresses = NameAddresses::new(self.root.key(), &self.root.contract_id(), label).map_err(Unknown::from)?;
        let claim = Claim {
            payment: TxOut { value: Amount::from_sat(value), script_pubkey: addresses.claim },
            owner: &attempt.owner,
            change: &attempt.change,
            lock: self.root.numbers().commit_min,
        };
        let replaced = attempt.claim.as_ref().map(|claim| claim.fee);
        let tx = match transactions::claim(&coin, &self.keys.commit(attempt.key)?, claim, rate, replaced) {
            Err(BuildError::Funds { needed, available }) => {
                return Ok(News::Waits(Wait::Money { needed, available }));
            }
            tx => tx?,
        };
        let fee = transactions::fee(&tx, &[coin]).ok_or(BuildError::Amount)?;
        let sent = Sent::replacing(tx.clone(), fee, tip, attempt.claim.as_ref());
        let next = Attempt { claim: Some(sent), ..attempt.clone() };
        self.change_name(label, |name| name.attempt = Some(next))?;
        self.broadcast(&tx)?;
        Ok(News::Did(Deed::Claim { txid: tx.compute_txid(), value }))
    }

    /// Spends the output of the commit. While a claim is on its way, the fee rises with each block.
    fn cancel(
        &mut self,
        label: &str,
        name: &Name,
        attempt: &Attempt,
        reason: Reason,
        tip: u64,
    ) -> Result<News, WalletError> {
        let rate = self.fee_rate(name.fee_rate)?;
        let coin = attempt.coin().ok_or(WalletError::Psbt)?;
        let before = attempt.cancel.as_ref().or(attempt.claim.as_ref());
        if rate.is_none() && before.is_none() {
            return Ok(News::Waits(Wait::FeeRate));
        }
        let key = self.keys.commit(attempt.key)?;
        let replaced = before.map(|before| before.fee);
        if let Some(cancel) = &attempt.cancel {
            let wanted = rate.map(|rate| transactions::fee_of(rate, cancel.tx.weight())).transpose()?;
            let raise = tip > cancel.tip && (attempt.claim.is_some() || wanted.is_some_and(|fee| fee > cancel.fee));
            let highest = transactions::highest_cancel_fee(&coin) <= cancel.fee;
            if !raise || highest {
                self.broadcast(&cancel.tx)?;
                return Ok(News::Waits(Wait::Cancel(cancel.txid())));
            }
        }
        let tx = transactions::cancel(&coin, &key, &attempt.change, rate, replaced)?;
        let fee = transactions::fee(&tx, &[coin]).ok_or(BuildError::Amount)?;
        let sent = Sent::replacing(tx.clone(), fee, tip, attempt.cancel.as_ref());
        let next = Attempt { cancel: Some(sent), reason: Some(reason), ..attempt.clone() };
        self.change_name(label, |name| name.attempt = Some(next))?;
        self.broadcast(&tx)?;
        Ok(News::Did(Deed::Cancel { txid: tx.compute_txid(), fee, reason }))
    }

    /// Closes an attempt whose commit output is spent for good.
    fn end(
        &mut self,
        label: &str,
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
            return if attempt.reason == Some(Reason::Rival) { self.give_up(label, End::Rival) } else { Ok(vec![]) };
        }
        let claims: Vec<Txid> = attempt.claim.iter().flat_map(Sent::versions).collect();
        let at = reading
            .payments
            .iter()
            .find(|payment| claims.contains(&payment.txid) && matches!(payment.kind, Kind::Claim { .. }));
        let effects = &reading.standing.settled.effects;
        let effect = at.and_then(|payment| effects.iter().find(|(position, _)| *position == payment.at));
        match effect {
            Some((_, Err(why))) => self.give_up(label, End::Claim(*why)),
            _ => self.give_up(label, End::Over),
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

    pub(crate) fn give_up(&mut self, label: &str, end: End) -> Result<Vec<News>, WalletError> {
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
            state.spare = Some(Spare { fee_rate: name.fee_rate.or(restored) });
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
