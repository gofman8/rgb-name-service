//! Rust-only functionality.
//!
//! This module defines additional utility methods that are not exposed via FFI.

#[cfg(feature = "_online")]
use rgbstd::rgbcore::commit_verify::mpc::MerkleProof;

#[cfg(feature = "_online")]
use super::online::SIGNED_TX_FILE;
use super::*;

/// RGB asset-specific information to color a transaction
#[derive(Debug, Clone)]
pub struct AssetColoringInfo {
    /// Map of vouts and asset amounts to color the transaction outputs
    pub output_map: HashMap<u32, u64>,
    /// Static blinding to keep the transaction construction deterministic
    pub static_blinding: Option<u64>,
}

/// RGB information to color a transaction
#[derive(Debug, Clone)]
pub struct ColoringInfo {
    /// Asset-specific information
    pub asset_info_map: HashMap<ContractId, AssetColoringInfo>,
    /// Static blinding to keep the transaction construction deterministic
    pub static_blinding: Option<u64>,
    /// Nonce for offchain TXs ordering
    pub nonce: Option<u64>,
}

/// What another wallet gives in a TX against a payment of this wallet.
#[cfg(feature = "_online")]
#[derive(Debug, Clone)]
pub enum Given {
    /// Asset with an allocation on the UTXO of the other wallet, which this wallet has to know
    Asset(String),
    /// Operations of a contract that this wallet does not know
    Operations {
        /// The contract
        contract_id: ContractId,
        /// The bundle of the operations, to which the TX commits as well
        bundle_id: BundleId,
        /// The first output behind the OP_RETURN one
        output: TxOut,
        /// The lock time of the TX
        height: u32,
    },
}

/// The part of another wallet in a TX that moves an asset from it to this wallet, or that holds
/// operations of a contract, against a payment.
#[cfg(feature = "_online")]
#[derive(Debug, Clone)]
pub struct Exchange {
    /// What the other wallet gives
    pub given: Given,
    /// The UTXO of the other wallet, which is the first input
    pub outpoint: OutPoint,
    /// The output at this outpoint
    pub output: TxOut,
    /// The weight of the witness that spends it
    pub witness_weight: u64,
    /// Vanilla UTXOs of this wallet to spend as well
    pub inputs: Vec<OutPoint>,
    /// Outputs to add behind the ones of the recipients
    pub outputs: Vec<TxOut>,
}

#[cfg(feature = "_online")]
impl Exchange {
    /// True if the other wallet gives this asset
    pub(crate) fn gives(&self, id: &str) -> bool {
        matches!(&self.given, Given::Asset(asset_id) if asset_id == id)
    }
}

/// Map of contract ID and list of its beneficiaries
pub type AssetBeneficiariesMap = BTreeMap<ContractId, Vec<BuilderSeal<GraphSeal>>>;

/// Check whether the provided URL points to a valid proxy.
/// An error is raised if the provided proxy URL is invalid or if the service is running an
/// unsupported protocol version.
///
/// <div class="warning">This method is meant for special usage and is normally not needed, use
/// it only if you know what you're doing</div>
#[cfg(feature = "_online")]
pub fn check_proxy_url(proxy_url: &str) -> Result<(), Error> {
    check_proxy(proxy_url).map(|_| ())
}

/// Load an RGB fascia from the file at the provided path.
///
/// <div class="warning">This method is meant for special usage and is normally not needed, use
/// it only if you know what you're doing</div>
pub fn load_fascia(path: &Path) -> Result<Fascia, Error> {
    read_fascia(path)
}

/// Rust-only APIs of the wallet.
impl Wallet {
    /// Color a PSBT.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    pub fn color_psbt(
        &self,
        psbt: &mut Psbt,
        coloring_info: ColoringInfo,
    ) -> Result<(Fascia, AssetBeneficiariesMap), Error> {
        info!(self.logger(), "Coloring PSBT...");
        let mut transaction = match psbt.clone().extract_tx() {
            Ok(tx) => tx,
            Err(ExtractTxError::MissingInputValue { tx }) => tx, // required for non-standard TXs
            Err(e) => return Err(InternalError::from(e).into()),
        };
        let mut opreturn_first = false;
        if transaction.output.iter().any(|o| o.script_pubkey.is_p2tr()) {
            opreturn_first = true;
        }

        if !transaction
            .output
            .iter()
            .any(|o| o.script_pubkey.is_op_return())
        {
            let opreturn_output = TxOut {
                value: BdkAmount::ZERO,
                script_pubkey: ScriptBuf::new_op_return([]),
            };
            if opreturn_first {
                transaction.output.insert(0, opreturn_output);
            } else {
                transaction.output.push(opreturn_output);
            }
            *psbt = Psbt::from_unsigned_tx(transaction).unwrap();
        }

        let txn = self.database().begin_transaction()?;
        let stock = self.rgb_stock(&txn)?;

        let prev_outputs = psbt
            .unsigned_tx
            .input
            .iter()
            .map(|txin| txin.previous_output)
            .collect::<HashSet<OutPoint>>();

        let mut all_transitions: HashMap<ContractId, Transition> = HashMap::new();
        let mut asset_beneficiaries: AssetBeneficiariesMap = bmap![];
        let assignment_name = FieldName::from(RGB_STATE_ASSET_OWNER);

        for (contract_id, asset_coloring_info) in coloring_info.asset_info_map.clone() {
            let schema = AssetSchema::get_from_contract_id(contract_id, &stock).map_err(|_| {
                Error::AssetNotFound {
                    asset_id: contract_id.to_string(),
                }
            })?;

            let mut asset_transition_builder = stock.transition_builder(contract_id, "transfer")?;

            let mut asset_available_amt: u64 = 0;
            let mut uda_state = None;
            for (_, opout_state_map) in
                stock.contract_assignments_for(contract_id, prev_outputs.iter().copied())?
            {
                for (opout, state) in opout_state_map {
                    if let AllocatedState::Amount(amt) = &state {
                        // a transition can't spend more than u64::MAX of an asset, which BFA
                        // assets (with no supply limit) can exceed
                        asset_available_amt = asset_available_amt
                            .checked_add(amt.as_u64())
                            .ok_or_else(|| Error::InvalidColoringInfo {
                                details: s!("total asset amount in inputs exceeds u64::MAX"),
                            })?;
                    } else if let AllocatedState::Data(_) = &state {
                        asset_available_amt = 1;
                        // there can be only a single state when contract is UDA
                        uda_state = Some(state.clone());
                    }
                    asset_transition_builder = asset_transition_builder.add_input(opout, state)?;
                }
            }

            let mut beneficiaries = vec![];
            let mut sending_amt: u64 = 0;
            for (mut vout, amount) in asset_coloring_info.output_map {
                if amount == 0 {
                    continue;
                }
                if opreturn_first {
                    vout = vout
                        .checked_add(1)
                        .ok_or_else(|| Error::InvalidColoringInfo {
                            details: s!("vout in output_map is too large"),
                        })?;
                }
                sending_amt =
                    sending_amt
                        .checked_add(amount)
                        .ok_or_else(|| Error::InvalidColoringInfo {
                            details: s!("total amount in output_map exceeds u64::MAX"),
                        })?;
                if vout as usize > psbt.outputs.len() {
                    return Err(Error::InvalidColoringInfo {
                        details: s!("invalid vout in output_map, does not exist in the given PSBT"),
                    });
                }
                let graph_seal = if let Some(blinding) = asset_coloring_info.static_blinding {
                    GraphSeal::with_blinded_vout(vout, blinding)
                } else {
                    GraphSeal::new_random_vout(vout)
                };
                let seal = BuilderSeal::Revealed(graph_seal);
                beneficiaries.push(seal);

                match schema {
                    AssetSchema::Nia | AssetSchema::Cfa | AssetSchema::Ifa | AssetSchema::Bfa => {
                        asset_transition_builder = asset_transition_builder.add_fungible_state(
                            assignment_name.clone(),
                            seal,
                            amount,
                        )?;
                    }
                    AssetSchema::Uda => {
                        if let AllocatedState::Data(state) = uda_state.clone().unwrap() {
                            asset_transition_builder = asset_transition_builder
                                .add_data(assignment_name.clone(), seal, Allocation::from(state))
                                .map_err(Error::from)?;
                        }
                    }
                }
            }
            if sending_amt > asset_available_amt {
                return Err(Error::InvalidColoringInfo {
                    details: format!(
                        "total amount in output_map ({sending_amt}) greater than available ({asset_available_amt})"
                    ),
                });
            }

            if let Some(nonce) = coloring_info.nonce {
                asset_transition_builder = asset_transition_builder.set_nonce(nonce);
            }

            let transition = asset_transition_builder.complete_transition()?;
            all_transitions.insert(contract_id, transition);
            asset_beneficiaries.insert(contract_id, beneficiaries);
        }

        let opreturn_index = psbt
            .unsigned_tx
            .output
            .iter()
            .enumerate()
            .find(|(_, o)| o.script_pubkey.is_op_return())
            .expect("psbt should have an op_return output")
            .0;
        let opreturn_output = psbt.outputs.get_mut(opreturn_index).unwrap();
        opreturn_output.set_opret_host();
        if let Some(blinding) = coloring_info.static_blinding {
            opreturn_output
                .set_mpc_entropy(blinding)
                .map_err(InternalError::from)?;
        }

        // pushing a transition also sets it as the consumer of all of its inputs
        for transition in all_transitions.into_values() {
            psbt.push_rgb_transition(transition)
                .map_err(InternalError::from)?;
        }

        psbt.set_rgb_close_method(CloseMethod::OpretFirst);
        psbt.set_as_unmodifiable();
        let fascia = psbt.rgb_commit().map_err(InternalError::from)?;
        strip_rgb_data(psbt);
        check_psbt_parsable(psbt)?;

        txn.commit()?;
        info!(self.logger(), "Color PSBT completed");
        Ok((fascia, asset_beneficiaries))
    }

    /// Color a PSBT, consume the RGB fascia and return the related consignment.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    pub fn color_psbt_and_consume(
        &self,
        psbt: &mut Psbt,
        coloring_info: ColoringInfo,
    ) -> Result<Vec<RgbTransfer>, Error> {
        info!(self.logger(), "Coloring PSBT and consuming...");
        let (fascia, asset_beneficiaries) = self.color_psbt(psbt, coloring_info.clone())?;

        let witness_txid = psbt.get_txid();

        let txn = self.database().begin_transaction()?;
        let mut stock = self.rgb_stock(&txn)?;
        stock.consume_fascia(fascia, None)?;

        let mut transfers = vec![];
        for (contract_id, beneficiaries) in asset_beneficiaries {
            let mut beneficiaries_witness = vec![];
            let mut beneficiaries_blinded = vec![];
            for builder_seal in beneficiaries {
                match builder_seal {
                    BuilderSeal::Revealed(seal) => {
                        let explicit_seal = ExplicitSeal::with(witness_txid, seal.vout);
                        beneficiaries_witness.push(explicit_seal);
                    }
                    BuilderSeal::Concealed(secret_seal) => {
                        beneficiaries_blinded.push(secret_seal);
                    }
                };
            }
            let (consignment, spv_proofs) = stock.transfer(
                contract_id,
                beneficiaries_witness,
                beneficiaries_blinded,
                Some(witness_txid),
                self.spv_resolver(),
            )?;
            stock.store_spv_proofs(spv_proofs)?;
            transfers.push(consignment);
        }

        txn.commit()?;
        info!(self.logger(), "Color PSBT and consume completed");
        Ok(transfers)
    }

    /// Create consignments for a PSBT created with the
    #[cfg_attr(
        feature = "_online",
        doc = "[`send_begin`](Wallet::send_begin) method."
    )]
    #[cfg_attr(not(feature = "_online"), doc = "`send_begin` method.")]
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    pub fn create_consignments(&self, psbt: String) -> Result<(), Error> {
        info!(self.logger(), "Creating consignments...");

        let psbt = Psbt::from_str(&psbt)?;
        let (_, transfer_dir, info_contents, fascia) = self.get_transfer_end_data(&psbt)?;
        let txn = self.database().begin_transaction()?;
        self.gen_consignments(&txn, &fascia, &info_contents.transfers, &transfer_dir)?;
        txn.commit()?;

        info!(self.logger(), "Create consignments completed");
        Ok(())
    }

    /// Accept an RGB transfer using a consignment received out-of-band.
    ///
    /// The consignment is validated as a received one is when refreshing, its claims (mint locks)
    /// required to be confirmed already, and the assignments it pays to the given vout of the TX
    /// with the given ID are checked against the reject list of the asset (if any): an
    /// [`Error::ConsignmentRejected`] is returned if any of them is rejected.
    ///
    /// Returns the consignment, the received assignments and the hex-encoded digests of the media
    /// attachments defined in the consignment.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    #[cfg(feature = "_online")]
    pub fn accept_transfer_consignment(
        &mut self,
        online: Online,
        consignment_path: PathBuf,
        txid: String,
        vout: u32,
        blinding: u64,
    ) -> Result<(RgbTransfer, Vec<Assignment>, HashSet<String>), Error> {
        info!(self.logger(), "Accepting transfer consignment...");
        self.check_online(online)?;
        let witness_id = RgbTxid::from_str(&txid).map_err(|_| Error::InvalidTxid)?;
        let consignment =
            RgbTransfer::load_file(&consignment_path).map_err(|_| Error::InvalidFilePath {
                file_path: consignment_path.to_string_lossy().to_string(),
            })?;

        let schema_id = consignment.schema_id().to_string();
        let asset_schema: AssetSchema = schema_id.try_into()?;
        self.check_schema_support(&asset_schema)?;
        debug!(
            self.logger(),
            "Got consignment for asset with {} schema", asset_schema
        );

        let txn = self.database().begin_transaction()?;
        let mut stock = self.rgb_stock(&txn)?;

        let graph_seal = GraphSeal::with_blinded_vout(vout, blinding);
        stock.store_secret_seal(graph_seal)?;

        // validated as a refresh validates a received consignment, its claims (mint locks)
        // confirmed right away as there's no transfer to keep waiting for them
        debug!(self.logger(), "Validating consignment...");
        let validation_config = self.received_validation_config(asset_schema, None);
        let pending = validate_with_claims(
            &consignment,
            ClaimResolution::Evm(self.evm_rpc_urls()),
            &validation_config,
        )
        .map_err(|e| self.received_validation_error(e))?;
        let received_rgb_assignments = self.extract_received_assignments(
            &consignment,
            witness_id,
            PaymentSeal::WitnessVout(vout),
        );
        // the paying witness TX may not have been broadcast yet, the others must be on-chain
        let resolver = OffchainResolver {
            witness_id: Some(witness_id),
            consignment: &consignment,
            fallback: &self.blockchain_resolver(),
        };
        let valid_consignment = self.check_received_consignment(
            pending,
            &resolver,
            asset_schema,
            &received_rgb_assignments,
            true,
        )?;

        let valid_contract = valid_consignment.clone().into_valid_contract();
        let media_digests = self
            .extract_attachments(&stock, &valid_contract, asset_schema)?
            .iter()
            .map(|a| hex::encode(a.digest))
            .collect::<HashSet<_>>();
        stock
            .import_contract(valid_contract, &self.blockchain_resolver())
            .expect("failure importing validated contract");

        stock.accept_transfer(valid_consignment, &resolver)?;

        txn.commit()?;
        info!(self.logger(), "Accept transfer completed");
        Ok((
            consignment,
            received_rgb_assignments.into_values().collect(),
            media_digests,
        ))
    }

    /// Prepare the PSBT of an exchange: a TX that sends assets as [`send_begin`](Wallet::send_begin)
    /// does and that also spends a UTXO of another wallet. It moves the asset on this UTXO to the
    /// recipients of this asset in the map, or it commits to operations of another contract. Every
    /// recipient is an out-of-band one.
    ///
    /// The signed PSBT, which lacks the signature of the other wallet, needs to be fed to the
    /// [`send_end`](Wallet::send_end) function. [`complete_signed_tx`](Wallet::complete_signed_tx)
    /// needs to come before the last ACK.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    #[cfg(feature = "_online")]
    pub fn exchange_begin(
        &mut self,
        online: Online,
        recipient_map: HashMap<String, Vec<Recipient>>,
        exchange: Exchange,
        fee_rate: u64,
        min_confirmations: u8,
        expiration_timestamp: u64,
    ) -> Result<SendBeginResult, Error> {
        info!(self.logger(), "Exchanging (begin)...");
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let begin_op_data = self.send_begin_impl(
            &txn,
            recipient_map,
            false,
            fee_rate,
            min_confirmations,
            Some(expiration_timestamp as i64),
            None,
            false,
            Some(&exchange),
        )?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        info!(self.logger(), "Exchange (begin) completed");
        Ok(SendBeginResult {
            psbt: begin_op_data.psbt.to_string(),
            batch_transfer_idx: begin_op_data.batch_transfer_idx,
            details: SendDetails {
                fascia_path: self.begun_fascia_path(&begin_op_data),
                min_confirmations,
                entropy: begin_op_data.info_batch_transfer.entropy,
                is_donation: false,
            },
        })
    }

    /// Reserve the vanilla UTXOs that a PSBT spends, as [`send_btc_begin`](Wallet::send_btc_begin)
    /// does for its own one. The PSBT can also spend UTXOs of another wallet.
    /// [`abort_pending_vanilla_tx`](Wallet::abort_pending_vanilla_tx) releases them.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    #[cfg(feature = "_online")]
    pub fn reserve_vanilla_inputs(&self, psbt: &str) -> Result<(), Error> {
        info!(self.logger(), "Reserving vanilla inputs...");
        let psbt = Psbt::from_str(psbt)?;
        let txn = self.database().begin_transaction()?;
        self.reserve_vanilla_txos(&txn, &psbt, WalletTransactionType::SendBtc)?;
        self.update_backup_info(&txn, false)?;
        txn.commit()?;
        info!(self.logger(), "Reserve vanilla inputs completed");
        Ok(())
    }

    /// Get the proof that the TX of an exchange which has begun commits to the operations of a
    /// contract that this wallet does not know.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    #[cfg(feature = "_online")]
    pub fn exchange_proof(
        &self,
        txid: &str,
        contract_id: ContractId,
    ) -> Result<MerkleProof, Error> {
        let internal = |details: String| Error::Internal { details };
        let file = fs::File::open(self.get_transfer_dir(txid).join(FASCIA_FILE))?;
        // a fascia starts with its witness
        let mut reader = StrictReader::with(StreamReader::new::<FASCIA_MAX_LEN>(file));
        let witness =
            SealWitness::strict_decode(&mut reader).map_err(|e| internal(e.to_string()))?;
        witness
            .mpc_merkle_block
            .to_merkle_proof(contract_id.into())
            .map_err(|e| internal(e.to_string()))
    }

    /// Replace the signed TX of an exchange that has been ended with the one that has the
    /// signatures of both wallets.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    #[cfg(feature = "_online")]
    pub fn complete_signed_tx(&self, signed_tx: &BdkTransaction) -> Result<(), Error> {
        let txid = signed_tx.compute_txid().to_string();
        let tx_file = self.get_transfer_dir(&txid).join(SIGNED_TX_FILE);
        if !tx_file.exists() {
            return Err(Error::UnknownTransfer { txid });
        }
        let tx_bytes = bdk_wallet::bitcoin::consensus::encode::serialize(signed_tx);
        atomic_write(&tx_file, hex::encode(tx_bytes).as_bytes())?;
        Ok(())
    }

    /// Save a TX that another wallet prepared with [`exchange_begin`](Wallet::exchange_begin) and
    /// that has the signatures of both wallets, as the send of the asset that this wallet gives.
    /// A refresh broadcasts it if it's missing. Saving it again returns the same batch transfer,
    /// unless [`fail_exchange`](Wallet::fail_exchange) has ended it.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    #[cfg(feature = "_online")]
    pub fn save_exchange(
        &mut self,
        online: Online,
        signed_tx: &BdkTransaction,
        asset_id: String,
        min_confirmations: u8,
    ) -> Result<i32, Error> {
        info!(self.logger(), "Saving an exchange...");
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let txid = signed_tx.compute_txid().to_string();
        let known = txn.get_batch_transfers_by_txid(&txid)?;
        if let Some(batch_transfer) = known.into_iter().find(|bt| !bt.incoming && !bt.failed()) {
            return Ok(batch_transfer.idx);
        }

        let mut txo_idxs = vec![];
        for input in &signed_tx.input {
            txo_idxs.extend(txn.get_txo(&input.previous_output.into())?.map(|t| t.idx));
        }
        let db_data = txn.get_db_data(false)?;
        let asset_transfer_idxs: HashSet<i32> = db_data
            .asset_transfers
            .iter()
            .filter(|at| at.asset_id.as_deref() == Some(asset_id.as_str()))
            .map(|at| at.idx)
            .collect();
        let given = txn
            .get_colorings_by_txo_idxs(txo_idxs)?
            .into_iter()
            .filter(|c| c.r#type != ColoringType::Input)
            .find(|c| asset_transfer_idxs.contains(&c.asset_transfer_idx));
        let Some(given) = given else {
            return Err(Error::InsufficientAssignments {
                asset_id,
                available: AssignmentsCollection::default(),
            });
        };

        let transfer_dir = self.get_transfer_dir(&txid);
        create_dir_synced(&transfer_dir)?;
        let tx_bytes = bdk_wallet::bitcoin::consensus::encode::serialize(signed_tx);
        atomic_write(
            &transfer_dir.join(SIGNED_TX_FILE),
            hex::encode(tx_bytes).as_bytes(),
        )?;

        let batch_transfer_idx = txn.set_batch_transfer(DbBatchTransferActMod {
            txid: ActiveValue::Set(Some(txid)),
            status: ActiveValue::Set(TransferStatus::WaitingConfirmations),
            created_at: ActiveValue::Set(now().unix_timestamp()),
            min_confirmations: ActiveValue::Set(min_confirmations),
            incoming: ActiveValue::Set(false),
            ..Default::default()
        })?;
        let asset_transfer_idx = txn.set_asset_transfer(DbAssetTransferActMod {
            user_driven: ActiveValue::Set(true),
            batch_transfer_idx: ActiveValue::Set(batch_transfer_idx),
            asset_id: ActiveValue::Set(Some(asset_id)),
            transition_type: ActiveValue::Set(Some(TypeOfTransition::Transfer)),
            ..Default::default()
        })?;
        txn.set_coloring(DbColoringActMod {
            txo_idx: ActiveValue::Set(given.txo_idx),
            asset_transfer_idx: ActiveValue::Set(asset_transfer_idx),
            r#type: ActiveValue::Set(ColoringType::Input),
            assignment: ActiveValue::Set(given.assignment.clone()),
            ..Default::default()
        })?;
        txn.set_transfer(DbTransferActMod {
            asset_transfer_idx: ActiveValue::Set(asset_transfer_idx),
            requested_assignment: ActiveValue::Set(Some(given.assignment)),
            recipient_encryption: ActiveValue::Set(Encryption::Unsupported),
            ..Default::default()
        })?;
        self.apply_signed_tx(&txn, signed_tx)?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        info!(self.logger(), "Save exchange completed");
        Ok(batch_transfer_idx)
    }

    /// End an exchange saved with [`save_exchange`](Wallet::save_exchange) whose TX can never
    /// confirm, because another TX has spent an input of it: this wallet has the asset again, and a
    /// receive with the same TX fails. A refresh doesn't end an exchange, as the caller decides when
    /// the other TX is final.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    #[cfg(feature = "_online")]
    pub fn fail_exchange(&mut self, online: Online, txid: String) -> Result<(), Error> {
        info!(self.logger(), "Failing an exchange...");
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let known = txn.get_batch_transfers_by_txid(&txid)?;
        for batch_transfer in known.iter().filter(|bt| bt.waiting()) {
            self.fail_dead_transfer(&txn, batch_transfer)?;
        }
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        info!(self.logger(), "Fail exchange completed");
        Ok(())
    }

    /// Consume an RGB fascia.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    pub fn consume_fascia(
        &self,
        fascia: Fascia,
        witness_ord: Option<WitnessOrd>,
    ) -> Result<(), Error> {
        info!(self.logger(), "Consuming fascia...");
        let txn = self.database().begin_transaction()?;
        self.rgb_stock(&txn)?
            .consume_fascia(fascia.clone(), witness_ord)?;
        txn.commit()?;
        info!(self.logger(), "Consume fascia completed");
        Ok(())
    }

    /// Get the height for a Bitcoin TX.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    #[cfg(feature = "_online")]
    pub fn get_tx_height(&self, online: Online, txid: String) -> Result<Option<u32>, Error> {
        info!(self.logger(), "Getting TX height...");
        self.check_online(online)?;
        let height = self.tx_height(txid)?;
        info!(self.logger(), "Get TX height completed");
        Ok(height)
    }

    /// Update RGB witnesses.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    #[cfg(feature = "_online")]
    pub fn update_witnesses(
        &self,
        online: Online,
        after_height: u32,
        force_witnesses: Vec<RgbTxid>,
    ) -> Result<UpdateRes, Error> {
        info!(self.logger(), "Updating witnesses...");
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let update_res = self.rgb_stock(&txn)?.update_witnesses(
            &self.blockchain_resolver(),
            after_height,
            force_witnesses,
        )?;
        txn.commit()?;
        info!(self.logger(), "Update witnesses completed");
        Ok(update_res)
    }

    /// Manually set the [`WitnessOrd`] of a witness TX.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    pub fn upsert_witness(
        &self,
        witness_id: RgbTxid,
        witness_ord: WitnessOrd,
    ) -> Result<(), Error> {
        let txn = self.database().begin_transaction()?;
        let mut stock = self.rgb_stock(&txn)?;
        stock.upsert_witness(witness_id, witness_ord)?;
        txn.commit()?;
        Ok(())
    }

    /// Import a new RGB contract into the RGB stock, extract its metadata and save it into the DB.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    #[cfg(feature = "_online")]
    pub fn save_new_asset(
        &self,
        online: Online,
        consignment: RgbTransfer,
        offchain_txid: String,
    ) -> Result<(), Error> {
        info!(self.logger(), "Saving new asset...");
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let mut stock = self.rgb_stock(&txn)?;

        let witness_id = RgbTxid::from_str(&offchain_txid).map_err(|_| Error::InvalidTxid)?;
        let asset_schema: AssetSchema = consignment.schema_id().try_into()?;
        let validation_config = ValidationConfig {
            chain_net: self.chain_net(),
            ..Default::default()
        };
        let valid_transfer = validate_consignment_internal(
            &consignment,
            Some(witness_id),
            &self.blockchain_resolver(),
            ClaimResolution::Evm(self.evm_rpc_urls()),
            &validation_config,
        )?;
        let valid_contract = valid_transfer.clone().into_valid_contract();

        self.save_new_asset_internal(
            &txn,
            &mut stock,
            asset_schema,
            valid_contract,
            Some(valid_transfer),
        )?;
        self.update_backup_info(&txn, false)?;
        txn.commit()?;

        info!(self.logger(), "Save new asset completed");
        Ok(())
    }

    /// Import the UDA contract at the provided path as an asset issued on a colored UTXO of this
    /// wallet: the genesis was built outside of the wallet, with a revealed seal on that UTXO.
    ///
    /// The UTXO must be known to the wallet, unspent and without RGB allocations.
    pub fn import_issued_uda(&self, contract_path: String) -> Result<AssetUDA, Error> {
        info!(self.logger(), "Importing issued UDA...");
        self.check_schema_support(&AssetSchema::Uda)?;
        let contract = Contract::load_file(&contract_path).map_err(|_| Error::InvalidContract {
            file_path: contract_path.clone(),
        })?;
        let schema: AssetSchema = contract.schema_id().try_into()?;
        if schema != AssetSchema::Uda {
            return Err(Error::InvalidContract {
                file_path: contract_path,
            });
        }
        let valid_contract = validate_consignment_internal(
            &contract,
            None,
            &DumbResolver,
            ClaimResolution::Resolver(None),
            &ValidationConfig {
                chain_net: self.chain_net(),
                ..Default::default()
            },
        )?;
        let contract_id = valid_contract.contract_id();
        let asset_id = contract_id.to_string();

        let txn = self.database().begin_transaction()?;
        if txn.get_asset(asset_id.clone())?.is_some() {
            return Err(Error::AssetAlreadyKnown { asset_id });
        }
        // the free colored UTXOs, by the same rule an issuance uses
        let unspents: Vec<LocalUnspent> = txn.get_rgb_allocations(
            txn.get_unspent_txos(txn.iter_txos()?)?,
            None,
            None,
            None,
            None,
        )?;
        let reserved = self.get_reserved_colored_outpoints(&txn)?;
        let free = self.get_available_allocations(unspents, &reserved, Some(0))?;

        let mut stock = self.rgb_stock(&txn)?;
        stock.import_contract(valid_contract.clone(), &DumbResolver)?;
        let mut issue_utxos = HashMap::new();
        for unspent in free {
            let outpoint: OutPoint = unspent.utxo.outpoint().into();
            if !stock
                .contract_assignments_for(contract_id, [outpoint])?
                .is_empty()
            {
                issue_utxos.insert(unspent.utxo.idx, vec![Assignment::NonFungible]);
            }
        }
        // the transaction is dropped, so the contract isn't kept in the stock
        if issue_utxos.is_empty() {
            return Err(Error::InsufficientAllocationSlots);
        }

        let asset_data = self.extract_asset_data(
            &stock,
            contract_id,
            AssetSchema::Uda,
            valid_contract.clone(),
            None,
        )?;
        let path = self.get_issue_consignment_path(&asset_id);
        atomic_write_with(&path, |tmp| Ok(valid_contract.save_file(tmp)?))?;
        let issue_data = IssueData {
            asset_data,
            valid_contract,
            #[cfg(feature = "_online")]
            contract_path: path,
            issue_utxos,
        };
        let asset = self.import_and_save_contract(&txn, &issue_data, &mut stock)?;
        let res = AssetUDA::from_issuance(&txn, self, &asset, &issue_data)?;
        self.update_backup_info(&txn, false)?;
        txn.commit()?;
        info!(self.logger(), "Import issued UDA completed");
        Ok(res)
    }

    /// Compose the consignment that proves the allocation of the asset on the provided UTXO, with
    /// the seal of that UTXO revealed, and save it to the provided path.
    pub fn export_allocation_proof(
        &self,
        asset_id: String,
        txid: String,
        vout: u32,
        destination_path: String,
    ) -> Result<(), Error> {
        let txn = self.database().begin_transaction()?;
        txn.check_asset_exists(asset_id.clone())?;
        let contract_id = ContractId::from_str(&asset_id).expect("asset ID in DB should be valid");
        let txid = RgbTxid::from_str(&txid).map_err(|_| Error::InvalidTxid)?;
        let (consignment, _) = self.rgb_stock(&txn)?.transfer(
            contract_id,
            [ExplicitSeal::with(txid, vout)],
            [],
            None,
            self.spv_resolver(),
        )?;
        consignment.save_file(&destination_path)?;
        Ok(())
    }

    /// List the unconfirmed transactions that spend vanilla outputs of this wallet and no colored
    /// one. A sync never drops them, also if the indexer does not report them any more.
    pub fn list_unconfirmed_vanilla_spends(&self) -> Vec<BdkTransaction> {
        let spk_index = self.bdk_wallet().spk_index();
        let spends = |tx: &BdkTransaction, keychain: KeychainKind| {
            tx.input.iter().any(|i| {
                matches!(spk_index.txout(i.previous_output), Some(((kc, _), _)) if kc == keychain)
            })
        };
        self.bdk_wallet()
            .transactions()
            .filter(|tx| matches!(tx.chain_position, ChainPosition::Unconfirmed { .. }))
            .map(|tx| tx.tx_node.tx.as_ref().clone())
            .filter(|tx| spends(tx, KeychainKind::Internal) && !spends(tx, KeychainKind::External))
            .collect()
    }

    /// Get a transaction that touches this wallet, also if no block and no mempool has it any more.
    pub fn find_transaction(&self, txid: &Txid) -> Option<BdkTransaction> {
        let tx = self.bdk_wallet().tx_graph().get_tx(*txid)?;
        Some(tx.as_ref().clone())
    }

    /// Scan both keychains with the provided stop gap behind their last revealed SPK, and save new
    /// colored UTXOs to the DB. It is one update, because BDK indexes the outputs of a TX only
    /// once, with the SPKs revealed until then.
    #[cfg(any(feature = "electrum", feature = "esplora"))]
    pub fn deep_scan(&mut self, online: Online, stop_gap: usize) -> Result<(), Error> {
        info!(self.logger(), "Scanning with stop gap {stop_gap}...");
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let pending_witness_scripts = self.reconcile_pending_witness(&txn)?;
        let request = self.bdk_wallet().start_full_scan();
        let update: Update = self.indexer().full_scan(request, stop_gap)?.into();
        self.bdk_wallet_mut()
            .apply_update(update)
            .map_err(|e| Error::FailedBdkSync {
                details: e.to_string(),
            })?;
        let options = SyncOptions {
            keychain: SyncKeychain::Colored,
            strategy: SyncStrategy::FullScan,
        };
        self.finish_sync(&txn, options, false, &pending_witness_scripts)?;
        self.persist_and_commit(txn)?;
        info!(self.logger(), "Scan completed");
        Ok(())
    }

    /// Forget an unconfirmed transaction that can never confirm, so that its other inputs are
    /// unspent again. It counts again if the indexer reports it later.
    pub fn evict_transaction(&mut self, txid: Txid) -> Result<(), Error> {
        let now = now().unix_timestamp() as u64;
        self.bdk_wallet_mut().apply_evicted_txs([(txid, now)]);
        let txn = self.database().begin_transaction()?;
        self.persist_and_commit(txn)
    }

    /// List the Bitcoin unspents of the vanilla wallet, using BDK's objects, filtered by
    /// `min_confirmations`.
    ///
    /// <div class="warning">This method is meant for special usage, for most cases the method
    /// <code>list_unspents</code> is sufficient</div>
    #[cfg(feature = "_online")]
    pub fn list_unspents_vanilla(
        &mut self,
        online: Online,
        min_confirmations: u8,
        skip_sync: bool,
    ) -> Result<Vec<LocalOutput>, Error> {
        info!(self.logger(), "Listing unspents vanilla...");
        let txn = self.database().begin_transaction()?;
        self.sync_if_requested(&txn, Some(online), skip_sync, KeychainKind::Internal)?;
        self.persist_and_commit(txn)?;

        let unspents = self.internal_unspents();

        let res = if min_confirmations > 0 {
            unspents
                .filter_map(|u| {
                    match self
                        .indexer()
                        .get_tx_confirmations(&u.outpoint.txid.to_string())
                    {
                        Ok(confirmations) => {
                            if let Some(confirmations) = confirmations
                                && confirmations >= min_confirmations as u64
                            {
                                return Some(Ok(u));
                            }
                            None
                        }
                        Err(e) => Some(Err(e)),
                    }
                })
                .collect::<Result<Vec<LocalOutput>, Error>>()
        } else {
            Ok(unspents.collect())
        };

        info!(self.logger(), "List unspents vanilla completed");
        res
    }

    /// Return whether the RGB asset with the provided ID is known to the wallet.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    pub fn is_asset_known(&self, contract_id: ContractId) -> Result<bool, Error> {
        let asset_id = contract_id.to_string();
        info!(
            self.logger(),
            "Checking if asset '{}' is known...", asset_id
        );
        let txn = self.database().begin_transaction()?;
        let known = txn.get_asset(asset_id)?.is_some();
        txn.commit()?;
        info!(self.logger(), "Check if asset is known completed");
        Ok(known)
    }

    /// List the media files for a given RGB asset.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    pub fn list_asset_media(&self, asset_id: String) -> Result<HashSet<Media>, Error> {
        info!(self.logger(), "Listing media for asset '{}'...", asset_id);
        let txn = self.database().begin_transaction()?;
        let asset = txn.check_asset_exists(asset_id)?;
        let token = match asset.schema {
            AssetSchema::Uda => self.get_asset_token(
                asset.idx,
                &txn.iter_media()?,
                &txn.iter_tokens()?,
                &txn.iter_token_medias()?,
            ),
            AssetSchema::Nia | AssetSchema::Cfa | AssetSchema::Ifa | AssetSchema::Bfa => None,
        };
        let medias = self.get_asset_medias(&txn, asset.media_idx, token)?;
        txn.commit()?;
        info!(self.logger(), "List asset media completed");
        Ok(medias)
    }

    /// Return the consignment file path for a send transfer of an asset.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    pub fn get_send_consignment_path(&self, asset_id: &str, transfer_id: &str) -> PathBuf {
        self.send_consignment_path(asset_id, transfer_id)
    }

    /// Complete the donation send operation by updating the DB only. This will also broadcast the
    /// transaction to update the DB with the new UTXOs and BDK.
    ///
    /// <div class="warning">This method is meant for special usage and is normally not needed, use
    /// it only if you know what you're doing</div>
    #[cfg(feature = "_online")]
    pub fn send_end_db_update_only(
        &mut self,
        online: Online,
        signed_psbt: String,
    ) -> Result<OperationResult, Error> {
        info!(self.logger(), "Sending (end) db update only...");
        self.check_online(online)?;
        let psbt = Psbt::from_str(&signed_psbt)?;
        let txn = self.database().begin_transaction()?;

        self.check_end_initiated(&txn, &psbt)?;
        let (txid, transfer_dir, info_contents, _) = self.get_transfer_end_data(&psbt)?;
        // the data must be of a donation send: another operation (including a non-donation send)
        // would be completed skipping its checks and steps
        if !info_contents.is_operation(&TypeOfTransition::Transfer) || !info_contents.donation {
            return Err(Error::WrongOperation { txid });
        }

        // this will also update the DB with the new UTXOs and BDK
        self.broadcast_psbt(&txn, &psbt)?;

        let consignment_hashes = self.consignment_hashes(&transfer_dir, &info_contents)?;
        let batch_transfer_idx = self.update_or_save_transfers(
            &txn,
            txid.clone(),
            &info_contents,
            TransferStatus::WaitingConfirmations,
            &consignment_hashes,
            true,
            &psbt,
        )?;

        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;

        info!(self.logger(), "Send (end) db update only completed");
        Ok(OperationResult {
            txid,
            batch_transfer_idx,
            entropy: info_contents.entropy,
        })
    }
}
