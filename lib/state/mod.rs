//! Sidechain state as of the current sidechain tip

use std::{
    borrow::{Borrow, Cow},
    collections::{HashMap, HashSet},
};

use fallible_iterator::FallibleIterator as _;
use heed::types::SerdeBincode;
use sneed::{
    DatabaseUnique, RoTxn, RwTxn, UnitKey,
    db::error::{self as db_error, Error as DbError},
    rwtxn::Error as RwTxnError,
};

use crate::{
    types::{
        self, Accumulator, AccumulatorDiff, AmountOverflowError,
        AmountUnderflowError, Authorized, AuthorizedTransaction, BlockHash,
        Body, Coinbase, CoinbaseTxid, FilledTransaction, GetValue, Header,
        InPoint, M6id, MerkleRoot, OutPoint, OutPointKey, Output,
        PointedOutput, PointedOutputRef, SpentOutput, Transaction,
        TransparentAddress, UtreexoNodeHash, UtreexoProof, VERSION, Version,
        WithdrawalBundle, WithdrawalBundleStatus,
        authorization::{self, BatchVerificationContext},
        proto::mainchain::TwoWayPegData,
        state::{KnownWithdrawalBundle, WithdrawalBundleInfo},
        transaction::outpoint::{COINBASE_MATURITY, DEPOSIT_MATURITY},
    },
    util::Watchable,
};

mod block;
pub mod error;
pub use error::Error;
mod orchard;
pub use orchard::Orchard;
#[cfg(test)]
mod orchard_anchor_tests;
mod rollback;
use rollback::RollBack;
mod two_way_peg_data;

/// Gap (in sidechain blocks) between an unsuccessful withdrawal bundle
/// (one that failed, or a stale pending bundle that was dropped without
/// being submitted) and the construction of the next bundle.
/// Also used as the submission timeout for pending bundles.
pub const WITHDRAWAL_BUNDLE_FAILURE_GAP: u32 = 4;

/// Prevalidated block data containing computed values from validation
/// to avoid redundant computation during connection
pub struct PrevalidatedBlock {
    pub filled_transactions: Vec<FilledTransaction>,
    pub computed_merkle_root: MerkleRoot,
    pub total_fees: bitcoin::Amount,
    pub coinbase_value: bitcoin::Amount,
    pub next_height: u32, // Precomputed next height to avoid DB read in write txn
    pub accumulator_diff: types::AccumulatorDiff,
}

#[derive(Clone)]
pub struct State {
    /// Sidechain heights for each coinbase txid
    pub coinbase_height:
        DatabaseUnique<SerdeBincode<CoinbaseTxid>, SerdeBincode<u32>>,
    /// deposit blocks and the height at which they were applied, keyed sequentially
    pub deposit_blocks: DatabaseUnique<
        SerdeBincode<u32>,
        SerdeBincode<(bitcoin::BlockHash, u32)>,
    >,
    /// Mainchain heights for each deposit txid
    pub deposit_mainchain_height:
        DatabaseUnique<SerdeBincode<bitcoin::Txid>, SerdeBincode<u32>>,
    /// Dropped pending withdrawal bundles (most recent last)
    dropped_withdrawal_bundles:
        DatabaseUnique<UnitKey, SerdeBincode<RollBack<M6id>>>,
    /// Current height
    height: DatabaseUnique<UnitKey, SerdeBincode<u32>>,
    /// Latest failed (known) withdrawal bundle
    latest_failed_withdrawal_bundle:
        DatabaseUnique<UnitKey, SerdeBincode<RollBack<M6id>>>,
    /// Orchard DBs
    pub orchard: Orchard,
    /// Pending withdrawal bundle. MUST exist in withdrawal_bundles
    pub pending_withdrawal_bundle: DatabaseUnique<UnitKey, SerdeBincode<M6id>>,
    pub stxos: DatabaseUnique<OutPointKey, SerdeBincode<SpentOutput>>,
    /// Current tip
    tip: DatabaseUnique<UnitKey, SerdeBincode<BlockHash>>,
    pub utreexo_accumulator: DatabaseUnique<UnitKey, SerdeBincode<Accumulator>>,
    pub utxos: DatabaseUnique<OutPointKey, SerdeBincode<Output>>,
    _version: DatabaseUnique<UnitKey, SerdeBincode<Version>>,
    /// withdrawal bundle event blocks and the height at which they were applied, keyed sequentially
    pub withdrawal_bundle_event_blocks: DatabaseUnique<
        SerdeBincode<u32>,
        SerdeBincode<(bitcoin::BlockHash, u32)>,
    >,
    /// Withdrawal bundles and their status.
    /// Some withdrawal bundles may be unknown.
    /// in which case they are `None`.
    withdrawal_bundles: DatabaseUnique<
        SerdeBincode<M6id>,
        SerdeBincode<(WithdrawalBundleInfo, RollBack<WithdrawalBundleStatus>)>,
    >,
}

impl State {
    pub const NUM_DBS: u32 = Orchard::NUM_DBS + 14;

    pub fn new<Tls>(env: &sneed::Env<Tls>) -> Result<Self, Error> {
        let mut rwtxn = env.write_txn()?;
        let coinbase_height =
            DatabaseUnique::create(env, &mut rwtxn, "coinbase_height")?;
        let deposit_blocks =
            DatabaseUnique::create(env, &mut rwtxn, "deposit_blocks")?;
        let deposit_mainchain_height = DatabaseUnique::create(
            env,
            &mut rwtxn,
            "deposit_mainchain_height",
        )?;
        let dropped_withdrawal_bundles = DatabaseUnique::create(
            env,
            &mut rwtxn,
            "dropped_withdrawal_bundles",
        )?;
        let height = DatabaseUnique::create(env, &mut rwtxn, "height")?;
        let latest_failed_withdrawal_bundle = DatabaseUnique::create(
            env,
            &mut rwtxn,
            "latest_failed_withdrawal_bundle",
        )?;
        let orchard = Orchard::new(env, &mut rwtxn)?;
        let pending_withdrawal_bundle = DatabaseUnique::create(
            env,
            &mut rwtxn,
            "pending_withdrawal_bundle",
        )?;
        let stxos = DatabaseUnique::create(env, &mut rwtxn, "stxos")?;
        let tip = DatabaseUnique::create(env, &mut rwtxn, "tip")?;
        let utreexo_accumulator =
            DatabaseUnique::create(env, &mut rwtxn, "utreexo_accumulator")?;
        if !utreexo_accumulator.contains_key(&rwtxn, &())? {
            utreexo_accumulator.put(
                &mut rwtxn,
                &(),
                &Accumulator::default(),
            )?;
        }
        let utxos = DatabaseUnique::create(env, &mut rwtxn, "utxos")?;
        let version = DatabaseUnique::create(env, &mut rwtxn, "state_version")?;
        match version.try_get(&rwtxn, &())? {
            Some(db_version)
                if db_version
                    < Version {
                        major: 0,
                        minor: 19,
                        patch: 0,
                    } =>
            {
                return Err(Error::IncompatibleVersion {
                    version: db_version,
                    db_path: env.path().to_path_buf(),
                });
            }
            Some(_) => (),
            None => version.put(&mut rwtxn, &(), &*VERSION)?,
        };
        let withdrawal_bundle_event_blocks = DatabaseUnique::create(
            env,
            &mut rwtxn,
            "withdrawal_bundle_event_blocks",
        )?;
        let withdrawal_bundles =
            DatabaseUnique::create(env, &mut rwtxn, "withdrawal_bundles")?;
        rwtxn.commit().map_err(RwTxnError::from)?;
        Ok(Self {
            coinbase_height,
            deposit_blocks,
            deposit_mainchain_height,
            dropped_withdrawal_bundles,
            height,
            latest_failed_withdrawal_bundle,
            orchard,
            pending_withdrawal_bundle,
            stxos,
            tip,
            utreexo_accumulator,
            utxos,
            _version: version,
            withdrawal_bundle_event_blocks,
            withdrawal_bundles,
        })
    }

    pub fn try_get_tip(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Option<BlockHash>, db_error::TryGet> {
        let tip = self.tip.try_get(rotxn, &())?;
        Ok(tip)
    }

    pub fn try_get_height(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Option<u32>, db_error::TryGet> {
        let height = self.height.try_get(rotxn, &())?;
        Ok(height)
    }

    pub fn get_stxos_by_addresses(
        &self,
        rotxn: &RoTxn,
        addresses: &HashSet<TransparentAddress>,
    ) -> Result<HashMap<OutPoint, SpentOutput>, db_error::Iter> {
        let stxos: HashMap<OutPoint, _> = self
            .stxos
            .iter(rotxn)?
            .filter_map(|(key, output)| {
                if addresses.contains(&output.output.address) {
                    Ok(Some((key.into(), output)))
                } else {
                    Ok(None)
                }
            })
            .collect()?;
        Ok(stxos)
    }

    pub fn get_utxos(
        &self,
        rotxn: &RoTxn,
    ) -> Result<HashMap<OutPoint, Output>, db_error::Iter> {
        let utxos = self
            .utxos
            .iter(rotxn)?
            .map(|(outpoint_key, output)| {
                Ok((OutPoint::from(outpoint_key), output))
            })
            .collect()?;
        Ok(utxos)
    }

    pub fn get_utxos_by_addresses(
        &self,
        rotxn: &RoTxn,
        addresses: &HashSet<TransparentAddress>,
    ) -> Result<HashMap<OutPoint, Output>, db_error::Iter> {
        let utxos = self
            .utxos
            .iter(rotxn)?
            .filter(|(_, output)| Ok(addresses.contains(&output.address)))
            .map(|(outpoint_key, output)| {
                Ok((OutPoint::from(outpoint_key), output))
            })
            .collect()?;
        Ok(utxos)
    }

    /// Get the latest failed withdrawal bundle, and the height at which it failed
    pub fn get_latest_failed_withdrawal_bundle(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Option<(u32, M6id)>, db_error::TryGet> {
        let Some(latest_failed_m6id) =
            self.latest_failed_withdrawal_bundle.try_get(rotxn, &())?
        else {
            return Ok(None);
        };
        let latest_failed_m6id = latest_failed_m6id.latest().value;
        let (_bundle, bundle_status) = self.withdrawal_bundles.try_get(rotxn, &latest_failed_m6id)?
            .unwrap_or_else(||
                panic!("Inconsistent DBs: latest failed m6id {latest_failed_m6id} should exist in withdrawal_bundles")
            );
        let failed_height = bundle_status
            .iter()
            .rev()
            .find_map(|status| match status.value {
                WithdrawalBundleStatus::Failed => Some(status.height),
                WithdrawalBundleStatus::Confirmed
                | WithdrawalBundleStatus::Dropped
                | WithdrawalBundleStatus::Pending
                | WithdrawalBundleStatus::Submitted
                | WithdrawalBundleStatus::SubmittedUnexpected => None,
            })
            .unwrap_or_else(|| {
                panic!("missing failure status for {latest_failed_m6id}")
            });
        Ok(Some((failed_height, latest_failed_m6id)))
    }

    pub fn try_get_withdrawal_bundle(
        &self,
        rotxn: &RoTxn,
        m6id: &M6id,
    ) -> Result<
        Option<(WithdrawalBundleInfo, WithdrawalBundleStatus)>,
        db_error::TryGet,
    > {
        let Some((bundle_info, bundle_status)) =
            self.withdrawal_bundles.try_get(rotxn, m6id)?
        else {
            return Ok(None);
        };
        Ok(Some((bundle_info, bundle_status.latest().value)))
    }

    /// The withdrawal bundles this sidechain built, oldest first.
    pub fn known_withdrawal_bundles(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Vec<KnownWithdrawalBundle>, db_error::Iter> {
        let mut bundles: Vec<_> = self
            .withdrawal_bundles
            .iter(rotxn)?
            .filter_map(|(m6id, (info, status))| {
                let WithdrawalBundleInfo::Known(bundle) = info else {
                    return Ok(None);
                };
                let latest = status.latest();
                Ok(Some(KnownWithdrawalBundle {
                    m6id,
                    bundle,
                    height_created: status.earliest().height,
                    status: latest.value,
                    status_height: latest.height,
                }))
            })
            .collect()?;
        bundles.sort_by_key(|known| (known.height_created, known.m6id));
        Ok(bundles)
    }

    /// Get the current Utreexo accumulator
    pub fn get_accumulator(&self, rotxn: &RoTxn) -> Result<Accumulator, Error> {
        let accumulator = self
            .utreexo_accumulator
            .try_get(rotxn, &())?
            .unwrap_or_default();
        Ok(accumulator)
    }

    /// Regenerate utreexo proof for a tx
    pub fn regenerate_proof(
        &self,
        rotxn: &RoTxn,
        tx: &mut Transaction,
    ) -> Result<(), error::RegenerateProof> {
        let accumulator = self
            .utreexo_accumulator
            .try_get(rotxn, &())?
            .unwrap_or_default();
        let targets: Vec<_> = tx
            .inputs
            .iter()
            .map(|(_, utxo_hash)| utxo_hash.into())
            .collect();
        tx.proof = accumulator
            .prove(&targets)
            .map_err(error::RegenerateProof::Prove)?;
        Ok(())
    }

    /// Get a Utreexo proof for the provided utxos
    pub fn get_utreexo_proof<'a, Utxos>(
        &self,
        rotxn: &RoTxn,
        utxos: Utxos,
    ) -> Result<UtreexoProof, Error>
    where
        Utxos: IntoIterator<Item = &'a PointedOutput>,
    {
        let accumulator = self.get_accumulator(rotxn)?;
        let targets: Vec<UtreexoNodeHash> =
            utxos.into_iter().map(UtreexoNodeHash::from).collect();
        let proof = accumulator.prove(&targets)?;
        Ok(proof)
    }

    pub fn fill_transaction(
        &self,
        rotxn: &RoTxn,
        transaction: Cow<'_, Transaction>,
    ) -> Result<FilledTransaction, error::FillTransaction> {
        let mut spent_utxos = vec![];
        for (outpoint, _) in &transaction.inputs {
            let key = OutPointKey::from(outpoint);
            let utxo =
                self.utxos.try_get(rotxn, &key)?.ok_or(error::NoUtxo {
                    outpoint: *outpoint,
                })?;
            spent_utxos.push(utxo);
        }
        Ok(FilledTransaction {
            spent_utxos,
            transaction: transaction.into_owned(),
        })
    }

    pub fn fill_authorized_transaction(
        &self,
        rotxn: &RoTxn,
        transaction: AuthorizedTransaction,
    ) -> Result<Authorized<FilledTransaction>, error::FillTransaction> {
        let filled_tx =
            self.fill_transaction(rotxn, Cow::Owned(transaction.transaction))?;
        let authorizations = transaction.authorizations;
        Ok(Authorized {
            transaction: filled_tx,
            authorizations,
        })
    }

    /// Get pending withdrawal bundle and block height
    pub fn try_get_pending_withdrawal_bundle(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Option<(WithdrawalBundle, u32)>, Error> {
        let Some(m6id) = self.pending_withdrawal_bundle.try_get(rotxn, &())?
        else {
            return Ok(None);
        };
        let (bundle_info, bundle_status) =
            self.withdrawal_bundles.get(rotxn, &m6id)?;
        let bundle = match bundle_info {
            WithdrawalBundleInfo::Known(bundle) => bundle,
            WithdrawalBundleInfo::Unknown
            | WithdrawalBundleInfo::UnknownConfirmed { spend_utxos: _ } => {
                return Err(error::PendingWithdrawalBundleUnknown(m6id).into());
            }
        };
        let height = bundle_status.latest().height;
        Ok(Some((bundle, height)))
    }

    fn validate_utxo_hashes(
        transaction: &FilledTransaction,
    ) -> Result<(), error::UtxoHashMismatch> {
        for (outpoint, utxo_hash, output) in transaction.inputs() {
            let outpoint = *outpoint;
            let utxo_hash = *utxo_hash;
            let computed_utxo_hash =
                crate::types::hash(&PointedOutputRef { outpoint, output });
            if utxo_hash != computed_utxo_hash {
                return Err(error::UtxoHashMismatch {
                    computed: computed_utxo_hash,
                    outpoint,
                    input_hash: utxo_hash,
                });
            }
        }
        Ok(())
    }

    fn validate_tx_input_maturity(
        &self,
        rotxn: &RoTxn,
        main_height: u32,
        outpoint: &OutPoint,
    ) -> Result<(), error::ValidateFilledTransaction> {
        match outpoint {
            OutPoint::Coinbase { txid, vout: _ } => {
                let coinbase_height = self.coinbase_height.get(rotxn, txid)?;
                let spend_height =
                    self.try_get_height(rotxn)?.map_or(0, |height| height + 1);
                if let Some(height_diff) =
                    spend_height.checked_sub(coinbase_height)
                    && height_diff >= COINBASE_MATURITY
                {
                    Ok(())
                } else {
                    Err(error::ImmatureOutPoint::Coinbase.into())
                }
            }
            OutPoint::Deposit(bitcoin::OutPoint { txid, vout: _ }) => {
                let deposit_height =
                    self.deposit_mainchain_height.get(rotxn, txid)?;
                if let Some(height_diff) =
                    main_height.checked_sub(deposit_height)
                    && height_diff >= DEPOSIT_MATURITY
                {
                    Ok(())
                } else {
                    Err(error::ImmatureOutPoint::Deposit.into())
                }
            }
            OutPoint::Regular { .. }
            | OutPoint::UnsuccessfulWithdrawal { .. } => Ok(()),
        }
    }

    pub fn validate_filled_transaction(
        &self,
        rotxn: &RoTxn,
        main_height: u32,
        transaction: &FilledTransaction,
    ) -> Result<bitcoin::Amount, error::ValidateFilledTransaction> {
        let () = Self::validate_utxo_hashes(transaction)?;
        let mut value_in = bitcoin::Amount::ZERO;
        let mut value_out = bitcoin::Amount::ZERO;
        for (outpoint, _, utxo) in transaction.inputs() {
            let () =
                self.validate_tx_input_maturity(rotxn, main_height, outpoint)?;
            value_in = value_in
                .checked_add(utxo.get_value())
                .ok_or(AmountOverflowError)?;
        }
        for output in &transaction.transaction.outputs {
            value_out = value_out
                .checked_add(output.get_value())
                .ok_or(AmountOverflowError)?;
        }
        if let Some(orchard_bundle) =
            transaction.transaction.orchard_bundle.as_ref()
        {
            let value_balance = orchard_bundle.value_balance();
            if value_balance.is_positive() {
                value_in = value_in
                    .checked_add(value_balance.unsigned_abs())
                    .ok_or(AmountOverflowError)?;
            } else {
                value_out = value_out
                    .checked_add(value_balance.unsigned_abs())
                    .ok_or(AmountOverflowError)?;
            }
        }
        if value_out > value_in {
            return Err(error::ValidateFilledTransaction::NotEnoughValueIn);
        }
        value_in
            .checked_sub(value_out)
            .ok_or_else(|| AmountUnderflowError.into())
    }

    /// Validate the anchor of an orchard bundle against known historical roots.
    /// The empty anchor is only allowed if no spends exist.
    pub fn validate_orchard_anchor(
        &self,
        rotxn: &RoTxn,
        orchard_bundle: &types::orchard::Bundle<types::orchard::Authorized>,
    ) -> Result<(), error::ValidateOrchardAnchor> {
        let anchor = *orchard_bundle.anchor();
        if anchor == types::orchard::Anchor::empty_tree()
            && orchard_bundle.flags().spends_enabled()
        {
            return Err(error::ValidateOrchardAnchor::EmptyAnchor);
        }
        if !self
            .orchard
            .historical_roots()
            .contains_key(rotxn, &anchor)?
        {
            return Err(error::ValidateOrchardAnchor::InvalidAnchor { anchor });
        }
        Ok(())
    }

    pub fn validate_transaction(
        &self,
        rotxn: &RoTxn,
        batch_verification_ctxt: &BatchVerificationContext,
        main_height: u32,
        transaction: &AuthorizedTransaction,
    ) -> Result<bitcoin::Amount, error::ValidateTransaction> {
        let filled_transaction = self
            .fill_transaction(rotxn, Cow::Borrowed(&transaction.transaction))?;
        for (authorization, spent_utxo) in transaction
            .authorizations
            .iter()
            .zip(filled_transaction.spent_utxos.iter())
        {
            let auth_address = authorization.get_address();
            if auth_address != spent_utxo.address {
                let err =
                    error::ValidateTransaction::WrongVerifyingKeyForAddress {
                        address: spent_utxo.address,
                        vk_hash: auth_address,
                    };
                return Err(err);
            }
        }
        // Check anchor
        if let Some(orchard_bundle) =
            transaction.transaction.orchard_bundle.as_ref()
        {
            let () = self.validate_orchard_anchor(rotxn, orchard_bundle)?;
        }
        let () = authorization::verify_authorized_transaction(
            batch_verification_ctxt,
            transaction,
        )?;
        let fee = self.validate_filled_transaction(
            rotxn,
            main_height,
            &filled_transaction,
        )?;
        Ok(fee)
    }

    const LIMIT_GROWTH_EXPONENT: f64 = 1.04;

    pub fn body_sigops_limit(height: u32) -> usize {
        // Starting body size limit is 8MB = 8 * 1024 * 1024 B
        // 2 input 2 output transaction is 392 B
        // 2 * ceil(8 * 1024 * 1024 B / 392 B) = 42800
        const START: usize = 42800;
        let month = height / (6 * 24 * 30);
        if month < 120 {
            (START as f64 * Self::LIMIT_GROWTH_EXPONENT.powi(month as i32))
                .floor() as usize
        } else {
            // 1.04 ** 120 = 110.6625
            // So we are rounding up.
            START * 111
        }
    }

    // in bytes
    pub fn body_size_limit(height: u32) -> usize {
        // 8MB starting body size limit.
        const START: usize = 8 * 1024 * 1024;
        let month = height / (6 * 24 * 30);
        if month < 120 {
            (START as f64 * Self::LIMIT_GROWTH_EXPONENT.powi(month as i32))
                .floor() as usize
        } else {
            // 1.04 ** 120 = 110.6625
            // So we are rounding up.
            START * 111
        }
    }

    pub fn get_last_deposit_block_hash(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Option<bitcoin::BlockHash>, Error> {
        let block_hash = self
            .deposit_blocks
            .last(rotxn)?
            .map(|(_, (block_hash, _))| block_hash);
        Ok(block_hash)
    }

    pub fn get_last_withdrawal_bundle_event_block_hash(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Option<bitcoin::BlockHash>, Error> {
        let block_hash = self
            .withdrawal_bundle_event_blocks
            .last(rotxn)?
            .map(|(_, (block_hash, _))| block_hash);
        Ok(block_hash)
    }

    /// Get total sidechain wealth in Bitcoin
    pub fn sidechain_wealth(
        &self,
        rotxn: &RoTxn,
    ) -> Result<bitcoin::Amount, Error> {
        // Outpoints that bring value into the sidechain: mainchain
        // deposits, and outputs recreated from unsuccessful withdrawal
        // bundles, which re-enter the sidechain's accounting there.
        fn is_inflow_outpoint(outpoint: &OutPoint) -> bool {
            matches!(
                outpoint,
                OutPoint::Deposit(_) | OutPoint::UnsuccessfulWithdrawal { .. }
            )
        }
        let mut total_inflow_utxo_value = bitcoin::Amount::ZERO;
        self.utxos
            .iter(rotxn)?
            .map_err(|err| DbError::from(err).into())
            .for_each(|(outpoint_key, output)| {
                let outpoint = OutPoint::from(outpoint_key);
                if is_inflow_outpoint(&outpoint) {
                    total_inflow_utxo_value = total_inflow_utxo_value
                        .checked_add(output.get_value())
                        .ok_or(AmountOverflowError)?;
                }
                Ok::<_, Error>(())
            })?;
        let mut total_inflow_stxo_value = bitcoin::Amount::ZERO;
        let mut total_withdrawal_stxo_value = bitcoin::Amount::ZERO;
        self.stxos
            .iter(rotxn)?
            .map_err(|err| DbError::from(err).into())
            .for_each(|(outpoint_key, spent_output)| {
                let outpoint = OutPoint::from(outpoint_key);
                if is_inflow_outpoint(&outpoint) {
                    total_inflow_stxo_value = total_inflow_stxo_value
                        .checked_add(spent_output.output.get_value())
                        .ok_or(AmountOverflowError)?;
                }
                if let InPoint::Withdrawal { .. } = spent_output.inpoint {
                    total_withdrawal_stxo_value = total_withdrawal_stxo_value
                        .checked_add(spent_output.output.get_value())
                        .ok_or(AmountOverflowError)?;
                }
                Ok::<_, Error>(())
            })?;

        let total_wealth: bitcoin::Amount = total_inflow_utxo_value
            .checked_add(total_inflow_stxo_value)
            .ok_or(AmountOverflowError)?
            .checked_sub(total_withdrawal_stxo_value)
            .ok_or(AmountOverflowError)?;
        Ok(total_wealth)
    }

    #[inline(always)]
    pub fn validate_block(
        &self,
        rotxn: &RoTxn,
        batch_verification_ctxt: &BatchVerificationContext,
        header: &Header,
        prev_main_height: u32,
        body: &Body,
    ) -> Result<bitcoin::Amount, Error> {
        block::validate(
            batch_verification_ctxt,
            self,
            rotxn,
            header,
            prev_main_height,
            body,
        )
    }

    /// Returns data that must be archived in order to disconnect to the new
    /// tip.
    /// Returns `Ok(Some(_))` if connecting a block changed the orchard frontier.
    pub fn connect_block(
        &self,
        rwtxn: &mut RwTxn,
        header: &Header,
        body: &Body,
    ) -> Result<Option<types::orchard::Frontier>, error::ConnectBlock> {
        block::connect(self, rwtxn, header, body)
    }

    /// Prevalidate a block under a read transaction, computing values reused on connect.
    #[inline(always)]
    pub fn prevalidate_block(
        &self,
        rotxn: &RoTxn,
        batch_verification_ctxt: &BatchVerificationContext,
        header: &Header,
        prev_main_height: u32,
        body: &Body,
    ) -> Result<PrevalidatedBlock, Error> {
        block::prevalidate(
            batch_verification_ctxt,
            self,
            rotxn,
            header,
            prev_main_height,
            body,
        )
    }

    /// Connect a block using prevalidated data to avoid recomputation.
    #[inline(always)]
    pub fn connect_prevalidated_block(
        &self,
        rwtxn: &mut RwTxn,
        header: &Header,
        body: &Body,
        prevalidated: PrevalidatedBlock,
    ) -> Result<Option<types::orchard::Frontier>, error::ConnectBlock> {
        block::connect_prevalidated(self, rwtxn, header, body, prevalidated)
    }

    /// Connect a block header: update the tip, height, and coinbase
    /// height.
    /// MUST be applied AFTER the block's transactions, and BEFORE
    /// withdrawal bundle construction.
    pub fn connect_header(
        &self,
        rwtxn: &mut RwTxn,
        header: &Header,
    ) -> Result<(), Error> {
        block::connect_header(self, rwtxn, header)
    }

    /// Convenience: prevalidate then connect using the same write
    /// transaction, in production order: the block's transactions, then
    /// the header, then withdrawal bundle construction.
    /// 2WPD events MUST be connected BEFORE calling this function.
    pub fn apply_block(
        &self,
        rwtxn: &mut RwTxn,
        batch_verification_ctxt: &BatchVerificationContext,
        header: &Header,
        prev_main_height: u32,
        body: &Body,
    ) -> Result<Option<types::orchard::Frontier>, error::ConnectBlock> {
        let convert_err = |err| match err {
            Error::ImmatureOutPoint(err) => {
                error::ConnectBlock::ImmatureOutPoint(err)
            }
            Error::InvalidHeader(h) => error::ConnectBlock::InvalidHeader(h),
            Error::TooManySigops => error::ConnectBlock::TooManySigops,
            Error::BodyTooLarge => error::ConnectBlock::BodyTooLarge,
            Error::InvalidBody(b) => error::ConnectBlock::InvalidBody(b),
            Error::UtxoDoubleSpent => error::ConnectBlock::UtxoDoubleSpent,
            Error::UtreexoProofFailed { txid } => {
                error::ConnectBlock::ConnectTransaction {
                    txid,
                    source: error::ConnectTransaction::UtreexoProofFailed,
                }
            }
            Error::NotEnoughFees => error::ConnectBlock::NotEnoughFees,
            Error::WrongPubKeyForAddress => {
                error::ConnectBlock::WrongPubKeyForAddress
            }
            Error::Authorization(err) => {
                error::ConnectBlock::Authorization(err)
            }
            Error::UtreexoRootsMismatch => {
                error::ConnectBlock::UtreexoRootsMismatch
            }
            other => error::ConnectBlock::Other(Box::new(other)),
        };
        let prevalidated = self
            .prevalidate_block(
                rwtxn,
                batch_verification_ctxt,
                header,
                prev_main_height,
                body,
            )
            .map_err(convert_err)?;
        let frontier =
            self.connect_prevalidated_block(rwtxn, header, body, prevalidated)?;
        let () = self.connect_header(rwtxn, header).map_err(convert_err)?;
        let () = self
            .maybe_create_withdrawal_bundle(rwtxn)
            .map_err(convert_err)?;
        Ok(frontier)
    }

    /// Disconnect the tip block's body (txs and coinbase).
    /// The tip, height, and coinbase height are NOT rolled back here;
    /// see `disconnect_tip_header`.
    /// `prev_note_commitments_merkle_frontier` MUST be `Some(_)` iff
    /// the tip being disconnected changed the frontier.
    pub fn disconnect_tip_body(
        &self,
        rwtxn: &mut RwTxn,
        header: &Header,
        body: &Body,
        prev_note_commitments_merkle_frontier: Option<
            &types::orchard::Frontier,
        >,
    ) -> Result<(), Error> {
        block::disconnect_tip_body(
            self,
            rwtxn,
            header,
            body,
            prev_note_commitments_merkle_frontier,
        )
    }

    /// Disconnect the tip block's header: roll back the coinbase
    /// height, tip, and height.
    /// MUST be applied AFTER disconnecting the block's transactions and
    /// 2WPD.
    pub fn disconnect_tip_header(
        &self,
        rwtxn: &mut RwTxn,
        header: &Header,
    ) -> Result<(), Error> {
        block::disconnect_tip_header(self, rwtxn, header)
    }

    /// Connect 2WPD events (deposits, withdrawal bundle events, and
    /// dropping stale pending bundles).
    /// MUST be applied BEFORE the block's transactions.
    pub fn connect_two_way_peg_data(
        &self,
        rwtxn: &mut RwTxn,
        two_way_peg_data: &TwoWayPegData,
    ) -> Result<(), Error> {
        two_way_peg_data::connect(self, rwtxn, two_way_peg_data)
    }

    /// Disconnect 2WPD events.
    /// MUST be applied AFTER disconnecting the block's transactions.
    pub fn disconnect_two_way_peg_data(
        &self,
        rwtxn: &mut RwTxn,
        two_way_peg_data: &TwoWayPegData,
    ) -> Result<(), Error> {
        two_way_peg_data::disconnect(self, rwtxn, two_way_peg_data)
    }

    /// Construct a new pending withdrawal bundle if due, spending the
    /// selected withdrawal outputs.
    /// MUST be applied AFTER the block's transactions.
    pub fn maybe_create_withdrawal_bundle(
        &self,
        rwtxn: &mut RwTxn,
    ) -> Result<(), Error> {
        two_way_peg_data::maybe_create_withdrawal_bundle(self, rwtxn)
    }

    /// Undo a withdrawal bundle constructed at the current height,
    /// unspending its selected outputs.
    /// MUST be applied BEFORE disconnecting the block's transactions.
    pub fn disconnect_withdrawal_bundle_creation(
        &self,
        rwtxn: &mut RwTxn,
    ) -> Result<(), Error> {
        two_way_peg_data::disconnect_withdrawal_bundle_creation(self, rwtxn)
    }

    /// Simulate withdrawal bundle construction at `block_height`:
    /// compute the accumulator diff that constructing a new bundle
    /// would produce, from the current UTXO set, the block's
    /// transactions, and coinbase.
    /// Read-only; used to compute header roots, which commit to the
    /// post-events + post-txs + post-construction accumulator.
    pub fn simulate_withdrawal_bundle_construction<Tx>(
        &self,
        rotxn: &RoTxn,
        block_height: u32,
        filled_transactions: &[Tx],
        coinbase: &Coinbase,
        coinbase_txid: CoinbaseTxid,
    ) -> Result<AccumulatorDiff, Error>
    where
        Tx: Borrow<FilledTransaction>,
    {
        two_way_peg_data::simulate_withdrawal_bundle_construction(
            self,
            rotxn,
            block_height,
            filled_transactions,
            coinbase,
            coinbase_txid,
        )
    }

    /// Check whether a stale pending bundle would be dropped while
    /// connecting 2WPD events at `block_height`.
    pub fn stale_pending_bundle_drop_due(
        &self,
        rotxn: &RoTxn,
        block_height: u32,
    ) -> Result<bool, Error> {
        let Some((_bundle, pending_height)) =
            self.try_get_pending_withdrawal_bundle(rotxn)?
        else {
            return Ok(false);
        };
        Ok(block_height - pending_height >= WITHDRAWAL_BUNDLE_FAILURE_GAP)
    }
}

impl Watchable<()> for State {
    type WatchStream = tokio_stream::wrappers::WatchStream<()>;

    /// Get a signal that notifies whenever the tip changes
    fn watch(&self) -> Self::WatchStream {
        tokio_stream::wrappers::WatchStream::new(self.tip.watch().clone())
    }
}

#[cfg(test)]
mod test {
    use crate::{
        state::State,
        types::{
            InPoint, OutPoint, OutPointKey, Output, OutputContent, SpentOutput,
            TransparentAddress,
        },
    };

    fn temp_dir(test_name: &str) -> anyhow::Result<temp_dir::TempDir> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let res = temp_dir::TempDir::with_prefix(format!(
            "thunder-orchard-{test_name}-{}-{nanos}",
            std::process::id()
        ))?;
        Ok(res)
    }

    // open a fresh state-backed env in a unique temp dir
    pub fn temp_env(
        test_name: &str,
    ) -> anyhow::Result<(temp_dir::TempDir, sneed::Env)> {
        let temp_dir = temp_dir(test_name)?;
        let mut opts = heed::EnvOpenOptions::new();
        opts.map_size(64 * 1024 * 1024).max_dbs(State::NUM_DBS);
        let env = unsafe { sneed::Env::open(&opts, temp_dir.path()) }?;
        Ok((temp_dir, env))
    }

    pub fn fresh_state(
        test_name: &str,
    ) -> anyhow::Result<(temp_dir::TempDir, sneed::Env, State)> {
        let (temp_dir, env) = temp_env(test_name)?;
        let state = State::new(&env)?;
        Ok((temp_dir, env, state))
    }

    /// Create a value output
    pub fn value_output(address: TransparentAddress, sats: u64) -> Output {
        Output {
            address,
            content: OutputContent::Value(bitcoin::Amount::from_sat(sats)),
        }
    }

    #[test]
    fn sidechain_wealth() -> anyhow::Result<()> {
        use std::str::FromStr;

        use bitcoin::hashes::Hash as _;

        let (_temp_dir, env, state) = fresh_state("sidechain-wealth")?;
        {
            let mut rwtxn = env.write_txn()?;

            // One unspent DEPOSIT UTXO: 50 sats.
            let deposit_utxo_op = OutPoint::Deposit(bitcoin::OutPoint {
                txid: bitcoin::Txid::from_str(
                    "0000000000000000000000000000000000000000000000000000000000000001",
                )?,
                vout: 0,
            });
            state.utxos.put(
                &mut rwtxn,
                &OutPointKey::from(&deposit_utxo_op),
                &value_output(TransparentAddress::ALL_ZEROS, 50),
            )?;

            // Two spent DEPOSIT STXOs: 100 + 100 sats.
            for (i, sats) in [(2u8, 100u64), (3u8, 100u64)] {
                let op = OutPoint::Deposit(bitcoin::OutPoint {
                    txid: bitcoin::Txid::from_byte_array([i; 32]),
                    vout: 0,
                });
                let stxo = SpentOutput {
                    output: value_output(TransparentAddress::ALL_ZEROS, sats),
                    inpoint: InPoint::Regular {
                        txid: [i; 32].into(),
                        vin: 0,
                    },
                };
                state
                    .stxos
                    .put(&mut rwtxn, &OutPointKey::from(&op), &stxo)?;
            }

            // Two WITHDRAWAL STXOs: 10 + 10 sats
            for (i, sats) in [(4u8, 10u64), (5u8, 10u64)] {
                let op = OutPoint::Regular {
                    txid: [i; 32].into(),
                    vout: 0,
                };
                let stxo = SpentOutput {
                    output: value_output(TransparentAddress::ALL_ZEROS, sats),
                    inpoint: InPoint::Withdrawal {
                        m6id: crate::types::M6id(
                            bitcoin::Txid::from_byte_array([i; 32]),
                        ),
                    },
                };
                state
                    .stxos
                    .put(&mut rwtxn, &OutPointKey::from(&op), &stxo)?;
            }

            rwtxn.commit()?;
        }

        let rotxn = env.read_txn()?;
        let sidechain_wealth = state.sidechain_wealth(&rotxn)?;

        // Correct value: deposit UTXO 50 + deposit STXOs 200 - withdrawal
        // STXOs 20 = 230 sats.
        let expected_sidechain_wealth = bitcoin::Amount::from_sat(230);
        anyhow::ensure!(
            sidechain_wealth == expected_sidechain_wealth,
            "Expected sidechain wealth ({}), but computed ({})",
            expected_sidechain_wealth,
            sidechain_wealth,
        );
        Ok(())
    }
}
