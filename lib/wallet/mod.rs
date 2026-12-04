use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    rc::Rc,
};

use ::orchard::keys::{FullViewingKey, IncomingViewingKey, OutgoingViewingKey};
use bip32ish::U31;
use bitcoin::{Amount, amount::CheckedSum as _};
use fallible_iterator::FallibleIterator as _;
use futures::{Stream, StreamExt};
use hashlink::LinkedHashMap;
use heed::{
    byteorder::BigEndian,
    types::{Bytes, SerdeBincode, U8, U32},
};
use jiff::{
    SignedDuration, Timestamp, ToSpan as _,
    civil::{DateTime, Time, Weekday},
    tz::TimeZone,
};
use parking_lot::RwLock;
use rand::SeedableRng;
use rayon::prelude::ParallelSliceMut;
use sneed::{
    DbError, EnvError, RoTxnError, RwTxnError, UnitKey, db, env, rotxn, rwtxn,
};
use thiserror::Error;
use tokio_stream::{StreamMap, wrappers::WatchStream};
use transitive::Transitive;

use crate::{
    types::{
        Accumulator, AmountOverflowError, AmountUnderflowError,
        AuthorizationError, AuthorizedTransaction, BlockHash, Body,
        CoinbaseTxid, GetValue as _, Header, InPoint, OutPoint, Output,
        OutputContent, PointedOutput, SpentOutput, THIS_SIDECHAIN, Transaction,
        TransparentAddress, Txid, UtreexoError, UtreexoNodeHash, VERSION,
        Version,
        authorization::{
            self, Authorization, SigningKey, VerifyingKey, get_address,
        },
        orchard::{self, ShardTree, ShardTreeDb, ShardTreeDbTxn},
        transaction::{
            self,
            outpoint::{COINBASE_MATURITY, DEPOSIT_MATURITY},
        },
        wallet::{Balance, CoinSelectionHeights, WalletUtxo},
    },
    util::Watchable,
};

pub mod bip32;

#[allow(clippy::duplicated_attributes)]
#[derive(Debug, Error, Transitive)]
#[transitive(
    from(bip32::HardenedDeriveError, bip32::Error),
    from(bip32::NonHardenedDeriveError, bip32::Error),
    from(db::error::Clear, DbError),
    from(db::error::Delete, DbError),
    from(db::error::Get, DbError),
    from(db::error::IterInit, DbError),
    from(db::error::IterItem, DbError),
    from(db::error::Last, DbError),
    from(db::error::Put, DbError),
    from(db::error::TryGet, DbError),
    from(env::error::CreateDb, EnvError),
    from(env::error::OpenEnv, EnvError),
    from(env::error::ReadTxn, EnvError),
    from(env::error::WriteTxn, EnvError),
    from(rotxn::error::Commit, RoTxnError),
    from(rwtxn::error::Commit, RwTxnError)
)]
pub enum Error {
    #[error("address {address} does not exist")]
    AddressDoesNotExist {
        address: crate::types::TransparentAddress,
    },
    #[error(transparent)]
    AmountOverflow(#[from] AmountOverflowError),
    #[error(transparent)]
    AmountUnderflow(#[from] AmountUnderflowError),
    #[error("authorization error")]
    Authorization(#[from] AuthorizationError),
    #[error("bip32 error")]
    Bip32(#[from] bip32::Error),
    #[error("Error creating orchard note commitments DBs")]
    CreateOrchardNoteCommitmentsDb(#[from] orchard::CreateShardTreeDbError),
    #[error(transparent)]
    Db(Box<DbError>),
    #[error("Database env error")]
    DbEnv(#[from] EnvError),
    #[error("Database read error")]
    DbRead(#[from] RoTxnError),
    #[error("Database write error")]
    DbWrite(#[from] RwTxnError),
    #[error(
        "Incompatible DB version ({}). Please clear the DB (`{}`) and re-sync",
        .version,
        .db_path.display()
    )]
    IncompatibleVersion { version: Version, db_path: PathBuf },
    #[error("io error")]
    Io(#[from] std::io::Error),
    #[error("no index for address {address}")]
    NoIndex { address: TransparentAddress },
    #[error(
        "wallet does not have a seed (set with RPC `set-seed-from-mnemonic`)"
    )]
    NoSeed,
    #[error("not enough funds")]
    NotEnoughFunds,
    #[error("no transfer destination")]
    NoTransferDestination,
    #[error("utxo does not exist")]
    NoUtxo,
    #[error("Orchard balance error")]
    OrchardBalance(#[from] orchard::BalanceError),
    #[error("Orchard bundle builder error")]
    OrchardBuilder(#[from] orchard::BuildError),
    #[error("Orchard output error")]
    OrchardOutput(#[from] orchard::OutputError),
    #[error("Orchard ShardTree error")]
    OrchardShardTree(#[from] orchard::ShardTreeError),
    #[error(
        "Failed to truncate orchard shard tree to checkpoint `{checkpoint:?}`"
    )]
    OrchardShardTreeTruncate { checkpoint: Option<BlockHash> },
    #[error("Orchard ShardTreeStore error")]
    OrchardShardTreeStore(#[from] orchard::ShardTreeStoreError),
    #[error("Orchard spend error")]
    OrchardSpend(#[from] orchard::SpendError),
    #[error("failed to parse mnemonic seed phrase")]
    ParseMnemonic(#[source] bip39::ErrorKind),
    #[error("seed has already been set")]
    SeedAlreadyExists,
    #[error(transparent)]
    Utreexo(#[from] UtreexoError),
    #[error("zip32 error")]
    Zip32(#[from] ::orchard::zip32::Error),
}

impl From<DbError> for Error {
    fn from(err: DbError) -> Self {
        Self::Db(Box::new(err))
    }
}

impl From<orchard::shardtree_db::db_txn::CommitError> for Error {
    fn from(err: orchard::shardtree_db::db_txn::CommitError) -> Self {
        match err {
            orchard::shardtree_db::db_txn::CommitError::Ro(err) => err.into(),
            orchard::shardtree_db::db_txn::CommitError::Rw(err) => err.into(),
        }
    }
}

/// Number of checkpoints behind the tip to anchor shielded spends against,
/// rather than the tip itself. A non-tip anchor avoids pinning a spend to the
/// latest block (a timing correlator) and is reorg-safe. Notes newer than this
/// many checkpoints are not yet spendable, so this trades spend latency for
/// timing privacy; it is a tunable policy, not a consensus rule. When the tree
/// has fewer checkpoints, the deepest available one is used.
const ANCHOR_CHECKPOINT_DEPTH: usize = 3;

/// Returns the deepest checkpoint depth in `0..=max_depth` for which a
/// checkpoint exists, or `None` if the tree has no checkpoints. This anchors
/// shielded spends `max_depth` checkpoints behind the tip, falling back to a
/// shallower checkpoint while the tree is still young.
fn deepest_available_anchor_depth<E>(
    max_depth: usize,
    mut has_checkpoint_at_depth: impl FnMut(usize) -> Result<bool, E>,
) -> Result<Option<usize>, E> {
    let mut depth = max_depth;
    loop {
        if has_checkpoint_at_depth(depth)? {
            return Ok(Some(depth));
        }
        if depth == 0 {
            return Ok(None);
        }
        depth -= 1;
    }
}

/// Returns the witness of the leaf at `position` as of the checkpoint at
/// `checkpoint_depth`, or `None` if the leaf is newer than that checkpoint.
fn try_witness_at_checkpoint_depth(
    tree: &ShardTree<'_, WalletEnv>,
    position: incrementalmerkletree::Position,
    checkpoint_depth: usize,
) -> Result<Option<orchard::MerklePath>, orchard::ShardTreeError> {
    let Some(checkpoint_position) =
        tree.max_leaf_position(Some(checkpoint_depth))?
    else {
        return Ok(None);
    };
    if position > checkpoint_position {
        return Ok(None);
    }
    let path = tree.witness_at_checkpoint_depth(position, checkpoint_depth)?;
    Ok(path.map(Into::into))
}

/// Marker type for Wallet Env
pub struct WalletEnv;

type DatabaseUnique<KC, DC> = sneed::DatabaseUnique<KC, DC, WalletEnv>;
type Env = sneed::Env<heed::WithoutTls, WalletEnv>;
type RoTxn<'a> = sneed::RoTxn<'a, heed::AnyTls, WalletEnv>;
pub type RwTxn<'a> = sneed::RwTxn<'a, WalletEnv>;

/// Note with position
type NotePosition = (orchard::Note, orchard::PositionWrapper);

#[derive(Clone)]
pub struct Wallet {
    env: Env,
    // Seed is always [u8; 64], but due to serde not implementing serialize
    // for [T; 64], use heed's `Bytes`
    // TODO: Don't store the seed in plaintext.
    seed: DatabaseUnique<U8, Bytes>,
    /// Map each address to it's index
    address_to_index:
        DatabaseUnique<SerdeBincode<TransparentAddress>, U32<BigEndian>>,
    /// Sidechain heights for each coinbase txid
    coinbase_height:
        DatabaseUnique<SerdeBincode<CoinbaseTxid>, SerdeBincode<u32>>,
    /// Mainchain heights for each deposit txid
    deposit_mainchain_height:
        DatabaseUnique<SerdeBincode<bitcoin::Txid>, SerdeBincode<u32>>,
    /// Map each address index to an address
    index_to_address:
        DatabaseUnique<U32<BigEndian>, SerdeBincode<TransparentAddress>>,
    /// Map each orchard address to it's index
    orchard_address_to_index:
        DatabaseUnique<SerdeBincode<orchard::Address>, U32<BigEndian>>,
    /// Map each orchard address index to an orchard address
    orchard_index_to_address:
        DatabaseUnique<U32<BigEndian>, SerdeBincode<orchard::Address>>,
    /// Map tx and action index to plaintext memos.
    /// Memos are always [u8; 512], but due to serde not implementing serialize
    // for [T; 512], use heed's `Bytes`
    orchard_memos: DatabaseUnique<SerdeBincode<(Txid, u32)>, Bytes>,
    orchard_note_commitments: ShardTreeDb<WalletEnv>,
    orchard_notes: DatabaseUnique<
        SerdeBincode<orchard::Nullifier>,
        SerdeBincode<NotePosition>,
    >,
    orchard_notes_unconfirmed: DatabaseUnique<
        SerdeBincode<orchard::Nullifier>,
        SerdeBincode<orchard::Note>,
    >,
    orchard_spent_notes:
        DatabaseUnique<SerdeBincode<(Txid, u32)>, SerdeBincode<NotePosition>>,
    orchard_spent_notes_unconfirmed:
        DatabaseUnique<SerdeBincode<(Txid, u32)>, SerdeBincode<NotePosition>>,
    utxos: DatabaseUnique<SerdeBincode<OutPoint>, SerdeBincode<Output>>,
    utxos_unconfirmed:
        DatabaseUnique<SerdeBincode<OutPoint>, SerdeBincode<Output>>,
    stxos: DatabaseUnique<SerdeBincode<OutPoint>, SerdeBincode<SpentOutput>>,
    stxos_unconfirmed:
        DatabaseUnique<SerdeBincode<OutPoint>, SerdeBincode<SpentOutput>>,
    /// Block that the wallet was last synced to.
    /// May be empty, if there is no tip yet
    tip: DatabaseUnique<UnitKey, SerdeBincode<BlockHash>>,
    _version: DatabaseUnique<UnitKey, SerdeBincode<Version>>,
}

impl Wallet {
    pub const NUM_DBS: u32 = ShardTreeDb::<WalletEnv>::NUM_DBS + 18;

    pub fn new(path: &Path) -> Result<Self, Error> {
        std::fs::create_dir_all(path)?;
        // Wallet data includes the BIP39 seed in plaintext today. Restrict the
        // directory so only the node user can read it (best-effort on Unix).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o700);
            std::fs::set_permissions(path, perms)?;
        }
        let env = {
            use heed::EnvFlags;
            let mut env_open_options =
                heed::EnvOpenOptions::new().read_txn_without_tls();
            env_open_options
                .map_size(10 * 1024 * 1024) // 10MB
                .max_dbs(Self::NUM_DBS);
            // Wallet durability flags:
            // - WRITE_MAP reduces copy overhead for writes.
            // - NO_READ_AHEAD improves random access on SSDs.
            //
            // Unlike the node state DB, we deliberately do NOT set NO_SYNC /
            // NO_META_SYNC / MAP_ASYNC here. The wallet stores the BIP39 seed
            // and spendable UTXO metadata that cannot be reconstructed from
            // the public chain alone after a crash; fsync on commit is the
            // correct durability trade-off.
            //
            // TODO: Don't store the seed in plaintext (encrypt at rest).
            #[cfg(not(windows))]
            let durable_flags = EnvFlags::WRITE_MAP | EnvFlags::NO_READ_AHEAD;
            // With WRITE_MAP, LMDB opens no sync handle for the meta page, but
            // a Windows commit without NO_SYNC writes the meta page to it.
            #[cfg(windows)]
            let durable_flags = EnvFlags::empty();
            unsafe { env_open_options.flags(durable_flags) };
            unsafe { Env::open(&env_open_options, path) }
                .map_err(EnvError::from)?
        };
        let mut rwtxn = env.write_txn()?;
        let seed_db = DatabaseUnique::create(&env, &mut rwtxn, "seed")?;
        let address_to_index =
            DatabaseUnique::create(&env, &mut rwtxn, "address_to_index")?;
        let coinbase_height =
            DatabaseUnique::create(&env, &mut rwtxn, "coinbase_height")?;
        let deposit_mainchain_height = DatabaseUnique::create(
            &env,
            &mut rwtxn,
            "deposit_mainchain_height",
        )?;
        let index_to_address =
            DatabaseUnique::create(&env, &mut rwtxn, "index_to_address")?;
        let orchard_address_to_index = DatabaseUnique::create(
            &env,
            &mut rwtxn,
            "orchard_address_to_index",
        )?;
        let orchard_index_to_address = DatabaseUnique::create(
            &env,
            &mut rwtxn,
            "orchard_index_to_address",
        )?;
        let orchard_memos =
            DatabaseUnique::create(&env, &mut rwtxn, "orchard_memos")?;
        let orchard_note_commitments = ShardTreeDb::new(
            &env,
            &mut rwtxn,
            Some("orchard_note_commitments"),
        )?;
        let orchard_notes =
            DatabaseUnique::create(&env, &mut rwtxn, "orchard_notes")?;
        let orchard_notes_unconfirmed = DatabaseUnique::create(
            &env,
            &mut rwtxn,
            "orchard_notes_unconfirmed",
        )?;
        let orchard_spent_notes =
            DatabaseUnique::create(&env, &mut rwtxn, "orchard_spent_notes")?;
        let orchard_spent_notes_unconfirmed = DatabaseUnique::create(
            &env,
            &mut rwtxn,
            "orchard_spent_notes_unconfirmed",
        )?;
        let utxos = DatabaseUnique::create(&env, &mut rwtxn, "utxos")?;
        let utxos_unconfirmed =
            DatabaseUnique::create(&env, &mut rwtxn, "utxos_unconfirmed")?;
        let stxos = DatabaseUnique::create(&env, &mut rwtxn, "stxos")?;
        let stxos_unconfirmed =
            DatabaseUnique::create(&env, &mut rwtxn, "stxos_unconfirmed")?;
        let tip = DatabaseUnique::create(&env, &mut rwtxn, "tip")?;
        let version = DatabaseUnique::create(&env, &mut rwtxn, "version")?;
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
        rwtxn.commit()?;
        Ok(Self {
            env,
            seed: seed_db,
            address_to_index,
            coinbase_height,
            deposit_mainchain_height,
            index_to_address,
            orchard_address_to_index,
            orchard_index_to_address,
            orchard_memos,
            orchard_note_commitments,
            orchard_notes,
            orchard_notes_unconfirmed,
            orchard_spent_notes,
            orchard_spent_notes_unconfirmed,
            utxos,
            utxos_unconfirmed,
            stxos,
            stxos_unconfirmed,
            tip,
            _version: version,
        })
    }

    pub fn env(&self) -> &Env {
        &self.env
    }

    /// Returns `txn` after a successful load
    #[allow(clippy::type_complexity)]
    fn get_shard_tree<'a>(
        &self,
        txn: ShardTreeDbTxn<'a, WalletEnv>,
    ) -> Result<
        (
            ShardTree<'a, WalletEnv>,
            Rc<RwLock<Option<ShardTreeDbTxn<'a, WalletEnv>>>>,
            ShardTreeDbTxn<'a, WalletEnv>,
        ),
        Error,
    > {
        let db_txn = Rc::new(RwLock::new(Some(txn)));
        let store = orchard::ShardTreeStore {
            txn: Rc::downgrade(&db_txn),
            db: self.orchard_note_commitments.clone(),
        };
        let tree = orchard::shardtree_db::load_shard_tree(store)?;
        let txn = db_txn.write().take().unwrap();
        Ok((tree, db_txn, txn))
    }

    /// Returns the rwtxn, if `db_txn` is unique
    fn put_shard_tree<'a>(
        &self,
        rwtxn: RwTxn<'a>,
        db_txn: Rc<RwLock<Option<ShardTreeDbTxn<'a, WalletEnv>>>>,
        tree: ShardTree<'a, WalletEnv>,
    ) -> Result<Option<RwTxn<'a>>, Error> {
        *db_txn.write() = Some(ShardTreeDbTxn::Rw(rwtxn));
        let store = orchard::shardtree_db::store_shard_tree(tree)?;
        drop(store);
        let rwtxn = Rc::into_inner(db_txn).and_then(|lock| {
            match lock.into_inner().unwrap() {
                ShardTreeDbTxn::Ro(_) => None,
                ShardTreeDbTxn::Rw(rwtxn) => Some(rwtxn),
            }
        });
        Ok(rwtxn)
    }

    fn get_master_xpriv(&self, rotxn: &RoTxn) -> Result<bip32::Xpriv, Error> {
        let seed_bytes = self.seed.try_get(rotxn, &0)?.ok_or(Error::NoSeed)?;
        let xpriv = bip32::new_master_xpriv(seed_bytes);
        Ok(xpriv)
    }

    fn get_orchard_spending_key(
        &self,
        rotxn: &RoTxn,
    ) -> Result<orchard::SpendingKey, Error> {
        let mut xpriv = self.get_master_xpriv(rotxn)?;
        // derive via path m/43'/1899'/0'/<SIDECHAIN_NUMBER>'/2'/0'
        // (m / bip43 purpose / eCash Token / purpose (0) / sidechain number /
        // purpose(2) / account')
        {
            xpriv = xpriv.derive_hardened(U31::new(43).unwrap())?;
            xpriv = xpriv.derive_hardened(U31::new(1899).unwrap())?;
            xpriv = xpriv.derive_hardened(U31::new(0).unwrap())?;
            xpriv = xpriv
                .derive_hardened(U31::new(THIS_SIDECHAIN as u32).unwrap())?;
            xpriv = xpriv.derive_hardened(U31::new(2).unwrap())?;
            xpriv = xpriv.derive_hardened(U31::new(0).unwrap())?;
        }
        orchard::SpendingKey::from_zip32_seed(
            &xpriv.secret_scalar.to_bytes(),
            0,
            zip32::AccountId::ZERO,
        )
        .map_err(Error::Zip32)
    }

    fn get_orchard_full_viewing_key(
        &self,
        rotxn: &RoTxn,
    ) -> Result<orchard::FullViewingKey, Error> {
        self.get_orchard_spending_key(rotxn)
            .map(|spending_key| orchard::FullViewingKey::from(&spending_key))
    }

    /// Returns the external and internal incoming viewing keys
    pub fn get_orchard_incoming_viewing_keys(
        &self,
        rotxn: &RoTxn,
    ) -> Result<[orchard::IncomingViewingKey; 2], Error> {
        let fvk = self.get_orchard_full_viewing_key(rotxn)?;
        let external = fvk.to_ivk(orchard::Scope::External);
        let internal = fvk.to_ivk(orchard::Scope::Internal);
        Ok([external, internal])
    }

    /// Returns the external and internal outgoing viewing keys
    pub fn get_orchard_outgoing_viewing_keys(
        &self,
        rotxn: &RoTxn,
    ) -> Result<[orchard::OutgoingViewingKey; 2], Error> {
        let fvk = self.get_orchard_full_viewing_key(rotxn)?;
        let external = fvk.to_ovk(orchard::Scope::External);
        let internal = fvk.to_ovk(orchard::Scope::Internal);
        Ok([external, internal])
    }

    pub fn get_new_orchard_address(
        &self,
        rwtxn: &mut RwTxn,
    ) -> Result<orchard::Address, Error> {
        let next_index = self
            .orchard_index_to_address
            .last(rwtxn)?
            .map(|(idx, _)| idx + 1)
            .unwrap_or(0);
        let full_viewing_key = self.get_orchard_full_viewing_key(rwtxn)?;
        let address = orchard::Address(
            full_viewing_key.address_at(next_index, zip32::Scope::External),
        );
        self.orchard_index_to_address
            .put(rwtxn, &next_index, &address)?;
        self.orchard_address_to_index
            .put(rwtxn, &address, &next_index)?;
        Ok(address)
    }

    fn get_tx_signing_key(
        &self,
        rotxn: &RoTxn,
        index: u32,
    ) -> Result<SigningKey, Error> {
        let mut xpriv = self.get_master_xpriv(rotxn)?;
        // derive via path m/43'/1899'/0'/<SIDECHAIN_NUMBER>'/0'/index
        // (m / bip43 purpose / eCash Token / purpose (0) / sidechain number /
        // purpose(0) / account)
        {
            xpriv = xpriv.derive_hardened(U31::new(43).unwrap())?;
            xpriv = xpriv.derive_hardened(U31::new(1899).unwrap())?;
            xpriv = xpriv.derive_hardened(U31::new(0).unwrap())?;
            xpriv = xpriv
                .derive_hardened(U31::new(THIS_SIDECHAIN as u32).unwrap())?;
            xpriv = xpriv.derive_hardened(U31::new(0).unwrap())?;
            match bip32ish::ChildIndex::from(index) {
                bip32ish::ChildIndex::Hardened { index } => {
                    xpriv = xpriv.derive_hardened(index)?;
                }
                bip32ish::ChildIndex::NonHardened { index } => {
                    xpriv = xpriv.derive_non_hardened(index)?;
                }
            }
        }
        let signing_key = SigningKey::from_scalar(xpriv.secret_scalar)
            .expect("expected secret scalar to be non-zero");
        Ok(signing_key)
    }

    pub fn get_new_transparent_address(
        &self,
        rwtxn: &mut RwTxn,
    ) -> Result<TransparentAddress, Error> {
        let next_index = self
            .index_to_address
            .last(rwtxn)?
            .map(|(idx, _)| idx + 1)
            .unwrap_or(0);
        let tx_signing_key = self.get_tx_signing_key(rwtxn, next_index)?;
        let address = get_address(VerifyingKey::from(&tx_signing_key));
        self.index_to_address.put(rwtxn, &next_index, &address)?;
        self.address_to_index.put(rwtxn, &address, &next_index)?;
        Ok(address)
    }

    /// Overwrite the seed, or set it if it does not already exist.
    pub fn overwrite_seed(&self, seed: &[u8; 64]) -> Result<(), Error> {
        let mut rwtxn = self.env.write_txn()?;
        self.seed.put(&mut rwtxn, &0, seed)?;
        self.address_to_index.clear(&mut rwtxn)?;
        self.index_to_address.clear(&mut rwtxn)?;
        self.utxos.clear(&mut rwtxn)?;
        self.utxos_unconfirmed.clear(&mut rwtxn)?;
        self.stxos.clear(&mut rwtxn)?;
        self.stxos_unconfirmed.clear(&mut rwtxn)?;
        rwtxn.commit()?;
        Ok(())
    }

    pub fn has_seed(&self) -> Result<bool, Error> {
        let rotxn = self.env.read_txn().map_err(EnvError::from)?;
        Ok(self
            .seed
            .try_get(&rotxn, &0)
            .map_err(DbError::from)?
            .is_some())
    }

    /// Set the seed, if it does not already exist
    pub fn set_seed(&self, seed: &[u8; 64]) -> Result<(), Error> {
        let rotxn = self.env.read_txn().map_err(EnvError::from)?;
        match self.seed.try_get(&rotxn, &0).map_err(DbError::from)? {
            Some(current_seed) => {
                if current_seed == seed {
                    Ok(())
                } else {
                    Err(Error::SeedAlreadyExists)
                }
            }
            None => {
                drop(rotxn);
                self.overwrite_seed(seed)
            }
        }
    }

    /// Set the seed from a mnemonic seed phrase,
    /// if the seed does not already exist
    pub fn set_seed_from_mnemonic(&self, mnemonic: &str) -> Result<(), Error> {
        let mnemonic =
            bip39::Mnemonic::from_phrase(mnemonic, bip39::Language::English)
                .map_err(Error::ParseMnemonic)?;
        let seed = bip39::Seed::new(&mnemonic, "");
        let seed_bytes: [u8; 64] = seed.as_bytes().try_into().unwrap();
        self.set_seed(&seed_bytes)
    }

    #[allow(clippy::type_complexity)]
    pub fn select_shielded_coins<'a, R>(
        &self,
        rng: &mut R,
        txn: ShardTreeDbTxn<'a, WalletEnv>,
        value: bitcoin::Amount,
    ) -> Result<
        (
            ShardTreeDbTxn<'a, WalletEnv>,
            bitcoin::Amount,
            orchard::Anchor,
            BTreeMap<orchard::Nullifier, (orchard::Note, orchard::MerklePath)>,
        ),
        Error,
    >
    where
        R: orchard::CryptoRng,
    {
        let mut nullifiers: Vec<_> =
            self.orchard_notes.iter_keys(txn.as_ref())?.collect()?;
        rand::seq::SliceRandom::shuffle(nullifiers.as_mut_slice(), rng);
        let (commitments_tree, _db_txn, txn) = self.get_shard_tree(txn)?;
        // Spend against an anchor a few checkpoints behind the tip rather than
        // the tip itself, so the anchor does not pin the spend to the latest
        // block. Use the deepest available checkpoint up to
        // `ANCHOR_CHECKPOINT_DEPTH`.
        let anchor_depth =
            deepest_available_anchor_depth(ANCHOR_CHECKPOINT_DEPTH, |depth| {
                Ok::<_, Error>(
                    commitments_tree
                        .root_at_checkpoint_depth(Some(depth))?
                        .is_some(),
                )
            })?;
        let anchor = match anchor_depth {
            Some(depth) => commitments_tree
                .root_at_checkpoint_depth(Some(depth))?
                .expect("checkpoint exists at chosen depth")
                .into(),
            None => {
                assert!(nullifiers.is_empty());
                orchard::Anchor::empty_tree()
            }
        };
        let anchor_depth = anchor_depth.unwrap_or(0);
        let mut selected = BTreeMap::new();
        let mut total = bitcoin::Amount::ZERO;
        for nullifier in nullifiers {
            if total >= value {
                break;
            }
            let (note, position) =
                self.orchard_notes.get(txn.as_ref(), &nullifier)?;
            // Skip notes that are newer than the anchor checkpoint: they are
            // not witnessable against the chosen anchor yet.
            let Some(path) = try_witness_at_checkpoint_depth(
                &commitments_tree,
                position.0,
                anchor_depth,
            )?
            else {
                continue;
            };
            total =
                total.checked_add(note.value()).ok_or(AmountOverflowError)?;
            selected.insert(nullifier, (note, path));
        }
        if total < value {
            return Err(Error::NotEnoughFunds);
        }
        Ok((txn, total, anchor, selected))
    }

    fn transparent_coin_is_mature(
        &self,
        rotxn: &RoTxn,
        heights: CoinSelectionHeights,
        outpoint: &OutPoint,
    ) -> Result<bool, Error> {
        let (height, tip_height, maturity) = match outpoint {
            OutPoint::Coinbase { txid, .. } => (
                self.coinbase_height.get(rotxn, txid)?,
                heights.spend_height,
                COINBASE_MATURITY,
            ),
            OutPoint::Deposit(bitcoin::OutPoint { txid, .. }) => (
                self.deposit_mainchain_height.get(rotxn, txid)?,
                heights.main_height,
                DEPOSIT_MATURITY,
            ),
            OutPoint::Regular { .. }
            | OutPoint::UnsuccessfulWithdrawal { .. } => return Ok(true),
        };
        Ok(tip_height
            .checked_sub(height)
            .is_some_and(|age| age >= maturity))
    }

    pub fn select_transparent_coins(
        &self,
        rotxn: &RoTxn,
        heights: CoinSelectionHeights,
        value: bitcoin::Amount,
    ) -> Result<(bitcoin::Amount, LinkedHashMap<OutPoint, Output>), Error> {
        let mut utxos: Vec<_> = self
            .utxos
            .iter(rotxn)
            .map_err(DbError::from)?
            .collect()
            .map_err(DbError::from)?;
        utxos.par_sort_unstable_by_key(|(_, output)| output.get_value());

        let mut selected = LinkedHashMap::new();
        let mut total = bitcoin::Amount::ZERO;
        for (outpoint, output) in &utxos {
            if !self.transparent_coin_is_mature(rotxn, heights, outpoint)? {
                continue;
            }
            if output.content.is_withdrawal() {
                continue;
            }
            if total > value {
                break;
            }
            total = total
                .checked_add(output.get_value())
                .ok_or(AmountOverflowError)?;
            selected.insert(*outpoint, output.clone());
        }
        if total < value {
            return Err(Error::NotEnoughFunds);
        }
        Ok((total, selected))
    }

    pub fn create_withdrawal(
        &self,
        accumulator: &Accumulator,
        heights: CoinSelectionHeights,
        main_address: bitcoin::Address<bitcoin::address::NetworkUnchecked>,
        value: bitcoin::Amount,
        main_fee: bitcoin::Amount,
        fee: bitcoin::Amount,
    ) -> Result<Transaction, Error> {
        tracing::trace!(
            accumulator = %accumulator.0,
            fee = %fee.display_dynamic(),
            ?main_address,
            main_fee = %main_fee.display_dynamic(),
            value = %value.display_dynamic(),
            "Creating withdrawal"
        );
        let mut rwtxn = self.env.write_txn()?;
        let (total, coins) = self.select_transparent_coins(
            &rwtxn,
            heights,
            value
                .checked_add(fee)
                .ok_or(AmountOverflowError)?
                .checked_add(main_fee)
                .ok_or(AmountOverflowError)?,
        )?;
        let change = total - value - fee - main_fee;

        let inputs: Vec<_> = coins
            .into_iter()
            .map(|(outpoint, output)| {
                let utxo_hash = crate::types::hashes::hash_with_scratch_buffer(
                    &PointedOutput { outpoint, output },
                );
                (outpoint, utxo_hash)
            })
            .collect();
        let input_utxo_hashes: Vec<UtreexoNodeHash> =
            inputs.iter().map(|(_, hash)| hash.into()).collect();
        let proof = accumulator.prove(&input_utxo_hashes)?;
        let outputs = vec![
            Output {
                address: self.get_new_transparent_address(&mut rwtxn)?,
                content: OutputContent::Withdrawal {
                    value,
                    main_fee,
                    main_address,
                },
            },
            Output {
                address: self.get_new_transparent_address(&mut rwtxn)?,
                content: OutputContent::Value(change),
            },
        ];
        rwtxn.commit()?;
        Ok(Transaction {
            inputs: inputs.into(),
            proof,
            outputs: outputs.into(),
            orchard_bundle: None,
        })
    }

    /// Pay each address in `dests`, and pay the change to a new address
    pub fn create_transparent_transaction_many(
        &self,
        heights: CoinSelectionHeights,
        accumulator: &Accumulator,
        dests: &BTreeMap<TransparentAddress, bitcoin::Amount>,
        fee: bitcoin::Amount,
    ) -> Result<Transaction, Error> {
        if dests.is_empty() {
            return Err(Error::NoTransferDestination);
        }
        let value = dests
            .values()
            .try_fold(bitcoin::Amount::ZERO, |total, value| {
                total.checked_add(*value)
            })
            .ok_or(AmountOverflowError)?;
        let mut rwtxn = self.env.write_txn()?;
        let (total, coins) = self.select_transparent_coins(
            &rwtxn,
            heights,
            value.checked_add(fee).ok_or(AmountOverflowError)?,
        )?;
        let change = total - value - fee;
        let inputs: Vec<_> = coins
            .into_iter()
            .map(|(outpoint, output)| {
                let utxo_hash = crate::types::hashes::hash_with_scratch_buffer(
                    &PointedOutput { outpoint, output },
                );
                (outpoint, utxo_hash)
            })
            .collect();
        let input_utxo_hashes: Vec<UtreexoNodeHash> =
            inputs.iter().map(|(_, hash)| hash.into()).collect();
        let proof = accumulator.prove(&input_utxo_hashes)?;
        let mut outputs: Vec<Output> = dests
            .iter()
            .map(|(address, value)| Output {
                address: *address,
                content: OutputContent::Value(*value),
            })
            .collect();
        outputs.push(Output {
            address: self.get_new_transparent_address(&mut rwtxn)?,
            content: OutputContent::Value(change),
        });
        rwtxn.commit()?;
        Ok(Transaction {
            inputs: inputs.into(),
            proof,
            orchard_bundle: None,
            outputs: outputs.into(),
        })
    }

    pub fn create_transparent_transaction(
        &self,
        accumulator: &Accumulator,
        heights: CoinSelectionHeights,
        address: TransparentAddress,
        value: bitcoin::Amount,
        fee: bitcoin::Amount,
    ) -> Result<Transaction, Error> {
        self.create_transparent_transaction_many(
            heights,
            accumulator,
            &BTreeMap::from([(address, value)]),
            fee,
        )
    }

    /// Create a fully shielded transaction.
    /// Fees are paid from shielded notes.
    pub fn create_shielded_transaction<R>(
        &self,
        mut rng: R,
        accumulator: &Accumulator,
        address: orchard::Address,
        value: bitcoin::Amount,
        fee: bitcoin::Amount,
        memo: [u8; 512],
    ) -> Result<transaction::MissingOrchardAuthorization, Error>
    where
        R: orchard::CryptoRng,
    {
        let mut rwtxn = self.env.write_txn()?;
        let change_addr = self.get_new_orchard_address(&mut rwtxn)?;
        let orchard_spending_key = self.get_orchard_spending_key(&rwtxn)?;
        let rwtxn = ShardTreeDbTxn::Rw(rwtxn);
        let (rwtxn, value_in, anchor, coins) = self.select_shielded_coins(
            &mut rng,
            rwtxn,
            value.checked_add(fee).ok_or(AmountOverflowError)?,
        )?;
        let change = value_in - value - fee;
        let utreexo_proof = accumulator.prove(&Vec::new())?;
        let orchard_bundle = 'orchard_bundle: {
            let fvk = orchard::FullViewingKey::from(&orchard_spending_key);
            let flags = orchard::BundleFlags::ENABLED;
            let mut builder = orchard::Builder::new(flags, false, anchor);
            let ovk = fvk.to_ovk(orchard::Scope::Internal);
            // Add recipient output
            builder.add_output(
                Some(ovk.clone()),
                address,
                orchard::NoteValue::from_raw(value.to_sat()),
                memo,
            )?;
            // Add change output
            builder.add_output(
                Some(ovk.clone()),
                change_addr,
                orchard::NoteValue::from_raw(change.to_sat()),
                [0u8; 512],
            )?;
            for (note, path) in coins.into_values() {
                builder.add_spend(fvk.clone(), note, path)?;
            }
            let Some((bundle, _metadata)) =
                builder.build(&mut rng, Some(ovk))?
            else {
                break 'orchard_bundle None;
            };
            let bundle = bundle.create_proof(rng)?;
            Some(bundle)
        };
        let transaction = Transaction {
            inputs: Vec::new().into(),
            proof: utreexo_proof,
            outputs: Vec::new().into(),
            orchard_bundle,
        };
        rwtxn.commit()?;
        Ok(transaction)
    }

    /// Create a transaction that shields the specified amount,
    /// spending the specified UTXOs.
    ///
    /// If at least one note is available to spend, spends a note and creates
    /// a new note worth `value` more than the spent note.
    pub fn create_shield_transaction_from_utxos<R>(
        &self,
        mut rng: R,
        mut rwtxn: RwTxn,
        accumulator: &Accumulator,
        shield_amount: bitcoin::Amount,
        fee: bitcoin::Amount,
        coins: Vec<(OutPoint, Output)>,
    ) -> Result<transaction::MissingOrchardAuthorization, Error>
    where
        R: orchard::CryptoRng,
    {
        let value_in = coins
            .iter()
            .map(|(_, output)| output.get_value())
            .checked_sum()
            .ok_or(AmountOverflowError)?;
        let change = value_in
            .checked_sub(shield_amount)
            .and_then(|value| value.checked_sub(fee))
            .ok_or(Error::NotEnoughFunds)?;
        let inputs: Vec<_> = coins
            .into_iter()
            .map(|(outpoint, output)| {
                let utxo_hash = crate::types::hashes::hash_with_scratch_buffer(
                    &PointedOutput { outpoint, output },
                );
                (outpoint, utxo_hash)
            })
            .collect();
        let input_utxo_hashes: Vec<UtreexoNodeHash> =
            inputs.iter().map(|(_, hash)| hash.into()).collect();
        let utreexo_proof = accumulator.prove(&input_utxo_hashes)?;
        let outputs = if change != Amount::ZERO {
            vec![Output {
                address: self.get_new_transparent_address(&mut rwtxn)?,
                content: OutputContent::Value(change),
            }]
        } else {
            Vec::new()
        };
        let shielded_addr = self.get_new_orchard_address(&mut rwtxn)?;
        let orchard_spending_key = self.get_orchard_spending_key(&rwtxn)?;
        let mut rwtxn = ShardTreeDbTxn::Rw(rwtxn);
        let orchard_bundle = 'orchard_bundle: {
            let fvk = orchard::FullViewingKey::from(&orchard_spending_key);
            let ovk = fvk.to_ovk(orchard::Scope::Internal);
            let nullifiers: Vec<_> =
                self.orchard_notes.iter_keys(rwtxn.as_ref())?.collect()?;
            let nullifier = rand::seq::IndexedRandom::choose(
                nullifiers.as_slice(),
                &mut rng,
            );
            // Spend the consolidation note against an anchor a few checkpoints
            // behind the tip (see `ANCHOR_CHECKPOINT_DEPTH`), using the deepest
            // available checkpoint. If the chosen note is newer than that
            // checkpoint, shield without consolidating rather than pinning to
            // the tip.
            let consolidation = if let Some(nullifier) = nullifier {
                let (spend_note, position) =
                    self.orchard_notes.get(rwtxn.as_ref(), nullifier)?;
                let (shard_tree, _db_txn, rwtxn_) =
                    self.get_shard_tree(rwtxn)?;
                rwtxn = rwtxn_;
                let anchor_depth = deepest_available_anchor_depth(
                    ANCHOR_CHECKPOINT_DEPTH,
                    |depth| {
                        Ok::<_, Error>(
                            shard_tree
                                .root_at_checkpoint_depth(Some(depth))?
                                .is_some(),
                        )
                    },
                )?;
                match anchor_depth {
                    Some(depth) => {
                        let root = shard_tree
                            .root_at_checkpoint_depth(Some(depth))?
                            .expect("checkpoint exists at chosen depth");
                        try_witness_at_checkpoint_depth(
                            &shard_tree,
                            position.0,
                            depth,
                        )?
                        .map(|path| (root, spend_note, path))
                    }
                    None => None,
                }
            } else {
                None
            };
            let mut builder =
                if let Some((root, spend_note, merkle_path)) = consolidation {
                    let flags = orchard::BundleFlags::ENABLED;
                    let mut builder =
                        orchard::Builder::new(flags, false, root.into());
                    builder.add_spend(fvk, spend_note, merkle_path)?;
                    builder
                } else {
                    let flags = orchard::BundleFlags::SPENDS_DISABLED;
                    let anchor = orchard::Anchor::empty_tree();
                    orchard::Builder::new(flags, true, anchor)
                };
            let output_note_value =
                shield_amount + builder.value_balance()?.to_unsigned().unwrap();
            builder.add_output(
                Some(ovk.clone()),
                shielded_addr,
                orchard::NoteValue::from_raw(output_note_value.to_sat()),
                [0u8; 512],
            )?;
            let Some((bundle, _metadata)) =
                builder.build(&mut rng, Some(ovk))?
            else {
                break 'orchard_bundle None;
            };
            let bundle = bundle.create_proof(rng)?;
            Some(bundle)
        };
        let transaction = Transaction {
            inputs: inputs.into(),
            proof: utreexo_proof,
            outputs: outputs.into(),
            orchard_bundle,
        };
        rwtxn.commit()?;
        Ok(transaction)
    }

    /// Create a transaction that shields the specified amount.
    ///
    /// If at least one note is available to spend, spends a note and creates
    /// a new note worth `value` more than the spent note.
    pub fn create_shield_transaction<R>(
        &self,
        rng: R,
        heights: CoinSelectionHeights,
        accumulator: &Accumulator,
        shield_amount: bitcoin::Amount,
        fee: bitcoin::Amount,
    ) -> Result<transaction::MissingOrchardAuthorization, Error>
    where
        R: orchard::CryptoRng,
    {
        let rwtxn = self.env.write_txn()?;
        let (_, coins) = self.select_transparent_coins(
            &rwtxn,
            heights,
            shield_amount.checked_add(fee).ok_or(AmountOverflowError)?,
        )?;
        let tx = self.create_shield_transaction_from_utxos(
            rng,
            rwtxn,
            accumulator,
            shield_amount,
            fee,
            coins.into_iter().collect(),
        )?;
        Ok(tx)
    }

    /// Create a transaction that unshields the specified amount.
    /// Fees are paid from shielded notes.
    pub fn create_unshield_transaction<R>(
        &self,
        mut rng: R,
        accumulator: &Accumulator,
        value: bitcoin::Amount,
        fee: bitcoin::Amount,
    ) -> Result<transaction::MissingOrchardAuthorization, Error>
    where
        R: orchard::CryptoRng,
    {
        let mut rwtxn = self.env.write_txn()?;
        let inputs = Vec::new();
        let input_utxo_hashes = Vec::<UtreexoNodeHash>::new();
        let utreexo_proof = accumulator.prove(&input_utxo_hashes)?;
        let outputs = vec![Output {
            address: self.get_new_transparent_address(&mut rwtxn)?,
            content: OutputContent::Value(value),
        }];
        let shielded_addr = self.get_new_orchard_address(&mut rwtxn)?;
        let orchard_spending_key = self.get_orchard_spending_key(&rwtxn)?;
        let (rwtxn, value_in, anchor, coins) = self.select_shielded_coins(
            &mut rng,
            ShardTreeDbTxn::Rw(rwtxn),
            value.checked_add(fee).ok_or(AmountOverflowError)?,
        )?;
        let change = value_in - value - fee;
        let orchard_bundle = 'orchard_bundle: {
            let fvk = orchard::FullViewingKey::from(&orchard_spending_key);
            let flags = orchard::BundleFlags::ENABLED;
            let mut builder = orchard::Builder::new(flags, true, anchor);
            let ovk = fvk.to_ovk(orchard::Scope::Internal);
            // Add change output
            builder.add_output(
                Some(ovk.clone()),
                shielded_addr,
                orchard::NoteValue::from_raw(change.to_sat()),
                [0u8; 512],
            )?;
            for (note, path) in coins.into_values() {
                builder.add_spend(fvk.clone(), note, path)?;
            }
            let Some((bundle, _metadata)) =
                builder.build(&mut rng, Some(ovk))?
            else {
                break 'orchard_bundle None;
            };
            let bundle = bundle.create_proof(rng)?;
            Some(bundle)
        };
        let transaction = Transaction {
            inputs: inputs.into(),
            proof: utreexo_proof,
            outputs: outputs.into(),
            orchard_bundle,
        };
        rwtxn.commit()?;
        Ok(transaction)
    }

    pub fn delete_utxos(&self, outpoints: &[OutPoint]) -> Result<(), Error> {
        let mut rwtxn = self.env.write_txn()?;
        for outpoint in outpoints {
            if !self.utxos.delete(&mut rwtxn, outpoint)? {
                continue;
            };
            match outpoint {
                OutPoint::Coinbase { txid, vout: _ } => {
                    self.coinbase_height.delete(&mut rwtxn, txid)?;
                }
                OutPoint::Deposit(bitcoin::OutPoint { txid, vout: _ }) => {
                    self.deposit_mainchain_height.delete(&mut rwtxn, txid)?;
                }
                OutPoint::Regular { .. }
                | OutPoint::UnsuccessfulWithdrawal { .. } => (),
            }
        }
        rwtxn.commit()?;
        Ok(())
    }

    /// Spend orchard notes, marking the spend as unconfirmed
    pub fn spend_orchard_notes_unconfirmed(
        &self,
        rwtxn: &mut RwTxn,
        spent: &[(orchard::Nullifier, Txid, u32)],
    ) -> Result<(), Error> {
        for (nf, txid, idx) in spent {
            if let Some((note, pos)) = self.orchard_notes.try_get(rwtxn, nf)? {
                let _: bool = self.orchard_notes.delete(rwtxn, nf)?;
                self.orchard_spent_notes_unconfirmed.put(
                    rwtxn,
                    &(*txid, *idx),
                    &(note, pos),
                )?;
            }
        }
        Ok(())
    }

    /// Spend UTXOs, marking the spend as confirmed.
    pub fn spend_utxos_confirmed(
        &self,
        rwtxn: &mut RwTxn,
        spent: &[(OutPoint, InPoint)],
    ) -> Result<(), Error> {
        for (outpoint, inpoint) in spent {
            let output =
                if let Some(output) = self.utxos.try_get(rwtxn, outpoint)? {
                    output
                } else if let Some(spent_output) =
                    self.stxos_unconfirmed.try_get(rwtxn, outpoint)?
                {
                    spent_output.output
                } else {
                    continue;
                };
            self.utxos.delete(rwtxn, outpoint)?;
            self.stxos_unconfirmed.delete(rwtxn, outpoint)?;
            let spent_output = SpentOutput {
                output,
                inpoint: *inpoint,
            };
            self.stxos.put(rwtxn, outpoint, &spent_output)?;
        }
        Ok(())
    }

    /// Spend UTXOs, marking the spend as unconfirmed.
    pub fn spend_utxos_unconfirmed(
        &self,
        rwtxn: &mut RwTxn,
        spent: &[(OutPoint, InPoint)],
    ) -> Result<(), Error> {
        for (outpoint, inpoint) in spent {
            if let Some(output) = self.utxos.try_get(rwtxn, outpoint)? {
                self.utxos.delete(rwtxn, outpoint)?;
                let spent_output = SpentOutput {
                    output,
                    inpoint: *inpoint,
                };
                self.stxos_unconfirmed.put(rwtxn, outpoint, &spent_output)?;
            }
        }
        Ok(())
    }

    /// Set the wallet tip
    pub fn put_tip(
        &self,
        rwtxn: &mut RwTxn,
        tip: &BlockHash,
    ) -> Result<(), Error> {
        self.tip.put(rwtxn, &(), tip)?;
        Ok(())
    }

    /// Connects an orchard bundle. Iff the bundle is confirmed,
    /// then `shard_tree` MUST be `Some`.
    #[allow(clippy::too_many_arguments)]
    fn connect_orchard_bundle<'a>(
        &self,
        rwtxn: &mut RwTxn<'a>,
        fvk: &FullViewingKey,
        ivks: &[IncomingViewingKey; 2],
        ovks: &[OutgoingViewingKey; 2],
        mut shard_tree: Option<&mut ShardTree<'a, WalletEnv>>,
        txid: Txid,
        orchard_bundle: &orchard::Bundle<orchard::Authorized>,
    ) -> Result<(), Error> {
        // Some(_) IFF shard_tree is Some(_)
        let next_leaf_position = if let Some(shard_tree) = shard_tree.as_mut() {
            let next_leaf_position = shard_tree
                .max_leaf_position(None)?
                .map_or_else(|| 0.into(), |pos| pos + 1);
            Some(next_leaf_position)
        } else {
            None
        };
        let mut decrypted_incoming_note_idxs = HashSet::new();
        let decrypted_incoming_notes =
            orchard_bundle.decrypt_outputs_with_keys(ivks.as_slice());
        for (idx, _, note, _, memo) in decrypted_incoming_notes {
            decrypted_incoming_note_idxs.insert(idx);
            if memo != [0; 512] {
                self.orchard_memos.put(rwtxn, &(txid, idx as u32), &memo)?;
            }
            if note.value() != Amount::ZERO {
                let nullifier = note.nullifier(fvk);
                if let Some(next_leaf_position) = next_leaf_position {
                    let position = next_leaf_position + idx as u64;
                    self.orchard_notes.put(
                        rwtxn,
                        &nullifier,
                        &(note, orchard::PositionWrapper(position)),
                    )?;
                    let _: bool = self
                        .orchard_notes_unconfirmed
                        .delete(rwtxn, &nullifier)?;
                } else {
                    self.orchard_notes_unconfirmed
                        .put(rwtxn, &nullifier, &note)?
                }
            }
        }
        let mut decrypted_outgoing_note_idxs = HashSet::new();
        let decrypted_outgoing_notes =
            orchard_bundle.recover_outputs_with_ovks(ovks.as_slice());
        for (idx, _, _note, _, _) in decrypted_outgoing_notes {
            decrypted_outgoing_note_idxs.insert(idx);
            let nf = *orchard_bundle.actions()[idx].nullifier();
            let (spent_note, position) = if let Some((spent_note, position)) =
                self.orchard_notes.try_get(rwtxn, &nf)?
            {
                (spent_note, position)
            } else if let Some((spent_note, position)) = self
                .orchard_spent_notes_unconfirmed
                .try_get(rwtxn, &(txid, idx as u32))?
            {
                (spent_note, position)
            } else {
                tracing::warn!(nullifier = ?nf, "Missing spent note");
                continue;
            };
            self.orchard_notes.delete(rwtxn, &nf)?;
            if shard_tree.is_some() {
                self.orchard_spent_notes_unconfirmed
                    .delete(rwtxn, &(txid, idx as u32))?;
                self.orchard_spent_notes.put(
                    rwtxn,
                    &(txid, idx as u32),
                    &(spent_note, position),
                )?;
            } else {
                self.orchard_spent_notes_unconfirmed.put(
                    rwtxn,
                    &(txid, idx as u32),
                    &(spent_note, position),
                )?;
            }
        }
        for (idx, action) in orchard_bundle.actions().iter().enumerate() {
            let retention = if decrypted_incoming_note_idxs.contains(&idx) {
                incrementalmerkletree::Retention::Marked
            } else {
                // TODO: is this correct?
                incrementalmerkletree::Retention::Ephemeral
            };
            if let Some(shard_tree) = shard_tree.as_mut() {
                let () = shard_tree.append(
                    orchard::MerkleHashOrchard::from_cmx(&action.cmx().0),
                    retention,
                )?;
            }
            if decrypted_outgoing_note_idxs.contains(&idx) {
                // Already decrypted
                continue;
            }
            let nf = action.nullifier();
            // If the spent note still exists, then the action could not be
            // decrypted.
            if let Some((spent_note, position)) =
                if let Some((spent_note, position)) =
                    self.orchard_notes.try_get(rwtxn, nf)?
                {
                    Some((spent_note, position))
                } else {
                    self.orchard_spent_notes_unconfirmed
                        .try_get(rwtxn, &(txid, idx as u32))?
                }
            {
                tracing::warn!(nullifier = ?nf, "Failed to decrypt action spending note");
                self.orchard_notes.delete(rwtxn, nf)?;
                self.orchard_spent_notes_unconfirmed
                    .delete(rwtxn, &(txid, idx as u32))?;
                if shard_tree.is_some() {
                    self.orchard_spent_notes.put(
                        rwtxn,
                        &(txid, idx as u32),
                        &(spent_note, position),
                    )?;
                } else {
                    self.orchard_spent_notes_unconfirmed.put(
                        rwtxn,
                        &(txid, idx as u32),
                        &(spent_note, position),
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Connects a confirmed orchard bundle.
    #[allow(clippy::too_many_arguments)]
    fn connect_orchard_bundle_confirmed<'a>(
        &self,
        rwtxn: &mut RwTxn<'a>,
        fvk: &FullViewingKey,
        ivks: &[IncomingViewingKey; 2],
        ovks: &[OutgoingViewingKey; 2],
        shard_tree: &mut ShardTree<'a, WalletEnv>,
        txid: Txid,
        orchard_bundle: &orchard::Bundle<orchard::Authorized>,
    ) -> Result<(), Error> {
        self.connect_orchard_bundle(
            rwtxn,
            fvk,
            ivks,
            ovks,
            Some(shard_tree),
            txid,
            orchard_bundle,
        )
    }

    /// Connects an unconfirmed orchard bundle.
    pub fn connect_orchard_bundle_unconfirmed<'a>(
        &self,
        rwtxn: &mut RwTxn<'a>,
        txid: Txid,
        orchard_bundle: &orchard::Bundle<orchard::Authorized>,
    ) -> Result<(), Error> {
        let fvk = self.get_orchard_full_viewing_key(rwtxn)?;
        let ivks = self.get_orchard_incoming_viewing_keys(rwtxn)?;
        let ovks = self.get_orchard_outgoing_viewing_keys(rwtxn)?;
        self.connect_orchard_bundle(
            rwtxn,
            &fvk,
            &ivks,
            &ovks,
            None,
            txid,
            orchard_bundle,
        )
    }

    /// Connects ONLY the orchard effects from a block.
    /// Updates the wallet tip.
    pub fn connect_orchard_block<'a>(
        &self,
        mut rwtxn: RwTxn<'a>,
        header: &Header,
        body: &Body,
    ) -> Result<RwTxn<'a>, Error> {
        assert_eq!(self.try_get_tip(&rwtxn)?, header.prev_side_hash);
        assert_eq!(body.compute_merkle_root(), header.merkle_root);
        let fvk = self.get_orchard_full_viewing_key(&rwtxn)?;
        let ivks = self.get_orchard_incoming_viewing_keys(&rwtxn)?;
        let ovks = self.get_orchard_outgoing_viewing_keys(&rwtxn)?;
        let (mut shard_tree, db_txn, txn) =
            self.get_shard_tree(ShardTreeDbTxn::Rw(rwtxn))?;
        rwtxn = match txn {
            ShardTreeDbTxn::Ro(_) => panic!("impossible"),
            ShardTreeDbTxn::Rw(rw) => rw,
        };
        for tx in &body.transactions {
            if let Some(orchard_bundle) = tx.orchard_bundle.as_ref() {
                let txid = tx.txid();
                let () = self.connect_orchard_bundle_confirmed(
                    &mut rwtxn,
                    &fvk,
                    &ivks,
                    &ovks,
                    &mut shard_tree,
                    txid,
                    orchard_bundle,
                )?;
            }
        }
        let block_hash = header.hash();
        let () = self.put_tip(&mut rwtxn, &block_hash)?;
        let checkpoint_id = orchard::shardtree_db::CheckpointId {
            pos: shard_tree.max_leaf_position(None)?,
            seq: self.orchard_note_commitments.next_checkpoint_seq(&rwtxn)?,
            tip: Some(block_hash),
        };
        let _: bool = shard_tree.checkpoint(checkpoint_id)?;
        rwtxn = self.put_shard_tree(rwtxn, db_txn, shard_tree)?.unwrap();
        Ok(rwtxn)
    }

    /// Disconnects ONLY the orchard effects from a block.
    /// Does not delete memos.
    /// Updates the wallet tip.
    pub fn disconnect_orchard_block<'a>(
        &self,
        mut rwtxn: RwTxn<'a>,
        header: &Header,
        body: &Body,
    ) -> Result<RwTxn<'a>, Error> {
        assert_eq!(self.try_get_tip(&rwtxn)?, Some(header.hash()));
        assert_eq!(body.compute_merkle_root(), header.merkle_root);
        let fvk = self.get_orchard_full_viewing_key(&rwtxn)?;
        let ivks = self.get_orchard_incoming_viewing_keys(&rwtxn)?;
        let ovks = self.get_orchard_outgoing_viewing_keys(&rwtxn)?;
        for tx in body.transactions.iter().rev() {
            let Some(orchard_bundle) = tx.orchard_bundle.as_ref() else {
                continue;
            };
            let txid = tx.txid();
            let decrypted_incoming_notes =
                orchard_bundle.decrypt_outputs_with_keys(&ivks);
            for (_, _, note, _, _) in decrypted_incoming_notes.into_iter().rev()
            {
                let nullifier = note.nullifier(&fvk);
                self.orchard_notes.delete(&mut rwtxn, &nullifier)?;
            }
            let mut decrypted_outgoing_note_idxs = HashSet::new();
            let decrypted_outgoing_notes =
                orchard_bundle.recover_outputs_with_ovks(&ovks);
            for (idx, _, note, _, _memo) in
                decrypted_outgoing_notes.into_iter().rev()
            {
                decrypted_outgoing_note_idxs.insert(idx);
                let nf = *orchard_bundle.actions()[idx].nullifier();
                let Some((spent_note, position)) = self
                    .orchard_spent_notes
                    .try_get(&rwtxn, &(txid, idx as u32))?
                else {
                    tracing::warn!(
                        %txid,
                        %idx,
                        value = %note.value(),
                        "Missing spent note"
                    );
                    continue;
                };
                let _: bool = self
                    .orchard_spent_notes
                    .delete(&mut rwtxn, &(txid, idx as u32))?;
                self.orchard_notes.put(
                    &mut rwtxn,
                    &nf,
                    &(spent_note, position),
                )?;
            }
            for (idx, action) in
                orchard_bundle.actions().iter().enumerate().rev()
            {
                if decrypted_outgoing_note_idxs.contains(&idx) {
                    continue;
                }
                let nf = action.nullifier();
                if let Some((spent_note, position)) =
                    self.orchard_spent_notes
                        .try_get(&rwtxn, &(txid, idx as u32))?
                {
                    self.orchard_spent_notes
                        .delete(&mut rwtxn, &(txid, idx as u32))?;
                    self.orchard_notes.put(
                        &mut rwtxn,
                        nf,
                        &(spent_note, position),
                    )?;
                }
            }
        }
        let prev_tip = header.prev_side_hash;
        if let Some(prev_tip) = prev_tip {
            self.tip.put(&mut rwtxn, &(), &prev_tip)?;
        } else {
            self.tip.delete(&mut rwtxn, &())?;
        };
        let (mut shard_tree, db_txn, rwtxn) =
            self.get_shard_tree(ShardTreeDbTxn::Rw(rwtxn))?;
        let prev_checkpoint_id = self
            .orchard_note_commitments
            .get_checkpoint_id(rwtxn.as_ref(), prev_tip)?;
        if !shard_tree.truncate_to_checkpoint(&prev_checkpoint_id)? {
            return Err(Error::OrchardShardTreeTruncate {
                checkpoint: prev_tip,
            });
        }
        let rwtxn = match rwtxn {
            ShardTreeDbTxn::Ro(_) => panic!("impossible"),
            ShardTreeDbTxn::Rw(rw) => rw,
        };
        let rwtxn = self.put_shard_tree(rwtxn, db_txn, shard_tree)?.unwrap();
        Ok(rwtxn)
    }

    /// Store UTXOs, marking as confirmed, if there is no unconfirmed spend
    pub fn put_utxos_confirmed(
        &self,
        rwtxn: &mut RwTxn,
        coinbase_heights: &HashMap<CoinbaseTxid, u32>,
        deposit_main_heights: &HashMap<bitcoin::Txid, u32>,
        utxos: &HashMap<OutPoint, Output>,
    ) -> Result<(), Error> {
        for (coinbase_txid, height) in coinbase_heights {
            self.coinbase_height.put(rwtxn, coinbase_txid, height)?;
        }
        for (deposit_txid, height) in deposit_main_heights {
            self.deposit_mainchain_height
                .put(rwtxn, deposit_txid, height)?;
        }
        for (outpoint, output) in utxos {
            if self.address_to_index.contains_key(rwtxn, &output.address)? {
                let _: bool = self.utxos_unconfirmed.delete(rwtxn, outpoint)?;
                if !self.stxos_unconfirmed.contains_key(rwtxn, outpoint)? {
                    self.utxos.put(rwtxn, outpoint, output)?;
                }
            }
        }
        Ok(())
    }

    /// Put UTXOs, marking as unconfirmed
    pub fn put_utxos_unconfirmed(
        &self,
        rwtxn: &mut RwTxn,
        utxos: &HashMap<OutPoint, Output>,
    ) -> Result<(), Error> {
        for (outpoint, output) in utxos {
            if self.address_to_index.contains_key(rwtxn, &output.address)? {
                self.utxos_unconfirmed.put(rwtxn, outpoint, output)?;
            }
        }
        Ok(())
    }

    pub fn get_balance(
        &self,
        heights: CoinSelectionHeights,
    ) -> Result<Balance, Error> {
        let mut balance = Balance::default();
        let rotxn = self.env.read_txn().map_err(EnvError::from)?;
        let () = self.utxos.iter(&rotxn)?.map_err(Error::from).for_each(
            |(outpoint, utxo)| {
                let value = utxo.get_value();
                balance.total_transparent = balance
                    .total_transparent
                    .checked_add(value)
                    .ok_or(AmountOverflowError)?;
                if !utxo.content.is_withdrawal()
                    && self.transparent_coin_is_mature(
                        &rotxn, heights, &outpoint,
                    )?
                {
                    balance.available_transparent = balance
                        .available_transparent
                        .checked_add(value)
                        .ok_or(AmountOverflowError)?;
                }
                Ok::<_, Error>(())
            },
        )?;
        let () = self
            .stxos_unconfirmed
            .iter(&rotxn)?
            .map_err(Error::from)
            .for_each(|(_, spent_output)| {
                let value = spent_output.output.get_value();
                balance.total_transparent = balance
                    .total_transparent
                    .checked_add(value)
                    .ok_or(AmountOverflowError)?;
                Ok::<_, Error>(())
            })?;
        let () = self
            .orchard_notes
            .iter(&rotxn)?
            .map_err(Error::from)
            .for_each(|(_, (note, _))| {
                let value = note.value();
                balance.total_shielded = balance
                    .total_shielded
                    .checked_add(value)
                    .ok_or(AmountOverflowError)?;
                balance.available_shielded = balance
                    .available_shielded
                    .checked_add(value)
                    .ok_or(AmountOverflowError)?;
                Ok::<_, Error>(())
            })?;
        let () = self
            .orchard_spent_notes_unconfirmed
            .iter(&rotxn)?
            .map_err(Error::from)
            .for_each(|(_, (note, _))| {
                let value = note.value();
                balance.total_shielded = balance
                    .total_shielded
                    .checked_add(value)
                    .ok_or(AmountOverflowError)?;
                Ok::<_, Error>(())
            })?;
        Ok(balance)
    }

    pub fn get_orchard_notes(
        &self,
        rotxn: &RoTxn,
    ) -> Result<BTreeMap<orchard::Nullifier, orchard::Note>, Error> {
        let notes = self
            .orchard_notes
            .iter(rotxn)?
            .map(|(nullifier, (note, _))| Ok((nullifier, note)))
            .collect()?;
        Ok(notes)
    }

    pub fn get_orchard_notes_unconfirmed(
        &self,
        rotxn: &RoTxn,
    ) -> Result<BTreeMap<orchard::Nullifier, orchard::Note>, Error> {
        let notes = self.orchard_notes_unconfirmed.iter(rotxn)?.collect()?;
        Ok(notes)
    }

    pub fn get_stxos(
        &self,
        rotxn: &RoTxn,
    ) -> Result<HashMap<OutPoint, SpentOutput>, Error> {
        let stxos: HashMap<_, _> = self.stxos.iter(rotxn)?.collect()?;
        Ok(stxos)
    }

    pub fn get_stxos_unconfirmed(
        &self,
        rotxn: &RoTxn,
    ) -> Result<HashMap<OutPoint, SpentOutput>, Error> {
        let stxos: HashMap<_, _> =
            self.stxos_unconfirmed.iter(rotxn)?.collect()?;
        Ok(stxos)
    }

    pub fn get_utxos(
        &self,
        rotxn: &RoTxn,
    ) -> Result<HashMap<OutPoint, Output>, Error> {
        let utxos: HashMap<_, _> = self.utxos.iter(rotxn)?.collect()?;
        Ok(utxos)
    }

    pub fn get_utxos_unconfirmed(
        &self,
        rotxn: &RoTxn,
    ) -> Result<HashMap<OutPoint, Output>, Error> {
        let utxos = self.utxos_unconfirmed.iter(rotxn)?.collect()?;
        Ok(utxos)
    }

    pub fn get_wallet_utxos(
        &self,
        rotxn: &RoTxn,
        heights: CoinSelectionHeights,
    ) -> Result<Vec<WalletUtxo>, Error> {
        self.get_utxos(rotxn)?
            .into_iter()
            .map(|(outpoint, output)| {
                let spendable = !output.content.is_withdrawal()
                    && self.transparent_coin_is_mature(
                        rotxn, heights, &outpoint,
                    )?;
                Ok(WalletUtxo {
                    outpoint,
                    output,
                    spendable,
                })
            })
            .collect()
    }

    pub fn get_wallet_utxos_unconfirmed(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Vec<WalletUtxo>, Error> {
        Ok(self
            .get_utxos_unconfirmed(rotxn)?
            .into_iter()
            .map(|(outpoint, output)| WalletUtxo {
                outpoint,
                output,
                spendable: false,
            })
            .collect())
    }

    pub fn get_shielded_addresses(
        &self,
        rotxn: &RoTxn,
    ) -> Result<HashSet<orchard::Address>, Error> {
        let addresses: HashSet<_> = self
            .orchard_index_to_address
            .iter(rotxn)?
            .map(|(_, address)| Ok(address))
            .collect()?;
        Ok(addresses)
    }

    pub fn get_transparent_addresses(
        &self,
        rotxn: &RoTxn,
    ) -> Result<HashSet<TransparentAddress>, Error> {
        let addresses: HashSet<_> = self
            .index_to_address
            .iter(rotxn)?
            .map(|(_, address)| Ok(address))
            .collect()?;
        Ok(addresses)
    }

    pub fn try_get_tip(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Option<BlockHash>, Error> {
        let tip = self.tip.try_get(rotxn, &())?;
        Ok(tip)
    }

    pub fn authorize_orchard_bundle<R>(
        &self,
        rng: R,
        rotxn: &RoTxn,
        transaction: transaction::MissingOrchardAuthorization,
    ) -> Result<Transaction, Error>
    where
        R: orchard::CryptoRng,
    {
        let spending_key = self.get_orchard_spending_key(rotxn)?;
        let spend_auth_key = orchard::SpendAuthorizingKey::from(&spending_key);
        let res =
            authorization::sign_orchard(rng, &[spend_auth_key], transaction)?;
        Ok(res)
    }

    pub fn authorize<R>(
        &self,
        mut rng: R,
        transaction: Transaction,
    ) -> Result<AuthorizedTransaction, Error>
    where
        R: authorization::rand_core::CryptoRng,
    {
        let rotxn = self.env.read_txn().map_err(EnvError::from)?;
        let mut authorizations = vec![];
        for (outpoint, _) in &transaction.inputs {
            let spent_utxo =
                self.utxos.try_get(&rotxn, outpoint)?.ok_or(Error::NoUtxo)?;
            let index = self
                .address_to_index
                .try_get(&rotxn, &spent_utxo.address)?
                .ok_or(Error::NoIndex {
                    address: spent_utxo.address,
                })?;
            let signing_key = self.get_tx_signing_key(&rotxn, index)?;
            let signature =
                authorization::sign(&mut rng, &signing_key, &transaction)?;
            authorizations.push(Authorization {
                verifying_key: signing_key.into(),
                signature,
            });
        }
        Ok(AuthorizedTransaction {
            authorizations,
            transaction,
        })
    }

    /// Gets the latest generated Orchard address.
    pub fn try_get_last_orchard_address(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Option<orchard::Address>, Error> {
        let last = self.orchard_index_to_address.last(rotxn)?;
        Ok(last.map(|(_, address)| address))
    }

    /// Gets the latest generated transparent address.
    pub fn try_get_last_transparent_address(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Option<TransparentAddress>, Error> {
        let last = self.index_to_address.last(rotxn)?;
        Ok(last.map(|(_, address)| address))
    }

    /// Gets the latest generated Orchard address, or generates a new one if no
    /// Orchard addresses have already been generated.
    pub fn get_or_generate_last_orchard_address(
        &self,
        rwtxn: &mut RwTxn,
    ) -> Result<orchard::Address, Error> {
        if let Some(address) = self.try_get_last_orchard_address(rwtxn)? {
            Ok(address)
        } else {
            self.get_new_orchard_address(rwtxn)
        }
    }

    /// Gets the latest generated transparent address, or generates a new one
    /// if no transparent addresses have already been generated.
    pub fn get_or_generate_last_transparent_address(
        &self,
        rwtxn: &mut RwTxn,
    ) -> Result<TransparentAddress, Error> {
        if let Some(address) = self.try_get_last_transparent_address(rwtxn)? {
            Ok(address)
        } else {
            self.get_new_transparent_address(rwtxn)
        }
    }

    pub fn get_num_addresses(&self) -> Result<u32, Error> {
        let txn = self.env.read_txn().map_err(EnvError::from)?;
        let (last_index, _) = self
            .index_to_address
            .last(&txn)
            .map_err(DbError::from)?
            .unwrap_or((0, [0; 20].into()));
        Ok(last_index)
    }
}

impl Watchable<()> for Wallet {
    type WatchStream = std::pin::Pin<Box<dyn Stream<Item = ()> + Send>>;

    /// Get a signal that notifies whenever the wallet changes
    fn watch(&self) -> Self::WatchStream {
        let Self {
            env: _,
            seed,
            address_to_index,
            coinbase_height: _,
            deposit_mainchain_height: _,
            index_to_address,
            orchard_address_to_index,
            orchard_index_to_address,
            orchard_memos,
            orchard_note_commitments: _,
            orchard_notes,
            orchard_notes_unconfirmed,
            orchard_spent_notes,
            orchard_spent_notes_unconfirmed,
            utxos,
            utxos_unconfirmed,
            stxos,
            stxos_unconfirmed,
            tip,
            _version: _,
        } = self;
        let watchables = [
            seed.watch().clone(),
            address_to_index.watch().clone(),
            index_to_address.watch().clone(),
            orchard_address_to_index.watch().clone(),
            orchard_index_to_address.watch().clone(),
            orchard_memos.watch().clone(),
            orchard_notes.watch().clone(),
            orchard_notes_unconfirmed.watch().clone(),
            orchard_spent_notes.watch().clone(),
            orchard_spent_notes_unconfirmed.watch().clone(),
            utxos.watch().clone(),
            utxos_unconfirmed.watch().clone(),
            stxos.watch().clone(),
            stxos_unconfirmed.watch().clone(),
            tip.watch().clone(),
        ];
        let streams = StreamMap::from_iter(
            watchables.into_iter().map(WatchStream::new).enumerate(),
        );
        let streams_len = streams.len();
        Box::pin(streams.ready_chunks(streams_len).map(|signals| {
            assert_ne!(signals.len(), 0);
            #[allow(clippy::unused_unit)]
            ()
        }))
    }
}

/// Fee used for every melt and cast transaction.
///
/// The fee is a fixed, shared constant rather than a user-chosen value. The
/// fee of a melt/cast transaction is publicly derivable from its value balance
/// and transparent output, so a per-user fee would be a fingerprint that links
/// every bill in a cast (or every tx in a melt) together, defeating the
/// unlinkability that fresh addresses and randomized timing provide. A single
/// shared constant carries no per-user entropy.
pub const STANDARD_FEE: Amount = Amount::from_sat(1000);

/// Convert a bill exponent (n in 2^n sats) to the weekday on which a 2^n sats
/// bill should be melted or cast. Bills of the same denomination share a
/// weekday across all users, forming an anonymity set.
fn bill_exponent_to_weekday(exp: u32) -> Weekday {
    match exp % 7 {
        0 => Weekday::Saturday,
        1 => Weekday::Friday,
        2 => Weekday::Thursday,
        3 => Weekday::Wednesday,
        4 => Weekday::Tuesday,
        5 => Weekday::Monday,
        6 => Weekday::Sunday,
        _ => unreachable!(),
    }
}

/// Decompose `amount` into power-of-two bill denominations (one per set bit)
/// and assign each a timestamp on the weekday for its denomination at a
/// randomized time of day. Returned sorted by timestamp, low to high.
fn schedule_bills<R>(mut rng: R, amount: Amount) -> VecDeque<(u32, Timestamp)>
where
    R: orchard::CryptoRng,
{
    use rand::RngExt as _;
    let now = Timestamp::now().to_zoned_datetime(TimeZone::UTC);
    let mut bill_exponents_with_timestamps: Vec<_> = std::iter::from_fn({
        let mut amount_remaining = amount.to_sat();
        move || {
            if amount_remaining == 0 {
                None
            } else {
                let bill_exponent = amount_remaining.ilog2();
                amount_remaining -= 1 << bill_exponent;
                let on_weekday = bill_exponent_to_weekday(bill_exponent);
                let on_date = {
                    let days_from_now = on_weekday.since(now.weekday());
                    now.date() + days_from_now.days()
                };
                let time_of_day = if now.weekday() == on_weekday {
                    let min_secs = now
                        .duration_since(&now.start_of_day().unwrap())
                        .as_secs();
                    Time::midnight()
                        + rng.random_range(min_secs..=86_399).seconds()
                } else {
                    Time::new(
                        rng.random_range(0..=23),
                        rng.random_range(0..=59),
                        rng.random_range(0..=59),
                        0,
                    )
                    .unwrap()
                };
                let timestamp = DateTime::from_parts(on_date, time_of_day)
                    .to_zoned_datetime(TimeZone::UTC)
                    .unwrap()
                    .timestamp();
                Some((bill_exponent, timestamp))
            }
        }
    })
    .collect();
    bill_exponents_with_timestamps.sort_by_key(|(_, ts)| *ts);
    VecDeque::from(bill_exponents_with_timestamps)
}

/// Represents an ongoing cast
#[derive(Debug)]
pub struct Cast {
    /// Bill amounts in exponent form (n in 2^n sats) with a timestamp
    /// indicating the time at which a tx should be created.
    /// Sorted by timestamp, low to high
    bill_exponents_with_timestamps: VecDeque<(u32, Timestamp)>,
    rng: rand::rngs::ChaCha20Rng,
}

impl Cast {
    /// Fee charged for every cast transaction. Shared by all users and
    /// independent of the bill or the amount, so it cannot be used to link
    /// a cast's bills. See [`STANDARD_FEE`].
    pub fn tx_fee() -> Amount {
        STANDARD_FEE
    }

    pub fn new<R>(mut rng: R, amount: Amount) -> Self
    where
        R: orchard::CryptoRng,
    {
        let mut rng = rand::rngs::ChaCha20Rng::from_rng(&mut rng);
        Self {
            bill_exponents_with_timestamps: schedule_bills(&mut rng, amount),
            rng,
        }
    }

    pub async fn next_tx(
        &mut self,
    ) -> Option<
        impl FnOnce(
            &Accumulator,
            &Wallet,
        )
            -> Result<transaction::MissingOrchardAuthorization, Error>,
    > {
        let (bill_exponent, ts) =
            self.bill_exponents_with_timestamps.front()?;
        let sleep_duration = std::cmp::max(
            ts.duration_since(Timestamp::now()),
            SignedDuration::ZERO,
        )
        .unsigned_abs();
        tokio::time::sleep(sleep_duration).await;
        let amount = Amount::from_sat(1 << bill_exponent);
        let fee = Self::tx_fee();
        let rng = rand::rngs::ChaCha20Rng::from_rng(&mut self.rng);
        let _ = self.bill_exponents_with_timestamps.pop_front().unwrap();
        let res = move |accumulator: &Accumulator, wallet: &Wallet| {
            wallet.create_unshield_transaction(rng, accumulator, amount, fee)
        };
        Some(res)
    }
}

/// Represents an ongoing melt.
///
/// The amount to melt is decomposed into power-of-two "bill" denominations,
/// each shielded by its own transaction so that the publicly visible value
/// balance of every melt transaction is a standard denomination rather than the
/// exact source UTXO value. Bills are spread over time and share denomination
/// anonymity sets with casts. Each transaction selects confirmed transparent
/// coins for one bill; any change re-enters the wallet and funds later bills
/// once it confirms, which the time spread between bills allows for.
#[derive(Debug)]
#[must_use]
pub struct MeltBatch {
    /// Bill amounts in exponent form (n in 2^n sats) with a timestamp
    /// indicating the time at which a tx should be created.
    /// Sorted by timestamp, low to high
    bill_exponents_with_timestamps: VecDeque<(u32, Timestamp)>,
    rng: rand::rngs::ChaCha20Rng,
}

impl MeltBatch {
    /// Fee charged for every melt transaction. Shared by all users and
    /// independent of the bill or the amount, so it cannot be used to link a
    /// melt's transactions. See [`STANDARD_FEE`].
    pub fn tx_fee() -> Amount {
        STANDARD_FEE
    }

    pub fn new<R>(mut rng: R, amount: Amount) -> Self
    where
        R: orchard::CryptoRng,
    {
        let mut rng = rand::rngs::ChaCha20Rng::from_rng(&mut rng);
        Self {
            bill_exponents_with_timestamps: schedule_bills(&mut rng, amount),
            rng,
        }
    }

    pub async fn next_tx(
        &mut self,
    ) -> Option<
        impl FnOnce(
            CoinSelectionHeights,
            &Accumulator,
            &Wallet,
        )
            -> Result<transaction::MissingOrchardAuthorization, Error>,
    > {
        let (bill_exponent, ts) =
            self.bill_exponents_with_timestamps.front()?;
        let sleep_duration = std::cmp::max(
            ts.duration_since(Timestamp::now()),
            SignedDuration::ZERO,
        )
        .unsigned_abs();
        tokio::time::sleep(sleep_duration).await;
        let amount = Amount::from_sat(1 << bill_exponent);
        let fee = Self::tx_fee();
        let rng = rand::rngs::ChaCha20Rng::from_rng(&mut self.rng);
        let _ = self.bill_exponents_with_timestamps.pop_front().unwrap();
        let res = move |heights: CoinSelectionHeights,
                        accumulator: &Accumulator,
                        wallet: &Wallet| {
            wallet.create_shield_transaction(
                rng,
                heights,
                accumulator,
                amount,
                fee,
            )
        };
        Some(res)
    }
}

#[cfg(test)]
mod test;
