use std::cell::RefCell;
use std::collections::HashMap;

use loam_core::{MstKey, MstRangeEntry};
use rusqlite::Connection;

use crate::authority::LoamAuthorityReader;
use crate::error::LoamError;
use crate::mst_store::{read_mst_range_snapshot, read_sync_root_hash};
use crate::ops::{Reader, impl_inherent_read, sealed};
use crate::schema::CollectionSchema;
use crate::storage::load_registered_schemas;

/// Concurrent read-only SQLite WAL connection supporting typed and dynamic **Document** reads
/// (`get`, `meta`, `query`, `query_raw`, `sql_query`, `sql_query_one` + [`Reader`]) with
/// `PRAGMA query_only = ON`.
///
/// [`LoamReader`] intentionally does not expose the underlying [`rusqlite::Connection`]:
///
/// ```compile_fail
/// use loam_core::NodeId;
/// use loam_db::LoamDb;
///
/// let dir = tempfile::tempdir().unwrap();
/// let db = LoamDb::open(dir.path().join("ro.sqlite"), NodeId([1u8; 32])).unwrap();
/// let reader = db.open_reader().unwrap();
/// let _conn: &rusqlite::Connection = &*reader;
/// ```
pub struct LoamReader {
    conn: Connection,
    schemas: RefCell<HashMap<String, CollectionSchema>>,
}

impl LoamReader {
    pub(crate) fn new(conn: Connection, schemas: HashMap<String, CollectionSchema>) -> Self {
        Self {
            conn,
            schemas: RefCell::new(schemas),
        }
    }

    impl_inherent_read!();

    /// Reloads the registered **Collection** schema catalog from `_loam_collections`.
    ///
    /// Typed reads (`get::<D>`, `query::<D>`) and newly registered **Collection** names reload
    /// automatically on miss; call `refresh_schemas` explicitly if you want dynamic `get(&raw_id)`
    /// or `query_raw` to immediately project nullable columns added after this reader was opened.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let dir = tempfile::tempdir().unwrap();
    /// let db = LoamDb::open(dir.path().join("refresh.db"), NodeId([1u8; 32])).unwrap();
    /// let mut reader = db.open_reader().unwrap();
    /// reader.refresh_schemas().unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_collections` cannot be queried or decoded.
    pub fn refresh_schemas(&mut self) -> Result<(), LoamError> {
        *self.schemas.get_mut() = load_registered_schemas(&self.conn)?;
        Ok(())
    }

    /// Returns the 32-byte canonical SHA-256 root hash of the **MST** visible to this
    /// reader's SQLite WAL snapshot.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let db = LoamDb::open("/tmp/loam-reader-doc.sqlite", NodeId([1u8; 32])).unwrap();
    /// let reader = db.open_reader().unwrap();
    /// assert_eq!(reader.sync_root_hash().unwrap(), db.sync_root_hash().unwrap());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_meta['mst_meta']` cannot be queried or contains malformed
    /// metadata.
    pub fn sync_root_hash(&self) -> Result<[u8; 32], LoamError> {
        read_sync_root_hash(&self.conn)
    }

    /// Queries the **MST** visible to this reader's SQLite WAL snapshot over inclusive
    /// 42-byte [`MstKey`] bounds `[lower, upper]` in ascending `(hlc_ts, cid)` order.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let db = LoamDb::open("/tmp/loam-reader-mst.sqlite", NodeId([1u8; 32])).unwrap();
    /// let reader = db.open_reader().unwrap();
    /// let entries = reader.mst_range(None, None).unwrap();
    /// assert!(entries.is_empty());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_meta['mst_meta']` or `_mst_nodes` cannot be read or fails
    /// verification.
    pub fn mst_range(
        &self,
        lower: Option<MstKey>,
        upper: Option<MstKey>,
    ) -> Result<Vec<MstRangeEntry>, LoamError> {
        read_mst_range_snapshot(&self.conn, lower, upper)
    }

    /// Returns a read-only [`LoamAuthorityReader`] handle for inspecting pinned Authority identity,
    /// **Stability Horizon**, snapshot metadata, and `_loam_authority` consensus KV records
    /// against this reader's SQLite WAL snapshot.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let db = LoamDb::open("/tmp/loam-reader-auth.sqlite", NodeId([1u8; 32])).unwrap();
    /// let reader = db.open_reader().unwrap();
    /// assert!(reader.authority().authority_id().unwrap().is_none());
    /// ```
    #[must_use]
    pub const fn authority(&self) -> LoamAuthorityReader<'_> {
        LoamAuthorityReader::new(&self.conn)
    }
}

impl sealed::ReaderSealed for LoamReader {
    fn read_ctx(&self) -> sealed::DocReadCtx<'_> {
        sealed::DocReadCtx {
            conn: &self.conn,
            schemas: sealed::SchemaSource::Reloadable(&self.conn, &self.schemas),
            query_only_depth: None,
        }
    }
}

impl Reader for LoamReader {}
