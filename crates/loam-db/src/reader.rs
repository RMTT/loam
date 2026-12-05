use std::cell::Cell;
use std::collections::HashMap;

use loam_core::{MstKey, MstRangeEntry};
use rusqlite::Connection;

use crate::error::LoamError;
use crate::mst_store::{read_mst_range_snapshot, read_sync_root_hash};
use crate::ops::{Reader, impl_inherent_read, sealed};
use crate::schema::CollectionSchema;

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
    schemas: HashMap<String, CollectionSchema>,
}

impl LoamReader {
    pub(crate) fn new(conn: Connection, schemas: HashMap<String, CollectionSchema>) -> Self {
        Self { conn, schemas }
    }

    impl_inherent_read!();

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
    /// Returns [`LoamError`] if `_mst_meta` cannot be queried or contains malformed metadata.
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
    /// Returns [`LoamError`] if `_mst_meta` or `_mst_nodes` cannot be read or fails verification.
    pub fn mst_range(
        &self,
        lower: Option<MstKey>,
        upper: Option<MstKey>,
    ) -> Result<Vec<MstRangeEntry>, LoamError> {
        read_mst_range_snapshot(&self.conn, lower, upper)
    }
}

impl sealed::ReaderSealed for LoamReader {
    fn read_parts(&self) -> (&Connection, &HashMap<String, CollectionSchema>) {
        (&self.conn, &self.schemas)
    }

    fn query_only_depth(&self) -> Option<&Cell<usize>> {
        None
    }
}

impl Reader for LoamReader {}
