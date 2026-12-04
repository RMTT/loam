use std::collections::HashMap;
use std::ops::Deref;

use rusqlite::Connection;

use crate::ops::{Reader, impl_inherent_read, sealed};
use crate::schema::CollectionSchema;

/// Concurrent read-only SQLite WAL connection supporting typed and dynamic **Document** reads
/// (`get`, `meta`, `query`, `query_with_params` + [`Reader`]) and raw read-only SQL
/// (`Deref<Target = Connection>` with `PRAGMA query_only = ON`).
pub struct LoamReader {
    conn: Connection,
    schemas: HashMap<String, CollectionSchema>,
}

impl LoamReader {
    pub(crate) fn new(conn: Connection, schemas: HashMap<String, CollectionSchema>) -> Self {
        Self { conn, schemas }
    }

    impl_inherent_read!();
}

impl sealed::ReaderSealed for LoamReader {
    fn read_parts(&self) -> (&Connection, &HashMap<String, CollectionSchema>) {
        (&self.conn, &self.schemas)
    }
}

impl Reader for LoamReader {}

impl Deref for LoamReader {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        &self.conn
    }
}
