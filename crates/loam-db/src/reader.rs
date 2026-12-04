use std::collections::HashMap;
use std::ops::Deref;

use rusqlite::Connection;

use crate::document::{DocReadCtx, impl_doc_read_methods};
use crate::schema::CollectionSchema;

/// Concurrent read-only SQLite WAL connection supporting both typed [`crate::Document`] queries
/// and raw read-only SQL (`Deref<Target = Connection>` with `PRAGMA query_only = ON`).
pub struct LoamReader {
    conn: Connection,
    schemas: HashMap<String, CollectionSchema>,
}

impl LoamReader {
    pub(crate) fn new(conn: Connection, schemas: HashMap<String, CollectionSchema>) -> Self {
        Self { conn, schemas }
    }

    fn read_ctx(&self) -> DocReadCtx<'_> {
        DocReadCtx {
            conn: &self.conn,
            schemas: &self.schemas,
        }
    }

    impl_doc_read_methods!();
}

impl Deref for LoamReader {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        &self.conn
    }
}
