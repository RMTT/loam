use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use loam_core::{Clock, DocKey, Value};
use rusqlite::types::{ToSqlOutput, ValueRef};
use rusqlite::{Connection, Params, params};

use crate::document::{DocReadCtx, Document, generate_uuid_v7, impl_doc_read_methods};
use crate::error::LoamError;
use crate::hooks::{HookState, TrackedDoc};
use crate::schema::{CollectionSchema, DOC_ID_COLUMN};

/// Handle passed to [`crate::LoamDb::transaction`] closures supporting typed [`Document`]
/// operations, nested savepoints, dynamic KV-CRDT document helpers, and raw SQL statements.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use loam_core::{FieldType, NodeId, Value};
/// use loam_db::{CollectionSchema, FieldDef, LoamDb};
///
/// let mut db = LoamDb::open_in_memory(NodeId([2u8; 32])).unwrap();
/// db.register_collection(
///     &CollectionSchema::new("items").field(FieldDef::new("qty", FieldType::Integer, false)),
/// )
/// .unwrap();
/// db.transaction(|tx| {
///     tx.put_doc("items", "i1", &BTreeMap::from([("qty".to_string(), Value::Integer(5))]))?;
///     Ok(())
/// })
/// .unwrap();
/// ```
pub struct LoamTx<'a> {
    conn: &'a Connection,
    schemas: &'a HashMap<String, CollectionSchema>,
    clock: &'a dyn Clock,
    hook_state: &'a Arc<Mutex<HookState>>,
    savepoint_depth: Cell<usize>,
}

impl<'a> LoamTx<'a> {
    pub(crate) fn new(
        conn: &'a Connection,
        schemas: &'a HashMap<String, CollectionSchema>,
        clock: &'a dyn Clock,
        hook_state: &'a Arc<Mutex<HookState>>,
    ) -> Self {
        Self {
            conn,
            schemas,
            clock,
            hook_state,
            savepoint_depth: Cell::new(0),
        }
    }

    fn read_ctx(&self) -> DocReadCtx<'_> {
        DocReadCtx {
            conn: self.conn,
            schemas: self.schemas,
        }
    }

    /// Executes a SQL write statement under statement-level C-hook rollback protection.
    fn run_statement<F, R>(&self, f: F) -> Result<R, LoamError>
    where
        F: FnOnce(&Connection) -> rusqlite::Result<R>,
    {
        {
            let mut guard = self
                .hook_state
                .lock()
                .map_err(|_| LoamError::Internal("hook_state poisoned".to_string()))?;
            guard.begin_stmt();
        }
        let res = f(self.conn);
        let mut guard = self
            .hook_state
            .lock()
            .map_err(|_| LoamError::Internal("hook_state poisoned".to_string()))?;
        match res {
            Ok(val) => {
                guard.commit_stmt();
                Ok(val)
            }
            Err(err) => {
                guard.discard_stmt();
                Err(LoamError::Sqlite(err))
            }
        }
    }

    /// Executes `f` inside a nested SQLite `SAVEPOINT`, rolling back both SQLite mutations and
    /// buffered C-hook state if `f` returns `Err` or panics.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if savepoint creation/release fails or `f` returns an error.
    pub fn savepoint<F, R>(&self, f: F) -> Result<R, LoamError>
    where
        F: FnOnce(&LoamTx<'_>) -> Result<R, LoamError>,
    {
        let depth = self.savepoint_depth.get() + 1;
        let sp_name = format!("_loam_sp_{depth}");
        let snapshot = {
            let guard = self
                .hook_state
                .lock()
                .map_err(|_| LoamError::Internal("hook_state poisoned".to_string()))?;
            guard.snapshot_docs()
        };
        self.conn
            .execute_batch(&format!("SAVEPOINT \"{sp_name}\";"))?;
        self.savepoint_depth.set(depth);

        let sp_guard = SavepointGuard {
            conn: self.conn,
            hook_state: self.hook_state,
            sp_name: &sp_name,
            snapshot: Some(snapshot),
            depth_cell: &self.savepoint_depth,
            prev_depth: depth - 1,
        };

        let nested = LoamTx {
            conn: self.conn,
            schemas: self.schemas,
            clock: self.clock,
            hook_state: self.hook_state,
            savepoint_depth: Cell::new(depth),
        };
        match f(&nested) {
            Ok(val) => {
                sp_guard.release()?;
                Ok(val)
            }
            Err(err) => {
                drop(sp_guard);
                Err(err)
            }
        }
    }

    /// Inserts `doc` into its **Collection** with an auto-generated RFC 9562 UUIDv7 `_id`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if the **Collection** is unregistered or SQLite execution fails.
    pub fn insert<D: Document>(&self, doc: &D) -> Result<String, LoamError> {
        let target_id = generate_uuid_v7(self.clock.now_ms());
        let fields = doc.to_fields();
        self.insert_doc(D::collection_name(), &target_id, &fields)?;
        Ok(target_id)
    }

    /// Inserts `doc` into its **Collection** with an explicit non-empty `id`, failing on
    /// duplicate IDs.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `id` is empty, the **Collection** is unregistered, `id` already
    /// exists, or SQLite execution fails.
    pub fn insert_with_id<D: Document>(&self, id: &str, doc: &D) -> Result<(), LoamError> {
        if id.is_empty() {
            return Err(LoamError::InvalidSchema(format!(
                "insert_with_id on '{}' requires a non-empty id; use insert to generate a UUIDv7",
                D::collection_name()
            )));
        }
        let fields = doc.to_fields();
        self.insert_doc(D::collection_name(), id, &fields)
    }

    /// Upserts `doc` at `id` in its **Collection** (capturing only modified fields via C hooks).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `id` is empty, the **Collection** is unregistered, or SQLite
    /// execution fails.
    pub fn put<D: Document>(&self, id: &str, doc: &D) -> Result<(), LoamError> {
        if id.is_empty() {
            return Err(LoamError::InvalidSchema(format!(
                "put on '{}' requires a non-empty id; use insert to generate a UUIDv7",
                D::collection_name()
            )));
        }
        let fields = doc.to_fields();
        self.put_doc(D::collection_name(), id, &fields)
    }

    /// Deletes a **Document** by `id`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if the **Collection** is unregistered or SQLite fails.
    pub fn delete<D: Document>(&self, id: &str) -> Result<usize, LoamError> {
        self.delete_doc(D::collection_name(), id)
    }

    impl_doc_read_methods!();

    /// Executes an arbitrary parameterized SQL statement inside the active transaction.
    ///
    /// Raw transaction-control SQL (`BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`, `RELEASE`)
    /// is rejected so C-hook capture stays consistent with SQLite; use [`crate::LoamDb::transaction`]
    /// and [`Self::savepoint`] instead.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Aborted`] on raw transaction-control SQL or [`LoamError::Sqlite`] if
    /// SQLite execution fails.
    pub fn execute(&self, sql: &str, params: impl Params) -> Result<usize, LoamError> {
        if is_transaction_control_sql(sql) {
            return Err(LoamError::Aborted(
                "raw transaction/savepoint SQL is forbidden inside LoamTx::execute; use LoamDb::transaction or LoamTx::savepoint"
                    .to_string(),
            ));
        }
        self.run_statement(|conn| conn.execute(sql, params))
    }

    fn insert_doc(
        &self,
        collection: &str,
        doc_id: &str,
        fields: &BTreeMap<String, Value>,
    ) -> Result<(), LoamError> {
        let prepared = self.prepare_doc_bindings(collection, doc_id, fields)?;
        let sql = format!(
            "INSERT INTO \"{}\" ({}) VALUES ({})",
            prepared.schema.name,
            prepared.col_names.join(", "),
            prepared.placeholders.join(", "),
        );
        self.run_statement(|conn| {
            conn.execute(&sql, rusqlite::params_from_iter(prepared.param_refs))
        })?;
        Ok(())
    }

    /// Dynamically upserts all fields of `(collection, doc_id)` via the C preupdate hook pipeline.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `collection` or any field is unknown or SQLite rejects `NOT NULL`.
    pub fn put_doc(
        &self,
        collection: &str,
        doc_id: &str,
        fields: &BTreeMap<String, Value>,
    ) -> Result<(), LoamError> {
        let prepared = self.prepare_doc_bindings(collection, doc_id, fields)?;
        let updates: Vec<String> = prepared
            .schema
            .fields
            .iter()
            .map(|f| format!("\"{name}\" = excluded.\"{name}\"", name = f.name))
            .collect();
        let sql = format!(
            "INSERT INTO \"{}\" ({cols}) VALUES ({vals}) \
             ON CONFLICT(\"{DOC_ID_COLUMN}\") DO UPDATE SET {updates}",
            prepared.schema.name,
            cols = prepared.col_names.join(", "),
            vals = prepared.placeholders.join(", "),
            updates = updates.join(", "),
        );
        self.run_statement(|conn| {
            conn.execute(&sql, rusqlite::params_from_iter(prepared.param_refs))
        })?;
        Ok(())
    }

    fn prepare_doc_bindings<'s, 'b>(
        &'s self,
        collection: &str,
        doc_id: &'b str,
        fields: &'b BTreeMap<String, Value>,
    ) -> Result<PreparedDocBindings<'s, 'b>, LoamError> {
        let schema = self.schemas.get(collection).ok_or_else(|| {
            LoamError::UnknownSchemaItem(format!("unknown Collection '{collection}'"))
        })?;
        for field_name in fields.keys() {
            if schema.find_field(field_name).is_none() {
                return Err(LoamError::UnknownSchemaItem(format!(
                    "unknown field '{collection}.{field_name}'"
                )));
            }
        }

        let mut col_names = vec![format!("\"{DOC_ID_COLUMN}\"")];
        let mut placeholders = vec!["?1".to_string()];
        let mut param_refs: Vec<ToSqlOutput<'b>> = Vec::with_capacity(1 + schema.fields.len());
        param_refs.push(ToSqlOutput::Borrowed(ValueRef::Text(doc_id.as_bytes())));

        for (idx, field_def) in schema.fields.iter().enumerate() {
            col_names.push(format!("\"{}\"", field_def.name));
            placeholders.push(format!("?{}", idx + 2));
            let val_ref = fields
                .get(&field_def.name)
                .map_or(ToSqlOutput::Borrowed(ValueRef::Null), value_to_ref);
            param_refs.push(val_ref);
        }

        Ok(PreparedDocBindings {
            schema,
            col_names,
            placeholders,
            param_refs,
        })
    }

    /// Partially updates specific fields of an existing **Document** `(collection, doc_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `collection` or any field is unknown or SQLite execution fails.
    pub fn patch_doc(
        &self,
        collection: &str,
        doc_id: &str,
        fields: &BTreeMap<String, Value>,
    ) -> Result<usize, LoamError> {
        if fields.is_empty() {
            return Ok(0);
        }
        let schema = self.schemas.get(collection).ok_or_else(|| {
            LoamError::UnknownSchemaItem(format!("unknown Collection '{collection}'"))
        })?;
        let mut assignments = Vec::with_capacity(fields.len());
        let mut param_refs: Vec<ToSqlOutput<'_>> = Vec::with_capacity(1 + fields.len());
        param_refs.push(ToSqlOutput::Borrowed(ValueRef::Text(doc_id.as_bytes())));
        for (idx, (field_name, val)) in fields.iter().enumerate() {
            if schema.find_field(field_name).is_none() {
                return Err(LoamError::UnknownSchemaItem(format!(
                    "unknown field '{collection}.{field_name}'"
                )));
            }
            assignments.push(format!("\"{field_name}\" = ?{}", idx + 2));
            param_refs.push(value_to_ref(val));
        }
        let sql = format!(
            "UPDATE \"{collection}\" SET {} WHERE \"{DOC_ID_COLUMN}\" = ?1",
            assignments.join(", "),
        );
        self.run_statement(|conn| conn.execute(&sql, rusqlite::params_from_iter(param_refs)))
    }

    /// Dynamically deletes `doc_id` from `collection`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `collection` is unknown or SQLite execution fails.
    pub fn delete_doc(&self, collection: &str, doc_id: &str) -> Result<usize, LoamError> {
        if !self.schemas.contains_key(collection) {
            return Err(LoamError::UnknownSchemaItem(format!(
                "unknown Collection '{collection}'"
            )));
        }
        let sql = format!("DELETE FROM \"{collection}\" WHERE \"{DOC_ID_COLUMN}\" = ?1");
        self.run_statement(|conn| conn.execute(&sql, params![doc_id]))
    }
}

struct SavepointGuard<'a> {
    conn: &'a Connection,
    hook_state: &'a Arc<Mutex<HookState>>,
    sp_name: &'a str,
    snapshot: Option<BTreeMap<DocKey, TrackedDoc>>,
    depth_cell: &'a Cell<usize>,
    prev_depth: usize,
}

impl SavepointGuard<'_> {
    fn release(mut self) -> Result<(), LoamError> {
        let conn = self.conn;
        let sp_name = self.sp_name;
        let depth_cell = self.depth_cell;
        let prev_depth = self.prev_depth;
        self.snapshot = None;
        std::mem::forget(self);
        depth_cell.set(prev_depth);
        conn.execute_batch(&format!("RELEASE SAVEPOINT \"{sp_name}\";"))?;
        Ok(())
    }
}

impl Drop for SavepointGuard<'_> {
    fn drop(&mut self) {
        self.depth_cell.set(self.prev_depth);
        if let Some(snapshot) = self.snapshot.take()
            && let Ok(mut guard) = self.hook_state.lock()
        {
            guard.restore_docs(snapshot);
        }
        let _ = self.conn.execute_batch(&format!(
            "ROLLBACK TO SAVEPOINT \"{sp}\"; RELEASE SAVEPOINT \"{sp}\";",
            sp = self.sp_name,
        ));
    }
}

struct PreparedDocBindings<'a, 'b> {
    schema: &'a CollectionSchema,
    col_names: Vec<String>,
    placeholders: Vec<String>,
    param_refs: Vec<ToSqlOutput<'b>>,
}

fn value_to_ref(val: &Value) -> ToSqlOutput<'_> {
    ToSqlOutput::Borrowed(match val {
        Value::Null => ValueRef::Null,
        Value::Bool(b) => ValueRef::Integer(i64::from(*b)),
        Value::Integer(n) => ValueRef::Integer(*n),
        Value::Real(f) => ValueRef::Real(*f),
        Value::Text(s) => ValueRef::Text(s.as_bytes()),
        Value::Bytes(b) => ValueRef::Blob(b.as_slice()),
    })
}

fn is_transaction_control_sql(sql: &str) -> bool {
    let mut rest = sql;
    loop {
        rest = rest.trim_start();
        if let Some(after_line) = rest.strip_prefix("--") {
            rest = after_line
                .find('\n')
                .map_or("", |idx| &after_line[idx + 1..]);
        } else if let Some(after_block) = rest.strip_prefix("/*") {
            rest = after_block
                .find("*/")
                .map_or("", |idx| &after_block[idx + 2..]);
        } else {
            break;
        }
    }
    let keyword: String = rest
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    matches!(
        keyword.as_str(),
        "BEGIN" | "COMMIT" | "END" | "ROLLBACK" | "SAVEPOINT" | "RELEASE"
    )
}
