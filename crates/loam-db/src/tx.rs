use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use loam_core::{Clock, Id, Value};
use rusqlite::types::{ToSqlOutput, ValueRef};
use rusqlite::{Connection, OptionalExtension, Params, params};

use crate::document::generate_uuid_v7;
use crate::error::LoamError;
use crate::hooks::{HookState, TrackedDoc};
use crate::ops::{Reader, Writer, impl_inherent_read, impl_inherent_write, sealed};
use crate::schema::{CollectionSchema, DOC_ID_COLUMN};

/// Handle passed to [`crate::LoamDb::tx`] closures supporting key-addressed **Document** reads and
/// writes, nested savepoints, and raw SQL statements.
///
/// # Examples
///
/// ```
/// use loam_core::{FieldType, Fields, Id, NodeId};
/// use loam_db::{CollectionSchema, FieldDef, LoamDb};
///
/// let mut db = LoamDb::open_in_memory(NodeId([2u8; 32])).unwrap();
/// db.register_collection(
///     &CollectionSchema::new("items").field(FieldDef::new("qty", FieldType::Integer, false)),
/// )
/// .unwrap();
/// db.tx(|tx| {
///     tx.put(&Id::raw("items", "i1"), &Fields::new().set("qty", 5))?;
///     Ok(())
/// })
/// .unwrap();
/// ```
pub struct LoamTx<'a> {
    conn: &'a Connection,
    schemas: &'a HashMap<String, CollectionSchema>,
    clock: &'a dyn Clock,
    hook_state: &'a Arc<Mutex<HookState>>,
    savepoint_depth: usize,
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
            savepoint_depth: 0,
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
    pub fn savepoint<F, R>(&mut self, f: F) -> Result<R, LoamError>
    where
        F: FnOnce(&mut LoamTx<'_>) -> Result<R, LoamError>,
    {
        let depth = self.savepoint_depth + 1;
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

        let sp_guard = SavepointGuard {
            conn: self.conn,
            hook_state: self.hook_state,
            sp_name: &sp_name,
            snapshot: Some(snapshot),
        };

        let mut nested = LoamTx {
            conn: self.conn,
            schemas: self.schemas,
            clock: self.clock,
            hook_state: self.hook_state,
            savepoint_depth: depth,
        };
        match f(&mut nested) {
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

    impl_inherent_read!();
    impl_inherent_write!();

    /// Executes an arbitrary parameterized SQL statement inside the active transaction.
    ///
    /// Raw transaction-control SQL (`BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`, `RELEASE`)
    /// is rejected so C-hook capture stays consistent with SQLite; use [`crate::LoamDb::tx`] and
    /// [`Self::savepoint`] instead.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Aborted`] on raw transaction-control SQL or [`LoamError::Sqlite`] if
    /// SQLite execution fails.
    pub fn execute(&mut self, sql: &str, params: impl Params) -> Result<usize, LoamError> {
        if is_transaction_control_sql(sql) {
            return Err(LoamError::Aborted(
                "raw transaction/savepoint SQL is forbidden inside LoamTx::execute; use LoamDb::tx or LoamTx::savepoint"
                    .to_string(),
            ));
        }
        self.run_statement(|conn| conn.execute(sql, params))
    }

    pub(crate) fn create_doc(
        &mut self,
        collection: &str,
        fields: &BTreeMap<String, Value>,
    ) -> Result<String, LoamError> {
        let target_id = generate_uuid_v7(self.clock.now_ms());
        let prepared = self.prepare_doc_bindings(collection, &target_id, fields)?;
        let sql = format!(
            "INSERT INTO \"{}\" ({}) VALUES ({})",
            prepared.schema.name,
            prepared.col_names.join(", "),
            prepared.placeholders.join(", "),
        );
        self.run_statement(|conn| {
            conn.execute(&sql, rusqlite::params_from_iter(prepared.param_refs))
        })?;
        Ok(target_id)
    }

    pub(crate) fn put_doc(
        &mut self,
        collection: &str,
        doc_id: &str,
        fields: &BTreeMap<String, Value>,
    ) -> Result<(), LoamError> {
        if doc_id.is_empty() {
            return Err(LoamError::InvalidSchema(format!(
                "put on '{collection}' requires a non-empty id; use create to generate a UUIDv7"
            )));
        }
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

    pub(crate) fn patch_doc(
        &mut self,
        collection: &str,
        doc_id: &str,
        fields: &BTreeMap<String, Value>,
    ) -> Result<bool, LoamError> {
        let schema = self.schemas.get(collection).ok_or_else(|| {
            LoamError::UnknownSchemaItem(format!("unknown Collection '{collection}'"))
        })?;
        if fields.is_empty() {
            let exists_sql =
                format!("SELECT 1 FROM \"{collection}\" WHERE \"{DOC_ID_COLUMN}\" = ?1 LIMIT 1");
            let exists: Option<i64> = self
                .conn
                .query_row(&exists_sql, params![doc_id], |r| r.get(0))
                .optional()?;
            return Ok(exists.is_some());
        }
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
        let updated =
            self.run_statement(|conn| conn.execute(&sql, rusqlite::params_from_iter(param_refs)))?;
        Ok(updated > 0)
    }

    pub(crate) fn delete_doc(&mut self, collection: &str, doc_id: &str) -> Result<bool, LoamError> {
        if !self.schemas.contains_key(collection) {
            return Err(LoamError::UnknownSchemaItem(format!(
                "unknown Collection '{collection}'"
            )));
        }
        let sql = format!("DELETE FROM \"{collection}\" WHERE \"{DOC_ID_COLUMN}\" = ?1");
        let deleted = self.run_statement(|conn| conn.execute(&sql, params![doc_id]))?;
        Ok(deleted > 0)
    }
}

impl sealed::ReaderSealed for LoamTx<'_> {
    fn read_parts(&self) -> (&Connection, &HashMap<String, CollectionSchema>) {
        (self.conn, self.schemas)
    }
}

impl Reader for LoamTx<'_> {}

impl sealed::WriterSealed for LoamTx<'_> {
    fn with_write_tx<F, R>(&mut self, f: F) -> Result<R, LoamError>
    where
        F: FnOnce(&mut LoamTx<'_>) -> Result<R, LoamError>,
    {
        f(self)
    }
}

impl Writer for LoamTx<'_> {}

struct SavepointGuard<'a> {
    conn: &'a Connection,
    hook_state: &'a Arc<Mutex<HookState>>,
    sp_name: &'a str,
    snapshot: Option<BTreeMap<Id, TrackedDoc>>,
}

impl SavepointGuard<'_> {
    fn release(mut self) -> Result<(), LoamError> {
        let conn = self.conn;
        let sp_name = self.sp_name;
        self.snapshot = None;
        std::mem::forget(self);
        conn.execute_batch(&format!("RELEASE SAVEPOINT \"{sp_name}\";"))?;
        Ok(())
    }
}

impl Drop for SavepointGuard<'_> {
    fn drop(&mut self) {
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
