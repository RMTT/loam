use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use loam_core::{Clock, FieldType, Value};
use rusqlite::types::{ToSqlOutput, ValueRef};
use rusqlite::{Connection, OptionalExtension, Params, params};

use crate::document::generate_uuid_v7;
use crate::error::LoamError;
use crate::hooks::HookState;
use crate::ops::{Reader, Writer, impl_inherent_read, impl_inherent_write, sealed};
use crate::schema::{CollectionSchema, DOC_ID_COLUMN, FieldDef};
use crate::sql::SqlExecAuthorizerGuard;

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
    query_only_depth: &'a Cell<usize>,
    savepoint_depth: usize,
}

impl<'a> LoamTx<'a> {
    pub(crate) fn new(
        conn: &'a Connection,
        schemas: &'a HashMap<String, CollectionSchema>,
        clock: &'a dyn Clock,
        hook_state: &'a Arc<Mutex<HookState>>,
        query_only_depth: &'a Cell<usize>,
    ) -> Self {
        Self {
            conn,
            schemas,
            clock,
            hook_state,
            query_only_depth,
            savepoint_depth: 0,
        }
    }

    /// Executes local user write statement(s) on **Present Table**s under `sqlite3_preupdate_hook`
    /// staging (`begin_stmt` / `commit_stmt` / `discard_stmt`) so hook-captured mutations roll back
    /// cleanly if a statement fails.
    ///
    /// Reads, transaction/savepoint control, DDL, and internal engine SQL (executed while
    /// `capture_enabled` is `false`) run directly on `rusqlite::Connection`.
    fn run_captured_stmts<F, R>(&self, f: F) -> Result<R, LoamError>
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
                guard.commit_stmt()?;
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
        self.conn
            .execute_batch(&format!("SAVEPOINT \"{sp_name}\";"))?;
        let mut sp_guard = SavepointGuard {
            conn: self.conn,
            hook_state: self.hook_state,
            sp_name: &sp_name,
            hook_entered: false,
        };
        {
            let mut guard = self
                .hook_state
                .lock()
                .map_err(|_| LoamError::Internal("hook_state poisoned".to_string()))?;
            guard.enter_savepoint();
            sp_guard.hook_entered = true;
        }

        let mut nested = LoamTx {
            conn: self.conn,
            schemas: self.schemas,
            clock: self.clock,
            hook_state: self.hook_state,
            query_only_depth: self.query_only_depth,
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

    pub(crate) fn exec_sql(&mut self, sql: &str, params: impl Params) -> Result<usize, LoamError> {
        self.conn.execute_batch("SAVEPOINT \"_loam_exec_stmt\";")?;
        let exec_res = {
            let _auth_guard = SqlExecAuthorizerGuard::install(self.conn, self.schemas);
            let mut stmt = self.conn.prepare(sql).map_err(map_sql_exec_err)?;
            if stmt.column_count() > 0 {
                Err(LoamError::InvalidQuery(
                    "sql_exec does not accept result-returning statements (e.g. SELECT or RETURNING); use sql_query for reads or omit RETURNING"
                        .to_string(),
                ))
            } else {
                self.run_captured_stmts(|_| stmt.execute(params))
                    .map_err(|err| match err {
                        LoamError::Sqlite(sql_err) => map_sql_exec_err(sql_err),
                        other => other,
                    })
            }
        };

        match exec_res {
            Ok(rows) => {
                self.conn
                    .execute_batch("RELEASE SAVEPOINT \"_loam_exec_stmt\";")?;
                if self.conn.is_autocommit() {
                    return Err(LoamError::Aborted(
                        "sql_exec unexpectedly left autocommit enabled".to_string(),
                    ));
                }
                Ok(rows)
            }
            Err(err) => {
                let _ = self.conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT \"_loam_exec_stmt\"; RELEASE SAVEPOINT \"_loam_exec_stmt\";",
                );
                Err(err)
            }
        }
    }

    pub(crate) fn create_doc(
        &mut self,
        collection: &str,
        fields: &BTreeMap<String, Value>,
    ) -> Result<String, LoamError> {
        let target_id = generate_uuid_v7(self.clock.now_ms());
        let (schema, param_refs) = self.prepare_doc_params(collection, &target_id, fields)?;
        let sql = build_insert_sql(schema, false);
        self.run_captured_stmts(|conn| {
            let mut stmt = conn.prepare_cached(&sql)?;
            stmt.execute(rusqlite::params_from_iter(param_refs))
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
        let (schema, param_refs) = self.prepare_doc_params(collection, doc_id, fields)?;
        let sql = build_insert_sql(schema, true);
        self.run_captured_stmts(|conn| {
            let mut stmt = conn.prepare_cached(&sql)?;
            stmt.execute(rusqlite::params_from_iter(param_refs))
        })?;
        Ok(())
    }

    pub(crate) fn put_doc_subset(
        &mut self,
        doc_schema: &CollectionSchema,
        doc_id: &str,
        fields: &BTreeMap<String, Value>,
    ) -> Result<(), LoamError> {
        let reg_schema = self.schemas.get(&doc_schema.name).ok_or_else(|| {
            LoamError::UnknownSchemaItem(format!("unknown Collection '{}'", doc_schema.name))
        })?;
        if doc_schema.fields.len() == reg_schema.fields.len()
            && doc_schema
                .fields
                .iter()
                .zip(&reg_schema.fields)
                .all(|(a, b)| a.name == b.name && a.field_type == b.field_type)
        {
            return self.put_doc(&doc_schema.name, doc_id, fields);
        }

        if doc_id.is_empty() {
            return Err(LoamError::InvalidSchema(format!(
                "put on '{}' requires a non-empty id; use create to generate a UUIDv7",
                doc_schema.name
            )));
        }
        let mut param_refs: Vec<ToSqlOutput<'_>> = Vec::with_capacity(1 + doc_schema.fields.len());
        param_refs.push(ToSqlOutput::Borrowed(ValueRef::Text(doc_id.as_bytes())));
        for doc_field in &doc_schema.fields {
            let reg_field = reg_schema.find_field(&doc_field.name).ok_or_else(|| {
                LoamError::UnknownSchemaItem(format!(
                    "unknown field '{}.{}'",
                    doc_schema.name, doc_field.name
                ))
            })?;
            if reg_field.field_type != doc_field.field_type {
                return Err(LoamError::InvalidSchema(format!(
                    "field '{}.{}' type mismatch: registered {:?}, Document {:?}",
                    doc_schema.name, doc_field.name, reg_field.field_type, doc_field.field_type
                )));
            }
            let val = fields.get(&doc_field.name).unwrap_or(&Value::Null);
            validate_value_for_field(&doc_schema.name, reg_field, val)?;
            param_refs.push(value_to_sql(val)?);
        }

        let sql = build_insert_sql_for_fields(&reg_schema.name, &doc_schema.fields, true);
        self.run_captured_stmts(|conn| {
            let mut stmt = conn.prepare_cached(&sql)?;
            stmt.execute(rusqlite::params_from_iter(param_refs))
        })?;
        Ok(())
    }

    fn prepare_doc_params<'s, 'b>(
        &'s self,
        collection: &str,
        doc_id: &'b str,
        fields: &'b BTreeMap<String, Value>,
    ) -> Result<(&'s CollectionSchema, Vec<ToSqlOutput<'b>>), LoamError> {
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

        let mut param_refs: Vec<ToSqlOutput<'b>> = Vec::with_capacity(1 + schema.fields.len());
        param_refs.push(ToSqlOutput::Borrowed(ValueRef::Text(doc_id.as_bytes())));
        for field_def in &schema.fields {
            let val = fields.get(&field_def.name).unwrap_or(&Value::Null);
            validate_value_for_field(collection, field_def, val)?;
            param_refs.push(value_to_sql(val)?);
        }
        Ok((schema, param_refs))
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
            let exists_sql = format!(
                "SELECT 1 FROM \"main\".\"{collection}\" WHERE \"{DOC_ID_COLUMN}\" = ?1 LIMIT 1"
            );
            let mut stmt = self.conn.prepare_cached(&exists_sql)?;
            let exists: Option<i64> = stmt.query_row(params![doc_id], |r| r.get(0)).optional()?;
            return Ok(exists.is_some());
        }
        let mut sql = String::with_capacity(72 + fields.len() * 20);
        sql.push_str("UPDATE \"main\".\"");
        sql.push_str(&schema.name);
        sql.push_str("\" SET ");
        let mut param_refs: Vec<ToSqlOutput<'_>> = Vec::with_capacity(1 + fields.len());
        param_refs.push(ToSqlOutput::Borrowed(ValueRef::Text(doc_id.as_bytes())));
        for (idx, (field_name, val)) in fields.iter().enumerate() {
            let Some(field_def) = schema.find_field(field_name) else {
                return Err(LoamError::UnknownSchemaItem(format!(
                    "unknown field '{collection}.{field_name}'"
                )));
            };
            validate_value_for_field(collection, field_def, val)?;
            if idx > 0 {
                sql.push_str(", ");
            }
            let _ = write!(sql, "\"{field_name}\" = ?{}", idx + 2);
            param_refs.push(value_to_sql(val)?);
        }
        let _ = write!(sql, " WHERE \"{DOC_ID_COLUMN}\" = ?1");
        let updated = self.run_captured_stmts(|conn| {
            let mut stmt = conn.prepare_cached(&sql)?;
            stmt.execute(rusqlite::params_from_iter(param_refs))
        })?;
        Ok(updated > 0)
    }

    pub(crate) fn delete_doc(&mut self, collection: &str, doc_id: &str) -> Result<bool, LoamError> {
        let Some(schema) = self.schemas.get(collection) else {
            return Err(LoamError::UnknownSchemaItem(format!(
                "unknown Collection '{collection}'"
            )));
        };
        let sql = format!(
            "DELETE FROM \"main\".\"{}\" WHERE \"{DOC_ID_COLUMN}\" = ?1",
            schema.name
        );
        let deleted = self.run_captured_stmts(|conn| {
            let mut stmt = conn.prepare_cached(&sql)?;
            stmt.execute(params![doc_id])
        })?;
        Ok(deleted > 0)
    }
}

impl sealed::ReaderSealed for LoamTx<'_> {
    fn read_ctx(&self) -> sealed::DocReadCtx<'_> {
        sealed::DocReadCtx {
            conn: self.conn,
            schemas: sealed::SchemaSource::Borrowed(self.schemas),
            query_only_depth: Some(self.query_only_depth),
        }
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
    hook_entered: bool,
}

impl SavepointGuard<'_> {
    fn release(self) -> Result<(), LoamError> {
        self.conn
            .execute_batch(&format!("RELEASE SAVEPOINT \"{sp}\";", sp = self.sp_name))?;
        let mut guard = self
            .hook_state
            .lock()
            .map_err(|_| LoamError::Internal("hook_state poisoned".to_string()))?;
        guard.release_savepoint();
        drop(guard);
        std::mem::forget(self);
        Ok(())
    }
}

impl Drop for SavepointGuard<'_> {
    fn drop(&mut self) {
        if self.hook_entered
            && let Ok(mut guard) = self.hook_state.lock()
        {
            guard.rollback_savepoint();
        }
        let _ = self.conn.execute_batch(&format!(
            "ROLLBACK TO SAVEPOINT \"{sp}\"; RELEASE SAVEPOINT \"{sp}\";",
            sp = self.sp_name,
        ));
    }
}

fn map_sql_exec_err(err: rusqlite::Error) -> LoamError {
    match err {
        rusqlite::Error::SqliteFailure(ffi, _)
            if ffi.code == rusqlite::ErrorCode::AuthorizationForStatementDenied =>
        {
            LoamError::InvalidQuery(format!("forbidden SQL operation in sql_exec: {err}"))
        }
        other => LoamError::Sqlite(other),
    }
}

fn value_kind(val: &Value) -> &'static str {
    match val {
        Value::Null => "Null",
        Value::Bool(_) => "Bool",
        Value::Integer(_) => "Integer",
        Value::Real(_) => "Real",
        Value::Text(_) => "Text",
        Value::Bytes(_) => "Bytes",
        Value::Map(_) => "Map",
    }
}

fn validate_value_for_field(
    collection: &str,
    field: &FieldDef,
    val: &Value,
) -> Result<(), LoamError> {
    if matches!(val, Value::Null) {
        if !field.nullable {
            return Err(LoamError::InvalidSchema(format!(
                "non-nullable field '{collection}.{}' cannot be Null",
                field.name
            )));
        }
        return Ok(());
    }
    let matches_type = matches!(
        (field.field_type, val),
        (FieldType::Bool, Value::Bool(_))
            | (FieldType::Integer, Value::Integer(_))
            | (FieldType::Real, Value::Real(_) | Value::Integer(_))
            | (FieldType::Text, Value::Text(_))
            | (FieldType::Bytes, Value::Bytes(_))
            | (FieldType::Map, Value::Map(_))
    );
    if !matches_type {
        return Err(LoamError::InvalidSchema(format!(
            "field '{collection}.{}' expects {:?}, got {}",
            field.name,
            field.field_type,
            value_kind(val)
        )));
    }
    Ok(())
}

fn build_insert_sql(schema: &CollectionSchema, upsert: bool) -> String {
    build_insert_sql_for_fields(&schema.name, &schema.fields, upsert)
}

fn build_insert_sql_for_fields(table: &str, fields: &[FieldDef], upsert: bool) -> String {
    let field_count = fields.len();
    let extra = if upsert { field_count * 36 + 48 } else { 0 };
    let mut sql = String::with_capacity(72 + field_count * 24 + extra);
    let _ = write!(sql, "INSERT INTO \"main\".\"{table}\" (\"{DOC_ID_COLUMN}\"");
    for field in fields {
        sql.push_str(", \"");
        sql.push_str(&field.name);
        sql.push('"');
    }
    sql.push_str(") VALUES (?1");
    for idx in 0..field_count {
        let _ = write!(sql, ", ?{}", idx + 2);
    }
    sql.push(')');
    if upsert {
        let _ = write!(sql, " ON CONFLICT(\"{DOC_ID_COLUMN}\") DO UPDATE SET ");
        for (idx, field) in fields.iter().enumerate() {
            if idx > 0 {
                sql.push_str(", ");
            }
            let _ = write!(sql, "\"{name}\" = excluded.\"{name}\"", name = field.name);
        }
    }
    sql
}

pub(crate) fn value_to_sql(val: &Value) -> Result<ToSqlOutput<'_>, LoamError> {
    Ok(match val {
        Value::Null => ToSqlOutput::Borrowed(ValueRef::Null),
        Value::Bool(b) => ToSqlOutput::Borrowed(ValueRef::Integer(i64::from(*b))),
        Value::Integer(n) => ToSqlOutput::Borrowed(ValueRef::Integer(*n)),
        Value::Real(f) => ToSqlOutput::Borrowed(ValueRef::Real(*f)),
        Value::Text(s) => ToSqlOutput::Borrowed(ValueRef::Text(s.as_bytes())),
        Value::Bytes(b) => ToSqlOutput::Borrowed(ValueRef::Blob(b.as_slice())),
        Value::Map(m) => ToSqlOutput::Owned(rusqlite::types::Value::Blob(m.to_bytes()?)),
    })
}
