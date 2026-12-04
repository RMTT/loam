use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use loam_core::{CoreError, DocOp, FieldType, Id, Value};
use rusqlite::Connection;
use rusqlite::hooks::PreUpdateCase;
use rusqlite::types::ValueRef;

use crate::error::LoamError;
use crate::schema::{CollectionSchema, is_internal_table_name};

#[derive(Debug, Clone)]
struct ExtractedDoc {
    id: String,
    fields: BTreeMap<String, Value>,
}

#[derive(Debug, Clone)]
pub(crate) struct TrackedDoc {
    baseline: Option<BTreeMap<String, Value>>,
    current: Option<BTreeMap<String, Value>>,
    id_rename_target: bool,
}

#[derive(Debug)]
enum StepOp {
    Insert(ExtractedDoc),
    Delete(ExtractedDoc),
    Update(ExtractedDoc, ExtractedDoc),
}

/// Shared state driven by SQLite's C `sqlite3_preupdate_hook` and `sqlite3_rollback_hook`.
#[derive(Debug, Default)]
pub(crate) struct HookState {
    pub(crate) capture_enabled: bool,
    pub(crate) schemas: Arc<HashMap<String, CollectionSchema>>,
    docs: BTreeMap<Id, TrackedDoc>,
    stmt_ops: Vec<(String, StepOp)>,
    stmt_error: Option<LoamError>,
    hook_error: Option<LoamError>,
}

impl HookState {
    pub(crate) fn reset_tx(&mut self) {
        self.docs.clear();
        self.stmt_ops.clear();
        self.stmt_error = None;
        self.hook_error = None;
    }

    pub(crate) fn begin_stmt(&mut self) {
        self.stmt_ops.clear();
        self.stmt_error = None;
    }

    pub(crate) fn commit_stmt(&mut self) {
        if let Some(err) = self.stmt_error.take() {
            self.stmt_ops.clear();
            if self.hook_error.is_none() {
                self.hook_error = Some(err);
            }
            return;
        }
        let ops = std::mem::take(&mut self.stmt_ops);
        for (collection, op) in ops {
            match op {
                StepOp::Insert(new_doc) => self.record_insert(&collection, new_doc, false),
                StepOp::Delete(old_doc) => self.record_delete(&collection, old_doc),
                StepOp::Update(old_doc, new_doc) => {
                    self.record_update(&collection, old_doc, new_doc);
                }
            }
        }
    }

    pub(crate) fn discard_stmt(&mut self) {
        self.stmt_ops.clear();
        self.stmt_error = None;
    }

    pub(crate) fn snapshot_docs(&self) -> BTreeMap<Id, TrackedDoc> {
        self.docs.clone()
    }

    pub(crate) fn restore_docs(&mut self, snapshot: BTreeMap<Id, TrackedDoc>) {
        self.docs = snapshot;
        self.stmt_ops.clear();
        self.stmt_error = None;
    }

    fn record_insert(&mut self, collection: &str, doc: ExtractedDoc, from_id_rename: bool) {
        let key = Id::raw(collection.to_owned(), doc.id);
        match self.docs.get_mut(&key) {
            None => {
                self.docs.insert(
                    key,
                    TrackedDoc {
                        baseline: None,
                        current: Some(doc.fields),
                        id_rename_target: from_id_rename,
                    },
                );
            }
            Some(entry) => {
                entry.current = Some(doc.fields);
                if from_id_rename {
                    entry.id_rename_target = true;
                }
            }
        }
    }

    fn record_delete(&mut self, collection: &str, doc: ExtractedDoc) {
        let key = Id::raw(collection.to_owned(), doc.id);
        match self.docs.get_mut(&key) {
            None => {
                self.docs.insert(
                    key,
                    TrackedDoc {
                        baseline: Some(doc.fields),
                        current: None,
                        id_rename_target: false,
                    },
                );
            }
            Some(entry) => {
                if entry.baseline.is_none() {
                    self.docs.remove(&key);
                } else {
                    entry.current = None;
                    entry.id_rename_target = false;
                }
            }
        }
    }

    fn record_update(&mut self, collection: &str, old_doc: ExtractedDoc, new_doc: ExtractedDoc) {
        if old_doc.id != new_doc.id {
            self.record_delete(collection, old_doc);
            self.record_insert(collection, new_doc, true);
            return;
        }
        let key = Id::raw(collection.to_owned(), new_doc.id);
        match self.docs.get_mut(&key) {
            None => {
                self.docs.insert(
                    key,
                    TrackedDoc {
                        baseline: Some(old_doc.fields),
                        current: Some(new_doc.fields),
                        id_rename_target: false,
                    },
                );
            }
            Some(entry) => {
                entry.current = Some(new_doc.fields);
            }
        }
    }

    /// Drains buffered C-hook changes into canonical coalesced [`DocOp`]s.
    pub(crate) fn take_coalesced(&mut self) -> Result<BTreeMap<Id, DocOp>, LoamError> {
        if let Some(err) = self.hook_error.take() {
            self.reset_tx();
            return Err(err);
        }
        let drained = std::mem::take(&mut self.docs);
        self.stmt_ops.clear();
        self.stmt_error = None;
        let mut mutations = BTreeMap::new();
        for (key, tracked) in drained {
            match (tracked.baseline, tracked.current) {
                (None, None) => {}
                (None, Some(new_fields)) => {
                    mutations.insert(key, DocOp::Upsert(new_fields));
                }
                (Some(_), None) => {
                    mutations.insert(key, DocOp::DeleteDoc);
                }
                (Some(orig_fields), Some(new_fields)) => {
                    if tracked.id_rename_target {
                        mutations.insert(key, DocOp::Upsert(new_fields));
                    } else {
                        let mut diff = BTreeMap::new();
                        for (field_name, new_val) in new_fields {
                            if orig_fields.get(&field_name) != Some(&new_val) {
                                diff.insert(field_name, new_val);
                            }
                        }
                        if !diff.is_empty() {
                            mutations.insert(key, DocOp::Upsert(diff));
                        }
                    }
                }
            }
        }
        Ok(mutations)
    }
}

/// Registers C `sqlite3_preupdate_hook` and `sqlite3_rollback_hook` callbacks on `conn`.
pub(crate) fn install_hooks(conn: &Connection, state: &Arc<Mutex<HookState>>) {
    let pre_state = Arc::clone(state);
    conn.preupdate_hook(Some(
        move |_action, db_name: &str, table_name: &str, case: &PreUpdateCase| {
            if db_name != "main" || is_internal_table_name(table_name) {
                return;
            }
            let Ok(mut guard) = pre_state.lock() else {
                return;
            };
            if !guard.capture_enabled {
                return;
            }

            let extracted = {
                let Some(schema) = guard.schemas.get(table_name) else {
                    return;
                };
                if !schema.replicated {
                    return;
                }
                match case {
                    PreUpdateCase::Insert(new_acc) => {
                        extract_doc_with(schema, |i| new_acc.get_new_column_value(i))
                            .map(StepOp::Insert)
                    }
                    PreUpdateCase::Delete(old_acc) => {
                        extract_doc_with(schema, |i| old_acc.get_old_column_value(i))
                            .map(StepOp::Delete)
                    }
                    PreUpdateCase::Update {
                        old_value_accessor,
                        new_value_accessor,
                    } => extract_doc_with(schema, |i| old_value_accessor.get_old_column_value(i))
                        .and_then(|old_doc| {
                            extract_doc_with(schema, |i| new_value_accessor.get_new_column_value(i))
                                .map(|new_doc| StepOp::Update(old_doc, new_doc))
                        }),
                    PreUpdateCase::Unknown => return,
                }
            };

            match extracted {
                Ok(op) => guard.stmt_ops.push((table_name.to_owned(), op)),
                Err(e) => {
                    if guard.stmt_error.is_none() {
                        guard.stmt_error = Some(e);
                    }
                }
            }
        },
    ));

    let rb_state = Arc::clone(state);
    conn.rollback_hook(Some(move || {
        if let Ok(mut guard) = rb_state.lock() {
            guard.reset_tx();
            guard.capture_enabled = false;
        }
    }));
}

fn extract_doc_with<'a, F>(
    schema: &CollectionSchema,
    mut read_col: F,
) -> Result<ExtractedDoc, LoamError>
where
    F: FnMut(i32) -> rusqlite::Result<ValueRef<'a>>,
{
    let id = value_ref_to_id(read_col(0)?)?;
    let mut fields = BTreeMap::new();
    for (idx, field_def) in schema.fields.iter().enumerate() {
        let col_idx = i32::try_from(idx + 1).map_err(|_| {
            LoamError::InvalidSchema(format!(
                "Collection '{}' exceeds maximum SQLite column index",
                schema.name
            ))
        })?;
        let val_ref = read_col(col_idx)?;
        let typed = value_ref_to_value(val_ref, field_def.field_type).map_err(|msg| {
            LoamError::Core(CoreError::InvalidEncoding(format!(
                "field '{}.{}': {msg}",
                schema.name, field_def.name
            )))
        })?;
        fields.insert(field_def.name.clone(), typed);
    }
    Ok(ExtractedDoc { id, fields })
}

fn value_ref_to_id(v: ValueRef<'_>) -> Result<String, LoamError> {
    match v {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|e| LoamError::Core(CoreError::InvalidEncoding(format!("non-UTF8 id: {e}")))),
        other => Err(LoamError::Core(CoreError::InvalidEncoding(format!(
            "Present Table primary key must be TEXT, got {other:?}"
        )))),
    }
}

pub(crate) fn value_ref_to_value(v: ValueRef<'_>, expected: FieldType) -> Result<Value, String> {
    match (v, expected) {
        (ValueRef::Null, _) => Ok(Value::Null),
        (ValueRef::Integer(n), FieldType::Bool) => Ok(Value::Bool(n != 0)),
        (ValueRef::Integer(n), FieldType::Integer) => Ok(Value::Integer(n)),
        #[allow(clippy::cast_precision_loss)]
        (ValueRef::Integer(n), FieldType::Real) => Ok(Value::Real(n as f64)),
        (ValueRef::Real(f), FieldType::Real) => Ok(Value::Real(f)),
        (ValueRef::Text(t), FieldType::Text) => std::str::from_utf8(t)
            .map(|s| Value::Text(s.to_owned()))
            .map_err(|e| format!("invalid UTF-8: {e}")),
        (ValueRef::Blob(b), FieldType::Bytes) => Ok(Value::Bytes(b.to_vec())),
        (actual, exp) => Err(format!(
            "storage class {actual:?} incompatible with {exp:?}"
        )),
    }
}
