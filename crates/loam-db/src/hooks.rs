use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use loam_core::{CoreError, DocOp, FieldType, Hlc, Id, LoamMap, Value};
use rusqlite::Connection;
use rusqlite::hooks::PreUpdateCase;
use rusqlite::types::ValueRef;

use crate::doc_state::{InlineMetaRow, PeerId};
use crate::error::LoamError;
use crate::schema::{
    CollectionSchema, FieldDef, LOAM_DELTAS_COL_IDX, LOAM_DELTAS_COLUMN, LOAM_FLAGS_COL_IDX,
    LOAM_FLAGS_COLUMN, LOAM_HLC_COL_IDX, LOAM_HLC_COLUMN, LOAM_PEER_COL_IDX, LOAM_PEER_COLUMN,
    REPLICATED_DOMAIN_COL_OFFSET, is_internal_table_name,
};

#[derive(Debug, Clone)]
struct ExtractedDoc {
    id: String,
    meta: InlineMetaRow,
    fields: BTreeMap<String, Value>,
}

#[derive(Debug, Clone)]
pub(crate) enum TrackedDoc {
    /// Newly inserted in this transaction (`baseline` did not exist prior to tx).
    Inserted { current: BTreeMap<String, Value> },
    /// Existed prior to tx and modified only via same-`_id` `UPDATE`s so far (stores pre-tx and
    /// latest values exclusively for columns that actually changed).
    UpdatedInPlace {
        meta: InlineMetaRow,
        orig_touched: BTreeMap<String, Value>,
        current_touched: BTreeMap<String, Value>,
    },
    /// Existed prior to tx and underwent `DELETE` (possibly followed by re-`INSERT` / `UPDATE`).
    Full {
        meta: InlineMetaRow,
        orig_fields: BTreeMap<String, Value>,
        current: Option<BTreeMap<String, Value>>,
        /// `true` when deleted and re-inserted within this tx so SQLite reset/overwrote `_loam_*`.
        needs_meta_restore: bool,
    },
}

/// Pre-delete inline CRDT metadata and domain baseline captured together by `sqlite3_preupdate_old`.
#[derive(Debug)]
pub(crate) struct DeletedDocCapture {
    pub(crate) meta: InlineMetaRow,
    pub(crate) baseline: BTreeMap<String, Value>,
}

/// Pre-transaction inline CRDT metadata and any pre-tx `LoamMap` baselines for an updated
/// **Document**, captured from `sqlite3_preupdate_old`.
#[derive(Debug)]
pub(crate) struct LiveUpdateCapture {
    pub(crate) meta: InlineMetaRow,
    pub(crate) pre_tx_maps: BTreeMap<String, LoamMap>,
}

/// Coalesced transaction payload drained from [`HookState`] prior to sealing.
#[derive(Debug, Default)]
pub(crate) struct CoalescedTx {
    pub(crate) mutations: BTreeMap<Id, DocOp>,
    /// Pre-transaction inline CRDT metadata (and pre-tx `LoamMap` baselines for patched maps)
    /// captured from `sqlite3_preupdate_old`, eliminating live-row `SELECT`s during
    /// `seal_local_mutations`.
    pub(crate) updated_meta: HashMap<Id, LiveUpdateCapture>,
    /// Pre-delete metadata + domain field baselines for `DeleteDoc` entries (including `_id`
    /// renames), bundled together so `_loam_dormant_state` writes need zero extra SQL reads.
    pub(crate) deleted_docs: HashMap<Id, DeletedDocCapture>,
    /// Existing **Document**s that were deleted and identically re-inserted within the same
    /// transaction (zero net mutation) and therefore need their pre-tx inline `_loam_*` columns
    /// restored before `COMMIT`.
    pub(crate) restore_noop_meta: Vec<(Id, InlineMetaRow)>,
}

#[derive(Debug)]
enum StepOp {
    Insert(ExtractedDoc),
    Delete(ExtractedDoc),
    UpdateSameId {
        id: String,
        meta: InlineMetaRow,
        changed_cols: Vec<(String, Value, Value)>,
    },
    Rename {
        old_doc: ExtractedDoc,
        new_doc: ExtractedDoc,
    },
}

#[derive(Debug)]
struct SavepointUndoFrame {
    /// Prior `TrackedDoc` state (`None` if absent) recorded on first touch inside this savepoint.
    undo_docs: HashMap<Id, Option<TrackedDoc>>,
    had_hook_error: bool,
}

/// Shared state driven by SQLite's C `sqlite3_preupdate_hook` and `sqlite3_rollback_hook`.
#[derive(Debug, Default)]
pub(crate) struct HookState {
    pub(crate) capture_enabled: bool,
    pub(crate) schemas: Arc<HashMap<String, CollectionSchema>>,
    docs: BTreeMap<Id, TrackedDoc>,
    savepoint_undos: Vec<SavepointUndoFrame>,
    stmt_ops: Vec<(String, StepOp)>,
    stmt_error: Option<LoamError>,
    hook_error: Option<LoamError>,
}

impl HookState {
    pub(crate) fn reset_tx(&mut self) {
        self.docs.clear();
        self.savepoint_undos.clear();
        self.stmt_ops.clear();
        self.stmt_error = None;
        self.hook_error = None;
    }

    pub(crate) fn begin_stmt(&mut self) {
        self.stmt_ops.clear();
        self.stmt_error = None;
    }

    pub(crate) fn commit_stmt(&mut self) -> Result<(), LoamError> {
        if let Some(err) = self.stmt_error.take() {
            self.stmt_ops.clear();
            if self.hook_error.is_none() {
                self.hook_error = Some(latch_hook_error(&err));
            }
            return Err(err);
        }
        let ops = std::mem::take(&mut self.stmt_ops);
        for (collection, op) in ops {
            match op {
                StepOp::Insert(new_doc) => self.record_insert(&collection, new_doc),
                StepOp::Delete(old_doc) => self.record_delete(&collection, old_doc),
                StepOp::UpdateSameId {
                    id,
                    meta,
                    changed_cols,
                } => self.record_update_same_id(&collection, id, meta, changed_cols),
                StepOp::Rename { old_doc, new_doc } => {
                    self.record_delete(&collection, old_doc);
                    self.record_insert(&collection, new_doc);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn discard_stmt(&mut self) {
        self.stmt_ops.clear();
        self.stmt_error = None;
    }

    pub(crate) fn enter_savepoint(&mut self) {
        self.savepoint_undos.push(SavepointUndoFrame {
            undo_docs: HashMap::new(),
            had_hook_error: self.hook_error.is_some(),
        });
    }

    pub(crate) fn release_savepoint(&mut self) {
        let Some(child) = self.savepoint_undos.pop() else {
            return;
        };
        if let Some(parent) = self.savepoint_undos.last_mut() {
            for (key, prior) in child.undo_docs {
                parent.undo_docs.entry(key).or_insert(prior);
            }
        }
    }

    pub(crate) fn rollback_savepoint(&mut self) {
        self.stmt_ops.clear();
        self.stmt_error = None;
        let Some(frame) = self.savepoint_undos.pop() else {
            return;
        };
        for (key, prior) in frame.undo_docs {
            match prior {
                Some(prev) => {
                    self.docs.insert(key, prev);
                }
                None => {
                    self.docs.remove(&key);
                }
            }
        }
        if !frame.had_hook_error {
            self.hook_error = None;
        }
    }

    fn record_undo(&mut self, key: &Id) {
        if let Some(top) = self.savepoint_undos.last_mut()
            && !top.undo_docs.contains_key(key)
        {
            top.undo_docs
                .insert(key.clone(), self.docs.get(key).cloned());
        }
    }

    fn record_insert(&mut self, collection: &str, doc: ExtractedDoc) {
        let key = Id::raw(collection.to_owned(), doc.id);
        self.record_undo(&key);
        match self.docs.get_mut(&key) {
            None => {
                self.docs.insert(
                    key,
                    TrackedDoc::Inserted {
                        current: doc.fields,
                    },
                );
            }
            Some(TrackedDoc::Full {
                current,
                needs_meta_restore,
                ..
            }) => {
                *current = Some(doc.fields);
                *needs_meta_restore = true;
            }
            Some(TrackedDoc::Inserted { current }) => {
                *current = doc.fields;
            }
            Some(TrackedDoc::UpdatedInPlace {
                current_touched, ..
            }) => {
                for (k, v) in doc.fields {
                    current_touched.insert(k, v);
                }
            }
        }
    }

    fn record_delete(&mut self, collection: &str, doc: ExtractedDoc) {
        let key = Id::raw(collection.to_owned(), doc.id);
        self.record_undo(&key);
        match self.docs.remove(&key) {
            None => {
                self.docs.insert(
                    key,
                    TrackedDoc::Full {
                        meta: doc.meta,
                        orig_fields: doc.fields,
                        current: None,
                        needs_meta_restore: false,
                    },
                );
            }
            Some(TrackedDoc::Inserted { .. }) => {}
            Some(TrackedDoc::UpdatedInPlace {
                meta, orig_touched, ..
            }) => {
                let mut orig_fields = doc.fields;
                for (col, orig_val) in orig_touched {
                    orig_fields.insert(col, orig_val);
                }
                self.docs.insert(
                    key,
                    TrackedDoc::Full {
                        meta,
                        orig_fields,
                        current: None,
                        needs_meta_restore: false,
                    },
                );
            }
            Some(TrackedDoc::Full {
                meta,
                orig_fields,
                needs_meta_restore,
                ..
            }) => {
                self.docs.insert(
                    key,
                    TrackedDoc::Full {
                        meta,
                        orig_fields,
                        current: None,
                        needs_meta_restore,
                    },
                );
            }
        }
    }

    fn record_update_same_id(
        &mut self,
        collection: &str,
        id: String,
        meta: InlineMetaRow,
        changed_cols: Vec<(String, Value, Value)>,
    ) {
        if changed_cols.is_empty() {
            return;
        }
        let key = Id::raw(collection.to_owned(), id);
        self.record_undo(&key);
        match self.docs.get_mut(&key) {
            None => {
                let mut orig_touched = BTreeMap::new();
                let mut current_touched = BTreeMap::new();
                for (col, old_v, new_v) in changed_cols {
                    orig_touched.insert(col.clone(), old_v);
                    current_touched.insert(col, new_v);
                }
                self.docs.insert(
                    key,
                    TrackedDoc::UpdatedInPlace {
                        meta,
                        orig_touched,
                        current_touched,
                    },
                );
            }
            Some(TrackedDoc::Inserted { current }) => {
                for (col, _old_v, new_v) in changed_cols {
                    current.insert(col, new_v);
                }
            }
            Some(TrackedDoc::UpdatedInPlace {
                orig_touched,
                current_touched,
                ..
            }) => {
                for (col, old_v, new_v) in changed_cols {
                    orig_touched.entry(col.clone()).or_insert(old_v);
                    current_touched.insert(col, new_v);
                }
            }
            Some(TrackedDoc::Full {
                current: Some(cur), ..
            }) => {
                for (col, _old_v, new_v) in changed_cols {
                    cur.insert(col, new_v);
                }
            }
            Some(TrackedDoc::Full { current: None, .. }) => {}
        }
    }

    /// Drains buffered C-hook changes into canonical coalesced [`DocOp`]s plus pre-tx metadata
    /// and pre-delete baselines.
    pub(crate) fn take_coalesced(&mut self) -> Result<CoalescedTx, LoamError> {
        if let Some(err) = self.hook_error.take() {
            self.reset_tx();
            return Err(err);
        }
        let drained = std::mem::take(&mut self.docs);
        self.savepoint_undos.clear();
        self.stmt_ops.clear();
        self.stmt_error = None;
        let mut out = CoalescedTx::default();
        for (key, tracked) in drained {
            match tracked {
                TrackedDoc::Inserted { current } => {
                    out.mutations.insert(key, DocOp::Upsert(current));
                }
                TrackedDoc::UpdatedInPlace {
                    meta,
                    orig_touched,
                    current_touched,
                } => {
                    if let Some((op, pre_tx_maps)) =
                        build_diff_doc_op(&orig_touched, current_touched)
                    {
                        out.updated_meta
                            .insert(key.clone(), LiveUpdateCapture { meta, pre_tx_maps });
                        out.mutations.insert(key, op);
                    }
                }
                TrackedDoc::Full {
                    meta,
                    orig_fields,
                    current: None,
                    ..
                } => {
                    out.deleted_docs.insert(
                        key.clone(),
                        DeletedDocCapture {
                            meta,
                            baseline: orig_fields,
                        },
                    );
                    out.mutations.insert(key, DocOp::DeleteDoc);
                }
                TrackedDoc::Full {
                    meta,
                    orig_fields,
                    current: Some(new_fields),
                    needs_meta_restore,
                } => {
                    if let Some((op, pre_tx_maps)) = build_diff_doc_op(&orig_fields, new_fields) {
                        out.updated_meta
                            .insert(key.clone(), LiveUpdateCapture { meta, pre_tx_maps });
                        out.mutations.insert(key, op);
                    } else if needs_meta_restore {
                        out.restore_noop_meta.push((key, meta));
                    }
                }
            }
        }
        Ok(out)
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
                        extract_doc_with(schema, |i| new_acc.get_new_column_value(i)).and_then(
                            |doc| {
                                if !doc.meta.is_default() {
                                    return Err(LoamError::InvalidQuery(format!(
                                        "cannot directly set internal '_loam_*' columns on INSERT into '{}'",
                                        schema.name
                                    )));
                                }
                                Ok(Some(StepOp::Insert(doc)))
                            },
                        )
                    }
                    PreUpdateCase::Delete(old_acc) => {
                        extract_doc_with(schema, |i| old_acc.get_old_column_value(i))
                            .map(|doc| Some(StepOp::Delete(doc)))
                    }
                    PreUpdateCase::Update {
                        old_value_accessor,
                        new_value_accessor,
                    } => extract_update_op(
                        schema,
                        |i| old_value_accessor.get_old_column_value(i),
                        |i| new_value_accessor.get_new_column_value(i),
                    ),
                    PreUpdateCase::Unknown => return,
                }
            };

            match extracted {
                Ok(Some(op)) => guard.stmt_ops.push((table_name.to_owned(), op)),
                Ok(None) => {}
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

fn latch_hook_error(err: &LoamError) -> LoamError {
    match err {
        LoamError::Core(c) => LoamError::Core(c.clone()),
        LoamError::InvalidSchema(s) => LoamError::InvalidSchema(s.clone()),
        LoamError::UnknownSchemaItem(s) => LoamError::UnknownSchemaItem(s.clone()),
        LoamError::Aborted(s) => LoamError::Aborted(s.clone()),
        LoamError::ReaderUnavailable(s) => LoamError::ReaderUnavailable(s.clone()),
        LoamError::ReadOnly(s) => LoamError::ReadOnly(s.clone()),
        LoamError::InvalidQuery(s) => LoamError::InvalidQuery(s.clone()),
        LoamError::IncompatibleStorageFormat(s) => LoamError::IncompatibleStorageFormat(s.clone()),
        LoamError::NodeIdMismatch { expected, provided } => LoamError::NodeIdMismatch {
            expected: *expected,
            provided: *provided,
        },
        LoamError::CausalViolation(s) => LoamError::CausalViolation(s.clone()),
        LoamError::Authority(s) => LoamError::Authority(s.clone()),
        LoamError::Internal(s) => LoamError::Internal(s.clone()),
        LoamError::OutsideSyncFilter(s) => LoamError::OutsideSyncFilter(s.clone()),
        LoamError::ImmutableScope(s) => LoamError::ImmutableScope(s.clone()),
        LoamError::PartialBootstrapRequired(s) => LoamError::PartialBootstrapRequired(s.clone()),
        LoamError::UnpushedLocalWrites(s) => LoamError::UnpushedLocalWrites(s.clone()),
        LoamError::PartialSyncRequiresAuthority(s) => {
            LoamError::PartialSyncRequiresAuthority(s.clone())
        }
        LoamError::Sqlite(e) => LoamError::Internal(format!("sqlite preupdate hook error: {e}")),
    }
}

fn extract_inline_meta<'a, F>(mut read_col: F) -> Result<InlineMetaRow, LoamError>
where
    F: FnMut(i32) -> rusqlite::Result<ValueRef<'a>>,
{
    Ok(InlineMetaRow {
        base_hlc: value_ref_to_hlc(read_col(LOAM_HLC_COL_IDX)?)?,
        base_peer_id: PeerId(value_ref_to_i64(
            read_col(LOAM_PEER_COL_IDX)?,
            LOAM_PEER_COLUMN,
        )?),
        flags: value_ref_to_i64(read_col(LOAM_FLAGS_COL_IDX)?, LOAM_FLAGS_COLUMN)?,
        deltas: value_ref_to_opt_blob(read_col(LOAM_DELTAS_COL_IDX)?, LOAM_DELTAS_COLUMN)?,
    })
}

fn extract_all_fields<'a, F>(
    schema: &CollectionSchema,
    mut read_col: F,
) -> Result<BTreeMap<String, Value>, LoamError>
where
    F: FnMut(i32) -> rusqlite::Result<ValueRef<'a>>,
{
    let mut fields = BTreeMap::new();
    for (idx, field_def) in schema.fields.iter().enumerate() {
        let col_idx = domain_col_idx(schema, idx)?;
        let typed = decode_col_value(schema, field_def, read_col(col_idx)?)?;
        fields.insert(field_def.name.clone(), typed);
    }
    Ok(fields)
}

fn extract_doc_with<'a, F>(
    schema: &CollectionSchema,
    mut read_col: F,
) -> Result<ExtractedDoc, LoamError>
where
    F: FnMut(i32) -> rusqlite::Result<ValueRef<'a>>,
{
    let id = value_ref_to_id(read_col(0)?)?;
    let meta = extract_inline_meta(&mut read_col)?;
    let fields = extract_all_fields(schema, &mut read_col)?;
    Ok(ExtractedDoc { id, meta, fields })
}

fn extract_update_op<'a, FOld, FNew>(
    schema: &CollectionSchema,
    mut read_old: FOld,
    mut read_new: FNew,
) -> Result<Option<StepOp>, LoamError>
where
    FOld: FnMut(i32) -> rusqlite::Result<ValueRef<'a>>,
    FNew: FnMut(i32) -> rusqlite::Result<ValueRef<'a>>,
{
    let old_id = value_ref_to_id(read_old(0)?)?;
    let new_id = value_ref_to_id(read_new(0)?)?;
    let old_meta = extract_inline_meta(&mut read_old)?;
    let new_meta = extract_inline_meta(&mut read_new)?;
    if old_meta != new_meta {
        return Err(LoamError::InvalidQuery(format!(
            "cannot directly modify internal '_loam_*' columns on UPDATE of '{}'",
            schema.name
        )));
    }

    if old_id != new_id {
        let old_fields = extract_all_fields(schema, &mut read_old)?;
        let new_fields = extract_all_fields(schema, &mut read_new)?;
        return Ok(Some(StepOp::Rename {
            old_doc: ExtractedDoc {
                id: old_id,
                meta: old_meta,
                fields: old_fields,
            },
            new_doc: ExtractedDoc {
                id: new_id,
                meta: new_meta,
                fields: new_fields,
            },
        }));
    }

    let mut changed_cols = Vec::new();
    for (idx, field_def) in schema.fields.iter().enumerate() {
        let col_idx = domain_col_idx(schema, idx)?;
        let old_ref = read_old(col_idx)?;
        let new_ref = read_new(col_idx)?;
        if value_refs_unchanged(old_ref, new_ref, field_def.field_type).map_err(|msg| {
            LoamError::Core(CoreError::InvalidEncoding(format!(
                "field '{}.{}': {msg}",
                schema.name, field_def.name
            )))
        })? {
            continue;
        }
        let old_val = decode_col_value(schema, field_def, old_ref)?;
        let new_val = decode_col_value(schema, field_def, new_ref)?;
        if old_val != new_val {
            changed_cols.push((field_def.name.clone(), old_val, new_val));
        }
    }

    if changed_cols.is_empty() {
        Ok(None)
    } else {
        Ok(Some(StepOp::UpdateSameId {
            id: new_id,
            meta: old_meta,
            changed_cols,
        }))
    }
}

fn domain_col_idx(schema: &CollectionSchema, idx: usize) -> Result<i32, LoamError> {
    i32::try_from(idx + REPLICATED_DOMAIN_COL_OFFSET).map_err(|_| {
        LoamError::InvalidSchema(format!(
            "Collection '{}' exceeds maximum SQLite column index",
            schema.name
        ))
    })
}

fn decode_col_value(
    schema: &CollectionSchema,
    field_def: &FieldDef,
    val_ref: ValueRef<'_>,
) -> Result<Value, LoamError> {
    value_ref_to_value(val_ref, field_def.field_type).map_err(|msg| {
        LoamError::Core(CoreError::InvalidEncoding(format!(
            "field '{}.{}': {msg}",
            schema.name, field_def.name
        )))
    })
}

fn value_refs_unchanged(
    old_ref: ValueRef<'_>,
    new_ref: ValueRef<'_>,
    expected: FieldType,
) -> Result<bool, String> {
    match (old_ref, new_ref, expected) {
        (ValueRef::Null, ValueRef::Null, _) => Ok(true),
        (ValueRef::Integer(a), ValueRef::Integer(b), FieldType::Bool) => Ok((a != 0) == (b != 0)),
        (ValueRef::Integer(a), ValueRef::Integer(b), FieldType::Integer | FieldType::Real) => {
            Ok(a == b)
        }
        (ValueRef::Real(a), ValueRef::Real(b), FieldType::Real) => {
            Ok(Value::Real(a) == Value::Real(b))
        }
        (ValueRef::Text(a), ValueRef::Text(b), FieldType::Text) if a == b => std::str::from_utf8(a)
            .map(|_| true)
            .map_err(|e| format!("invalid UTF-8: {e}")),
        (ValueRef::Blob(a), ValueRef::Blob(b), FieldType::Bytes | FieldType::Map) => Ok(a == b),
        _ => Ok(false),
    }
}

fn value_ref_to_hlc(v: ValueRef<'_>) -> Result<Hlc, LoamError> {
    match v {
        ValueRef::Blob(bytes) => Ok(Hlc::from_slice(bytes)?),
        other => Err(LoamError::Core(CoreError::InvalidEncoding(format!(
            "{LOAM_HLC_COLUMN} must be 10-byte BLOB, got {other:?}"
        )))),
    }
}

fn value_ref_to_i64(v: ValueRef<'_>, col: &str) -> Result<i64, LoamError> {
    match v {
        ValueRef::Integer(n) => Ok(n),
        other => Err(LoamError::Core(CoreError::InvalidEncoding(format!(
            "{col} must be INTEGER, got {other:?}"
        )))),
    }
}

fn value_ref_to_opt_blob(v: ValueRef<'_>, col: &str) -> Result<Option<Vec<u8>>, LoamError> {
    match v {
        ValueRef::Null => Ok(None),
        ValueRef::Blob(b) => Ok(Some(b.to_vec())),
        other => Err(LoamError::Core(CoreError::InvalidEncoding(format!(
            "{col} must be BLOB or NULL, got {other:?}"
        )))),
    }
}

fn value_ref_to_id(v: ValueRef<'_>) -> Result<String, LoamError> {
    match v {
        ValueRef::Text(bytes) => {
            let s = std::str::from_utf8(bytes).map_err(|e| {
                LoamError::Core(CoreError::InvalidEncoding(format!("non-UTF8 id: {e}")))
            })?;
            if s.is_empty() {
                return Err(LoamError::InvalidSchema(
                    "Present Table '_id' must not be empty".to_string(),
                ));
            }
            Ok(s.to_owned())
        }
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
        (ValueRef::Blob(b), FieldType::Map) => LoamMap::from_bytes(b)
            .map(Value::Map)
            .map_err(|e| e.to_string()),
        (actual, exp) => Err(format!(
            "storage class {actual:?} incompatible with {exp:?}"
        )),
    }
}

fn build_diff_doc_op(
    orig: &BTreeMap<String, Value>,
    current: BTreeMap<String, Value>,
) -> Option<(DocOp, BTreeMap<String, LoamMap>)> {
    let mut fields = BTreeMap::new();
    let mut maps = BTreeMap::new();
    let mut pre_tx_maps = BTreeMap::new();
    for (field_name, new_val) in current {
        match (orig.get(&field_name), new_val) {
            (Some(old_val), new_v) if old_val == &new_v => {}
            (Some(Value::Map(old_map)), Value::Map(new_map)) => {
                if let Some(delta) = LoamMap::diff(old_map, &new_map) {
                    pre_tx_maps.insert(field_name.clone(), old_map.clone());
                    maps.insert(field_name, delta);
                }
            }
            (_, new_v) => {
                fields.insert(field_name, new_v);
            }
        }
    }
    if fields.is_empty() && maps.is_empty() {
        None
    } else if maps.is_empty() {
        Some((DocOp::Upsert(fields), pre_tx_maps))
    } else {
        Some((DocOp::Patch { fields, maps }, pre_tx_maps))
    }
}
