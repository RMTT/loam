use loam_core::codec::{BinaryReader, put_len, put_str};
use loam_core::{CoreError, FieldType};
use serde::{Deserialize, Serialize};

use crate::error::LoamError;

/// Field definition within a declarative [`CollectionSchema`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDef {
    /// Field identifier on the **Document** (projected as a **Present Table** column).
    pub name: String,
    /// Scalar field type.
    pub field_type: FieldType,
    /// Whether optional `None` / SQL `NULL` values are permitted.
    pub nullable: bool,
}

impl FieldDef {
    /// Creates a new **Document** field definition.
    #[must_use]
    pub fn new(name: impl Into<String>, field_type: FieldType, nullable: bool) -> Self {
        Self {
            name: name.into(),
            field_type,
            nullable,
        }
    }
}

/// Non-unique secondary B-tree index definition on a **Collection**'s **Present Table**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexDef {
    /// SQL index name.
    pub name: String,
    /// Indexed field names in key order.
    pub fields: Vec<String>,
}

impl IndexDef {
    /// Creates a non-unique secondary B-tree index definition.
    #[must_use]
    pub fn new(name: impl Into<String>, fields: Vec<&str>) -> Self {
        Self {
            name: name.into(),
            fields: fields.into_iter().map(str::to_owned).collect(),
        }
    }

    /// Formats the SQLite `CREATE INDEX` DDL statement for this index on `collection_name`.
    pub(crate) fn create_ddl(&self, collection_name: &str, if_not_exists: bool) -> String {
        let cols = self
            .fields
            .iter()
            .map(|c| format!("\"{c}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let guard = if if_not_exists { "IF NOT EXISTS " } else { "" };
        format!(
            "CREATE INDEX {guard}\"{}\" ON \"{}\" ({});",
            self.name, collection_name, cols
        )
    }
}

/// Reserved SQLite `TEXT PRIMARY KEY` column name managed by Loam at column index `0` of every
/// **Present Table** (and exposed on `<collection>_meta` views).
pub const DOC_ID_COLUMN: &str = "_id";

/// Reserved inline CRDT HLC column on replicated **Present Table**s (column index `1`).
pub(crate) const LOAM_HLC_COLUMN: &str = "_loam_hlc";

/// Reserved inline CRDT interned peer column on replicated **Present Table**s (column index `2`).
pub(crate) const LOAM_PEER_COLUMN: &str = "_loam_peer";

/// Reserved inline CRDT flags column (`(base_field_count << 1) | is_stable`, column index `3`).
pub(crate) const LOAM_FLAGS_COLUMN: &str = "_loam_flags";

/// Reserved inline CRDT stamp-grouped delta column (column index `4`).
pub(crate) const LOAM_DELTAS_COLUMN: &str = "_loam_deltas";

/// Physical SQLite column index of [`LOAM_HLC_COLUMN`] on replicated **Present Table**s.
pub(crate) const LOAM_HLC_COL_IDX: i32 = 1;

/// Physical SQLite column index of [`LOAM_PEER_COLUMN`] on replicated **Present Table**s.
pub(crate) const LOAM_PEER_COL_IDX: i32 = 2;

/// Physical SQLite column index of [`LOAM_FLAGS_COLUMN`] on replicated **Present Table**s.
pub(crate) const LOAM_FLAGS_COL_IDX: i32 = 3;

/// Physical SQLite column index of [`LOAM_DELTAS_COLUMN`] on replicated **Present Table**s.
pub(crate) const LOAM_DELTAS_COL_IDX: i32 = 4;

/// Ordered inline CRDT metadata `(column_name, sqlite_column_spec)` pairs placed immediately after
/// [`DOC_ID_COLUMN`] on replicated **Present Table**s.
pub(crate) const REPLICATED_META_COLUMNS: &[(&str, &str)] = &[
    (
        LOAM_HLC_COLUMN,
        "BLOB NOT NULL DEFAULT X'00000000000000000000'",
    ),
    (LOAM_PEER_COLUMN, "INTEGER NOT NULL DEFAULT 0"),
    (LOAM_FLAGS_COLUMN, "INTEGER NOT NULL DEFAULT 0"),
    (LOAM_DELTAS_COLUMN, "BLOB DEFAULT NULL"),
];

/// First domain column index on a replicated **Present Table** (after `_id` and `_loam_*`).
pub(crate) const REPLICATED_DOMAIN_COL_OFFSET: usize = 1 + REPLICATED_META_COLUMNS.len();

/// Declarative schema for a **Collection** of **Document**s projected onto a SQL **Present Table**.
///
/// # Examples
///
/// ```
/// use loam_core::FieldType;
/// use loam_db::{CollectionSchema, FieldDef, IndexDef};
///
/// let schema = CollectionSchema::new("users")
///     .field(FieldDef::new("email", FieldType::Text, false))
///     .index(IndexDef::new("idx_users_email", vec!["email"]));
/// assert!(schema.validate().is_ok());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionSchema {
    /// Name of the **Collection** (and its projected **Present Table**).
    pub name: String,
    /// Ordered domain **Document** fields (projected starting at column `5` after [`DOC_ID_COLUMN`]
    /// and inline `_loam_*` CRDT metadata on replicated **Present Table**s, or column `1` on
    /// local-only `replicated = false` tables).
    pub fields: Vec<FieldDef>,
    /// Non-unique secondary B-tree indexes.
    pub indexes: Vec<IndexDef>,
    /// Whether mutations in this **Collection** emit CRDT [`loam_core::EventBlock`]s (`true` by default).
    pub replicated: bool,
    /// Optional immutable plaintext routing **Scope** field for **Authority** partial sync.
    #[serde(default)]
    pub scope_field: Option<String>,
}

impl CollectionSchema {
    /// Begins building a replicated [`CollectionSchema`] for `name`.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            fields: Vec::new(),
            indexes: Vec::new(),
            replicated: true,
            scope_field: None,
        }
    }

    /// Sets whether this **Collection** replicates via **EventBlock**s (`true`) or stays local-only (`false`).
    #[must_use]
    pub const fn with_replicated(mut self, replicated: bool) -> Self {
        self.replicated = replicated;
        self
    }

    /// Declares an immutable plaintext routing **Scope** field for **Authority** partial sync.
    ///
    /// Validated in [`Self::validate`]: the **Collection** must be replicated, and `field_name`
    /// must reference a non-nullable `FieldType::Text` domain field (not `_id` or `_loam_*`).
    #[must_use]
    pub fn scope_field(mut self, field_name: impl Into<String>) -> Self {
        self.scope_field = Some(field_name.into());
        self
    }

    /// Returns the automatically generated non-unique scope index definition
    /// `idx_<collection>_scope_<field>`, or `None` if no `scope_field` is configured or an
    /// existing index already covers it as its leading column.
    #[must_use]
    pub fn auto_scope_index(&self) -> Option<IndexDef> {
        let scope = self.scope_field.as_deref()?;
        if self
            .indexes
            .iter()
            .any(|idx| idx.fields.first().is_some_and(|f| f == scope))
        {
            return None;
        }
        Some(IndexDef::new(
            format!("idx_{}_scope_{scope}", self.name),
            vec![scope],
        ))
    }

    /// Returns all declared secondary indexes plus [`Self::auto_scope_index`] when present.
    pub(crate) fn effective_indexes(&self) -> Vec<IndexDef> {
        let mut all = self.indexes.clone();
        if let Some(auto_idx) = self.auto_scope_index() {
            all.push(auto_idx);
        }
        all
    }

    /// Appends a **Document** field to the schema.
    #[must_use]
    pub fn field(mut self, field: FieldDef) -> Self {
        self.fields.push(field);
        self
    }

    /// Appends a secondary index to the schema.
    #[must_use]
    pub fn index(mut self, idx: IndexDef) -> Self {
        self.indexes.push(idx);
        self
    }

    /// Looks up a field definition by name.
    #[must_use]
    pub fn find_field(&self, field_name: &str) -> Option<&FieldDef> {
        self.fields.iter().find(|f| f.name == field_name)
    }

    /// Validates identifier, reserved-name, duplicate, and index-field rules for this **Collection**.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::InvalidSchema`] if identifiers are invalid, reserved names (`_id`,
    /// `_loam_*`) are used, duplicate fields or indexes exist, an index references an unknown
    /// field, or `scope_field` violates scope rules (must be replicated, non-empty, non-reserved,
    /// reference a non-nullable `FieldType::Text` field, and not collide with a declared index name).
    pub fn validate(&self) -> Result<(), LoamError> {
        validate_collection_name(&self.name)?;
        if self.fields.is_empty() {
            return Err(LoamError::InvalidSchema(format!(
                "Collection '{}' must declare at least one domain field",
                self.name
            )));
        }

        let mut seen = std::collections::HashSet::new();
        for field in &self.fields {
            validate_ident(&field.name, "field")?;
            if field.name.eq_ignore_ascii_case(DOC_ID_COLUMN) {
                return Err(LoamError::InvalidSchema(format!(
                    "field name '{}' in Collection '{}' conflicts with reserved primary key column '{DOC_ID_COLUMN}'",
                    field.name, self.name
                )));
            }
            if field.name.to_ascii_lowercase().starts_with("_loam_") {
                return Err(LoamError::InvalidSchema(format!(
                    "field name '{}' in Collection '{}' uses reserved '_loam_' prefix",
                    field.name, self.name
                )));
            }
            if !seen.insert(field.name.to_ascii_lowercase()) {
                return Err(LoamError::InvalidSchema(format!(
                    "duplicate field '{}' in Collection '{}' (SQLite column names are case-insensitive)",
                    field.name, self.name
                )));
            }
        }

        let mut seen_indexes = std::collections::HashSet::new();
        for idx in &self.indexes {
            validate_ident(&idx.name, "index")?;
            let lower_idx = idx.name.to_ascii_lowercase();
            if lower_idx.starts_with("idx_loam_") || lower_idx.starts_with("sqlite_") {
                return Err(LoamError::InvalidSchema(format!(
                    "index name '{}' in Collection '{}' uses a reserved prefix",
                    idx.name, self.name
                )));
            }
            if !seen_indexes.insert(lower_idx) {
                return Err(LoamError::InvalidSchema(format!(
                    "duplicate index '{}' in Collection '{}' (SQLite index names are case-insensitive)",
                    idx.name, self.name
                )));
            }
            if idx.fields.is_empty() {
                return Err(LoamError::InvalidSchema(format!(
                    "index '{}' must specify at least one field",
                    idx.name
                )));
            }
            for field_name in &idx.fields {
                if field_name != DOC_ID_COLUMN && self.find_field(field_name).is_none() {
                    return Err(LoamError::InvalidSchema(format!(
                        "index '{}' references unknown field '{}'",
                        idx.name, field_name
                    )));
                }
            }
        }

        if let Some(scope) = &self.scope_field {
            if !self.replicated {
                return Err(LoamError::InvalidSchema(format!(
                    "scope_field '{scope}' on Collection '{}' requires replicated = true",
                    self.name
                )));
            }
            if scope.is_empty()
                || scope.eq_ignore_ascii_case(DOC_ID_COLUMN)
                || scope.to_ascii_lowercase().starts_with("_loam_")
            {
                return Err(LoamError::InvalidSchema(format!(
                    "scope_field '{scope}' on Collection '{}' cannot be empty or reserved",
                    self.name
                )));
            }
            let Some(field) = self.find_field(scope) else {
                return Err(LoamError::InvalidSchema(format!(
                    "scope_field '{scope}' on Collection '{}' references an unknown field",
                    self.name
                )));
            };
            if field.field_type != FieldType::Text {
                return Err(LoamError::InvalidSchema(format!(
                    "scope_field '{scope}' on Collection '{}' must have FieldType::Text, got {:?}",
                    self.name, field.field_type
                )));
            }
            if field.nullable {
                return Err(LoamError::InvalidSchema(format!(
                    "scope_field '{scope}' on Collection '{}' must be non-nullable",
                    self.name
                )));
            }
            if let Some(auto_idx) = self.auto_scope_index()
                && seen_indexes.contains(&auto_idx.name.to_ascii_lowercase())
            {
                return Err(LoamError::InvalidSchema(format!(
                    "auto-generated scope index '{}' on Collection '{}' collides with a declared index",
                    auto_idx.name, self.name
                )));
            }
        }

        Ok(())
    }

    /// Generates `CREATE TABLE ... STRICT`, `CREATE INDEX`, and `CREATE VIEW <collection>_meta`.
    #[must_use]
    pub fn ddl_statements(&self) -> Vec<String> {
        self.build_ddl_statements(true)
    }

    pub(crate) fn ddl_statements_for_create(&self) -> Vec<String> {
        self.build_ddl_statements(false)
    }

    fn build_ddl_statements(&self, if_not_exists: bool) -> Vec<String> {
        let extra_meta_cols = if self.replicated {
            REPLICATED_META_COLUMNS.len()
        } else {
            0
        };
        let mut col_defs = Vec::with_capacity(1 + extra_meta_cols + self.fields.len());
        col_defs.push(format!(
            "\"{DOC_ID_COLUMN}\" TEXT PRIMARY KEY NOT NULL CHECK(length(\"{DOC_ID_COLUMN}\") > 0)"
        ));
        if self.replicated {
            for (col_name, col_spec) in REPLICATED_META_COLUMNS {
                col_defs.push(format!("\"{col_name}\" {col_spec}"));
            }
        }
        for field in &self.fields {
            let null_sql = if field.nullable { "" } else { " NOT NULL" };
            col_defs.push(format!(
                "\"{}\" {}{}",
                field.name,
                field.field_type.sql_type_name(),
                null_sql
            ));
        }

        let ine = if if_not_exists { "IF NOT EXISTS " } else { "" };
        let mut stmts = vec![format!(
            "CREATE TABLE {ine}\"{}\" ({}) STRICT;",
            self.name,
            col_defs.join(", ")
        )];

        for idx in &self.indexes {
            stmts.push(idx.create_ddl(&self.name, if_not_exists));
        }
        if let Some(auto_idx) = self.auto_scope_index() {
            stmts.push(auto_idx.create_ddl(&self.name, if_not_exists));
        }

        if self.replicated {
            stmts.push(format!(
                "CREATE VIEW {ine}\"{name}_meta\" AS \
                 SELECT t.\"{id_col}\", t.\"{hlc_col}\" AS updated_hlc, \
                        p.node_id AS updated_by, (t.\"{flags_col}\" & 1) AS is_stable \
                 FROM \"{name}\" t \
                 JOIN _loam_peers p ON p.peer_id = t.\"{peer_col}\";",
                name = self.name,
                id_col = DOC_ID_COLUMN,
                hlc_col = LOAM_HLC_COLUMN,
                peer_col = LOAM_PEER_COLUMN,
                flags_col = LOAM_FLAGS_COLUMN,
            ));
        }
        stmts
    }

    /// Validates an additive schema evolution from `self` (currently registered) to `incoming`
    /// and returns the merged physical-order schema plus incremental DDL statements, or `None` if
    /// no DDL changes are required.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::InvalidSchema`] on any breaking change (removed/renamed field, type or
    /// nullability change, non-nullable field addition, `replicated` flip, or omitted/redefined
    /// secondary index).
    pub(crate) fn plan_additive_upgrade(
        &self,
        incoming: &Self,
    ) -> Result<Option<AdditiveUpgrade>, LoamError> {
        incoming.validate()?;
        if self.name != incoming.name {
            return Err(LoamError::InvalidSchema(format!(
                "cannot upgrade Collection '{}' with schema for '{}'",
                self.name, incoming.name
            )));
        }
        if self.replicated != incoming.replicated {
            return Err(LoamError::InvalidSchema(format!(
                "breaking schema change on Collection '{}': cannot change `replicated` from {} to {}",
                self.name, self.replicated, incoming.replicated
            )));
        }
        if self.scope_field != incoming.scope_field {
            return Err(LoamError::InvalidSchema(format!(
                "breaking schema change on Collection '{}': cannot change `scope_field` from {:?} to {:?}",
                self.name, self.scope_field, incoming.scope_field
            )));
        }

        for existing_field in &self.fields {
            let Some(next_field) = incoming.find_field(&existing_field.name) else {
                return Err(LoamError::InvalidSchema(format!(
                    "breaking schema change on Collection '{}': existing field '{}' was removed or renamed",
                    self.name, existing_field.name
                )));
            };
            if next_field.field_type != existing_field.field_type {
                return Err(LoamError::InvalidSchema(format!(
                    "breaking schema change on Collection '{}': field '{}' type changed from {:?} to {:?}",
                    self.name,
                    existing_field.name,
                    existing_field.field_type,
                    next_field.field_type
                )));
            }
            if next_field.nullable != existing_field.nullable {
                return Err(LoamError::InvalidSchema(format!(
                    "breaking schema change on Collection '{}': field '{}' nullability changed from {} to {}",
                    self.name, existing_field.name, existing_field.nullable, next_field.nullable
                )));
            }
        }

        let mut merged_fields = self.fields.clone();
        let mut ddl = Vec::new();
        for next_field in &incoming.fields {
            if self.find_field(&next_field.name).is_none() {
                if let Some(conflict) = self
                    .fields
                    .iter()
                    .find(|f| f.name.eq_ignore_ascii_case(&next_field.name))
                {
                    return Err(LoamError::InvalidSchema(format!(
                        "breaking schema change on Collection '{}': new field '{}' collides case-insensitively with existing field '{}'",
                        self.name, next_field.name, conflict.name
                    )));
                }
                if !next_field.nullable {
                    return Err(LoamError::InvalidSchema(format!(
                        "breaking schema change on Collection '{}': newly added field '{}' must be nullable",
                        self.name, next_field.name
                    )));
                }
                ddl.push(format!(
                    "ALTER TABLE \"{}\" ADD COLUMN \"{}\" {};",
                    self.name,
                    next_field.name,
                    next_field.field_type.sql_type_name()
                ));
                merged_fields.push(next_field.clone());
            }
        }

        for existing_idx in &self.indexes {
            let Some(next_idx) = incoming
                .indexes
                .iter()
                .find(|i| i.name == existing_idx.name)
            else {
                return Err(LoamError::InvalidSchema(format!(
                    "breaking schema change on Collection '{}': existing index '{}' was removed",
                    self.name, existing_idx.name
                )));
            };
            if next_idx.fields != existing_idx.fields {
                return Err(LoamError::InvalidSchema(format!(
                    "breaking schema change on Collection '{}': index '{}' fields changed from {:?} to {:?}",
                    self.name, existing_idx.name, existing_idx.fields, next_idx.fields
                )));
            }
        }

        let mut merged_indexes = self.indexes.clone();
        let auto_scope_idx = self.auto_scope_index();
        for next_idx in &incoming.indexes {
            if !self.indexes.iter().any(|i| i.name == next_idx.name) {
                if let Some(conflict) = self
                    .indexes
                    .iter()
                    .find(|i| i.name.eq_ignore_ascii_case(&next_idx.name))
                {
                    return Err(LoamError::InvalidSchema(format!(
                        "breaking schema change on Collection '{}': new index '{}' collides case-insensitively with existing index '{}'",
                        self.name, next_idx.name, conflict.name
                    )));
                }
                if let Some(auto_idx) = &auto_scope_idx
                    && auto_idx.name.eq_ignore_ascii_case(&next_idx.name)
                {
                    return Err(LoamError::InvalidSchema(format!(
                        "breaking schema change on Collection '{}': new index '{}' collides case-insensitively with auto-generated scope index '{}'",
                        self.name, next_idx.name, auto_idx.name
                    )));
                }
                ddl.push(next_idx.create_ddl(&self.name, false));
                merged_indexes.push(next_idx.clone());
            }
        }

        if ddl.is_empty() {
            return Ok(None);
        }

        Ok(Some(AdditiveUpgrade {
            merged: Self {
                name: self.name.clone(),
                fields: merged_fields,
                indexes: merged_indexes,
                replicated: self.replicated,
                scope_field: self.scope_field.clone(),
            },
            ddl,
        }))
    }

    /// Verifies that every field requested by `projection` exists on `self` with a matching type.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::UnknownSchemaItem`] if a field is unregistered or
    /// [`LoamError::InvalidSchema`] if a field type mismatches.
    pub(crate) fn validate_projection(&self, projection: &Self) -> Result<(), LoamError> {
        for field in &projection.fields {
            let Some(reg_field) = self.find_field(&field.name) else {
                return Err(LoamError::UnknownSchemaItem(format!(
                    "field '{}.{}' is not registered on Present Table '{}'; call register::<T>() first",
                    projection.name, field.name, self.name
                )));
            };
            if reg_field.field_type != field.field_type {
                return Err(LoamError::InvalidSchema(format!(
                    "field '{}.{}' type {:?} does not match registered type {:?}",
                    projection.name, field.name, field.field_type, reg_field.field_type
                )));
            }
        }
        Ok(())
    }

    /// Serializes this [`CollectionSchema`] into deterministic bytes for `_loam_collections`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if any identifier or list length exceeds `u32::MAX`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let mut buf = Vec::new();
        put_str(&mut buf, &self.name)?;
        buf.push(u8::from(self.replicated));
        put_len(&mut buf, self.fields.len())?;
        for field in &self.fields {
            put_str(&mut buf, &field.name)?;
            let tag = match field.field_type {
                FieldType::Bool => 0u8,
                FieldType::Integer => 1,
                FieldType::Real => 2,
                FieldType::Text => 3,
                FieldType::Bytes => 4,
                FieldType::Map => 5,
            };
            buf.push(tag);
            buf.push(u8::from(field.nullable));
        }
        put_len(&mut buf, self.indexes.len())?;
        for idx in &self.indexes {
            put_str(&mut buf, &idx.name)?;
            put_len(&mut buf, idx.fields.len())?;
            for field_name in &idx.fields {
                put_str(&mut buf, field_name)?;
            }
        }
        match &self.scope_field {
            None => buf.push(0),
            Some(scope) => {
                buf.push(1);
                put_str(&mut buf, scope)?;
            }
        }
        Ok(buf)
    }

    /// Deserializes a [`CollectionSchema`] from `_loam_collections` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Core`] if the stored schema bytes are truncated, invalid, or contain
    /// trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LoamError> {
        let mut reader = BinaryReader::new(bytes);
        let name = reader.read_str()?;
        let replicated = reader.read_u8()? != 0;
        let field_count = reader.read_u32()? as usize;
        // Every serialized FieldDef requires at least 6 bytes: 4B name len + 1B tag + 1B nullable.
        if field_count
            .checked_mul(6)
            .is_none_or(|needed| needed > reader.remaining())
        {
            return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()).into());
        }
        let mut fields = Vec::with_capacity(field_count);
        for _ in 0..field_count {
            let field_name = reader.read_str()?;
            let field_type = match reader.read_u8()? {
                0 => FieldType::Bool,
                1 => FieldType::Integer,
                2 => FieldType::Real,
                3 => FieldType::Text,
                4 => FieldType::Bytes,
                5 => FieldType::Map,
                other => {
                    return Err(CoreError::InvalidEncoding(format!(
                        "unknown FieldType tag {other}"
                    ))
                    .into());
                }
            };
            let nullable = reader.read_u8()? != 0;
            fields.push(FieldDef::new(field_name, field_type, nullable));
        }
        let idx_count = reader.read_u32()? as usize;
        // Every serialized IndexDef requires at least 8 bytes: 4B name len + 4B field count.
        if idx_count
            .checked_mul(8)
            .is_none_or(|needed| needed > reader.remaining())
        {
            return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()).into());
        }
        let mut indexes = Vec::with_capacity(idx_count);
        for _ in 0..idx_count {
            let idx_name = reader.read_str()?;
            let f_len = reader.read_u32()? as usize;
            if f_len
                .checked_mul(4)
                .is_none_or(|needed| needed > reader.remaining())
            {
                return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()).into());
            }
            let mut idx_fields = Vec::with_capacity(f_len);
            for _ in 0..f_len {
                idx_fields.push(reader.read_str()?);
            }
            indexes.push(IndexDef {
                name: idx_name,
                fields: idx_fields,
            });
        }
        let scope_field = match reader.read_u8()? {
            0 => None,
            1 => Some(reader.read_str()?),
            other => {
                return Err(
                    CoreError::InvalidEncoding(format!("unknown scope_field tag {other}")).into(),
                );
            }
        };
        if !reader.is_empty() {
            return Err(
                CoreError::InvalidEncoding("trailing bytes in schema_blob".to_string()).into(),
            );
        }
        let schema = Self {
            name,
            fields,
            indexes,
            replicated,
            scope_field,
        };
        schema.validate()?;
        Ok(schema)
    }
}

/// Planned safe additive upgrade for an already-registered **Collection**.
pub(crate) struct AdditiveUpgrade {
    /// Merged schema preserving existing SQLite physical column order followed by appended fields.
    pub(crate) merged: CollectionSchema,
    /// Incremental `ALTER TABLE ... ADD COLUMN` and `CREATE INDEX` DDL statements.
    pub(crate) ddl: Vec<String>,
}

/// Returns `true` if `table_name` belongs to Loam's reserved internal tables.
pub(crate) fn is_internal_table_name(table_name: &str) -> bool {
    table_name.starts_with('_')
}

fn validate_collection_name(name: &str) -> Result<(), LoamError> {
    validate_ident(name, "collection")?;
    let is_meta_suffix = name.len() >= 5 && name[name.len() - 5..].eq_ignore_ascii_case("_meta");
    if is_internal_table_name(name) || is_meta_suffix {
        return Err(LoamError::InvalidSchema(format!(
            "Collection name '{name}' is reserved by Loam"
        )));
    }
    Ok(())
}

fn validate_ident(ident: &str, kind: &str) -> Result<(), LoamError> {
    let mut chars = ident.chars();
    let Some(first) = chars.next() else {
        return Err(LoamError::InvalidSchema(format!(
            "{kind} name cannot be empty"
        )));
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(LoamError::InvalidSchema(format!(
            "invalid {kind} identifier '{ident}'"
        )));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(LoamError::InvalidSchema(format!(
            "invalid {kind} identifier '{ident}'"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use loam_core::{CoreError, FieldType, codec};

    use super::{CollectionSchema, FieldDef};
    use crate::LoamError;

    #[test]
    fn from_bytes_rejects_trailing_bytes_and_oversized_counts() {
        let mut bytes = CollectionSchema::new("items")
            .field(FieldDef::new("title", FieldType::Text, false))
            .to_bytes()
            .expect("encode schema");
        bytes.push(0xFF);
        assert!(matches!(
            CollectionSchema::from_bytes(&bytes),
            Err(LoamError::Core(CoreError::InvalidEncoding(_)))
        ));

        let mut bad_fields = Vec::new();
        codec::put_str(&mut bad_fields, "items").unwrap();
        bad_fields.push(1);
        codec::put_u32(&mut bad_fields, u32::MAX);
        assert!(matches!(
            CollectionSchema::from_bytes(&bad_fields),
            Err(LoamError::Core(CoreError::InvalidEncoding(_)))
        ));

        let mut bad_indexes = Vec::new();
        codec::put_str(&mut bad_indexes, "items").unwrap();
        bad_indexes.push(1);
        codec::put_u32(&mut bad_indexes, 0);
        codec::put_u32(&mut bad_indexes, u32::MAX);
        assert!(matches!(
            CollectionSchema::from_bytes(&bad_indexes),
            Err(LoamError::Core(CoreError::InvalidEncoding(_)))
        ));
    }

    #[test]
    fn scope_field_round_trips_binary_and_rejects_invalid_configurations() {
        let unscoped =
            CollectionSchema::new("items").field(FieldDef::new("title", FieldType::Text, false));
        assert_eq!(
            CollectionSchema::from_bytes(&unscoped.to_bytes().expect("encode unscoped"))
                .expect("decode unscoped"),
            unscoped
        );

        let scoped = CollectionSchema::new("tasks")
            .field(FieldDef::new("project_id", FieldType::Text, false))
            .field(FieldDef::new("title", FieldType::Text, false))
            .scope_field("project_id");
        let encoded = scoped.to_bytes().expect("encode scoped");
        assert_eq!(
            CollectionSchema::from_bytes(&encoded).expect("decode scoped"),
            scoped
        );

        // Invalid scope_field tag byte rejected.
        let mut bad_tag = unscoped.to_bytes().expect("encode unscoped");
        *bad_tag.last_mut().expect("tag byte") = 2;
        assert!(matches!(
            CollectionSchema::from_bytes(&bad_tag),
            Err(LoamError::Core(CoreError::InvalidEncoding(_)))
        ));

        // Corrupted binary schema carrying an invalid scope_field rejected by validate().
        let invalid_scope = CollectionSchema::new("tasks")
            .field(FieldDef::new("project_id", FieldType::Integer, false))
            .scope_field("project_id")
            .to_bytes()
            .expect("encode raw");
        assert!(matches!(
            CollectionSchema::from_bytes(&invalid_scope),
            Err(LoamError::InvalidSchema(_))
        ));

        // Runtime validate() rejects all forbidden scope_field configurations.
        let invalid_schemas = [
            // Non-replicated collection
            CollectionSchema::new("drafts")
                .with_replicated(false)
                .field(FieldDef::new("project_id", FieldType::Text, false))
                .scope_field("project_id"),
            // Empty scope field name
            CollectionSchema::new("tasks")
                .field(FieldDef::new("project_id", FieldType::Text, false))
                .scope_field(""),
            // Unknown field
            CollectionSchema::new("tasks")
                .field(FieldDef::new("title", FieldType::Text, false))
                .scope_field("missing"),
            // Nullable Text field
            CollectionSchema::new("tasks")
                .field(FieldDef::new("project_id", FieldType::Text, true))
                .scope_field("project_id"),
            // Non-Text field types
            CollectionSchema::new("tasks")
                .field(FieldDef::new("s", FieldType::Integer, false))
                .scope_field("s"),
            CollectionSchema::new("tasks")
                .field(FieldDef::new("s", FieldType::Bool, false))
                .scope_field("s"),
            CollectionSchema::new("tasks")
                .field(FieldDef::new("s", FieldType::Real, false))
                .scope_field("s"),
            CollectionSchema::new("tasks")
                .field(FieldDef::new("s", FieldType::Bytes, false))
                .scope_field("s"),
            CollectionSchema::new("tasks")
                .field(FieldDef::new("s", FieldType::Map, false))
                .scope_field("s"),
            // Reserved _id and _loam_*
            CollectionSchema::new("tasks")
                .field(FieldDef::new("title", FieldType::Text, false))
                .scope_field("_id"),
            CollectionSchema::new("tasks")
                .field(FieldDef::new("title", FieldType::Text, false))
                .scope_field("_loam_hlc"),
            // User index name collides with auto-generated scope index name
            CollectionSchema::new("tasks")
                .field(FieldDef::new("project_id", FieldType::Text, false))
                .field(FieldDef::new("title", FieldType::Text, false))
                .scope_field("project_id")
                .index(super::IndexDef::new(
                    "idx_tasks_scope_project_id",
                    vec!["title"],
                )),
        ];
        for bad in invalid_schemas {
            assert!(
                matches!(bad.validate(), Err(LoamError::InvalidSchema(_))),
                "expected InvalidSchema for {bad:?}"
            );
        }
    }
}
