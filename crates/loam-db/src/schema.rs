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
    /// Secondary `UNIQUE` constraint flag (rejected by [`CollectionSchema::validate`]).
    pub is_unique: bool,
    /// `FOREIGN KEY` reference `(target_collection, target_field)` (rejected on validation).
    pub foreign_key: Option<(String, String)>,
}

impl FieldDef {
    /// Creates a new **Document** field definition.
    #[must_use]
    pub fn new(name: impl Into<String>, field_type: FieldType, nullable: bool) -> Self {
        Self {
            name: name.into(),
            field_type,
            nullable,
            is_unique: false,
            foreign_key: None,
        }
    }

    /// Marks the field with a secondary `UNIQUE` constraint (rejected on **Present Table**s).
    #[must_use]
    pub const fn unique(mut self) -> Self {
        self.is_unique = true;
        self
    }

    /// Marks the field with a `FOREIGN KEY` constraint (rejected on **Present Table**s).
    #[must_use]
    pub fn foreign_key(
        mut self,
        target_collection: impl Into<String>,
        target_field: impl Into<String>,
    ) -> Self {
        self.foreign_key = Some((target_collection.into(), target_field.into()));
        self
    }
}

/// Non-unique secondary B-tree index definition on a **Collection**'s **Present Table**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexDef {
    /// SQL index name.
    pub name: String,
    /// Indexed field names in key order.
    pub fields: Vec<String>,
    /// Unique index flag (rejected by [`CollectionSchema::validate`]).
    pub is_unique: bool,
}

impl IndexDef {
    /// Creates a non-unique secondary B-tree index definition.
    #[must_use]
    pub fn new(name: impl Into<String>, fields: Vec<&str>) -> Self {
        Self {
            name: name.into(),
            fields: fields.into_iter().map(str::to_owned).collect(),
            is_unique: false,
        }
    }

    /// Marks the index as `UNIQUE` (rejected on **Present Table**s).
    #[must_use]
    pub const fn unique(mut self) -> Self {
        self.is_unique = true;
        self
    }
}

/// Reserved SQLite `TEXT PRIMARY KEY` column name managed by Loam at column index `0` of every
/// **Present Table** (and exposed on `<collection>_meta` views).
pub const DOC_ID_COLUMN: &str = "_id";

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
    /// Ordered domain **Document** fields (projected to columns `1..=N` after [`DOC_ID_COLUMN`]).
    pub fields: Vec<FieldDef>,
    /// Non-unique secondary B-tree indexes.
    pub indexes: Vec<IndexDef>,
    /// Whether mutations in this **Collection** emit CRDT [`loam_core::EventBlock`]s (`true` by default).
    pub replicated: bool,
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
        }
    }

    /// Sets whether this **Collection** replicates via **EventBlock**s (`true`) or stays local-only (`false`).
    #[must_use]
    pub const fn with_replicated(mut self, replicated: bool) -> Self {
        self.replicated = replicated;
        self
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

    /// Validates identifier rules and ADR 0002 constraint prohibitions.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::InvalidSchema`] if identifiers are invalid or forbidden constraints
    /// (`UNIQUE`, `FOREIGN KEY`) are present.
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
            if field.name == DOC_ID_COLUMN {
                return Err(LoamError::InvalidSchema(format!(
                    "field name '{DOC_ID_COLUMN}' in Collection '{}' is reserved for Loam's primary key column",
                    self.name
                )));
            }
            if !seen.insert(field.name.as_str()) {
                return Err(LoamError::InvalidSchema(format!(
                    "duplicate field '{}' in Collection '{}'",
                    field.name, self.name
                )));
            }
            if field.is_unique {
                return Err(LoamError::InvalidSchema(format!(
                    "secondary UNIQUE constraint on '{}.{}' is forbidden on Present Tables",
                    self.name, field.name
                )));
            }
            if field.foreign_key.is_some() {
                return Err(LoamError::InvalidSchema(format!(
                    "FOREIGN KEY constraint on '{}.{}' is forbidden on Present Tables",
                    self.name, field.name
                )));
            }
        }

        for idx in &self.indexes {
            validate_ident(&idx.name, "index")?;
            if idx.is_unique {
                return Err(LoamError::InvalidSchema(format!(
                    "UNIQUE index '{}' is forbidden on Present Tables",
                    idx.name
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

        Ok(())
    }

    /// Generates `CREATE TABLE ... STRICT`, `CREATE INDEX`, and `CREATE VIEW <collection>_meta`.
    #[must_use]
    pub fn ddl_statements(&self) -> Vec<String> {
        let mut col_defs = Vec::with_capacity(1 + self.fields.len());
        col_defs.push(format!("\"{DOC_ID_COLUMN}\" TEXT PRIMARY KEY NOT NULL"));
        for field in &self.fields {
            let null_sql = if field.nullable { "" } else { " NOT NULL" };
            col_defs.push(format!(
                "\"{}\" {}{}",
                field.name,
                field.field_type.sql_type_name(),
                null_sql
            ));
        }

        let mut stmts = vec![format!(
            "CREATE TABLE IF NOT EXISTS \"{}\" ({}) STRICT;",
            self.name,
            col_defs.join(", ")
        )];

        for idx in &self.indexes {
            let cols = idx
                .fields
                .iter()
                .map(|c| format!("\"{c}\""))
                .collect::<Vec<_>>()
                .join(", ");
            stmts.push(format!(
                "CREATE INDEX IF NOT EXISTS \"{}\" ON \"{}\" ({});",
                idx.name, self.name, cols
            ));
        }

        if self.replicated {
            stmts.push(format!(
                "CREATE VIEW IF NOT EXISTS \"{name}_meta\" AS \
                 SELECT doc_id AS \"{id_col}\", updated_hlc, updated_by, is_stable \
                 FROM _loam_doc_state \
                 WHERE collection = '{name}' AND is_live = 1;",
                name = self.name,
                id_col = DOC_ID_COLUMN,
            ));
        }

        stmts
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
        let mut fields = Vec::with_capacity(field_count);
        for _ in 0..field_count {
            let field_name = reader.read_str()?;
            let field_type = match reader.read_u8()? {
                0 => FieldType::Bool,
                1 => FieldType::Integer,
                2 => FieldType::Real,
                3 => FieldType::Text,
                4 => FieldType::Bytes,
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
        let mut indexes = Vec::with_capacity(idx_count);
        for _ in 0..idx_count {
            let idx_name = reader.read_str()?;
            let f_len = reader.read_u32()? as usize;
            let mut idx_fields = Vec::with_capacity(f_len);
            for _ in 0..f_len {
                idx_fields.push(reader.read_str()?);
            }
            indexes.push(IndexDef {
                name: idx_name,
                fields: idx_fields,
                is_unique: false,
            });
        }
        if !reader.is_empty() {
            return Err(
                CoreError::InvalidEncoding("trailing bytes in schema_blob".to_string()).into(),
            );
        }
        Ok(Self {
            name,
            fields,
            indexes,
            replicated,
        })
    }
}

/// Returns `true` if `table_name` belongs to Loam's reserved internal tables.
pub(crate) fn is_internal_table_name(table_name: &str) -> bool {
    table_name.starts_with('_') || table_name == "sync_mst"
}

fn validate_collection_name(name: &str) -> Result<(), LoamError> {
    validate_ident(name, "collection")?;
    if is_internal_table_name(name) || name.ends_with("_meta") {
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
