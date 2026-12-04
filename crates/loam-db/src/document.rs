use std::collections::{BTreeMap, HashMap};
use std::ops::{Deref, DerefMut};

use loam_core::{Fields, Hlc, Id, NodeId, Value};
use rusqlite::{Connection, OptionalExtension, Params, params};
use uuid::{NoContext, Timestamp, Uuid};

use crate::doc_state::DocMetaSummary;
use crate::error::LoamError;
use crate::hooks::value_ref_to_value;
use crate::schema::{CollectionSchema, DOC_ID_COLUMN};

/// Generates a canonical 36-character lowercase RFC 9562 UUIDv7 string from `timestamp_ms`.
///
/// # Examples
///
/// ```
/// use loam_db::generate_uuid_v7;
///
/// let id = generate_uuid_v7(1_700_000_000_000);
/// assert_eq!(id.len(), 36);
/// ```
#[must_use]
pub fn generate_uuid_v7(timestamp_ms: u64) -> String {
    let seconds = timestamp_ms / 1_000;
    let subsec_nanos = u32::try_from((timestamp_ms % 1_000) * 1_000_000).unwrap_or(0);
    let ts = Timestamp::from_unix(NoContext, seconds, subsec_nanos);
    Uuid::new_v7(ts).to_string()
}

/// A persisted **Document** paired with its typed [`Id`] (parameterized by `T`, defaulting to
/// dynamic [`Fields`]).
///
/// Implements [`Deref`] and [`DerefMut`] to `T` so domain fields can be read and mutated directly.
///
/// # Examples
///
/// ```
/// use loam_core::{Fields, Id, Value};
/// use loam_db::Doc;
///
/// let mut doc = Doc::new(Id::raw("tags", "tag-1"), Fields::new().set("label", "rust"));
/// assert_eq!(doc.id.as_str(), "tag-1");
/// doc.insert_value("label", "rust-lang");
/// assert_eq!(doc.get("label"), Some(&Value::Text("rust-lang".to_string())));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Doc<T = Fields> {
    /// Unique **Document** address within its **Collection** (stored in column `_id`).
    pub id: Id<T>,
    /// Domain payload of the **Document** (typed struct or dynamic [`Fields`]).
    pub data: T,
}

impl<T> Doc<T> {
    /// Creates a new [`Doc`] wrapping `id` and `data`.
    #[must_use]
    pub const fn new(id: Id<T>, data: T) -> Self {
        Self { id, data }
    }
}

impl<T> Deref for Doc<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl<T> DerefMut for Doc<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

/// Trait implemented by domain structs (via `#[collection(...)]`) to map typed CRDT **Document**s
/// in a **Collection** onto native SQLite **Present Table**s.
///
/// Loam manages the primary key externally in the `_id` column so domain structs contain only
/// domain fields.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use loam_core::{FieldType, Value};
/// use loam_db::{CollectionSchema, Document, FieldDef};
///
/// struct Tag {
///     label: String,
/// }
///
/// impl Document for Tag {
///     fn collection_name() -> &'static str { "tags" }
///     fn schema() -> CollectionSchema {
///         CollectionSchema::new("tags").field(FieldDef::new("label", FieldType::Text, false))
///     }
///     fn to_fields(&self) -> BTreeMap<String, Value> {
///         BTreeMap::from([("label".to_string(), Value::Text(self.label.clone()))])
///     }
///     fn from_sql_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
///         Ok(Self { label: row.get(1)? })
///     }
/// }
/// assert_eq!(Tag::collection_name(), "tags");
/// assert_eq!(Tag::id("t1").collection(), "tags");
/// ```
pub trait Document: Sized {
    /// Name of the **Collection** (and its projected **Present Table**).
    fn collection_name() -> &'static str;

    /// Constructs a typed [`Id<Self>`] addressing `id` in this **Collection**.
    #[must_use]
    fn id(id: impl Into<String>) -> Id<Self> {
        Id::from_parts(Self::collection_name(), id)
    }

    /// Returns `true` if mutations to this **Collection** emit CRDT **EventBlock**s (`true` by default).
    #[must_use]
    fn is_replicated() -> bool {
        true
    }

    /// Builds the declarative [`CollectionSchema`] (fields + secondary B-tree indexes).
    fn schema() -> CollectionSchema;

    /// Extracts all domain fields into a canonical `field_name -> Value` map.
    fn to_fields(&self) -> BTreeMap<String, Value>;

    /// Reconstructs an instance of `Self` from a projected SQLite [`rusqlite::Row`] whose column
    /// `0` is `_id`, followed by all domain fields at indices `1..=N` in declaration order.
    ///
    /// # Errors
    ///
    /// Returns [`rusqlite::Error`] if column extraction fails.
    fn from_sql_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self>;
}

/// Borrowed `(conn, schemas)` context shared across [`crate::LoamDb`], [`crate::LoamTx`], and
/// [`crate::LoamReader`] for typed and dynamic **Document** reads.
pub(crate) struct DocReadCtx<'a> {
    pub(crate) conn: &'a Connection,
    pub(crate) schemas: &'a HashMap<String, CollectionSchema>,
}

impl DocReadCtx<'_> {
    fn require_collection_by_name(&self, name: &str) -> Result<&CollectionSchema, LoamError> {
        self.schemas.get(name).ok_or_else(|| {
            LoamError::UnknownSchemaItem(format!("unregistered Document Collection '{name}'"))
        })
    }

    fn resolve_typed_projection<D: Document>(&self) -> Result<CollectionSchema, LoamError> {
        let registered = self.require_collection_by_name(D::collection_name())?;
        let projection = D::schema();
        registered.validate_projection(&projection)?;
        Ok(projection)
    }

    fn get_by_id<T, F>(
        &self,
        projection: &CollectionSchema,
        id: &str,
        make_id: impl Fn(String) -> Id<T>,
        decode: F,
    ) -> Result<Option<Doc<T>>, LoamError>
    where
        F: Fn(&CollectionSchema, &rusqlite::Row<'_>) -> rusqlite::Result<T>,
    {
        let cols = select_fields_csv(projection);
        let sql = format!(
            "SELECT {cols} FROM \"{col_table}\" WHERE \"{id_col}\" = ?1",
            col_table = projection.name,
            id_col = DOC_ID_COLUMN,
        );
        Ok(self
            .conn
            .query_row(&sql, params![id], |row| {
                let raw_id: String = row.get(0usize)?;
                Ok(Doc {
                    id: make_id(raw_id),
                    data: decode(projection, row)?,
                })
            })
            .optional()?)
    }

    pub(crate) fn get_typed<D: Document>(&self, id: &Id<D>) -> Result<Option<Doc<D>>, LoamError> {
        validate_typed_id::<D>(id)?;
        let projection = self.resolve_typed_projection::<D>()?;
        self.get_by_id(&projection, id.as_str(), D::id, |_, row| {
            D::from_sql_row(row)
        })
    }

    pub(crate) fn get_raw(&self, id: &Id) -> Result<Option<Doc>, LoamError> {
        let collection = id.collection();
        let registered = self.require_collection_by_name(collection)?;
        self.get_by_id(
            registered,
            id.as_str(),
            |raw_id| Id::raw(collection.to_owned(), raw_id),
            raw_fields_from_row,
        )
    }

    pub(crate) fn get_meta_by_name(
        &self,
        collection: &str,
        id: &str,
    ) -> Result<Option<DocMetaSummary>, LoamError> {
        let schema = self.require_collection_by_name(collection)?;
        if !schema.replicated {
            return Ok(None);
        }
        let row: Option<(i64, Vec<u8>, Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT is_live, updated_hlc, updated_by, is_stable
                 FROM _loam_doc_state
                 WHERE collection = ?1 AND doc_id = ?2",
                params![schema.name, id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((is_live, hlc_vec, by_vec, is_stable)) = row else {
            return Ok(None);
        };
        Ok(Some(DocMetaSummary {
            is_live: is_live != 0,
            updated_hlc: Hlc::from_slice(&hlc_vec)?,
            updated_by: NodeId::from_slice(&by_vec)?,
            is_stable: is_stable != 0,
        }))
    }

    pub(crate) fn query_where<D: Document, P: Params>(
        &self,
        where_clause: Option<&str>,
        params: P,
    ) -> Result<Vec<Doc<D>>, LoamError> {
        let projection = self.resolve_typed_projection::<D>()?;
        let cols = select_fields_csv(&projection);
        let sql = match where_clause {
            Some(w) => format!("SELECT {cols} FROM \"{}\" WHERE {w}", projection.name),
            None => format!("SELECT {cols} FROM \"{}\"", projection.name),
        };
        let mut stmt = self.conn.prepare(&sql)?;
        let mapped = stmt.query_map(params, |row| {
            let raw_id: String = row.get(0usize)?;
            Ok(Doc {
                id: D::id(raw_id),
                data: D::from_sql_row(row)?,
            })
        })?;
        let mut out = Vec::new();
        for item in mapped {
            out.push(item?);
        }
        Ok(out)
    }
}

pub(crate) fn validate_typed_id<D: Document>(id: &Id<D>) -> Result<(), LoamError> {
    if id.collection() != D::collection_name() {
        return Err(LoamError::InvalidSchema(format!(
            "typed Id collection '{}' does not match Document Collection '{}'",
            id.collection(),
            D::collection_name()
        )));
    }
    Ok(())
}

fn raw_fields_from_row(
    schema: &CollectionSchema,
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Fields> {
    let mut fields = BTreeMap::new();
    for (idx, field_def) in schema.fields.iter().enumerate() {
        let col_idx = idx + 1;
        let val_ref = row.get_ref(col_idx)?;
        let sql_type = val_ref.data_type();
        let val = value_ref_to_value(val_ref, field_def.field_type).map_err(|msg| {
            rusqlite::Error::FromSqlConversionFailure(
                col_idx,
                sql_type,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)),
            )
        })?;
        fields.insert(field_def.name.clone(), val);
    }
    Ok(Fields::from(fields))
}

fn select_fields_csv(schema: &CollectionSchema) -> String {
    let mut cols = Vec::with_capacity(1 + schema.fields.len());
    cols.push(format!("\"{DOC_ID_COLUMN}\""));
    for field in &schema.fields {
        cols.push(format!("\"{}\"", field.name));
    }
    cols.join(", ")
}
