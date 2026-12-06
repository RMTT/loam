use std::collections::{BTreeMap, HashMap};
use std::ops::{Deref, DerefMut};

use loam_core::{Fields, Hlc, Id, NodeId, Value};
use rusqlite::{OptionalExtension, params};
use uuid::{NoContext, Timestamp, Uuid};

use crate::doc_state::DocMetaSummary;
use crate::error::LoamError;
use crate::hooks::value_ref_to_value;
use crate::ops::sealed::DocReadCtx;
use crate::schema::{CollectionSchema, DOC_ID_COLUMN};
use crate::sql::{prepare_readonly_stmt, with_query_only_guard};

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

impl DocReadCtx<'_> {
    pub(crate) fn run_readonly_stmt<F, R>(&self, sql: &str, f: F) -> Result<R, LoamError>
    where
        F: FnOnce(&mut rusqlite::Statement<'_>) -> Result<R, LoamError>,
    {
        with_query_only_guard(self.conn, self.query_only_depth, |conn| {
            let mut stmt = prepare_readonly_stmt(conn, sql)?;
            f(&mut stmt)
        })
    }
    fn require_collection_by_name(&self, name: &str) -> Result<&CollectionSchema, LoamError> {
        require_collection_from_map(self.schemas, name)
    }

    fn resolve_typed_projection<D: Document>(&self) -> Result<CollectionSchema, LoamError> {
        resolve_typed_projection_from_map::<D>(self.schemas)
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
        let live_sql = format!(
            "SELECT t.\"{hlc}\", p.node_id, (t.\"{flags}\" & 1)
             FROM \"{table}\" t
             JOIN _loam_peers p ON p.peer_id = t.\"{peer}\"
             WHERE t.\"{id_col}\" = ?1",
            hlc = crate::schema::LOAM_HLC_COLUMN,
            flags = crate::schema::LOAM_FLAGS_COLUMN,
            peer = crate::schema::LOAM_PEER_COLUMN,
            table = schema.name,
            id_col = DOC_ID_COLUMN,
        );
        if let Some((hlc_vec, by_vec, is_stable)) = self
            .conn
            .query_row(&live_sql, params![id], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .optional()?
        {
            return Ok(Some(decode_meta_summary(
                true, &hlc_vec, &by_vec, is_stable,
            )?));
        }

        let dormant_row: Option<(Vec<u8>, Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT d.updated_hlc, p.node_id, d.is_stable
                 FROM _loam_dormant_state d
                 JOIN _loam_collections c ON c.collection_id = d.collection_id
                 JOIN _loam_peers p ON p.peer_id = d.updated_peer_id
                 WHERE c.collection = ?1 AND d.doc_id = ?2",
                params![schema.name, id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        dormant_row
            .map(|(hlc_vec, by_vec, is_stable)| {
                decode_meta_summary(false, &hlc_vec, &by_vec, is_stable)
            })
            .transpose()
    }
}

fn decode_meta_summary(
    is_live: bool,
    hlc_vec: &[u8],
    by_vec: &[u8],
    is_stable: i64,
) -> Result<DocMetaSummary, LoamError> {
    Ok(DocMetaSummary {
        is_live,
        updated_hlc: Hlc::from_slice(hlc_vec)?,
        updated_by: NodeId::from_slice(by_vec)?,
        is_stable: is_stable != 0,
    })
}

pub(crate) fn require_collection_from_map<'a>(
    schemas: &'a HashMap<String, CollectionSchema>,
    name: &str,
) -> Result<&'a CollectionSchema, LoamError> {
    schemas.get(name).ok_or_else(|| {
        LoamError::UnknownSchemaItem(format!("unregistered Document Collection '{name}'"))
    })
}

pub(crate) fn resolve_typed_projection_from_map<D: Document>(
    schemas: &HashMap<String, CollectionSchema>,
) -> Result<CollectionSchema, LoamError> {
    let registered = require_collection_from_map(schemas, D::collection_name())?;
    let projection = D::schema();
    registered.validate_projection(&projection)?;
    Ok(projection)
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

pub(crate) fn raw_fields_from_row(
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

pub(crate) fn select_fields_csv(schema: &CollectionSchema) -> String {
    let mut cols = Vec::with_capacity(1 + schema.fields.len());
    cols.push(format!("\"{DOC_ID_COLUMN}\""));
    for field in &schema.fields {
        cols.push(format!("\"{}\"", field.name));
    }
    cols.join(", ")
}
