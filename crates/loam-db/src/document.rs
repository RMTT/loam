use std::collections::{BTreeMap, HashMap};
use std::ops::{Deref, DerefMut};

use loam_core::{Hlc, NodeId, Value};
use rusqlite::{Connection, OptionalExtension, Params, params};
use uuid::{NoContext, Timestamp, Uuid};

use crate::doc_state::DocMetaSummary;
use crate::error::LoamError;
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

/// A persisted **Document** paired with its Loam-managed `_id`.
///
/// Implements [`Deref`] and [`DerefMut`] to `T` so domain fields can be read and mutated directly.
///
/// # Examples
///
/// ```
/// use loam_db::Doc;
///
/// let mut doc = Doc::new("tag-1", String::from("rust"));
/// assert_eq!(doc.id, "tag-1");
/// doc.push_str("-lang");
/// assert_eq!(doc.data, "rust-lang");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Doc<T> {
    /// Unique **Document** identifier within its **Collection** (stored in column `_id`).
    pub id: String,
    /// Domain payload of the **Document**.
    pub data: T,
}

impl<T> Doc<T> {
    /// Creates a new [`Doc`] wrapping `id` and `data`.
    #[must_use]
    pub fn new(id: impl Into<String>, data: T) -> Self {
        Self {
            id: id.into(),
            data,
        }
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
/// ```
pub trait Document: Sized {
    /// Name of the **Collection** (and its projected **Present Table**).
    fn collection_name() -> &'static str;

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
/// [`crate::LoamReader`] for typed **Document** reads.
pub(crate) struct DocReadCtx<'a> {
    pub(crate) conn: &'a Connection,
    pub(crate) schemas: &'a HashMap<String, CollectionSchema>,
}

impl DocReadCtx<'_> {
    fn require_collection<D: Document>(&self) -> Result<&CollectionSchema, LoamError> {
        self.schemas.get(D::collection_name()).ok_or_else(|| {
            LoamError::UnknownSchemaItem(format!(
                "unregistered Document Collection '{}'",
                D::collection_name()
            ))
        })
    }

    pub(crate) fn get<D: Document>(&self, id: &str) -> Result<Option<Doc<D>>, LoamError> {
        let schema = self.require_collection::<D>()?;
        let cols = select_fields_csv(schema);
        let sql = format!(
            "SELECT {cols} FROM \"{col_table}\" WHERE \"{id_col}\" = ?1",
            col_table = schema.name,
            id_col = DOC_ID_COLUMN,
        );
        Ok(self
            .conn
            .query_row(&sql, params![id], |row| {
                Ok(Doc {
                    id: row.get(0usize)?,
                    data: D::from_sql_row(row)?,
                })
            })
            .optional()?)
    }

    pub(crate) fn get_meta<D: Document>(
        &self,
        id: &str,
    ) -> Result<Option<DocMetaSummary>, LoamError> {
        let schema = self.require_collection::<D>()?;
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
        let schema = self.require_collection::<D>()?;
        let cols = select_fields_csv(schema);
        let sql = match where_clause {
            Some(w) => format!("SELECT {cols} FROM \"{}\" WHERE {w}", schema.name),
            None => format!("SELECT {cols} FROM \"{}\"", schema.name),
        };
        let mut stmt = self.conn.prepare(&sql)?;
        let mapped = stmt.query_map(params, |row| {
            Ok(Doc {
                id: row.get(0usize)?,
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

macro_rules! impl_doc_read_methods {
    ($($lifetime:lifetime)?) => {
        /// Queries a single live **Document** by ID from its **Present Table**.
        ///
        /// # Errors
        ///
        /// Returns [`LoamError`] if the **Collection** is unregistered or extraction fails.
        pub fn get<D: $crate::document::Document>(
            &self,
            id: &str,
        ) -> Result<Option<$crate::document::Doc<D>>, $crate::error::LoamError> {
            self.read_ctx().get(id)
        }

        /// Returns CRDT metadata (`updated_hlc`, `updated_by`, `is_stable`) for `id` if present.
        ///
        /// # Errors
        ///
        /// Returns [`LoamError`] if the **Collection** is unregistered or metadata decoding fails.
        pub fn get_meta<D: $crate::document::Document>(
            &self,
            id: &str,
        ) -> Result<Option<$crate::doc_state::DocMetaSummary>, $crate::error::LoamError> {
            self.read_ctx().get_meta::<D>(id)
        }

        /// Queries live **Document**s matching an optional SQL `WHERE` clause with no parameters.
        ///
        /// # Errors
        ///
        /// Returns [`LoamError`] if the **Collection** is unregistered or SQL execution fails.
        pub fn query<D: $crate::document::Document>(
            &self,
            where_clause: Option<&str>,
        ) -> Result<Vec<$crate::document::Doc<D>>, $crate::error::LoamError> {
            self.query_with_params(where_clause, [])
        }

        /// Queries live **Document**s matching an optional parameterized SQL `WHERE` clause.
        ///
        /// # Errors
        ///
        /// Returns [`LoamError`] if the **Collection** is unregistered or SQL execution fails.
        pub fn query_with_params<D: $crate::document::Document, P: rusqlite::Params>(
            &self,
            where_clause: Option<&str>,
            params: P,
        ) -> Result<Vec<$crate::document::Doc<D>>, $crate::error::LoamError> {
            self.read_ctx().query_where(where_clause, params)
        }
    };
}
pub(crate) use impl_doc_read_methods;

fn select_fields_csv(schema: &CollectionSchema) -> String {
    let mut cols = Vec::with_capacity(1 + schema.fields.len());
    cols.push(format!("\"{DOC_ID_COLUMN}\""));
    for field in &schema.fields {
        cols.push(format!("\"{}\"", field.name));
    }
    cols.join(", ")
}
