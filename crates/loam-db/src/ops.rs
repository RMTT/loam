use loam_core::{Fields, Id};
use rusqlite::Params;

use crate::doc_state::DocMetaSummary;
use crate::document::{Doc, DocReadCtx, Document};
use crate::error::LoamError;

pub(crate) mod sealed {
    use std::collections::HashMap;

    use loam_core::{Fields, Id};
    use rusqlite::Connection;

    use crate::document::{Doc, DocReadCtx, Document, validate_typed_id};
    use crate::error::LoamError;
    use crate::schema::CollectionSchema;
    use crate::tx::LoamTx;

    pub trait ReaderSealed {
        fn read_parts(&self) -> (&Connection, &HashMap<String, CollectionSchema>);
    }

    pub trait WriterSealed: ReaderSealed {
        fn with_write_tx<F, R>(&mut self, f: F) -> Result<R, LoamError>
        where
            F: FnOnce(&mut LoamTx<'_>) -> Result<R, LoamError>;
    }

    pub trait DocTargetSealed: Sized {
        /// Whether `update` re-reads the persisted **Present Table** row after writing so
        /// normalized values (e.g. removed nullable keys -> `Value::Null`) are reflected.
        const RE_READ_AFTER_PUT: bool = false;

        fn read_doc(
            conn: &Connection,
            schemas: &HashMap<String, CollectionSchema>,
            id: &Id<Self>,
        ) -> Result<Option<Doc<Self>>, LoamError>;
        fn put_doc(tx: &mut LoamTx<'_>, id: &Id<Self>, val: &Self) -> Result<(), LoamError>;
    }

    impl<D: Document> DocTargetSealed for D {
        fn read_doc(
            conn: &Connection,
            schemas: &HashMap<String, CollectionSchema>,
            id: &Id<Self>,
        ) -> Result<Option<Doc<Self>>, LoamError> {
            DocReadCtx { conn, schemas }.get_typed(id)
        }

        fn put_doc(tx: &mut LoamTx<'_>, id: &Id<Self>, val: &Self) -> Result<(), LoamError> {
            validate_typed_id::<D>(id)?;
            let fields = val.to_fields();
            tx.put_doc(D::collection_name(), id.as_str(), &fields)
        }
    }

    impl DocTargetSealed for Fields {
        const RE_READ_AFTER_PUT: bool = true;

        fn read_doc(
            conn: &Connection,
            schemas: &HashMap<String, CollectionSchema>,
            id: &Id<Self>,
        ) -> Result<Option<Doc<Self>>, LoamError> {
            DocReadCtx { conn, schemas }.get_raw(id)
        }

        fn put_doc(tx: &mut LoamTx<'_>, id: &Id<Self>, val: &Self) -> Result<(), LoamError> {
            tx.put_doc(id.collection(), id.as_str(), val.as_map())
        }
    }
}

/// Sealed payload target addressable by [`Id`]: implemented for every [`Document`] type `D`
/// and for dynamic [`Fields`].
pub trait DocTarget: sealed::DocTargetSealed {}

impl<D: Document> DocTarget for D {}
impl DocTarget for Fields {}

fn read_ctx<R: Reader + ?Sized>(store: &R) -> DocReadCtx<'_> {
    let (conn, schemas) = store.read_parts();
    DocReadCtx { conn, schemas }
}

/// Optional read capability trait implemented by [`crate::LoamDb`], [`crate::LoamTx`], and
/// [`crate::LoamReader`].
///
/// Everyday callers can invoke `get`, `meta`, `query`, and `query_with_params` directly as
/// inherent methods without importing this trait; import [`Reader`] when writing generic
/// `&impl Reader` helper functions.
///
/// Read-only handles (such as [`crate::LoamReader`]) cannot invoke [`Writer`] mutations at compile
/// time:
///
/// ```compile_fail
/// use loam_core::{FieldType, Id, NodeId};
/// use loam_db::{CollectionSchema, FieldDef, LoamDb, Writer};
///
/// let dir = tempfile::tempdir().unwrap();
/// let mut db = LoamDb::open(dir.path().join("ro.sqlite"), NodeId([1u8; 32])).unwrap();
/// db.register_collection(
///     &CollectionSchema::new("items").field(FieldDef::new("name", FieldType::Text, false)),
/// )
/// .unwrap();
/// let mut reader = db.open_reader().unwrap();
/// let _ = reader.delete(&Id::raw("items", "x"));
/// ```
///
/// # Examples
///
/// ```
/// use loam_core::{FieldType, Id, NodeId};
/// use loam_db::{CollectionSchema, Doc, FieldDef, LoamDb, Reader};
///
/// fn load_raw<R: Reader>(store: &R, id: &Id) -> Option<Doc> {
///     store.get(id).unwrap()
/// }
///
/// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
/// db.register_collection(
///     &CollectionSchema::new("items").field(FieldDef::new("name", FieldType::Text, false)),
/// )
/// .unwrap();
/// assert!(load_raw(&db, &Id::raw("items", "missing")).is_none());
/// ```
pub trait Reader: sealed::ReaderSealed {
    /// Reads a single live **Document** by typed [`Id<D>`](Id) or dynamic [`Id`].
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if the **Collection** is unregistered, `id` targets a mismatched
    /// **Collection**, or row decoding fails.
    fn get<T: DocTarget>(&self, id: &Id<T>) -> Result<Option<Doc<T>>, LoamError> {
        let (conn, schemas) = self.read_parts();
        T::read_doc(conn, schemas, id)
    }

    /// Returns CRDT summary metadata (`updated_hlc`, `updated_by`, `is_stable`) for `id`, or
    /// `None` if absent or if the **Collection** is local-only (`replicated = false`).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if the **Collection** is unregistered or metadata decoding fails.
    fn meta<T>(&self, id: &Id<T>) -> Result<Option<DocMetaSummary>, LoamError> {
        read_ctx(self).get_meta_by_name(id.collection(), id.as_str())
    }

    /// Queries live typed **Document**s matching an optional SQL `WHERE` clause with no parameters.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if the **Collection** is unregistered or SQL execution fails.
    fn query<D: Document>(&self, where_clause: Option<&str>) -> Result<Vec<Doc<D>>, LoamError> {
        self.query_with_params(where_clause, [])
    }

    /// Queries live typed **Document**s matching an optional parameterized SQL `WHERE` clause.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if the **Collection** is unregistered or SQL execution fails.
    fn query_with_params<D: Document, P: Params>(
        &self,
        where_clause: Option<&str>,
        params: P,
    ) -> Result<Vec<Doc<D>>, LoamError> {
        read_ctx(self).query_where(where_clause, params)
    }
}

/// Optional read-write capability trait implemented by [`crate::LoamDb`] and [`crate::LoamTx`].
///
/// Everyday callers can invoke `create`, `create_raw`, `put`, `update`, `patch`, and `delete`
/// directly as inherent methods without importing this trait; import [`Writer`] when writing
/// generic `&mut impl Writer` helper functions.
///
/// # Examples
///
/// ```
/// use loam_core::{FieldType, Fields, Id, NodeId};
/// use loam_db::{CollectionSchema, FieldDef, LoamDb, Writer};
///
/// fn add_item<W: Writer>(store: &mut W, name: &str) -> Id {
///     store
///         .create_raw("items", &Fields::new().set("name", name))
///         .unwrap()
/// }
///
/// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
/// db.register_collection(
///     &CollectionSchema::new("items").field(FieldDef::new("name", FieldType::Text, false)),
/// )
/// .unwrap();
/// let id = add_item(&mut db, "bolt");
/// assert!(db.get(&id).unwrap().is_some());
/// ```
pub trait Writer: Reader + sealed::WriterSealed {
    /// Creates a new typed **Document** with an auto-generated RFC 9562 UUIDv7 [`Id<D>`](Id).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if the **Collection** is unregistered or SQLite execution fails.
    fn create<D: Document>(&mut self, doc: &D) -> Result<Id<D>, LoamError> {
        let fields = doc.to_fields();
        let raw_id = self.with_write_tx(|tx| tx.create_doc(D::collection_name(), &fields))?;
        Ok(D::id(raw_id))
    }

    /// Creates a new dynamic **Document** in `collection` with an auto-generated RFC 9562 UUIDv7
    /// [`Id`].
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if the **Collection** or any field is unknown or SQLite rejects the
    /// write.
    fn create_raw(&mut self, collection: &str, fields: &Fields) -> Result<Id, LoamError> {
        let raw_id = self.with_write_tx(|tx| tx.create_doc(collection, fields.as_map()))?;
        Ok(Id::raw(collection.to_owned(), raw_id))
    }

    /// Idempotently upserts `val` at typed [`Id<D>`](Id) or dynamic [`Id`], recording only changed
    /// fields via SQLite's C preupdate hook.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `id` is empty, `id` targets a mismatched **Collection**, the
    /// **Collection** or any field is unknown, or SQLite execution fails.
    fn put<T: DocTarget>(&mut self, id: &Id<T>, val: &T) -> Result<(), LoamError> {
        self.with_write_tx(|tx| T::put_doc(tx, id, val))
    }

    /// Atomically reads the live **Document** at `id`, applies `f` to mutate it in place, writes
    /// back via C-hook surgical diffing, and returns `Some(updated)`—or `None` if `id` is absent.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `id` targets a mismatched **Collection**, the **Collection** or
    /// any field is unknown, or SQLite execution fails.
    fn update<T: DocTarget, F>(&mut self, id: &Id<T>, f: F) -> Result<Option<Doc<T>>, LoamError>
    where
        F: FnOnce(&mut T),
    {
        self.with_write_tx(|tx| {
            let Some(mut doc) = tx.get(id)? else {
                return Ok(None);
            };
            f(&mut doc.data);
            T::put_doc(tx, &doc.id, &doc.data)?;
            if T::RE_READ_AFTER_PUT {
                tx.get(&doc.id)
            } else {
                Ok(Some(doc))
            }
        })
    }

    /// Performs a read-free field-level partial update on `id`, returning `true` if a live
    /// **Document** matched `id` (and `false` if absent).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if the **Collection** or any field name is unknown or SQLite
    /// execution fails.
    fn patch<T>(&mut self, id: &Id<T>, fields: impl Into<Fields>) -> Result<bool, LoamError> {
        let fields = fields.into();
        self.with_write_tx(|tx| tx.patch_doc(id.collection(), id.as_str(), fields.as_map()))
    }

    /// Deletes a live **Document** by `id`, returning `true` if a live row was removed.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if the **Collection** is unregistered or SQLite execution fails.
    fn delete<T>(&mut self, id: &Id<T>) -> Result<bool, LoamError> {
        self.with_write_tx(|tx| tx.delete_doc(id.collection(), id.as_str()))
    }
}

macro_rules! impl_inherent_read {
    () => {
        /// Reads a single live **Document** by typed [`Id<D>`](loam_core::Id) or dynamic
        /// [`Id`](loam_core::Id).
        ///
        /// # Errors
        ///
        /// Returns [`crate::LoamError`] if the **Collection** is unregistered, `id` targets a
        /// mismatched **Collection**, or row decoding fails.
        pub fn get<T: $crate::ops::DocTarget>(
            &self,
            id: &loam_core::Id<T>,
        ) -> Result<Option<$crate::document::Doc<T>>, $crate::error::LoamError> {
            <Self as $crate::ops::Reader>::get(self, id)
        }

        /// Returns CRDT summary metadata (`updated_hlc`, `updated_by`, `is_stable`) for `id`, or
        /// `None` if absent or if the **Collection** is local-only (`replicated = false`).
        ///
        /// # Errors
        ///
        /// Returns [`crate::LoamError`] if the **Collection** is unregistered or metadata decoding
        /// fails.
        pub fn meta<T>(
            &self,
            id: &loam_core::Id<T>,
        ) -> Result<Option<$crate::doc_state::DocMetaSummary>, $crate::error::LoamError> {
            <Self as $crate::ops::Reader>::meta(self, id)
        }

        /// Queries live typed **Document**s matching an optional SQL `WHERE` clause with no
        /// parameters.
        ///
        /// # Errors
        ///
        /// Returns [`crate::LoamError`] if the **Collection** is unregistered or SQL execution fails.
        pub fn query<D: $crate::document::Document>(
            &self,
            where_clause: Option<&str>,
        ) -> Result<Vec<$crate::document::Doc<D>>, $crate::error::LoamError> {
            <Self as $crate::ops::Reader>::query(self, where_clause)
        }

        /// Queries live typed **Document**s matching an optional parameterized SQL `WHERE` clause.
        ///
        /// # Errors
        ///
        /// Returns [`crate::LoamError`] if the **Collection** is unregistered or SQL execution fails.
        pub fn query_with_params<D: $crate::document::Document, P: rusqlite::Params>(
            &self,
            where_clause: Option<&str>,
            params: P,
        ) -> Result<Vec<$crate::document::Doc<D>>, $crate::error::LoamError> {
            <Self as $crate::ops::Reader>::query_with_params(self, where_clause, params)
        }
    };
}
pub(crate) use impl_inherent_read;

macro_rules! impl_inherent_write {
    () => {
        /// Creates a new typed **Document** with an auto-generated RFC 9562 UUIDv7
        /// [`Id<D>`](loam_core::Id).
        ///
        /// # Errors
        ///
        /// Returns [`crate::LoamError`] if the **Collection** is unregistered or SQLite execution
        /// fails.
        pub fn create<D: $crate::document::Document>(
            &mut self,
            doc: &D,
        ) -> Result<loam_core::Id<D>, $crate::error::LoamError> {
            <Self as $crate::ops::Writer>::create(self, doc)
        }

        /// Creates a new dynamic **Document** in `collection` with an auto-generated RFC 9562
        /// UUIDv7 [`Id`](loam_core::Id).
        ///
        /// # Errors
        ///
        /// Returns [`crate::LoamError`] if the **Collection** or any field is unknown or SQLite
        /// rejects the write.
        pub fn create_raw(
            &mut self,
            collection: &str,
            fields: &loam_core::Fields,
        ) -> Result<loam_core::Id, $crate::error::LoamError> {
            <Self as $crate::ops::Writer>::create_raw(self, collection, fields)
        }

        /// Idempotently upserts `val` at typed [`Id<D>`](loam_core::Id) or dynamic
        /// [`Id`](loam_core::Id), recording only changed fields via SQLite's C preupdate hook.
        ///
        /// # Errors
        ///
        /// Returns [`crate::LoamError`] if `id` is empty, `id` targets a mismatched
        /// **Collection**, the **Collection** or any field is unknown, or SQLite execution fails.
        pub fn put<T: $crate::ops::DocTarget>(
            &mut self,
            id: &loam_core::Id<T>,
            val: &T,
        ) -> Result<(), $crate::error::LoamError> {
            <Self as $crate::ops::Writer>::put(self, id, val)
        }

        /// Atomically reads the live **Document** at `id`, applies `f` to mutate it in place,
        /// writes back via C-hook surgical diffing, and returns `Some(updated)`—or `None` if `id`
        /// is absent.
        ///
        /// # Errors
        ///
        /// Returns [`crate::LoamError`] if `id` targets a mismatched **Collection**, the
        /// **Collection** or any field is unknown, or SQLite execution fails.
        pub fn update<T: $crate::ops::DocTarget, F>(
            &mut self,
            id: &loam_core::Id<T>,
            f: F,
        ) -> Result<Option<$crate::document::Doc<T>>, $crate::error::LoamError>
        where
            F: FnOnce(&mut T),
        {
            <Self as $crate::ops::Writer>::update(self, id, f)
        }

        /// Performs a read-free field-level partial update on `id`, returning `true` if a live
        /// **Document** matched `id` (and `false` if absent).
        ///
        /// # Errors
        ///
        /// Returns [`crate::LoamError`] if the **Collection** or any field name is unknown or
        /// SQLite execution fails.
        pub fn patch<T>(
            &mut self,
            id: &loam_core::Id<T>,
            fields: impl Into<loam_core::Fields>,
        ) -> Result<bool, $crate::error::LoamError> {
            <Self as $crate::ops::Writer>::patch(self, id, fields)
        }

        /// Deletes a live **Document** by `id`, returning `true` if a live row was removed.
        ///
        /// # Errors
        ///
        /// Returns [`crate::LoamError`] if the **Collection** is unregistered or SQLite execution
        /// fails.
        pub fn delete<T>(
            &mut self,
            id: &loam_core::Id<T>,
        ) -> Result<bool, $crate::error::LoamError> {
            <Self as $crate::ops::Writer>::delete(self, id)
        }
    };
}
pub(crate) use impl_inherent_write;
