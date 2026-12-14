use loam_core::{Fields, Id};
use rusqlite::Params;

use crate::doc_state::DocMetaSummary;
use crate::document::{Doc, Document};
use crate::error::LoamError;
use crate::query::Query;
use crate::sql::validate_exec_sql;

pub(crate) mod sealed {
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    use loam_core::{Fields, Id};
    use rusqlite::Connection;

    use crate::document::{
        Doc, Document, raw_fields_from_row, require_collection_from_map,
        resolve_typed_projection_from_map, validate_typed_id,
    };
    use crate::error::LoamError;
    use crate::schema::CollectionSchema;
    use crate::storage::load_registered_schemas;
    use crate::tx::LoamTx;

    /// Schema catalog source shared across [`crate::LoamDb`], [`crate::LoamTx`], and
    /// [`crate::LoamReader`] (lazily reloading `_loam_collections` on miss for long-lived readers).
    #[derive(Clone, Copy)]
    pub enum SchemaSource<'a> {
        Borrowed(&'a HashMap<String, CollectionSchema>),
        Reloadable(
            &'a Connection,
            &'a RefCell<HashMap<String, CollectionSchema>>,
        ),
    }

    impl SchemaSource<'_> {
        pub(crate) fn with_schemas<R>(
            &self,
            f: impl FnOnce(&HashMap<String, CollectionSchema>) -> R,
        ) -> R {
            match self {
                Self::Borrowed(map) => f(map),
                Self::Reloadable(_, cell) => f(&cell.borrow()),
            }
        }

        pub(crate) fn resolve_collection(&self, name: &str) -> Result<CollectionSchema, LoamError> {
            match self {
                Self::Borrowed(map) => Ok(require_collection_from_map(map, name)?.clone()),
                Self::Reloadable(conn, cell) => {
                    if let Some(found) = cell.borrow().get(name) {
                        return Ok(found.clone());
                    }
                    *cell.borrow_mut() = load_registered_schemas(conn)?;
                    Ok(require_collection_from_map(&cell.borrow(), name)?.clone())
                }
            }
        }

        pub(crate) fn resolve_typed_projection<D: Document>(
            &self,
        ) -> Result<CollectionSchema, LoamError> {
            match self {
                Self::Borrowed(map) => resolve_typed_projection_from_map::<D>(map),
                Self::Reloadable(conn, cell) => {
                    if let Ok(proj) = resolve_typed_projection_from_map::<D>(&cell.borrow()) {
                        return Ok(proj);
                    }
                    *cell.borrow_mut() = load_registered_schemas(conn)?;
                    resolve_typed_projection_from_map::<D>(&cell.borrow())
                }
            }
        }
    }

    /// Borrowed `(conn, schemas, query_only_depth)` read context shared across [`crate::LoamDb`],
    /// [`crate::LoamTx`], and [`crate::LoamReader`].
    #[derive(Clone, Copy)]
    pub struct DocReadCtx<'a> {
        pub(crate) conn: &'a Connection,
        pub(crate) schemas: SchemaSource<'a>,
        pub(crate) query_only_depth: Option<&'a Cell<usize>>,
    }

    pub trait ReaderSealed {
        fn read_ctx(&self) -> DocReadCtx<'_>;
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

        fn read_doc(ctx: &DocReadCtx<'_>, id: &Id<Self>) -> Result<Option<Doc<Self>>, LoamError>;
        fn put_doc(tx: &mut LoamTx<'_>, id: &Id<Self>, val: &Self) -> Result<(), LoamError>;
        fn resolve_query_projection(
            schemas: &SchemaSource<'_>,
            collection: &str,
        ) -> Result<CollectionSchema, LoamError>;
        fn decode_query_row(
            projection: &CollectionSchema,
            row: &rusqlite::Row<'_>,
        ) -> rusqlite::Result<Doc<Self>>;
    }

    impl<D: Document> DocTargetSealed for D {
        fn read_doc(ctx: &DocReadCtx<'_>, id: &Id<Self>) -> Result<Option<Doc<Self>>, LoamError> {
            ctx.get_typed(id)
        }

        fn put_doc(tx: &mut LoamTx<'_>, id: &Id<Self>, val: &Self) -> Result<(), LoamError> {
            validate_typed_id::<D>(id)?;
            let doc_schema = D::schema();
            doc_schema.validate()?;
            let fields = val.to_fields();
            tx.put_doc_subset(&doc_schema, id.as_str(), &fields)
        }

        fn resolve_query_projection(
            schemas: &SchemaSource<'_>,
            _collection: &str,
        ) -> Result<CollectionSchema, LoamError> {
            schemas.resolve_typed_projection::<D>()
        }

        fn decode_query_row(
            _projection: &CollectionSchema,
            row: &rusqlite::Row<'_>,
        ) -> rusqlite::Result<Doc<Self>> {
            let raw_id: String = row.get(0usize)?;
            Ok(Doc::new(D::id(raw_id), D::from_sql_row(row)?))
        }
    }

    impl DocTargetSealed for Fields {
        const RE_READ_AFTER_PUT: bool = true;

        fn read_doc(ctx: &DocReadCtx<'_>, id: &Id<Self>) -> Result<Option<Doc<Self>>, LoamError> {
            ctx.get_raw(id)
        }

        fn put_doc(tx: &mut LoamTx<'_>, id: &Id<Self>, val: &Self) -> Result<(), LoamError> {
            tx.put_doc(id.collection(), id.as_str(), val.as_map())
        }

        fn resolve_query_projection(
            schemas: &SchemaSource<'_>,
            collection: &str,
        ) -> Result<CollectionSchema, LoamError> {
            schemas.resolve_collection(collection)
        }

        fn decode_query_row(
            projection: &CollectionSchema,
            row: &rusqlite::Row<'_>,
        ) -> rusqlite::Result<Doc<Self>> {
            let raw_id: String = row.get(0usize)?;
            Ok(Doc::new(
                Id::raw(projection.name.clone(), raw_id),
                raw_fields_from_row(projection, row)?,
            ))
        }
    }
}

/// Sealed payload target addressable by [`Id`]: implemented for every [`Document`] type `D`
/// and for dynamic [`Fields`].
pub trait DocTarget: sealed::DocTargetSealed {}

impl<D: Document> DocTarget for D {}
impl DocTarget for Fields {}

/// Optional read capability trait implemented by [`crate::LoamDb`], [`crate::LoamTx`], and
/// [`crate::LoamReader`].
///
/// Everyday callers can invoke `get`, `meta`, `query`, `query_raw`, `sql_query`, and
/// `sql_query_one` directly as inherent methods without importing this trait; import [`Reader`]
/// when writing generic `&impl Reader` helper functions.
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
        let ctx = self.read_ctx();
        T::read_doc(&ctx, id)
    }

    /// Returns CRDT summary metadata (`updated_hlc`, `updated_by`, `is_stable`) for `id`, or
    /// `None` if absent or if the **Collection** is local-only (`replicated = false`).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if the **Collection** is unregistered or metadata decoding fails.
    fn meta<T>(&self, id: &Id<T>) -> Result<Option<DocMetaSummary>, LoamError> {
        self.read_ctx()
            .get_meta_by_name(id.collection(), id.as_str())
    }

    /// Starts a fluent [`Query`] builder over live typed **Document**s in `D`'s **Collection**.
    #[must_use]
    fn query<D: Document>(&self) -> Query<'_, D> {
        Query::new_typed(self.read_ctx())
    }

    /// Starts a fluent [`Query`] builder over live dynamic **Document**s in `collection`.
    #[must_use]
    fn query_raw<'a>(&'a self, collection: &'a str) -> Query<'a, Fields> {
        Query::new_raw(self.read_ctx(), collection)
    }

    /// Executes a read-only parameterized SQL query and maps each returned row with `f`.
    ///
    /// Supports cross-**Collection** `JOIN`s, aggregations, and `<collection>_meta` views while
    /// enforcing read-only semantics (`PRAGMA query_only = ON` across [`crate::LoamDb`],
    /// [`crate::LoamTx`], and [`crate::LoamReader`], and rejecting mutating, DDL, or
    /// transaction-control SQL).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::ReadOnly`] if `sql` is mutating or transaction-control SQL,
    /// [`LoamError::InvalidQuery`] on multi-statement or leading-semicolon SQL, or
    /// [`LoamError::Sqlite`] if preparation, execution, or row decoding fails.
    fn sql_query<T, P, F>(&self, sql: &str, params: P, mut f: F) -> Result<Vec<T>, LoamError>
    where
        P: Params,
        F: FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    {
        self.read_ctx().run_readonly_stmt(sql, |stmt| {
            let mut rows = stmt.query(params)?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(f(row)?);
            }
            Ok(out)
        })
    }

    /// Executes a read-only parameterized SQL query returning at most one mapped row (`None` if
    /// zero rows match).
    ///
    /// Supports cross-**Collection** `JOIN`s, aggregations, and `<collection>_meta` views while
    /// enforcing read-only semantics (`PRAGMA query_only = ON` across [`crate::LoamDb`],
    /// [`crate::LoamTx`], and [`crate::LoamReader`], and rejecting mutating, DDL, or
    /// transaction-control SQL).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::ReadOnly`] if `sql` is mutating or transaction-control SQL,
    /// [`LoamError::InvalidQuery`] on multi-statement or leading-semicolon SQL, or
    /// [`LoamError::Sqlite`] if preparation, execution, or row decoding fails.
    fn sql_query_one<T, P, F>(&self, sql: &str, params: P, f: F) -> Result<Option<T>, LoamError>
    where
        P: Params,
        F: FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    {
        self.read_ctx().run_readonly_stmt(sql, |stmt| {
            let mut rows = stmt.query(params)?;
            match rows.next()? {
                Some(row) => Ok(Some(f(row)?)),
                None => Ok(None),
            }
        })
    }
}

/// Optional read-write capability trait implemented by [`crate::LoamDb`] and [`crate::LoamTx`].
///
/// Everyday callers can invoke `create`, `create_raw`, `put`, `update`, `patch`, `delete`, and
/// `sql_exec` directly as inherent methods without importing this trait; import [`Writer`] when
/// writing generic `&mut impl Writer` helper functions.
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

    /// Executes a parameterized SQL statement for bulk mutations captured uniformly via SQLite's
    /// C `sqlite3_preupdate_hook`, returning the number of affected rows.
    ///
    /// Raw transaction-control statements (`BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`,
    /// `RELEASE`), multi-statement / leading-semicolon strings, result-returning statements
    /// (e.g. `SELECT` or `RETURNING`), positional `INSERT`/`REPLACE` without an explicit column
    /// list on replicated **Present Table**s, and write targets referencing Loam's internal
    /// `_loam_*` CRDT columns are rejected so C-hook capture stays consistent with SQLite; use
    /// [`crate::LoamDb::tx`] and [`crate::LoamTx::savepoint`] for transactions.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Aborted`] on raw transaction-control SQL, [`LoamError::InvalidQuery`]
    /// on multi-statement, leading-semicolon, result-returning, positional replicated
    /// `INSERT`/`REPLACE`, or `_loam_*`-mutating SQL, or [`LoamError::Sqlite`] if SQLite
    /// execution fails.
    fn sql_exec<P: Params>(&mut self, sql: &str, params: P) -> Result<usize, LoamError> {
        self.read_ctx()
            .schemas
            .with_schemas(|schemas| validate_exec_sql(sql, schemas))?;
        self.with_write_tx(|tx| tx.exec_sql(sql, params))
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

        /// Starts a fluent [`crate::Query`] builder over live typed **Document**s in `D`'s
        /// **Collection**.
        #[must_use]
        pub fn query<D: $crate::document::Document>(&self) -> $crate::query::Query<'_, D> {
            <Self as $crate::ops::Reader>::query(self)
        }

        /// Starts a fluent [`crate::Query`] builder over live dynamic **Document**s in
        /// `collection`.
        #[must_use]
        pub fn query_raw<'q>(
            &'q self,
            collection: &'q str,
        ) -> $crate::query::Query<'q, loam_core::Fields> {
            <Self as $crate::ops::Reader>::query_raw(self, collection)
        }

        /// Executes a read-only parameterized SQL query and maps each returned row with `f`.
        ///
        /// Supports cross-**Collection** `JOIN`s, aggregations, and `<collection>_meta` views
        /// while enforcing read-only semantics.
        ///
        /// # Errors
        ///
        /// Returns [`crate::LoamError::ReadOnly`] if `sql` is mutating or transaction-control SQL,
        /// [`crate::LoamError::InvalidQuery`] on multi-statement or leading-semicolon SQL, or
        /// [`crate::LoamError::Sqlite`] if preparation, execution, or row decoding fails.
        pub fn sql_query<T, P, F>(
            &self,
            sql: &str,
            params: P,
            f: F,
        ) -> Result<Vec<T>, $crate::error::LoamError>
        where
            P: rusqlite::Params,
            F: FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
        {
            <Self as $crate::ops::Reader>::sql_query(self, sql, params, f)
        }

        /// Executes a read-only parameterized SQL query returning at most one mapped row (`None`
        /// if zero rows match).
        ///
        /// Supports cross-**Collection** `JOIN`s, aggregations, and `<collection>_meta` views
        /// while enforcing read-only semantics.
        ///
        /// # Errors
        ///
        /// Returns [`crate::LoamError::ReadOnly`] if `sql` is mutating or transaction-control SQL,
        /// [`crate::LoamError::InvalidQuery`] on multi-statement or leading-semicolon SQL, or
        /// [`crate::LoamError::Sqlite`] if preparation, execution, or row decoding fails.
        pub fn sql_query_one<T, P, F>(
            &self,
            sql: &str,
            params: P,
            f: F,
        ) -> Result<Option<T>, $crate::error::LoamError>
        where
            P: rusqlite::Params,
            F: FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
        {
            <Self as $crate::ops::Reader>::sql_query_one(self, sql, params, f)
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

        /// Executes a parameterized SQL statement for bulk mutations captured uniformly via
        /// SQLite's C `sqlite3_preupdate_hook`, returning the number of affected rows.
        ///
        /// Raw transaction-control statements (`BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`,
        /// `RELEASE`), multi-statement / leading-semicolon strings, result-returning statements
        /// (e.g. `SELECT` or `RETURNING`), positional `INSERT`/`REPLACE` without an explicit
        /// column list on replicated **Present Table**s, and write targets referencing Loam's
        /// internal `_loam_*` CRDT columns are rejected; use [`crate::LoamDb::tx`] and
        /// [`crate::LoamTx::savepoint`] for transactions.
        ///
        /// # Errors
        ///
        /// Returns [`crate::LoamError::Aborted`] on raw transaction-control SQL,
        /// [`crate::LoamError::InvalidQuery`] on multi-statement, leading-semicolon,
        /// result-returning, positional replicated `INSERT`/`REPLACE`, or `_loam_*`-mutating SQL,
        /// or [`crate::LoamError::Sqlite`] if SQLite execution fails.
        pub fn sql_exec<P: rusqlite::Params>(
            &mut self,
            sql: &str,
            params: P,
        ) -> Result<usize, $crate::error::LoamError> {
            <Self as $crate::ops::Writer>::sql_exec(self, sql, params)
        }
    };
}
pub(crate) use impl_inherent_write;
