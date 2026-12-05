use std::cell::Cell;
use std::collections::HashMap;
use std::marker::PhantomData;

use loam_core::Fields;
use rusqlite::types::{ToSqlOutput, Value as SqlValue, ValueRef};
use rusqlite::{Connection, Statement, ToSql};

use crate::document::{Doc, Document, select_fields_csv};
use crate::error::LoamError;
use crate::ops::DocTarget;
use crate::schema::CollectionSchema;
use crate::sql::{prepare_readonly_stmt, skip_sql_literal_or_comment, with_query_only_guard};

pub(crate) mod sealed {
    use super::LoamError;
    use rusqlite::types::Value as SqlValue;

    pub enum ParsedParams {
        Empty,
        Positional(Vec<SqlValue>),
        Named(Vec<(String, SqlValue)>),
    }

    pub trait QueryParamsSealed {
        fn into_parsed_params(self) -> Result<ParsedParams, LoamError>;
    }
}

use sealed::ParsedParams;

/// Parameter inputs accepted by [`Query::filter`].
///
/// Supports [`rusqlite::params!`], [`rusqlite::named_params!`], empty arrays (`[]`), fixed arrays
/// (`["a"]`, `[1i64, 2]`), `&[&dyn ToSql]`, `Vec<T>`, `()`, and tuples of [`ToSql`] values.
pub trait QueryParams: sealed::QueryParamsSealed {}

fn to_owned_sql_value(param: &dyn ToSql) -> Result<SqlValue, LoamError> {
    match param.to_sql()? {
        ToSqlOutput::Owned(v) => Ok(v),
        ToSqlOutput::Borrowed(vref) => Ok(match vref {
            ValueRef::Null => SqlValue::Null,
            ValueRef::Integer(i) => SqlValue::Integer(i),
            ValueRef::Real(f) => SqlValue::Real(f),
            ValueRef::Text(bytes) => {
                let s = std::str::from_utf8(bytes).map_err(|e| {
                    LoamError::InvalidQuery(format!("non-UTF8 text query parameter: {e}"))
                })?;
                SqlValue::Text(s.to_owned())
            }
            ValueRef::Blob(bytes) => SqlValue::Blob(bytes.to_vec()),
        }),
        _ => Err(LoamError::InvalidQuery(
            "unsupported SQL parameter representation".to_string(),
        )),
    }
}

fn collect_positional<'a, I>(iter: I) -> Result<ParsedParams, LoamError>
where
    I: IntoIterator<Item = &'a dyn ToSql>,
{
    let mut vals = Vec::new();
    for item in iter {
        vals.push(to_owned_sql_value(item)?);
    }
    if vals.is_empty() {
        Ok(ParsedParams::Empty)
    } else {
        Ok(ParsedParams::Positional(vals))
    }
}

fn collect_named(pairs: &[(&str, &dyn ToSql)]) -> Result<ParsedParams, LoamError> {
    if pairs.is_empty() {
        return Ok(ParsedParams::Empty);
    }
    let mut out = Vec::with_capacity(pairs.len());
    for (name, val) in pairs {
        out.push(((*name).to_owned(), to_owned_sql_value(*val)?));
    }
    Ok(ParsedParams::Named(out))
}

impl sealed::QueryParamsSealed for () {
    fn into_parsed_params(self) -> Result<ParsedParams, LoamError> {
        Ok(ParsedParams::Empty)
    }
}
impl QueryParams for () {}

impl sealed::QueryParamsSealed for [(); 0] {
    fn into_parsed_params(self) -> Result<ParsedParams, LoamError> {
        Ok(ParsedParams::Empty)
    }
}
impl QueryParams for [(); 0] {}

impl sealed::QueryParamsSealed for &[&dyn ToSql] {
    fn into_parsed_params(self) -> Result<ParsedParams, LoamError> {
        collect_positional(self.iter().copied())
    }
}
impl QueryParams for &[&dyn ToSql] {}

impl<const N: usize> sealed::QueryParamsSealed for &[&dyn ToSql; N] {
    fn into_parsed_params(self) -> Result<ParsedParams, LoamError> {
        collect_positional(self.iter().copied())
    }
}
impl<const N: usize> QueryParams for &[&dyn ToSql; N] {}

impl<T: ToSql> sealed::QueryParamsSealed for Vec<T> {
    fn into_parsed_params(self) -> Result<ParsedParams, LoamError> {
        collect_positional(self.iter().map(|v| v as &dyn ToSql))
    }
}
impl<T: ToSql> QueryParams for Vec<T> {}

impl sealed::QueryParamsSealed for &[(&str, &dyn ToSql)] {
    fn into_parsed_params(self) -> Result<ParsedParams, LoamError> {
        collect_named(self)
    }
}
impl QueryParams for &[(&str, &dyn ToSql)] {}

impl<const N: usize> sealed::QueryParamsSealed for &[(&str, &dyn ToSql); N] {
    fn into_parsed_params(self) -> Result<ParsedParams, LoamError> {
        collect_named(self.as_slice())
    }
}
impl<const N: usize> QueryParams for &[(&str, &dyn ToSql); N] {}

macro_rules! impl_array_query_params {
    ($($len:literal),+ $(,)?) => {
        $(
            impl<T: ToSql> sealed::QueryParamsSealed for [T; $len] {
                fn into_parsed_params(self) -> Result<ParsedParams, LoamError> {
                    collect_positional(self.iter().map(|v| v as &dyn ToSql))
                }
            }
            impl<T: ToSql> QueryParams for [T; $len] {}
        )+
    };
}

impl_array_query_params!(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16);

macro_rules! impl_tuple_query_params {
    ($($idx:tt : $ty:ident),+ $(,)?) => {
        impl<$($ty: ToSql),+> sealed::QueryParamsSealed for ($($ty,)+) {
            fn into_parsed_params(self) -> Result<ParsedParams, LoamError> {
                collect_positional([$(&self.$idx as &dyn ToSql),+])
            }
        }
        impl<$($ty: ToSql),+> QueryParams for ($($ty,)+) {}
    };
}

impl_tuple_query_params!(0: T0);
impl_tuple_query_params!(0: T0, 1: T1);
impl_tuple_query_params!(0: T0, 1: T1, 2: T2);
impl_tuple_query_params!(0: T0, 1: T1, 2: T2, 3: T3);
impl_tuple_query_params!(0: T0, 1: T1, 2: T2, 3: T3, 4: T4);
impl_tuple_query_params!(0: T0, 1: T1, 2: T2, 3: T3, 4: T4, 5: T5);
impl_tuple_query_params!(0: T0, 1: T1, 2: T2, 3: T3, 4: T4, 5: T5, 6: T6);
impl_tuple_query_params!(0: T0, 1: T1, 2: T2, 3: T3, 4: T4, 5: T5, 6: T6, 7: T7);
impl_tuple_query_params!(0: T0, 1: T1, 2: T2, 3: T3, 4: T4, 5: T5, 6: T6, 7: T7, 8: T8);
impl_tuple_query_params!(0: T0, 1: T1, 2: T2, 3: T3, 4: T4, 5: T5, 6: T6, 7: T7, 8: T8, 9: T9);
impl_tuple_query_params!(0: T0, 1: T1, 2: T2, 3: T3, 4: T4, 5: T5, 6: T6, 7: T7, 8: T8, 9: T9, 10: T10);
impl_tuple_query_params!(0: T0, 1: T1, 2: T2, 3: T3, 4: T4, 5: T5, 6: T6, 7: T7, 8: T8, 9: T9, 10: T10, 11: T11);
impl_tuple_query_params!(0: T0, 1: T1, 2: T2, 3: T3, 4: T4, 5: T5, 6: T6, 7: T7, 8: T8, 9: T9, 10: T10, 11: T11, 12: T12);
impl_tuple_query_params!(0: T0, 1: T1, 2: T2, 3: T3, 4: T4, 5: T5, 6: T6, 7: T7, 8: T8, 9: T9, 10: T10, 11: T11, 12: T12, 13: T13);
impl_tuple_query_params!(0: T0, 1: T1, 2: T2, 3: T3, 4: T4, 5: T5, 6: T6, 7: T7, 8: T8, 9: T9, 10: T10, 11: T11, 12: T12, 13: T13, 14: T14);
impl_tuple_query_params!(0: T0, 1: T1, 2: T2, 3: T3, 4: T4, 5: T5, 6: T6, 7: T7, 8: T8, 9: T9, 10: T10, 11: T11, 12: T12, 13: T13, 14: T14, 15: T15);

/// Fluent query builder over live **Document**s in a single **Collection**.
///
/// Created via [`crate::Reader::query`] (typed `Query<'_, D>`) or [`crate::Reader::query_raw`]
/// (dynamic `Query<'_, Fields>`) on [`crate::LoamDb`], [`crate::LoamTx`], or
/// [`crate::LoamReader`].
///
/// # Examples
///
/// ```
/// use loam_core::{FieldType, Fields, NodeId};
/// use loam_db::{CollectionSchema, FieldDef, LoamDb};
///
/// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
/// db.register_collection(
///     &CollectionSchema::new("items").field(FieldDef::new("score", FieldType::Integer, false)),
/// )
/// .unwrap();
/// db.create_raw("items", &Fields::new().set("score", 10)).unwrap();
/// db.create_raw("items", &Fields::new().set("score", 30)).unwrap();
///
/// let top = db
///     .query_raw("items")
///     .filter("score >= ?1", [10i64])
///     .order_by("score DESC")
///     .limit(1)
///     .first()
///     .unwrap()
///     .unwrap();
/// assert_eq!(top.get("score"), Some(&loam_core::Value::Integer(30)));
/// assert_eq!(db.query_raw("items").count().unwrap(), 2);
/// ```
pub struct Query<'a, T = Fields> {
    conn: &'a Connection,
    schemas: &'a HashMap<String, CollectionSchema>,
    query_only_depth: Option<&'a Cell<usize>>,
    collection: &'a str,
    filters: Vec<String>,
    params: ParsedParams,
    order_by: Vec<String>,
    limit: Option<usize>,
    offset: Option<usize>,
    deferred_err: Option<LoamError>,
    _marker: PhantomData<fn() -> T>,
}

impl<'a, D: Document> Query<'a, D> {
    pub(crate) fn new_typed(
        conn: &'a Connection,
        schemas: &'a HashMap<String, CollectionSchema>,
        query_only_depth: Option<&'a Cell<usize>>,
    ) -> Self {
        Self::new_inner(conn, schemas, query_only_depth, D::collection_name())
    }
}

impl<'a> Query<'a, Fields> {
    pub(crate) fn new_raw(
        conn: &'a Connection,
        schemas: &'a HashMap<String, CollectionSchema>,
        query_only_depth: Option<&'a Cell<usize>>,
        collection: &'a str,
    ) -> Self {
        Self::new_inner(conn, schemas, query_only_depth, collection)
    }
}

impl<'a, T> Query<'a, T> {
    fn new_inner(
        conn: &'a Connection,
        schemas: &'a HashMap<String, CollectionSchema>,
        query_only_depth: Option<&'a Cell<usize>>,
        collection: &'a str,
    ) -> Self {
        Self {
            conn,
            schemas,
            query_only_depth,
            collection,
            filters: Vec::new(),
            params: ParsedParams::Empty,
            order_by: Vec::new(),
            limit: None,
            offset: None,
            deferred_err: None,
            _marker: PhantomData,
        }
    }

    fn record_err(&mut self, err: LoamError) {
        if self.deferred_err.is_none() {
            self.deferred_err = Some(err);
        }
    }

    /// Adds a parameterized SQL `WHERE` predicate to this query.
    ///
    /// Calling `.filter(...)` multiple times combines predicates with `AND`. Numbered positional
    /// placeholders (`?1`, `?2`, ...) in subsequent `.filter(...)` calls are automatically shifted
    /// past previously bound positional parameters.
    #[must_use]
    pub fn filter(mut self, where_sql: impl Into<String>, params: impl QueryParams) -> Self {
        if self.deferred_err.is_some() {
            return self;
        }
        let raw_sql = where_sql.into();
        if raw_sql.trim().is_empty() {
            self.record_err(LoamError::InvalidQuery(
                "filter WHERE clause must not be empty".to_string(),
            ));
            return self;
        }
        let parsed = match params.into_parsed_params() {
            Ok(p) => p,
            Err(err) => {
                self.record_err(err);
                return self;
            }
        };

        let existing_pos_offset = match &self.params {
            ParsedParams::Positional(v) => v.len(),
            ParsedParams::Empty | ParsedParams::Named(_) => 0,
        };

        match (&mut self.params, parsed) {
            (_, ParsedParams::Empty) => {
                self.filters.push(raw_sql);
            }
            (slot @ ParsedParams::Empty, incoming) => {
                *slot = incoming;
                self.filters.push(raw_sql);
            }
            (ParsedParams::Positional(existing), ParsedParams::Positional(mut incoming)) => {
                let shifted = shift_positional_placeholders(&raw_sql, existing_pos_offset);
                existing.append(&mut incoming);
                self.filters.push(shifted);
            }
            (ParsedParams::Named(existing), ParsedParams::Named(incoming)) => {
                for (name, val) in incoming {
                    if existing.iter().any(|(k, _)| k == &name) {
                        self.record_err(LoamError::InvalidQuery(format!(
                            "duplicate named parameter '{name}' across chained filters"
                        )));
                        return self;
                    }
                    existing.push((name, val));
                }
                self.filters.push(raw_sql);
            }
            (ParsedParams::Positional(_), ParsedParams::Named(_))
            | (ParsedParams::Named(_), ParsedParams::Positional(_)) => {
                self.record_err(LoamError::InvalidQuery(
                    "cannot mix positional and named parameters across chained filters".to_string(),
                ));
            }
        }
        self
    }

    /// Appends a SQL `ORDER BY` clause (e.g. `"votes DESC"` or `"done ASC, votes DESC"`).
    ///
    /// Multiple `.order_by(...)` calls are joined with `, `.
    #[must_use]
    pub fn order_by(mut self, clause: impl Into<String>) -> Self {
        if self.deferred_err.is_some() {
            return self;
        }
        let clause = clause.into();
        if clause.trim().is_empty() {
            self.record_err(LoamError::InvalidQuery(
                "order_by clause must not be empty".to_string(),
            ));
            return self;
        }
        self.order_by.push(clause);
        self
    }

    /// Limits the maximum number of returned **Document**s.
    #[must_use]
    pub fn limit(mut self, n: usize) -> Self {
        if self.deferred_err.is_some() {
            return self;
        }
        if i64::try_from(n).is_err() {
            self.record_err(LoamError::InvalidQuery(format!(
                "limit {n} exceeds SQLite maximum i64"
            )));
            return self;
        }
        self.limit = Some(n);
        self
    }

    /// Skips the first `n` matching **Document**s before returning results.
    #[must_use]
    pub fn offset(mut self, n: usize) -> Self {
        if self.deferred_err.is_some() {
            return self;
        }
        if i64::try_from(n).is_err() {
            self.record_err(LoamError::InvalidQuery(format!(
                "offset {n} exceeds SQLite maximum i64"
            )));
            return self;
        }
        self.offset = Some(n);
        self
    }

    fn append_where_clause(&self, sql: &mut String) {
        if !self.filters.is_empty() {
            sql.push_str(" WHERE ");
            for (idx, pred) in self.filters.iter().enumerate() {
                if idx > 0 {
                    sql.push_str(" AND ");
                }
                sql.push('(');
                sql.push_str(pred);
                sql.push_str("\n)");
            }
        }
    }

    fn run_readonly<F, R>(&self, f: F) -> Result<R, LoamError>
    where
        F: FnOnce(&Connection) -> Result<R, LoamError>,
    {
        with_query_only_guard(self.conn, self.query_only_depth, f)
    }
}

impl<T: DocTarget> Query<'_, T> {
    /// Executes the query and returns all matching live **Document**s.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::UnknownSchemaItem`] if the **Collection** is unregistered,
    /// [`LoamError::InvalidQuery`] if builder arguments were invalid, [`LoamError::ReadOnly`] if
    /// generated SQL violates read-only checks, or [`LoamError::Sqlite`] on SQL/decoding failure.
    pub fn fetch(self) -> Result<Vec<Doc<T>>, LoamError> {
        let limit = self.limit;
        self.execute_select(limit)
    }

    /// Executes the query and returns the first matching live **Document**, or `None` if no
    /// **Document** matches (or if `.limit(0)` was set).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::UnknownSchemaItem`] if the **Collection** is unregistered,
    /// [`LoamError::InvalidQuery`] if builder arguments were invalid, [`LoamError::ReadOnly`] if
    /// generated SQL violates read-only checks, or [`LoamError::Sqlite`] on SQL/decoding failure.
    pub fn first(self) -> Result<Option<Doc<T>>, LoamError> {
        let effective_limit = Some(self.limit.map_or(1, |l| l.min(1)));
        let docs = self.execute_select(effective_limit)?;
        Ok(docs.into_iter().next())
    }

    /// Returns the total number of live **Document**s matching this query's `.filter(...)`
    /// predicates (ignoring `.order_by()`, `.limit()`, and `.offset()`).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::UnknownSchemaItem`] if the **Collection** is unregistered,
    /// [`LoamError::InvalidQuery`] if builder arguments were invalid, or [`LoamError::Sqlite`] on
    /// SQL execution failure.
    pub fn count(mut self) -> Result<usize, LoamError> {
        if let Some(err) = self.deferred_err.take() {
            return Err(err);
        }
        let projection = T::resolve_query_projection(self.schemas, self.collection)?;
        let mut sql = format!("SELECT COUNT(*) FROM \"{}\"", projection.name);
        self.append_where_clause(&mut sql);

        let count_i64: i64 = self.run_readonly(|conn| {
            let mut stmt = prepare_readonly_stmt(conn, &sql)?;
            let mut rows = query_with_parsed_params(&mut stmt, &self.params)?;
            let Some(row) = rows.next()? else {
                return Err(LoamError::Internal(
                    "COUNT(*) query returned zero rows".to_string(),
                ));
            };
            Ok(row.get(0)?)
        })?;

        usize::try_from(count_i64)
            .map_err(|_| LoamError::Internal(format!("negative COUNT(*) value {count_i64}")))
    }

    fn execute_select(mut self, effective_limit: Option<usize>) -> Result<Vec<Doc<T>>, LoamError> {
        if let Some(err) = self.deferred_err.take() {
            return Err(err);
        }
        let projection = T::resolve_query_projection(self.schemas, self.collection)?;
        let cols = select_fields_csv(&projection);
        let mut sql = format!("SELECT {cols} FROM \"{}\"", projection.name);
        self.append_where_clause(&mut sql);
        if !self.order_by.is_empty() {
            sql.push_str(" ORDER BY ");
            sql.push_str(&self.order_by.join(", "));
            sql.push('\n');
        }
        match (effective_limit, self.offset) {
            (Some(limit), Some(offset)) => {
                sql.push_str(&format!(" LIMIT {limit} OFFSET {offset}"));
            }
            (Some(limit), None) => {
                sql.push_str(&format!(" LIMIT {limit}"));
            }
            (None, Some(offset)) => {
                sql.push_str(&format!(" LIMIT -1 OFFSET {offset}"));
            }
            (None, None) => {}
        }

        self.run_readonly(|conn| {
            let mut stmt = prepare_readonly_stmt(conn, &sql)?;
            let mut rows = query_with_parsed_params(&mut stmt, &self.params)?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(T::decode_query_row(&projection, row)?);
            }
            Ok(out)
        })
    }
}

fn query_with_parsed_params<'s>(
    stmt: &'s mut Statement<'_>,
    params: &ParsedParams,
) -> rusqlite::Result<rusqlite::Rows<'s>> {
    match params {
        ParsedParams::Empty => stmt.query([]),
        ParsedParams::Positional(values) => stmt.query(rusqlite::params_from_iter(values.iter())),
        ParsedParams::Named(pairs) => {
            let refs: Vec<(&str, &dyn ToSql)> = pairs
                .iter()
                .map(|(k, v)| (k.as_str(), v as &dyn ToSql))
                .collect();
            stmt.query(refs.as_slice())
        }
    }
}

/// Shifts 1-based numbered SQLite positional placeholders (`?1`, `?2`, ...) by `offset` while
/// leaving string literals, quoted identifiers, comments, and unnumbered `?` untouched.
fn shift_positional_placeholders(sql: &str, offset: usize) -> String {
    if offset == 0 {
        return sql.to_owned();
    }
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 8);
    let mut chunk_start = 0usize;
    let mut i = 0usize;

    while i < len {
        if let Some(next) = skip_sql_literal_or_comment(bytes, i) {
            i = next;
        } else if bytes[i] == b'?' {
            let digit_start = i + 1;
            let mut digit_end = digit_start;
            while digit_end < len && bytes[digit_end].is_ascii_digit() {
                digit_end += 1;
            }
            if digit_end > digit_start
                && let Ok(idx) = sql[digit_start..digit_end].parse::<usize>()
                && idx >= 1
                && let Some(shifted) = idx.checked_add(offset)
            {
                out.push_str(&sql[chunk_start..i]);
                out.push('?');
                out.push_str(&shifted.to_string());
                chunk_start = digit_end;
            }
            i = digit_end;
        } else {
            i += 1;
        }
    }
    out.push_str(&sql[chunk_start..]);
    out
}
