use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashMap;

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::{CachedStatement, Connection};

use crate::error::LoamError;
use crate::schema::CollectionSchema;

/// Executes `f` under a re-entrant, panic-safe `PRAGMA query_only = ON` guard when `depth` is
/// `Some` (e.g. on [`crate::LoamDb`] / [`crate::LoamTx`]), or directly when `depth` is `None`
/// (e.g. on [`crate::LoamReader`], which is permanently `query_only = ON`).
pub(crate) fn with_query_only_guard<F, R>(
    conn: &Connection,
    depth: Option<&Cell<usize>>,
    f: F,
) -> Result<R, LoamError>
where
    F: FnOnce(&Connection) -> Result<R, LoamError>,
{
    let Some(depth) = depth else {
        return f(conn);
    };
    let prev = depth.get();
    if prev == 0 {
        conn.pragma_update(None, "query_only", true)?;
    }
    depth.set(prev + 1);
    let guard = QueryOnlyGuard { conn, depth };
    let res = f(guard.conn);
    guard.finish()?;
    res
}

struct QueryOnlyGuard<'a> {
    conn: &'a Connection,
    depth: &'a Cell<usize>,
}

impl QueryOnlyGuard<'_> {
    fn finish(self) -> Result<(), LoamError> {
        let conn = self.conn;
        let depth = self.depth;
        std::mem::forget(self);
        let next = depth.get().saturating_sub(1);
        depth.set(next);
        if next == 0 {
            conn.pragma_update(None, "query_only", false)?;
        }
        Ok(())
    }
}

impl Drop for QueryOnlyGuard<'_> {
    fn drop(&mut self) {
        let next = self.depth.get().saturating_sub(1);
        self.depth.set(next);
        if next == 0 {
            let _ = self.conn.pragma_update(None, "query_only", false);
        }
    }
}

/// Validates SQL before passing it to `sql_exec`, rejecting transaction-control,
/// multi-statement / leading-semicolon strings (e.g. `"; UPDATE ..."`), positional
/// `INSERT`/`REPLACE` without an explicit column list on replicated **Present Table**s, and write
/// targets referencing Loam's internal inline CRDT columns (`_loam_hlc`, `_loam_peer`,
/// `_loam_flags`, `_loam_deltas`).
pub(crate) fn validate_exec_sql(
    sql: &str,
    schemas: &HashMap<String, CollectionSchema>,
) -> Result<(), LoamError> {
    let tokens = tokenize_sql(sql);
    if let Some(first) = first_non_semicolon_token(&tokens) {
        if is_tx_control_token(first) {
            return Err(LoamError::Aborted(
                "raw transaction/savepoint SQL is forbidden in sql_exec; use LoamDb::tx or LoamTx::savepoint"
                    .to_string(),
            ));
        }
        if is_forbidden_exec_verb(first) {
            return Err(LoamError::InvalidQuery(
                "DDL, PRAGMA, ATTACH/DETACH, VACUUM, REINDEX, and ANALYZE statements are forbidden in sql_exec"
                    .to_string(),
            ));
        }
    }
    if tokens_have_extra_or_leading_semicolon(&tokens) {
        return Err(LoamError::InvalidQuery(
            "multiple SQL statements or leading semicolons are not allowed in sql_exec".to_string(),
        ));
    }
    validate_no_protected_loam_write_targets(&tokens, schemas)?;
    Ok(())
}

/// RAII authorizer guard installed during `LoamTx::exec_sql` so arbitrary SQL cannot bypass
/// parser checks to mutate internal Loam/MST tables, attach databases, alter pragmas, or run DDL.
pub(crate) struct SqlExecAuthorizerGuard<'a> {
    conn: &'a Connection,
}

impl<'a> SqlExecAuthorizerGuard<'a> {
    pub(crate) fn install(
        conn: &'a Connection,
        schemas: &HashMap<String, CollectionSchema>,
    ) -> Self {
        let allowed_tables: Vec<String> = schemas.keys().map(|k| k.to_ascii_lowercase()).collect();
        conn.authorizer(Some(move |ctx: AuthContext<'_>| {
            let main_or_none = ctx
                .database_name
                .is_none_or(|db| db.eq_ignore_ascii_case("main"));
            match ctx.action {
                AuthAction::Insert { table_name } | AuthAction::Delete { table_name } => {
                    let lower = table_name.to_ascii_lowercase();
                    if main_or_none && allowed_tables.contains(&lower) {
                        Authorization::Allow
                    } else {
                        Authorization::Deny
                    }
                }
                AuthAction::Update {
                    table_name,
                    column_name,
                } => {
                    let lower = table_name.to_ascii_lowercase();
                    if main_or_none
                        && allowed_tables.contains(&lower)
                        && protected_loam_meta_col(column_name).is_none()
                    {
                        Authorization::Allow
                    } else {
                        Authorization::Deny
                    }
                }
                AuthAction::Read { .. } => {
                    if main_or_none {
                        Authorization::Allow
                    } else {
                        Authorization::Deny
                    }
                }
                AuthAction::Select | AuthAction::Function { .. } | AuthAction::Recursive => {
                    Authorization::Allow
                }
                _ => Authorization::Deny,
            }
        }));
        Self { conn }
    }
}

impl Drop for SqlExecAuthorizerGuard<'_> {
    fn drop(&mut self) {
        self.conn
            .authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
    }
}

fn first_non_semicolon_token<'a>(tokens: &'a [SqlToken<'a>]) -> Option<&'a SqlToken<'a>> {
    tokens.iter().find(|t| **t != SqlToken::Punct(b';'))
}

fn is_tx_control_token(tok: &SqlToken<'_>) -> bool {
    tok.is_keyword("BEGIN")
        || tok.is_keyword("COMMIT")
        || tok.is_keyword("END")
        || tok.is_keyword("ROLLBACK")
        || tok.is_keyword("SAVEPOINT")
        || tok.is_keyword("RELEASE")
}

fn is_connection_state_token(tok: &SqlToken<'_>) -> bool {
    tok.is_keyword("PRAGMA") || tok.is_keyword("ATTACH") || tok.is_keyword("DETACH")
}

fn is_forbidden_exec_verb(tok: &SqlToken<'_>) -> bool {
    is_connection_state_token(tok)
        || tok.is_keyword("VACUUM")
        || tok.is_keyword("CREATE")
        || tok.is_keyword("DROP")
        || tok.is_keyword("ALTER")
        || tok.is_keyword("REINDEX")
        || tok.is_keyword("ANALYZE")
}

fn tokens_have_extra_or_leading_semicolon(tokens: &[SqlToken<'_>]) -> bool {
    if let Some(first_semi) = tokens.iter().position(|t| *t == SqlToken::Punct(b';')) {
        return first_semi == 0 || first_semi + 1 < tokens.len();
    }
    false
}

#[derive(Debug, PartialEq, Eq)]
enum SqlToken<'a> {
    /// Unquoted keyword or identifier (borrowed from `sql`) or unquoted text of a quoted ident.
    Ident { text: Cow<'a, str>, quoted: bool },
    /// Single-quoted literal `'...'` (SQLite also permits this in table/column identifier slots).
    SingleQuoted(Cow<'a, str>),
    /// Single punctuation character (`(`, `)`, `,`, `=`, `.`, `;`).
    Punct(u8),
    /// Numeric literal, hex blob (`X'...'`), bind parameter (`:p`, `@p`, `$p`, `?`), or operator.
    Other,
}

impl SqlToken<'_> {
    fn is_keyword(&self, kw: &str) -> bool {
        matches!(self, Self::Ident { text, quoted: false } if text.eq_ignore_ascii_case(kw))
    }

    fn as_ident(&self) -> Option<&str> {
        match self {
            Self::Ident { text, .. } | Self::SingleQuoted(text) => Some(text.as_ref()),
            _ => None,
        }
    }
}

fn protected_loam_meta_col(ident: &str) -> Option<&'static str> {
    crate::schema::REPLICATED_META_COLUMNS
        .iter()
        .map(|&(name, _)| name)
        .find(|p| ident.eq_ignore_ascii_case(p))
}

fn unquote_sql_ident(raw: &str) -> Cow<'_, str> {
    let bytes = raw.as_bytes();
    let Some(&open) = bytes.first() else {
        return Cow::Borrowed("");
    };
    match open {
        b'[' => Cow::Borrowed(raw[1..].strip_suffix(']').unwrap_or(&raw[1..])),
        b'\'' | b'"' | b'`' => {
            // Fast zero-copy path when properly closed with no doubled-quote escapes inside.
            if bytes.len() >= 2 && bytes.last() == Some(&open) {
                let inner = &raw[1..raw.len() - 1];
                if !inner.as_bytes().contains(&open) {
                    return Cow::Borrowed(inner);
                }
            }
            let quote = open as char;
            let rest = &raw[1..];
            let mut out = String::with_capacity(rest.len());
            let mut chars = rest.chars().peekable();
            while let Some(ch) = chars.next() {
                if ch == quote {
                    if chars.peek() == Some(&quote) {
                        out.push(quote);
                        chars.next();
                    } else {
                        break;
                    }
                } else {
                    out.push(ch);
                }
            }
            Cow::Owned(out)
        }
        _ => Cow::Borrowed(raw),
    }
}

fn tokenize_sql(sql: &str) -> Vec<SqlToken<'_>> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::new();
    let mut i = 0;

    while i < len {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Comments are ignored completely.
        if (bytes[i] == b'-' && i + 1 < len && bytes[i + 1] == b'-')
            || (bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*')
        {
            i = skip_sql_literal_or_comment(bytes, i).unwrap_or(len);
            continue;
        }
        // Single-quoted literals `'...'` (kept as `SingleQuoted` because SQLite accepts `'name'` in
        // table/column slots when double-quoted syntax is omitted), after hex-blob `X'...'` check.
        if matches!(bytes[i], b'x' | b'X') && i + 1 < len && bytes[i + 1] == b'\'' {
            i = skip_sql_literal_or_comment(bytes, i + 1).unwrap_or(len);
            tokens.push(SqlToken::Other);
            continue;
        }
        if bytes[i] == b'\'' {
            let next = skip_sql_literal_or_comment(bytes, i).unwrap_or(len);
            tokens.push(SqlToken::SingleQuoted(unquote_sql_ident(&sql[i..next])));
            i = next;
            continue;
        }
        // Quoted SQL identifiers: "...", `...`, [...] (reusing skip_sql_literal_or_comment).
        if matches!(bytes[i], b'"' | b'`' | b'[') {
            let next = skip_sql_literal_or_comment(bytes, i).unwrap_or(len);
            tokens.push(SqlToken::Ident {
                text: unquote_sql_ident(&sql[i..next]),
                quoted: true,
            });
            i = next;
            continue;
        }
        // Named/positional bind parameters (:name, @name, $name, ?1) must never match column names.
        if matches!(bytes[i], b':' | b'@' | b'$' | b'?') {
            i += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b':' | b'$'))
            {
                i += 1;
            }
            tokens.push(SqlToken::Other);
            continue;
        }
        // Unquoted keywords / identifiers (including UTF-8 multi-byte characters >= 0x80).
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' || bytes[i] >= 0x80 {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] >= 0x80)
            {
                i += 1;
            }
            tokens.push(SqlToken::Ident {
                text: Cow::Borrowed(&sql[start..i]),
                quoted: false,
            });
            continue;
        }
        if matches!(bytes[i], b'(' | b')' | b',' | b'=' | b'.' | b';') {
            tokens.push(SqlToken::Punct(bytes[i]));
            i += 1;
            continue;
        }
        tokens.push(SqlToken::Other);
        i += 1;
    }
    tokens
}

/// Advances past a balanced `(...)` token group starting at `start`, returning the token index
/// immediately following the closing `)` (or `tokens.len()` if unclosed).
fn skip_balanced_parens(tokens: &[SqlToken<'_>], start: usize) -> usize {
    if tokens.get(start) != Some(&SqlToken::Punct(b'(')) {
        return start;
    }
    let mut depth = 0usize;
    let mut i = start;
    while i < tokens.len() {
        match tokens[i] {
            SqlToken::Punct(b'(') => depth += 1,
            SqlToken::Punct(b')') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    tokens.len()
}

/// Skips an optional leading SQLite `WITH [RECURSIVE] <cte> [(cols)] AS [NOT] [MATERIALIZED] (...) [, ...]`
/// preamble and returns the token index of the main statement verb.
fn skip_with_cte_preamble(tokens: &[SqlToken<'_>]) -> usize {
    if !tokens.first().is_some_and(|t| t.is_keyword("WITH")) {
        return 0;
    }
    let mut i = 1;
    if tokens.get(i).is_some_and(|t| t.is_keyword("RECURSIVE")) {
        i += 1;
    }
    while i < tokens.len() {
        // CTE name may be any identifier or non-reserved keyword (including `replace`).
        if tokens.get(i).and_then(SqlToken::as_ident).is_none() {
            break;
        }
        i += 1;
        if tokens.get(i) == Some(&SqlToken::Punct(b'(')) {
            i = skip_balanced_parens(tokens, i);
        }
        if !tokens.get(i).is_some_and(|t| t.is_keyword("AS")) {
            break;
        }
        i += 1;
        if tokens.get(i).is_some_and(|t| t.is_keyword("NOT")) {
            i += 1;
        }
        if tokens.get(i).is_some_and(|t| t.is_keyword("MATERIALIZED")) {
            i += 1;
        }
        if tokens.get(i) != Some(&SqlToken::Punct(b'(')) {
            break;
        }
        i = skip_balanced_parens(tokens, i);
        if tokens.get(i) == Some(&SqlToken::Punct(b',')) {
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn extract_table_name<'a>(tokens: &'a [SqlToken<'a>], mut i: usize) -> (Option<&'a str>, usize) {
    let Some(first_ident) = tokens.get(i).and_then(SqlToken::as_ident) else {
        return (None, i);
    };
    let mut target_table = Some(first_ident);
    i += 1;
    if tokens.get(i) == Some(&SqlToken::Punct(b'.')) {
        target_table = tokens.get(i + 1).and_then(SqlToken::as_ident);
        i += 2;
    }
    (target_table, i)
}

fn reject_if_internal_table(table: Option<&str>, context: &str) -> Result<(), LoamError> {
    if let Some(tbl) = table
        && crate::schema::is_internal_table_name(tbl)
    {
        return Err(LoamError::InvalidQuery(format!(
            "cannot mutate internal Loam table '{tbl}' in {context}"
        )));
    }
    Ok(())
}

/// Validates that `tokens` do not mutate internal `_`-prefixed Loam tables (`_loam_*`,
/// `_mst_nodes`) or assign Loam's four inline CRDT metadata columns (`_loam_hlc`, `_loam_peer`,
/// `_loam_flags`, `_loam_deltas`) in `UPDATE SET`, `INSERT`/`REPLACE` column lists,
/// `ON CONFLICT ... DO UPDATE SET` (including chained upserts), or positional
/// `INSERT`/`REPLACE ... VALUES (...)` against replicated **Present Table**s, while allowing
/// positional `INSERT`/`REPLACE` on `replicated = false` tables and read-only references in
/// `WHERE` predicates and bind parameters.
fn validate_no_protected_loam_write_targets(
    tokens: &[SqlToken<'_>],
    schemas: &HashMap<String, CollectionSchema>,
) -> Result<(), LoamError> {
    let mut i = skip_with_cte_preamble(tokens);

    let Some(verb) = tokens.get(i) else {
        return Ok(());
    };

    if verb.is_keyword("INSERT") || verb.is_keyword("REPLACE") {
        // Advance past `INSERT [OR <action>] INTO` or `REPLACE INTO`.
        i += 1;
        if tokens.get(i).is_some_and(|t| t.is_keyword("OR")) {
            if tokens
                .get(i + 1)
                .is_some_and(|t| t.is_keyword("FAIL") || t.is_keyword("ROLLBACK"))
            {
                return Err(LoamError::InvalidQuery(
                    "INSERT OR FAIL / OR ROLLBACK conflict clauses are forbidden in sql_exec"
                        .to_string(),
                ));
            }
            i += 2;
        }
        if tokens.get(i).is_some_and(|t| t.is_keyword("INTO")) {
            i += 1;
        }
        // Extract target `[schema.]table` and skip optional `AS alias`.
        let (target_table, next_i) = extract_table_name(tokens, i);
        i = next_i;
        reject_if_internal_table(target_table, "INSERT/REPLACE")?;
        if tokens.get(i).is_some_and(|t| t.is_keyword("AS")) {
            i += 2;
        }

        // Check explicit column list vs positional INSERT/REPLACE on replicated tables.
        if tokens.get(i) == Some(&SqlToken::Punct(b'(')) {
            i = check_paren_column_list(tokens, i, "INSERT/REPLACE")?;
        } else if tokens.get(i).is_some_and(|t| {
            t.is_keyword("VALUES") || t.is_keyword("SELECT") || t.is_keyword("WITH")
        }) && target_table.is_some_and(|tbl| is_replicated_collection(tbl, schemas))
        {
            return Err(LoamError::InvalidQuery(
                "positional INSERT/REPLACE without an explicit column list is forbidden on replicated Present Tables in sql_exec"
                    .to_string(),
            ));
        }

        // Inspect all top-level `ON CONFLICT ... DO UPDATE SET ...` clauses (including chained upserts).
        check_all_set_clauses(tokens, i)?;
    } else if verb.is_keyword("UPDATE") {
        i += 1;
        if tokens.get(i).is_some_and(|t| t.is_keyword("OR")) {
            if tokens
                .get(i + 1)
                .is_some_and(|t| t.is_keyword("FAIL") || t.is_keyword("ROLLBACK"))
            {
                return Err(LoamError::InvalidQuery(
                    "UPDATE OR FAIL / OR ROLLBACK conflict clauses are forbidden in sql_exec"
                        .to_string(),
                ));
            }
            i += 2;
        }
        let (target_table, next_i) = extract_table_name(tokens, i);
        reject_if_internal_table(target_table, "UPDATE")?;
        check_all_set_clauses(tokens, next_i)?;
    } else if verb.is_keyword("DELETE") {
        i += 1;
        if tokens.get(i).is_some_and(|t| t.is_keyword("FROM")) {
            i += 1;
        }
        let (target_table, _) = extract_table_name(tokens, i);
        reject_if_internal_table(target_table, "DELETE")?;
    } else if verb.is_keyword("DROP") {
        i += 1;
        if tokens.get(i).is_some_and(|t| {
            t.is_keyword("TABLE")
                || t.is_keyword("INDEX")
                || t.is_keyword("VIEW")
                || t.is_keyword("TRIGGER")
        }) {
            i += 1;
        }
        if tokens.get(i).is_some_and(|t| t.is_keyword("IF"))
            && tokens.get(i + 1).is_some_and(|t| t.is_keyword("EXISTS"))
        {
            i += 2;
        }
        let (target_table, _) = extract_table_name(tokens, i);
        reject_if_internal_table(target_table, "DROP")?;
    } else if verb.is_keyword("ALTER") {
        i += 1;
        if tokens.get(i).is_some_and(|t| t.is_keyword("TABLE")) {
            i += 1;
        }
        let (target_table, _) = extract_table_name(tokens, i);
        reject_if_internal_table(target_table, "ALTER")?;
    } else if verb.is_keyword("CREATE") {
        i += 1;
        while tokens.get(i).is_some_and(|t| {
            t.is_keyword("TEMP") || t.is_keyword("TEMPORARY") || t.is_keyword("UNIQUE")
        }) {
            i += 1;
        }
        if tokens.get(i).is_some_and(|t| {
            t.is_keyword("TABLE")
                || t.is_keyword("INDEX")
                || t.is_keyword("VIEW")
                || t.is_keyword("TRIGGER")
        }) {
            i += 1;
        }
        if tokens.get(i).is_some_and(|t| t.is_keyword("IF"))
            && tokens.get(i + 1).is_some_and(|t| t.is_keyword("NOT"))
            && tokens.get(i + 2).is_some_and(|t| t.is_keyword("EXISTS"))
        {
            i += 3;
        }
        let (created_name, mut j) = extract_table_name(tokens, i);
        reject_if_internal_table(created_name, "CREATE")?;
        let mut depth = 0usize;
        while j < tokens.len() {
            match tokens[j] {
                SqlToken::Punct(b'(') => depth += 1,
                SqlToken::Punct(b')') => depth = depth.saturating_sub(1),
                _ if depth == 0 && tokens[j].is_keyword("ON") => {
                    let (on_table, next_j) = extract_table_name(tokens, j + 1);
                    reject_if_internal_table(on_table, "CREATE")?;
                    j = next_j;
                    continue;
                }
                _ => {}
            }
            j += 1;
        }
    } else if verb.is_keyword("REINDEX") {
        let (target_table, _) = extract_table_name(tokens, i + 1);
        reject_if_internal_table(target_table, "REINDEX")?;
    }

    Ok(())
}

fn is_replicated_collection(table: &str, schemas: &HashMap<String, CollectionSchema>) -> bool {
    schemas
        .values()
        .find(|s| s.name.eq_ignore_ascii_case(table))
        .is_some_and(|s| s.replicated)
}

/// Validates every top-level column identifier inside a parenthesized list `(...)` starting at
/// `open_idx` (`tokens[open_idx] == Punct(b'(')`), returning the index immediately past the
/// matching `)`.
fn check_paren_column_list(
    tokens: &[SqlToken<'_>],
    open_idx: usize,
    context: &str,
) -> Result<usize, LoamError> {
    let mut i = open_idx + 1;
    let mut depth = 1usize;
    while i < tokens.len() && depth > 0 {
        match &tokens[i] {
            SqlToken::Punct(b'(') => depth += 1,
            SqlToken::Punct(b')') => depth -= 1,
            SqlToken::Ident { .. } | SqlToken::SingleQuoted(_) if depth == 1 => {
                if let Some(col) = tokens[i].as_ident().and_then(protected_loam_meta_col) {
                    return Err(LoamError::InvalidQuery(format!(
                        "cannot target internal Loam CRDT column '{col}' in {context}"
                    )));
                }
            }
            _ => {}
        }
        i += 1;
    }
    Ok(i)
}

/// Scans top-level tokens from `start_idx` onward and validates every `SET` clause's LHS targets.
fn check_all_set_clauses(tokens: &[SqlToken<'_>], mut i: usize) -> Result<(), LoamError> {
    let mut depth = 0usize;
    while i < tokens.len() {
        match tokens[i] {
            SqlToken::Punct(b'(') => depth += 1,
            SqlToken::Punct(b')') => depth = depth.saturating_sub(1),
            _ if depth == 0 && tokens[i].is_keyword("SET") => {
                i = check_set_clause_targets(tokens, i + 1)?;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    Ok(())
}

/// Validates LHS assignment column names starting right after `SET` until the end of the `SET`
/// clause (`WHERE`, `ON`, `FROM`, `RETURNING`, `ORDER`, `LIMIT`, `;`, or EOF), returning the index
/// of the terminating token.
fn check_set_clause_targets(tokens: &[SqlToken<'_>], mut i: usize) -> Result<usize, LoamError> {
    let mut expect_target = true;
    let mut depth = 0usize;

    while i < tokens.len() {
        let tok = &tokens[i];
        let is_distinct_from =
            tok.is_keyword("FROM") && i > 0 && tokens[i - 1].is_keyword("DISTINCT");
        if depth == 0
            && (tok.is_keyword("WHERE")
                || tok.is_keyword("ON")
                || (tok.is_keyword("FROM") && !is_distinct_from)
                || tok.is_keyword("RETURNING")
                || tok.is_keyword("ORDER")
                || tok.is_keyword("LIMIT")
                || *tok == SqlToken::Punct(b';'))
        {
            break;
        }
        if expect_target {
            if *tok == SqlToken::Punct(b'(') {
                i = check_paren_column_list(tokens, i, "UPDATE SET")?;
                expect_target = false;
                continue;
            }
            if let Some(name) = tok.as_ident() {
                if let Some(col) = protected_loam_meta_col(name) {
                    return Err(LoamError::InvalidQuery(format!(
                        "cannot assign internal Loam CRDT column '{col}' in UPDATE SET"
                    )));
                }
                expect_target = false;
            }
        } else {
            match tok {
                SqlToken::Punct(b'(') => depth += 1,
                SqlToken::Punct(b')') => depth = depth.saturating_sub(1),
                SqlToken::Punct(b',') if depth == 0 => expect_target = true,
                _ => {}
            }
        }
        i += 1;
    }
    Ok(i)
}

/// Prepares a cached single SQL statement and verifies it is strictly read-only (rejecting
/// mutating, DDL, PRAGMA, ATTACH/DETACH, multi-statement, leading-semicolon, and
/// transaction-control SQL).
pub(crate) fn prepare_readonly_stmt<'c>(
    conn: &'c Connection,
    sql: &str,
) -> Result<CachedStatement<'c>, LoamError> {
    let tokens = tokenize_sql(sql);
    let leading = first_non_semicolon_token(&tokens);
    if leading.is_some_and(is_tx_control_token) {
        return Err(LoamError::ReadOnly(
            "transaction-control SQL is forbidden in read-only queries".to_string(),
        ));
    }
    if tokens_have_extra_or_leading_semicolon(&tokens) {
        return Err(LoamError::InvalidQuery(
            "multiple SQL statements or leading semicolons are not allowed in a single query call"
                .to_string(),
        ));
    }
    if leading.is_some_and(is_connection_state_token) {
        return Err(LoamError::ReadOnly(
            "PRAGMA / ATTACH / DETACH statements are forbidden in read-only queries; use SELECT ... FROM pragma_*(...) for read-only metadata"
                .to_string(),
        ));
    }
    let stmt = conn.prepare_cached(sql)?;
    if !stmt.readonly() {
        return Err(LoamError::ReadOnly(
            "mutating or non-read-only SQL is forbidden in sql_query / sql_query_one; use sql_exec"
                .to_string(),
        ));
    }
    Ok(stmt)
}

/// If `bytes[i]` starts a SQL quoted literal/identifier (`'...'`, `"..."`, `` `...` ``, `[...]`)
/// or comment (`--...\n`, `/*...*/`), returns the byte index immediately past the token.
pub(crate) fn skip_sql_literal_or_comment(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    if i >= len {
        return None;
    }
    match bytes[i] {
        b'\'' | b'"' | b'`' => {
            let quote = bytes[i];
            let mut pos = i + 1;
            while pos < len {
                if bytes[pos] == quote {
                    pos += 1;
                    if pos < len && bytes[pos] == quote {
                        pos += 1;
                        continue;
                    }
                    break;
                }
                pos += 1;
            }
            Some(pos)
        }
        b'[' => {
            let mut pos = i + 1;
            while pos < len && bytes[pos] != b']' {
                pos += 1;
            }
            Some(if pos < len { pos + 1 } else { len })
        }
        b'-' if i + 1 < len && bytes[i + 1] == b'-' => {
            let mut pos = i + 2;
            while pos < len && bytes[pos] != b'\n' {
                pos += 1;
            }
            Some(pos)
        }
        b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
            let mut pos = i + 2;
            while pos + 1 < len && !(bytes[pos] == b'*' && bytes[pos + 1] == b'/') {
                pos += 1;
            }
            Some((pos + 2).min(len))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use loam_core::FieldType;

    use super::validate_exec_sql;
    use crate::{CollectionSchema, FieldDef, LoamError};

    fn test_schemas() -> HashMap<String, CollectionSchema> {
        HashMap::from([
            (
                "items".to_owned(),
                CollectionSchema::new("items").field(FieldDef::new(
                    "title",
                    FieldType::Text,
                    false,
                )),
            ),
            (
                "drafts".to_owned(),
                CollectionSchema::new("drafts")
                    .with_replicated(false)
                    .field(FieldDef::new("body", FieldType::Text, false)),
            ),
        ])
    }

    #[test]
    fn validate_exec_sql_guards_loam_meta_clauses_tx_control_and_malformed_utf8() {
        let schemas = test_schemas();

        // Direct, tuple, ON CONFLICT, positional INSERT, IS DISTINCT FROM, and CTE-named bypasses are rejected.
        for forbidden in [
            "UPDATE items SET _loam_hlc = X'00'",
            "UPDATE items SET (_loam_flags, title) = (1, 'x')",
            "INSERT INTO items (_id, title, _loam_flags) VALUES ('a', 'x', 1)",
            "INSERT INTO items VALUES ('a', X'00', 1, 0, NULL, 'x')",
            "INSERT INTO items (_id, title) VALUES ('a', 'x') ON CONFLICT(_id) DO UPDATE SET title = 'y', _loam_deltas = NULL",
            "UPDATE items SET title = (title IS DISTINCT FROM 'a'), _loam_hlc = X'00'",
            "UPDATE items SET title = (title IS /*c*/ NOT DISTINCT FROM 'a'), _loam_flags = 1",
            "WITH replace AS (SELECT 'a' AS id) UPDATE items SET _loam_hlc = X'00'",
            "INSERT INTO _loam_authority (key, version, deleted, value) VALUES ('k', 1, 0, '1')",
            "UPDATE \"_loam_authority\" SET value = '2'",
            "DELETE FROM main._loam_authority",
            "DROP TABLE _loam_authority",
            "ALTER TABLE _loam_authority ADD COLUMN x TEXT",
            "CREATE INDEX idx_auth ON _loam_authority (version)",
        ] {
            let Err(err) = validate_exec_sql(forbidden, &schemas) else {
                panic!("expected guard rejection for `{forbidden}`");
            };
            assert!(
                matches!(err, LoamError::InvalidQuery(_)),
                "expected InvalidQuery for `{forbidden}`, got {err:?}"
            );
        }

        // Transaction control and multi-statement / leading-semicolon SQL are rejected.
        for tx_sql in ["BEGIN", "COMMIT", "ROLLBACK", "SAVEPOINT s1", "RELEASE s1"] {
            assert!(matches!(
                validate_exec_sql(tx_sql, &schemas),
                Err(LoamError::Aborted(_))
            ));
        }
        for multi_sql in [
            "; UPDATE items SET title = 'x'",
            "UPDATE items SET title = 'a'; UPDATE items SET title = 'b'",
        ] {
            assert!(matches!(
                validate_exec_sql(multi_sql, &schemas),
                Err(LoamError::InvalidQuery(_))
            ));
        }

        // Legitimate SQL referencing literals, bind params, WHERE filters, local positional INSERTs,
        // IS DISTINCT FROM on domain cols, and unclosed UTF-8 quotes (left for SQLite to error) pass without panicking.
        for allowed_by_scanner in [
            "UPDATE items SET title = '_loam_hlc' WHERE _loam_flags = 0",
            "UPDATE items SET title = :_loam_hlc WHERE _id = 'a'",
            "INSERT INTO drafts VALUES ('d1', 'local')",
            "UPDATE items SET title = CASE WHEN title IS DISTINCT FROM 'a' THEN 'b' ELSE 'c' END",
            "WITH replace AS (SELECT 'a' AS id) INSERT INTO items (_id, title) SELECT id, 'ok' FROM replace",
            "UPDATE items SET title = 'ok';",
            "UPDATE items SET \"é",
            "UPDATE items SET `é",
            "UPDATE items SET [é",
            "UPDATE items SET \"\"\"é",
        ] {
            validate_exec_sql(allowed_by_scanner, &schemas)
                .unwrap_or_else(|e| panic!("should pass scanner: `{allowed_by_scanner}`: {e:?}"));
        }
    }
}
