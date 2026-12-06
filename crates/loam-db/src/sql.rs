use std::cell::Cell;
use std::collections::HashMap;

use rusqlite::{Connection, Statement};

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
    let tokens = tokenize_sql_for_write_guard(sql);
    if tokens
        .iter()
        .find(|t| **t != SqlToken::Punct(b';'))
        .is_some_and(is_tx_control_token)
    {
        return Err(LoamError::Aborted(
            "raw transaction/savepoint SQL is forbidden in sql_exec; use LoamDb::tx or LoamTx::savepoint"
                .to_string(),
        ));
    }
    if tokens_have_extra_or_leading_semicolon(&tokens) {
        return Err(LoamError::InvalidQuery(
            "multiple SQL statements or leading semicolons are not allowed in sql_exec".to_string(),
        ));
    }
    validate_no_protected_loam_write_targets(&tokens, schemas)?;
    Ok(())
}

fn is_tx_control_token(tok: &SqlToken) -> bool {
    tok.is_keyword("BEGIN")
        || tok.is_keyword("COMMIT")
        || tok.is_keyword("END")
        || tok.is_keyword("ROLLBACK")
        || tok.is_keyword("SAVEPOINT")
        || tok.is_keyword("RELEASE")
}

fn tokens_have_extra_or_leading_semicolon(tokens: &[SqlToken]) -> bool {
    if let Some(first_semi) = tokens.iter().position(|t| *t == SqlToken::Punct(b';')) {
        return first_semi == 0 || first_semi + 1 < tokens.len();
    }
    false
}

#[derive(Debug, PartialEq, Eq)]
enum SqlToken {
    /// Unquoted keyword or identifier (stored in original case) or unquoted text of a quoted ident.
    Ident { text: String, quoted: bool },
    /// Single punctuation character (`(`, `)`, `,`, `=`, `.`, `;`).
    Punct(u8),
    /// String literal, numeric literal, bind parameter (`:p`, `@p`, `$p`, `?`), or other operator.
    Other,
}

impl SqlToken {
    fn is_keyword(&self, kw: &str) -> bool {
        matches!(self, Self::Ident { text, quoted: false } if text.eq_ignore_ascii_case(kw))
    }

    fn as_ident(&self) -> Option<&str> {
        match self {
            Self::Ident { text, .. } => Some(text.as_str()),
            _ => None,
        }
    }
}

fn protected_loam_meta_col(ident: &str) -> Option<&'static str> {
    const PROTECTED: &[&str] = &[
        crate::schema::LOAM_HLC_COLUMN,
        crate::schema::LOAM_PEER_COLUMN,
        crate::schema::LOAM_FLAGS_COLUMN,
        crate::schema::LOAM_DELTAS_COLUMN,
    ];
    PROTECTED
        .iter()
        .copied()
        .find(|p| ident.eq_ignore_ascii_case(p))
}

fn unquote_sql_ident(raw: &str) -> String {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 {
        return raw.to_string();
    }
    match bytes[0] {
        b'[' => raw[1..raw.len().saturating_sub(1)].to_string(),
        q @ (b'"' | b'`') => {
            let inner = &raw[1..raw.len().saturating_sub(1)];
            let doubled = [q, q];
            let single = [q];
            inner.replace(
                std::str::from_utf8(&doubled).unwrap_or("\""),
                std::str::from_utf8(&single).unwrap_or("\""),
            )
        }
        _ => raw.to_string(),
    }
}

fn tokenize_sql_for_write_guard(sql: &str) -> Vec<SqlToken> {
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
        // Single-quoted string literals and hex blobs X'...' are non-identifier values.
        if bytes[i] == b'\'' {
            i = skip_sql_literal_or_comment(bytes, i).unwrap_or(len);
            tokens.push(SqlToken::Other);
            continue;
        }
        if matches!(bytes[i], b'x' | b'X') && i + 1 < len && bytes[i + 1] == b'\'' {
            i = skip_sql_literal_or_comment(bytes, i + 1).unwrap_or(len);
            tokens.push(SqlToken::Other);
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
        // Unquoted keywords / identifiers.
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(SqlToken::Ident {
                text: sql[start..i].to_string(),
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

/// Validates that `sql` does not assign Loam's four inline CRDT metadata columns (`_loam_hlc`,
/// `_loam_peer`, `_loam_flags`, `_loam_deltas`) in `UPDATE SET`, `INSERT`/`REPLACE` column lists,
/// `ON CONFLICT ... DO UPDATE SET` (including chained upserts), or positional
/// `INSERT`/`REPLACE ... VALUES (...)` against replicated **Present Table**s, while allowing
/// positional `INSERT`/`REPLACE` on `replicated = false` tables and read-only references in
/// `WHERE` predicates and bind parameters.
fn validate_no_protected_loam_write_targets(
    tokens: &[SqlToken],
    schemas: &HashMap<String, CollectionSchema>,
) -> Result<(), LoamError> {
    let mut i = 0;

    // Skip optional leading `WITH [RECURSIVE] cte AS (...) [, ...]` preamble.
    if tokens.first().is_some_and(|t| t.is_keyword("WITH")) {
        let mut depth = 0usize;
        i += 1;
        while i < tokens.len() {
            match tokens[i] {
                SqlToken::Punct(b'(') => depth += 1,
                SqlToken::Punct(b')') => depth = depth.saturating_sub(1),
                _ if depth == 0
                    && (tokens[i].is_keyword("INSERT")
                        || tokens[i].is_keyword("REPLACE")
                        || tokens[i].is_keyword("UPDATE")
                        || tokens[i].is_keyword("DELETE")) =>
                {
                    break;
                }
                _ => {}
            }
            i += 1;
        }
    }

    let Some(verb) = tokens.get(i) else {
        return Ok(());
    };

    if verb.is_keyword("INSERT") || verb.is_keyword("REPLACE") {
        // Advance past `INSERT [OR <action>] INTO` or `REPLACE INTO`.
        i += 1;
        if tokens.get(i).is_some_and(|t| t.is_keyword("OR")) {
            i += 2;
        }
        if tokens.get(i).is_some_and(|t| t.is_keyword("INTO")) {
            i += 1;
        }
        // Extract target `[schema.]table` and skip optional `AS alias`.
        let mut target_table: Option<&str> = None;
        if let Some(first_ident) = tokens.get(i).and_then(SqlToken::as_ident) {
            target_table = Some(first_ident);
            i += 1;
            if tokens.get(i) == Some(&SqlToken::Punct(b'.')) {
                target_table = tokens.get(i + 1).and_then(SqlToken::as_ident);
                i += 2;
            }
        }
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
        check_all_set_clauses(tokens, i + 1)?;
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
    tokens: &[SqlToken],
    open_idx: usize,
    context: &str,
) -> Result<usize, LoamError> {
    let mut i = open_idx + 1;
    let mut depth = 1usize;
    while i < tokens.len() && depth > 0 {
        match &tokens[i] {
            SqlToken::Punct(b'(') => depth += 1,
            SqlToken::Punct(b')') => depth -= 1,
            SqlToken::Ident { text, .. } if depth == 1 => {
                if let Some(col) = protected_loam_meta_col(text) {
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
fn check_all_set_clauses(tokens: &[SqlToken], mut i: usize) -> Result<(), LoamError> {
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
fn check_set_clause_targets(tokens: &[SqlToken], mut i: usize) -> Result<usize, LoamError> {
    let mut expect_target = true;
    let mut depth = 0usize;

    while i < tokens.len() {
        let tok = &tokens[i];
        if depth == 0
            && (tok.is_keyword("WHERE")
                || tok.is_keyword("ON")
                || tok.is_keyword("FROM")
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

/// Prepares a single SQL statement and verifies it is strictly read-only (rejecting mutating,
/// DDL, PRAGMA, ATTACH/DETACH, multi-statement, leading-semicolon, and transaction-control SQL).
pub(crate) fn prepare_readonly_stmt<'c>(
    conn: &'c Connection,
    sql: &str,
) -> Result<Statement<'c>, LoamError> {
    if is_transaction_control_sql(sql) {
        return Err(LoamError::ReadOnly(
            "transaction-control SQL is forbidden in read-only queries".to_string(),
        ));
    }
    if has_extra_or_leading_semicolon(sql) {
        return Err(LoamError::InvalidQuery(
            "multiple SQL statements or leading semicolons are not allowed in a single query call"
                .to_string(),
        ));
    }
    if is_connection_state_sql(sql) {
        return Err(LoamError::ReadOnly(
            "PRAGMA / ATTACH / DETACH statements are forbidden in read-only queries; use SELECT ... FROM pragma_*(...) for read-only metadata"
                .to_string(),
        ));
    }
    let stmt = conn.prepare(sql)?;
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

/// Returns `true` if `sql` contains any non-whitespace/non-comment token after a `;` (catching
/// both multi-statement strings like `"SELECT 1; DELETE ..."` and leading-semicolon strings like
/// `"; SELECT 1"`), while allowing a single trailing `;` and ignoring semicolons inside literals,
/// quoted identifiers, and comments.
pub(crate) fn has_extra_or_leading_semicolon(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut seen_semicolon = false;

    while i < len {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => {
                i += 1;
            }
            b'-' if i + 1 < len && bytes[i + 1] == b'-' => {
                i = skip_sql_literal_or_comment(bytes, i).unwrap_or(len);
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                i = skip_sql_literal_or_comment(bytes, i).unwrap_or(len);
            }
            b';' => {
                seen_semicolon = true;
                i += 1;
            }
            _ => {
                if seen_semicolon {
                    return true;
                }
                i = skip_sql_literal_or_comment(bytes, i).unwrap_or(i + 1);
            }
        }
    }
    false
}

fn leading_sql_keyword(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' | b';' => {
                i += 1;
            }
            b'-' if i + 1 < len && bytes[i + 1] == b'-' => {
                i = skip_sql_literal_or_comment(bytes, i).unwrap_or(len);
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                i = skip_sql_literal_or_comment(bytes, i).unwrap_or(len);
            }
            _ => break,
        }
    }
    sql[i..]
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Returns `true` if `sql` starts with a SQLite transaction or savepoint control keyword
/// (`BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`, `RELEASE`), ignoring leading whitespace,
/// semicolons, and SQL comments.
pub(crate) fn is_transaction_control_sql(sql: &str) -> bool {
    matches!(
        leading_sql_keyword(sql).as_str(),
        "BEGIN" | "COMMIT" | "END" | "ROLLBACK" | "SAVEPOINT" | "RELEASE"
    )
}

fn is_connection_state_sql(sql: &str) -> bool {
    matches!(
        leading_sql_keyword(sql).as_str(),
        "PRAGMA" | "ATTACH" | "DETACH"
    )
}
