use std::cell::Cell;

use rusqlite::{Connection, Statement};

use crate::error::LoamError;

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
/// multi-statement / leading-semicolon strings (e.g. `"; UPDATE ..."`), and direct writes
/// referencing Loam's internal inline CRDT columns (`_loam_hlc`, `_loam_peer`, `_loam_flags`,
/// `_loam_deltas`).
pub(crate) fn validate_exec_sql(sql: &str) -> Result<(), LoamError> {
    if is_transaction_control_sql(sql) {
        return Err(LoamError::Aborted(
            "raw transaction/savepoint SQL is forbidden in sql_exec; use LoamDb::tx or LoamTx::savepoint"
                .to_string(),
        ));
    }
    if has_extra_or_leading_semicolon(sql) {
        return Err(LoamError::InvalidQuery(
            "multiple SQL statements or leading semicolons are not allowed in sql_exec".to_string(),
        ));
    }
    if let Some(col) = find_protected_loam_meta_ident(sql) {
        return Err(LoamError::InvalidQuery(format!(
            "cannot reference internal Loam CRDT column '{col}' in sql_exec"
        )));
    }
    Ok(())
}

/// Scans `sql` outside single-quoted string literals and comments for any identifier matching
/// Loam's four inline CRDT metadata columns (`_loam_hlc`, `_loam_peer`, `_loam_flags`,
/// `_loam_deltas`).
fn find_protected_loam_meta_ident(sql: &str) -> Option<&'static str> {
    const PROTECTED: &[&str] = &[
        crate::schema::LOAM_HLC_COLUMN,
        crate::schema::LOAM_PEER_COLUMN,
        crate::schema::LOAM_FLAGS_COLUMN,
        crate::schema::LOAM_DELTAS_COLUMN,
    ];
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        // Skip single-quoted string literals and SQL comments.
        if (bytes[i] == b'\''
            || (bytes[i] == b'-' && i + 1 < len && bytes[i + 1] == b'-')
            || (bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*'))
            && let Some(next) = skip_sql_literal_or_comment(bytes, i)
        {
            i = next;
            continue;
        }
        // Quoted SQL identifiers: "...", `...`, [...].
        if matches!(bytes[i], b'"' | b'`' | b'[') {
            let close = if bytes[i] == b'[' { b']' } else { bytes[i] };
            let start = i + 1;
            let mut pos = start;
            let mut ident = String::new();
            while pos < len {
                if bytes[pos] == close {
                    pos += 1;
                    if close != b']' && pos < len && bytes[pos] == close {
                        ident.push(close as char);
                        pos += 1;
                        continue;
                    }
                    break;
                }
                ident.push(bytes[pos] as char);
                pos += 1;
            }
            if let Some(&matched) = PROTECTED.iter().find(|p| ident.eq_ignore_ascii_case(p)) {
                return Some(matched);
            }
            i = pos;
            continue;
        }
        // Unquoted SQL identifiers.
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &sql[start..i];
            if let Some(&matched) = PROTECTED.iter().find(|p| ident.eq_ignore_ascii_case(p)) {
                return Some(matched);
            }
            continue;
        }
        i += 1;
    }
    None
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
