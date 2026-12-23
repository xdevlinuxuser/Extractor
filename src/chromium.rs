//! Chromium-family extraction: staged SQLite copies, OSCrypt key derivation,
//! decryption of saved logins / cookies / autofill, history and bookmarks.

use crate::dpapi::{os_crypt_master_keys, secret_from_blob};
use crate::fsops::{clone_stage_for_query, commit_stage, copy_file_exact, copy_tree, stage_sqlite};
use crate::paths::BrowserProfile;
use crate::report::{
    AutofillRecord, BookmarkRecord, CookieRecord, CreditCardRecord, DownloadRecord, HistoryRecord,
    LoginRecord, RunOptions, SearchTermRecord, SecretValue, SettingRecord, TargetKind, TargetReport,
    VisitRecord,
};
use rusqlite::{types::ValueRef, Connection};
use serde_json::Value;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_stage_name(prefix: &str) -> String {
    let n = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}_{}_{n}", std::process::id())
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub(crate) fn table_columns(conn: &Connection, table: &str) -> Vec<String> {
    let sql = format!("PRAGMA table_info({})", quoted(table));
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return Vec::new();
    };
    rows.flatten().collect()
}

fn open_copy(db: &Path) -> Result<Connection, String> {
    let conn = Connection::open(db)
        .map_err(|e| format!("open staged SQLite {}: {e}", db.display()))?;
    let _ = conn.execute_batch("PRAGMA busy_timeout = 5000;");
    Ok(conn)
}

/// Chromium/WebKit timestamps are microseconds since 1601-01-01 UTC.
pub fn chrome_time_to_iso(ts: i64) -> Option<String> {
    if ts <= 0 {
        return None;
    }
    let micros = ts as u128;
    let unix_secs = (micros / 1_000_000) as i64 - 11_644_473_600;
    let nanos = ((micros % 1_000_000) as u32) * 1_000;
    chrono::DateTime::from_timestamp(unix_secs, nanos)
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

/// Firefox timestamps are microseconds since the Unix epoch.
pub(crate) fn unix_micros_to_iso(ts: i64) -> Option<String> {
    if ts <= 0 {
        return None;
    }
    let nanos = ((ts % 1_000_000) as u32) * 1_000;
    chrono::DateTime::from_timestamp(ts / 1_000_000, nanos)
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

fn value_secret(v: ValueRef<'_>, keys: &[Vec<u8>]) -> SecretValue {
    match v {
        ValueRef::Null => SecretValue::ok(""),
        ValueRef::Text(t) => SecretValue::ok(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => secret_from_blob(b, keys),
        ValueRef::Integer(i) => SecretValue::ok(i.to_string()),
        ValueRef::Real(f) => SecretValue::ok(f.to_string()),
    }
}

pub(crate) fn stage_artifact(
    src: &Path,
    logical_path: &str,
    raw_dir: &Path,
    stage_root: &Path,
    work_root: &Path,
    target: &mut TargetReport,
) -> Option<PathBuf> {
    let name = unique_stage_name("sqlite");
    let stage_dir = stage_root.join(&name);
    let work_dir = work_root.join(&name);
    let (_, records) = match stage_sqlite(src, &stage_dir, logical_path) {
        Ok(v) => v,
        Err(e) => {
            target.errors.push(e);
            return None;
        }
    };
    // The pristine copies go to raw/; SQLite is queried against a scratch copy
    // so WAL/journal replay cannot change any raw/ file hash.
    if let Err(e) = clone_stage_for_query(&stage_dir, &work_dir) {
        target.errors.push(e);
    }
    if let Err(e) = commit_stage(&stage_dir, raw_dir) {
        target.errors.push(e);
    }
    let _ = std::fs::remove_dir_all(&stage_dir);
    target.artifacts.extend(records);
    let query_db = work_dir.join(logical_path);
    if query_db.is_file() {
        Some(query_db)
    } else {
        target
            .errors
            .push(format!("staged database missing after copy: {}", query_db.display()));
        let _ = std::fs::remove_dir_all(&work_dir);
        None
    }
}

pub(crate) fn cleanup_work(work_db: &Path) {
    if let Some(parent) = work_db.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}

/// Extract saved logins from a Chrome/Chromium credential table.
/// `Login Data` uses table `logins`; newer builds may expose
/// `Login Data For Account` with the same schema.
fn extract_logins_table(
    db: &Path,
    source: &str,
    table: &str,
    keys: &[Vec<u8>],
    target: &mut TargetReport,
) {
    let conn = match open_copy(db) {
        Ok(c) => c,
        Err(e) => {
            target.errors.push(format!("logins: {e}"));
            return;
        }
    };
    let cols = table_columns(&conn, table);
    if cols.is_empty() {
        target.notes.push(format!("{source}: no {table} table"));
        return;
    }
    let has = |name: &str| cols.iter().any(|c| c == name);
    if !has("origin_url") || !has("username_value") || !has("password_value") {
        target.notes.push(format!("{source}: {table} table lacks expected columns"));
        return;
    }
    let sql = format!(
        "SELECT {}, {}, {} FROM {}",
        quoted("origin_url"),
        quoted("username_value"),
        quoted("password_value"),
        quoted(table),
    );
    let Ok(mut stmt) = conn.prepare(&sql) else {
        target.notes.push(format!("{source}: cannot query {table} table"));
        return;
    };
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0).unwrap_or_default(),
            r.get::<_, String>(1).unwrap_or_default(),
            r.get::<_, Vec<u8>>(2).unwrap_or_default(),
        ))
    });
    let Ok(rows) = rows else {
        target.errors.push(format!("{source}: failed to query {table}"));
        return;
    };
    for row in rows.flatten() {
        target.logins.push(LoginRecord {
            source: source.to_string(),
            origin_url: row.0,
            username: row.1,
            password: secret_from_blob(&row.2, keys),
            username_note: None,
        });
    }
}

fn extract_cookies(db: &Path, source: &str, keys: &[Vec<u8>], target: &mut TargetReport) {
    let conn = match open_copy(db) {
        Ok(c) => c,
        Err(e) => {
            target.errors.push(format!("cookies: {e}"));
            return;
        }
    };
    let cols = table_columns(&conn, "cookies");
    if cols.is_empty() {
        target.notes.push(format!("{source}: no cookies table"));
        return;
    }
    let has = |name: &str| cols.iter().any(|c| c == name);
    let pick = |names: &[&str]| -> String {
        names
            .iter()
            .find(|n| has(n))
            .map(|n| quoted(n))
            .unwrap_or_else(|| "NULL".into())
    };
    let enc = pick(&["encrypted_value"]);
    let plain = pick(&["value"]);
    let sql = format!(
        "SELECT {enc}, {plain}, {}, {}, {}, {}, {}, {} FROM cookies",
        pick(&["host_key"]),
        pick(&["name"]),
        pick(&["path"]),
        pick(&["expires_utc"]),
        pick(&["is_secure"]),
        pick(&["is_httponly"])
    );
    let Ok(mut stmt) = conn.prepare(&sql) else {
        target.errors.push(format!("{source}: cannot query cookies table"));
        return;
    };
    let rows = stmt.query_map([], |r| {
        let enc = match r.get_ref(0)? {
            ValueRef::Blob(b) => b.to_vec(),
            ValueRef::Text(t) => t.to_vec(),
            _ => Vec::new(),
        };
        let plain = match r.get_ref(1)? {
            ValueRef::Blob(b) => b.to_vec(),
            ValueRef::Text(t) => t.to_vec(),
            _ => Vec::new(),
        };
        Ok((
            enc,
            plain,
            r.get::<_, Option<String>>(2).unwrap_or(None),
            r.get::<_, Option<String>>(3).unwrap_or(None),
            r.get::<_, Option<String>>(4).unwrap_or(None),
            r.get::<_, Option<i64>>(5).unwrap_or(None),
            r.get::<_, Option<i64>>(6).unwrap_or(None),
            r.get::<_, Option<i64>>(7).unwrap_or(None),
        ))
    });
    let Ok(rows) = rows else {
        target.errors.push(format!("{source}: failed to query cookies"));
        return;
    };
    for row in rows.flatten() {
        let value = if !row.0.is_empty() {
            secret_from_blob(&row.0, keys)
        } else if !row.1.is_empty() {
            SecretValue::ok(String::from_utf8_lossy(&row.1).into_owned())
        } else {
            SecretValue::ok(String::new())
        };
        target.cookies.push(CookieRecord {
            source: source.to_string(),
            host_key: row.2.unwrap_or_default(),
            name: row.3.unwrap_or_default(),
            value,
            path: row.4,
            expires_utc: row.5.and_then(chrome_time_to_iso),
            is_secure: row.6.map(|v| v != 0),
            is_httponly: row.7.map(|v| v != 0),
        });
    }
}

fn extract_history(db: &Path, source: &str, target: &mut TargetReport) {
    let conn = match open_copy(db) {
        Ok(c) => c,
        Err(e) => {
            target.errors.push(format!("history: {e}"));
            return;
        }
    };
    let cols = table_columns(&conn, "urls");
    if cols.is_empty() {
        target.notes.push(format!("{source}: no urls table"));
        return;
    }
    let has = |name: &str| cols.iter().any(|c| c == name);
    let sql = format!(
        "SELECT {url}, {title}, {visits}, {last} FROM urls ORDER BY {last} DESC LIMIT 200000",
        url = if has("url") { quoted("url") } else { "NULL".into() },
        title = if has("title") { quoted("title") } else { "NULL".into() },
        visits = if has("visit_count") { quoted("visit_count") } else { "0".into() },
        last = if has("last_visit_time") { quoted("last_visit_time") } else { "0".into() },
    );
    let Ok(mut stmt) = conn.prepare(&sql) else {
        target.errors.push(format!("{source}: cannot query urls table"));
        return;
    };
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, Option<String>>(0).unwrap_or(None),
            r.get::<_, Option<String>>(1).unwrap_or(None),
            r.get::<_, i64>(2).unwrap_or(0),
            r.get::<_, Option<i64>>(3).unwrap_or(None),
        ))
    });
    let Ok(rows) = rows else {
        target.errors.push(format!("{source}: failed to query history"));
        return;
    };
    for row in rows.flatten() {
        target.history.push(HistoryRecord {
            source: source.to_string(),
            url: row.0.unwrap_or_default(),
            title: row.1.unwrap_or_default(),
            visit_count: row.2,
            last_visit_utc: row.3.and_then(chrome_time_to_iso),
        });
    }

    // Individual visit timestamps (more granular than urls.last_visit_time).
    let visit_cols = table_columns(&conn, "visits");
    if visit_cols.iter().any(|c| c == "visit_time") {
        let url_expr = if table_columns(&conn, "urls").iter().any(|c| c == "url") {
            "(SELECT url FROM urls WHERE urls.id = visits.url)"
        } else {
            "NULL"
        };
        let sql = format!(
            "SELECT COALESCE({url_expr}, ''), visit_time, visit_type, from_visit \
             FROM visits ORDER BY visit_time DESC LIMIT 200000"
        );
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0).unwrap_or_default(),
                    r.get::<_, Option<i64>>(1).unwrap_or(None),
                    r.get::<_, Option<i64>>(2).unwrap_or(None),
                    r.get::<_, Option<i64>>(3).unwrap_or(None),
                ))
            }) {
                for row in rows.flatten() {
                    target.visits.push(VisitRecord {
                        source: source.to_string(),
                        url: row.0,
                        visit_utc: row.1.and_then(chrome_time_to_iso),
                        visit_type: row.2,
                        from_visit: row.3,
                    });
                }
            };
        }
    }

    let dl_cols = table_columns(&conn, "downloads");
    if !dl_cols.is_empty() {
        let has = |name: &str| dl_cols.iter().any(|c| c == name);
        let pick = |names: &[&str], fallback: &str| -> String {
            names
                .iter()
                .find(|n| has(n))
                .map(|n| quoted(n))
                .unwrap_or_else(|| fallback.into())
        };
        let sql = format!(
            "SELECT {url}, {target_path}, {total}, {received}, {start}, {end}, {state}, {mime} \
             FROM downloads ORDER BY {start} DESC LIMIT 100000",
            url = pick(&["tab_url", "referrer_url"], "NULL"),
            target_path = pick(&["target_path", "current_path"], "NULL"),
            total = pick(&["total_bytes"], "NULL"),
            received = pick(&["received_bytes"], "NULL"),
            start = pick(&["start_time"], "0"),
            end = pick(&["end_time"], "0"),
            state = pick(&["state"], "NULL"),
            mime = pick(&["mime_type"], "NULL"),
        );
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, Option<String>>(0).unwrap_or(None),
                    r.get::<_, Option<String>>(1).unwrap_or(None),
                    r.get::<_, Option<i64>>(2).unwrap_or(None),
                    r.get::<_, Option<i64>>(3).unwrap_or(None),
                    r.get::<_, Option<i64>>(4).unwrap_or(None),
                    r.get::<_, Option<i64>>(5).unwrap_or(None),
                    r.get::<_, Option<i64>>(6).unwrap_or(None),
                    r.get::<_, Option<String>>(7).unwrap_or(None),
                ))
            }) {
                for row in rows.flatten() {
                    target.downloads.push(DownloadRecord {
                        source: source.to_string(),
                        url: row.0.unwrap_or_default(),
                        target_path: row.1.unwrap_or_default(),
                        total_bytes: row.2,
                        received_bytes: row.3,
                        start_utc: row.4.and_then(|v| chrome_time_to_iso(v)),
                        end_utc: row.5.and_then(|v| chrome_time_to_iso(v)),
                        state: row.6,
                        mime_type: row.7,
                    });
                }
            };
        }
    }

    let term_cols = table_columns(&conn, "keyword_search_terms");
    if term_cols.iter().any(|c| c == "term") {
        let norm = if term_cols.iter().any(|c| c == "normalized_term") {
            quoted("normalized_term")
        } else {
            "NULL".into()
        };
        let sql = format!(
            "SELECT term, {norm} FROM keyword_search_terms LIMIT 100000"
        );
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, Option<String>>(0).unwrap_or(None),
                    r.get::<_, Option<String>>(1).unwrap_or(None),
                ))
            }) {
                for row in rows.flatten() {
                    target.search_terms.push(SearchTermRecord {
                        source: source.to_string(),
                        term: row.0.unwrap_or_default(),
                        normalized_term: row.1,
                    });
                }
            };
        }
    }
}

fn extract_autofill(db: &Path, source: &str, keys: &[Vec<u8>], target: &mut TargetReport) {
    let conn = match open_copy(db) {
        Ok(c) => c,
        Err(e) => {
            target.errors.push(format!("autofill: {e}"));
            return;
        }
    };
    let cols = table_columns(&conn, "autofill");
    if !cols.is_empty() {
        let has = |name: &str| cols.iter().any(|c| c == name);
        if has("name") && has("value") {
            let sql = format!(
                "SELECT {}, {}, {} FROM autofill",
                quoted("name"),
                quoted("value"),
                if has("count") { quoted("count") } else { "NULL".into() }
            );
            if let Ok(mut stmt) = conn.prepare(&sql) {
                let rows = stmt.query_map([], |r| {
                    let val = match r.get_ref(1)? {
                        ValueRef::Blob(b) => secret_from_blob(b, keys),
                        other => value_secret(other, keys),
                    };
                    Ok((
                        r.get::<_, Option<String>>(0).unwrap_or(None),
                        val,
                        r.get::<_, Option<i64>>(2).unwrap_or(None),
                    ))
                });
                if let Ok(rows) = rows {
                    for row in rows.flatten() {
                        target.autofill.push(AutofillRecord {
                            source: source.to_string(),
                            field: row.0.unwrap_or_default(),
                            value: row.1,
                            count: row.2,
                        });
                    }
                } else {
                    target.errors.push(format!("{source}: failed to query autofill"));
                }
            }
        }
    }

    // Profile fields (names, email, address, phone) are stored as plain text.
    let profile_cols = table_columns(&conn, "autofill_profiles");
    if !profile_cols.is_empty() {
        let fields = [
            "first_name", "middle_name", "last_name", "email", "company", "street_address",
            "dependent_locality", "city", "state", "zip_code", "sorting_code", "country_code",
        ];
        let present: Vec<&str> = fields
            .iter()
            .copied()
            .filter(|f| profile_cols.iter().any(|c| c == f))
            .collect();
        if !present.is_empty() {
            let sql = format!(
                "SELECT {} FROM autofill_profiles",
                present.iter().map(|c| quoted(c)).collect::<Vec<_>>().join(", ")
            );
            if let Ok(mut stmt) = conn.prepare(&sql) {
                let Ok(rows) = stmt.query_map([], |r| {
                    let mut out = Vec::new();
                    for (i, field) in present.iter().enumerate() {
                        if let Some(v) = r.get::<_, Option<String>>(i).unwrap_or(None) {
                            if !v.trim().is_empty() {
                                out.push((field.to_string(), SecretValue::ok(v)));
                            }
                        }
                    }
                    Ok(out)
                }) else {
                    return;
                };
                for row in rows.flatten() {
                    for (field, value) in row {
                        target.autofill.push(AutofillRecord {
                            source: source.to_string(),
                            field,
                            value,
                            count: None,
                        });
                    }
                }
            }
        }
    }

    // Newer Chromium stores profile components in separate tables.
    for (table, field) in [
        ("autofill_profile_names", "first_name"),
        ("autofill_profile_emails", "email"),
        ("autofill_profile_phones", "number"),
    ] {
        let cols = table_columns(&conn, table);
        if cols.is_empty() || !cols.iter().any(|c| c == field) {
            continue;
        }
        let sql = format!("SELECT {} FROM {}", quoted(field), quoted(table));
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, Option<String>>(0)) {
                for row in rows.flatten().flatten() {
                    if !row.trim().is_empty() {
                        target.autofill.push(AutofillRecord {
                            source: source.to_string(),
                            field: field.to_string(),
                            value: SecretValue::ok(row),
                            count: None,
                        });
                    }
                }
            };
        }
    }

    let card_cols = table_columns(&conn, "credit_cards");
    if card_cols.iter().any(|c| c == "card_number_encrypted") {
        let has = |name: &str| card_cols.iter().any(|c| c == name);
        let sql = format!(
            "SELECT {}, {}, {}, {}, {} FROM credit_cards",
            if has("name_on_card") { quoted("name_on_card") } else { "NULL".into() },
            quoted("expiration_month"),
            quoted("expiration_year"),
            quoted("card_number_encrypted"),
            if has("use_count") { quoted("use_count") } else { "NULL".into() },
        );
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map([], |r| {
                let enc = match r.get_ref(3)? {
                    ValueRef::Blob(b) => b.to_vec(),
                    ValueRef::Text(t) => t.to_vec(),
                    _ => Vec::new(),
                };
                Ok((
                    r.get::<_, Option<String>>(0).unwrap_or(None),
                    r.get::<_, Option<i64>>(1).unwrap_or(None),
                    r.get::<_, Option<i64>>(2).unwrap_or(None),
                    enc,
                ))
            }) {
                for row in rows.flatten() {
                    target.credit_cards.push(CreditCardRecord {
                        source: source.to_string(),
                        name_on_card: row.0.unwrap_or_default(),
                        expiration_month: row.1,
                        expiration_year: row.2,
                        card_number: secret_from_blob(&row.3, keys),
                    });
                }
            };
        }
    }
}

fn collect_json_settings(
    value: &Value,
    prefix: &str,
    source: &str,
    out: &mut Vec<SettingRecord>,
) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                if out.len() >= 2000 {
                    return;
                }
                match v {
                    Value::Object(_) => collect_json_settings(v, &path, source, out),
                    Value::Array(_) => {
                        let s = v.to_string();
                        if s.len() <= 500 {
                            out.push(SettingRecord {
                                source: source.to_string(),
                                key: path,
                                value: s,
                            });
                        }
                    }
                    Value::Null => {}
                    other => out.push(SettingRecord {
                        source: source.to_string(),
                        key: path,
                        value: match other {
                            Value::String(s) => s.clone(),
                            _ => other.to_string(),
                        },
                    }),
                }
            }
        }
        _ => {}
    }
}

fn extract_json_settings(file: &Path, source: &str, prefixes: &[&str], target: &mut TargetReport) {
    let Ok(text) = std::fs::read_to_string(file) else {
        return;
    };
    let Ok(json) = serde_json::from_str::<Value>(&text) else {
        target.notes.push(format!("{source}: invalid settings JSON"));
        return;
    };
    let mut all = Vec::new();
    collect_json_settings(&json, "", source, &mut all);
    for rec in all {
        if prefixes.is_empty()
            || prefixes.iter().any(|p| rec.key.starts_with(p))
        {
            target.settings.push(rec);
        }
    }
}

fn walk_bookmarks(node: &Value, folder: &str, source: &str, out: &mut Vec<BookmarkRecord>) {
    let Some(obj) = node.as_object() else { return };
    let name = obj.get("name").and_then(Value::as_str).unwrap_or("");
    let child_folder = if folder.is_empty() {
        name.to_string()
    } else {
        format!("{folder}/{name}")
    };
    match obj.get("type").and_then(Value::as_str) {
        Some("url") => {
            if let Some(url) = obj.get("url").and_then(Value::as_str) {
                out.push(BookmarkRecord {
                    source: source.to_string(),
                    folder: folder.to_string(),
                    name: name.to_string(),
                    url: url.to_string(),
                    date_added_utc: obj
                        .get("date_added")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse::<i64>().ok())
                        .and_then(chrome_time_to_iso),
                });
            }
        }
        Some("folder") => {
            if let Some(children) = obj.get("children").and_then(Value::as_array) {
                for child in children {
                    walk_bookmarks(child, &child_folder, source, out);
                }
            }
        }
        _ => {}
    }
}

fn extract_bookmarks(file: &Path, source: &str, target: &mut TargetReport) {
    let Ok(text) = std::fs::read_to_string(file) else {
        let e = std::io::Error::last_os_error();
        target.errors.push(format!("read bookmarks {}: {e}", file.display()));
        return;
    };
    let Ok(json) = serde_json::from_str::<Value>(&text) else {
        target.errors.push(format!("{source}: invalid Bookmarks JSON"));
        return;
    };
    let mut found = Vec::new();
    if let Some(roots) = json.get("roots") {
        for (root_name, node) in roots.as_object().map(|o| o.iter()).into_iter().flatten() {
            walk_bookmarks(node, root_name, source, &mut found);
        }
    }
    target.bookmarks.extend(found);
}

fn cookies_path(profile_dir: &Path) -> Option<PathBuf> {
    // Modern Chromium moved cookies into the `Network` subdirectory.
    let network = profile_dir.join("Network/Cookies");
    if network.is_file() {
        return Some(network);
    }
    let legacy = profile_dir.join("Cookies");
    if legacy.is_file() {
        return Some(legacy);
    }
    None
}

pub fn extract_browser(
    profile: &BrowserProfile,
    raw_dir: &Path,
    stage_root: &Path,
    work_root: &Path,
    opts: &RunOptions,
) -> TargetReport {
    let logical_base = format!("{}/{}", profile.app.key(), profile.profile_name);
    let mut target = TargetReport::new(
        format!("{}/{}", profile.app.key(), profile.profile_name),
        TargetKind::Chromium,
        profile.app.display().to_string(),
        Some(profile.profile_name.clone()),
        profile.profile_dir.display().to_string(),
    );

    let local_state_dst = raw_dir.join(&logical_base).join("Local State");
    if profile.local_state.is_file() {
        match copy_file_exact(
            &profile.local_state,
            &local_state_dst,
            &format!("{logical_base}/Local State"),
        ) {
            Ok(rec) => target.artifacts.push(rec),
            Err(e) => target.errors.push(e),
        }
    } else {
        target
            .notes
            .push("Local State not found; OS decryption keys unavailable".into());
    }

    let keys = if local_state_dst.is_file() {
        extract_json_settings(
            &local_state_dst,
            &format!("{logical_base}/Local State"),
            &["profile.info_cache", "os_crypt", "browser", "user_experience_metrics"],
            &mut target,
        );
        match os_crypt_master_keys(&local_state_dst, profile.app.key()) {
            Ok(k) => k,
            Err(e) => {
                target.notes.push(format!("master key unavailable: {e}"));
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    for pref_name in ["Preferences", "Secure Preferences"] {
        let src = profile.profile_dir.join(pref_name);
        if src.is_file() {
            let logical = format!("{logical_base}/{pref_name}");
            if let Ok(rec) = copy_file_exact(&src, &raw_dir.join(&logical), &logical) {
                target.artifacts.push(rec);
                extract_json_settings(
                    &raw_dir.join(&logical),
                    &logical,
                    &[
                        "profile.name",
                        "profile.account_info",
                        "account_info",
                        "homepage",
                        "browser.show_home_button",
                        "default_search_provider_data",
                        "sync",
                        "signin",
                        "extensions.settings",
                        "download",
                    ],
                    &mut target,
                );
            }
        }
    }

    let sessions = profile.profile_dir.join("Sessions");
    if sessions.is_dir() {
        let logical = format!("{logical_base}/Sessions");
        let (recs, errs) = copy_tree(&sessions, &raw_dir.join(&logical), &logical, |_| true);
        target.extend_artifacts(recs, errs);
    }

    let mut done_sources: HashSet<String> = HashSet::new();

    if opts.passwords {
        for (db_name, table) in [("Login Data", "logins"), ("Login Data For Account", "logins")] {
            if let Some(src) = Some(profile.profile_dir.join(db_name)).filter(|p| p.is_file()) {
                let logical = format!("{logical_base}/{db_name}");
                if let Some(work_db) =
                    stage_artifact(&src, &logical, raw_dir, stage_root, work_root, &mut target)
                {
                    extract_logins_table(&work_db, &logical, table, &keys, &mut target);
                    cleanup_work(&work_db);
                    done_sources.insert(logical);
                }
            }
        }
        if !profile.profile_dir.join("Login Data").is_file()
            && !profile.profile_dir.join("Login Data For Account").is_file()
        {
            target.notes.push("no Login Data database".into());
        }
    }

    if opts.cookies {
        if let Some(src) = cookies_path(&profile.profile_dir) {
            let in_network = src
                .parent()
                .and_then(|p| p.file_name())
                .map(|n| n.eq_ignore_ascii_case("Network"))
                .unwrap_or(false);
            let logical = format!(
                "{logical_base}/{}",
                if in_network { "Network/Cookies" } else { "Cookies" }
            );
            if let Some(work_db) = stage_artifact(&src, &logical, raw_dir, stage_root, work_root, &mut target) {
                extract_cookies(&work_db, &logical, &keys, &mut target);
                cleanup_work(&work_db);
                done_sources.insert(logical);
            }
        } else {
            target.notes.push("no Cookies database".into());
        }
    }

    if opts.history {
        let src = profile.profile_dir.join("History");
        if src.is_file() {
            let logical = format!("{logical_base}/History");
            if let Some(work_db) = stage_artifact(&src, &logical, raw_dir, stage_root, work_root, &mut target) {
                extract_history(&work_db, &logical, &mut target);
                cleanup_work(&work_db);
                done_sources.insert(logical);
            }
        } else {
            target.notes.push("no History database".into());
        }
    }

    if opts.autofill {
        let src = profile.profile_dir.join("Web Data");
        if src.is_file() {
            let logical = format!("{logical_base}/Web Data");
            if let Some(work_db) = stage_artifact(&src, &logical, raw_dir, stage_root, work_root, &mut target) {
                extract_autofill(&work_db, &logical, &keys, &mut target);
                cleanup_work(&work_db);
                done_sources.insert(logical);
            }
        } else {
            target.notes.push("no Web Data database".into());
        }
    }

    if opts.bookmarks {
        let src = profile.profile_dir.join("Bookmarks");
        if src.is_file() {
            let logical = format!("{logical_base}/Bookmarks");
            match copy_file_exact(&src, &raw_dir.join(&logical), &logical) {
                Ok(rec) => {
                    target.artifacts.push(rec);
                    extract_bookmarks(&raw_dir.join(&logical), &logical, &mut target);
                    done_sources.insert(logical);
                }
                Err(e) => target.errors.push(e),
            }
        } else {
            target.notes.push("no Bookmarks file".into());
        }
    }

    let _ = done_sources;
    target.finalize_status();
    target
}
