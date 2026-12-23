//! Firefox / Thunderbird (Gecko) extraction: NSS key4.db/key3.db master key
//! recovery, `logins.json` decryption, plaintext SQLite cookies/history/downloads,
//! form history, permissions, extensions, preferences and session backups.

use base64::Engine;
use crate::chromium::{cleanup_work, stage_artifact, table_columns, unix_micros_to_iso};
use crate::fsops::{copy_file_exact, copy_tree};
use crate::nss::{load_nss_key, NssKey};
use crate::paths::FirefoxProfile;
use crate::report::{
    AutofillRecord, BookmarkRecord, CookieRecord, DownloadRecord, HistoryRecord, LoginRecord,
    RunOptions, SecretValue, SettingRecord, TargetKind, TargetReport, VisitRecord,
};
use rusqlite::Connection;
use serde_json::Value;
use std::path::{Path, PathBuf};

fn open_copy(db: &Path) -> Result<Connection, String> {
    Connection::open(db).map_err(|e| format!("open staged Gecko SQLite {}: {e}", db.display()))
}

fn copy_raw_file(src: &Path, logical_base: &str, raw_dir: &Path, target: &mut TargetReport) {
    let Some(name) = src.file_name().map(|s| s.to_string_lossy().into_owned()) else {
        return;
    };
    let logical = format!("{logical_base}/{name}");
    match copy_file_exact(src, &raw_dir.join(&logical), &logical) {
        Ok(rec) => target.artifacts.push(rec),
        Err(e) => target.errors.push(e),
    }
}

fn copy_raw_tree(src: &Path, logical_base: &str, raw_dir: &Path, name: &str, target: &mut TargetReport) {
    let logical = format!("{logical_base}/{name}");
    let (recs, errs) = copy_tree(src, &raw_dir.join(&logical), &logical, |_| true);
    target.extend_artifacts(recs, errs);
}

/// Acquire the NSS master key from a staged copy of key4.db (never the live DB).
fn acquire_nss_key(
    profile_dir: &Path,
    logical_base: &str,
    raw_dir: &Path,
    stage_root: &Path,
    work_root: &Path,
    target: &mut TargetReport,
) -> Option<NssKey> {
    let key3 = profile_dir.join("key3.db");
    let work_key4 = profile_dir.join("key4.db").is_file().then(|| {
        let src = profile_dir.join("key4.db");
        let logical = format!("{logical_base}/key4.db");
        stage_artifact(&src, &logical, raw_dir, stage_root, work_root, target)
    }).flatten();

    let result = load_nss_key(work_key4.as_deref(), key3.is_file().then_some(key3.as_path()));
    if let Some(p) = &work_key4 {
        cleanup_work(p);
    }
    match result {
        Ok(key) => {
            target.notes.push(format!(
                "NSS master key recovered from {} ({})",
                key.source, key.algorithm
            ));
            if key3.is_file() {
                copy_raw_file(&key3, logical_base, raw_dir, target);
            }
            Some(key)
        }
        Err(e) => {
            target.notes.push(format!("NSS key unavailable: {e}"));
            if key3.is_file() {
                copy_raw_file(&key3, logical_base, raw_dir, target);
            }
            None
        }
    }
}

fn extract_logins_json(
    file: &Path,
    source: &str,
    nss: Option<&NssKey>,
    target: &mut TargetReport,
) {
    let Ok(text) = std::fs::read_to_string(file) else {
        let e = std::io::Error::last_os_error();
        target.errors.push(format!("read logins.json {}: {e}", file.display()));
        return;
    };
    let Ok(json) = serde_json::from_str::<Value>(&text) else {
        target.errors.push(format!("{source}: invalid logins.json"));
        return;
    };
    let Some(logins) = json.get("logins").and_then(Value::as_array) else {
        target.notes.push(format!("{source}: no logins array"));
        return;
    };
    let lock_note = "NSS master password required or key4.db unavailable; raw key4.db and logins.json were copied";

    for entry in logins {
        let hostname = entry
            .get("hostname")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let username_b64 = entry
            .get("encryptedUsername")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let password_b64 = entry
            .get("encryptedPassword")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();

        let (username, username_note) = match nss.and_then(|k| k.decrypt_value(&username_b64).ok()) {
            Some(u) => (u, None),
            None => (
                "[NSS-locked]".into(),
                Some(format!("NSS-encrypted username (base64): {username_b64}")),
            ),
        };
        let password = match nss.and_then(|k| k.decrypt_value(&password_b64).ok()) {
            Some(p) => SecretValue::ok(p),
            None => SecretValue::nss_locked(lock_note, Some(password_b64)),
        };
        target.logins.push(LoginRecord {
            source: source.to_string(),
            origin_url: hostname,
            username,
            username_note,
            password,
        });
    }
}

fn extract_signons_sqlite(
    db: &Path,
    source: &str,
    nss: Option<&NssKey>,
    target: &mut TargetReport,
) {
    let conn = match open_copy(db) {
        Ok(c) => c,
        Err(e) => {
            target.errors.push(format!("signons: {e}"));
            return;
        }
    };
    let cols = table_columns(&conn, "signons");
    if cols.is_empty()
        || !cols.iter().any(|c| c == "hostname")
        || !cols.iter().any(|c| c == "encryptedUsername")
        || !cols.iter().any(|c| c == "encryptedPassword")
    {
        target.notes.push(format!("{source}: signons table unavailable"));
        return;
    }
    let Ok(mut stmt) = conn.prepare(
        "SELECT hostname, encryptedUsername, encryptedPassword FROM signons",
    ) else {
        target.notes.push(format!("{source}: cannot query signons table"));
        return;
    };
    let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0).unwrap_or_default(),
            r.get::<_, Vec<u8>>(1).unwrap_or_default(),
            r.get::<_, Vec<u8>>(2).unwrap_or_default(),
        ))
    }) else {
        target.errors.push(format!("{source}: failed to query signons"));
        return;
    };
    for row in rows.flatten() {
        let hostname = row.0;
        let username_b64 = base64::engine::general_purpose::STANDARD.encode(&row.1);
        let password_b64 = base64::engine::general_purpose::STANDARD.encode(&row.2);
        let username = nss
            .and_then(|k| k.decrypt_value(&username_b64).ok())
            .unwrap_or_else(|| "[NSS-locked]".to_string());
        let password = match nss.and_then(|k| k.decrypt_value(&password_b64).ok()) {
            Some(p) => SecretValue::ok(p),
            None => SecretValue::nss_locked(
                "NSS master password required or key4.db unavailable; raw key4.db and signons.sqlite were copied",
                Some(password_b64),
            ),
        };
        target.logins.push(LoginRecord {
            source: source.to_string(),
            origin_url: hostname,
            username,
            username_note: None,
            password,
        });
    }
}

fn extract_cookies(db: &Path, source: &str, target: &mut TargetReport) {
    let conn = match open_copy(db) {
        Ok(c) => c,
        Err(e) => {
            target.errors.push(format!("firefox cookies: {e}"));
            return;
        }
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT host, name, value, path, expiry, isSecure, isHttpOnly FROM moz_cookies",
    ) else {
        target.notes.push(format!("{source}: moz_cookies table unavailable"));
        return;
    };
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0).unwrap_or_default(),
            r.get::<_, String>(1).unwrap_or_default(),
            r.get::<_, String>(2).unwrap_or_default(),
            r.get::<_, Option<String>>(3).unwrap_or(None),
            r.get::<_, Option<i64>>(4).unwrap_or(None),
            r.get::<_, Option<i64>>(5).unwrap_or(None),
            r.get::<_, Option<i64>>(6).unwrap_or(None),
        ))
    });
    let Ok(rows) = rows else {
        target.errors.push(format!("{source}: failed to query moz_cookies"));
        return;
    };
    for row in rows.flatten() {
        let expires = row.4.and_then(|secs| {
            chrono::DateTime::from_timestamp(secs, 0)
                .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        });
        target.cookies.push(CookieRecord {
            source: source.to_string(),
            host_key: row.0,
            name: row.1,
            value: SecretValue::ok(row.2),
            path: row.3,
            expires_utc: expires,
            is_secure: row.5.map(|v| v != 0),
            is_httponly: row.6.map(|v| v != 0),
        });
    }
}

fn extract_places(db: &Path, source: &str, opts: &RunOptions, target: &mut TargetReport) {
    let conn = match open_copy(db) {
        Ok(c) => c,
        Err(e) => {
            target.errors.push(format!("firefox places: {e}"));
            return;
        }
    };
    if opts.history {
        match conn.prepare(
            "SELECT url, title, visit_count, last_visit_date FROM moz_places ORDER BY last_visit_date DESC LIMIT 200000",
        ) {
            Ok(mut stmt) => {
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, Option<String>>(0).unwrap_or(None),
                        r.get::<_, Option<String>>(1).unwrap_or(None),
                        r.get::<_, i64>(2).unwrap_or(0),
                        r.get::<_, Option<i64>>(3).unwrap_or(None),
                    ))
                });
                if let Ok(rows) = rows {
                    for row in rows.flatten() {
                        target.history.push(HistoryRecord {
                            source: source.to_string(),
                            url: row.0.unwrap_or_default(),
                            title: row.1.unwrap_or_default(),
                            visit_count: row.2,
                            last_visit_utc: row.3.and_then(unix_micros_to_iso),
                        });
                    }
                } else {
                    target.errors.push(format!("{source}: failed to query moz_places"));
                }
            }
            Err(_) => target
                .notes
                .push(format!("{source}: moz_places table unavailable")),
        }

        if let Ok(mut stmt) = conn.prepare(
            "SELECT p.url, v.visit_date, v.visit_type, v.from_visit \
             FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id \
             ORDER BY v.visit_date DESC LIMIT 200000",
        ) {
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
                        visit_utc: row.1.and_then(unix_micros_to_iso),
                        visit_type: row.2,
                        from_visit: row.3,
                    });
                }
            }
        }

        // Firefox stores downloads as `downloads` annotations on moz_places.
        if let Ok(mut stmt) = conn.prepare(
            "SELECT p.url, a.content FROM moz_annos a \
             JOIN moz_places p ON p.id = a.place_id \
             WHERE a.property = 'downloads'",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0).unwrap_or_default(),
                    r.get::<_, Option<String>>(1).unwrap_or(None),
                ))
            }) {
                for row in rows.flatten() {
                    let Some(content) = row.1 else { continue };
                    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&content) else {
                        continue;
                    };
                    for item in items {
                        let target_path = item
                            .get("target")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string();
                        let end = item
                            .get("endTime")
                            .and_then(Value::as_i64)
                            .and_then(unix_micros_to_iso);
                        target.downloads.push(DownloadRecord {
                            source: source.to_string(),
                            url: row.0.clone(),
                            target_path,
                            total_bytes: item.get("fileSize").and_then(Value::as_i64),
                            received_bytes: None,
                            start_utc: item
                                .get("startTime")
                                .and_then(Value::as_i64)
                                .and_then(unix_micros_to_iso),
                            end_utc: end,
                            state: item.get("state").and_then(Value::as_i64),
                            mime_type: item.get("mimeType").and_then(Value::as_str).map(String::from),
                        });
                    }
                }
            }
        }
    }

    if opts.bookmarks {
        let sql = "SELECT COALESCE(parent.title, ''), COALESCE(b.title, ''), p.url, b.dateAdded \
                   FROM moz_bookmarks b \
                   JOIN moz_places p ON p.id = b.fk \
                   LEFT JOIN moz_bookmarks parent ON parent.id = b.parent \
                   WHERE b.type = 1";
        if let Ok(mut stmt) = conn.prepare(sql) {
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0).unwrap_or_default(),
                    r.get::<_, String>(1).unwrap_or_default(),
                    r.get::<_, String>(2).unwrap_or_default(),
                    r.get::<_, Option<i64>>(3).unwrap_or(None),
                ))
            });
            if let Ok(rows) = rows {
                for row in rows.flatten() {
                    target.bookmarks.push(BookmarkRecord {
                        source: source.to_string(),
                        folder: row.0,
                        name: row.1,
                        url: row.2,
                        date_added_utc: row.3.and_then(unix_micros_to_iso),
                    });
                }
            }
        } else {
            target.notes.push(format!("{source}: moz_bookmarks query unavailable"));
        }
    }
}

fn extract_form_history(db: &Path, source: &str, target: &mut TargetReport) {
    let conn = match open_copy(db) {
        Ok(c) => c,
        Err(e) => {
            target.errors.push(format!("form history: {e}"));
            return;
        }
    };
    let Ok(mut stmt) = conn.prepare("SELECT fieldname, value, timesUsed FROM moz_formhistory") else {
        return;
    };
    if let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0).unwrap_or_default(),
            r.get::<_, String>(1).unwrap_or_default(),
            r.get::<_, Option<i64>>(2).unwrap_or(None),
        ))
    }) {
        for row in rows.flatten() {
            target.autofill.push(AutofillRecord {
                source: source.to_string(),
                field: row.0,
                value: SecretValue::ok(row.1),
                count: row.2,
            });
        }
    };
}

fn extract_permissions(db: &Path, source: &str, target: &mut TargetReport) {
    let conn = match open_copy(db) {
        Ok(c) => c,
        Err(e) => {
            target.errors.push(format!("permissions: {e}"));
            return;
        }
    };
    let Ok(mut stmt) = conn.prepare("SELECT origin, type, permission FROM moz_perms") else {
        return;
    };
    if let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0).unwrap_or_default(),
            r.get::<_, String>(1).unwrap_or_default(),
            r.get::<_, i64>(2).unwrap_or(0),
        ))
    }) {
        for row in rows.flatten() {
            target.settings.push(SettingRecord {
                source: source.to_string(),
                key: format!("permission:{}", row.1),
                value: format!("{} (permission={})", row.0, row.2),
            });
        }
    };
}

fn extract_extensions(file: &Path, source: &str, target: &mut TargetReport) {
    let Ok(text) = std::fs::read_to_string(file) else {
        return;
    };
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&text) else {
        return;
    };
    let Some(Value::Array(addons)) = root.get("addons") else {
        return;
    };
    for addon in addons {
        let id = addon.get("id").and_then(Value::as_str).unwrap_or("unknown");
        let name = addon
            .get("defaultLocale")
            .and_then(|v| v.get("name"))
            .and_then(Value::as_str)
            .unwrap_or(id);
        let version = addon.get("version").and_then(Value::as_str).unwrap_or("");
        let active = addon.get("active").and_then(Value::as_bool).unwrap_or(false);
        target.settings.push(SettingRecord {
            source: source.to_string(),
            key: format!("extension:{id}"),
            value: format!("{name} {version} (active={active})"),
        });
    }
}

fn extract_prefs(file: &Path, source: &str, target: &mut TargetReport) {
    let Ok(text) = std::fs::read_to_string(file) else {
        return;
    };
    for line in text.lines().take(10_000) {
        let Some(rest) = line.strip_prefix("user_pref(") else { continue };
        let Some((key, val)) = rest.rsplit_once(')') else { continue };
        let key = key.trim().trim_matches('"').to_string();
        let val = val.trim().trim_end_matches(',').trim().to_string();
        target.settings.push(SettingRecord {
            source: source.to_string(),
            key,
            value: val,
        });
    }
}

pub fn extract_gecko_profile(
    profile: &FirefoxProfile,
    raw_dir: &Path,
    stage_root: &Path,
    work_root: &Path,
    opts: &RunOptions,
    app_label: &str,
    kind: TargetKind,
) -> TargetReport {
    let name = &profile.profile_name;
    let logical_base = match kind {
        TargetKind::Thunderbird => format!("thunderbird/{name}"),
        _ => format!("firefox/{name}"),
    };
    let id = match kind {
        TargetKind::Thunderbird => format!("thunderbird/{name}"),
        _ => format!("firefox/{name}"),
    };
    let mut target = TargetReport::new(id, kind, app_label, Some(name.clone()), profile.profile_dir.display().to_string());

    let nss = if opts.passwords {
        let key = acquire_nss_key(&profile.profile_dir, &logical_base, raw_dir, stage_root, work_root, &mut target);
        for extra in ["logins.json", "logins-backup.json", "cert9.db", "cert8.db", "pk11.txt"] {
            let src = profile.profile_dir.join(extra);
            if src.is_file() {
                copy_raw_file(&src, &logical_base, raw_dir, &mut target);
            }
        }
        let logins = profile.profile_dir.join("logins.json");
        let logical = format!("{logical_base}/logins.json");
        if logins.is_file() {
            extract_logins_json(&raw_dir.join(&logical), &logical, key.as_ref(), &mut target);
        } else {
            target.notes.push("no logins.json".into());
            // Legacy profiles store logins in a SQLite signons.sqlite (3DES/NSS).
            let signons = profile.profile_dir.join("signons.sqlite");
            if signons.is_file() {
                let signons_logical = format!("{logical_base}/signons.sqlite");
                copy_raw_file(&signons, &logical_base, raw_dir, &mut target);
                if let Some(work_db) =
                    stage_artifact(&signons, &signons_logical, raw_dir, stage_root, work_root, &mut target)
                {
                    extract_signons_sqlite(&work_db, &signons_logical, key.as_ref(), &mut target);
                    cleanup_work(&work_db);
                }
            }
        }
        key
    } else {
        None
    };

    // Copy session / recovery state verbatim regardless of artifact flags.
    for dir in ["sessionstore-backups", "sessions"] {
        let src = profile.profile_dir.join(dir);
        if src.is_dir() {
            copy_raw_tree(&src, &logical_base, raw_dir, dir, &mut target);
        }
    }
    let session = profile.profile_dir.join("sessionstore.jsonlz4");
    if session.is_file() {
        copy_raw_file(&session, &logical_base, raw_dir, &mut target);
    }

    if opts.cookies {
        let src = profile.profile_dir.join("cookies.sqlite");
        if src.is_file() {
            let logical = format!("{logical_base}/cookies.sqlite");
            if let Some(work_db) = stage_artifact(&src, &logical, raw_dir, stage_root, work_root, &mut target) {
                extract_cookies(&work_db, &logical, &mut target);
                cleanup_work(&work_db);
            }
        } else {
            target.notes.push("no cookies.sqlite".into());
        }
    }

    if opts.history || opts.bookmarks {
        let src: PathBuf = profile.profile_dir.join("places.sqlite");
        if src.is_file() {
            let logical = format!("{logical_base}/places.sqlite");
            if let Some(work_db) = stage_artifact(&src, &logical, raw_dir, stage_root, work_root, &mut target) {
                extract_places(&work_db, &logical, opts, &mut target);
                cleanup_work(&work_db);
            }
        } else {
            target.notes.push("no places.sqlite".into());
        }
    }

    if opts.autofill {
        let src = profile.profile_dir.join("formhistory.sqlite");
        if src.is_file() {
            let logical = format!("{logical_base}/formhistory.sqlite");
            if let Some(work_db) = stage_artifact(&src, &logical, raw_dir, stage_root, work_root, &mut target) {
                extract_form_history(&work_db, &logical, &mut target);
                cleanup_work(&work_db);
            }
        }
    }

    // Auxiliary metadata: permissions, extensions, user preferences.
    let perms = profile.profile_dir.join("permissions.sqlite");
    if perms.is_file() {
        let logical = format!("{logical_base}/permissions.sqlite");
        if let Some(work_db) = stage_artifact(&perms, &logical, raw_dir, stage_root, work_root, &mut target) {
            extract_permissions(&work_db, &logical, &mut target);
            cleanup_work(&work_db);
        }
    }
    let ext = profile.profile_dir.join("extensions.json");
    if ext.is_file() {
        let logical = format!("{logical_base}/extensions.json");
        copy_raw_file(&ext, &logical_base, raw_dir, &mut target);
        extract_extensions(&raw_dir.join(&logical), &logical, &mut target);
    }
    let prefs = profile.profile_dir.join("prefs.js");
    if prefs.is_file() {
        copy_raw_file(&prefs, &logical_base, raw_dir, &mut target);
        let logical = format!("{logical_base}/prefs.js");
        extract_prefs(&raw_dir.join(&logical), &logical, &mut target);
    }
    let _ = nss;

    target.finalize_status();
    target
}

pub fn extract_firefox(
    profile: &FirefoxProfile,
    raw_dir: &Path,
    stage_root: &Path,
    work_root: &Path,
    opts: &RunOptions,
) -> TargetReport {
    extract_gecko_profile(profile, raw_dir, stage_root, work_root, opts, "Firefox", TargetKind::Firefox)
}
