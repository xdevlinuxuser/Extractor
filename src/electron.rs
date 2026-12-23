//! Generic Electron application extraction: verbatim copies of Chromium-style
//! profile directories, settings extraction, and token carving from leveldb.

use crate::discord::scan_file;
use crate::dpapi::os_crypt_master_keys;
use crate::fsops::copy_tree;
use crate::paths::ElectronInstall;
use crate::report::{RunOptions, SettingRecord, TargetKind, TargetReport};
use std::collections::HashSet;
use std::path::Path;
use serde_json::Value;

fn copy_subtree(
    root: &Path,
    logical_base: &str,
    sub: &str,
    raw_dir: &Path,
    target: &mut TargetReport,
) {
    let src = root.join(sub);
    if !src.exists() {
        return;
    }
    let rel = format!("{logical_base}/{sub}");
    if src.is_dir() {
        let (recs, errs) = copy_tree(&src, &raw_dir.join(&rel), &rel, |_| true);
        target.extend_artifacts(recs, errs);
    } else if src.is_file() {
        let _ = crate::fsops::copy_file_exact(&src, &raw_dir.join(&rel), &rel)
            .map(|rec| target.artifacts.push(rec));
    }
}

fn json_settings(
    file: &Path,
    source: &str,
    prefix: &str,
    out: &mut Vec<SettingRecord>,
    depth: usize,
) {
    if depth > 8 || out.len() >= 1500 {
        return;
    }
    let Ok(text) = std::fs::read_to_string(file) else { return };
    let Ok(json) = serde_json::from_str::<Value>(&text) else { return };
    fn walk(v: &Value, path: &str, source: &str, out: &mut Vec<SettingRecord>, depth: usize) {
        match v {
            Value::Object(map) => {
                for (k, child) in map {
                    let p = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                    if child.is_object() {
                        walk(child, &p, source, out, depth + 1);
                    } else if !child.is_null() {
                        let s = match child {
                            Value::String(s) => s.clone(),
                            _ => child.to_string(),
                        };
                        if s.len() <= 500 {
                            out.push(SettingRecord {
                                source: source.to_string(),
                                key: p,
                                value: s,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
    walk(&json, prefix, source, out, depth);
}

pub fn extract_electron(
    install: &ElectronInstall,
    raw_dir: &Path,
    opts: &RunOptions,
) -> TargetReport {
    let app = install.app;
    let logical_base = format!("electron/{}", app.key());
    let mut target = TargetReport::new(
        format!("electron/{}", app.key()),
        TargetKind::Electron,
        app.display().to_string(),
        None,
        install.root.display().to_string(),
    );

    for sub in [
        "Local Storage",
        "Session Storage",
        "IndexedDB",
        "Cache",
        "Code Cache",
        "GPUCache",
        "DawnCache",
        "blob_storage",
        "Network",
        "tdata",
        "sql",
        "Databases",
        "Preferences",
        "Secure Preferences",
        "Local State",
        "settings.json",
        "userData",
    ] {
        copy_subtree(&install.root, &logical_base, sub, raw_dir, &mut target);
    }

    if target.artifacts.is_empty() {
        target.errors.push(format!(
            "no Electron artifacts could be copied from {}",
            install.root.display()
        ));
        target.finalize_status();
        return target;
    }

    if install.root.join("tdata").is_dir() {
        target.notes.push(
            "Telegram tdata uses a local AES-256-CTR key file plus SQLCipher; raw files copied verbatim"
                .into(),
        );
    }
    if install.root.join("sql/db.sqlite").is_file() {
        target
            .notes
            .push("Signal sql/db.sqlite is SQLCipher-encrypted; raw file copied verbatim".into());
    }

    for pref in ["Preferences", "Local State", "settings.json"] {
        let p = raw_dir.join(&logical_base).join(pref);
        if p.is_file() {
            let source = format!("{logical_base}/{pref}");
            json_settings(&p, &source, "", &mut target.settings, 0);
        }
    }

    if opts.passwords || opts.cookies || opts.history {
        let local_state = raw_dir.join(&logical_base).join("Local State");
        let keys = if local_state.is_file() {
            os_crypt_master_keys(&local_state, app.key()).unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut seen = HashSet::new();
        for sub in ["Local Storage/leveldb", "Session Storage/leveldb"] {
            let dir = raw_dir.join(&logical_base).join(sub);
            if !dir.is_dir() {
                continue;
            }
            let mut files: Vec<_> = std::fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect();
            files.sort();
            for path in files {
                let name = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                if name.ends_with(".ldb") || name.ends_with(".log") {
                    scan_file(&path, &format!("{logical_base}/{sub}/{name}"), &keys, &mut target, &mut seen);
                }
            }
        }
    }

    target.finalize_status();
    target
}
