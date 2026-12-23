//! Discord leveldb scanning and auth-token carving.
//!
//! The raw leveldb, Cache and IndexedDB trees are copied verbatim first; all
//! scanning happens on those copies. Tokens are found as plaintext, inside DPAPI
//! `v10`/`v11` blobs, inside bare `CryptProtectData` blobs, or inside Chromium
//! OSCrypt `v10`/`v11` AES-GCM records.

use crate::dpapi::{decrypt_oscrypt_blob, os_crypt_master_keys, unprotect_raw};
use crate::fsops::{copy_file_exact, copy_tree};
use crate::paths::DiscordInstall;
use crate::report::{TargetKind, TargetReport, TokenRecord};
use base64::Engine;
use regex::bytes::Regex;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

fn token_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9_-]{20,32}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,}")
            .expect("valid Discord token regex")
    })
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'
}

fn find_tokens(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for m in token_regex().find_iter(data) {
        let start = m.start();
        let end = m.end();
        if start > 0 && is_token_char(data[start - 1]) {
            continue;
        }
        if end < data.len() && is_token_char(data[end]) {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(m.as_bytes()) {
            out.push(s.to_string());
        }
    }
    out
}

/// The first token segment is URL-safe base64 of the numeric user snowflake.
pub fn decode_user_id(token: &str) -> Option<String> {
    let first = token.split('.').next()?;
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let padded = base64::engine::general_purpose::URL_SAFE;
    let bytes = engine
        .decode(first)
        .or_else(|_| padded.decode(first))
        .ok()?;
    let s = String::from_utf8(bytes).ok()?;
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) {
        Some(s)
    } else {
        None
    }
}

/// DPAPI protected blob layout: 8-byte BLOBHEADER (aiKeyAlg = 0xDF9D8CD0)
/// followed by DATA_BLOB (u32 cbData + pbData).
fn dpapi_blob_len(data: &[u8]) -> Option<usize> {
    if data.len() < 12 || data[0] != 0x01 || data[1] != 0x00 {
        return None;
    }
    if &data[4..8] != [0xD0, 0x8C, 0x9D, 0xDF] {
        return None;
    }
    let cb = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
    let total = cb.checked_add(12)?;
    if total > data.len() || cb == 0 {
        None
    } else {
        Some(total)
    }
}

fn find_dpapi_blobs(data: &[u8]) -> Vec<(usize, usize, Vec<u8>)> {
    const SIG: [u8; 8] = [0x01, 0x00, 0x00, 0x00, 0xD0, 0x8C, 0x9D, 0xDF];
    let mut out = Vec::new();
    if data.len() < 8 {
        return out;
    }
    for pos in 0..=data.len() - 8 {
        if &data[pos..pos + 8] == SIG {
            if let Some(len) = dpapi_blob_len(&data[pos..]) {
                if let Ok(plain) = unprotect_raw(&data[pos..pos + len]) {
                    out.push((pos, len, plain));
                }
            }
        }
    }
    out
}

fn add_tokens(
    target: &mut TargetReport,
    source: &str,
    candidates: impl IntoIterator<Item = (String, String)>,
    seen: &mut HashSet<String>,
) {
    for (token, encoding) in candidates {
        if !seen.insert(token.clone()) {
            continue;
        }
        target.tokens.push(TokenRecord {
            source: source.to_string(),
            user_id: decode_user_id(&token),
            token,
            encoding,
        });
    }
}

pub(crate) fn scan_file(
    path: &Path,
    source: &str,
    keys: &[Vec<u8>],
    target: &mut TargetReport,
    seen: &mut HashSet<String>,
) {
    let Ok(data) = std::fs::read(path) else {
        target
            .errors
            .push(format!("read leveldb file {}: permission denied or I/O error", path.display()));
        return;
    };
    // 1) Unencrypted tokens.
    add_tokens(
        target,
        source,
        find_tokens(&data).into_iter().map(|t| (t, "plaintext".to_string())),
        seen,
    );

    // 2) Bare DPAPI blobs anywhere in the record stream.
    for (_, _, plain) in find_dpapi_blobs(&data) {
        add_tokens(
            target,
            source,
            find_tokens(&plain)
                .into_iter()
                .map(|t| (t, "dpapi-blob".to_string())),
            seen,
        );
    }

    // 3) "v10"/"v11" + DPAPI blob (Discord's legacy token protection) or
    //    "v10"/"v11" + AES-GCM record (Chromium/Electron OSCrypt).
    let mut positions = Vec::new();
    for pos in 0..data.len().saturating_sub(3) {
        if &data[pos..pos + 3] == b"v10" || &data[pos..pos + 3] == b"v11" {
            positions.push(pos);
        }
    }
    for pos in positions.iter().take(256) {
        let encoding = if &data[*pos..*pos + 3] == b"v10" { "dpapi-v10" } else { "dpapi-v11" };
        let rest = &data[*pos + 3..];
        if let Some(len) = dpapi_blob_len(rest) {
            if let Ok(plain) = unprotect_raw(&rest[..len]) {
                add_tokens(
                    target,
                    source,
                    find_tokens(&plain)
                        .into_iter()
                        .map(|t| (t, encoding.to_string())),
                    seen,
                );
            }
        }
        if keys.is_empty() {
            continue;
        }
        // AES-GCM frames have no explicit length; try the plausible ciphertext
        // sizes for a Discord token (3 + 12 nonce + ciphertext + 16 tag).
        let max_end = rest.len().min(600);
        for end in (28..=max_end).rev() {
            if let Ok(plain) = decrypt_oscrypt_blob(&data[*pos..*pos + 3 + end], keys) {
                let found = find_tokens(&plain);
                if !found.is_empty() {
                    add_tokens(
                        target,
                        source,
                        found
                            .into_iter()
                            .map(|t| (t, format!("oscrypt-{}", encoding.split_once('-').map(|(_, v)| v).unwrap_or("v10")))),
                        seen,
                    );
                    break;
                }
            }
        }
    }
}

pub fn extract_discord(install: &DiscordInstall, raw_dir: &Path) -> TargetReport {
    let logical_base = format!("discord/{}", install.install);
    let mut target = TargetReport::new(
        format!("discord/{}", install.install),
        TargetKind::Discord,
        format!("Discord {}", install.install),
        None,
        install.root.display().to_string(),
    );

    // Copy Local State first so its DPAPI key can be read from the raw copy.
    if let Some(local_state) = &install.local_state {
        let dst = raw_dir.join(&logical_base).join("Local State");
        match copy_file_exact(local_state, &dst, &format!("{logical_base}/Local State")) {
            Ok(rec) => target.artifacts.push(rec),
            Err(e) => target.errors.push(e),
        }
    }

    let leveldb_rel = format!("{logical_base}/Local Storage/leveldb");
    let leveldb_src = install.root.join("Local Storage/leveldb");
    let (recs, errs) = copy_tree(&leveldb_src, &raw_dir.join(&leveldb_rel), &leveldb_rel, |_| true);
    target.extend_artifacts(recs, errs);

    for sub in [
        "Cache",
        "Code Cache",
        "GPUCache",
        "DawnCache",
        "IndexedDB",
        "Session Storage",
        "blob_storage",
        "Network",
        "logs",
        "Instant Crashes",
    ] {
        let rel = format!("{logical_base}/{sub}");
        let src = install.root.join(sub);
        let (recs, errs) = copy_tree(&src, &raw_dir.join(&rel), &rel, |_| true);
        target.extend_artifacts(recs, errs);
    }
    for file in ["settings.json", "Preferences"] {
        let src = install.root.join(file);
        if src.is_file() {
            let logical = format!("{logical_base}/{file}");
            let _ = copy_file_exact(&src, &raw_dir.join(&logical), &logical).map(|r| target.artifacts.push(r));
        }
    }

    if target.artifacts.is_empty() {
        target.errors.push(format!(
            "no Discord artifacts could be copied from {}",
            install.root.display()
        ));
        target.finalize_status();
        return target;
    }

    let local_state_copy = raw_dir.join(&logical_base).join("Local State");
    let keys = if local_state_copy.is_file() {
        match os_crypt_master_keys(&local_state_copy, "chrome") {
            Ok(k) => k,
            Err(e) => {
                target
                    .notes
                    .push(format!("Discord Local State master key unavailable: {e}"));
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    let mut seen = HashSet::new();
    for (rel_dir, raw_dir_rel) in [
        ("Local Storage/leveldb", "Local Storage/leveldb"),
        ("Session Storage/leveldb", "Session Storage/leveldb"),
    ] {
        let raw_leveldb = raw_dir.join(&logical_base).join(raw_dir_rel);
        if !raw_leveldb.is_dir() {
            continue;
        }
        let mut files: Vec<PathBuf> = std::fs::read_dir(&raw_leveldb)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for path in files {
            let name = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !(name.ends_with(".ldb") || name.ends_with(".log")) {
                continue;
            }
            let source = format!("{logical_base}/{rel_dir}/{name}");
            scan_file(&path, &source, &keys, &mut target, &mut seen);
        }
    }

    target.finalize_status();
    target
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_discord_user_id() {
        let id = "109407148630208512";
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id);
        let token = format!("{b64}.abcdefg.signaturepart123456789012345678901234567");
        assert_eq!(decode_user_id(&token).as_deref(), Some(id));
    }

    #[test]
    fn parses_dpapi_blob_header() {
        let mut blob = vec![0x01, 0x00, 0x00, 0x00, 0xD0, 0x8C, 0x9D, 0xDF];
        blob.extend_from_slice(&24u32.to_le_bytes());
        blob.extend(std::iter::repeat(0xAA).take(24));
        blob.extend_from_slice(b"trailing");
        assert_eq!(dpapi_blob_len(&blob), Some(36));
    }

    #[test]
    fn finds_plaintext_token_with_boundaries() {
        let token = "AAAAAAAAAAAAAAAAAAAA.BBBBBB.CCCCCCCCCCCCCCCCCCCCCCCCCCC";
        let data = format!("prefix\"{token}\"suffix").into_bytes();
        assert_eq!(find_tokens(&data), vec![token]);
    }
}
