//! Byte-exact copying, mtime preservation and SHA-256 hashing.
//!
//! Every file that ends up under `raw/` is copied without transformation. We hash
//! both the source and the destination so a file that changes while a live
//! application is writing to it is visible in the report instead of silently
//! producing a bad hash.

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRecord {
    /// Path relative to `raw/`, always using forward slashes.
    pub path: String,
    /// SHA-256 of the bytes in `raw/`.
    pub sha256: String,
    /// SHA-256 of the source file at copy time.
    pub source_sha256: String,
    pub size: u64,
    /// Modification time of the source file, RFC 3339 / UTC.
    pub mtime: Option<String>,
    pub hash_matches: bool,
}

impl ArtifactRecord {
    pub fn raw_path(&self, raw_dir: &Path) -> PathBuf {
        raw_dir.join(&self.path)
    }
}

fn fmt_system_time(t: SystemTime) -> Option<String> {
    DateTime::<Utc>::from(t)
        .to_rfc3339_opts(SecondsFormat::Secs, true)
        .into()
}

pub fn hash_file(path: &Path) -> Result<(String, u64), String> {
    let mut file = File::open(path).map_err(|e| format!("open {} for hashing: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {} for hashing: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

pub fn safe_relative(rel: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for c in rel.components() {
        match c {
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::CurDir => {}
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Copy a single file byte-for-byte, preserving its mtime (and read-only bit).
/// If the live file changes between the source hash and the destination hash we
/// retry once before reporting a mismatch.
pub fn copy_file_exact(src: &Path, dst: &Path, logical_path: &str) -> Result<ArtifactRecord, String> {
    let meta = fs::metadata(src).map_err(|e| format!("metadata {}: {e}", src.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", src.display()));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create {}: {e}", parent.display()))?;
    }

    let (src_hash, _) = hash_file(src)?;
    let mut last_err = None;
    for attempt in 0..2 {
        if let Err(e) = fs::copy(src, dst) {
            last_err = Some(format!("copy {} -> {}: {e}", src.display(), dst.display()));
            continue;
        }
        // fs::copy does not carry mtime on Unix; set it explicitly when possible.
        if let Ok(mtime) = meta.modified() {
            if let Ok(out) = File::options().write(true).open(dst) {
                let _ = out.set_modified(mtime);
            }
        }
        if meta.permissions().readonly() {
            let mut perm = match fs::metadata(dst) {
                Ok(m) => m.permissions(),
                Err(_) => return Err(format!("metadata {}", dst.display())),
            };
            perm.set_readonly(true);
            let _ = fs::set_permissions(dst, perm);
        }
        if let Ok((dst_hash, size)) = hash_file(dst) {
            return Ok(ArtifactRecord {
                path: logical_path.to_string(),
                sha256: dst_hash.clone(),
                source_sha256: src_hash.clone(),
                size,
                mtime: fmt_system_time(meta.modified().unwrap_or(SystemTime::UNIX_EPOCH)),
                hash_matches: dst_hash == src_hash,
            });
        }
        last_err = Some(format!("hash verification failed for {}", dst.display()));
        if attempt == 0 {
            let _ = fs::remove_file(dst);
        }
    }
    Err(last_err.unwrap_or_else(|| format!("copy {} failed", src.display())))
}

/// Copy every regular file under `src_dir` to `dst_dir`, preserving relative
/// structure and per-file errors. `logical_prefix` is prepended to the paths in
/// `raw/`. Symlinks are not followed (avoids loops and escaping the tree).
pub fn copy_tree<F>(
    src_dir: &Path,
    dst_dir: &Path,
    logical_prefix: &str,
    filter: F,
) -> (Vec<ArtifactRecord>, Vec<String>)
where
    F: Fn(&Path) -> bool,
{
    let mut records = Vec::new();
    let mut errors = Vec::new();
    if !src_dir.is_dir() {
        return (records, errors);
    }
    for entry in WalkDir::new(src_dir)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
    {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("walk {}: {e}", src_dir.display()));
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let src = entry.path();
        let rel = match src.strip_prefix(src_dir).ok().and_then(safe_relative) {
            Some(r) => r,
            None => continue,
        };
        if !filter(src) {
            continue;
        }
        let dst = dst_dir.join(&rel);
        let logical = if logical_prefix.is_empty() {
            rel
        } else {
            format!("{logical_prefix}/{rel}")
        };
        match copy_file_exact(src, &dst, &logical) {
            Ok(rec) => {
                if !rec.hash_matches {
                    errors.push(format!(
                        "file changed during copy: {} (source {} != copy {})",
                        src.display(),
                        rec.source_sha256,
                        rec.sha256
                    ));
                }
                records.push(rec);
            }
            Err(e) => errors.push(e),
        }
    }
    (records, errors)
}

/// Sidecars that SQLite uses alongside the main database file.
pub const SQLITE_SIDECARS: &[&str] = &["-wal", "-shm", "-journal"];

/// Copy a SQLite database plus `-wal`/`-shm`/`-journal` into an isolated staging
/// directory without opening or modifying the live file. Returns the staged main
/// database path and the byte-exact artifact records for every file copied.
pub fn stage_sqlite(
    src_db: &Path,
    stage_root: &Path,
    logical_path: &str,
) -> Result<(PathBuf, Vec<ArtifactRecord>), String> {
    if !src_db.is_file() {
        return Err(format!("sqlite database not found: {}", src_db.display()));
    }
    if src_db.file_name().is_none() {
        return Err(format!("no file name for {}", src_db.display()));
    }
    let staged_db = stage_root.join(logical_path);
    let mut records = Vec::new();
    for suffix in std::iter::once("").chain(SQLITE_SIDECARS.iter().copied()) {
        let source = if suffix.is_empty() {
            src_db.to_path_buf()
        } else {
            PathBuf::from(format!("{}{}", src_db.display(), suffix))
        };
        if !source.is_file() {
            continue;
        }
        let logical = if suffix.is_empty() {
            logical_path.to_string()
        } else {
            format!("{logical_path}{suffix}")
        };
        let dest = if suffix.is_empty() {
            staged_db.clone()
        } else {
            PathBuf::from(format!("{}{}", staged_db.display(), suffix))
        };
        match copy_file_exact(&source, &dest, &logical) {
            Ok(rec) => {
                if !rec.hash_matches {
                    return Err(format!(
                        "sqlite file changed during copy: {}",
                        source.display()
                    ));
                }
                records.push(rec);
            }
            Err(e) => {
                // A missing/unreadable -shm is tolerable; SQLite can rebuild it.
                if suffix == "-shm" || suffix == "-journal" {
                    continue;
                }
                return Err(e);
            }
        }
    }
    Ok((staged_db, records))
}

/// Make a scratch copy of a staged tree so that WAL replay / journal recovery
/// never modifies the pristine files that will be committed to `raw/`.
pub fn clone_stage_for_query(stage_root: &Path, work_root: &Path) -> Result<PathBuf, String> {
    for entry in WalkDir::new(stage_root).follow_links(false).into_iter() {
        let entry = entry.map_err(|e| format!("walk stage {}: {e}", stage_root.display()))?;
        let rel = entry
            .path()
            .strip_prefix(stage_root)
            .map_err(|e| e.to_string())?;
        let dst = work_root.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&dst).map_err(|e| format!("create {}: {e}", dst.display()))?;
        } else if entry.file_type().is_file() {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
            }
            fs::copy(entry.path(), &dst)
                .map_err(|e| format!("stage scratch copy {} -> {}: {e}", entry.path().display(), dst.display()))?;
        }
    }
    Ok(work_root.to_path_buf())
}

/// Move pristine staged files into `raw/`, keeping logical paths intact.
/// Moving within the same filesystem preserves bytes and mtime.
pub fn commit_stage(stage_root: &Path, raw_dir: &Path) -> Result<(), String> {
    for entry in WalkDir::new(stage_root).follow_links(false).into_iter() {
        let entry = entry.map_err(|e| format!("walk stage {}: {e}", stage_root.display()))?;
        let rel = entry
            .path()
            .strip_prefix(stage_root)
            .map_err(|e| e.to_string())?;
        let dst = raw_dir.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&dst).map_err(|e| format!("create {}: {e}", dst.display()))?;
        } else if entry.file_type().is_file() {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
            }
            if dst.exists() {
                fs::remove_file(&dst).map_err(|e| format!("remove {}: {e}", dst.display()))?;
            }
            fs::rename(entry.path(), &dst).map_err(|e| {
                format!("commit {} -> {}: {e}", entry.path().display(), dst.display())
            })?;
        }
    }
    Ok(())
}
