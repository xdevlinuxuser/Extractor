//! Machine-readable JSON report, human Markdown tables and run-directory zip.

use crate::fsops::ArtifactRecord;
use chrono::{DateTime, Datelike, Timelike, Utc};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use walkdir::WalkDir;
use zip::write::FileOptions;
use zip::{CompressionMethod, ZipWriter};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretStatus {
    Ok,
    Locked,
    NssLocked,
}

impl SecretStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            SecretStatus::Ok => "ok",
            SecretStatus::Locked => "locked",
            SecretStatus::NssLocked => "NSS-locked",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretValue {
    pub status: SecretStatus,
    /// Cleartext by design in `report.json`; masking is display-only.
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Base64/hex ciphertext kept for offline tools when decryption is unavailable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<String>,
}

impl SecretValue {
    pub fn ok(value: impl Into<String>) -> Self {
        Self {
            status: SecretStatus::Ok,
            value: Some(value.into()),
            note: None,
            ciphertext: None,
        }
    }

    pub fn locked(note: impl Into<String>, ciphertext: Option<String>) -> Self {
        Self {
            status: SecretStatus::Locked,
            value: None,
            note: Some(note.into()),
            ciphertext,
        }
    }

    pub fn nss_locked(note: impl Into<String>, ciphertext: Option<String>) -> Self {
        Self {
            status: SecretStatus::NssLocked,
            value: None,
            note: Some(note.into()),
            ciphertext,
        }
    }

    pub fn display(&self, reveal: bool) -> String {
        match (&self.status, &self.value) {
            (SecretStatus::Ok, Some(v)) => mask_secret(v, reveal),
            _ => format!("[{}]", self.status.as_str()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Discord,
    Chromium,
    Firefox,
    Thunderbird,
    Electron,
}

impl TargetKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            TargetKind::Discord => "discord",
            TargetKind::Chromium => "chromium",
            TargetKind::Firefox => "firefox",
            TargetKind::Thunderbird => "thunderbird",
            TargetKind::Electron => "electron",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetStatus {
    Ok,
    Partial,
    Failed,
}

impl TargetStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            TargetStatus::Ok => "ok",
            TargetStatus::Partial => "partial",
            TargetStatus::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRecord {
    pub source: String,
    /// Full token in JSON; masked when printed or rendered in Markdown.
    pub token: String,
    pub user_id: Option<String>,
    pub encoding: String,
}

impl TokenRecord {
    pub fn display(&self, reveal: bool) -> String {
        mask_token(&self.token, reveal)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRecord {
    pub source: String,
    pub origin_url: String,
    pub username: String,
    pub password: SecretValue,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieRecord {
    pub source: String,
    pub host_key: String,
    pub name: String,
    pub value: SecretValue,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_utc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_secure: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_httponly: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryRecord {
    pub source: String,
    pub url: String,
    pub title: String,
    pub visit_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_visit_utc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutofillRecord {
    pub source: String,
    pub field: String,
    pub value: SecretValue,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BookmarkRecord {
    pub source: String,
    pub folder: String,
    pub name: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date_added_utc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadRecord {
    pub source: String,
    pub url: String,
    pub target_path: String,
    pub total_bytes: Option<i64>,
    pub received_bytes: Option<i64>,
    pub start_utc: Option<String>,
    pub end_utc: Option<String>,
    pub state: Option<i64>,
    pub mime_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisitRecord {
    pub source: String,
    pub url: String,
    pub visit_utc: Option<String>,
    pub visit_type: Option<i64>,
    pub from_visit: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchTermRecord {
    pub source: String,
    pub term: String,
    pub normalized_term: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreditCardRecord {
    pub source: String,
    pub name_on_card: String,
    pub expiration_month: Option<i64>,
    pub expiration_year: Option<i64>,
    pub card_number: SecretValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingRecord {
    pub source: String,
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub time_utc: String,
    pub kind: String,
    pub target: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetReport {
    pub id: String,
    pub kind: TargetKind,
    pub app: String,
    pub profile: Option<String>,
    pub source_path: String,
    pub status: TargetStatus,
    pub artifacts: Vec<ArtifactRecord>,
    pub tokens: Vec<TokenRecord>,
    pub logins: Vec<LoginRecord>,
    pub cookies: Vec<CookieRecord>,
    pub history: Vec<HistoryRecord>,
    pub autofill: Vec<AutofillRecord>,
    pub bookmarks: Vec<BookmarkRecord>,
    #[serde(default)]
    pub downloads: Vec<DownloadRecord>,
    #[serde(default)]
    pub visits: Vec<VisitRecord>,
    #[serde(default)]
    pub search_terms: Vec<SearchTermRecord>,
    #[serde(default)]
    pub credit_cards: Vec<CreditCardRecord>,
    #[serde(default)]
    pub settings: Vec<SettingRecord>,
    pub notes: Vec<String>,
    pub errors: Vec<String>,
}

impl TargetReport {
    pub fn new(
        id: impl Into<String>,
        kind: TargetKind,
        app: impl Into<String>,
        profile: Option<String>,
        source_path: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            kind,
            app: app.into(),
            profile,
            source_path: source_path.into(),
            status: TargetStatus::Failed,
            artifacts: Vec::new(),
            tokens: Vec::new(),
            logins: Vec::new(),
            cookies: Vec::new(),
            history: Vec::new(),
            autofill: Vec::new(),
            bookmarks: Vec::new(),
            downloads: Vec::new(),
            visits: Vec::new(),
            search_terms: Vec::new(),
            credit_cards: Vec::new(),
            settings: Vec::new(),
            notes: Vec::new(),
            errors: Vec::new(),
        }
    }

    pub fn finalize_status(&mut self) {
        if self.errors.is_empty() && !self.artifacts.is_empty() {
            self.status = TargetStatus::Ok;
        } else if self.artifacts.is_empty() && !self.errors.is_empty() {
            self.status = TargetStatus::Failed;
        } else if !self.errors.is_empty() || self.artifacts.is_empty() {
            self.status = TargetStatus::Partial;
        } else {
            self.status = TargetStatus::Ok;
        }
    }

    pub fn extend_artifacts(&mut self, mut records: Vec<ArtifactRecord>, errors: Vec<String>) {
        self.artifacts.append(&mut records);
        self.errors.extend(errors);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunOptions {
    pub requested_all: bool,
    pub discord: bool,
    pub passwords: bool,
    pub cookies: bool,
    pub history: bool,
    pub autofill: bool,
    pub bookmarks: bool,
    pub browsers_filter: Vec<String>,
    pub profiles_filter: Vec<String>,
    pub reveal: bool,
    pub no_zip: bool,
    pub json: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub targets_total: usize,
    pub targets_ok: usize,
    pub targets_partial: usize,
    pub targets_failed: usize,
    pub artifact_files: usize,
    pub artifact_bytes: u64,
    pub hash_mismatches: usize,
    pub tokens: usize,
    pub logins_ok: usize,
    pub logins_locked: usize,
    pub cookies_ok: usize,
    pub cookies_locked: usize,
    pub history_rows: usize,
    pub autofill_rows: usize,
    pub bookmarks: usize,
    pub downloads: usize,
    pub visits: usize,
    pub search_terms: usize,
    pub credit_cards: usize,
    pub settings: usize,
    pub timeline_events: usize,
    pub errors: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Environment {
    pub os: String,
    pub arch: String,
    pub username: String,
    pub hostname: String,
    pub command_line: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: u32,
    pub tool: String,
    pub version: String,
    pub platform: String,
    pub environment: Environment,
    pub started_at: String,
    pub finished_at: String,
    pub run_dir: String,
    pub options: RunOptions,
    pub summary: Summary,
    pub timeline: Vec<TimelineEvent>,
    pub targets: Vec<TargetReport>,
    pub errors: Vec<String>,
}

impl Report {
    pub fn compute_summary(&mut self) {
        let mut s = Summary {
            targets_total: self.targets.len(),
            ..Summary::default()
        };
        let mut timeline = Vec::new();
        for t in &self.targets {
            match t.status {
                TargetStatus::Ok => s.targets_ok += 1,
                TargetStatus::Partial => s.targets_partial += 1,
                TargetStatus::Failed => s.targets_failed += 1,
            }
            for a in &t.artifacts {
                s.artifact_files += 1;
                s.artifact_bytes += a.size;
                if !a.hash_matches {
                    s.hash_mismatches += 1;
                }
            }
            s.tokens += t.tokens.len();
            for l in &t.logins {
                if l.password.status == SecretStatus::Ok {
                    s.logins_ok += 1;
                } else {
                    s.logins_locked += 1;
                }
            }
            for c in &t.cookies {
                if c.value.status == SecretStatus::Ok {
                    s.cookies_ok += 1;
                } else {
                    s.cookies_locked += 1;
                }
                if let Some(expires) = &c.expires_utc {
                    timeline.push(TimelineEvent {
                        time_utc: expires.clone(),
                        kind: "cookie_expiry".into(),
                        target: t.id.clone(),
                        detail: format!("{}{}", c.host_key, c.name),
                        url: None,
                    });
                }
            }
            s.history_rows += t.history.len();
            for h in &t.history {
                if let Some(ts) = &h.last_visit_utc {
                    timeline.push(TimelineEvent {
                        time_utc: ts.clone(),
                        kind: "history".into(),
                        target: t.id.clone(),
                        detail: h.title.clone(),
                        url: Some(h.url.clone()),
                    });
                }
            }
            s.autofill_rows += t.autofill.len();
            s.bookmarks += t.bookmarks.len();
            for b in &t.bookmarks {
                if let Some(ts) = &b.date_added_utc {
                    timeline.push(TimelineEvent {
                        time_utc: ts.clone(),
                        kind: "bookmark".into(),
                        target: t.id.clone(),
                        detail: format!("{} / {}", b.folder, b.name),
                        url: Some(b.url.clone()),
                    });
                }
            }
            s.downloads += t.downloads.len();
            for d in &t.downloads {
                if let Some(ts) = d.end_utc.as_deref().or(d.start_utc.as_deref()) {
                    timeline.push(TimelineEvent {
                        time_utc: ts.to_string(),
                        kind: "download".into(),
                        target: t.id.clone(),
                        detail: d.target_path.clone(),
                        url: Some(d.url.clone()),
                    });
                }
            }
            s.visits += t.visits.len();
            for v in &t.visits {
                if let Some(ts) = &v.visit_utc {
                    timeline.push(TimelineEvent {
                        time_utc: ts.clone(),
                        kind: "visit".into(),
                        target: t.id.clone(),
                        detail: String::new(),
                        url: Some(v.url.clone()),
                    });
                }
            }
            s.search_terms += t.search_terms.len();
            s.credit_cards += t.credit_cards.len();
            s.settings += t.settings.len();
            s.errors += t.errors.len();
        }
        s.errors += self.errors.len();
        timeline.retain(|e| !e.time_utc.is_empty());
        timeline.sort_by(|a, b| a.time_utc.cmp(&b.time_utc));
        s.timeline_events = timeline.len();
        self.timeline = timeline;
        self.summary = s;
    }
}

/// Mask a token or secret for display only: first 4 chars + `...` + last 3.
pub fn mask_token(value: &str, reveal: bool) -> String {
    if reveal {
        return value.to_string();
    }
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 9 {
        return "***".into();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 3..].iter().collect();
    format!("{head}...{tail}")
}

pub fn mask_secret(value: &str, reveal: bool) -> String {
    if reveal {
        return value.to_string();
    }
    let chars: Vec<char> = value.chars().collect();
    if chars.is_empty() {
        return String::new();
    }
    if chars.len() <= 5 {
        return "*****".into();
    }
    let head: String = chars[..2].iter().collect();
    let tail: String = chars[chars.len() - 2..].iter().collect();
    format!("{head}...{tail} ({})", chars.len())
}

fn md_escape(s: &str, max: usize) -> String {
    let one_line = s.replace(['\r', '\n', '\t'], " ");
    let truncated: String = one_line.chars().take(max).collect();
    if one_line.chars().count() > max {
        format!("{}…", truncated.replace('|', "\\|"))
    } else {
        truncated.replace('|', "\\|")
    }
}

fn table<W: Write>(
    w: &mut W,
    headers: &[&str],
    rows: &[Vec<String>],
) -> io::Result<()> {
    writeln!(w, "| {} |", headers.join(" | "))?;
    writeln!(w, "| {} |", vec!["---"; headers.len()].join(" | "))?;
    for row in rows {
        writeln!(w, "| {} |", row.join(" | "))?;
    }
    writeln!(w)
}

fn md_timestamp(s: &str) -> String {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc).to_rfc3339())
        .unwrap_or_else(|_| s.to_string())
}

pub fn write_report(report: &Report, run_dir: &Path, reveal: bool) -> Result<(), String> {
    let json_path = run_dir.join("report.json");
    let json = serde_json::to_string_pretty(report).map_err(|e| format!("serialize report.json: {e}"))?;
    std::fs::write(&json_path, format!("{json}\n"))
        .map_err(|e| format!("write {}: {e}", json_path.display()))?;

    let md_path = run_dir.join("report.md");
    let mut w = BufWriter::new(
        File::create(&md_path).map_err(|e| format!("create {}: {e}", md_path.display()))?,
    );
    let write_err = |e: io::Error| format!("write {}: {e}", md_path.display());

    writeln!(w, "# Extractor report").map_err(write_err)?;
    writeln!(w).map_err(write_err)?;
    writeln!(w, "- Started: {}", md_timestamp(&report.started_at)).map_err(write_err)?;
    writeln!(w, "- Finished: {}", md_timestamp(&report.finished_at)).map_err(write_err)?;
    writeln!(w, "- Platform: {}", report.platform).map_err(write_err)?;
    writeln!(w, "- Run directory: `{}`", report.run_dir).map_err(write_err)?;
    writeln!(w, "- Display masking: {}", if reveal { "off (`--reveal`)" } else { "on" }).map_err(write_err)?;
    writeln!(w, "- Credentials in `report.json` are always cleartext by design.").map_err(write_err)?;
    writeln!(w).map_err(write_err)?;

    let s = &report.summary;
    writeln!(w, "## Summary").map_err(write_err)?;
    writeln!(w).map_err(write_err)?;
    table(
        &mut w,
        &["Metric", "Value"],
        &[
            vec!["Targets".into(), s.targets_total.to_string()],
            vec!["Targets OK / partial / failed".into(), format!("{} / {} / {}", s.targets_ok, s.targets_partial, s.targets_failed)],
            vec!["Raw files".into(), s.artifact_files.to_string()],
            vec!["Raw bytes".into(), s.artifact_bytes.to_string()],
            vec!["SHA-256 mismatches".into(), s.hash_mismatches.to_string()],
            vec!["Discord tokens".into(), s.tokens.to_string()],
            vec!["Logins (decrypted / locked)".into(), format!("{} / {}", s.logins_ok, s.logins_locked)],
            vec!["Cookies (decrypted / locked)".into(), format!("{} / {}", s.cookies_ok, s.cookies_locked)],
            vec!["History rows".into(), s.history_rows.to_string()],
            vec!["Autofill rows".into(), s.autofill_rows.to_string()],
            vec!["Bookmarks".into(), s.bookmarks.to_string()],
            vec!["Errors".into(), s.errors.to_string()],
        ],
    )
    .map_err(write_err)?;

    writeln!(w, "## Targets").map_err(write_err)?;
    let rows: Vec<Vec<String>> = report
        .targets
        .iter()
        .map(|t| {
            vec![
                md_escape(&t.id, 80),
                t.kind.as_str().into(),
                t.status.as_str().into(),
                t.artifacts.len().to_string(),
                t.errors.len().to_string(),
                md_escape(&t.source_path, 120),
            ]
        })
        .collect();
    table(&mut w, &["Target", "Kind", "Status", "Files", "Errors", "Source"], &rows)
        .map_err(write_err)?;

    if !report.targets.iter().all(|t| t.tokens.is_empty()) {
        writeln!(w, "## Discord tokens").map_err(write_err)?;
        let rows: Vec<Vec<String>> = report
            .targets
            .iter()
            .flat_map(|t| t.tokens.iter().map(move |r| (t.id.as_str(), r)))
            .map(|(id, r)| {
                vec![
                    md_escape(id, 60),
                    r.display(reveal),
                    r.user_id.clone().unwrap_or_default(),
                    r.encoding.clone(),
                    md_escape(&r.source, 100),
                ]
            })
            .collect();
        table(&mut w, &["Target", "Token", "User ID", "Encoding", "Raw source"], &rows)
            .map_err(write_err)?;
    }

    if !report.targets.iter().all(|t| t.logins.is_empty()) {
        writeln!(w, "## Saved logins").map_err(write_err)?;
        let rows: Vec<Vec<String>> = report
            .targets
            .iter()
            .flat_map(|t| t.logins.iter().map(move |r| (t.id.as_str(), r)))
            .map(|(id, r)| {
                vec![
                    md_escape(id, 50),
                    md_escape(&r.origin_url, 60),
                    md_escape(&r.username, 50),
                    r.password.display(reveal),
                    md_escape(r.password.note.as_deref().unwrap_or(""), 80),
                ]
            })
            .collect();
        table(
            &mut w,
            &["Target", "Origin", "Username", "Password", "Note"],
            &rows,
        )
        .map_err(write_err)?;
    }

    if !report.targets.iter().all(|t| t.cookies.is_empty()) {
        writeln!(w, "## Cookies").map_err(write_err)?;
        let rows: Vec<Vec<String>> = report
            .targets
            .iter()
            .flat_map(|t| t.cookies.iter().map(move |r| (t.id.as_str(), r)))
            .map(|(id, r)| {
                vec![
                    md_escape(id, 50),
                    md_escape(&r.host_key, 50),
                    md_escape(&r.name, 40),
                    r.value.display(reveal),
                    md_escape(r.expires_utc.as_deref().unwrap_or(""), 25),
                ]
            })
            .collect();
        table(&mut w, &["Target", "Host", "Name", "Value", "Expires"], &rows)
            .map_err(write_err)?;
    }

    if !report.targets.iter().all(|t| t.history.is_empty()) {
        writeln!(w, "## History").map_err(write_err)?;
        let rows: Vec<Vec<String>> = report
            .targets
            .iter()
            .flat_map(|t| t.history.iter().map(move |r| (t.id.as_str(), r)))
            .map(|(id, r)| {
                vec![
                    md_escape(id, 50),
                    md_escape(&r.url, 90),
                    md_escape(&r.title, 60),
                    r.visit_count.to_string(),
                    md_escape(r.last_visit_utc.as_deref().unwrap_or(""), 25),
                ]
            })
            .collect();
        table(&mut w, &["Target", "URL", "Title", "Visits", "Last visit"], &rows)
            .map_err(write_err)?;
    }

    if !report.targets.iter().all(|t| t.autofill.is_empty()) {
        writeln!(w, "## Autofill").map_err(write_err)?;
        let rows: Vec<Vec<String>> = report
            .targets
            .iter()
            .flat_map(|t| t.autofill.iter().map(move |r| (t.id.as_str(), r)))
            .map(|(id, r)| {
                vec![
                    md_escape(id, 50),
                    md_escape(&r.field, 40),
                    r.value.display(reveal),
                    r.count.map(|c| c.to_string()).unwrap_or_default(),
                ]
            })
            .collect();
        table(&mut w, &["Target", "Field", "Value", "Count"], &rows)
            .map_err(write_err)?;
    }

    if !report.targets.iter().all(|t| t.bookmarks.is_empty()) {
        writeln!(w, "## Bookmarks").map_err(write_err)?;
        let rows: Vec<Vec<String>> = report
            .targets
            .iter()
            .flat_map(|t| t.bookmarks.iter().map(move |r| (t.id.as_str(), r)))
            .map(|(id, r)| {
                vec![
                    md_escape(id, 50),
                    md_escape(&r.folder, 50),
                    md_escape(&r.name, 50),
                    md_escape(&r.url, 90),
                ]
            })
            .collect();
        table(&mut w, &["Target", "Folder", "Name", "URL"], &rows)
            .map_err(write_err)?;
    }

    let all_errors: Vec<String> = report
        .errors
        .iter()
        .chain(report.targets.iter().flat_map(|t| t.errors.iter()))
        .cloned()
        .collect();
    if !all_errors.is_empty() {
        writeln!(w, "## Errors and warnings").map_err(write_err)?;
        let rows: Vec<Vec<String>> = all_errors
            .iter()
            .map(|e| vec![md_escape(e, 300)])
            .collect();
        table(&mut w, &["Message"], &rows).map_err(write_err)?;
    }

    if !report.targets.iter().all(|t| t.downloads.is_empty()) {
        writeln!(w, "## Downloads").map_err(write_err)?;
        let rows: Vec<Vec<String>> = report
            .targets
            .iter()
            .flat_map(|t| t.downloads.iter().map(move |r| (t.id.as_str(), r)))
            .map(|(id, r)| {
                vec![
                    md_escape(id, 50),
                    md_escape(&r.url, 90),
                    md_escape(&r.target_path, 90),
                    r.total_bytes.map(|v| v.to_string()).unwrap_or_default(),
                    md_escape(r.end_utc.as_deref().unwrap_or(""), 25),
                ]
            })
            .collect();
        table(&mut w, &["Target", "URL", "Target path", "Bytes", "Completed"], &rows)
            .map_err(write_err)?;
    }

    if !report.targets.iter().all(|t| t.search_terms.is_empty()) {
        writeln!(w, "## Search terms").map_err(write_err)?;
        let rows: Vec<Vec<String>> = report
            .targets
            .iter()
            .flat_map(|t| t.search_terms.iter().map(move |r| (t.id.as_str(), r)))
            .map(|(id, r)| {
                vec![
                    md_escape(id, 50),
                    md_escape(&r.term, 100),
                    md_escape(r.normalized_term.as_deref().unwrap_or(""), 100),
                ]
            })
            .collect();
        table(&mut w, &["Target", "Term", "Normalized"], &rows).map_err(write_err)?;
    }

    if !report.targets.iter().all(|t| t.credit_cards.is_empty()) {
        writeln!(w, "## Credit cards").map_err(write_err)?;
        let rows: Vec<Vec<String>> = report
            .targets
            .iter()
            .flat_map(|t| t.credit_cards.iter().map(move |r| (t.id.as_str(), r)))
            .map(|(id, r)| {
                vec![
                    md_escape(id, 50),
                    md_escape(&r.name_on_card, 60),
                    r.card_number.display(reveal),
                    r.expiration_month.map(|v| v.to_string()).unwrap_or_default(),
                    r.expiration_year.map(|v| v.to_string()).unwrap_or_default(),
                ]
            })
            .collect();
        table(&mut w, &["Target", "Name", "Number", "Month", "Year"], &rows)
            .map_err(write_err)?;
    }

    if !report.timeline.is_empty() {
        writeln!(w, "## Timeline (chronological)").map_err(write_err)?;
        let rows: Vec<Vec<String>> = report
            .timeline
            .iter()
            .take(1000)
            .map(|e| {
                vec![
                    md_timestamp(&e.time_utc),
                    e.kind.clone(),
                    md_escape(&e.target, 50),
                    md_escape(&e.detail, 90),
                    md_escape(e.url.as_deref().unwrap_or(""), 90),
                ]
            })
            .collect();
        table(&mut w, &["UTC", "Kind", "Target", "Detail", "URL"], &rows)
            .map_err(write_err)?;
        if report.timeline.len() > 1000 {
            writeln!(w, "_Showing first 1000 of {} timeline events; see timeline.csv._", report.timeline.len())
                .map_err(write_err)?;
            writeln!(w).map_err(write_err)?;
        }
    }

    if !report.targets.iter().all(|t| t.settings.is_empty()) {
        writeln!(w, "## Settings and profile metadata").map_err(write_err)?;
        let rows: Vec<Vec<String>> = report
            .targets
            .iter()
            .flat_map(|t| t.settings.iter().map(move |r| (t.id.as_str(), r)))
            .take(500)
            .map(|(id, r)| {
                vec![
                    md_escape(id, 50),
                    md_escape(&r.source, 60),
                    md_escape(&r.key, 60),
                    md_escape(&r.value, 90),
                ]
            })
            .collect();
        table(&mut w, &["Target", "Source", "Key", "Value"], &rows)
            .map_err(write_err)?;
    }

    writeln!(w, "## Raw file hashes").map_err(write_err)?;
    let rows: Vec<Vec<String>> = report
        .targets
        .iter()
        .flat_map(|t| t.artifacts.iter().map(move |a| (t.id.as_str(), a)))
        .map(|(id, a)| {
            vec![
                md_escape(id, 50),
                md_escape(&a.path, 100),
                a.sha256.clone(),
                a.size.to_string(),
                if a.hash_matches { "yes" } else { "no" }.into(),
            ]
        })
        .collect();
    table(&mut w, &["Target", "Raw path", "SHA-256", "Bytes", "Matches source"], &rows)
        .map_err(write_err)?;

    w.flush().map_err(write_err)?;
    write_csv_exports(report, run_dir)
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn csv_line(fields: &[&str]) -> String {
    fields
        .iter()
        .map(|f| csv_field(f))
        .collect::<Vec<_>>()
        .join(",")
}

fn write_csv_file(path: &Path, header: &[&str], rows: &[Vec<String>]) -> Result<(), String> {
    let mut w = BufWriter::new(
        File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?,
    );
    writeln!(w, "{}", csv_line(header)).map_err(|e| format!("write {}: {e}", path.display()))?;
    for row in rows {
        let refs: Vec<&str> = row.iter().map(|s| s.as_str()).collect();
        writeln!(w, "{}", csv_line(&refs)).map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    w.flush().map_err(|e| format!("flush {}: {e}", path.display()))
}

/// Additional flat exports for spreadsheet/SIEM ingestion (always cleartext, like report.json).
fn write_csv_exports(report: &Report, run_dir: &Path) -> Result<(), String> {
    let artifacts: Vec<Vec<String>> = report
        .targets
        .iter()
        .flat_map(|t| t.artifacts.iter().map(move |a| (t.id.as_str(), a)))
        .map(|(id, a)| {
            vec![
                id.into(),
                a.path.clone(),
                a.sha256.clone(),
                a.source_sha256.clone(),
                a.size.to_string(),
                a.mtime.clone().unwrap_or_default(),
                a.hash_matches.to_string(),
            ]
        })
        .collect();
    write_csv_file(
        &run_dir.join("artifacts.csv"),
        &["target", "path", "sha256", "source_sha256", "size", "mtime", "hash_matches"],
        &artifacts,
    )?;

    let mut secrets: Vec<Vec<String>> = Vec::new();
    for t in &report.targets {
        for tok in &t.tokens {
            secrets.push(vec![
                t.id.clone(), "token".into(), tok.source.clone(),
                tok.user_id.clone().unwrap_or_default(), tok.encoding.clone(),
                tok.token.clone(), String::new(),
            ]);
        }
        for l in &t.logins {
            secrets.push(vec![
                t.id.clone(), "login".into(), l.source.clone(),
                l.origin_url.clone(), l.username.clone(),
                l.password.value.clone().unwrap_or_default(),
                l.password.status.as_str().into(),
            ]);
        }
        for c in &t.cookies {
            secrets.push(vec![
                t.id.clone(), "cookie".into(), c.source.clone(),
                c.host_key.clone(), c.name.clone(),
                c.value.value.clone().unwrap_or_default(),
                c.value.status.as_str().into(),
            ]);
        }
        for a in &t.autofill {
            secrets.push(vec![
                t.id.clone(), "autofill".into(), a.source.clone(),
                a.field.clone(), String::new(),
                a.value.value.clone().unwrap_or_default(),
                a.value.status.as_str().into(),
            ]);
        }
        for c in &t.credit_cards {
            secrets.push(vec![
                t.id.clone(), "credit_card".into(), c.source.clone(),
                c.name_on_card.clone(), String::new(),
                c.card_number.value.clone().unwrap_or_default(),
                c.card_number.status.as_str().into(),
            ]);
        }
    }
    write_csv_file(
        &run_dir.join("secrets.csv"),
        &["target", "kind", "source", "field1", "field2", "secret", "status"],
        &secrets,
    )?;

    let timeline: Vec<Vec<String>> = report
        .timeline
        .iter()
        .map(|e| {
            vec![
                e.time_utc.clone(), e.kind.clone(), e.target.clone(),
                e.detail.clone(), e.url.clone().unwrap_or_default(),
            ]
        })
        .collect();
    write_csv_file(
        &run_dir.join("timeline.csv"),
        &["time_utc", "kind", "target", "detail", "url"],
        &timeline,
    )?;

    let downloads: Vec<Vec<String>> = report
        .targets
        .iter()
        .flat_map(|t| t.downloads.iter().map(move |d| (t.id.as_str(), d)))
        .map(|(id, d)| {
            vec![
                id.into(),
                d.url.clone(),
                d.target_path.clone(),
                d.total_bytes.map(|v| v.to_string()).unwrap_or_default(),
                d.start_utc.clone().unwrap_or_default(),
                d.end_utc.clone().unwrap_or_default(),
                d.state.map(|v| v.to_string()).unwrap_or_default(),
            ]
        })
        .collect();
    write_csv_file(
        &run_dir.join("downloads.csv"),
        &["target", "url", "target_path", "total_bytes", "start_utc", "end_utc", "state"],
        &downloads,
    )
}

fn zip_default_time() -> zip::DateTime {
    zip::DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0).unwrap_or_default()
}

fn zip_datetime(t: SystemTime) -> zip::DateTime {
    let dt = DateTime::<Utc>::from(t);
    zip::DateTime::from_date_and_time(
        dt.year() as u16,
        dt.month() as u8,
        dt.day() as u8,
        dt.hour() as u8,
        dt.minute() as u8,
        dt.second() as u8,
    )
    .unwrap_or_else(|_| zip_default_time())
}

/// Zip the run directory into `<run_dir>.zip` (sibling, so the archive never
/// contains itself). File mtimes are carried into the archive.
pub fn zip_run_dir(run_dir: &Path) -> Result<PathBuf, String> {
    let zip_path = PathBuf::from(format!("{}.zip", run_dir.display()));
    let file = File::create(&zip_path)
        .map_err(|e| format!("create {}: {e}", zip_path.display()))?;
    let mut writer = ZipWriter::new(BufWriter::new(file));
    let base_name = run_dir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "run".into());

    for entry in WalkDir::new(run_dir).follow_links(false).sort_by_file_name() {
        let entry = entry.map_err(|e| format!("walk {}: {e}", run_dir.display()))?;
        if entry.file_type().is_dir() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(run_dir)
            .map_err(|e| e.to_string())?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let name = format!("{base_name}/{rel_str}");
        let mtime = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .map(zip_datetime)
            .unwrap_or_else(zip_default_time);
        let options = FileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .last_modified_time(mtime)
            .large_file(true);
        writer.start_file(&name, options).map_err(|e| format!("zip start {name}: {e}"))?;
        let mut src = File::open(entry.path())
            .map_err(|e| format!("zip open {}: {e}", entry.path().display()))?;
        io::copy(&mut src, &mut writer)
            .map_err(|e| format!("zip write {name}: {e}"))?;
    }
    writer.finish().map_err(|e| format!("finish {}: {e}", zip_path.display()))?;
    Ok(zip_path)
}
