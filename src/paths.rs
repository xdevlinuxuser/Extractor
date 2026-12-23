//! Per-OS discovery of Discord installations, Chromium-family user data
//! directories, Gecko (Firefox/Thunderbird) profiles and Electron apps.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct DiscordInstall {
    pub install: String,
    pub root: PathBuf,
    pub local_state: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrowserApp {
    Chrome,
    Edge,
    Brave,
    Vivaldi,
    Chromium,
    Opera,
    OperaGx,
}

impl BrowserApp {
    pub fn all() -> &'static [BrowserApp] {
        &[
            BrowserApp::Chrome,
            BrowserApp::Edge,
            BrowserApp::Brave,
            BrowserApp::Vivaldi,
            BrowserApp::Chromium,
            BrowserApp::Opera,
            BrowserApp::OperaGx,
        ]
    }

    pub fn key(&self) -> &'static str {
        match self {
            BrowserApp::Chrome => "chrome",
            BrowserApp::Edge => "edge",
            BrowserApp::Brave => "brave",
            BrowserApp::Vivaldi => "vivaldi",
            BrowserApp::Chromium => "chromium",
            BrowserApp::Opera => "opera",
            BrowserApp::OperaGx => "opera-gx",
        }
    }

    pub fn display(&self) -> &'static str {
        match self {
            BrowserApp::Chrome => "Chrome",
            BrowserApp::Edge => "Edge",
            BrowserApp::Brave => "Brave",
            BrowserApp::Vivaldi => "Vivaldi",
            BrowserApp::Chromium => "Chromium",
            BrowserApp::Opera => "Opera",
            BrowserApp::OperaGx => "Opera GX",
        }
    }

    pub fn from_filter(s: &str) -> Option<BrowserApp> {
        let norm = s.trim().to_ascii_lowercase();
        match norm.as_str() {
            "chrome" | "google-chrome" => Some(BrowserApp::Chrome),
            "edge" | "msedge" | "microsoft-edge" => Some(BrowserApp::Edge),
            "brave" | "brave-browser" => Some(BrowserApp::Brave),
            "vivaldi" => Some(BrowserApp::Vivaldi),
            "chromium" => Some(BrowserApp::Chromium),
            "opera" => Some(BrowserApp::Opera),
            "opera-gx" | "operagx" | "opera gx" | "gx" => Some(BrowserApp::OperaGx),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BrowserProfile {
    pub app: BrowserApp,
    pub local_state: PathBuf,
    pub profile_name: String,
    pub profile_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct FirefoxProfile {
    pub profile_name: String,
    pub profile_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ElectronApp {
    Telegram,
    Slack,
    Teams,
    VsCode,
    WhatsApp,
    Signal,
    Element,
}

impl ElectronApp {
    pub fn all() -> &'static [ElectronApp] {
        &[
            ElectronApp::Telegram,
            ElectronApp::Slack,
            ElectronApp::Teams,
            ElectronApp::VsCode,
            ElectronApp::WhatsApp,
            ElectronApp::Signal,
            ElectronApp::Element,
        ]
    }

    pub fn key(&self) -> &'static str {
        match self {
            ElectronApp::Telegram => "telegram",
            ElectronApp::Slack => "slack",
            ElectronApp::Teams => "teams",
            ElectronApp::VsCode => "vscode",
            ElectronApp::WhatsApp => "whatsapp",
            ElectronApp::Signal => "signal",
            ElectronApp::Element => "element",
        }
    }

    pub fn display(&self) -> &'static str {
        match self {
            ElectronApp::Telegram => "Telegram Desktop",
            ElectronApp::Slack => "Slack",
            ElectronApp::Teams => "Microsoft Teams",
            ElectronApp::VsCode => "Visual Studio Code",
            ElectronApp::WhatsApp => "WhatsApp",
            ElectronApp::Signal => "Signal Desktop",
            ElectronApp::Element => "Element",
        }
    }

    pub fn from_filter(s: &str) -> Option<ElectronApp> {
        match s.trim().to_ascii_lowercase().as_str() {
            "telegram" | "telegram-desktop" => Some(ElectronApp::Telegram),
            "slack" => Some(ElectronApp::Slack),
            "teams" | "microsoft-teams" => Some(ElectronApp::Teams),
            "vscode" | "code" | "visual-studio-code" => Some(ElectronApp::VsCode),
            "whatsapp" => Some(ElectronApp::WhatsApp),
            "signal" => Some(ElectronApp::Signal),
            "element" | "riot" => Some(ElectronApp::Element),
            _ => None,
        }
    }

    /// (Windows relative to APPDATA/LOCALAPPDATA, macOS relative to Application Support,
    /// Linux relative to XDG_CONFIG_HOME / ~/.local/share).
    fn rels(&self) -> (&'static [&'static str], &'static [&'static str], &'static [&'static str]) {
        match self {
            ElectronApp::Telegram => (
                &["Telegram Desktop"],
                &["Telegram Desktop"],
                &["TelegramDesktop", "../.local/share/TelegramDesktop"],
            ),
            ElectronApp::Slack => (&["Slack"], &["Slack"], &["Slack"]),
            ElectronApp::Teams => (
                &["Microsoft/Teams", "Teams"],
                &["Microsoft/Teams"],
                &["Microsoft Teams", "teams"],
            ),
            ElectronApp::VsCode => (&["Code"], &["Code"], &["Code", "Code - Insiders"]),
            ElectronApp::WhatsApp => (&["WhatsApp"], &["WhatsApp"], &["WhatsApp"]),
            ElectronApp::Signal => (&["Signal"], &["Signal"], &["Signal"]),
            ElectronApp::Element => (&["Element"], &["Element"], &["Element"]),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ElectronInstall {
    pub app: ElectronApp,
    pub root: PathBuf,
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
pub fn home_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        if let Some(h) = env::var_os("USERPROFILE") {
            if !h.is_empty() {
                return Some(PathBuf::from(h));
            }
        }
        match (env::var_os("HOMEDRIVE"), env::var_os("HOMEPATH")) {
            (Some(d), Some(p)) => return Some(PathBuf::from(d).join(p)),
            _ => None,
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        env::var_os("HOME").filter(|h| !h.is_empty()).map(PathBuf::from)
    }
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
fn env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}

fn push_unique(out: &mut Vec<PathBuf>, path: PathBuf) {
    if !out.iter().any(|p| p == &path) {
        out.push(path);
    }
}

fn find_ci(parent: &Path, name: &str) -> Option<PathBuf> {
    let direct = parent.join(name);
    if direct.exists() {
        return Some(direct);
    }
    let entries = fs::read_dir(parent).ok()?;
    for e in entries.flatten() {
        let file_name = e.file_name();
        if file_name.to_string_lossy().eq_ignore_ascii_case(name) {
            let p = e.path();
            if p.is_dir() {
                return Some(p);
            }
        }
    }
    None
}

fn browser_user_data_roots(app: BrowserApp) -> Vec<PathBuf> {
    let mut roots = Vec::new();

    #[cfg(target_os = "windows")]
    {
        let local = env_path("LOCALAPPDATA");
        let roaming = env_path("APPDATA");
        let pairs: &[(&str, &[&str])] = match app {
            BrowserApp::Chrome => &[("Google", &["Chrome/User Data"])],
            BrowserApp::Edge => &[("Microsoft", &["Edge/User Data"])],
            BrowserApp::Brave => &[("BraveSoftware", &["Brave-Browser/User Data"])],
            BrowserApp::Vivaldi => &[("Vivaldi", &["User Data"])],
            BrowserApp::Chromium => &[("Chromium", &["User Data"])],
            BrowserApp::Opera => &[("Opera Software", &["Opera Stable"])],
            BrowserApp::OperaGx => &[("Opera Software", &["Opera GX Stable"])],
        };
        for (vendor, rels) in pairs {
            for base in [&local, &roaming].into_iter().flatten() {
                if let Some(v) = find_ci(base, vendor) {
                    for rel in *rels {
                        let mut cur = v.clone();
                        for part in rel.split('/') {
                            match find_ci(&cur, part) {
                                Some(next) => cur = next,
                                None => {
                                    cur = PathBuf::new();
                                    break;
                                }
                            }
                        }
                        if !cur.as_os_str().is_empty() {
                            push_unique(&mut roots, cur);
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = home_dir() {
            let support = home.join("Library/Application Support");
            let candidates: &[&str] = match app {
                BrowserApp::Chrome => &["Google/Chrome"],
                BrowserApp::Edge => &["Microsoft Edge", "com.microsoft.edgemac"],
                BrowserApp::Brave => &["BraveSoftware/Brave-Browser"],
                BrowserApp::Vivaldi => &["Vivaldi"],
                BrowserApp::Chromium => &["Chromium"],
                BrowserApp::Opera => &["com.operasoftware.Opera"],
                BrowserApp::OperaGx => &["com.operasoftware.OperaGX"],
            };
            for rel in candidates {
                let mut cur = support.clone();
                for part in rel.split('/') {
                    match find_ci(&cur, part) {
                        Some(next) => cur = next,
                        None => {
                            cur = PathBuf::new();
                            break;
                        }
                    }
                }
                if !cur.as_os_str().is_empty() {
                    push_unique(&mut roots, cur);
                }
            }
            let containers = home.join("Library/Containers");
            let container_rels: &[&str] = match app {
                BrowserApp::Edge => &["com.microsoft.edgemac/Data/Library/Application Support/Microsoft Edge"],
                BrowserApp::Chrome => &["com.google.Chrome/Data/Library/Application Support/Google/Chrome"],
                _ => &[],
            };
            for rel in container_rels {
                let mut cur = containers.clone();
                for part in rel.split('/') {
                    match find_ci(&cur, part) {
                        Some(next) => cur = next,
                        None => {
                            cur = PathBuf::new();
                            break;
                        }
                    }
                }
                if !cur.as_os_str().is_empty() {
                    push_unique(&mut roots, cur);
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let home = home_dir();
        let config = env_path("XDG_CONFIG_HOME")
            .or_else(|| home.as_ref().map(|h| h.join(".config")));
        if let Some(config) = config {
            let candidates: &[&str] = match app {
                BrowserApp::Chrome => &["google-chrome"],
                BrowserApp::Edge => &["microsoft-edge"],
                BrowserApp::Brave => &["BraveSoftware/Brave-Browser"],
                BrowserApp::Vivaldi => &["vivaldi"],
                BrowserApp::Chromium => &["chromium"],
                BrowserApp::Opera => &["opera"],
                BrowserApp::OperaGx => &["opera-gx"],
            };
            for rel in candidates {
                let mut cur = config.clone();
                for part in rel.split('/') {
                    match find_ci(&cur, part) {
                        Some(next) => cur = next,
                        None => {
                            cur = PathBuf::new();
                            break;
                        }
                    }
                }
                if !cur.as_os_str().is_empty() {
                    push_unique(&mut roots, cur);
                }
            }
        }
        if let Some(home) = &home {
            let extras: &[&str] = match app {
                BrowserApp::Chrome => &[
                    "snap/chromium/common/google-chrome",
                    ".var/app/com.google.Chrome/config/google-chrome",
                ],
                BrowserApp::Edge => &[".var/app/com.microsoft.Edge/config/microsoft-edge"],
                BrowserApp::Brave => &[
                    "snap/brave/current/.config/BraveSoftware/Brave-Browser",
                    ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser",
                ],
                BrowserApp::Vivaldi => &[".var/app/com.vivaldi.Vivaldi/config/vivaldi"],
                BrowserApp::Chromium => &[
                    "snap/chromium/common/chromium",
                    ".var/app/org.chromium.Chromium/config/chromium",
                ],
                BrowserApp::Opera => &[".var/app/com.opera.Opera/config/opera"],
                BrowserApp::OperaGx => &[],
            };
            for rel in extras {
                let p = home.join(rel);
                if p.is_dir() {
                    push_unique(&mut roots, p);
                }
            }
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        if let Some(config) = env_path("XDG_CONFIG_HOME").or_else(|| home_dir().map(|h| h.join(".config"))) {
            let name = match app {
                BrowserApp::Chrome => "google-chrome",
                BrowserApp::Edge => "microsoft-edge",
                BrowserApp::Brave => "BraveSoftware/Brave-Browser",
                BrowserApp::Vivaldi => "vivaldi",
                BrowserApp::Chromium => "chromium",
                BrowserApp::Opera => "opera",
                BrowserApp::OperaGx => "opera-gx",
            };
            let mut cur = config;
            for part in name.split('/') {
                if let Some(next) = find_ci(&cur, part) {
                    cur = next;
                } else {
                    cur = PathBuf::new();
                    break;
                }
            }
            if !cur.as_os_str().is_empty() {
                push_unique(&mut roots, cur);
            }
        }
    }

    roots.retain(|p| p.is_dir());
    roots
}

fn discord_candidate_parents() -> Vec<PathBuf> {
    let mut parents = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Some(p) = env_path("APPDATA") {
            push_unique(&mut parents, p);
        }
        if let Some(p) = env_path("LOCALAPPDATA") {
            push_unique(&mut parents, p);
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = home_dir() {
            push_unique(&mut parents, home.join("Library/Application Support"));
        }
    }
    #[cfg(target_os = "linux")]
    {
        let config = env_path("XDG_CONFIG_HOME")
            .or_else(|| home_dir().map(|h| h.join(".config")));
        if let Some(p) = config {
            push_unique(&mut parents, p);
        }
        if let Some(home) = home_dir() {
            push_unique(&mut parents, home.join("snap/discord/current/.config"));
            push_unique(&mut parents, home.join(".var/app/com.discordapp.Discord/config"));
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        if let Some(p) = env_path("XDG_CONFIG_HOME").or_else(|| home_dir().map(|h| h.join(".config"))) {
            push_unique(&mut parents, p);
        }
    }
    parents
}

const DISCORD_NAMES: &[(&str, &[&str])] = &[
    ("stable", &["discord", "Discord"]),
    ("ptb", &["discordptb", "DiscordPTB"]),
    ("canary", &["discordcanary", "DiscordCanary"]),
    ("lightcord", &["lightcord", "Lightcord"]),
];

pub fn discover_discord() -> Vec<DiscordInstall> {
    let mut installs = Vec::new();
    for parent in discord_candidate_parents() {
        for (install, names) in DISCORD_NAMES {
            for name in *names {
                let Some(root) = find_ci(&parent, name) else { continue };
                if root.join("Local Storage/leveldb").is_dir()
                    || root.join("Cache").is_dir()
                    || root.join("IndexedDB").is_dir()
                    || root.join("Local State").is_file()
                {
                    let local_state = if root.join("Local State").is_file() {
                        Some(root.join("Local State"))
                    } else if root.parent().map(|p| p.join("Local State").is_file()).unwrap_or(false) {
                        root.parent().map(|p| p.join("Local State"))
                    } else {
                        None
                    };
                    let key = (install.to_string(), root.clone());
                    if !installs.iter().any(|i: &DiscordInstall| i.install == key.0 && i.root == key.1) {
                        installs.push(DiscordInstall {
                            install: install.to_string(),
                            root,
                            local_state,
                        });
                    }
                    break;
                }
            }
        }
    }
    installs
}

fn is_profile_dir(name: &str) -> bool {
    if name == "Default" {
        return true;
    }
    if let Some(rest) = name.strip_prefix("Profile ") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
    }
    false
}

fn has_browser_data(dir: &Path) -> bool {
    dir.join("Login Data").is_file()
        || dir.join("Cookies").is_file()
        || dir.join("Network/Cookies").is_file()
}

pub fn discover_browsers(
    apps: &[BrowserApp],
    profile_filter: &[String],
) -> Vec<BrowserProfile> {
    let mut result = Vec::new();
    let want_profile = |name: &str| -> bool {
        profile_filter.is_empty()
            || profile_filter.iter().any(|f| f.trim() == "*" || f.eq_ignore_ascii_case(name))
    };
    for &app in apps {
        for user_data_dir in browser_user_data_roots(app) {
            let local_state = user_data_dir.join("Local State");
            let Ok(entries) = fs::read_dir(&user_data_dir) else { continue };
            let mut profiles: Vec<(String, PathBuf)> = Vec::new();
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else { continue };
                if !ft.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if !is_profile_dir(&name) || !want_profile(&name) {
                    continue;
                }
                let p = entry.path();
                if has_browser_data(&p) {
                    profiles.push((name, p));
                }
            }
            profiles.sort_by(|a, b| a.0.cmp(&b.0));
            for (profile_name, profile_dir) in profiles {
                result.push(BrowserProfile {
                    app,
                    local_state: local_state.clone(),
                    profile_name,
                    profile_dir,
                });
            }
        }
    }
    result
}

fn firefox_parents() -> Vec<PathBuf> {
    let mut out = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Some(p) = env_path("APPDATA") {
            push_unique(&mut out, p.join("Mozilla/Firefox"));
        }
        if let Some(p) = env_path("LOCALAPPDATA") {
            push_unique(&mut out, p.join("Mozilla/Firefox"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = home_dir() {
            push_unique(&mut out, home.join("Library/Application Support/Firefox"));
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(home) = home_dir() {
            push_unique(&mut out, home.join(".mozilla/firefox"));
            push_unique(&mut out, home.join("snap/firefox/common/.mozilla/firefox"));
            push_unique(&mut out, home.join(".var/app/org.mozilla.firefox/.mozilla/firefox"));
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        if let Some(home) = home_dir() {
            push_unique(&mut out, home.join(".mozilla/firefox"));
        }
    }
    out
}

pub fn discover_firefox() -> Vec<FirefoxProfile> {
    let mut result = Vec::new();
    for parent in firefox_parents() {
        if !parent.is_dir() {
            continue;
        }
        let mut dirs: Vec<PathBuf> = Vec::new();
        // profiles.ini is authoritative for the profile names and locations.
        if let Ok(ini) = fs::read_to_string(parent.join("profiles.ini")) {
            let mut current_is_relative = true;
            for line in ini.lines() {
                let line = line.trim();
                if line.starts_with('[') {
                    current_is_relative = true;
                    continue;
                }
                if let Some(v) = line.strip_prefix("IsRelative=") {
                    current_is_relative = v.trim() == "1";
                } else if let Some(v) = line.strip_prefix("Path=") {
                    let p = PathBuf::from(v.trim());
                    let resolved = if current_is_relative || p.is_absolute() {
                        parent.join(p)
                    } else {
                        p
                    };
                    if resolved.join("logins.json").is_file()
                        || resolved.join("cookies.sqlite").is_file()
                        || resolved.join("places.sqlite").is_file()
                    {
                        push_unique(&mut dirs, resolved);
                    }
                }
            }
        }
        let profiles_dir = parent.join("Profiles");
        if let Ok(entries) = fs::read_dir(&profiles_dir) {
            for e in entries.flatten() {
                if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    let p = e.path();
                    if p.join("logins.json").is_file()
                        || p.join("cookies.sqlite").is_file()
                        || p.join("places.sqlite").is_file()
                    {
                        push_unique(&mut dirs, p);
                    }
                }
            }
        }
        for dir in dirs {
            let name = dir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "default".to_string());
            if !result.iter().any(|p: &FirefoxProfile| p.profile_dir == dir) {
                result.push(FirefoxProfile {
                    profile_name: name,
                    profile_dir: dir,
                });
            }
        }
    }
    result
}

fn gecko_parents(app: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Some(p) = env_path("APPDATA") {
            push_unique(&mut out, p.join(app));
        }
        if let Some(p) = env_path("LOCALAPPDATA") {
            push_unique(&mut out, p.join(app));
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = home_dir() {
            push_unique(&mut out, home.join("Library/Application Support").join(app));
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(home) = home_dir() {
            let lower = app.to_ascii_lowercase();
            push_unique(&mut out, home.join(format!(".{lower}")));
            push_unique(&mut out, home.join(format!(".{app}")));
            push_unique(&mut out, home.join(format!("snap/{lower}/common/.{lower}")));
            push_unique(&mut out, home.join(format!(".var/app/org.mozilla.{app}/.{lower}")));
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        if let Some(home) = home_dir() {
            push_unique(&mut out, home.join(format!(".{app}")));
        }
    }
    out
}

fn discover_gecko_profiles(app: &str) -> Vec<FirefoxProfile> {
    let mut result = Vec::new();
    for parent in gecko_parents(app) {
        if !parent.is_dir() {
            continue;
        }
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Ok(ini) = fs::read_to_string(parent.join("profiles.ini")) {
            let mut relative = true;
            for line in ini.lines() {
                let line = line.trim();
                if line.starts_with('[') {
                    relative = true;
                    continue;
                }
                if let Some(v) = line.strip_prefix("IsRelative=") {
                    relative = v.trim() == "1";
                } else if let Some(v) = line.strip_prefix("Path=") {
                    let p = PathBuf::from(v.trim());
                    let resolved = if relative || p.is_absolute() { parent.join(p) } else { p };
                    if resolved.join("logins.json").is_file()
                        || resolved.join("prefs.js").is_file()
                        || resolved.join("key4.db").is_file()
                    {
                        push_unique(&mut dirs, resolved);
                    }
                }
            }
        }
        let profiles_dir = parent.join("Profiles");
        if let Ok(entries) = fs::read_dir(&profiles_dir) {
            for e in entries.flatten() {
                if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    let p = e.path();
                    if p.join("logins.json").is_file() || p.join("prefs.js").is_file() {
                        push_unique(&mut dirs, p);
                    }
                }
            }
        }
        for dir in dirs {
            let name = dir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "default".into());
            if !result.iter().any(|p: &FirefoxProfile| p.profile_dir == dir) {
                result.push(FirefoxProfile {
                    profile_name: name,
                    profile_dir: dir,
                });
            }
        }
    }
    result
}

pub fn discover_thunderbird() -> Vec<FirefoxProfile> {
    discover_gecko_profiles("Thunderbird")
}

fn electron_has_data(root: &Path) -> bool {
    root.join("Local Storage/leveldb").is_dir()
        || root.join("Session Storage/leveldb").is_dir()
        || root.join("IndexedDB").is_dir()
        || root.join("tdata").is_dir()
        || root.join("sql/db.sqlite").is_file()
        || root.join("Preferences").is_file()
        || root.join("Local State").is_file()
}

pub fn discover_electron_apps(apps: &[ElectronApp]) -> Vec<ElectronInstall> {
    let mut result = Vec::new();
    for &app in apps {
        let (win, mac, lin) = app.rels();
        let _ = (&win, &mac, &lin);
        let mut bases: Vec<PathBuf> = Vec::new();
        #[cfg(target_os = "windows")]
        {
            for var in ["APPDATA", "LOCALAPPDATA"] {
                if let Some(p) = env_path(var) {
                    push_unique(&mut bases, p);
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(home) = home_dir() {
                push_unique(&mut bases, home.join("Library/Application Support"));
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(home) = home_dir() {
                push_unique(&mut bases, env_path("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config")));
                push_unique(&mut bases, home.join(".config"));
                push_unique(&mut bases, home);
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            if let Some(p) = env_path("XDG_CONFIG_HOME").or_else(|| home_dir().map(|h| h.join(".config"))) {
                push_unique(&mut bases, p);
            }
        }
        let rels: &[&str] = {
            #[cfg(target_os = "windows")]
            { win }
            #[cfg(target_os = "macos")]
            { mac }
            #[cfg(not(any(target_os = "windows", target_os = "macos")))]
            { lin }
        };
        for base in &bases {
            for rel in rels {
                let mut cur = base.clone();
                let mut ok = true;
                for part in rel.split('/') {
                    if let Some(next) = find_ci(&cur, part) {
                        cur = next;
                    } else {
                        ok = false;
                        break;
                    }
                }
                if ok && electron_has_data(&cur) && !result.iter().any(|i: &ElectronInstall| i.root == cur) {
                    result.push(ElectronInstall { app, root: cur });
                }
            }
        }
    }
    result
}
