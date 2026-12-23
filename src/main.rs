mod chromium;
mod discord;
mod dpapi;
mod firefox;
mod electron;
mod fsops;
mod nss;
mod paths;
mod report;

use chrono::Utc;
use clap::Parser;
use paths::{BrowserApp, BrowserProfile, DiscordInstall, ElectronApp, FirefoxProfile};
use report::{Environment, Report, RunOptions, TargetReport};
use std::fs;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Parser, Debug)]
#[command(
    name = "extractor",
    version = VERSION,
    about = "Extract forensic artifacts from local desktop applications for offline inspection"
)]
struct Args {
    /// Extract everything (default when no target flags are given)
    #[arg(long)]
    all: bool,
    /// Extract Discord installs and auth tokens
    #[arg(long)]
    discord: bool,
    /// Extract saved logins
    #[arg(long)]
    passwords: bool,
    /// Extract cookies
    #[arg(long)]
    cookies: bool,
    /// Extract browsing history
    #[arg(long)]
    history: bool,
    /// Extract autofill entries
    #[arg(long)]
    autofill: bool,
    /// Extract bookmarks
    #[arg(long)]
    bookmarks: bool,
    /// Comma-separated app filter: chrome,edge,brave,vivaldi,chromium,opera,opera-gx,firefox,thunderbird,telegram,slack,teams,vscode,whatsapp,signal,element,discord
    #[arg(long, value_delimiter = ',')]
    browsers: Vec<String>,
    /// Comma-separated profile filter: Default,Profile 1
    #[arg(long, value_delimiter = ',')]
    profiles: Vec<String>,
    /// Base output directory (default: ./extractor-out)
    #[arg(long)]
    out: Option<PathBuf>,
    /// Show cleartext secrets in console/Markdown display (JSON is always cleartext)
    #[arg(long)]
    reveal: bool,
    /// Do not create a zip archive of the run directory
    #[arg(long)]
    no_zip: bool,
    /// Print the full JSON report to stdout
    #[arg(long)]
    json: bool,
}

fn resolve_options(args: &Args) -> RunOptions {
    let any_artifact =
        args.passwords || args.cookies || args.history || args.autofill || args.bookmarks;
    let no_flags = !(args.all
        || args.discord
        || any_artifact
        || !args.browsers.is_empty()
        || !args.profiles.is_empty());
    let all = args.all || no_flags;
    let browser_requested = all
        || any_artifact
        || !args.browsers.is_empty()
        || !args.profiles.is_empty();
    let all_artifacts = browser_requested && (all || !any_artifact);
    let discord = all
        || args.discord
        || args.browsers.iter().any(|s| s.eq_ignore_ascii_case("discord"));
    RunOptions {
        requested_all: all,
        discord,
        passwords: all_artifacts || args.passwords,
        cookies: all_artifacts || args.cookies,
        history: all_artifacts || args.history,
        autofill: all_artifacts || args.autofill,
        bookmarks: all_artifacts || args.bookmarks,
        browsers_filter: args.browsers.clone(),
        profiles_filter: args.profiles.clone(),
        reveal: args.reveal,
        no_zip: args.no_zip,
        json: args.json,
    }
}

fn parse_browser_filter(filter: &[String], errors: &mut Vec<String>) -> Vec<BrowserApp> {
    if filter.is_empty() || filter.iter().any(|s| s.trim() == "*") {
        return BrowserApp::all().to_vec();
    }
    let mut apps = Vec::new();
    for name in filter {
        match BrowserApp::from_filter(name) {
            Some(app) if !apps.contains(&app) => apps.push(app),
            Some(_) => {}
            None if is_extra_app_name(name) => {}
            None => errors.push(format!("unknown browser in --browsers: {name}")),
        }
    }
    apps
}

fn is_extra_app_name(s: &str) -> bool {
    let n = s.trim().to_ascii_lowercase();
    n == "discord"
        || n == "firefox"
        || n == "thunderbird"
        || n == "electron"
        || n == "*"
        || ElectronApp::from_filter(&n).is_some()
}

fn extra_apps(opts: &RunOptions) -> (bool, Vec<ElectronApp>) {
    if opts.browsers_filter.is_empty() {
        if opts.requested_all {
            return (true, ElectronApp::all().to_vec());
        }
        return (false, Vec::new());
    }
    let wildcard = opts.browsers_filter.iter().any(|s| s.trim() == "*");
    let thunderbird = wildcard || opts.browsers_filter.iter().any(|s| s.eq_ignore_ascii_case("thunderbird") || s.eq_ignore_ascii_case("electron"));
    let mut electron = Vec::new();
    if wildcard || opts.browsers_filter.iter().any(|s| s.eq_ignore_ascii_case("electron")) {
        electron.extend_from_slice(ElectronApp::all());
    }
    for name in &opts.browsers_filter {
        if let Some(app) = ElectronApp::from_filter(name) {
            if !electron.contains(&app) {
                electron.push(app);
            }
        }
    }
    (thunderbird, electron)
}

fn want_firefox(opts: &RunOptions) -> bool {
    if opts.browsers_filter.is_empty() {
        return opts.requested_all
            || opts.passwords
            || opts.cookies
            || opts.history
            || opts.autofill
            || opts.bookmarks;
    }
    opts.browsers_filter
        .iter()
        .any(|s| s.eq_ignore_ascii_case("firefox") || s.trim() == "*")
}

fn create_run_dir(out: Option<PathBuf>) -> Result<PathBuf, String> {
    let base = out.unwrap_or_else(|| PathBuf::from("extractor-out"));
    fs::create_dir_all(&base).map_err(|e| format!("create output dir {}: {e}", base.display()))?;
    let stamp = Utc::now().format("%Y-%m-%dT%H-%M-%SZ").to_string();
    let mut run_dir = base.join(&stamp);
    let mut n = 1u32;
    while run_dir.exists() {
        run_dir = base.join(format!("{stamp}-{n}"));
        n += 1;
    }
    fs::create_dir_all(&run_dir).map_err(|e| format!("create run dir {}: {e}", run_dir.display()))?;
    Ok(run_dir)
}

fn guarded<F>(id: &str, targets: &mut Vec<TargetReport>, errors: &mut Vec<String>, f: F)
where
    F: FnOnce() -> TargetReport,
{
    match panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(t) => targets.push(t),
        Err(_) => errors.push(format!("target {id} failed unexpectedly and was skipped")),
    }
}

fn print_human(report: &Report, zip_path: Option<&Path>) {
    let s = &report.summary;
    println!("Extractor {}", VERSION);
    println!("Run directory: {}", report.run_dir);
    if let Some(z) = zip_path {
        println!("Archive:       {}", z.display());
    }
    println!(
        "Targets: {} ({} ok, {} partial, {} failed)",
        s.targets_total, s.targets_ok, s.targets_partial, s.targets_failed
    );
    println!(
        "Raw files: {} ({} bytes, {} hash mismatch)",
        s.artifact_files, s.artifact_bytes, s.hash_mismatches
    );
    println!(
        "Secrets: {} tokens, {} logins ok / {} locked, {} cookies ok / {} locked",
        s.tokens, s.logins_ok, s.logins_locked, s.cookies_ok, s.cookies_locked
    );
    println!(
        "Records: {} history, {} visits, {} downloads, {} searches, {} autofill, {} bookmarks",
        s.history_rows, s.visits, s.downloads, s.search_terms, s.autofill_rows, s.bookmarks
    );
    println!(
        "Extras:  {} credit cards, {} settings, {} timeline events",
        s.credit_cards, s.settings, s.timeline_events
    );

    if s.tokens > 0 {
        println!("\nDiscord tokens ({}):", s.tokens);
        for t in report.targets.iter().flat_map(|t| t.tokens.iter()) {
            println!(
                "  [{}] {} user={} ({})",
                t.source,
                t.display(report.options.reveal),
                t.user_id.as_deref().unwrap_or("?"),
                t.encoding
            );
        }
    }
    if s.errors > 0 {
        println!("\nErrors/warnings ({}):", s.errors);
        for e in report.errors.iter().chain(report.targets.iter().flat_map(|t| t.errors.iter())) {
            println!("  - {e}");
        }
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    let started = Utc::now();
    let opts = resolve_options(&args);
    let mut report_errors = Vec::new();
    let browser_apps = if opts.passwords
        || opts.cookies
        || opts.history
        || opts.autofill
        || opts.bookmarks
        || !opts.browsers_filter.is_empty()
        || !opts.profiles_filter.is_empty()
    {
        parse_browser_filter(&opts.browsers_filter, &mut report_errors)
    } else {
        Vec::new()
    };

    let run_dir = match create_run_dir(args.out.clone()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("extractor: {e}");
            return ExitCode::FAILURE;
        }
    };
    let raw_dir = run_dir.join("raw");
    let stage_root = run_dir.join(".stage");
    let work_root = run_dir.join(".work");
    for dir in [&raw_dir, &stage_root, &work_root] {
        if let Err(e) = fs::create_dir_all(dir) {
            eprintln!("extractor: create {}: {e}", dir.display());
            return ExitCode::FAILURE;
        }
    }

    let mut targets: Vec<TargetReport> = Vec::new();

    if opts.discord {
        for install in paths::discover_discord() {
            let id = format!("discord/{}", install.install);
            let raw = &raw_dir;
            let discovered: DiscordInstall = install;
            guarded(&id, &mut targets, &mut report_errors, move || {
                discord::extract_discord(&discovered, raw)
            });
        }
    }

    if !browser_apps.is_empty() {
        let profiles: Vec<BrowserProfile> = paths::discover_browsers(&browser_apps, &opts.profiles_filter);
        for profile in profiles {
            let id = format!("{}/{}", profile.app.key(), profile.profile_name);
            let raw = &raw_dir;
            let stage = &stage_root;
            let work = &work_root;
            let options = &opts;
            guarded(&id, &mut targets, &mut report_errors, move || {
                chromium::extract_browser(&profile, raw, stage, work, options)
            });
        }
    }

    let (want_thunderbird, electron_apps) = extra_apps(&opts);

    if want_thunderbird {
        let profiles: Vec<FirefoxProfile> = paths::discover_thunderbird()
            .into_iter()
            .filter(|p| {
                opts.profiles_filter.is_empty()
                    || opts.profiles_filter.iter().any(|f| f.trim() == "*" || f.eq_ignore_ascii_case(&p.profile_name))
            })
            .collect();
        for profile in profiles {
            let id = format!("thunderbird/{}", profile.profile_name);
            let raw = &raw_dir;
            let stage = &stage_root;
            let work = &work_root;
            let options = &opts;
            guarded(&id, &mut targets, &mut report_errors, move || {
                firefox::extract_gecko_profile(
                    &profile,
                    raw,
                    stage,
                    work,
                    options,
                    "Thunderbird",
                    report::TargetKind::Thunderbird,
                )
            });
        }
    }

    if !electron_apps.is_empty() {
        for install in paths::discover_electron_apps(&electron_apps) {
            let id = format!("electron/{}", install.app.key());
            let raw = &raw_dir;
            let options = &opts;
            guarded(&id, &mut targets, &mut report_errors, move || {
                electron::extract_electron(&install, raw, options)
            });
        }
    }

    if want_firefox(&opts) {
        let profiles: Vec<FirefoxProfile> = paths::discover_firefox()
            .into_iter()
            .filter(|p| {
                opts.profiles_filter.is_empty()
                    || opts.profiles_filter.iter().any(|f| f.trim() == "*" || f.eq_ignore_ascii_case(&p.profile_name))
            })
            .collect();
        for profile in profiles {
            let id = format!("firefox/{}", profile.profile_name);
            let raw = &raw_dir;
            let stage = &stage_root;
            let work = &work_root;
            let options = &opts;
            guarded(&id, &mut targets, &mut report_errors, move || {
                firefox::extract_firefox(&profile, raw, stage, work, options)
            });
        }
    }

    // Remove scratch directories before reporting or zipping.
    let _ = fs::remove_dir_all(&stage_root);
    let _ = fs::remove_dir_all(&work_root);

    // Final integrity pass: every file in raw/ must match its reported SHA-256.
    for t in &mut targets {
        for a in &mut t.artifacts {
            match fsops::hash_file(&a.raw_path(&raw_dir)) {
                Ok((hash, _)) if hash == a.sha256 => {}
                Ok((hash, _)) => {
                    a.hash_matches = false;
                    t.errors.push(format!(
                        "raw hash mismatch for {}: expected {}, got {hash}",
                        a.path, a.sha256
                    ));
                }
                Err(e) => {
                    a.hash_matches = false;
                    t.errors.push(format!("verify raw {}: {e}", a.path));
                }
            }
        }
    }

    let environment = Environment {
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        username: std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_default(),
        hostname: std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_default(),
        command_line: std::env::args().collect(),
    };
    let mut report = Report {
        schema_version: 2,
        tool: "extractor".into(),
        version: VERSION.into(),
        platform: std::env::consts::OS.into(),
        environment,
        started_at: started.to_rfc3339(),
        finished_at: Utc::now().to_rfc3339(),
        run_dir: run_dir.display().to_string(),
        options: opts.clone(),
        summary: Default::default(),
        timeline: Vec::new(),
        targets,
        errors: report_errors,
    };
    report.compute_summary();

    if let Err(e) = report::write_report(&report, &run_dir, opts.reveal) {
        eprintln!("extractor: {e}");
    }

    let zip_path = if opts.no_zip {
        None
    } else {
        match report::zip_run_dir(&run_dir) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("extractor: zip failed: {e}");
                None
            }
        }
    };

    if opts.json {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(e) => eprintln!("extractor: print JSON failed: {e}"),
        }
    } else {
        print_human(&report, zip_path.as_deref());
    }

    // Exit 0 on partial success; 1 only when every requested target failed.
    if report.summary.targets_ok + report.summary.targets_partial > 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
