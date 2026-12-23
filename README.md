# Extractor

Offline forensic artifact extractor for local desktop applications. It copies
raw application data byte-for-byte (preserving mtimes and recording SHA-256
hashes), decrypts what the current platform allows, and writes a machine-readable
`report.json`, a human-readable `report.md`, CSV exports, and an optional zip
archive.

No network calls, no telemetry, no config files. All work happens against
copies of the source data.

---

## What it extracts

| Application | Discovered installs / profiles | Extracted data |
| --- | --- | --- |
| Discord (stable, PTB, Canary, Lightcord) | `APPDATA` and `LOCALAPPDATA` (Windows), XDG / Snap / Flatpak (Linux), Application Support (macOS) | Auth tokens (plaintext, DPAPI `v10`/`v11`, bare DPAPI, OSCrypt `v10`/`v11`), whole `Local Storage/leveldb`, `Session Storage/leveldb`, `Cache/`, `Code Cache`, `IndexedDB/`, `Local State`, `Preferences`, `settings.json` |
| Chrome, Edge, Brave, Vivaldi, Chromium, Opera, Opera GX | `Default` and `Profile 1..N` containing `Login Data` or `Cookies` (including `Network/Cookies`) | Saved logins, cookies, history (`urls` + `visits`), downloads, keyword search terms, autofill (`Web Data` + `autofill_profile_*` sub-tables), credit cards, bookmarks (`Bookmarks`), `Preferences`/`Secure Preferences` settings, `Local State` settings, `Sessions` |
| Firefox | `profiles.ini` and `Profiles/` | `logins.json` (and legacy `signons.sqlite`) host/username/password with real NSS decryption, `cookies.sqlite`, `places.sqlite` history/bookmarks/downloads annotations, `formhistory.sqlite`, `permissions.sqlite`, `extensions.json`, `prefs.js`, sessionstore copies, `key4.db`/`logins.json` raw |
| Thunderbird | `profiles.ini` and `Profiles/` | Same Gecko extraction as Firefox (NSS logins, cookies, history, downloads, form history, permissions, extensions, prefs), labelled `thunderbird/...` |
| Electron apps (Telegram Desktop, Slack, Microsoft Teams, Visual Studio Code, WhatsApp, Signal, Element) | Per-app config/data directories under APPDATA / LOCALAPPDATA / XDG / Application Support | Verbatim `Local Storage/leveldb`, `Session Storage/leveldb`, `IndexedDB`, `Cache`, `Code Cache`, `GPUCache`, `DawnCache`, `blob_storage`, `Network`, `tdata`, `sql`, `Databases`, `Preferences`, `Secure Preferences`, `Local State`, `settings.json`; credential/token carving from leveldb; JSON settings |

### Decryption support

- **Chromium OSCrypt (`v10`/`v11`)** with AES-256-GCM on Windows/Linux and
  AES-128-CBC on Linux "peanuts" / macOS Keychain-derived keys.
- **Legacy raw DPAPI** values with no encryption prefix.
- **Windows DPAPI** (`CryptUnprotectData`) and **macOS Keychain**
  (`<App> Safe Storage`) paths.
- **v20 App-Bound Encryption** best-effort via Chrome's Elevator COM interface
  on Windows; failures are reported as `locked`, never fatal.
- **Firefox NSS**: `key4.db` PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC) and legacy
  `pbeWithSha1AndTripleDES-CBC` key recovery, then `logins.json` 3DES and
  AES-256-CBC value decryption. An optional `EXTRACTOR_MASTER_PASSWORD` env var
  overrides the empty/NSS master password. Unprotected entries keep their
  ciphertext and are labelled `NSS-locked`.
- **Telegram `tdata` and Signal `sql/db.sqlite`** are copied verbatim; their
  proprietary/SQLCipher encryption is not attempted.
- Discord `v20`-style Chrome App-Bound values on Linux/macOS are not applicable;
  unsupported schemes remain visible as `locked` with ciphertext.

---

## Build

Requires Rust stable (edition 2021). SQLite is statically linked via `rusqlite`
with the `bundled` feature — no system SQLite dependency.

```sh
# Windows 11 (MSVC toolchain recommended):
cargo build --release
# binary: target\release\extractor.exe

# Linux:
cargo build --release
# binary: target/release/extractor

# macOS (Apple Silicon / Intel):
cargo build --release
# binary: target/release/extractor
```

Cross-compiling from another OS needs the appropriate target std and C toolchain
for bundled SQLite (e.g. `rustup target add x86_64-pc-windows-gnu` plus
`x86_64-w64-mingw32-gcc`). The Windows (`CryptUnprotectData`,
`IElevator::DecryptData`) and macOS (`Security.framework` Keychain) code paths
are `cfg`-gated and type-checked for `x86_64-pc-windows-gnu` and
`aarch64-apple-darwin`.

Prebuilt binaries are attached to GitHub Releases. A GitHub Actions workflow
builds the Windows `extractor.exe` (and produces a release with the executable
attached); the Linux/macOS builds can be produced with `cargo build --release`
for your target.

Tests:

```sh
cargo test --release
```

The test suite covers Discord token boundaries, DPAPI/OSCrypt vectors, Chromium
"peanuts" key derivation, v20 reporting, NSS ASN.1 parsing, and an NSS
`logins.json` AES-256-CBC decryption fixture.

---

## Usage

```text
extractor [--all] [--discord] [--passwords] [--cookies] [--history]
          [--autofill] [--bookmarks] [--browsers <list>] [--profiles <list>]
          [--out <dir>] [--reveal] [--no-zip] [--json]
```

Running with no target flags is equivalent to `--all`.

| Flag | Effect |
| --- | --- |
| `--all` | Everything: Discord + Thunderbird + all discovered Electron apps + every browser/Firefox profile + all artifact types. |
| `--discord` | Discord installs only (tokens + verbatim leveldb, Session Storage, `Cache`, `Code Cache`, `IndexedDB`, `Local State`, `Preferences`, `settings.json`). |
| `--passwords` | Chromium `Login Data` (and `Login Data For Account`) passwords and Firefox/Thunderbird `logins.json` / legacy `signons.sqlite` (with NSS decryption), plus `key4.db`/`logins.json` raw copies. |
| `--cookies` | Chromium `Cookies`/`Network/Cookies` and Firefox/Thunderbird `cookies.sqlite`. |
| `--history` | Chromium `History` (`urls` and `visits`) and Firefox `places.sqlite` (`moz_places`, `moz_historyvisits`). |
| `--autofill` | Chromium `Web Data` (`autofill`, `autofill_profile_*`) and Firefox/Thunderbird `formhistory.sqlite`. |
| `--bookmarks` | Chromium `Bookmarks` JSON and Firefox/Thunderbird `moz_bookmarks`. |
| `--browsers <list>` | Comma-separated filter. Chromium: `chrome,edge,brave,vivaldi,chromium,opera,opera-gx`. Gecko: `firefox,thunderbird`. Electron: `telegram,slack,teams,vscode,whatsapp,signal,element` (aliases accepted). `discord` and `electron` are also valid; `*` selects all. |
| `--profiles <list>` | Comma-separated profile names, e.g. `Default,Profile 1` or `default-release` (case-insensitive; `*` for all). |
| `--out <dir>` | Base output directory; default is `./extractor-out`. |
| `--reveal` | Show cleartext secrets in console and `report.md`. **Masking is display-only**; `report.json` always contains cleartext credentials by design. |
| `--no-zip` | Skip creating the zip archive. |
| `--json` | Print the complete JSON report to stdout instead of the human summary. |

Exit code is `0` if at least one requested target succeeded (partial success),
`1` only if every requested target failed or no targets were found. Per-artifact
errors are collected in the report and never abort the run.

### Filtering examples

```sh
# One browser only
extractor --browsers chrome --passwords --cookies --history

# Thunderbird plus the Slack and Signal Electron apps
extractor --browsers thunderbird,slack,signal --passwords --cookies --history

# Everything except Discord, into a specific folder
extractor --browsers chromium,firefox,thunderbird --out /cases/run1
```

When a filter selects no install for an app, that app is simply skipped; other
apps still run.

---

## Output layout

```text
<out>/<ISO8601>/
  raw/                     byte-exact copies, mtimes preserved
    discord/stable/...
    chrome/Default/...
    thunderbird/<profile>/...
    firefox/<profile>/...
    electron/telegram/...
    electron/slack/...
  report.json              full structured report (schema_version 2)
  report.md                human summary tables and raw-file hash table
  artifacts.csv            every raw artifact with SHA-256, size and metadata
  secrets.csv              every secret/token/login/cookie/card record (cleartext in JSON)
  downloads.csv            download records with URLs and timestamps
  timeline.csv             chronological artifact/secret/download events
  <out>/<ISO8601>.zip      zip of the run directory (unless --no-zip)
```

`report.json` includes:

- `environment` — OS, architecture, username, hostname and the command line used.
- `timeline` — a normalized chronological view of discovery, decryption and
  download/visit events.
- Per-target `downloads`, `visits`, `search_terms`, `credit_cards`, `settings`,
  plus the existing artifacts, logins, cookies, history, bookmarks, autofill,
  tokens and locked/encrypted records.
- `source_sha256` and `sha256` for every raw file, with `hash_matches` from a
  final integrity pass.

`summary` aggregates counts, including timeline and download/visit/search/card
totals.

SQLite databases are **never read in place**. Each database plus its `-wal`,
`-shm` and `-journal` sidecars is copied to an isolated staging directory first;
one pristine copy is committed to `raw/` and a scratch copy is queried so WAL
replay cannot alter any `raw/` file hash. A final integrity pass re-hashes every
file in `raw/` and reports any change as a `hash_matches: false` error.

---

## Extraction details

### Discord

- Stable, PTB, Canary and Lightcord installs are discovered under
  `%APPDATA%` and `%LOCALAPPDATA%`, and in XDG/Snap/Flatpak locations on Linux.
- The whole leveldb, Session Storage, cache and IndexedDB trees are copied
  verbatim before any scanning.
- Tokens are carved from plaintext, bare DPAPI `CryptProtectData` blobs,
  `v10`/`v11` + DPAPI, and `v10`/`v11` + Chromium OSCrypt AES-GCM records.
- User IDs are decoded from the base64 token prefix when they are numeric
  snowflakes. Display is masked as `MTA5...abc` unless `--reveal`.
- Extra directories (`Code Cache`, `GPUCache`, `DawnCache`, `Network`, `logs`,
  `Session Storage`, etc.) are copied when present.

### Chromium-family browsers

- Auto-discovers `Default` and `Profile 1..N` directories that contain
  `Login Data` or `Cookies`, including `Network/Cookies`.
- Reads the AES-256 key from `Local State` → `os_crypt.encrypted_key`
  (base64, optional 5-byte `DPAPI` prefix, unprotect on Windows; macOS
  Keychain-derived key; Linux peanuts PBKDF2).
- Decrypts `v10`/`v11` (3-byte prefix, 12-byte nonce, AES-256-GCM, 16-byte tag)
  and legacy raw DPAPI. `v20` is attempted through the Chrome Elevator COM
  service and reported as `locked` when unavailable.
- Extracts history from `urls`, per-visit records from `visits`, downloads,
  `keyword_search_terms`, autofill plus `autofill_profile_names/emails/phones`,
  credit cards, and bookmarks.
- Parses `Preferences`, `Secure Preferences`, `Local State` and `Sessions` into
  settings artifacts and JSON settings (profile/account, homepage, search
  provider, sync/sign-in, extensions, downloads).
- Ignores unrelated profile directories and logs per-profile errors instead of
  aborting.

### Firefox / Thunderbird (Gecko)

- Discovers profiles through `profiles.ini` (`IsRelative`/`Path`) and
  `Profiles/`, filtering by profile name when `--profiles` is used.
- Reads `logins.json` host/username and decrypts usernames/passwords with the
  NSS key in `key4.db` (PBES2 AES-256-CBC and legacy 3DES). Entries that cannot
  be unlocked are kept as `NSS-locked` with ciphertext.
- Reads plaintext `cookies.sqlite` (`moz_cookies`) and `places.sqlite`
  (`moz_places`, `moz_historyvisits`, `moz_bookmarks`, `moz_annos` download
  annotations), plus `formhistory.sqlite`, `permissions.sqlite`,
  `extensions.json`, `prefs.js`, and sessionstore backups.
- Copies `key4.db`, `logins.json`, `cert9.db` and sessionstore files verbatim
  so no decryption depends on the live database.
- Thunderbird is discovered the same way and labelled `thunderbird/...`.

### Electron apps

- Generic Chromium-style extraction: verbatim profile/cache/leveldb trees,
  JSON settings, and token/secret carving from `Local Storage/leveldb` and
  `Session Storage/leveldb` using the app's OSCrypt key from `Local State`
  where available.
- Telegram `tdata` (local AES key + SQLCipher) and Signal `sql/db.sqlite`
  (SQLCipher) are copied verbatim and noted; their encryption is not broken.
- Apps discovered: Telegram Desktop, Slack, Microsoft Teams, Visual Studio Code,
  WhatsApp, Signal Desktop, Element (aliases such as `code`, `riot`,
  `microsoft-teams` accepted).

---

## Per-OS caveats

### Windows 11 (primary)

- DPAPI (`CryptUnprotectData`) only unprotects blobs created for the **same
  user and same machine**. Run the tool as the logged-in desktop user whose
  profiles you are extracting; another user, SYSTEM, or a copied profile on a
  different machine cannot unprotect them.
- Chromium `Local State` → `os_crypt.encrypted_key` is base64 with a 5-byte
  `DPAPI` prefix; after unprotecting it yields a 32-byte AES-256-GCM key used
  for `v10`/`v11` values (`v10` | 12-byte nonce | ciphertext | 16-byte tag).
  Legacy values without a prefix are raw DPAPI blobs.
- Discord tokens may be plaintext, `v10`/`v11` + raw DPAPI, or `v10`/`v11` +
  OSCrypt AES-256-GCM (using Discord's `Local State` key). All three are
  carved from the verbatim copies.
- Endpoint protection may flag or quarantine a tool that calls DPAPI and reads
  browser credential stores. This is expected for forensic tooling; run from a
  controlled, authorized environment.
- `v20` App-Bound Encryption is attempted through the local Chrome Elevator COM
  service. See Limitations.
- Thunderbird on Windows is read from `%APPDATA%\Thunderbird` and
  `%LOCALAPPDATA%\Thunderbird`.

### Linux

- Chromium OSCrypt uses PBKDF2-HMAC-SHA1 with password `"peanuts"`, salt
  `"saltysalt"` and **1 iteration** (key
  `fd621fe5a2b402539dfa147ca9272778`), AES-128-CBC with a 16-space IV, and a
  `v10` prefix. This works when Chromium was launched with
  `--password-store=basic` or otherwise falls back to the fixed password; if the
  OS keyring (GNOME Keyring / KWallet) holds a random key, rows are reported as
  `locked` and the raw databases are still copied.
- Linux `Local State` `os_crypt.encrypted_key`, when wrapped with the peanuts
  key, is also unwrapped to obtain a candidate master key.
- Discord, Snap and Flatpak profile locations are searched in addition to
  `XDG_CONFIG_HOME` / `~/.config`.
- Electron apps are discovered under `~/.config`, `~/.local/share`, Flatpak
  exports and Snap directories.

### macOS

- Chromium stores its Safe Storage password in the Keychain
  (`"<App> Safe Storage"`), then derives a 16-byte AES-128-CBC key with
  PBKDF2-HMAC-SHA1, salt `"saltysalt"` and **1003 iterations**. Multiple
  service/account pairs are tried per browser, with a `"peanuts"` fallback for
  basic password stores.
- Accessing Keychain items or browser data directories may trigger a macOS
  authorization prompt or require Full Disk Access / Screen Recording
  permissions for the terminal running `extractor`. Denials are recorded per
  target; secrets become `locked`, never fatal.
- Firefox on macOS is discovered under `~/Library/Application Support/Firefox`.
- Electron apps are discovered under `~/Library/Application Support`.

---

## Master password override (NSS)

`logins.json` entries may use an NSS key protected by a non-empty master
password. Set the environment variable before running:

```sh
export EXTRACTOR_MASTER_PASSWORD='your-nss-master-password'
extractor --passwords --reveal
```

The extractor tries an empty master password first (normal Firefox behavior),
then the environment value. No new CLI flags are introduced.

---

## Limitations

- **App-Bound Encryption (`v20`, Chrome 127+):** Chromium encrypts some
  cookies, passwords and autofill values using a service-bound key gated by
  Windows integrity and the user's logged-in session. On Windows the tool
  best-effort calls the local Chrome Elevator COM interface
  (`IElevator::DecryptData`). If the elevation service rejects the call (service
  not installed, different user/integrity level, policy, or non-Windows host),
  the row is reported with `status: "locked"` and its base64 ciphertext is
  preserved in `report.json` — the row is never dropped and the tool never
  crashes. The exact Elevator COM signature/CLSID is based on public knowledge
  and has not been verified against every Windows 11 build and Chrome version.
- **NSS master password:** if the Firefox/Thunderbird key is protected by a
  master password that is neither empty nor supplied via
  `EXTRACTOR_MASTER_PASSWORD`, entries stay `NSS-locked` with ciphertext while
  `key4.db`/`logins.json` remain available for offline recovery.
- **Same-user / same-machine DPAPI:** Windows DPAPI protection is bound to the
  user's login and machine DPAPI master key. Running under another account,
  SYSTEM, in a different boot/session context, or against a profile copied to
  another machine will fail unprotection (`locked`); no offline DPAPI master-key
  cracking is performed.
- **Token discovery is heuristic:** only Discord token-shaped strings found in
  leveldb files (plaintext, DPAPI, or OSCrypt) are recognized. Tokens stored in
  other files, encrypted with newer client-specific schemes, or already expired
  are not recovered. The user ID is decoded from the base64 first segment when
  it is a numeric snowflake.
- **Telegram/Signal encryption:** Telegram `tdata` uses a local AES key plus
  SQLCipher; Signal uses SQLCipher. Raw files are copied but their contents are
  not decrypted.
- **SQLite WAL:** sidecars are copied alongside the main database; if the
  application is mid-transaction or a file changes during the copy, the source
  and destination hashes will differ and the mismatch is logged rather than
  hidden.
- **Profile coverage:** Chromium discovery looks for `Default` and
  `Profile 1..N` containing `Login Data` or `Cookies`; other naming schemes are
  skipped. Electron discovery relies on the known app directories and the
  presence of Chromium-style data.
- **No network or remote decryption:** all decryption is local and
  offline; nothing is uploaded to a server.

---

## Safety and authorization

This tool reads local credential stores. Use it only on systems and accounts
you own or are explicitly authorized to examine (for example, your own
forensic workstation, a consenting device, or an approved incident-response
engagement). Running it may expose secrets in `report.json`, CSVs, zips and the
console; store outputs securely and delete them when no longer needed.

`report.json` and CSVs intentionally retain cleartext credentials (masking is
only a display convenience). Handle them like any other credential dump.