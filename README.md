# extractor

Offline forensic artifact extractor for local desktop applications. It copies
raw application data byte-for-byte (preserving mtimes and recording SHA-256
hashes), decrypts what the current platform allows, and writes a machine-readable
`report.json`, a human-readable `report.md`, and an optional zip archive.

No network calls, no telemetry, no config files.

Supported applications:

| Application | Discovered installs / profiles | Extracted data |
| --- | --- | --- |
| Discord (stable, PTB, Canary, Lightcord) | `APPDATA` and `LOCALAPPDATA` (Win), XDG / Snap / Flatpak (Linux), Application Support (macOS) | Auth tokens (plaintext, DPAPI `v10`/`v11`, bare DPAPI, OSCrypt `v10`/`v11`), whole `Local Storage/leveldb`, `Cache/`, `IndexedDB/`, `Local State` |
| Chrome, Edge, Brave, Vivaldi, Chromium, Opera, Opera GX | `Default`, `Profile 1..N` containing `Login Data` or `Cookies` (including `Network/Cookies`) | Saved logins, cookies, history, autofill (`Web Data` + `autofill_profiles`), bookmarks (`Bookmarks`) |
| Firefox | `profiles.ini` and `Profiles/` | `logins.json` host/NSS-locked credentials, plaintext `cookies.sqlite`, `places.sqlite` history and bookmarks; `key4.db` copied raw |

## Build

Requires Rust stable (edition 2021). SQLite is statically linked via
`rusqlite` with the `bundled` feature — no system SQLite dependency.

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

Cross-compiling from another OS needs the appropriate target std and C
toolchain for bundled SQLite (e.g. `rustup target add x86_64-pc-windows-gnu`
plus `x86_64-w64-mingw32-gcc`). The Windows (`CryptUnprotectData`,
`IElevator::DecryptData`) and macOS (`Security.framework` Keychain) code paths
are `cfg`-gated and type-checked for `x86_64-pc-windows-gnu` and
`aarch64-apple-darwin`.

Tests:

```sh
cargo test --release
```

## Usage

```text
extractor [--all] [--discord] [--passwords] [--cookies] [--history]
          [--autofill] [--bookmarks] [--browsers <list>] [--profiles <list>]
          [--out <dir>] [--reveal] [--no-zip] [--json]
```

Running with no target flags is equivalent to `--all`.

| Flag | Effect |
| --- | --- |
| `--all` | Everything: Discord + every discovered browser and Firefox profile + all artifact types. |
| `--discord` | Discord installs only (tokens + verbatim `leveldb`, `Cache`, `IndexedDB`, `Local State`). |
| `--passwords` | Chromium `Login Data` passwords and Firefox `logins.json` (plus `key4.db` / `logins.json` raw). |
| `--cookies` | Chromium `Cookies` / `Network/Cookies` and Firefox `cookies.sqlite`. |
| `--history` | Chromium `History` (`urls`) and Firefox `places.sqlite` (`moz_places`). |
| `--autofill` | Chromium `Web Data` (`autofill`, `autofill_profiles`). |
| `--bookmarks` | Chromium `Bookmarks` JSON and Firefox `moz_bookmarks`. |
| `--browsers <list>` | Comma-separated filter: `chrome,edge,brave,vivaldi,chromium,opera,opera-gx,firefox` (aliases accepted). `firefox` and `discord` are also valid entries. |
| `--profiles <list>` | Comma-separated profile names, e.g. `Default,Profile 1` (case-insensitive, `*` for all). |
| `--out <dir>` | Base output directory; default is `./extractor-out`. |
| `--reveal` | Show cleartext secrets in console and `report.md`. **Masking is display-only**; `report.json` always contains cleartext credentials by design. |
| `--no-zip` | Skip creating the zip archive. |
| `--json` | Print the complete JSON report to stdout instead of the human summary. |

Exit code is `0` if at least one requested target succeeded (partial success),
`1` only if every requested target failed or no targets were found. Per-artifact
errors are collected in the report and never abort the run.

## Output layout

```text
<out>/<ISO8601>/
  raw/                     byte-exact copies, mtimes preserved
    discord/stable/...
    chrome/Default/...
    firefox/<profile>/...
  report.json              full structured report (cleartext secrets, SHA-256 of every raw file)
  report.md                human summary tables and raw-file hash table
<out>/<ISO8601>.zip        zip of the run directory (unless --no-zip)
```

SQLite databases are **never read in place**. Each database plus its `-wal`,
`-shm` and `-journal` sidecars is copied to an isolated staging directory first;
one pristine copy is committed to `raw/` and a scratch copy is queried so WAL
replay cannot alter any `raw/` file hash. A final integrity pass re-hashes every
file in `raw/` and reports any change as a `hash_matches: false` error.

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
  carved from `Local Storage/leveldb/*.ldb` and `*.log` on the verbatim copies.
- Endpoint protection may flag or quarantine a tool that calls DPAPI and reads
  browser credential stores. This is expected for forensic tooling; run from a
  controlled, authorized environment.
- `v20` App-Bound Encryption is attempted through the local Chrome Elevator COM
  service. See Limitations.

### Linux

- Chromium OSCrypt uses PBKDF2-HMAC-SHA1 with password `"peanuts"`, salt
  `"saltysalt"` and **1 iteration** (key `fd621fe5a2b402539dfa147ca9272778`),
  AES-128-CBC with a 16-space IV, and a `v10` prefix. This works when Chromium
  was launched with `--password-store=basic` or otherwise falls back to the
  fixed password; if the OS keyring (GNOME Keyring / KWallet) holds a random
  key, rows are reported as `locked` and the raw databases are still copied.
- Linux `Local State` `os_crypt.encrypted_key`, when wrapped with the peanuts
  key, is also unwrapped to obtain a candidate master key.
- Discord, Snap and Flatpak profile locations are searched in addition to
  `XDG_CONFIG_HOME` / `~/.config`.

### macOS

- Chromium stores its Safe Storage password in the Keychain (`"<App> Safe
  Storage"`), then derives a 16-byte AES-128-CBC key with PBKDF2-HMAC-SHA1,
  salt `"saltysalt"` and **1003 iterations**. Multiple service/account pairs are
  tried per browser, with a `"peanuts"` fallback for basic password stores.
- Accessing Keychain items or browser data directories may trigger a macOS
  authorization prompt or require Full Disk Access / Screen Recording
  permissions for the terminal running `extractor`. Denials are recorded per
  target; secrets become `locked`, never fatal.
- Firefox on macOS is discovered under `~/Library/Application Support/Firefox`.

## Limitations

- **App-Bound Encryption (`v20`, Chrome 127+):** Chromium encrypts some
  cookies, passwords and autofill values using a service-bound key gated by
  Windows integrity and the user's logged-in session. On Windows the tool
  best-effort calls the local Chrome Elevator COM interface
  (`IElevator::DecryptData`). If the elevation service rejects the call (service
  not installed, different user/integrity level, policy, or non-Windows host),
  the row is reported with `status: "locked"` and its base64 ciphertext is
  preserved in `report.json` — the row is never dropped and the tool never
  crashes.
- **NSS (Firefox passwords):** `logins.json` usernames and passwords are
  3DES-encrypted with keys in `key4.db` using NSS PKCS#11. Full NSS decryption
  is not implemented: Firefox logins are emitted with `status: "NSS-locked"`,
  with the base64 ciphertext retained, and `key4.db`, `logins.json`,
  `cert9.db` are copied verbatim into `raw/` so an external tool (e.g. a
  NSS-capable password recovery tool) can finish decryption offline. Firefox
  cookies and history are plaintext SQLite and are extracted fully.
- **Same-user / same-machine DPAPI:** Windows DPAPI protection is bound to the
  user's login and machine DPAPI master key. Running under another account,
  SYSTEM, in a different boot/session context, or against a profile copied to
  another machine will fail unprotection (`locked`); no offline DPAPI master-key
  cracking is performed.
- **Token discovery is heuristic:** only Discord token-shaped strings found in
  `Local Storage/leveldb/*.ldb|*.log` (plaintext, DPAPI, or OSCrypt) are
  recognized. Tokens stored in other files, encrypted with newer client-specific
  schemes, or already expired are not recovered. The user ID is decoded from the
  base64 first segment when it is a numeric snowflake.
- **SQLite WAL:** sidecars are copied alongside the main database; if the
  application is mid-transaction or a file changes during the copy, the source
  and destination hashes will differ and the mismatch is logged rather than
  hidden.
- **Profile coverage:** Chromium profile discovery looks for `Default` and
  `Profile 1..N` directories containing `Login Data` or `Cookies`. Other
  profile naming schemes and third-party Electron forks are not enumerated
  unless they use a supported layout.
