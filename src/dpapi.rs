//! Platform-specific secret unprotection and Chromium OSCrypt decryption.
//!
//! Windows: DPAPI via `CryptUnprotectData` and the Chrome Elevator COM interface
//! for App-Bound Encryption (`v20`).
//! Linux: PBKDF2-HMAC-SHA1 with the Chromium fallback password "peanuts"
//! (1 iteration, "saltysalt") plus AES-128-CBC.
//! macOS: Keychain "Safe Storage" password + PBKDF2-HMAC-SHA1 (1003 iterations,
//! "saltysalt") plus AES-128-CBC.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use aes::Aes128;
use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use cbc::Decryptor;
use crate::report::SecretValue;
use serde_json::Value;
use std::fmt;
use std::path::Path;

type Aes128CbcDec = Decryptor<Aes128>;

#[cfg_attr(target_os = "windows", allow(dead_code))]
const SALTY_SALT: &[u8] = b"saltysalt";
#[cfg_attr(target_os = "windows", allow(dead_code))]
const IV_SPACES: &[u8; 16] = b"                ";
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const LINUX_ITERATIONS: u32 = 1;
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const MACOS_ITERATIONS: u32 = 1003;

#[derive(Debug)]
pub enum DecryptError {
    /// Chrome 127+ App-Bound Encryption; must go through the elevation service.
    V20,
    Other(String),
}

impl fmt::Display for DecryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecryptError::V20 => write!(f, "App-Bound Encryption (v20) requires the Chrome elevation service"),
            DecryptError::Other(s) => write!(f, "{s}"),
        }
    }
}

impl From<String> for DecryptError {
    fn from(s: String) -> Self {
        DecryptError::Other(s)
    }
}

/// PBKDF2-HMAC-SHA1 key derivation used by Chromium's OSCrypt on Linux/macOS.
#[cfg_attr(target_os = "windows", allow(dead_code))]
pub fn derive_oscrypt_key(password: &[u8], iterations: u32) -> Vec<u8> {
    let mut key = [0u8; 16];
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password, SALTY_SALT, iterations, &mut key);
    key.to_vec()
}

fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| format!("base64 decode: {e}"))
}

fn aes_cbc_decrypt(key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err("AES-CBC ciphertext length is not a multiple of 16".into());
    }
    let dec = Aes128CbcDec::new_from_slices(key, IV_SPACES)
        .map_err(|e| format!("AES-128-CBC init: {e}"))?;
    let mut buf = ciphertext.to_vec();
    let len = dec
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|e| format!("AES-128-CBC decrypt/unpad: {e}"))?
        .len();
    buf.truncate(len);
    Ok(buf)
}

fn aes_gcm_decrypt(key: &[u8], blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.len() < 12 + 16 {
        return Err("AES-GCM blob shorter than nonce + tag".into());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("AES-256-GCM init: {e}"))?;
    let nonce = Nonce::from_slice(&blob[..12]);
    cipher
        .decrypt(nonce, &blob[12..])
        .map_err(|e| format!("AES-256-GCM decrypt: {e}"))
}

/// Decrypt a Chromium encrypted value into a report secret. `v20` is always
/// attempted through the elevation service on Windows; any failure becomes
/// `locked` with the original ciphertext retained for offline inspection.
pub fn secret_from_blob(blob: &[u8], keys: &[Vec<u8>]) -> SecretValue {
    let ciphertext = Some(base64::engine::general_purpose::STANDARD.encode(blob));
    if blob.is_empty() {
        return SecretValue::ok("");
    }
    match decrypt_oscrypt_blob(blob, keys) {
        Ok(plain) => SecretValue::ok(String::from_utf8_lossy(&plain).into_owned()),
        Err(DecryptError::V20) => match try_v20_decrypt(blob) {
            Ok(plain) => SecretValue::ok(String::from_utf8_lossy(&plain).into_owned()),
            Err(e) => SecretValue::locked(format!("v20 App-Bound Encryption attempt failed: {e}"), ciphertext),
        },
        Err(DecryptError::Other(e)) => SecretValue::locked(e, ciphertext),
    }
}

/// OS-level DPAPI unprotect. On Windows this unwraps a `CryptProtectData` blob
/// for the current user/machine context; on other platforms raw DPAPI is unsupported.
#[cfg(target_os = "windows")]
pub fn unprotect_raw(data: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN,
    };

    if data.is_empty() || data.len() > u32::MAX as usize {
        return Err("invalid DPAPI blob length".into());
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    // SAFETY: in_blob points to `data` for the duration of the call; out_blob is
    // initialized to NULL and freed with LocalFree below.
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(format!(
            "CryptUnprotectData failed ({})",
            std::io::Error::last_os_error()
        ));
    }
    if out_blob.pbData.is_null() {
        return Err("CryptUnprotectData returned a NULL buffer".into());
    }
    // SAFETY: CryptUnprotectData allocated out_blob.pbData with LocalAlloc and
    // reported out_blob.cbData bytes.
    let plaintext = unsafe {
        std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
    };
    unsafe { LocalFree(out_blob.pbData as HLOCAL) };
    Ok(plaintext)
}

#[cfg(not(target_os = "windows"))]
pub fn unprotect_raw(_data: &[u8]) -> Result<Vec<u8>, String> {
    Err("raw DPAPI unprotection is only available on Windows".into())
}

/// Chromium `v10`/`v11` format:
///   Windows: "v10" | 12-byte nonce | AES-256-GCM ciphertext | 16-byte tag
///   Linux/macOS: "v10" | AES-128-CBC ciphertext (16 spaces IV, PKCS#7)
/// Legacy values without a prefix are raw DPAPI blobs on Windows.
pub fn decrypt_oscrypt_blob(blob: &[u8], keys: &[Vec<u8>]) -> Result<Vec<u8>, DecryptError> {
    if blob.len() >= 3 && &blob[..3] == b"v20" {
        return Err(DecryptError::V20);
    }
    if blob.len() >= 3 && (&blob[..3] == b"v10" || &blob[..3] == b"v11") {
        let payload = &blob[3..];
        let mut last_err = String::from("no candidate master keys");
        for key in keys {
            if key.len() == 32 {
                match aes_gcm_decrypt(key, payload) {
                    Ok(plain) => return Ok(plain),
                    Err(e) => last_err = e,
                }
            } else if key.len() == 16 {
                match aes_cbc_decrypt(key, payload) {
                    Ok(plain) => return Ok(plain),
                    Err(e) => last_err = e,
                }
            }
        }
        // Discord/Chromium-Electron also uses "v10"/"v11" + raw DPAPI blob.
        if let Ok(plain) = unprotect_raw(payload) {
            return Ok(plain);
        }
        return Err(DecryptError::Other(format!("v10/v11 decrypt failed: {last_err}")));
    }
    // Legacy raw DPAPI blob.
    unprotect_raw(blob).map_err(|e| DecryptError::Other(format!("legacy DPAPI decrypt failed: {e}")))
}

/// Windows-only best-effort attempt at Chrome 127+ App-Bound Encryption (`v20`)
/// via the local Chrome Elevator COM service (`IElevator::DecryptData`).
/// Failure is normal (service not installed, different user/integrity level) and
/// is surfaced to the caller as `locked`.
#[cfg(target_os = "windows")]
pub fn try_v20_decrypt(blob: &[u8]) -> Result<Vec<u8>, String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::ptr;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{SysAllocStringLen, SysFreeString, SysStringLen};
    use windows_sys::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED,
    };

    if blob.len() < 3 || &blob[..3] != b"v20" {
        return Err("not a v20 blob".into());
    }
    // GUIDs from Chromium's elevation_service/elevator/idl.
    const CLSID_ELEVATOR: GUID = GUID {
        data1: 0xC53FAC92,
        data2: 0x1926,
        data3: 0x44D9,
        data4: [0xB1, 0xE1, 0xA3, 0x91, 0x4C, 0x30, 0x26, 0xA5],
    };
    const IID_IELEVATOR: GUID = GUID {
        data1: 0xC9E49A2A,
        data2: 0x2A88,
        data3: 0x4A1C,
        data4: [0xBC, 0x33, 0x3D, 0x26, 0x2B, 0x3B, 0xEE, 0x4B],
    };

    #[repr(C)]
    struct IElevatorVtable {
        _query_interface: unsafe extern "system" fn(*mut std::ffi::c_void, *const GUID, *mut *mut std::ffi::c_void) -> i32,
        _add_ref: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
        release: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
        decrypt_data: unsafe extern "system" fn(
            *mut std::ffi::c_void,
            *const u16,
            *mut *const u16,
        ) -> i32,
    }
    #[repr(C)]
    struct IElevator {
        vtable: *const IElevatorVtable,
    }

    let payload_b64 = base64::engine::general_purpose::STANDARD.encode(&blob[3..]);
    let wide_in: Vec<u16> = OsString::from(payload_b64)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: standard COM initialization; RPC_E_CHANGED_MODE means COM was
    // already initialized by the process, which is fine.
    let hr = unsafe { CoInitializeEx(ptr::null(), COINIT_MULTITHREADED as u32) };
    let did_init = hr >= 0;
    let result = (|| -> Result<Vec<u8>, String> {
        let mut obj: *mut std::ffi::c_void = ptr::null_mut();
        let hr = unsafe {
            CoCreateInstance(
                &CLSID_ELEVATOR,
                ptr::null_mut(),
                CLSCTX_LOCAL_SERVER,
                &IID_IELEVATOR,
                &mut obj,
            )
        };
        if hr < 0 || obj.is_null() {
            return Err(format!("ChromeElevator CoCreateInstance failed (HRESULT 0x{:08X})", hr as u32));
        }
        let elevator = obj as *mut IElevator;
        let vtable = unsafe { (*elevator).vtable };
        if vtable.is_null() {
            return Err("ChromeElevator returned a NULL vtable".into());
        }
        // SAFETY: BSTR must be allocated with SysAllocStringLen and freed with SysFreeString.
        let bstr_in = unsafe { SysAllocStringLen(wide_in.as_ptr(), (wide_in.len() - 1) as u32) };
        if bstr_in.is_null() {
            unsafe { ((*vtable).release)(obj) };
            return Err("SysAllocStringLen failed".into());
        }
        let mut bstr_out: *const u16 = ptr::null();
        let hr = unsafe { ((*vtable).decrypt_data)(obj, bstr_in, &mut bstr_out) };
        unsafe { SysFreeString(bstr_in) };
        if hr < 0 || bstr_out.is_null() {
            unsafe { ((*vtable).release)(obj) };
            return Err(format!("IElevator::DecryptData failed (HRESULT 0x{:08X})", hr as u32));
        }
        // SAFETY: out BSTR is a length-prefixed UTF-16 string allocated by the COM server.
        let out_len = unsafe { SysStringLen(bstr_out) } as usize;
        let out_wide = unsafe { std::slice::from_raw_parts(bstr_out, out_len) };
        let out_b64: String = OsString::from_wide(out_wide).to_string_lossy().into_owned();
        unsafe {
            SysFreeString(bstr_out);
            ((*vtable).release)(obj);
        }
        let plaintext = b64_decode(&out_b64).map_err(|e| format!("v20 response: {e}"))?;
        Ok(plaintext)
    })();
    if did_init {
        unsafe { CoUninitialize() };
    }
    result
}

#[cfg(not(target_os = "windows"))]
pub fn try_v20_decrypt(_blob: &[u8]) -> Result<Vec<u8>, String> {
    Err("App-Bound Encryption (v20) is Windows-only".into())
}

#[cfg(target_os = "macos")]
fn keychain_generic_password(service: &str, account: &str) -> Option<Vec<u8>> {
    use std::ffi::CString;
    use std::ptr;

    #[link(name = "Security")]
    extern "C" {
        fn SecKeychainFindGenericPassword(
            keychain_or_array: *const std::ffi::c_void,
            service_name_length: u32,
            service_name: *const std::ffi::c_char,
            account_name_length: u32,
            account_name: *const std::ffi::c_char,
            password_length: *mut u32,
            password_data: *mut *mut std::ffi::c_void,
            item_ref: *mut *mut std::ffi::c_void,
        ) -> i32;
        fn SecKeychainItemFreeContent(
            attr_list: *const std::ffi::c_void,
            data: *mut std::ffi::c_void,
        ) -> i32;
    }

    let svc = CString::new(service).ok()?;
    let acc = CString::new(account).ok()?;
    let mut len: u32 = 0;
    let mut data: *mut std::ffi::c_void = ptr::null_mut();
    // SAFETY: CStrings are NUL-terminated, lengths are passed explicitly, and
    // returned data is freed with SecKeychainItemFreeContent.
    let status = unsafe {
        SecKeychainFindGenericPassword(
            ptr::null(),
            svc.as_bytes().len() as u32,
            svc.as_ptr(),
            acc.as_bytes().len() as u32,
            acc.as_ptr(),
            &mut len,
            &mut data,
            ptr::null_mut(),
        )
    };
    if status != 0 || data.is_null() {
        return None;
    }
    let password = unsafe { std::slice::from_raw_parts(data as *const u8, len as usize).to_vec() };
    unsafe { SecKeychainItemFreeContent(ptr::null(), data) };
    Some(password)
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn display_name_for_app(app: &str) -> &'static str {
    match app {
        "edge" => "Microsoft Edge",
        "brave" => "Brave",
        "vivaldi" => "Vivaldi",
        "chromium" => "Chromium",
        "opera" => "Opera",
        "opera-gx" => "Opera GX",
        _ => "Chrome",
    }
}

/// Return candidate OSCrypt/master keys for a browser install, in priority order.
/// Trying a small set of keys keeps extraction working across Chromium versions
/// and fallback password stores without crashing on a wrong key.
#[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
pub fn os_crypt_master_keys(local_state_path: &Path, app: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let state_text = std::fs::read_to_string(local_state_path)
        .map_err(|e| format!("read Local State {}: {e}", local_state_path.display()))?;
    let state: Value = serde_json::from_str(&state_text)
        .map_err(|e| format!("parse Local State {}: {e}", local_state_path.display()))?;
    let encrypted_key_b64 = state
        .pointer("/os_crypt/encrypted_key")
        .and_then(Value::as_str);

    #[cfg(target_os = "windows")]
    {
        if let Some(b64) = encrypted_key_b64 {
            let mut raw = b64_decode(b64)?;
            if raw.starts_with(b"DPAPI") {
                raw.drain(..5);
            }
            let key = unprotect_raw(&raw)?;
            if key.len() != 32 && key.len() != 16 {
                return Err(format!("DPAPI master key has unexpected length {}", key.len()));
            }
            keys.push(key);
        } else {
            return Err("Local State has no os_crypt.encrypted_key".into());
        }
    }

    #[cfg(target_os = "linux")]
    {
        let peanuts = derive_oscrypt_key(b"peanuts", LINUX_ITERATIONS);
        if let Some(b64) = encrypted_key_b64 {
            if let Ok(mut raw) = b64_decode(b64) {
                if raw.starts_with(b"DPAPI") {
                    raw.drain(..5);
                }
                if raw.starts_with(b"v10") || raw.starts_with(b"v11") {
                    if let Ok(wrapped_key) = aes_cbc_decrypt(&peanuts, &raw[3..]) {
                        if wrapped_key.len() == 32 || wrapped_key.len() == 16 {
                            keys.push(wrapped_key);
                        }
                    }
                } else if raw.len() == 32 || raw.len() == 16 {
                    keys.push(raw);
                }
            }
        }
        keys.push(peanuts);
    }

    #[cfg(target_os = "macos")]
    {
        let product = display_name_for_app(app);
        let mut candidates: Vec<(String, String)> = Vec::new();
        candidates.push((format!("{product} Safe Storage"), product.to_string()));
        candidates.push((format!("{product} Safe Storage"), "Chrome".into()));
        candidates.push(("Chrome Safe Storage".into(), "Chrome".into()));
        candidates.push(("Chromium Safe Storage".into(), "Chromium".into()));
        let mut found = false;
        for (svc, acc) in &candidates {
            if let Some(password) = keychain_generic_password(svc, acc) {
                found = true;
                keys.push(derive_oscrypt_key(&password, MACOS_ITERATIONS));
            }
        }
        if !found {
            // Basic/fallback password store.
            keys.push(derive_oscrypt_key(b"peanuts", MACOS_ITERATIONS));
        }
        if let Some(b64) = encrypted_key_b64 {
            if let Ok(raw) = b64_decode(b64) {
                if raw.len() == 32 || raw.len() == 16 {
                    keys.push(raw);
                }
            }
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        keys.push(derive_oscrypt_key(b"peanuts", LINUX_ITERATIONS));
    }

    if keys.is_empty() {
        return Err("no master key candidates available".into());
    }
    keys.dedup();
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
    use aes::Aes128;
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

    type Aes128CbcEnc = cbc::Encryptor<Aes128>;

    #[test]
    fn chromium_peanuts_key_matches_known_value() {
        assert_eq!(
            hex::encode(derive_oscrypt_key(b"peanuts", 1)),
            "fd621fe5a2b402539dfa147ca9272778"
        );
        assert_eq!(
            hex::encode(derive_oscrypt_key(b"peanuts", 1003)),
            "d9a09d499b4e1b7461f28e67972c6dbd"
        );
    }

    #[test]
    fn decrypts_v10_aes128_cbc() {
        let key = derive_oscrypt_key(b"peanuts", 1);
        let mut buf = vec![0u8; b"cbc-secret".len() + 16];
        buf[..b"cbc-secret".len()].copy_from_slice(b"cbc-secret");
        let ciphertext = Aes128CbcEnc::new_from_slices(&key, IV_SPACES)
            .unwrap()
            .encrypt_padded_mut::<Pkcs7>(&mut buf, b"cbc-secret".len())
            .unwrap()
            .to_vec();
        let mut blob = b"v10".to_vec();
        blob.extend(ciphertext);
        let plain = decrypt_oscrypt_blob(&blob, &[key]).unwrap();
        assert_eq!(plain, b"cbc-secret");
    }

    #[test]
    fn decrypts_v10_and_v11_aes256_gcm() {
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        for prefix in [b"v10".as_slice(), b"v11".as_slice()] {
            let ct = Aes256Gcm::new_from_slice(&key)
                .unwrap()
                .encrypt(Nonce::from_slice(&nonce), b"gcm-secret".as_slice())
                .unwrap();
            let mut blob = prefix.to_vec();
            blob.extend(nonce);
            blob.extend(ct);
            let plain = decrypt_oscrypt_blob(&blob, &[key.to_vec()]).unwrap();
            assert_eq!(plain, b"gcm-secret");
        }
    }

    #[test]
    fn v20_is_reported_as_v20_error() {
        let err = decrypt_oscrypt_blob(b"v20payload", &[vec![0u8; 32]]).unwrap_err();
        assert!(matches!(err, DecryptError::V20));
    }
}
