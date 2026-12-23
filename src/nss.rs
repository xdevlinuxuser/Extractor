//! Minimal ASN.1 DER + NSS key4.db / key3.db master key recovery and
//! `logins.json` decryption (3DES-CBC and AES-256-CBC).
//!
//! Based on the published NSS key format (drh-consultancy key3.html and
//! Mozilla NSS PBES2 changes). No NSS library is required.

use aes::Aes256;
use cbc::Decryptor;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use sha2::Sha256;
use tc_block_cipher::{BlockCipher, BlockCipherInit, CipherDirection, KeyRef};
use tc_des::{DesEdeEngine, BLOCK_BYTES};

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use base64::Engine;
use rusqlite::Connection;
use std::path::Path;

pub const CKA_ID: &[u8] = &[
    0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01,
];

const OID_PBE_SHA1_3DES: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x05, 0x01, 0x03,
];
const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

type Aes256CbcDec = Decryptor<Aes256>;

/// 3DES-CBC decryption with PKCS#7 unpadding (NSS legacy cipher).
fn tdes_cbc_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != 24 || iv.len() != BLOCK_BYTES || ciphertext.len() % BLOCK_BYTES != 0 || ciphertext.is_empty() {
        return Err("3DES: invalid key, IV or ciphertext length".into());
    }
    let mut engine = DesEdeEngine::new();
    engine
        .init(CipherDirection::Decrypt, &KeyRef::new(key))
        .map_err(|e| format!("3DES init: {e}"))?;
    let mut out = vec![0u8; ciphertext.len()];
    let mut prev = iv.to_vec();
    for (chunk_in, chunk_out) in ciphertext.chunks_exact(BLOCK_BYTES).zip(out.chunks_exact_mut(BLOCK_BYTES)) {
        let mut block = [0u8; BLOCK_BYTES];
        engine
            .process_block(chunk_in, &mut block)
            .map_err(|e| format!("3DES block: {e}"))?;
        for i in 0..BLOCK_BYTES {
            chunk_out[i] = block[i] ^ prev[i];
        }
        prev.copy_from_slice(chunk_in);
    }
    let pad = *out.last().unwrap_or(&0) as usize;
    if pad == 0 || pad > BLOCK_BYTES || out[out.len() - pad..].iter().any(|&b| b as usize != pad) {
        return Err("3DES: padding error (wrong master password?)".into());
    }
    out.truncate(out.len() - pad);
    Ok(out)
}

#[derive(Debug, Clone)]
struct Der<'a> {
    tag: u8,
    value: &'a [u8],
    total: usize,
}

fn parse_der(input: &[u8]) -> Result<Der<'_>, String> {
    if input.len() < 2 {
        return Err("DER: truncated".into());
    }
    let tag = input[0];
    let first = input[1];
    let (len, header) = if first & 0x80 == 0 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return Err("DER: unsupported length".into());
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n] {
            len = len.checked_mul(256).ok_or("DER: length overflow")? + b as usize;
        }
        (len, 2 + n)
    };
    let end = header.checked_add(len).ok_or("DER: length overflow")?;
    if end > input.len() {
        return Err("DER: value exceeds input".into());
    }
    Ok(Der {
        tag,
        value: &input[header..end],
        total: end,
    })
}

fn children(mut data: &[u8]) -> Result<Vec<Der<'_>>, String> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let node = parse_der(data)?;
        out.push(node.clone());
        data = &data[node.total..];
    }
    Ok(out)
}

fn seq<'a>(nodes: &'a [Der<'a>], idx: usize) -> Result<Vec<Der<'a>>, String> {
    let n = nodes.get(idx).ok_or("DER: missing sequence element")?;
    if n.tag != 0x30 {
        return Err("DER: expected SEQUENCE".into());
    }
    children(n.value)
}

fn octets<'a>(nodes: &'a [Der<'a>], idx: usize) -> Result<&'a [u8], String> {
    let n = nodes.get(idx).ok_or("DER: missing octet string")?;
    if n.tag != 0x04 {
        return Err("DER: expected OCTET STRING".into());
    }
    Ok(n.value)
}

fn der_int(node: &Der<'_>) -> Result<u64, String> {
    if node.tag != 0x02 {
        return Err("DER: expected INTEGER".into());
    }
    let mut v = 0u64;
    for &b in node.value {
        v = v
            .checked_mul(256)
            .and_then(|x| x.checked_add(b as u64))
            .ok_or("DER: integer overflow")?;
    }
    Ok(v)
}

fn sha1(data: &[u8]) -> Vec<u8> {
    use sha1::Digest;
    Sha1::digest(data).to_vec()
}

/// NSS `decryptMoz3DES` key derivation.
fn decrypt_moz3des(
    global_salt: &[u8],
    password: &[u8],
    entry_salt: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    let mut hp_input = Vec::with_capacity(global_salt.len() + password.len());
    hp_input.extend_from_slice(global_salt);
    hp_input.extend_from_slice(password);
    let hp = sha1(&hp_input);

    let mut chp_input = hp;
    chp_input.extend_from_slice(entry_salt);
    let chp = sha1(&chp_input);

    let mut pes = vec![0u8; 20];
    let take = entry_salt.len().min(20);
    pes[..take].copy_from_slice(&entry_salt[..take]);
    let mut pes_salt = pes.clone();
    pes_salt.extend_from_slice(entry_salt);

    let hmac_sha1 = |msg: &[u8]| -> Result<Vec<u8>, String> {
        let mut mac = Hmac::<Sha1>::new_from_slice(&chp)
            .map_err(|_| "3DES: HMAC key".to_string())?;
        mac.update(msg);
        Ok(mac.finalize().into_bytes().to_vec())
    };
    let k1 = hmac_sha1(&pes_salt)?;
    let tk = hmac_sha1(&pes)?;
    let mut tk_salt = tk;
    tk_salt.extend_from_slice(entry_salt);
    let k2 = hmac_sha1(&tk_salt)?;

    let mut k = k1;
    k.extend_from_slice(&k2);
    if k.len() < 32 {
        return Err("3DES: derived key too short".into());
    }
    let key = &k[..24];
    let iv = &k[k.len() - 8..];
    tdes_cbc_decrypt(key, iv, ciphertext)
}

fn oid<'a>(nodes: &'a [Der<'a>], idx: usize) -> Result<&'a [u8], String> {
    let n = nodes.get(idx).ok_or("DER: missing OID")?;
    match n.tag {
        0x06 => Ok(n.value),
        // Tolerate the alternate encoding where the DER OID is wrapped in an
        // OCTET STRING, used by some NSS key4 exports.
        0x04 => Ok(n.value),
        _ => Err("DER: expected OID".into()),
    }
}

fn decrypt_pbe(item: &[u8], password: &[u8], global_salt: &[u8]) -> Result<Vec<u8>, String> {
    let nodes = children(item)?;
    let top = seq(&nodes, 0)?;
    let alg = seq(&top, 0)?;
    let oid_val = oid(&alg, 0)?;
    let cipher = octets(&top, 1)?;

    if oid_val == OID_PBE_SHA1_3DES {
        let params = seq(&alg, 1)?;
        let entry_salt = octets(&params, 0)?;
        return decrypt_moz3des(global_salt, password, entry_salt, cipher);
    }
    if oid_val == OID_PBES2 {
        let params = seq(&alg, 1)?;
        let kdf = seq(&params, 0)?;
        if oid(&kdf, 0)? != OID_PBKDF2 {
            return Err("PBES2: unsupported KDF".into());
        }
        let kdf_params = seq(&kdf, 1)?;
        let entry_salt = octets(&kdf_params, 0)?;
        let iterations = der_int(kdf_params.get(1).ok_or("PBES2: missing iterations")?)?;
        let key_len = der_int(kdf_params.get(2).ok_or("PBES2: missing key length")?)? as usize;
        if key_len != 32 || iterations == 0 || iterations > 10_000_000 {
            return Err("PBES2: unsupported PBKDF2 parameters".into());
        }
        let prf = seq(&kdf_params, 3)?;
        if oid(&prf, 0)? != OID_HMAC_SHA256 {
            return Err("PBES2: unsupported PRF".into());
        }
        let enc = seq(&params, 1)?;
        if oid(&enc, 0)? != OID_AES256_CBC {
            return Err("PBES2: unsupported cipher".into());
        }
        let raw_iv = octets(&enc, 1)?;
        let mut k = Vec::with_capacity(global_salt.len() + password.len());
        k.extend_from_slice(global_salt);
        k.extend_from_slice(password);
        let key_material = sha1(&k);
        let mut key = vec![0u8; key_len];
        pbkdf2_hmac::<Sha256>(&key_material, entry_salt, iterations as u32, &mut key);

        // NSS prepends the ASN.1 OCTET STRING header (0x04 0x0e) to a 14-byte IV.
        let iv: Vec<u8> = if raw_iv.len() == 14 {
            let mut full = vec![0x04, 0x0e];
            full.extend_from_slice(raw_iv);
            full
        } else if raw_iv.len() == 16 {
            raw_iv.to_vec()
        } else {
            return Err("PBES2: unsupported IV length".into());
        };
        return Aes256CbcDec::new_from_slices(&key, &iv)
            .map_err(|e| format!("PBES2 key/IV: {e}"))?
            .decrypt_padded_vec_mut::<Pkcs7>(cipher)
            .map_err(|_| "PBES2: padding error (wrong master password?)".into());
    }
    Err(format!("unsupported NSS PBE OID {}", hex::encode(oid_val)))
}

/// NSS master key recovered from a profile.
#[derive(Debug, Clone)]
pub struct NssKey {
    pub key: Vec<u8>,
    pub algorithm: String,
    pub source: String,
}

impl NssKey {
    /// Returns (24-byte 3DES key | 32-byte AES key, algorithm name).
    fn cipher_key(&self) -> Option<(Vec<u8>, bool)> {
        match self.key.len() {
            24 | 32 => Some((self.key.clone(), self.key.len() == 32)),
            48 => Some((self.key[..32].to_vec(), true)),
            _ => None,
        }
    }

    /// Decrypt a base64-encoded NSS `SECItem` ASN.1 structure from logins.json.
    pub fn decrypt_value(&self, b64: &str) -> Result<String, String> {
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|e| format!("logins.json: invalid base64: {e}"))?;
        let nodes = children(&der)?;
        let top = seq(&nodes, 0)?;
        let key_id = octets(&top, 0)?;
        if key_id != CKA_ID {
            return Err(format!("logins.json: unexpected key ID {}", hex::encode(key_id)));
        }
        let alg = seq(&top, 1)?;
        let iv = octets(&alg, 1)?;
        let ciphertext = octets(&top, 2)?;
        let (key, aes) = self.cipher_key().ok_or_else(|| {
            format!("NSS: unexpected master key length {}", self.key.len())
        })?;

        let plain = if aes {
            if iv.len() != 16 || ciphertext.len() % 16 != 0 {
                return Err("logins.json: invalid AES-CBC IV or ciphertext".into());
            }
            Aes256CbcDec::new_from_slices(&key, iv)
                .map_err(|e| format!("AES key/IV: {e}"))?
                .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
                .map_err(|_| "logins.json: AES padding error".to_string())?
        } else {
            if iv.len() != 8 || ciphertext.len() % 8 != 0 {
                return Err("logins.json: invalid 3DES-CBC IV or ciphertext".into());
            }
            tdes_cbc_decrypt(&key, iv, ciphertext)
                .map_err(|e| format!("logins.json: {e}"))?
        };
        String::from_utf8(plain).map_err(|_| "logins.json: non-UTF8 plaintext".into())
    }
}

/// Load the NSS master key from a staged `key4.db` copy (or legacy `key3.db`).
/// Empty master password is tried first, then `EXTRACTOR_MASTER_PASSWORD` if set.
pub fn load_nss_key(
    key4: Option<&Path>,
    key3: Option<&Path>,
) -> Result<NssKey, String> {
    let mut passwords = vec![String::new()];
    if let Ok(p) = std::env::var("EXTRACTOR_MASTER_PASSWORD") {
        if !p.is_empty() {
            passwords.push(p);
        }
    }
    let mut last_err = "no key database found".to_string();

    for password in &passwords {
        let bytes = password.as_bytes();
        if let Some(path) = key4 {
            match key4_master_key(path, bytes) {
                Ok((key, algorithm)) => {
                    return Ok(NssKey {
                        key,
                        algorithm,
                        source: "key4.db".into(),
                    })
                }
                Err(e) => last_err = format!("key4.db: {e}"),
            }
        }
        if let Some(path) = key3 {
            match key3_master_key(path, bytes) {
                Ok((key, algorithm)) => {
                    return Ok(NssKey {
                        key,
                        algorithm,
                        source: "key3.db".into(),
                    })
                }
                Err(e) => last_err = format!("key3.db: {e}"),
            }
        }
    }
    Err(last_err)
}

fn key4_master_key(path: &Path, password: &[u8]) -> Result<(Vec<u8>, String), String> {
    let conn = Connection::open(path).map_err(|e| format!("open: {e}"))?;
    let (global_salt, item2): (Vec<u8>, Vec<u8>) = conn
        .query_row(
            "SELECT item1, item2 FROM metadata WHERE id = 'password'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| format!("password metadata: {e}"))?;
    let check = decrypt_pbe(&item2, password, &global_salt)?;
    if check != b"password-check\x02\x02" && check != b"password-check" {
        return Err("master password check failed".into());
    }
    let mut stmt = conn
        .prepare("SELECT a11, a102 FROM nssPrivate")
        .map_err(|e| format!("nssPrivate: {e}"))?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, Option<Vec<u8>>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?)))
        .map_err(|e| format!("query nssPrivate: {e}"))?;
    for row in rows.flatten() {
        if row.1.as_deref() == Some(CKA_ID) {
            if let Some(a11) = row.0 {
                let key = decrypt_pbe(&a11, password, &global_salt)?;
                let algo = if key.len() == 32 || key.len() == 48 {
                    "AES-256-CBC"
                } else {
                    "3DES-CBC"
                };
                return Ok((key, algo.to_string()));
            }
        }
    }
    Err("no CKA_ID master key entry in nssPrivate".into())
}

fn key3_master_key(path: &Path, password: &[u8]) -> Result<(Vec<u8>, String), String> {
    let data = std::fs::read(path).map_err(|e| format!("read: {e}"))?;
    if data.len() < 60 || &data[..4] != &[0x00, 0x06, 0x15, 0x61] {
        return Err("bad key3.db magic".into());
    }
    // key3.db is a BSD 1.85 hash DB with 16-byte keys; scan aligned records
    // for 'password-check' and the CKA_ID key and parse their ASN.1 values.
    let mut pwd_check: Option<Vec<u8>> = None;
    let mut key_entry: Option<Vec<u8>> = None;
    for i in 0..data.len().saturating_sub(24) {
        if &data[i..i + 15] == b"password-check" {
            let salt_len = data[i + 15] as usize;
            let start = i + 16 + salt_len;
            if start + 16 <= data.len() {
                pwd_check = Some(data[i..start + 16].to_vec());
            }
        }
        if &data[i..i + 16] == CKA_ID {
            let end = (i + 16 + 512).min(data.len());
            key_entry = Some(data[i + 16..end].to_vec());
            break;
        }
    }
    let pwd_check = pwd_check.ok_or("key3.db: password-check entry missing")?;
    let salt_len = pwd_check[15] as usize;
    let entry_salt = &pwd_check[17..17 + salt_len];
    let encrypted_pwd = &pwd_check[pwd_check.len() - 16..];
    // Global salt is stored under key 'global-salt' (16 bytes).
    let global_salt = data
        .windows(11 + 16)
        .find(|w| &w[..11] == b"global-salt")
        .map(|w| w[11..27].to_vec())
        .ok_or("key3.db: global-salt missing")?;
    let clear = decrypt_moz3des(&global_salt, password, entry_salt, encrypted_pwd)?;
    if clear != b"password-check\x02\x02" {
        return Err("master password check failed".into());
    }
    let entry = key_entry.ok_or("key3.db: CKA_ID entry missing")?;
    // Locate the DER SEQUENCE inside the BSD record.
    let start = entry
        .iter()
        .position(|&b| b == 0x30)
        .ok_or("key3.db: no ASN.1 key record")?;
    let entry_nodes = children(&entry[start..])?;
    let top = seq(&entry_nodes, 0)?;
    let alg = seq(&top, 0)?;
    if octets(&alg, 0)? != OID_PBE_SHA1_3DES {
        return Err("key3.db: unsupported key algorithm".into());
    }
    let params = seq(&alg, 1)?;
    let es = octets(&params, 0)?;
    let priv_key = decrypt_moz3des(&global_salt, password, es, octets(&top, 1)?)?;
    // PKCS#8 private key: SEQUENCE { INTEGER, SEQUENCE, OCTETSTRING rsa/3des key }
    let pkcs8_nodes = children(&priv_key)?;
    let pkcs8 = seq(&pkcs8_nodes, 0)?;
    let inner = octets(&pkcs8, 2)?;
    let rsa_nodes = children(inner)?;
    let rsa = seq(&rsa_nodes, 0)?;
    let key_int = rsa.get(3).ok_or("key3.db: private key fields missing")?;
    let raw = if key_int.value.first() == Some(&0x00) {
        &key_int.value[1..]
    } else {
        key_int.value
    };
    let mut key = vec![0u8; 24];
    let n = raw.len().min(24);
    key[24 - n..].copy_from_slice(&raw[raw.len() - n..]);
    Ok((key, "3DES-CBC".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{block_padding::Pkcs7 as EncPkcs7, BlockEncryptMut, KeyIvInit};
    use aes::Aes256;
    use cbc::Encryptor;

    type Aes256CbcEnc = Encryptor<Aes256>;

    fn make_aes_value(key: &[u8], iv: &[u8], plaintext: &[u8]) -> String {
        let mut buf = vec![0u8; plaintext.len() + 32];
        buf[..plaintext.len()].copy_from_slice(plaintext);
        let ct = Aes256CbcEnc::new_from_slices(key, iv)
            .unwrap()
            .encrypt_padded_mut::<EncPkcs7>(&mut buf, plaintext.len())
            .unwrap()
            .to_vec();
        let mut der = vec![0x30, 0x00];
        der.push(0x04);
        der.push(CKA_ID.len() as u8);
        der.extend_from_slice(CKA_ID);
        let alg_body = {
            let mut a = vec![0x06, OID_AES256_CBC.len() as u8];
            a.extend_from_slice(OID_AES256_CBC);
            a.push(0x04);
            a.push(iv.len() as u8);
            a.extend_from_slice(iv);
            a
        };
        der.push(0x30);
        der.push(alg_body.len() as u8);
        der.extend_from_slice(&alg_body);
        der.push(0x04);
        der.push(ct.len() as u8);
        der.extend_from_slice(&ct);
        der[1] = (der.len() - 2) as u8;
        base64::engine::general_purpose::STANDARD.encode(der)
    }

    #[test]
    fn decrypts_logins_json_aes256_value() {
        let key = NssKey {
            key: vec![0x5a; 32],
            algorithm: "AES-256-CBC".into(),
            source: "key4.db".into(),
        };
        let iv = [0x11u8; 16];
        let enc = make_aes_value(&key.key, &iv, b"firefox-secret");
        assert_eq!(key.decrypt_value(&enc).unwrap(), "firefox-secret");
    }

    #[test]
    fn der_parser_reads_nested_sequence() {
        let der = [0x30, 0x06, 0x04, 0x01, 0xaa, 0x02, 0x01, 0x01];
        let nodes = children(&der).unwrap();
        let top = seq(&nodes, 0).unwrap();
        assert_eq!(octets(&top, 0).unwrap(), &[0xaa]);
        assert_eq!(der_int(&top[1]).unwrap(), 1);
    }
}
