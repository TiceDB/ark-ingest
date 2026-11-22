//! aes-256-ctr / xor-2048 data encryption and DEK wrapping, as in writer-simple.c
//! (`writer_simple_encrypt_key`, `simpleDEKEncoding=aes-256-gcm` or the
//! Arkime default `aes-192-cbc`) and unwrapping as in common/arkimeUtil.js
//! (`decryptDEKWithGCM`, `createDecipherAES192NoIV`).

use aes::cipher::{BlockDecrypt, BlockEncrypt};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use ctr::cipher::{KeyIvInit, StreamCipher};
use md5::{Digest, Md5};
use std::io;

pub(crate) type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

/// PBKDF2-SHA256 iterations used to derive the KEK (writer-simple.c).
pub const PBKDF2_ITERATIONS: u32 = 350_000;

/// A key-encryption key: the `[keks]` config entry `id=passphrase`.
#[derive(Clone, Debug)]
pub struct Kek {
    /// Name stored in the files doc as `kekId` (viewer looks it up in `[keks]`).
    pub id: String,
    /// The passphrase string from the `[keks]` section.
    pub passphrase: String,
}

/// How the DEK is wrapped with the KEK (`simpleDEKEncoding`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum DekEncoding {
    /// PBKDF2-SHA256 (350000 it.) + AES-256-GCM; files doc gets `dekEncoding`,
    /// `dekSalt`, `dekIv`, `dekTag`.
    Aes256Gcm,
    /// Arkime's default (`simpleDEKEncoding` unset): OpenSSL
    /// `EVP_BytesToKey(aes-192-cbc, md5, no salt, 1 iteration)` key+iv,
    /// AES-192-CBC with PKCS#7 padding; files doc has only `dek`.
    #[default]
    Aes192Cbc,
}

impl DekEncoding {
    /// Parse a `simpleDEKEncoding` value.
    pub fn parse(s: &str) -> Option<DekEncoding> {
        match s {
            "aes-256-gcm" => Some(DekEncoding::Aes256Gcm),
            "aes-192-cbc" => Some(DekEncoding::Aes192Cbc),
            _ => None,
        }
    }
}

/// Data cipher (`simpleEncoding`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum DataCipher {
    /// `aes-256-ctr`: 32 byte DEK, 12 byte IV + 32 bit block counter from file offset 0.
    #[default]
    Aes256Ctr,
    /// `xor-2048`: byte at file offset `o` is xored with `dek[o % 256]` (NOT secure; Arkime warns too).
    Xor2048,
}

impl DataCipher {
    /// Parse a `simpleEncoding` value (None for unknown values).
    pub fn parse(s: &str) -> Option<DataCipher> {
        match s {
            "aes-256-ctr" => Some(DataCipher::Aes256Ctr),
            "xor-2048" => Some(DataCipher::Xor2048),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            DataCipher::Aes256Ctr => "aes-256-ctr",
            DataCipher::Xor2048 => "xor-2048",
        }
    }
}

/// Fields a files doc carries for an encrypted file (all hex lowercase).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptionInfo {
    /// `aes-256-ctr` or `xor-2048`.
    pub encoding: &'static str,
    /// 12 byte CTR IV (counter = 4 zero bytes appended by the viewer); empty for xor-2048 (no `iv` field).
    pub iv: String,
    /// The DEK (32 bytes for aes-256-ctr, 256 for xor-2048) wrapped with the KEK.
    pub dek: String,
    pub kek_id: String,
    /// `Some("aes-256-gcm")`, or None for aes-192-cbc (field omitted, like Arkime).
    pub dek_encoding: Option<&'static str>,
    /// GCM only (empty for aes-192-cbc).
    pub dek_salt: String,
    pub dek_iv: String,
    pub dek_tag: String,
}

/// Explicit key material; normally random (see [`KeyMaterial::random`]).
#[derive(Clone, Debug)]
pub struct KeyMaterial {
    pub dek: [u8; 32],
    pub iv: [u8; 12],
    pub dek_salt: [u8; 16],
    pub dek_iv: [u8; 12],
    /// The xor-2048 DEK (only used with [`DataCipher::Xor2048`]).
    pub xor_dek: Vec<u8>,
}

impl KeyMaterial {
    pub fn random() -> io::Result<Self> {
        let mut m = KeyMaterial { dek: [0; 32], iv: [0; 12], dek_salt: [0; 16], dek_iv: [0; 12], xor_dek: vec![0; 256] };
        // Same order of RAND_bytes calls is irrelevant; all independent.
        for b in [&mut m.iv[..], &mut m.dek[..], &mut m.dek_salt[..], &mut m.dek_iv[..], &mut m.xor_dek[..]] {
            getrandom::fill(b).map_err(|e| io::Error::other(e.to_string()))?;
        }
        Ok(m)
    }
}

fn derive_kek(passphrase: &str, salt: &[u8]) -> [u8; 32] {
    let mut kek = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(passphrase.as_bytes(), salt, PBKDF2_ITERATIONS, &mut kek);
    kek
}

/// Wrap a DEK: returns (ciphertext, tag).
pub fn wrap_dek(passphrase: &str, dek: &[u8], salt: &[u8; 16], iv: &[u8; 12]) -> (Vec<u8>, [u8; 16]) {
    let kek = derive_kek(passphrase, salt);
    let cipher = Aes256Gcm::new_from_slice(&kek).expect("32 byte key");
    let mut buf = dek.to_vec();
    let tag = cipher.encrypt_in_place_detached(Nonce::from_slice(iv), b"", &mut buf).expect("gcm encrypt");
    (buf, tag.into())
}

/// OpenSSL `EVP_BytesToKey(EVP_aes_192_cbc(), EVP_md5(), NULL, pass, len, 1, key, iv)`
/// (= arkimeUtil.js `#evpBytesToKey(password, 24, 16)`).
fn evp_bytes_to_key_192(passphrase: &str) -> ([u8; 24], [u8; 16]) {
    let mut data = Vec::with_capacity(48);
    let mut prev: Vec<u8> = Vec::new();
    while data.len() < 40 {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(passphrase.as_bytes());
        prev = h.finalize().to_vec();
        data.extend_from_slice(&prev);
    }
    let mut key = [0u8; 24];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&data[..24]);
    iv.copy_from_slice(&data[24..40]);
    (key, iv)
}

/// Wrap a DEK the old way: AES-192-CBC with PKCS#7 padding, key/iv from
/// EVP_BytesToKey(md5) of the passphrase.
pub fn wrap_dek_cbc(passphrase: &str, dek: &[u8]) -> Vec<u8> {
    let (key, iv) = evp_bytes_to_key_192(passphrase);
    let c = aes::Aes192::new_from_slice(&key).expect("24 byte key");
    let pad = 16 - dek.len() % 16;
    let mut buf = dek.to_vec();
    buf.extend(std::iter::repeat_n(pad as u8, pad));
    let mut prev = iv;
    for chunk in buf.chunks_mut(16) {
        for (b, p) in chunk.iter_mut().zip(prev.iter()) {
            *b ^= p;
        }
        c.encrypt_block(chunk.into());
        prev.copy_from_slice(chunk);
    }
    buf
}

/// Inverse of [`wrap_dek_cbc`] (viewer `createDecipherAES192NoIV`).
pub fn unwrap_dek_cbc(passphrase: &str, wrapped: &[u8]) -> io::Result<Vec<u8>> {
    if wrapped.is_empty() || !wrapped.len().is_multiple_of(16) {
        return Err(io::Error::other("bad aes-192-cbc DEK length"));
    }
    let (key, iv) = evp_bytes_to_key_192(passphrase);
    let c = aes::Aes192::new_from_slice(&key).expect("24 byte key");
    let mut buf = wrapped.to_vec();
    let mut prev = iv;
    for chunk in buf.chunks_mut(16) {
        let mut cur = [0u8; 16];
        cur.copy_from_slice(chunk);
        c.decrypt_block(chunk.into());
        for (b, p) in chunk.iter_mut().zip(prev.iter()) {
            *b ^= p;
        }
        prev = cur;
    }
    let pad = *buf.last().unwrap_or(&0) as usize;
    if pad == 0 || pad > 16 || buf[buf.len() - pad..].iter().any(|&b| b as usize != pad) {
        return Err(io::Error::other("DEK unwrap failed (wrong KEK?)"));
    }
    buf.truncate(buf.len() - pad);
    Ok(buf)
}

/// Unwrap a DEK from files-doc hex fields (mirror of viewer/pcap.js `open`).
pub fn unwrap_dek(passphrase: &str, info: &EncryptionInfo) -> io::Result<Vec<u8>> {
    let h = |s: &str| hex::decode(s).map_err(io::Error::other);
    if info.dek_encoding != Some("aes-256-gcm") {
        return unwrap_dek_cbc(passphrase, &h(&info.dek)?);
    }
    let (mut dek, salt, iv, tag) = (h(&info.dek)?, h(&info.dek_salt)?, h(&info.dek_iv)?, h(&info.dek_tag)?);
    if iv.len() != 12 || tag.len() != 16 {
        return Err(io::Error::other("bad dekIv/dekTag length"));
    }
    let kek = derive_kek(passphrase, &salt);
    let cipher = Aes256Gcm::new_from_slice(&kek).expect("32 byte key");
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(&iv), b"", &mut dek, tag.as_slice().into())
        .map_err(|_| io::Error::other("DEK unwrap failed (wrong KEK?)"))?;
    Ok(dek)
}

/// The cipher applied to every byte written, keyed by file offset.
pub(crate) enum FileCipher {
    Ctr(Box<Aes256Ctr>),
    Xor(Box<[u8; 256]>),
}

impl FileCipher {
    /// Encrypt `data`, which starts at file offset `pos` (CTR keeps its own position: callers feed
    /// every byte in order).
    pub(crate) fn apply(&mut self, pos: u64, data: &mut [u8]) {
        match self {
            FileCipher::Ctr(c) => c.apply_keystream(data),
            FileCipher::Xor(k) => {
                for (i, b) in data.iter_mut().enumerate() {
                    *b ^= k[((pos + i as u64) % 256) as usize];
                }
            }
        }
    }
}

/// The data cipher of an existing file, positioned at file offset `pos` (resume after a checkpoint):
/// the DEK is unwrapped from the files-doc fields with the KEK.
pub(crate) fn resume_cipher(passphrase: &str, info: &EncryptionInfo, pos: u64) -> io::Result<FileCipher> {
    let dek = unwrap_dek(passphrase, info)?;
    if info.encoding == "xor-2048" {
        let k: [u8; 256] = dek.as_slice().try_into().map_err(|_| io::Error::other("xor-2048 DEK must be 256 bytes"))?;
        return Ok(FileCipher::Xor(Box::new(k)));
    }
    let iv = hex::decode(&info.iv).map_err(io::Error::other)?;
    if dek.len() != 32 || iv.len() > 16 {
        return Err(io::Error::other("bad dek/iv length"));
    }
    let mut iv16 = [0u8; 16];
    iv16[..iv.len()].copy_from_slice(&iv);
    let mut c = Aes256Ctr::new(dek.as_slice().into(), &iv16.into());
    ctr::cipher::StreamCipherSeek::try_seek(&mut c, pos).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(FileCipher::Ctr(Box::new(c)))
}

/// Build the data cipher and the files-doc fields for a new file.
pub(crate) fn setup(kek: &Kek, m: &KeyMaterial, de: DekEncoding, dc: DataCipher) -> io::Result<(FileCipher, EncryptionInfo)> {
    let (cipher, dek, iv): (FileCipher, &[u8], String) = match dc {
        DataCipher::Aes256Ctr => {
            let mut iv16 = [0u8; 16];
            iv16[..12].copy_from_slice(&m.iv);
            (FileCipher::Ctr(Box::new(Aes256Ctr::new(&m.dek.into(), &iv16.into()))), &m.dek[..], hex::encode(m.iv))
        }
        DataCipher::Xor2048 => {
            let k: [u8; 256] = m.xor_dek.as_slice().try_into().map_err(|_| io::Error::other("xor-2048 DEK must be 256 bytes"))?;
            (FileCipher::Xor(Box::new(k)), &m.xor_dek[..], String::new())
        }
    };
    let info = match de {
        DekEncoding::Aes256Gcm => {
            let (wrapped, tag) = wrap_dek(&kek.passphrase, dek, &m.dek_salt, &m.dek_iv);
            EncryptionInfo {
                encoding: dc.name(),
                iv,
                dek: hex::encode(wrapped),
                kek_id: kek.id.clone(),
                dek_encoding: Some("aes-256-gcm"),
                dek_salt: hex::encode(m.dek_salt),
                dek_iv: hex::encode(m.dek_iv),
                dek_tag: hex::encode(tag),
            }
        }
        DekEncoding::Aes192Cbc => EncryptionInfo {
            encoding: dc.name(),
            iv,
            dek: hex::encode(wrap_dek_cbc(&kek.passphrase, dek)),
            kek_id: kek.id.clone(),
            dek_encoding: None,
            dek_salt: String::new(),
            dek_iv: String::new(),
            dek_tag: String::new(),
        },
    };
    Ok((cipher, info))
}

/// Decrypt a whole file (from offset 0) in place.
pub(crate) fn decrypt_all(encoding: &str, dek: &[u8], iv_hex: &str, data: &mut [u8]) -> io::Result<()> {
    if encoding == "xor-2048" {
        if dek.len() != 256 {
            return Err(io::Error::other("bad xor-2048 dek length"));
        }
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= dek[i % 256];
        }
        return Ok(());
    }
    let iv = hex::decode(iv_hex).map_err(io::Error::other)?;
    if dek.len() != 32 || iv.len() > 16 {
        return Err(io::Error::other("bad dek/iv length"));
    }
    let mut iv16 = [0u8; 16];
    iv16[..iv.len()].copy_from_slice(&iv);
    let mut c = Aes256Ctr::new(dek.into(), &iv16.into());
    c.apply_keystream(data);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evp_bytes_to_key_matches_openssl() {
        // `openssl enc -aes-192-cbc -k secret -nosalt -md md5 -P`
        let (k, iv) = evp_bytes_to_key_192("secret");
        assert_eq!(hex::encode(k), "5ebe2294ecd0e0f08eab7690d2a6ee6926ae5cc854e36b6b");
        assert_eq!(hex::encode(iv), "dfca366848dea6bbe8c80b4b831fbb64");
    }

    #[test]
    fn cbc_roundtrip() {
        let dek: Vec<u8> = (0..32u8).collect();
        let w = wrap_dek_cbc("kek pass", &dek);
        assert_eq!(w.len(), 48);
        assert_eq!(unwrap_dek_cbc("kek pass", &w).unwrap(), dek);
        assert!(unwrap_dek_cbc("other", &w).map(|d| d != dek).unwrap_or(true));
    }
}
