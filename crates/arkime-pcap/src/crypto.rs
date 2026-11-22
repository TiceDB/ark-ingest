//! aes-256-ctr data encryption and DEK wrapping, as in writer-simple.c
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

/// Fields a files doc carries for an aes-256-ctr file (all hex lowercase).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptionInfo {
    /// Always `aes-256-ctr`.
    pub encoding: &'static str,
    /// 12 byte CTR IV (counter = 4 zero bytes appended by the viewer).
    pub iv: String,
    /// The 32 byte DEK wrapped with the KEK.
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
}

impl KeyMaterial {
    pub fn random() -> io::Result<Self> {
        let mut m = KeyMaterial { dek: [0; 32], iv: [0; 12], dek_salt: [0; 16], dek_iv: [0; 12] };
        // Same order of RAND_bytes calls is irrelevant; all independent.
        for b in [&mut m.iv[..], &mut m.dek[..], &mut m.dek_salt[..], &mut m.dek_iv[..]] {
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

/// Key material of an existing file from its files-doc fields (unwraps the DEK with the KEK).
pub fn material_from_info(passphrase: &str, info: &EncryptionInfo) -> io::Result<KeyMaterial> {
    let dek = unwrap_dek(passphrase, info)?;
    let h = |s: &str| hex::decode(s).map_err(io::Error::other);
    let mut m = KeyMaterial { dek: [0; 32], iv: [0; 12], dek_salt: [0; 16], dek_iv: [0; 12] };
    let cp = |dst: &mut [u8], src: Vec<u8>| -> io::Result<()> {
        if src.is_empty() {
            return Ok(());
        }
        if src.len() != dst.len() {
            return Err(io::Error::other("bad key material length"));
        }
        dst.copy_from_slice(&src);
        Ok(())
    };
    cp(&mut m.dek, dek)?;
    cp(&mut m.iv, h(&info.iv)?)?;
    cp(&mut m.dek_salt, h(&info.dek_salt)?)?;
    cp(&mut m.dek_iv, h(&info.dek_iv)?)?;
    Ok(m)
}

/// Build the stream cipher and the files-doc fields for a new file.
pub(crate) fn setup(kek: &Kek, m: &KeyMaterial, de: DekEncoding) -> (Aes256Ctr, EncryptionInfo) {
    let mut iv16 = [0u8; 16];
    iv16[..12].copy_from_slice(&m.iv);
    let cipher = Aes256Ctr::new(&m.dek.into(), &iv16.into());
    let info = match de {
        DekEncoding::Aes256Gcm => {
            let (wrapped, tag) = wrap_dek(&kek.passphrase, &m.dek, &m.dek_salt, &m.dek_iv);
            EncryptionInfo {
                encoding: "aes-256-ctr",
                iv: hex::encode(m.iv),
                dek: hex::encode(wrapped),
                kek_id: kek.id.clone(),
                dek_encoding: Some("aes-256-gcm"),
                dek_salt: hex::encode(m.dek_salt),
                dek_iv: hex::encode(m.dek_iv),
                dek_tag: hex::encode(tag),
            }
        }
        DekEncoding::Aes192Cbc => EncryptionInfo {
            encoding: "aes-256-ctr",
            iv: hex::encode(m.iv),
            dek: hex::encode(wrap_dek_cbc(&kek.passphrase, &m.dek)),
            kek_id: kek.id.clone(),
            dek_encoding: None,
            dek_salt: String::new(),
            dek_iv: String::new(),
            dek_tag: String::new(),
        },
    };
    (cipher, info)
}

/// Decrypt a whole file (CTR from offset 0) in place.
pub(crate) fn decrypt_all(dek: &[u8], iv_hex: &str, data: &mut [u8]) -> io::Result<()> {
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
