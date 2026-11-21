//! aes-256-ctr data encryption and DEK wrapping, as in writer-simple.c
//! (`writer_simple_encrypt_key` with `simpleDEKEncoding=aes-256-gcm`) and
//! unwrapping as in common/arkimeUtil.js `decryptDEKWithGCM`.

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use ctr::cipher::{KeyIvInit, StreamCipher};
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

/// Fields a files doc carries for an aes-256-ctr file (all hex lowercase).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptionInfo {
    /// Always `aes-256-ctr`.
    pub encoding: &'static str,
    /// 12 byte CTR IV (counter = 4 zero bytes appended by the viewer).
    pub iv: String,
    /// The 32 byte DEK encrypted with AES-256-GCM.
    pub dek: String,
    pub kek_id: String,
    /// Always `aes-256-gcm`.
    pub dek_encoding: &'static str,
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
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(iv), b"", &mut buf)
        .expect("gcm encrypt");
    (buf, tag.into())
}

/// Unwrap a DEK from files-doc hex fields (mirror of `decryptDEKWithGCM`).
pub fn unwrap_dek(passphrase: &str, info: &EncryptionInfo) -> io::Result<Vec<u8>> {
    let h = |s: &str| hex::decode(s).map_err(io::Error::other);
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

/// Build the stream cipher and the files-doc fields for a new file.
pub(crate) fn setup(kek: &Kek, m: &KeyMaterial) -> (Aes256Ctr, EncryptionInfo) {
    let (wrapped, tag) = wrap_dek(&kek.passphrase, &m.dek, &m.dek_salt, &m.dek_iv);
    let mut iv16 = [0u8; 16];
    iv16[..12].copy_from_slice(&m.iv);
    let cipher = Aes256Ctr::new(&m.dek.into(), &iv16.into());
    let info = EncryptionInfo {
        encoding: "aes-256-ctr",
        iv: hex::encode(m.iv),
        dek: hex::encode(wrapped),
        kek_id: kek.id.clone(),
        dek_encoding: "aes-256-gcm",
        dek_salt: hex::encode(m.dek_salt),
        dek_iv: hex::encode(m.dek_iv),
        dek_tag: hex::encode(tag),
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
