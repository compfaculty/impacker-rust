//! Crypto primitives for NTLM and TDS: MD4, MD5, HMAC-MD5, DES, RC4.

use cipher::{BlockDecrypt, BlockEncrypt, KeyInit, StreamCipher};
use digest::Digest;
use generic_array::GenericArray;
use hmac::{Hmac, Mac};
use md4::Md4;
use md_5::Md5;
use rc4::Rc4;
use thiserror::Error;

type HmacMd5 = Hmac<Md5>;

#[derive(Error, Debug)]
pub enum CryptoError {
    #[error("invalid key length: {0}")]
    InvalidKeyLength(String),
    #[error("cipher error: {0}")]
    Cipher(#[from] cipher::InvalidLength),
}

/// MD4 hash (used for NTLM nthash).
pub fn md4(data: &[u8]) -> [u8; 16] {
    let mut h = Md4::new();
    h.update(data);
    h.finalize().into()
}

/// MD5 hash.
pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(data);
    h.finalize().into()
}

/// HMAC-MD5 (used for NTLM MIC, etc.).
pub fn hmac_md5(key: &[u8], data: &[u8]) -> Result<[u8; 16], CryptoError> {
    let mut mac = <HmacMd5 as Mac>::new_from_slice(key)
        .map_err(|e| CryptoError::InvalidKeyLength(e.to_string()))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

/// DES block encrypt (8-byte block). Key is 7 bytes, expanded to 8 per NTLM.
pub fn des_encrypt_block(key: &[u8], block: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let key_8: [u8; 8] = expand_des_key_7to8(key)?;
    let cipher = des::Des::new_from_slice(&key_8)?;
    let mut block_arr: GenericArray<u8, _> = GenericArray::clone_from_slice(&block[..8]);
    cipher.encrypt_block(&mut block_arr);
    Ok(block_arr.to_vec())
}

/// DES block decrypt.
pub fn des_decrypt_block(key: &[u8], block: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let key_8: [u8; 8] = expand_des_key_7to8(key)?;
    let cipher = des::Des::new_from_slice(&key_8)?;
    let mut block_arr: GenericArray<u8, _> = GenericArray::clone_from_slice(&block[..8]);
    cipher.decrypt_block(&mut block_arr);
    Ok(block_arr.to_vec())
}

/// Expand 7-byte NTLM DES key to 8-byte (odd parity).
fn expand_des_key_7to8(key: &[u8]) -> Result<[u8; 8], CryptoError> {
    if key.len() < 7 {
        return Err(CryptoError::InvalidKeyLength(
            "DES key must be at least 7 bytes".into(),
        ));
    }
    let mut out = [0u8; 8];
    out[0] = key[0];
    out[1] = (key[0] << 7) | (key[1] >> 1);
    out[2] = (key[1] << 6) | (key[2] >> 2);
    out[3] = (key[2] << 5) | (key[3] >> 3);
    out[4] = (key[3] << 4) | (key[4] >> 4);
    out[5] = (key[4] << 3) | (key[5] >> 5);
    out[6] = (key[5] << 2) | (key[6] >> 6);
    out[7] = key[6] << 1;
    for b in &mut out {
        *b = set_odd_parity(*b);
    }
    Ok(out)
}

fn set_odd_parity(mut b: u8) -> u8 {
    let mut p = b;
    p ^= p >> 4;
    p ^= p >> 2;
    p ^= p >> 1;
    if (p & 1) == 0 {
        b ^= 1;
    }
    b
}

/// RC4 encrypt/decrypt in place (NTLM seal). Key must be 16 bytes for NTLM session seal.
pub fn rc4_apply(key: &[u8], data: &mut [u8]) -> Result<(), CryptoError> {
    use generic_array::typenum::U16;
    if key.len() != 16 {
        return Err(CryptoError::InvalidKeyLength(
            "RC4 key must be 16 bytes for NTLM".into(),
        ));
    }
    let mut cipher = Rc4::<U16>::new_from_slice(key)?;
    cipher.apply_keystream(data);
    Ok(())
}
