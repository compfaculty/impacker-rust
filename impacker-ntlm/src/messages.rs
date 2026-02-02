//! NTLM message wire formats: Type1 (Negotiate), Type2 (Challenge), Type3 (Authenticate).

use byteorder::{LittleEndian, ReadBytesExt};
use bytes::BytesMut;
use impacker_core::{pack_bytes, pack_u16_le, pack_u32_le, StructureError};
use std::io::{Cursor, Read};
use thiserror::Error;

pub const NTLMSSP_SIGNATURE: &[u8; 8] = b"NTLMSSP\x00";
pub const NTLMSSP_TYPE1: u32 = 1;
pub const NTLMSSP_TYPE2: u32 = 2;
pub const NTLMSSP_TYPE3: u32 = 3;

// Flags (match Python ntlm.py)
pub const NTLMSSP_NEGOTIATE_UNICODE: u32 = 0x0000_0001;
pub const NTLMSSP_NEGOTIATE_OEM: u32 = 0x0000_0002;
pub const NTLMSSP_REQUEST_TARGET: u32 = 0x0000_0004;
pub const NTLMSSP_NEGOTIATE_SIGN: u32 = 0x0000_0010;
pub const NTLMSSP_NEGOTIATE_SEAL: u32 = 0x0000_0020;
pub const NTLMSSP_NEGOTIATE_NTLM: u32 = 0x0002_0000;
pub const NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY: u32 = 0x0008_0000;
pub const NTLMSSP_NEGOTIATE_TARGET_INFO: u32 = 0x0080_0000;
pub const NTLMSSP_NEGOTIATE_VERSION: u32 = 0x0200_0000;
pub const NTLMSSP_NEGOTIATE_128: u32 = 0x2000_0000;
pub const NTLMSSP_NEGOTIATE_KEY_EXCH: u32 = 0x4000_0000;
pub const NTLMSSP_NEGOTIATE_56: u32 = 0x8000_0000;
pub const NTLMSSP_NEGOTIATE_OEM_WORKSTATION_SUPPLIED: u32 = 0x2000;
pub const NTLMSSP_NEGOTIATE_OEM_DOMAIN_SUPPLIED: u32 = 0x4000;

#[derive(Error, Debug)]
pub enum NtlmMessageError {
    #[error("structure: {0}")]
    Structure(#[from] StructureError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid signature")]
    InvalidSignature,
}

/// NTLM Type1 (Negotiate). Minimal: no domain/workstation in payload for TDS.
pub fn build_type1(flags: u32, version: Option<[u8; 8]>) -> Result<Vec<u8>, NtlmMessageError> {
    let mut buf = BytesMut::new();
    pack_bytes(&mut buf, NTLMSSP_SIGNATURE)?;
    pack_u32_le(&mut buf, NTLMSSP_TYPE1)?;
    pack_u32_le(&mut buf, flags)?;
    let domain_len: u16 = 0;
    let domain_max: u16 = 0;
    let domain_offset: u32 = 0;
    pack_u16_le(&mut buf, domain_len)?;
    pack_u16_le(&mut buf, domain_max)?;
    pack_u32_le(&mut buf, domain_offset)?;
    let host_len: u16 = 0;
    let host_max: u16 = 0;
    let host_offset: u32 = 0;
    pack_u16_le(&mut buf, host_len)?;
    pack_u16_le(&mut buf, host_max)?;
    pack_u32_le(&mut buf, host_offset)?;
    if let Some(ver) = version {
        pack_bytes(&mut buf, &ver)?;
    }
    Ok(buf.to_vec())
}

/// Default Type1 flags for NTLMv2 (match Python getNTLMSSPType1).
pub fn default_type1_flags(use_ntlmv2: bool) -> u32 {
    let mut f = NTLMSSP_NEGOTIATE_NTLM
        | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
        | NTLMSSP_NEGOTIATE_UNICODE
        | NTLMSSP_REQUEST_TARGET
        | NTLMSSP_NEGOTIATE_128
        | NTLMSSP_NEGOTIATE_56;
    if use_ntlmv2 {
        f |= NTLMSSP_NEGOTIATE_TARGET_INFO;
    }
    f
}

/// Parsed NTLM Type2 (Challenge) from server.
#[derive(Clone, Debug)]
pub struct NtlmChallenge {
    pub flags: u32,
    pub server_challenge: [u8; 8],
    pub target_info: Vec<u8>,
    pub target_name: Vec<u8>,
}

/// Parse NTLM Type2 (Challenge) from raw message.
pub fn parse_type2(data: &[u8]) -> Result<NtlmChallenge, NtlmMessageError> {
    if data.len() < 56 || &data[0..8] != NTLMSSP_SIGNATURE {
        return Err(NtlmMessageError::InvalidSignature);
    }
    let mut c = Cursor::new(data);
    c.set_position(8);
    let msg_type = c.read_u32::<LittleEndian>()?;
    if msg_type != NTLMSSP_TYPE2 {
        return Err(NtlmMessageError::InvalidSignature);
    }
    let domain_len = c.read_u16::<LittleEndian>()?;
    let _domain_max = c.read_u16::<LittleEndian>()?;
    let domain_offset = c.read_u32::<LittleEndian>()?;
    let flags = c.read_u32::<LittleEndian>()?;
    let mut server_challenge = [0u8; 8];
    c.read_exact(&mut server_challenge)?;
    let _reserved = c.read_u64::<LittleEndian>()?;
    let target_info_len = c.read_u16::<LittleEndian>()?;
    let _target_info_max = c.read_u16::<LittleEndian>()?;
    let target_info_offset = c.read_u32::<LittleEndian>()?;
    let version_len = if (flags & NTLMSSP_NEGOTIATE_VERSION) != 0 {
        8
    } else {
        0
    };
    c.set_position(32 + version_len);
    let target_name = if domain_len > 0 && (domain_offset as usize) < data.len() {
        let end = (domain_offset as usize) + (domain_len as usize);
        if end <= data.len() {
            data[domain_offset as usize..end].to_vec()
        } else {
            vec![]
        }
    } else {
        vec![]
    };
    let target_info = if target_info_len > 0 && (target_info_offset as usize) < data.len() {
        let end = (target_info_offset as usize) + (target_info_len as usize);
        if end <= data.len() {
            data[target_info_offset as usize..end].to_vec()
        } else {
            vec![]
        }
    } else {
        vec![]
    };
    Ok(NtlmChallenge {
        flags,
        server_challenge,
        target_info,
        target_name,
    })
}

/// Build NTLM Type3 (Authenticate) payload. UTF-16LE for domain, user, host.
/// nt_response and lm_response are computed by ssp; session_key_enc is optional (encrypted session key).
#[allow(clippy::too_many_arguments)]
pub fn build_type3(
    domain: &[u8],
    user: &[u8],
    host: &[u8],
    lm_response: &[u8],
    nt_response: &[u8],
    session_key_enc: Option<&[u8]>,
    flags: u32,
    version: Option<[u8; 8]>,
    mic: Option<[u8; 16]>,
) -> Result<Vec<u8>, NtlmMessageError> {
    let has_version = (flags & NTLMSSP_NEGOTIATE_VERSION) != 0;
    let has_mic = mic.is_some();
    let version_len = if has_version { 8 } else { 0 };
    let mic_len = if has_mic { 16 } else { 0 };
    let fixed = 64 + version_len + mic_len;
    let domain_offset = fixed;
    let user_offset = domain_offset + domain.len();
    let host_offset = user_offset + user.len();
    let lm_offset = host_offset + host.len();
    let nt_offset = lm_offset + lm_response.len();
    let sk_offset = nt_offset + nt_response.len();
    let session_key = session_key_enc.unwrap_or(&[]);

    let mut buf = BytesMut::new();
    pack_bytes(&mut buf, NTLMSSP_SIGNATURE)?;
    pack_u32_le(&mut buf, NTLMSSP_TYPE3)?;
    pack_u16_le(&mut buf, lm_response.len() as u16)?;
    pack_u16_le(&mut buf, lm_response.len() as u16)?;
    pack_u32_le(&mut buf, lm_offset as u32)?;
    pack_u16_le(&mut buf, nt_response.len() as u16)?;
    pack_u16_le(&mut buf, nt_response.len() as u16)?;
    pack_u32_le(&mut buf, nt_offset as u32)?;
    pack_u16_le(&mut buf, domain.len() as u16)?;
    pack_u16_le(&mut buf, domain.len() as u16)?;
    pack_u32_le(&mut buf, domain_offset as u32)?;
    pack_u16_le(&mut buf, user.len() as u16)?;
    pack_u16_le(&mut buf, user.len() as u16)?;
    pack_u32_le(&mut buf, user_offset as u32)?;
    pack_u16_le(&mut buf, host.len() as u16)?;
    pack_u16_le(&mut buf, host.len() as u16)?;
    pack_u32_le(&mut buf, host_offset as u32)?;
    pack_u16_le(&mut buf, session_key.len() as u16)?;
    pack_u16_le(&mut buf, session_key.len() as u16)?;
    pack_u32_le(&mut buf, sk_offset as u32)?;
    pack_u32_le(&mut buf, flags)?;
    if has_version {
        pack_bytes(&mut buf, &version.unwrap_or([0; 8]))?;
    }
    if has_mic {
        pack_bytes(&mut buf, &mic.unwrap_or([0; 16]))?;
    }
    pack_bytes(&mut buf, domain)?;
    pack_bytes(&mut buf, user)?;
    pack_bytes(&mut buf, host)?;
    pack_bytes(&mut buf, lm_response)?;
    pack_bytes(&mut buf, nt_response)?;
    pack_bytes(&mut buf, session_key)?;
    Ok(buf.to_vec())
}

/// NTLM VERSION structure (8 bytes) for Type1/Type3. W2K3 revision.
pub fn version_w2k3() -> [u8; 8] {
    [
        0x00, 0x00, // ProductMajorVersion, ProductMinorVersion
        0x00, 0x00, // ProductBuild (LE)
        0x00, 0x00, 0x00, // Reserved
        0x0F, // NTLMRevisionCurrent (W2K3)
    ]
}
