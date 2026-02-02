//! TDS 7.x packet structures: PreLogin, Login, packet header.

use byteorder::{BigEndian, LittleEndian, WriteBytesExt};
use bytes::BytesMut;
use impacker_core::{pack_bytes, pack_u16_le, pack_u32_le, StructureError};
use std::io::Cursor;
use std::io::Write;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum TdsPacketError {
    #[error("structure: {0}")]
    Structure(#[from] StructureError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("not enough data")]
    NotEnoughData,
}

// TDS packet types
pub const TDS_PRELOGIN: u8 = 0x12;
pub const TDS_LOGIN7: u8 = 0x10;
pub const TDS_SSPI: u8 = 0x11;
pub const TDS_SQL_BATCH: u8 = 0x01;
pub const TDS_RPC: u8 = 0x03;

pub const TDS_ENCRYPT_OFF: u8 = 0;
pub const TDS_ENCRYPT_ON: u8 = 1;
pub const TDS_ENCRYPT_NOT_SUPP: u8 = 2;
pub const TDS_ENCRYPT_REQ: u8 = 3;

/// TDS packet header: Type, Status, Length (BE), SPID (BE), PacketID, Window.
pub fn build_tds_header(packet_type: u8, data_len: usize) -> Result<Vec<u8>, TdsPacketError> {
    let mut buf = BytesMut::new();
    buf.extend_from_slice(&[packet_type, 1u8]);
    let len = (8 + data_len) as u16;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&[0u8; 4]);
    Ok(buf.to_vec())
}

/// Parse TDS packet header from buffer. Returns (type, status, length, data_offset).
pub fn parse_tds_header(data: &[u8]) -> Result<(u8, u8, u16, usize), TdsPacketError> {
    if data.len() < 8 {
        return Err(TdsPacketError::NotEnoughData);
    }
    let ptype = data[0];
    let status = data[1];
    let length = u16::from_be_bytes([data[2], data[3]]);
    Ok((ptype, status, length, 8))
}

/// PreLogin request: Version (6 bytes), Encryption (1), Instance (optional), ThreadID (4).
pub fn build_prelogin(encryption: u8, instance_name: &str) -> Result<Vec<u8>, TdsPacketError> {
    let version: [u8; 6] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let instance = instance_name.as_bytes();
    let thread_id: u32 = 0;
    let mut buf = Vec::new();
    let mut w = Cursor::new(&mut buf);
    w.write_u8(0)?;
    w.write_u16::<BigEndian>(21)?;
    w.write_u16::<BigEndian>(6)?;
    w.write_u8(1)?;
    w.write_u16::<BigEndian>(27)?;
    w.write_u16::<BigEndian>(1)?;
    w.write_u8(2)?;
    w.write_u16::<BigEndian>(28)?;
    w.write_u16::<BigEndian>(instance.len().max(1) as u16)?;
    w.write_u8(3)?;
    w.write_u16::<BigEndian>(28 + instance.len().max(1) as u16)?;
    w.write_u16::<BigEndian>(4)?;
    w.write_u8(0xff)?;
    w.write_all(&version)?;
    w.write_u8(encryption)?;
    if instance.is_empty() {
        w.write_u8(0)?;
    } else {
        w.write_all(instance)?;
    }
    w.write_u32::<LittleEndian>(thread_id)?;
    Ok(buf)
}

/// Parse PreLogin response: find Encryption token value.
pub fn parse_prelogin_response(data: &[u8]) -> Result<u8, TdsPacketError> {
    let mut i = 0;
    while i + 5 <= data.len() {
        let token = data[i];
        let offset = u16::from_be_bytes([data[i + 1], data[i + 2]]) as usize;
        let len = u16::from_be_bytes([data[i + 3], data[i + 4]]) as usize;
        if token == 0xff {
            break;
        }
        if token == 1 && offset < data.len() && len >= 1 {
            return Ok(data[offset]);
        }
        i += 5;
    }
    Ok(TDS_ENCRYPT_OFF)
}

/// Fixed header size for LOGIN7 (Python: 36+50).
const LOGIN7_FIXED: usize = 86;

/// Build TDS Login (LOGIN7) record. All string fields UTF-16LE; lengths in code units (chars * 2).
/// For NTLM: username/password empty, sspi = NTLM Type1 or Type3 blob.
#[allow(clippy::too_many_arguments)]
pub fn build_login(
    host_name: &[u8],
    app_name: &[u8],
    server_name: &[u8],
    clt_int_name: &[u8],
    database: &[u8],
    user_name: &[u8],
    password_enc: &[u8],
    sspi: &[u8],
    option_flags2: u8,
) -> Result<Vec<u8>, TdsPacketError> {
    const TDS_VERSION: u32 = 0x71;
    const PACKET_SIZE: u32 = 32764;
    const OPTION_FLAGS1: u8 = 0xe0;
    const CLIENT_ID: [u8; 6] = [1, 2, 3, 4, 5, 6];

    let mut idx = LOGIN7_FIXED;
    let host_offset = idx;
    idx += host_name.len();
    let user_offset = if user_name.is_empty() { 0 } else { idx };
    idx += user_name.len();
    let pass_offset = if password_enc.is_empty() { 0 } else { idx };
    idx += password_enc.len();
    let app_offset = idx;
    idx += app_name.len();
    let server_offset = idx;
    idx += server_name.len();
    let clt_int_offset = idx;
    idx += clt_int_name.len();
    let db_offset = idx;
    idx += database.len();
    let sspi_offset = idx;
    idx += sspi.len();
    let atch_offset = idx;

    let mut buf = BytesMut::new();
    pack_u32_le(&mut buf, 0)?;
    let mut w = Cursor::new(Vec::new());
    w.write_u32::<BigEndian>(TDS_VERSION)?;
    w.write_u32::<LittleEndian>(PACKET_SIZE)?;
    w.write_u32::<BigEndian>(7)?;
    w.write_u32::<LittleEndian>(0)?;
    w.write_u32::<LittleEndian>(0)?;
    w.write_u8(OPTION_FLAGS1)?;
    w.write_u8(option_flags2)?;
    w.write_u8(0)?;
    w.write_u8(0)?;
    w.write_u32::<LittleEndian>(0)?;
    w.write_u32::<LittleEndian>(0)?;
    let hdr = w.into_inner();
    buf.extend_from_slice(&hdr);

    pack_u16_le(&mut buf, host_offset as u16)?;
    pack_u16_le(&mut buf, (host_name.len() / 2) as u16)?;
    pack_u16_le(&mut buf, user_offset as u16)?;
    pack_u16_le(&mut buf, (user_name.len() / 2) as u16)?;
    pack_u16_le(&mut buf, pass_offset as u16)?;
    pack_u16_le(&mut buf, (password_enc.len() / 2) as u16)?;
    pack_u16_le(&mut buf, app_offset as u16)?;
    pack_u16_le(&mut buf, (app_name.len() / 2) as u16)?;
    pack_u16_le(&mut buf, server_offset as u16)?;
    pack_u16_le(&mut buf, (server_name.len() / 2) as u16)?;
    pack_u16_le(&mut buf, 0)?;
    pack_u16_le(&mut buf, 0)?;
    pack_u16_le(&mut buf, clt_int_offset as u16)?;
    pack_u16_le(&mut buf, (clt_int_name.len() / 2) as u16)?;
    pack_u16_le(&mut buf, 0)?;
    pack_u16_le(&mut buf, 0)?;
    pack_u16_le(&mut buf, db_offset as u16)?;
    pack_u16_le(&mut buf, (database.len() / 2) as u16)?;
    pack_bytes(&mut buf, &CLIENT_ID)?;
    pack_u16_le(&mut buf, sspi_offset as u16)?;
    pack_u16_le(&mut buf, sspi.len() as u16)?;
    pack_u16_le(&mut buf, atch_offset as u16)?;
    pack_u16_le(&mut buf, 0)?;

    pack_bytes(&mut buf, host_name)?;
    pack_bytes(&mut buf, user_name)?;
    pack_bytes(&mut buf, password_enc)?;
    pack_bytes(&mut buf, app_name)?;
    pack_bytes(&mut buf, server_name)?;
    pack_bytes(&mut buf, clt_int_name)?;
    pack_bytes(&mut buf, database)?;
    pack_bytes(&mut buf, sspi)?;

    let total = buf.len();
    buf[0..4].copy_from_slice(&(total as u32).to_le_bytes());
    Ok(buf.to_vec())
}

pub const TDS_INTEGRATED_SECURITY_ON: u8 = 1;
