//! Binary structure pack/unpack (little-endian, offsets, variable-length).
//! Mirrors Python structure.py patterns used by NTLM and TDS.

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use bytes::BytesMut;
use std::io::Cursor;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum StructureError {
    #[error("not enough data: need {need} have {have}")]
    NotEnoughData { need: usize, have: usize },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Little-endian pack/unpack helpers. No Python-style format strings; explicit types.
pub fn pack_u8(buf: &mut BytesMut, v: u8) -> Result<(), StructureError> {
    buf.extend_from_slice(&[v]);
    Ok(())
}

pub fn pack_u16_le(buf: &mut BytesMut, v: u16) -> Result<(), StructureError> {
    let mut tmp = [0u8; 2];
    let mut c = Cursor::new(&mut tmp[..]);
    c.write_u16::<LittleEndian>(v).map_err(StructureError::Io)?;
    buf.extend_from_slice(&tmp);
    Ok(())
}

pub fn pack_u32_le(buf: &mut BytesMut, v: u32) -> Result<(), StructureError> {
    let mut tmp = [0u8; 4];
    let mut c = Cursor::new(&mut tmp[..]);
    c.write_u32::<LittleEndian>(v).map_err(StructureError::Io)?;
    buf.extend_from_slice(&tmp);
    Ok(())
}

pub fn pack_u64_le(buf: &mut BytesMut, v: u64) -> Result<(), StructureError> {
    let mut tmp = [0u8; 8];
    let mut c = Cursor::new(&mut tmp[..]);
    c.write_u64::<LittleEndian>(v).map_err(StructureError::Io)?;
    buf.extend_from_slice(&tmp);
    Ok(())
}

pub fn pack_bytes(buf: &mut BytesMut, v: &[u8]) -> Result<(), StructureError> {
    buf.extend_from_slice(v);
    Ok(())
}

pub fn unpack_u8(c: &mut Cursor<&[u8]>) -> Result<u8, StructureError> {
    c.read_u8().map_err(StructureError::Io)
}

pub fn unpack_u16_le(c: &mut Cursor<&[u8]>) -> Result<u16, StructureError> {
    c.read_u16::<LittleEndian>().map_err(StructureError::Io)
}

pub fn unpack_u32_le(c: &mut Cursor<&[u8]>) -> Result<u32, StructureError> {
    c.read_u32::<LittleEndian>().map_err(StructureError::Io)
}

pub fn unpack_u64_le(c: &mut Cursor<&[u8]>) -> Result<u64, StructureError> {
    c.read_u64::<LittleEndian>().map_err(StructureError::Io)
}

/// Read exactly `n` bytes from cursor.
pub fn unpack_bytes(c: &mut Cursor<&[u8]>, n: usize) -> Result<Vec<u8>, StructureError> {
    let pos = c.position() as usize;
    let data = c.get_ref();
    if pos + n > data.len() {
        return Err(StructureError::NotEnoughData {
            need: pos + n,
            have: data.len(),
        });
    }
    let out = data[pos..pos + n].to_vec();
    c.set_position((pos + n) as u64);
    Ok(out)
}

/// Align buffer length to multiple of `alignment` (pad with zeros).
pub fn align_to(buf: &mut BytesMut, alignment: usize) {
    if alignment == 0 {
        return;
    }
    let r = buf.len() % alignment;
    if r != 0 {
        buf.extend_from_slice(&vec![0u8; alignment - r]);
    }
}

/// Pad to alignment when writing structures (Python Structure alignment behavior).
pub fn pad_to_alignment(buf: &mut BytesMut, alignment: usize) {
    align_to(buf, alignment);
}
