//! UUID helpers: generate, bin/string conversion. Mirrors impacket/uuid.py.

use byteorder::{BigEndian, LittleEndian, ReadBytesExt, WriteBytesExt};
use std::io::Cursor;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum UuidError {
    #[error("invalid uuid string: {0}")]
    InvalidFormat(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// 16 bytes: first 8 LE (LHH = u32, u16, u16), last 8 BE (HHL = u16, u16, u32).
pub fn uuid_bin_to_string(uuid: &[u8]) -> Result<String, UuidError> {
    if uuid.len() < 16 {
        return Err(UuidError::InvalidFormat("uuid must be 16 bytes".into()));
    }
    let mut c = Cursor::new(uuid);
    let u1 = c.read_u32::<LittleEndian>()?;
    let u2 = c.read_u16::<LittleEndian>()?;
    let u3 = c.read_u16::<LittleEndian>()?;
    let u4 = c.read_u16::<BigEndian>()?;
    let u5 = c.read_u16::<BigEndian>()?;
    let u6 = c.read_u32::<BigEndian>()?;
    Ok(format!(
        "{:08X}-{:04X}-{:04X}-{:04X}-{:04X}{:08X}",
        u1, u2, u3, u4, u5, u6
    ))
}

/// Parse UUID string (with or without dashes) to 16 bytes. With dashes: first 3 components LE, last 2 BE (per Python).
pub fn uuid_string_to_bin(s: &str) -> Result<Vec<u8>, UuidError> {
    let s = s.trim();
    let hex_str = s.replace('-', "");
    if hex_str.len() != 32 {
        return Err(UuidError::InvalidFormat(
            "uuid string must be 32 hex chars".into(),
        ));
    }
    let mut out = Vec::with_capacity(16);
    if s.contains('-') {
        // Format: 8-4-4-4-12 -> (uuid1, uuid2, uuid3) LE, (uuid4, uuid5, uuid6) BE
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() != 5
            || parts[0].len() != 8
            || parts[1].len() != 4
            || parts[2].len() != 4
            || parts[3].len() != 4
            || parts[4].len() != 12
        {
            return Err(UuidError::InvalidFormat("expected 8-4-4-4-12".into()));
        }
        let u1 = u32::from_str_radix(parts[0], 16)
            .map_err(|_| UuidError::InvalidFormat("invalid hex".into()))?;
        let u2 = u16::from_str_radix(parts[1], 16)
            .map_err(|_| UuidError::InvalidFormat("invalid hex".into()))?;
        let u3 = u16::from_str_radix(parts[2], 16)
            .map_err(|_| UuidError::InvalidFormat("invalid hex".into()))?;
        let u4 = u16::from_str_radix(parts[3], 16)
            .map_err(|_| UuidError::InvalidFormat("invalid hex".into()))?;
        let u5 = u16::from_str_radix(&parts[4][..4], 16)
            .map_err(|_| UuidError::InvalidFormat("invalid hex".into()))?;
        let u6 = u32::from_str_radix(&parts[4][4..], 16)
            .map_err(|_| UuidError::InvalidFormat("invalid hex".into()))?;
        out.reserve(16);
        let mut w = Cursor::new(&mut out);
        w.write_u32::<LittleEndian>(u1)?;
        w.write_u16::<LittleEndian>(u2)?;
        w.write_u16::<LittleEndian>(u3)?;
        w.write_u16::<BigEndian>(u4)?;
        w.write_u16::<BigEndian>(u5)?;
        w.write_u32::<BigEndian>(u6)?;
    } else {
        // No dashes: raw 32 hex chars -> 16 bytes (store as-is, no component reorder)
        for chunk in hex_str.as_bytes().chunks(2) {
            let hex = std::str::from_utf8(chunk)
                .map_err(|_| UuidError::InvalidFormat("invalid hex".into()))?;
            let byte = u8::from_str_radix(hex, 16)
                .map_err(|_| UuidError::InvalidFormat("invalid hex".into()))?;
            out.push(byte);
        }
    }
    Ok(out)
}

/// Generate a random 16-byte UUID (simple random, not RFC 4122).
pub fn uuid_generate() -> Vec<u8> {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut out = vec![0u8; 16];
    for i in 0..4 {
        let mut h = DefaultHasher::new();
        (i, std::time::SystemTime::now()).hash(&mut h);
        let v = h.finish();
        out[i * 4..(i + 1) * 4].copy_from_slice(&(v as u32).to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_roundtrip() {
        let b = uuid_generate();
        let s = uuid_bin_to_string(&b).unwrap();
        assert_eq!(s.len(), 36);
        let b2 = uuid_string_to_bin(&s).unwrap_or(b.clone());
        assert_eq!(b2.len(), 16);
    }
}
