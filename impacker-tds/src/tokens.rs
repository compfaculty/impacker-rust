//! TDS token parsing: LOGINACK, ERROR, DONE, etc.

use thiserror::Error;

#[derive(Error, Debug)]
pub enum TokenError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("not enough data")]
    NotEnoughData,
}

pub const TDS_LOGINACK_TOKEN: u8 = 0xad;
pub const TDS_ERROR_TOKEN: u8 = 0xaa;
pub const TDS_DONE_TOKEN: u8 = 0xfd;
pub const TDS_COLMETADATA_TOKEN: u8 = 0x81;
pub const TDS_ROW_TOKEN: u8 = 0xd1;

/// Check if data contains LOGINACK (successful login).
pub fn has_login_ack(data: &[u8]) -> bool {
    let mut i = 0;
    while i < data.len() {
        if data[i] == TDS_LOGINACK_TOKEN {
            return true;
        }
        if data[i] == TDS_ERROR_TOKEN {
            return false;
        }
        if data[i] == TDS_DONE_TOKEN && i + 3 <= data.len() {
            let len = u16::from_le_bytes([data[i + 1], data[i + 2]]) as usize;
            i += 3 + len;
            continue;
        }
        if i + 3 <= data.len() {
            let len = u16::from_le_bytes([data[i + 1], data[i + 2]]) as usize;
            i += 3 + len;
        } else {
            break;
        }
    }
    false
}

/// Check if data contains ERROR token.
pub fn has_error(data: &[u8]) -> bool {
    data.windows(1).any(|w| w[0] == TDS_ERROR_TOKEN)
}

/// Extract raw payload after TDS packet header (e.g. for NTLM Challenge from server).
pub fn payload_after_header(data: &[u8]) -> &[u8] {
    if data.len() > 8 {
        &data[8..]
    } else {
        &[]
    }
}
