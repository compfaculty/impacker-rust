//! Binary structure pack/unpack and helpers for impacker.
//! Mirrors Python structure.py patterns (LE, offsets, variable-length fields).

pub mod structure;
pub mod uuid_util;

pub use structure::*;
pub use uuid_util::*;
