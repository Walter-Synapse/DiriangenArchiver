//! RAR4 / RAR5 signature detection and bounded SFX scanning.

use std::io::{Read, Seek, SeekFrom};

use crate::error::DiriangenError;

/// RAR 1.5 - 4.x magic signature (`Rar!\x1a\x07\x00`).
pub const RAR4_SIGNATURE: [u8; 7] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];

/// RAR 5.0 / 7.0 magic signature (`Rar!\x1a\x07\x01\x00`).
pub const RAR5_SIGNATURE: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];

/// Default maximum bytes to scan when searching for an embedded SFX RAR archive (1 MiB).
pub const DEFAULT_SFX_MAX_SEARCH: u64 = 1024 * 1024;

/// Detected RAR container generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RarVersion {
    Rar4,
    Rar5,
}

/// Result of locating a RAR signature inside a stream (offset 0 for standard archives,
/// or `> 0` for self-extracting SFX archives).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RarSignatureMatch {
    pub version: RarVersion,
    pub offset: u64,
    pub signature_len: usize,
}

impl RarSignatureMatch {
    /// Byte offset immediately following the signature where headers begin.
    pub fn header_start(&self) -> Result<u64, DiriangenError> {
        self.offset
            .checked_add(self.signature_len as u64)
            .ok_or_else(|| DiriangenError::CorruptArchive("RAR signature offset overflow".into()))
    }
}

/// Searches `reader` from offset 0 up to `max_sfx_search` bytes for a RAR4 or RAR5 signature.
pub fn find_signature<R: Read + Seek>(
    reader: &mut R,
    max_sfx_search: u64,
) -> Result<RarSignatureMatch, DiriangenError> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| DiriangenError::CorruptArchive(format!("failed to seek RAR stream: {e}")))?;

    const CHUNK_SIZE: usize = 8192;
    const OVERLAP: usize = 7;

    let mut buf = vec![0u8; CHUNK_SIZE + OVERLAP];
    let mut carry = 0usize;
    let mut file_pos = 0u64;

    loop {
        let remaining = max_sfx_search.saturating_sub(file_pos);
        if remaining == 0 && carry == 0 {
            break;
        }
        let to_read = if remaining == 0 {
            0
        } else {
            (CHUNK_SIZE as u64).min(remaining) as usize
        };

        let n = if to_read > 0 {
            reader.read(&mut buf[carry..carry + to_read]).map_err(|e| {
                DiriangenError::CorruptArchive(format!("failed to read RAR signature: {e}"))
            })?
        } else {
            0
        };

        let valid_len = carry + n;
        if valid_len < RAR4_SIGNATURE.len() {
            break;
        }

        let window = &buf[..valid_len];
        if let Some((rel, version, sig_len)) = find_in_slice(window) {
            let base = file_pos.saturating_sub(carry as u64);
            let offset = base.checked_add(rel as u64).ok_or_else(|| {
                DiriangenError::CorruptArchive("RAR signature offset overflow".into())
            })?;
            return Ok(RarSignatureMatch {
                version,
                offset,
                signature_len: sig_len,
            });
        }

        if n == 0 {
            break;
        }

        file_pos = file_pos
            .checked_add(n as u64)
            .ok_or_else(|| DiriangenError::CorruptArchive("RAR scan position overflow".into()))?;

        let keep = valid_len.min(OVERLAP);
        let src_start = valid_len - keep;
        buf.copy_within(src_start..valid_len, 0);
        carry = keep;
    }

    Err(DiriangenError::CorruptArchive(
        "RAR4/RAR5 signature not found".into(),
    ))
}

fn find_in_slice(data: &[u8]) -> Option<(usize, RarVersion, usize)> {
    let mut i = 0usize;
    while i + RAR4_SIGNATURE.len() <= data.len() {
        if data[i] == 0x52 {
            if i + RAR5_SIGNATURE.len() <= data.len()
                && data[i..i + RAR5_SIGNATURE.len()] == RAR5_SIGNATURE
            {
                return Some((i, RarVersion::Rar5, RAR5_SIGNATURE.len()));
            }
            if data[i..i + RAR4_SIGNATURE.len()] == RAR4_SIGNATURE {
                return Some((i, RarVersion::Rar4, RAR4_SIGNATURE.len()));
            }
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn detects_rar4_and_rar5_at_offset_zero() {
        let mut r4 = Cursor::new(RAR4_SIGNATURE.to_vec());
        let m4 = find_signature(&mut r4, DEFAULT_SFX_MAX_SEARCH).expect("rar4");
        assert_eq!(m4.version, RarVersion::Rar4);
        assert_eq!(m4.offset, 0);
        assert_eq!(m4.header_start().expect("start"), 7);

        let mut r5 = Cursor::new(RAR5_SIGNATURE.to_vec());
        let m5 = find_signature(&mut r5, DEFAULT_SFX_MAX_SEARCH).expect("rar5");
        assert_eq!(m5.version, RarVersion::Rar5);
        assert_eq!(m5.offset, 0);
        assert_eq!(m5.header_start().expect("start"), 8);
    }

    #[test]
    fn detects_sfx_signature_across_chunk_boundary() {
        let mut data = vec![0x90u8; 8189];
        data.extend_from_slice(&RAR5_SIGNATURE);
        let mut cur = Cursor::new(data);
        let m = find_signature(&mut cur, DEFAULT_SFX_MAX_SEARCH).expect("sfx rar5");
        assert_eq!(m.version, RarVersion::Rar5);
        assert_eq!(m.offset, 8189);
    }

    #[test]
    fn respects_sfx_search_limit() {
        let mut data = vec![0u8; 2048];
        data.extend_from_slice(&RAR4_SIGNATURE);
        let mut cur = Cursor::new(data);
        assert!(find_signature(&mut cur, 1024).is_err());
    }
}
