//! Hardened RAR 1.5 - 4.x header parser with CRC16 validation, UTF-16 name decoding,
//! encrypted header support (`MHD_PASSWORD`), and multi-volume span stitching.

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::crypto::SecretString;
use crate::error::DiriangenError;
use crate::formats::rar::crypto::{decrypt_rar4_cbc_in_place, derive_rar4_keys};
use crate::formats::rar::signature::{DEFAULT_SFX_MAX_SEARCH, RarVersion, find_signature};
use crate::formats::rar::volumes::VolumeSpan;

// RAR4 block types
const HEAD_MARK: u8 = 0x72;
const HEAD_MAIN: u8 = 0x73;
const HEAD_FILE: u8 = 0x74;
const HEAD_PROTECT: u8 = 0x78;
const HEAD_NEWSUB: u8 = 0x7A;
const HEAD_ENDARC: u8 = 0x7B;

// Main header flags
const MHD_VOLUME: u16 = 0x0001;
const MHD_SOLID: u16 = 0x0008;
const MHD_PASSWORD: u16 = 0x0080;

// Common header flags
const HFL_LONG_BLOCK: u16 = 0x8000;

// File header flags
const LHD_SPLIT_BEFORE: u16 = 0x0001;
const LHD_PASSWORD: u16 = 0x0004;
const LHD_SOLID: u16 = 0x0010;
const LHD_WINDOW_MASK: u16 = 0x00E0;
const LHD_DIRECTORY: u16 = 0x00E0;
const LHD_LARGE: u16 = 0x0100;
const LHD_UNICODE: u16 = 0x0200;
const LHD_SALT: u16 = 0x0400;

/// Maximum header size accepted to prevent OOM on corrupt inputs (2 MiB).
const MAX_HEADER_SIZE: usize = 2 * 1024 * 1024;

/// Parsed RAR4 file/directory entry metadata and volume data spans.
#[derive(Debug, Clone)]
pub struct Rar4Entry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub uncompressed_size: u64,
    pub packed_size: u64,
    pub crc32: u32,
    pub dos_time: u32,
    pub method: u8,
    pub unpack_version: u8,
    pub dict_bits: u8,
    pub is_solid: bool,
    pub is_encrypted: bool,
    pub salt: Option<[u8; 8]>,
    pub host_os: u8,
    pub file_attr: u32,
    pub spans: Vec<VolumeSpan>,
}

/// Parsed RAR4 archive index across one or more volumes.
#[derive(Debug, Clone)]
pub struct Rar4Archive {
    pub volumes: Vec<PathBuf>,
    pub is_volume: bool,
    pub is_solid: bool,
    pub headers_encrypted: bool,
    pub has_recovery_record: bool,
    pub entries: Vec<Rar4Entry>,
}

/// Parses RAR4 headers across `volumes` (starting from volume 0).
pub fn parse_rar4_archive(
    volumes: &[PathBuf],
    archive_path: &Path,
    password: Option<&SecretString>,
    max_entries: usize,
) -> Result<Rar4Archive, DiriangenError> {
    if volumes.is_empty() {
        return Err(DiriangenError::NotFound(archive_path.to_path_buf()));
    }

    let mut is_volume = volumes.len() > 1;
    let mut is_solid = false;
    let mut headers_encrypted = false;
    let mut has_recovery_record = false;
    let mut entries: Vec<Rar4Entry> = Vec::new();

    for (vol_idx, vol_path) in volumes.iter().enumerate() {
        let file = File::open(vol_path).map_err(|source| DiriangenError::Io {
            path: vol_path.clone(),
            source,
        })?;
        let file_len = file
            .metadata()
            .map_err(|source| DiriangenError::Io {
                path: vol_path.clone(),
                source,
            })?
            .len();
        let mut reader = BufReader::new(file);

        let sig = find_signature(&mut reader, DEFAULT_SFX_MAX_SEARCH)?;
        if sig.version != RarVersion::Rar4 {
            return Err(DiriangenError::CorruptArchive(
                "expected RAR4 signature in volume".into(),
            ));
        }

        let mut pos = sig.header_start()?;
        reader
            .seek(SeekFrom::Start(pos))
            .map_err(|source| DiriangenError::Io {
                path: vol_path.clone(),
                source,
            })?;

        let mut vol_headers_encrypted = false;

        while pos < file_len {
            let (raw_header, header_total_on_disk) = if vol_headers_encrypted {
                let pw = password
                    .ok_or_else(|| DiriangenError::PasswordRequired(archive_path.to_path_buf()))?;
                read_encrypted_rar4_header(&mut reader, vol_path, archive_path, pw.expose_secret())?
            } else {
                let Some(h) = read_plain_rar4_header(&mut reader, vol_path)? else {
                    break;
                };
                let len = h.len() as u64;
                (h, len)
            };

            if raw_header.len() < 7 {
                return Err(DiriangenError::CorruptArchive(
                    "RAR4 header shorter than 7 bytes".into(),
                ));
            }

            let head_crc = u16::from_le_bytes([raw_header[0], raw_header[1]]);
            let head_type = raw_header[2];
            let head_flags = u16::from_le_bytes([raw_header[3], raw_header[4]]);
            let head_size = u16::from_le_bytes([raw_header[5], raw_header[6]]) as usize;

            if head_size < 7 || head_size > raw_header.len() {
                if vol_headers_encrypted {
                    return Err(DiriangenError::InvalidPassword(archive_path.to_path_buf()));
                }
                return Err(DiriangenError::CorruptArchive(
                    "RAR4 header size mismatch".into(),
                ));
            }

            // Validate header CRC16 (except MARK block which has fixed constant CRC 0x6152).
            if head_type != HEAD_MARK {
                let computed = (crc32fast::hash(&raw_header[2..head_size]) & 0xFFFF) as u16;
                if computed != head_crc {
                    if vol_headers_encrypted {
                        return Err(DiriangenError::InvalidPassword(archive_path.to_path_buf()));
                    }
                    return Err(DiriangenError::CorruptArchive(format!(
                        "RAR4 header CRC16 mismatch (expected {head_crc:#06x}, got {computed:#06x})"
                    )));
                }
            }

            let data_offset = pos.checked_add(header_total_on_disk).ok_or_else(|| {
                DiriangenError::CorruptArchive("RAR4 data offset overflow".into())
            })?;

            match head_type {
                HEAD_MAIN => {
                    if head_flags & MHD_VOLUME != 0 {
                        is_volume = true;
                    }
                    if head_flags & MHD_SOLID != 0 {
                        is_solid = true;
                    }
                    if head_flags & MHD_PASSWORD != 0 {
                        headers_encrypted = true;
                        vol_headers_encrypted = true;
                    }
                    pos = data_offset;
                }
                HEAD_FILE => {
                    let parsed = parse_rar4_file_header(
                        &raw_header[..head_size],
                        head_flags,
                        vol_idx,
                        data_offset,
                    )?;
                    let next_pos = data_offset
                        .checked_add(parsed.packed_in_this_vol)
                        .ok_or_else(|| {
                            DiriangenError::CorruptArchive("RAR4 file data offset overflow".into())
                        })?;
                    if next_pos > file_len {
                        return Err(DiriangenError::CorruptArchive(
                            "RAR4 file data extends past end of volume".into(),
                        ));
                    }

                    if parsed.split_before {
                        if let Some(prev) = entries.last_mut() {
                            prev.spans.push(parsed.span);
                            prev.packed_size = prev
                                .packed_size
                                .checked_add(parsed.packed_in_this_vol)
                                .ok_or_else(|| {
                                    DiriangenError::CorruptArchive(
                                        "RAR4 packed size overflow".into(),
                                    )
                                })?;
                            // In RAR4 multi-volume archives, the final continuation volume
                            // carries the complete file's CRC32.
                            prev.crc32 = parsed.entry.crc32;
                        }
                    } else {
                        if entries.len() >= max_entries {
                            return Err(DiriangenError::CorruptArchive(format!(
                                "RAR4 archive exceeds entry limit ({max_entries})"
                            )));
                        }
                        entries.push(parsed.entry);
                    }

                    pos = next_pos;
                }
                HEAD_PROTECT => {
                    has_recovery_record = true;
                    let add_size = read_add_size(&raw_header[..head_size], head_flags);
                    pos = data_offset.checked_add(add_size).ok_or_else(|| {
                        DiriangenError::CorruptArchive("RAR4 protect block overflow".into())
                    })?;
                }
                HEAD_NEWSUB => {
                    let add_size = read_add_size(&raw_header[..head_size], head_flags);
                    // Check if subheader name is "RR" (recovery record).
                    if head_size >= 34 && raw_header.get(32..34) == Some(b"RR") {
                        has_recovery_record = true;
                    }
                    pos = data_offset.checked_add(add_size).ok_or_else(|| {
                        DiriangenError::CorruptArchive("RAR4 newsub block overflow".into())
                    })?;
                }
                HEAD_ENDARC => {
                    break;
                }
                _ => {
                    let add_size = read_add_size(&raw_header[..head_size], head_flags);
                    pos = data_offset.checked_add(add_size).ok_or_else(|| {
                        DiriangenError::CorruptArchive("RAR4 block offset overflow".into())
                    })?;
                }
            }

            reader
                .seek(SeekFrom::Start(pos))
                .map_err(|source| DiriangenError::Io {
                    path: vol_path.clone(),
                    source,
                })?;
        }
    }

    Ok(Rar4Archive {
        volumes: volumes.to_vec(),
        is_volume,
        is_solid,
        headers_encrypted,
        has_recovery_record,
        entries,
    })
}

fn read_add_size(header: &[u8], flags: u16) -> u64 {
    if flags & HFL_LONG_BLOCK != 0 && header.len() >= 11 {
        u64::from(u32::from_le_bytes([
            header[7], header[8], header[9], header[10],
        ]))
    } else {
        0
    }
}

fn read_plain_rar4_header<R: Read>(
    reader: &mut R,
    vol_path: &Path,
) -> Result<Option<Vec<u8>>, DiriangenError> {
    let mut base = [0u8; 7];
    match reader.read_exact(&mut base) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(source) => {
            return Err(DiriangenError::Io {
                path: vol_path.to_path_buf(),
                source,
            });
        }
    }
    let head_size = u16::from_le_bytes([base[5], base[6]]) as usize;
    if !(7..=MAX_HEADER_SIZE).contains(&head_size) {
        return Err(DiriangenError::CorruptArchive(format!(
            "invalid RAR4 header size {head_size}"
        )));
    }
    let mut full = vec![0u8; head_size];
    full[..7].copy_from_slice(&base);
    if head_size > 7 {
        reader
            .read_exact(&mut full[7..])
            .map_err(|_| DiriangenError::CorruptArchive("truncated RAR4 header".into()))?;
    }
    Ok(Some(full))
}

fn read_encrypted_rar4_header<R: Read>(
    reader: &mut R,
    _vol_path: &Path,
    archive_path: &Path,
    password: &str,
) -> Result<(Vec<u8>, u64), DiriangenError> {
    let mut salt = [0u8; 8];
    reader.read_exact(&mut salt).map_err(|_| {
        DiriangenError::CorruptArchive("truncated RAR4 encrypted header salt".into())
    })?;
    let keys = derive_rar4_keys(password, Some(&salt));

    let mut first_block = [0u8; 16];
    reader
        .read_exact(&mut first_block)
        .map_err(|_| DiriangenError::CorruptArchive("truncated RAR4 encrypted header".into()))?;
    let mut decrypted = first_block.to_vec();
    decrypt_rar4_cbc_in_place(&keys.aes_key, &keys.iv, &mut decrypted)?;

    let head_size = u16::from_le_bytes([decrypted[5], decrypted[6]]) as usize;
    if !(7..=MAX_HEADER_SIZE).contains(&head_size) {
        return Err(DiriangenError::InvalidPassword(archive_path.to_path_buf()));
    }

    let padded_size = (head_size + 15) & !15;
    if padded_size > 16 {
        let mut rest = vec![0u8; padded_size - 16];
        reader.read_exact(&mut rest).map_err(|_| {
            DiriangenError::CorruptArchive("truncated RAR4 encrypted header".into())
        })?;
        // Continue CBC using the last 16 bytes of ciphertext as IV.
        decrypt_rar4_cbc_in_place(&keys.aes_key, &first_block, &mut rest)?;
        decrypted.extend_from_slice(&rest);
    }

    let total_on_disk = 8u64
        .checked_add(padded_size as u64)
        .ok_or_else(|| DiriangenError::CorruptArchive("RAR4 encrypted header overflow".into()))?;
    Ok((decrypted, total_on_disk))
}

struct ParsedRar4File {
    entry: Rar4Entry,
    split_before: bool,
    packed_in_this_vol: u64,
    span: VolumeSpan,
}

fn parse_rar4_file_header(
    header: &[u8],
    flags: u16,
    vol_idx: usize,
    data_offset: u64,
) -> Result<ParsedRar4File, DiriangenError> {
    if header.len() < 32 {
        return Err(DiriangenError::CorruptArchive(
            "RAR4 file header shorter than 32 bytes".into(),
        ));
    }

    let pack_low = u32::from_le_bytes([header[7], header[8], header[9], header[10]]);
    let unp_low = u32::from_le_bytes([header[11], header[12], header[13], header[14]]);
    let host_os = header[15];
    let crc32 = u32::from_le_bytes([header[16], header[17], header[18], header[19]]);
    let dos_time = u32::from_le_bytes([header[20], header[21], header[22], header[23]]);
    let unpack_version = header[24];
    let method = header[25];
    let name_size = u16::from_le_bytes([header[26], header[27]]) as usize;
    let file_attr = u32::from_le_bytes([header[28], header[29], header[30], header[31]]);

    let mut cursor = 32usize;
    let (packed_size, uncompressed_size) = if flags & LHD_LARGE != 0 {
        if cursor + 8 > header.len() {
            return Err(DiriangenError::CorruptArchive(
                "truncated RAR4 LHD_LARGE sizes".into(),
            ));
        }
        let pack_high = u32::from_le_bytes([
            header[cursor],
            header[cursor + 1],
            header[cursor + 2],
            header[cursor + 3],
        ]);
        let unp_high = u32::from_le_bytes([
            header[cursor + 4],
            header[cursor + 5],
            header[cursor + 6],
            header[cursor + 7],
        ]);
        cursor += 8;
        (
            (u64::from(pack_high) << 32) | u64::from(pack_low),
            (u64::from(unp_high) << 32) | u64::from(unp_low),
        )
    } else {
        (u64::from(pack_low), u64::from(unp_low))
    };

    if cursor + name_size > header.len() {
        return Err(DiriangenError::CorruptArchive(
            "truncated RAR4 filename".into(),
        ));
    }
    let name_bytes = &header[cursor..cursor + name_size];
    cursor += name_size;

    let name = if flags & LHD_UNICODE != 0 {
        decode_rar4_unicode_name(name_bytes)
    } else {
        String::from_utf8_lossy(name_bytes).replace('\\', "/")
    };

    let salt = if flags & LHD_SALT != 0 {
        if cursor + 8 > header.len() {
            return Err(DiriangenError::CorruptArchive(
                "truncated RAR4 file salt".into(),
            ));
        }
        let mut s = [0u8; 8];
        s.copy_from_slice(&header[cursor..cursor + 8]);
        Some(s)
    } else {
        None
    };

    let is_dir = (flags & LHD_WINDOW_MASK) == LHD_DIRECTORY;
    let is_symlink = host_os == 3 && ((file_attr & 0o170000) == 0o120000);
    let dict_bits = if is_dir {
        16
    } else {
        16 + (((flags & LHD_WINDOW_MASK) >> 5) as u8)
    };

    let span = VolumeSpan {
        volume_index: vol_idx,
        offset: data_offset,
        length: packed_size,
    };

    Ok(ParsedRar4File {
        entry: Rar4Entry {
            name,
            is_dir,
            is_symlink,
            uncompressed_size,
            packed_size,
            crc32,
            dos_time,
            method,
            unpack_version,
            dict_bits,
            is_solid: (flags & LHD_SOLID) != 0,
            is_encrypted: (flags & LHD_PASSWORD) != 0,
            salt,
            host_os,
            file_attr,
            spans: vec![span],
        },
        split_before: (flags & LHD_SPLIT_BEFORE) != 0,
        packed_in_this_vol: packed_size,
        span,
    })
}

/// Decodes RAR4's compact UTF-16LE filename encoding (`ascii_part \0 encoded_utf16`).
pub fn decode_rar4_unicode_name(raw: &[u8]) -> String {
    let Some(nul_pos) = raw.iter().position(|&b| b == 0) else {
        return String::from_utf8_lossy(raw).replace('\\', "/");
    };
    let ascii = &raw[..nul_pos];
    let enc = &raw[nul_pos + 1..];
    if enc.is_empty() {
        return String::from_utf8_lossy(ascii).replace('\\', "/");
    }

    let high_byte = u16::from(enc[0]);
    let mut enc_pos = 1usize;
    let mut ascii_pos = 0usize;
    let mut flags = 0u8;
    let mut flag_bits = 0u8;
    let mut utf16: Vec<u16> = Vec::with_capacity(ascii.len());

    while enc_pos < enc.len() {
        if flag_bits == 0 {
            flags = enc[enc_pos];
            enc_pos += 1;
            flag_bits = 8;
        }
        match flags >> 6 {
            0 => {
                if enc_pos >= enc.len() {
                    break;
                }
                utf16.push(u16::from(enc[enc_pos]));
                enc_pos += 1;
            }
            1 => {
                if enc_pos >= enc.len() {
                    break;
                }
                utf16.push((high_byte << 8) | u16::from(enc[enc_pos]));
                enc_pos += 1;
            }
            2 => {
                if enc_pos + 1 >= enc.len() {
                    break;
                }
                utf16.push(u16::from_le_bytes([enc[enc_pos], enc[enc_pos + 1]]));
                enc_pos += 2;
            }
            _ => {
                if enc_pos >= enc.len() {
                    break;
                }
                let mut len = enc[enc_pos];
                enc_pos += 1;
                if len & 0x80 != 0 {
                    if enc_pos >= enc.len() {
                        break;
                    }
                    let correction = enc[enc_pos];
                    enc_pos += 1;
                    let count = usize::from((len & 0x7F) + 2);
                    for _ in 0..count {
                        if ascii_pos >= ascii.len() {
                            break;
                        }
                        let low = ascii[ascii_pos].wrapping_add(correction);
                        utf16.push((high_byte << 8) | u16::from(low));
                        ascii_pos += 1;
                    }
                } else {
                    len = len.saturating_add(2);
                    for _ in 0..usize::from(len) {
                        if ascii_pos >= ascii.len() {
                            break;
                        }
                        utf16.push(u16::from(ascii[ascii_pos]));
                        ascii_pos += 1;
                    }
                }
            }
        }
        flags <<= 2;
        flag_bits -= 2;
    }

    if utf16.is_empty() {
        String::from_utf8_lossy(ascii).replace('\\', "/")
    } else {
        String::from_utf16_lossy(&utf16).replace('\\', "/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_plain_ascii_and_unicode_rar4_names() {
        assert_eq!(decode_rar4_unicode_name(b"dir\\file.txt"), "dir/file.txt");
        // Encoded "ab" with high_byte=0, flags=0b00_00_00_00 (two literal bytes)
        let raw = b"ab\0\x00\x00ab";
        assert_eq!(decode_rar4_unicode_name(raw), "ab");
    }
}
