//! Hardened RAR 5.0 / 7.0 header parser with CRC32 validation, bounded `vint` decoding,
//! `HEAD_CRYPT` header decryption, extra records (`EX_CRYPT`, `EX_HASH`, `EX_HTIME`, `EX_REDIR`),
//! RAR7 v1 compression info, and multi-volume span stitching.

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::crypto::SecretString;
use crate::error::DiriangenError;
use crate::formats::rar::crypto::{
    Rar5KeyMaterial, decrypt_rar5_cbc_in_place, derive_rar5_keys, verify_rar5_psw_check,
};
use crate::formats::rar::signature::{DEFAULT_SFX_MAX_SEARCH, RarVersion, find_signature};
use crate::formats::rar::volumes::VolumeSpan;

// RAR5 header types
const HEAD_MAIN: u64 = 1;
const HEAD_FILE: u64 = 2;
const HEAD_SERVICE: u64 = 3;
const HEAD_CRYPT: u64 = 4;
const HEAD_ENDARC: u64 = 5;

// Common header flags
const HFL_EXTRA: u64 = 0x0001;
const HFL_DATA: u64 = 0x0002;
const HFL_SPLITBEFORE: u64 = 0x0008;

// Main header flags
const MHFL_VOLUME: u64 = 0x0001;
const MHFL_SOLID: u64 = 0x0004;

// Crypt header flags
const CHFL_CRYPT_PSWCHECK: u64 = 0x0001;

// File header flags
const FHFL_DIRECTORY: u64 = 0x0001;
const FHFL_UTIME: u64 = 0x0002;
const FHFL_CRC32: u64 = 0x0004;

// Extra record types
const FHEX_CRYPT: u64 = 0x01;
const FHEX_HASH: u64 = 0x02;
const FHEX_HTIME: u64 = 0x03;
const FHEX_REDIR: u64 = 0x05;

// File encryption extra record flags
const FHEX_CRYPT_PSWCHECK: u64 = 0x0001;
const FHEX_CRYPT_HASHMAC: u64 = 0x0002;

/// Maximum header size accepted to prevent OOM on corrupt inputs (2 MiB).
const MAX_HEADER_SIZE: usize = 2 * 1024 * 1024;

/// Per-file RAR5 encryption parameters from `EX_CRYPT`.
#[derive(Debug, Clone)]
pub struct Rar5FileCrypt {
    pub version: u64,
    pub flags: u64,
    pub lg2_count: u8,
    pub salt: [u8; 16],
    pub iv: [u8; 16],
    pub psw_check: Option<([u8; 8], [u8; 4])>,
    pub use_hash_mac: bool,
}

/// Parsed RAR5/RAR7 file/directory entry metadata and volume data spans.
#[derive(Debug, Clone)]
pub struct Rar5Entry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub uncompressed_size: u64,
    pub packed_size: u64,
    pub crc32: Option<u32>,
    pub blake2sp: Option<[u8; 32]>,
    pub unix_mtime: Option<i64>,
    pub host_os: u64,
    pub file_attr: u64,
    /// Compression algorithm version (`0` = RAR5, `1` = RAR7 v1).
    pub comp_version: u8,
    pub is_solid: bool,
    /// Compression method (`0` = store, `1..=5` = fastest..best).
    pub method: u8,
    /// Dictionary size in bytes.
    pub dict_size: u64,
    pub crypt: Option<Rar5FileCrypt>,
    pub spans: Vec<VolumeSpan>,
}

/// Parsed RAR5/RAR7 archive index across one or more volumes.
#[derive(Debug, Clone)]
pub struct Rar5Archive {
    pub volumes: Vec<PathBuf>,
    pub is_volume: bool,
    pub is_solid: bool,
    pub headers_encrypted: bool,
    pub has_recovery_record: bool,
    pub entries: Vec<Rar5Entry>,
}

/// Decodes a bounded RAR5 variable-length integer (`vint`, at most 10 bytes) from `slice`.
/// Returns `(value, bytes_consumed)`.
pub fn read_vint(slice: &[u8]) -> Result<(u64, usize), DiriangenError> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (i, &b) in slice.iter().enumerate().take(10) {
        let low = u64::from(b & 0x7F);
        if shift == 63 && low > 1 {
            return Err(DiriangenError::CorruptArchive(
                "RAR5 vint overflow (exceeds u64)".into(),
            ));
        }
        val |= low << shift;
        if b & 0x80 == 0 {
            return Ok((val, i + 1));
        }
        shift += 7;
    }
    Err(DiriangenError::CorruptArchive(
        "truncated or overlong RAR5 vint".into(),
    ))
}

/// Reads a bounded `vint` directly from a `Read` stream, appending raw bytes to `raw_out`.
fn read_vint_from_reader<R: Read>(
    reader: &mut R,
    raw_out: &mut Vec<u8>,
) -> Result<Option<u64>, DiriangenError> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for i in 0..10 {
        let mut b = [0u8; 1];
        match reader.read_exact(&mut b) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && i == 0 => return Ok(None),
            Err(_) => {
                return Err(DiriangenError::CorruptArchive(
                    "truncated RAR5 vint in stream".into(),
                ));
            }
        }
        raw_out.push(b[0]);
        let low = u64::from(b[0] & 0x7F);
        if shift == 63 && low > 1 {
            return Err(DiriangenError::CorruptArchive(
                "RAR5 vint overflow in stream".into(),
            ));
        }
        val |= low << shift;
        if b[0] & 0x80 == 0 {
            return Ok(Some(val));
        }
        shift += 7;
    }
    Err(DiriangenError::CorruptArchive(
        "overlong RAR5 vint in stream".into(),
    ))
}

/// Parses RAR5/RAR7 headers across `volumes` (starting from volume 0).
pub fn parse_rar5_archive(
    volumes: &[PathBuf],
    archive_path: &Path,
    password: Option<&SecretString>,
    max_entries: usize,
) -> Result<Rar5Archive, DiriangenError> {
    if volumes.is_empty() {
        return Err(DiriangenError::NotFound(archive_path.to_path_buf()));
    }

    let mut is_volume = volumes.len() > 1;
    let mut is_solid = false;
    let mut headers_encrypted = false;
    let mut has_recovery_record = false;
    let mut entries: Vec<Rar5Entry> = Vec::new();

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
        if sig.version != RarVersion::Rar5 {
            return Err(DiriangenError::CorruptArchive(
                "expected RAR5 signature in volume".into(),
            ));
        }

        let mut pos = sig.header_start()?;
        reader
            .seek(SeekFrom::Start(pos))
            .map_err(|source| DiriangenError::Io {
                path: vol_path.clone(),
                source,
            })?;

        let mut header_key: Option<Rar5KeyMaterial> = None;

        while pos < file_len {
            let Some((body, bytes_consumed)) =
                read_rar5_block(&mut reader, header_key.as_ref(), archive_path)?
            else {
                break;
            };

            let data_offset = pos.checked_add(bytes_consumed).ok_or_else(|| {
                DiriangenError::CorruptArchive("RAR5 block offset overflow".into())
            })?;

            let mut cur = 0usize;
            let (head_type, n) = read_vint(&body[cur..])?;
            cur += n;
            let (head_flags, n) = read_vint(&body[cur..])?;
            cur += n;

            let extra_size = if head_flags & HFL_EXTRA != 0 {
                let (v, n) = read_vint(&body[cur..])?;
                cur += n;
                usize::try_from(v).map_err(|_| {
                    DiriangenError::CorruptArchive("RAR5 extra area size overflow".into())
                })?
            } else {
                0
            };

            let data_size = if head_flags & HFL_DATA != 0 {
                let (v, n) = read_vint(&body[cur..])?;
                cur += n;
                v
            } else {
                0
            };

            if extra_size > body.len().saturating_sub(cur) {
                return Err(DiriangenError::CorruptArchive(
                    "RAR5 extra area exceeds header body".into(),
                ));
            }
            let payload_end = body.len() - extra_size;
            let payload = &body[cur..payload_end];
            let extra = &body[payload_end..];

            match head_type {
                HEAD_CRYPT => {
                    headers_encrypted = true;
                    let pw = password.ok_or_else(|| {
                        DiriangenError::PasswordRequired(archive_path.to_path_buf())
                    })?;
                    let keys = parse_head_crypt(payload, pw.expose_secret(), archive_path)?;
                    header_key = Some(keys);
                    pos = data_offset;
                }
                HEAD_MAIN => {
                    let (main_flags, _) = read_vint(payload)?;
                    if main_flags & MHFL_VOLUME != 0 {
                        is_volume = true;
                    }
                    if main_flags & MHFL_SOLID != 0 {
                        is_solid = true;
                    }
                    pos = data_offset;
                }
                HEAD_FILE => {
                    let next_pos = data_offset.checked_add(data_size).ok_or_else(|| {
                        DiriangenError::CorruptArchive("RAR5 file data overflow".into())
                    })?;
                    if next_pos > file_len {
                        return Err(DiriangenError::CorruptArchive(
                            "RAR5 file data extends past end of volume".into(),
                        ));
                    }

                    let span = VolumeSpan {
                        volume_index: vol_idx,
                        offset: data_offset,
                        length: data_size,
                    };

                    if head_flags & HFL_SPLITBEFORE != 0 {
                        if let Some(prev) = entries.last_mut() {
                            let cont = parse_rar5_file_header(payload, extra, data_size, span)?;
                            prev.spans.push(span);
                            prev.packed_size =
                                prev.packed_size.checked_add(data_size).ok_or_else(|| {
                                    DiriangenError::CorruptArchive(
                                        "RAR5 packed size overflow".into(),
                                    )
                                })?;
                            // In RAR5 multi-volume archives, intermediate volumes carry
                            // only the partial CRC32; the final continuation volume carries
                            // the complete file's CRC32/BLAKE2sp and final uncompressed size.
                            if let Some(crc) = cont.crc32 {
                                prev.crc32 = Some(crc);
                            }
                            if let Some(hash) = cont.blake2sp {
                                prev.blake2sp = Some(hash);
                            }
                            if cont.uncompressed_size > prev.uncompressed_size {
                                prev.uncompressed_size = cont.uncompressed_size;
                            }
                        }
                    } else {
                        if entries.len() >= max_entries {
                            return Err(DiriangenError::CorruptArchive(format!(
                                "RAR5 archive exceeds entry limit ({max_entries})"
                            )));
                        }
                        let entry = parse_rar5_file_header(payload, extra, data_size, span)?;
                        entries.push(entry);
                    }

                    pos = next_pos;
                }
                HEAD_SERVICE => {
                    // Check if service header is a Recovery Record ("RR").
                    if let Ok(name) = peek_rar5_service_name(payload)
                        && name == "RR"
                    {
                        has_recovery_record = true;
                    }
                    pos = data_offset.checked_add(data_size).ok_or_else(|| {
                        DiriangenError::CorruptArchive("RAR5 service data overflow".into())
                    })?;
                }
                HEAD_ENDARC => {
                    break;
                }
                _ => {
                    pos = data_offset.checked_add(data_size).ok_or_else(|| {
                        DiriangenError::CorruptArchive("RAR5 unknown block overflow".into())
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

    Ok(Rar5Archive {
        volumes: volumes.to_vec(),
        is_volume,
        is_solid,
        headers_encrypted,
        has_recovery_record,
        entries,
    })
}

fn read_rar5_block<R: Read>(
    reader: &mut R,
    header_key: Option<&Rar5KeyMaterial>,
    archive_path: &Path,
) -> Result<Option<(Vec<u8>, u64)>, DiriangenError> {
    if let Some(keys) = header_key {
        let mut iv = [0u8; 16];
        match reader.read_exact(&mut iv) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(_) => {
                return Err(DiriangenError::CorruptArchive(
                    "truncated RAR5 encrypted header IV".into(),
                ));
            }
        }

        let mut first_block = [0u8; 16];
        reader.read_exact(&mut first_block).map_err(|_| {
            DiriangenError::CorruptArchive("truncated RAR5 encrypted header block".into())
        })?;
        let mut dec = first_block.to_vec();
        decrypt_rar5_cbc_in_place(&keys.aes_key, &iv, &mut dec)?;

        let expected_crc = u32::from_le_bytes([dec[0], dec[1], dec[2], dec[3]]);
        let (head_size_u64, vint_len) = read_vint(&dec[4..])
            .map_err(|_| DiriangenError::InvalidPassword(archive_path.to_path_buf()))?;
        let head_size = usize::try_from(head_size_u64)
            .map_err(|_| DiriangenError::InvalidPassword(archive_path.to_path_buf()))?;
        if head_size == 0 || head_size > MAX_HEADER_SIZE {
            return Err(DiriangenError::InvalidPassword(archive_path.to_path_buf()));
        }

        let total_plain = 4usize
            .checked_add(vint_len)
            .and_then(|v| v.checked_add(head_size))
            .ok_or_else(|| DiriangenError::InvalidPassword(archive_path.to_path_buf()))?;
        let padded = (total_plain + 15) & !15;

        if padded > 16 {
            let mut rest = vec![0u8; padded - 16];
            reader.read_exact(&mut rest).map_err(|_| {
                DiriangenError::CorruptArchive("truncated RAR5 encrypted header body".into())
            })?;
            decrypt_rar5_cbc_in_place(&keys.aes_key, &first_block, &mut rest)?;
            dec.extend_from_slice(&rest);
        }

        let computed = crc32fast::hash(&dec[4..total_plain]);
        if computed != expected_crc {
            return Err(DiriangenError::InvalidPassword(archive_path.to_path_buf()));
        }

        let body = dec[4 + vint_len..total_plain].to_vec();
        let consumed = 16u64.checked_add(padded as u64).ok_or_else(|| {
            DiriangenError::CorruptArchive("RAR5 encrypted header overflow".into())
        })?;
        Ok(Some((body, consumed)))
    } else {
        let mut crc_bytes = [0u8; 4];
        match reader.read_exact(&mut crc_bytes) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(_) => {
                return Err(DiriangenError::CorruptArchive(
                    "truncated RAR5 header CRC".into(),
                ));
            }
        }
        let expected_crc = u32::from_le_bytes(crc_bytes);

        let mut crc_input = Vec::with_capacity(64);
        let Some(head_size_u64) = read_vint_from_reader(reader, &mut crc_input)? else {
            return Ok(None);
        };
        let vint_len = crc_input.len();
        let head_size = usize::try_from(head_size_u64).map_err(|_| {
            DiriangenError::CorruptArchive("RAR5 header size exceeds platform usize".into())
        })?;
        if head_size == 0 || head_size > MAX_HEADER_SIZE {
            return Err(DiriangenError::CorruptArchive(format!(
                "invalid RAR5 header size {head_size}"
            )));
        }

        let mut body = vec![0u8; head_size];
        reader
            .read_exact(&mut body)
            .map_err(|_| DiriangenError::CorruptArchive("truncated RAR5 header body".into()))?;
        crc_input.extend_from_slice(&body);

        let computed = crc32fast::hash(&crc_input);
        if computed != expected_crc {
            return Err(DiriangenError::CorruptArchive(format!(
                "RAR5 header CRC32 mismatch (expected {expected_crc:#010x}, got {computed:#010x})"
            )));
        }

        let consumed = 4u64
            .checked_add(vint_len as u64)
            .and_then(|v| v.checked_add(head_size as u64))
            .ok_or_else(|| DiriangenError::CorruptArchive("RAR5 header length overflow".into()))?;
        Ok(Some((body, consumed)))
    }
}

fn parse_head_crypt(
    payload: &[u8],
    password: &str,
    archive_path: &Path,
) -> Result<Rar5KeyMaterial, DiriangenError> {
    let mut cur = 0usize;
    let (version, n) = read_vint(&payload[cur..])?;
    cur += n;
    if version != 0 {
        return Err(DiriangenError::CorruptArchive(format!(
            "unsupported RAR5 HEAD_CRYPT version {version}"
        )));
    }
    let (flags, n) = read_vint(&payload[cur..])?;
    cur += n;
    if cur + 1 + 16 > payload.len() {
        return Err(DiriangenError::CorruptArchive(
            "truncated RAR5 HEAD_CRYPT salt".into(),
        ));
    }
    let lg2_count = payload[cur];
    cur += 1;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&payload[cur..cur + 16]);
    cur += 16;

    let keys = derive_rar5_keys(password, &salt, lg2_count)?;

    if flags & CHFL_CRYPT_PSWCHECK != 0 {
        if cur + 12 > payload.len() {
            return Err(DiriangenError::CorruptArchive(
                "truncated RAR5 HEAD_CRYPT psw_check".into(),
            ));
        }
        let mut expected_check = [0u8; 8];
        let mut expected_csum = [0u8; 4];
        expected_check.copy_from_slice(&payload[cur..cur + 8]);
        expected_csum.copy_from_slice(&payload[cur + 8..cur + 12]);
        if !verify_rar5_psw_check(&keys, &expected_check, &expected_csum) {
            return Err(DiriangenError::InvalidPassword(archive_path.to_path_buf()));
        }
    }

    Ok(keys)
}

fn parse_rar5_file_header(
    payload: &[u8],
    extra: &[u8],
    data_size: u64,
    span: VolumeSpan,
) -> Result<Rar5Entry, DiriangenError> {
    let mut cur = 0usize;
    let (file_flags, n) = read_vint(&payload[cur..])?;
    cur += n;
    let (uncompressed_size, n) = read_vint(&payload[cur..])?;
    cur += n;
    let (file_attr, n) = read_vint(&payload[cur..])?;
    cur += n;

    let mut unix_mtime = if file_flags & FHFL_UTIME != 0 {
        if cur + 4 > payload.len() {
            return Err(DiriangenError::CorruptArchive(
                "truncated RAR5 mtime".into(),
            ));
        }
        let t = u32::from_le_bytes([
            payload[cur],
            payload[cur + 1],
            payload[cur + 2],
            payload[cur + 3],
        ]);
        cur += 4;
        Some(i64::from(t))
    } else {
        None
    };

    let crc32 = if file_flags & FHFL_CRC32 != 0 {
        if cur + 4 > payload.len() {
            return Err(DiriangenError::CorruptArchive(
                "truncated RAR5 CRC32".into(),
            ));
        }
        let c = u32::from_le_bytes([
            payload[cur],
            payload[cur + 1],
            payload[cur + 2],
            payload[cur + 3],
        ]);
        cur += 4;
        Some(c)
    } else {
        None
    };

    let (comp_info, n) = read_vint(&payload[cur..])?;
    cur += n;
    let (host_os, n) = read_vint(&payload[cur..])?;
    cur += n;
    let (name_len_u64, n) = read_vint(&payload[cur..])?;
    cur += n;
    let name_len = usize::try_from(name_len_u64)
        .map_err(|_| DiriangenError::CorruptArchive("RAR5 filename length overflow".into()))?;
    if cur + name_len > payload.len() {
        return Err(DiriangenError::CorruptArchive(
            "truncated RAR5 filename".into(),
        ));
    }
    let name = String::from_utf8_lossy(&payload[cur..cur + name_len]).replace('\\', "/");

    // Parse compression info (supports RAR5 v0 and RAR7 v1 dictionary encoding).
    let comp_version = (comp_info & 0x3F) as u8;
    let is_solid = (comp_info & 0x40) != 0;
    let method = ((comp_info >> 7) & 0x07) as u8;
    let dict_size = decode_rar5_dict_size(comp_version, comp_info)?;

    // Parse extra area records.
    let mut crypt = None;
    let mut blake2sp = None;
    let mut is_symlink = false;

    let mut ex_cur = 0usize;
    while ex_cur < extra.len() {
        let (rec_size_u64, n) = read_vint(&extra[ex_cur..])?;
        ex_cur += n;
        let rec_size = usize::try_from(rec_size_u64).map_err(|_| {
            DiriangenError::CorruptArchive("RAR5 extra record size overflow".into())
        })?;
        if ex_cur + rec_size > extra.len() {
            return Err(DiriangenError::CorruptArchive(
                "truncated RAR5 extra record".into(),
            ));
        }
        let rec = &extra[ex_cur..ex_cur + rec_size];
        ex_cur += rec_size;

        if rec.is_empty() {
            continue;
        }
        let (rec_type, rn) = read_vint(rec)?;
        let rec_data = &rec[rn..];

        match rec_type {
            FHEX_CRYPT => {
                crypt = Some(parse_extra_crypt(rec_data)?);
            }
            FHEX_HASH => {
                if let Ok((hash_type, hn)) = read_vint(rec_data)
                    && hash_type == 0
                    && rec_data.len() >= hn + 32
                {
                    let mut h = [0u8; 32];
                    h.copy_from_slice(&rec_data[hn..hn + 32]);
                    blake2sp = Some(h);
                }
            }
            FHEX_HTIME => {
                if let Ok((ht_flags, hn)) = read_vint(rec_data) {
                    let is_unix = (ht_flags & 0x01) != 0;
                    let has_mtime = (ht_flags & 0x02) != 0;
                    if has_mtime && is_unix && rec_data.len() >= hn + 4 {
                        let t = u32::from_le_bytes([
                            rec_data[hn],
                            rec_data[hn + 1],
                            rec_data[hn + 2],
                            rec_data[hn + 3],
                        ]);
                        unix_mtime = Some(i64::from(t));
                    }
                }
            }
            FHEX_REDIR => {
                if let Ok((redir_type, _)) = read_vint(rec_data)
                    && (redir_type == 1 || redir_type == 2)
                {
                    is_symlink = true;
                }
            }
            _ => {}
        }
    }

    Ok(Rar5Entry {
        name,
        is_dir: (file_flags & FHFL_DIRECTORY) != 0,
        is_symlink,
        uncompressed_size,
        packed_size: data_size,
        crc32,
        blake2sp,
        unix_mtime,
        host_os,
        file_attr,
        comp_version,
        is_solid,
        method,
        dict_size,
        crypt,
        spans: vec![span],
    })
}

/// Decodes the dictionary size for RAR5 (`comp_version == 0`) and RAR7 (`comp_version == 1`).
pub fn decode_rar5_dict_size(comp_version: u8, comp_info: u64) -> Result<u64, DiriangenError> {
    let base_bits = ((comp_info >> 10) & 0x0F) as u32;
    let base_size = 0x20000u64 // 128 KiB
        .checked_shl(base_bits)
        .ok_or_else(|| DiriangenError::CorruptArchive("RAR5 dictionary size overflow".into()))?;

    match comp_version {
        0 => Ok(base_size),
        1 => {
            // RAR7 v1 adds 5 fractional bits (bits 14..18) for intermediate dictionary sizes
            // up to 64 GiB.
            let frac = (comp_info >> 14) & 0x1F;
            let extra = (base_size / 32).saturating_mul(frac);
            base_size.checked_add(extra).ok_or_else(|| {
                DiriangenError::CorruptArchive("RAR7 dictionary size overflow".into())
            })
        }
        other => Err(DiriangenError::CorruptArchive(format!(
            "unsupported RAR5 compression version {other}"
        ))),
    }
}

fn parse_extra_crypt(data: &[u8]) -> Result<Rar5FileCrypt, DiriangenError> {
    let mut cur = 0usize;
    let (version, n) = read_vint(&data[cur..])?;
    cur += n;
    let (flags, n) = read_vint(&data[cur..])?;
    cur += n;
    if cur + 1 + 16 + 16 > data.len() {
        return Err(DiriangenError::CorruptArchive(
            "truncated RAR5 EX_CRYPT record".into(),
        ));
    }
    let lg2_count = data[cur];
    cur += 1;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&data[cur..cur + 16]);
    cur += 16;
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&data[cur..cur + 16]);
    cur += 16;

    let psw_check = if flags & FHEX_CRYPT_PSWCHECK != 0 {
        if cur + 12 > data.len() {
            return Err(DiriangenError::CorruptArchive(
                "truncated RAR5 EX_CRYPT psw_check".into(),
            ));
        }
        let mut check = [0u8; 8];
        let mut csum = [0u8; 4];
        check.copy_from_slice(&data[cur..cur + 8]);
        csum.copy_from_slice(&data[cur + 8..cur + 12]);
        Some((check, csum))
    } else {
        None
    };

    Ok(Rar5FileCrypt {
        version,
        flags,
        lg2_count,
        salt,
        iv,
        psw_check,
        use_hash_mac: (flags & FHEX_CRYPT_HASHMAC) != 0,
    })
}

fn peek_rar5_service_name(payload: &[u8]) -> Result<String, DiriangenError> {
    let mut cur = 0usize;
    let (file_flags, n) = read_vint(&payload[cur..])?;
    cur += n;
    let (_, n) = read_vint(&payload[cur..])?; // unp_size
    cur += n;
    let (_, n) = read_vint(&payload[cur..])?; // attr
    cur += n;
    if file_flags & FHFL_UTIME != 0 {
        cur = cur.saturating_add(4);
    }
    if file_flags & FHFL_CRC32 != 0 {
        cur = cur.saturating_add(4);
    }
    if cur >= payload.len() {
        return Ok(String::new());
    }
    let (_, n) = read_vint(&payload[cur..])?; // comp_info
    cur += n;
    let (_, n) = read_vint(&payload[cur..])?; // host_os
    cur += n;
    let (name_len_u64, n) = read_vint(&payload[cur..])?;
    cur += n;
    let name_len = usize::try_from(name_len_u64).unwrap_or(0);
    if cur + name_len <= payload.len() {
        Ok(String::from_utf8_lossy(&payload[cur..cur + name_len]).into_owned())
    } else {
        Ok(String::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vint_decodes_single_and_multi_byte_and_rejects_overflow() {
        assert_eq!(read_vint(&[0x05]).expect("vint"), (5, 1));
        assert_eq!(read_vint(&[0x80, 0x01]).expect("vint"), (128, 2));
        // 10-byte overflow (bit 64 set)
        let overflow = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
        assert!(read_vint(&overflow).is_err());
    }

    #[test]
    fn decodes_rar5_v0_and_rar7_v1_dict_sizes() {
        // v0, base_bits = 0 => 128 KiB
        assert_eq!(decode_rar5_dict_size(0, 0).expect("v0"), 128 * 1024);
        // v0, base_bits = 5 => 4 MiB
        assert_eq!(
            decode_rar5_dict_size(0, 5 << 10).expect("v0 4m"),
            4 * 1024 * 1024
        );
        // v1, base_bits = 5 (4 MiB), frac = 16 (+50%) => 6 MiB
        let comp = 1 | (5 << 10) | (16 << 14);
        assert_eq!(
            decode_rar5_dict_size(1, comp).expect("v1 6m"),
            6 * 1024 * 1024
        );
    }
}
