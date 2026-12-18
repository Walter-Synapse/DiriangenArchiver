//! Reed-Solomon recovery records and atomic archive repair.
//!
//! A recovery record is stored as a sibling sidecar file
//! `<archive>.diriangen-recovery` containing per-block parity shards and
//! per-shard CRC32 checksums. Any damaged or missing shard can be reconstructed
//! as long as the number of damaged shards in a block does not exceed the
//! parity shard count. `repair_archive` writes the reconstructed archive
//! atomically to `rebuilt.<original_name>`.

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crc32fast::Hasher as Crc32Hasher;
use reed_solomon_erasure::galois_8::ReedSolomon;

use crate::context::{OperationContext, ProgressTracker};
use crate::error::DiriangenError;
use crate::path_guard::STREAM_BUF_SIZE;

const RECOVERY_MAGIC: &[u8; 8] = b"DIRREC01";
const RECOVERY_VERSION: u32 = 1;
const FLAG_LOCKED: u32 = 0x0000_0001;
/// Size of each Reed-Solomon shard inside a recovery block.
pub const RECOVERY_SHARD_SIZE: usize = 64 * 1024;
/// Maximum data shards per recovery block (GF(2^8) field order limit is 255).
const MAX_DATA_SHARDS: usize = 250;
/// Default/valid recovery percentage bounds.
pub const MIN_RECOVERY_PERCENT: u8 = 1;
pub const MAX_RECOVERY_PERCENT: u8 = 50;

/// Summary returned after generating a recovery record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryRecordInfo {
    pub record_path: PathBuf,
    pub original_len: u64,
    pub percent: u8,
    pub data_shards: u32,
    pub parity_shards: u32,
    pub blocks: u32,
    pub parity_bytes: u64,
    pub locked: bool,
}

/// Summary returned after repairing an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairReport {
    pub source_archive: PathBuf,
    pub rebuilt_path: PathBuf,
    pub original_len: u64,
    pub repaired_blocks: u32,
    pub repaired_shards: u32,
    pub total_blocks: u32,
    pub checksum_verified: bool,
}

/// Sidecar path holding the recovery record for `archive_path`.
pub fn recovery_path(archive_path: &Path) -> PathBuf {
    let file_name = archive_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_string());
    let parent = archive_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join(format!("{file_name}.diriangen-recovery"))
}

/// Returns `true` when a sidecar recovery record marks the archive as locked.
pub fn is_archive_locked(archive_path: &Path) -> bool {
    let Ok(file) = File::open(recovery_path(archive_path)) else {
        return false;
    };
    let mut buf = [0u8; 16];
    let Ok(()) = read_exact_opt(&mut BufReader::new(file), &mut buf) else {
        return false;
    };
    if &buf[..8] != RECOVERY_MAGIC {
        return false;
    }
    let flags = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    flags & FLAG_LOCKED != 0
}

fn read_exact_opt<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), std::io::Error> {
    reader.read_exact(buf)
}

/// Returns the recovery record percentage configured in an existing sidecar, if any.
pub fn recovery_record_percent(archive_path: &Path) -> Option<u8> {
    let header = read_header_file(&recovery_path(archive_path)).ok()?;
    header.percent
}

struct RecoveryHeader {
    original_len: u64,
    original_crc32: u32,
    shard_size: u32,
    data_shards: u32,
    parity_shards: u32,
    blocks: u32,
    percent: Option<u8>,
}

const HEADER_BASE_LEN: usize = 8 + 4 + 4 + 8 + 4 + 4 + 4 + 4 + 4 + 1; // magic..percent

fn read_header_file(path: &Path) -> Result<RecoveryHeader, DiriangenError> {
    let file = File::open(path).map_err(|source| DiriangenError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut reader = BufReader::new(file);
    read_header(&mut reader)
}

fn read_header<R: Read>(reader: &mut R) -> Result<RecoveryHeader, DiriangenError> {
    let mut base = [0u8; HEADER_BASE_LEN];
    reader
        .read_exact(&mut base)
        .map_err(|err| DiriangenError::Recovery(format!("truncated recovery header: {err}")))?;
    if &base[..8] != RECOVERY_MAGIC {
        return Err(DiriangenError::Recovery(
            "invalid recovery record magic".to_string(),
        ));
    }
    let flags = u32::from_le_bytes([base[8], base[9], base[10], base[11]]);
    let version = u32::from_le_bytes([base[12], base[13], base[14], base[15]]);
    if version != RECOVERY_VERSION {
        return Err(DiriangenError::Recovery(format!(
            "unsupported recovery record version {version}"
        )));
    }
    let original_len = u64::from_le_bytes(base[16..24].try_into().unwrap_or([0; 8]));
    let original_crc32 = u32::from_le_bytes([base[24], base[25], base[26], base[27]]);
    let shard_size = u32::from_le_bytes([base[28], base[29], base[30], base[31]]);
    let data_shards = u32::from_le_bytes([base[32], base[33], base[34], base[35]]);
    let parity_shards_slot = u32::from_le_bytes([base[36], base[37], base[38], base[39]]);
    let blocks = u32::from_le_bytes([base[40], base[41], base[42], base[43]]);
    let percent = base[44];
    let parity_shards = parity_shards_slot;

    if shard_size != RECOVERY_SHARD_SIZE as u32 {
        return Err(DiriangenError::Recovery(format!(
            "unsupported recovery shard size {shard_size}"
        )));
    }
    if data_shards == 0 || data_shards as usize > MAX_DATA_SHARDS {
        return Err(DiriangenError::Recovery(format!(
            "invalid data shard count {data_shards}"
        )));
    }
    let lock_only = parity_shards == 0 && blocks == 0;
    if !lock_only && (parity_shards == 0 || data_shards.saturating_add(parity_shards) > 255) {
        return Err(DiriangenError::Recovery(format!(
            "invalid parity shard count {parity_shards}"
        )));
    }
    if !lock_only && (blocks == 0 || blocks > 1_000_000) {
        return Err(DiriangenError::Recovery(format!(
            "invalid recovery block count {blocks}"
        )));
    }

    let _ = flags;
    Ok(RecoveryHeader {
        original_len,
        original_crc32,
        shard_size,
        data_shards,
        parity_shards,
        blocks,
        percent: (percent > 0).then_some(percent),
    })
}

fn parity_shards_for(data_shards: usize, percent: u8) -> usize {
    let pct = usize::from(percent.clamp(MIN_RECOVERY_PERCENT, MAX_RECOVERY_PERCENT));
    let needed = data_shards.saturating_mul(pct).div_ceil(100).max(1);
    needed.min(255usize.saturating_sub(data_shards).max(1))
}

fn choose_layout(original_len: u64, percent: u8) -> Result<(usize, usize, u32), DiriangenError> {
    if !(MIN_RECOVERY_PERCENT..=MAX_RECOVERY_PERCENT).contains(&percent) {
        return Err(DiriangenError::Recovery(format!(
            "recovery percentage {percent} outside supported range {MIN_RECOVERY_PERCENT}..={MAX_RECOVERY_PERCENT}"
        )));
    }
    let total_shards = if original_len == 0 {
        1u64
    } else {
        original_len.div_ceil(RECOVERY_SHARD_SIZE as u64)
    };
    let blocks_u64 = total_shards.div_ceil(MAX_DATA_SHARDS as u64).max(1);
    let blocks = u32::try_from(blocks_u64).map_err(|_| {
        DiriangenError::Recovery("archive too large for recovery record".to_string())
    })?;
    let data_shards = if blocks == 1 {
        usize::try_from(total_shards).unwrap_or(1).max(1)
    } else {
        MAX_DATA_SHARDS
    };
    let parity_shards = parity_shards_for(data_shards, percent);
    Ok((data_shards, parity_shards, blocks))
}

fn header_len(data_shards: u32, blocks: u32) -> Option<usize> {
    let crc_count = usize::try_from(blocks)
        .ok()?
        .checked_mul(usize::try_from(data_shards).ok()?)?;
    HEADER_BASE_LEN.checked_add(crc_count.checked_mul(4)?)
}

struct HeaderWriteParams {
    flags: u32,
    original_len: u64,
    original_crc32: u32,
    data_shards: u32,
    parity_shards: u32,
    blocks: u32,
    percent: u8,
}

fn write_header<W: Write>(
    writer: &mut W,
    params: &HeaderWriteParams,
) -> Result<(), DiriangenError> {
    let mut base = Vec::with_capacity(HEADER_BASE_LEN);
    base.extend_from_slice(RECOVERY_MAGIC);
    base.extend_from_slice(&params.flags.to_le_bytes());
    base.extend_from_slice(&RECOVERY_VERSION.to_le_bytes());
    base.extend_from_slice(&params.original_len.to_le_bytes());
    base.extend_from_slice(&params.original_crc32.to_le_bytes());
    base.extend_from_slice(&(RECOVERY_SHARD_SIZE as u32).to_le_bytes());
    base.extend_from_slice(&params.data_shards.to_le_bytes());
    base.extend_from_slice(&params.parity_shards.to_le_bytes());
    base.extend_from_slice(&params.blocks.to_le_bytes());
    base.push(params.percent);
    writer
        .write_all(&base)
        .map_err(|source| DiriangenError::Io {
            path: PathBuf::from("<recovery>"),
            source,
        })
}

fn read_block_data<R: Read + Seek>(
    reader: &mut R,
    original_len: u64,
    block_index: u32,
    data_shards: usize,
    shard_size: usize,
) -> Result<Vec<Option<Vec<u8>>>, DiriangenError> {
    let block_len = block_len_at(original_len, block_index, data_shards, shard_size);
    let block_start = u64::from(block_index)
        .saturating_mul(data_shards as u64)
        .saturating_mul(shard_size as u64);
    reader
        .seek(SeekFrom::Start(block_start))
        .map_err(|source| DiriangenError::Io {
            path: PathBuf::from("<recovery>"),
            source,
        })?;
    let mut block = vec![0u8; block_len];
    read_full(reader, &mut block)?;

    let mut shards = Vec::with_capacity(data_shards);
    for offset in (0..block_len).step_by(shard_size) {
        let end = (offset + shard_size).min(block_len);
        let mut shard = vec![0u8; shard_size];
        if let Some(slice) = block.get(offset..end) {
            shard[..slice.len()].copy_from_slice(slice);
        }
        shards.push(shard);
    }
    while shards.len() < data_shards {
        shards.push(vec![0u8; shard_size]);
    }
    Ok(shards.into_iter().map(Some).collect())
}

fn block_len_at(
    original_len: u64,
    block_index: u32,
    data_shards: usize,
    shard_size: usize,
) -> usize {
    let block_start = u64::from(block_index)
        .saturating_mul(data_shards as u64)
        .saturating_mul(shard_size as u64);
    let remaining = original_len.saturating_sub(block_start);
    let max_block = (data_shards as u64).saturating_mul(shard_size as u64);
    usize::try_from(remaining.min(max_block)).unwrap_or(0)
}

fn read_full<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), DiriangenError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(dest) = buf.get_mut(filled..) else {
            break;
        };
        let n = reader.read(dest).map_err(|source| DiriangenError::Io {
            path: PathBuf::from("<recovery>"),
            source,
        })?;
        if n == 0 {
            return Err(DiriangenError::Recovery(
                "unexpected end of archive while building recovery record".to_string(),
            ));
        }
        filled += n;
    }
    Ok(())
}

/// Generates (or replaces) the sidecar recovery record for `archive_path`.
pub fn write_recovery_record(
    archive_path: &Path,
    percent: Option<u8>,
    lock: bool,
    ctx: &OperationContext,
) -> Result<Option<RecoveryRecordInfo>, DiriangenError> {
    ctx.cancel_token.check()?;
    if !archive_path.is_file() {
        return Err(DiriangenError::NotFound(archive_path.to_path_buf()));
    }
    if percent.is_none() && !lock {
        return Ok(None);
    }
    let pct = percent.unwrap_or(MIN_RECOVERY_PERCENT);
    let metadata = fs::metadata(archive_path).map_err(|source| DiriangenError::Io {
        path: archive_path.to_path_buf(),
        source,
    })?;
    let original_len = metadata.len();

    let (data_shards, parity_shards, blocks) = if percent.is_some() {
        choose_layout(original_len, pct)?
    } else {
        // Lock-only sidecar: one block with minimal parity.
        (1usize, 1usize, 1u32)
    };

    let mut crc_reader =
        BufReader::new(
            File::open(archive_path).map_err(|source| DiriangenError::Io {
                path: archive_path.to_path_buf(),
                source,
            })?,
        );
    let mut original_crc = Crc32Hasher::new();
    let mut buf = [0u8; STREAM_BUF_SIZE];
    loop {
        ctx.cancel_token.check()?;
        let n = crc_reader
            .read(&mut buf)
            .map_err(|source| DiriangenError::Io {
                path: archive_path.to_path_buf(),
                source,
            })?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            original_crc.update(chunk);
        }
    }
    let original_crc32 = original_crc.finalize();

    let record_path = recovery_path(archive_path);
    let temp_path = temp_sibling_path(&record_path);
    let result = (|| -> Result<RecoveryRecordInfo, DiriangenError> {
        let out = File::create(&temp_path).map_err(|source| DiriangenError::Io {
            path: temp_path.clone(),
            source,
        })?;
        let mut writer = BufWriter::new(out);
        let flags = if lock { FLAG_LOCKED } else { 0 };
        write_header(
            &mut writer,
            &HeaderWriteParams {
                flags,
                original_len,
                original_crc32,
                data_shards: data_shards as u32,
                parity_shards: parity_shards as u32,
                blocks,
                percent: if percent.is_some() { pct } else { 0 },
            },
        )?;

        let total_bytes = if percent.is_some() { original_len } else { 0 };
        let tracker = ProgressTracker::new(Some(total_bytes), Some(blocks as usize));
        let mut processed_bytes = 0u64;

        // Per-shard CRC table (all blocks, data shards).
        let expected_crcs = (blocks as usize).saturating_mul(data_shards).min(65_536);
        let mut crc_values: Vec<u32> = Vec::with_capacity(expected_crcs);
        let mut parity_chunks: Vec<Vec<u8>> = Vec::new();

        let mut reader = if percent.is_some() {
            Some(BufReader::new(File::open(archive_path).map_err(
                |source| DiriangenError::Io {
                    path: archive_path.to_path_buf(),
                    source,
                },
            )?))
        } else {
            None
        };

        for block_index in 0..blocks {
            ctx.cancel_token.check()?;
            let Some(active_reader) = reader.as_mut() else {
                break;
            };
            let shards = read_block_data(
                active_reader,
                original_len,
                block_index,
                data_shards,
                RECOVERY_SHARD_SIZE,
            )?;
            for (shard_index, shard) in shards.iter().enumerate() {
                let crc = shard
                    .as_ref()
                    .map(|bytes| crc32fast::hash(bytes))
                    .unwrap_or(0);
                crc_values.push(crc);
                processed_bytes = processed_bytes.saturating_add(
                    if block_index + 1 == blocks && shard_index + 1 == data_shards {
                        0
                    } else {
                        RECOVERY_SHARD_SIZE as u64
                    },
                );
            }
            if percent.is_some() {
                let mut plain: Vec<Vec<u8>> = shards
                    .into_iter()
                    .map(|s| s.unwrap_or_else(|| vec![0u8; RECOVERY_SHARD_SIZE]))
                    .collect();
                plain.extend((0..parity_shards).map(|_| vec![0u8; RECOVERY_SHARD_SIZE]));
                let rs = ReedSolomon::new(data_shards, parity_shards)
                    .map_err(|err| DiriangenError::Recovery(format!("RS init failed: {err}")))?;
                rs.encode(&mut plain)
                    .map_err(|err| DiriangenError::Recovery(format!("RS encode failed: {err}")))?;
                for parity in plain.iter().skip(data_shards) {
                    parity_chunks.push(parity.clone());
                }
            }
            tracker.emit(
                ctx,
                format!("block {}/{}", block_index + 1, blocks),
                processed_bytes.min(total_bytes),
                (block_index + 1) as usize,
            );
        }

        for crc in &crc_values {
            writer
                .write_all(&crc.to_le_bytes())
                .map_err(|source| DiriangenError::Io {
                    path: temp_path.clone(),
                    source,
                })?;
        }
        for chunk in &parity_chunks {
            ctx.cancel_token.check()?;
            writer
                .write_all(chunk)
                .map_err(|source| DiriangenError::Io {
                    path: temp_path.clone(),
                    source,
                })?;
        }
        writer.flush().map_err(|source| DiriangenError::Io {
            path: temp_path.clone(),
            source,
        })?;

        let parity_bytes = if percent.is_some() {
            (parity_shards as u64)
                .saturating_mul(blocks as u64)
                .saturating_mul(RECOVERY_SHARD_SIZE as u64)
        } else {
            0
        };

        Ok(RecoveryRecordInfo {
            record_path: record_path.clone(),
            original_len,
            percent: if percent.is_some() { pct } else { 0 },
            data_shards: data_shards as u32,
            parity_shards: parity_shards as u32,
            blocks,
            parity_bytes,
            locked: lock,
        })
    })();

    match result {
        Ok(info) => {
            fs::rename(&temp_path, &record_path).map_err(|source| DiriangenError::Io {
                path: record_path,
                source,
            })?;
            Ok(Some(info))
        }
        Err(err) => {
            let _ = fs::remove_file(&temp_path);
            Err(err)
        }
    }
}

/// Alias matching the roadmap terminology for creating recovery records.
pub fn create_recovery_record(
    archive_path: &Path,
    percent: Option<u8>,
    lock: bool,
    ctx: &OperationContext,
) -> Result<Option<RecoveryRecordInfo>, DiriangenError> {
    write_recovery_record(archive_path, percent, lock, ctx)
}

/// Repairs `archive_path` using its sidecar recovery record, writing the result
/// atomically to a sibling `rebuilt.<archive_name>` file.
pub fn repair_archive(
    archive_path: &Path,
    ctx: &OperationContext,
) -> Result<RepairReport, DiriangenError> {
    ctx.cancel_token.check()?;
    if !archive_path.exists() {
        return Err(DiriangenError::NotFound(archive_path.to_path_buf()));
    }
    let record_path = recovery_path(archive_path);
    if !record_path.is_file() {
        return Err(DiriangenError::Recovery(format!(
            "no recovery record found at '{}'",
            record_path.display()
        )));
    }

    let mut record_file =
        BufReader::new(
            File::open(&record_path).map_err(|source| DiriangenError::Io {
                path: record_path.clone(),
                source,
            })?,
        );
    let header = read_header(&mut record_file)?;
    if header.parity_shards == 0 || header.blocks == 0 {
        return Err(DiriangenError::Recovery(
            "recovery record is lock-only and contains no parity shards".to_string(),
        ));
    }
    let data_shards = header.data_shards as usize;
    let parity_shards = header.parity_shards as usize;
    let blocks = header.blocks;
    let shard_size = header.shard_size as usize;
    let header_end = header_len(header.data_shards, blocks)
        .ok_or_else(|| DiriangenError::Recovery("recovery header size overflow".to_string()))?;

    // Validate sidecar total file size before allocating parity buffers.
    let expected_sidecar_len = header_end
        .checked_add(
            (blocks as usize)
                .checked_mul(parity_shards)
                .and_then(|v| v.checked_mul(shard_size))
                .ok_or_else(|| DiriangenError::Recovery("recovery size overflow".to_string()))?,
        )
        .ok_or_else(|| DiriangenError::Recovery("recovery size overflow".to_string()))?;
    let actual_sidecar_len = fs::metadata(&record_path)
        .map_err(|source| DiriangenError::Io {
            path: record_path.clone(),
            source,
        })?
        .len();
    if actual_sidecar_len < expected_sidecar_len as u64 {
        return Err(DiriangenError::Recovery(
            "recovery record is truncated".to_string(),
        ));
    }

    let mut crc_table = vec![0u8; blocks as usize * data_shards * 4];
    record_file
        .read_exact(&mut crc_table)
        .map_err(|err| DiriangenError::Recovery(format!("truncated CRC table: {err}")))?;
    let stored_crcs: Vec<u32> = crc_table
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();

    let parent = archive_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = archive_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_string());
    let rebuilt_path = parent.join(format!("rebuilt.{file_name}"));
    let temp_path = temp_sibling_path(&rebuilt_path);

    let result = (|| -> Result<RepairReport, DiriangenError> {
        let source_file = File::open(archive_path).map_err(|source| DiriangenError::Io {
            path: archive_path.to_path_buf(),
            source,
        })?;
        let source_len = source_file
            .metadata()
            .map_err(|source| DiriangenError::Io {
                path: archive_path.to_path_buf(),
                source,
            })?
            .len();
        let mut source = BufReader::new(source_file);
        let out_file = File::create(&temp_path).map_err(|source| DiriangenError::Io {
            path: temp_path.clone(),
            source,
        })?;
        let mut out = BufWriter::new(out_file);

        let tracker = ProgressTracker::new(Some(header.original_len), Some(blocks as usize));
        let mut processed_bytes = 0u64;
        let mut repaired_blocks = 0u32;
        let mut repaired_shards = 0u32;
        let mut out_crc = Crc32Hasher::new();

        for block_index in 0..blocks {
            ctx.cancel_token.check()?;
            let block_len = block_len_at(header.original_len, block_index, data_shards, shard_size);
            let block_start = u64::from(block_index)
                .saturating_mul(data_shards as u64)
                .saturating_mul(shard_size as u64);

            let mut shards: Vec<Option<Vec<u8>>> = Vec::with_capacity(data_shards + parity_shards);
            let mut block_damaged = 0u32;

            for shard_index in 0..data_shards {
                let crc_index = block_index as usize * data_shards + shard_index;
                let expected_crc = stored_crcs.get(crc_index).copied().unwrap_or(0);
                let shard_file_offset = block_start
                    .saturating_add((shard_index as u64).saturating_mul(shard_size as u64));
                let expected_actual = if shard_file_offset >= header.original_len {
                    0usize
                } else {
                    usize::try_from(
                        (header.original_len - shard_file_offset).min(shard_size as u64),
                    )
                    .unwrap_or(0)
                };
                let available_len = if shard_file_offset >= source_len {
                    0usize
                } else {
                    usize::try_from((source_len - shard_file_offset).min(shard_size as u64))
                        .unwrap_or(0)
                };

                let valid = if available_len < expected_actual {
                    block_damaged = block_damaged.saturating_add(1);
                    None
                } else {
                    let mut shard = vec![0u8; shard_size];
                    source
                        .seek(SeekFrom::Start(shard_file_offset))
                        .map_err(|source| DiriangenError::Io {
                            path: archive_path.to_path_buf(),
                            source,
                        })?;
                    let to_read = expected_actual;
                    let read = read_up_to(&mut source, &mut shard[..to_read])?;
                    if read < to_read {
                        block_damaged = block_damaged.saturating_add(1);
                        None
                    } else if crc32fast::hash(&shard) == expected_crc {
                        Some(shard)
                    } else {
                        block_damaged = block_damaged.saturating_add(1);
                        None
                    }
                };
                shards.push(valid);
            }

            // Load parity shards from the sidecar.
            let parity_offset = header_end as u64
                + u64::from(block_index)
                    .saturating_mul(parity_shards as u64)
                    .saturating_mul(shard_size as u64);
            record_file
                .seek(SeekFrom::Start(parity_offset))
                .map_err(|source| DiriangenError::Io {
                    path: record_path.clone(),
                    source,
                })?;
            for _ in 0..parity_shards {
                let mut parity = vec![0u8; shard_size];
                record_file.read_exact(&mut parity).map_err(|err| {
                    DiriangenError::Recovery(format!("truncated parity shard: {err}"))
                })?;
                shards.push(Some(parity));
            }

            if block_damaged > 0 {
                if header.percent.is_none() {
                    return Err(DiriangenError::Recovery(
                        "recovery record does not contain parity shards (lock-only record)"
                            .to_string(),
                    ));
                }
                if block_damaged as usize > parity_shards {
                    return Err(DiriangenError::Recovery(format!(
                        "too many damaged shards in block {block_index}: {block_damaged} > parity {parity_shards}"
                    )));
                }
                let rs = ReedSolomon::new(data_shards, parity_shards)
                    .map_err(|err| DiriangenError::Recovery(format!("RS init failed: {err}")))?;
                rs.reconstruct(&mut shards).map_err(|err| {
                    DiriangenError::Recovery(format!("Reed-Solomon reconstruction failed: {err}"))
                })?;
                repaired_blocks = repaired_blocks.saturating_add(1);
                repaired_shards = repaired_shards.saturating_add(block_damaged);
            }

            // Write block bytes from reconstructed data shards.
            let mut remaining = block_len;
            for shard in shards.iter().take(data_shards) {
                if remaining == 0 {
                    break;
                }
                let Some(bytes) = shard else {
                    return Err(DiriangenError::Recovery(
                        "reconstruction left a missing data shard".to_string(),
                    ));
                };
                let take = remaining.min(bytes.len());
                let Some(slice) = bytes.get(..take) else {
                    return Err(DiriangenError::Recovery(
                        "reconstructed shard shorter than expected".to_string(),
                    ));
                };
                out.write_all(slice).map_err(|source| DiriangenError::Io {
                    path: temp_path.clone(),
                    source,
                })?;
                out_crc.update(slice);
                remaining -= take;
            }
            if remaining != 0 {
                return Err(DiriangenError::Recovery(
                    "archive shorter than declared original length".to_string(),
                ));
            }
            processed_bytes = processed_bytes.saturating_add(block_len as u64);
            tracker.emit(
                ctx,
                format!("block {}/{}", block_index + 1, blocks),
                processed_bytes,
                (block_index + 1) as usize,
            );
        }
        out.flush().map_err(|source| DiriangenError::Io {
            path: temp_path.clone(),
            source,
        })?;

        let checksum_verified = out_crc.finalize() == header.original_crc32;
        if !checksum_verified {
            return Err(DiriangenError::Recovery(
                "reconstructed archive failed final CRC32 verification".to_string(),
            ));
        }

        Ok(RepairReport {
            source_archive: archive_path.to_path_buf(),
            rebuilt_path: rebuilt_path.clone(),
            original_len: header.original_len,
            repaired_blocks,
            repaired_shards,
            total_blocks: blocks,
            checksum_verified,
        })
    })();

    match result {
        Ok(report) => {
            fs::rename(&temp_path, &rebuilt_path).map_err(|source| DiriangenError::Io {
                path: rebuilt_path,
                source,
            })?;
            Ok(report)
        }
        Err(err) => {
            let _ = fs::remove_file(&temp_path);
            Err(err)
        }
    }
}

fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, DiriangenError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(dest) = buf.get_mut(filled..) else {
            break;
        };
        let n = reader.read(dest).map_err(|source| DiriangenError::Io {
            path: PathBuf::from("<repair>"),
            source,
        })?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn temp_sibling_path(final_path: &Path) -> PathBuf {
    let parent = final_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = final_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_string());
    let pid = std::process::id();
    parent.join(format!(".{name}.diriangen.{pid}.part"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_round_trip_repairs_corruption_and_truncation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let archive = tmp.path().join("data.bin");
        let mut payload = Vec::new();
        for i in 0..4096u32 {
            payload.extend_from_slice(&i.to_le_bytes());
        }
        // Pad with repeating text so data covers multiple 64 KiB shards.
        while payload.len() < 2 * 1024 * 1024 {
            payload.extend_from_slice(b"Diriangen Archiver recovery payload\n");
        }
        fs::write(&archive, &payload).expect("write archive");
        let ctx = OperationContext::new();

        let info = write_recovery_record(&archive, Some(10), true, &ctx)
            .expect("write recovery")
            .expect("record info");
        assert_eq!(info.percent, 10);
        assert!(info.parity_shards >= 3);
        assert!(is_archive_locked(&archive));
        assert!(recovery_path(&archive).is_file());

        // Corrupt bytes in the middle of the archive.
        let mut damaged = payload.clone();
        let shard = RECOVERY_SHARD_SIZE;
        let mid = damaged.len() / 2;
        for b in damaged.iter_mut().skip(mid).take(128) {
            *b ^= 0xA5;
        }
        let second = (mid + 2 * shard).min(damaged.len().saturating_sub(64));
        for b in damaged.iter_mut().skip(second).take(64) {
            *b ^= 0x5A;
        }
        let damaged_path = tmp.path().join("damaged.bin");
        fs::write(&damaged_path, &damaged).expect("write damaged");
        fs::copy(recovery_path(&archive), recovery_path(&damaged_path)).expect("copy sidecar");

        let report = repair_archive(&damaged_path, &ctx).expect("repair corrupted");
        assert!(report.checksum_verified);
        assert!(report.repaired_shards >= 2);
        assert_eq!(
            fs::read(&report.rebuilt_path).expect("read rebuilt"),
            payload
        );
        assert_eq!(
            report.rebuilt_path.file_name().and_then(|n| n.to_str()),
            Some("rebuilt.damaged.bin")
        );

        // Truncate the tail (last ~64 KiB shard) and repair it too.
        let mut truncated = payload.clone();
        truncated.truncate(payload.len() - 60 * 1024);
        let trunc_path = tmp.path().join("truncated.bin");
        fs::write(&trunc_path, &truncated).expect("write truncated");
        fs::copy(recovery_path(&archive), recovery_path(&trunc_path)).expect("copy sidecar");
        let report = repair_archive(&trunc_path, &ctx).expect("repair truncated");
        assert_eq!(
            fs::read(&report.rebuilt_path).expect("read rebuilt"),
            payload
        );
    }

    #[test]
    fn repair_fails_cleanly_when_damage_exceeds_parity_or_record_missing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let archive = tmp.path().join("small.bin");
        fs::write(&archive, vec![7u8; 100_000]).expect("write");
        let ctx = OperationContext::new();

        let no_record = repair_archive(&archive, &ctx);
        assert!(matches!(no_record, Err(DiriangenError::Recovery(_))));

        let info = write_recovery_record(&archive, Some(5), false, &ctx)
            .expect("write recovery")
            .expect("info");
        assert!(info.parity_shards >= 1);

        // Wreck nearly every shard so parity cannot recover.
        let mut wrecked = vec![0xEEu8; 100_000];
        let mangled = tmp.path().join("mangled.bin");
        fs::write(&mangled, &mut wrecked).expect("write mangled");
        fs::copy(recovery_path(&archive), recovery_path(&mangled)).expect("copy sidecar");
        let res = repair_archive(&mangled, &ctx);
        assert!(matches!(res, Err(DiriangenError::Recovery(_))));
        assert!(!tmp.path().join("rebuilt.mangled.bin").exists());
    }

    #[test]
    fn lock_only_record_marks_locked_without_parity() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let archive = tmp.path().join("locked.zip");
        {
            let mut f = File::create(&archive).expect("create");
            f.write_all(b"data").expect("write");
        }
        let ctx = OperationContext::new();
        let info = write_recovery_record(&archive, None, true, &ctx)
            .expect("lock record")
            .expect("some info");
        assert_eq!(info.percent, 0);
        assert!(is_archive_locked(&archive));
        assert!(!is_archive_locked(&tmp.path().join("other.zip")));
    }
}
