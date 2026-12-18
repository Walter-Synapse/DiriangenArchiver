//! Pure-Rust RAR5 / RAR7 v1 decompressor (Store + LZSS/block Huffman + filters + solid state).
//!
//! Supports both RAR5 (`comp_version == 0`, `DC = 64`) and RAR7 v1 (`comp_version == 1`, `DC = 80`).
//! Zero unsafe code, bounded window allocations, cooperative cancellation.

use std::io::{Read, Write};

use crate::context::CancellationToken;
use crate::error::DiriangenError;
use crate::formats::rar::rar4::{BitReader, HuffmanTable, apply_delta_filter};

/// Safety cap for RAR5/RAR7 dictionary window allocation in RAM (512 MiB).
pub const MAX_RAR5_WINDOW: usize = 512 * 1024 * 1024;

// RAR5 alphabet sizes
const NC: usize = 306;
const DC_V0: usize = 64;
const DC_V1: usize = 80;
const LDC: usize = 16;
const RC: usize = 44;
const BC: usize = 20;

/// Persistent RAR5/RAR7 solid decompression state preserved across consecutive solid entries.
pub struct Rar5SolidState {
    window: Vec<u8>,
    window_size: usize,
    unp_ptr: usize,
    old_dist: [usize; 4],
    last_length: usize,
    ld_table: HuffmanTable,
    dd_table: HuffmanTable,
    ldd_table: HuffmanTable,
    rd_table: HuffmanTable,
    tables_read: bool,
    initialized: bool,
}

impl Rar5SolidState {
    /// Creates a new RAR5/RAR7 state with the requested dictionary size.
    /// Rejects dictionaries larger than [`MAX_RAR5_WINDOW`] instead of silently clamping.
    pub fn new(dict_size: u64) -> Result<Self, DiriangenError> {
        if dict_size > MAX_RAR5_WINDOW as u64 {
            return Err(DiriangenError::CorruptArchive(format!(
                "RAR5/RAR7 dictionary size {dict_size} exceeds safety limit {MAX_RAR5_WINDOW}"
            )));
        }
        let size = usize::try_from(dict_size.max(128 * 1024))
            .map_err(|_| DiriangenError::CorruptArchive("RAR5 window size overflow".into()))?;
        Ok(Self {
            window: vec![0u8; size],
            window_size: size,
            unp_ptr: 0,
            old_dist: [0; 4],
            last_length: 0,
            ld_table: HuffmanTable::empty(),
            dd_table: HuffmanTable::empty(),
            ldd_table: HuffmanTable::empty(),
            rd_table: HuffmanTable::empty(),
            tables_read: false,
            initialized: false,
        })
    }

    pub fn reset_for_non_solid(&mut self) {
        self.unp_ptr = 0;
        self.old_dist = [0; 4];
        self.last_length = 0;
        self.tables_read = false;
        self.initialized = true;
    }

    /// Decompresses a RAR5 (`comp_version == 0`) or RAR7 (`comp_version == 1`) entry stream
    /// into `writer`, preserving solid state when `is_solid` is true.
    #[allow(clippy::too_many_arguments)]
    pub fn decompress<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        uncompressed_size: u64,
        method: u8,
        comp_version: u8,
        is_solid: bool,
        cancel: &CancellationToken,
    ) -> Result<u64, DiriangenError> {
        if is_solid && !self.initialized {
            return Err(DiriangenError::CorruptArchive(
                "RAR5 solid entry encountered without a valid solid root entry".into(),
            ));
        }
        if !is_solid {
            self.reset_for_non_solid();
        }
        if comp_version > 1 {
            return Err(DiriangenError::CorruptArchive(format!(
                "unsupported RAR5 compression version {comp_version}"
            )));
        }

        if method == 0 {
            return self.copy_stored(reader, writer, uncompressed_size, cancel);
        }
        if method > 5 {
            return Err(DiriangenError::CorruptArchive(format!(
                "unsupported RAR5 compression method {method}"
            )));
        }

        self.decompress_lzss(reader, writer, uncompressed_size, comp_version, cancel)
    }

    fn copy_stored<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        uncompressed_size: u64,
        cancel: &CancellationToken,
    ) -> Result<u64, DiriangenError> {
        let mut remaining = uncompressed_size;
        let mut buf = [0u8; 16384];
        let mut written = 0u64;

        while remaining > 0 {
            cancel.check()?;
            let to_read = (buf.len() as u64).min(remaining) as usize;
            let n = reader.read(&mut buf[..to_read]).map_err(|e| {
                DiriangenError::CorruptArchive(format!("truncated RAR5 stored stream: {e}"))
            })?;
            if n == 0 {
                return Err(DiriangenError::CorruptArchive(
                    "unexpected EOF in RAR5 stored stream".into(),
                ));
            }
            writer.write_all(&buf[..n]).map_err(|e| {
                DiriangenError::CorruptArchive(format!("failed writing RAR5 output: {e}"))
            })?;
            for &b in &buf[..n] {
                self.window[self.unp_ptr] = b;
                self.unp_ptr = (self.unp_ptr + 1) % self.window_size;
            }
            remaining = remaining.saturating_sub(n as u64);
            written = written.saturating_add(n as u64);
        }
        Ok(written)
    }

    fn decompress_lzss<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        uncompressed_size: u64,
        comp_version: u8,
        cancel: &CancellationToken,
    ) -> Result<u64, DiriangenError> {
        struct PendingFilter {
            start: u64,
            length: usize,
            filter_type: u8,
            channels: usize,
        }

        let mut br = BitReader::new(reader);
        let dc_size = if comp_version == 1 { DC_V1 } else { DC_V0 };

        let mut out_buf = Vec::with_capacity(16384);
        let mut flushed_offset = 0u64;
        let mut written = 0u64;
        let mut pending_filters: Vec<PendingFilter> = Vec::new();

        let flush_ready = |writer: &mut W,
                           out_buf: &mut Vec<u8>,
                           flushed_offset: &mut u64,
                           written: u64,
                           pending_filters: &mut Vec<PendingFilter>,
                           force_all: bool|
         -> Result<(), DiriangenError> {
            // Apply any filters whose full byte range is now present in `out_buf`.
            let mut idx = 0usize;
            while idx < pending_filters.len() {
                let f = &pending_filters[idx];
                let end = f.start.saturating_add(f.length as u64);
                if written >= end && f.start >= *flushed_offset {
                    let rel_start = (f.start - *flushed_offset) as usize;
                    let rel_end = (end - *flushed_offset) as usize;
                    if rel_end <= out_buf.len() {
                        let transformed = apply_rar5_filter(
                            f.filter_type,
                            &out_buf[rel_start..rel_end],
                            f.channels,
                            f.start as u32,
                        );
                        out_buf[rel_start..rel_end].copy_from_slice(&transformed);
                    }
                    pending_filters.remove(idx);
                } else {
                    idx += 1;
                }
            }

            let safe_end = if force_all {
                written
            } else {
                pending_filters
                    .iter()
                    .map(|f| f.start)
                    .min()
                    .unwrap_or(written)
            };
            let flush_len = safe_end.saturating_sub(*flushed_offset) as usize;
            if flush_len > 0 && (force_all || flush_len >= 16384) {
                let to_flush = flush_len.min(out_buf.len());
                writer.write_all(&out_buf[..to_flush]).map_err(|e| {
                    DiriangenError::CorruptArchive(format!("failed writing RAR5 output: {e}"))
                })?;
                out_buf.drain(..to_flush);
                *flushed_offset = flushed_offset.saturating_add(to_flush as u64);
            }
            Ok(())
        };

        while written < uncompressed_size {
            cancel.check()?;
            let block_hdr = read_block_header(&mut br)?;
            let block_start_bit = br.bits_read();
            let block_end_bit = block_start_bit.saturating_add(block_hdr.block_bits);

            if block_hdr.table_present {
                self.read_block_tables(&mut br, dc_size)?;
            } else if !self.tables_read {
                return Err(DiriangenError::CorruptArchive(
                    "RAR5 block missing required Huffman tables".into(),
                ));
            }

            while written < uncompressed_size && br.bits_read() < block_end_bit {
                if out_buf.len() >= 16384 {
                    cancel.check()?;
                    flush_ready(
                        writer,
                        &mut out_buf,
                        &mut flushed_offset,
                        written,
                        &mut pending_filters,
                        false,
                    )?;
                }

                let sym = self.ld_table.decode(&mut br)?;

                if sym < 256 {
                    let b = sym as u8;
                    self.window[self.unp_ptr] = b;
                    self.unp_ptr = (self.unp_ptr + 1) % self.window_size;
                    out_buf.push(b);
                    written += 1;
                    continue;
                }

                if sym >= 262 {
                    let length = decode_slot_length(&mut br, (sym - 262) as usize)?;
                    let dist_slot = self.dd_table.decode(&mut br)? as usize;
                    let distance = if dist_slot < 4 {
                        dist_slot + 1
                    } else {
                        let extra_bits = ((dist_slot >> 1) - 1) as u8;
                        let base = (2 | (dist_slot & 1)) << extra_bits;
                        let add = if extra_bits >= 4 {
                            let high = (br.read_bits(extra_bits - 4)? as usize) << 4;
                            let low = self.ldd_table.decode(&mut br)? as usize;
                            high + low
                        } else {
                            br.read_bits(extra_bits)? as usize
                        };
                        base + add + 1
                    };

                    let mut adj_len = length;
                    if distance > 0x100 {
                        adj_len += 1;
                        if distance > 0x2000 {
                            adj_len += 1;
                            if distance > 0x40000 {
                                adj_len += 1;
                            }
                        }
                    }

                    self.insert_old_dist(distance);
                    self.last_length = adj_len;
                    self.copy_match(
                        distance,
                        adj_len,
                        uncompressed_size,
                        &mut written,
                        &mut out_buf,
                    );
                    continue;
                }

                match sym {
                    256 => {
                        let block_start = read_filter_varint(&mut br)?;
                        let block_len = read_filter_varint(&mut br)? as usize;
                        let filter_type = br.read_bits(3)? as u8;
                        let channels = if filter_type == 0 {
                            (br.read_bits(5)? as usize) + 1
                        } else {
                            0
                        };
                        if block_len > 0 && block_len <= 0x40_0000 && pending_filters.len() < 1024 {
                            pending_filters.push(PendingFilter {
                                start: written.saturating_add(u64::from(block_start)),
                                length: block_len,
                                filter_type,
                                channels,
                            });
                        }
                    }
                    257 => {
                        if self.last_length != 0 {
                            self.copy_match(
                                self.old_dist[0],
                                self.last_length,
                                uncompressed_size,
                                &mut written,
                                &mut out_buf,
                            );
                        }
                    }
                    258..=261 => {
                        let idx = (sym - 258) as usize;
                        let distance = self.old_dist[idx];
                        for i in (1..=idx).rev() {
                            self.old_dist[i] = self.old_dist[i - 1];
                        }
                        self.old_dist[0] = distance;

                        let len_slot = self.rd_table.decode(&mut br)? as usize;
                        let length = decode_slot_length(&mut br, len_slot)?;
                        self.last_length = length;
                        self.copy_match(
                            distance,
                            length,
                            uncompressed_size,
                            &mut written,
                            &mut out_buf,
                        );
                    }
                    _ => {}
                }
            }

            if block_hdr.last_block {
                break;
            }
        }

        flush_ready(
            writer,
            &mut out_buf,
            &mut flushed_offset,
            written,
            &mut pending_filters,
            true,
        )?;
        Ok(written)
    }

    fn insert_old_dist(&mut self, distance: usize) {
        self.old_dist[3] = self.old_dist[2];
        self.old_dist[2] = self.old_dist[1];
        self.old_dist[1] = self.old_dist[0];
        self.old_dist[0] = distance;
    }

    fn copy_match(
        &mut self,
        distance: usize,
        length: usize,
        limit: u64,
        written: &mut u64,
        out_buf: &mut Vec<u8>,
    ) {
        if distance == 0 || distance > self.window_size {
            return;
        }
        let mut src = (self.unp_ptr + self.window_size - distance) % self.window_size;
        for _ in 0..length {
            if *written >= limit {
                break;
            }
            let b = self.window[src];
            src = (src + 1) % self.window_size;
            self.window[self.unp_ptr] = b;
            self.unp_ptr = (self.unp_ptr + 1) % self.window_size;
            out_buf.push(b);
            *written += 1;
        }
    }

    fn read_block_tables<R: Read>(
        &mut self,
        br: &mut BitReader<R>,
        dc_size: usize,
    ) -> Result<(), DiriangenError> {
        let mut bit_lengths = [0u8; BC];
        let mut i = 0usize;
        while i < BC {
            let len = br.read_bits(4)? as u8;
            if len == 15 {
                let zero_count = br.read_bits(4)? as usize;
                if zero_count == 0 {
                    bit_lengths[i] = 15;
                    i += 1;
                } else {
                    let count = zero_count + 2;
                    for _ in 0..count {
                        if i < BC {
                            bit_lengths[i] = 0;
                            i += 1;
                        }
                    }
                }
            } else {
                bit_lengths[i] = len;
                i += 1;
            }
        }

        let bd_table = HuffmanTable::build(&bit_lengths)?;
        let total = NC + dc_size + LDC + RC;
        let mut table = vec![0u8; total];
        let mut idx = 0usize;

        while idx < total {
            let sym = bd_table.decode(br)? as usize;
            if sym < 16 {
                table[idx] = sym as u8;
                idx += 1;
            } else if sym < 18 {
                let n = if sym == 16 {
                    br.read_bits(3)? as usize + 3
                } else {
                    br.read_bits(7)? as usize + 11
                };
                if idx == 0 {
                    return Err(DiriangenError::CorruptArchive(
                        "invalid RAR5 table repeat at index 0".into(),
                    ));
                }
                let prev = table[idx - 1];
                for _ in 0..n {
                    if idx < total {
                        table[idx] = prev;
                        idx += 1;
                    }
                }
            } else {
                let n = if sym == 18 {
                    br.read_bits(3)? as usize + 3
                } else {
                    br.read_bits(7)? as usize + 11
                };
                for _ in 0..n {
                    if idx < total {
                        table[idx] = 0;
                        idx += 1;
                    }
                }
            }
        }

        self.ld_table = HuffmanTable::build(&table[..NC])?;
        self.dd_table = HuffmanTable::build(&table[NC..NC + dc_size])?;
        self.ldd_table = HuffmanTable::build(&table[NC + dc_size..NC + dc_size + LDC])?;
        self.rd_table = HuffmanTable::build(&table[NC + dc_size + LDC..])?;
        self.tables_read = true;
        Ok(())
    }
}

struct BlockHeader {
    table_present: bool,
    last_block: bool,
    block_bits: u64,
}

fn read_block_header<R: Read>(br: &mut BitReader<R>) -> Result<BlockHeader, DiriangenError> {
    br.align_byte();
    let flags = br.read_bits(8)? as u8;
    let byte_count = usize::from(((flags >> 3) & 0x03) + 1);
    if byte_count == 4 {
        return Err(DiriangenError::CorruptArchive(
            "invalid RAR5 block header byte_count".into(),
        ));
    }
    let checksum = br.read_bits(8)? as u8;
    let mut block_size = 0u64;
    let mut calc_csum = 0x5Au8 ^ flags;
    for i in 0..byte_count {
        let b = br.read_bits(8)? as u8;
        calc_csum ^= b;
        block_size |= u64::from(b) << (i * 8);
    }
    if calc_csum != checksum {
        return Err(DiriangenError::CorruptArchive(
            "RAR5 block header checksum mismatch".into(),
        ));
    }
    let bit_size = u64::from((flags & 0x07) + 1);
    let block_bits = block_size
        .saturating_sub(1)
        .saturating_mul(8)
        .saturating_add(bit_size);

    Ok(BlockHeader {
        table_present: (flags & 0x80) != 0,
        last_block: (flags & 0x40) != 0,
        block_bits,
    })
}

fn decode_slot_length<R: Read>(
    br: &mut BitReader<R>,
    slot: usize,
) -> Result<usize, DiriangenError> {
    let (base, bits) = if slot < 8 {
        (2 + slot, 0u8)
    } else {
        let lbits = ((slot / 4) - 1) as u8;
        let base = 2 + ((4 | (slot & 3)) << lbits);
        (base, lbits)
    };
    let add = if bits > 0 {
        br.read_bits(bits)? as usize
    } else {
        0
    };
    Ok(base + add)
}

fn read_filter_varint<R: Read>(br: &mut BitReader<R>) -> Result<u32, DiriangenError> {
    let bytes = br.read_bits(2)? + 1;
    let mut val = 0u32;
    for i in 0..bytes {
        val |= br.read_bits(8)? << (i * 8);
    }
    Ok(val)
}

/// Applies RAR5 Delta, x86 E8/E8E9, or ARM filter to a block.
pub fn apply_rar5_filter(filter_type: u8, data: &[u8], channels: usize, offset: u32) -> Vec<u8> {
    match filter_type {
        0 => apply_delta_filter(data, channels),
        1 | 2 => {
            let mut out = data.to_vec();
            let include_e9 = filter_type == 2;
            let file_size = 0x1000000u32;
            let mut i = 0usize;
            while i + 5 <= out.len() {
                if out[i] == 0xE8 || (include_e9 && out[i] == 0xE9) {
                    let cur_pos = offset.wrapping_add(i as u32 + 5);
                    let addr = u32::from_le_bytes([out[i + 1], out[i + 2], out[i + 3], out[i + 4]]);
                    if addr & 0x8000_0000 != 0 {
                        if addr.wrapping_add(cur_pos) & 0x8000_0000 == 0 {
                            let new_addr = addr.wrapping_add(file_size);
                            out[i + 1..i + 5].copy_from_slice(&new_addr.to_le_bytes());
                        }
                    } else if addr < file_size {
                        let new_addr = addr.wrapping_sub(cur_pos);
                        out[i + 1..i + 5].copy_from_slice(&new_addr.to_le_bytes());
                    }
                    i += 5;
                } else {
                    i += 1;
                }
            }
            out
        }
        3 => {
            let mut out = data.to_vec();
            let mut i = 0usize;
            while i + 4 <= out.len() {
                if out[i + 3] == 0xEB {
                    let cur_pos = offset.wrapping_add(i as u32);
                    let mut val = u32::from(out[i])
                        | (u32::from(out[i + 1]) << 8)
                        | (u32::from(out[i + 2]) << 16);
                    val = val.wrapping_sub(cur_pos >> 2);
                    out[i] = (val & 0xFF) as u8;
                    out[i + 1] = ((val >> 8) & 0xFF) as u8;
                    out[i + 2] = ((val >> 16) & 0xFF) as u8;
                }
                i += 4;
            }
            out
        }
        _ => data.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn rar5_stored_and_solid_state_works() {
        let mut state = Rar5SolidState::new(128 * 1024).expect("state");
        let cancel = CancellationToken::new();

        // First entry (non-solid root)
        let mut out1 = Vec::new();
        let n1 = state
            .decompress(
                &mut Cursor::new(b"hello ".to_vec()),
                &mut out1,
                6,
                0,
                0,
                false,
                &cancel,
            )
            .expect("entry 1");
        assert_eq!(n1, 6);
        assert_eq!(out1, b"hello ");

        // Second entry (solid, RAR7 v1)
        let mut out2 = Vec::new();
        let n2 = state
            .decompress(
                &mut Cursor::new(b"world!".to_vec()),
                &mut out2,
                6,
                0,
                1,
                true,
                &cancel,
            )
            .expect("entry 2");
        assert_eq!(n2, 6);
        assert_eq!(out2, b"world!");
    }

    #[test]
    fn rar5_rejects_unsupported_comp_version() {
        let mut state = Rar5SolidState::new(128 * 1024).expect("state");
        let cancel = CancellationToken::new();
        let mut out = Vec::new();
        assert!(
            state
                .decompress(&mut Cursor::new(vec![]), &mut out, 0, 0, 2, false, &cancel)
                .is_err()
        );
    }
}
