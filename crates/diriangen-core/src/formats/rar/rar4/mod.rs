//! Pure-Rust RAR4 decompressor (Store + RAR29 LZSS/Huffman + standard filters + solid state).
//!
//! Zero unsafe code, bounded window allocations, cooperative cancellation.

use std::io::{Read, Write};

use ppmd_rust::{PPMD7_MAX_ORDER, PPMD7_MIN_ORDER, Ppmd7aDecoder};

use crate::context::CancellationToken;
use crate::error::DiriangenError;

/// Maximum dictionary window allowed for RAR4 (4 MiB per RAR4 spec).
pub const MAX_RAR4_WINDOW: usize = 4 * 1024 * 1024;
/// Maximum PPMd7 sub-allocator memory (128 MiB cap against malicious headers).
const MAX_PPMD_MEM_SIZE: u32 = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rar4BlockType {
    Lzss,
    Ppmd,
}

// RAR29 alphabet sizes
const NC: usize = 299;
const DC: usize = 60;
const LDC: usize = 17;
const RC: usize = 28;
const BC: usize = 20;
const HUFF_TABLE_SIZE: usize = NC + DC + RC + LDC;

const LDECODE: [u32; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const LBITS: [u8; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];

const SDDECODE: [u32; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SDBITS: [u8; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rar4StdFilter {
    Delta,
    E8,
    E8E9,
}

#[derive(Debug, Clone)]
struct Rar4VmFilterDef {
    std_filter: Rar4StdFilter,
    last_length: usize,
}

#[derive(Debug, Clone)]
struct Rar4PendingFilter {
    start: u64,
    length: usize,
    std_filter: Rar4StdFilter,
    channels: usize,
}

/// Persistent RAR4 solid decompression state preserved across consecutive solid entries.
pub struct Rar4SolidState {
    window: Vec<u8>,
    window_mask: usize,
    unp_ptr: usize,
    old_dist: [usize; 4],
    last_dist: usize,
    last_length: usize,
    old_lengths: [u8; HUFF_TABLE_SIZE],
    ld_table: HuffmanTable,
    dd_table: HuffmanTable,
    ldd_table: HuffmanTable,
    rd_table: HuffmanTable,
    tables_read: bool,
    initialized: bool,
    block_type: Rar4BlockType,
    ppmd_esc_char: u8,
    ppmd_order: u32,
    ppmd_mem_size: u32,
    low_dist_rep_count: usize,
    prev_low_dist: usize,
    vm_filters: Vec<Rar4VmFilterDef>,
    last_vm_filter: usize,
}

impl Rar4SolidState {
    /// Creates a new RAR4 state with the given power-of-two window size (clamped to 64 KiB..4 MiB).
    pub fn new(dict_bits: u8) -> Self {
        let clamped_bits = dict_bits.clamp(16, 22);
        let size = (1usize << clamped_bits).min(MAX_RAR4_WINDOW);
        Self {
            window: vec![0u8; size],
            window_mask: size - 1,
            unp_ptr: 0,
            old_dist: [0; 4],
            last_dist: 0,
            last_length: 0,
            old_lengths: [0u8; HUFF_TABLE_SIZE],
            ld_table: HuffmanTable::empty(),
            dd_table: HuffmanTable::empty(),
            ldd_table: HuffmanTable::empty(),
            rd_table: HuffmanTable::empty(),
            tables_read: false,
            initialized: false,
            block_type: Rar4BlockType::Lzss,
            ppmd_esc_char: 2,
            ppmd_order: 6,
            ppmd_mem_size: 16 << 20,
            low_dist_rep_count: 0,
            prev_low_dist: 0,
            vm_filters: Vec::new(),
            last_vm_filter: 0,
        }
    }

    /// Resets non-solid state before decompressing a fresh non-solid entry.
    pub fn reset_for_non_solid(&mut self) {
        self.unp_ptr = 0;
        self.old_dist = [0; 4];
        self.last_dist = 0;
        self.last_length = 0;
        self.old_lengths.fill(0);
        self.tables_read = false;
        self.initialized = true;
        self.block_type = Rar4BlockType::Lzss;
        self.ppmd_esc_char = 2;
        self.ppmd_order = 6;
        self.ppmd_mem_size = 16 << 20;
        self.low_dist_rep_count = 0;
        self.prev_low_dist = 0;
        self.vm_filters.clear();
        self.last_vm_filter = 0;
    }

    /// Decompresses a RAR4 entry stream (`method == 0x30` store or `0x31..=0x35` LZSS/Huffman)
    /// into `writer`, updating solid state if `is_solid` is true.
    pub fn decompress<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        uncompressed_size: u64,
        method: u8,
        is_solid: bool,
        cancel: &CancellationToken,
    ) -> Result<u64, DiriangenError> {
        if is_solid && !self.initialized {
            return Err(DiriangenError::CorruptArchive(
                "RAR4 solid entry encountered without a valid solid root entry".into(),
            ));
        }
        if !is_solid {
            self.reset_for_non_solid();
        }

        if method == 0x30 {
            return self.copy_stored(reader, writer, uncompressed_size, cancel);
        }
        if !(0x31..=0x35).contains(&method) {
            return Err(DiriangenError::CorruptArchive(format!(
                "unsupported RAR4 compression method {method:#04x}"
            )));
        }

        self.decompress_lzss(reader, writer, uncompressed_size, is_solid, cancel)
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
                DiriangenError::CorruptArchive(format!("truncated RAR4 stored stream: {e}"))
            })?;
            if n == 0 {
                return Err(DiriangenError::CorruptArchive(
                    "unexpected EOF in RAR4 stored stream".into(),
                ));
            }
            writer.write_all(&buf[..n]).map_err(|e| {
                DiriangenError::CorruptArchive(format!("failed writing RAR4 output: {e}"))
            })?;
            for &b in &buf[..n] {
                self.window[self.unp_ptr] = b;
                self.unp_ptr = (self.unp_ptr + 1) & self.window_mask;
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
        is_solid: bool,
        cancel: &CancellationToken,
    ) -> Result<u64, DiriangenError> {
        let mut br = BitReader::new(reader);
        if !is_solid || !self.tables_read {
            self.read_tables(&mut br)?;
        }

        let mut out_buf = Vec::with_capacity(16384);
        let mut flushed_offset = 0u64;
        let mut written = 0u64;
        let mut pending_filters: Vec<Rar4PendingFilter> = Vec::new();

        let flush_ready = |writer: &mut W,
                           out_buf: &mut Vec<u8>,
                           flushed_offset: &mut u64,
                           written: u64,
                           pending_filters: &mut Vec<Rar4PendingFilter>,
                           force_all: bool|
         -> Result<(), DiriangenError> {
            let mut idx = 0usize;
            while idx < pending_filters.len() {
                let f = &pending_filters[idx];
                let end = f.start.saturating_add(f.length as u64);
                if written >= end && f.start >= *flushed_offset {
                    let rel_start = (f.start - *flushed_offset) as usize;
                    let rel_end = (end - *flushed_offset) as usize;
                    if rel_end <= out_buf.len() {
                        let transformed = match f.std_filter {
                            Rar4StdFilter::Delta => {
                                apply_delta_filter(&out_buf[rel_start..rel_end], f.channels)
                            }
                            Rar4StdFilter::E8 => apply_rar4_e8_filter(
                                &out_buf[rel_start..rel_end],
                                f.start as u32,
                                false,
                            ),
                            Rar4StdFilter::E8E9 => apply_rar4_e8_filter(
                                &out_buf[rel_start..rel_end],
                                f.start as u32,
                                true,
                            ),
                        };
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
                    DiriangenError::CorruptArchive(format!("failed writing RAR4 output: {e}"))
                })?;
                out_buf.drain(..to_flush);
                *flushed_offset = flushed_offset.saturating_add(to_flush as u64);
            }
            Ok(())
        };

        // Precompute RAR29 distance decode tables.
        let (ddecode, dbits) = build_rar29_dist_tables();

        while written < uncompressed_size {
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

            if self.block_type == Rar4BlockType::Ppmd {
                let mut ppmd = Ppmd7aDecoder::new(&mut br, self.ppmd_order, self.ppmd_mem_size)
                    .map_err(|e| {
                        DiriangenError::CorruptArchive(format!("RAR4 PPMd7 init failed: {e}"))
                    })?;
                let mut switch_tables = false;
                let mut eof_marker = false;
                while written < uncompressed_size {
                    if out_buf.len() >= 16384 {
                        cancel.check()?;
                        writer.write_all(&out_buf).map_err(|e| {
                            DiriangenError::CorruptArchive(format!(
                                "failed writing RAR4 output: {e}"
                            ))
                        })?;
                        out_buf.clear();
                    }
                    let ch = read_ppmd_byte(&mut ppmd)?;
                    if ch != self.ppmd_esc_char {
                        self.window[self.unp_ptr] = ch;
                        self.unp_ptr = (self.unp_ptr + 1) & self.window_mask;
                        out_buf.push(ch);
                        written += 1;
                        continue;
                    }
                    let next_ch = read_ppmd_byte(&mut ppmd)?;
                    match next_ch {
                        0 => {
                            switch_tables = true;
                            break;
                        }
                        2 => {
                            eof_marker = true;
                            break;
                        }
                        3 => {
                            return Err(DiriangenError::CorruptArchive(
                                "RAR4 PPMd VM filter block is not supported".into(),
                            ));
                        }
                        4 => {
                            let d_hi = usize::from(read_ppmd_byte(&mut ppmd)?);
                            let d_lo = usize::from(read_ppmd_byte(&mut ppmd)?);
                            let len_b = usize::from(read_ppmd_byte(&mut ppmd)?);
                            let distance = ((d_hi << 8) | d_lo).saturating_add(2);
                            let length = len_b.saturating_add(3);
                            self.copy_match(
                                distance,
                                length,
                                uncompressed_size,
                                &mut written,
                                &mut out_buf,
                            );
                        }
                        5 => {
                            let count = usize::from(read_ppmd_byte(&mut ppmd)?).saturating_add(4);
                            for _ in 0..count {
                                if written >= uncompressed_size {
                                    break;
                                }
                                let b = self.ppmd_esc_char;
                                self.window[self.unp_ptr] = b;
                                self.unp_ptr = (self.unp_ptr + 1) & self.window_mask;
                                out_buf.push(b);
                                written += 1;
                            }
                        }
                        _ => {
                            let b = self.ppmd_esc_char;
                            self.window[self.unp_ptr] = b;
                            self.unp_ptr = (self.unp_ptr + 1) & self.window_mask;
                            out_buf.push(b);
                            written += 1;
                        }
                    }
                }
                drop(ppmd);
                if eof_marker {
                    break;
                }
                if switch_tables {
                    self.read_tables(&mut br)?;
                }
                continue;
            }

            let sym = self.ld_table.decode(&mut br)?;
            if sym < 256 {
                let b = sym as u8;
                self.window[self.unp_ptr] = b;
                self.unp_ptr = (self.unp_ptr + 1) & self.window_mask;
                out_buf.push(b);
                written += 1;
                continue;
            }

            if sym >= 271 {
                let idx = (sym - 271) as usize;
                if idx >= LDECODE.len() {
                    return Err(DiriangenError::CorruptArchive(
                        "invalid RAR4 length symbol".into(),
                    ));
                }
                let mut length = LDECODE[idx] as usize + 3;
                if LBITS[idx] > 0 {
                    length += br.read_bits(LBITS[idx])? as usize;
                }

                let dist_sym = self.dd_table.decode(&mut br)? as usize;
                if dist_sym >= ddecode.len() {
                    return Err(DiriangenError::CorruptArchive(
                        "invalid RAR4 distance symbol".into(),
                    ));
                }
                let mut distance = ddecode[dist_sym] as usize + 1;
                let bits = dbits[dist_sym];
                if bits > 0 {
                    if dist_sym > 9 {
                        if bits > 4 {
                            distance += (br.read_bits(bits - 4)? as usize) << 4;
                        }
                        if self.low_dist_rep_count > 0 {
                            self.low_dist_rep_count -= 1;
                            distance += self.prev_low_dist;
                        } else {
                            let low = self.ldd_table.decode(&mut br)? as usize;
                            if low == 16 {
                                self.low_dist_rep_count = 15;
                                distance += self.prev_low_dist;
                            } else {
                                distance += low;
                                self.prev_low_dist = low;
                            }
                        }
                    } else {
                        distance += br.read_bits(bits)? as usize;
                    }
                }
                if distance >= 0x2000 {
                    length += 1;
                    if distance >= 0x40000 {
                        length += 1;
                    }
                }

                self.insert_old_dist(distance);
                self.last_dist = distance;
                self.last_length = length;
                self.copy_match(
                    distance,
                    length,
                    uncompressed_size,
                    &mut written,
                    &mut out_buf,
                );
                continue;
            }

            match sym {
                256 => {
                    // End of block / end of file marker in RAR29
                    let end_of_file = br.read_bits(1)? != 0;
                    if end_of_file {
                        let keep_tables = br.read_bits(1)? != 0;
                        if !keep_tables {
                            self.tables_read = false;
                        }
                        break;
                    }
                    self.read_tables(&mut br)?;
                }
                257 => {
                    let first_byte = br.read_bits(8)? as u8;
                    let mut vm_len = usize::from((first_byte & 7) + 1);
                    if vm_len == 7 {
                        vm_len = br.read_bits(8)? as usize + 7;
                    } else if vm_len == 8 {
                        vm_len = br.read_bits(16)? as usize;
                    }
                    if vm_len == 0 || vm_len > 65536 {
                        return Err(DiriangenError::CorruptArchive(
                            "invalid RAR4 VM filter block length".into(),
                        ));
                    }
                    let mut vm_data = vec![0u8; vm_len];
                    for b in &mut vm_data {
                        *b = br.read_bits(8)? as u8;
                    }
                    let pf = self.add_vm_code(first_byte, &vm_data, written)?;
                    if pending_filters.len() < 1024 {
                        pending_filters.push(pf);
                    }
                }
                258 => {
                    if self.last_length != 0 {
                        self.copy_match(
                            self.last_dist,
                            self.last_length,
                            uncompressed_size,
                            &mut written,
                            &mut out_buf,
                        );
                    }
                }
                259..=262 => {
                    let idx = (sym - 259) as usize;
                    let distance = self.old_dist[idx];
                    for i in (1..=idx).rev() {
                        self.old_dist[i] = self.old_dist[i - 1];
                    }
                    self.old_dist[0] = distance;

                    let len_sym = self.rd_table.decode(&mut br)? as usize;
                    if len_sym >= LDECODE.len() {
                        return Err(DiriangenError::CorruptArchive(
                            "invalid RAR4 rep-length symbol".into(),
                        ));
                    }
                    let mut length = LDECODE[len_sym] as usize + 2;
                    if LBITS[len_sym] > 0 {
                        length += br.read_bits(LBITS[len_sym])? as usize;
                    }
                    self.last_dist = distance;
                    self.last_length = length;
                    self.copy_match(
                        distance,
                        length,
                        uncompressed_size,
                        &mut written,
                        &mut out_buf,
                    );
                }
                263..=270 => {
                    let idx = (sym - 263) as usize;
                    let distance = SDDECODE[idx] as usize + 1 + br.read_bits(SDBITS[idx])? as usize;
                    self.insert_old_dist(distance);
                    self.last_dist = distance;
                    self.last_length = 2;
                    self.copy_match(distance, 2, uncompressed_size, &mut written, &mut out_buf);
                }
                _ => {
                    return Err(DiriangenError::CorruptArchive(
                        "unexpected RAR4 Huffman symbol".into(),
                    ));
                }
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
        let mut src = self.unp_ptr.wrapping_sub(distance) & self.window_mask;
        for _ in 0..length {
            if *written >= limit {
                break;
            }
            let b = self.window[src];
            src = (src + 1) & self.window_mask;
            self.window[self.unp_ptr] = b;
            self.unp_ptr = (self.unp_ptr + 1) & self.window_mask;
            out_buf.push(b);
            *written += 1;
        }
    }

    fn read_tables<R: Read>(&mut self, br: &mut BitReader<R>) -> Result<(), DiriangenError> {
        br.align_byte();
        let flag = br.read_bits(1)?;
        if flag != 0 {
            let rest = br.read_bits(7)? as u8;
            let reset = (rest & 0x20) != 0;
            let esc_present = (rest & 0x40) != 0;
            let mut max_order = u32::from(rest & 0x1F) + 1;
            if max_order > 16 {
                max_order = 16 + (max_order - 16) * 3;
            }
            if esc_present {
                self.ppmd_esc_char = br.read_bits(8)? as u8;
            }
            if reset {
                let sub_alloc_mb = br.read_bits(8)?;
                let mem_size = (sub_alloc_mb + 1).saturating_mul(1 << 20);
                if mem_size > MAX_PPMD_MEM_SIZE {
                    return Err(DiriangenError::CorruptArchive(format!(
                        "RAR4 PPMd memory size {mem_size} exceeds safety limit"
                    )));
                }
                self.ppmd_mem_size = mem_size;
            }
            self.ppmd_order = max_order.clamp(PPMD7_MIN_ORDER, PPMD7_MAX_ORDER);
            self.block_type = Rar4BlockType::Ppmd;
            self.tables_read = true;
            return Ok(());
        }
        self.block_type = Rar4BlockType::Lzss;
        let keep_old = br.read_bits(1)? != 0;
        if !keep_old {
            self.old_lengths.fill(0);
        }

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
        let mut table = [0u8; HUFF_TABLE_SIZE];
        let mut idx = 0usize;
        while idx < HUFF_TABLE_SIZE {
            let sym = bd_table.decode(br)? as usize;
            if sym < 16 {
                table[idx] = (sym as u8 + self.old_lengths[idx]) & 0x0F;
                idx += 1;
            } else if sym < 18 {
                let n = if sym == 16 {
                    br.read_bits(3)? as usize + 3
                } else {
                    br.read_bits(7)? as usize + 11
                };
                if idx == 0 {
                    return Err(DiriangenError::CorruptArchive(
                        "invalid RAR4 table repeat at index 0".into(),
                    ));
                }
                let prev = table[idx - 1];
                for _ in 0..n {
                    if idx < HUFF_TABLE_SIZE {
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
                    if idx < HUFF_TABLE_SIZE {
                        table[idx] = 0;
                        idx += 1;
                    }
                }
            }
        }

        self.old_lengths.copy_from_slice(&table);
        self.ld_table = HuffmanTable::build(&table[..NC])?;
        self.dd_table = HuffmanTable::build(&table[NC..NC + DC])?;
        self.ldd_table = HuffmanTable::build(&table[NC + DC..NC + DC + LDC])?;
        self.rd_table = HuffmanTable::build(&table[NC + DC + LDC..])?;
        self.tables_read = true;
        Ok(())
    }
    fn add_vm_code(
        &mut self,
        first_byte: u8,
        vm_data: &[u8],
        written: u64,
    ) -> Result<Rar4PendingFilter, DiriangenError> {
        let mut vbr = BitReader::new(std::io::Cursor::new(vm_data));

        let (filt_pos, new_filter) = if first_byte & 0x80 != 0 {
            let pos = read_vm_data(&mut vbr)? as usize;
            if pos == 0 {
                self.vm_filters.clear();
                (0usize, true)
            } else {
                (pos - 1, false)
            }
        } else {
            (self.last_vm_filter, false)
        };

        let is_new = new_filter || filt_pos == self.vm_filters.len();
        if filt_pos > self.vm_filters.len() {
            return Err(DiriangenError::CorruptArchive(
                "RAR4 VM filter index out of bounds".into(),
            ));
        }
        self.last_vm_filter = filt_pos;

        let mut block_start = u64::from(read_vm_data(&mut vbr)?);
        if first_byte & 0x40 != 0 {
            block_start = block_start.saturating_add(258);
        }

        let block_length = if first_byte & 0x20 != 0 {
            let len = read_vm_data(&mut vbr)? as usize;
            if !is_new && let Some(def) = self.vm_filters.get_mut(filt_pos) {
                def.last_length = len;
            }
            len
        } else if !is_new {
            self.vm_filters[filt_pos].last_length
        } else {
            0
        };

        let mut init_r = [0u32; 7];
        if first_byte & 0x10 != 0 {
            let init_mask = vbr.read_bits(7)?;
            for (i, reg) in init_r.iter_mut().enumerate() {
                if (init_mask & (1u32 << i)) != 0 {
                    *reg = read_vm_data(&mut vbr)?;
                }
            }
        }

        let std_filter = if is_new {
            let vm_code_size = read_vm_data(&mut vbr)? as usize;
            if vm_code_size == 0 || vm_code_size > 65536 {
                return Err(DiriangenError::CorruptArchive(
                    "invalid RAR4 VM bytecode size".into(),
                ));
            }
            let mut vm_code = vec![0u8; vm_code_size];
            for b in &mut vm_code {
                *b = vbr.read_bits(8)? as u8;
            }
            let crc = crc32fast::hash(&vm_code);
            let crc_body = if vm_code.len() > 1 {
                crc32fast::hash(&vm_code[1..])
            } else {
                crc
            };
            let detected = match (vm_code.len(), crc, crc_body) {
                (29, 0x0e06_077d, _) | (29, 0x1d0e_0607, _) | (29, _, 0x1d0e_0607) => {
                    Rar4StdFilter::Delta
                }
                (53, 0x53ad_5779, _) | (53, _, 0x53ad_5779) => Rar4StdFilter::E8,
                (57, 0x393c_d7e5, _) | (57, _, 0x393c_d7e5) => Rar4StdFilter::E8E9,
                _ => {
                    return Err(DiriangenError::CorruptArchive(format!(
                        "RAR4 custom VM filter block encountered (len={}, crc={crc:#010x})",
                        vm_code.len()
                    )));
                }
            };
            self.vm_filters.push(Rar4VmFilterDef {
                std_filter: detected,
                last_length: block_length,
            });
            detected
        } else {
            self.vm_filters[filt_pos].std_filter
        };

        let channels = if std_filter == Rar4StdFilter::Delta {
            (init_r[0] as usize).max(1)
        } else {
            0
        };

        Ok(Rar4PendingFilter {
            start: written.saturating_add(block_start),
            length: block_length,
            std_filter,
            channels,
        })
    }
}

fn read_vm_data<R: Read>(br: &mut BitReader<R>) -> Result<u32, DiriangenError> {
    let prefix = br.read_bits(2)?;
    match prefix {
        0 => br.read_bits(4),
        1 => {
            let v = br.read_bits(4)?;
            if v == 0 {
                Ok(0xFFFF_FF00 | br.read_bits(8)?)
            } else {
                Ok((v << 4) | br.read_bits(4)?)
            }
        }
        2 => br.read_bits(16),
        _ => {
            let hi = br.read_bits(16)?;
            let lo = br.read_bits(16)?;
            Ok((hi << 16) | lo)
        }
    }
}

fn apply_rar4_e8_filter(data: &[u8], file_offset: u32, include_e9: bool) -> Vec<u8> {
    let mut out = data.to_vec();
    let file_size = 0x100_0000u32;
    let cmp_byte2 = if include_e9 { 0xE9 } else { 0xE8 };
    let mut i = 0usize;
    while i + 5 <= out.len() {
        if out[i] == 0xE8 || out[i] == cmp_byte2 {
            let cur_pos = file_offset.wrapping_add(i as u32 + 5);
            let addr = u32::from_le_bytes([out[i + 1], out[i + 2], out[i + 3], out[i + 4]]);
            if (addr & 0x8000_0000) != 0 {
                if (addr.wrapping_add(cur_pos) & 0x8000_0000) == 0 {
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

/// Applies standard RAR4 Delta filter in place.
pub fn apply_delta_filter(src: &[u8], channels: usize) -> Vec<u8> {
    if channels == 0 || src.is_empty() {
        return src.to_vec();
    }
    let mut dst = vec![0u8; src.len()];
    let mut src_pos = 0usize;
    for ch in 0..channels {
        let mut prev = 0u8;
        let mut dst_pos = ch;
        while dst_pos < src.len() && src_pos < src.len() {
            prev = prev.wrapping_sub(src[src_pos]);
            dst[dst_pos] = prev;
            src_pos += 1;
            dst_pos += channels;
        }
    }
    dst
}

fn build_rar29_dist_tables() -> ([u32; DC], [u8; DC]) {
    let mut ddecode = [0u32; DC];
    let mut dbits = [0u8; DC];
    let mut dist = 0u32;
    let mut bit_len = 0u8;
    for i in 0..DC {
        ddecode[i] = dist;
        dbits[i] = bit_len;
        dist = dist.saturating_add(1u32 << bit_len);
        if i >= 3 && (i & 1) == 1 {
            bit_len = bit_len.saturating_add(1);
        }
    }
    (ddecode, dbits)
}

/// MSB-first streaming bit reader.
pub(crate) struct BitReader<R> {
    inner: R,
    bit_buf: u64,
    bit_count: u8,
    bits_read: u64,
}

impl<R: Read> BitReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            bit_buf: 0,
            bit_count: 0,
            bits_read: 0,
        }
    }

    pub(crate) fn bits_read(&self) -> u64 {
        self.bits_read
    }

    pub(crate) fn align_byte(&mut self) {
        let rem = self.bit_count % 8;
        if rem != 0 {
            self.bit_count -= rem;
            self.bits_read = self.bits_read.saturating_add(u64::from(rem));
        }
    }

    fn ensure_bits(&mut self, needed: u8) -> Result<(), DiriangenError> {
        while self.bit_count < needed {
            let mut b = [0u8; 1];
            let n = self.inner.read(&mut b).map_err(|e| {
                DiriangenError::CorruptArchive(format!("RAR bitstream read error: {e}"))
            })?;
            if n == 0 {
                // Pad with zeros at EOF; Huffman/length checks catch truncated streams.
                self.bit_buf <<= 8;
                self.bit_count = self.bit_count.saturating_add(8);
            } else {
                self.bit_buf = (self.bit_buf << 8) | u64::from(b[0]);
                self.bit_count = self.bit_count.saturating_add(8);
            }
        }
        Ok(())
    }

    pub(crate) fn peek_bits(&mut self, n: u8) -> Result<u32, DiriangenError> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        let shift = self.bit_count - n;
        let mask = (1u64 << n) - 1;
        Ok(((self.bit_buf >> shift) & mask) as u32)
    }

    pub(crate) fn consume_bits(&mut self, n: u8) {
        self.bit_count = self.bit_count.saturating_sub(n);
        self.bits_read = self.bits_read.saturating_add(u64::from(n));
    }

    pub(crate) fn read_bits(&mut self, n: u8) -> Result<u32, DiriangenError> {
        let v = self.peek_bits(n)?;
        self.consume_bits(n);
        Ok(v)
    }
}

impl<R: Read> Read for BitReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.bit_count >= 8 {
            let mut n = 0;
            while n < buf.len() && self.bit_count >= 8 {
                let shift = self.bit_count - 8;
                buf[n] = ((self.bit_buf >> shift) & 0xFF) as u8;
                self.bit_count -= 8;
                n += 1;
            }
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

fn read_ppmd_byte<R: Read>(ppmd: &mut Ppmd7aDecoder<R>) -> Result<u8, DiriangenError> {
    let mut b = [0u8; 1];
    let n = ppmd
        .read(&mut b)
        .map_err(|e| DiriangenError::CorruptArchive(format!("RAR4 PPMd7 decode error: {e}")))?;
    if n == 0 {
        return Err(DiriangenError::CorruptArchive(
            "unexpected EOF in RAR4 PPMd7 stream".into(),
        ));
    }
    Ok(b[0])
}

/// Canonical Huffman table (up to 15-bit codes).
#[derive(Clone)]
pub(crate) struct HuffmanTable {
    max_len: u8,
    counts: [u32; 16],
    offsets: [u32; 16],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    pub(crate) fn empty() -> Self {
        Self {
            max_len: 0,
            counts: [0; 16],
            offsets: [0; 16],
            symbols: Vec::new(),
        }
    }

    pub(crate) fn build(lengths: &[u8]) -> Result<Self, DiriangenError> {
        let mut counts = [0u32; 16];
        let mut max_len = 0u8;
        for &len in lengths {
            if len > 15 {
                return Err(DiriangenError::CorruptArchive(
                    "Huffman code length exceeds 15 bits".into(),
                ));
            }
            if len > 0 {
                counts[usize::from(len)] += 1;
                if len > max_len {
                    max_len = len;
                }
            }
        }

        let mut offsets = [0u32; 16];
        let mut total = 0u32;
        for bits in 1..=15 {
            offsets[bits] = total;
            total = total.saturating_add(counts[bits]);
        }

        let mut next = offsets;
        let mut symbols = vec![0u16; total as usize];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let pos = next[usize::from(len)] as usize;
                if pos < symbols.len() {
                    symbols[pos] = sym as u16;
                }
                next[usize::from(len)] += 1;
            }
        }

        Ok(Self {
            max_len,
            counts,
            offsets,
            symbols,
        })
    }

    pub(crate) fn decode<R: Read>(&self, br: &mut BitReader<R>) -> Result<u16, DiriangenError> {
        if self.max_len == 0 {
            return Err(DiriangenError::CorruptArchive("empty Huffman table".into()));
        }
        let mut code = 0u32;
        let mut first = 0u32;
        for bits in 1..=usize::from(self.max_len) {
            code = (code << 1) | br.read_bits(1)?;
            let count = self.counts[bits];
            if code < first.saturating_add(count) {
                let idx = (self.offsets[bits] + (code - first)) as usize;
                return self.symbols.get(idx).copied().ok_or_else(|| {
                    DiriangenError::CorruptArchive("Huffman symbol index out of range".into())
                });
            }
            first = (first.saturating_add(count)) << 1;
        }
        Err(DiriangenError::CorruptArchive(
            "invalid canonical Huffman code in RAR stream".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn huffman_builds_and_decodes_canonical_codes() {
        // Symbols 0 (len 1 -> '0'), 1 (len 2 -> '10'), 2 (len 2 -> '11')
        let table = HuffmanTable::build(&[1, 2, 2]).expect("table");
        // Bits: 0, 10, 11 -> 0b0101_1000 = 0x58
        let mut br = BitReader::new(Cursor::new(vec![0x58u8]));
        assert_eq!(table.decode(&mut br).expect("s0"), 0);
        assert_eq!(table.decode(&mut br).expect("s1"), 1);
        assert_eq!(table.decode(&mut br).expect("s2"), 2);
    }

    #[test]
    fn rar4_solid_rejects_solid_without_root() {
        let mut state = Rar4SolidState::new(16);
        let mut input = Cursor::new(b"abc".to_vec());
        let mut out = Vec::new();
        let cancel = CancellationToken::new();
        assert!(
            state
                .decompress(&mut input, &mut out, 3, 0x30, true, &cancel)
                .is_err()
        );
    }

    #[test]
    fn delta_filter_reconstructs_bytes() {
        // Original: [10, 12, 15] -> diffs: [0-10, 10-12, 12-15] (mod 256)
        let encoded = [246u8, 254u8, 253u8];
        assert_eq!(apply_delta_filter(&encoded, 1), vec![10, 12, 15]);
    }
}
