//! Multi-volume archive path resolution, naming helpers, and concatenated-volume I/O.
//!
//! Supports:
//! - RAR part volumes (`name.part1.rar`, `name.part2.rar`, ...) and legacy `name.rar` + `name.r00`...
//! - Generic numeric split volumes (`name.zip.001`, `name.7z.001`, `name.tar.gz.001`, ...)
//! - Split ZIP volumes (`name.z01`, `name.z02`, ..., `name.zip`)
//!
//! Selecting any volume resolves to the ordered set starting at volume 1, and
//! [`VolumeReader`] exposes the concatenated byte stream through `Read + Seek`
//! without loading the archive into memory.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::error::DiriangenError;

/// Ordered set of files that make up a multi-volume archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveVolumeSet {
    pub first: PathBuf,
    pub volumes: Vec<PathBuf>,
}

/// Splits a `base.partN.ext` filename into `(base, digits, ext)`.
pub(crate) fn split_part_name(name: &str) -> Option<(&str, &str, &str)> {
    let dot = name.rfind('.')?;
    let ext = name.get(dot + 1..)?;
    let stem = name.get(..dot)?;
    let lower = stem.to_ascii_lowercase();
    let marker = ".part";
    let idx = lower.rfind(marker)?;
    let digits = stem.get(idx + marker.len()..)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let base = stem.get(..idx)?;
    if base.is_empty() {
        return None;
    }
    Some((base, digits, ext))
}

/// Returns `true` for legacy RAR volume extensions `r00`..`z99`.
pub(crate) fn is_old_rar_volume_ext(ext: &str) -> bool {
    let bytes = ext.as_bytes();
    bytes.len() == 3
        && bytes[0].is_ascii_alphabetic()
        && (b'r'..=b'z').contains(&bytes[0].to_ascii_lowercase())
        && bytes[1].is_ascii_digit()
        && bytes[2].is_ascii_digit()
}

/// Returns `true` for split ZIP volume extensions (`z01`, `z02`, ...).
pub(crate) fn is_split_zip_volume_ext(ext: &str) -> bool {
    let bytes = ext.as_bytes();
    bytes.len() >= 3
        && bytes[0].eq_ignore_ascii_case(&b'z')
        && bytes[1..].iter().all(u8::is_ascii_digit)
}

fn single_set(path: &Path) -> ArchiveVolumeSet {
    ArchiveVolumeSet {
        first: path.to_path_buf(),
        volumes: vec![path.to_path_buf()],
    }
}

/// Resolves any volume of a RAR multi-volume set to the ordered first-to-last list.
/// Non-volume paths resolve to a single-element set containing `path`.
pub fn resolve_rar_volume_set(path: &Path) -> ArchiveVolumeSet {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return single_set(path);
    };
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    if let Some((base, _digits, ext)) = split_part_name(file_name)
        && let Ok(rd) = fs::read_dir(parent)
    {
        let mut found: Vec<(u64, PathBuf)> = Vec::new();
        for entry in rd.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some((cand_base, cand_digits, cand_ext)) = split_part_name(&name) else {
                continue;
            };
            if !cand_base.eq_ignore_ascii_case(base) || !cand_ext.eq_ignore_ascii_case(ext) {
                continue;
            }
            if let Ok(num) = cand_digits.parse::<u64>() {
                found.push((num, entry.path()));
            }
        }
        if !found.is_empty() {
            found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let volumes: Vec<PathBuf> = found.into_iter().map(|(_, p)| p).collect();
            return ArchiveVolumeSet {
                first: volumes[0].clone(),
                volumes,
            };
        }
        return single_set(path);
    }

    if let Some(dot) = file_name.rfind('.') {
        let ext = &file_name[dot + 1..];
        let base = &file_name[..dot];
        if is_old_rar_volume_ext(ext) || ext.eq_ignore_ascii_case("rar") {
            if let Ok(rd) = fs::read_dir(parent) {
                let mut first_rar: Option<PathBuf> = None;
                let mut old_volumes: Vec<(u32, PathBuf)> = Vec::new();
                for entry in rd.flatten() {
                    let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    let Some((name_base, name_ext)) = name.rsplit_once('.') else {
                        continue;
                    };
                    if !name_base.eq_ignore_ascii_case(base) {
                        continue;
                    }
                    if name_ext.eq_ignore_ascii_case("rar") {
                        first_rar = Some(entry.path());
                    } else if is_old_rar_volume_ext(name_ext) {
                        let mut chars = name_ext.chars();
                        let major = chars.next().unwrap_or('r');
                        let digits = chars.as_str().parse::<u32>().unwrap_or(0);
                        let letter_idx = u32::from(major.to_ascii_lowercase()) - u32::from('r');
                        old_volumes.push((letter_idx.saturating_mul(100) + digits, entry.path()));
                    }
                }
                if let Some(first_rar) = first_rar {
                    old_volumes.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                    let mut volumes = vec![first_rar.clone()];
                    volumes.extend(old_volumes.into_iter().map(|(_, p)| p));
                    return ArchiveVolumeSet {
                        first: first_rar,
                        volumes,
                    };
                }
                if !old_volumes.is_empty() {
                    // Selecting an orphan `.r00` without the main `.rar` still yields that file.
                    return single_set(path);
                }
            }
            return single_set(path);
        }
    }

    single_set(path)
}

fn resolve_numeric_split_set(
    path: &Path,
    _file_name: &str,
    base: &str,
) -> Option<ArchiveVolumeSet> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let rd = fs::read_dir(parent).ok()?;
    let prefix = format!("{base}.");
    let mut found: Vec<(u64, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with(&prefix) {
            continue;
        }
        let suffix = &name[prefix.len()..];
        if suffix.len() < 3 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Ok(num) = suffix.parse::<u64>() {
            found.push((num, entry.path()));
        }
    }
    if found.is_empty() {
        return None;
    }
    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let volumes: Vec<PathBuf> = found.into_iter().map(|(_, p)| p).collect();
    Some(ArchiveVolumeSet {
        first: volumes[0].clone(),
        volumes,
    })
}

fn resolve_split_zip_set(path: &Path, file_name: &str, base: &str) -> Option<ArchiveVolumeSet> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let rd = fs::read_dir(parent).ok()?;
    let mut split_parts: Vec<(u64, PathBuf)> = Vec::new();
    let mut main_zip: Option<PathBuf> = None;
    for entry in rd.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with(base) || name.len() <= base.len() {
            continue;
        }
        let rest = &name[base.len()..];
        let Some(ext) = rest.strip_prefix('.') else {
            continue;
        };
        if is_split_zip_volume_ext(ext)
            && let Ok(num) = ext[1..].parse::<u64>()
        {
            split_parts.push((num, entry.path()));
        } else if ext.eq_ignore_ascii_case("zip") {
            main_zip = Some(entry.path());
        }
    }
    if split_parts.is_empty() {
        return None;
    }
    split_parts.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut volumes: Vec<PathBuf> = split_parts.into_iter().map(|(_, p)| p).collect();
    if let Some(main) = main_zip {
        volumes.push(main);
    }
    let _ = file_name;
    Some(ArchiveVolumeSet {
        first: volumes[0].clone(),
        volumes,
    })
}

/// Resolves any volume path (RAR, numeric split, or split ZIP) to the full ordered set.
pub fn resolve_volume_set(path: &Path) -> ArchiveVolumeSet {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return single_set(path);
    };

    // 1. `.partN.ext` parts (any format, notably RAR).
    if split_part_name(file_name).is_some() {
        let set = resolve_rar_volume_set(path);
        if set.volumes.len() > 1 || set.first != path {
            return set;
        }
    }

    // 2. Legacy RAR `.rar` + `.r00` sets.
    if let Some((base, ext)) = file_name.rsplit_once('.')
        && (ext.eq_ignore_ascii_case("rar") || is_old_rar_volume_ext(ext))
    {
        let set = resolve_rar_volume_set(path);
        if set.volumes.len() > 1 || set.first != path {
            return set;
        }
        let _ = base;
    }

    // 3. Generic numeric split suffix `.001`, `.002`, ... (e.g. `archive.zip.001`, `archive.7z.001`).
    if let Some((base, suffix)) = file_name.rsplit_once('.')
        && suffix.len() >= 3
        && suffix.bytes().all(|b| b.is_ascii_digit())
        && !base.is_empty()
        && let Some(set) = resolve_numeric_split_set(path, file_name, base)
    {
        return set;
    }

    // 4. Split ZIP volumes `.z01`..`.zNN` + `.zip` (or starting from `.zip`).
    if let Some((base, ext)) = file_name.rsplit_once('.')
        && !base.is_empty()
        && (ext.eq_ignore_ascii_case("zip") || is_split_zip_volume_ext(ext))
        && let Some(set) = resolve_split_zip_set(path, file_name, base)
    {
        return set;
    }

    single_set(path)
}

/// Returns the first volume path for a multi-volume archive, or `path` unchanged.
pub fn first_volume_path(path: &Path) -> PathBuf {
    resolve_volume_set(path).first
}

/// Sums the on-disk byte lengths of all volumes in the set.
pub fn volume_set_total_size(set: &ArchiveVolumeSet) -> Result<u64, DiriangenError> {
    let mut total = 0u64;
    for volume in &set.volumes {
        let len = fs::metadata(volume)
            .map_err(|source| DiriangenError::Io {
                path: volume.clone(),
                source,
            })?
            .len();
        total = total
            .checked_add(len)
            .ok_or_else(|| DiriangenError::Crypto("volume total size overflow".to_string()))?;
    }
    Ok(total)
}

/// A streaming `Read + Seek` view over a multi-volume archive set.
pub struct VolumeReader {
    files: Vec<File>,
    lengths: Vec<u64>,
    offsets: Vec<u64>,
    total_len: u64,
    pos: u64,
}

impl VolumeReader {
    /// Opens every volume in the set and prepares the concatenated byte view.
    pub fn open(set: &ArchiveVolumeSet) -> Result<Self, DiriangenError> {
        let mut files = Vec::with_capacity(set.volumes.len());
        let mut lengths = Vec::with_capacity(set.volumes.len());
        let mut offsets = Vec::with_capacity(set.volumes.len());
        let mut total_len = 0u64;

        for volume in &set.volumes {
            let file = File::open(volume).map_err(|source| DiriangenError::Io {
                path: volume.clone(),
                source,
            })?;
            let len = file
                .metadata()
                .map_err(|source| DiriangenError::Io {
                    path: volume.clone(),
                    source,
                })?
                .len();
            offsets.push(total_len);
            lengths.push(len);
            files.push(file);
            total_len = total_len
                .checked_add(len)
                .ok_or_else(|| DiriangenError::Crypto("volume total size overflow".to_string()))?;
        }

        Ok(Self {
            files,
            lengths,
            offsets,
            total_len,
            pos: 0,
        })
    }

    /// Total concatenated length in bytes.
    pub fn total_len(&self) -> u64 {
        self.total_len
    }

    /// Current position in the concatenated stream.
    pub fn position(&self) -> u64 {
        self.pos
    }

    fn locate(&self, pos: u64) -> usize {
        for (idx, len) in self.lengths.iter().enumerate() {
            if *len == 0 {
                continue;
            }
            let start = self.offsets[idx];
            let end = start.saturating_add(*len);
            if pos >= start && pos < end {
                return idx;
            }
        }
        self.lengths.len().saturating_sub(1)
    }
}

impl Read for VolumeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.total_len {
            return Ok(0);
        }
        let mut written = 0usize;
        while written < buf.len() && self.pos < self.total_len {
            let idx = self.locate(self.pos);
            if idx >= self.files.len() {
                break;
            }
            let start = self.offsets[idx];
            let end = start.saturating_add(self.lengths[idx]);
            if self.pos >= end {
                break;
            }
            let file_offset = self.pos - start;
            let remaining = end - self.pos;
            let max_take =
                (buf.len() - written).min(usize::try_from(remaining).unwrap_or(usize::MAX));
            let Some(slice) = buf.get_mut(written..written + max_take) else {
                break;
            };
            let file = self.files.get_mut(idx).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "volume index out of range")
            })?;
            file.seek(SeekFrom::Start(file_offset))?;
            let n = file.read(slice)?;
            if n == 0 {
                break;
            }
            written += n;
            self.pos = self.pos.saturating_add(n as u64);
        }
        Ok(written)
    }
}

impl Seek for VolumeReader {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let new_pos = match style {
            SeekFrom::Start(pos) => i128::from(pos),
            SeekFrom::End(offset) => i128::from(self.total_len) + i128::from(offset),
            SeekFrom::Current(offset) => i128::from(self.pos) + i128::from(offset),
        };
        if new_pos < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid seek to a negative position",
            ));
        }
        let clamped = u64::try_from(new_pos).unwrap_or(u64::MAX);
        self.pos = clamped;
        Ok(self.pos)
    }
}

/// Resolves `path` to its volume set and opens a streaming reader over it.
pub fn open_volume_reader(path: &Path) -> Result<(ArchiveVolumeSet, VolumeReader), DiriangenError> {
    let set = resolve_volume_set(path);
    let reader = VolumeReader::open(&set)?;
    Ok((set, reader))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_part_files_numerically_and_picks_first() {
        let tmp = tempfile::tempdir().expect("tempdir");
        for part in ["part10", "part2", "part1"] {
            fs::write(tmp.path().join(format!("sample.{part}.rar")), b"x").expect("write");
        }
        let part2 = tmp.path().join("sample.part2.rar");
        let set = resolve_rar_volume_set(&part2);
        assert_eq!(set.first, tmp.path().join("sample.part1.rar"));
        let names: Vec<String> = set
            .volumes
            .iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        assert_eq!(
            names,
            vec!["sample.part1.rar", "sample.part2.rar", "sample.part10.rar"]
        );
    }

    #[test]
    fn strips_part_suffixes_and_resolves_old_volume_scheme() {
        let tmp = tempfile::tempdir().expect("tempdir");
        fs::write(tmp.path().join("sample.rar"), b"x").expect("write");
        fs::write(tmp.path().join("sample.r00"), b"x").expect("write");
        let set = resolve_rar_volume_set(&tmp.path().join("sample.r00"));
        assert_eq!(set.first, tmp.path().join("sample.rar"));
        assert_eq!(set.volumes.len(), 2);

        let (base, digits, ext) =
            split_part_name("sample name (tag) [id].part1.rar").expect("part name");
        assert_eq!(base, "sample name (tag) [id]");
        assert_eq!(digits, "1");
        assert_eq!(ext, "rar");
    }

    #[test]
    fn non_volume_path_is_returned_unchanged() {
        let set = resolve_rar_volume_set(Path::new("/x/sample.rar"));
        assert_eq!(set.first, Path::new("/x/sample.rar"));
        assert_eq!(set.volumes, vec![PathBuf::from("/x/sample.rar")]);
    }

    #[test]
    fn resolves_numeric_split_volumes_and_concatenates_reads() {
        let tmp = tempfile::tempdir().expect("tempdir");
        fs::write(tmp.path().join("archive.zip.001"), b"abc").expect("write 1");
        fs::write(tmp.path().join("archive.zip.002"), b"defg").expect("write 2");
        fs::write(tmp.path().join("archive.zip.010"), b"hi").expect("write 10");

        let set = resolve_volume_set(&tmp.path().join("archive.zip.002"));
        let names: Vec<String> = set
            .volumes
            .iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        assert_eq!(
            names,
            vec!["archive.zip.001", "archive.zip.002", "archive.zip.010"]
        );
        assert_eq!(set.first, tmp.path().join("archive.zip.001"));

        let (_set, mut reader) =
            open_volume_reader(&tmp.path().join("archive.zip.002")).expect("open");
        let mut all = Vec::new();
        reader.read_to_end(&mut all).expect("read all");
        assert_eq!(all, b"abcdefghi");

        reader.seek(SeekFrom::Start(2)).expect("seek");
        let mut tail = Vec::new();
        reader.read_to_end(&mut tail).expect("read tail");
        assert_eq!(tail, b"cdefghi");

        reader.seek(SeekFrom::End(-2)).expect("seek end");
        let mut last = [0u8; 2];
        reader.read_exact(&mut last).expect("read last");
        assert_eq!(&last, b"hi");
    }

    #[test]
    fn resolves_split_zip_z01_and_main_zip_order() {
        let tmp = tempfile::tempdir().expect("tempdir");
        fs::write(tmp.path().join("pack.zip"), b"ccc").expect("write zip");
        fs::write(tmp.path().join("pack.z01"), b"aaa").expect("write z01");
        fs::write(tmp.path().join("pack.z02"), b"bbb").expect("write z02");

        let set = resolve_volume_set(&tmp.path().join("pack.zip"));
        let names: Vec<String> = set
            .volumes
            .iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        assert_eq!(names, vec!["pack.z01", "pack.z02", "pack.zip"]);

        let (_set, mut reader) = open_volume_reader(&tmp.path().join("pack.z02")).expect("open");
        let mut all = Vec::new();
        reader.read_to_end(&mut all).expect("read");
        assert_eq!(all, b"aaabbbccc");
    }
}
