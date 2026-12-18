//! RAR4/RAR5 multi-volume resolution and streaming span reader.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::error::DiriangenError;
use crate::volumes::resolve_volume_set;

/// A contiguous byte range within a specific volume file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeSpan {
    pub volume_index: usize,
    pub offset: u64,
    pub length: u64,
}

/// Resolves all volumes belonging to a RAR archive set, ordered from the first volume.
///
/// Supports:
/// - `name.part1.rar`, `name.part01.rar`, `name.part001.rar`, ...
/// - `name.part1.exe` + `name.part2.rar`, ...
/// - Legacy `name.rar` + `name.r00`..`name.z99`
/// - Selecting any volume (`part2`, `part10`, `.r05`) automatically resolves to the full set.
pub fn resolve_rar_volumes(path: &Path) -> Vec<PathBuf> {
    let set = resolve_volume_set(path);
    if set.volumes.is_empty() {
        vec![path.to_path_buf()]
    } else {
        set.volumes
    }
}

/// Streaming reader that concatenates one or more [`VolumeSpan`] segments across volume files.
pub struct SpanReader {
    volumes: Vec<PathBuf>,
    spans: Vec<VolumeSpan>,
    current_span: usize,
    remaining_in_span: u64,
    file: Option<BufReader<File>>,
}

impl SpanReader {
    /// Creates a new `SpanReader` over the given volume paths and spans.
    pub fn new(volumes: Vec<PathBuf>, spans: Vec<VolumeSpan>) -> Result<Self, DiriangenError> {
        let mut reader = Self {
            volumes,
            spans,
            current_span: 0,
            remaining_in_span: 0,
            file: None,
        };
        reader.open_current_span()?;
        Ok(reader)
    }

    fn open_current_span(&mut self) -> Result<(), DiriangenError> {
        while self.current_span < self.spans.len() {
            let span = self.spans[self.current_span];
            if span.length == 0 {
                self.current_span += 1;
                continue;
            }
            let vol_path = self.volumes.get(span.volume_index).ok_or_else(|| {
                DiriangenError::CorruptArchive(format!(
                    "missing RAR volume index {}",
                    span.volume_index
                ))
            })?;
            let mut f = File::open(vol_path).map_err(|source| DiriangenError::Io {
                path: vol_path.clone(),
                source,
            })?;
            f.seek(SeekFrom::Start(span.offset))
                .map_err(|source| DiriangenError::Io {
                    path: vol_path.clone(),
                    source,
                })?;
            self.file = Some(BufReader::new(f));
            self.remaining_in_span = span.length;
            return Ok(());
        }
        self.file = None;
        self.remaining_in_span = 0;
        Ok(())
    }
}

impl Read for SpanReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining_in_span == 0 {
            self.current_span += 1;
            self.open_current_span()
                .map_err(|e| io::Error::other(e.to_string()))?;
            if self.file.is_none() {
                return Ok(0);
            }
        }
        let max_read = (buf.len() as u64).min(self.remaining_in_span) as usize;
        let Some(file) = self.file.as_mut() else {
            return Ok(0);
        };
        let n = file.read(&mut buf[..max_read])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated RAR volume data span",
            ));
        }
        self.remaining_in_span = self.remaining_in_span.saturating_sub(n as u64);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn span_reader_concatenates_multiple_volumes() {
        let dir = tempdir().expect("tempdir");
        let p1 = dir.path().join("test.part1.rar");
        let p2 = dir.path().join("test.part2.rar");
        let mut f1 = File::create(&p1).expect("f1");
        f1.write_all(b"XXXXhello ").expect("w1");
        let mut f2 = File::create(&p2).expect("f2");
        f2.write_all(b"YYworld!ZZ").expect("w2");

        let mut reader = SpanReader::new(
            vec![p1, p2],
            vec![
                VolumeSpan {
                    volume_index: 0,
                    offset: 4,
                    length: 6,
                },
                VolumeSpan {
                    volume_index: 1,
                    offset: 2,
                    length: 6,
                },
            ],
        )
        .expect("span reader");

        let mut out = String::new();
        reader.read_to_string(&mut out).expect("read");
        assert_eq!(out, "hello world!");
    }
}
