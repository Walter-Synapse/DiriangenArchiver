use std::io::{self, BufReader, Read, Write};
use std::path::Path;
use std::sync::mpsc;

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;

use crate::error::DiriangenError;
use crate::path_guard::STREAM_BUF_SIZE;
use crate::volumes::open_volume_reader;

const XZ_CHANNEL_CAPACITY: usize = 8;

/// Shared stream compression codecs used by both `tar_format` and `single_format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionCodec {
    Gzip,
    Xz,
    Zstd,
    Bzip2,
}

/// Opens `archive_path`, wraps it in the pure-Rust decoder for `codec`, and passes
/// a `&mut dyn Read` stream to `f`.
pub fn with_decoded_reader<T, F>(
    codec: CompressionCodec,
    archive_path: &Path,
    f: F,
) -> Result<T, DiriangenError>
where
    F: FnOnce(&mut dyn Read) -> Result<T, DiriangenError>,
{
    let (_set, volume_reader) = open_volume_reader(archive_path)?;
    let reader = BufReader::new(volume_reader);

    match codec {
        CompressionCodec::Gzip => {
            let mut stream = GzDecoder::new(reader);
            f(&mut stream)
        }
        CompressionCodec::Zstd => {
            let mut stream = ruzstd::decoding::StreamingDecoder::new(reader)
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
            f(&mut stream)
        }
        CompressionCodec::Bzip2 => {
            let mut stream = bzip2_rs::DecoderReader::new(reader);
            f(&mut stream)
        }
        CompressionCodec::Xz => decode_xz_scoped(reader, f),
    }
}

/// Wraps `writer` in the pure-Rust encoder for `codec` and passes `&mut dyn Write` to `f`.
pub fn with_encoded_writer<W, F>(
    codec: CompressionCodec,
    writer: W,
    level: u32,
    f: F,
) -> Result<(), DiriangenError>
where
    W: Write + Send,
    F: FnOnce(&mut dyn Write) -> Result<(), DiriangenError> + Send,
{
    match codec {
        CompressionCodec::Gzip => {
            let mut encoder = GzEncoder::new(writer, Compression::new(level.clamp(0, 9)));
            f(&mut encoder)?;
            let mut inner = encoder
                .finish()
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
            inner
                .flush()
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
            Ok(())
        }
        CompressionCodec::Xz => encode_xz_scoped(writer, f),
        CompressionCodec::Zstd => Err(DiriangenError::WriteUnsupportedFormat("ZST".to_string())),
        CompressionCodec::Bzip2 => Err(DiriangenError::WriteUnsupportedFormat("BZ2".to_string())),
    }
}

/// Reads up to `max_bytes` of decompressed data from `path` using `codec` without
/// buffering the entire stream in memory. Used for magic-byte inner format detection.
pub fn peek_decompressed_prefix(
    codec: CompressionCodec,
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, DiriangenError> {
    with_decoded_reader(codec, path, |stream| {
        let mut out = Vec::with_capacity(max_bytes.min(4096));
        let mut buf = [0u8; 512];
        while out.len() < max_bytes {
            let want = buf.len().min(max_bytes.saturating_sub(out.len()));
            let Some(slice) = buf.get_mut(..want) else {
                break;
            };
            match stream.read(slice) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(chunk) = slice.get(..n) {
                        out.extend_from_slice(chunk);
                    }
                }
                Err(err) => return Err(DiriangenError::CorruptArchive(err.to_string())),
            }
        }
        Ok(out)
    })
}

/// Reads the optional original filename stored in a GZIP header, if present and valid UTF-8.
pub fn gzip_header_filename(path: &Path) -> Option<String> {
    let (_set, volume_reader) = open_volume_reader(path).ok()?;
    let decoder = GzDecoder::new(BufReader::new(volume_reader));
    let header = decoder.header()?;
    let bytes = header.filename()?;
    let name = std::str::from_utf8(bytes).ok()?.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn decode_xz_scoped<R, T, F>(mut reader: BufReader<R>, f: F) -> Result<T, DiriangenError>
where
    R: Read + Send,
    F: FnOnce(&mut dyn Read) -> Result<T, DiriangenError>,
{
    let (tx, rx) = mpsc::sync_channel::<Result<Vec<u8>, String>>(XZ_CHANNEL_CAPACITY);

    std::thread::scope(|scope| {
        let decoder_handle = scope.spawn(move || {
            let mut sink = ChannelWriter::new(tx.clone());
            if let Err(err) = lzma_rs::xz_decompress(&mut reader, &mut sink) {
                let _ = tx.send(Err(err.to_string()));
                return;
            }
            let _ = sink.flush();
        });

        let mut chan_reader = ChannelReader::new(rx);
        let result = f(&mut chan_reader);
        drop(chan_reader);
        let _ = decoder_handle.join();
        result
    })
}

fn encode_xz_scoped<W, F>(mut writer: W, f: F) -> Result<(), DiriangenError>
where
    W: Write + Send,
    F: FnOnce(&mut dyn Write) -> Result<(), DiriangenError> + Send,
{
    let (tx, rx) = mpsc::sync_channel::<Result<Vec<u8>, String>>(XZ_CHANNEL_CAPACITY);

    std::thread::scope(|scope| {
        let producer_handle = scope.spawn(move || {
            let mut sink = ChannelWriter::new(tx);
            f(&mut sink)?;
            sink.flush()
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))
        });

        let mut chan_reader = BufReader::new(ChannelReader::new(rx));
        let compress_res = lzma_rs::xz_compress(&mut chan_reader, &mut writer)
            .map_err(|err| DiriangenError::CorruptArchive(err.to_string()));
        drop(chan_reader);

        let producer_res = match producer_handle.join() {
            Ok(res) => res,
            Err(_) => Err(DiriangenError::CorruptArchive(
                "xz encoder producer thread panicked".to_string(),
            )),
        };

        producer_res?;
        compress_res?;
        writer
            .flush()
            .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
        Ok(())
    })
}

struct ChannelWriter {
    tx: mpsc::SyncSender<Result<Vec<u8>, String>>,
    buf: Vec<u8>,
}

impl ChannelWriter {
    fn new(tx: mpsc::SyncSender<Result<Vec<u8>, String>>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(STREAM_BUF_SIZE),
        }
    }

    fn send_buf(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(STREAM_BUF_SIZE));
        self.tx
            .send(Ok(chunk))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "channel closed"))
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut offset = 0;
        while offset < data.len() {
            let remaining_cap = STREAM_BUF_SIZE.saturating_sub(self.buf.len());
            if remaining_cap == 0 {
                self.send_buf()?;
                continue;
            }
            let take = remaining_cap.min(data.len().saturating_sub(offset));
            if let Some(slice) = data.get(offset..offset.saturating_add(take)) {
                self.buf.extend_from_slice(slice);
            }
            offset = offset.saturating_add(take);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.send_buf()
    }
}

impl Drop for ChannelWriter {
    fn drop(&mut self) {
        let _ = self.send_buf();
    }
}

struct ChannelReader {
    rx: mpsc::Receiver<Result<Vec<u8>, String>>,
    current: Vec<u8>,
    pos: usize,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Result<Vec<u8>, String>>) -> Self {
        Self {
            rx,
            current: Vec::new(),
            pos: 0,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }

        while self.pos >= self.current.len() {
            match self.rx.recv() {
                Ok(Ok(chunk)) => {
                    self.current = chunk;
                    self.pos = 0;
                }
                Ok(Err(msg)) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
                }
                Err(_) => return Ok(0),
            }
        }

        let available = self.current.len().saturating_sub(self.pos);
        let to_copy = available.min(out.len());
        if let (Some(src), Some(dst)) = (
            self.current.get(self.pos..self.pos.saturating_add(to_copy)),
            out.get_mut(..to_copy),
        ) {
            dst.copy_from_slice(src);
        }
        self.pos = self.pos.saturating_add(to_copy);
        Ok(to_copy)
    }
}
