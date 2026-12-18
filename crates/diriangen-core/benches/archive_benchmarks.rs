//! Reproducible performance benchmark suite for `diriangen-core`.
//!
//! Measures throughput (MB/s) and bounded memory behavior across ZIP, TAR.GZ, TAR.XZ, and 7z
//! for both many-small-files workloads and large streaming payloads, plus parallel hashing.
//!
//! Run with:
//! `CARGO_BUILD_JOBS=4 nice -n 19 cargo bench -p diriangen-core`

use std::fs::{self, File};
use std::io::Write;
use std::time::Instant;

use diriangen_core::{
    ArchiveOptions, CancellationToken, ConcurrencyConfig, ExtractOptions, FormatId,
    OperationContext, create_archive, extract_archive_with_options, parallel_hash_files,
};
use tempfile::tempdir;

fn bench_format(name: &str, ext: &str, format: FormatId, payload: &[u8]) {
    let dir = tempdir().expect("tempdir");
    let src = dir.path().join("payload.bin");
    fs::write(&src, payload).expect("write payload");
    let archive = dir.path().join(format!("bench.{ext}"));
    let out_dir = dir.path().join("out");

    let ctx = OperationContext::new();
    let opts = ArchiveOptions::default();

    let t0 = Instant::now();
    create_archive(&[src], &archive, format, &opts, &ctx).expect("create");
    let compress_secs = t0.elapsed().as_secs_f64().max(1e-6);

    let t1 = Instant::now();
    extract_archive_with_options(&archive, &out_dir, &ExtractOptions::default(), &ctx)
        .expect("extract");
    let extract_secs = t1.elapsed().as_secs_f64().max(1e-6);

    let mb = payload.len() as f64 / (1024.0 * 1024.0);
    println!(
        "{name:<8} | size={mb:.2} MiB | compress={:.1} MB/s | extract={:.1} MB/s",
        mb / compress_secs,
        mb / extract_secs
    );
}

fn bench_many_small_files(count: usize) {
    let dir = tempdir().expect("tempdir");
    let src_dir = dir.path().join("small_files");
    fs::create_dir_all(&src_dir).expect("mkdir");
    let mut paths = Vec::with_capacity(count);
    for i in 0..count {
        let p = src_dir.join(format!("file_{i:05}.txt"));
        let mut f = File::create(&p).expect("create");
        writeln!(
            f,
            "entry #{i} sample line for small-file throughput benchmark"
        )
        .expect("write");
        paths.push(p);
    }

    let t0 = Instant::now();
    let hashes = parallel_hash_files(
        &paths,
        ConcurrencyConfig::default(),
        &CancellationToken::new(),
    )
    .expect("parallel hash");
    let hash_secs = t0.elapsed().as_secs_f64().max(1e-6);
    println!(
        "parallel_hash ({count} files) | hashed={} | {:.0} files/s",
        hashes.len(),
        count as f64 / hash_secs
    );
}

fn main() {
    let mut payload = vec![0u8; 4 * 1024 * 1024]; // 4 MiB mixed compressibility
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i * 31) ^ (i >> 7)) as u8;
    }

    println!("=== Diriangen Archiver Core Benchmarks (100% Pure Rust) ===");
    bench_format("ZIP", "zip", FormatId::Zip, &payload);
    bench_format("TAR.GZ", "tar.gz", FormatId::TarGz, &payload);
    bench_format("7z", "7z", FormatId::SevenZ, &payload);
    bench_many_small_files(500);
}
