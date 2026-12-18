#![no_main]

use std::io::Write;

use diriangen_core::{
    OperationContext, SecurityLimits, TestOptions, extract_archive, list_archive,
    read_entry_preview, test_archive_detailed,
};
use libfuzzer_sys::fuzz_target;

const EXTENSIONS: &[&str] = &["zip", "7z", "rar", "tar", "tar.gz", "tar.xz", "gz", "xz", "zst"];

fuzz_target!(|data: &[u8]| {
    // First byte selects a filename extension; the rest is treated as archive content.
    let Some((selector, payload)) = data.split_first() else {
        return;
    };
    let ext = EXTENSIONS[usize::from(*selector) % EXTENSIONS.len()];
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let path = dir.path().join(format!("input.{ext}"));
    let Ok(mut file) = std::fs::File::create(&path) else {
        return;
    };
    if file.write_all(payload).is_err() {
        return;
    }
    drop(file);

    let limits = SecurityLimits {
        max_entry_bytes: 8 * 1024 * 1024,
        max_total_bytes: 16 * 1024 * 1024,
        max_compression_ratio: Some(10_000),
        allow_symlinks: false,
    };
    let ctx = OperationContext::new().with_limits(limits);
    let _ = list_archive(&path);
    let _ = test_archive_detailed(
        &path,
        &TestOptions {
            continue_on_error: true,
            compute_digests: false,
            password: Some("fuzz-password".into()),
        },
        &ctx,
    );
    let _ = extract_archive(&path, &dir.path().join("out"), &ctx);
    let _ = read_entry_preview(&path, "fuzz.txt", 4096, &ctx);
});
