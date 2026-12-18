use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use diriangen_core::path_guard::sanitize_relative_path;
use diriangen_core::{
    ArchiveOptions, CancellationToken, DiriangenError, EntryFilter, ExtractOptions, FormatId,
    OperationContext, OverwritePolicy, PathMode, SecurityLimits, TestIssueKind, TestOptions,
    VirtualArchiveTree, compute_file_digests, create_archive, delete_archive_entries,
    extract_archive, extract_archive_with_options, list_archive, open_archive_tree,
    read_entry_preview, read_file_preview, sanitize_posix_mode, test_archive,
    test_archive_detailed, test_archives,
};
use tempfile::TempDir;

/// Helper to build a raw 512-byte TAR entry header with arbitrary path/type
/// (used to simulate malicious archives that `tar::Builder` normally rejects).
fn build_raw_tar(name: &str, typeflag: u8, payload: &[u8], linkname: &str) -> Vec<u8> {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len().min(100);
    header[..name_len].copy_from_slice(&name_bytes[..name_len]);

    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0001750\0");
    header[116..124].copy_from_slice(b"0001750\0");

    let size_str = format!("{:011o}\0", payload.len());
    header[124..136].copy_from_slice(size_str.as_bytes());
    header[136..148].copy_from_slice(b"14200000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = typeflag;

    let link_bytes = linkname.as_bytes();
    let link_len = link_bytes.len().min(100);
    header[157..157 + link_len].copy_from_slice(&link_bytes[..link_len]);

    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let cksum_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(cksum_str.as_bytes());

    let mut out = Vec::with_capacity(2048);
    out.extend_from_slice(&header);
    if !payload.is_empty() {
        out.extend_from_slice(payload);
        let rem = payload.len() % 512;
        if rem != 0 {
            out.extend(std::iter::repeat_n(0u8, 512 - rem));
        }
    }
    // Two 512-byte zero blocks mark end of TAR archive
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

fn create_sample_tree(root: &Path) {
    let sub = root.join("bundle").join("nested");
    fs::create_dir_all(&sub).expect("create sample dirs");
    fs::write(
        root.join("bundle").join("hello.txt"),
        b"Diriangen Archiver pure Rust\n",
    )
    .expect("write hello.txt");
    let binary_payload: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
    fs::write(sub.join("data.bin"), binary_payload).expect("write data.bin");
}

#[test]
fn round_trip_all_writable_formats() {
    let tmp = TempDir::new().expect("tempdir");
    create_sample_tree(tmp.path());
    let src_dir = tmp.path().join("bundle");

    let ctx = OperationContext::new();
    let opts = ArchiveOptions::default();

    for &format in FormatId::writable() {
        let archive_path = tmp.path().join(format!("sample.{}", format.extension()));
        let extract_dir = tmp.path().join(format!("out_{}", format.extension()));

        create_archive(
            std::slice::from_ref(&src_dir),
            &archive_path,
            format,
            &opts,
            &ctx,
        )
        .unwrap_or_else(|e| panic!("create failed for {format:?}: {e}"));

        let entries = list_archive(&archive_path)
            .unwrap_or_else(|e| panic!("list failed for {format:?}: {e}"));
        assert!(
            entries.iter().any(|e| e.path.ends_with("hello.txt")),
            "hello.txt missing in {format:?}"
        );
        assert!(
            entries.iter().any(|e| e.path.ends_with("data.bin")),
            "data.bin missing in {format:?}"
        );

        let report = test_archive(&archive_path, &ctx)
            .unwrap_or_else(|e| panic!("test failed for {format:?}: {e}"));
        assert_eq!(report.format, format);
        assert!(report.total_bytes_verified >= 4096);

        extract_archive(&archive_path, &extract_dir, &ctx)
            .unwrap_or_else(|e| panic!("extract failed for {format:?}: {e}"));

        let extracted_hello =
            fs::read(extract_dir.join("bundle/hello.txt")).expect("read extracted hello.txt");
        assert_eq!(extracted_hello, b"Diriangen Archiver pure Rust\n");

        let extracted_bin =
            fs::read(extract_dir.join("bundle/nested/data.bin")).expect("read extracted data.bin");
        let expected_bin: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
        assert_eq!(extracted_bin, expected_bin);
    }
}

#[test]
fn path_guard_rejects_traversal_payloads() {
    let malicious = [
        "",
        "../escape.txt",
        "a/../../escape.txt",
        "/etc/passwd",
        r"..\windows_escape.txt",
        "bad\0name.txt",
        "C:\\Windows\\system.ini",
        ".",
    ];
    for raw in malicious {
        let res = sanitize_relative_path(raw);
        assert!(
            matches!(res, Err(DiriangenError::PathTraversal(_))),
            "expected PathTraversal for {raw:?}, got {res:?}"
        );
    }
    assert!(sanitize_relative_path("valid/sub/file.txt").is_ok());
}

#[test]
fn rejects_crafted_zip_slip_tar_archive() {
    let tmp = TempDir::new().expect("tempdir");
    let evil_tar = tmp.path().join("evil.tar");
    let raw = build_raw_tar("../escaped.txt", b'0', b"pwned", "");
    fs::write(&evil_tar, raw).expect("write evil.tar");

    let dest = tmp.path().join("dest");
    let ctx = OperationContext::new();

    let test_res = test_archive(&evil_tar, &ctx);
    assert!(
        matches!(test_res, Err(DiriangenError::PathTraversal(_))),
        "expected PathTraversal in test, got {test_res:?}"
    );

    let extract_res = extract_archive(&evil_tar, &dest, &ctx);
    assert!(
        matches!(extract_res, Err(DiriangenError::PathTraversal(_))),
        "expected PathTraversal in extract, got {extract_res:?}"
    );
    assert!(!tmp.path().join("escaped.txt").exists());
}

#[test]
fn rejects_crafted_symlink_escape_tar_archive() {
    let tmp = TempDir::new().expect("tempdir");
    let symlink_tar = tmp.path().join("symlink.tar");
    let raw = build_raw_tar("link_to_etc", b'2', b"", "/etc/passwd");
    fs::write(&symlink_tar, raw).expect("write symlink.tar");

    let dest = tmp.path().join("dest");
    let ctx = OperationContext::new();

    let res = extract_archive(&symlink_tar, &dest, &ctx);
    assert!(
        matches!(res, Err(DiriangenError::SymlinkEscape(_))),
        "expected SymlinkEscape, got {res:?}"
    );
}

#[test]
fn enforces_zip_bomb_limits() {
    let tmp = TempDir::new().expect("tempdir");
    let big_file = tmp.path().join("zeros.bin");
    fs::write(&big_file, vec![0u8; 256 * 1024]).expect("write zeros.bin");

    let ctx_create = OperationContext::new();
    let opts = ArchiveOptions::default();

    for &format in FormatId::writable() {
        let archive_path = tmp.path().join(format!("bomb.{}", format.extension()));
        create_archive(
            std::slice::from_ref(&big_file),
            &archive_path,
            format,
            &opts,
            &ctx_create,
        )
        .expect("create bomb archive");

        let tight_limits = SecurityLimits {
            max_entry_bytes: 32 * 1024,
            max_total_bytes: 64 * 1024,
            max_compression_ratio: None,
            allow_symlinks: false,
        };
        let tight_ctx = OperationContext::new().with_limits(tight_limits);
        let test_res = test_archive(&archive_path, &tight_ctx);
        assert!(
            matches!(test_res, Err(DiriangenError::ZipBombLimitExceeded { .. })),
            "expected ZipBombLimitExceeded for {format:?}, got {test_res:?}"
        );
    }

    // Compression ratio check on ZIP (which exposes compressed_size metadata)
    let zip_path = tmp.path().join("bomb.zip");
    let ratio_limits = SecurityLimits {
        max_entry_bytes: 1024 * 1024,
        max_total_bytes: 1024 * 1024,
        max_compression_ratio: Some(10),
        allow_symlinks: false,
    };
    let ratio_ctx = OperationContext::new().with_limits(ratio_limits);
    let ratio_res = test_archive(&zip_path, &ratio_ctx);
    assert!(
        matches!(
            ratio_res,
            Err(DiriangenError::CompressionRatioExceeded { .. })
        ),
        "expected CompressionRatioExceeded, got {ratio_res:?}"
    );
}

#[test]
fn rejects_corrupt_and_truncated_archives_without_panicking() {
    let tmp = TempDir::new().expect("tempdir");
    let ctx = OperationContext::new();

    for &format in FormatId::all() {
        let corrupt_path = tmp.path().join(format!("corrupt.{}", format.extension()));
        let mut f = File::create(&corrupt_path).expect("create corrupt");
        f.write_all(b"NOT_A_VALID_ARCHIVE_PAYLOAD_1234567890")
            .expect("write garbage");

        let res = test_archive(&corrupt_path, &ctx);
        assert!(res.is_err(), "corrupt {format:?} should fail cleanly");

        let dest = tmp
            .path()
            .join(format!("corrupt_out_{}", format.extension()));
        let res_ext = extract_archive(&corrupt_path, &dest, &ctx);
        assert!(res_ext.is_err(), "corrupt extract {format:?} should fail");
    }

    // Truncated valid ZIP
    let src_file = tmp.path().join("ok.txt");
    fs::write(&src_file, b"truncate me please").expect("write ok.txt");
    let zip_path = tmp.path().join("valid.zip");
    create_archive(
        &[src_file],
        &zip_path,
        FormatId::Zip,
        &ArchiveOptions::default(),
        &ctx,
    )
    .expect("create valid zip");
    let mut bytes = fs::read(&zip_path).expect("read valid zip");
    bytes.truncate(bytes.len() / 2);
    let trunc_path = tmp.path().join("trunc.zip");
    fs::write(&trunc_path, bytes).expect("write trunc.zip");
    assert!(test_archive(&trunc_path, &ctx).is_err());
}

#[test]
fn supports_cancellation_and_progress_callbacks() {
    let tmp = TempDir::new().expect("tempdir");
    let src = tmp.path().join("payload.bin");
    fs::write(&src, vec![42u8; 128 * 1024]).expect("write payload");

    let archive_path = tmp.path().join("progress.zip");
    let progress_calls = Arc::new(AtomicUsize::new(0));
    let counter_clone = Arc::clone(&progress_calls);

    let ctx_create = OperationContext::new().with_progress(Arc::new(move |_update| {
        counter_clone.fetch_add(1, Ordering::SeqCst);
    }));
    create_archive(
        &[src],
        &archive_path,
        FormatId::Zip,
        &ArchiveOptions::default(),
        &ctx_create,
    )
    .expect("create zip");
    assert!(progress_calls.load(Ordering::SeqCst) > 0);

    // Pre-cancelled context
    let token = CancellationToken::new();
    token.cancel();
    let cancelled_ctx = OperationContext::new().with_cancel_token(token);
    let res = test_archive(&archive_path, &cancelled_ctx);
    assert!(matches!(res, Err(DiriangenError::Cancelled)));

    // Cancel mid-stream from callback
    let mid_token = CancellationToken::new();
    let token_in_cb = mid_token.clone();
    let mid_ctx = OperationContext::new()
        .with_cancel_token(mid_token)
        .with_progress(Arc::new(move |_| {
            token_in_cb.cancel();
        }));
    let mid_res = test_archive(&archive_path, &mid_ctx);
    assert!(matches!(mid_res, Err(DiriangenError::Cancelled)));
}

#[test]
fn round_trip_long_paths_over_180_chars() {
    let tmp = TempDir::new().expect("tempdir");
    let deep_rel = Path::new("root_bundle")
        .join("segment_alpha_1234567890_1234567890_1234567890")
        .join("segment_beta_1234567890_1234567890_1234567890")
        .join("segment_gamma_1234567890_1234567890_1234567890")
        .join("segment_delta_1234567890_1234567890_1234567890");
    let deep_dir = tmp.path().join(&deep_rel);
    fs::create_dir_all(&deep_dir).expect("create deep dir");

    let file_name = "very_long_file_name_for_pax_and_ustar_verification_payload.txt";
    let payload = b"long path payload ok";
    fs::write(deep_dir.join(file_name), payload).expect("write deep file");
    let rel_file = deep_rel.join(file_name);
    assert!(rel_file.to_string_lossy().len() > 180);

    let src_root = tmp.path().join("root_bundle");
    let ctx = OperationContext::new();
    let opts = ArchiveOptions::default();

    for &format in FormatId::writable() {
        let archive_path = tmp.path().join(format!("long.{}", format.extension()));
        let extract_dir = tmp.path().join(format!("long_out_{}", format.extension()));

        create_archive(
            std::slice::from_ref(&src_root),
            &archive_path,
            format,
            &opts,
            &ctx,
        )
        .unwrap_or_else(|e| panic!("long-path create failed for {format:?}: {e}"));

        let entries = list_archive(&archive_path).expect("list long paths");
        assert!(
            entries.iter().any(|e| e.path.ends_with(file_name)),
            "long filename missing in {format:?}: {entries:?}"
        );

        test_archive(&archive_path, &ctx).expect("test long paths");
        extract_archive(&archive_path, &extract_dir, &ctx).expect("extract long paths");

        let extracted = fs::read(extract_dir.join(&rel_file)).expect("read extracted deep file");
        assert_eq!(extracted, payload);
    }
}

#[test]
fn round_trip_single_file_formats_and_rejects_dir() {
    let tmp = TempDir::new().expect("tempdir");
    let src_file = tmp.path().join("notes.txt");
    let payload = b"Single-file stream compression test payload\n".repeat(32);
    fs::write(&src_file, &payload).expect("write notes.txt");

    let sub_dir = tmp.path().join("folder");
    fs::create_dir_all(&sub_dir).expect("create dir");

    let ctx = OperationContext::new();
    let opts = ArchiveOptions::default();

    for &format in FormatId::writable_single() {
        let archive_path = tmp.path().join(format!("notes.txt.{}", format.extension()));
        let extract_dir = tmp
            .path()
            .join(format!("single_out_{}", format.extension()));

        create_archive(
            std::slice::from_ref(&src_file),
            &archive_path,
            format,
            &opts,
            &ctx,
        )
        .unwrap_or_else(|e| panic!("create single failed for {format:?}: {e}"));

        let entries = list_archive(&archive_path).expect("list single");
        assert_eq!(entries.len(), 1);

        let report = test_archive(&archive_path, &ctx).expect("test single");
        assert_eq!(report.format, format);
        assert_eq!(report.total_bytes_verified, payload.len() as u64);

        extract_archive(&archive_path, &extract_dir, &ctx).expect("extract single");
        let extracted = fs::read(extract_dir.join("notes.txt")).expect("read extracted single");
        assert_eq!(extracted, payload);

        let dir_res = create_archive(
            std::slice::from_ref(&sub_dir),
            &tmp.path().join(format!("bad.{}", format.extension())),
            format,
            &opts,
            &ctx,
        );
        assert!(
            matches!(
                dir_res,
                Err(DiriangenError::SingleFileFormatRequiresOneFile(_))
            ),
            "expected SingleFileFormatRequiresOneFile for {format:?}, got {dir_res:?}"
        );
    }
}

#[test]
fn detects_renamed_archives_via_magic_bytes() {
    let tmp = TempDir::new().expect("tempdir");
    create_sample_tree(tmp.path());
    let src_dir = tmp.path().join("bundle");
    let single_src = tmp.path().join("bundle/hello.txt");
    let ctx = OperationContext::new();
    let opts = ArchiveOptions::default();

    let zip_orig = tmp.path().join("orig.zip");
    let tar_gz_orig = tmp.path().join("orig.tar.gz");
    let gz_orig = tmp.path().join("orig.gz");

    create_archive(
        std::slice::from_ref(&src_dir),
        &zip_orig,
        FormatId::Zip,
        &opts,
        &ctx,
    )
    .expect("create zip");
    create_archive(
        std::slice::from_ref(&src_dir),
        &tar_gz_orig,
        FormatId::TarGz,
        &opts,
        &ctx,
    )
    .expect("create tar.gz");
    create_archive(
        std::slice::from_ref(&single_src),
        &gz_orig,
        FormatId::Gz,
        &opts,
        &ctx,
    )
    .expect("create gz");

    let mystery_zip = tmp.path().join("mystery_1.dat");
    let mystery_tar_gz = tmp.path().join("mystery_2.dat");
    let mystery_gz = tmp.path().join("mystery_3.dat");

    fs::rename(&zip_orig, &mystery_zip).expect("rename zip");
    fs::rename(&tar_gz_orig, &mystery_tar_gz).expect("rename tar.gz");
    fs::rename(&gz_orig, &mystery_gz).expect("rename gz");

    assert_eq!(FormatId::detect(&mystery_zip), Some(FormatId::Zip));
    assert_eq!(FormatId::detect(&mystery_tar_gz), Some(FormatId::TarGz));
    assert_eq!(FormatId::detect(&mystery_gz), Some(FormatId::Gz));

    for (path, expected_fmt, out_name) in [
        (&mystery_zip, FormatId::Zip, "out_m1"),
        (&mystery_tar_gz, FormatId::TarGz, "out_m2"),
        (&mystery_gz, FormatId::Gz, "out_m3"),
    ] {
        let entries = list_archive(path).expect("list mystery");
        assert!(!entries.is_empty());
        let report = test_archive(path, &ctx).expect("test mystery");
        assert_eq!(report.format, expected_fmt);
        let dest = tmp.path().join(out_name);
        extract_archive(path, &dest, &ctx).expect("extract mystery");
    }

    assert_eq!(
        fs::read(tmp.path().join("out_m3/hello.txt")).expect("read m3"),
        b"Diriangen Archiver pure Rust\n"
    );
}

#[test]
fn atomic_create_rolls_back_on_cancel_preserving_existing_file() {
    let tmp = TempDir::new().expect("tempdir");
    let src_file = tmp.path().join("large.bin");
    fs::write(&src_file, vec![9u8; 512 * 1024]).expect("write large.bin");

    let existing_archive = tmp.path().join("existing.zip");
    fs::write(&existing_archive, b"ORIGINAL_CONTENT").expect("write existing");

    let token = CancellationToken::new();
    let token_cb = token.clone();
    let ctx = OperationContext::new()
        .with_cancel_token(token)
        .with_progress(Arc::new(move |_| {
            token_cb.cancel();
        }));

    let res = create_archive(
        &[src_file],
        &existing_archive,
        FormatId::Zip,
        &ArchiveOptions::default(),
        &ctx,
    );
    assert!(matches!(res, Err(DiriangenError::Cancelled)));
    assert_eq!(
        fs::read(&existing_archive).expect("read existing after cancel"),
        b"ORIGINAL_CONTENT"
    );

    let leftover_parts: Vec<_> = fs::read_dir(tmp.path())
        .expect("read tmp dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
        .collect();
    assert!(
        leftover_parts.is_empty(),
        "leftover .part files found: {leftover_parts:?}"
    );
}

#[test]
fn create_excludes_existing_output_inside_source_dir() {
    let tmp = TempDir::new().expect("tempdir");
    let src_dir = tmp.path().join("workspace");
    fs::create_dir_all(&src_dir).expect("create workspace dir");
    fs::write(src_dir.join("a.txt"), b"alpha").expect("write a.txt");

    let out_zip = src_dir.join("backup.zip");
    fs::write(&out_zip, b"old placeholder").expect("write old backup.zip");

    let ctx = OperationContext::new();
    create_archive(
        std::slice::from_ref(&src_dir),
        &out_zip,
        FormatId::Zip,
        &ArchiveOptions::default(),
        &ctx,
    )
    .expect("create archive inside source dir");

    let entries = list_archive(&out_zip).expect("list created zip");
    assert!(
        entries.iter().all(|e| !e.path.ends_with("backup.zip")),
        "backup.zip self-included: {entries:?}"
    );
    assert!(entries.iter().any(|e| e.path.ends_with("a.txt")));

    let out_dir = tmp.path().join("extracted");
    extract_archive(&out_zip, &out_dir, &ctx).expect("extract");
    assert_eq!(
        fs::read(out_dir.join("workspace/a.txt")).expect("read a.txt"),
        b"alpha"
    );
}

#[test]
fn tar_gz_mid_file_cancellation_speed_eta_and_windows_reserved_names() {
    let tmp = TempDir::new().expect("tempdir");
    let big_src = tmp.path().join("stream_512k.bin");
    fs::write(&big_src, vec![7u8; 512 * 1024]).expect("write 512k");

    let out_tgz = tmp.path().join("mid_cancel.tar.gz");
    let token = CancellationToken::new();
    let token_cb = token.clone();
    let saw_speed_and_eta = Arc::new(AtomicUsize::new(0));
    let flag_cb = Arc::clone(&saw_speed_and_eta);

    let ctx = OperationContext::new()
        .with_cancel_token(token)
        .with_progress(Arc::new(move |update| {
            if update.bytes_per_sec > 0 && update.eta_seconds.is_some() {
                flag_cb.fetch_add(1, Ordering::SeqCst);
            }
            if update.bytes_processed >= 128 * 1024 {
                token_cb.cancel();
            }
        }));

    let res = create_archive(
        &[big_src],
        &out_tgz,
        FormatId::TarGz,
        &ArchiveOptions::default(),
        &ctx,
    );
    assert!(
        matches!(res, Err(DiriangenError::Cancelled)),
        "expected mid-file Cancelled in tar.gz, got {res:?}"
    );
    assert!(saw_speed_and_eta.load(Ordering::SeqCst) > 0);
    assert!(!out_tgz.exists());

    for reserved in ["CON", "NUL.txt", "sub/COM1", "lpt9.log", "aux ", "file..."] {
        assert!(
            matches!(
                sanitize_relative_path(reserved),
                Err(DiriangenError::PathTraversal(_))
            ),
            "expected PathTraversal for Windows reserved name {reserved:?}"
        );
    }
}

#[test]
fn extract_policies_cover_all_overwrite_modes() {
    let tmp = TempDir::new().expect("tempdir");
    let src_dir = tmp.path().join("src");
    fs::create_dir_all(&src_dir).expect("mkdir");
    let src_file = src_dir.join("note.txt");
    fs::write(&src_file, b"ARCHIVE_NEW").expect("write");

    let archive = tmp.path().join("bundle.zip");
    let ctx = OperationContext::new();
    create_archive(
        std::slice::from_ref(&src_file),
        &archive,
        FormatId::Zip,
        &ArchiveOptions::default(),
        &ctx,
    )
    .expect("create zip");

    // 1. OverwriteAll
    let dest = tmp.path().join("out_overwrite");
    fs::create_dir_all(&dest).expect("mkdir");
    let target = dest.join("note.txt");
    fs::write(&target, b"OLD_LOCAL").expect("write old");
    let rep = extract_archive_with_options(
        &archive,
        &dest,
        &ExtractOptions {
            overwrite: OverwritePolicy::OverwriteAll,
            ..Default::default()
        },
        &ctx,
    )
    .expect("overwrite");
    assert_eq!(rep.extracted_files, 1);
    assert_eq!(fs::read(&target).expect("read"), b"ARCHIVE_NEW");

    // 2. SkipExisting
    fs::write(&target, b"KEEP_ME").expect("write keep");
    let rep = extract_archive_with_options(
        &archive,
        &dest,
        &ExtractOptions {
            overwrite: OverwritePolicy::SkipExisting,
            ..Default::default()
        },
        &ctx,
    )
    .expect("skip");
    assert_eq!(rep.skipped_conflicts, 1);
    assert_eq!(rep.extracted_files, 0);
    assert_eq!(fs::read(&target).expect("read"), b"KEEP_ME");

    // 3. RenameAuto
    let rep = extract_archive_with_options(
        &archive,
        &dest,
        &ExtractOptions {
            overwrite: OverwritePolicy::RenameAuto,
            ..Default::default()
        },
        &ctx,
    )
    .expect("rename");
    assert_eq!(rep.renamed_conflicts, 1);
    assert_eq!(fs::read(&target).expect("read orig"), b"KEEP_ME");
    assert_eq!(
        fs::read(dest.join("note (1).txt")).expect("read renamed"),
        b"ARCHIVE_NEW"
    );

    // 4. FailOnConflict
    let err = extract_archive_with_options(
        &archive,
        &dest,
        &ExtractOptions {
            overwrite: OverwritePolicy::FailOnConflict,
            ..Default::default()
        },
        &ctx,
    );
    assert!(matches!(err, Err(DiriangenError::ConflictExists(_))));

    // 5. UpdateNewer: make local file strictly newer (future +60s) -> skipped
    let future_time = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
    let f = fs::OpenOptions::new()
        .write(true)
        .open(&target)
        .expect("open");
    f.set_times(fs::FileTimes::new().set_modified(future_time))
        .expect("set future mtime");
    drop(f);

    let rep = extract_archive_with_options(
        &archive,
        &dest,
        &ExtractOptions {
            overwrite: OverwritePolicy::UpdateNewer,
            ..Default::default()
        },
        &ctx,
    )
    .expect("update newer skip");
    assert_eq!(rep.skipped_conflicts, 1);
    assert_eq!(fs::read(&target).expect("read"), b"KEEP_ME");

    // Make local file older (UNIX_EPOCH + 100s) -> overwritten
    let old_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(100);
    let f = fs::OpenOptions::new()
        .write(true)
        .open(&target)
        .expect("open");
    f.set_times(fs::FileTimes::new().set_modified(old_time))
        .expect("set old mtime");
    drop(f);

    let rep = extract_archive_with_options(
        &archive,
        &dest,
        &ExtractOptions {
            overwrite: OverwritePolicy::UpdateNewer,
            ..Default::default()
        },
        &ctx,
    )
    .expect("update newer overwrite");
    assert_eq!(rep.extracted_files, 1);
    assert_eq!(fs::read(&target).expect("read"), b"ARCHIVE_NEW");
}

#[test]
fn selective_filter_flatten_with_collisions_and_subdir_safety() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path().join("pkg");
    let sub_a = root.join("a");
    let sub_b = root.join("b");
    fs::create_dir_all(&sub_a).expect("mkdir a");
    fs::create_dir_all(&sub_b).expect("mkdir b");
    fs::write(sub_a.join("dup.txt"), b"from_a").expect("write a");
    fs::write(sub_b.join("dup.txt"), b"from_b").expect("write b");
    fs::write(sub_b.join("ignored.txt"), b"ignore").expect("write ignored");

    let archive = tmp.path().join("pkg.tar.gz");
    let ctx = OperationContext::new();
    create_archive(
        &[root],
        &archive,
        FormatId::TarGz,
        &ArchiveOptions::default(),
        &ctx,
    )
    .expect("create tar.gz");

    // Selective filter extracting only pkg/a
    let filter_dest = tmp.path().join("filtered");
    let rep = extract_archive_with_options(
        &archive,
        &filter_dest,
        &ExtractOptions {
            filter: Some(EntryFilter::new(vec!["pkg/a".to_string()])),
            ..Default::default()
        },
        &ctx,
    )
    .expect("selective extract");
    assert_eq!(rep.extracted_files, 1);
    assert!(filter_dest.join("pkg/a/dup.txt").exists());
    assert!(!filter_dest.join("pkg/b/dup.txt").exists());

    // Flatten with RenameAuto handles collisions cleanly
    let flat_dest = tmp.path().join("flat");
    let rep = extract_archive_with_options(
        &archive,
        &flat_dest,
        &ExtractOptions {
            overwrite: OverwritePolicy::RenameAuto,
            path_mode: PathMode::Flatten,
            ..Default::default()
        },
        &ctx,
    )
    .expect("flatten extract");
    assert_eq!(rep.extracted_files, 3);
    assert_eq!(rep.renamed_conflicts, 1);
    assert!(flat_dest.join("dup.txt").exists());
    assert!(flat_dest.join("dup (1).txt").exists());
    assert!(flat_dest.join("ignored.txt").exists());

    // SubdirFromArchive extracts under `<stem>/` and strips compound `.tar.gz`
    let subdir_root = tmp.path().join("subdir_root");
    extract_archive_with_options(
        &archive,
        &subdir_root,
        &ExtractOptions {
            path_mode: PathMode::SubdirFromArchive,
            ..Default::default()
        },
        &ctx,
    )
    .expect("subdir extract");
    assert!(subdir_root.join("pkg/pkg/a/dup.txt").exists());

    // Symlink escape guard on SubdirFromArchive root
    #[cfg(unix)]
    {
        let escape_target = tmp.path().join("outside");
        fs::create_dir_all(&escape_target).expect("mkdir outside");
        let symlink_root = tmp.path().join("sym_root");
        fs::create_dir_all(&symlink_root).expect("mkdir sym_root");
        std::os::unix::fs::symlink(&escape_target, symlink_root.join("pkg")).expect("symlink");
        let err = extract_archive_with_options(
            &archive,
            &symlink_root,
            &ExtractOptions {
                path_mode: PathMode::SubdirFromArchive,
                ..Default::default()
            },
            &ctx,
        );
        assert!(matches!(err, Err(DiriangenError::SymlinkEscape(_))));
    }
}

#[test]
fn sanitizes_posix_special_permission_bits() {
    assert_eq!(sanitize_posix_mode(0o4755), 0o0755);
    assert_eq!(sanitize_posix_mode(0o2750), 0o0750);
    assert_eq!(sanitize_posix_mode(0o1777), 0o0777);
    assert_eq!(sanitize_posix_mode(0o100_755), 0o0755);
    assert_eq!(sanitize_posix_mode(0o0000), 0o0600);
    assert_eq!(sanitize_posix_mode(0o0444), 0o0644);
}

#[test]
fn keep_broken_files_cleanup_on_corrupt_stream() {
    let tmp = TempDir::new().expect("tempdir");
    let src_file = tmp.path().join("payload.bin");
    let payload: Vec<u8> = (0u8..=250).cycle().take(128 * 1024).collect();
    fs::write(&src_file, &payload).expect("write payload");

    let gz_path = tmp.path().join("payload.bin.gz");
    let ctx = OperationContext::new();
    create_archive(
        &[src_file],
        &gz_path,
        FormatId::Gz,
        &ArchiveOptions::default(),
        &ctx,
    )
    .expect("create gz");

    // Truncate in the middle so header + partial stream decode before EOF/corrupt error
    let mut bytes = fs::read(&gz_path).expect("read gz");
    let half = bytes.len() / 2;
    bytes.truncate(half.max(32));
    fs::write(&gz_path, &bytes).expect("write truncated gz");

    let clean_dest = tmp.path().join("clean_dest");
    let err = extract_archive_with_options(
        &gz_path,
        &clean_dest,
        &ExtractOptions {
            keep_broken_files: false,
            ..Default::default()
        },
        &ctx,
    );
    assert!(err.is_err(), "truncated gz should fail");
    assert!(
        !clean_dest.join("payload.bin").exists(),
        "partial broken file must be removed when keep_broken_files = false"
    );

    let keep_dest = tmp.path().join("keep_dest");
    let err = extract_archive_with_options(
        &gz_path,
        &keep_dest,
        &ExtractOptions {
            keep_broken_files: true,
            ..Default::default()
        },
        &ctx,
    );
    assert!(err.is_err(), "truncated gz should fail");
    assert!(
        keep_dest.join("payload.bin").exists(),
        "partial broken file must remain when keep_broken_files = true"
    );
}

#[test]
fn preserve_mtime_round_trip() {
    let tmp = TempDir::new().expect("tempdir");
    let src_file = tmp.path().join("dated.txt");
    fs::write(&src_file, b"timestamped content").expect("write");

    let target_mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    let f = fs::OpenOptions::new()
        .write(true)
        .open(&src_file)
        .expect("open");
    f.set_times(fs::FileTimes::new().set_modified(target_mtime))
        .expect("set mtime");
    drop(f);

    let ctx = OperationContext::new();
    for fmt in [FormatId::Tar, FormatId::Zip] {
        let archive = tmp.path().join(format!("dated.{}", fmt.extension()));
        create_archive(
            std::slice::from_ref(&src_file),
            &archive,
            fmt,
            &ArchiveOptions::default(),
            &ctx,
        )
        .expect("create archive");

        let out_dir = tmp.path().join(format!("out_{}", fmt.extension()));
        extract_archive_with_options(
            &archive,
            &out_dir,
            &ExtractOptions {
                preserve_mtime: true,
                ..Default::default()
            },
            &ctx,
        )
        .expect("extract with mtime");

        let extracted_mtime = fs::metadata(out_dir.join("dated.txt"))
            .expect("metadata")
            .modified()
            .expect("modified");
        let diff = extracted_mtime
            .duration_since(target_mtime)
            .or_else(|_| target_mtime.duration_since(extracted_mtime))
            .expect("duration diff");
        assert!(
            diff <= std::time::Duration::from_secs(2),
            "expected preserved mtime within 2s for {fmt:?}, diff={diff:?}"
        );
    }
}

#[test]
fn test_zip_continue_on_error_pinpoints_single_bitflip_entry() {
    let tmp = TempDir::new().expect("tempdir");
    let f1 = tmp.path().join("alpha.txt");
    let f2 = tmp.path().join("broken.txt");
    let f3 = tmp.path().join("gamma.txt");
    fs::write(&f1, b"ALPHA_VALID_ENTRY_CONTENT").expect("write f1");
    let marker = b"BBBB_TARGET_DATA_BBBB";
    fs::write(&f2, marker).expect("write f2");
    fs::write(&f3, b"GAMMA_VALID_ENTRY_CONTENT").expect("write f3");

    let zip_path = tmp.path().join("three.zip");
    let ctx = OperationContext::new();
    create_archive(
        &[f1, f2, f3],
        &zip_path,
        FormatId::Zip,
        &ArchiveOptions {
            compression_level: 0,
            comment: None,
            ..ArchiveOptions::default()
        },
        &ctx,
    )
    .expect("create store zip");

    // Flip a byte inside broken.txt payload (note: Store level 0 writes raw bytes, or if deflated,
    // search compressed entry; ZipBackend uses Deflated even at level 0, so locate via ZipArchive offset).
    let mut raw = fs::read(&zip_path).expect("read zip");
    {
        let file = File::open(&zip_path).expect("open zip");
        let mut archive = zip::ZipArchive::new(file).expect("parse zip");
        let broken_entry = archive.by_index_raw(1).expect("broken raw");
        assert_eq!(broken_entry.name().expect("entry name"), "broken.txt");
        let data_start = broken_entry.data_start().expect("data start") as usize;
        let data_len = broken_entry.compressed_size() as usize;
        assert!(data_len > 0);
        let flip_idx = data_start + (data_len / 2);
        raw[flip_idx] ^= 0xFF;
    }
    fs::write(&zip_path, &raw).expect("write corrupted zip");

    // Strict mode aborts on error
    assert!(test_archive(&zip_path, &ctx).is_err());

    // Continue-on-error mode audits all 3 entries and reports only `broken.txt`
    let audit = test_archive_detailed(
        &zip_path,
        &TestOptions {
            continue_on_error: true,
            compute_digests: true,
            password: None,
        },
        &ctx,
    )
    .expect("detailed audit");

    assert!(!audit.is_ok());
    assert_eq!(audit.format, Some(FormatId::Zip));
    assert_eq!(audit.entries_tested, 3);
    assert_eq!(audit.issues.len(), 1);
    assert_eq!(audit.issues[0].entry_path, "broken.txt");
    assert_eq!(audit.issues[0].kind, TestIssueKind::CorruptData);
    assert!(audit.digests.is_some());
}

#[test]
fn test_archives_batch_mixed_valid_and_corrupt_with_digests() {
    let tmp = TempDir::new().expect("tempdir");
    let src = tmp.path().join("hello.txt");
    fs::write(&src, b"batch test payload").expect("write");

    let valid_tgz = tmp.path().join("valid.tar.gz");
    let ctx = OperationContext::new();
    create_archive(
        &[src],
        &valid_tgz,
        FormatId::TarGz,
        &ArchiveOptions::default(),
        &ctx,
    )
    .expect("create tar.gz");

    let corrupt_zip = tmp.path().join("bad.zip");
    fs::write(&corrupt_zip, b"PK\x03\x04corrupt_header_garbage").expect("write bad zip");

    let batch = test_archives(
        &[valid_tgz.clone(), corrupt_zip.clone()],
        &TestOptions {
            continue_on_error: true,
            compute_digests: true,
            password: None,
        },
        &ctx,
    )
    .expect("batch test");

    assert_eq!(batch.results.len(), 2);
    assert_eq!(batch.ok_count(), 1);
    assert_eq!(batch.failed_count(), 1);
    assert!(!batch.all_ok());
    assert!(batch.results[0].is_ok());
    assert!(!batch.results[1].is_ok());
    assert!(batch.format_plain_log().contains("1 OK, 1 FAILED"));

    // Verify pure-Rust streaming digests against standard NIST/RFC vectors for "abc"
    let abc_file = tmp.path().join("abc.txt");
    fs::write(&abc_file, b"abc").expect("write abc");
    let digests = compute_file_digests(&abc_file, &ctx).expect("digests");
    assert_eq!(digests.crc32, 0x3524_41c2);
    assert_eq!(
        digests.sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        digests.blake2b,
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
    );
}

#[test]
fn virtual_tree_and_entry_preview_across_formats() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path().join("bundle");
    let sub = root.join("docs/nested");
    fs::create_dir_all(&sub).expect("mkdir");

    let text_file = sub.join("readme.txt");
    let long_payload: Vec<u8> = b"0123456789ABCDEF"
        .iter()
        .copied()
        .cycle()
        .take(4096)
        .collect();
    fs::write(&text_file, &long_payload).expect("write readme");
    let bin_file = root.join("data.bin");
    fs::write(&bin_file, [0x00u8, 0xFF, 0x10, 0x20]).expect("write bin");

    let ctx = OperationContext::new();

    for fmt in [FormatId::Zip, FormatId::Tar, FormatId::TarGz] {
        let archive = tmp.path().join(format!("bundle.{}", fmt.extension()));
        create_archive(
            std::slice::from_ref(&root),
            &archive,
            fmt,
            &ArchiveOptions::default(),
            &ctx,
        )
        .expect("create archive");

        let (detected, tree) = open_archive_tree(&archive).expect("open tree");
        assert_eq!(detected, fmt);
        assert_eq!(tree.total_files(), 2);

        let top = tree.list_dir("");
        assert_eq!(top.len(), 1);
        assert!(top[0].is_dir);
        assert_eq!(top[0].name, "bundle");

        let nested = tree.list_dir("bundle/docs/nested");
        assert_eq!(nested.len(), 1);
        assert_eq!(nested[0].name, "readme.txt");
        assert_eq!(
            VirtualArchiveTree::parent_dir("bundle/docs/nested").as_deref(),
            Some("bundle/docs")
        );

        let full =
            read_entry_preview(&archive, "bundle/data.bin", 1024, &ctx).expect("read full preview");
        assert!(!full.truncated);
        assert_eq!(full.bytes, vec![0x00u8, 0xFF, 0x10, 0x20]);

        let capped = read_entry_preview(&archive, "bundle/docs/nested/readme.txt", 128, &ctx)
            .expect("read capped preview");
        assert!(capped.truncated);
        assert_eq!(capped.bytes.len(), 128);
        assert_eq!(capped.bytes, &long_payload[..128]);

        let missing = read_entry_preview(&archive, "bundle/does_not_exist.txt", 64, &ctx);
        assert!(matches!(missing, Err(DiriangenError::NotFound(_))));
    }

    // Single-file compressed formats (GZ / XZ)
    for fmt in [FormatId::Gz, FormatId::Xz] {
        let archive = tmp.path().join(format!("single.txt.{}", fmt.extension()));
        create_archive(
            std::slice::from_ref(&text_file),
            &archive,
            fmt,
            &ArchiveOptions::default(),
            &ctx,
        )
        .expect("create single archive");

        let (detected, tree) = open_archive_tree(&archive).expect("open single tree");
        assert_eq!(detected, fmt);
        let root_entries = tree.list_dir("");
        assert_eq!(root_entries.len(), 1);
        let inner_path = &root_entries[0].full_path;

        let preview = read_entry_preview(&archive, inner_path, 64, &ctx).expect("single preview");
        assert!(preview.truncated);
        assert_eq!(preview.bytes, &long_payload[..64]);
    }

    // Disk file preview
    let disk_preview = read_file_preview(&text_file, 32, &ctx).expect("disk preview");
    assert!(disk_preview.truncated);
    assert_eq!(disk_preview.bytes, &long_payload[..32]);
    assert_eq!(disk_preview.total_size, Some(long_payload.len() as u64));
}

#[test]
fn delete_archive_entries_round_trip_and_atomic_cancel() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path().join("pack");
    fs::create_dir_all(root.join("sub")).expect("mkdir sub");
    fs::write(root.join("keep.txt"), b"keep-data").expect("write keep");
    fs::write(root.join("drop.txt"), b"drop-data").expect("write drop");
    fs::write(root.join("sub/inside.txt"), b"sub-data").expect("write inside");

    let ctx = OperationContext::new();

    for fmt in [
        FormatId::Zip,
        FormatId::Tar,
        FormatId::TarGz,
        FormatId::TarXz,
    ] {
        let archive = tmp.path().join(format!("edit.{}", fmt.extension()));
        create_archive(
            std::slice::from_ref(&root),
            &archive,
            fmt,
            &ArchiveOptions::default(),
            &ctx,
        )
        .expect("create archive");

        let removed = delete_archive_entries(
            &archive,
            &["pack/drop.txt".to_string(), "pack/sub".to_string()],
            &ctx,
        )
        .expect("delete entries");
        assert!(
            removed >= 2,
            "expected at least 2 removed entries for {fmt:?}"
        );

        let remaining = list_archive(&archive).expect("list after delete");
        assert!(remaining.iter().any(|e| e.path.ends_with("keep.txt")));
        assert!(!remaining.iter().any(|e| e.path.contains("drop.txt")));
        assert!(!remaining.iter().any(|e| e.path.contains("inside.txt")));

        let out_dir = tmp.path().join(format!("out_{}", fmt.extension()));
        extract_archive(&archive, &out_dir, &ctx).expect("extract remaining");
        assert_eq!(
            fs::read(out_dir.join("pack/keep.txt")).expect("read keep"),
            b"keep-data"
        );
        assert!(!out_dir.join("pack/drop.txt").exists());
        assert!(!out_dir.join("pack/sub").exists());
    }

    // Cancellation mid-delete must preserve the original archive and leave no `.part` file
    let zip_archive = tmp.path().join("cancel.zip");
    create_archive(
        std::slice::from_ref(&root),
        &zip_archive,
        FormatId::Zip,
        &ArchiveOptions::default(),
        &ctx,
    )
    .expect("create cancel zip");
    let before_bytes = fs::read(&zip_archive).expect("read before");

    let cancel_token = CancellationToken::new();
    cancel_token.cancel();
    let cancel_ctx = OperationContext::new().with_cancel_token(cancel_token);
    let cancel_res =
        delete_archive_entries(&zip_archive, &["pack/drop.txt".to_string()], &cancel_ctx);
    assert!(matches!(cancel_res, Err(DiriangenError::Cancelled)));
    assert_eq!(fs::read(&zip_archive).expect("read after"), before_bytes);

    let leftover_parts = fs::read_dir(tmp.path())
        .expect("read dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
        .count();
    assert_eq!(leftover_parts, 0, "no .part temp files may remain");
}
