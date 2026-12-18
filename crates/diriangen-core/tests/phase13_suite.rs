use std::fs::{self, File};
use std::io::Cursor;
use std::path::{Path, PathBuf};

use diriangen_core::{
    ArchiveOptions, CancellationToken, DiriangenError, EntryFilter, ExtractOptions, FormatId,
    OperationContext, OverwritePolicy, PathMode, SecretString, SevenZCodec, TestOptions,
    create_archive, delete_archive_entries, extract_archive, extract_archive_with_options,
    is_archive_locked, list_archive, list_archive_with_password, open_archive_tree_with_password,
    read_entry_preview, recovery_path, repair_archive, resolve_volume_set, test_archive,
    test_archive_detailed,
};
use tempfile::TempDir;

fn create_sample(root: &Path) {
    let sub = root.join("bundle").join("nested");
    fs::create_dir_all(&sub).expect("mkdir");
    fs::write(root.join("bundle/hello.txt"), b"Diriangen 7z payload\n").expect("write hello");
    let bin: Vec<u8> = (0u8..=255).cycle().take(64 * 1024).collect();
    fs::write(sub.join("data.bin"), bin).expect("write data");
    fs::write(root.join("bundle/second.txt"), b"second entry content\n").expect("write second");
}

fn password(value: &str) -> Option<SecretString> {
    Some(SecretString::from(value))
}

#[test]
fn sevenz_codecs_solid_dictionary_and_encryption_round_trip() {
    let tmp = TempDir::new().expect("tempdir");
    create_sample(tmp.path());
    let src = tmp.path().join("bundle");
    let ctx = OperationContext::new();

    for &codec in SevenZCodec::ALL {
        let archive = tmp.path().join(format!("codec_{}.7z", codec.as_id()));
        let opts = ArchiveOptions {
            sevenz_codec: codec,
            dictionary_size_kb: Some(64),
            compression_level: 6,
            ..ArchiveOptions::default()
        };
        create_archive(
            std::slice::from_ref(&src),
            &archive,
            FormatId::SevenZ,
            &opts,
            &ctx,
        )
        .unwrap_or_else(|err| panic!("create 7z {codec:?} failed: {err}"));
        assert_eq!(FormatId::detect(&archive), Some(FormatId::SevenZ));
        let entries = list_archive(&archive).expect("list 7z");
        assert!(entries.iter().any(|e| e.path.ends_with("hello.txt")));
        assert!(entries.iter().any(|e| e.path.ends_with("data.bin")));
        test_archive(&archive, &ctx).expect("test 7z");
        let out_dir = tmp.path().join(format!("out_{}", codec.as_id()));
        extract_archive(&archive, &out_dir, &ctx).expect("extract 7z");
        assert_eq!(
            fs::read(out_dir.join("bundle/hello.txt")).expect("read hello"),
            b"Diriangen 7z payload\n"
        );
        let preview =
            read_entry_preview(&archive, "bundle/hello.txt", 9, &ctx).expect("7z preview");
        assert!(preview.truncated);
        assert_eq!(preview.bytes, b"Diriangen");
    }

    // Solid archive creation and extraction.
    let solid = tmp.path().join("solid.7z");
    let solid_opts = ArchiveOptions {
        solid: true,
        sevenz_codec: SevenZCodec::Lzma2,
        dictionary_size_kb: Some(1024),
        ..ArchiveOptions::default()
    };
    create_archive(
        std::slice::from_ref(&src),
        &solid,
        FormatId::SevenZ,
        &solid_opts,
        &ctx,
    )
    .expect("create solid 7z");
    let parsed = sevenz_rust2::Archive::open(&solid).expect("parse 7z");
    assert!(parsed.is_solid, "expected solid 7z archive");
    let solid_out = tmp.path().join("solid_out");
    extract_archive(&solid, &solid_out, &ctx).expect("extract solid");
    assert_eq!(
        fs::read(solid_out.join("bundle/second.txt")).expect("read second"),
        b"second entry content\n"
    );

    // Encryption with encrypted headers: names hidden until corrected password is supplied.
    let encrypted = tmp.path().join("encrypted.7z");
    let enc_opts = ArchiveOptions {
        password: password("correct horse battery staple"),
        encrypt_filenames: true,
        solid: true,
        ..ArchiveOptions::default()
    };
    create_archive(
        std::slice::from_ref(&src),
        &encrypted,
        FormatId::SevenZ,
        &enc_opts,
        &ctx,
    )
    .expect("create encrypted 7z");
    assert!(matches!(
        list_archive(&encrypted),
        Err(DiriangenError::PasswordRequired(_))
    ));
    assert!(matches!(
        list_archive_with_password(&encrypted, password("wrong").as_ref()),
        Err(DiriangenError::InvalidPassword(_))
    ));
    let entries = list_archive_with_password(
        &encrypted,
        password("correct horse battery staple").as_ref(),
    )
    .expect("list encrypted with password");
    assert!(entries.iter().any(|e| e.path.ends_with("hello.txt")));
    assert!(matches!(
        test_archive_detailed(
            &encrypted,
            &TestOptions {
                continue_on_error: false,
                compute_digests: false,
                password: None,
            },
            &ctx,
        ),
        Err(DiriangenError::PasswordRequired(_)) | Err(DiriangenError::InvalidPassword(_))
    ));
    let wrong_opts = ExtractOptions {
        password: password("wrong"),
        ..ExtractOptions::default()
    };
    assert!(matches!(
        extract_archive_with_options(&encrypted, &tmp.path().join("enc_bad"), &wrong_opts, &ctx),
        Err(DiriangenError::InvalidPassword(_))
    ));
    let good_opts = ExtractOptions {
        password: password("correct horse battery staple"),
        ..ExtractOptions::default()
    };
    let enc_out = tmp.path().join("enc_out");
    extract_archive_with_options(&encrypted, &enc_out, &good_opts, &ctx)
        .expect("extract encrypted 7z");
    assert_eq!(
        fs::read(enc_out.join("bundle/hello.txt")).expect("read encrypted hello"),
        b"Diriangen 7z payload\n"
    );
    let (fmt, tree) = open_archive_tree_with_password(
        &encrypted,
        password("correct horse battery staple").as_ref(),
    )
    .expect("open encrypted tree");
    assert_eq!(fmt, FormatId::SevenZ);
    assert_eq!(tree.total_files(), 3);

    // Encryption without header encryption: listing works, data extraction still needs password.
    let data_only = tmp.path().join("data_only.7z");
    let data_only_opts = ArchiveOptions {
        password: password("only-data-secret"),
        encrypt_filenames: false,
        ..ArchiveOptions::default()
    };
    create_archive(
        std::slice::from_ref(&src),
        &data_only,
        FormatId::SevenZ,
        &data_only_opts,
        &ctx,
    )
    .expect("create data-only encrypted 7z");
    assert!(list_archive(&data_only).is_ok());
    assert!(matches!(
        test_archive(&data_only, &ctx),
        Err(DiriangenError::InvalidPassword(_)) | Err(DiriangenError::PasswordRequired(_))
    ));
    let good_data_opts = ExtractOptions {
        password: password("only-data-secret"),
        ..ExtractOptions::default()
    };
    extract_archive_with_options(
        &data_only,
        &tmp.path().join("data_out"),
        &good_data_opts,
        &ctx,
    )
    .expect("extract data-only encrypted");
}

#[test]
fn sevenz_selective_extraction_and_malicious_path_guard() {
    let tmp = TempDir::new().expect("tempdir");
    create_sample(tmp.path());
    let src = tmp.path().join("bundle");
    let ctx = OperationContext::new();
    let archive = tmp.path().join("select.7z");
    create_archive(
        std::slice::from_ref(&src),
        &archive,
        FormatId::SevenZ,
        &ArchiveOptions::default(),
        &ctx,
    )
    .expect("create");

    let filtered = tmp.path().join("filtered");
    let report = extract_archive_with_options(
        &archive,
        &filtered,
        &ExtractOptions {
            filter: Some(EntryFilter::new(vec!["bundle/hello.txt".to_string()])),
            ..ExtractOptions::default()
        },
        &ctx,
    )
    .expect("selective 7z");
    assert_eq!(report.extracted_files, 1);
    assert!(filtered.join("bundle/hello.txt").exists());
    assert!(!filtered.join("bundle/second.txt").exists());
    assert!(!filtered.join("bundle/nested/data.bin").exists());

    // Craft a 7z archive with a traversal entry using the raw writer.
    let evil_path = tmp.path().join("evil.7z");
    {
        let file = File::create(&evil_path).expect("create evil");
        let mut writer = sevenz_rust2::ArchiveWriter::new(file).expect("writer");
        let entry = sevenz_rust2::ArchiveEntry::new_file("../escaped.txt");
        writer
            .push_archive_entry(entry, Some(Cursor::new(b"pwned".to_vec())))
            .expect("push evil");
        writer.finish().expect("finish evil");
    }
    let dest = tmp.path().join("evil_out");
    assert!(matches!(
        extract_archive(&evil_path, &dest, &ctx),
        Err(DiriangenError::PathTraversal(_))
    ));
    assert!(!tmp.path().join("escaped.txt").exists());
    assert!(matches!(
        test_archive(&evil_path, &ctx),
        Err(DiriangenError::PathTraversal(_))
    ));
}

fn split_into_numeric_volumes(source: &Path, target_base: &Path, chunk: usize) -> Vec<PathBuf> {
    let bytes = fs::read(source).expect("read source");
    let mut volumes = Vec::new();
    let chunks: Vec<&[u8]> = bytes.chunks(chunk).collect();
    for (idx, part) in chunks.iter().enumerate() {
        let name = format!(
            "{}.{:03}",
            target_base.file_name().unwrap().to_string_lossy(),
            idx + 1
        );
        let path = target_base.parent().unwrap().join(name);
        fs::write(&path, part).expect("write volume");
        volumes.push(path);
    }
    volumes
}

#[test]
fn multivolume_reassembly_round_trip_for_all_formats() {
    let tmp = TempDir::new().expect("tempdir");
    create_sample(tmp.path());
    let src_dir = tmp.path().join("bundle");
    let single_src = tmp.path().join("bundle/hello.txt");
    let ctx = OperationContext::new();

    let multi_formats = [
        FormatId::Zip,
        FormatId::Tar,
        FormatId::TarGz,
        FormatId::TarXz,
        FormatId::TarZst,
        FormatId::TarBz2,
        FormatId::SevenZ,
    ];
    for &fmt in &multi_formats {
        let archive = tmp.path().join(format!("base.{}", fmt.extension()));
        match fmt {
            FormatId::TarZst | FormatId::TarBz2 => {
                let fixture = if fmt == FormatId::TarZst {
                    "KLUv/WQAJwUDACIFERGQfUDsIIKJqqrZ0Kxs8yhCCg4CkzlSDXHMMhjC7no1TObmghYq/3e78M3+wVMqhLy/o/P/fg56xxsLGiN7g9mMN2wBCSBQt+fWxTg2hOvmqQNMXnCJwKAB5tFlB7IQleg="
                } else {
                    "QlpoOTFBWSZTWeAi9wkAAHRdgMqQQAH9gAQA4+ffQAgIIAB1EU8RAyBpiBk0yAkppTZT0jGo9Rk0xNB6m8iFUIOAgRPefE6cpRQIcGLO67enzgKDhDyqAmpEFqYVeTvjCLotkMzkzd04WxV4D506FaKJ9QdhRmrSLH7u+4rJnGSSD+LuSKcKEhwEXuEg"
                };
                let bytes = base64_decode(fixture);
                fs::write(&archive, bytes).expect("write fixture");
            }
            _ => {
                create_archive(
                    std::slice::from_ref(&src_dir),
                    &archive,
                    fmt,
                    &ArchiveOptions::default(),
                    &ctx,
                )
                .unwrap_or_else(|e| panic!("create {fmt:?}: {e}"));
            }
        }
        let vol_base = tmp
            .path()
            .join(format!("split_{}.{}", fmt.extension(), fmt.extension()));
        let chunk = ((fs::metadata(&archive).expect("meta").len() as usize) / 3).clamp(16, 777);
        let volumes = split_into_numeric_volumes(&archive, &vol_base, chunk);
        assert!(volumes.len() >= 2, "expected multiple volumes for {fmt:?}");
        fs::remove_file(&archive).expect("remove original");
        let selected = &volumes[1];
        assert_eq!(FormatId::detect(selected), Some(fmt), "detect {fmt:?}");
        let entries = list_archive(selected).unwrap_or_else(|e| panic!("list {fmt:?}: {e}"));
        assert!(!entries.is_empty(), "entries for {fmt:?}");
        test_archive(selected, &ctx).unwrap_or_else(|e| panic!("test {fmt:?}: {e}"));
        let out = tmp.path().join(format!("mv_out_{}", fmt.extension()));
        extract_archive(selected, &out, &ctx).unwrap_or_else(|e| panic!("extract {fmt:?}: {e}"));
        if fmt != FormatId::TarZst && fmt != FormatId::TarBz2 {
            assert_eq!(
                fs::read(out.join("bundle/hello.txt")).expect("read hello"),
                b"Diriangen 7z payload\n"
            );
        } else {
            assert!(out.join("fixture/hello.txt").exists());
        }
    }

    let single_formats = [FormatId::Gz, FormatId::Xz, FormatId::Zst, FormatId::Bz2];
    for &fmt in &single_formats {
        let archive = tmp.path().join(format!("single.txt.{}", fmt.extension()));
        match fmt {
            FormatId::Gz | FormatId::Xz => {
                create_archive(
                    std::slice::from_ref(&single_src),
                    &archive,
                    fmt,
                    &ArchiveOptions::default(),
                    &ctx,
                )
                .unwrap_or_else(|e| panic!("create single {fmt:?}: {e}"));
            }
            FormatId::Zst => {
                fs::write(
                    &archive,
                    base64_decode("KLUv/WR8AH0BAGQCRGlyaWFuZ2VuIHNpbmdsZS1maWxlIGZpeHR1cmUgcGF5bG9hZAoBAJ5KqnoCyWnsFw=="),
                )
                .expect("write zst fixture");
            }
            FormatId::Bz2 => {
                fs::write(
                    &archive,
                    base64_decode("QlpoOTFBWSZTWUXXLP0AAB3VgAAQQAIEACel3mAgAGApVCAeUyGhTCaaA0xOqdiYTRNkymE9p6T2m6aJumUymCdU3ThOE1TCeE5ThMp0TKYT8myapynKbJ2T+LuSKcKEgi65Z+g="),
                )
                .expect("write bz2 fixture");
            }
            _ => unreachable!(),
        }
        let vol_base = tmp.path().join(format!(
            "split_single_{}.{}",
            fmt.extension(),
            fmt.extension()
        ));
        let volumes = split_into_numeric_volumes(&archive, &vol_base, 17);
        assert!(
            volumes.len() >= 2,
            "expected multiple volumes for single {fmt:?}"
        );
        fs::remove_file(&archive).expect("remove single original");
        let selected = &volumes[1];
        assert_eq!(
            FormatId::detect(selected),
            Some(fmt),
            "detect single {fmt:?}"
        );
        let entries = list_archive(selected).unwrap_or_else(|e| panic!("list single {fmt:?}: {e}"));
        assert_eq!(entries.len(), 1);
        test_archive(selected, &ctx).unwrap_or_else(|e| panic!("test single {fmt:?}: {e}"));
        let inner = &entries[0].path;
        let preview = read_entry_preview(selected, inner, 16, &ctx)
            .unwrap_or_else(|e| panic!("preview single {fmt:?}: {e}"));
        assert_eq!(preview.bytes.len(), 16);
        let out = tmp
            .path()
            .join(format!("mv_out_single_{}", fmt.extension()));
        extract_archive(selected, &out, &ctx)
            .unwrap_or_else(|e| panic!("extract single {fmt:?}: {e}"));
        if fmt == FormatId::Gz || fmt == FormatId::Xz {
            assert_eq!(
                fs::read(out.join(inner)).expect("read single extracted"),
                b"Diriangen 7z payload\n"
            );
        }
    }

    // Split ZIP `.z01/.z02/.zip` ordering.
    let zip_archive = tmp.path().join("zip_split.zip");
    create_archive(
        std::slice::from_ref(&src_dir),
        &zip_archive,
        FormatId::Zip,
        &ArchiveOptions::default(),
        &ctx,
    )
    .expect("create zip split");
    let zip_bytes = fs::read(&zip_archive).expect("read zip");
    let part_len = zip_bytes.len() / 3;
    let z01 = tmp.path().join("pack.z01");
    let z02 = tmp.path().join("pack.z02");
    let main_zip = tmp.path().join("pack.zip");
    fs::write(&z01, &zip_bytes[..part_len]).expect("z01");
    fs::write(&z02, &zip_bytes[part_len..2 * part_len]).expect("z02");
    fs::write(&main_zip, &zip_bytes[2 * part_len..]).expect("zip");
    let set = resolve_volume_set(&main_zip);
    assert_eq!(set.volumes, vec![z01, z02, main_zip.clone()]);
    let entries = list_archive(&main_zip).expect("list split zip");
    assert!(entries.iter().any(|e| e.path.ends_with("hello.txt")));
    let out_zip = tmp.path().join("zip_split_out");
    extract_archive(&main_zip, &out_zip, &ctx).expect("extract split zip");
    assert!(out_zip.join("bundle/hello.txt").exists());
}

fn base64_decode(input: &str) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for b in bytes {
        if b == b'=' {
            break;
        }
        let Some(idx) = TABLE.iter().position(|c| *c == b) else {
            continue;
        };
        buffer = (buffer << 6) | idx as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    out
}

#[test]
fn split_volume_writing_round_trip_and_cancel_rollback() {
    let tmp = TempDir::new().expect("tempdir");
    let src_file = tmp.path().join("payload.bin");
    let mut state = 0xA5A5_1234_9876_4321u64;
    let payload: Vec<u8> = (0..8192)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xFF) as u8
        })
        .collect();
    fs::write(&src_file, &payload).expect("write payload");
    let ctx = OperationContext::new();

    for fmt in [
        FormatId::Zip,
        FormatId::Tar,
        FormatId::TarGz,
        FormatId::SevenZ,
    ] {
        let output = tmp.path().join(format!("vol.{}", fmt.extension()));
        let opts = ArchiveOptions {
            split_volume_size: Some(700),
            ..ArchiveOptions::default()
        };
        create_archive(std::slice::from_ref(&src_file), &output, fmt, &opts, &ctx)
            .unwrap_or_else(|e| panic!("split create {fmt:?}: {e}"));
        assert!(!output.exists(), "base output must not exist for {fmt:?}");
        let file_name = output.file_name().unwrap().to_string_lossy().into_owned();
        let first = output.parent().unwrap().join(format!("{file_name}.001"));
        let second = output.parent().unwrap().join(format!("{file_name}.002"));
        assert!(first.exists(), "first volume missing for {fmt:?}");
        assert!(second.exists(), "second volume missing for {fmt:?}");
        assert!(fs::metadata(&first).unwrap().len() <= 700);
        assert_eq!(FormatId::detect(&second), Some(fmt));
        test_archive(&second, &ctx).unwrap_or_else(|e| panic!("test split {fmt:?}: {e}"));
        let out_dir = tmp.path().join(format!("split_out_{}", fmt.extension()));
        extract_archive(&second, &out_dir, &ctx)
            .unwrap_or_else(|e| panic!("extract split {fmt:?}: {e}"));
        let extracted = out_dir.join("payload.bin");
        assert_eq!(fs::read(&extracted).expect("read extracted"), payload);
    }

    // Cancellation during creation leaves no volumes and no `.part` leftovers.
    let cancel_out = tmp.path().join("cancel.zip");
    let token = CancellationToken::new();
    token.cancel();
    let cancel_ctx = OperationContext::new().with_cancel_token(token);
    let res = create_archive(
        std::slice::from_ref(&src_file),
        &cancel_out,
        FormatId::Zip,
        &ArchiveOptions {
            split_volume_size: Some(700),
            ..ArchiveOptions::default()
        },
        &cancel_ctx,
    );
    assert!(matches!(res, Err(DiriangenError::Cancelled)));
    let leftovers: Vec<String> = fs::read_dir(tmp.path())
        .expect("read dir")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("cancel.zip") || n.contains(".part"))
        .collect();
    assert!(leftovers.is_empty(), "unexpected leftovers: {leftovers:?}");
}

#[test]
fn recovery_record_repair_integration_and_lock_protection() {
    let tmp = TempDir::new().expect("tempdir");
    let src_dir = tmp.path().join("payload_dir");
    fs::create_dir_all(&src_dir).expect("mkdir");
    let big: Vec<u8> = (0u8..=255).cycle().take(900 * 1024).collect();
    fs::write(src_dir.join("big.bin"), &big).expect("write big");
    fs::write(src_dir.join("note.txt"), b"recovery test\n").expect("write note");
    let ctx = OperationContext::new();

    let archive = tmp.path().join("protected.zip");
    let opts = ArchiveOptions {
        compression_level: 0,
        recovery_record_percent: Some(10),
        lock_archive: true,
        ..ArchiveOptions::default()
    };
    create_archive(
        std::slice::from_ref(&src_dir),
        &archive,
        FormatId::Zip,
        &opts,
        &ctx,
    )
    .expect("create protected zip");
    assert!(recovery_path(&archive).is_file());
    assert!(is_archive_locked(&archive));

    // Locked archives cannot be modified or overwritten.
    assert!(matches!(
        delete_archive_entries(&archive, &["payload_dir/note.txt".to_string()], &ctx),
        Err(DiriangenError::LockedArchive(_))
    ));
    assert!(matches!(
        create_archive(
            std::slice::from_ref(&src_dir),
            &archive,
            FormatId::Zip,
            &ArchiveOptions::default(),
            &ctx
        ),
        Err(DiriangenError::LockedArchive(_))
    ));

    // Corrupt two separate 64 KiB shards (parity is 10% of ~17 shards = 2 shards).
    let mut bytes = fs::read(&archive).expect("read archive");
    let shard = 64 * 1024;
    for offset in [shard * 2 + 123, shard * 6 + 777] {
        for b in bytes.iter_mut().skip(offset).take(64) {
            *b ^= 0x5A;
        }
    }
    let damaged = tmp.path().join("damaged.zip");
    fs::write(&damaged, &bytes).expect("write damaged");
    fs::copy(recovery_path(&archive), recovery_path(&damaged)).expect("copy sidecar");

    let report = repair_archive(&damaged, &ctx).expect("repair archive");
    assert!(report.checksum_verified);
    assert!(report.repaired_shards >= 2);
    assert_eq!(
        report.rebuilt_path.file_name().and_then(|n| n.to_str()),
        Some("rebuilt.damaged.zip")
    );
    test_archive(&report.rebuilt_path, &ctx).expect("test repaired archive");
    let out = tmp.path().join("repaired_out");
    extract_archive(&report.rebuilt_path, &out, &ctx).expect("extract repaired archive");
    assert_eq!(
        fs::read(out.join("payload_dir/big.bin")).expect("read big"),
        big
    );
    assert_eq!(
        fs::read(out.join("payload_dir/note.txt")).expect("read note"),
        b"recovery test\n"
    );

    // 7z archives can also be locked (and remain readable with lock metadata).
    let locked_7z = tmp.path().join("locked.7z");
    create_archive(
        std::slice::from_ref(&src_dir),
        &locked_7z,
        FormatId::SevenZ,
        &ArchiveOptions {
            lock_archive: true,
            ..ArchiveOptions::default()
        },
        &ctx,
    )
    .expect("create locked 7z");
    assert!(is_archive_locked(&locked_7z));
    assert!(matches!(
        delete_archive_entries(&locked_7z, &["payload_dir/note.txt".to_string()], &ctx),
        Err(DiriangenError::LockedArchive(_))
    ));
}

#[test]
fn random_and_mutated_inputs_never_panic() {
    let tmp = TempDir::new().expect("tempdir");
    let ctx = OperationContext::new();
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next_byte = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xFF) as u8
    };

    for &fmt in FormatId::all() {
        for len in [0usize, 1, 6, 32, 512, 4096] {
            let mut data = Vec::with_capacity(len);
            for _ in 0..len {
                data.push(next_byte());
            }
            let path = tmp.path().join(format!("fuzz_{}.{}", len, fmt.extension()));
            fs::write(&path, &data).expect("write fuzz");
            let _ = list_archive(&path);
            let _ = test_archive(&path, &ctx);
            let _ = test_archive_detailed(
                &path,
                &TestOptions {
                    continue_on_error: true,
                    compute_digests: false,
                    password: None,
                },
                &ctx,
            );
            let _ = extract_archive(&path, &tmp.path().join(format!("fuzz_out_{len}")), &ctx);
            let _ = read_entry_preview(&path, "x", 64, &ctx);
        }
    }

    // Mutate a valid 7z archive repeatedly and ensure parsers reject corrupt input cleanly.
    let src = tmp.path().join("fuzz_src.txt");
    fs::write(&src, b"mutation payload".repeat(64)).expect("write src");
    let valid = tmp.path().join("valid_fuzz.7z");
    create_archive(
        std::slice::from_ref(&src),
        &valid,
        FormatId::SevenZ,
        &ArchiveOptions::default(),
        &ctx,
    )
    .expect("create valid 7z");
    let base = fs::read(&valid).expect("read valid");
    for round in 0..40usize {
        let mut mutated = base.clone();
        if !mutated.is_empty() {
            let idx = (next_byte() as usize).wrapping_mul(257).wrapping_add(round) % mutated.len();
            mutated[idx] ^= next_byte();
        }
        let path = tmp.path().join(format!("mutated_{round}.7z"));
        fs::write(&path, &mutated).expect("write mutated");
        let _ = list_archive(&path);
        let _ = test_archive(&path, &ctx);
        let _ = extract_archive(&path, &tmp.path().join(format!("mut_{round}")), &ctx);
    }
}

#[test]
fn overwrite_policies_apply_to_7z_extraction() {
    let tmp = TempDir::new().expect("tempdir");
    let src_dir = tmp.path().join("src");
    fs::create_dir_all(&src_dir).expect("mkdir");
    fs::write(src_dir.join("file.txt"), b"NEW_DATA").expect("write");
    let archive = tmp.path().join("bundle.7z");
    let ctx = OperationContext::new();
    create_archive(
        std::slice::from_ref(&src_dir),
        &archive,
        FormatId::SevenZ,
        &ArchiveOptions::default(),
        &ctx,
    )
    .expect("create 7z");

    let dest = tmp.path().join("out");
    fs::create_dir_all(&dest).expect("mkdir dest");
    fs::write(dest.join("file.txt"), b"OLD").expect("write old");
    let report = extract_archive_with_options(
        &archive,
        &dest,
        &ExtractOptions {
            overwrite: OverwritePolicy::RenameAuto,
            path_mode: PathMode::Flatten,
            ..ExtractOptions::default()
        },
        &ctx,
    )
    .expect("rename extract 7z");
    assert_eq!(report.renamed_conflicts, 1);
    assert_eq!(fs::read(dest.join("file.txt")).expect("read old"), b"OLD");
    assert_eq!(
        fs::read(dest.join("file (1).txt")).expect("read renamed"),
        b"NEW_DATA"
    );
}

#[test]
fn zip_aes256_encryption_round_trip_and_password_errors() {
    let tmp = TempDir::new().expect("tempdir");
    let src_dir = tmp.path().join("secret_zip_src");
    fs::create_dir_all(&src_dir).expect("mkdir src");
    let payload = b"Diriangen ZIP AES-256 encrypted payload\n".repeat(64);
    fs::write(src_dir.join("note.txt"), &payload).expect("write note");

    let archive = tmp.path().join("protected.zip");
    let ctx = OperationContext::default();
    let opts = ArchiveOptions {
        password: Some(SecretString::from("clave-segura-2026".to_string())),
        ..ArchiveOptions::default()
    };

    create_archive(&[src_dir], &archive, FormatId::Zip, &opts, &ctx).expect("create encrypted zip");

    // Listing entries works because ZIP central directory metadata is not encrypted.
    let entries = list_archive(&archive).expect("list encrypted zip");
    assert!(entries.iter().any(|e| e.path.ends_with("note.txt")));

    // Extracting without password must return PasswordRequired.
    let out_none = tmp.path().join("out_none");
    let err_none =
        extract_archive_with_options(&archive, &out_none, &ExtractOptions::default(), &ctx)
            .expect_err("expected PasswordRequired");
    assert!(matches!(err_none, DiriangenError::PasswordRequired(_)));

    // Extracting with wrong password must return InvalidPassword.
    let out_wrong = tmp.path().join("out_wrong");
    let err_wrong = extract_archive_with_options(
        &archive,
        &out_wrong,
        &ExtractOptions {
            password: Some(SecretString::from("wrong-pass".to_string())),
            ..ExtractOptions::default()
        },
        &ctx,
    )
    .expect_err("expected InvalidPassword");
    assert!(matches!(err_wrong, DiriangenError::InvalidPassword(_)));

    // Testing with wrong password must return InvalidPassword, and with right password must pass.
    let test_wrong = test_archive_detailed(
        &archive,
        &TestOptions {
            password: Some(SecretString::from("wrong-pass".to_string())),
            continue_on_error: false,
            ..TestOptions::default()
        },
        &ctx,
    )
    .expect_err("test wrong password");
    assert!(matches!(test_wrong, DiriangenError::InvalidPassword(_)));

    let test_ok = test_archive_detailed(
        &archive,
        &TestOptions {
            password: Some(SecretString::from("clave-segura-2026".to_string())),
            ..TestOptions::default()
        },
        &ctx,
    )
    .expect("test encrypted zip");
    assert!(test_ok.is_ok());

    // Extracting with right password must recover exact bytes.
    let out_ok = tmp.path().join("out_ok");
    let report = extract_archive_with_options(
        &archive,
        &out_ok,
        &ExtractOptions {
            password: Some(SecretString::from("clave-segura-2026".to_string())),
            ..ExtractOptions::default()
        },
        &ctx,
    )
    .expect("extract encrypted zip");
    assert_eq!(report.extracted_files, 1);
    assert_eq!(
        fs::read(out_ok.join("secret_zip_src/note.txt")).expect("read decrypted"),
        payload
    );
}
