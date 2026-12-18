//! Integration tests for the custom pure-Rust RAR4 / RAR5 / RAR7 parser.
//!
//! Covers:
//! - RAR4 & RAR5/RAR7 listing, extraction, `test_detailed`, and `read_entry_preview`
//! - SFX archives (signature at non-zero offset)
//! - Multi-volume sets (`part1.rar`/`part2.rar`, opening from `part2.rar`)
//! - RAR4 & RAR5 data encryption and header encryption (`PasswordRequired`, `InvalidPassword`, success)
//! - `PathMode::SubdirFromArchive` without duplicating homonymous root folders
//! - Path traversal rejection and zero-panic resilience on corrupt/truncated/random inputs

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncryptMut, KeyIvInit};
use tempfile::tempdir;

use diriangen_core::context::OperationContext;
use diriangen_core::crypto::SecretString;
use diriangen_core::error::DiriangenError;
use diriangen_core::extract_policy::{ExtractOptions, PathMode};
use diriangen_core::format::{
    extract_archive_with_options, list_archive_with_password, read_entry_preview,
    test_archive_detailed,
};
use diriangen_core::formats::rar::crypto::{derive_rar4_keys, derive_rar5_keys};
use diriangen_core::formats::rar::signature::{RAR4_SIGNATURE, RAR5_SIGNATURE};
use diriangen_core::test_audit::TestOptions;

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;

fn encode_vint(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

fn build_rar5_block(
    head_type: u64,
    head_flags: u64,
    extra: &[u8],
    data_size: Option<u64>,
    payload: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    encode_vint(head_type, &mut body);
    let mut flags = head_flags;
    if !extra.is_empty() {
        flags |= 0x0001;
    }
    if data_size.is_some() {
        flags |= 0x0002;
    }
    encode_vint(flags, &mut body);
    if !extra.is_empty() {
        encode_vint(extra.len() as u64, &mut body);
    }
    if let Some(ds) = data_size {
        encode_vint(ds, &mut body);
    }
    body.extend_from_slice(payload);
    body.extend_from_slice(extra);

    let mut size_and_body = Vec::new();
    encode_vint(body.len() as u64, &mut size_and_body);
    size_and_body.extend_from_slice(&body);

    let crc = crc32fast::hash(&size_and_body);
    let mut out = Vec::with_capacity(4 + size_and_body.len());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size_and_body);
    out
}

fn encrypt_rar5_block(plain_block: &[u8], key: &[u8; 32], iv: &[u8; 16]) -> Vec<u8> {
    let padded = (plain_block.len() + 15) & !15;
    let mut buf = vec![0u8; padded];
    buf[..plain_block.len()].copy_from_slice(plain_block);
    let mut enc = Aes256CbcEnc::new(key.into(), iv.into());
    for chunk in buf.as_chunks_mut::<16>().0 {
        enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
    }
    let mut out = Vec::with_capacity(16 + buf.len());
    out.extend_from_slice(iv);
    out.extend_from_slice(&buf);
    out
}

fn build_rar5_file_payload(name: &str, data: &[u8], comp_version: u8, is_dir: bool) -> Vec<u8> {
    let mut payload = Vec::new();
    let file_flags = if is_dir { 0x0001 } else { 0x0004 }; // FHFL_DIRECTORY or FHFL_CRC32
    encode_vint(file_flags, &mut payload);
    encode_vint(data.len() as u64, &mut payload); // unp_size
    encode_vint(0o644, &mut payload); // attr
    if !is_dir {
        let crc = crc32fast::hash(data);
        payload.extend_from_slice(&crc.to_le_bytes());
    }
    let comp_info = u64::from(comp_version); // method=0 (store), dict=128KiB
    encode_vint(comp_info, &mut payload);
    encode_vint(1, &mut payload); // host_os = Unix
    encode_vint(name.len() as u64, &mut payload);
    payload.extend_from_slice(name.as_bytes());
    payload
}

fn build_rar4_block(head_type: u8, flags: u16, body: &[u8]) -> Vec<u8> {
    let head_size = (7 + body.len()) as u16;
    let mut raw = Vec::with_capacity(head_size as usize);
    raw.extend_from_slice(&[0, 0]); // CRC placeholder
    raw.push(head_type);
    raw.extend_from_slice(&flags.to_le_bytes());
    raw.extend_from_slice(&head_size.to_le_bytes());
    raw.extend_from_slice(body);
    let crc = (crc32fast::hash(&raw[2..]) & 0xFFFF) as u16;
    raw[0..2].copy_from_slice(&crc.to_le_bytes());
    raw
}

fn build_rar4_file_header(
    name: &str,
    packed_len: u32,
    unp_len: u32,
    crc32: u32,
    flags: u16,
    salt: Option<[u8; 8]>,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&packed_len.to_le_bytes());
    body.extend_from_slice(&unp_len.to_le_bytes());
    body.push(3); // Unix host OS
    body.extend_from_slice(&crc32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes()); // DOS time
    body.push(29); // unpack version
    body.push(0x30); // method = Store
    body.extend_from_slice(&(name.len() as u16).to_le_bytes());
    body.extend_from_slice(&0o644u32.to_le_bytes());
    body.extend_from_slice(name.as_bytes());
    if let Some(s) = salt {
        body.extend_from_slice(&s);
    }
    build_rar4_block(0x74, flags | 0x8000, &body)
}

fn write_bytes(path: &Path, data: &[u8]) {
    let mut f = File::create(path).expect("create file");
    f.write_all(data).expect("write file");
}

#[test]
fn rar5_and_rar7_v1_sfx_extract_test_preview_and_subdir_dedup() {
    let dir = tempdir().expect("tempdir");
    let archive_path = dir.path().join("myproj.rar");
    let content = b"Hello from RAR7 v1 SFX!";

    let mut bytes = vec![0x90u8; 256]; // SFX stub prefix
    bytes.extend_from_slice(&RAR5_SIGNATURE);
    // HEAD_MAIN
    let mut main_payload = Vec::new();
    encode_vint(0, &mut main_payload);
    bytes.extend_from_slice(&build_rar5_block(1, 0, &[], None, &main_payload));
    // HEAD_FILE with homonymous root folder `myproj/readme.txt` and comp_version = 1 (RAR7 v1)
    let file_payload = build_rar5_file_payload("myproj/readme.txt", content, 1, false);
    bytes.extend_from_slice(&build_rar5_block(
        2,
        0,
        &[],
        Some(content.len() as u64),
        &file_payload,
    ));
    bytes.extend_from_slice(content);
    // HEAD_ENDARC
    let mut end_payload = Vec::new();
    encode_vint(0, &mut end_payload);
    bytes.extend_from_slice(&build_rar5_block(5, 0, &[], None, &end_payload));

    write_bytes(&archive_path, &bytes);

    let entries = list_archive_with_password(&archive_path, None).expect("list");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, "myproj/readme.txt");

    let ctx = OperationContext::new();
    let test_res =
        test_archive_detailed(&archive_path, &TestOptions::default(), &ctx).expect("test");
    assert!(test_res.issues.is_empty());
    assert_eq!(test_res.total_bytes_verified, content.len() as u64);

    let preview =
        read_entry_preview(&archive_path, "myproj/readme.txt", 10, &ctx).expect("preview");
    assert_eq!(preview.bytes, b"Hello from");
    assert!(preview.truncated);

    // SubdirFromArchive should NOT duplicate `myproj/myproj/readme.txt`
    let out_dir = dir.path().join("out");
    let opts = ExtractOptions {
        path_mode: PathMode::SubdirFromArchive,
        ..ExtractOptions::default()
    };
    let rep = extract_archive_with_options(&archive_path, &out_dir, &opts, &ctx).expect("extract");
    assert_eq!(rep.extracted_files, 1);
    let extracted = fs::read(out_dir.join("myproj/readme.txt")).expect("read extracted");
    assert_eq!(extracted, content);
}

#[test]
fn rar5_encrypted_headers_and_data_require_and_validate_password() {
    let dir = tempdir().expect("tempdir");
    let archive_path = dir.path().join("secret5.rar");
    let password = "correct-horse-battery";
    let salt = [0x42u8; 16];
    let iv = [0x24u8; 16];
    let lg2_count = 4u8;
    let keys = derive_rar5_keys(password, &salt, lg2_count).expect("keys");

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&RAR5_SIGNATURE);

    // HEAD_CRYPT (header encryption)
    let mut crypt_payload = Vec::new();
    encode_vint(0, &mut crypt_payload); // version
    encode_vint(0x0001, &mut crypt_payload); // CHFL_CRYPT_PSWCHECK
    crypt_payload.push(lg2_count);
    crypt_payload.extend_from_slice(&salt);
    crypt_payload.extend_from_slice(&*keys.psw_check);
    crypt_payload.extend_from_slice(&keys.psw_check_csum);
    bytes.extend_from_slice(&build_rar5_block(4, 0, &[], None, &crypt_payload));

    // Encrypted HEAD_MAIN
    let mut main_payload = Vec::new();
    encode_vint(0, &mut main_payload);
    let main_block = build_rar5_block(1, 0, &[], None, &main_payload);
    bytes.extend_from_slice(&encrypt_rar5_block(&main_block, &keys.aes_key, &iv));

    // Encrypted data
    let plaintext = b"Top secret RAR5 payload!";
    let padded_len = (plaintext.len() + 15) & !15;
    let mut cipher_data = vec![0u8; padded_len];
    cipher_data[..plaintext.len()].copy_from_slice(plaintext);
    let mut enc = Aes256CbcEnc::new((&*keys.aes_key).into(), (&iv).into());
    for chunk in cipher_data.as_chunks_mut::<16>().0 {
        enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
    }

    // EX_CRYPT extra record
    let mut ex_body = Vec::new();
    encode_vint(0x01, &mut ex_body); // FHEX_CRYPT
    encode_vint(0, &mut ex_body); // version
    encode_vint(0x0001, &mut ex_body); // FHEX_CRYPT_PSWCHECK
    ex_body.push(lg2_count);
    ex_body.extend_from_slice(&salt);
    ex_body.extend_from_slice(&iv);
    ex_body.extend_from_slice(&*keys.psw_check);
    ex_body.extend_from_slice(&keys.psw_check_csum);
    let mut extra = Vec::new();
    encode_vint(ex_body.len() as u64, &mut extra);
    extra.extend_from_slice(&ex_body);

    let file_payload = build_rar5_file_payload("classified.txt", plaintext, 0, false);
    let file_block = build_rar5_block(2, 0, &extra, Some(cipher_data.len() as u64), &file_payload);
    bytes.extend_from_slice(&encrypt_rar5_block(&file_block, &keys.aes_key, &iv));
    bytes.extend_from_slice(&cipher_data);

    let mut end_payload = Vec::new();
    encode_vint(0, &mut end_payload);
    let end_block = build_rar5_block(5, 0, &[], None, &end_payload);
    bytes.extend_from_slice(&encrypt_rar5_block(&end_block, &keys.aes_key, &iv));

    write_bytes(&archive_path, &bytes);

    // No password -> PasswordRequired
    assert!(matches!(
        list_archive_with_password(&archive_path, None),
        Err(DiriangenError::PasswordRequired(_))
    ));

    // Wrong password -> InvalidPassword
    assert!(matches!(
        list_archive_with_password(&archive_path, Some(&SecretString::new("wrong"))),
        Err(DiriangenError::InvalidPassword(_))
    ));

    // Correct password -> lists, extracts, and verifies!
    let pw = SecretString::new(password);
    let entries = list_archive_with_password(&archive_path, Some(&pw)).expect("list");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, "classified.txt");

    let out_dir = dir.path().join("out");
    let opts = ExtractOptions {
        password: Some(pw),
        ..ExtractOptions::default()
    };
    let ctx = OperationContext::new();
    extract_archive_with_options(&archive_path, &out_dir, &opts, &ctx).expect("extract");
    assert_eq!(
        fs::read(out_dir.join("classified.txt")).expect("read"),
        plaintext
    );
}

#[test]
fn rar4_multivolume_and_data_encryption_open_from_part2() {
    let dir = tempdir().expect("tempdir");
    let part1 = dir.path().join("split.part1.rar");
    let part2 = dir.path().join("split.part2.rar");

    let password = "rar4-password";
    let salt = [7u8; 8];
    let keys = derive_rar4_keys(password, Some(&salt));
    let plaintext = b"Multi-volume encrypted RAR4 data!!";
    let crc = crc32fast::hash(plaintext);

    let padded = (plaintext.len() + 15) & !15;
    let mut cipher = vec![0u8; padded];
    cipher[..plaintext.len()].copy_from_slice(plaintext);
    let mut enc = Aes128CbcEnc::new((&*keys.aes_key).into(), (&*keys.iv).into());
    for chunk in cipher.as_chunks_mut::<16>().0 {
        enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
    }

    let split_at = 16usize;
    let (c1, c2) = cipher.split_at(split_at);

    // Part 1
    let mut b1 = Vec::new();
    b1.extend_from_slice(&RAR4_SIGNATURE);
    b1.extend_from_slice(&build_rar4_block(0x73, 0x0001, &[0u8; 6])); // MHD_VOLUME
    b1.extend_from_slice(&build_rar4_file_header(
        "doc.txt",
        c1.len() as u32,
        plaintext.len() as u32,
        crc,
        0x0002 | 0x0004 | 0x0400, // SPLIT_AFTER | PASSWORD | SALT
        Some(salt),
    ));
    b1.extend_from_slice(c1);
    write_bytes(&part1, &b1);

    // Part 2
    let mut b2 = Vec::new();
    b2.extend_from_slice(&RAR4_SIGNATURE);
    b2.extend_from_slice(&build_rar4_block(0x73, 0x0001, &[0u8; 6]));
    b2.extend_from_slice(&build_rar4_file_header(
        "doc.txt",
        c2.len() as u32,
        plaintext.len() as u32,
        crc,
        0x0001 | 0x0004 | 0x0400, // SPLIT_BEFORE | PASSWORD | SALT
        Some(salt),
    ));
    b2.extend_from_slice(c2);
    b2.extend_from_slice(&build_rar4_block(0x7B, 0, &[])); // ENDARC
    write_bytes(&part2, &b2);

    // Open starting from part2!
    let out_dir = dir.path().join("out");
    let ctx = OperationContext::new();

    // Missing password -> PasswordRequired
    assert!(matches!(
        extract_archive_with_options(&part2, &out_dir, &ExtractOptions::default(), &ctx),
        Err(DiriangenError::PasswordRequired(_))
    ));

    // Correct password -> extracts full concatenated file!
    let opts = ExtractOptions {
        password: Some(SecretString::new(password)),
        ..ExtractOptions::default()
    };
    extract_archive_with_options(&part2, &out_dir, &opts, &ctx).expect("extract part2");
    assert_eq!(fs::read(out_dir.join("doc.txt")).expect("read"), plaintext);
}

#[test]
fn rar5_rejects_path_traversal_and_never_panics_on_mutated_inputs() {
    let dir = tempdir().expect("tempdir");
    let bad_path = dir.path().join("evil.rar");
    let payload_data = b"pwned";

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&RAR5_SIGNATURE);
    let mut main_payload = Vec::new();
    encode_vint(0, &mut main_payload);
    bytes.extend_from_slice(&build_rar5_block(1, 0, &[], None, &main_payload));
    let file_payload = build_rar5_file_payload("../escape.txt", payload_data, 0, false);
    bytes.extend_from_slice(&build_rar5_block(
        2,
        0,
        &[],
        Some(payload_data.len() as u64),
        &file_payload,
    ));
    bytes.extend_from_slice(payload_data);
    write_bytes(&bad_path, &bytes);

    let ctx = OperationContext::new();
    let out_dir = dir.path().join("out");
    assert!(matches!(
        extract_archive_with_options(&bad_path, &out_dir, &ExtractOptions::default(), &ctx),
        Err(DiriangenError::PathTraversal(_))
    ));

    // Deterministic mutation/fuzz stress test over RAR4 and RAR5 headers (zero panics)
    let mut seed: u64 = 0x5EED_CAFE_1234_5678;
    for case in 0..40 {
        let mut mutated = if case % 2 == 0 {
            RAR4_SIGNATURE.to_vec()
        } else {
            RAR5_SIGNATURE.to_vec()
        };
        let len = (case * 17 + 13) % 256;
        for _ in 0..len {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            mutated.push((seed >> 32) as u8);
        }
        let fpath = dir.path().join(format!("fuzz_{case}.rar"));
        write_bytes(&fpath, &mutated);
        let _ = list_archive_with_password(&fpath, None);
        let _ = test_archive_detailed(&fpath, &TestOptions::default(), &ctx);
    }
}

#[test]
fn rar4_real_ppmd_fixture_extracts_with_valid_crc() {
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rar4_compress_best.rar");
    assert!(fixture.exists(), "missing fixture: {}", fixture.display());

    let entries = list_archive_with_password(&fixture, None).expect("list rar4 ppmd");
    let regular_entries: Vec<_> = entries
        .iter()
        .filter(|e| !e.is_dir && e.path != "testlink")
        .collect();
    assert!(!regular_entries.is_empty());

    let ctx = OperationContext::new();
    let test_res =
        test_archive_detailed(&fixture, &TestOptions::default(), &ctx).expect("test rar4 ppmd");
    // All regular PPMd entries must pass CRC32; only the fixture's symlink entry is rejected by path_guard.
    assert!(
        test_res.issues.iter().all(|i| i.entry_path == "testlink"),
        "unexpected CRC/integrity issues: {:?}",
        test_res.issues
    );

    let dir = tempdir().expect("tempdir");
    let out_dir = dir.path().join("out");
    let filter =
        diriangen_core::EntryFilter::new(regular_entries.iter().map(|e| e.path.clone()).collect());
    let mut extract_ctx = OperationContext::new();
    extract_ctx.limits.allow_symlinks = true;
    let report = extract_archive_with_options(
        &fixture,
        &out_dir,
        &ExtractOptions {
            filter: Some(filter),
            ..ExtractOptions::default()
        },
        &extract_ctx,
    )
    .expect("extract rar4 ppmd");
    assert_eq!(report.extracted_files, regular_entries.len());

    for entry in regular_entries {
        let extracted = fs::read(out_dir.join(&entry.path)).expect("read extracted");
        assert_eq!(extracted.len() as u64, entry.uncompressed_size);
        let actual_crc = crc32fast::hash(&extracted);
        assert_eq!(Some(actual_crc), entry.crc32);
    }
}

#[test]
fn rar_real_github_corpus_passes_integrity_and_security_checks() {
    let corpus_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("rar_corpus");

    let ctx = OperationContext::new();

    // Unencrypted real WinRAR 4 & 5 archives (single, solid, multi-volume part1..part3 & .r00/.r01, Delta filter)
    let plain_cases = [
        "rar3-comment-plain.rar",
        "rar3-solid.rar",
        "rar3-vols.part1.rar",
        "rar3-vols.part2.rar",
        "rar3-old.rar",
        "rar5-crc.rar",
        "rar5-blake.rar",
        "rar5-solid.rar",
        "rar5-solid-qo.rar",
        "rar5-vols.part1.rar",
        "rar5-vols.part2.rar",
    ];
    for name in plain_cases {
        let path = corpus_dir.join(name);
        let audit = test_archive_detailed(&path, &TestOptions::default(), &ctx)
            .unwrap_or_else(|e| panic!("failed auditing {name}: {e}"));
        assert!(
            audit.issues.is_empty(),
            "expected zero integrity issues for {name}, got: {:?}",
            audit.issues
        );
    }

    // Encrypted real WinRAR 4 & 5 archives (data encryption, header encryption, tweaked HMAC-SHA256 CRC32)
    let encrypted_cases = [
        "rar3-comment-psw.rar",
        "rar3-comment-hpsw.rar",
        "rar5-psw.rar",
        "rar5-hpsw.rar",
        "rar5-psw-blake.rar",
    ];
    for name in encrypted_cases {
        let path = corpus_dir.join(name);
        let opts = TestOptions {
            password: Some(SecretString::new("password")),
            ..TestOptions::default()
        };
        let audit = test_archive_detailed(&path, &opts, &ctx)
            .unwrap_or_else(|e| panic!("failed auditing encrypted {name}: {e}"));
        assert!(
            audit.issues.is_empty(),
            "expected zero integrity issues for encrypted {name}, got: {:?}",
            audit.issues
        );
    }

    // Security: real symlink traversal archive must be rejected
    let evil = corpus_dir.join("rar5-evil-symlink-traversal.rar");
    let evil_audit = test_archive_detailed(&evil, &TestOptions::default(), &ctx)
        .expect("audit evil symlink archive");
    assert!(
        !evil_audit.issues.is_empty(),
        "expected symlink traversal to be flagged"
    );
}
