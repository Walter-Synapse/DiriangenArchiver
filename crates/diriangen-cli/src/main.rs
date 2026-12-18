#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{Shell, generate};
use diriangen_core::{
    ArchiveOptions, DEFAULT_CONTENT_MAX_BYTES, EntryFilter, ExtractOptions, FormatId,
    NameMatchMode, OperationContext, OverwritePolicy, PathMode, SearchQuery, SecretString,
    SevenZCodec, TestOptions, create_archive, extract_archive_with_options,
    format_size_with_commas, list_archive_with_password, list_directory, repair_archive,
    search_streaming, test_archives,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliLocale {
    En,
    Es,
}

impl CliLocale {
    fn from_tag(tag: &str) -> Self {
        let lower = tag.trim().to_ascii_lowercase();
        if lower == "es" || lower.starts_with("es_") || lower.starts_with("es-") {
            Self::Es
        } else {
            Self::En
        }
    }

    fn detect(override_lang: Option<&str>) -> Self {
        if let Some(tag) = override_lang {
            return Self::from_tag(tag);
        }
        for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(key)
                && !val.trim().is_empty()
            {
                return Self::from_tag(&val);
            }
        }
        Self::En
    }

    fn error_prefix(self) -> &'static str {
        match self {
            Self::En => "Error",
            Self::Es => "Error",
        }
    }

    fn warning_prefix(self) -> &'static str {
        match self {
            Self::En => "Warning",
            Self::Es => "Advertencia",
        }
    }

    fn list_summary(self, total_bytes: u64, total_files: usize) -> String {
        let bytes = format_size_with_commas(total_bytes);
        match self {
            Self::En => format!("Total {bytes} bytes in {total_files} files"),
            Self::Es => format!("Total {bytes} bytes en {total_files} archivos"),
        }
    }

    fn inspect_summary(self, total_bytes: u64, entries_len: usize) -> String {
        let bytes = format_size_with_commas(total_bytes);
        match self {
            Self::En => format!("Total {bytes} bytes in {entries_len} entries"),
            Self::Es => format!("Total {bytes} bytes en {entries_len} entradas"),
        }
    }

    fn unsupported_ext(self, path: &std::path::Path) -> String {
        match self {
            Self::En => format!("unsupported output archive extension '{}'", path.display()),
            Self::Es => format!(
                "extensión de archivo de salida no soportada '{}'",
                path.display()
            ),
        }
    }

    fn unknown_method(self, raw: &str) -> String {
        match self {
            Self::En => format!("unknown --method '{raw}'"),
            Self::Es => format!("--method desconocido '{raw}'"),
        }
    }

    fn invalid_split_size(self, raw: &str) -> String {
        match self {
            Self::En => format!("invalid --split-size '{raw}'"),
            Self::Es => format!("--split-size inválido '{raw}'"),
        }
    }

    fn created_archive(self, format_name: &str, output: &std::path::Path) -> String {
        match self {
            Self::En => format!("Created {format_name} archive: {}", output.display()),
            Self::Es => format!("Archivo {format_name} creado: {}", output.display()),
        }
    }

    fn extracted_summary(
        self,
        archive: &std::path::Path,
        dest: &std::path::Path,
        extracted_files: usize,
        skipped_conflicts: usize,
        renamed_conflicts: usize,
        total_bytes: u64,
    ) -> String {
        let bytes = format_size_with_commas(total_bytes);
        match self {
            Self::En => format!(
                "Extracted '{}' into '{}' ({extracted_files} files, {skipped_conflicts} skipped, {renamed_conflicts} renamed, {bytes} bytes)",
                archive.display(),
                dest.display()
            ),
            Self::Es => format!(
                "Extraído '{}' en '{}' ({extracted_files} archivos, {skipped_conflicts} omitidos, {renamed_conflicts} renombrados, {bytes} bytes)",
                archive.display(),
                dest.display()
            ),
        }
    }

    fn repaired_summary(
        self,
        source: &std::path::Path,
        rebuilt: &std::path::Path,
        blocks: u32,
        shards: u32,
        original_len: u64,
        verified: bool,
    ) -> String {
        match self {
            Self::En => format!(
                "Repaired '{}' -> '{}' ({blocks} block(s), {shards} shard(s) rebuilt, {original_len} bytes, checksum verified: {verified})",
                source.display(),
                rebuilt.display()
            ),
            Self::Es => format!(
                "Reparado '{}' -> '{}' ({blocks} bloque(s), {shards} fragmento(s) reconstruidos, {original_len} bytes, suma verificada: {verified})",
                source.display(),
                rebuilt.display()
            ),
        }
    }

    fn find_summary(self, hits: usize, files: usize, archives: usize) -> String {
        match self {
            Self::En => {
                format!("Found {hits} match(es) (scanned {files} files, {archives} archives)")
            }
            Self::Es => format!(
                "Encontradas {hits} coincidencia(s) ({files} archivos y {archives} comprimidos analizados)"
            ),
        }
    }
}

#[derive(Debug, Parser)]
#[command(name = "diriangen", about = "Diriangen Archiver CLI (100% Pure Rust)")]
struct Cli {
    /// Interface language override (`en` or `es`)
    #[arg(long, global = true)]
    lang: Option<String>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// List files in a directory
    List {
        /// Target directory (defaults to current directory)
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Inspect entries inside an archive
    Inspect {
        /// Path to the archive file
        archive: PathBuf,
        /// Password for encrypted archives (RAR, ZIP, 7z)
        #[arg(long)]
        password: Option<String>,
    },
    /// Create an archive from files or directories
    Add {
        /// Output archive path (format inferred from extension)
        output: PathBuf,
        /// Input files or directories
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Compression level (0-9)
        #[arg(short, long, default_value_t = 6)]
        level: u32,
        /// Password for AES-256 encryption (ZIP, 7z)
        #[arg(long)]
        password: Option<String>,
        /// Do not encrypt 7z filenames/headers when a password is set
        #[arg(long)]
        no_encrypt_headers: bool,
        /// Dictionary size in KiB for LZMA/LZMA2 (7z)
        #[arg(long)]
        dictionary_kb: Option<u32>,
        /// 7z codec: lzma2, lzma, delta_lzma2, bcj_x86_lzma2, deflate, store
        #[arg(long)]
        method: Option<String>,
        /// Create a solid archive (7z)
        #[arg(long)]
        solid: bool,
        /// Split output into volumes of this size (e.g. 100MB, 700MB, 1024KB)
        #[arg(long)]
        split_size: Option<String>,
        /// Generate a Reed-Solomon recovery record with this parity percentage (1-50)
        #[arg(long)]
        recovery_percent: Option<u8>,
        /// Mark the archive as locked against modification
        #[arg(long)]
        lock_archive: bool,
    },
    /// Extract an archive into a destination directory
    Extract {
        /// Path to the archive file
        archive: PathBuf,
        /// Destination directory
        #[arg(default_value = ".")]
        dest: PathBuf,
        /// Overwrite existing files (default)
        #[arg(long, conflicts_with_all = ["skip", "rename", "update_newer", "fail_on_conflict"])]
        overwrite: bool,
        /// Skip existing destination files
        #[arg(long, conflicts_with_all = ["overwrite", "rename", "update_newer", "fail_on_conflict"])]
        skip: bool,
        /// Auto-rename colliding files (`name (1).ext`)
        #[arg(long, conflicts_with_all = ["overwrite", "skip", "update_newer", "fail_on_conflict"])]
        rename: bool,
        /// Overwrite only when archive entry is newer than destination file
        #[arg(long, conflicts_with_all = ["overwrite", "skip", "rename", "fail_on_conflict"])]
        update_newer: bool,
        /// Abort if any destination file already exists
        #[arg(long, conflicts_with_all = ["overwrite", "skip", "rename", "update_newer"])]
        fail_on_conflict: bool,
        /// Flatten extracted directory structure into destination root
        #[arg(long, conflicts_with = "to_subdir")]
        flatten: bool,
        /// Extract into an automatic `<archive_name>/` subfolder
        #[arg(long, conflicts_with = "flatten")]
        to_subdir: bool,
        /// Extract directly into current working directory (`Extract here`)
        #[arg(long)]
        here: bool,
        /// Extract only matching relative paths or folder prefixes
        #[arg(long = "only")]
        only: Vec<String>,
        /// Preserve entry modification timestamps when available
        #[arg(long)]
        preserve_mtime: bool,
        /// Preserve sanitized POSIX permissions (no setuid/setgid/sticky)
        #[arg(long)]
        preserve_permissions: bool,
        /// Password for encrypted archives (RAR, ZIP, 7z)
        #[arg(long)]
        password: Option<String>,
    },
    /// Test archive integrity without writing to disk
    Test {
        /// Archive files to test
        #[arg(required = true)]
        archives: Vec<PathBuf>,
        /// Stop on the first corrupt entry instead of auditing all entries
        #[arg(long)]
        fail_fast: bool,
        /// Compute pure-Rust CRC32, SHA-256, and BLAKE2b digests for each archive
        #[arg(long)]
        checksums: bool,
        /// Password for encrypted archives (RAR, ZIP, 7z)
        #[arg(long)]
        password: Option<String>,
    },
    /// Repair an archive using its Reed-Solomon recovery record
    Repair {
        /// Archive file with a sibling `.diriangen-recovery` record
        archive: PathBuf,
    },
    /// Search for files on disk and inside archives
    Find {
        /// Root folder to search
        #[arg(default_value = ".")]
        root: PathBuf,
        /// Filename pattern (glob by default, or regex with --regex)
        #[arg(default_value = "*")]
        pattern: String,
        /// Interpret pattern as a regular expression
        #[arg(long)]
        regex: bool,
        /// Match pattern and content case-sensitively
        #[arg(long)]
        case_sensitive: bool,
        /// Minimum file size in bytes
        #[arg(long)]
        min_bytes: Option<u64>,
        /// Maximum file size in bytes
        #[arg(long)]
        max_bytes: Option<u64>,
        /// Also search inside supported archives (true/false)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        in_archives: bool,
        /// Optional text substring to match inside file contents
        #[arg(long)]
        contains: Option<String>,
    },
    /// Generate shell completion scripts (bash, zsh, fish, powershell)
    Completions {
        /// Target shell
        #[arg(value_enum)]
        shell: Shell,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let locale = CliLocale::detect(cli.lang.as_deref());
    let ctx = OperationContext::new();

    match cli.command {
        Commands::List { path } => match list_directory(&path) {
            Ok(listing) => {
                println!("{}", listing.current_dir.display());
                for entry in &listing.entries {
                    let size = entry.size.map(format_size_with_commas).unwrap_or_default();
                    println!(
                        "{:<32} {:>12}  {:<24}  {}",
                        entry.name, size, entry.type_label, entry.modified
                    );
                }
                println!(
                    "{}",
                    locale.list_summary(listing.total_bytes, listing.total_files)
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{}: {err}", locale.error_prefix());
                ExitCode::FAILURE
            }
        },
        Commands::Inspect { archive, password } => {
            let password = password.map(SecretString::from);
            let list_res = if password.is_some() {
                list_archive_with_password(&archive, password.as_ref())
            } else {
                list_archive_with_password(&archive, None)
            };
            match list_res {
                Ok(entries) => {
                    let mut total_bytes: u64 = 0;
                    for entry in &entries {
                        let size = if entry.is_dir {
                            "<DIR>".to_string()
                        } else {
                            total_bytes = total_bytes.saturating_add(entry.uncompressed_size);
                            format_size_with_commas(entry.uncompressed_size)
                        };
                        println!("{:<48} {:>12}", entry.path, size);
                    }
                    println!("{}", locale.inspect_summary(total_bytes, entries.len()));
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{}: {err}", locale.error_prefix());
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Add {
            output,
            inputs,
            level,
            password,
            no_encrypt_headers,
            dictionary_kb,
            method,
            solid,
            split_size,
            recovery_percent,
            lock_archive,
        } => {
            let Some(format) = FormatId::from_path(&output) else {
                eprintln!(
                    "{}: {}",
                    locale.error_prefix(),
                    locale.unsupported_ext(&output)
                );
                return ExitCode::FAILURE;
            };
            let codec = match method {
                Some(raw) => match SevenZCodec::from_id(&raw) {
                    Some(codec) => codec,
                    None => {
                        eprintln!("{}: {}", locale.error_prefix(), locale.unknown_method(&raw));
                        return ExitCode::FAILURE;
                    }
                },
                None => SevenZCodec::Lzma2,
            };
            let split_volume_size = match split_size {
                Some(raw) => match parse_size(&raw) {
                    Some(bytes) if bytes > 0 => Some(bytes),
                    _ => {
                        eprintln!(
                            "{}: {}",
                            locale.error_prefix(),
                            locale.invalid_split_size(&raw)
                        );
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };
            let opts = ArchiveOptions {
                compression_level: level,
                comment: None,
                dictionary_size_kb: dictionary_kb,
                sevenz_codec: codec,
                solid,
                password: password.map(SecretString::from),
                encrypt_filenames: !no_encrypt_headers,
                split_volume_size,
                recovery_record_percent: recovery_percent,
                lock_archive,
                ..ArchiveOptions::default()
            };
            match create_archive(&inputs, &output, format, &opts, &ctx) {
                Ok(()) => {
                    println!("{}", locale.created_archive(format.display_name(), &output));
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{}: {err}", locale.error_prefix());
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Extract {
            archive,
            dest,
            overwrite: _,
            skip,
            rename,
            update_newer,
            fail_on_conflict,
            flatten,
            to_subdir,
            here,
            only,
            preserve_mtime,
            preserve_permissions,
            password,
        } => {
            let policy = if skip {
                OverwritePolicy::SkipExisting
            } else if rename {
                OverwritePolicy::RenameAuto
            } else if update_newer {
                OverwritePolicy::UpdateNewer
            } else if fail_on_conflict {
                OverwritePolicy::FailOnConflict
            } else {
                OverwritePolicy::OverwriteAll
            };

            let path_mode = if flatten {
                PathMode::Flatten
            } else if to_subdir {
                PathMode::SubdirFromArchive
            } else {
                PathMode::PreservePaths
            };

            let effective_dest = if here { PathBuf::from(".") } else { dest };
            let opts = ExtractOptions {
                overwrite: policy,
                path_mode,
                filter: (!only.is_empty()).then(|| EntryFilter::new(only)),
                preserve_mtime,
                preserve_permissions,
                keep_broken_files: false,
                password: password.map(SecretString::from),
            };

            match extract_archive_with_options(&archive, &effective_dest, &opts, &ctx) {
                Ok(report) => {
                    println!(
                        "{}",
                        locale.extracted_summary(
                            &archive,
                            &effective_dest,
                            report.extracted_files,
                            report.skipped_conflicts,
                            report.renamed_conflicts,
                            report.total_bytes_extracted,
                        )
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{}: {err}", locale.error_prefix());
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Test {
            archives,
            fail_fast,
            checksums,
            password,
        } => {
            let opts = TestOptions {
                continue_on_error: !fail_fast,
                compute_digests: checksums,
                password: password.map(SecretString::from),
            };
            match test_archives(&archives, &opts, &ctx) {
                Ok(report) => {
                    print!("{}", report.format_plain_log());
                    if report.all_ok() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(err) => {
                    eprintln!("{}: {err}", locale.error_prefix());
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Repair { archive } => match repair_archive(&archive, &ctx) {
            Ok(report) => {
                println!(
                    "{}",
                    locale.repaired_summary(
                        &report.source_archive,
                        &report.rebuilt_path,
                        report.repaired_blocks,
                        report.repaired_shards,
                        report.original_len,
                        report.checksum_verified,
                    )
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{}: {err}", locale.error_prefix());
                ExitCode::FAILURE
            }
        },
        Commands::Find {
            root,
            pattern,
            regex,
            case_sensitive,
            min_bytes,
            max_bytes,
            in_archives,
            contains,
        } => {
            let query = SearchQuery {
                root,
                name_pattern: pattern,
                match_mode: if regex {
                    NameMatchMode::Regex
                } else {
                    NameMatchMode::Glob
                },
                case_sensitive,
                min_bytes,
                max_bytes,
                modified_after: None,
                modified_before: None,
                search_in_archives: in_archives,
                content_pattern: contains,
                content_max_bytes: DEFAULT_CONTENT_MAX_BYTES,
            };

            match search_streaming(&query, &ctx, |hit| {
                let size_str = if hit.is_dir {
                    "<DIR>".to_string()
                } else {
                    format_size_with_commas(hit.size)
                };
                println!("{size_str:>14}  {}", hit.display_location());
            }) {
                Ok(report) => {
                    for warning in &report.warnings {
                        eprintln!(
                            "{} ({}): {}",
                            locale.warning_prefix(),
                            warning.path.display(),
                            warning.message
                        );
                    }
                    println!(
                        "{}",
                        locale.find_summary(
                            report.hits_count,
                            report.scanned_files,
                            report.scanned_archives,
                        )
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{}: {err}", locale.error_prefix());
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            let bin_name = cmd.get_name().to_string();
            generate(shell, &mut cmd, bin_name, &mut std::io::stdout());
            ExitCode::SUCCESS
        }
    }
}

fn parse_size(raw: &str) -> Option<u64> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let (num_part, multiplier) = if let Some(v) = trimmed.strip_suffix("gb") {
        (v, 1024u64 * 1024 * 1024)
    } else if let Some(v) = trimmed.strip_suffix("mb") {
        (v, 1024u64 * 1024)
    } else if let Some(v) = trimmed.strip_suffix("kb") {
        (v, 1024u64)
    } else if let Some(v) = trimmed.strip_suffix('b') {
        (v, 1u64)
    } else {
        (trimmed.as_str(), 1u64)
    };
    let value: u64 = num_part.trim().parse().ok()?;
    value.checked_mul(multiplier)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_os_context_menu_cli_invocations() {
        let cli = Cli::try_parse_from(["diriangen-cli", "add", "out.zip", "a.txt", "b.txt"])
            .expect("add command");
        assert!(matches!(cli.command, Commands::Add { .. }));

        let cli = Cli::try_parse_from(["diriangen-cli", "extract", "--here", "sample.zip"])
            .expect("extract --here");
        assert!(matches!(
            cli.command,
            Commands::Extract {
                here: true,
                to_subdir: false,
                ..
            }
        ));

        let cli = Cli::try_parse_from(["diriangen-cli", "extract", "--to-subdir", "sample.zip"])
            .expect("extract --to-subdir");
        assert!(matches!(
            cli.command,
            Commands::Extract {
                to_subdir: true,
                here: false,
                ..
            }
        ));

        let cli = Cli::try_parse_from(["diriangen-cli", "repair", "damaged.zip"]).expect("repair");
        assert!(matches!(cli.command, Commands::Repair { .. }));

        let cli = Cli::try_parse_from(["diriangen-cli", "completions", "bash"])
            .expect("completions bash");
        assert!(matches!(cli.command, Commands::Completions { .. }));
    }

    #[test]
    fn parse_size_handles_units_and_overflow() {
        assert_eq!(parse_size("512B"), Some(512));
        assert_eq!(parse_size("10KB"), Some(10 * 1024));
        assert_eq!(parse_size("2MB"), Some(2 * 1024 * 1024));
        assert_eq!(parse_size("1GB"), Some(1024 * 1024 * 1024));
        assert_eq!(parse_size("999999999999999999999GB"), None);
    }

    #[test]
    fn cli_locale_detects_en_and_es_and_formats_messages() {
        assert_eq!(CliLocale::from_tag("es_NI.UTF-8"), CliLocale::Es);
        assert_eq!(CliLocale::from_tag("es-ES"), CliLocale::Es);
        assert_eq!(CliLocale::from_tag("en_US.UTF-8"), CliLocale::En);
        assert_eq!(CliLocale::from_tag("fr_FR"), CliLocale::En);

        assert!(CliLocale::En.list_summary(1024, 2).contains("in 2 files"));
        assert!(
            CliLocale::Es
                .list_summary(1024, 2)
                .contains("en 2 archivos")
        );
        assert_eq!(CliLocale::Es.warning_prefix(), "Advertencia");
    }
}
