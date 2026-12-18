<div align="center">

<img src="./assets/diriangen-archiver-logo.png" alt="Diriangen Archiver" width="420" />

# Diriangen Archiver

**The definitive archive manager for Linux — written 100% in pure Rust.**

[![Language: Rust](https://img.shields.io/badge/rust-100%25%20pure-000000?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![Unsafe Code: Forbidden](https://img.shields.io/badge/unsafe__code-forbidden-1e7d5c?style=flat-square)](#security--memory-safety)
[![FFI: Zero C/C++](https://img.shields.io/badge/C%2FC%2B%2B%20FFI-zero-155a9c?style=flat-square)](#architecture)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux%20(Wayland%20%2F%20X11)-2581d4?style=flat-square&logo=linux)](#installation)
[![License: MIT](https://img.shields.io/badge/license-MIT-444444?style=flat-square)](./LICENSE-MIT)

<p>
  <a href="#screenshots">Screenshots</a> &middot;
  <a href="#installation">Installation</a> &middot;
  <a href="#quick-usage">Quick Usage</a> &middot;
  <a href="./CLI.md"><strong>CLI Reference (CLI.md)</strong></a> &middot;
  <a href="#security--memory-safety">Security</a> &middot;
  <a href="#architecture">Architecture</a>
</p>

<br />

<img src="./assets/screenshots/main-window-context-menu.png" alt="Diriangen Archiver main window and context menu" width="820" />

</div>

---

## Why Diriangen Archiver

This project started out of pure frustration: trying to extract a multi-part `.part1.rar` / `.part2.rar` movie archive on Linux (a classic Hollywood release whose studio lawyers are best left undisturbed) and fighting missing non-free `unrar` packages and clunky frontends just to unpack a folder.

Linux has never had a first-class, high-ergonomics desktop archive manager that handles real-world archives without wrapping proprietary binaries or legacy C libraries.

**Diriangen Archiver** replaces fragile shell wrappers (`unrar`, `7z`, `tar`) and C/C++ FFI bindings (`libunrar`, `libarchive`, `zlib-sys`, `openssl-sys`) with a single, memory-safe, pure-Rust engine powering both a native desktop GUI (`iced`) and a scriptable CLI (`clap`).

- **Zero C/C++ dependencies in compression and cryptography.** Every header parser, decompressor, cipher, and hash function is pure Rust.
- **`#![forbid(unsafe_code)]` across the entire workspace** (`diriangen-core`, `diriangen-cli`, `diriangen-gui`).
- **Real-world RAR4, RAR5, and RAR7 extraction** built from scratch in Rust — including multi-volume sets (`part1.rar`/`part2.rar`, `.r00`/`.r01`), solid archives, PPMd7, Delta/E8/E8E9/ARM filters, and AES-128/AES-256 encrypted data and headers.
- **Classic desktop ergonomics** with native Wayland/X11 rendering, Dolphin context-menu integration, and system-wide MIME associations.

---

## Screenshots

| Archive Creation & Parameters | Properties, Metadata & Checksums |
| :---: | :---: |
| <img src="./assets/screenshots/add-archive-dialog.png" alt="Archive name and parameters dialog" width="420" /> | <img src="./assets/screenshots/properties-info-dialog.png" alt="Properties and Info dialog" width="420" /> |

---

## Format Matrix

| Format | List & Inspect | Extract | Create | Multi-Volume | Encryption | Integrity Test |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **RAR4 / RAR5 / RAR7** | Yes | Yes | Read-only | Yes (`partN.rar`, `.r00`) | AES-128 / AES-256 (data & headers) | CRC32 / HMAC-SHA256 |
| **ZIP** | Yes | Yes | Yes | Yes (`.zip.001`, `.z01`) | WinZip AES-256 / ZipCrypto | CRC32 |
| **7z** | Yes | Yes | Yes (solid) | Yes (`.7z.001`) | AES-256-CBC (data & headers) | CRC32 |
| **TAR** (`.tar`, `.gz`, `.bz2`, `.xz`, `.zst`) | Yes | Yes | Yes | Yes (`.001`) | — | Stream / Digest |
| **Single-Stream** (`.gz`, `.bz2`, `.xz`, `.zst`) | Yes | Yes | Yes | Yes (`.001`) | — | Stream / Digest |

> **Reed-Solomon Recovery Records:** Diriangen can generate parity records (`--recovery-percent`) for created archives and reconstruct damaged or truncated sectors atomically via `repair`.

---

## Installation

### Interactive Linux Installer (Recommended)

```bash
git clone https://github.com/Walter-Synapse/DiriangenArchiver.git
cd DiriangenArchiver
./install.sh
```

The installer provides an interactive menu to:
- Build optimized `--release` binaries (`./build.sh`) and install `diriangen-gui` and `diriangen-cli` into `~/.local/bin` (no `sudo` required) or `/usr/local/bin` (`--system`).
- Register desktop entries, MIME icons, and default file associations for `.rar`, `.zip`, `.7z`, and `.tar.*`.
- Install KDE Dolphin ServiceMenus (`Extract here`, `Extract to "<name>/"`, `Add to archive...`).
- Cleanly uninstall all installed files (`./install.sh --uninstall`).

### Portable Build

```bash
./build.sh --build
```

Produces self-contained binaries in `./releases/diriangen-gui` and `./releases/diriangen-cli`.

---

## Quick Usage

### Desktop GUI

```bash
diriangen-gui [path_or_archive]
```

Double-clicking any `.rar`, `.zip`, `.7z`, or `.tar.*` file after running `./install.sh` opens it directly in Diriangen Archiver.

### Command-Line Interface (`diriangen-cli`)

```bash
# Extract a multi-volume RAR set (opening from part1 or any part)
diriangen-cli extract --to-subdir archive.part1.rar

# Extract an encrypted archive (RAR4, RAR5, ZIP, or 7z)
diriangen-cli extract --password "secret" protected.rar ./output

# Create a solid, AES-256 encrypted 7z archive split into 100 MB volumes
diriangen-cli add -l 9 --solid --password "secret" --split-size 100MB backup.7z ./folder

# Create a ZIP archive with a 5% Reed-Solomon recovery record
diriangen-cli add --recovery-percent 5 important.zip ./documents

# Audit integrity without writing to disk (with CRC32, SHA-256, and BLAKE2b digests)
diriangen-cli test --checksums archive.part1.rar

# Search for files both on disk and inside archives
diriangen-cli find . "*.srt"
```

See [CLI.md](./CLI.md) for the complete command reference and shell completion setup (`bash`, `zsh`, `fish`, `powershell`).

---

## Security & Memory Safety

Archives downloaded from untrusted sources are a classic attack vector. Diriangen Archiver enforces defensive parsing by construction:

- **Zero `unsafe` code:** `#![forbid(unsafe_code)]` is enforced at the crate root of `diriangen-core`, `diriangen-cli`, and `diriangen-gui`.
- **Zero panics on untrusted input:** No `.unwrap()` or `.expect()` in production parsing or I/O paths; all size, offset, and dictionary calculations use `checked_*` / `saturating_*` arithmetic.
- **Anti Zip-Slip & Symlink Escape:** Every extracted path is canonicalized and verified against the destination root; absolute paths, `..` traversal components, and escaping symlinks are rejected before touching disk.
- **Bounded Streaming I/O:** Multi-gigabyte archives are processed in bounded buffers with configurable `SecurityLimits` (entry count, uncompressed size, compression ratio, and dictionary window caps) and cooperative cancellation.
- **Atomic Writes & Secret Zeroization:** Output files are written atomically via temporary `.part` staging with rollback on failure or cancellation. Passwords are held in `Zeroizing` memory and wiped on drop.

---

## Architecture

<details>
<summary><strong>Workspace Layout (click to expand)</strong></summary>

```text
DiriangenArchiver/
├── crates/
│   ├── diriangen-core/   # Pure-Rust archive engine (RAR4/5/7, ZIP, 7z, TAR, crypto, Reed-Solomon)
│   ├── diriangen-cli/    # Clap-based CLI with EN/ES localization and shell completions
│   └── diriangen-gui/    # Native desktop GUI built on iced (wgpu + tiny-skia fallback)
├── packaging/            # Linux .desktop, Dolphin ServiceMenus, Windows registry menu
├── fuzz/                 # cargo-fuzz targets for RAR4/RAR5/7z parsers
├── build.sh              # Interactive release builder with external incremental cache
└── install.sh            # Interactive Linux installer / uninstaller with MIME integration
```

</details>

<details>
<summary><strong>Verification & Quality Gates (click to expand)</strong></summary>

```bash
CARGO_BUILD_JOBS=4 nice -n 19 cargo test --workspace
CARGO_BUILD_JOBS=4 nice -n 19 cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
cargo deny check
```

The integration suite validates against real-world WinRAR 4/5 and `libarchive` fixtures (single, solid, PPMd7, Delta-filtered, multi-volume `part1..part3` and `.r00/.r01`, encrypted data/headers, and malicious symlink traversal archives).

</details>

---

## License & Disclaimer

Diriangen Archiver is licensed under the [MIT License](./LICENSE-MIT) (and dual-licensed `MIT OR Apache-2.0` in `Cargo.toml`).

It is an independent OpenSource project and is **not** affiliated with, endorsed by, or associated with win.rar GmbH or RARLAB. RAR creation is intentionally unsupported to respect proprietary format licensing; RAR extraction is implemented cleanly in 100% pure Rust.

