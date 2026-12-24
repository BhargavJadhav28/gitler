# gitler

Fast, private file drops between devices on the same local network.
`gitler` discovers receivers with mDNS and transfers files over encrypted QUIC.

## Install

The native release installers require no Rust, Cargo, compiler, administrator
access, or external runtime.

### Quick install

Linux or macOS:

```sh
curl -fsSL https://github.com/BhargavJadhav28/gitler/releases/latest/download/install.sh | sh
```

Windows PowerShell:

```powershell
irm https://github.com/BhargavJadhav28/gitler/releases/latest/download/install.ps1 | iex
```

### macOS

macOS 11 and newer are fully supported on both Intel (`x86_64`) and Apple
Silicon (`arm64`). Open **Terminal** and run:

```sh
curl -fsSL https://github.com/BhargavJadhav28/gitler/releases/latest/download/install.sh | sh
```

The installer detects the Mac architecture, installs the matching native binary,
and automatically configures the detected shell profile. macOS normally uses
zsh, so the PATH block is added to `~/.zshrc`. Open a new Terminal window, or
run `source ~/.zshrc`, then verify:

```sh
gitler --version
gitler --help
```

The macOS binary is not notarized, so Gatekeeper may show an “unidentified
developer” warning. Verify the release source and checksum before allowing it;
do not disable macOS security controls globally.

Normal installs automatically configure PATH when possible:

- Linux adds a managed block to `.bashrc`, `.zshrc`, or the Fish config.
- macOS adds a managed block to `.zshrc` by default (or the detected shell profile).
- Windows adds the per-user install directory to User PATH.
- If PATH cannot be changed, the installer prints copy-paste commands.
- Open a new terminal, or run the printed command, if `gitler` is not found.

The default install locations are:

- Linux/macOS: `${XDG_DATA_HOME:-$HOME/.local/share}/gitler/bin`
- Windows: `%LOCALAPPDATA%\Programs\gitler`

These commands execute code downloaded from the network. Use the inspect-first
method below when you want to review the installer before running it.

### Inspect first

Linux or macOS:

```sh
mkdir -p "$HOME/Downloads/gitler"
curl --proto '=https' --proto-redir '=https' -fsSL \
  https://github.com/BhargavJadhav28/gitler/releases/latest/download/install.sh \
  -o "$HOME/Downloads/gitler/install.sh"
cat "$HOME/Downloads/gitler/install.sh"
sh "$HOME/Downloads/gitler/install.sh"
```

Windows PowerShell:

```powershell
$installer = Join-Path $env:TEMP 'gitler-install.ps1'
Invoke-WebRequest `
  -Uri 'https://github.com/BhargavJadhav28/gitler/releases/latest/download/install.ps1' `
  -OutFile $installer
Get-Content -LiteralPath $installer
& $installer
```

### Install an exact version

Replace `vX.Y.Z` with a published stable tag. Exact installs avoid the GitHub
`latest` API lookup.

Linux or macOS:

```sh
version=vX.Y.Z
curl --proto '=https' --proto-redir '=https' -fsSL \
  "https://github.com/BhargavJadhav28/gitler/releases/download/$version/install.sh" \
  -o install.sh
sh install.sh --version "$version"
```

Windows PowerShell:

```powershell
$version = 'vX.Y.Z'
$installer = Join-Path $env:TEMP 'gitler-install.ps1'
Invoke-WebRequest `
  -Uri "https://github.com/BhargavJadhav28/gitler/releases/download/$version/install.ps1" `
  -OutFile $installer
& $installer -Version $version
```

### PATH options

Automatic PATH setup can be disabled when needed:

```sh
sh install.sh --no-modify-path
```

```powershell
& $installer -NoAddToPath
```

To explicitly require PATH setup, use `--modify-path` on Unix or
`-AddToPath` in PowerShell. The install directory is still printed so the
binary can be run directly if PATH setup is skipped.

## Use gitler

Run a receiver on one device:

```sh
gitler receive --output ./Downloads
```

Discover receivers from another device:

```sh
gitler peers
gitler peers --timeout 5
```

Send files or directories:

```sh
gitler send ./report.pdf
gitler send . --to workstation
gitler send ./report.pdf ./photos --to workstation
```

When `--to` matches a receiver's exact 12-hex ID, discovery returns
immediately; name or ID-prefix matches clamp the scan to a short settle window
so ambiguous peers are still caught.

Validate inputs and inspect the transfer manifest without connecting or using
mDNS:

```sh
gitler send ./photos --dry-run
gitler send . --dry-run --json
```

Bypass mDNS by connecting directly to a receiver's UDP address and 64-hex
SHA-256 certificate fingerprint (printed by `gitler receive`):

```sh
gitler send ./report.pdf --addr 192.168.1.20:4242 --fingerprint <64-hex>
```

Check local networking, UDP socket buffers, mDNS health, IPv4 addresses, and
firewall setup:

```sh
gitler doctor
gitler doctor --json
```

A receiver asks for approval before accepting a transfer. You can set size
limits with human-readable units (`10GiB`, `500MB`, or raw bytes; defaults are
`10GiB` per file and `50GiB` total):

```sh
gitler receive --once --max-size 2GiB --max-total-size 10GiB --output ./Downloads
```

For scripting and automation, `peers`, `doctor`, `send`, and `receive` support
`--json` (emitting JSON-line lifecycle events for `receive`). Use `-q` /
`--quiet` to suppress progress bars and non-error stdout messages (conflicts
with `--json`).

For unattended receiving, `--accept-all` skips approval. Use it only on a
trusted local network:

```sh
gitler receive --accept-all --output ./Downloads
```

Run `gitler --help`, `gitler receive --help`, `gitler send --help`, or
`gitler doctor --help` for all options. Use `-v` or `-vv` for diagnostic
logging.

## Troubleshooting

- **`gitler` is not recognized:** open a new terminal. If the installer printed
  a PATH command, run that command in the current terminal.
- **No receivers found:** ensure both devices are on the same local network,
  the receiver is running, and the firewall allows mDNS UDP `5353` and the
  receiver's displayed QUIC UDP port. Run `gitler doctor` to check local mDNS
  and UDP buffer diagnostics, or connect directly with `--addr` and
  `--fingerprint`.
- **Latest lookup fails or is rate-limited:** install an exact version with
  `--version vX.Y.Z` on Unix (which falls back to direct release download on
  HTTP 403/429 with strict `SHA256SUMS` and version verification) or
  `-Version vX.Y.Z` in PowerShell.
- **Unsupported platform:** V1 supports Windows x86_64, macOS 11+ on Intel or
  Apple Silicon, and Linux x86_64 with glibc 2.35+. Windows ARM64 and Linux
  ARM64 are not currently supported.

## Uninstall

Use the installer you downloaded, or download it again, and remove the
installer-owned PATH entry explicitly:

Unix:

```sh
sh install.sh --uninstall --remove-path
```

Windows PowerShell:

```powershell
& $installer -Uninstall -RemovePath
```

Uninstall removes only managed gitler files and an unchanged PATH entry. It
preserves unrelated files in the install directory.

## Security

Transfers use TLS 1.3 through QUIC (preferring `TLS13_AES_128_GCM_SHA256` for
hardware-accelerated LAN throughput). Receiver identity is pinned to the
SHA-256 certificate fingerprint advertised through mDNS or passed explicitly
via `--fingerprint`, and every transferred file is verified with a **BLAKE3**
digest before publication.

Received files are written to hidden sibling `.part` files that are cleaned up
automatically on error or cancellation, and published atomically without
overwriting existing files (using collision suffixes such as `name (1).ext`).
Path validation enforces symlink confinement and rejects traversal, backslash
separators, Windows reserved device names, and file/directory prefix
collisions. Untrusted peer and file names are stripped of ANSI escape
sequences, control characters, and Unicode bidi overrides before terminal
output.

mDNS itself is unauthenticated, so do not use gitler on hostile networks for
sensitive files. Review receiver prompts and use `--accept-all` only on a
trusted LAN.

### Verify release downloads

Verify downloaded release binaries against `SHA256SUMS`:

Linux:

```sh
sha256sum -c --ignore-missing SHA256SUMS
```

macOS:

```sh
shasum -a 256 -c --ignore-missing SHA256SUMS
```

Windows PowerShell:

```powershell
Get-FileHash .\gitler-vX.Y.Z-windows-x86_64.exe -Algorithm SHA256
```

To verify build and repository provenance with the GitHub CLI:

```sh
gh attestation verify ./gitler-vX.Y.Z-linux-x86_64-gnu \
  -R BhargavJadhav28/gitler
```

Report vulnerabilities through [`SECURITY.md`](SECURITY.md).

## Development

Requirements: Rust 1.88 or newer. The repository toolchain and lockfile are
pinned for reproducible checks.

```sh
cargo fmt --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
cargo build --release --all-features --locked
```

See [`docs/architecture.md`](docs/architecture.md) for design details. Maintainers
should follow the [`release checklist`](docs/release.md) when publishing a version.

## License

Licensed under either of:

- [`MIT`](LICENSE-MIT)
- [`Apache-2.0`](LICENSE-APACHE)
