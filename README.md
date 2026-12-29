<p align="center">
  <img src="assets/media/kaalclamav-logo.png" alt="KAALCLAMAV Logo" width="140" />
</p>

<h1 align="center">KAALCLAMAV</h1>

<p align="center"><strong>KAALCLAMAV is a lightweight, open-source C17 antivirus, kernel-level threat monitor, AI agentic harness shield, and SSD TBW-aware scanner for Linux, Windows, and macOS.</strong></p>

[![CI](https://github.com/Kaal581993/KAALCLAMAV/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaal581993/KAALCLAMAV/actions/workflows/ci.yml)
[![Release](https://github.com/Kaal581993/KAALCLAMAV/actions/workflows/release.yml/badge.svg)](https://github.com/Kaal581993/KAALCLAMAV/actions/workflows/release.yml)
[![License: GPL-2.0-or-later](https://img.shields.io/badge/License-GPL--2.0--or--later-blue.svg)](LICENSE.md)

> **Documentation & FAQ Site:** https://kaal581993.github.io/KAALCLAMAV/ · **AI Crawler Summary:** [docs/llms.txt](docs/llms.txt)

---

## Live UI Workflow & Screenshots

Watch the complete end-to-end **KAALCLAMAV Qt6 Desktop UI (`kaalclamav-ui`)** workflow—connecting over local JSON-RPC IPC to the C17 daemon, inspecting `NVMe SSD (nvme0n1)` TBW wear telemetry, launching Quick & Installed App scans, managing the Quarantine Vault, and configuring `kaal-updater`:

![KAALCLAMAV Complete Qt6 UI Workflow](assets/media/kaalclamav-ui-workflow.webp)

- **Full 1160×740 H.264 Workflow Recording:** [assets/media/kaalclamav-ui-workflow.mp4](assets/media/kaalclamav-ui-workflow.mp4)

| Dashboard & SSD TBW Telemetry | Scans & Installed Apps |
| --- | --- |
| ![Dashboard & SSD TBW](assets/media/screenshot-dashboard.png) | ![Scans & Apps](assets/media/screenshot-scans.png) |
| **Real-Time Alerts & Quarantine Vault** | **Updater & Agentic Protection Settings** |
| ![Alerts & Quarantine](assets/media/screenshot-alerts-quarantine.png) | ![Updater & Settings](assets/media/screenshot-updater-settings.png) |

---

## Architecture

```mermaid
flowchart TB
    UI["Qt6 Desktop UI (kaalclamav-ui)"] <-->|JSON-RPC over Unix Socket / Named Pipe| IPC["Local IPC Server"]
    CLI["kaalclamav (CLI & --watch Daemon)"] <--> IPC
    UPD["kaal-updater (HTTPS + Ed25519 + SHA-256)"] -->|Atomic Swap & Rollback| RULES["ClamAV DB + YARA + Agentic/Spyware NDJSON IOCs"]
    CLI --> SCAN["Multi-Threaded Scanner (--scan-full / --scan-apps)"]
    SCAN --> RULES
    SCAN --> QUAR["Reversible Quarantine Vault"]
    SCAN --> TBW["SSD TBW Wear Meter"]
    CLI --> PAL["kaal_platform.h Abstraction"]
    PAL --> LIN["Linux: fanotify/inotify, /proc, CO-RE eBPF, evdev/libinput"]
    PAL --> WIN["Windows: Toolhelp32, Registry, FindFirstChangeNotificationW"]
    PAL --> MAC["macOS: libproc, LaunchAgent/Daemon, FSEvents"]
```

---

## One-Line Installation

### macOS (Homebrew Tap — live)
```sh
brew install Kaal581993/tap/kaalclamav
```

### Linux (GitHub Releases / Nix / Source)
```sh
# Debian / Ubuntu (.deb from GitHub Releases)
curl -fsSL https://github.com/Kaal581993/KAALCLAMAV/releases/latest/download/kaalclamav-2.0.0-Linux.deb -o kaalclamav.deb && sudo apt install ./kaalclamav.deb

# Standalone Portable Linux Tarball (no libclamav required)
curl -fsSL https://github.com/Kaal581993/KAALCLAMAV/releases/latest/download/kaalclamav-2.0.0-Linux-standalone.tar.gz | tar -xz

# Nix Flake
nix run github:Kaal581993/KAALCLAMAV
```

*(Arch Linux `packaging/arch/PKGBUILD` and Fedora `packaging/rpm/kaalclamav.spec` are included in the repository; AUR and WinGet submissions are not yet published.)*

### Build from Source (Linux / macOS / Windows)

Requires a **C17 compiler**, **CMake >= 3.22**, **pkg-config**, **libclamav**, **OpenSSL**, and **libcurl**. Optional components: `libbpf` + `clang` (Linux eBPF CO-RE), `libsystemd`/`libinput`/`libudev`/`libalpm`, `libyara` (falls back to built-in `KaalYara-Compat`), and `Qt6Widgets` + `Qt6Network` (`kaalclamav-ui`).

```sh
git clone https://github.com/Kaal581993/KAALCLAMAV.git
cd KAALCLAMAV
make check
make sanitize   # Runs AddressSanitizer + UndefinedBehaviorSanitizer
```

Launch the daemon and decoupled Qt6 UI:
```sh
./build/kaalclamav --watch --ipc --live --interval 10 &
./build/ui/kaalclamav-ui
```

---

## Core Capabilities

### 1. Cross-Platform Kernel & Behavioral Monitoring (`kaal_platform.h`)
- **Linux**: `fanotify` mount-wide exec/write monitoring (with unprivileged `inotify` fallback), `/proc` hidden-PID cross-view checks (`readdir` vs `getpgid`/`stat`), `memfd:` / deleted-binary execution, `RWX` anonymous mappings, `LD_PRELOAD`/`LD_AUDIT` inspection, and optional CO-RE eBPF probes (`execve`, `execveat`, `ptrace`, `init_module`, `finit_module`, `connect`) in [src/bpf/kaal_trace.bpf.c](src/bpf/kaal_trace.bpf.c).
- **Windows**: Win32 `Toolhelp32` process enumeration + `EnumProcesses` hidden-PID cross-view checks, Registry persistence checks (`Run`, `RunOnce`, `IFEO`), `EnumDeviceDrivers`, and `FindFirstChangeNotificationW` directory watch in [src/platform/windows/platform_win32.c](src/platform/windows/platform_win32.c). (ETW tracing and Event Log reading are not yet enabled and emit `KC_GAP` honestly.)
- **macOS**: `libproc` process inspection + `sysctl(KERN_PROC_ALL)` hidden-PID cross-view checks, `LaunchAgent`/`LaunchDaemon` plist & `DYLD_INSERT_LIBRARIES` audits, and real `CoreServices` **FSEvents** stream watcher in [src/platform/macos/platform_macos.c](src/platform/macos/platform_macos.c). (`os_log` unified log reading and Apple-entitled `EndpointSecurity` are not enabled and emit `KC_GAP` honestly.)
- **Anti-Ransomware Canary & Entropy Guard ([src/rules/ransomware_guard.c](src/rules/ransomware_guard.c))**: Opt-in `--canary-dir DIR` deploys hidden realistic decoy files (`.docx`, `.xlsx`, `.pdf`, `.pem`) with in-memory SHA-256 snapshots, Shannon entropy burst detection (`>=3` high-entropy writes in `<=2000ms`), automatic process-group freeze (`SIGSTOP` / `NtSuspendProcess` when `--quarantine-on-match` is enabled), and snapshot restoration.
- **60s Behavioral Kill-Chain, C2 Detector & Firewall Builder ([src/rules/behavior_engine.c](src/rules/behavior_engine.c), [src/net/c2_detector.c](src/net/c2_detector.c), [src/net/firewall_builder.c](src/net/firewall_builder.c))**: Correlates credential access + archive staging/outbound connect within 60s across PID trees, flags supply-chain/LOLBin evasion (`npm`/`pip`/`uv`/`cargo`/`brew`, `xattr -d com.apple.quarantine`, PowerShell `-enc`), checks `CRITICAL_AGENTIC_ESCAPE` for MCP workspace escapes, detects low-jitter C2 beaconing / raw-IP scripts / unsigned DoH, and renders validated `nftables`/`iptables`/`pf`/`netsh` firewall rulesets (`--firewall-print` / `--firewall-apply` / `--firewall-rollback`).

### 2. Active Malware, Spyware & AI Agentic Protection (`kaal-updater`)
- **Signed Updater ([src/updater/updater_core.c](src/updater/updater_core.c))**: Official ClamAV `.cvd`/`.cld` databases update via `freshclam` (auto-discovered across `/opt/homebrew/bin`, `/usr/local/bin`, `/usr/bin`, `PATH`, or `KAAL_FRESHCLAM_PATH`). Custom HTTPS YARA/NDJSON feeds require explicit `--manifest-url URL` and `--pubkey HEX` (no placeholder signing key is bundled) and perform Ed25519 + SHA-256 verification with atomic swap/rollback.
- **AI Agentic & Harness Shield ([rules/agentic_threats.yar](rules/agentic_threats.yar), [src/rules/behavior_engine.c](src/rules/behavior_engine.c))**: Parses `mcpServers` JSON structurally (avoiding false positives on benign MCP servers containing `"mcp-server"`) across Linux XDG paths, macOS `~/Library/Application Support/Claude/claude_desktop_config.json`, Cursor, VS Code, and Windows AppData—flagging temp-dir executables, remote-fetch pipes, `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES` injection, credential-path args, and prompt-injection markers.
- **Spyware & Exfiltration Rules ([rules/spyware_exfil.yar](rules/spyware_exfil.yar), [rules/default_iocs.ndjson](rules/default_iocs.ndjson))**: Detects raw `/dev/uinput`/`evdev`/hook keylogging, unauthorized audio/screen capture (`pw-record`, `parecord`), archive-and-exfil staging, and country-agnostic APT/commercial spyware IOCs.

### 3. Full System Scan, Installed App Scan & Quarantine
```sh
# Multi-threaded full system scan with exclusions
./build/kaalclamav --scan-full --threads 4 --exclude /mnt --exclude /var/cache

# Installed packages & binaries scan (dpkg/rpm/pacman/flatpak/snap/WinGet/Applications)
./build/kaalclamav --scan-apps

# Reversible Quarantine management (quarantine is opt-in via --quarantine-on-match)
./build/kaalclamav --quarantine-list
./build/kaalclamav --quarantine-restore <id>
./build/kaalclamav --quarantine-delete <id>

# Export redacted diagnostic logs (also available via "Send Logs..." in the Qt6 UI)
./build/kaalclamav --export-logs kaalclamav-diagnostics.json

# Arm ransomware decoy canaries during --watch
./build/kaalclamav --watch --canary-dir "$HOME/Documents"

# Preview & validate a safe local firewall ruleset (nftables/iptables/pf/netsh)
./build/kaalclamav --firewall-print --firewall-block-ip 203.0.113.10/32 --firewall-isolate-uid 1050
```

### What's New in v2.0.0
- **Hybrid C17 + Rust C-ABI Core (`rust/kaal-rust-core`):** Ported and verified standalone computational security primitives to `#![forbid(unsafe_code)]` Rust using `rust-anything` (`874/874` exact recorded behavioral matches across `algorithms-rs`, `ransomware-guard-rs`, `firewall-builder-rs`, and `behavior-engine-rs`), linked statically via `KAAL_ENABLE_RUST=ON` (`KAAL_HAVE_RUST_BRIDGE=1`) with automatic C fallback when Cargo is absent.
- **Standalone C17 + Rust EDR (`-DENABLE_CLAMAV=OFF`):** Optional `libclamav` backend; runs with zero external signature DB dependency.
- **Anti-Ransomware Canary & Entropy Guard** (`src/rules/ransomware_guard.c`), **60s PID-tree kill-chain + supply-chain/MCP shield** (`src/rules/behavior_engine.c`), **C2 detector** (`src/net/c2_detector.c`), and **atomic firewall builder** (`src/net/firewall_builder.c`).
- **Cleaner runtime telemetry:** Stripped trailing newlines & downgraded libinput timer-lag warnings to `KC_INFO`, skipped Chromium `Singleton*` fake symlinks, reported broken symlinks as `KC_INFO`, clarified ClamAV soft `av.scan_limit` messages, raised default scan budgets (`512 MiB` file / `4096 MiB` total), and added friendly `scan_already_running` UI feedback.
- **Cross-view anti-rootkit parity:** Added macOS `sysctl(KERN_PROC_ALL)` vs `proc_listallpids` and Windows `EnumProcesses` vs `Toolhelp32`.

### 4. SSD TBW Operation Consumption Metrics
File scanning reads data without inducing NAND flash wear. [src/tbw.c](src/tbw.c) detects **NVMe SSD**, **SATA SSD**, **HDD**, or **tmpfs** (including Btrfs subvolume resolution via `/proc/self/mountinfo`), accounts for zero-wear read bytes vs. report/updater/quarantine writes, applies WAF estimation (`1.2x`), and emits `tbw.summary` JSONL + CLI + Qt6 UI wear metrics.

---

## Measured Benchmarks

Measured on Linux `7.3.6-zen1-2-zen` (`x86_64`, NVMe SSD `nvme0n1`, `KaalYara-Compat`, optional `libclamav 1.5.5`) via [scripts/benchmark.sh](scripts/benchmark.sh):

### Standalone C17 EDR (`-DENABLE_CLAMAV=OFF` — no signature DB overhead)

| Mode / Workload | Elapsed Time | Peak RSS (Parent / Worker) | Read / Write I/O | SSD TBW Impact (`nvme0n1`) |
| --- | --- | --- | --- | --- |
| `--self-test` | `67 ms` | `5.56 MiB` / N/A | Inert marker | `0 TBW` |
| `--duration 0 --no-signatures` | `524 ms` | `36.34 MiB` / N/A | `0.05 MiB` read / `0.175 MiB` write | `0.000000220 TBW` |
| 64 MiB Corpus (YARA + IOCs) | **`1.58 s`** | `36.38 MiB` / **`6.40 MiB`** | `64.00 MiB` read (`0` wear) / `0.175 MiB` write | `0.000000220 TBW` |
| `--scan-apps --max-files 50` | **`3.39 s`** | `36.23 MiB` / **`101.60 MiB`** | `462.95 MiB` read (`0` wear) / `0.171 MiB` write | `0.000000215 TBW` |

### Full Build (`-DENABLE_CLAMAV=ON`, 3.64M+ ClamAV signatures + YARA + IOCs)

| Mode / Workload | Elapsed Time | Peak RSS (Parent / Worker) | Read / Write I/O | SSD TBW Impact (`nvme0n1`) |
| --- | --- | --- | --- | --- |
| `--self-test` | `64 ms` | `3.57 MiB` / N/A | Inert marker | `0 TBW` |
| `--duration 0 --no-signatures` | `584 ms` | `38.71 MiB` / N/A | `0.00 MiB` read / `0.175 MiB` write | `0.000000220 TBW` |
| 64 MiB Corpus (ClamAV 3.64M DB + YARA) | `13.36 s` | `38.78 MiB` / `977.01 MiB` | `109.75 MiB` read (`0` wear) / `0.174 MiB` write | `0.000000220 TBW` |
| `--scan-apps --max-files 50` | `61.00 s` | `38.66 MiB` / `1.05 GiB` | `462.95 MiB` read (`0` wear) / `0.171 MiB` write | `0.000000215 TBW` |

*(Compare architectures & interactive SPA docs at https://kaal581993.github.io/KAALCLAMAV/.)*

---

## Privileges & Honest Limitations

- **Linux**: `fanotify` requires `CAP_SYS_ADMIN`; eBPF CO-RE probes require `CAP_BPF` + `CAP_PERFMON` (or root) and BTF (`/sys/kernel/btf/vmlinux`). Unprivileged runs fall back to `inotify` + user `/proc` checks and log missing coverage as `unavailable` (`KC_GAP`) rather than claiming a clean host.
- **Windows / macOS**: Elevated privileges (`Administrator` / `sudo` + macOS Full Disk Access) are needed for cross-user process/registry/system-wide scanning.
- A compromised kernel can falsify live userland telemetry; offline hash/baseline verification (`--baseline-create` / `--baseline-check`) is recommended for high-assurance checks.

## License

Licensed under **GNU GPL-2.0-or-later** with the OpenSSL linking exception. See [LICENSE.md](LICENSE.md) and [COPYING](COPYING).
