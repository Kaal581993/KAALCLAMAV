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
curl -fsSL https://github.com/Kaal581993/KAALCLAMAV/releases/latest/download/kaalclamav-0.2.1-Linux.deb -o kaalclamav.deb && sudo apt install ./kaalclamav.deb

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
- **Windows**: Win32 `Toolhelp32` process enumeration, Registry persistence checks (`Run`, `RunOnce`, `IFEO`), `EnumDeviceDrivers`, and `FindFirstChangeNotificationW` directory watch in [src/platform/windows/platform_win32.c](src/platform/windows/platform_win32.c). (ETW tracing, Event Log reading, and hidden-PID cross-checks are not yet implemented and emit `KC_GAP` honestly.)
- **macOS**: `libproc` process inspection, `LaunchAgent`/`LaunchDaemon` plist & `DYLD_INSERT_LIBRARIES` audits, and real `CoreServices` **FSEvents** stream watcher in [src/platform/macos/platform_macos.c](src/platform/macos/platform_macos.c). (`os_log` unified log reading and Apple-entitled `EndpointSecurity` are not enabled and emit `KC_GAP` honestly.)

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
```

### 4. SSD TBW Operation Consumption Metrics
File scanning reads data without inducing NAND flash wear. [src/tbw.c](src/tbw.c) detects **NVMe SSD**, **SATA SSD**, **HDD**, or **tmpfs** (including Btrfs subvolume resolution via `/proc/self/mountinfo`), accounts for zero-wear read bytes vs. report/updater/quarantine writes, applies WAF estimation (`1.2x`), and emits `tbw.summary` JSONL + CLI + Qt6 UI wear metrics.

---

## Measured Benchmarks

Measured on Linux `7.3.6-zen1-2-zen` (`x86_64`, NVMe SSD `nvme0n1`, `libclamav 1.5.5`, `KaalYara-Compat`) via [scripts/benchmark.sh](scripts/benchmark.sh):

| Mode / Workload | Elapsed Time | Peak RSS (Parent / Worker) | Read / Write I/O | SSD TBW Impact (`nvme0n1`) |
| --- | --- | --- | --- | --- |
| `--self-test` | `81 ms` | `3.16 MiB` / N/A | Inert marker | `0 TBW` |
| `--duration 0 --no-signatures` | `1.41 s` | `51.52 MiB` / N/A | `0.00 MiB` read / `0.190 MiB` write | `0.000000239 TBW` |
| 64 MiB Corpus (ClamAV 3.6M+ DB + YARA) | `25.27 s` | `51.82 MiB` / `976.6 MiB` | `64.00 MiB` read (`0` wear) / `0.189 MiB` write | `0.000000238 TBW` |
| `--scan-apps --max-files 50` | `75.66 s` | `51.93 MiB` / `1.05 GiB` | `459.69 MiB` read (`0` wear) / `0.187 MiB` write | `0.000000235 TBW` |

*(Compare against third-party tools in [docs/index.html](docs/index.html).)*

---

## Privileges & Honest Limitations

- **Linux**: `fanotify` requires `CAP_SYS_ADMIN`; eBPF CO-RE probes require `CAP_BPF` + `CAP_PERFMON` (or root) and BTF (`/sys/kernel/btf/vmlinux`). Unprivileged runs fall back to `inotify` + user `/proc` checks and log missing coverage as `unavailable` (`KC_GAP`) rather than claiming a clean host.
- **Windows / macOS**: Elevated privileges (`Administrator` / `sudo` + macOS Full Disk Access) are needed for cross-user process/registry/system-wide scanning.
- A compromised kernel can falsify live userland telemetry; offline hash/baseline verification (`--baseline-create` / `--baseline-check`) is recommended for high-assurance checks.

## License

Licensed under **GNU GPL-2.0-or-later** with the OpenSSL linking exception. See [LICENSE.md](LICENSE.md) and [COPYING](COPYING).
