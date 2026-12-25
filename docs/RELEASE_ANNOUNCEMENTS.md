# KAALCLAMAV v0.2.0 Release Announcement Drafts

## Hacker News (Show HN)

**Title**: `Show HN: KAALCLAMAV – Lightweight C17 antivirus, eBPF/fanotify monitor, and AI agentic threat shield`

**Text**:
Hi HN, I built KAALCLAMAV (GPL-2.0-or-later), a cross-platform C17 security suite with a decoupled Qt6 UI over local JSON-RPC IPC.

It started as a diagnostic tool (`KaalClam`) combining `libclamav` with `/proc` and `libinput` checks, and evolved into:
- Cross-platform kernel/system monitoring (`kaal_platform.h`): Linux `fanotify`/`inotify`, `/proc` hidden-PID cross-checks, optional CO-RE eBPF (`execve`, `ptrace`, `init_module`, `connect`), plus Windows Win32/Registry/ETW and macOS `libproc`/Launchd adapters.
- `kaal-updater`: HTTPS + Ed25519 + SHA-256 atomic rule/feed updater targeting malware, spyware, and AI agentic harness risks (MCP config abuse, prompt-injection shell droppers, shell-spawning loops, credential harvesting, C2 beaconing).
- `--scan-full` (multi-threaded), `--scan-apps` (`dpkg`/`rpm`/`pacman`/Flatpak/Snap/Winget/`/Applications`), opt-in Quarantine Vault, and **SSD TBW consumption telemetry** so you can verify read-only scans incur zero NAND wear.

Repo & benchmarks: https://github.com/Kaal581993/KAALCLAMAV

---

## Reddit (`r/linux`, `r/netsec`, `r/cybersecurity`)

**Title**: `KAALCLAMAV v0.2.0: Open-source C17 antivirus + eBPF/fanotify monitor + AI agentic threat detection + SSD TBW wear meter (Qt6 UI)`

**Body**:
Just released **KAALCLAMAV v0.2.0** (GPL-2.0-or-later):
- **Core in C17** (~51.5 MiB RAM for live kernel/process telemetry without signatures; isolated worker for ClamAV + YARA scanning)
- **Kernel & Behavioral Hooks**: Linux `fanotify`/CO-RE eBPF + hidden-PID & `LD_PRELOAD` checks (graceful fallback when unprivileged)
- **Agentic & Spyware Protection**: Signed `kaal-updater` feeds + rules for MCP/prompt-injection abuse, runaway shell loops, credential theft, and spyware
- **Installed App Integrity (`--scan-apps`)**: Enumerates `pacman`/`dpkg`/`rpm`/Flatpak/Snap and flags world-writable or unusual SUID binaries
- **SSD TBW Wear Meter**: Detects NVMe/SATA SSDs (including Btrfs subvolumes) and tracks exact TBW consumed per scan

Install/build instructions, UI workflow video, and benchmarks: https://github.com/Kaal581993/KAALCLAMAV

---

## X / Twitter Thread

1/ Introducing KAALCLAMAV v0.2.0 — an open-source C17 antivirus, eBPF/fanotify kernel monitor, AI agentic threat shield, and SSD TBW-aware scanner for Linux, Windows & macOS.
Repo: https://github.com/Kaal581993/KAALCLAMAV

2/ What makes it different:
- Pure C17 hardened core + decoupled Qt6 UI over local IPC
- Signed Ed25519+SHA-256 updater (`kaal-updater`)
- Rules for MCP/prompt-injection droppers, shell loops & spyware
- `--scan-apps` across dpkg/rpm/pacman/Flatpak/Snap/Winget
- Live SSD TBW wear metering (0 NAND wear for read-only scans)
