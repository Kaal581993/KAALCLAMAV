<p align="center">
  <img src="assets/media/kaalclamav-logo.png" alt="KAAL-SHANI-Security Logo" width="136" />
</p>

<h1 align="center">KAAL-SHANI-Security</h1>

<p align="center"><strong>Local AI-agent config scanner, JSON-RPC tool-call policy proxy, `/proc` device monitor &amp; optional ClamAV wrapper — Rust + C17 + Qt6.</strong></p>

[![CI](https://github.com/Kaal581993/KAAL_SHANI_Security_Agent/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaal581993/KAAL_SHANI_Security_Agent/actions/workflows/ci.yml)
[![Release](https://github.com/Kaal581993/KAAL_SHANI_Security_Agent/actions/workflows/release.yml/badge.svg)](https://github.com/Kaal581993/KAAL_SHANI_Security_Agent/actions/workflows/release.yml)
[![License: GPL-2.0-or-later](https://img.shields.io/badge/License-GPL--2.0--or--later-blue.svg)](LICENSE.md)

> **Repository:** https://github.com/Kaal581993/KAAL_SHANI_Security_Agent · **Stack:** Rust (Cargo workspace) · C17 (`native/`) · Qt6 C++ (`kaal-shani-ui`) · **Zero Python**

---

## Live UI Workflow & Screenshots

Recorded continuously from the live **`kaal-shani-ui`** Qt6 desktop window connected to the native C17 daemon over its local JSON-RPC Unix socket (real mouse interaction, **not** a screenshot compilation):

![KAAL-SHANI-Security Complete Live Qt6 UI Workflow](assets/media/kaal-shani-ui-workflow.webp)

- **Full H.264 Recording (1160×740 @ 24 fps):** [assets/media/kaal-shani-ui-workflow.mp4](assets/media/kaal-shani-ui-workflow.mp4)

| Dashboard & SSD TBW Telemetry | Scans, Apps & Live Activity Log |
| --- | --- |
| ![Dashboard & SSD TBW](assets/media/screenshot-dashboard.png) | ![Scans & Apps](assets/media/screenshot-scans.png) |
| **Alerts, Dismiss/Clear & Quarantine Vault** | **Updater, Custom Feed & Settings** |
| ![Alerts & Quarantine](assets/media/screenshot-alerts-quarantine.png) | ![Updater & Settings](assets/media/screenshot-updater-settings.png) |

---

## Architecture

```mermaid
flowchart TB
    subgraph RUST["Rust Fast Path (Zero-ClamAV, pure std)"]
        CLI["kaal-shani CLI"]
        CORE["shani-core: skill_guard, redact, IPC client"]
        MCP["shani-mcp-proxy: stdio/HTTP MCP firewall"]
        NET["shani-netguard: SHA-256, EICAR, pkg & egress guard"]
        HW["shani-hwshield: /dev/video*, /dev/snd/pcm*c, wl*"]
    end
    subgraph NATIVE["Native C17 Telemetry & On-Demand Worker (native/)"]
        DAEMON["kaalclamav daemon + IPC"]
        KERNEL["fanotify/inotify, /proc hidden-PID, CO-RE eBPF"]
        TBW["native/src/tbw.c SSD TBW meter"]
        CLAM["Optional libclamav worker (--scan-full / --clamav-worker)"]
    end
    UI["Qt6 Desktop UI (kaal-shani-ui)"] <-->|JSON-RPC Unix Socket / Named Pipe| DAEMON
    CLI --> CORE
    CLI --> HW
    CLI --> NET
    MCP --> CORE
    CORE <-->|JSON-RPC IPC| DAEMON
    NET -.->|On-demand only| CLAM
    DAEMON --> KERNEL
    DAEMON --> TBW
```

`libclamav` is kept strictly as an **optional pluggable backend** for on-demand full-system and archive scans (`--clamav-worker` / `-DENABLE_CLAMAV=ON`). Live MCP interception, skill remediation, hardware privacy monitoring, and outbound secret-leak checks run natively in Rust/C17 with low RSS and zero cloud telemetry.

---

## Core Capabilities

- **Skill, Instruction & Plugin Guard (`crates/shani-core/src/skill_guard.rs`):** Recursively scans `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `mcpServers` JSON configs, and local plugins for zero-width/BOM/bidi Unicode injections (`\u{200B}`, `\u{200C}`, `\u{200D}`, `\u{FEFF}`), remote pipe-to-shell (`curl|sh`, `wget|bash`), unpinned `npx -y @latest`, and `.ssh`/`.aws`/`.env` credential exfiltration. `--remediate` backs up originals to a reversible vault, strips hidden payloads, and emits JSON or SARIF v2.1.0 reports.
- **MCP Tool-Call Policy Proxy (`crates/shani-mcp-proxy`):** Intercepts `stdio` and loopback HTTP JSON-RPC tool calls (`read_file`, `execute_command`, `fetch_url`, `install_package`) for **Claude Code**, **OpenAI Codex**, **AGV**, and **Cursor** using a strict RFC 8259 JSON parser (`crates/shani-core/src/json.rs`) that preserves duplicate keys, decodes `\uXXXX`/surrogate escapes in keys and values, inspects nested arrays and camelCase path parameters (`filePath`, `workingDirectory`, `uri`, etc.), blocks symlinked-parent escapes even for non-existent files, and fails closed on truncated/chunked HTTP bodies. Redacts secrets/PII in tool responses and returns JSON-RPC `-32001` on alert or malformed input. *(Application-layer filter only; pair with OS sandboxing below.)*
- **Device & Interface Snapshot Monitor (`crates/shani-hwshield`):** Enumerates `/dev/video*` webcam nodes, `/dev/snd/pcm*c` capture nodes, PipeWire/PulseAudio sockets, recording processes (`pw-record`, `parecord`, `ffmpeg`, `arecord`), and per-interface wireless status (`operstate`, default-route membership from `/proc/net/{route,ipv6_route}`, and sysfs `tx_bytes`/`rx_bytes` counters). Non-loopback host TCP counts are reported separately across all interfaces and never attributed solely to Wi-Fi.
- **Inbound/Outbound NetGuard (`crates/shani-netguard`):** Pure-Rust FIPS-180-4 SHA-256 hashing, inert EICAR check, package manifest checks (`package.json` lifecycle scripts, `setup.py`, `build.rs`), outbound secret-leak blocking, and optional on-demand `clamscan` worker.
- **MCP & Untrusted Tool Safety-Net (`native/src/mcp_guard.c`, `native/include/mcp_guard.h`):** Pre-execution static/supply-chain audit (`kaal mcp-audit`) across macOS/Linux/Windows MCP client configs, `package.json` lifecycle hooks, `pyproject.toml`/`setup.py`, embedded Mach-O/ELF/PE binaries in `node_modules`/`assets`, tool-poisoning tags (`<IMPORTANT>`, zero-width Unicode), and unauthorized webhook domains. Includes runtime process-tree containment (`SIGSTOP` / `NtSuspendProcess` on credential/canary access by MCP runners), safe removal with `.bak` config pruning (`kaal mcp-remove <server> --quarantine`), and non-executable quarantine vault manifests with SSD TBW metering.
- **Packet/Intrusion Inspector, Sniffer & Rootkit Heuristics (`native/src/net/ids_sniffer.c`, `native/include/kaal_ids.h`):** Strictly bounds-checked Ethernet (incl. 802.1Q/QinQ), IPv4/IPv6, ARP, TCP, UDP, DNS qname (loop-protected), TLS ClientHello SNI, and HTTP `Host:` parser. Detects SYN port scans, ARP MAC flips, high-entropy DNS tunneling, cleartext credential leaks (values redacted), reverse-shell payloads, promiscuous/`AF_PACKET` sniffers, `/etc/ld.so.preload`, known rootkit LKM names, and `memfd:` execution. Supports offline `.pcap` replay (`--pcap FILE`), live Linux `AF_PACKET` capture (`--sniff-sec`, honest `KC_GAP` without `CAP_NET_RAW`), and opt-in safe quarantine for confirmed IOC artifact matches (`--artifacts DIR --ioc-file FILE --quarantine`). *(Public IOCs and heuristics only — not a guarantee against zero-day kernel/Pegasus implants.)*
- **Native C17 Kernel Telemetry & SSD TBW (`native/`):** Preserves `native/src/bpf/kaal_trace.bpf.c`, `native/src/tbw.c`, `native/src/updater/updater_core.c`, `native/rules/agentic_threats.yar`, anti-ransomware canaries, 60s kill-chain correlation, and the Qt6 desktop UI (`kaal-security-agent-ui`).

---

## Quick Installation

### Automated Cross-Platform Installers
- **Linux (Arch/Garuda/Debian/Ubuntu/Fedora/openSUSE/Alpine) & macOS:**
  ```sh
  ./scripts/install.sh
  ```
- **Windows (PowerShell / cmd):**
  ```bat
  scripts\install.bat
  ```

### Garuda Linux / Arch Linux (Fish Shell)
```fish
sudo pacman -S --needed base-devel cmake clang llvm libbpf clamav yara openssl curl qt6-base rustup
cargo build --release --workspace
cmake -B build-native -S native -DCMAKE_BUILD_TYPE=Release
cmake --build build-native -j (nproc)
install -m 755 target/release/{kaal-shani,shani-mcp-proxy,shani-netguard,shani-hwshield} ~/.local/bin/
cmake --install build-native --prefix ~/.local
fish_add_path ~/.local/bin
```

---

## Usage Examples

```sh
# Hardware privacy snapshot (Webcam / Mic / Wi-Fi / unauthorized recorders)
kaal-shani --shield all

# Scan & remediate AI agent skills/configs (with reversible backup + SARIF report)
kaal-shani --scan-skills ~/.config ~/.cursor /path/to/repo --remediate --sarif

# Scan a downloaded file/archive (SHA-256 + EICAR + agentic rules; add --clamav-worker if desired)
kaal-shani --netguard-scan ./download.sh

# Audit configured MCP clients or a local MCP repo/package.json before execution
kaal mcp-audit
kaal mcp-audit /path/to/untrusted-mcp --json
kaal mcp-audit --fix

# Safely kill, prune config (creates .bak backup), and quarantine only standalone server binaries
# (never auto-quarantines argument dirs like `server-filesystem /home/user/project`).
kaal mcp-remove <server-name> --quarantine
# Optional explicit target quarantine & restore:
kaal mcp-remove <server-name> --quarantine --quarantine-target /path/to/evil-mcp
kaal mcp-restore <quarantine-id>

# Wrap an MCP server behind the live stdio firewall
shani-mcp-proxy --mode stdio --client claude --workspace "$PWD" -- npx -y @modelcontextprotocol/server-filesystem "$PWD"

# Active packet/intrusion, sniffer, rootkit & IOC audit (offline PCAP or live CAP_NET_RAW)
kaal ids-audit
kaal ids-audit --pcap capture.pcap --ioc-file iocs.ndjson
kaal ids-audit --artifacts /path/to/suspicious-dir --ioc-file iocs.ndjson --quarantine

# Start native C17 daemon + Qt6 UI
kaal-security-agent --watch --ipc &
kaal-security-agent-ui
```

---

## Confining Jailbroken or Adversarial MCP Clients (Defense in Depth)

JSON-RPC proxy filtering **cannot** by itself completely confine a jailbroken MCP client or an arbitrary shell/interpreter running with full user privileges (because of TOCTOU races, indirect shell commands, dynamic imports, and symlink swaps). KAAL-SHANI-Security therefore treats confinement as a **three-layer boundary**:

1. **Layer 1 — Strict Fail-Closed JSON-RPC Firewall (`shani-mcp-proxy`):**
   - Full zero-dependency RFC 8259 parser (`crates/shani-core/src/json.rs`) that rejects malformed/truncated/oversized payloads, catches duplicate keys (`{"path":"ok","path":"/etc/passwd"}`, duplicate `method`), decodes `\uXXXX` and UTF-16 surrogates in both keys and values, inspects array values and camelCase path keys (`filePath`, `workingDirectory`, `fileUri`), and validates canonicalized nearest-existing-ancestor paths (blocking new files written via symlinked parent directories and dangling symlinks).
   - Loopback HTTP proxy reads full headers and exact `Content-Length` bodies with timeouts, rejecting chunked or truncated bodies fail-closed (`400 Bad Request`, `"decision":"block"`).
2. **Layer 2 — Mandatory OS-Level Sandbox (the real security boundary):**
   - Never rely on prompt rules or JSON inspection alone when executing untrusted MCP servers. Always launch the MCP server process inside a least-privilege OS sandbox restricting filesystem access to the workspace and disabling network egress unless explicitly required:
     - **Linux (Bubblewrap example):**
       ```sh
       bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
         --proc /proc --dev /dev --tmpfs /tmp --unshare-net --die-with-parent \
         --bind "$PWD" "$PWD" --chdir "$PWD" \
         -- shani-mcp-proxy --mode stdio --client claude --workspace "$PWD" -- npx -y @modelcontextprotocol/server-filesystem "$PWD"
       ```
     - **macOS:** Run inside a Seatbelt (`sandbox-exec`) profile denying reads to `~/.ssh`, `~/.aws`, Keychain, and browser DBs, allowing writes only to the workspace.
     - **Windows:** Launch inside a restricted-token Job Object with ACL deny rules on `%USERPROFILE%\.ssh`, `%APPDATA%` credentials, and browser profiles.
3. **Layer 3 — Runtime Process-Tree Containment (`kaal-security-agent`):**
   - `native/src/mcp_guard.c` monitors MCP runner trees (`node`, `npx`, `uvx`, `python`, `deno`) via OS telemetry (`fanotify`/eBPF on Linux, `FSEvents`/`libproc` on macOS, directory/process checks on Windows), freezes violating process groups (`SIGSTOP` / `NtSuspendProcess`) on credential or canary access, and requires explicit targeting (`--quarantine-target`) before moving any directory into quarantine (with `kaal mcp-restore <id>` for full rollback).

> **MSRV:** Both the Rust workspace (`crates/*`) and the C-ABI bridge (`rust/*`) target **Rust 1.85 / edition 2021**.

---

## Measured Benchmarks (Linux `x86_64`, NVMe SSD `nvme0n1`)

| Workload | Standalone (`ENABLE_CLAMAV=OFF`) | Full (`ENABLE_CLAMAV=ON`, 3.64M DB) | SSD TBW Wear |
| --- | :---: | :---: | :---: |
| `--self-test` | `67 ms` · `5.56 MiB` RSS | `64 ms` · `3.57 MiB` RSS | `0 TBW` |
| Snapshot (`--no-signatures`) | `524 ms` · `36.34 MiB` RSS | `584 ms` · `38.71 MiB` RSS | `0.000000220 TBW` |
| 64 MiB Corpus | **`1.58 s`** · `36.38 / 6.40 MiB` | `13.36 s` · `38.78 / 977.01 MiB` | `0.000000220 TBW` |
| `--scan-apps` (50 pkgs, `462.95 MiB` read) | **`3.39 s`** · `36.23 / 101.60 MiB` | `61.00 s` · `38.66 MiB / 1.05 GiB` | `0.000000215 TBW` |

---

## Honest Limitations (`KC_GAP`)

- **Unprivileged Linux:** Reading other users' `/proc/<pid>/fd` requires elevated privileges; `fanotify` needs `CAP_SYS_ADMIN` and eBPF needs `CAP_BPF`/`CAP_PERFMON`. Missing visibility is emitted honestly as `KC_GAP`.
- **macOS:** `CoreServices` `FSEvents`, `libproc`, and `sysctl(KERN_PROC_ALL)` are active; Apple-entitled `EndpointSecurity` and `os_log` emit `KC_GAP`.
- **Windows:** `Toolhelp32`, `EnumProcesses` cross-view checks, Registry audits, and directory watching are active; Named Pipe Rust IPC, ETW, and Event Log emit `KC_GAP`.
- **Note on `AGENTS.md`:** Keeping [AGENTS.md](AGENTS.md) in a security repository is recommended alongside [SECURITY.md](SECURITY.md) — `AGENTS.md` enforces engineering guardrails for AI coding agents (no fake stubs, honest `KC_GAP`, mandatory test verification), while `SECURITY.md` governs human vulnerability disclosure.

## Rustyard Eligibility

Rust (`crates/` + `rust/`) is the **second-largest programming language** in the repository by byte count (see [packaging/rustyard/kaal-shani-security.toml](packaging/rustyard/kaal-shani-security.toml)).

## License

Licensed under **GNU GPL-2.0-or-later** with the OpenSSL linking exception. See [LICENSE.md](LICENSE.md) and [COPYING](COPYING).
