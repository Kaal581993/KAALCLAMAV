# AGENTS.md — KAAL-SHANI-Security Build & Verification Rules

## Project Identity
- Project: `KAAL-SHANI-Security` (evolved from `KAALCLAMAV` v0.2.1).
- Stack: Hybrid **Rust** (primary/2nd language for Rustyard eligibility), **C17** (kernel telemetry, `fanotify`/`inotify`, CO-RE eBPF, `/proc` hidden-PID cross-view, `libclamav` on-demand worker, `native/src/tbw.c`), and **C++20 / Qt6** (`kaal-shani-ui` over local JSON-RPC Unix socket / Named Pipe).
- Host OS for local verification: **Garuda Linux** (Arch-based, Fish shell, Konsole).

## Hard Engineering Rules
1. **No fake stubs or hidden gaps:** If a platform API is unavailable or unprivileged (e.g., `CAP_BPF`, `CAP_SYS_ADMIN`, macOS `EndpointSecurity`), log `KC_GAP` honestly and fall back cleanly.
2. **Rustyard Eligibility:** Rust must remain either the primary or second-largest language in the repository by byte count.
3. **Zero-ClamAV Fast Path:** Keep `libclamav` strictly as an on-demand worker for `--scan-full` and archive inspection. Live MCP interception, skill scanning, and hardware shields must run in Rust/C17 with low RSS.
4. **Honest Tests Only:** Do not mock away failures. Run `cargo test`, `cargo build --release`, `cmake --build`, and sanitize checks before claiming completion.
5. **Preserve Existing Assets:** Reuse C17 kernel probes (`native/src/bpf/kaal_trace.bpf.c`), `native/src/tbw.c`, `native/src/updater/updater_core.c`, and Qt6 UI components from `KAALCLAMAV` where practical.
