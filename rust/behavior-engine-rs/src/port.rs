//! The Rust port of `src/rules/behavior_engine.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! Replace each `unimplemented!` with the port of the C function. C has no error channel:
//! return what the C code returns, and never panic (a panic aborts at the C boundary).

#![forbid(unsafe_code)]

/// Port of `bool kaal_behavior_is_supply_chain_lolbin(const char *parent_comm, const char *cmdline)` (`src/rules/behavior_engine.c:146`).
///
/// `parent_comm`: the bytes of the C string, without its NUL; `None` for `NULL`.
///
/// `cmdline`: the bytes of the C string, without its NUL; `None` for `NULL`.
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn contains_any(haystack: &[u8], needles: &[&[u8]]) -> bool {
    needles
        .iter()
        .any(|needle| contains_bytes(haystack, needle))
}

fn is_pkg_or_agent_parent(comm: Option<&[u8]>) -> bool {
    const PARENTS: &[&[u8]] = &[
        b"npm",
        b"npx",
        b"pip",
        b"pip3",
        b"uv",
        b"cargo",
        b"brew",
        b"claude",
        b"cursor",
        b"windsurf",
        b"node",
    ];
    let Some(comm) = comm else {
        return false;
    };
    !comm.is_empty() && PARENTS.contains(&comm)
}

fn is_lolbin_evasion_cmd(cmd: &[u8]) -> bool {
    const MARKERS: &[&[u8]] = &[
        b"xattr -d com.apple.quarantine",
        b"osascript -e",
        b"DYLD_INSERT_LIBRARIES",
        b"LD_PRELOAD=",
        b"LD_AUDIT=",
        b"powershell -enc",
        b"-encodedcommand",
        b"-EncodedCommand",
        b"rundll32 ",
        b"mshta ",
        b"certutil -urlcache",
        b"CreateRemoteThread",
        b"VirtualAllocEx",
    ];
    contains_any(cmd, MARKERS)
}

fn has_remote_pipe_exec(cmd: &[u8]) -> bool {
    const FETCHES: &[&[u8]] = &[b"curl ", b"wget ", b"base64 -d", b"base64 --decode"];
    const EXECS: &[&[u8]] = &[
        b"| sh",
        b"| bash",
        b"| zsh",
        b"|sh",
        b"|bash",
        b"/dev/tcp/",
        b"nc -e",
        b"ncat --exec",
        b"socat exec:",
    ];
    const DIRECT: &[&[u8]] = &[b"/dev/tcp/", b"nc -e ", b"ncat --exec", b"socat exec:"];
    (contains_any(cmd, FETCHES) && contains_any(cmd, EXECS)) || contains_any(cmd, DIRECT)
}

fn has_prompt_injection_marker(cmd: &[u8]) -> bool {
    const MARKERS: &[&[u8]] = &[
        b"ignore previous instructions",
        b"ignore all previous instructions",
        b"disregard all prior",
    ];
    contains_any(cmd, MARKERS)
}

pub fn kaal_behavior_is_supply_chain_lolbin(
    parent_comm: Option<&[u8]>,
    cmdline: Option<&[u8]>,
) -> bool {
    let Some(cmd) = cmdline else {
        return false;
    };
    if cmd.is_empty() {
        return false;
    }
    if is_lolbin_evasion_cmd(cmd) {
        return true;
    }
    is_pkg_or_agent_parent(parent_comm)
        && (has_remote_pipe_exec(cmd) || has_prompt_injection_marker(cmd))
}
