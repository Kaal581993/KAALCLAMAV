//! Hardware privacy shield monitoring Webcam, Microphone, and Wi-Fi egress.
//!
//! Never fakes sensor telemetry: unreadable `/proc/<pid>/fd` or unsupported OS APIs
//! are reported explicitly as `KC_GAP` findings.

use shani_core::{Finding, Severity};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceHolder {
    pub pid: u32,
    pub comm: String,
    pub device: String,
}

#[derive(Debug, Clone)]
pub struct HardwareSnapshot {
    pub video_nodes: Vec<String>,
    pub mic_capture_nodes: Vec<String>,
    pub audio_server_sockets: Vec<String>,
    pub wifi_interfaces: Vec<String>,
    pub active_tcp_established: usize,
    pub webcam_holders: Vec<DeviceHolder>,
    pub mic_holders: Vec<DeviceHolder>,
    pub unauthorized_recorders: Vec<DeviceHolder>,
    pub fd_denied_count: usize,
    pub findings: Vec<Finding>,
}

const RECORDER_PROCS: &[&str] = &["pw-record", "parecord", "ffmpeg", "arecord"];

/// Capture a live privacy/hardware snapshot on Linux with optional recorder allowlist.
pub fn capture_snapshot() -> HardwareSnapshot {
    capture_snapshot_with_allowlist(&[])
}

pub fn capture_snapshot_with_allowlist(allowed_recorders: &[&str]) -> HardwareSnapshot {
    let mut snap = HardwareSnapshot {
        video_nodes: Vec::new(),
        mic_capture_nodes: Vec::new(),
        audio_server_sockets: Vec::new(),
        wifi_interfaces: Vec::new(),
        active_tcp_established: 0,
        webcam_holders: Vec::new(),
        mic_holders: Vec::new(),
        unauthorized_recorders: Vec::new(),
        fd_denied_count: 0,
        findings: Vec::new(),
    };

    #[cfg(target_os = "linux")]
    {
        snap.video_nodes = list_matching_dev("/dev", "video", "");
        snap.mic_capture_nodes = list_matching_dev("/dev/snd", "pcm", "c");
        snap.audio_server_sockets = detect_audio_sockets();
        snap.wifi_interfaces = detect_wifi_interfaces();
        snap.active_tcp_established =
            count_established_tcp("/proc/net/tcp") + count_established_tcp("/proc/net/tcp6");

        scan_proc_holders(&mut snap, allowed_recorders);

        for h in &snap.webcam_holders {
            snap.findings.push(Finding::new(
                Severity::Review,
                "hwshield.webcam_active",
                format!("pid={} {}", h.pid, h.comm),
                format!("Process holds open webcam device {}", h.device),
            ));
        }
        for h in &snap.mic_holders {
            snap.findings.push(Finding::new(
                Severity::Review,
                "hwshield.mic_active",
                format!("pid={} {}", h.pid, h.comm),
                format!("Process holds open microphone capture device {}", h.device),
            ));
        }
        for r in &snap.unauthorized_recorders {
            snap.findings.push(Finding::new(
                Severity::Alert,
                "hwshield.unauthorized_recorder",
                format!("pid={} {}", r.pid, r.comm),
                format!("Non-allowlisted recording process '{}' active ({})", r.comm, r.device),
            ));
        }
        if snap.fd_denied_count > 0 {
            snap.findings.push(Finding::new(
                Severity::Gap,
                "hwshield.proc_fd_partial",
                "/proc",
                format!(
                    "{} process fd directories could not be inspected without elevated privileges",
                    snap.fd_denied_count
                ),
            ));
        }
        if !snap.wifi_interfaces.is_empty() && snap.active_tcp_established > 0 {
            snap.findings.push(Finding::new(
                Severity::Info,
                "hwshield.wifi_egress_summary",
                snap.wifi_interfaces.join(","),
                format!(
                    "established_tcp_sockets={} video_nodes={} mic_capture_nodes={} audio_sockets={}",
                    snap.active_tcp_established,
                    snap.video_nodes.len(),
                    snap.mic_capture_nodes.len(),
                    snap.audio_server_sockets.len()
                ),
            ));
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        snap.findings.push(Finding::new(
            Severity::Gap,
            "hwshield.platform_unavailable",
            std::env::consts::OS,
            "Webcam/Mic/Wi-Fi /proc fd enumeration is Linux-only; OS-native privacy APIs not yet enabled",
        ));
    }

    snap
}

/// Returns true if `path` is a Linux V4L2 camera node (`/dev/video*`).
pub fn is_video_device(path: &str) -> bool {
    path.starts_with("/dev/video") && path[10..].chars().all(|c| c.is_ascii_digit()) && path.len() > 10
}

/// Returns true if `path` is an ALSA capture PCM node (`/dev/snd/pcm*c`).
pub fn is_mic_capture_device(path: &str) -> bool {
    path.starts_with("/dev/snd/pcm") && path.ends_with('c')
}

#[cfg(target_os = "linux")]
fn list_matching_dev(dir: &str, prefix: &str, suffix: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with(prefix) && name.ends_with(suffix) {
            out.push(format!("{dir}/{name}"));
        }
    }
    out.sort();
    out
}

#[cfg(target_os = "linux")]
fn detect_audio_sockets() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        for cand in ["pipewire-0", "pulse/native"] {
            let p = Path::new(&xdg).join(cand);
            if p.exists() {
                out.push(p.display().to_string());
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn detect_wifi_interfaces() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if e.path().join("wireless").exists() {
                out.push(name);
            }
        }
    }
    if out.is_empty() {
        if let Ok(txt) = fs::read_to_string("/proc/net/wireless") {
            for line in txt.lines().skip(2) {
                if let Some((iface, _)) = line.split_once(':') {
                    let trimmed = iface.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_string());
                    }
                }
            }
        }
    }
    out.sort();
    out
}

#[cfg(target_os = "linux")]
fn count_established_tcp(proc_net_path: &str) -> usize {
    let Ok(txt) = fs::read_to_string(proc_net_path) else {
        return 0;
    };
    txt.lines()
        .skip(1)
        .filter(|line| line.split_whitespace().nth(3) == Some("01"))
        .count()
}

#[cfg(target_os = "linux")]
fn scan_proc_holders(snap: &mut HardwareSnapshot, allowed_recorders: &[&str]) {
    let Ok(proc_entries) = fs::read_dir("/proc") else {
        snap.findings.push(Finding::new(
            Severity::Gap,
            "hwshield.proc_unreadable",
            "/proc",
            "Cannot list /proc",
        ));
        return;
    };

    for entry in proc_entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let comm = fs::read_to_string(entry.path().join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "?".to_string());
        if RECORDER_PROCS.contains(&comm.as_str()) && !allowed_recorders.contains(&comm.as_str()) {
            snap.unauthorized_recorders.push(DeviceHolder {
                pid,
                comm: comm.clone(),
                device: "audio/video-recorder".to_string(),
            });
        }
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            snap.fd_denied_count += 1;
            continue;
        };

        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let t = target.display().to_string();
            if is_video_device(&t) {
                snap.webcam_holders.push(DeviceHolder {
                    pid,
                    comm: comm.clone(),
                    device: t,
                });
            } else if is_mic_capture_device(&t) {
                snap.mic_holders.push(DeviceHolder {
                    pid,
                    comm: comm.clone(),
                    device: t,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_video_and_mic_nodes() {
        assert!(is_video_device("/dev/video0"));
        assert!(is_video_device("/dev/video12"));
        assert!(!is_video_device("/dev/videoctl"));
        assert!(is_mic_capture_device("/dev/snd/pcmC0D0c"));
        assert!(!is_mic_capture_device("/dev/snd/pcmC0D0p"));
    }

    #[test]
    fn snapshot_runs_without_panicking() {
        let snap = capture_snapshot();
        // Either we have real Linux observations or an honest KC_GAP on other OSes.
        let _ = snap.active_tcp_established;
        let _ = snap.findings.len();
    }
}
