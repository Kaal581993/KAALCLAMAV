//! Hardware privacy & host interface monitor (webcam, microphone, and wireless interface counters).
//!
//! Never fakes sensor telemetry or attributes machine-wide sockets to Wi-Fi:
//! - Wireless interfaces are checked for `operstate == "up"`, default-route membership,
//!   and kernel `/sys/class/net/<iface>/statistics/{tx,rx}_{bytes,packets}` counters.
//! - Host TCP socket counts exclude loopback and are reported separately as host-wide
//!   (all non-loopback interfaces), never attributed solely to Wi-Fi.
//! - Unreadable `/proc/<pid>/fd` or unsupported OS APIs are emitted explicitly as `KC_GAP`.

use shani_core::{Finding, Severity};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceHolder {
    pub pid: u32,
    pub comm: String,
    pub device: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiInterfaceStats {
    pub name: String,
    pub operstate: String,
    pub is_up: bool,
    pub has_default_route: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

#[derive(Debug, Clone)]
pub struct HardwareSnapshot {
    pub video_nodes: Vec<String>,
    pub mic_capture_nodes: Vec<String>,
    pub audio_server_sockets: Vec<String>,
    pub wifi_interfaces: Vec<String>,
    pub wifi_stats: Vec<WifiInterfaceStats>,
    pub default_route_ifaces: Vec<String>,
    /// Non-loopback ESTABLISHED TCP sockets across ALL host interfaces (Ethernet, Wi-Fi, VPN, etc.).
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
        wifi_stats: Vec::new(),
        default_route_ifaces: Vec::new(),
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
        let default_routes = detect_default_route_interfaces();
        snap.default_route_ifaces = default_routes.iter().cloned().collect();
        snap.wifi_interfaces = detect_wifi_interfaces();
        snap.wifi_stats = snap
            .wifi_interfaces
            .iter()
            .map(|name| read_wifi_stats(name, default_routes.contains(name)))
            .collect();
        snap.active_tcp_established =
            count_non_loopback_established_tcp("/proc/net/tcp", false)
                + count_non_loopback_established_tcp("/proc/net/tcp6", true);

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
        for ws in &snap.wifi_stats {
            snap.findings.push(Finding::new(
                Severity::Info,
                "hwshield.wifi_interface_stats",
                &ws.name,
                format!(
                    "operstate={} default_route={} tx_bytes={} rx_bytes={} tx_packets={} rx_packets={}",
                    ws.operstate,
                    ws.has_default_route,
                    ws.tx_bytes,
                    ws.rx_bytes,
                    ws.tx_packets,
                    ws.rx_packets
                ),
            ));
        }
        if snap.active_tcp_established > 0 {
            let route_desc = if snap.default_route_ifaces.is_empty() {
                "unknown".to_string()
            } else {
                snap.default_route_ifaces.join(",")
            };
            snap.findings.push(Finding::new(
                Severity::Info,
                "hwshield.host_network_summary",
                route_desc,
                format!(
                    "host_non_loopback_established_tcp={} (all interfaces, not attributed per socket to Wi-Fi)",
                    snap.active_tcp_established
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
fn read_sysfs_u64(path: &Path) -> u64 {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn read_wifi_stats(name: &str, has_default_route: bool) -> WifiInterfaceStats {
    let base = Path::new("/sys/class/net").join(name);
    let operstate = fs::read_to_string(base.join("operstate"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let stats_dir = base.join("statistics");
    WifiInterfaceStats {
        name: name.to_string(),
        is_up: operstate == "up",
        operstate,
        has_default_route,
        rx_bytes: read_sysfs_u64(&stats_dir.join("rx_bytes")),
        tx_bytes: read_sysfs_u64(&stats_dir.join("tx_bytes")),
        rx_packets: read_sysfs_u64(&stats_dir.join("rx_packets")),
        tx_packets: read_sysfs_u64(&stats_dir.join("tx_packets")),
    }
}

#[cfg(target_os = "linux")]
fn parse_default_route_ifaces_v4(content: &str, out: &mut BTreeSet<String>) {
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 2 && cols[1] == "00000000" && cols[0] != "lo" {
            out.insert(cols[0].to_string());
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_default_route_ifaces_v6(content: &str, out: &mut BTreeSet<String>) {
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 10
            && cols[0] == "00000000000000000000000000000000"
            && cols[1] == "00"
            && cols[9] != "lo"
        {
            out.insert(cols[9].to_string());
        }
    }
}

#[cfg(target_os = "linux")]
fn detect_default_route_interfaces() -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Ok(v4) = fs::read_to_string("/proc/net/route") {
        parse_default_route_ifaces_v4(&v4, &mut out);
    }
    if let Ok(v6) = fs::read_to_string("/proc/net/ipv6_route") {
        parse_default_route_ifaces_v6(&v6, &mut out);
    }
    out
}

#[cfg(target_os = "linux")]
fn is_loopback_proc_hex_addr(addr_port: &str, is_v6: bool) -> bool {
    let Some((hex_ip, _)) = addr_port.split_once(':') else {
        return false;
    };
    if !is_v6 {
        // `/proc/net/tcp` stores IPv4 in host byte order on little-endian Linux: 127.* -> suffix "7F".
        hex_ip.len() == 8
            && (hex_ip.eq_ignore_ascii_case("0100007F")
                || hex_ip.eq_ignore_ascii_case("7F000001")
                || hex_ip.to_ascii_uppercase().ends_with("7F"))
    } else {
        // `::1` in `/proc/net/tcp6` is `00000000000000000000000001000000` (LE) or `...0001`.
        hex_ip.eq_ignore_ascii_case("00000000000000000000000001000000")
            || hex_ip.eq_ignore_ascii_case("00000000000000000000000000000001")
            || hex_ip.eq_ignore_ascii_case("0000000000000000FFFF00000100007F")
    }
}

#[cfg(target_os = "linux")]
fn count_non_loopback_established_tcp_str(content: &str, is_v6: bool) -> usize {
    content
        .lines()
        .skip(1)
        .filter(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            cols.len() >= 4
                && cols[3] == "01"
                && !is_loopback_proc_hex_addr(cols[1], is_v6)
                && !is_loopback_proc_hex_addr(cols[2], is_v6)
        })
        .count()
}

#[cfg(target_os = "linux")]
fn count_non_loopback_established_tcp(proc_net_path: &str, is_v6: bool) -> usize {
    let Ok(txt) = fs::read_to_string(proc_net_path) else {
        return 0;
    };
    count_non_loopback_established_tcp_str(&txt, is_v6)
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
        let _ = snap.wifi_stats.len();
        let _ = snap.findings.len();
        // Must never emit the old misleading machine-wide `wifi_egress_summary` event.
        assert!(!snap.findings.iter().any(|f| f.code == "hwshield.wifi_egress_summary"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_default_routes_and_excludes_loopback_tcp() {
        let v4 = "Iface\tDestination\tGateway\tFlags\n\
                  eth0\t00000000\t0101A8C0\t0003\n\
                  wlan0\t0000A8C0\t00000000\t0001\n";
        let mut routes = BTreeSet::new();
        parse_default_route_ifaces_v4(v4, &mut routes);
        assert!(routes.contains("eth0"));
        assert!(!routes.contains("wlan0"));

        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000258 00000001 00000000 00000003 enp0s31f6\n";
        parse_default_route_ifaces_v6(v6, &mut routes);
        assert!(routes.contains("enp0s31f6"));

        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue\n\
                    0: 0100007F:8000 0100007F:9000 01 00000000:00000000\n\
                    1: 0A01A8C0:ABCD 01010101:01BB 01 00000000:00000000\n\
                    2: 0A01A8C0:ABCE 01010101:01BB 0A 00000000:00000000\n";
        assert_eq!(count_non_loopback_established_tcp_str(tcp, false), 1);
    }
}
