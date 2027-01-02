use shani_core::json_escape;
use shani_hwshield::capture_snapshot;
use std::env;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

fn print_snapshot() {
    let snap = capture_snapshot();
    let findings_json = snap
        .findings
        .iter()
        .map(|f| f.to_json())
        .collect::<Vec<_>>()
        .join(",");
    let wifi_stats_json = snap
        .wifi_stats
        .iter()
        .map(|w| {
            format!(
                "{{\"name\":\"{}\",\"operstate\":\"{}\",\"is_up\":{},\"default_route\":{},\"rx_bytes\":{},\"tx_bytes\":{},\"rx_packets\":{},\"tx_packets\":{}}}",
                json_escape(&w.name),
                json_escape(&w.operstate),
                w.is_up,
                w.has_default_route,
                w.rx_bytes,
                w.tx_bytes,
                w.rx_packets,
                w.tx_packets
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let def_routes_json = snap
        .default_route_ifaces
        .iter()
        .map(|d| format!("\"{}\"", json_escape(d)))
        .collect::<Vec<_>>()
        .join(",");
    println!(
        "{{\"video_nodes\":{},\"mic_capture_nodes\":{},\"audio_sockets\":{},\"wifi_interfaces\":[{}],\"wifi_stats\":[{}],\"default_route_ifaces\":[{}],\"host_non_loopback_tcp_established\":{},\"webcam_holders\":{},\"mic_holders\":{},\"fd_denied\":{},\"findings\":[{}]}}",
        snap.video_nodes.len(),
        snap.mic_capture_nodes.len(),
        snap.audio_server_sockets.len(),
        snap.wifi_interfaces
            .iter()
            .map(|w| format!("\"{}\"", json_escape(w)))
            .collect::<Vec<_>>()
            .join(","),
        wifi_stats_json,
        def_routes_json,
        snap.active_tcp_established,
        snap.webcam_holders.len(),
        snap.mic_holders.len(),
        snap.fd_denied_count,
        findings_json
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("snapshot");
    match mode {
        "snapshot" => {
            print_snapshot();
            ExitCode::SUCCESS
        }
        "watch" => {
            let secs: u64 = args
                .get(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(5);
            loop {
                print_snapshot();
                thread::sleep(Duration::from_secs(secs.max(1)));
            }
        }
        "--help" | "-h" => {
            eprintln!("shani-hwshield — Webcam/Mic/Wi-Fi privacy monitor\nUsage: shani-hwshield [snapshot | watch [interval_sec]]");
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("Unknown command '{other}'");
            ExitCode::from(2)
        }
    }
}
