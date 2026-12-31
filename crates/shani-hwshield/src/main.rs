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
    println!(
        "{{\"video_nodes\":{},\"mic_capture_nodes\":{},\"audio_sockets\":{},\"wifi_interfaces\":[{}],\"established_tcp\":{},\"webcam_holders\":{},\"mic_holders\":{},\"fd_denied\":{},\"findings\":[{}]}}",
        snap.video_nodes.len(),
        snap.mic_capture_nodes.len(),
        snap.audio_server_sockets.len(),
        snap.wifi_interfaces
            .iter()
            .map(|w| format!("\"{}\"", json_escape(w)))
            .collect::<Vec<_>>()
            .join(","),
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
