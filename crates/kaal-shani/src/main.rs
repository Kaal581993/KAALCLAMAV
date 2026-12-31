use shani_core::ipc::IpcClient;
use shani_core::skill_guard::scan_and_optionally_remediate;
use shani_core::{json_escape, Severity};
use shani_hwshield::capture_snapshot;
use shani_netguard::scan_file_artifact;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "kaal-shani v{} — KAAL-SHANI-Security (AI Agent, MCP, Skill & Hardware Privacy Shield)\n\
         Usage:\n\
           kaal-shani --shield all                  Run Webcam/Mic/Wi-Fi hardware privacy snapshot\n\
           kaal-shani --scan-skills <dirs...>       Recursively scan SKILL.md, AGENTS.md, CLAUDE.md, MCP JSON\n\
           kaal-shani --scan-skills <dirs...> --remediate [--sarif] [--vault-dir DIR]\n\
           kaal-shani --netguard-scan <path> [--clamav-worker]\n\
           kaal-shani --ipc-status                  Query local native C17 daemon JSON-RPC status\n\
           kaal-shani --version | --help",
        env!("CARGO_PKG_VERSION")
    );
}

fn default_vault_dir() -> PathBuf {
    if let Ok(home) = env::var("HOME") {
        PathBuf::from(home).join(".local/share/kaal-shani/quarantine")
    } else {
        env::temp_dir().join("kaal-shani-quarantine")
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        usage();
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("kaal-shani {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let mut shield_mode: Option<String> = None;
    let mut scan_skills = false;
    let mut skill_dirs: Vec<PathBuf> = Vec::new();
    let mut remediate = false;
    let mut sarif = false;
    let mut vault_dir = default_vault_dir();
    let mut netguard_path: Option<PathBuf> = None;
    let mut use_clamav_worker = false;
    let mut ipc_status = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--shield" => {
                i += 1;
                shield_mode = args.get(i).cloned();
            }
            "--scan-skills" => {
                scan_skills = true;
                while i + 1 < args.len() && !args[i + 1].starts_with("--") {
                    i += 1;
                    skill_dirs.push(PathBuf::from(&args[i]));
                }
            }
            "--remediate" => remediate = true,
            "--sarif" => sarif = true,
            "--vault-dir" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    vault_dir = PathBuf::from(v);
                }
            }
            "--netguard-scan" => {
                i += 1;
                netguard_path = args.get(i).map(PathBuf::from);
            }
            "--clamav-worker" => use_clamav_worker = true,
            "--ipc-status" => ipc_status = true,
            other => {
                if scan_skills {
                    skill_dirs.push(PathBuf::from(other));
                } else {
                    eprintln!("kaal-shani: unknown argument '{other}'");
                    usage();
                    return ExitCode::from(2);
                }
            }
        }
        i += 1;
    }

    let mut exit_alert = false;

    if let Some(mode) = shield_mode {
        if mode != "all" {
            eprintln!("kaal-shani: unsupported --shield mode '{mode}' (expected 'all')");
            return ExitCode::from(2);
        }
        let snap = capture_snapshot();
        if snap.findings.iter().any(|f| f.severity == Severity::Alert) {
            exit_alert = true;
        }
        let fj = snap
            .findings
            .iter()
            .map(|f| f.to_json())
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "{{\"shield\":\"all\",\"video_nodes\":{},\"mic_capture_nodes\":{},\"audio_sockets\":{},\"wifi_interfaces\":[{}],\"established_tcp\":{},\"unauthorized_recorders\":{},\"fd_denied\":{},\"findings\":[{}]}}",
            snap.video_nodes.len(),
            snap.mic_capture_nodes.len(),
            snap.audio_server_sockets.len(),
            snap.wifi_interfaces
                .iter()
                .map(|w| format!("\"{}\"", json_escape(w)))
                .collect::<Vec<_>>()
                .join(","),
            snap.active_tcp_established,
            snap.unauthorized_recorders.len(),
            snap.fd_denied_count,
            fj
        );
    }

    if scan_skills {
        if skill_dirs.is_empty() {
            eprintln!("kaal-shani: --scan-skills requires at least one path");
            return ExitCode::from(2);
        }
        let rep = scan_and_optionally_remediate(
            &skill_dirs,
            remediate,
            if remediate { Some(&vault_dir) } else { None },
        );
        if rep.has_alerts() && !remediate {
            exit_alert = true;
        }
        if sarif {
            println!("{}", rep.to_sarif());
        } else {
            println!("{}", rep.to_json());
        }
    }

    if let Some(path) = netguard_path {
        let (digest, findings) = scan_file_artifact(&path, use_clamav_worker);
        if findings.iter().any(|f| f.severity == Severity::Alert) {
            exit_alert = true;
        }
        let fj = findings
            .iter()
            .map(|f| f.to_json())
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "{{\"path\":\"{}\",\"sha256\":\"{digest}\",\"clamav_worker\":{use_clamav_worker},\"findings\":[{fj}]}}",
            json_escape(&path.display().to_string())
        );
    }

    if ipc_status {
        match IpcClient::default_client().status_get() {
            Ok(resp) => println!("{resp}"),
            Err(e) => {
                eprintln!("kaal-shani ipc-status: {e}");
                return ExitCode::from(2);
            }
        }
    }

    if exit_alert {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
