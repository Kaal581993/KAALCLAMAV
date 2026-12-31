use shani_core::Severity;
use shani_netguard::{scan_egress, scan_inbound_command, scan_package_manifest};
use std::env;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h") {
        eprintln!(
            "shani-netguard — Inbound download/package scanner & outbound secret-leak guard\n\
             Usage:\n\
               shani-netguard check-cmd \"<command line>\"\n\
               shani-netguard scan-manifest <package.json|setup.py|build.rs>\n\
               shani-netguard check-egress <dest> \"<payload>\" [--unsigned]"
        );
        return ExitCode::SUCCESS;
    }

    let findings = match args[0].as_str() {
        "check-cmd" if args.len() >= 2 => scan_inbound_command(&args[1]),
        "scan-manifest" if args.len() >= 2 => scan_package_manifest(Path::new(&args[1])),
        "check-egress" if args.len() >= 3 => {
            let unsigned = args.iter().any(|a| a == "--unsigned");
            scan_egress(&args[1], &args[2], unsigned)
        }
        _ => {
            eprintln!("Invalid arguments; run with --help");
            return ExitCode::from(2);
        }
    };

    let mut has_alert = false;
    for f in &findings {
        if f.severity == Severity::Alert {
            has_alert = true;
        }
        println!("{}", f.to_json());
    }
    if has_alert {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
