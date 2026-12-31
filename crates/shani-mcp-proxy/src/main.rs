use shani_mcp_proxy::{run_http_proxy, run_stdio_proxy, McpClient, ProxyPolicy};
use std::env;
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "shani-mcp-proxy — Local stdio/HTTP MCP security proxy for Claude Code, Codex, AGV & Cursor\n\
         Usage:\n\
           shani-mcp-proxy --mode stdio --client claude|codex|agv|cursor --workspace DIR -- <cmd> [args...]\n\
           shani-mcp-proxy --mode http --bind 127.0.0.1:8787 --client claude|codex|agv|cursor --workspace DIR"
    );
}

fn main() -> ExitCode {
    let mut mode = "stdio".to_string();
    let mut client = McpClient::ClaudeCode;
    let mut workspace = env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let mut bind = "127.0.0.1:8787".to_string();
    let mut upstream: Vec<String> = Vec::new();
    let mut after_sep = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if after_sep {
            upstream.push(arg);
            continue;
        }
        match arg.as_str() {
            "--" => after_sep = true,
            "--mode" => mode = args.next().unwrap_or_default(),
            "--client" => {
                if let Some(c) = args.next() {
                    client = McpClient::parse(&c);
                }
            }
            "--workspace" => workspace = args.next().unwrap_or_default(),
            "--bind" => bind = args.next().unwrap_or_default(),
            "--help" | "-h" => {
                usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown option: {other}");
                usage();
                return ExitCode::from(2);
            }
        }
    }

    let policy = ProxyPolicy::new(client, workspace);
    let res = match mode.as_str() {
        "stdio" => run_stdio_proxy(&policy, &upstream),
        "http" => run_http_proxy(&policy, &bind),
        _ => Err(format!("Unsupported mode '{mode}' (expected stdio or http)")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("shani-mcp-proxy: {e}");
            ExitCode::FAILURE
        }
    }
}
