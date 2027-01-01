use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn stdio_proxy_delivers_upstream_response_and_exits_without_deadlock() {
    let bin = env!("CARGO_BIN_EXE_shani-mcp-proxy");
    let mut child = Command::new(bin)
        .args([
            "--mode",
            "stdio",
            "--client",
            "claude",
            "--workspace",
            "/tmp/shani-test-ws",
            "--",
            "cat",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn shani-mcp-proxy");

    let mut stdin = child.stdin.take().unwrap();
    let allow_req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n";
    let block_req = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"../../etc/passwd\"}}}\n";
    stdin.write_all(allow_req.as_bytes()).unwrap();
    stdin.write_all(block_req.as_bytes()).unwrap();
    stdin.flush().unwrap();
    drop(stdin);

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "proxy exited with {status}");
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("shani-mcp-proxy stdio mode deadlocked on shutdown");
        }
        thread::sleep(Duration::from_millis(25));
    }

    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"method\":\"initialize\""),
        "missing upstream initialize response in stdout: {stdout:?}"
    );
    assert!(
        stdout.contains("-32001") && stdout.contains("CRITICAL_AGENTIC_ESCAPE"),
        "missing blocked error frame in stdout: {stdout:?}"
    );
}
