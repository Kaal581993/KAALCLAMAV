//! Line-delimited JSON-RPC IPC client communicating with the C17 daemon.

use crate::json_escape;
use std::env;
use std::fmt;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug)]
pub enum IpcError {
    Io(std::io::Error),
    PlatformGap(&'static str),
    EmptyReply,
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpcError::Io(e) => write!(f, "IPC I/O error: {e}"),
            IpcError::PlatformGap(msg) => write!(f, "KC_GAP: {msg}"),
            IpcError::EmptyReply => f.write_str("Daemon closed IPC socket without replying"),
        }
    }
}

impl std::error::Error for IpcError {}

impl From<std::io::Error> for IpcError {
    fn from(value: std::io::Error) -> Self {
        IpcError::Io(value)
    }
}

/// Resolve the default daemon IPC endpoint path for the current user.
pub fn default_socket_path() -> PathBuf {
    #[cfg(unix)]
    {
        if let Ok(xdg) = env::var("XDG_RUNTIME_DIR") {
            if !xdg.is_empty() {
                return PathBuf::from(xdg).join("kaalclamav.sock");
            }
        }
        let uid = env::var("UID").unwrap_or_else(|_| "1000".to_string());
        PathBuf::from(format!("/tmp/kaalclamav-{uid}.sock"))
    }
    #[cfg(windows)]
    {
        PathBuf::from(r"\\.\pipe\kaalclamav")
    }
}

/// Client for sending JSON-RPC requests to the local `kaalclamav` / `kaal-shani` daemon.
#[derive(Debug, Clone)]
pub struct IpcClient {
    endpoint: PathBuf,
    timeout: Duration,
}

impl IpcClient {
    pub fn new(endpoint: PathBuf) -> Self {
        Self {
            endpoint,
            timeout: Duration::from_secs(3),
        }
    }

    pub fn default_client() -> Self {
        Self::new(default_socket_path())
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn endpoint(&self) -> &PathBuf {
        &self.endpoint
    }

    /// Send a raw JSON-RPC call `{"id":1,"method":"<method>",...}` and return the reply line.
    pub fn call(&self, method: &str, extra_json_fields: Option<&str>) -> Result<String, IpcError> {
        #[cfg(unix)]
        {
            use std::os::unix::net::UnixStream;
            let mut stream = UnixStream::connect(&self.endpoint)?;
            stream.set_read_timeout(Some(self.timeout))?;
            stream.set_write_timeout(Some(self.timeout))?;
            let req = match extra_json_fields {
                Some(fields) if !fields.trim().is_empty() => format!(
                    "{{\"id\":1,\"method\":\"{}\",{}}}\n",
                    json_escape(method),
                    fields
                ),
                _ => format!("{{\"id\":1,\"method\":\"{}\"}}\n", json_escape(method)),
            };
            stream.write_all(req.as_bytes())?;
            stream.flush()?;
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                return Err(IpcError::EmptyReply);
            }
            Ok(line.trim_end().to_string())
        }
        #[cfg(not(unix))]
        {
            let _ = (method, extra_json_fields);
            Err(IpcError::PlatformGap(
                "Windows Named Pipe IPC client is not implemented in shani-core yet",
            ))
        }
    }

    pub fn status_get(&self) -> Result<String, IpcError> {
        self.call("status.get", None)
    }

    pub fn alerts_list(&self) -> Result<String, IpcError> {
        self.call("alerts.list", None)
    }

    pub fn logs_export(&self) -> Result<String, IpcError> {
        self.call("logs.export", None)
    }

    pub fn alerts_clear(&self) -> Result<String, IpcError> {
        self.call("alerts.clear", None)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread;

    #[test]
    fn round_trips_json_rpc_over_unix_socket() {
        let dir = env::temp_dir().join(format!("shani-ipc-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("test.sock");
        let _ = std::fs::remove_file(&sock);

        let listener = UnixListener::bind(&sock).expect("bind unix socket");
        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let mut buf = String::new();
            BufReader::new(&conn).read_line(&mut buf).expect("read");
            assert!(buf.contains("\"method\":\"status.get\""));
            conn.write_all(b"{\"id\":1,\"ok\":true,\"result\":{\"version\":\"2.0.0\"}}\n")
                .expect("write");
        });

        let client = IpcClient::new(sock.clone());
        let reply = client.status_get().expect("status.get");
        assert!(reply.contains("\"ok\":true"));
        server.join().expect("join");
        let _ = std::fs::remove_file(&sock);
        let _ = std::fs::remove_dir(&dir);
    }
}
