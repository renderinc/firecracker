// Copyright 2026 Render Services, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The sandbox agent's HTTP API, as vmmanager calls it over vsock port 8080.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(crate) const PORT: u32 = 8080;

/// Commands vmmanager runs while capturing a filesystem snapshot; they succeed and do nothing.
const CAPTURE_COMMANDS: [&str; 5] = ["fsfreeze", "mount", "umount", "mkdir", "sync"];

/// What the agent remembers. Lives in the saved state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct App {
    pub ready: bool,
    pub idle_since_ms: Option<u64>,
    pub frozen: bool,
    pub env_vars: usize,
    pub requests: u64,
    pub execs: u64,
    pub resumes: u64,
    pub resets: u64,
}

/// Splits one complete request off `buf`: method, path and body. None until it has all arrived.
pub(crate) fn parse(buf: &[u8]) -> Option<(String, String, Vec<u8>)> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&buf[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, path) = (first.next()?.to_string(), first.next()?.to_string());
    let len = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let body = buf.get(end + 4..end + 4 + len)?;
    Some((method, path, body.to_vec()))
}

fn response(status: u16, body: &Value) -> Vec<u8> {
    let text = body.to_string();
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        _ => "Not Found",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    )
    .into_bytes()
}

/// Answers one request. `now_ms` is wall-clock time in milliseconds since the epoch.
pub(crate) fn handle(app: &mut App, method: &str, path: &str, body: &[u8], now_ms: u64) -> Vec<u8> {
    app.requests += 1;
    let req: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    match (method, path) {
        ("GET", "/activity") => {
            let mut act = json!({"ready": app.ready, "active_operations": 0});
            if let (true, Some(ms)) = (app.ready, app.idle_since_ms) {
                act["idle_since"] = Value::String(rfc3339(ms));
            }
            response(200, &act)
        }
        ("POST", "/initialize") => {
            app.ready = true;
            app.idle_since_ms = Some(now_ms);
            app.env_vars = req["env_vars"].as_object().map_or(0, |m| m.len());
            response(200, &json!({}))
        }
        ("POST", "/resume") => {
            app.resumes += 1;
            if app.ready {
                app.idle_since_ms = Some(now_ms);
            }
            response(200, &json!({}))
        }
        ("POST", "/exec") => {
            app.execs += 1;
            let Some(cmd) = req["command"].as_str() else {
                return response(400, &json!({"error": "missing command"}));
            };
            let (code, stderr) = exec(app, cmd);
            response(200, &json!({"exit_code": code, "stdout": "", "stderr": stderr}))
        }
        ("GET", "/nokvm/stats") => response(200, &serde_json::to_value(&*app).unwrap_or(Value::Null)),
        _ => response(404, &json!({"error": "not found"})),
    }
}

fn exec(app: &mut App, cmd: &str) -> (i32, String) {
    let mut words = cmd.split_whitespace();
    let prog = words.next().unwrap_or("");
    let prog = prog.rsplit('/').next().unwrap_or(prog);
    if prog == "fsfreeze" {
        for w in words {
            match w {
                "-f" | "--freeze" => app.frozen = true,
                "-u" | "--unfreeze" => app.frozen = false,
                _ => {}
            }
        }
    }
    if CAPTURE_COMMANDS.contains(&prog) {
        (0, String::new())
    } else {
        (127, format!("nokvm: {prog}: command not found\n"))
    }
}

/// Formats epoch milliseconds as RFC 3339 in UTC, the format Go's time.Time parses.
pub(crate) fn rfc3339(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        ms % 1000
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(resp: &[u8]) -> Value {
        let text = std::str::from_utf8(resp).unwrap();
        serde_json::from_str(text.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    }

    #[test]
    fn test_parse_waits_for_body() {
        let req = b"POST /exec HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nabcde";
        assert!(parse(&req[..req.len() - 1]).is_none());
        let (m, p, b) = parse(req).unwrap();
        assert_eq!((m.as_str(), p.as_str(), b.as_slice()), ("POST", "/exec", &b"abcde"[..]));
    }

    #[test]
    fn test_lifecycle() {
        let mut app = App::default();
        let act = body(&handle(&mut app, "GET", "/activity", b"", 0));
        assert_eq!(act, json!({"ready": false, "active_operations": 0}));

        handle(&mut app, "POST", "/initialize", br#"{"env_vars":{"A":"1","B":"2"}}"#, 1_764_950_400_123);
        let act = body(&handle(&mut app, "GET", "/activity", b"", 0));
        assert_eq!(act["ready"], json!(true));
        assert_eq!(act["idle_since"], json!("2025-12-05T16:00:00.123Z"));
        assert_eq!(app.env_vars, 2);
    }

    #[test]
    fn test_exec() {
        let mut app = App::default();
        let r = body(&handle(&mut app, "POST", "/exec", br#"{"command":"/sbin/fsfreeze -f /mnt"}"#, 0));
        assert_eq!(r["exit_code"], json!(0));
        assert!(app.frozen);
        handle(&mut app, "POST", "/exec", br#"{"command":"fsfreeze -u /mnt"}"#, 0);
        assert!(!app.frozen);
        let r = body(&handle(&mut app, "POST", "/exec", br#"{"command":"rm -rf /"}"#, 0));
        assert_eq!(r["exit_code"], json!(127));
    }
}
