#![forbid(unsafe_code)]

//! Native stdio MCP JSON-RPC 2.0 server (`zellij-yamcp-mcp`).
//!
//! Bridges AI agents over newline-delimited JSON-RPC 2.0 stdio to the Zellij
//! `0.45.1` approval-gate WASM plugin, transporting JSON payloads over stdin to
//! `zellij pipe` without ever invoking a shell or passing secrets in argv.

use std::io::{self, Read, Write};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zellij_yamcp::audit::{
    resolve_audit_log_target, AuditEntry, AuditLogTarget, AuditSink, FileAuditSink, NoopAuditSink,
};
use zellij_yamcp::doctor::{run_doctor, CheckStatus, StdDoctorFs};
use zellij_yamcp::mcp::{
    serve_stdio, CommandOutput, CommandSpec, McpConfig, RunnerError, ZellijMcpServer, ZellijRunner,
    SERVER_NAME, SERVER_VERSION,
};
use zellij_yamcp::protocol::RequestId;

/// Maximum bytes read from a single subprocess stdout or stderr stream (4 MiB).
const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

static FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(1);

struct SubprocessRunner;

fn read_capped<R: Read>(mut reader: R, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < max_bytes {
                    let remaining = max_bytes - buf.len();
                    let take = n.min(remaining);
                    if let Some(slice) = chunk.get(..take) {
                        buf.extend_from_slice(slice);
                    }
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

impl ZellijRunner for SubprocessRunner {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, RunnerError> {
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if spec.stdin.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| RunnerError::Io(e.to_string()))?;

        let stdout_handle = child.stdout.take().map(|out| {
            thread::spawn(move || read_capped(out, MAX_CAPTURE_BYTES))
        });
        let stderr_handle = child.stderr.take().map(|err| {
            thread::spawn(move || read_capped(err, MAX_CAPTURE_BYTES))
        });
        let stdin_handle = match (child.stdin.take(), spec.stdin.clone()) {
            (Some(mut child_stdin), Some(payload)) => Some(thread::spawn(move || {
                let _ = child_stdin.write_all(payload.as_bytes());
                let _ = child_stdin.flush();
                drop(child_stdin);
            })),
            _ => None,
        };

        let deadline = Instant::now().checked_add(spec.timeout);
        let mut sleep_ms = 5u64;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    let now = Instant::now();
                    if let Some(d) = deadline {
                        if now >= d {
                            let _ = child.kill();
                            let _ = child.wait();
                            break None;
                        }
                        let remaining = d.saturating_duration_since(now);
                        let nap = Duration::from_millis(sleep_ms).min(remaining);
                        thread::sleep(nap);
                    } else {
                        thread::sleep(Duration::from_millis(sleep_ms));
                    }
                    sleep_ms = (sleep_ms + 5).min(25);
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdin_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(RunnerError::Io(e.to_string()));
                }
            }
        };

        if let Some(h) = stdin_handle {
            let _ = h.join();
        }
        let stdout = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stderr = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        match status {
            Some(exit_status) => Ok(CommandOutput {
                exit_code: exit_status.code(),
                stdout,
                stderr,
            }),
            None => Err(RunnerError::TimedOut),
        }
    }
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(unix)]
fn generate_request_id() -> RequestId {
    let mut bytes = [0u8; 8];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok()
    {
        return RequestId::from_u64(u64::from_ne_bytes(bytes));
    }
    generate_fallback_request_id()
}

#[cfg(not(unix))]
fn generate_request_id() -> RequestId {
    generate_fallback_request_id()
}

fn generate_fallback_request_id() -> RequestId {
    let seq = FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let ts = current_epoch_ms();
    RequestId::from_fallback(pid, ts, seq)
}

enum NativeAuditSink {
    Disabled(NoopAuditSink),
    File(FileAuditSink),
}

impl AuditSink for NativeAuditSink {
    fn record(&self, entry: &AuditEntry) {
        match self {
            Self::Disabled(noop) => noop.record(entry),
            Self::File(file) => file.record(entry),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliMode {
    ServeStdio,
    Doctor,
    Help,
    Version,
}

fn parse_cli_args<I, S>(args: I) -> Result<CliMode, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Ok(CliMode::ServeStdio);
    };
    if iter.next().is_some() {
        return Err("Unexpected extra CLI arguments. Run with --help for usage.".to_string());
    }
    match first.as_ref() {
        "--check" | "doctor" => Ok(CliMode::Doctor),
        "-h" | "--help" => Ok(CliMode::Help),
        "-V" | "--version" => Ok(CliMode::Version),
        other => Err(format!(
            "Unknown argument '{other}'. Run with --help for usage."
        )),
    }
}

fn print_usage() {
    let _ = writeln!(
        io::stdout(),
        "{SERVER_NAME} {SERVER_VERSION}\n\nUsage:\n  {SERVER_NAME}            Start the MCP stdio JSON-RPC 2.0 server\n  {SERVER_NAME} --check    Run self-diagnostic checks (alias: doctor)\n  {SERVER_NAME} --version  Print version\n  {SERVER_NAME} --help     Show this help"
    );
}

fn main() -> ExitCode {
    let mode = match parse_cli_args(std::env::args().skip(1)) {
        Ok(m) => m,
        Err(err) => {
            let _ = writeln!(io::stderr(), "{err}");
            return ExitCode::FAILURE;
        }
    };

    match mode {
        CliMode::Help => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        CliMode::Version => {
            let _ = writeln!(io::stdout(), "{SERVER_NAME} {SERVER_VERSION}");
            return ExitCode::SUCCESS;
        }
        CliMode::Doctor => {
            let config = match McpConfig::from_lookup(|k| std::env::var(k).ok()) {
                Ok(cfg) => cfg,
                Err(err) => {
                    let _ = writeln!(io::stdout(), "[FAIL] config: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let report = run_doctor(&config, &SubprocessRunner, &StdDoctorFs, |k| {
                std::env::var(k).ok()
            });
            let _ = write!(io::stdout(), "{}", report.format_human());
            return if report.overall_status() == CheckStatus::Fail {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
        }
        CliMode::ServeStdio => {}
    }

    let config = match McpConfig::from_lookup(|k| std::env::var(k).ok()) {
        Ok(cfg) => cfg,
        Err(err) => {
            let _ = writeln!(io::stderr(), "Invalid MCP server configuration: {err}");
            return ExitCode::FAILURE;
        }
    };

    if config.plugin_target().is_none() {
        let _ = writeln!(
            io::stderr(),
            "Hint: ZELLIJ_PLUGIN_URL is unset; zellij-yamcp-mcp will broadcast pipes to all running plugins. Define a `plugins {{ yamcp location=\"file:...\" }}` alias in Zellij config.kdl and set ZELLIJ_PLUGIN_URL=yamcp (or a literal file:/... URI). Run `{SERVER_NAME} --check` to verify setup."
        );
    }

    let audit_sink = match resolve_audit_log_target(|k| std::env::var(k).ok()) {
        Ok(AuditLogTarget::Disabled) => NativeAuditSink::Disabled(NoopAuditSink),
        Ok(AuditLogTarget::File(path)) => match FileAuditSink::open(&path) {
            Ok(sink) => NativeAuditSink::File(sink),
            Err(err) => {
                let _ = writeln!(io::stderr(), "Failed to initialize activity log: {err}");
                return ExitCode::FAILURE;
            }
        },
        Err(err) => {
            let _ = writeln!(io::stderr(), "Invalid activity log configuration: {err}");
            return ExitCode::FAILURE;
        }
    };

    let server = ZellijMcpServer::with_audit_sink(
        config,
        SubprocessRunner,
        current_epoch_ms,
        generate_request_id,
        audit_sink,
    );
    let stdin = io::stdin();
    let stdout = io::stdout();
    if let Err(err) = serve_stdio(stdin.lock(), stdout.lock(), &server) {
        let _ = writeln!(io::stderr(), "MCP stdio I/O error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn subprocess_runner_stdin_stdout_nonzero_timeout_and_spawn_error() {
        let runner = SubprocessRunner;

        // Stdin -> stdout echo via /bin/cat
        let out = runner
            .run(&CommandSpec {
                program: "cat".into(),
                args: vec![],
                stdin: Some("{\"hello\":true}\n".into()),
                timeout: Duration::from_secs(5),
            })
            .unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert_eq!(out.stdout, "{\"hello\":true}\n");

        // No stdin, non-zero exit
        let fail = runner
            .run(&CommandSpec {
                program: "sh".into(),
                args: vec!["-c".into(), "echo err >&2; exit 7".into()],
                stdin: None,
                timeout: Duration::from_secs(5),
            })
            .unwrap();
        assert_eq!(fail.exit_code, Some(7));
        assert_eq!(fail.stderr.trim(), "err");

        // Timeout kills process cleanly
        let timed = runner.run(&CommandSpec {
            program: "sleep".into(),
            args: vec!["5".into()],
            stdin: None,
            timeout: Duration::from_millis(60),
        });
        assert_eq!(timed, Err(RunnerError::TimedOut));

        // Non-existent program returns RunnerError::Io
        let missing = runner.run(&CommandSpec {
            program: "/nonexistent-binary-zellij-yamcp-test".into(),
            args: vec![],
            stdin: None,
            timeout: Duration::from_secs(1),
        });
        assert!(matches!(missing, Err(RunnerError::Io(_))));
    }

    #[cfg(windows)]
    #[test]
    fn subprocess_runner_stdin_stdout_nonzero_timeout_and_spawn_error_windows() {
        let runner = SubprocessRunner;

        // Stdin -> stdout echo via PowerShell Console streams
        let out = runner
            .run(&CommandSpec {
                program: "powershell".into(),
                args: vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    "[Console]::Out.Write([Console]::In.ReadToEnd())".into(),
                ],
                stdin: Some("{\"hello\":true}\n".into()),
                timeout: Duration::from_secs(15),
            })
            .unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert_eq!(out.stdout, "{\"hello\":true}\n");

        // No stdin, non-zero exit with stderr via cmd.exe
        let fail = runner
            .run(&CommandSpec {
                program: "cmd".into(),
                args: vec!["/C".into(), "echo err 1>&2 & exit /b 7".into()],
                stdin: None,
                timeout: Duration::from_secs(5),
            })
            .unwrap();
        assert_eq!(fail.exit_code, Some(7));
        assert_eq!(fail.stderr.trim(), "err");

        // Timeout kills process cleanly
        let timed = runner.run(&CommandSpec {
            program: "ping".into(),
            args: vec!["-n".into(), "6".into(), "127.0.0.1".into()],
            stdin: None,
            timeout: Duration::from_millis(120),
        });
        assert_eq!(timed, Err(RunnerError::TimedOut));

        // Non-existent program returns RunnerError::Io
        let missing = runner.run(&CommandSpec {
            program: r"C:\nonexistent-binary-zellij-yamcp-test.exe".into(),
            args: vec![],
            stdin: None,
            timeout: Duration::from_secs(1),
        });
        assert!(matches!(missing, Err(RunnerError::Io(_))));
    }

    #[test]
    fn request_id_and_read_capped_boundaries() {
        let id1 = generate_request_id();
        let id2 = generate_request_id();
        assert!(id1.as_str().starts_with("req-"));
        assert_ne!(id1, id2);
        assert!(current_epoch_ms() > 0);

        let capped = read_capped(io::Cursor::new(b"abcdef"), 4);
        assert_eq!(capped, "abcd");
    }

    #[test]
    fn parse_cli_args_covers_all_modes_and_errors() {
        assert_eq!(parse_cli_args(Vec::<&str>::new()).unwrap(), CliMode::ServeStdio);
        assert_eq!(parse_cli_args(["--check"]).unwrap(), CliMode::Doctor);
        assert_eq!(parse_cli_args(["doctor"]).unwrap(), CliMode::Doctor);
        assert_eq!(parse_cli_args(["-h"]).unwrap(), CliMode::Help);
        assert_eq!(parse_cli_args(["--help"]).unwrap(), CliMode::Help);
        assert_eq!(parse_cli_args(["-V"]).unwrap(), CliMode::Version);
        assert_eq!(parse_cli_args(["--version"]).unwrap(), CliMode::Version);
        assert!(parse_cli_args(["--unknown"]).is_err());
        assert!(parse_cli_args(["--check", "extra"]).is_err());
    }
}
