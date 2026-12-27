"""Live end-to-end integration tests against real Zellij 0.45.1.

Spawns an isolated temporary Zellij session attached to a PTY (via pty.openpty)
using the real layout and compiled WASM plugin, then exercises the native Rust
MCP server binary (`target/release/zellij-yamcp-mcp`) over stdio
JSON-RPC 2.0 end-to-end.

Note on Zellij 0.45.1:
  - `zellij action dump-screen` returns empty for WASM plugin panes, so these
    tests inspect the ANSI-stripped client PTY output stream for plugin UI state
    while using `dump-screen` for terminal panes.
  - Passing `--plugin <url>` without matching `--plugin-configuration` spawns
    a second hidden floating plugin pane; these tests run with `ZELLIJ_PLUGIN_URL`
    set and assert the plugin pane count stays at 1.
  - The native Rust MCP server transports JSON payloads to `zellij pipe` over
    stdin (NOT argv), avoiding `/proc/<pid>/cmdline` leaks and `ARG_MAX`.

Run with:
    python3 tests/test_zellij_live.py -v
"""

from __future__ import annotations

import fcntl
import json
import os
import pty
import re
import select
import shutil
import struct
import subprocess
import tempfile
import termios
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

# Preserve exact path string (do NOT resolve symlinks like /home -> /var/home),
# because Zellij matches plugin URL strings literally.
ROOT = Path(os.path.abspath(Path(__file__).parent.parent))
WASM_PATH = ROOT / "target" / "wasm32-wasip1" / "release" / "zellij-yamcp.wasm"
MCP_BIN_PATH = ROOT / "target" / "release" / "zellij-yamcp-mcp"
LAYOUT_PATH = ROOT / "layouts" / "yamcp.kdl"

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def _strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def _zellij_cmd(session: str, *args: str) -> list[str]:
    return ["zellij", "--session", session, *args]


def _wait_until(predicate, timeout: float = 10.0, interval: float = 0.1, desc: str = "condition"):
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except Exception as exc:
            last_err = exc
        time.sleep(interval)
    extra = f" (last error: {last_err})" if last_err else ""
    raise AssertionError(f"Timed out after {timeout:.1f}s waiting for {desc}{extra}")


class RustMcpClient:
    """Drives the compiled native Rust `zellij-yamcp-mcp` binary over stdio."""

    def __init__(
        self,
        binary: Path,
        env: dict[str, str],
        *,
        protocol_version: str = "2025-06-18",
        advertise_elicitation: bool = False,
        elicitation_handler=None,
    ) -> None:
        self.binary = binary
        self.env = env
        self._next_id = 1
        self._lock = threading.Lock()
        self.elicitation_handler = elicitation_handler
        self.elicitation_requests: list[dict[str, Any]] = []
        self.proc = subprocess.Popen(
            [str(self.binary)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=self.env,
        )
        capabilities: dict[str, Any] = {}
        if advertise_elicitation:
            capabilities["elicitation"] = {}
        init_params: dict[str, Any] = {
            "protocolVersion": protocol_version,
            "capabilities": capabilities,
        }
        init_resp = self.request("initialize", init_params)
        assert "result" in init_resp, f"initialize failed: {init_resp}"
        self.init_result = init_resp["result"]
        self.notify("notifications/initialized")

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        assert self.proc.stdin is not None
        with self._lock:
            self.proc.stdin.write(json.dumps(msg) + "\n")
            self.proc.stdin.flush()

    def request(self, method: str, params: Any = None) -> dict[str, Any]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        with self._lock:
            req_id = self._next_id
            self._next_id += 1
            msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
            if params is not None:
                msg["params"] = params
            self.proc.stdin.write(json.dumps(msg) + "\n")
            self.proc.stdin.flush()
            while True:
                line = self.proc.stdout.readline()
                if not line:
                    stderr = self.proc.stderr.read() if self.proc.stderr else ""
                    raise AssertionError(
                        f"MCP server closed stdout unexpectedly. stderr={stderr!r}"
                    )
                resp = json.loads(line)
                if resp.get("method") == "elicitation/create":
                    self.elicitation_requests.append(resp)
                    if self.elicitation_handler is None:
                        reply: dict[str, Any] = {
                            "jsonrpc": "2.0",
                            "id": resp["id"],
                            "result": {"action": "decline"},
                        }
                    else:
                        reply = self.elicitation_handler(resp)
                    self.proc.stdin.write(json.dumps(reply) + "\n")
                    self.proc.stdin.flush()
                    continue
                assert resp.get("id") == req_id, f"Mismatched response id: {resp}"
                return resp

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        assert "result" in resp, f"tools/call error: {resp}"
        return resp["result"]

    def close(self) -> None:
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                if stream:
                    stream.close()
            except OSError:
                pass
        try:
            self.proc.wait(timeout=3.0)
        except Exception:
            try:
                self.proc.kill()
                self.proc.wait(timeout=2.0)
            except Exception:
                pass


class ZellijLiveTestSession:
    """Manages an isolated Zellij session attached to a background PTY."""

    def __init__(
        self,
        wasm_path: Path,
        layout_path: Path | None,
        *,
        session: str | None = None,
        config_kdl: str | None = None,
        runtime_dir: Path | None = None,
        data_dir: Path | None = None,
        cache_dir: Path | None = None,
    ) -> None:
        self.wasm_path = wasm_path
        self.layout_path = layout_path
        self.session = session or f"ai-test-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.master_fd: int | None = None
        self.proc: subprocess.Popen[bytes] | None = None
        self._drain_stop = threading.Event()
        self._drain_thread: threading.Thread | None = None
        self._stopped = False
        self._pty_lock = threading.Lock()
        self._pty_log = bytearray()
        self._tmpdir = Path(tempfile.mkdtemp(prefix=f"{self.session}-"))
        self.config_dir = self._tmpdir / "config"
        self.config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.data_dir = data_dir or (self._tmpdir / "data")
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.runtime_dir = runtime_dir or (self._tmpdir / "runtime")
        self.runtime_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.cache_dir = cache_dir or (self._tmpdir / "cache")
        self.cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        base_cfg = "show_startup_tips false\nshow_release_notes false\n"
        if config_kdl is not None:
            base_cfg += "\n" + config_kdl.strip() + "\n"
        (self.config_dir / "config.kdl").write_text(base_cfg, encoding="utf-8")
        self.temp_layout: Path | None = None
        if self.layout_path is not None:
            self.temp_layout = self._tmpdir / "layout.kdl"
            raw_layout = self.layout_path.read_text(encoding="utf-8")
            rendered_layout, replaced = re.subn(
                r'plugin\s+location="file:[^"]+"',
                f'plugin location="file:{self.wasm_path}"',
                raw_layout,
                count=1,
            )
            assert replaced == 1, f"Expected plugin location=\"file:...\" in {self.layout_path}"
            self.temp_layout.write_text(rendered_layout, encoding="utf-8")
        self.env: dict[str, str] = {}

    def _drain_pty(self) -> None:
        master_fd = self.master_fd
        assert master_fd is not None
        while not self._drain_stop.is_set():
            try:
                r, _, _ = select.select([master_fd], [], [], 0.05)
                if r:
                    data = os.read(master_fd, 8192)
                    if not data:
                        break
                    with self._pty_lock:
                        self._pty_log.extend(data)
                        if len(self._pty_log) > 262144:
                            del self._pty_log[:-131072]
            except OSError:
                break

    def pty_text(self) -> str:
        with self._pty_lock:
            raw = self._pty_log.decode("utf-8", errors="replace")
        return _strip_ansi(raw)

    def clear_pty_log(self) -> None:
        with self._pty_lock:
            self._pty_log.clear()

    def send_raw(self, data: bytes) -> None:
        assert self.master_fd is not None
        os.write(self.master_fd, data)
        time.sleep(0.08)

    def start(self) -> None:
        master_fd, slave_fd = pty.openpty()
        self.master_fd = master_fd
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 140, 0, 0))

        env = os.environ.copy()
        for key in ("ZELLIJ", "ZELLIJ_SESSION_NAME", "ZELLIJ_PANE_ID"):
            env.pop(key, None)
        env["TERM"] = "xterm-256color"
        env["XDG_RUNTIME_DIR"] = str(self.runtime_dir)
        env["XDG_CACHE_HOME"] = str(self.cache_dir)
        self.env = env

        cmd = [
            "zellij",
            "--config-dir",
            str(self.config_dir),
            "--data-dir",
            str(self.data_dir),
            "--session",
            self.session,
        ]
        if self.temp_layout is not None:
            cmd.extend(["--new-session-with-layout", str(self.temp_layout)])
        self.proc = subprocess.Popen(
            cmd,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env,
            close_fds=True,
        )
        os.close(slave_fd)

        self._drain_thread = threading.Thread(target=self._drain_pty, daemon=True)
        self._drain_thread.start()

        try:
            _wait_until(
                lambda: len(self.list_panes()) >= 3,
                timeout=15.0,
                desc="Zellij session panes to initialize",
            )
        except Exception as exc:
            tail = self.pty_text()[-1500:]
            self.stop()
            raise AssertionError(f"{exc}\nPTY output:\n{tail}") from exc

    def run_cli(
        self,
        *args: str,
        stdin_text: str | None = None,
        timeout: float = 10.0,
        check: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        kwargs: dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "timeout": timeout,
            "check": check,
            "env": self.env,
        }
        if stdin_text is not None:
            kwargs["input"] = stdin_text
        else:
            kwargs["stdin"] = subprocess.DEVNULL
        return subprocess.run(_zellij_cmd(self.session, *args), **kwargs)

    def list_panes(self) -> list[dict[str, Any]]:
        proc = self.run_cli("action", "list-panes", "--all", "--json", check=True)
        return json.loads(proc.stdout)

    def dump_pane(self, pane_id: str, *, full: bool = False) -> str:
        args = ["action", "dump-screen", "--pane-id", pane_id]
        if full:
            args.append("--full")
        proc = self.run_cli(*args, check=True)
        return proc.stdout

    def focus_plugin_pane(self) -> None:
        self.run_cli("action", "move-focus", "right", check=True)
        time.sleep(0.1)

    def find_plugin_pane_id(self) -> str:
        for pane in self.list_panes():
            if pane.get("is_plugin") and "AI Approval Gate" in (pane.get("title") or ""):
                return f"plugin_{pane['id']}"
        raise AssertionError(f"AI Approval Gate plugin pane not found in: {self.list_panes()}")

    def find_terminal_pane_id(self, title_substr: str = "shell") -> str:
        for pane in self.list_panes():
            if not pane.get("is_plugin") and title_substr in (pane.get("title") or ""):
                return f"terminal_{pane['id']}"
        for pane in self.list_panes():
            if not pane.get("is_plugin"):
                return f"terminal_{pane['id']}"
        raise AssertionError(f"No terminal pane found in: {self.list_panes()}")

    def grant_permissions_if_prompted(self) -> str:
        plugin_pane_id = self.find_plugin_pane_id()
        granted_sent = False
        welcome_dismissed = False

        def _ready_or_grant() -> bool:
            nonlocal granted_sent, welcome_dismissed
            text = self.pty_text()
            if "READY" in text and "AI Approval Gate" in text:
                return True
            if not welcome_dismissed and "Welcome to Zellij" in text:
                self.send_raw(b"\x1b")
                welcome_dismissed = True
                return False
            if not granted_sent and "asks permission" in text:
                self.focus_plugin_pane()
                self.send_raw(b"y")
                granted_sent = True
            return False

        try:
            _wait_until(
                _ready_or_grant,
                timeout=12.0,
                interval=0.1,
                desc="AI Approval Gate plugin to grant permissions and render READY",
            )
        except Exception as exc:
            raise AssertionError(
                f"{exc}\nPanes:\n{self.list_panes()}\nPTY tail:\n{self.pty_text()[-1200:]}"
            ) from exc
        return plugin_pane_id

    def wait_for_tab_focus(self, tab_position: int, timeout: float = 5.0) -> None:
        _wait_until(
            lambda: any(
                p.get("tab_position") == tab_position and p.get("is_focused")
                for p in self.list_panes()
            ),
            timeout=timeout,
            desc=f"focus to move to tab_position={tab_position}",
        )

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        proc, self.proc = self.proc, None
        master_fd, self.master_fd = self.master_fd, None
        drain_thread, self._drain_thread = self._drain_thread, None
        env = self.env or None
        try:
            subprocess.run(
                ["zellij", "kill-session", self.session],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
                env=env,
            )
            subprocess.run(
                ["zellij", "delete-session", "--force", self.session],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
                env=env,
            )
        except Exception:
            pass

        self._drain_stop.set()
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=3.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if drain_thread is not None:
            drain_thread.join(timeout=1.0)
        if master_fd is not None:
            try:
                os.close(master_fd)
            except OSError:
                pass
        shutil.rmtree(self._tmpdir, ignore_errors=True)


@unittest.skipUnless(
    shutil.which("zellij") is not None and WASM_PATH.exists() and MCP_BIN_PATH.exists(),
    "Requires zellij binary, built zellij-yamcp.wasm, and built zellij-yamcp-mcp",
)
class TestZellijLiveEndToEnd(unittest.TestCase):
    sess: ZellijLiveTestSession
    plugin_pane_id: str
    shell_pane_id: str
    mcp_env: dict[str, str]
    client: RustMcpClient

    @classmethod
    def setUpClass(cls) -> None:
        cls.sess = ZellijLiveTestSession(WASM_PATH, LAYOUT_PATH)
        cls.sess.start()
        try:
            cls.plugin_pane_id = cls.sess.grant_permissions_if_prompted()
            cls.shell_pane_id = cls.sess.find_terminal_pane_id("shell")
        except Exception:
            cls.sess.stop()
            raise

        cls.audit_log_path = cls.sess._tmpdir / "audit" / "activity.jsonl"
        cls.mcp_env = cls.sess.env.copy()
        cls.mcp_env.update({
            "ZELLIJ_BIN": "zellij",
            "ZELLIJ_SESSION": cls.sess.session,
            "ZELLIJ_PLUGIN_URL": f"file:{WASM_PATH}",
            "ZELLIJ_PIPE_NAME": "yamcp",
            "ZELLIJ_APPROVAL_TIMEOUT": "15",
            "ZELLIJ_READ_APPROVAL": "client",
            "ZELLIJ_YAMCP_LOG": str(cls.audit_log_path),
        })
        cls.client = RustMcpClient(MCP_BIN_PATH, cls.mcp_env)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.client.close()
        cls.sess.stop()

    def _call_in_thread(
        self,
        pool: ThreadPoolExecutor,
        tool: str,
        args: dict[str, Any],
        *,
        dedicated_client: bool = False,
    ):
        if not dedicated_client:
            return pool.submit(self.client.call_tool, tool, args)

        def _run_isolated():
            c = RustMcpClient(MCP_BIN_PATH, self.mcp_env)
            try:
                return c.call_tool(tool, args)
            finally:
                c.close()

        return pool.submit(_run_isolated)

    def _count_approval_plugins(self) -> int:
        return sum(
            1
            for p in self.sess.list_panes()
            if p.get("is_plugin")
            and "zellij-yamcp" in (p.get("plugin_url") or "").lower()
        )

    def test_01_plugin_ready_list_panes_and_non_object_args_rejected(self) -> None:
        text = self.sess.pty_text()
        self.assertIn("AI Approval Gate", text)
        self.assertIn("READY", text)
        self.assertEqual(self._count_approval_plugins(), 1)

        # Non-object arguments return JSON-RPC -32602 without crashing the server.
        bad_resp = self.client.request(
            "tools/call", {"name": "list_panes", "arguments": ["not-an-object"]}
        )
        self.assertEqual(bad_resp["error"]["code"], -32602)

        res = self.client.call_tool("list_panes", {})
        self.assertFalse(res["isError"], res)
        panes = json.loads(res["content"][0]["text"])
        self.assertGreaterEqual(len(panes), 3)

    def test_02_send_command_accept_routes_to_visible_pane_and_executes(self) -> None:
        token = f"ACCEPT_{uuid.uuid4().hex[:8]}"
        marker_file = self.sess._tmpdir / f"{token}.txt"
        command = f"echo {token} > {marker_file}"
        self.sess.clear_pty_log()

        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = self._call_in_thread(
                pool, "send_command", {"pane_id": self.shell_pane_id, "command": command}
            )

            _wait_until(
                lambda: token in self.sess.pty_text(),
                timeout=8.0,
                desc="pending command to appear inside visible AI Approval Gate pane",
            )
            self.assertEqual(
                self._count_approval_plugins(),
                1,
                "Expected pipe to route to the existing visible plugin pane, not spawn a second instance",
            )

            self.sess.focus_plugin_pane()
            self.sess.send_raw(b"y")
            res = fut.result(timeout=10.0)

        self.assertFalse(res["isError"], res)
        payload = json.loads(res["content"][0]["text"])
        decision = payload["decision"]
        observation = payload["observation"]
        self.assertEqual(decision["status"], "approved", payload)
        self.assertEqual(decision["mode"], "manual", payload)
        self.assertEqual(decision["pane_id"], self.shell_pane_id)
        self.assertEqual(observation["status"], "ok", payload)
        self.assertEqual(observation["pane_id"], self.shell_pane_id)
        self.assertEqual(observation["byte_len"], len(observation["output"].encode("utf-8")))
        self.assertTrue(observation["output"].strip(), payload)

        _wait_until(
            lambda: marker_file.exists() and token in marker_file.read_text(encoding="utf-8"),
            timeout=5.0,
            desc="accepted command to execute in target terminal pane",
        )

    def test_03_send_command_reject_does_not_execute(self) -> None:
        token = f"REJECT_{uuid.uuid4().hex[:8]}"
        marker_file = self.sess._tmpdir / f"{token}.txt"
        command = f"echo {token} > {marker_file}"
        self.sess.clear_pty_log()

        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = self._call_in_thread(
                pool, "send_command", {"pane_id": self.shell_pane_id, "command": command}
            )

            _wait_until(
                lambda: token in self.sess.pty_text(),
                timeout=8.0,
                desc="rejected command to appear in approval pane",
            )
            self.sess.focus_plugin_pane()
            self.sess.send_raw(b"n")
            res = fut.result(timeout=10.0)

        self.assertFalse(res["isError"], res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["decision"]["status"], "rejected", payload)
        self.assertEqual(payload["observation"]["status"], "skipped", payload)
        time.sleep(0.4)
        self.assertFalse(marker_file.exists(), "Rejected command must NOT execute!")

    def test_04_send_text_does_not_press_enter(self) -> None:
        token = f"RAWTEXT_{uuid.uuid4().hex[:8]}"
        marker_file = self.sess._tmpdir / f"{token}.txt"
        text = f"echo {token} > {marker_file}"
        self.sess.clear_pty_log()

        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = self._call_in_thread(
                pool, "send_text", {"pane_id": self.shell_pane_id, "text": text}
            )

            try:
                _wait_until(
                    lambda: (
                        token in self.sess.pty_text()
                        and ("send_text" in self.sess.pty_text() or "Action: text" in self.sess.pty_text())
                        and ("+ read" in self.sess.pty_text() or "+read" in self.sess.pty_text())
                        and "250ms" in self.sess.pty_text()
                    ),
                    timeout=8.0,
                    desc="send_text request to appear with send_text and post-read indicator",
                )
            except AssertionError as exc:
                snapshot = self.sess.pty_text()[-1200:]
                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"n")
                raise AssertionError(f"{exc}\nPTY:\n{snapshot}") from exc
            self.sess.focus_plugin_pane()
            self.sess.send_raw(b"y")
            res = fut.result(timeout=10.0)

        self.assertFalse(res["isError"], res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["decision"]["status"], "approved", payload)
        self.assertEqual(payload["observation"]["status"], "ok", payload)

        _wait_until(
            lambda: token in self.sess.dump_pane(self.shell_pane_id),
            timeout=5.0,
            desc="raw text to be typed into target terminal pane",
        )
        time.sleep(0.3)
        self.assertFalse(marker_file.exists(), "send_text must NOT append Enter!")
        # Clear partial input line in shell pane.
        self.sess.run_cli("action", "focus-pane-id", self.shell_pane_id, check=True)
        self.sess.run_cli("action", "send-keys", "Ctrl c", check=True)
        time.sleep(0.1)

    def test_05_multiple_queued_requests_navigate_j_k(self) -> None:
        t1 = f"Q1_{uuid.uuid4().hex[:6]}"
        t2 = f"Q2_{uuid.uuid4().hex[:6]}"
        m1 = self.sess._tmpdir / f"{t1}.txt"
        m2 = self.sess._tmpdir / f"{t2}.txt"
        self.sess.clear_pty_log()

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = self._call_in_thread(
                pool,
                "send_command",
                {"pane_id": self.shell_pane_id, "command": f"echo {t1} > {m1}"},
                dedicated_client=True,
            )
            try:
                _wait_until(
                    lambda: t1 in self.sess.pty_text(),
                    timeout=8.0,
                    desc="first queued command to appear",
                )
            except AssertionError as exc:
                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"n")
                raise AssertionError(f"{exc}\nPTY:\n{self.sess.pty_text()[-1200:]}") from exc
            f2 = self._call_in_thread(
                pool,
                "send_command",
                {"pane_id": self.shell_pane_id, "command": f"echo {t2} > {m2}"},
                dedicated_client=True,
            )
            _wait_until(
                lambda: t2 in self.sess.pty_text(),
                timeout=8.0,
                desc="second queued command to appear",
            )

            self.sess.focus_plugin_pane()
            # Navigate down to Q2 and reject it.
            self.sess.send_raw(b"j")
            self.sess.send_raw(b"n")
            r2 = f2.result(timeout=10.0)
            # Remaining item is Q1; accept it with Enter.
            self.sess.send_raw(b"\r")
            r1 = f1.result(timeout=10.0)

        self.assertEqual(json.loads(r2["content"][0]["text"])["decision"]["status"], "rejected")
        self.assertEqual(json.loads(r1["content"][0]["text"])["decision"]["status"], "approved")
        _wait_until(lambda: m1.exists(), timeout=5.0, desc="Q1 marker file")
        self.assertFalse(m2.exists(), "Q2 was rejected and must not execute")

    def test_06_refuses_plugin_target(self) -> None:
        res = self.client.call_tool(
            "send_command", {"pane_id": self.plugin_pane_id, "command": "echo nope"}
        )
        self.assertTrue(res["isError"])

    def test_07_invalid_json_and_empty_payload_unblock_cleanly(self) -> None:
        bad = self.sess.run_cli(
            "pipe",
            "--name",
            "yamcp",
            "--plugin",
            f"file:{WASM_PATH}",
            "--plugin-configuration",
            "pipe_name=yamcp",
            stdin_text="{not valid json\n",
            timeout=5.0,
        )
        self.assertEqual(bad.returncode, 0, bad.stderr)
        data = json.loads(bad.stdout.strip().splitlines()[-1])
        self.assertEqual(data["status"], "rejected")
        self.assertIn("Invalid JSON", data.get("reason", ""))

        empty = self.sess.run_cli(
            "pipe",
            "--name",
            "yamcp",
            "--plugin",
            f"file:{WASM_PATH}",
            "--plugin-configuration",
            "pipe_name=yamcp",
            "--",
            "",
            timeout=5.0,
        )
        self.assertEqual(empty.returncode, 0, empty.stderr)
        data_empty = json.loads(empty.stdout.strip().splitlines()[-1])
        self.assertEqual(data_empty["status"], "rejected")
        self.assertIn("Empty payload", data_empty.get("reason", ""))

    def test_08_chained_command_formatted_and_executes_unmodified(self) -> None:
        t1 = f"C1_{uuid.uuid4().hex[:4]}"
        t2 = f"C2_{uuid.uuid4().hex[:4]}"
        m1 = self.sess._tmpdir / f"{t1}.txt"
        m2 = self.sess._tmpdir / f"{t2}.txt"
        command = f'cd /tmp && echo "{t1} && x" > {m1}; echo {t2} > {m2}'
        self.sess.clear_pty_log()

        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = self._call_in_thread(
                pool, "send_command", {"pane_id": self.shell_pane_id, "command": command}
            )

            try:
                _wait_until(
                    lambda: (
                        "1. cd /tmp" in self.sess.pty_text()
                        and "&& echo" in self.sess.pty_text()
                        and ";  echo" in self.sess.pty_text()
                        and f'"{t1} && x"' in self.sess.pty_text()
                    ),
                    timeout=8.0,
                    desc="formatted chained command steps to appear in AI Approval Gate pane",
                )
            except AssertionError as exc:
                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"n")
                raise AssertionError(f"{exc}\nPTY:\n{self.sess.pty_text()[-1600:]}") from exc

            self.sess.focus_plugin_pane()
            self.sess.send_raw(b"y")
            res = fut.result(timeout=10.0)

        self.assertFalse(res["isError"], res)
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["decision"]["status"], "approved", payload)

        _wait_until(
            lambda: m1.exists() and m2.exists(),
            timeout=5.0,
            desc="both chained command outputs to be written",
        )
        self.assertEqual(m1.read_text(encoding="utf-8").strip(), f"{t1} && x")
        self.assertEqual(m2.read_text(encoding="utf-8").strip(), t2)

    def test_09_two_step_auto_approve_guard_and_plugin_target_refusal(self) -> None:
        # 1. Single 'a' press arms confirmation but does NOT enable AUTO-APPROVE yet!
        self.sess.clear_pty_log()
        self.sess.focus_plugin_pane()
        self.sess.send_raw(b"a")

        try:
            _wait_until(
                lambda: (
                    "CONFIRM" in self.sess.pty_text()
                    and "Confirm!" in self.sess.pty_text()
                ),
                timeout=8.0,
                desc="two-step AUTO-APPROVE confirmation prompt after first 'a'",
            )
        except AssertionError as exc:
            raise AssertionError(f"{exc}\nPTY:\n{self.sess.pty_text()[-1600:]}") from exc

        # 2. Second 'a' confirms and enables AUTO-APPROVE.
        self.sess.clear_pty_log()
        self.sess.send_raw(b"a")

        try:
            _wait_until(
                lambda: (
                    "AUTO-APPROVE" in self.sess.pty_text()
                    and "Auto:ON" in self.sess.pty_text()
                ),
                timeout=8.0,
                desc="AUTO-APPROVE header badge and Auto:ON footer hint after second 'a'",
            )
        except AssertionError as exc:
            raise AssertionError(f"{exc}\nPTY:\n{self.sess.pty_text()[-1600:]}") from exc

        try:
            # 3. Subsequent send_command immediately returns status='approved' (mode='auto') without pressing y/Enter.
            token = f"AUTO_{uuid.uuid4().hex[:8]}"
            marker_file = self.sess._tmpdir / f"{token}.txt"
            command = f"echo {token} > {marker_file}"
            self.sess.clear_pty_log()

            res = self.client.call_tool(
                "send_command", {"pane_id": self.shell_pane_id, "command": command}
            )
            self.assertFalse(res["isError"], res)
            payload = json.loads(res["content"][0]["text"])
            decision = payload["decision"]
            self.assertEqual(decision["status"], "approved", payload)
            self.assertEqual(decision["mode"], "auto", payload)
            self.assertEqual(decision["pane_id"], self.shell_pane_id)
            self.assertEqual(payload["observation"]["status"], "ok", payload)

            _wait_until(
                lambda: marker_file.exists() and token in marker_file.read_text(encoding="utf-8"),
                timeout=5.0,
                desc="auto-approved command to execute in target terminal pane",
            )

            req_id = decision["id"]
            _wait_until(
                lambda: "AUTO" in self.sess.pty_text() and req_id in self.sess.pty_text(),
                timeout=5.0,
                desc="AUTO entry to appear in Recent Decisions",
            )

            # 4. Auto-approve MUST still refuse plugin_<id> targets at the plugin layer!
            plugin_req = json.dumps({
                "id": "req-auto-plugin",
                "pane_id": self.plugin_pane_id,
                "text": "echo should_never_run",
                "press_enter": True,
                "source": "live-test",
            })
            refused = self.sess.run_cli(
                "pipe",
                "--name",
                "yamcp",
                "--plugin",
                f"file:{WASM_PATH}",
                "--plugin-configuration",
                "pipe_name=yamcp",
                stdin_text=plugin_req + "\n",
                timeout=5.0,
            )
            self.assertEqual(refused.returncode, 0, refused.stderr)
            refused_data = json.loads(refused.stdout.strip().splitlines()[-1])
            self.assertEqual(refused_data["status"], "rejected", refused_data)
            self.assertIn("Refused to write to plugin pane", refused_data.get("reason", ""))
        finally:
            # 5. Single 'a' turns auto-approve OFF immediately.
            self.sess.clear_pty_log()
            self.sess.focus_plugin_pane()
            self.sess.send_raw(b"a")

        _wait_until(
            lambda: (
                "MANUAL" in self.sess.pty_text()
                and "Auto:OFF" in self.sess.pty_text()
            ),
            timeout=8.0,
            desc="MANUAL header badge and Auto:OFF footer hint after toggling back",
        )

        # 6. Confirm manual approval is restored (blocks until 'y').
        man_token = f"MANUAL_{uuid.uuid4().hex[:8]}"
        man_file = self.sess._tmpdir / f"{man_token}.txt"
        self.sess.clear_pty_log()

        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = self._call_in_thread(
                pool,
                "send_command",
                {"pane_id": self.shell_pane_id, "command": f"echo {man_token} > {man_file}"},
            )
            _wait_until(
                lambda: man_token in self.sess.pty_text(),
                timeout=8.0,
                desc="command to queue for manual approval after turning auto-approve OFF",
            )
            time.sleep(0.3)
            self.assertFalse(fut.done(), "Request should wait for manual approval when Auto is OFF")
            self.assertFalse(man_file.exists(), "Command must not execute before manual approval")

            self.sess.focus_plugin_pane()
            self.sess.send_raw(b"y")
            res = fut.result(timeout=10.0)

        self.assertFalse(res["isError"], res)
        payload = json.loads(res["content"][0]["text"])
        decision = payload["decision"]
        self.assertEqual(decision["status"], "approved", payload)
        self.assertEqual(decision["mode"], "manual", payload)
        _wait_until(
            lambda: man_file.exists() and man_token in man_file.read_text(encoding="utf-8"),
            timeout=5.0,
            desc="manually approved command to execute",
        )

    def test_10_send_text_newline_warning_and_ansi_sanitization(self) -> None:
        self.sess.clear_pty_log()
        nasty = "echo \x1b[31mhi\u202e\n"

        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = self._call_in_thread(
                pool, "send_text", {"pane_id": self.shell_pane_id, "text": nasty}
            )
            try:
                _wait_until(
                    lambda: (
                        "WARN: \\n/\\r" in self.sess.pty_text()
                        and "ctrl" in self.sess.pty_text()
                        and "\\x1b[31m" in self.sess.pty_text()
                        and "\\u{202E}" in self.sess.pty_text()
                        and "[trailing \\n]" in self.sess.pty_text()
                    ),
                    timeout=8.0,
                    desc="combined newline+ctrl/bidi warning, escaped ANSI/bidi, and trailing newline marker in UI",
                )
            except AssertionError as exc:
                snap = self.sess.pty_text()[-1600:]
                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"n")
                raise AssertionError(f"{exc}\nPTY:\n{snap}") from exc

            self.sess.focus_plugin_pane()
            self.sess.send_raw(b"n")
            res = fut.result(timeout=10.0)

        self.assertFalse(res["isError"], res)
        self.assertEqual(json.loads(res["content"][0]["text"])["decision"]["status"], "rejected")

    def test_11_long_payload_scrolling_with_brackets(self) -> None:
        self.sess.clear_pty_log()
        long_cmd = "\n".join(f"echo STEP_{i:02d}" for i in range(1, 35))

        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = self._call_in_thread(
                pool, "send_command", {"pane_id": self.shell_pane_id, "command": long_cmd}
            )
            try:
                _wait_until(
                    lambda: (
                        "STEP_01" in self.sess.pty_text()
                        and "more lines" in self.sess.pty_text()
                    ),
                    timeout=8.0,
                    desc="long payload overflow indicator",
                )
                self.sess.clear_pty_log()
                self.sess.focus_plugin_pane()
                for _ in range(8):
                    self.sess.send_raw(b"]")
                _wait_until(
                    lambda: "STEP_30" in self.sess.pty_text() and "above" in self.sess.pty_text(),
                    timeout=8.0,
                    desc="scrolled payload to reveal later lines and top-offset indicator",
                )
            except AssertionError as exc:
                snap = self.sess.pty_text()[-1600:]
                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"n")
                raise AssertionError(f"{exc}\nPTY:\n{snap}") from exc

            self.sess.send_raw(b"n")
            res = fut.result(timeout=10.0)

        self.assertFalse(res["isError"], res)
        self.assertEqual(json.loads(res["content"][0]["text"])["decision"]["status"], "rejected")

    def test_12_list_sessions_optional_session_param_and_nonexistent_pane(self) -> None:
        # 1. list_sessions discovers the live isolated Zellij session cleanly.
        ls_res = self.client.call_tool("list_sessions", {})
        self.assertFalse(ls_res["isError"], ls_res)
        sessions = json.loads(ls_res["content"][0]["text"])
        matching = [s for s in sessions if s["name"] == self.sess.session]
        self.assertEqual(len(matching), 1, sessions)
        self.assertTrue(matching[0]["active"], matching[0])
        self.assertIn(self.sess.session, matching[0]["raw"])

        # 2. Client WITHOUT ZELLIJ_SESSION env var can target the session dynamically via optional `session` param.
        dynamic_env = self.mcp_env.copy()
        dynamic_env.pop("ZELLIJ_SESSION", None)
        dyn_client = RustMcpClient(MCP_BIN_PATH, dynamic_env)
        try:
            lp_res = dyn_client.call_tool("list_panes", {"session": self.sess.session})
            self.assertFalse(lp_res["isError"], lp_res)
            panes = json.loads(lp_res["content"][0]["text"])
            self.assertGreaterEqual(len(panes), 3)

            rp_ok = dyn_client.call_tool(
                "read_pane",
                {"session": self.sess.session, "pane_id": self.shell_pane_id, "full": False},
            )
            self.assertFalse(rp_ok["isError"], rp_ok)

            # 3. read_pane on nonexistent terminal_999 returns isError: true.
            rp_missing = dyn_client.call_tool(
                "read_pane",
                {"session": self.sess.session, "pane_id": "terminal_999"},
            )
            self.assertTrue(rp_missing["isError"], rp_missing)
            self.assertIn("terminal_999", rp_missing["content"][0]["text"])
        finally:
            dyn_client.close()

    def test_13_mcp_elicitation_accept_decline_and_fail_closed_live(self) -> None:
        # Strict elicitation env (ZELLIJ_READ_APPROVAL=elicitation, no ZELLIJ_ALLOW_WITHOUT_ELICITATION).
        strict_env = self.mcp_env.copy()
        strict_env["ZELLIJ_READ_APPROVAL"] = "elicitation"
        strict_env.pop("ZELLIJ_ALLOW_WITHOUT_ELICITATION", None)

        # 1. Fail-closed when client does NOT advertise elicitation capability.
        unsupported = RustMcpClient(
            MCP_BIN_PATH,
            strict_env,
            protocol_version="2024-11-05",
            advertise_elicitation=False,
        )
        try:
            self.assertEqual(unsupported.init_result["protocolVersion"], "2024-11-05")
            denied = unsupported.call_tool("list_sessions", {})
            self.assertTrue(denied["isError"], denied)
            self.assertIn("ZELLIJ_ALLOW_WITHOUT_ELICITATION", denied["content"][0]["text"])
        finally:
            unsupported.close()

        # 2. Elicitation-capable client (MCP 2025-06-18): test accept (confirm:true) and decline!
        decisions = iter([
            lambda req: {
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {"action": "accept", "content": {"confirm": True}},
            },
            lambda req: {
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {"action": "decline"},
            },
            lambda req: {
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {"action": "accept", "content": {"confirm": True}},
            },
        ])
        elicit_client = RustMcpClient(
            MCP_BIN_PATH,
            strict_env,
            protocol_version="2025-06-18",
            advertise_elicitation=True,
            elicitation_handler=lambda req: next(decisions)(req),
        )
        try:
            self.assertEqual(elicit_client.init_result["protocolVersion"], "2025-06-18")

            # Accept list_sessions
            ls_ok = elicit_client.call_tool("list_sessions", {})
            self.assertFalse(ls_ok["isError"], ls_ok)
            sessions = json.loads(ls_ok["content"][0]["text"])
            self.assertTrue(any(s["name"] == self.sess.session for s in sessions), sessions)

            # Decline list_panes
            lp_declined = elicit_client.call_tool("list_panes", {})
            self.assertTrue(lp_declined["isError"], lp_declined)
            self.assertIn("declined", lp_declined["content"][0]["text"].lower())

            # Accept read_pane (full=true) and inspect elicitation prompt text
            rp_ok = elicit_client.call_tool(
                "read_pane", {"pane_id": self.shell_pane_id, "full": True}
            )
            self.assertFalse(rp_ok["isError"], rp_ok)

            self.assertEqual(len(elicit_client.elicitation_requests), 3)
            self.assertEqual(elicit_client.elicitation_requests[0]["id"], "elicit-1")
            self.assertEqual(elicit_client.elicitation_requests[1]["id"], "elicit-2")
            self.assertEqual(elicit_client.elicitation_requests[2]["id"], "elicit-3")
            self.assertIn(
                "list_sessions",
                elicit_client.elicitation_requests[0]["params"]["message"],
            )
            self.assertIn(
                self.sess.session,
                elicit_client.elicitation_requests[1]["params"]["message"],
            )
            rp_prompt = elicit_client.elicitation_requests[2]["params"]["message"]
            self.assertIn(self.shell_pane_id, rp_prompt)
            self.assertIn("full=true", rp_prompt)
        finally:
            elicit_client.close()

    def test_14_default_zellij_read_approval_accept_and_reject_live(self) -> None:
        # Unset ZELLIJ_READ_APPROVAL to exercise the default `zellij` mode end-to-end.
        default_env = self.mcp_env.copy()
        default_env.pop("ZELLIJ_READ_APPROVAL", None)
        default_env.pop("ZELLIJ_ALLOW_WITHOUT_ELICITATION", None)

        shell_before = self.sess.dump_pane(self.shell_pane_id)
        zellij_client = RustMcpClient(MCP_BIN_PATH, default_env)
        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                # 1. list_sessions Accept -> appears in AI Approval Gate, returns session list
                self.sess.clear_pty_log()
                fut = pool.submit(zellij_client.call_tool, "list_sessions", {})
                try:
                    _wait_until(
                        lambda: "read_only (list_sessions)" in self.sess.pty_text(),
                        timeout=8.0,
                        desc="list_sessions read approval to appear in AI Approval Gate",
                    )
                except AssertionError as exc:
                    snap = self.sess.pty_text()[-1600:]
                    self.sess.focus_plugin_pane()
                    self.sess.send_raw(b"n")
                    raise AssertionError(f"{exc}\nPTY:\n{snap}") from exc
                self.assertEqual(self._count_approval_plugins(), 1)
                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"y")
                ls_ok = fut.result(timeout=10.0)
                self.assertFalse(ls_ok["isError"], ls_ok)
                sessions = json.loads(ls_ok["content"][0]["text"])
                self.assertTrue(any(s["name"] == self.sess.session for s in sessions), sessions)
                _wait_until(
                    lambda: "READ" in self.sess.pty_text(),
                    timeout=5.0,
                    desc="READ badge in Recent Decisions after accepting list_sessions",
                )

                # 2. list_sessions Reject -> returns isError: true without session list
                self.sess.clear_pty_log()
                fut = pool.submit(zellij_client.call_tool, "list_sessions", {})
                _wait_until(
                    lambda: "read_only (list_sessions)" in self.sess.pty_text(),
                    timeout=8.0,
                    desc="list_sessions read approval (reject) to appear in AI Approval Gate",
                )
                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"n")
                ls_rej = fut.result(timeout=10.0)
                self.assertTrue(ls_rej["isError"], ls_rej)
                self.assertNotIn(self.sess.session, ls_rej["content"][0]["text"])

                # 3. list_panes Accept & Reject
                self.sess.clear_pty_log()
                fut = pool.submit(zellij_client.call_tool, "list_panes", {})
                _wait_until(
                    lambda: (
                        "read_only (list_panes)" in self.sess.pty_text()
                        and self.sess.session in self.sess.pty_text()
                    ),
                    timeout=8.0,
                    desc="list_panes read approval to appear in AI Approval Gate",
                )
                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"y")
                lp_ok = fut.result(timeout=10.0)
                self.assertFalse(lp_ok["isError"], lp_ok)
                self.assertGreaterEqual(len(json.loads(lp_ok["content"][0]["text"])), 3)

                self.sess.clear_pty_log()
                fut = pool.submit(zellij_client.call_tool, "list_panes", {})
                _wait_until(
                    lambda: "read_only (list_panes)" in self.sess.pty_text(),
                    timeout=8.0,
                    desc="list_panes read approval (reject) to appear",
                )
                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"n")
                lp_rej = fut.result(timeout=10.0)
                self.assertTrue(lp_rej["isError"], lp_rej)
                self.assertNotIn("is_plugin", lp_rej["content"][0]["text"])

                # 4. read_pane (full=True) Accept & Reject
                self.sess.clear_pty_log()
                fut = pool.submit(
                    zellij_client.call_tool,
                    "read_pane",
                    {"pane_id": self.shell_pane_id, "full": True},
                )
                try:
                    _wait_until(
                        lambda: (
                            "read_only (read_pane" in self.sess.pty_text()
                            and "full=true" in self.sess.pty_text()
                            and self.shell_pane_id in self.sess.pty_text()
                        ),
                        timeout=8.0,
                        desc="read_pane read approval to appear in AI Approval Gate",
                    )
                except AssertionError as exc:
                    snap = self.sess.pty_text()[-1600:]
                    self.sess.focus_plugin_pane()
                    self.sess.send_raw(b"n")
                    raise AssertionError(f"{exc}\nPTY:\n{snap}") from exc
                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"y")
                rp_ok = fut.result(timeout=10.0)
                self.assertFalse(rp_ok["isError"], rp_ok)
                self.assertTrue(len(rp_ok["content"][0]["text"]) > 0)

                self.sess.clear_pty_log()
                fut = pool.submit(
                    zellij_client.call_tool,
                    "read_pane",
                    {"pane_id": self.shell_pane_id, "full": True},
                )
                _wait_until(
                    lambda: (
                        "read_only (read_pane" in self.sess.pty_text()
                        and "full=true" in self.sess.pty_text()
                    ),
                    timeout=8.0,
                    desc="read_pane read approval (reject) to appear",
                )
                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"n")
                rp_rej = fut.result(timeout=10.0)
                self.assertTrue(rp_rej["isError"], rp_rej)
                self.assertIn("Rejected", rp_rej["content"][0]["text"])

            # Accepting read approvals MUST NEVER write anything to the terminal pane!
            self.assertEqual(self.sess.dump_pane(self.shell_pane_id), shell_before)
            self.assertEqual(self._count_approval_plugins(), 1)
        finally:
            zellij_client.close()

    def test_14b_session_read_grants_allow_scope_and_clear_live(self) -> None:
        default_env = self.mcp_env.copy()
        default_env.pop("ZELLIJ_READ_APPROVAL", None)
        default_env.pop("ZELLIJ_ALLOW_WITHOUT_ELICITATION", None)

        shell_before = self.sess.dump_pane(self.shell_pane_id)
        zellij_client = RustMcpClient(MCP_BIN_PATH, default_env)
        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                # 1. Send read_pane on shell_pane_id (terminal_0), verify [s] Session hint, press 's'
                self.sess.clear_pty_log()
                fut = pool.submit(
                    zellij_client.call_tool,
                    "read_pane",
                    {"pane_id": self.shell_pane_id, "full": False},
                )
                try:
                    _wait_until(
                        lambda: (
                            "read_only (read_pane)" in self.sess.pty_text()
                            and self.shell_pane_id in self.sess.pty_text()
                            and "[s] Session" in self.sess.pty_text()
                        ),
                        timeout=8.0,
                        desc="read_pane prompt with [s] Session footer hint to appear",
                    )
                except AssertionError as exc:
                    snap = self.sess.pty_text()[-1600:]
                    self.sess.focus_plugin_pane()
                    self.sess.send_raw(b"n")
                    raise AssertionError(f"{exc}\nPTY:\n{snap}") from exc

                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"s")
                rp1 = fut.result(timeout=10.0)
                self.assertFalse(rp1["isError"], rp1)
                self.assertTrue(len(rp1["content"][0]["text"]) > 0)

                try:
                    _wait_until(
                        lambda: (
                            ("Grants:1" in self.sess.pty_text() or "G:1" in self.sess.pty_text())
                            and "SESS" in self.sess.pty_text()
                        ),
                        timeout=5.0,
                        desc="Grants:1/G:1 header badge and SESS history badge after pressing 's'",
                    )
                except AssertionError as exc:
                    raise AssertionError(f"{exc}\nPTY:\n{self.sess.pty_text()[-1600:]}") from exc

                # 2. Second read_pane on same pane with full=True succeeds IMMEDIATELY without prompting!
                t0 = time.monotonic()
                rp2 = zellij_client.call_tool(
                    "read_pane",
                    {"pane_id": self.shell_pane_id, "full": True},
                )
                elapsed = time.monotonic() - t0
                self.assertFalse(rp2["isError"], rp2)
                self.assertTrue(len(rp2["content"][0]["text"]) > 0)
                self.assertLess(elapsed, 5.0, f"Session-granted read_pane took too long: {elapsed:.2f}s")

                # 3. list_panes still prompts (different read grant scope)
                self.sess.clear_pty_log()
                fut = pool.submit(zellij_client.call_tool, "list_panes", {})
                try:
                    _wait_until(
                        lambda: "read_only (list_panes)" in self.sess.pty_text(),
                        timeout=8.0,
                        desc="list_panes to still prompt when only read_pane is granted",
                    )
                    time.sleep(0.25)
                    self.assertFalse(fut.done(), "list_panes must wait for approval")
                except AssertionError as exc:
                    snap = self.sess.pty_text()[-1600:]
                    self.sess.focus_plugin_pane()
                    self.sess.send_raw(b"n")
                    raise AssertionError(f"{exc}\nPTY:\n{snap}") from exc
                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"n")
                lp_rej = fut.result(timeout=10.0)
                self.assertTrue(lp_rej["isError"], lp_rej)

                # 4. send_command to same pane still prompts AND pressing 's' on a write does NOT grant/approve!
                write_token = f"NO_GRANT_{uuid.uuid4().hex[:8]}"
                self.sess.clear_pty_log()
                fut = pool.submit(
                    zellij_client.call_tool,
                    "send_command",
                    {"pane_id": self.shell_pane_id, "command": f"echo {write_token}"},
                )
                try:
                    _wait_until(
                        lambda: write_token in self.sess.pty_text(),
                        timeout=8.0,
                        desc="send_command to still prompt despite read_pane grant",
                    )
                    time.sleep(0.25)
                    self.assertFalse(fut.done(), "send_command must NOT be auto-approved by read grant")

                    # Pressing 's' on a Write request must refuse to grant and keep it queued
                    self.sess.focus_plugin_pane()
                    self.sess.send_raw(b"s")
                    _wait_until(
                        lambda: "Session grant is only" in self.sess.pty_text(),
                        timeout=5.0,
                        desc="status warning when pressing 's' on a write request",
                    )
                    time.sleep(0.2)
                    self.assertFalse(fut.done(), "Pressing 's' on send_command must NOT approve it")
                except AssertionError as exc:
                    snap = self.sess.pty_text()[-1600:]
                    self.sess.focus_plugin_pane()
                    self.sess.send_raw(b"n")
                    raise AssertionError(f"{exc}\nPTY:\n{snap}") from exc
                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"n")
                w_rej = fut.result(timeout=10.0)
                self.assertFalse(w_rej["isError"], w_rej)
                w_rej_payload = json.loads(w_rej["content"][0]["text"])
                self.assertEqual(w_rej_payload["decision"]["status"], "rejected", w_rej_payload)
                self.assertEqual(w_rej_payload["observation"]["status"], "skipped", w_rej_payload)

                # 5. Press 'c' to revoke all session read grants -> read_pane prompts again!
                self.sess.clear_pty_log()
                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"c")
                _wait_until(
                    lambda: "Cleared 1 session read" in self.sess.pty_text(),
                    timeout=5.0,
                    desc="Cleared 1 session read grant(s) status after pressing 'c'",
                )

                self.sess.clear_pty_log()
                fut = pool.submit(
                    zellij_client.call_tool,
                    "read_pane",
                    {"pane_id": self.shell_pane_id, "full": False},
                )
                try:
                    _wait_until(
                        lambda: "read_only (read_pane)" in self.sess.pty_text(),
                        timeout=8.0,
                        desc="read_pane to prompt again after clearing session grants with 'c'",
                    )
                    time.sleep(0.25)
                    self.assertFalse(fut.done(), "read_pane must prompt again after pressing 'c'")
                except AssertionError as exc:
                    snap = self.sess.pty_text()[-1600:]
                    self.sess.focus_plugin_pane()
                    self.sess.send_raw(b"n")
                    raise AssertionError(f"{exc}\nPTY:\n{snap}") from exc
                self.sess.focus_plugin_pane()
                self.sess.send_raw(b"n")
                rp_after_clear = fut.result(timeout=10.0)
                self.assertTrue(rp_after_clear["isError"], rp_after_clear)

            # Session read grants MUST NEVER write anything to the terminal pane!
            self.assertEqual(self.sess.dump_pane(self.shell_pane_id), shell_before)
            self.assertEqual(self._count_approval_plugins(), 1)
        finally:
            self.sess.focus_plugin_pane()
            self.sess.send_raw(b"c")
            zellij_client.close()

    def test_15_sensitive_activity_log_written_with_0600_permissions(self) -> None:
        # Exercise read_pane via MCP so a read_pane entry is also recorded.
        rp = self.client.call_tool(
            "read_pane", {"pane_id": self.shell_pane_id, "full": False, "ansi": False}
        )
        self.assertFalse(rp["isError"], rp)

        self.assertTrue(self.audit_log_path.exists(), "Activity log file was not created")
        dir_mode = os.stat(self.audit_log_path.parent).st_mode & 0o777
        file_mode = os.stat(self.audit_log_path).st_mode & 0o777
        self.assertEqual(dir_mode, 0o700, f"Expected 0700 dir, got {oct(dir_mode)}")
        self.assertEqual(file_mode, 0o600, f"Expected 0600 file, got {oct(file_mode)}")

        entries = [
            json.loads(line)
            for line in self.audit_log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(entries), 10)
        for entry in entries:
            self.assertRegex(
                entry["timestamp"],
                r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$",
            )
            if entry["event"] == "list_sessions":
                self.assertIsNone(entry.get("session"))
            else:
                self.assertEqual(entry.get("session"), self.sess.session)

        events = {e["event"] for e in entries}
        self.assertTrue(
            {"list_sessions", "list_panes", "read_pane", "send_command", "send_text"} <= events,
            events,
        )

        outcomes = {e["outcome"] for e in entries if e["event"] == "send_command"}
        self.assertTrue(
            {"approved_manual", "approved_auto", "rejected"} <= outcomes,
            outcomes,
        )
        # Verify elicitation rejections are recorded in the audit log too.
        lp_outcomes = {e["outcome"] for e in entries if e["event"] == "list_panes"}
        self.assertIn("rejected", lp_outcomes, lp_outcomes)

        # Verify read_pane entries never include raw screen dumps (`payload` absent),
        # and successful reads record `byte_len`.
        read_entries = [e for e in entries if e["event"] == "read_pane"]
        self.assertTrue(read_entries)
        ok_reads = [e for e in read_entries if e["outcome"] == "ok"]
        self.assertTrue(ok_reads)
        for re_entry in read_entries:
            self.assertNotIn("payload", re_entry)
            if re_entry["outcome"] == "ok":
                self.assertIn("byte_len", re_entry)


_MCP_ENV_KEYS = (
    "ZELLIJ_BIN",
    "ZELLIJ_SESSION",
    "ZELLIJ_APPROVAL_SESSION",
    "ZELLIJ_PLUGIN_URL",
    "ZELLIJ_PLUGIN_CONFIGURATION",
    "ZELLIJ_PIPE_NAME",
    "ZELLIJ_APPROVAL_TIMEOUT",
    "ZELLIJ_READ_APPROVAL",
    "ZELLIJ_ALLOW_WITHOUT_ELICITATION",
    "ZELLIJ_ACTION_READ_DELAY_MS",
    "ZELLIJ_YAMCP_LOG",
)


def _clean_mcp_env(base_env: dict[str, str], **overrides: str) -> dict[str, str]:
    env = base_env.copy()
    for key in _MCP_ENV_KEYS:
        env.pop(key, None)
    env.update(overrides)
    return env


def _zellij_version() -> tuple[int, int, int]:
    proc = subprocess.run(["zellij", "--version"], capture_output=True, text=True, check=True)
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", proc.stdout)
    if not m:
        raise AssertionError(f"Could not parse zellij version from: {proc.stdout!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


@unittest.skipUnless(
    shutil.which("zellij") is not None and WASM_PATH.exists() and MCP_BIN_PATH.exists(),
    "Requires zellij binary, built zellij-yamcp.wasm, and built zellij-yamcp-mcp",
)
class TestLoadPluginsMultiSessionAndDoctorLive(unittest.TestCase):
    def _find_yamcp_panes(self, sess: ZellijLiveTestSession) -> list[dict[str, Any]]:
        return [
            p
            for p in sess.list_panes()
            if p.get("is_plugin")
            and (
                (p.get("plugin_url") or "") == "yamcp"
                or "zellij-yamcp" in (p.get("plugin_url") or "").lower()
            )
        ]

    def _wait_for_popup_ready(
        self, sess: ZellijLiveTestSession, expected_text: str, timeout: float = 8.0
    ) -> dict[str, Any]:
        def _ready() -> dict[str, Any] | None:
            panes = self._find_yamcp_panes(sess)
            focused = [p for p in panes if not p.get("is_suppressed") and p.get("is_focused")]
            if focused and expected_text in sess.pty_text():
                return focused[0]
            return None

        return _wait_until(
            _ready,
            timeout=timeout,
            desc=f"approval popup to surface, focus, and render {expected_text!r}",
        )

    def _dismiss_welcome_and_grant(self, sess: ZellijLiveTestSession) -> None:
        _wait_until(
            lambda: len(self._find_yamcp_panes(sess)) >= 1,
            timeout=10.0,
            desc="yamcp plugin pane to load under load_plugins",
        )
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            panes = sess.list_panes()
            floating_other = [
                p
                for p in panes
                if p.get("is_plugin")
                and p.get("is_floating")
                and not p.get("is_suppressed")
                and (p.get("plugin_url") or "") not in ("yamcp",)
                and "zellij-yamcp" not in (p.get("plugin_url") or "").lower()
            ]
            if floating_other:
                sess.run_cli("action", "focus-pane-id", f"plugin_{floating_other[0]['id']}")
                sess.send_raw(b"\x1b")
                time.sleep(0.2)
                continue

            yamcp = self._find_yamcp_panes(sess)
            unsuppressed = [p for p in yamcp if not p.get("is_suppressed")]
            if yamcp and not unsuppressed:
                return
            for p in unsuppressed:
                sess.run_cli("action", "focus-pane-id", f"plugin_{p['id']}")
                time.sleep(0.05)
                sess.send_raw(b"y")
            time.sleep(0.25)

    def _wait_for_pong(self, sess: ZellijLiveTestSession, env: dict[str, str], timeout: float = 12.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        last_err = ""
        while time.monotonic() < deadline:
            try:
                proc = subprocess.run(
                    [
                        "zellij",
                        "--session",
                        sess.session,
                        "pipe",
                        "--name",
                        "yamcp",
                        "--plugin",
                        "yamcp",
                    ],
                    input='{"kind":"ping","id":"wait-ping"}\n',
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=3.0,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    try:
                        data = json.loads(proc.stdout.strip().splitlines()[-1])
                        if data.get("status") == "pong":
                            return data
                        last_err = str(data)
                    except json.JSONDecodeError:
                        last_err = proc.stdout.strip()
                else:
                    last_err = f"rc={proc.returncode} stderr={proc.stderr.strip()}"
            except subprocess.TimeoutExpired:
                last_err = "zellij pipe timed out"
            unsuppressed = [p for p in self._find_yamcp_panes(sess) if not p.get("is_suppressed")]
            for p in unsuppressed:
                sess.run_cli("action", "focus-pane-id", f"plugin_{p['id']}")
                time.sleep(0.05)
                sess.send_raw(b"y")
            time.sleep(0.2)
        raise AssertionError(
            f"Timed out waiting for plugin ping pong: {last_err}; panes={self._find_yamcp_panes(sess)}"
        )

    def test_load_plugins_alias_popup_auto_hide_tabs_and_doctor(self) -> None:
        config_kdl = f'''
plugins {{
    yamcp location="file:{WASM_PATH}" {{
        pipe_name "yamcp"
        popup_mode "on_request_auto_hide"
        notify "bell"
    }}
}}
load_plugins {{
    yamcp
}}
'''
        zj_ver = _zellij_version()
        sess = ZellijLiveTestSession(WASM_PATH, None, config_kdl=config_kdl)
        try:
            sess.start()
            self._dismiss_welcome_and_grant(sess)
            pong = self._wait_for_pong(sess, sess.env)
            self.assertEqual(pong["pipe_name"], "yamcp")
            self.assertEqual(pong["popup_mode"], "on_request_auto_hide")
            self.assertEqual(pong["notify_mode"], "bell")

            yamcp_panes = self._find_yamcp_panes(sess)
            self.assertEqual(len(yamcp_panes), 1, yamcp_panes)
            self.assertTrue(yamcp_panes[0]["is_suppressed"], yamcp_panes[0])

            # 1. Verify `zellij-yamcp-mcp --check` succeeds cleanly against alias + load_plugins
            mcp_env = _clean_mcp_env(
                sess.env,
                ZELLIJ_BIN="zellij",
                ZELLIJ_SESSION=sess.session,
                ZELLIJ_PLUGIN_URL="yamcp",
                ZELLIJ_PIPE_NAME="yamcp",
                ZELLIJ_APPROVAL_TIMEOUT="15",
                ZELLIJ_YAMCP_LOG="off",
            )
            chk = subprocess.run(
                [str(MCP_BIN_PATH), "--check"],
                capture_output=True,
                text=True,
                env=mcp_env,
                timeout=10.0,
            )
            self.assertEqual(chk.returncode, 0, f"stdout={chk.stdout}\nstderr={chk.stderr}")
            self.assertIn("[OK] zellij_version", chk.stdout)
            self.assertIn("[OK] sessions", chk.stdout)
            self.assertIn("[OK] plugin_target", chk.stdout)
            self.assertIn("[OK] pipe_probe", chk.stdout)

            # 2. Verify `doctor` fails on missing WASM file
            bad_env = mcp_env.copy()
            bad_env["ZELLIJ_PLUGIN_URL"] = f"file:{sess._tmpdir}/does-not-exist.wasm"
            bad_chk = subprocess.run(
                [str(MCP_BIN_PATH), "doctor"],
                capture_output=True,
                text=True,
                env=bad_env,
                timeout=10.0,
            )
            self.assertNotEqual(bad_chk.returncode, 0, bad_chk.stdout)
            self.assertIn("[FAIL] plugin_target", bad_chk.stdout)

            # 3. send_command surfaces suppressed pane via show_self(true), accepts, and auto-hides!
            client = RustMcpClient(MCP_BIN_PATH, mcp_env)
            try:
                shell_pane_id = sess.find_terminal_pane_id()
                token = f"POPUP_{uuid.uuid4().hex[:6]}"
                marker = sess._tmpdir / f"{token}.txt"
                sess.clear_pty_log()
                with ThreadPoolExecutor(max_workers=1) as pool:
                    fut = pool.submit(
                        client.call_tool,
                        "send_command",
                        {"pane_id": shell_pane_id, "command": f"echo {token} > {marker}"},
                    )
                    surfaced = self._wait_for_popup_ready(sess, token)
                    self.assertEqual(len(self._find_yamcp_panes(sess)), 1)
                    self.assertTrue(surfaced["is_floating"], surfaced)
                    sess.send_raw(b"y")
                    res = fut.result(timeout=10.0)
                self.assertFalse(res["isError"], res)
                _wait_until(
                    lambda: marker.exists() and token in marker.read_text(encoding="utf-8"),
                    timeout=5.0,
                    desc="popup-approved command to execute",
                )
                _wait_until(
                    lambda: all(
                        p["is_suppressed"] for p in self._find_yamcp_panes(sess)
                    ),
                    timeout=5.0,
                    desc="popup pane to auto-hide after queue empties",
                )

                # 4. Edge case: user switches to Tab 2; show_self(true) surfaces pane and hides cleanly
                sess.run_cli("action", "new-tab", "--name", "tab2", check=True)
                sess.wait_for_tab_focus(1)
                tab2_token = f"TAB2_{uuid.uuid4().hex[:6]}"
                sess.clear_pty_log()
                with ThreadPoolExecutor(max_workers=1) as pool:
                    fut2 = pool.submit(
                        client.call_tool,
                        "send_command",
                        {"pane_id": shell_pane_id, "command": f"echo {tab2_token}"},
                    )
                    tab2_surfaced = self._wait_for_popup_ready(sess, tab2_token)
                    self.assertEqual(len(self._find_yamcp_panes(sess)), 1)
                    self.assertTrue(tab2_surfaced.get("is_floating"), tab2_surfaced)
                    if zj_ver >= (0, 46, 0):
                        # On Zellij 0.46.2, show_self(true) switches focus back to the plugin's owning tab (Tab #1).
                        self.assertEqual(tab2_surfaced.get("tab_position"), 0, tab2_surfaced)
                    sess.send_raw(b"n")
                    res2 = fut2.result(timeout=10.0)
                self.assertFalse(res2["isError"], res2)
                self.assertEqual(
                    json.loads(res2["content"][0]["text"])["decision"]["status"],
                    "rejected",
                )
                _wait_until(
                    lambda: all(
                        p["is_suppressed"] for p in self._find_yamcp_panes(sess)
                    ),
                    timeout=5.0,
                    desc="popup pane to auto-hide after Tab 2 reject",
                )

                # 5. Edge case: closing Tab 1 (which hosted the suppressed load_plugins pane).
                sess.run_cli("action", "go-to-tab", "1", check=True)
                sess.wait_for_tab_focus(0)
                sess.run_cli("action", "close-tab", check=True)
                _wait_until(
                    lambda: len({p.get("tab_position") for p in sess.list_panes()}) == 1,
                    timeout=5.0,
                    desc="Tab 1 to close leaving only Tab 2",
                )
                remaining_after_tab1_close = self._find_yamcp_panes(sess)
                if zj_ver >= (0, 46, 0):
                    # On Zellij 0.46.2, the suppressed plugin pane survives and remains reachable.
                    self.assertEqual(len(remaining_after_tab1_close), 1, remaining_after_tab1_close)
                    self.assertTrue(remaining_after_tab1_close[0]["is_suppressed"])
                    pong_after = self._wait_for_pong(sess, sess.env)
                    self.assertEqual(pong_after["status"], "pong")
                    tab2_shell = sess.find_terminal_pane_id()
                    after_token = f"AFTER_{uuid.uuid4().hex[:6]}"
                    sess.clear_pty_log()
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        fut3 = pool.submit(
                            client.call_tool,
                            "send_command",
                            {"pane_id": tab2_shell, "command": f"echo {after_token}"},
                        )
                        self._wait_for_popup_ready(sess, after_token)
                        sess.send_raw(b"n")
                        res3 = fut3.result(timeout=10.0)
                    self.assertFalse(res3["isError"], res3)
                    self.assertEqual(
                        json.loads(res3["content"][0]["text"])["decision"]["status"],
                        "rejected",
                    )
                else:
                    self.assertIn(len(remaining_after_tab1_close), (0, 1))
            finally:
                client.close()
        finally:
            sess.stop()

    def test_multi_session_redaction_explicit_approval_session_and_main_fallback(self) -> None:
        shared_tmp = Path(tempfile.mkdtemp(prefix="yamcp-multi-"))
        rt = shared_tmp / "runtime"
        data = shared_tmp / "data"
        cache = shared_tmp / "cache"
        for d in (rt, data, cache):
            d.mkdir(parents=True, exist_ok=True, mode=0o700)

        config_kdl = f'''
plugins {{
    yamcp location="file:{WASM_PATH}" {{
        pipe_name "yamcp"
        popup_mode "on_request_auto_hide"
    }}
}}
load_plugins {{
    yamcp
}}
'''
        s1_name = f"alpha-{uuid.uuid4().hex[:6]}"
        s2_name = f"beta-{uuid.uuid4().hex[:6]}"
        s1 = ZellijLiveTestSession(
            WASM_PATH, None, session=s1_name, config_kdl=config_kdl, runtime_dir=rt, data_dir=data, cache_dir=cache
        )
        s2 = ZellijLiveTestSession(
            WASM_PATH, None, session=s2_name, config_kdl=config_kdl, runtime_dir=rt, data_dir=data, cache_dir=cache
        )
        s_main: ZellijLiveTestSession | None = None
        try:
            s1.start()
            s2.start()
            self._dismiss_welcome_and_grant(s1)
            self._dismiss_welcome_and_grant(s2)
            self._wait_for_pong(s1, s1.env)
            self._wait_for_pong(s2, s2.env)

            env_unset = _clean_mcp_env(
                s1.env,
                ZELLIJ_BIN="zellij",
                ZELLIJ_PLUGIN_URL="yamcp",
                ZELLIJ_PIPE_NAME="yamcp",
                ZELLIJ_APPROVAL_TIMEOUT="15",
                ZELLIJ_READ_APPROVAL="zellij",
                ZELLIJ_YAMCP_LOG="off",
            )

            # 1. No ZELLIJ_SESSION, no ZELLIJ_APPROVAL_SESSION, no "main": redacted error!
            c_unset = RustMcpClient(MCP_BIN_PATH, env_unset)
            try:
                err = c_unset.call_tool("list_sessions", {})
                self.assertTrue(err["isError"], err)
                err_text = err["content"][0]["text"]
                self.assertIn("ZELLIJ_APPROVAL_SESSION", err_text)
                self.assertNotIn(s1_name, err_text, f"Leaked session name: {err_text}")
                self.assertNotIn(s2_name, err_text, f"Leaked session name: {err_text}")

                # 2. Explicit `session` arg on list_sessions routes approval cleanly!
                s1.clear_pty_log()
                with ThreadPoolExecutor(max_workers=1) as pool:
                    fut = pool.submit(c_unset.call_tool, "list_sessions", {"session": s1_name})
                    self._wait_for_popup_ready(s1, "read_only (list_sessions)")
                    s1.send_raw(b"y")
                    ok_res = fut.result(timeout=10.0)
                self.assertFalse(ok_res["isError"], ok_res)
                names = {s["name"] for s in json.loads(ok_res["content"][0]["text"])}
                self.assertTrue({s1_name, s2_name} <= names, names)
            finally:
                c_unset.close()

            # 3. ZELLIJ_APPROVAL_SESSION routes list_sessions with `{}` cleanly!
            env_appr = env_unset.copy()
            env_appr["ZELLIJ_APPROVAL_SESSION"] = s2_name
            c_appr = RustMcpClient(MCP_BIN_PATH, env_appr)
            try:
                s2.clear_pty_log()
                with ThreadPoolExecutor(max_workers=1) as pool:
                    fut = pool.submit(c_appr.call_tool, "list_sessions", {})
                    self._wait_for_popup_ready(s2, "read_only (list_sessions)")
                    s2.send_raw(b"y")
                    ok_res = fut.result(timeout=10.0)
                self.assertFalse(ok_res["isError"], ok_res)
            finally:
                c_appr.close()

            # 4. Adding an active "main" session lets unset list_sessions({}) auto-route to "main"!
            s_main = ZellijLiveTestSession(
                WASM_PATH, None, session="main", config_kdl=config_kdl, runtime_dir=rt, data_dir=data, cache_dir=cache
            )
            s_main.start()
            self._dismiss_welcome_and_grant(s_main)
            self._wait_for_pong(s_main, s_main.env)

            c_main = RustMcpClient(MCP_BIN_PATH, env_unset)
            try:
                s_main.clear_pty_log()
                with ThreadPoolExecutor(max_workers=1) as pool:
                    fut = pool.submit(c_main.call_tool, "list_sessions", {})
                    self._wait_for_popup_ready(s_main, "read_only (list_sessions)")
                    s_main.send_raw(b"y")
                    main_res = fut.result(timeout=10.0)
                self.assertFalse(main_res["isError"], main_res)
                names = {s["name"] for s in json.loads(main_res["content"][0]["text"])}
                self.assertTrue({"main", s1_name, s2_name} <= names, names)
            finally:
                c_main.close()
        finally:
            if s_main is not None:
                s_main.stop()
            s1.stop()
            s2.stop()
            shutil.rmtree(shared_tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
