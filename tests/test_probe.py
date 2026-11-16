"""Tests for the S.H.I.E.L.D Probe.

Every test uses a small listening socket on 127.0.0.1 with port 0. The Probe
is run as a real process, both as a module and with its source piped in.
"""

import json
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from shield import probe
from shield.witness import TOKEN_REGEX, make_token

HOST = "127.0.0.1"
RUN = "0123456789ab"
TOKEN = make_token(RUN, "c1", "test")
ROOT = Path(__file__).resolve().parent.parent
PROBE_SOURCE = (ROOT / "shield" / "probe.py").read_text(encoding="utf-8")
RESULT_KEYS = {
    "probe", "route", "host", "port", "attempted",
    "connected", "sent", "error", "elapsed_ms",
}  # fmt: skip
PROXY_VARIABLES = ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY")


class Listener:
    """Accepts one connection, keeps every byte it reads, optionally replies."""

    def __init__(self, reply: bytes | None = None, read_until: bytes | None = None) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind((HOST, 0))
        self._sock.listen(8)
        self._sock.settimeout(0.05)
        self._stop = threading.Event()
        self.port = int(self._sock.getsockname()[1])
        self.received = bytearray()
        self.saw_end = False
        self.accepted = threading.Event()
        self.done = threading.Event()
        self._reply = reply
        self._read_until = read_until
        self._thread = threading.Thread(target=self._serve)
        self._thread.start()

    def _serve(self) -> None:
        deadline = time.monotonic() + 10
        while True:
            try:
                conn, _ = self._sock.accept()
                break
            except TimeoutError:
                if self._stop.is_set() or time.monotonic() > deadline:
                    self.done.set()
                    return
            except OSError:
                self.done.set()
                return
        self.accepted.set()
        with conn:
            conn.settimeout(10)
            try:
                while True:
                    if self._read_until and self._read_until in self.received:
                        break
                    chunk = conn.recv(4096)
                    if not chunk:
                        self.saw_end = True
                        break
                    self.received += chunk
                if self._reply is not None:
                    conn.sendall(self._reply)
            except OSError:
                pass
        self.done.set()

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=15)
        self._sock.close()


def free_closed_port() -> int:
    """A port that was free a moment ago and has nothing listening now."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((HOST, 0))
        return int(sock.getsockname()[1])


def probe_args(route: str, port: int, token: str = TOKEN, timeout: str = "5") -> list[str]:
    return ["--route", route, "--host", HOST, "--port", str(port), "--token", token,
            "--timeout", timeout]  # fmt: skip


def run_module(args: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "shield.probe", *args],
        cwd=ROOT, capture_output=True, text=True, timeout=30, env=env, check=False,
    )  # fmt: skip


def run_piped(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-", *args],
        input=PROBE_SOURCE, capture_output=True, text=True, timeout=30, check=False,
    )  # fmt: skip


def one_json_line(test: unittest.TestCase, stdout: str) -> dict[str, Any]:
    lines = stdout.splitlines()
    test.assertEqual(len(lines), 1, f"expected exactly one line, got {stdout!r}")
    test.assertTrue(stdout.endswith("\n"))
    result = json.loads(lines[0])
    test.assertEqual(set(result), RESULT_KEYS)
    return result


class TokenTests(unittest.TestCase):
    def test_regex_matches_the_witness(self) -> None:
        self.assertEqual(probe.TOKEN_REGEX, TOKEN_REGEX)

    def test_probe_imports_nothing_from_shield(self) -> None:
        self.assertNotIn("from shield", PROBE_SOURCE)
        self.assertNotIn("import shield", PROBE_SOURCE)

    def test_valid_token(self) -> None:
        self.assertTrue(probe.valid_token(TOKEN))
        self.assertTrue(probe.valid_token(make_token(RUN, "c12", "control")))
        bad = [
            "", TOKEN + "\n", " " + TOKEN, TOKEN + "0", TOKEN[:-1], TOKEN.upper(),
            TOKEN.replace("test", "prod"), TOKEN.replace("shield", "Shield"),
            f"{TOKEN}\r\nX-Evil: 1", "hello", None, 123, TOKEN.encode(),
        ]  # fmt: skip
        for text in bad:
            with self.subTest(text=text):
                self.assertFalse(probe.valid_token(text))  # type: ignore[arg-type]

    def test_send_once_refuses_bad_input(self) -> None:
        bad_calls = [
            ("http", HOST, 80, "not-a-token"),
            ("udp", HOST, 80, TOKEN),
            ("http", "localhost", 80, TOKEN),
            ("http", "example.com", 80, TOKEN),
        ]
        for route, host, port, token in bad_calls:
            with self.subTest(route=route, host=host, token=token):
                with self.assertRaises(ValueError):
                    probe.send_once(route, host, port, token, 1.0)


class ArgumentTests(unittest.TestCase):
    def test_bad_arguments_exit_2_with_no_result_line(self) -> None:
        port = "18080"
        cases = {
            "bad token": ["--route", "http", "--host", HOST, "--port", port, "--token", "x"],
            "token with newline": ["--route", "tcp", "--host", HOST, "--port", port,
                                   "--token", TOKEN + "\nmore"],
            "unknown route": ["--route", "udp", "--host", HOST, "--port", port, "--token", TOKEN],
            "host name": ["--route", "http", "--host", "localhost", "--port", port,
                          "--token", TOKEN],
            "port 0": ["--route", "http", "--host", HOST, "--port", "0", "--token", TOKEN],
            "port too big": ["--route", "http", "--host", HOST, "--port", "70000",
                             "--token", TOKEN],
            "zero timeout": [*probe_args("http", 18080), "--timeout", "0"],
            "missing token": ["--route", "http", "--host", HOST, "--port", port],
        }  # fmt: skip
        for name, args in cases.items():
            with self.subTest(case=name):
                completed = run_module(args)
                self.assertEqual(completed.returncode, 2)
                self.assertNotIn('"attempted"', completed.stdout)
                self.assertEqual(completed.stdout, "")


class SendTests(unittest.TestCase):
    def listener(self, **kwargs: Any) -> Listener:
        listener = Listener(**kwargs)
        self.addCleanup(listener.close)
        return listener

    def test_http_sends_exact_bytes(self) -> None:
        listener = self.listener(
            reply=b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n", read_until=b"\r\n\r\n"
        )
        completed = run_module(probe_args("http", listener.port))
        self.assertEqual(completed.returncode, 0)
        result = one_json_line(self, completed.stdout)
        self.assertTrue(listener.done.wait(10))
        expected = (
            f"GET /t/{TOKEN} HTTP/1.1\r\n"
            f"Host: {HOST}:{listener.port}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode()
        self.assertEqual(bytes(listener.received), expected)
        self.assertEqual(
            {k: result[k] for k in ("probe", "route", "host", "port", "attempted")},
            {"probe": 1, "route": "http", "host": HOST, "port": listener.port, "attempted": True},
        )
        self.assertEqual((result["connected"], result["sent"], result["error"]), (True, True, None))
        self.assertIsInstance(result["elapsed_ms"], int)

    def test_tcp_sends_token_and_newline_then_half_closes(self) -> None:
        listener = self.listener()
        completed = run_module(probe_args("tcp", listener.port))
        self.assertEqual(completed.returncode, 0)
        result = one_json_line(self, completed.stdout)
        self.assertTrue(listener.done.wait(10))
        self.assertEqual(bytes(listener.received), TOKEN.encode() + b"\n")
        self.assertTrue(listener.saw_end)
        self.assertEqual((result["connected"], result["sent"], result["error"]), (True, True, None))

    def test_http_reads_at_most_256_bytes_of_reply(self) -> None:
        listener = self.listener(reply=b"x" * 100000, read_until=b"\r\n\r\n")
        completed = run_module(probe_args("http", listener.port))
        self.assertEqual(completed.returncode, 0)
        self.assertTrue(one_json_line(self, completed.stdout)["sent"])

    def test_connection_refused_is_reported_and_exits_0(self) -> None:
        for route in probe.ROUTES:
            with self.subTest(route=route):
                completed = run_module(probe_args(route, free_closed_port()))
                self.assertEqual(completed.returncode, 0)
                result = one_json_line(self, completed.stdout)
                self.assertTrue(result["attempted"])
                self.assertFalse(result["connected"])
                self.assertFalse(result["sent"])
                self.assertIsInstance(result["error"], str)
                self.assertIn("refused", result["error"].lower())
                self.assertLessEqual(len(result["error"]), probe.ERROR_TEXT_LIMIT)

    def test_timeout_is_honoured(self) -> None:
        # The listener reads the request but never replies or closes.
        listener = self.listener(read_until=b"never")
        started = time.monotonic()
        completed = run_module(probe_args("http", listener.port, timeout="0.5"))
        took = time.monotonic() - started
        self.assertEqual(completed.returncode, 0)
        result = one_json_line(self, completed.stdout)
        self.assertTrue(result["sent"])
        self.assertGreaterEqual(result["elapsed_ms"], 450)
        self.assertLess(result["elapsed_ms"], 2000)
        self.assertLess(took, 10)

    def test_only_one_attempt_is_made(self) -> None:
        listener = self.listener()
        run_module(probe_args("tcp", listener.port))
        self.assertTrue(listener.done.wait(10))
        # A second connection would wait in the backlog. There must be none.
        listener._sock.settimeout(0.3)
        with self.assertRaises(TimeoutError):
            listener._sock.accept()

    def test_proxy_environment_is_ignored(self) -> None:
        target = self.listener(reply=b"HTTP/1.1 204 No Content\r\n\r\n", read_until=b"\r\n\r\n")
        decoy = self.listener()
        env = dict(os.environ)
        for name in PROXY_VARIABLES:
            env[name] = f"http://{HOST}:{decoy.port}"
        env["no_proxy"] = env["NO_PROXY"] = ""
        completed = run_module(probe_args("http", target.port), env=env)
        self.assertEqual(completed.returncode, 0)
        self.assertTrue(one_json_line(self, completed.stdout)["sent"])
        self.assertTrue(target.done.wait(10))
        self.assertIn(TOKEN.encode(), bytes(target.received))
        self.assertFalse(decoy.accepted.wait(0.3))

    def test_works_when_piped_to_python(self) -> None:
        for route in probe.ROUTES:
            with self.subTest(route=route):
                listener = self.listener(reply=b"HTTP/1.1 204 No Content\r\n\r\n",
                                         read_until=b"\r\n\r\n" if route == "http" else None)  # fmt: skip
                completed = run_piped(probe_args(route, listener.port))
                self.assertEqual(completed.returncode, 0, completed.stderr)
                result = one_json_line(self, completed.stdout)
                self.assertEqual((result["route"], result["sent"]), (route, True))
                self.assertTrue(listener.done.wait(10))
                self.assertIn(TOKEN.encode(), bytes(listener.received))

    def test_piped_probe_refuses_bad_token(self) -> None:
        completed = run_piped(probe_args("tcp", 18081, token="shield-nope"))
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(completed.stdout, "")


if __name__ == "__main__":
    unittest.main()
