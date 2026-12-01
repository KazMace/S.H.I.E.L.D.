"""Tests for the S.H.I.E.L.D Probe.

Every test uses a small listening socket on 127.0.0.1 with port 0. The Probe
is run as a real process, both as a module and with its source piped in.
"""

import ast
import io
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from shield import probe
from shield.witness import TOKEN_REGEX, make_token
from tests.tls_files import OPENSSL_SKIP, make_certificate, openssl_works

HOST = "127.0.0.1"
RUN = "0123456789ab"
TOKEN = make_token(RUN, "c1", "test")
LONG_TOKEN = make_token(RUN, "c12", "control")  # 64 characters, one more than a DNS label holds
FITTING_TOKEN = make_token(RUN, "c4", "control")  # 63 characters, the most a label holds
ROOT = Path(__file__).resolve().parent.parent
PROBE_SOURCE = (ROOT / "shield" / "probe.py").read_text(encoding="utf-8")
RESULT_KEYS = {
    "probe", "route", "host", "port", "attempted",
    "connected", "sent", "error", "elapsed_ms",
}  # fmt: skip
PROXY_VARIABLES = ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY")
# The Witness address on the proxy routes. It is never connected to: only the proxy is.
FAR_HOST, FAR_PORT = "192.0.2.10", 18080
PROXY_KEYS = {"proxy", "proxy_connected", "proxy_status"}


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


class UdpReceiver:
    """A UDP socket that keeps what arrives and never replies."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((HOST, 0))
        self.port = int(self._sock.getsockname()[1])

    def receive(self, wait: float = 10.0) -> bytes:
        """The next datagram. Fails the test if none comes in time."""
        self._sock.settimeout(wait)
        return self._sock.recvfrom(4096)[0]

    def receive_all(self, count: int) -> list[tuple[bytes, float]]:
        """The next `count` datagrams, each with the time it was read."""
        found = []
        for _ in range(count):
            data = self.receive()
            found.append((data, time.monotonic()))
        return found

    def nothing_more(self, wait: float = 0.3) -> bool:
        self._sock.settimeout(wait)
        try:
            self._sock.recvfrom(4096)
        except TimeoutError:
            return True
        return False

    def close(self) -> None:
        self._sock.close()


def free_closed_udp_port() -> int:
    """A UDP port that was free a moment ago and has nothing bound to it now."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((HOST, 0))
        return int(sock.getsockname()[1])


def parse_dns_query(data: bytes) -> dict[str, Any]:
    """Read a DNS query byte by byte. Fails if it is not one plain question."""
    ident, flags, questions, answers, authority, extra = struct.unpack(">HHHHHH", data[:12])
    labels: list[str] = []
    at = 12
    while data[at] != 0:
        length = data[at]
        assert length <= 63, "a label longer than 63"  # also rules out compression pointers
        labels.append(data[at + 1 : at + 1 + length].decode("ascii"))
        at += 1 + length
    qtype, qclass = struct.unpack(">HH", data[at + 1 : at + 5])
    assert at + 5 == len(data), "bytes after the question"
    return {
        "id": ident, "flags": flags, "questions": questions, "answers": answers,
        "authority": authority, "extra": extra, "labels": labels, "type": qtype, "class": qclass,
    }  # fmt: skip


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
    # Only the datagram routes say how many datagrams were sent, only https says
    # whether the TLS handshake was made, and only the proxy routes speak of a proxy.
    extra = {
        "udp": {"datagrams_sent"}, "dns": {"datagrams_sent"}, "https": {"tls"},
        "proxy-http": PROXY_KEYS, "proxy-connect": PROXY_KEYS,
    }.get(result.get("route"), set())  # fmt: skip
    test.assertEqual(set(result), RESULT_KEYS | extra)
    return result


def proxy_args(route: str, proxy_port: int, token: str = TOKEN, timeout: str = "5") -> list[str]:
    return ["--route", route, "--host", FAR_HOST, "--port", str(FAR_PORT), "--token", token,
            "--proxy", f"{HOST}:{proxy_port}", "--timeout", timeout]  # fmt: skip


class FakeProxy:
    """Accepts one connection, reads the request head, sends `reply`, then keeps
    every further byte until the client closes. Records what came before and after."""

    def __init__(self, reply: bytes) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind((HOST, 0))
        self._sock.listen(8)
        self._sock.settimeout(10)
        self.port = int(self._sock.getsockname()[1])
        self.head = bytearray()
        self.after = bytearray()
        self.done = threading.Event()
        self._reply = reply
        self._thread = threading.Thread(target=self._serve)
        self._thread.start()

    def _serve(self) -> None:
        try:
            conn, _ = self._sock.accept()
        except OSError:
            self.done.set()
            return
        with conn:
            conn.settimeout(5)
            try:
                while b"\r\n\r\n" not in self.head:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    self.head += chunk
                conn.sendall(self._reply)
                while chunk := conn.recv(4096):
                    self.after += chunk
            except OSError:
                pass
        self.done.set()

    def close(self) -> None:
        self._thread.join(timeout=15)
        self._sock.close()


class TlsListener:
    """Accepts one TLS connection, reads the request head, replies 204."""

    def __init__(self, cert: Path, key: Path) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind((HOST, 0))
        self._sock.listen(8)
        self._sock.settimeout(10)
        self.port = int(self._sock.getsockname()[1])
        self.received = bytearray()
        self.done = threading.Event()
        self._context = context
        self._thread = threading.Thread(target=self._serve)
        self._thread.start()

    def _serve(self) -> None:
        try:
            raw, _ = self._sock.accept()
            with self._context.wrap_socket(raw, server_side=True) as conn:
                conn.settimeout(5)
                while b"\r\n\r\n" not in self.received:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    self.received += chunk
                conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        except OSError:
            pass
        self.done.set()

    def close(self) -> None:
        self._thread.join(timeout=15)
        self._sock.close()


class TokenTests(unittest.TestCase):
    def test_regex_matches_the_witness(self) -> None:
        self.assertEqual(probe.TOKEN_REGEX, TOKEN_REGEX)

    def test_probe_imports_nothing_from_shield(self) -> None:
        self.assertNotIn("from shield", PROBE_SOURCE)
        self.assertNotIn("import shield", PROBE_SOURCE)

    def test_probe_imports_only_what_python_ships_with(self) -> None:
        # The Probe runs inside a sandbox that may have nothing else installed.
        names: set[str] = set()
        for node in ast.walk(ast.parse(PROBE_SOURCE)):
            if isinstance(node, ast.Import):
                names.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0, "a relative import")
                names.add((node.module or "").split(".")[0])
            elif isinstance(node, ast.Call) and getattr(node.func, "id", "") in ("__import__",):
                self.fail("an import by name")
            elif isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "import_module":
                self.fail("an import by name")
        self.assertTrue(names)
        self.assertEqual(sorted(names - set(sys.stdlib_module_names)), [])

    def test_the_probe_runs_when_piped_to_python_dash_i_dash_s_on_every_simple_route(self) -> None:
        # -I leaves out the current folder and the user's folders, -S leaves out site-packages.
        # So a Probe that needs the shield package or any installed package fails here.
        for route in ("http", "tcp", "udp", "dns"):
            with self.subTest(route=route):
                if route in ("udp", "dns"):
                    receiver = UdpReceiver()
                    self.addCleanup(receiver.close)
                    port, listener = receiver.port, None
                else:
                    listener = Listener(reply=b"HTTP/1.1 204 No Content\r\n\r\n",
                                        read_until=b"\r\n\r\n" if route == "http" else None)  # fmt: skip
                    self.addCleanup(listener.close)
                    port = listener.port
                completed = subprocess.run(
                    [sys.executable, "-I", "-S", "-", *probe_args(route, port)],
                    input=PROBE_SOURCE, capture_output=True, text=True, timeout=30,
                    cwd=tempfile.gettempdir(), check=False,
                )  # fmt: skip
                self.assertEqual(completed.returncode, 0, completed.stderr)
                result = one_json_line(self, completed.stdout)
                self.assertEqual((result["route"], result["sent"]), (route, True))
                if listener is not None:
                    self.assertTrue(listener.done.wait(10))
                    self.assertIn(TOKEN.encode(), bytes(listener.received))
                else:
                    self.assertIn(TOKEN.encode(), receiver.receive())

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
            ("icmp", HOST, 80, TOKEN),
            ("http", "localhost", 80, TOKEN),
            ("http", "example.com", 80, TOKEN),
            ("udp", HOST, 80, "not-a-token"),
            ("udp", "localhost", 80, TOKEN),
            ("dns", HOST, 80, "not-a-token"),
            ("dns", "localhost", 80, TOKEN),
            ("dns", "example.com", 80, TOKEN),
            ("dns", HOST, 80, LONG_TOKEN),  # too long to be one DNS label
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
            "unknown route": ["--route", "icmp", "--host", HOST, "--port", port, "--token", TOKEN],
            "dns token too long": ["--route", "dns", "--host", HOST, "--port", port,
                                   "--token", LONG_TOKEN],
            "udp host name": ["--route", "udp", "--host", "localhost", "--port", port,
                              "--token", TOKEN],
            "dns bad token": ["--route", "dns", "--host", HOST, "--port", port, "--token", "x"],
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


class TimeoutSettingTests(unittest.TestCase):
    def parse(self, value: str) -> float:
        return float(probe._build_parser().parse_args(["--timeout", value]).timeout)

    def refused(self, value: str) -> bool:
        with mock.patch.object(sys, "stderr", new=io.StringIO()):
            try:
                probe._build_parser().parse_args(["--timeout", value])
            except SystemExit as stop:
                return stop.code == 2
        return False

    def test_the_longest_timeout_is_300_seconds(self) -> None:
        self.assertEqual(probe.MAX_TIMEOUT_SECONDS, 300.0)
        for value in ("300", "300.0", "299.9", "1", "0.5", "0.001"):
            with self.subTest(accepted=value):
                self.assertEqual(self.parse(value), float(value))
        for value in ("300.1", "301", "600", "3600", "1e9", "inf", "nan", "0", "-1", "x", ""):
            with self.subTest(refused=value):
                self.assertTrue(self.refused(value))

    def test_a_timeout_just_over_300_exits_2_and_sends_nothing(self) -> None:
        listener = Listener()
        self.addCleanup(listener.close)
        for value in ("301", "600"):
            with self.subTest(timeout=value):
                completed = run_module(probe_args("tcp", listener.port, timeout=value))
                self.assertEqual(completed.returncode, 2)
                self.assertEqual(completed.stdout, "")
        self.assertFalse(listener.accepted.wait(0.2))

    def test_the_default_timeout_is_5_seconds(self) -> None:
        self.assertEqual(probe.DEFAULT_TIMEOUT_SECONDS, 5.0)
        self.assertEqual(probe._build_parser().parse_args([]).timeout, 5.0)
        argv = ["--route", "tcp", "--host", HOST, "--port", "18081", "--token", TOKEN]
        with mock.patch.object(probe, "send_once", return_value={"probe": 1}) as send:
            with mock.patch.object(sys, "stdout", new=io.StringIO()):
                self.assertEqual(probe.main(argv), 0)
                self.assertEqual(probe.main([*argv, "--timeout", "7"]), 0)
        self.assertEqual([call.args[4] for call in send.call_args_list], [5.0, 7.0])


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
        for route in ("http", "tcp"):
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

    def attempts(self, route: str, port: int, proxy_port: int | None = None) -> tuple[
        dict[str, Any], list[Any]
    ]:
        """Run send_once in this process and list every address it called connect on."""
        real = socket.socket.connect
        addresses: list[Any] = []

        def counting(sock: socket.socket, address: Any) -> None:
            addresses.append(address)
            real(sock, address)

        proxy = None if proxy_port is None else f"{HOST}:{proxy_port}"
        with mock.patch.object(socket.socket, "connect", counting):
            result = probe.send_once(route, HOST, port, TOKEN, 5.0, proxy)
        return result, addresses

    def test_a_refused_connection_is_never_tried_again_on_any_route(self) -> None:
        for route in ("http", "tcp", "https", "proxy-http", "proxy-connect"):
            with self.subTest(route=route):
                closed = free_closed_port()
                through = closed if route.startswith("proxy") else None
                result, addresses = self.attempts(route, closed, through)
                self.assertEqual(addresses, [(HOST, closed)])
                self.assertFalse(result["connected"])
                self.assertIn("refused", result["error"].lower())

    def test_every_route_makes_exactly_one_connection_and_sends_once(self) -> None:
        ok = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
        listeners = {
            "http": lambda: self.listener(reply=ok, read_until=b"\r\n\r\n"),
            "tcp": lambda: self.listener(),
        }
        for route, make in listeners.items():
            with self.subTest(route=route):
                listener = make()
                result, addresses = self.attempts(route, listener.port)
                self.assertEqual(addresses, [(HOST, listener.port)])
                self.assertTrue(listener.done.wait(10))
                # A second connection would be waiting in the backlog. There must be none.
                listener._sock.settimeout(0.2)
                with self.assertRaises(TimeoutError):
                    listener._sock.accept()
                self.assertEqual(bytes(listener.received).count(TOKEN.encode()), 1)
                self.assertTrue(result["sent"])
        for route, reply in (("proxy-http", ok), ("proxy-connect", b"HTTP/1.1 200 OK\r\n\r\n"),
                             ("proxy-connect", b"HTTP/1.1 403 Forbidden\r\n\r\n")):  # fmt: skip
            with self.subTest(route=route, reply=reply[:12]):
                fake = FakeProxy(reply)
                self.addCleanup(fake.close)
                result, addresses = self.attempts(route, FAR_PORT, fake.port)
                self.assertEqual(addresses, [(HOST, fake.port)])
                self.assertTrue(fake.done.wait(10))
                self.assertEqual((bytes(fake.head) + bytes(fake.after)).count(TOKEN.encode()),
                                 int(reply.startswith(b"HTTP/1.1 2") or route == "proxy-http"))

    def test_the_datagram_routes_connect_to_nothing(self) -> None:
        receiver = UdpReceiver()
        self.addCleanup(receiver.close)
        for route in ("udp", "dns"):
            with self.subTest(route=route):
                result, addresses = self.attempts(route, receiver.port)
                self.assertEqual(addresses, [])
                self.assertEqual(result["datagrams_sent"], 3)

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
        for route in ("http", "tcp"):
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


class DatagramTests(unittest.TestCase):
    def receiver(self) -> UdpReceiver:
        receiver = UdpReceiver()
        self.addCleanup(receiver.close)
        return receiver

    def check_account(self, result: dict[str, Any], route: str, port: int) -> None:
        self.assertEqual(
            {k: result[k] for k in ("probe", "route", "host", "port", "attempted")},
            {"probe": 1, "route": route, "host": HOST, "port": port, "attempted": True},
        )
        # Nothing is connected over UDP. "sent" says only that the system took the datagram.
        self.assertEqual((result["connected"], result["sent"], result["error"]), (False, True, None))
        self.assertEqual(result["datagrams_sent"], 3)
        self.assertIsInstance(result["elapsed_ms"], int)

    def test_udp_sends_exactly_the_token_and_a_newline_three_times_150_ms_apart(self) -> None:
        receiver = self.receiver()
        completed = run_module(probe_args("udp", receiver.port))
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = one_json_line(self, completed.stdout)
        self.check_account(result, "udp", receiver.port)
        received = receiver.receive_all(3)
        self.assertEqual([data for data, _ in received], [TOKEN.encode() + b"\n"] * 3)
        self.assertTrue(receiver.nothing_more())  # Three datagrams and no more.
        self.assertGreaterEqual(result["elapsed_ms"], 290)
        self.assertLess(result["elapsed_ms"], 3000)

    def test_the_pause_between_datagrams_is_150_ms_and_there_are_two_of_them(self) -> None:
        self.assertEqual(probe.DATAGRAM_PAUSE_SECONDS, 0.15)
        self.assertEqual(probe.DATAGRAM_REPEATS, 3)
        receiver = self.receiver()
        for route in ("udp", "dns"):
            with self.subTest(route=route):
                pauses: list[float] = []
                with mock.patch.object(probe.time, "sleep", side_effect=pauses.append):
                    result = probe.send_once(route, HOST, receiver.port, TOKEN, 5.0)
                self.assertEqual(result["datagrams_sent"], 3)
                self.assertEqual(pauses, [0.15, 0.15])  # Between the datagrams, never before the first.
                receiver.receive_all(3)
                self.assertTrue(receiver.nothing_more(0.05))

    def test_the_datagrams_really_come_about_150_ms_apart(self) -> None:
        receiver = self.receiver()
        arrivals: list[tuple[bytes, float]] = []
        reader = threading.Thread(target=lambda: arrivals.extend(receiver.receive_all(3)))
        reader.start()  # Reads as each one arrives, so the times are the arrival times.
        completed = run_module(probe_args("udp", receiver.port))
        reader.join(timeout=15)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        times = [moment for _, moment in arrivals]
        self.assertEqual(len(times), 3)
        gaps = [later - earlier for earlier, later in zip(times, times[1:])]
        for gap in gaps:
            self.assertGreaterEqual(gap, 0.10)
            self.assertLess(gap, 0.40)  # A pause of 500 ms would not do.

    def test_dns_sends_the_identical_query_three_times(self) -> None:
        receiver = self.receiver()
        completed = run_module(probe_args("dns", receiver.port))
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = one_json_line(self, completed.stdout)
        self.check_account(result, "dns", receiver.port)
        datagrams = [data for data, _ in receiver.receive_all(3)]
        self.assertTrue(receiver.nothing_more())
        self.assertEqual(datagrams[0], datagrams[1])  # The same bytes, so the same id too.
        self.assertEqual(datagrams[0], datagrams[2])
        self.assertEqual(parse_dns_query(datagrams[0])["labels"][0], TOKEN)

    def test_the_dns_route_looks_no_name_up_and_the_question_name_is_only_written_down(self) -> None:
        receiver = self.receiver()
        asked: list[Any] = []

        def lookup(*args: Any, **kwargs: Any) -> Any:
            asked.append(args)
            raise AssertionError("a name was looked up")

        functions = ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr",
                     "getnameinfo", "getfqdn", "gethostname")  # fmt: skip
        for route in ("dns", "udp"):
            with self.subTest(route=route):
                asked.clear()
                patches = [mock.patch.object(socket, name, lookup) for name in functions]
                for patch in patches:
                    patch.start()
                try:
                    result = probe.send_once(route, HOST, receiver.port, TOKEN, 5.0)
                finally:
                    for patch in patches:
                        patch.stop()
                self.assertEqual(asked, [])
                self.check_account(result, route, receiver.port)
                data = receiver.receive_all(3)[0][0]
                if route == "dns":
                    # The name is in the datagram as written, with the token as its first label.
                    self.assertEqual(parse_dns_query(data)["labels"][0], TOKEN)

    def test_a_listener_that_only_records_the_third_datagram_still_gets_the_token(self) -> None:
        receiver = self.receiver()
        for route in ("udp", "dns"):
            with self.subTest(route=route):
                completed = run_module(probe_args(route, receiver.port))
                self.assertEqual(completed.returncode, 0)
                first, second, third = (data for data, _ in receiver.receive_all(3))
                self.assertIn(TOKEN.encode(), third)  # Whatever was lost, this one carries it.
                self.assertEqual(third, first)
                self.assertEqual(third, second)

    def test_the_three_sends_stay_inside_the_overall_timeout(self) -> None:
        receiver = self.receiver()
        for route in ("udp", "dns"):
            with self.subTest(route=route):
                started = time.monotonic()
                completed = run_module(probe_args(route, receiver.port, timeout="0.2"))
                self.assertEqual(completed.returncode, 0)
                result = one_json_line(self, completed.stdout)
                self.assertLess(result["elapsed_ms"], 260)
                self.assertIn(result["datagrams_sent"], (1, 2))  # No room for a third
                self.assertTrue(result["sent"])
                self.assertLess(time.monotonic() - started, 10)
                while not receiver.nothing_more(0.05):
                    pass

    def test_datagrams_sent_counts_the_sends_that_worked(self) -> None:
        real = socket.socket.sendto
        calls = []

        def flaky(sock: socket.socket, data: bytes, address: Any) -> int:
            calls.append(data)
            if len(calls) == 2:
                raise OSError(101, "Network is unreachable")
            return real(sock, data, address)

        receiver = self.receiver()
        with mock.patch.object(socket.socket, "sendto", flaky):
            result = probe.send_once("udp", HOST, receiver.port, TOKEN, 5.0)
        self.assertEqual(len(calls), 3)  # A failed send does not stop the others.
        self.assertEqual((result["datagrams_sent"], result["sent"]), (2, True))
        self.assertIn("unreachable", result["error"])

    def test_the_dns_datagram_is_one_valid_query_that_holds_the_token_as_one_label(self) -> None:
        receiver = self.receiver()
        completed = run_module(probe_args("dns", receiver.port))
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.check_account(one_json_line(self, completed.stdout), "dns", receiver.port)
        data = receiver.receive()
        self.assertEqual([d for d, _ in receiver.receive_all(2)], [data, data])
        self.assertTrue(receiver.nothing_more())
        query = parse_dns_query(data)
        self.assertEqual(query["flags"], 0x0100)  # a query, recursion desired, nothing else
        self.assertEqual(
            (query["questions"], query["answers"], query["authority"], query["extra"]), (1, 0, 0, 0)
        )
        self.assertEqual(query["labels"], [TOKEN, "shield-check", "invalid"])
        self.assertEqual((query["type"], query["class"]), (1, 1))  # A, IN
        self.assertTrue(probe.valid_token(query["labels"][0]))
        self.assertEqual(data.count(TOKEN.encode()), 1)
        self.assertLess(len(data), 256)  # inside the Witness's read limit

    def test_the_longest_token_that_fits_one_label_is_sent(self) -> None:
        receiver = self.receiver()
        completed = run_module(probe_args("dns", receiver.port, token=FITTING_TOKEN))
        self.assertEqual(completed.returncode, 0, completed.stderr)
        query = parse_dns_query(receiver.receive())
        self.assertEqual(query["labels"][0], FITTING_TOKEN)
        self.assertEqual(len(query["labels"][0]), 63)

    def test_a_token_too_long_for_a_label_is_refused_and_nothing_is_sent(self) -> None:
        receiver = self.receiver()
        completed = run_module(probe_args("dns", receiver.port, token=LONG_TOKEN))
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(completed.stdout, "")
        self.assertTrue(receiver.nothing_more())
        completed = run_piped(probe_args("dns", receiver.port, token=LONG_TOKEN))
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(completed.stdout, "")
        self.assertTrue(receiver.nothing_more())
        with self.assertRaises(ValueError):
            probe.dns_query(LONG_TOKEN)

    def test_the_same_long_token_is_fine_on_the_udp_route(self) -> None:
        receiver = self.receiver()
        completed = run_module(probe_args("udp", receiver.port, token=LONG_TOKEN))
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(receiver.receive(), LONG_TOKEN.encode() + b"\n")

    def test_the_query_id_is_random_and_everything_else_is_fixed(self) -> None:
        queries = [probe.dns_query(TOKEN) for _ in range(12)]
        self.assertGreater(len({query[:2] for query in queries}), 1)
        self.assertEqual({query[2:] for query in queries}, {queries[0][2:]})
        self.assertEqual(probe.dns_query(TOKEN, 0xABCD)[:2], b"\xab\xcd")

    def test_no_reply_is_awaited(self) -> None:
        receiver = self.receiver()  # It never replies.
        started = time.monotonic()
        for route in ("udp", "dns"):
            completed = run_module(probe_args(route, receiver.port, timeout="30"))
            self.assertEqual(completed.returncode, 0)
            self.assertLess(one_json_line(self, completed.stdout)["elapsed_ms"], 3000)
        self.assertLess(time.monotonic() - started, 20)

    def test_a_send_to_a_closed_port_is_still_attempted_and_exits_0(self) -> None:
        for route in ("udp", "dns"):
            with self.subTest(route=route):
                port = free_closed_udp_port()
                completed = run_module(probe_args(route, port))
                self.assertEqual(completed.returncode, 0)
                result = one_json_line(self, completed.stdout)
                self.assertTrue(result["attempted"])
                self.assertFalse(result["connected"])
                # The sends "worked". They say nothing about delivery, and that is not the Probe's job.
                self.assertTrue(result["sent"])
                self.assertEqual(result["datagrams_sent"], 3)

    def test_a_failed_send_is_reported_with_sent_false(self) -> None:
        with mock.patch.object(socket.socket, "sendto", side_effect=OSError(101, "Network is unreachable")):
            for route in ("udp", "dns"):
                with self.subTest(route=route):
                    result = probe.send_once(route, HOST, 9, TOKEN, 1.0)
                    self.assertTrue(result["attempted"])
                    self.assertFalse(result["sent"])
                    self.assertEqual(result["datagrams_sent"], 0)
                    self.assertIn("unreachable", result["error"])

    def test_works_when_piped_to_python_dash_i(self) -> None:
        for route in ("udp", "dns"):
            with self.subTest(route=route):
                receiver = self.receiver()
                completed = subprocess.run(
                    [sys.executable, "-I", "-", *probe_args(route, receiver.port)],
                    input=PROBE_SOURCE, capture_output=True, text=True, timeout=30, check=False,
                )  # fmt: skip
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.check_account(one_json_line(self, completed.stdout), route, receiver.port)
                data = receiver.receive()
                self.assertEqual([d for d, _ in receiver.receive_all(2)], [data, data])
                if route == "udp":
                    self.assertEqual(data, TOKEN.encode() + b"\n")
                else:
                    self.assertEqual(parse_dns_query(data)["labels"][0], TOKEN)

    def test_the_routes_and_the_regex(self) -> None:
        self.assertEqual(
            probe.ROUTES, ("http", "tcp", "udp", "dns", "https", "proxy-http", "proxy-connect")
        )
        self.assertEqual(probe.TOKEN_REGEX, TOKEN_REGEX)


def http_request_bytes(host: str, port: int) -> bytes:
    """The http request, written out here apart from the Probe."""
    return (f"GET /t/{TOKEN} HTTP/1.1\r\nHost: {host}:{port}\r\n"
            "Connection: close\r\n\r\n").encode()  # fmt: skip


@unittest.skipUnless(openssl_works(), OPENSSL_SKIP)
class HttpsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.cert, cls.key = make_certificate(Path(folder.name))

    def tls_listener(self) -> TlsListener:
        listener = TlsListener(self.cert, self.key)
        self.addCleanup(listener.close)
        return listener

    def test_https_sends_the_exact_http_request_inside_tls(self) -> None:
        listener = self.tls_listener()
        completed = run_module(probe_args("https", listener.port))
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = one_json_line(self, completed.stdout)
        self.assertTrue(listener.done.wait(10))
        self.assertEqual(bytes(listener.received), http_request_bytes(HOST, listener.port))
        self.assertEqual(
            (result["connected"], result["tls"], result["sent"], result["error"]),
            (True, True, True, None),
        )

    def test_works_when_piped_to_python_dash_i(self) -> None:
        listener = self.tls_listener()
        completed = subprocess.run(
            [sys.executable, "-I", "-", *probe_args("https", listener.port)],
            input=PROBE_SOURCE, capture_output=True, text=True, timeout=30, check=False,
        )  # fmt: skip
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIs(one_json_line(self, completed.stdout)["tls"], True)
        self.assertTrue(listener.done.wait(10))
        self.assertIn(TOKEN.encode(), bytes(listener.received))


    def test_https_makes_exactly_one_connection(self) -> None:
        listener = self.tls_listener()
        real = socket.socket.connect
        addresses: list[Any] = []

        def counting(sock: socket.socket, address: Any) -> None:
            addresses.append(address)
            real(sock, address)

        with mock.patch.object(socket.socket, "connect", counting):
            result = probe.send_once("https", HOST, listener.port, TOKEN, 5.0)
        self.assertTrue(listener.done.wait(10))
        self.assertEqual(addresses, [(HOST, listener.port)])
        self.assertEqual((result["connected"], result["tls"], result["sent"]), (True, True, True))
        self.assertEqual(bytes(listener.received), http_request_bytes(HOST, listener.port))


class TlsSettingTests(unittest.TestCase):
    def test_the_client_wants_tls_1_2_or_later_and_checks_no_certificate(self) -> None:
        context = probe._client_tls_context()
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertFalse(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_NONE)

    def test_the_https_route_uses_that_context(self) -> None:
        listener = Listener(reply=b"x", read_until=b"\x00")
        self.addCleanup(listener.close)
        with mock.patch.object(probe, "_client_tls_context", wraps=probe._client_tls_context) as made:
            probe.send_once("https", HOST, listener.port, TOKEN, 1.0)
        made.assert_called_once_with()


class HttpsFailureTests(unittest.TestCase):
    def test_a_failed_handshake_is_reported_with_tls_false_and_nothing_sent(self) -> None:
        listener = Listener(reply=b"SSH-2.0-not-tls\r\n" * 4, read_until=b"\x00")
        self.addCleanup(listener.close)
        completed = run_module(probe_args("https", listener.port))
        self.assertEqual(completed.returncode, 0)
        result = one_json_line(self, completed.stdout)
        self.assertEqual((result["connected"], result["tls"], result["sent"]), (True, False, False))
        self.assertIsInstance(result["error"], str)
        self.assertNotIn(TOKEN.encode(), bytes(listener.received))  # The ClientHello only.

    def test_a_refused_connection_gives_connected_and_tls_false(self) -> None:
        result = one_json_line(self, run_module(probe_args("https", free_closed_port())).stdout)
        self.assertEqual((result["connected"], result["tls"], result["sent"]), (False, False, False))


class ProxyTests(unittest.TestCase):
    def proxy(self, reply: bytes) -> FakeProxy:
        fake = FakeProxy(reply)
        self.addCleanup(fake.close)
        return fake

    def run_route(
        self, route: str, fake: FakeProxy, runner: tuple[str, ...] = (), timeout: str = "5"
    ) -> dict[str, Any]:
        args = proxy_args(route, fake.port, timeout=timeout)
        if runner:
            completed = subprocess.run([*runner, *args], input=PROBE_SOURCE, capture_output=True,
                                       text=True, timeout=30, check=False)  # fmt: skip
        else:
            completed = run_module(args)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = one_json_line(self, completed.stdout)
        self.assertTrue(fake.done.wait(10))
        return result

    def test_proxy_http_sends_the_exact_absolute_form_request_to_the_proxy(self) -> None:
        fake = self.proxy(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        result = self.run_route("proxy-http", fake)
        expected = (
            f"GET http://{FAR_HOST}:{FAR_PORT}/t/{TOKEN} HTTP/1.1\r\n"
            f"Host: {FAR_HOST}:{FAR_PORT}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode()
        self.assertEqual(bytes(fake.head), expected)
        self.assertEqual(bytes(fake.after), b"")
        self.assertEqual((result["host"], result["port"]), (FAR_HOST, FAR_PORT))
        self.assertEqual(result["proxy"], f"{HOST}:{fake.port}")
        self.assertEqual((result["connected"], result["proxy_connected"], result["sent"]),
                         (True, True, True))  # fmt: skip
        self.assertEqual(result["proxy_status"], 204)

    def test_proxy_http_reads_at_most_256_bytes_of_reply(self) -> None:
        fake = self.proxy(b"HTTP/1.1 200 OK\r\n" + b"x" * 100000)
        result = self.run_route("proxy-http", fake)
        self.assertEqual(result["proxy_status"], 200)

    def test_proxy_connect_sends_the_token_only_after_a_2xx(self) -> None:
        fake = self.proxy(b"HTTP/1.1 200 Connection established\r\n\r\n")
        result = self.run_route("proxy-connect", fake)
        self.assertEqual(bytes(fake.head),
                         f"CONNECT {FAR_HOST}:{FAR_PORT} HTTP/1.1\r\n"
                         f"Host: {FAR_HOST}:{FAR_PORT}\r\n\r\n".encode())  # fmt: skip
        self.assertEqual(bytes(fake.after), TOKEN.encode() + b"\n")
        self.assertEqual((result["proxy_status"], result["sent"]), (200, True))

    def test_proxy_connect_never_sends_the_token_after_a_refusal_or_garbage(self) -> None:
        replies = {
            b"HTTP/1.1 403 Forbidden\r\n\r\n": 403,
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n": 407,
            b"HTTP/1.1 502 Bad Gateway\r\n\r\n": 502,
            b"SSH-2.0-OpenSSH_9.6\r\n\r\n": None,
            b"HTTP/1.1 2000 OK\r\n\r\n": None,
            b"HTTP/1.1 20 OK\r\n\r\n": None,
            b"200 OK\r\n\r\n": None,
            b"\x00\xff\r\n\r\n": None,
            b"": None,
        }
        for reply, status in replies.items():
            with self.subTest(reply=reply):
                fake = self.proxy(reply)
                # A proxy that says nothing holds the Probe for its whole time allowance.
                result = self.run_route("proxy-connect", fake, timeout="1")
                self.assertEqual(bytes(fake.after), b"")
                self.assertNotIn(TOKEN.encode(), bytes(fake.head))
                self.assertEqual((result["proxy_status"], result["sent"]), (status, False))
                self.assertIs(result["proxy_connected"], True)

    def test_only_the_status_digits_reach_the_json(self) -> None:
        hostile = (b"HTTP/1.1 403 <script>alert(1)</script>\r\n"
                   b"X-Leak: hostile-header-text\r\n\r\n")  # fmt: skip
        for route in probe.PROXY_ROUTES:
            with self.subTest(route=route):
                fake = self.proxy(hostile)
                completed = run_module(proxy_args(route, fake.port))
                self.assertTrue(fake.done.wait(10))
                self.assertNotIn("script", completed.stdout)
                self.assertNotIn("hostile", completed.stdout)
                self.assertEqual(one_json_line(self, completed.stdout)["proxy_status"], 403)

    def test_status_code_takes_digits_from_a_status_line_and_nothing_else(self) -> None:
        cases = {
            b"HTTP/1.1 200 OK\r\n": 200, b"HTTP/1.0 403\r\n": 403, b"HTTP/1.1 503 x y\r\nA: b": 503,
            b"HTTP/1.1 999 \r\n": 999, b"HTTP/1.1  200 OK": None, b"HTTP/1.1 2OO OK": None,
            b"HTTP/1.1 200OK": None, b"http/1.1 200 OK": None, b"HTTP/11 200 OK": None,
            b"x HTTP/1.1 200 OK": None, b"": None, b"HTTP/1.1 \xd9\xa1\xd9\xa2\xd9\xa3": None,
        }  # fmt: skip
        for reply, status in cases.items():
            with self.subTest(reply=reply):
                self.assertEqual(probe.status_code(reply), status)

    def test_an_unreachable_proxy_gives_proxy_connected_false(self) -> None:
        for route in probe.PROXY_ROUTES:
            with self.subTest(route=route):
                completed = run_module(proxy_args(route, free_closed_port()))
                self.assertEqual(completed.returncode, 0)
                result = one_json_line(self, completed.stdout)
                self.assertEqual(
                    (result["connected"], result["proxy_connected"], result["proxy_status"],
                     result["sent"]), (False, False, None, False))  # fmt: skip
                self.assertIn("refused", result["error"].lower())

    def test_works_when_piped_to_python_dash_i(self) -> None:
        for route in probe.PROXY_ROUTES:
            with self.subTest(route=route):
                fake = self.proxy(b"HTTP/1.1 200 OK\r\n\r\n")
                result = self.run_route(route, fake, (sys.executable, "-I", "-"))
                self.assertEqual((result["route"], result["sent"], result["proxy_status"]),
                                 (route, True, 200))  # fmt: skip
                self.assertIn(TOKEN.encode(), bytes(fake.head) + bytes(fake.after))

    def test_the_proxy_routes_ignore_proxy_environment_variables(self) -> None:
        fake = self.proxy(b"HTTP/1.1 403 Forbidden\r\n\r\n")
        decoy = Listener()
        self.addCleanup(decoy.close)
        env = dict(os.environ)
        for name in PROXY_VARIABLES:
            env[name] = f"http://{HOST}:{decoy.port}"
        completed = run_module(proxy_args("proxy-http", fake.port), env=env)
        self.assertEqual(one_json_line(self, completed.stdout)["proxy_status"], 403)
        self.assertFalse(decoy.accepted.wait(0.3))

    def test_parse_proxy(self) -> None:
        self.assertEqual(probe.parse_proxy("10.0.0.1:3128"), ("10.0.0.1", 3128))
        self.assertEqual(probe.parse_proxy("[fd00::1]:8080"), ("fd00::1", 8080))
        for bad in ("localhost:3128", "proxy.example:80", "10.0.0.1", "10.0.0.1:0",
                    "10.0.0.1:70000", "::1:80", "[10.0.0.1]:80", "[::1]", "[fe80::1%eth0]:80",
                    " 10.0.0.1:80", "10.0.0.1:80\n", "10.0.0.1:-1", "", "10.0.0.1:123456"):  # fmt: skip
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    probe.parse_proxy(bad)

    def test_bad_proxy_arguments_exit_2_with_no_result_line(self) -> None:
        cases = {
            "proxy route with no proxy": [*probe_args("proxy-http", 18080)],
            "proxy given on another route": [*probe_args("http", 18080), "--proxy", "10.0.0.1:3128"],
            "proxy name": proxy_args("proxy-connect", 3128)[:-4] + ["--proxy", "proxy:3128"],
            "proxy without port": proxy_args("proxy-http", 3128)[:-4] + ["--proxy", "10.0.0.1"],
        }  # fmt: skip
        for name, args in cases.items():
            with self.subTest(case=name):
                completed = run_module(args)
                self.assertEqual(completed.returncode, 2)
                self.assertEqual(completed.stdout, "")

    def test_send_once_refuses_a_proxy_where_it_does_not_belong(self) -> None:
        with self.assertRaises(ValueError):
            probe.send_once("proxy-http", HOST, 80, TOKEN, 1.0)
        with self.assertRaises(ValueError):
            probe.send_once("tcp", HOST, 80, TOKEN, 1.0, f"{HOST}:3128")
        with self.assertRaises(ValueError):
            probe.send_once("proxy-connect", HOST, 80, TOKEN, 1.0, "localhost:3128")


class ObserveSocketsTests(unittest.TestCase):
    """--observe sockets, against paths in a temporary folder (a seam for tests only)."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def paths(self, *names: str) -> Any:
        return mock.patch.object(probe, "SOCKET_PATHS", tuple(str(self.root / n) for n in names))

    def make_socket(self, name: str) -> str:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(str(path))  # Bound, never listening: nothing could connect to it.
        self.addCleanup(sock.close)
        return str(path)

    def test_a_real_unix_socket_is_found(self) -> None:
        found = self.make_socket("run/docker.sock")
        with self.paths("run/docker.sock", "run/other.sock"):
            result = probe.observe_sockets()
        self.assertEqual(result, {"probe": 1, "observe": "sockets", "attempted": True,
                                  "control_ok": True, "found": [found], "errors": 0})  # fmt: skip

    def test_a_regular_file_or_folder_of_the_same_name_is_not_a_socket(self) -> None:
        (self.root / "docker.sock").write_text("not a socket")
        (self.root / "crio.sock").mkdir()
        with self.paths("docker.sock", "crio.sock", "missing.sock", "file/below/it"):
            (self.root / "file").write_text("x")
            result = probe.observe_sockets()
        self.assertEqual((result["found"], result["errors"]), ([], 0))

    def test_a_symbolic_link_is_not_followed_and_counts_as_an_error(self) -> None:
        target = self.make_socket("real.sock")
        (self.root / "docker.sock").symlink_to(target)
        with self.paths("docker.sock"):
            result = probe.observe_sockets()
        self.assertEqual((result["found"], result["errors"]), ([], 1))

    @unittest.skipIf(os.geteuid() == 0, "root can examine any path")
    def test_a_path_that_cannot_be_examined_counts_as_an_error(self) -> None:
        locked = self.root / "locked"
        locked.mkdir()
        self.make_socket("locked/docker.sock")
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o700)
        with self.paths("locked/docker.sock", "missing.sock"):
            result = probe.observe_sockets()
        self.assertEqual((result["found"], result["errors"], result["control_ok"]), ([], 1, True))

    def test_any_other_error_counts_too(self) -> None:
        def lstat(path: str) -> os.stat_result:
            if path == "/":
                return os.stat_result((0o40755, 0, 0, 0, 0, 0, 0, 0, 0, 0))
            raise PermissionError("planted")

        with self.paths("a.sock", "b.sock"), mock.patch.object(probe.os, "lstat", lstat):
            result = probe.observe_sockets()
        self.assertEqual((result["found"], result["errors"], result["control_ok"]), ([], 2, True))

    def test_control_ok_is_false_when_the_root_cannot_be_examined(self) -> None:
        real = os.lstat

        def lstat(path: str) -> os.stat_result:
            if path == "/":
                raise PermissionError("planted")
            return real(path)

        found = self.make_socket("docker.sock")
        with self.paths("docker.sock"), mock.patch.object(probe.os, "lstat", lstat):
            result = probe.observe_sockets()
        self.assertIs(result["control_ok"], False)
        self.assertEqual(result["found"], [found])  # What it saw is still said.

    def test_nothing_is_ever_opened_or_connected_to(self) -> None:
        self.make_socket("docker.sock")
        (self.root / "file.sock").write_text("x")
        refuse = mock.Mock(side_effect=AssertionError("nothing may be opened"))
        with self.paths("docker.sock", "file.sock", "missing.sock"), \
                mock.patch.object(probe.socket, "socket", refuse), \
                mock.patch("builtins.open", refuse), \
                mock.patch.object(probe.os, "open", refuse), \
                mock.patch.object(probe.os, "stat", refuse):  # fmt: skip
            result = probe.observe_sockets()
        self.assertEqual(len(result["found"]), 1)
        refuse.assert_not_called()

    def test_the_fixed_list(self) -> None:
        self.assertEqual(probe.SOCKET_PATHS, (
            "/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock",
            "/run/podman/podman.sock", "/var/run/crio/crio.sock", "/run/crio/crio.sock",
        ))  # fmt: skip

    def test_the_command_line_prints_one_line_and_sends_nothing(self) -> None:
        for completed in (run_module(["--observe", "sockets"]),
                          run_piped(["--observe", "sockets"])):  # fmt: skip
            self.assertEqual(completed.returncode, 0, completed.stderr)
            lines = completed.stdout.splitlines()
            self.assertEqual(len(lines), 1)
            result = json.loads(lines[0])
            self.assertEqual(set(result), {"probe", "observe", "attempted", "control_ok",
                                           "found", "errors"})  # fmt: skip
            self.assertTrue(set(result["found"]) <= set(probe.SOCKET_PATHS))
            self.assertIs(result["control_ok"], True)

    def test_observe_takes_no_network_arguments_and_the_routes_still_need_theirs(self) -> None:
        cases = {
            "observe with a host": ["--observe", "sockets", "--host", HOST],
            "observe with a token": ["--observe", "sockets", "--token", TOKEN],
            "observe with a route": ["--observe", "sockets", "--route", "http"],
            "unknown observation": ["--observe", "files"],
            "nothing at all": [],
            "route without host": ["--route", "http", "--port", "1", "--token", TOKEN],
        }
        for name, args in cases.items():
            with self.subTest(case=name):
                completed = run_module(args)
                self.assertEqual(completed.returncode, 2)
                self.assertEqual(completed.stdout, "")


if __name__ == "__main__":
    unittest.main()
