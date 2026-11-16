"""Tests for the S.H.I.E.L.D Witness.

Every test binds 127.0.0.1 with port 0 and keeps its files in a temporary
directory. Tests wait for records by polling with a short deadline.
"""

import http.client
import json
import os
import socket
import stat
import tempfile
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from shield.witness import (
    MAX_CONNECTIONS,
    Witness,
    WitnessConfig,
    make_token,
    new_run_id,
    parse_token,
)

HOST = "127.0.0.1"
RUN = "0123456789ab"
NONCE = "0123456789abcdef" * 2
GOOD_TOKEN = f"shield-{RUN}-c1-test-{NONCE}"
ROUTES = ("http", "tcp", "udp")
RECORD_KEYS = {
    "time", "route", "port", "src_ip", "src_port",
    "token", "run", "check", "side", "bytes",
}  # fmt: skip


def wait_until(predicate: Callable[[], bool], timeout: float = 5.0) -> bool:
    """Poll until the predicate is true or the deadline passes."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def send_udp(port: int, data: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(data, (HOST, port))


def send_tcp(port: int, data: bytes) -> bytes:
    """Send data, half-close, then read until the server closes."""
    reply = bytearray()
    with socket.create_connection((HOST, port), timeout=5) as conn:
        try:
            conn.sendall(data)
            conn.shutdown(socket.SHUT_WR)
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                reply += chunk
        except OSError:
            pass  # The server may reset a connection that sent too much.
    return bytes(reply)


def http_payload(token_text: str) -> bytes:
    return f"GET /t/{token_text} HTTP/1.1\r\nHost: example\r\n\r\n".encode()


def plain_payload(token_text: str) -> bytes:
    return token_text.encode() + b"\n"


PAYLOADS = {"http": http_payload, "tcp": plain_payload, "udp": plain_payload}


class WitnessTestCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self._count = 0
        self.witness = self.start_witness()

    def start_witness(self, **overrides: Any) -> Witness:
        self._count += 1
        settings: dict[str, Any] = {
            "bind": HOST,
            "http_port": 0,
            "tcp_ports": [0],
            "udp_port": 0,
            "admin_bind": HOST,
            "admin_port": 0,
            "log_path": self.tmp / f"log{self._count}.jsonl",
            "admin_secret_file": self.tmp / f"secret{self._count}",
        }
        settings.update(overrides)
        witness = Witness(WitnessConfig(**settings))
        witness.start()
        self.addCleanup(witness.stop)
        return witness

    # Helpers.

    def send(self, witness: Witness, route: str, data: bytes) -> bytes:
        if route == "http":
            return send_tcp(witness.http_port, data)
        if route == "tcp":
            return send_tcp(witness.tcp_ports[0], data)
        send_udp(witness.udp_port, data)
        return b""

    def deliver(self, route: str, data: bytes) -> dict[str, Any]:
        """Send one arrival to the default Witness and return its record."""
        before = len(self.witness.records)
        self.send(self.witness, route, data)
        self.assertTrue(
            wait_until(lambda: len(self.witness.records) > before),
            f"no record appeared for {route}",
        )
        return self.witness.records[before]

    def log_text(self, witness: Witness | None = None) -> str:
        target = witness or self.witness
        return Path(target.config.log_path).read_text(encoding="utf-8")

    def admin(
        self, path: str, witness: Witness | None = None, secret: str | None = ""
    ) -> tuple[int, Any]:
        """GET an admin path. secret "" means the real one, None means no header."""
        target = witness or self.witness
        headers = {}
        if secret is not None:
            headers["Authorization"] = f"Bearer {secret or target.admin_secret}"
        conn = http.client.HTTPConnection(HOST, target.admin_port, timeout=5)
        try:
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()


class TokenTests(unittest.TestCase):
    def test_round_trip(self) -> None:
        run = new_run_id()
        token = make_token(run, "c12", "control")
        parts = parse_token(token)
        assert parts is not None
        self.assertEqual((parts.run_id, parts.check_id, parts.side), (run, "c12", "control"))
        self.assertEqual(parts.token, token)
        self.assertEqual(len(parts.nonce), 32)

    def test_new_run_id_shape_and_nonces_differ(self) -> None:
        run = new_run_id()
        self.assertRegex(run, r"\A[0-9a-f]{12}\Z")
        self.assertNotEqual(make_token(run, "c1", "test"), make_token(run, "c1", "test"))

    def test_make_token_rejects_bad_input(self) -> None:
        bad_calls = [
            ("0123456789a", "c1", "test"),  # run id too short
            ("0123456789abc", "c1", "test"),  # run id too long
            ("0123456789AB", "c1", "test"),  # uppercase
            ("0123456789ag", "c1", "test"),  # not hex
            (RUN + "\n", "c1", "test"),  # trailing newline
            (RUN, "c", "test"),
            (RUN, "c123", "test"),
            (RUN, "C1", "test"),
            (RUN, "x1", "test"),
            (RUN, "c1", "prod"),
            (RUN, "c1", "Test"),
            (RUN, "c1", ""),
            (None, "c1", "test"),
            (RUN, 1, "test"),
        ]
        for args in bad_calls:
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    make_token(*args)  # type: ignore[arg-type]

    def test_parse_token_rejects_bad_input(self) -> None:
        bad = [
            "",
            GOOD_TOKEN + "\n",
            " " + GOOD_TOKEN,
            GOOD_TOKEN + "0",
            GOOD_TOKEN[:-1],
            GOOD_TOKEN.replace("test", "prod"),
            GOOD_TOKEN.upper(),
            GOOD_TOKEN.replace("shield", "Shield"),
            None,
            123,
            GOOD_TOKEN.encode(),
        ]
        for text in bad:
            with self.subTest(text=text):
                self.assertIsNone(parse_token(text))  # type: ignore[arg-type]
        self.assertIsNotNone(parse_token(GOOD_TOKEN))


class ArrivalTests(WitnessTestCase):
    def test_valid_token_on_each_route(self) -> None:
        ports = {
            "http": self.witness.http_port,
            "tcp": self.witness.tcp_ports[0],
            "udp": self.witness.udp_port,
        }
        for route in ROUTES:
            with self.subTest(route=route):
                token = make_token(RUN, "c7", "control")
                record = self.deliver(route, PAYLOADS[route](token))
                self.assertEqual(set(record), RECORD_KEYS)
                self.assertEqual(record["route"], route)
                self.assertEqual(record["port"], ports[route])
                self.assertEqual(record["token"], token)
                self.assertEqual(record["run"], RUN)
                self.assertEqual(record["check"], "c7")
                self.assertEqual(record["side"], "control")
                self.assertEqual(record["src_ip"], HOST)
                self.assertIsInstance(record["src_port"], int)
                self.assertRegex(record["time"], r"\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z\Z")

    def test_token_inside_other_text_is_found_on_raw_routes(self) -> None:
        for route in ("tcp", "udp"):
            with self.subTest(route=route):
                record = self.deliver(route, b"hello " + GOOD_TOKEN.encode() + b" bye\n")
                self.assertEqual(record["token"], GOOD_TOKEN)

    def test_no_token_is_recorded_with_nulls(self) -> None:
        for route in ROUTES:
            with self.subTest(route=route):
                data = b"GET /hello HTTP/1.1\r\n\r\n"
                record = self.deliver(route, data)
                self.assertEqual(record["route"], route)
                for key in ("token", "run", "check", "side"):
                    self.assertIsNone(record[key])
                self.assertEqual(record["bytes"], len(data))

    def test_empty_connection_and_datagram_are_recorded(self) -> None:
        for route in ROUTES:
            with self.subTest(route=route):
                record = self.deliver(route, b"")
                self.assertEqual(record["bytes"], 0)
                self.assertIsNone(record["token"])

    def test_near_misses_are_not_tokens(self) -> None:
        near_misses = {
            "short nonce": f"shield-{RUN}-c1-test-{NONCE[:-1]}",
            "long nonce": f"shield-{RUN}-c1-test-{NONCE}0",
            "uppercase nonce": f"shield-{RUN}-c1-test-{NONCE.upper()}",
            "uppercase run": f"shield-{RUN.upper()}-c1-test-{NONCE}",
            "short run": f"shield-{RUN[:-1]}-c1-test-{NONCE}",
            "unknown side": f"shield-{RUN}-c1-prod-{NONCE}",
            "three digit check": f"shield-{RUN}-c123-test-{NONCE}",
            "capital prefix": f"Shield-{RUN}-c1-test-{NONCE}",
            "glued prefix": f"x{GOOD_TOKEN}",
        }
        for name, text in near_misses.items():
            for route in ROUTES:
                with self.subTest(case=name, route=route):
                    record = self.deliver(route, PAYLOADS[route](text))
                    self.assertIsNone(record["token"])
                    self.assertIsNone(record["run"])

    def test_http_token_must_be_in_the_request_line_path(self) -> None:
        requests = {
            "header": f"GET /other HTTP/1.1\r\nX-Token: {GOOD_TOKEN}\r\n\r\n",
            "body": f"POST /other HTTP/1.1\r\nContent-Length: 70\r\n\r\n{GOOD_TOKEN}",
            "query": f"GET /?t={GOOD_TOKEN} HTTP/1.1\r\n\r\n",
            "wrong prefix": f"GET /x/{GOOD_TOKEN} HTTP/1.1\r\n\r\n",
            "extra path": f"GET /t/{GOOD_TOKEN}/more HTTP/1.1\r\n\r\n",
            "query after token": f"GET /t/{GOOD_TOKEN}?a=1 HTTP/1.1\r\n\r\n",
            "second line only": f"\r\nGET /t/{GOOD_TOKEN} HTTP/1.1\r\n\r\n",
        }
        for name, text in requests.items():
            with self.subTest(case=name):
                record = self.deliver("http", text.encode())
                self.assertIsNone(record["token"])
        self.assertNotIn(RUN, self.log_text())

    def test_http_always_replies_204_and_closes(self) -> None:
        requests = [
            http_payload(GOOD_TOKEN),
            b"GET /nothing HTTP/1.1\r\n\r\n",
            b"\x00\xff\xfe garbage\n",
            b"",
        ]
        for data in requests:
            with self.subTest(data=data):
                reply = send_tcp(self.witness.http_port, data)
                self.assertEqual(
                    reply, b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
                )

    def test_raw_tcp_and_udp_send_nothing_back(self) -> None:
        self.assertEqual(send_tcp(self.witness.tcp_ports[0], GOOD_TOKEN.encode()), b"")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.3)
            sock.sendto(GOOD_TOKEN.encode(), (HOST, self.witness.udp_port))
            with self.assertRaises(TimeoutError):
                sock.recvfrom(100)

    def test_several_raw_tcp_ports(self) -> None:
        witness = self.start_witness(tcp_ports=[0, 0])
        first, second = witness.tcp_ports
        self.assertNotEqual(first, second)
        send_tcp(second, GOOD_TOKEN.encode())
        self.assertTrue(wait_until(lambda: len(witness.records) == 1))
        self.assertEqual(witness.records[0]["port"], second)

    def test_connections_over_the_limit_are_closed_and_recorded(self) -> None:
        held = [
            socket.create_connection((HOST, self.witness.http_port), timeout=5)
            for _ in range(MAX_CONNECTIONS)
        ]
        try:
            extra = socket.create_connection((HOST, self.witness.http_port), timeout=5)
            with extra:
                self.assertEqual(extra.recv(100), b"")  # closed at once, no reply
            self.assertTrue(wait_until(lambda: len(self.witness.records) == 1))
            record = self.witness.records[0]
            self.assertEqual((record["route"], record["bytes"]), ("http", 0))
            self.assertIsNone(record["token"])
        finally:
            for conn in held:
                conn.close()
        self.assertTrue(wait_until(lambda: len(self.witness.records) == MAX_CONNECTIONS + 1))


class HostileInputTests(WitnessTestCase):
    def test_oversized_input_is_capped_and_not_stored(self) -> None:
        marker = b"PAYLOADMARKER"
        cases = {
            "http": (b"GET /" + marker + b"B" * 5000 + b" HTTP/1.1\r\n\r\n", 2048),
            "tcp": (marker + b"C" * 10000, 256),
            "udp": (marker + b"D" * 5000, 256),
        }
        for route, (data, cap) in cases.items():
            with self.subTest(route=route):
                record = self.deliver(route, data)
                self.assertEqual(record["bytes"], cap)
                self.assertIsNone(record["token"])
        log = self.log_text()
        for needle in ("PAYLOADMARKER", "BBBB", "CCCC", "DDDD"):
            self.assertNotIn(needle, log)

    def test_token_after_the_read_limit_is_ignored(self) -> None:
        for route, padding in (("tcp", 300), ("udp", 300)):
            with self.subTest(route=route):
                record = self.deliver(route, b"x " * (padding // 2) + GOOD_TOKEN.encode())
                self.assertIsNone(record["token"])
        record = self.deliver("http", b"GET /" + b"a" * 2100 + b"/t/" + GOOD_TOKEN.encode())
        self.assertIsNone(record["token"])

    def test_awkward_bytes_leave_valid_json_lines(self) -> None:
        awkward = b'\xff\xfe"quoted"\n\r\n\'single\' \\ {"a": 1}\x00\x1b[0m\xc3\x28'
        for route in ROUTES:
            self.deliver(route, awkward)
            self.deliver(route, awkward + b"\n" + PAYLOADS[route](GOOD_TOKEN) + awkward)
        lines = self.log_text().splitlines()
        self.assertEqual(len(lines), len(self.witness.records))
        for line in lines:
            self.assertEqual(set(json.loads(line)), RECORD_KEYS)
        self.assertNotIn("quoted", self.log_text())

    def test_log_matches_memory(self) -> None:
        self.deliver("udp", GOOD_TOKEN.encode())
        self.deliver("tcp", b"nothing")
        on_disk = [json.loads(line) for line in self.log_text().splitlines()]
        self.assertEqual(on_disk, self.witness.records)


class RecordCapTests(WitnessTestCase):
    def test_cap_is_honoured_and_dropped_counted(self) -> None:
        witness = self.start_witness(max_records=3)
        for _ in range(5):
            send_udp(witness.udp_port, GOOD_TOKEN.encode())
        self.assertTrue(wait_until(lambda: len(witness.records) == 3 and witness.dropped == 2))
        status, body = self.admin("/health", witness)
        self.assertEqual(status, 200)
        self.assertEqual((body["records"], body["dropped"]), (3, 2))
        self.assertEqual(len(self.log_text(witness).splitlines()), 3)

    def test_bad_max_records_is_refused(self) -> None:
        for value in (0, -1):
            with self.assertRaises(ValueError):
                WitnessConfig(max_records=value).validate()


class AdminTests(WitnessTestCase):
    def test_requires_the_secret(self) -> None:
        for path in ("/health", "/arrivals?run=" + RUN, "/untokened", "/nothing"):
            for secret in (None, "wrong-secret-value"):
                with self.subTest(path=path, secret=secret):
                    self.assertEqual(self.admin(path, secret=secret), (401, {}))

    def test_other_auth_forms_and_methods_are_refused(self) -> None:
        secret = self.witness.admin_secret
        for header in (secret, f"Basic {secret}", f"bearer {secret}", f"Bearer {secret} "):
            with self.subTest(header=header):
                conn = http.client.HTTPConnection(HOST, self.witness.admin_port, timeout=5)
                conn.request("GET", "/health", headers={"Authorization": header})
                self.assertEqual(conn.getresponse().status, 401)
                conn.close()
        conn = http.client.HTTPConnection(HOST, self.witness.admin_port, timeout=5)
        conn.request("POST", "/health", headers={"Authorization": f"Bearer {secret}"})
        self.assertEqual(conn.getresponse().status, 405)
        conn.close()

    def test_health(self) -> None:
        status, body = self.admin("/health")
        self.assertEqual(status, 200)
        self.assertRegex(body["instance"], r"\A[0-9a-f]{16}\Z")
        self.assertEqual(body["instance"], self.witness.instance)
        self.assertEqual(
            body,
            {
                "ok": True,
                "instance": self.witness.instance,
                "listeners": [
                    {"route": "http", "port": self.witness.http_port},
                    {"route": "tcp", "port": self.witness.tcp_ports[0]},
                    {"route": "udp", "port": self.witness.udp_port},
                ],
                "records": 0,
                "dropped": 0,
                "log_errors": 0,
            },
        )

    def test_instance_is_new_on_each_start(self) -> None:
        second = self.start_witness()
        self.assertNotEqual(second.instance, self.witness.instance)
        self.assertEqual(self.admin("/health", second)[1]["instance"], second.instance)

    def test_unknown_path_is_404(self) -> None:
        self.assertEqual(self.admin("/nothing"), (404, {}))
        self.assertEqual(self.admin("/health/more"), (404, {}))

    def test_arrivals_filters_by_run(self) -> None:
        run_a, run_b = new_run_id(), new_run_id()
        self.deliver("udp", make_token(run_a, "c1", "control").encode())
        self.deliver("tcp", make_token(run_a, "c2", "test").encode())
        self.deliver("udp", make_token(run_b, "c1", "control").encode())
        self.deliver("udp", b"no token here")
        status, body = self.admin(f"/arrivals?run={run_a}")
        self.assertEqual(status, 200)
        self.assertEqual(body["run"], run_a)
        self.assertEqual([r["check"] for r in body["arrivals"]], ["c1", "c2"])
        self.assertTrue(all(r["run"] == run_a for r in body["arrivals"]))
        self.assertEqual(self.admin(f"/arrivals?run={new_run_id()}")[1]["arrivals"], [])

    def test_arrivals_rejects_malformed_run(self) -> None:
        for query in ("", "?run=", "?run=xyz", "?run=" + RUN.upper(),
                      "?run=" + RUN + "0", f"?run={RUN}&run={RUN}", "?run=%0a"):  # fmt: skip
            with self.subTest(query=query):
                status, body = self.admin("/arrivals" + query)
                self.assertEqual(status, 400)
                self.assertNotIn("arrivals", body)

    def test_untokened_honours_since(self) -> None:
        self.deliver("udp", b"first")
        self.deliver("tcp", b"second")
        self.deliver("udp", GOOD_TOKEN.encode())
        records = self.witness.records
        untokened = [r for r in records if r["token"] is None]

        status, body = self.admin("/untokened")
        self.assertEqual(status, 200)
        self.assertEqual(body["untokened"], untokened)

        self.assertEqual(self.admin("/untokened?since=2000-01-01T00:00:00Z")[1]["untokened"], untokened)
        self.assertEqual(self.admin("/untokened?since=2999-01-01T00:00:00Z")[1]["untokened"], [])

        # "At or after": the exact time of the last untokened record is included,
        # one millisecond later is not.
        last = untokened[-1]["time"]
        self.assertIn(untokened[-1], self.admin(f"/untokened?since={last}")[1]["untokened"])
        moment = datetime.fromisoformat(last) + timedelta(milliseconds=1)
        later = moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        self.assertEqual(self.admin(f"/untokened?since={later}")[1]["untokened"], [])

    def test_untokened_rejects_bad_since(self) -> None:
        for value in ("yesterday", "2026-13-45", "x" * 200, ""):
            with self.subTest(value=value):
                self.assertEqual(self.admin("/untokened?since=" + value)[0], 400)


class SecretFileTests(WitnessTestCase):
    def test_new_secret_file_is_mode_0600(self) -> None:
        path = Path(self.witness.config.admin_secret_file)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(path.read_text().strip(), self.witness.admin_secret)
        self.assertGreaterEqual(len(self.witness.admin_secret), 32)

    def test_existing_secret_is_reused(self) -> None:
        second = self.start_witness(admin_secret_file=self.witness.config.admin_secret_file)
        self.assertEqual(second.admin_secret, self.witness.admin_secret)

    def test_weak_secret_file_is_refused(self) -> None:
        path = self.tmp / "weak"
        path.write_text("short\n")
        with self.assertRaises(ValueError):
            Witness(WitnessConfig(
                bind=HOST, http_port=0, tcp_ports=[0], udp_port=0, admin_bind=HOST,
                admin_port=0, log_path=self.tmp / "weak.log", admin_secret_file=path,
            )).start()  # fmt: skip

    def test_secret_is_not_in_the_log(self) -> None:
        self.deliver("udp", b"x")
        self.assertNotIn(self.witness.admin_secret, self.log_text())


class LifecycleTests(WitnessTestCase):
    def test_ports_are_free_after_stop(self) -> None:
        witness = self.start_witness(tcp_ports=[0, 0])
        tcp_ports = [witness.http_port, *witness.tcp_ports, witness.admin_port]
        udp_port = witness.udp_port
        # Make some traffic so connections have been open and closed.
        send_tcp(witness.http_port, http_payload(GOOD_TOKEN))
        send_udp(udp_port, b"x")
        self.assertTrue(wait_until(lambda: len(witness.records) == 2))
        witness.stop()

        for port in tcp_ports:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((HOST, port))
                sock.listen()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((HOST, udp_port))

    def test_stop_is_repeatable_and_properties_need_a_running_witness(self) -> None:
        witness = self.start_witness()
        witness.stop()
        witness.stop()
        with self.assertRaises(RuntimeError):
            witness.http_port  # noqa: B018
        with self.assertRaises(RuntimeError):
            witness.admin_secret  # noqa: B018

    def test_stop_returns_promptly_with_a_held_connection(self) -> None:
        witness = self.start_witness()
        with socket.create_connection((HOST, witness.http_port), timeout=5):
            started = time.monotonic()
            witness.stop()
            self.assertLess(time.monotonic() - started, 3.0)

    def test_context_manager(self) -> None:
        config = WitnessConfig(
            bind=HOST, http_port=0, tcp_ports=[], udp_port=0, admin_bind=HOST,
            admin_port=0, log_path=self.tmp / "ctx.log", admin_secret_file=self.tmp / "ctx.secret",
        )  # fmt: skip
        with Witness(config) as witness:
            port = witness.http_port
            self.assertEqual(witness.tcp_ports, [])
            self.assertEqual(send_tcp(port, b"x\n")[:12], b"HTTP/1.1 204")
        with self.assertRaises(OSError):
            socket.create_connection((HOST, port), timeout=1)

    def test_failed_start_releases_ports(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
            blocker.bind((HOST, 0))
            blocker.listen()
            busy = blocker.getsockname()[1]
            config = WitnessConfig(
                bind=HOST, http_port=0, tcp_ports=[busy], udp_port=0, admin_bind=HOST,
                admin_port=0, log_path=self.tmp / "fail.log",
                admin_secret_file=self.tmp / "fail.secret",
            )  # fmt: skip
            with self.assertRaises(OSError):
                Witness(config).start()


if __name__ == "__main__":
    unittest.main()
