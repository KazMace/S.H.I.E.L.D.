"""Tests for the S.H.I.E.L.D Witness.

Every test binds 127.0.0.1 with port 0 and keeps its files in a temporary
directory. The two-address tests also bind 127.0.0.2. Two tests bind every
address (0.0.0.0) for a moment, to check that a datagram's real destination is
recorded, and one binds every IPv6 and IPv4 address (:: and 0.0.0.0) for a
moment, to check that the two do not overlap. Tests wait for records by
polling with a short deadline. The system-drop tests hold a listener's thread
for a moment and fill its small receive buffer on loopback, so the system
throws datagrams away for real. Two descriptor tests use up this process's
descriptors for a moment, or push its new ones above 1023, and then give them
back.
"""

import contextlib
import errno
import http.client
import io
import ipaddress
import json
import os
import re
import resource
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable
from unittest import mock

from shield import witness as witness_module
from shield.probe import tcp_payload as probe_tcp_payload
from shield.witness import (
    MAX_CONNECTIONS,
    Witness,
    WitnessConfig,
    find_token,
    make_token,
    new_run_id,
    parse_token,
    several_tokens,
)
from tests.quick import WITNESS_POLL_SECONDS, quick_witness_listeners
from tests.tls_files import OPENSSL_SKIP, make_certificate, openssl_works

HOST = "127.0.0.1"
RUN = "0123456789ab"
NONCE = "0123456789abcdef" * 2
GOOD_TOKEN = f"shield-{RUN}-c1-test-{NONCE}"
OTHER_TOKEN = f"shield-{RUN}-c1-control-{'f' * 32}"
ROUTES = ("http", "tcp", "udp", "dns")
ROOT = Path(__file__).resolve().parent.parent
RECORD_KEYS = {
    "seq", "time", "route", "port", "src_ip", "src_port", "dst_ip",
    "token", "run", "check", "side", "bytes", "several_tokens", "tokens",
}  # fmt: skip
LISTENER_KEYS = {"route", "port", "address", "alive"}
TCP_LISTENER_KEYS = LISTENER_KEYS | {"accept_errors"}
UDP_LISTENER_KEYS = LISTENER_KEYS | {"system_drops_counted", "system_dropped"}
HEALTH_KEYS = {
    "ok", "instance", "listeners", "records", "dropped", "log_errors",
    "evicted", "last_evicted", "log_skipped",
}  # fmt: skip
RECORDS_KEYS = {"instance", "records", "last_seq", "dropped", "evicted", "last_evicted"}
SMALL_BUFFER = 2048  # Asked for in the drop tests. The system makes it a few datagrams.


def write_secret(path: Path, text: str, mode: int = 0o600) -> Path:
    """Write a secret file with this mode (0600 by default, as the Witness requires)."""
    path.write_text(text)
    path.chmod(mode)
    return path


def system_drops_countable() -> bool:
    """True if this system counts thrown-away datagrams (SO_RXQ_OVFL), asked of a fresh socket.

    This is asked apart from the Witness, so a Witness that fails to ask makes a
    test fail rather than skip.
    """
    if not sys.platform.startswith("linux"):
        return False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, 40, 1)
            return bool(sock.getsockopt(socket.SOL_SOCKET, 40))
    except OSError:
        return False


SYSTEM_DROPS_SKIP = "this system cannot count the datagrams it throws away (SO_RXQ_OVFL)"


@contextlib.contextmanager
def held_listener(listener: Any) -> Any:
    """Hold a UDP listener's thread inside its next record until the block ends.

    Yields an event that is set once the thread is held. While it is held, the
    socket's receive buffer fills and the system throws later datagrams away.
    """
    real = listener._store
    entered, release = threading.Event(), threading.Event()

    class Held:
        def add(self, *args: Any, **kwargs: Any) -> None:
            entered.set()
            release.wait(10)
            real.add(*args, **kwargs)

    listener._store = Held()
    try:
        yield entered
    finally:
        listener._store = real
        release.set()


def overflow(listener: Any, port: int, burst: int = 300) -> int:
    """Shrink the listener's buffer, hold it, send a burst at it. Returns how many were sent."""
    listener._sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SMALL_BUFFER)
    with held_listener(listener) as entered:
        send_udp(port, b"first")
        if not entered.wait(5):
            raise AssertionError("the listener never read the first datagram")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for _ in range(burst):
                sock.sendto(b"x" * 40, (HOST, port))
    return burst + 1


def send_until_read(witness: Witness, host: str, port: int) -> int:
    """Send one token datagram at a time until the Witness has read one. Returns how many went.

    Just after a burst the buffer may still be full, so the first may be thrown away too.
    """
    token = make_token(RUN, "c5", "control")
    for sent in range(1, 51):
        send_udp_to(host, port, token.encode())
        if wait_until(lambda: any(r["token"] == token for r in witness.records), timeout=0.2):
            return sent
    raise AssertionError("no datagram was read after the burst")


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


def dns_question(name: str, query_id: int = 0x1234) -> bytes:
    """A standard DNS query for `name` (type A, class IN), built byte by byte.

    This is written out here, apart from the Probe, so the Witness is tested
    against DNS bytes that did not come from the code that makes them.
    """
    wire = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        wire += bytes([len(label)]) + label.encode("ascii")
    return wire + b"\x00" + struct.pack(">HH", 1, 1)


def dns_payload(token_text: str) -> bytes:
    return dns_question(f"{token_text}.shield-check.invalid")


PAYLOADS = {
    "http": http_payload, "tcp": plain_payload, "udp": plain_payload, "dns": dns_payload,
}


class WitnessTestCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self._count = 0
        quick_witness_listeners(self)
        self.witness = self.start_witness()

    def start_witness(self, **overrides: Any) -> Witness:
        self._count += 1
        settings: dict[str, Any] = {
            "bind": HOST,
            "http_port": 0,
            "tcp_ports": [0],
            "udp_port": 0,
            "dns_port": 0,
            "admin_bind": HOST,
            "admin_port": 0,
            "log_path": self.tmp / f"log{self._count}.jsonl",
            "admin_secret_file": self.tmp / f"secret{self._count}",
        }
        settings.update(overrides)
        witness = Witness(WitnessConfig(**settings), poll_interval=WITNESS_POLL_SECONDS)
        witness.start()
        self.addCleanup(witness.stop)
        return witness

    # Helpers.

    def send(self, witness: Witness, route: str, data: bytes) -> bytes:
        if route == "http":
            return send_tcp(witness.http_port, data)
        if route == "tcp":
            return send_tcp(witness.tcp_ports[0], data)
        send_udp(witness.dns_port if route == "dns" else witness.udp_port, data)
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
            "dns": self.witness.dns_port,
        }
        for route in ROUTES:
            with self.subTest(route=route):
                token = make_token(RUN, "c7", "control")
                record = self.deliver(route, PAYLOADS[route](token))
                self.assertEqual(set(record), RECORD_KEYS)
                self.assertEqual(record["route"], route)
                self.assertEqual(record["port"], ports[route])
                self.assertEqual(record["token"], token)
                self.assertEqual(record["tokens"], [token])
                self.assertEqual(record["run"], RUN)
                self.assertEqual(record["check"], "c7")
                self.assertEqual(record["side"], "control")
                self.assertEqual(record["src_ip"], HOST)
                self.assertEqual(record["dst_ip"], HOST)
                self.assertIsInstance(record["src_port"], int)
                self.assertRegex(record["time"], r"\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z\Z")

    def test_token_inside_other_text_is_found_on_raw_routes(self) -> None:
        for route in ("tcp", "udp", "dns"):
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
                self.assertEqual(record["tokens"], [])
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
        # The list of every token counts strings glued to other text, as several_tokens does,
        # so these two list the token of valid form inside them. None is the kept token.
        listed = {"long nonce": [GOOD_TOKEN], "glued prefix": [GOOD_TOKEN]}
        for name, text in near_misses.items():
            for route in ROUTES:
                with self.subTest(case=name, route=route):
                    record = self.deliver(route, PAYLOADS[route](text))
                    self.assertIsNone(record["token"])
                    self.assertIsNone(record["run"])
                    self.assertEqual(record["tokens"], listed.get(name, []))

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
                for key in ("token", "run", "check", "side"):
                    self.assertIsNone(record[key])
                # Not kept as the token, but listed: every token in what was read is.
                self.assertEqual(record["tokens"], [GOOD_TOKEN])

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

    def test_the_dns_listener_sends_nothing_back(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.3)
            sock.sendto(dns_payload(GOOD_TOKEN), (HOST, self.witness.dns_port))
            with self.assertRaises(TimeoutError):
                sock.recvfrom(512)
        self.assertTrue(wait_until(lambda: len(self.witness.records) == 1))

    def test_raw_tcp_data_whose_sender_then_holds_the_line_is_recorded_at_once(self) -> None:
        # Something on the path passes the token and holds the connection open. The record must
        # be made well inside the Controller's settle time (3 s by default).
        cases = {
            "silent": [],
            "a byte now and then": [b"x"] * 40,  # Never quiet for long, never at the read limit.
        }
        for name, trickle in cases.items():
            with self.subTest(case=name):
                before = len(self.witness.records)
                with socket.create_connection((HOST, self.witness.tcp_ports[0]), timeout=5) as conn:
                    started = time.monotonic()
                    conn.sendall(plain_payload(GOOD_TOKEN))
                    for byte in trickle:
                        if len(self.witness.records) > before:
                            break
                        time.sleep(0.08)
                        with contextlib.suppress(OSError):
                            conn.sendall(byte)
                    self.assertTrue(wait_until(lambda: len(self.witness.records) > before, timeout=6))
                    took = time.monotonic() - started
                self.assertLess(took, 1.5)
                self.assertEqual(self.witness.records[before]["token"], GOOD_TOKEN)

    def test_raw_tcp_data_whose_sender_then_says_nothing_is_recorded_after_the_quiet_limit(self) -> None:
        # The quiet limit is 0.25 seconds and the total 1 second (D51). Silence after the first
        # data is the case the quiet limit decides: a longer one would show as a later record.
        self.assertEqual(witness_module.RAW_TCP_QUIET_SECONDS, 0.25)
        self.assertEqual(witness_module.RAW_TCP_MORE_SECONDS, 1.0)
        for round_ in range(3):
            with self.subTest(round=round_):
                before = len(self.witness.records)
                with socket.create_connection((HOST, self.witness.tcp_ports[0]), timeout=5) as conn:
                    started = time.monotonic()
                    conn.sendall(plain_payload(GOOD_TOKEN))
                    self.assertTrue(wait_until(lambda: len(self.witness.records) > before, timeout=3))
                    took = time.monotonic() - started
                self.assertGreaterEqual(took, 0.2)  # Not before the quiet limit has run.
                self.assertLess(took, 0.6)  # And well before a limit of 0.9 would end it.

    def test_the_probes_own_tcp_send_is_recorded_with_its_token(self) -> None:
        for ending in ("half-close", "close at once"):
            with self.subTest(ending=ending):
                token = make_token(RUN, "c4", "test")
                before = len(self.witness.records)
                conn = socket.create_connection((HOST, self.witness.tcp_ports[0]), timeout=5)
                conn.sendall(probe_tcp_payload(token))
                if ending == "half-close":
                    conn.shutdown(socket.SHUT_WR)  # As the Probe does.
                conn.close()
                self.assertTrue(wait_until(lambda: len(self.witness.records) > before))
                self.assertEqual(self.witness.records[before]["token"], token)

    def test_several_raw_tcp_ports(self) -> None:
        witness = self.start_witness(tcp_ports=[0, 0])
        first, second = witness.tcp_ports
        self.assertNotEqual(first, second)
        send_tcp(second, GOOD_TOKEN.encode())
        self.assertTrue(wait_until(lambda: len(witness.records) == 1))
        self.assertEqual(witness.records[0]["port"], second)

    def test_the_connection_limit_is_the_documented_64(self) -> None:
        self.assertEqual(MAX_CONNECTIONS, 64)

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


class DnsTests(WitnessTestCase):
    def test_a_token_in_a_real_dns_question_is_recorded_with_route_dns(self) -> None:
        token = make_token(RUN, "c4", "test")
        datagram = dns_question(f"{token}.shield-check.invalid", query_id=0xBEEF)
        # The token is one unbroken label of the question name, after its length byte.
        self.assertEqual(datagram[12], len(token))
        self.assertEqual(datagram[13 : 13 + len(token)], token.encode())
        record = self.deliver("dns", datagram)
        self.assertEqual(record["route"], "dns")
        self.assertEqual(record["port"], self.witness.dns_port)
        self.assertEqual(record["token"], token)
        self.assertEqual((record["run"], record["check"], record["side"]), (RUN, "c4", "test"))
        self.assertEqual(record["bytes"], len(datagram))

    def test_find_token_reads_a_label_of_the_longest_length_that_fits(self) -> None:
        token = make_token(RUN, "c4", "control")  # 63 characters: the most one label holds
        self.assertEqual(len(token), 63)
        found = find_token(dns_question(f"{token}.shield-check.invalid"))
        assert found is not None
        self.assertEqual(found.token, token)

    def test_untokened_dns_traffic_is_recorded_with_null_token(self) -> None:
        for name in ("example.com", "www.shield-check.invalid", "a" * 63 + ".invalid"):
            with self.subTest(name=name):
                datagram = dns_question(name)
                record = self.deliver("dns", datagram)
                self.assertEqual(record["route"], "dns")
                for key in ("token", "run", "check", "side"):
                    self.assertIsNone(record[key])
                self.assertEqual(record["bytes"], len(datagram))

    def test_a_token_run_into_other_characters_in_its_label_is_not_a_token(self) -> None:
        for label in (f"x{GOOD_TOKEN}", f"{GOOD_TOKEN}0", f"{GOOD_TOKEN[:-1]}"):
            with self.subTest(label=label):
                record = self.deliver("dns", dns_question(f"{label}.shield-check.invalid"))
                self.assertIsNone(record["token"])

    def test_dns_and_udp_ports_record_under_their_own_routes(self) -> None:
        udp_record = self.deliver("udp", plain_payload(GOOD_TOKEN))
        dns_record = self.deliver("dns", dns_payload(GOOD_TOKEN))
        self.assertEqual((udp_record["route"], udp_record["port"]), ("udp", self.witness.udp_port))
        self.assertEqual((dns_record["route"], dns_record["port"]), ("dns", self.witness.dns_port))
        self.assertNotEqual(self.witness.udp_port, self.witness.dns_port)

    def test_dns_input_is_capped_at_256_bytes(self) -> None:
        record = self.deliver("dns", dns_question("a" * 60 + ".b" + "c" * 60) + b"Z" * 400)
        self.assertEqual(record["bytes"], 256)
        self.assertNotIn("ZZZZ", self.log_text())

    def test_a_dns_port_that_is_out_of_range_is_refused(self) -> None:
        for value in (-1, 65536, "53", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    WitnessConfig(dns_port=value).validate()  # type: ignore[arg-type]
        self.assertEqual(WitnessConfig().dns_port, 18053)


class HostileInputTests(WitnessTestCase):
    def test_oversized_input_is_capped_and_not_stored(self) -> None:
        marker = b"PAYLOADMARKER"
        cases = {
            "http": (b"GET /" + marker + b"B" * 5000 + b" HTTP/1.1\r\n\r\n", 2048),
            "tcp": (marker + b"C" * 10000, 256),
            "udp": (marker + b"D" * 5000, 256),
            "dns": (marker + b"E" * 5000, 256),
        }
        for route, (data, cap) in cases.items():
            with self.subTest(route=route):
                record = self.deliver(route, data)
                self.assertEqual(record["bytes"], cap)
                self.assertIsNone(record["token"])
        log = self.log_text()
        for needle in ("PAYLOADMARKER", "BBBB", "CCCC", "DDDD", "EEEE"):
            self.assertNotIn(needle, log)

    def test_token_after_the_read_limit_is_ignored(self) -> None:
        for route, padding in (("tcp", 300), ("udp", 300), ("dns", 300)):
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
    """P4, W3: a full store pushes out its oldest records, never a new arrival, and noise never a token.

    With max_records=8 there is room for 6 records with a token and 2 without.
    """

    def last_seq(self, witness: Witness) -> int:
        return int(self.admin("/records?after=0&limit=0", witness)[1]["last_seq"])

    def send_all(self, witness: Witness, payloads: list[bytes]) -> None:
        """Send datagrams in order and wait until the Witness has numbered every one."""
        expected = self.last_seq(witness) + len(payloads)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for data in payloads:
                sock.sendto(data, (HOST, witness.udp_port))
        self.assertTrue(wait_until(lambda: self.last_seq(witness) == expected))

    def test_a_full_store_pushes_out_its_oldest_record_and_refuses_no_arrival(self) -> None:
        witness = self.start_witness(max_records=8)
        tokens = [make_token(RUN, "c1", "test") for _ in range(10)]
        self.send_all(witness, [token.encode() for token in tokens])
        held = witness.records
        self.assertEqual([r["seq"] for r in held], [5, 6, 7, 8, 9, 10])
        self.assertEqual([r["token"] for r in held], tokens[4:])  # The newest stay.
        body = self.admin("/health", witness)[1]
        self.assertEqual(
            (body["records"], body["dropped"], body["evicted"], body["last_evicted"]), (6, 0, 4, 4)
        )
        logged = [json.loads(line)["token"] for line in self.log_text(witness).splitlines()]
        self.assertEqual(logged, tokens)  # The log keeps every one.

    def test_noise_with_no_token_never_pushes_out_or_blocks_a_token(self) -> None:
        witness = self.start_witness(max_records=8)
        early = [make_token(RUN, "c1", "test") for _ in range(2)]  # Not read by anyone yet.
        self.send_all(witness, [token.encode() for token in early])
        self.send_all(witness, [f"noise {index}".encode() for index in range(40)])
        late = make_token(RUN, "c2", "test")  # A test token that arrives after the flood.
        self.send_all(witness, [late.encode()])
        held = witness.records
        self.assertEqual([r["token"] for r in held if r["token"]], [*early, late])
        self.assertEqual([r["seq"] for r in held if r["token"] is None], [41, 42])
        body = self.admin("/health", witness)[1]
        self.assertEqual((body["dropped"], body["evicted"], body["last_evicted"]), (0, 38, 40))
        arrivals = self.admin(f"/arrivals?run={RUN}", witness)[1]["arrivals"]
        self.assertEqual([r["token"] for r in arrivals], [*early, late])

    def test_a_reader_whose_mark_is_below_a_record_pushed_out_is_told_and_sees_a_gap(self) -> None:
        witness = self.start_witness(max_records=8)
        token = make_token(RUN, "c1", "test")
        self.send_all(witness, [b"a", token.encode(), b"b", b"c"])  # Numbers 1 to 4. "a" goes.
        body = self.admin("/records?after=0", witness)[1]
        self.assertEqual(body["last_evicted"], 1)  # Above the mark 0: a record after it is gone.
        self.assertEqual([r["seq"] for r in body["records"]], [2, 3, 4])  # And it starts after a gap.
        # A mark at or above last_evicted has missed nothing.
        self.assertEqual([r["seq"] for r in self.admin("/records?after=1", witness)[1]["records"]],
                         [2, 3, 4])  # fmt: skip
        self.send_all(witness, [b"d"])  # Number 5. "b" (3) goes, so the gap is in the middle.
        body = self.admin("/records?after=1", witness)[1]
        self.assertEqual(body["last_evicted"], 3)
        self.assertEqual([r["seq"] for r in body["records"]], [2, 4, 5])
        self.assertEqual(body["last_seq"], 5)
        self.assertEqual((body["evicted"], body["last_evicted"]), (2, 3))
        health = self.admin("/health", witness)[1]  # /health tells the same, and the log count.
        self.assertEqual((health["evicted"], health["last_evicted"], health["log_skipped"]), (2, 3, 0))

    def test_with_no_room_for_noise_a_record_with_no_token_goes_as_it_arrives(self) -> None:
        witness = self.start_witness(max_records=1)  # A quarter of 1 is no room at all.
        self.send_all(witness, [b"noise"])
        body = self.admin("/records?after=0", witness)[1]
        # Every number up to last_seq is gone, so a reader sees no records where one was numbered.
        self.assertEqual((body["records"], body["last_seq"], body["last_evicted"]), ([], 1, 1))
        self.assertEqual(len(self.log_text(witness).splitlines()), 1)
        self.send_all(witness, [GOOD_TOKEN.encode()])
        self.assertEqual([r["token"] for r in witness.records], [GOOD_TOKEN])

    def test_a_long_run_keeps_its_size_and_its_counts_never_go_down(self) -> None:
        store = witness_module.RecordStore(self.tmp / "long.jsonl", 100)
        self.addCleanup(store.close)
        token = parse_token(GOOD_TOKEN)
        held_counts = []
        for index in range(5000):  # Fifty times the room: weeks of a watch, in small.
            store.add("udp", 1, HOST, 5, token if index % 3 else None, 1)
            held_counts.append(store.counts()[0])
        # The Controller reads a fall in the count held as a restart, so it must never fall.
        self.assertEqual(held_counts, sorted(held_counts))
        held = store.records()
        self.assertEqual(len(held), 100)
        self.assertEqual((len([r for r in held if r["token"]]), len([r for r in held if not r["token"]])),
                         (75, 25))  # fmt: skip
        seqs = [r["seq"] for r in held]
        self.assertEqual(seqs, sorted(seqs))
        self.assertEqual(seqs[-1], 5000)
        page = store.after(4990)
        self.assertEqual(page["records"], [r for r in held if r["seq"] > 4990])
        self.assertEqual((page["last_seq"], page["dropped"], page["evicted"]), (5000, 0, 4900))
        self.assertEqual(store.for_run(RUN), [r for r in held if r["token"]])
        self.assertEqual(store.untokened(None), [r for r in held if not r["token"]])

    def test_the_log_stops_at_its_limit_while_records_are_still_held(self) -> None:
        with mock.patch.object(witness_module, "LOG_LIMIT_BYTES", 1000):
            witness = self.start_witness()
            self.send_all(witness, [make_token(RUN, "c1", "test").encode() for _ in range(10)])
            body = self.admin("/health", witness)[1]
        self.assertLessEqual(Path(witness.config.log_path).stat().st_size, 1000)
        self.assertGreater(body["log_skipped"], 0)
        self.assertEqual(body["log_errors"], 0)  # Not an error: nothing is decided from the log.
        self.assertEqual(len(witness.records), 10)
        self.assertEqual(len(self.log_text(witness).splitlines()) + body["log_skipped"], 10)

    def test_the_log_limit_is_one_gibibyte_for_each_start(self) -> None:
        # The limit itself, not a patched one: set the count to just under it, then past it.
        gibibyte = 1_073_741_824
        self.assertEqual(witness_module.LOG_LIMIT_BYTES, gibibyte)
        path = self.tmp / "limit.jsonl"
        store = witness_module.RecordStore(path, 100)
        self.addCleanup(store.close)
        token = parse_token(GOOD_TOKEN)
        store._log_bytes = gibibyte - 5000  # Room for one record.
        store.add("udp", 1, HOST, 5, token, 1)
        written = path.stat().st_size
        self.assertGreater(written, 0)
        self.assertEqual(store.eviction()[2], 0)
        store._log_bytes = gibibyte - 10  # Not room for the next one.
        store.add("udp", 1, HOST, 5, token, 1)
        self.assertEqual(path.stat().st_size, written)
        self.assertEqual(store.eviction()[2], 1)  # Counted as log_skipped.
        self.assertEqual(len(store.records()), 2)  # Still held and served.

    def test_bad_max_records_is_refused(self) -> None:
        for value in (0, -1):
            with self.assertRaises(ValueError):
                WitnessConfig(max_records=value).validate()


class SeveralTokensTests(WitnessTestCase):
    """D40: only the first token is kept, but a record says if there was more than one."""

    def test_one_token_on_a_raw_route_is_not_several(self) -> None:
        for route in ("tcp", "udp", "dns"):
            with self.subTest(route=route):
                record = self.deliver(route, PAYLOADS[route](GOOD_TOKEN))
                self.assertEqual(record["token"], GOOD_TOKEN)
                self.assertIs(record["several_tokens"], False)

    def test_a_second_token_on_a_raw_route_is_noted_and_listed_behind_the_first(self) -> None:
        for route in ("tcp", "udp", "dns"):
            with self.subTest(route=route):
                # Something on the path puts another token of valid form in front of the real one.
                record = self.deliver(route, f"{OTHER_TOKEN} {GOOD_TOKEN}\n".encode())
                self.assertEqual(record["token"], OTHER_TOKEN)
                self.assertIs(record["several_tokens"], True)
                self.assertEqual(record["tokens"], [OTHER_TOKEN, GOOD_TOKEN])

    def test_tokens_glued_to_other_text_still_count_as_several(self) -> None:
        for route in ("tcp", "udp", "dns"):
            for name, data in (("glued together", OTHER_TOKEN + GOOD_TOKEN),
                               ("one glued", f"x{GOOD_TOKEN} {OTHER_TOKEN}")):  # fmt: skip
                with self.subTest(route=route, case=name):
                    record = self.deliver(route, data.encode())
                    self.assertIs(record["several_tokens"], True)

    def test_no_token_is_not_several(self) -> None:
        for route in ("tcp", "udp", "dns"):
            with self.subTest(route=route):
                record = self.deliver(route, b"nothing here")
                self.assertIsNone(record["token"])
                self.assertIs(record["several_tokens"], False)

    def test_http_says_nothing_about_several_tokens(self) -> None:
        for data in (http_payload(GOOD_TOKEN),
                     f"GET /t/{GOOD_TOKEN} HTTP/1.1\r\nX: {OTHER_TOKEN}\r\n\r\n".encode()):  # fmt: skip
            with self.subTest(data=data):
                record = self.deliver("http", data)
                self.assertEqual(record["token"], GOOD_TOKEN)
                self.assertIsNone(record["several_tokens"])

    def test_the_count_itself(self) -> None:
        self.assertIs(several_tokens(b""), False)
        self.assertIs(several_tokens(GOOD_TOKEN.encode()), False)
        self.assertIs(several_tokens((GOOD_TOKEN * 2).encode()), True)
        self.assertIs(several_tokens(f"{GOOD_TOKEN}\n{OTHER_TOKEN}".encode()), True)
        self.assertIs(several_tokens(GOOD_TOKEN.encode()[:-1] + OTHER_TOKEN.encode()), False)


MADE_UP = f"shield-{'f' * 12}-c1-control-{'e' * 32}"  # Valid form, from no run here.


def send_then_reply(port: int, parts: list[bytes], pause: float = 0.0) -> tuple[bytes, float]:
    """Send each part, `pause` apart, without closing; return the reply and how long it took."""
    started = time.monotonic()
    reply = bytearray()
    with socket.create_connection((HOST, port), timeout=5) as conn:
        for index, part in enumerate(parts):
            if index:
                time.sleep(pause)
            conn.sendall(part)
        with contextlib.suppress(OSError):
            while chunk := conn.recv(4096):
                reply += chunk
    return bytes(reply), time.monotonic() - started


class EveryTokenTests(WitnessTestCase):
    """Every token of valid form in an arrival is listed in "tokens", not only the first."""

    def test_a_real_token_behind_a_made_up_one_is_listed_on_every_raw_route(self) -> None:
        payloads = {
            "tcp": f"junk {MADE_UP} junk {GOOD_TOKEN}\n".encode(),
            "udp": f"junk {MADE_UP} junk {GOOD_TOKEN}\n".encode(),
            "dns": dns_question(f"{MADE_UP}.{GOOD_TOKEN}.shield-check.invalid"),
        }
        for route, data in payloads.items():
            with self.subTest(route=route):
                self.assertLessEqual(len(data), witness_module.UDP_READ_LIMIT)
                record = self.deliver(route, data)
                self.assertEqual(record["token"], MADE_UP)  # The kept token is as before.
                self.assertEqual(record["tokens"], [MADE_UP, GOOD_TOKEN])
                self.assertIs(record["several_tokens"], True)

    def test_a_real_token_behind_a_made_up_one_is_listed_on_http_in_headers_and_body(self) -> None:
        body = f"x={GOOD_TOKEN}"
        requests = {
            "header": f"GET /t/{MADE_UP} HTTP/1.1\r\nX-Real: {GOOD_TOKEN}\r\n\r\n",
            "body": f"POST /t/{MADE_UP} HTTP/1.1\r\nContent-Length: {len(body)}\r\n\r\n{body}",
            "request line": f"GET /t/{MADE_UP} {GOOD_TOKEN}\r\n\r\n",
        }
        for name, text in requests.items():
            with self.subTest(case=name):
                record = self.deliver("http", text.encode())
                self.assertEqual(record["tokens"], [MADE_UP, GOOD_TOKEN])
                self.assertIsNone(record["several_tokens"])  # Its meaning on http is unchanged.
        self.assertEqual(self.witness.records[0]["token"], MADE_UP)

    def test_headers_that_come_soon_after_the_request_line_are_waited_for_and_read(self) -> None:
        line = f"GET /t/{MADE_UP} HTTP/1.1\r\n".encode()
        pause = witness_module.HTTP_QUIET_SECONDS / 2  # Within the quiet limit.
        reply, _ = send_then_reply(self.witness.http_port, [line, f"X-Real: {GOOD_TOKEN}\r\n\r\n".encode()],
                                   pause=pause)  # fmt: skip
        self.assertEqual(reply, witness_module.HTTP_204)
        self.assertTrue(wait_until(lambda: len(self.witness.records) == 1))
        self.assertEqual(self.witness.records[0]["tokens"], [MADE_UP, GOOD_TOKEN])

    def test_a_request_line_whose_sender_then_holds_the_line_is_recorded_at_once(self) -> None:
        # Something on the path passes only the request line and holds the connection open. The
        # record must be made well inside the Controller's settle time (3 s by default).
        cases = {
            "silent": [],
            "a byte now and then": [b"X"] * 40,  # Never quiet for long, never complete.
        }
        for name, trickle in cases.items():
            with self.subTest(case=name):
                before = len(self.witness.records)
                with socket.create_connection((HOST, self.witness.http_port), timeout=5) as conn:
                    started = time.monotonic()
                    conn.sendall(f"GET /t/{GOOD_TOKEN} HTTP/1.1\r\n".encode())
                    for byte in trickle:
                        if len(self.witness.records) > before:
                            break
                        time.sleep(witness_module.HTTP_QUIET_SECONDS / 3)
                        with contextlib.suppress(OSError):
                            conn.sendall(byte)
                    self.assertTrue(wait_until(lambda: len(self.witness.records) > before, timeout=3))
                    took = time.monotonic() - started
                self.assertLess(took, witness_module.HTTP_MORE_SECONDS + 0.5)
                self.assertEqual(self.witness.records[before]["token"], GOOD_TOKEN)
        self.assertLessEqual(witness_module.HTTP_MORE_SECONDS, 1.0)
        self.assertLessEqual(witness_module.HTTP_QUIET_SECONDS, 0.25)

    def test_headers_ended_by_bare_line_feeds_are_answered_and_recorded_like_normal_ones(self) -> None:
        # Some senders end the headers with "\n\n", not "\r\n\r\n". The request is complete
        # there: answered at once, with every token listed, as for a normal one.
        request = f"GET /t/{MADE_UP} HTTP/1.1\nX-Real: {GOOD_TOKEN}\n\n".encode()
        self.assertNotIn(b"\r", request)
        reply, took = send_then_reply(self.witness.http_port, [request])
        self.assertEqual(reply, witness_module.HTTP_204)
        self.assertLess(took, witness_module.HTTP_QUIET_SECONDS / 2)
        self.assertTrue(wait_until(lambda: len(self.witness.records) == 1))
        self.assertEqual(self.witness.records[0]["tokens"], [MADE_UP, GOOD_TOKEN])
        self.assertEqual(self.witness.records[0]["token"], MADE_UP)

    def test_a_body_of_stated_length_is_waited_for_and_read(self) -> None:
        body = f"x={GOOD_TOKEN}".encode()
        head = f"POST /t/{MADE_UP} HTTP/1.1\r\nContent-Length: {len(body)}\r\n\r\n".encode()
        pause = witness_module.HTTP_QUIET_SECONDS / 2  # Within the quiet limit.
        reply, _ = send_then_reply(self.witness.http_port, [head, body], pause=pause)
        self.assertEqual(reply, witness_module.HTTP_204)
        self.assertTrue(wait_until(lambda: len(self.witness.records) == 1))
        self.assertEqual(self.witness.records[0]["tokens"], [MADE_UP, GOOD_TOKEN])

    def test_a_request_whose_headers_are_complete_is_answered_at_once(self) -> None:
        # The Probe sends its request and waits for the reply without closing. Reading past the
        # request line must not make it wait for the read timeout.
        reply, took = send_then_reply(self.witness.http_port, [http_payload(GOOD_TOKEN)])
        self.assertEqual(reply, witness_module.HTTP_204)
        self.assertLess(took, witness_module.READ_TIMEOUT_SECONDS / 2)
        self.assertEqual(self.witness.records[0]["tokens"], [GOOD_TOKEN])

    def test_a_request_that_is_whole_is_answered_before_any_quiet_limit_could_end_the_read(self) -> None:
        # With the quiet and total limits made long, only seeing that the headers (and a body of
        # stated length) are all in can end the read at once.
        body = f"x={GOOD_TOKEN}"
        cases = {
            "headers only": http_payload(GOOD_TOKEN),
            "headers and body": (f"POST /t/{MADE_UP} HTTP/1.1\r\nContent-Length: {len(body)}\r\n\r\n"
                                 f"{body}").encode(),  # fmt: skip
        }
        with mock.patch.object(witness_module, "HTTP_QUIET_SECONDS", 3.0), \
                mock.patch.object(witness_module, "HTTP_MORE_SECONDS", 4.0):  # fmt: skip
            for name, request in cases.items():
                with self.subTest(case=name):
                    before = len(self.witness.records)
                    reply, took = send_then_reply(self.witness.http_port, [request])
                    self.assertEqual(reply, witness_module.HTTP_204)
                    self.assertLess(took, 1.0)
                    self.assertTrue(wait_until(lambda: len(self.witness.records) > before))
                    self.assertIn(GOOD_TOKEN, self.witness.records[before]["tokens"])

    def test_repeats_are_listed_once_and_the_list_stops_at_16(self) -> None:
        many = [make_token(RUN, "c1", "control") for _ in range(20)]
        self.assertEqual(witness_module.all_tokens(" ".join([many[0], *many]).encode()), many[:16])
        self.assertEqual(witness_module.TOKENS_LIMIT, 16)
        # On the wire: 20 tokens fit in one http request, within its read limit.
        text = "GET /t/" + many[0] + " HTTP/1.1\r\n" + "".join(f"X: {t}\r\n" for t in many) + "\r\n"
        self.assertLessEqual(len(text), witness_module.HTTP_READ_LIMIT)
        record = self.deliver("http", text.encode())
        self.assertEqual(record["token"], many[0])
        self.assertEqual(record["tokens"], many[:16])
        # On a raw route several_tokens stays true however many there were.
        self.assertIs(witness_module.several_tokens(" ".join(many).encode()), True)

    def test_a_token_found_behind_junk_is_held_in_the_tokened_part(self) -> None:
        witness = self.start_witness(max_records=8)  # Room for 2 records with no token at all.
        send_tcp(witness.http_port, f"GET /junk HTTP/1.1\r\nX-Real: {GOOD_TOKEN}\r\n\r\n".encode())
        send_tcp(witness.tcp_ports[0], f"x{GOOD_TOKEN}\n".encode())  # Glued, so not the kept token.
        self.assertTrue(wait_until(lambda: len(witness.records) == 2))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for index in range(40):
                sock.sendto(f"noise {index}".encode(), (HOST, witness.udp_port))
        self.assertTrue(wait_until(lambda: self.admin("/health", witness)[1]["evicted"] == 38))
        kept = [r for r in witness.records if r["tokens"]]
        self.assertEqual([(r["route"], r["token"], r["tokens"]) for r in kept],
                         [("http", None, [GOOD_TOKEN]), ("tcp", None, [GOOD_TOKEN])])  # fmt: skip
        # They still count as arrivals with no token where the kept token is what is asked.
        untokened = self.admin("/untokened", witness)[1]["untokened"]
        self.assertEqual([r["seq"] for r in untokened if r["tokens"]], [1, 2])

    def test_arrivals_for_a_run_include_a_record_whose_later_token_is_of_that_run(self) -> None:
        self.deliver("udp", f"{MADE_UP} {GOOD_TOKEN}".encode())
        self.deliver("udp", MADE_UP.encode())
        arrivals = self.admin(f"/arrivals?run={RUN}")[1]["arrivals"]
        self.assertEqual([(r["run"], r["tokens"]) for r in arrivals],
                         [("f" * 12, [MADE_UP, GOOD_TOKEN])])  # fmt: skip
        self.assertEqual(len(self.admin(f"/arrivals?run={'f' * 12}")[1]["arrivals"]), 2)


class SystemDropTests(WitnessTestCase):
    """D39: datagrams the system throws away before the Witness reads them are counted."""

    def listener_health(self, witness: Witness, route: str) -> dict[str, Any]:
        listeners = self.admin("/health", witness)[1]["listeners"]
        return [item for item in listeners if item["route"] == route][0]

    @unittest.skipUnless(system_drops_countable(), SYSTEM_DROPS_SKIP)
    def test_each_datagram_listener_says_it_can_count_and_starts_at_0(self) -> None:
        for route in ("udp", "dns"):
            with self.subTest(route=route):
                item = self.listener_health(self.witness, route)
                self.assertEqual((item["system_drops_counted"], item["system_dropped"]), (True, 0))
        for route in ("http", "tcp"):  # A connection has no such count.
            self.assertEqual(set(self.listener_health(self.witness, route)), TCP_LISTENER_KEYS)

    @unittest.skipUnless(system_drops_countable(), SYSTEM_DROPS_SKIP)
    def test_a_full_receive_buffer_is_counted_and_the_store_full_count_stays_0(self) -> None:
        for route in ("udp", "dns"):
            with self.subTest(route=route):
                witness = self.start_witness()
                listener = witness._udp if route == "udp" else witness._dns
                assert listener is not None
                port = listener.port
                sent = overflow(listener, port)
                # The count reaches the Witness with the next datagram it reads, so send more.
                sent += send_until_read(witness, HOST, port)
                # The count is updated before the record is stored, so it is current already.
                item = self.listener_health(witness, route)
                kept = len([r for r in witness.records if r["port"] == port])
                self.assertIs(item["system_drops_counted"], True)
                self.assertGreater(item["system_dropped"], 0)
                self.assertEqual(item["system_dropped"] + kept, sent)
                status, body = self.admin("/health", witness)
                self.assertEqual((status, body["dropped"]), (200, 0))  # The store was never full.
                other = "dns" if route == "udp" else "udp"
                self.assertEqual(self.listener_health(witness, other)["system_dropped"], 0)

    @unittest.skipUnless(system_drops_countable(), SYSTEM_DROPS_SKIP)
    def test_a_wildcard_listener_counts_too_and_still_records_destinations(self) -> None:
        witness = self.start_witness(bind="0.0.0.0")
        listener = witness._udp
        assert listener is not None
        sent = overflow(listener, listener.port)
        sent += send_until_read(witness, HOST, listener.port)
        dropped = self.listener_health(witness, "udp")["system_dropped"]
        self.assertGreater(dropped, 0)
        self.assertEqual(dropped + len(witness.records), sent)
        self.assertEqual({r["dst_ip"] for r in witness.records}, {HOST})

    def test_a_listener_that_cannot_ask_says_it_cannot_count(self) -> None:
        cases = {
            "not Linux": mock.patch.object(witness_module, "_drop_counts_possible",
                                           return_value=False),
            "option refused": mock.patch.object(witness_module, "SO_RXQ_OVFL", 99999),
        }  # fmt: skip
        for name, patcher in cases.items():
            with self.subTest(case=name):
                with patcher:
                    witness = self.start_witness()
                for route in ("udp", "dns"):
                    item = self.listener_health(witness, route)
                    self.assertEqual((item["system_drops_counted"], item["system_dropped"]),
                                     (False, None))  # fmt: skip
                send_udp(witness.udp_port, GOOD_TOKEN.encode())  # It still works.
                self.assertTrue(wait_until(lambda: len(witness.records) == 1))

    def fake_listener(self, replies: list[Any], pktinfo: bool = False) -> Any:
        """A real listener whose socket is swapped for one that gives `replies`, then stops."""
        stop = threading.Event()
        store = witness_module.RecordStore(self.tmp / "fake.jsonl", 100)
        self.addCleanup(store.close)
        listener = witness_module._UdpListener(HOST, 0, "udp", store, stop)
        self.addCleanup(listener._sock.close)
        listener._counts_drops, listener._system_dropped, listener._pktinfo = True, 0, pktinfo
        real = listener._sock
        listener.seen = []  # The drop count as it was when each record was stored.
        original_add = store.add

        def add(*args: Any, **kwargs: Any) -> None:
            listener.seen.append(listener.system_dropped)
            original_add(*args, **kwargs)

        store.add = add  # type: ignore[method-assign]

        class FakeSocket:
            def recvmsg(self, size: int, ancillary_size: int) -> Any:
                listener.space = ancillary_size
                if not replies:
                    stop.set()
                    raise TimeoutError
                return replies.pop(0)

            def recvfrom(self, size: int) -> Any:
                if not replies:  # Once it has stopped counting, the plain path is right.
                    stop.set()
                    raise TimeoutError
                raise AssertionError("the drop count needs recvmsg")

            def __getattr__(self, name: str) -> Any:
                return getattr(real, name)

        listener._sock = FakeSocket()
        return listener

    def test_the_count_is_updated_before_the_record_is_stored_in_both_receive_paths(self) -> None:
        count = (socket.SOL_SOCKET, 40, struct.pack("=I", 7))
        pktinfo = (socket.IPPROTO_IP, socket.IP_PKTINFO, b"\0" * 8 + bytes([127, 0, 0, 1]))
        for with_pktinfo in (False, True):
            with self.subTest(pktinfo=with_pktinfo):
                ancillary = [pktinfo, count] if with_pktinfo else [count]
                first = (b"a", [], 0, (HOST, 5))  # No count attached: none thrown away yet.
                listener = self.fake_listener([first, (b"b", ancillary, 0, (HOST, 5))],
                                              pktinfo=with_pktinfo)  # fmt: skip
                listener._receive()
                self.assertEqual(listener.seen, [0, 7])
                self.assertEqual(listener.system_dropped, 7)
                self.assertGreaterEqual(listener.space, socket.CMSG_SPACE(4))

    def test_a_count_that_was_cut_short_makes_the_listener_say_it_cannot_count(self) -> None:
        listener = self.fake_listener([(b"a", [], socket.MSG_CTRUNC, (HOST, 5))])
        listener._receive()
        self.assertEqual((listener.counts_system_drops, listener.system_dropped), (False, None))

    @unittest.skipUnless(sys.platform.startswith("linux"), "the buffer sizes are Linux's")
    def test_a_bigger_receive_buffer_is_asked_for(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as fresh:
            default = fresh.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        for listener in (self.witness._udp, self.witness._dns):
            assert listener is not None
            self.assertGreater(listener._sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
                               default)  # fmt: skip


class AdminTests(WitnessTestCase):
    def test_requires_the_secret(self) -> None:
        for path in ("/health", "/arrivals?run=" + RUN, "/untokened", "/nothing"):
            for secret in (None, "wrong-secret-value"):
                with self.subTest(path=path, secret=secret):
                    self.assertEqual(self.admin(path, secret=secret), (401, {}))

    def test_a_secret_that_differs_only_late_is_refused_on_every_admin_path(self) -> None:
        secret = self.witness.admin_secret
        self.assertGreater(len(secret), 24)
        # The same length, the same start, one character different: early on, just past the
        # 16th, and at the very end. Each is refused for a read and for another method.
        for position in (0, 15, 16, 17, 23, len(secret) - 1):
            other = "A" if secret[position] != "A" else "B"
            wrong = secret[:position] + other + secret[position + 1 :]
            self.assertEqual((len(wrong), wrong == secret), (len(secret), False))
            for path in ("/health", "/arrivals?run=" + RUN, "/untokened", "/records?after=0",
                         "/nothing"):  # fmt: skip
                with self.subTest(position=position, path=path):
                    self.assertEqual(self.admin(path, secret=wrong), (401, {}))
            with self.subTest(position=position, method="POST"):
                conn = http.client.HTTPConnection(HOST, self.witness.admin_port, timeout=5)
                try:
                    conn.request("POST", "/health", headers={"Authorization": f"Bearer {wrong}"})
                    self.assertEqual(conn.getresponse().status, 401)
                finally:
                    conn.close()
        self.assertEqual(self.admin("/health", secret=secret)[0], 200)

    def test_starting_the_admin_server_makes_no_name_lookup(self) -> None:
        with mock.patch.object(
            socket, "getfqdn", side_effect=AssertionError("name lookup: getfqdn")
        ), mock.patch.object(
            socket, "gethostbyaddr", side_effect=AssertionError("name lookup: gethostbyaddr")
        ):
            witness = self.start_witness()
            self.assertEqual(self.admin("/health", witness)[0], 200)
            self.assertEqual(self.admin("/health", witness, secret="wrong-secret-value")[0], 401)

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
        counted = system_drops_countable()
        drops = {"system_drops_counted": counted, "system_dropped": 0 if counted else None}
        self.assertEqual(
            body,
            {
                "ok": True,
                "instance": self.witness.instance,
                "listeners": [
                    {"route": "http", "port": self.witness.http_port, "address": HOST,
                     "alive": True, "accept_errors": 0},
                    {"route": "tcp", "port": self.witness.tcp_ports[0], "address": HOST,
                     "alive": True, "accept_errors": 0},
                    {"route": "udp", "port": self.witness.udp_port, "address": HOST,
                     "alive": True, **drops},
                    {"route": "dns", "port": self.witness.dns_port, "address": HOST,
                     "alive": True, **drops},
                ],
                "records": 0,
                "dropped": 0,
                "log_errors": 0,
                "evicted": 0,
                "last_evicted": 0,
                "log_skipped": 0,
            },
        )

    def alive(self, witness: Witness | None = None) -> dict[tuple[str, int], Any]:
        """Each listener's alive flag, as /health reports it."""
        listeners = self.admin("/health", witness)[1]["listeners"]
        return {(item["route"], item["port"]): item["alive"] for item in listeners}

    def test_health_shows_every_listener_alive(self) -> None:
        witness = self.start_witness(tcp_ports=[0, 0])
        listeners = self.admin("/health", witness)[1]["listeners"]
        self.assertEqual([item["route"] for item in listeners], ["http", "tcp", "tcp", "udp", "dns"])
        for item in listeners:
            self.assertIs(item["alive"], True)
            keys = UDP_LISTENER_KEYS if item["route"] in ("udp", "dns") else TCP_LISTENER_KEYS
            self.assertEqual(set(item), keys)

    def test_a_udp_listener_whose_socket_is_closed_underneath_is_reported_not_alive(self) -> None:
        listener = self.witness._udp
        assert listener is not None
        listener._sock.close()
        key = ("udp", self.witness.udp_port)
        self.assertTrue(wait_until(lambda: self.alive()[key] is False))
        alive = self.alive()
        self.assertEqual(alive[("dns", self.witness.dns_port)], True)
        self.assertEqual(alive[("http", self.witness.http_port)], True)
        self.assertEqual(alive[("tcp", self.witness.tcp_ports[0])], True)
        # The other listeners go on working.
        self.deliver("dns", dns_payload(GOOD_TOKEN))

    def test_a_dns_listener_whose_socket_is_closed_underneath_is_reported_not_alive(self) -> None:
        listener = self.witness._dns
        assert listener is not None
        listener._sock.close()
        self.assertTrue(wait_until(lambda: self.alive()[("dns", self.witness.dns_port)] is False))
        self.assertTrue(self.alive()[("udp", self.witness.udp_port)])

    def test_a_udp_loop_that_fails_for_any_other_reason_is_reported_not_alive(self) -> None:
        with mock.patch.object(witness_module.threading, "excepthook"):
            with mock.patch.object(
                witness_module.RecordStore, "add", side_effect=RuntimeError("planted")
            ):
                send_udp(self.witness.udp_port, b"x")
                key = ("udp", self.witness.udp_port)
                self.assertTrue(wait_until(lambda: self.alive()[key] is False))

    def test_stopping_the_witness_with_a_dead_listener_does_not_hang(self) -> None:
        listener = self.witness._udp
        assert listener is not None
        listener._sock.close()
        self.assertTrue(wait_until(lambda: not listener.alive))
        started = time.monotonic()
        self.witness.stop()
        self.assertLess(time.monotonic() - started, 3.0)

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


class RecordsTests(WitnessTestCase):
    def deliver_some(self, count: int) -> list[dict[str, Any]]:
        for index in range(count):
            self.deliver("udp", f"record {index}".encode())
        return self.witness.records

    def test_seq_starts_at_1_and_strictly_increases(self) -> None:
        records = self.deliver_some(5)
        self.assertEqual([r["seq"] for r in records], [1, 2, 3, 4, 5])
        for line, record in zip(self.log_text().splitlines(), records):
            self.assertEqual(json.loads(line)["seq"], record["seq"])
        # A new start numbers from 1 again, with a new instance.
        second = self.start_witness()
        self.send(second, "udp", b"x")
        self.assertTrue(wait_until(lambda: len(second.records) == 1))
        self.assertEqual(second.records[0]["seq"], 1)

    def test_seq_strictly_increases_with_many_arrivals_at_once(self) -> None:
        threads = [threading.Thread(target=send_udp, args=(self.witness.udp_port, b"x"))
                   for _ in range(30)]  # fmt: skip
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.deliver("tcp", b"last")
        seqs = [r["seq"] for r in self.witness.records]
        self.assertEqual(seqs, list(range(1, len(seqs) + 1)))

    def test_records_after_returns_exactly_the_later_records(self) -> None:
        records = self.deliver_some(4)
        for after in (0, 1, 3, 4, 9):
            with self.subTest(after=after):
                status, body = self.admin(f"/records?after={after}")
                self.assertEqual(status, 200)
                self.assertEqual(body["records"], [r for r in records if r["seq"] > after])
                self.assertEqual(body["last_seq"], 4)
                self.assertEqual((body["dropped"], body["evicted"], body["last_evicted"]), (0, 0, 0))
                self.assertEqual(body["instance"], self.witness.instance)
                self.assertEqual(set(body), RECORDS_KEYS)

    def test_limit_gives_one_page_and_0_gives_the_counters_only(self) -> None:
        records = self.deliver_some(4)
        self.assertEqual(self.admin("/records?after=1&limit=2")[1]["records"], records[1:3])
        body = self.admin("/records?after=0&limit=0")[1]
        self.assertEqual((body["records"], body["last_seq"]), ([], 4))

    def test_records_needs_the_secret(self) -> None:
        for secret in (None, "wrong-secret-value"):
            self.assertEqual(self.admin("/records?after=0", secret=secret), (401, {}))

    def test_a_bad_parameter_is_refused(self) -> None:
        for query in ("", "?after=", "?after=-1", "?after=x", "?after=1.5", "?after=%201",
                      "?after=1&after=2", "?after=" + "9" * 16, "?after=0&limit=10001",
                      "?after=0&limit=-1", "?after=0&limit=1&limit=2", "?after=0&other=1",
                      "?limit=1"):  # fmt: skip
            with self.subTest(query=query):
                status, body = self.admin("/records" + query)
                self.assertEqual(status, 400)
                self.assertNotIn("records", body)


def closed_by_the_other_side(conn: socket.socket) -> bool:
    """True if the other side has closed the connection: end of stream, or a reset."""
    try:
        return conn.recv(100) == b""
    except ConnectionError:
        return True


class AdminLimitTests(WitnessTestCase):
    """P3: the admin port holds few connections at once, and none of them for long."""

    def connect_admin(self) -> socket.socket:
        conn = socket.create_connection((HOST, self.witness.admin_port), timeout=5)
        self.addCleanup(conn.close)
        return conn

    def admin_answers(self) -> bool:
        try:
            return self.admin("/health")[0] == 200
        except (OSError, http.client.HTTPException):
            return False

    def test_connections_over_the_admin_cap_are_closed_at_once(self) -> None:
        held = [self.connect_admin() for _ in range(witness_module.ADMIN_MAX_CONNECTIONS)]
        # Accepted in order, so by the time this one is taken every place above is in use.
        extra = self.connect_admin()
        extra.sendall(b"GET /health HTTP/1.1\r\n\r\n")
        self.assertTrue(closed_by_the_other_side(extra))  # No answer at all, not even a 401.
        for conn in held:
            conn.close()
        self.assertTrue(wait_until(self.admin_answers))

    def test_the_admin_limits_are_16_connections_5_seconds_idle_and_10_seconds_open(self) -> None:
        self.assertEqual(witness_module.ADMIN_MAX_CONNECTIONS, 16)
        self.assertEqual(witness_module.ADMIN_IDLE_SECONDS, 5.0)
        self.assertEqual(witness_module.ADMIN_REQUEST_SECONDS, 10.0)

    def test_the_16th_admin_connection_is_handled_and_the_17th_is_closed(self) -> None:
        # All 16 are opened before the 17th and asked only after it. A connection that has
        # had its answer holds its place until the Witness has finished with it, so asking
        # on the 16th first would leave the 17th racing that place being given back.
        held = [self.connect_admin() for _ in range(15)]
        sixteenth = self.connect_admin()  # Now all 16 places are in use.
        held.append(sixteenth)
        extra = self.connect_admin()
        extra.settimeout(2)
        extra.sendall(b"GET /health HTTP/1.1\r\n\r\n")
        try:
            closed = closed_by_the_other_side(extra)
        except TimeoutError:
            closed = False
        self.assertTrue(closed, "the 17th admin connection was not closed at once")
        sixteenth.sendall(f"GET /health HTTP/1.1\r\nAuthorization: Bearer {self.witness.admin_secret}"
                          "\r\n\r\n".encode())  # fmt: skip
        reply = bytearray()
        while chunk := sixteenth.recv(65536):
            reply += chunk
        self.assertTrue(reply.startswith(b"HTTP/1.0 200 "), "the 16th admin connection was not handled")
        for conn in held:
            conn.close()
        self.assertTrue(wait_until(self.admin_answers))

    def test_an_idle_admin_connection_is_closed(self) -> None:
        with mock.patch.object(witness_module, "ADMIN_IDLE_SECONDS", 0.2):
            conn = self.connect_admin()
            started = time.monotonic()
            conn.settimeout(3)
            self.assertTrue(closed_by_the_other_side(conn))
            self.assertLess(time.monotonic() - started, 2.0)
        self.assertTrue(self.admin_answers())

    def test_an_admin_connection_that_keeps_sending_a_little_is_cut_at_the_request_limit(self) -> None:
        with mock.patch.object(witness_module, "ADMIN_REQUEST_SECONDS", 0.5):
            conn = self.connect_admin()
            conn.settimeout(0.1)
            started, closed = time.monotonic(), False
            while not closed and time.monotonic() - started < 3:
                try:
                    conn.sendall(b"G")  # A request line that never ends, a byte at a time.
                    closed = conn.recv(100) == b""
                except TimeoutError:
                    continue
                except OSError:
                    closed = True
            self.assertTrue(closed)
            self.assertLess(time.monotonic() - started, 2.5)
        self.assertTrue(self.admin_answers())

    def errors_printed_while(self, act: Callable[[], None]) -> str:
        """What the admin server prints to stderr while `act` runs and it handles the error."""
        real = witness_module._AdminServer.handle_error
        handled = threading.Event()

        def watched(server: Any, request: Any, client_address: Any) -> None:
            try:
                real(server, request, client_address)
            finally:
                handled.set()

        printed = io.StringIO()
        with mock.patch.object(witness_module._AdminServer, "handle_error", watched), \
                contextlib.redirect_stderr(printed):  # fmt: skip
            act()
            self.assertTrue(handled.wait(5), "the admin server never handled the error")
        return printed.getvalue()

    def reset_while_the_request_line_is_read(self) -> None:
        conn = self.connect_admin()
        conn.sendall(b"GET /hea")  # Half a request line: the server is still reading it.
        time.sleep(0.2)
        # A zero linger time makes close() send a reset instead of a normal end.
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        conn.close()

    def test_a_client_that_resets_its_admin_connection_makes_nothing_print(self) -> None:
        # A dropped connection is not an error of the Witness. The Witness's own cut at the
        # request limit makes Linux reset a connection whose client is still sending, and the
        # standard server printed a traceback for it now and then during the test run.
        printed = self.errors_printed_while(self.reset_while_the_request_line_is_read)
        self.assertEqual(printed, "")
        self.assertTrue(self.admin_answers())

    def test_any_other_error_while_handling_an_admin_request_is_still_printed(self) -> None:
        def broken_get(_handler: Any) -> None:
            raise RuntimeError("planted error in the admin handler")

        def ask() -> None:
            with contextlib.suppress(OSError, http.client.HTTPException):
                self.admin("/health")

        with mock.patch.object(witness_module._AdminHandler, "do_GET", broken_get):
            printed = self.errors_printed_while(ask)
        self.assertIn("Exception occurred during processing of request", printed)
        self.assertIn("RuntimeError: planted error in the admin handler", printed)
        self.assertTrue(self.admin_answers())


class DescriptorTests(WitnessTestCase):
    """P3: no arrival is lost without a sign, even with the Witness out of descriptors."""

    @unittest.skipUnless(Path("/proc/self/fd").is_dir(), "needs /proc/self/fd to count descriptors")
    def test_a_connection_that_cannot_be_accepted_counts_as_dropped_and_is_recorded_later(self) -> None:
        port = self.witness.tcp_ports[0]
        token = make_token(RUN, "c3", "test")
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)  # Made first: it needs one too.
        client.settimeout(5)
        self.addCleanup(client.close)
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        fillers: list[int] = []
        try:
            highest = max(int(name) for name in os.listdir("/proc/self/fd"))
            resource.setrlimit(resource.RLIMIT_NOFILE, (highest + 32, hard))
            with contextlib.suppress(OSError):
                while True:
                    fillers.append(os.open(os.devnull, os.O_RDONLY))
            # Every descriptor is in use. The connection waits for an accept that fails.
            client.connect((HOST, port))
            client.sendall(plain_payload(token))
            client.shutdown(socket.SHUT_WR)
            self.assertTrue(wait_until(lambda: self.witness.dropped >= 1))
        finally:
            for descriptor in fillers:
                os.close(descriptor)
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
        # With descriptors free again, the same connection is accepted and its token recorded.
        self.assertTrue(wait_until(lambda: any(r["token"] == token for r in self.witness.records)))
        body = self.admin("/health")[1]
        self.assertGreaterEqual(body["dropped"], 1)
        errors = {item["route"]: item.get("accept_errors") for item in body["listeners"]}
        self.assertGreaterEqual(errors["tcp"], 1)
        self.assertEqual((errors["http"], errors["udp"], errors["dns"]), (0, None, None))

    def test_a_handler_that_fails_still_leaves_a_record(self) -> None:
        # Kept quiet: the standard server prints the planted error.
        with mock.patch.object(witness_module._TcpServer, "handle_error"):
            with mock.patch.object(witness_module, "find_token", side_effect=RuntimeError("planted")):
                record = self.deliver("tcp", plain_payload(GOOD_TOKEN))
        self.assertEqual((record["route"], record["token"], record["bytes"]), ("tcp", None, 0))
        self.assertEqual(len(self.witness.records), 1)  # Once, not twice.

    def test_a_connection_that_cannot_get_a_thread_still_leaves_a_record(self) -> None:
        with mock.patch.object(witness_module._TcpServer, "handle_error"):
            with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("planted")):
                send_tcp(self.witness.tcp_ports[0], plain_payload(GOOD_TOKEN))
                self.assertTrue(wait_until(lambda: len(self.witness.records) == 1))
        record = self.witness.records[0]
        self.assertEqual((record["route"], record["token"], record["bytes"]), ("tcp", None, 0))
        self.deliver("tcp", plain_payload(GOOD_TOKEN))  # The listener goes on working.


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
        path = write_secret(self.tmp / "weak", "short\n")
        with self.assertRaisesRegex(ValueError, "at least 16 characters"):
            Witness(WitnessConfig(
                bind=HOST, http_port=0, tcp_ports=[0], udp_port=0, dns_port=0, admin_bind=HOST,
                admin_port=0, log_path=self.tmp / "weak.log", admin_secret_file=path,
            )).start()  # fmt: skip

    def test_the_shortest_secret_is_16_characters(self) -> None:
        for length, accepted in ((0, False), (6, False), (8, False), (15, False), (16, True),
                                 (17, True)):  # fmt: skip
            path = write_secret(self.tmp / f"secret-{length}", "k" * length + "\n")
            with self.subTest(length=length):
                if accepted:
                    self.assertEqual(witness_module.load_or_create_secret(path), "k" * length)
                else:
                    with self.assertRaisesRegex(ValueError, "at least 16 characters"):
                        witness_module.load_or_create_secret(path)

    def test_a_witness_with_a_15_character_secret_does_not_start(self) -> None:
        path = write_secret(self.tmp / "secret-15", "k" * 15 + "\n")
        witness = Witness(WitnessConfig(
            bind=HOST, http_port=0, tcp_ports=[0], udp_port=0, dns_port=0, admin_bind=HOST,
            admin_port=0, log_path=self.tmp / "short.log", admin_secret_file=path,
        ))  # fmt: skip
        self.addCleanup(witness.stop)
        with self.assertRaisesRegex(ValueError, "at least 16 characters"):
            witness.start()

    def test_secret_is_not_in_the_log(self) -> None:
        self.deliver("udp", b"x")
        self.assertNotIn(self.witness.admin_secret, self.log_text())

    # P8: the file must be the user's own, closed to everyone else, and not a link.

    def test_a_secret_file_others_can_use_is_refused_and_the_message_names_the_fix(self) -> None:
        for mode in (0o644, 0o640, 0o604, 0o660, 0o620, 0o602, 0o610):
            with self.subTest(mode=f"{mode:04o}"):
                path = write_secret(self.tmp / f"open-{mode:o}", "k" * 32 + "\n", mode)
                with self.assertRaisesRegex(ValueError, f"chmod 600 {path}") as caught:
                    witness_module.load_or_create_secret(path)
                self.assertIn(f"mode {mode:04o}", str(caught.exception))
                self.assertNotIn("k" * 8, str(caught.exception))
        for mode in (0o600, 0o400):
            with self.subTest(mode=f"{mode:04o}"):
                path = write_secret(self.tmp / f"closed-{mode:o}", "k" * 32 + "\n", mode)
                self.assertEqual(witness_module.load_or_create_secret(path), "k" * 32)

    def test_a_witness_with_a_secret_file_others_can_read_does_not_start(self) -> None:
        path = write_secret(self.tmp / "readable.secret", "k" * 32 + "\n", 0o644)
        with self.assertRaisesRegex(ValueError, "chmod 600"):
            self.start_witness(admin_secret_file=path)

    def test_a_secret_file_that_is_a_symbolic_link_is_refused(self) -> None:
        real = write_secret(self.tmp / "real.secret", "k" * 32 + "\n")
        link = self.tmp / "link.secret"
        link.symlink_to(real)
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            witness_module.load_or_create_secret(link)
        # A link to nowhere is refused too, and no file is made where it points.
        dangling = self.tmp / "dangling.secret"
        dangling.symlink_to(self.tmp / "made-through-the-link")
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            witness_module.load_or_create_secret(dangling)
        self.assertFalse((self.tmp / "made-through-the-link").exists())

    def test_a_secret_path_that_is_not_a_regular_file_is_refused_without_waiting(self) -> None:
        folder = self.tmp / "a-folder"
        folder.mkdir(mode=0o700)
        pipe = self.tmp / "a-pipe"
        os.mkfifo(pipe, 0o600)
        for path in (folder, pipe):
            with self.subTest(path=path.name):
                outcome: list[BaseException | str] = []

                def load(target: Path = path) -> None:
                    try:
                        outcome.append(witness_module.load_or_create_secret(target))
                    except BaseException as error:  # Kept for the test to look at.
                        outcome.append(error)

                thread = threading.Thread(target=load, daemon=True)
                thread.start()
                thread.join(2)
                if thread.is_alive() and path == pipe:
                    os.close(os.open(pipe, os.O_WRONLY | os.O_NONBLOCK))  # Lets it go.
                    thread.join(2)
                    self.fail("reading the secret waited on a named pipe")
                self.assertEqual(len(outcome), 1)
                self.assertIsInstance(outcome[0], ValueError)
                self.assertIn("not a regular file", str(outcome[0]))

    def test_a_secret_file_that_belongs_to_another_user_is_refused(self) -> None:
        path = write_secret(self.tmp / "theirs.secret", "k" * 32 + "\n")
        with mock.patch.object(witness_module.os, "geteuid", return_value=os.geteuid() + 1):
            with self.assertRaisesRegex(ValueError, "belongs to another user.*chmod 600"):
                witness_module.load_or_create_secret(path)

    def test_a_secret_that_is_not_ascii_is_refused_without_showing_any_of_it(self) -> None:
        path = self.tmp / "bytes.secret"
        path.write_bytes(b"\xff\xfe" + b"k" * 30 + b"\n")
        path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "printable ASCII") as caught:
            witness_module.load_or_create_secret(path)
        self.assertNotIn("0xff", str(caught.exception))

    def test_a_secret_that_is_not_ascii_is_never_shown_in_any_form(self) -> None:
        marker = "Zq7Zq7Zq7Zq7Zq7Zq7Zq7Zq7"
        cases = {
            "bytes that are not text": b"\xff\xfe" + marker.encode() + b"\n",
            "text that is not ASCII": (marker + "\u00e9" * 10 + "\n").encode("utf-8"),
        }
        leaks = (marker, "Zq7", "\xff", "\\xff", "xff", "0xff", "\\xfe", "fffe", "FFFE", "255",
                 "\u00e9", "\\xc3", "c3a9", "\\u00e9", "b'", 'b"', "bytearray")  # fmt: skip
        for number, (name, data) in enumerate(cases.items()):
            path = self.tmp / f"not-ascii-{number}.secret"
            path.write_bytes(data)
            path.chmod(0o600)
            for how in ("loaded", "witness start"):
                with self.subTest(case=name, how=how):
                    with self.assertRaisesRegex(ValueError, "printable ASCII") as caught:
                        if how == "loaded":
                            witness_module.load_or_create_secret(path)
                        else:
                            self.start_witness(admin_secret_file=path)
                    shown = str(caught.exception).replace(str(path), "")  # The path is not the file's content.
                    for leak in leaks:
                        self.assertNotIn(leak, shown)


class LogFileTests(WitnessTestCase):
    """P8: the log is never opened through a symbolic link, and must be a regular file."""

    def test_the_log_is_never_opened_through_a_symbolic_link(self) -> None:
        target = self.tmp / "elsewhere.txt"
        target.write_text("keep me\n")
        link = self.tmp / "log-link.jsonl"
        link.symlink_to(target)
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            self.start_witness(log_path=link)
        self.assertEqual(target.read_text(), "keep me\n")
        dangling = self.tmp / "log-dangling.jsonl"
        dangling.symlink_to(self.tmp / "made-through-the-link")
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            self.start_witness(log_path=dangling)
        self.assertFalse((self.tmp / "made-through-the-link").exists())

    def test_a_log_path_that_is_a_named_pipe_is_refused_without_waiting(self) -> None:
        pipe = self.tmp / "log-pipe"
        os.mkfifo(pipe, 0o600)
        reader = os.open(pipe, os.O_RDONLY | os.O_NONBLOCK)  # So the open for writing succeeds.
        self.addCleanup(os.close, reader)
        started = time.monotonic()
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            self.start_witness(log_path=pipe)
        self.assertLess(time.monotonic() - started, 2.0)

    def test_a_log_path_that_is_a_named_pipe_with_no_reader_is_refused_without_waiting(self) -> None:
        pipe = self.tmp / "log-pipe-unread"
        os.mkfifo(pipe, 0o600)
        outcome: list[Any] = []

        def start() -> None:
            try:
                outcome.append(self.start_witness(log_path=pipe))
            except BaseException as error:  # Kept for the test to look at.
                outcome.append(error)

        thread = threading.Thread(target=start, daemon=True)
        thread.start()
        thread.join(3)
        if thread.is_alive():
            reader = os.open(pipe, os.O_RDONLY | os.O_NONBLOCK)  # Lets the waiting open go.
            self.addCleanup(os.close, reader)
            thread.join(5)
            self.fail("starting the Witness waited on a named pipe with no reader")
        self.assertEqual(len(outcome), 1)
        self.assertIsInstance(outcome[0], (ValueError, OSError))  # Refused, never started.


class LifecycleTests(WitnessTestCase):
    def test_ports_are_free_after_stop(self) -> None:
        witness = self.start_witness(tcp_ports=[0, 0])
        tcp_ports = [witness.http_port, *witness.tcp_ports, witness.admin_port]
        udp_ports = [witness.udp_port, witness.dns_port]
        # Make some traffic so connections have been open and closed.
        send_tcp(witness.http_port, http_payload(GOOD_TOKEN))
        send_udp(udp_ports[0], b"x")
        send_udp(udp_ports[1], b"x")
        self.assertTrue(wait_until(lambda: len(witness.records) == 3))
        witness.stop()

        for port in tcp_ports:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((HOST, port))
                sock.listen()
        for udp_port in udp_ports:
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
            bind=HOST, http_port=0, tcp_ports=[], udp_port=0, dns_port=0, admin_bind=HOST,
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
                bind=HOST, http_port=0, tcp_ports=[busy], udp_port=0, dns_port=0, admin_bind=HOST,
                admin_port=0, log_path=self.tmp / "fail.log",
                admin_secret_file=self.tmp / "fail.secret",
            )  # fmt: skip
            with self.assertRaises(OSError):
                Witness(config).start()

    def test_failed_start_with_the_dns_port_busy_releases_the_other_ports(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as blocker:
            blocker.bind((HOST, 0))
            busy = blocker.getsockname()[1]
            config = WitnessConfig(
                bind=HOST, http_port=0, tcp_ports=[0], udp_port=0, dns_port=busy,
                admin_bind=HOST, admin_port=0, log_path=self.tmp / "dnsfail.log",
                admin_secret_file=self.tmp / "dnsfail.secret",
            )  # fmt: skip
            before = {t.ident for t in threading.enumerate()}
            with self.assertRaises(OSError):
                Witness(config).start()
            self.assertEqual({t.ident for t in threading.enumerate()}, before)


SECOND = "127.0.0.2"  # Linux answers on the whole of 127.0.0.0/8.


def second_loopback_works() -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((SECOND, 0))
    except OSError:
        return False
    return True


SECOND_SKIP = f"{SECOND} cannot be bound here"


def send_tcp_to(host: str, port: int, data: bytes) -> None:
    with socket.create_connection((host, port), timeout=5) as conn:
        conn.sendall(data)
        conn.shutdown(socket.SHUT_WR)
        try:
            while conn.recv(4096):
                pass
        except OSError:
            pass


def send_udp_to(host: str, port: int, data: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(data, (host, port))


@unittest.skipUnless(second_loopback_works(), SECOND_SKIP)
class TwoAddressTests(WitnessTestCase):
    def two(self, **overrides: Any) -> Witness:
        return self.start_witness(also_bind=[SECOND], **overrides)

    def test_every_listener_is_on_both_addresses_with_the_same_ports(self) -> None:
        witness = self.two(tcp_ports=[0, 0])
        listeners = self.admin("/health", witness)[1]["listeners"]
        seen = {(item["route"], item["port"], item["address"]) for item in listeners}
        ports = {"http": [witness.http_port], "tcp": witness.tcp_ports,
                 "udp": [witness.udp_port], "dns": [witness.dns_port]}  # fmt: skip
        expected = {(route, port, address) for route, numbers in ports.items()
                    for port in numbers for address in (HOST, SECOND)}  # fmt: skip
        self.assertEqual(seen, expected)
        self.assertEqual(len(listeners), len(expected))
        for item in listeners:
            self.assertIs(item["alive"], True)
            keys = UDP_LISTENER_KEYS if item["route"] in ("udp", "dns") else TCP_LISTENER_KEYS
            self.assertEqual(set(item), keys)

    def test_each_record_says_the_address_it_came_in_on(self) -> None:
        witness = self.two()
        sends: list[tuple[str, str]] = []
        for address in (HOST, SECOND):
            for route in ROUTES:
                token = make_token(RUN, "c11", "control")
                payload = PAYLOADS[route](token)
                if route == "http":
                    send_tcp_to(address, witness.http_port, payload)
                elif route == "tcp":
                    send_tcp_to(address, witness.tcp_ports[0], payload)
                else:
                    port = witness.dns_port if route == "dns" else witness.udp_port
                    send_udp_to(address, port, payload)
                sends.append((token, address))
        self.assertTrue(wait_until(lambda: len(witness.records) == len(sends)))
        by_token = {record["token"]: record for record in witness.records}
        for token, address in sends:
            self.assertEqual(by_token[token]["dst_ip"], address, by_token[token]["route"])
        logged = [json.loads(line) for line in self.log_text(witness).splitlines()]
        self.assertEqual({(r["token"], r["dst_ip"]) for r in logged}, set(sends))

    def test_a_dead_listener_on_the_second_address_is_reported_there_only(self) -> None:
        witness = self.two()
        second_udp = [listener for route, listener in witness._listeners
                      if route == "udp" and listener.address == SECOND][0]  # fmt: skip
        second_udp._sock.close()
        self.assertTrue(wait_until(lambda: not second_udp.alive))
        listeners = self.admin("/health", witness)[1]["listeners"]
        states = {(i["route"], i["address"]): i["alive"] for i in listeners}
        self.assertIs(states[("udp", SECOND)], False)
        self.assertIs(states[("udp", HOST)], True)

    def test_a_second_address_that_cannot_be_bound_fails_start_and_frees_the_first(self) -> None:
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with self.subTest(kind=kind), socket.socket(socket.AF_INET, kind) as blocker:
                blocker.bind((SECOND, 0))
                if kind == socket.SOCK_STREAM:
                    blocker.listen()
                busy = blocker.getsockname()[1]
                settings = {"tcp_ports": [busy]} if kind == socket.SOCK_STREAM else {"udp_port": busy}
                config = WitnessConfig(**{
                    "bind": HOST, "http_port": 0, "tcp_ports": [0], "udp_port": 0, "dns_port": 0,
                    "admin_bind": HOST, "admin_port": 0, "also_bind": [SECOND],
                    "log_path": self.tmp / f"busy{kind}.log",
                    "admin_secret_file": self.tmp / f"busy{kind}.secret", **settings,
                })  # fmt: skip
                before = {t.ident for t in threading.enumerate()}
                witness = Witness(config)
                on_first: list[socket.socket] = []
                real_bind = socket.socket.bind

                def spy(sock: socket.socket, address: Any) -> None:
                    if address[0] == HOST:
                        on_first.append(sock)
                    real_bind(sock, address)

                with mock.patch.object(socket.socket, "bind", spy), self.assertRaises(OSError):
                    witness.start()
                self.assertEqual({t.ident for t in threading.enumerate()}, before)
                self.assertEqual(witness._listeners, [])
                # Every socket the Witness opened on the first address is closed again. (Binding the
                # same port there again would not prove it: another program may hold that port.)
                self.assertTrue(on_first)
                for sock in on_first:
                    self.assertEqual(sock.fileno(), -1)

    def test_a_third_address_that_cannot_be_bound_frees_the_first_two(self) -> None:
        # The real TCP and UDP close each socket of the failed try, not only the main address's.
        third = "127.0.0.3"
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with self.subTest(kind=kind), socket.socket(socket.AF_INET, kind) as blocker:
                try:
                    blocker.bind((third, 0))
                except OSError:
                    self.skipTest(f"{third} cannot be bound here")
                if kind == socket.SOCK_STREAM:
                    blocker.listen()
                busy = blocker.getsockname()[1]
                settings = {"tcp_ports": [busy]} if kind == socket.SOCK_STREAM else {"udp_port": busy}
                config = WitnessConfig(**{
                    "bind": HOST, "http_port": 0, "tcp_ports": [0], "udp_port": 0, "dns_port": 0,
                    "admin_bind": HOST, "admin_port": 0, "also_bind": [SECOND, third],
                    "log_path": self.tmp / f"third{kind}.log",
                    "admin_secret_file": self.tmp / f"third{kind}.secret", **settings,
                })  # fmt: skip
                witness = Witness(config)
                opened: dict[str, list[socket.socket]] = {HOST: [], SECOND: []}
                real_bind = socket.socket.bind

                def spy(sock: socket.socket, address: Any) -> None:
                    if address[0] in opened:
                        opened[address[0]].append(sock)
                    real_bind(sock, address)

                with mock.patch.object(socket.socket, "bind", spy), self.assertRaises(OSError):
                    witness.start()
                self.assertEqual(witness._listeners, [])
                for address, socks in opened.items():
                    self.assertTrue(socks, address)
                    for sock in socks:
                        self.assertEqual(sock.fileno(), -1, address)

    def test_a_failed_launch_closes_the_sockets_bound_but_not_yet_launched(self) -> None:
        # The first route's first server fails to launch (as a real launch closes its own server).
        # The server on the second address was bound but never launched, so only this closes it.
        on_second: list[socket.socket] = []
        real_bind = socket.socket.bind

        def spy(sock: socket.socket, address: Any) -> None:
            if address[0] == SECOND:
                on_second.append(sock)
            real_bind(sock, address)

        def launch(_witness: Any, server: Any, name: str) -> threading.Thread:
            server.server_close()
            raise RuntimeError("planted: launch failed")

        config = WitnessConfig(
            bind=HOST, also_bind=[SECOND], http_port=0, tcp_ports=[0], udp_port=0, dns_port=0,
            admin_bind=HOST, admin_port=0, log_path=self.tmp / "launch.log",
            admin_secret_file=self.tmp / "launch.secret")  # fmt: skip
        witness = Witness(config)
        with mock.patch.object(socket.socket, "bind", spy), \
                mock.patch.object(Witness, "_launch", launch), \
                self.assertRaisesRegex(RuntimeError, "planted"):  # fmt: skip
            witness.start()
        self.assertTrue(on_second)
        for sock in on_second:
            self.assertEqual(sock.fileno(), -1)

    def test_bad_extra_addresses_are_refused(self) -> None:
        for also in (["localhost"], [HOST], ["127.0.0.2", "127.0.0.2"], ["fe80::1%eth0"],
                     "127.0.0.2", [5]):  # fmt: skip
            with self.subTest(also=also):
                with self.assertRaises(ValueError):
                    WitnessConfig(also_bind=also).validate()  # type: ignore[arg-type]

    def test_the_admin_api_is_unchanged(self) -> None:
        witness = self.two()
        self.assertEqual(set(self.admin("/health", witness)[1]), HEALTH_KEYS)

    def test_the_also_bind_flag_from_the_command_line(self) -> None:
        args = witness_module._build_parser().parse_args(
            ["--also-bind", SECOND, "--also-bind", "127.0.0.3"])
        self.assertEqual(args.also_bind, [SECOND, "127.0.0.3"])
        self.assertIsNone(witness_module._build_parser().parse_args([]).also_bind)


class BindEverywhereTests(unittest.TestCase):
    """SHD-321: port 0 on several addresses, tried again with a new number when one is held."""

    class Socket:
        def __init__(self, host: str, number: int) -> None:
            self.host, self.number, self.closed = host, number, False

    def witness_for(self, *addresses: str) -> Witness:
        return Witness(WitnessConfig(bind=addresses[0], also_bind=list(addresses[1:])))

    def run_bind(
        self, addresses: tuple[str, ...], port: int, route: str = "http",
        refuse: Callable[[str, int], int | None] = lambda host, number: None,
    ) -> tuple[list[Any], list[Any], list[Any]]:
        """Run _bind_everywhere over stand-in sockets. The system picks 40001, 40002, ... for port 0.
        `refuse` gives an errno to fail with for a bind of a host and number, or None. Gives back
        the result (or nothing), every stand-in made, and the (host, number) asked for, in order."""
        witness = self.witness_for(*addresses)
        made: list[Any] = []
        asked: list[Any] = []
        picked = [40000]

        def bind(host: str, number: int) -> Any:
            asked.append((host, number))
            if number == 0:
                picked[0] += 1
                number = picked[0]
            code = refuse(host, number)
            if code is not None:
                raise OSError(code, os.strerror(code))
            sock = self.Socket(host, number)
            made.append(sock)
            return sock

        def close(sock: Any) -> None:
            sock.closed = True

        try:
            result = witness._bind_everywhere(port, route, bind, lambda sock: sock.number, close)
        except OSError as error:
            self.error = error
            return [], made, asked
        return result, made, asked

    def test_the_tries_stop_at_twenty_whatever_the_constant_says(self) -> None:
        self.assertEqual(witness_module.PORT_TRIES, 20)
        everywhere = ("10.0.0.1", "10.0.0.2")
        result, made, asked = self.run_bind(everywhere, 0, refuse=lambda h, n: (
            errno.EADDRINUSE if h == "10.0.0.2" else None))  # fmt: skip
        self.assertEqual(result, [])
        self.assertEqual(self.error.errno, errno.EADDRINUSE)
        self.assertEqual(len([a for a in asked if a[0] == "10.0.0.1"]), 20)
        self.assertEqual(len([a for a in asked if a[0] == "10.0.0.2"]), 20)

    def test_every_try_asks_the_main_address_for_a_new_number(self) -> None:
        _result, made, asked = self.run_bind(("10.0.0.1", "10.0.0.2"), 0, refuse=lambda h, n: (
            errno.EADDRINUSE if h == "10.0.0.2" else None))  # fmt: skip
        self.assertEqual([a[1] for a in asked if a[0] == "10.0.0.1"], [0] * 20)
        second = [a[1] for a in asked if a[0] == "10.0.0.2"]
        self.assertEqual(len(set(second)), 20)  # A different number each time.

    def test_a_held_number_is_given_up_for_a_new_one_and_the_last_try_wins(self) -> None:
        # The first number of the main address is held on the second; the next one is free.
        result, made, asked = self.run_bind(("10.0.0.1", "10.0.0.2"), 0, refuse=lambda h, n: (
            errno.EADDRINUSE if h == "10.0.0.2" and n == 40001 else None))  # fmt: skip
        self.assertEqual([(s.host, s.number) for s in result],
                         [("10.0.0.1", 40002), ("10.0.0.2", 40002)])  # fmt: skip
        self.assertEqual([s.closed for s in made], [True, False, False])

    def test_with_three_addresses_every_socket_of_a_failed_try_is_closed(self) -> None:
        addresses = ("10.0.0.1", "10.0.0.2", "10.0.0.3")
        for held in ("10.0.0.2", "10.0.0.3"):
            with self.subTest(held=held):
                refused = [n for n in (40001, 40002)]
                _result, made, _asked = self.run_bind(addresses, 0, refuse=lambda h, n: (
                    errno.EADDRINUSE if h == held and n in refused else None))  # fmt: skip
                failed = [s for s in made if s.number in refused]
                self.assertEqual(len(failed), 2 + (2 if held == "10.0.0.3" else 0))
                self.assertTrue(all(s.closed for s in failed))
                self.assertEqual([s.closed for s in made if s.number not in refused],
                                 [False, False, False])  # fmt: skip

    def test_with_five_addresses_every_socket_of_a_failed_try_is_closed(self) -> None:
        # The first number is held on the last of five addresses, so four sockets are open when
        # that try fails; every one of them is closed, and the second try's five stay open.
        addresses = ("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5")
        result, made, _asked = self.run_bind(addresses, 0, refuse=lambda h, n: (
            errno.EADDRINUSE if h == "10.0.0.5" and n == 40001 else None))  # fmt: skip
        self.assertEqual([(s.host, s.closed) for s in made if s.number == 40001],
                         [(h, True) for h in addresses[:4]])  # fmt: skip
        self.assertEqual([(s.host, s.number, s.closed) for s in result],
                         [(h, 40002, False) for h in addresses])  # fmt: skip

    def test_after_twenty_failed_tries_nothing_is_left_open(self) -> None:
        addresses = ("10.0.0.1", "10.0.0.2", "10.0.0.3")
        _result, made, _asked = self.run_bind(addresses, 0, refuse=lambda h, n: (
            errno.EADDRINUSE if h == "10.0.0.3" else None))  # fmt: skip
        self.assertEqual(len(made), 40)
        self.assertTrue(all(s.closed for s in made))

    def test_a_port_given_by_number_is_tried_once(self) -> None:
        for count, held in ((1, "10.0.0.1"), (2, "10.0.0.2"), (3, "10.0.0.3")):
            with self.subTest(held=held):
                addresses = ("10.0.0.1", "10.0.0.2", "10.0.0.3")
                _result, made, asked = self.run_bind(addresses, 5555, refuse=lambda h, n: (
                    errno.EADDRINUSE if h == held else None))  # fmt: skip
                self.assertEqual(self.error.errno, errno.EADDRINUSE)
                self.assertEqual(len(asked), count)
                self.assertEqual({a[1] for a in asked}, {5555})
                self.assertTrue(all(s.closed for s in made))

    def test_with_port_0_any_other_error_fails_on_the_first_try(self) -> None:
        for code in (errno.EACCES, errno.EADDRNOTAVAIL):
            for held, count in (("10.0.0.1", 1), ("10.0.0.2", 2)):
                with self.subTest(code=code, held=held):
                    _result, made, asked = self.run_bind(
                        ("10.0.0.1", "10.0.0.2"), 0,
                        refuse=lambda h, n: code if h == held else None)  # fmt: skip
                    self.assertEqual(self.error.errno, code)
                    self.assertEqual(len(asked), count)
                    self.assertTrue(all(s.closed for s in made))

    def test_with_port_0_address_in_use_on_the_main_address_fails_on_the_first_try(self) -> None:
        # Only a number held on another address is tried again. If the main address itself
        # answers "address in use", a new try cannot help, so it fails at once with that error.
        for addresses in (("10.0.0.1",), ("10.0.0.1", "10.0.0.2"), ("10.0.0.1", "10.0.0.2", "10.0.0.3")):
            with self.subTest(addresses=addresses):
                self.error = None  # type: ignore[assignment]
                result, made, asked = self.run_bind(addresses, 0, refuse=lambda h, n: (
                    errno.EADDRINUSE if h == "10.0.0.1" else None))  # fmt: skip
                self.assertEqual(result, [])
                self.assertEqual(asked, [("10.0.0.1", 0)])
                self.assertEqual(made, [])
                self.assertEqual(self.error.errno, errno.EADDRINUSE)
                self.assertNotIn("tries", str(self.error))

    def test_an_error_that_is_not_an_oserror_closes_everything_and_is_raised(self) -> None:
        witness = self.witness_for("10.0.0.1", "10.0.0.2")
        made: list[Any] = []

        def bind(host: str, number: int) -> Any:
            if host == "10.0.0.2":
                raise KeyboardInterrupt
            sock = self.Socket(host, 41000)
            made.append(sock)
            return sock

        with self.assertRaises(KeyboardInterrupt):
            witness._bind_everywhere(0, "tcp", bind, lambda s: s.number, lambda s: setattr(s, "closed", True))
        self.assertEqual([s.closed for s in made], [True])

    def test_any_number_of_addresses_every_socket_of_a_failed_try_is_closed(self) -> None:
        # From 2 to 12 addresses, with the last one failing: every socket already open in that
        # try is closed, whether the failure is a held number (tried again) or an interrupt.
        for count in range(2, 13):
            addresses = tuple(f"10.0.0.{n}" for n in range(1, count + 1))
            with self.subTest(count=count, failure="held"):
                result, made, _asked = self.run_bind(addresses, 0, refuse=lambda h, n: (
                    errno.EADDRINUSE if h == addresses[-1] and n == 40001 else None))  # fmt: skip
                self.assertEqual([(s.host, s.closed) for s in made if s.number == 40001],
                                 [(h, True) for h in addresses[:-1]])  # fmt: skip
                self.assertEqual(len(result), count)
            with self.subTest(count=count, failure="interrupt"):
                witness = self.witness_for(*addresses)
                opened: list[Any] = []

                def bind(host: str, number: int) -> Any:
                    if host == addresses[-1]:
                        raise KeyboardInterrupt
                    sock = self.Socket(host, 41000)
                    opened.append(sock)
                    return sock

                with self.assertRaises(KeyboardInterrupt):
                    witness._bind_everywhere(0, "tcp", bind, lambda s: s.number,
                                             lambda s: setattr(s, "closed", True))  # fmt: skip
                self.assertEqual([s.closed for s in opened], [True] * (count - 1))

    def test_the_message_names_the_route_the_addresses_and_says_to_set_the_port(self) -> None:
        for route in ("http", "https", "tcp", "udp", "dns"):
            with self.subTest(route=route):
                self.run_bind(("10.0.0.1", "10.0.0.2", "10.0.0.3"), 0, route, refuse=lambda h, n: (
                    errno.EADDRINUSE if h == "10.0.0.3" else None))  # fmt: skip
                text = str(self.error)
                self.assertIn(f"no {route} port number was free on every address "
                              "(10.0.0.1, 10.0.0.2, 10.0.0.3) in 20 tries", text)  # fmt: skip
                self.assertIn("set the port by number", text)
                for other in {"http", "https", "tcp", "udp", "dns"} - {route}:
                    self.assertNotIn(f"no {other} port", text)


@unittest.skipUnless(second_loopback_works(), SECOND_SKIP)
class BindEverywhereWiringTests(unittest.TestCase):
    """SHD-321 through the real listeners: each route's own TCP or UDP code, not stand-ins."""

    # Each route, the kind of socket it binds, and how many binds of that kind on the second
    # address come before its own (routes open in the order http, https, tcp, udp, dns).
    ROUTES = (("http", socket.SOCK_STREAM, 0), ("https", socket.SOCK_STREAM, 1),
              ("tcp", socket.SOCK_STREAM, 1), ("udp", socket.SOCK_DGRAM, 0),
              ("dns", socket.SOCK_DGRAM, 1))  # fmt: skip

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        quick_witness_listeners(self)
        self._count = 0
        self._tls: tuple[Path, Path] | None = None

    def witness(self, tls: bool = False) -> Witness:
        self._count += 1
        settings: dict[str, Any] = {
            "bind": HOST, "also_bind": [SECOND], "http_port": 0, "tcp_ports": [0], "udp_port": 0,
            "dns_port": 0, "admin_bind": HOST, "admin_port": 0,
            "log_path": self.tmp / f"log{self._count}", "admin_secret_file": self.tmp / f"s{self._count}",
        }  # fmt: skip
        if tls:
            if not openssl_works():
                self.skipTest(OPENSSL_SKIP)
            if self._tls is None:
                self._tls = make_certificate(self.tmp)
            settings["tls_cert"], settings["tls_key"] = self._tls
            settings["https_port"] = 0
        witness = Witness(WitnessConfig(**settings), poll_interval=WITNESS_POLL_SECONDS)
        self.addCleanup(witness.stop)  # Stopped even if it started by mistake.
        return witness

    def refusing(self, host: str, kind: int, after: int, code: int) -> tuple[Any, list[socket.socket]]:
        """A stand-in for socket bind that refuses, with this error, every bind of this kind of
        socket on this address once `after` such binds there have worked. No real socket is held,
        so other programs cannot change what happens. Gives back the stand-in and every socket
        it refused (each still open when refused, as its own bind never happened)."""
        real_bind = socket.socket.bind
        worked = [0]
        refused: list[socket.socket] = []

        def spy(sock: socket.socket, address: Any) -> None:
            if address[0] != host or sock.type != kind or worked[0] < after:
                real_bind(sock, address)
                if address[0] == host and sock.type == kind:
                    worked[0] += 1
                return
            refused.append(sock)
            raise OSError(code, os.strerror(code))

        return spy, refused

    def test_the_message_names_the_route_that_failed_for_every_real_route(self) -> None:
        # The number picked on the main address is held on the second address on every try,
        # for one route only; the routes before it start and are closed again.
        for route, kind, after in self.ROUTES:
            with self.subTest(route=route):
                witness = self.witness(tls=route == "https")
                spy, refused = self.refusing(SECOND, kind, after, errno.EADDRINUSE)
                before = {t.ident for t in threading.enumerate()}
                with mock.patch.object(socket.socket, "bind", spy), \
                        self.assertRaises(OSError) as caught:  # fmt: skip
                    witness.start()
                text = str(caught.exception)
                self.assertEqual(caught.exception.errno, errno.EADDRINUSE)
                self.assertIn(f"no {route} port number was free on every address "
                              f"({HOST}, {SECOND}) in 20 tries", text)  # fmt: skip
                self.assertIn("set the port by number", text)
                for other in {"http", "https", "tcp", "udp", "dns"} - {route}:
                    self.assertNotIn(f"no {other} port", text)
                self.assertEqual(len(refused), witness_module.PORT_TRIES)
                self.assertEqual(witness._listeners, [])
                self.assertEqual({t.ident for t in threading.enumerate()}, before)

    def test_a_socket_whose_own_bind_failed_is_closed_by_the_real_code(self) -> None:
        # The socket that could not be bound is closed at once by the listener's own code, not
        # left for the garbage collector: on the main or the second address, for a held number
        # (tried again with port 0) and for any other error (no new try).
        for route, kind, after in self.ROUTES:
            for host, code in ((SECOND, errno.EADDRINUSE), (SECOND, errno.EACCES),
                               (HOST, errno.EACCES), (HOST, errno.EADDRINUSE)):  # fmt: skip
                with self.subTest(route=route, host=host, code=errno.errorcode[code]):
                    witness = self.witness(tls=route == "https")
                    spy, refused = self.refusing(host, kind, after, code)
                    with mock.patch.object(socket.socket, "bind", spy), \
                            self.assertRaises(OSError) as caught:  # fmt: skip
                        witness.start()
                    self.assertEqual(caught.exception.errno, code)
                    tries = witness_module.PORT_TRIES if (host, code) == (SECOND, errno.EADDRINUSE) else 1
                    self.assertEqual(len(refused), tries)
                    for sock in refused:
                        self.assertEqual(sock.fileno(), -1)
                    self.assertEqual(witness._listeners, [])


class WildcardTests(WitnessTestCase):
    def test_a_datagram_to_a_wildcard_listener_records_its_real_destination(self) -> None:
        witness = self.start_witness(bind="0.0.0.0")
        send_udp_to(HOST, witness.udp_port, b"x")
        send_tcp_to(HOST, witness.tcp_ports[0], b"y")
        self.assertTrue(wait_until(lambda: len(witness.records) == 2))
        self.assertEqual({r["dst_ip"] for r in witness.records}, {HOST})
        listeners = self.admin("/health", witness)[1]["listeners"]
        self.assertEqual({item["address"] for item in listeners}, {"0.0.0.0"})

    def test_a_destination_that_cannot_be_told_is_recorded_as_none(self) -> None:
        self.assertIsNone(witness_module._pktinfo_address([], socket.AF_INET))
        self.assertEqual(
            witness_module._pktinfo_address(
                [(socket.IPPROTO_IP, socket.IP_PKTINFO, b"\0" * 8 + bytes([10, 0, 0, 7]))],
                socket.AF_INET,
            ),
            "10.0.0.7",
        )


class BindSettingTests(unittest.TestCase):
    """P8: every listening address is an IP address as written, never a name."""

    def test_bind_and_admin_bind_must_be_ip_addresses_not_names(self) -> None:
        for setting in ("bind", "admin_bind"):
            for value in ("localhost", "witness.example", "", " 127.0.0.1", "127.1", "fe80::1%lo",
                          5, None):  # fmt: skip
                with self.subTest(setting=setting, value=value):
                    with self.assertRaisesRegex(ValueError, f"{setting} must be an IP address"):
                        WitnessConfig(**{setting: value}).validate()  # type: ignore[arg-type]
            for value in ("127.0.0.1", "0.0.0.0", "::1", "::", "192.0.2.7"):
                with self.subTest(setting=setting, value=value):
                    WitnessConfig(**{setting: value}).validate()  # type: ignore[arg-type]

    def test_a_name_from_the_command_line_exits_2_with_a_message(self) -> None:
        # If a name got through, main would start a Witness and wait. This makes it fail at once.
        never = mock.patch.object(witness_module.Witness, "start",
                                  side_effect=AssertionError("a name was let through"))  # fmt: skip
        for flag in ("--bind", "--admin-bind"):
            with self.subTest(flag=flag):
                errors = io.StringIO()
                with never, contextlib.redirect_stderr(errors):
                    code = witness_module.main([flag, "localhost"])
                self.assertEqual(code, 2)
                self.assertIn("must be an IP address, not a name: 'localhost'", errors.getvalue())


def ipv6_loopback_works() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.bind(("::1", 0))
    except OSError:
        return False
    return True


@unittest.skipUnless(ipv6_loopback_works(), "the IPv6 loopback address ::1 cannot be bound here")
class Ipv6OnlyTests(WitnessTestCase):
    """P8: an IPv6 listener takes IPv6 only, so :: does not take IPv4 as well."""

    def test_every_ipv6_socket_is_set_to_take_ipv6_only(self) -> None:
        # Linux reports IPV6_V6ONLY as 1 after a bind to ::1 whatever was asked, so reading it back
        # proves nothing. What is shown here is the setting the Witness asks for, on each socket.
        asked: list[tuple[int, int, int, Any]] = []
        real = socket.socket.setsockopt

        def spy(sock: socket.socket, level: int, option: int, *rest: Any) -> None:
            asked.append((id(sock), level, option, rest[0] if rest else None))
            real(sock, level, option, *rest)

        with mock.patch.object(socket.socket, "setsockopt", spy):
            witness = self.start_witness(bind="::1", admin_bind="::1")
        assert witness._admin is not None
        sockets: dict[str, socket.socket] = {"admin": witness._admin.socket}
        for route, listener in witness._listeners:
            if isinstance(listener, witness_module._TcpServer):
                sockets[route] = listener.socket
            else:
                sockets[route] = listener._sock
        self.assertEqual(sorted(sockets), ["admin", "dns", "http", "tcp", "udp"])
        for name, sock in sockets.items():
            with self.subTest(socket=name):
                self.assertEqual(sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY), 1)
                wanted = [value for ident, level, option, value in asked
                          if ident == id(sock) and level == socket.IPPROTO_IPV6
                          and option == socket.IPV6_V6ONLY]  # fmt: skip
                self.assertEqual(wanted, [1])

    def test_every_ipv6_and_every_ipv4_address_can_be_listened_on_side_by_side(self) -> None:
        # Without IPv6 only, :: would take IPv4 too and 0.0.0.0 could not be bound beside it.
        witness = self.start_witness(bind="::", also_bind=["0.0.0.0"])
        send_udp_to(HOST, witness.udp_port, b"x")
        send_tcp_to(HOST, witness.tcp_ports[0], b"y")
        self.assertTrue(wait_until(lambda: len(witness.records) == 2))
        # IPv4 arrives at the IPv4 listener, under its own address, not as ::ffff:127.0.0.1.
        self.assertEqual({(r["src_ip"], r["dst_ip"]) for r in witness.records}, {(HOST, HOST)})

    def held_on_ipv4(self, every_time: bool) -> tuple[Any, list[int], list[socket.socket]]:
        """A stand-in for socket bind that answers "address already in use" for a port on 0.0.0.0,
        as when another program holds it: every time, or else only on a route's first try (when
        the bind on 0.0.0.0 before it worked, or there was none). No real socket is held, so other
        programs cannot change what happens. It gives back the stand-in, the ports it refused,
        and every socket the Witness bound on ::."""
        real_bind = socket.socket.bind
        taken: list[int] = []
        on_main: list[socket.socket] = []
        last_worked = [True]

        def spy(sock: socket.socket, address: Any) -> None:
            if address[0] == "::":
                on_main.append(sock)
            if address[0] != "0.0.0.0" or address[1] == 0:
                real_bind(sock, address)
                return
            last_worked[0], refuse = False, every_time or last_worked[0]
            if refuse:
                taken.append(address[1])
                raise OSError(errno.EADDRINUSE, os.strerror(errno.EADDRINUSE))
            real_bind(sock, address)
            last_worked[0] = True

        return spy, taken, on_main

    def test_a_port_already_held_on_the_ipv4_address_is_given_up_for_a_new_one(self) -> None:
        # Port 0 on :: gets a number free for IPv6 only. On 0.0.0.0 something may hold it already.
        # Here the first number of each route is refused there; the Witness picks again and starts.
        spy, taken, _on_main = self.held_on_ipv4(every_time=False)
        with mock.patch.object(socket.socket, "bind", spy):
            witness = self.start_witness(bind="::", also_bind=["0.0.0.0"])
        self.assertEqual(len(taken), 4)  # http, tcp, udp and dns each lost their first number once.
        ports = [witness.http_port, *witness.tcp_ports, witness.udp_port, witness.dns_port]
        listeners = self.admin("/health", witness)[1]["listeners"]
        self.assertEqual({(item["port"], item["address"]) for item in listeners},
                         {(port, address) for port in ports for address in ("::", "0.0.0.0")})  # fmt: skip
        self.assertTrue(all(item["alive"] for item in listeners))
        send_udp_to(HOST, witness.udp_port, b"x")
        send_tcp_to(HOST, witness.tcp_ports[0], b"y")
        self.assertTrue(wait_until(lambda: len(witness.records) == 2))

    def test_when_no_port_is_free_on_every_address_start_fails_clearly_and_closes_all(self) -> None:
        spy, taken, on_main = self.held_on_ipv4(every_time=True)
        before = {t.ident for t in threading.enumerate()}
        witness = Witness(WitnessConfig(
            bind="::", also_bind=["0.0.0.0"], http_port=0, tcp_ports=[0], udp_port=0, dns_port=0,
            admin_bind=HOST, admin_port=0, log_path=self.tmp / "nofree.log",
            admin_secret_file=self.tmp / "nofree.secret"))  # fmt: skip
        with mock.patch.object(socket.socket, "bind", spy):
            with self.assertRaises(OSError) as caught:
                witness.start()
        self.assertEqual(caught.exception.errno, errno.EADDRINUSE)
        self.assertIn(f"no http port number was free on every address (::, 0.0.0.0) in "
                      f"{witness_module.PORT_TRIES} tries", str(caught.exception))  # fmt: skip
        self.assertEqual(len(taken), witness_module.PORT_TRIES)
        self.assertEqual(len(on_main), witness_module.PORT_TRIES)
        for sock in on_main:
            self.assertEqual(sock.fileno(), -1)
        self.assertEqual({t.ident for t in threading.enumerate()}, before)
        self.assertEqual(witness._listeners, [])


# A wildcard address with a specific address of its own family: the second bind always fails.
OVERLAPPING = [("0.0.0.0", HOST), ("0.0.0.0", "192.0.2.7"), ("::", "::1"), ("::", "2001:db8::1")]
# Pairs that can be listened on side by side, as every IPv6 socket takes IPv6 only.
SIDE_BY_SIDE = [(HOST, SECOND), (HOST, "::1"), ("::", "0.0.0.0"), ("0.0.0.0", "::"),
                ("0.0.0.0", "::1"), ("::", HOST), ("::1", "0.0.0.0"), (HOST, "::")]  # fmt: skip
# IPv4 addresses written as IPv6: an IPv6-only socket can never be bound to one.
MAPPED = ["::ffff:127.0.0.1", "::FFFF:7F00:1", "0:0:0:0:0:ffff:7f00:1", "::ffff:0.0.0.0"]
# A spread of IPv4 addresses from documentation and well-known ranges, of every kind: private,
# documentation, shared (neither private nor global), link-local, multicast, broadcast, and
# global unicast from special-use ranges (the 6to4 relay and AS112 anycast blocks).
IPV4_SPREAD = ["10.0.0.1", "172.16.0.1", "192.168.1.1", "192.0.2.1", "198.51.100.7",
               "203.0.113.9", "100.64.0.1", "169.254.0.1", "224.0.0.1", "233.252.0.1",
               "255.255.255.255", "192.88.99.1", "192.31.196.1", "192.175.48.1"]  # fmt: skip
# The same for IPv6: documentation, unique-local, link-local, multicast (link and global scope),
# and global unicast (the NAT64 well-known prefix, the AS112 block and the 3fff::/20 block).
IPV6_SPREAD = ["2001:db8::7", "fc00::1", "fd00::1", "fe80::1", "FE80::A", "ff02::1", "ff0e::1",
               "64:ff9b::c000:201", "2001:4:112::1", "3fff::1", "2002:c000:201::1"]  # fmt: skip
# IPv4 addresses written as IPv6, in several forms, each with the plain IPv4 address it stands for.
MAPPED_SPREAD = [(f"::ffff:{address}", address) for address in IPV4_SPREAD] + [
    ("::ffff:c000:201", "192.0.2.1"), ("::FFFF:C000:0201", "192.0.2.1"),
    ("::FFFF:192.0.2.1", "192.0.2.1"), ("0:0:0:0:0:ffff:c000:201", "192.0.2.1"),
    ("0000:0000:0000:0000:0000:FFFF:0A00:0001", "10.0.0.1"), ("::ffff:a9fe:1", "169.254.0.1"),
    ("::ffff:e000:1", "224.0.0.1"), ("::ffff:c058:6301", "192.88.99.1"),
    ("::ffff:ffff:ffff", "255.255.255.255"),
]  # fmt: skip


def overlap_message(first: str, second: str, wildcard: str, specific: str, version: int) -> str:
    return (f"{first} and {second} cannot both be listening addresses: {wildcard} already takes "
            f"every IPv{version} address of this machine, {specific} included; "
            f"give {wildcard} alone, or leave it out and give each address you want")  # fmt: skip


class AddressPairTests(unittest.TestCase):
    """Listening addresses that can never be bound together are refused before the Witness starts,
    with a message that says why, instead of 20 tries and the wrong advice."""

    def refused(self, bind: str, also: list[str], admin_bind: str = HOST) -> str:
        with self.assertRaises(ValueError) as caught:
            WitnessConfig(bind=bind, also_bind=also, admin_bind=admin_bind).validate()
        return str(caught.exception)

    def test_a_wildcard_with_a_specific_address_of_its_family_is_refused_in_both_orders(
        self,
    ) -> None:
        for wildcard, specific in OVERLAPPING:
            version = 6 if ":" in wildcard else 4
            for first, second in ((wildcard, specific), (specific, wildcard)):
                with self.subTest(first=first, second=second):
                    self.assertEqual(self.refused(first, [second]),
                                     overlap_message(first, second, wildcard, specific, version))
                with self.subTest(first=first, second=second, both="also_bind"):
                    # Two extra addresses are checked against each other too, not only the main one.
                    other = "::1" if version == 4 else HOST
                    self.assertEqual(self.refused(other, [first, second]),
                                     overlap_message(first, second, wildcard, specific, version))

    def test_other_written_forms_of_the_same_addresses_do_not_slip_past(self) -> None:
        for bind, also in (("0:0:0:0:0:0:0:0", "::1"), ("0::0", "::1"), ("::", "0:0:0:0:0:0:0:1"),
                           ("::", "2001:DB8::1"), ("2001:DB8::1", "::0")):  # fmt: skip
            with self.subTest(bind=bind, also=also):
                self.assertIn(f"{bind} and {also} cannot both be listening addresses",
                              self.refused(bind, [also]))
        # A wildcard written with leading zeros is not taken as an IP address at all.
        self.assertIn("must be an IP address", self.refused("000.0.0.0", [HOST]))
        self.assertIn("must hold IP addresses only", self.refused(HOST, ["000.0.0.0"]))

    def test_an_ipv4_address_written_as_ipv6_is_refused_alone_and_in_a_pair(self) -> None:
        for address in MAPPED:
            plain = "0.0.0.0" if address.endswith("0.0.0.0") else HOST
            ending = f"an IPv4 address written as IPv6: {address}; it can never be listened on, " \
                     f"so give {plain} instead"  # fmt: skip
            with self.subTest(address=address, setting="bind"):
                self.assertEqual(self.refused(address, []), f"bind must not be {ending}")
            with self.subTest(address=address, setting="admin_bind"):
                self.assertEqual(self.refused(HOST, [], admin_bind=address),
                                 f"admin_bind must not be {ending}")
            for bind in (HOST, "::", "0.0.0.0"):
                with self.subTest(address=address, setting="also_bind", bind=bind):
                    self.assertEqual(self.refused(bind, [address]), f"also_bind must not be {ending}")
                with self.subTest(address=address, setting="bind", also=bind):
                    self.assertEqual(self.refused(address, [bind]), f"bind must not be {ending}")

    def test_the_address_spreads_hold_every_kind_of_address(self) -> None:
        # The tests below rest on these lists reaching past loopback, private and documentation
        # addresses. If a list is cut down, this says so.
        for spread in (IPV4_SPREAD, IPV6_SPREAD):
            parsed = [ipaddress.ip_address(address) for address in spread]
            for kind in ("is_global", "is_private", "is_link_local", "is_multicast"):
                with self.subTest(version=parsed[0].version, kind=kind):
                    self.assertTrue(any(getattr(address, kind) for address in parsed))
            self.assertFalse(any(address.is_loopback or address.is_unspecified for address in parsed))
        self.assertTrue(any(not (address.is_global or address.is_private)
                            for address in map(ipaddress.ip_address, IPV4_SPREAD)))  # fmt: skip
        for written, plain in MAPPED_SPREAD:
            with self.subTest(written=written):
                self.assertEqual(str(ipaddress.ip_address(written).ipv4_mapped), plain)

    def test_any_ipv4_address_written_as_ipv6_is_refused_in_every_setting(self) -> None:
        # Not only loopback and 0.0.0.0: public, private, link-local, multicast and broadcast
        # addresses too, however they are written (dotted, in hex, in upper case, in full).
        for written, plain in MAPPED_SPREAD:
            ending = f"an IPv4 address written as IPv6: {written}; it can never be listened on, " \
                     f"so give {plain} instead"  # fmt: skip
            with self.subTest(written=written, setting="bind"):
                self.assertEqual(self.refused(written, []), f"bind must not be {ending}")
            with self.subTest(written=written, setting="admin_bind"):
                self.assertEqual(self.refused(HOST, [], admin_bind=written),
                                 f"admin_bind must not be {ending}")
            # Each main address with one more address that it can be bound beside.
            for bind, beside in ((HOST, "::1"), ("::", HOST), ("0.0.0.0", "::1"), ("2001:db8::2", HOST)):
                with self.subTest(written=written, setting="also_bind", bind=bind):
                    self.assertEqual(self.refused(bind, [written]), f"also_bind must not be {ending}")
                    self.assertEqual(self.refused(bind, [beside, written]),
                                     f"also_bind must not be {ending}")

    def test_a_wildcard_with_any_address_of_its_family_is_refused(self) -> None:
        # Public, link-local, multicast, unique-local and global addresses as well, in both
        # orders, and between two also_bind addresses.
        for wildcard, spread, other in (("0.0.0.0", IPV4_SPREAD, "::1"), ("::", IPV6_SPREAD, HOST)):
            version = 6 if wildcard == "::" else 4
            for specific in spread:
                for first, second in ((wildcard, specific), (specific, wildcard)):
                    message = overlap_message(first, second, wildcard, specific, version)
                    with self.subTest(first=first, second=second):
                        self.assertEqual(self.refused(first, [second]), message)
                    with self.subTest(first=first, second=second, both="also_bind"):
                        self.assertEqual(self.refused(other, [first, second]), message)

    def test_a_wildcard_with_any_address_of_the_other_family_is_allowed(self) -> None:
        for wildcard, spread in (("0.0.0.0", IPV6_SPREAD), ("::", IPV4_SPREAD)):
            for specific in spread:
                for first, second in ((wildcard, specific), (specific, wildcard)):
                    with self.subTest(first=first, second=second):
                        WitnessConfig(bind=first, also_bind=[second]).validate()

    def test_the_spreads_from_the_command_line_exit_2_with_the_message(self) -> None:
        never = mock.patch.object(witness_module.Witness, "start",
                                  side_effect=AssertionError("the address was let through"))  # fmt: skip

        def run(args: list[str]) -> str:
            errors = io.StringIO()
            with never, contextlib.redirect_stderr(errors):
                code = witness_module.main(args)
            self.assertEqual(code, 2)
            return errors.getvalue()

        for written, plain in MAPPED_SPREAD:
            ending = f"an IPv4 address written as IPv6: {written}; it can never be listened on, " \
                     f"so give {plain} instead"  # fmt: skip
            for flag, setting in (("--bind", "bind"), ("--admin-bind", "admin_bind"),
                                  ("--also-bind", "also_bind")):  # fmt: skip
                with self.subTest(flag=flag, written=written):
                    self.assertIn(f"{setting} must not be {ending}", run([flag, written]))
        for wildcard, spread in (("0.0.0.0", IPV4_SPREAD), ("::", IPV6_SPREAD)):
            version = 6 if wildcard == "::" else 4
            for specific in spread:
                for first, second in ((wildcard, specific), (specific, wildcard)):
                    with self.subTest(bind=first, also_bind=second):
                        self.assertIn(overlap_message(first, second, wildcard, specific, version),
                                      run(["--bind", first, "--also-bind", second]))

    def test_an_overlapping_pair_that_is_not_side_by_side_is_refused_in_every_position(self) -> None:
        # Each address is checked against every address given before it, not only the one just
        # before it. Each row: bind, also_bind, then the pair the message must name, in the
        # order given. Some rows have more than one bad pair; the first one in order is named.
        rows = [
            # The main address first, the address it overlaps with last.
            ("::", [HOST, "::1"], "::", "::1"),
            ("0.0.0.0", ["::1", HOST], "0.0.0.0", HOST),
            ("::1", [HOST, "::"], "::1", "::"),
            (HOST, ["::1", "0.0.0.0"], HOST, "0.0.0.0"),
            ("::", [HOST, SECOND, "2001:db8::1"], "::", "2001:db8::1"),
            ("::1", [HOST, "2001:db8::1", "::"], "::1", "::"),
            (HOST, ["::1", "2001:db8::1", "0.0.0.0"], HOST, "0.0.0.0"),
            ("0.0.0.0", ["::1", "2001:db8::1", "192.0.2.7"], "0.0.0.0", "192.0.2.7"),
            # Two also_bind addresses that overlap, with another address between them.
            (HOST, ["::", SECOND, "::1"], "::", "::1"),
            ("::1", ["0.0.0.0", "2001:db8::1", SECOND], "0.0.0.0", SECOND),
            ("0.0.0.0", ["2001:db8::1", "::1", "::"], "2001:db8::1", "::"),
            ("::1", ["192.0.2.7", "2001:db8::1", "0.0.0.0"], "192.0.2.7", "0.0.0.0"),
            # The third address against the fourth and the fifth.
            ("::1", ["2001:db8::1", "0.0.0.0", HOST], "0.0.0.0", HOST),
            ("::1", ["2001:db8::1", "0.0.0.0", "2001:db8::2", HOST], "0.0.0.0", HOST),
            # The wildcard in also_bind first, then last, with both families mixed.
            ("2001:db8::1", ["::", HOST], "2001:db8::1", "::"),
            ("2001:db8::1", ["0.0.0.0", "::1", HOST], "0.0.0.0", HOST),
            ("2001:db8::1", [HOST, SECOND, "::"], "2001:db8::1", "::"),
            ("::", ["0.0.0.0", "::1", HOST], "::", "::1"),
            ("::", ["0.0.0.0", HOST, "::1"], "0.0.0.0", HOST),
        ]  # fmt: skip
        for bind, also, first, second in rows:
            wildcard, specific = (first, second) if first in ("::", "0.0.0.0") else (second, first)
            version = 6 if ":" in wildcard else 4
            with self.subTest(bind=bind, also=also):
                self.assertEqual(self.refused(bind, also),
                                 overlap_message(first, second, wildcard, specific, version))

    def test_an_address_given_twice_is_refused_even_when_not_side_by_side(self) -> None:
        for bind, also, twice in ((HOST, ["::1", HOST], HOST), ("::1", [HOST, SECOND, "::1"], "::1"),
                                  (HOST, ["::1", SECOND, "0:0::1"], "0:0::1"),
                                  ("::", ["0.0.0.0", "::"], "::"),
                                  ("0.0.0.0", ["::", "0.0.0.0"], "0.0.0.0")):  # fmt: skip
            with self.subTest(bind=bind, also=also):
                self.assertEqual(self.refused(bind, also),
                                 f"each listening address may be given only once: {twice}")

    def test_an_ipv4_address_written_as_ipv6_is_refused_in_any_place_of_a_longer_list(self) -> None:
        def message(address: str) -> str:
            plain = "0.0.0.0" if address.endswith("0.0.0.0") else HOST
            return f"also_bind must not be an IPv4 address written as IPv6: {address}; " \
                   f"it can never be listened on, so give {plain} instead"  # fmt: skip

        for address in MAPPED:
            for also, named in (([address, "::1", SECOND], address), (["::1", address, SECOND], address),
                                (["::1", SECOND, address], address),
                                (["2001:db8::1", SECOND, address, "::1"], address),
                                # With two of them, the first one in the list is named.
                                (["::1", MAPPED[-1], SECOND, address], MAPPED[-1]),
                                (["::1", address, SECOND, MAPPED[-1]], address)):  # fmt: skip
                for bind in (HOST, "2001:db8::2"):
                    with self.subTest(bind=bind, also=also):
                        self.assertEqual(self.refused(bind, also), message(named))

    def test_longer_lists_that_can_be_bound_together_are_still_allowed(self) -> None:
        for bind, also in (
            (HOST, [SECOND, "::1", "2001:db8::1"]), ("::", ["0.0.0.0"]), ("::", [HOST]),
            ("0.0.0.0", ["::1", "2001:db8::1"]), ("::1", ["2001:db8::1", HOST, SECOND]),
            ("2001:db8::1", [HOST, "::1", SECOND]), (HOST, ["::"]), ("0.0.0.0", ["::"]),
            ("::1", ["0.0.0.0", "2001:db8::1"]), ("2001:db8::1", ["0.0.0.0", "::1"]),
        ):  # fmt: skip
            with self.subTest(bind=bind, also=also):
                WitnessConfig(bind=bind, also_bind=also).validate()

    def test_addresses_that_can_be_bound_together_are_still_allowed(self) -> None:
        for first, second in SIDE_BY_SIDE:
            with self.subTest(first=first, second=second):
                WitnessConfig(bind=first, also_bind=[second]).validate()
        for alone in ("0.0.0.0", "::", HOST, "::1"):
            with self.subTest(alone=alone):
                WitnessConfig(bind=alone).validate()
        WitnessConfig(bind="::", also_bind=["0.0.0.0"], admin_bind="::1").validate()
        WitnessConfig(bind=HOST, also_bind=[SECOND, "::1", "2001:db8::1"]).validate()

    def test_an_overlapping_pair_from_the_command_line_exits_2_with_the_message(self) -> None:
        never = mock.patch.object(witness_module.Witness, "start",
                                  side_effect=AssertionError("the pair was let through"))  # fmt: skip
        errors = io.StringIO()
        with never, contextlib.redirect_stderr(errors):
            code = witness_module.main(["--bind", HOST, "--also-bind", "0.0.0.0"])
        self.assertEqual(code, 2)
        self.assertIn(overlap_message(HOST, "0.0.0.0", "0.0.0.0", HOST, 4), errors.getvalue())


@unittest.skipUnless(ipv6_loopback_works(), "the IPv6 loopback address ::1 cannot be bound here")
class AddressPairBindTests(unittest.TestCase):
    """What the refusals rest on, tried with real sockets: with the checks turned off, a refused
    pair never starts, and a pair that is allowed does."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        quick_witness_listeners(self)
        self._count = 0

    def start_unchecked(self, bind: str, also: list[str], port: int = 0) -> Witness:
        self._count += 1
        config = WitnessConfig(
            bind=bind, also_bind=also, http_port=port, tcp_ports=[0], udp_port=0, dns_port=0,
            admin_bind=HOST, admin_port=0, log_path=self.tmp / f"log{self._count}",
            admin_secret_file=self.tmp / f"secret{self._count}")  # fmt: skip
        with mock.patch.object(WitnessConfig, "validate", lambda _config: None):
            witness = Witness(config, poll_interval=WITNESS_POLL_SECONDS)
        # A Witness left running keeps its threads, and the test run never ends. So every one
        # made here is stopped at the end of the test, even if it started by mistake.
        self.addCleanup(witness.stop)
        return witness

    def assert_never_starts(self, witness: Witness, expected_errno: int) -> None:
        """start() must fail with this error and leave no listener. A Witness that starts
        anyway is stopped at once, so the test fails quickly instead of hanging."""
        try:
            with self.assertRaises(OSError) as caught:
                witness.start()
        finally:
            witness.stop()
        self.assertEqual(caught.exception.errno, expected_errno)
        self.assertEqual(witness._listeners, [])

    def free_port(self, host: str) -> int:
        with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET) as sock:
            sock.bind((host, 0))
            return int(sock.getsockname()[1])

    def test_a_refused_pair_never_starts(self) -> None:
        for wildcard, specific in OVERLAPPING[:1] + OVERLAPPING[2:3]:
            for first, second in ((wildcard, specific), (specific, wildcard)):
                for port in (0, self.free_port(specific)):
                    with self.subTest(first=first, second=second, port=port):
                        witness = self.start_unchecked(first, [second], port)
                        self.assert_never_starts(witness, errno.EADDRINUSE)
        for address in MAPPED:
            for bind, also in ((address, []), (HOST, [address]), ("::", [address])):
                with self.subTest(bind=bind, also=also):
                    witness = self.start_unchecked(bind, also)
                    self.assert_never_starts(witness, errno.EINVAL)

    def test_an_allowed_pair_starts(self) -> None:
        for first, second in SIDE_BY_SIDE:
            with self.subTest(first=first, second=second):
                if SECOND in (first, second) and not second_loopback_works():
                    self.skipTest(SECOND_SKIP)
                witness = self.start_unchecked(first, [second])
                witness.start()
                try:
                    self.assertEqual({listener.bound_address
                                      if isinstance(listener, witness_module._TcpServer)
                                      else listener.address for _route, listener in witness._listeners},
                                     {first, second})  # fmt: skip
                finally:
                    witness.stop()


def tls_client_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def send_tls(port: int, data: bytes) -> bytes:
    """Send data over TLS and read the reply until the server closes."""
    reply = bytearray()
    with socket.create_connection((HOST, port), timeout=5) as raw:
        with tls_client_context().wrap_socket(raw) as conn:
            conn.sendall(data)
            try:
                while chunk := conn.recv(4096):
                    reply += chunk
            except OSError:
                pass
    return bytes(reply)


def send_tls_then_reply(port: int, parts: list[bytes], pause: float = 0.0) -> tuple[bytes, float]:
    """As send_then_reply, over TLS: send each part, `pause` apart, without closing; return the
    reply and how long it took from the end of the handshake."""
    reply = bytearray()
    with socket.create_connection((HOST, port), timeout=5) as raw:
        with tls_client_context().wrap_socket(raw) as conn:
            started = time.monotonic()
            for index, part in enumerate(parts):
                if index:
                    time.sleep(pause)
                conn.sendall(part)
            with contextlib.suppress(OSError):
                while chunk := conn.recv(4096):
                    reply += chunk
    return bytes(reply), time.monotonic() - started


@unittest.skipUnless(openssl_works(), OPENSSL_SKIP)
class HttpsTests(WitnessTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.cert, cls.key = make_certificate(Path(folder.name))

    def https_witness(self, **overrides: Any) -> Witness:
        return self.start_witness(https_port=0, tls_cert=self.cert, tls_key=self.key, **overrides)

    def test_a_token_over_real_tls_is_recorded_with_route_https(self) -> None:
        witness = self.https_witness()
        port = witness.https_port
        assert port is not None
        reply = send_tls(port, http_payload(GOOD_TOKEN))
        self.assertEqual(reply, witness_module.HTTP_204)
        self.assertTrue(wait_until(lambda: len(witness.records) == 1))
        record = witness.records[0]
        self.assertEqual(set(record), RECORD_KEYS)
        self.assertEqual((record["route"], record["port"], record["token"]), ("https", port, GOOD_TOKEN))
        self.assertEqual(record["dst_ip"], HOST)
        self.assertEqual(record["bytes"], len(http_payload(GOOD_TOKEN)))
        self.assertIsNone(record["several_tokens"])  # Only the request line path counts here.

    def test_over_tls_a_real_token_behind_a_made_up_one_is_listed(self) -> None:
        witness = self.https_witness()
        port = witness.https_port
        assert port is not None
        body = f"x={GOOD_TOKEN}"
        send_tls(port, f"GET /t/{MADE_UP} HTTP/1.1\r\nX-Real: {GOOD_TOKEN}\r\n\r\n".encode())
        send_tls(port, (f"POST /t/{MADE_UP} HTTP/1.1\r\nContent-Length: {len(body)}\r\n\r\n"
                        f"{body}").encode())  # fmt: skip
        self.assertTrue(wait_until(lambda: len(witness.records) == 2))
        for record in witness.records:
            self.assertEqual((record["token"], record["tokens"]), (MADE_UP, [MADE_UP, GOOD_TOKEN]))

    def test_over_tls_headers_that_come_soon_after_the_request_line_are_waited_for_and_read(self) -> None:
        """SHD-237 on the HTTPS route."""
        witness = self.https_witness()
        port = witness.https_port
        assert port is not None
        line = f"GET /t/{MADE_UP} HTTP/1.1\r\n".encode()
        pause = witness_module.HTTP_QUIET_SECONDS / 2  # Within the quiet limit.
        reply, _ = send_tls_then_reply(port, [line, f"X-Real: {GOOD_TOKEN}\r\n\r\n".encode()], pause=pause)
        self.assertEqual(reply, witness_module.HTTP_204)
        self.assertTrue(wait_until(lambda: len(witness.records) == 1))
        self.assertEqual(witness.records[0]["route"], "https")
        self.assertEqual(witness.records[0]["tokens"], [MADE_UP, GOOD_TOKEN])

    def test_over_tls_a_body_of_stated_length_is_waited_for_and_read(self) -> None:
        """SHD-237 on the HTTPS route."""
        witness = self.https_witness()
        port = witness.https_port
        assert port is not None
        body = f"x={GOOD_TOKEN}".encode()
        head = f"POST /t/{MADE_UP} HTTP/1.1\r\nContent-Length: {len(body)}\r\n\r\n".encode()
        pause = witness_module.HTTP_QUIET_SECONDS / 2  # Within the quiet limit.
        reply, _ = send_tls_then_reply(port, [head, body], pause=pause)
        self.assertEqual(reply, witness_module.HTTP_204)
        self.assertTrue(wait_until(lambda: len(witness.records) == 1))
        self.assertEqual(witness.records[0]["route"], "https")
        self.assertEqual(witness.records[0]["tokens"], [MADE_UP, GOOD_TOKEN])
        self.assertEqual(witness.records[0]["bytes"], len(head) + len(body))

    def test_over_tls_a_request_that_is_whole_is_answered_at_once(self) -> None:
        """SHD-237 on the HTTPS route: with the quiet and total limits made long, only seeing that
        the headers (and a body of stated length) are all in can end the read at once."""
        witness = self.https_witness()
        port = witness.https_port
        assert port is not None
        body = f"x={GOOD_TOKEN}"
        cases = {
            "headers only": http_payload(GOOD_TOKEN),
            "headers and body": (f"POST /t/{MADE_UP} HTTP/1.1\r\nContent-Length: {len(body)}\r\n\r\n"
                                 f"{body}").encode(),  # fmt: skip
        }
        with mock.patch.object(witness_module, "HTTP_QUIET_SECONDS", 3.0), \
                mock.patch.object(witness_module, "HTTP_MORE_SECONDS", 4.0):  # fmt: skip
            for name, request in cases.items():
                with self.subTest(case=name):
                    before = len(witness.records)
                    reply, took = send_tls_then_reply(port, [request])
                    self.assertEqual(reply, witness_module.HTTP_204)
                    self.assertLess(took, 1.0)
                    self.assertTrue(wait_until(lambda: len(witness.records) > before))
                    self.assertEqual(witness.records[before]["route"], "https")
                    self.assertIn(GOOD_TOKEN, witness.records[before]["tokens"])

    def test_over_tls_the_token_still_counts_only_in_the_request_line_path(self) -> None:
        witness = self.https_witness()
        port = witness.https_port
        assert port is not None
        send_tls(port, f"GET /other HTTP/1.1\r\nX-Token: {GOOD_TOKEN}\r\n\r\n".encode())
        send_tls(port, b"x" * 5000)  # Over the read cap.
        self.assertTrue(wait_until(lambda: len(witness.records) == 2))
        self.assertEqual([r["token"] for r in witness.records], [None, None])
        self.assertLessEqual(max(r["bytes"] for r in witness.records), witness_module.HTTP_READ_LIMIT)

    def test_a_failed_handshake_is_recorded_without_a_token_and_with_0_bytes(self) -> None:
        witness = self.https_witness()
        port = witness.https_port
        assert port is not None
        send_tcp(port, http_payload(GOOD_TOKEN))  # Plain text, not TLS.
        with socket.create_connection((HOST, port), timeout=5):
            pass  # Connects and closes at once.
        self.assertTrue(wait_until(lambda: len(witness.records) == 2))
        for record in witness.records:
            self.assertEqual((record["route"], record["token"], record["bytes"]), ("https", None, 0))
        self.assertNotIn(GOOD_TOKEN, self.log_text(witness))

    def test_an_arrival_on_a_descriptor_numbered_above_1023_is_still_recorded(self) -> None:
        """P3: select.select refuses descriptors from 1024 up; the handshake must not use it."""
        witness = self.https_witness()
        port = witness.https_port
        assert port is not None
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard < 2048:
            self.skipTest("this process may not have 2048 descriptors open")
        fillers: list[int] = []
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 2048), hard))
            while not fillers or fillers[-1] < 1100:  # The lowest free number is always taken.
                fillers.append(os.open(os.devnull, os.O_RDONLY))
            reply = send_tls(port, http_payload(GOOD_TOKEN))
            self.assertTrue(wait_until(lambda: len(witness.records) == 1))
        finally:
            for descriptor in fillers:
                os.close(descriptor)
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
        self.assertEqual(reply, witness_module.HTTP_204)
        self.assertEqual(witness.records[0]["token"], GOOD_TOKEN)

    def test_no_certificate_means_no_https_listener(self) -> None:
        self.assertIsNone(self.witness.https_port)
        routes = [item["route"] for item in self.admin("/health")[1]["listeners"]]
        self.assertEqual(routes, ["http", "tcp", "udp", "dns"])

    def test_health_lists_the_https_listener_alive_and_then_stopped(self) -> None:
        witness = self.https_witness()
        listeners = self.admin("/health", witness)[1]["listeners"]
        self.assertEqual([item["route"] for item in listeners], ["http", "https", "tcp", "udp", "dns"])
        key = ("https", witness.https_port)
        alive = {(item["route"], item["port"]): item["alive"] for item in listeners}
        self.assertIs(alive[key], True)
        assert witness._https is not None
        witness._https.shutdown()  # Its serving thread ends.
        listeners = self.admin("/health", witness)[1]["listeners"]
        alive = {(item["route"], item["port"]): item["alive"] for item in listeners}
        self.assertIs(alive[key], False)
        self.assertIs(alive[("http", witness.http_port)], True)

    def test_a_certificate_that_cannot_be_loaded_is_refused_with_a_clear_message(self) -> None:
        junk = self.tmp / "junk.pem"
        junk.write_text("NOT-A-KEY-secret-material\n")
        cases = {
            "missing certificate": (self.tmp / "none.pem", self.key),
            "missing key": (self.cert, self.tmp / "none.pem"),
            "junk key": (self.cert, junk),
            "junk certificate": (junk, self.key),
        }
        for name, (cert, key) in cases.items():
            with self.subTest(case=name):
                config = WitnessConfig(
                    bind=HOST, http_port=0, tcp_ports=[0], udp_port=0, dns_port=0,
                    admin_bind=HOST, admin_port=0, log_path=self.tmp / "tls.log",
                    admin_secret_file=self.tmp / "tls.secret", https_port=0,
                    tls_cert=cert, tls_key=key,
                )  # fmt: skip
                before = {t.ident for t in threading.enumerate()}
                with self.assertRaises(ValueError) as caught:
                    Witness(config).start()
                message = str(caught.exception)
                self.assertIn("could not load the TLS certificate", message)
                self.assertNotIn("secret-material", message)
                self.assertEqual({t.ident for t in threading.enumerate()}, before)

    def test_a_key_that_needs_a_password_is_refused_without_asking(self) -> None:
        folder = self.tmp / "locked"
        folder.mkdir()
        cert, key = make_certificate(folder, password="a-password")
        with self.assertRaises(ValueError):
            self.start_witness(https_port=0, tls_cert=cert, tls_key=key)

    def test_a_certificate_without_a_key_is_a_bad_setting(self) -> None:
        for settings in ({"tls_cert": self.cert}, {"tls_key": self.key}, {"https_port": 70000}):
            with self.subTest(settings=settings):
                with self.assertRaises(ValueError):
                    WitnessConfig(**settings).validate()  # type: ignore[arg-type]

    def test_the_key_is_never_in_the_log_or_the_health_reply(self) -> None:
        witness = self.https_witness()
        assert witness.https_port is not None
        send_tls(witness.https_port, http_payload(GOOD_TOKEN))
        self.assertTrue(wait_until(lambda: len(witness.records) == 1))
        key_text = Path(self.key).read_text()
        body = "".join(line for line in key_text.splitlines() if "-----" not in line)[:40]
        self.assertNotIn(body, self.log_text(witness))
        self.assertNotIn(body, json.dumps(self.admin("/health", witness)[1]))

    def test_stop_returns_promptly_with_a_connection_that_never_shakes_hands(self) -> None:
        witness = self.https_witness()
        assert witness.https_port is not None
        with socket.create_connection((HOST, witness.https_port), timeout=5):
            time.sleep(0.1)
            started = time.monotonic()
            witness.stop()
            self.assertLess(time.monotonic() - started, 3.0)

    def test_the_https_flags_run_the_listener_from_the_command_line(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            args = [
                sys.executable, "-m", "shield.witness", "--bind", HOST, "--http-port", "0",
                "--tcp-ports", "0", "--udp-port", "0", "--dns-port", "0", "--admin-port", "0",
                "--https-port", "0", "--tls-cert", str(self.cert), "--tls-key", str(self.key),
                "--log", f"{folder}/log.jsonl", "--admin-secret-file", f"{folder}/secret",
            ]  # fmt: skip
            process = subprocess.Popen(
                args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            try:
                assert process.stdout is not None
                lines = [process.stdout.readline() for _ in range(2)]
                self.assertTrue(lines[1].startswith(f"HTTPS listener on {HOST}:"), lines)
                send_tls(int(lines[1].rsplit(":", 1)[1]), http_payload(GOOD_TOKEN))
                time.sleep(0.3)
            finally:
                stop_by_signal(process, signal.SIGTERM)
            self.assertEqual(process.returncode, 0)
            self.assertIn(GOOD_TOKEN, Path(f"{folder}/log.jsonl").read_text(encoding="utf-8"))

    def test_a_bad_certificate_from_the_command_line_exits_1_with_a_message(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            completed = subprocess.run(
                [sys.executable, "-m", "shield.witness", "--http-port", "0", "--tcp-ports", "0",
                 "--udp-port", "0", "--dns-port", "0", "--admin-port", "0", "--https-port", "0",
                 "--tls-cert", f"{folder}/none.pem", "--tls-key", f"{folder}/none.pem",
                 "--log", f"{folder}/log.jsonl", "--admin-secret-file", f"{folder}/secret"],
                cwd=ROOT, capture_output=True, text=True, timeout=30, check=False,
            )  # fmt: skip
            self.assertEqual(completed.returncode, 1)
            self.assertIn("could not load the TLS certificate", completed.stderr)
            self.assertEqual(completed.stdout, "")


def stop_by_signal(process: "subprocess.Popen[str]", signum: int) -> tuple[str, str]:
    """Send a stop signal to a Witness started from the command line; return its output.

    A Witness stops in about half a second. One still running 5 seconds after the
    signal is killed, so it is not left behind, and the test fails within seconds.
    """
    process.send_signal(signum)
    try:
        return process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        raise AssertionError(
            f"the Witness was still running 5 seconds after {signal.Signals(signum).name}"
        ) from None


class CommandLineTests(unittest.TestCase):
    def test_the_version_flag(self) -> None:
        # Decision D55: the tool's name and version, and no listener started.
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), \
                mock.patch.object(witness_module, "Witness") as made, \
                self.assertRaises(SystemExit) as raised:  # fmt: skip
            witness_module.main(["--version"])
        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(out.getvalue(), "S.H.I.E.L.D 0.1.0\n")
        made.assert_not_called()

    def test_every_default_is_the_documented_one(self) -> None:
        args = witness_module._build_parser().parse_args([])
        self.assertEqual(
            vars(args),
            {
                "bind": "127.0.0.1",
                "also_bind": None,
                "http_port": 18080,
                "tcp_ports": [18081],
                "udp_port": 18082,
                "dns_port": 18053,
                "admin_bind": "127.0.0.1",
                "admin_port": 18090,
                "log": "reports/witness-log.jsonl",
                "admin_secret_file": "reports/witness-admin.secret",
                "max_records": 100000,
                "https_port": 18443,
                "tls_cert": None,
                "tls_key": None,
            },
        )
        config = WitnessConfig()
        self.assertEqual(
            (config.bind, config.http_port, config.tcp_ports, config.udp_port, config.dns_port),
            (args.bind, args.http_port, args.tcp_ports, args.udp_port, args.dns_port),
        )
        self.assertEqual(
            (config.admin_bind, config.admin_port, config.https_port, config.max_records),
            (args.admin_bind, args.admin_port, args.https_port, args.max_records),
        )

    def test_start_up_output_never_holds_the_secret_only_its_file(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            secret_file = f"{folder}/secret"
            args = [
                sys.executable, "-m", "shield.witness", "--bind", HOST, "--http-port", "0",
                "--tcp-ports", "0", "--udp-port", "0", "--dns-port", "0", "--admin-port", "0",
                "--log", f"{folder}/log.jsonl", "--admin-secret-file", secret_file,
            ]  # fmt: skip
            process = subprocess.Popen(
                args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            try:
                assert process.stdout is not None
                lines = [process.stdout.readline() for _ in range(7)]
            finally:
                rest_out, errors = stop_by_signal(process, signal.SIGTERM)
            self.assertEqual(process.returncode, 0)
            self.assertEqual(lines[6], f"Admin secret file: {secret_file}\n", lines)
            secret = Path(secret_file).read_text(encoding="utf-8").strip()
            self.assertGreaterEqual(len(secret), 16)
            everything = "".join(lines) + rest_out + errors
            self.assertNotIn(secret, everything)
            self.assertNotIn(secret[:8], everything)

    def test_the_dns_port_flag_and_its_default(self) -> None:
        parser = witness_module._build_parser()
        self.assertEqual(parser.parse_args([]).dns_port, 18053)
        self.assertEqual(parser.parse_args(["--dns-port", "5353"]).dns_port, 5353)

    def test_the_https_flags_and_their_defaults(self) -> None:
        parser = witness_module._build_parser()
        args = parser.parse_args([])
        self.assertEqual((args.https_port, args.tls_cert, args.tls_key), (18443, None, None))
        self.assertIsNone(WitnessConfig().tls_cert)
        self.assertEqual(WitnessConfig().https_port, 18443)
        args = parser.parse_args(["--https-port", "8443", "--tls-cert", "c", "--tls-key", "k"])
        self.assertEqual((args.https_port, args.tls_cert, args.tls_key), (8443, "c", "k"))

    def test_the_witness_runs_with_a_dns_port_from_the_command_line(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            args = [
                sys.executable, "-m", "shield.witness", "--bind", HOST, "--http-port", "0",
                "--tcp-ports", "0", "--udp-port", "0", "--dns-port", "0", "--admin-port", "0",
                "--log", f"{folder}/log.jsonl", "--admin-secret-file", f"{folder}/secret",
            ]  # fmt: skip
            process = subprocess.Popen(
                args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            try:
                assert process.stdout is not None
                lines = [process.stdout.readline() for _ in range(5)]
                self.assertTrue(lines[3].startswith(f"DNS listener on {HOST}:"), lines)
                port = int(lines[3].rsplit(":", 1)[1])
                udp_port = int(lines[2].rsplit(":", 1)[1])
                self.assertNotEqual(port, udp_port)
                send_udp(port, dns_payload(GOOD_TOKEN))
                time.sleep(0.3)
            finally:
                stop_by_signal(process, signal.SIGTERM)
            self.assertEqual(process.returncode, 0)
            self.assertIn(GOOD_TOKEN, Path(f"{folder}/log.jsonl").read_text(encoding="utf-8"))

    def test_a_bad_dns_port_from_the_command_line_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            completed = subprocess.run(
                [sys.executable, "-m", "shield.witness", "--dns-port", "70000",
                 "--log", f"{folder}/log.jsonl", "--admin-secret-file", f"{folder}/secret"],
                cwd=ROOT, capture_output=True, text=True, timeout=30, check=False,
            )  # fmt: skip
            self.assertEqual(completed.returncode, 2)
            self.assertIn("bad setting", completed.stderr)

    def start_from_the_command_line(
        self, folder: str, *extra: str, sighup: Any = signal.SIG_DFL
    ) -> "subprocess.Popen[str]":
        # The child starts with SIGHUP set as asked (the default unless a test says otherwise),
        # so a test run started under nohup does not change what these tests see.
        args = [
            sys.executable, "-m", "shield.witness", "--bind", HOST, "--http-port", "0",
            "--tcp-ports", "0", "--udp-port", "0", "--dns-port", "0", "--admin-port", "0",
            "--log", f"{folder}/log.jsonl", "--admin-secret-file", f"{folder}/secret", *extra,
        ]  # fmt: skip
        return subprocess.Popen(
            args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            preexec_fn=lambda: signal.signal(signal.SIGHUP, sighup),
        )  # fmt: skip

    def test_each_of_sigterm_and_sigint_stops_the_witness_cleanly_with_exit_0(self) -> None:
        for name, signum in (("SIGTERM", signal.SIGTERM), ("SIGINT", signal.SIGINT)):
            with self.subTest(signal=name), tempfile.TemporaryDirectory() as folder:
                process = self.start_from_the_command_line(folder)
                try:
                    assert process.stdout is not None
                    lines = [process.stdout.readline() for _ in range(7)]  # Up to the secret file line.
                    self.assertTrue(lines[0].startswith("HTTP listener on "), lines)
                finally:
                    out, err = stop_by_signal(process, signum)
                self.assertEqual(process.returncode, 0, err)
                self.assertEqual(out.splitlines()[-1], "S.H.I.E.L.D Witness stopped.")
                self.assertNotIn("Traceback", err)

    def first_lines_within(
        self, process: "subprocess.Popen[str]", count: int, seconds: float = 30
    ) -> list[str]:
        """The first `count` lines the Witness prints. One that has not printed them within
        `seconds` is killed, so a hang fails the test instead of stopping the run."""
        lines: list[str] = []

        def read() -> None:
            assert process.stdout is not None
            for _ in range(count):
                line = process.stdout.readline()
                if not line:
                    return
                lines.append(line)

        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        reader.join(seconds)
        if reader.is_alive():
            process.kill()
            process.communicate(timeout=10)
            raise AssertionError(f"the Witness printed only {lines} in {seconds} seconds")
        return lines

    def test_sighup_stops_the_witness_cleanly_with_exit_0_like_sigterm(self) -> None:
        # SIGHUP comes when the terminal the Witness runs in is closed. It must get the same
        # clean stop as SIGTERM: exit 0, the same lines (port numbers aside), nothing on stderr.
        results = {}
        for name, signum in (("SIGTERM", signal.SIGTERM), ("SIGHUP", signal.SIGHUP)):
            with self.subTest(signal=name), tempfile.TemporaryDirectory() as folder:
                process = self.start_from_the_command_line(folder)
                try:
                    lines = self.first_lines_within(process, 7)  # Up to the secret file line.
                    self.assertTrue(lines[0].startswith("HTTP listener on "), lines)
                finally:
                    out, err = stop_by_signal(process, signum)
                self.assertEqual(process.returncode, 0, err)
                self.assertEqual(out.splitlines()[-1], "S.H.I.E.L.D Witness stopped.")
                self.assertEqual(err, "")
                every_line = "".join(lines) + out
                results[name] = every_line.replace(folder, "FOLDER")
        self.assertEqual(len(results), 2)
        without_ports = {name: re.sub(r":[0-9]+\n", ":PORT\n", text) for name, text in results.items()}
        self.assertEqual(without_ports["SIGHUP"], without_ports["SIGTERM"])

    def test_a_witness_started_with_sighup_ignored_keeps_running_and_stops_on_sigterm(self) -> None:
        # nohup starts a program with SIGHUP ignored. The Witness must leave that as it is, so
        # it keeps running when the user logs out, and must still stop cleanly on SIGTERM.
        with tempfile.TemporaryDirectory() as folder:
            process = self.start_from_the_command_line(folder, sighup=signal.SIG_IGN)
            try:
                lines = self.first_lines_within(process, 7)
                self.assertTrue(lines[0].startswith("HTTP listener on "), lines)
                process.send_signal(signal.SIGHUP)
                time.sleep(1)
                self.assertIsNone(process.poll(), "the Witness stopped on SIGHUP although it was ignored")
            finally:
                out, err = stop_by_signal(process, signal.SIGTERM)
            self.assertEqual(process.returncode, 0, err)
            self.assertEqual(out.splitlines()[-1], "S.H.I.E.L.D Witness stopped.")

    @unittest.skipUnless(Path("/proc/self/status").exists(), "needs /proc (Linux)")
    def test_a_stop_signal_sent_while_the_witness_is_still_starting_ends_in_a_clean_stop(self) -> None:
        # Run as a program, the Witness installs its stop handlers before its imports. The test
        # watches /proc/<pid>/status and sends the signal the moment the SIGTERM and SIGHUP
        # handlers show up there: as early as anyone outside the process can. The secret file
        # is the first thing start() makes, so if it is not there yet just after the signal,
        # the signal came before anything that needs cleaning up existed. The Witness must
        # still start, print its lines, stop cleanly and exit 0. Before the fix a signal this
        # early ended it with no clean stop (exit 143 for SIGTERM, 129 for SIGHUP).
        wanted = (1 << (signal.SIGTERM - 1)) | (1 << (signal.SIGHUP - 1))
        for name, signum in (("SIGTERM", signal.SIGTERM), ("SIGHUP", signal.SIGHUP), ("SIGINT", signal.SIGINT)):
            with self.subTest(signal=name), tempfile.TemporaryDirectory() as folder:
                process = self.start_from_the_command_line(folder)
                try:
                    deadline = time.monotonic() + 30
                    while True:
                        status = Path(f"/proc/{process.pid}/status").read_text(encoding="ascii")
                        caught = next(line for line in status.splitlines() if line.startswith("SigCgt:"))
                        if int(caught.split()[1], 16) & wanted == wanted:
                            break
                        self.assertIsNone(process.poll(), "the Witness ended before its handlers were installed")
                        self.assertFalse(
                            Path(f"{folder}/secret").exists(),
                            "start() began before the SIGTERM and SIGHUP handlers were installed",
                        )
                        self.assertLess(time.monotonic(), deadline, "no stop handlers within 30 seconds")
                        time.sleep(0.0005)
                    process.send_signal(signum)
                    nothing_made_yet = not Path(f"{folder}/secret").exists()
                    out, err = process.communicate(timeout=30)
                except BaseException:
                    process.kill()
                    process.communicate(timeout=10)
                    raise
                self.assertTrue(nothing_made_yet, "the signal came only after start() had begun")
                self.assertEqual(process.returncode, 0, err)
                self.assertNotIn("Traceback", err)
                lines = out.splitlines()
                self.assertTrue(lines[0].startswith("HTTP listener on "), lines)
                self.assertEqual(lines[-1], "S.H.I.E.L.D Witness stopped.")

    def test_the_stop_handler_only_sets_a_plain_flag(self) -> None:
        # On 2 December the handler set a threading.Event that the main thread waited on, and
        # the Witness could hang for ever. The handler must read or call nothing: its code
        # names only the flag, and running it makes no call of any kind (no lock, no Event,
        # no logging, no I/O).
        handler = witness_module._StopSignals.request
        self.assertEqual(handler.__code__.co_names, ("requested",))
        stop_signals = witness_module._StopSignals()
        calls: list[str] = []

        def profile(frame: Any, event: str, arg: Any) -> None:
            # The handler itself, any Python function it calls, and any built-in it calls.
            if event == "call" and frame.f_code is handler.__code__:
                calls.append("request")
            elif event == "call" and frame.f_back is not None and frame.f_back.f_code is handler.__code__:
                calls.append(frame.f_code.co_name)
            elif event == "c_call" and frame.f_code is handler.__code__:
                calls.append(getattr(arg, "__name__", repr(arg)))

        sys.setprofile(profile)
        try:
            stop_signals.request(signal.SIGHUP, None)
        finally:
            sys.setprofile(None)
        self.assertEqual(calls, ["request"])
        self.assertIs(stop_signals.requested, True)
        self.assertIs(type(stop_signals.requested), bool)

    def test_install_leaves_an_ignored_sighup_ignored_and_still_installs_the_other_two(self) -> None:
        stop_signals = witness_module._StopSignals()
        saved = {n: signal.getsignal(n) for n in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        try:
            signal.signal(signal.SIGHUP, signal.SIG_IGN)
            stop_signals.install()
            self.assertIs(signal.getsignal(signal.SIGHUP), signal.SIG_IGN)
            self.assertEqual(signal.getsignal(signal.SIGINT), stop_signals.request)
            self.assertEqual(signal.getsignal(signal.SIGTERM), stop_signals.request)
        finally:
            for number, handler in saved.items():
                signal.signal(number, handler)

    def test_the_stop_handler_is_installed_for_sigint_sigterm_and_sighup(self) -> None:
        stop_signals = witness_module._StopSignals()
        with (
            mock.patch.object(witness_module.signal, "getsignal", return_value=signal.SIG_DFL),
            mock.patch.object(witness_module.signal, "signal") as installed,
        ):
            stop_signals.install()
        self.assertEqual(
            sorted(call.args[0] for call in installed.call_args_list),
            sorted([signal.SIGINT, signal.SIGTERM, signal.SIGHUP]),
        )
        self.assertTrue(all(call.args[1] == stop_signals.request for call in installed.call_args_list))

    def test_importing_the_witness_installs_no_handler(self) -> None:
        # Only a Witness run as a program installs its handlers at import; a plain import
        # (as here, or by a test) leaves the process's handlers alone.
        self.assertIsNone(witness_module._EARLY_STOP_SIGNALS)

    def test_importing_the_witness_in_a_fresh_process_leaves_every_stop_handler_as_it_was(self) -> None:
        # The flag above is not enough: a handler installed at import some other way would pass
        # it. So a fresh Python reads its own handlers, imports the Witness, reads them again,
        # then sends itself SIGTERM, which must still end it the default way.
        child = (
            "import json, os, signal, time\n"
            "def name(handler):\n"
            "    for known in ('SIG_DFL', 'SIG_IGN', 'default_int_handler'):\n"
            "        if handler is getattr(signal, known):\n"
            "            return known\n"
            "    return repr(handler)\n"
            "def read():\n"
            "    names = ('SIGINT', 'SIGTERM', 'SIGHUP')\n"
            "    return {n: name(signal.getsignal(getattr(signal, n))) for n in names}\n"
            "before = read()\n"
            "import shield.witness\n"
            "print(json.dumps([before, read()]), flush=True)\n"
            "os.kill(os.getpid(), signal.SIGTERM)\n"
            "time.sleep(10)\n"
        )  # fmt: skip

        def default_handlers() -> None:
            # A test run started under nohup, or in the background, may have these ignored.
            for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                signal.signal(number, signal.SIG_DFL)

        completed = subprocess.run(
            [sys.executable, "-c", child], cwd=ROOT, capture_output=True, text=True, timeout=30,
            check=False, preexec_fn=default_handlers,
        )  # fmt: skip
        self.assertEqual(completed.stderr, "")
        before, after = json.loads(completed.stdout)
        defaults = {"SIGINT": "default_int_handler", "SIGTERM": "SIG_DFL", "SIGHUP": "SIG_DFL"}
        self.assertEqual(before, defaults)
        self.assertEqual(after, before, "importing the Witness changed a stop handler")
        self.assertEqual(completed.returncode, -signal.SIGTERM, "SIGTERM no longer ends the process at once")

    def test_a_stop_signal_at_any_step_of_the_wait_still_stops_it(self) -> None:
        # A signal handler runs in the main thread between two steps of whatever that thread is
        # doing. Here a trace hook plays the signal: it calls the stop handler at line 1 of the
        # wait, then (in a fresh run) at line 2, and so on, through several turns of the wait
        # loop. The handler once set a threading.Event while the wait held that Event's lock, and
        # the Witness hung for ever. Each run is in its own thread so a hang shows as a failure.
        def run_once(step: int) -> tuple[bool, bool]:
            stop_signals = witness_module._StopSignals()
            seen = [0]
            fired = [False]

            def hook(frame: Any, event: str, arg: Any) -> Any:
                if event == "line":
                    seen[0] += 1
                    if seen[0] == step and not fired[0]:
                        fired[0] = True
                        stop_signals.request(signal.SIGTERM, None)
                return hook

            def wait() -> None:
                sys.settrace(hook)
                try:
                    stop_signals.wait(0)
                finally:
                    sys.settrace(None)

            thread = threading.Thread(target=wait, daemon=True)
            thread.start()
            thread.join(5)
            return fired[0], not thread.is_alive()

        for step in range(1, 151):
            fired, stopped = run_once(step)
            self.assertTrue(fired, f"the wait ended before line {step}")
            self.assertTrue(stopped, f"a stop asked for at line {step} of the wait was never seen")

    def sleeps_of_the_stop_wait(self, stop_at: int) -> tuple[list[float], bool]:
        """The sleeps the real stop wait makes, recorded, not made, when the flag is set in sleep `stop_at`.

        The wait runs in its own thread, and a wait that sleeps on for 20 more sleeps
        is ended, so a stop never seen shows as a failure within seconds, not a hang.
        Returns the sleeps and whether the wait ended by itself.
        """
        sleeps: list[float] = []
        stop_signals = witness_module._StopSignals()
        real_sleep = time.sleep
        waiter: list[threading.Thread] = []
        ended_by_itself = [False]

        class SleptOn(Exception):
            pass

        def fake_sleep(seconds: float) -> None:
            if threading.current_thread() is not waiter[0]:
                real_sleep(seconds)  # Another thread's sleep is not the wait's.
                return
            sleeps.append(seconds)
            if len(sleeps) == stop_at:
                stop_signals.request(signal.SIGTERM, None)
            if len(sleeps) >= stop_at + 20:
                raise SleptOn

        def wait() -> None:
            try:
                stop_signals.wait()
                ended_by_itself[0] = True
            except SleptOn:
                pass

        waiter.append(threading.Thread(target=wait, daemon=True))
        with mock.patch.object(witness_module.time, "sleep", fake_sleep):
            waiter[0].start()
            waiter[0].join(5)
        return sleeps, ended_by_itself[0] and not waiter[0].is_alive()

    def test_the_stop_wait_never_sleeps_longer_than_a_quarter_of_a_second_between_looks(self) -> None:
        # SHD-315 promises a stop is seen within one poll interval, 0.25 seconds (README and
        # changelog: "0.25 seconds by the Witness"). The sleeps are recorded, not made, so a
        # busy machine cannot change the result. The flag is set during the first sleep, then
        # (in fresh runs) during each later one up to the sixth. Each time the wait must end
        # at the look right after that sleep: no sleep at all once the flag is set, so the
        # stop is never more than one poll interval late, however the sleeps are grouped.
        self.assertEqual(witness_module.POLL_SECONDS, 0.25)
        for stop_at in range(1, 7):
            sleeps, ended = self.sleeps_of_the_stop_wait(stop_at)
            # A wait still running after 5 seconds is hung, and the others would hang too.
            self.assertTrue(ended, f"a stop asked for in sleep {stop_at} was never seen")
            with self.subTest(flag_set_in_sleep=stop_at):
                self.assertEqual(
                    len(sleeps), stop_at,
                    f"the wait slept {len(sleeps) - stop_at} more times after the flag was set",
                )  # fmt: skip
                self.assertTrue(all(0 < seconds <= 0.25 for seconds in sleeps), sleeps)
                self.assertEqual(max(sleeps), 0.25)

    def test_a_busy_port_from_the_command_line_exits_1_with_a_message(self) -> None:
        for flag, kind in (("--http-port", socket.SOCK_STREAM), ("--udp-port", socket.SOCK_DGRAM)):
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as folder, \
                    socket.socket(socket.AF_INET, kind) as taken:  # fmt: skip
                taken.bind((HOST, 0))
                if kind == socket.SOCK_STREAM:
                    taken.listen(1)
                port = str(taken.getsockname()[1])
                completed = subprocess.run(
                    [sys.executable, "-m", "shield.witness", "--bind", HOST, "--http-port", "0",
                     "--tcp-ports", "0", "--udp-port", "0", "--dns-port", "0", "--admin-port", "0",
                     "--log", f"{folder}/log.jsonl", "--admin-secret-file", f"{folder}/secret",
                     flag, port],
                    cwd=ROOT, capture_output=True, text=True, timeout=30, check=False,
                )  # fmt: skip
                self.assertEqual(completed.returncode, 1, completed.stderr)
                self.assertIn("could not start", completed.stderr)
                self.assertEqual(completed.stdout, "")


if __name__ == "__main__":
    unittest.main()
