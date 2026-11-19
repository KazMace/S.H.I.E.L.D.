"""Tests for the S.H.I.E.L.D Witness.

Every test binds 127.0.0.1 with port 0 and keeps its files in a temporary
directory. The two-address tests also bind 127.0.0.2. Two tests bind every
address (0.0.0.0) for a moment, to check that a datagram's real destination is
recorded. Tests wait for records by polling with a short deadline. The
system-drop tests hold a listener's thread for a moment and fill its small
receive buffer on loopback, so the system throws datagrams away for real.
"""

import contextlib
import http.client
import json
import os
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
    "token", "run", "check", "side", "bytes", "several_tokens",
}  # fmt: skip
TCP_LISTENER_KEYS = {"route", "port", "address", "alive"}
UDP_LISTENER_KEYS = TCP_LISTENER_KEYS | {"system_drops_counted", "system_dropped"}
SMALL_BUFFER = 2048  # Asked for in the drop tests. The system makes it a few datagrams.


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

    def test_the_dns_listener_sends_nothing_back(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.3)
            sock.sendto(dns_payload(GOOD_TOKEN), (HOST, self.witness.dns_port))
            with self.assertRaises(TimeoutError):
                sock.recvfrom(512)
        self.assertTrue(wait_until(lambda: len(self.witness.records) == 1))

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


class SeveralTokensTests(WitnessTestCase):
    """D40: only the first token is kept, but a record says if there was more than one."""

    def test_one_token_on_a_raw_route_is_not_several(self) -> None:
        for route in ("tcp", "udp", "dns"):
            with self.subTest(route=route):
                record = self.deliver(route, PAYLOADS[route](GOOD_TOKEN))
                self.assertEqual(record["token"], GOOD_TOKEN)
                self.assertIs(record["several_tokens"], False)

    def test_a_second_token_on_a_raw_route_is_noted_and_only_the_first_is_kept(self) -> None:
        for route in ("tcp", "udp", "dns"):
            with self.subTest(route=route):
                # Something on the path puts another token of valid form in front of the real one.
                record = self.deliver(route, f"{OTHER_TOKEN} {GOOD_TOKEN}\n".encode())
                self.assertEqual(record["token"], OTHER_TOKEN)
                self.assertIs(record["several_tokens"], True)
        self.assertNotIn(GOOD_TOKEN, self.log_text())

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
        for route in ("http", "tcp"):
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
                     "alive": True},
                    {"route": "tcp", "port": self.witness.tcp_ports[0], "address": HOST,
                     "alive": True},
                    {"route": "udp", "port": self.witness.udp_port, "address": HOST,
                     "alive": True, **drops},
                    {"route": "dns", "port": self.witness.dns_port, "address": HOST,
                     "alive": True, **drops},
                ],
                "records": 0,
                "dropped": 0,
                "log_errors": 0,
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
                self.assertEqual(body["dropped"], 0)
                self.assertEqual(body["instance"], self.witness.instance)
                self.assertEqual(set(body), {"instance", "records", "last_seq", "dropped"})

    def test_limit_gives_one_page_and_0_gives_the_counters_only(self) -> None:
        records = self.deliver_some(4)
        self.assertEqual(self.admin("/records?after=1&limit=2")[1]["records"], records[1:3])
        body = self.admin("/records?after=0&limit=0")[1]
        self.assertEqual((body["records"], body["last_seq"]), ([], 4))

    def test_dropped_records_take_no_number(self) -> None:
        witness = self.start_witness(max_records=2)
        for index in range(4):
            self.send(witness, "udp", str(index).encode())
        self.assertTrue(wait_until(lambda: witness.dropped == 2))
        body = self.admin("/records?after=0", witness)[1]
        self.assertEqual([r["seq"] for r in body["records"]], [1, 2])
        self.assertEqual((body["last_seq"], body["dropped"]), (2, 2))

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
                bind=HOST, http_port=0, tcp_ports=[0], udp_port=0, dns_port=0, admin_bind=HOST,
                admin_port=0, log_path=self.tmp / "weak.log", admin_secret_file=path,
            )).start()  # fmt: skip

    def test_the_shortest_secret_is_16_characters(self) -> None:
        for length, accepted in ((0, False), (6, False), (8, False), (15, False), (16, True),
                                 (17, True)):  # fmt: skip
            path = self.tmp / f"secret-{length}"
            path.write_text("k" * length + "\n")
            with self.subTest(length=length):
                if accepted:
                    self.assertEqual(witness_module.load_or_create_secret(path), "k" * length)
                else:
                    with self.assertRaisesRegex(ValueError, "at least 16 characters"):
                        witness_module.load_or_create_secret(path)

    def test_a_witness_with_a_15_character_secret_does_not_start(self) -> None:
        path = self.tmp / "secret-15"
        path.write_text("k" * 15 + "\n")
        witness = Witness(WitnessConfig(
            bind=HOST, http_port=0, tcp_ports=[0], udp_port=0, dns_port=0, admin_bind=HOST,
            admin_port=0, log_path=self.tmp / "short.log", admin_secret_file=path,
        ))  # fmt: skip
        self.addCleanup(witness.stop)
        with self.assertRaises(ValueError):
            witness.start()

    def test_secret_is_not_in_the_log(self) -> None:
        self.deliver("udp", b"x")
        self.assertNotIn(self.witness.admin_secret, self.log_text())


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
                with self.assertRaises(OSError):
                    witness.start()
                self.assertEqual({t.ident for t in threading.enumerate()}, before)
                self.assertEqual(witness._listeners, [])
                # The same port on the first address is free again.
                with socket.socket(socket.AF_INET, kind) as again:
                    again.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    again.bind((HOST, busy))

    def test_bad_extra_addresses_are_refused(self) -> None:
        for also in (["localhost"], [HOST], ["127.0.0.2", "127.0.0.2"], ["fe80::1%eth0"],
                     "127.0.0.2", [5]):  # fmt: skip
            with self.subTest(also=also):
                with self.assertRaises(ValueError):
                    WitnessConfig(also_bind=also).validate()  # type: ignore[arg-type]

    def test_the_admin_api_is_unchanged(self) -> None:
        witness = self.two()
        self.assertEqual(set(self.admin("/health", witness)[1]),
                         {"ok", "instance", "listeners", "records", "dropped", "log_errors"})  # fmt: skip

    def test_the_also_bind_flag_from_the_command_line(self) -> None:
        args = witness_module._build_parser().parse_args(
            ["--also-bind", SECOND, "--also-bind", "127.0.0.3"])
        self.assertEqual(args.also_bind, [SECOND, "127.0.0.3"])
        self.assertIsNone(witness_module._build_parser().parse_args([]).also_bind)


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
                process.send_signal(signal.SIGTERM)
                process.communicate(timeout=15)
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


class CommandLineTests(unittest.TestCase):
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
                process.send_signal(signal.SIGTERM)
                rest_out, errors = process.communicate(timeout=15)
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
                process.send_signal(signal.SIGTERM)
                process.communicate(timeout=15)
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


if __name__ == "__main__":
    unittest.main()
