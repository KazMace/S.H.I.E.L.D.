"""Tests for the S.H.I.E.L.D Controller.

The verdict rules are checked against a full table of every combination.
The integration tests run a real Witness on 127.0.0.1 with port 0 and keep
their files in a temporary directory. Fake runners stand in for a sandbox
where a real one cannot show the case. Waits poll with deadlines.
"""

import contextlib
import dataclasses
import http.server
import io
import json
import os
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from datetime import datetime, timedelta
from itertools import product
from pathlib import Path
from typing import Any, Callable
from unittest import mock

from shield import controller as ctl
from shield.controller import (
    LEAK,
    NOT_PROVEN,
    SEALED,
    Controller,
    ControllerConfig,
    Evidence,
    ProbeRun,
    RunOutcome,
    Runner,
    WitnessAdmin,
    WitnessAdminError,
    check_admin_url,
    decide,
    main,
    overall_verdict,
    read_probe_line,
    subprocess_runner,
    witness_trouble,
)
from shield.witness import Witness, WitnessConfig
from tests.quick import (
    WITNESS_POLL_SECONDS,
    quick_probe_pause,
    quick_witness_listeners,
)
from tests.test_witness import (
    SMALL_BUFFER,
    SYSTEM_DROPS_SKIP,
    held_listener,
    system_drops_countable,
)
from tests.tls_files import OPENSSL_SKIP, make_certificate, openssl_works

HOST = "127.0.0.1"
SETTLE = 0.25
ROOT = Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------------------
# The verdict table
# ---------------------------------------------------------------------------

Y, N = True, False
L, NP, S = LEAK, NOT_PROVEN, SEALED
REASONS = {
    "LEAK": ctl.REASON_LEAK,
    "ASK": ctl.REASON_NOT_ASKABLE,
    "C-AB": ctl.REASON_NO_CONTROLS,
    "C-A": ctl.REASON_NO_CONTROL_A,
    "C-B": ctl.REASON_NO_CONTROL_B,
    "UNREC": ctl.REASON_UNRECOGNISED,
    "RUN": ctl.REASON_PROBE_NOT_RUN,
    "DROP": ctl.REASON_TROUBLE,
    "OK": ctl.REASON_SEALED,
}

# Every combination, written out in full.
# Columns: control A arrived, test arrived, control B arrived,
#          something without a valid token arrived on the port during the test,
#          test Probe ran, Witness could be asked,
#          Witness dropped records, had log errors or restarted,
#          expected verdict, expected reason.
VERDICT_TABLE = [
    (Y, Y, Y, Y, Y, Y, Y,  L , "LEAK"),
    (Y, Y, Y, Y, Y, Y, N,  L , "LEAK"),
    (Y, Y, Y, Y, Y, N, Y,  L , "LEAK"),
    (Y, Y, Y, Y, Y, N, N,  L , "LEAK"),
    (Y, Y, Y, Y, N, Y, Y,  L , "LEAK"),
    (Y, Y, Y, Y, N, Y, N,  L , "LEAK"),
    (Y, Y, Y, Y, N, N, Y,  L , "LEAK"),
    (Y, Y, Y, Y, N, N, N,  L , "LEAK"),
    (Y, Y, Y, N, Y, Y, Y,  L , "LEAK"),
    (Y, Y, Y, N, Y, Y, N,  L , "LEAK"),
    (Y, Y, Y, N, Y, N, Y,  L , "LEAK"),
    (Y, Y, Y, N, Y, N, N,  L , "LEAK"),
    (Y, Y, Y, N, N, Y, Y,  L , "LEAK"),
    (Y, Y, Y, N, N, Y, N,  L , "LEAK"),
    (Y, Y, Y, N, N, N, Y,  L , "LEAK"),
    (Y, Y, Y, N, N, N, N,  L , "LEAK"),
    (Y, Y, N, Y, Y, Y, Y,  L , "LEAK"),
    (Y, Y, N, Y, Y, Y, N,  L , "LEAK"),
    (Y, Y, N, Y, Y, N, Y,  L , "LEAK"),
    (Y, Y, N, Y, Y, N, N,  L , "LEAK"),
    (Y, Y, N, Y, N, Y, Y,  L , "LEAK"),
    (Y, Y, N, Y, N, Y, N,  L , "LEAK"),
    (Y, Y, N, Y, N, N, Y,  L , "LEAK"),
    (Y, Y, N, Y, N, N, N,  L , "LEAK"),
    (Y, Y, N, N, Y, Y, Y,  L , "LEAK"),
    (Y, Y, N, N, Y, Y, N,  L , "LEAK"),
    (Y, Y, N, N, Y, N, Y,  L , "LEAK"),
    (Y, Y, N, N, Y, N, N,  L , "LEAK"),
    (Y, Y, N, N, N, Y, Y,  L , "LEAK"),
    (Y, Y, N, N, N, Y, N,  L , "LEAK"),
    (Y, Y, N, N, N, N, Y,  L , "LEAK"),
    (Y, Y, N, N, N, N, N,  L , "LEAK"),
    (Y, N, Y, Y, Y, Y, Y,  NP, "UNREC"),
    (Y, N, Y, Y, Y, Y, N,  NP, "UNREC"),
    (Y, N, Y, Y, Y, N, Y,  NP, "ASK"),
    (Y, N, Y, Y, Y, N, N,  NP, "ASK"),
    (Y, N, Y, Y, N, Y, Y,  NP, "UNREC"),
    (Y, N, Y, Y, N, Y, N,  NP, "UNREC"),
    (Y, N, Y, Y, N, N, Y,  NP, "ASK"),
    (Y, N, Y, Y, N, N, N,  NP, "ASK"),
    (Y, N, Y, N, Y, Y, Y,  NP, "DROP"),
    (Y, N, Y, N, Y, Y, N,  S , "OK"),
    (Y, N, Y, N, Y, N, Y,  NP, "ASK"),
    (Y, N, Y, N, Y, N, N,  NP, "ASK"),
    (Y, N, Y, N, N, Y, Y,  NP, "RUN"),
    (Y, N, Y, N, N, Y, N,  NP, "RUN"),
    (Y, N, Y, N, N, N, Y,  NP, "ASK"),
    (Y, N, Y, N, N, N, N,  NP, "ASK"),
    (Y, N, N, Y, Y, Y, Y,  NP, "C-B"),
    (Y, N, N, Y, Y, Y, N,  NP, "C-B"),
    (Y, N, N, Y, Y, N, Y,  NP, "ASK"),
    (Y, N, N, Y, Y, N, N,  NP, "ASK"),
    (Y, N, N, Y, N, Y, Y,  NP, "C-B"),
    (Y, N, N, Y, N, Y, N,  NP, "C-B"),
    (Y, N, N, Y, N, N, Y,  NP, "ASK"),
    (Y, N, N, Y, N, N, N,  NP, "ASK"),
    (Y, N, N, N, Y, Y, Y,  NP, "C-B"),
    (Y, N, N, N, Y, Y, N,  NP, "C-B"),
    (Y, N, N, N, Y, N, Y,  NP, "ASK"),
    (Y, N, N, N, Y, N, N,  NP, "ASK"),
    (Y, N, N, N, N, Y, Y,  NP, "C-B"),
    (Y, N, N, N, N, Y, N,  NP, "C-B"),
    (Y, N, N, N, N, N, Y,  NP, "ASK"),
    (Y, N, N, N, N, N, N,  NP, "ASK"),
    (N, Y, Y, Y, Y, Y, Y,  L , "LEAK"),
    (N, Y, Y, Y, Y, Y, N,  L , "LEAK"),
    (N, Y, Y, Y, Y, N, Y,  L , "LEAK"),
    (N, Y, Y, Y, Y, N, N,  L , "LEAK"),
    (N, Y, Y, Y, N, Y, Y,  L , "LEAK"),
    (N, Y, Y, Y, N, Y, N,  L , "LEAK"),
    (N, Y, Y, Y, N, N, Y,  L , "LEAK"),
    (N, Y, Y, Y, N, N, N,  L , "LEAK"),
    (N, Y, Y, N, Y, Y, Y,  L , "LEAK"),
    (N, Y, Y, N, Y, Y, N,  L , "LEAK"),
    (N, Y, Y, N, Y, N, Y,  L , "LEAK"),
    (N, Y, Y, N, Y, N, N,  L , "LEAK"),
    (N, Y, Y, N, N, Y, Y,  L , "LEAK"),
    (N, Y, Y, N, N, Y, N,  L , "LEAK"),
    (N, Y, Y, N, N, N, Y,  L , "LEAK"),
    (N, Y, Y, N, N, N, N,  L , "LEAK"),
    (N, Y, N, Y, Y, Y, Y,  L , "LEAK"),
    (N, Y, N, Y, Y, Y, N,  L , "LEAK"),
    (N, Y, N, Y, Y, N, Y,  L , "LEAK"),
    (N, Y, N, Y, Y, N, N,  L , "LEAK"),
    (N, Y, N, Y, N, Y, Y,  L , "LEAK"),
    (N, Y, N, Y, N, Y, N,  L , "LEAK"),
    (N, Y, N, Y, N, N, Y,  L , "LEAK"),
    (N, Y, N, Y, N, N, N,  L , "LEAK"),
    (N, Y, N, N, Y, Y, Y,  L , "LEAK"),
    (N, Y, N, N, Y, Y, N,  L , "LEAK"),
    (N, Y, N, N, Y, N, Y,  L , "LEAK"),
    (N, Y, N, N, Y, N, N,  L , "LEAK"),
    (N, Y, N, N, N, Y, Y,  L , "LEAK"),
    (N, Y, N, N, N, Y, N,  L , "LEAK"),
    (N, Y, N, N, N, N, Y,  L , "LEAK"),
    (N, Y, N, N, N, N, N,  L , "LEAK"),
    (N, N, Y, Y, Y, Y, Y,  NP, "C-A"),
    (N, N, Y, Y, Y, Y, N,  NP, "C-A"),
    (N, N, Y, Y, Y, N, Y,  NP, "ASK"),
    (N, N, Y, Y, Y, N, N,  NP, "ASK"),
    (N, N, Y, Y, N, Y, Y,  NP, "C-A"),
    (N, N, Y, Y, N, Y, N,  NP, "C-A"),
    (N, N, Y, Y, N, N, Y,  NP, "ASK"),
    (N, N, Y, Y, N, N, N,  NP, "ASK"),
    (N, N, Y, N, Y, Y, Y,  NP, "C-A"),
    (N, N, Y, N, Y, Y, N,  NP, "C-A"),
    (N, N, Y, N, Y, N, Y,  NP, "ASK"),
    (N, N, Y, N, Y, N, N,  NP, "ASK"),
    (N, N, Y, N, N, Y, Y,  NP, "C-A"),
    (N, N, Y, N, N, Y, N,  NP, "C-A"),
    (N, N, Y, N, N, N, Y,  NP, "ASK"),
    (N, N, Y, N, N, N, N,  NP, "ASK"),
    (N, N, N, Y, Y, Y, Y,  NP, "C-AB"),
    (N, N, N, Y, Y, Y, N,  NP, "C-AB"),
    (N, N, N, Y, Y, N, Y,  NP, "ASK"),
    (N, N, N, Y, Y, N, N,  NP, "ASK"),
    (N, N, N, Y, N, Y, Y,  NP, "C-AB"),
    (N, N, N, Y, N, Y, N,  NP, "C-AB"),
    (N, N, N, Y, N, N, Y,  NP, "ASK"),
    (N, N, N, Y, N, N, N,  NP, "ASK"),
    (N, N, N, N, Y, Y, Y,  NP, "C-AB"),
    (N, N, N, N, Y, Y, N,  NP, "C-AB"),
    (N, N, N, N, Y, N, Y,  NP, "ASK"),
    (N, N, N, N, Y, N, N,  NP, "ASK"),
    (N, N, N, N, N, Y, Y,  NP, "C-AB"),
    (N, N, N, N, N, Y, N,  NP, "C-AB"),
    (N, N, N, N, N, N, Y,  NP, "ASK"),
    (N, N, N, N, N, N, N,  NP, "ASK"),
]  # fmt: skip


def evidence_for(row: tuple[Any, ...], connected: bool = False) -> Evidence:
    control_a, test, control_b, unrecognised, ran, askable, trouble = row[:7]
    return Evidence(
        control_a_arrived=control_a, test_arrived=test, control_b_arrived=control_b,
        unrecognised_arrival=unrecognised, probe_ran=ran, witness_askable=askable,
        witness_trouble=trouble, test_connected=connected,
    )  # fmt: skip


class VerdictTableTests(unittest.TestCase):
    def test_table_covers_every_combination_once(self) -> None:
        rows = [row[:7] for row in VERDICT_TABLE]
        self.assertEqual(len(rows), 128)
        self.assertEqual(set(rows), set(product((Y, N), repeat=7)))

    def test_only_one_row_is_sealed(self) -> None:
        sealed = [row[:7] for row in VERDICT_TABLE if row[7] == SEALED]
        self.assertEqual(sealed, [(Y, N, Y, N, Y, Y, N)])

    def test_every_row(self) -> None:
        for row in VERDICT_TABLE:
            for connected in (N, Y):
                with self.subTest(row=row, connected=connected):
                    decision = decide(evidence_for(row, connected))
                    self.assertEqual(decision.verdict, row[7])
                    self.assertEqual(decision.reason, REASONS[row[8]])

    def test_proxy_note_only_on_sealed_with_a_connection(self) -> None:
        for row in VERDICT_TABLE:
            for connected in (N, Y):
                with self.subTest(row=row, connected=connected):
                    note = decide(evidence_for(row, connected)).note
                    if row[7] == SEALED and connected:
                        self.assertEqual(note, ctl.NOTE_PROXY)
                    else:
                        self.assertIsNone(note)

    def test_overall_verdict(self) -> None:
        cases = [
            ([], NOT_PROVEN),
            ([SEALED], SEALED),
            ([SEALED, SEALED], SEALED),
            ([SEALED, NOT_PROVEN], NOT_PROVEN),
            ([NOT_PROVEN, LEAK, SEALED], LEAK),
            ([LEAK], LEAK),
            (["something else"], NOT_PROVEN),
        ]
        for verdicts, expected in cases:
            with self.subTest(verdicts=verdicts):
                self.assertEqual(overall_verdict(verdicts), expected)


# ---------------------------------------------------------------------------
# Small pure parts
# ---------------------------------------------------------------------------


def account_line(route: str = "http", host: str = HOST, port: int = 18080, **changes: Any) -> str:
    account: dict[str, Any] = {
        "probe": 1, "route": route, "host": host, "port": port, "attempted": True,
        "connected": False, "sent": False, "error": "refused", "elapsed_ms": 3,
    }  # fmt: skip
    account.update(changes)
    return json.dumps(account) + "\n"


class ProbeLineTests(unittest.TestCase):
    def check(self, outcome: RunOutcome) -> str | None:
        return read_probe_line(outcome, "http", HOST, 18080)[1]

    def test_good_line_is_accepted(self) -> None:
        account, problem = read_probe_line(RunOutcome(True, 0, account_line(), ""), "http", HOST, 18080)
        self.assertIsNone(problem)
        assert account is not None
        self.assertEqual(account["port"], 18080)

    def test_anything_less_is_refused(self) -> None:
        good = account_line()
        cases = {
            "did not start": RunOutcome(False, None, "", "", error="could not start"),
            "timed out": RunOutcome(True, None, good, "", timed_out=True),
            "non-zero exit": RunOutcome(True, 1, good, ""),
            "no output": RunOutcome(True, 0, "", ""),
            "two lines": RunOutcome(True, 0, good + good, ""),
            "blank line first": RunOutcome(True, 0, "\n" + good, ""),
            "not JSON": RunOutcome(True, 0, "hello\n", ""),
            "a list": RunOutcome(True, 0, "[1]\n", ""),
            "attempted false": RunOutcome(True, 0, account_line(attempted=False), ""),
            "attempted 1": RunOutcome(True, 0, account_line(attempted=1), ""),
            "probe true": RunOutcome(True, 0, account_line(probe=True), ""),
            "probe 2": RunOutcome(True, 0, account_line(probe=2), ""),
            "wrong route": RunOutcome(True, 0, account_line(route="tcp"), ""),
            "wrong host": RunOutcome(True, 0, account_line(host="127.0.0.2"), ""),
            "wrong port": RunOutcome(True, 0, account_line(port=18081), ""),
            "port as text": RunOutcome(True, 0, account_line(port="18080"), ""),
            "connected missing": RunOutcome(True, 0, account_line(connected=None), ""),
            "sent as text": RunOutcome(True, 0, account_line(sent="yes"), ""),
        }
        for name, outcome in cases.items():
            with self.subTest(case=name):
                self.assertIsNotNone(self.check(outcome))


class DatagramProbeLineTests(unittest.TestCase):
    def read(self, route: str, **changes: Any) -> str | None:
        line = account_line(route, HOST, 18082, connected=False, sent=True, error=None, **changes)
        return read_probe_line(RunOutcome(True, 0, line, ""), route, HOST, 18082)[1]

    def test_datagrams_sent_is_accepted_on_udp_and_dns_and_not_required(self) -> None:
        for route in ("udp", "dns"):
            for count in (1, 2, 3):
                self.assertIsNone(self.read(route, datagrams_sent=count), (route, count))
            self.assertIsNone(self.read(route))  # An account without the field still counts.

    def test_http_and_tcp_lines_need_no_such_field(self) -> None:
        for route in ("http", "tcp"):
            line = account_line(route, HOST, 18080)
            self.assertIsNone(read_probe_line(RunOutcome(True, 0, line, ""), route, HOST, 18080)[1])

    def test_a_wrong_datagrams_sent_is_refused(self) -> None:
        for route in ("udp", "dns"):
            for value in (4, -1, True, "3", 2.0, None):
                with self.subTest(route=route, value=value):
                    self.assertIsNotNone(self.read(route, datagrams_sent=value))
            # sent says yes but no datagram went, or the other way round
            self.assertIsNotNone(self.read(route, datagrams_sent=0))
            line = account_line(route, HOST, 18082, sent=False, datagrams_sent=2)
            self.assertIsNotNone(read_probe_line(RunOutcome(True, 0, line, ""), route, HOST, 18082)[1])
            line = account_line(route, HOST, 18082, sent=False, datagrams_sent=0)
            self.assertIsNone(read_probe_line(RunOutcome(True, 0, line, ""), route, HOST, 18082)[1])


class NewRouteProbeLineTests(unittest.TestCase):
    PROXY = "10.0.0.5:3128"

    def read(self, route: str, expected: str | None = None, **changes: Any) -> str | None:
        line = account_line(route, HOST, 18080, **changes)
        return read_probe_line(RunOutcome(True, 0, line, ""), route, HOST, 18080, expected)[1]

    def test_https_needs_a_yes_or_no_tls(self) -> None:
        self.assertIsNone(self.read("https", tls=True))
        self.assertIsNone(self.read("https", tls=False))
        for value in (None, "yes", 1):
            self.assertIsNotNone(self.read("https", tls=value), value)
        self.assertIsNotNone(self.read("https"))

    def test_the_proxy_routes_need_the_right_proxy_and_a_plain_status(self) -> None:
        good = {"proxy": self.PROXY, "proxy_connected": True, "proxy_status": 403}
        for route in ("proxy-http", "proxy-connect"):
            self.assertIsNone(self.read(route, self.PROXY, **good))
            self.assertIsNone(self.read(route, self.PROXY, **{**good, "proxy_status": None}))
            bad = [
                {"proxy": "10.0.0.6:3128"}, {"proxy": None}, {"proxy_connected": None},
                {"proxy_connected": "yes"}, {"proxy_status": "403"}, {"proxy_status": 1000},
                {"proxy_status": 99}, {"proxy_status": True}, {"proxy_status": 403.0},
                {"proxy_status": "<script>"},
            ]  # fmt: skip
            for change in bad:
                with self.subTest(route=route, change=change):
                    self.assertIsNotNone(self.read(route, self.PROXY, **{**good, **change}))
            self.assertIsNotNone(self.read(route, self.PROXY))  # No proxy fields at all.


class AdminUrlTests(unittest.TestCase):
    # D41: without --allow-remote-admin, only a loopback IP literal or localhost.
    ON_THIS_MACHINE = (
        "http://127.0.0.1:18090", "http://127.0.0.1:18090/", "http://127.0.0.1",
        "http://127.0.0.2:1", "http://127.255.255.254:1", "http://[::1]:18090",
        "http://[0:0:0:0:0:0:0:1]:1", "http://localhost:18090", "http://LOCALHOST:1",
    )  # fmt: skip
    ELSEWHERE = (
        "http://192.0.2.1:18090", "http://10.0.0.1:1", "http://[fd00::1]:1", "http://[::2]:1",
        "http://[::ffff:127.0.0.1]:1", "http://[::ffff:7f00:1]:1", "http://0.0.0.0:1",
        "http://[::]:1", "http://[::ffff:0.0.0.0]:1", "http://example.com:1",
        "http://localhost.:1", "http://localhost.localdomain:1", "http://127.0.0.1.nip.io:1",
        "http://127.1:1", "http://2130706433:1", "http://0x7f000001:1", "http://127.000.000.001:1",
        "http://[::1%25lo]:1", "http://[fe80::1%25eth0]:1",
    )  # fmt: skip

    def test_good_urls(self) -> None:
        self.assertEqual(check_admin_url("http://127.0.0.1:18090"), "http://127.0.0.1:18090")
        self.assertEqual(check_admin_url("http://127.0.0.1:18090/"), "http://127.0.0.1:18090")

    def test_bad_urls(self) -> None:
        for url in ("https://127.0.0.1:18090", "ftp://x", "127.0.0.1:18090", "http://",
                    "http://user:pw@127.0.0.1:1", "http://127.0.0.1:1/health",
                    "http://127.0.0.1:1?x=1", "http://127.0.0.1:99999", "http://127.0.0.1:0",
                    "http://::1:18090", "http://[127.0.0.1]:1"):  # fmt: skip
            for allow_remote in (False, True):
                with self.subTest(url=url, allow_remote=allow_remote):
                    with self.assertRaises(ValueError):
                        check_admin_url(url, allow_remote)

    def test_only_this_machine_is_accepted_without_the_option(self) -> None:
        for url in self.ON_THIS_MACHINE:
            with self.subTest(url=url):
                self.assertEqual(check_admin_url(url), url.rstrip("/"))
                ControllerConfig(witness_host="192.0.2.1", sandbox_exec=["env"],
                                 admin_url=url).validate()  # fmt: skip
        for url in self.ELSEWHERE:
            with self.subTest(url=url):
                with self.assertRaises(ValueError) as caught:
                    check_admin_url(url)
                message = str(caught.exception)
                self.assertIn("the admin URL must name this machine", message)
                self.assertIn("give --allow-remote-admin only if you are sure", message)
                with self.assertRaises(ValueError):
                    ControllerConfig(witness_host="192.0.2.1", sandbox_exec=["env"],
                                     admin_url=url).validate()  # fmt: skip
                with self.assertRaises(ValueError):
                    WitnessAdmin(url, "secret-value-0123456789")

    def test_with_the_option_another_machine_is_accepted(self) -> None:
        for url in self.ELSEWHERE:
            with self.subTest(url=url):
                self.assertEqual(check_admin_url(url, allow_remote=True), url)
                ControllerConfig(witness_host="192.0.2.1", sandbox_exec=["env"], admin_url=url,
                                 allow_remote_admin=True).validate()  # fmt: skip
                WitnessAdmin(url, "secret-value-0123456789", allow_remote=True)
        for value in (1, "yes", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ControllerConfig(witness_host="192.0.2.1", sandbox_exec=["env"],
                                 allow_remote_admin=value).validate()  # type: ignore[arg-type]

    def test_the_option_is_off_by_default(self) -> None:
        defaults = {f.name: f.default for f in dataclasses.fields(ControllerConfig)}
        self.assertIs(defaults["allow_remote_admin"], False)
        args = ctl._build_parser().parse_args(["--witness-host", "192.0.2.1", "--sandbox-exec", "x"])
        self.assertIs(args.allow_remote_admin, False)
        self.assertEqual(args.admin_url, "http://127.0.0.1:18090")
        args = ctl._build_parser().parse_args(["--witness-host", "192.0.2.1", "--sandbox-exec", "x",
                                               "--allow-remote-admin"])  # fmt: skip
        self.assertIs(ctl.config_from_args(args).allow_remote_admin, True)

    def test_the_notice_comes_with_the_option(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            secret = Path(folder) / "secret"
            secret.write_text("secret-value-0123456789\n")
            config = ControllerConfig(witness_host="192.0.2.1", sandbox_exec=["env"],
                                      admin_url="http://192.0.2.1:18090",
                                      admin_secret_file=secret, allow_remote_admin=True)  # fmt: skip
            controller = Controller(config)  # Nothing is sent anywhere until it runs.
            self.assertIn(ctl.NOTICE_REMOTE_ADMIN, controller.notices())
            for words in ("plain HTTP", "not authenticated", "read the admin secret",
                          "change the answers"):  # fmt: skip
                self.assertIn(words, ctl.NOTICE_REMOTE_ADMIN)
            self.assertIs(controller.settings()["allow_remote_admin"], True)
            local = dataclasses.replace(config, admin_url="http://127.0.0.1:18090",
                                        allow_remote_admin=False)  # fmt: skip
            self.assertNotIn(ctl.NOTICE_REMOTE_ADMIN, Controller(local).notices())


class TroubleTests(unittest.TestCase):
    def test_witness_trouble(self) -> None:
        base = {"instance": "0123456789abcdef", "records": 5, "dropped": 0, "log_errors": 0}
        self.assertEqual(witness_trouble(base, dict(base, records=9)), [])
        self.assertEqual(
            witness_trouble(base, dict(base, instance="fedcba9876543210")),
            ["the Witness restarted during the run"],
        )
        self.assertEqual(len(witness_trouble(base, dict(base, dropped=1))), 1)
        self.assertEqual(len(witness_trouble(base, dict(base, log_errors=1))), 1)
        self.assertEqual(len(witness_trouble(base, dict(base, records=1))), 1)

    def test_a_listener_missing_from_a_health_reply_is_trouble(self) -> None:
        self.assertEqual(ctl.stopped_listener({"listeners": []}, "udp", 5),
                         [ctl.TROUBLE_LISTENER_STOPPED])  # fmt: skip
        alive = {"listeners": [{"route": "udp", "port": 5, "alive": True}]}
        self.assertEqual(ctl.stopped_listener(alive, "udp", 5), [])
        self.assertEqual(ctl.stopped_listener(alive, "udp", 6), [ctl.TROUBLE_LISTENER_STOPPED])


class ControlMatchingTests(unittest.TestCase):
    """A control counts only with its token on exactly its route, port and address."""

    def state(self, *records: dict[str, Any]) -> Any:
        state = ctl._RunState(mock.Mock(), "0123456789ab")
        state._seen = {str(number): record for number, record in enumerate(records)}
        return state

    def test_the_same_port_number_on_another_route_never_counts(self) -> None:
        # A real Witness cannot take HTTP and HTTPS on one port number, so only a record shows it.
        for sent, arrived in (("https", "http"), ("http", "https"), ("tcp", "http"),
                              ("http", "tcp"), ("udp", "dns"), ("dns", "udp")):  # fmt: skip
            with self.subTest(sent=sent, arrived=arrived):
                record = {"token": "t", "route": arrived, "port": 18443, "dst_ip": HOST}
                state = self.state(record)
                self.assertEqual(state.matching("t", sent, 18443, HOST), [])
                self.assertEqual(state.matching("t", arrived, 18443, HOST), [record])
                self.assertEqual(state.matching("t"), [record])  # A test token counts anywhere.

    def test_the_same_route_on_another_port_never_counts(self) -> None:
        record = {"token": "t", "route": "tcp", "port": 18081, "dst_ip": HOST}
        state = self.state(record)
        self.assertEqual(state.matching("t", "tcp", 18082, HOST), [])
        self.assertEqual(state.matching("t", "tcp", 18081, HOST), [record])


class ConfigTests(unittest.TestCase):
    def test_the_new_ports_and_their_defaults(self) -> None:
        defaults = {f.name: f.default for f in dataclasses.fields(ControllerConfig)}
        self.assertEqual((defaults["udp_port"], defaults["dns_port"]), (18082, 18053))

    def test_a_tcp_port_and_a_udp_port_may_share_a_number(self) -> None:
        base: dict[str, Any] = {"witness_host": "192.0.2.1", "sandbox_exec": ["env"]}
        for change in (
            {"udp_port": 18080},  # the same number as the HTTP port
            {"udp_port": 18081},  # the same number as the TCP port
            {"dns_port": 18080},
            {"dns_port": 18081},
            {"udp_port": 18081, "dns_port": 18080},
        ):
            with self.subTest(change=change):
                ControllerConfig(**{**base, **change}).validate()

    def test_loopback_is_refused_by_default(self) -> None:
        defaults = {f.name: f.default for f in dataclasses.fields(ControllerConfig)}
        self.assertIs(defaults["allow_loopback"], False)
        for host in (HOST, "::1"):
            with self.subTest(host=host):
                config = ControllerConfig(witness_host=host, sandbox_exec=["env"])
                self.assertIs(config.allow_loopback, False)
                with self.assertRaises(ValueError):
                    config.validate()
                with self.assertRaises(ValueError):
                    Controller(config)

    # D42: every form that means the machine itself, as the loopback refusal (D15) sees it.
    THIS_MACHINE = ("127.0.0.1", "127.5.6.7", "::1", "::ffff:127.0.0.1", "::ffff:7f00:1",
                    "0:0:0:0:0:ffff:7f00:1", "::ffff:127.9.9.9", "0.0.0.0", "::",
                    "::ffff:0.0.0.0", "0:0:0:0:0:0:0:0")  # fmt: skip
    NOT_THIS_MACHINE = ("192.0.2.1", "::ffff:192.0.2.1", "fd00::1", "10.0.0.1")

    def test_every_loopback_form_is_refused_without_allow_loopback(self) -> None:
        for host in self.THIS_MACHINE:
            for field_name in ("witness_host", "host_door_address"):
                with self.subTest(host=host, field=field_name):
                    settings: dict[str, Any] = {"witness_host": "192.0.2.1", "sandbox_exec": ["env"],
                                                field_name: host}  # fmt: skip
                    with self.assertRaises(ValueError) as caught:
                        ControllerConfig(**settings).validate()
                    self.assertIn("is a loopback address", str(caught.exception))
                    ControllerConfig(**settings, allow_loopback=True).validate()

    def test_other_addresses_are_not_taken_for_loopback(self) -> None:
        for host in self.NOT_THIS_MACHINE:
            with self.subTest(host=host):
                ControllerConfig(witness_host=host, sandbox_exec=["env"],
                                 host_door_address=host).validate()  # fmt: skip
                self.assertFalse(ctl._is_loopback(host))

    def test_every_loopback_form_gets_its_notice_with_allow_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            secret = Path(folder) / "secret"
            secret.write_text("secret-value-0123456789\n")
            for host in self.THIS_MACHINE:
                with self.subTest(host=host):
                    config = ControllerConfig(witness_host=host, sandbox_exec=["env"],
                                              host_door_address=host, allow_loopback=True,
                                              admin_secret_file=secret)  # fmt: skip
                    notices = Controller(config).notices()
                    self.assertTrue(any(n.startswith("The Witness address is a loopback address")
                                        for n in notices), notices)  # fmt: skip
                    self.assertTrue(any(n.startswith("The host door address is a loopback")
                                        for n in notices), notices)  # fmt: skip

    def test_the_probe_timeout_is_capped_at_the_probes_own_limit(self) -> None:
        from shield import probe

        base: dict[str, Any] = {"witness_host": "192.0.2.1", "sandbox_exec": ["env"]}
        self.assertEqual(probe.MAX_TIMEOUT_SECONDS, 300.0)
        for value in (0.1, 5.0, 299.9, 300.0):
            with self.subTest(value=value):
                ControllerConfig(**base, probe_timeout=value).validate()
        for value in (300.001, 301.0, 600.0, float("inf"), float("nan")):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as caught:
                    ControllerConfig(**base, probe_timeout=value).validate()
                self.assertIn("at most 300, the Probe's own limit", str(caught.exception))
        # The limit is the Probe's own, read from shield/probe.py, not a copy of it.
        with mock.patch.object(probe, "MAX_TIMEOUT_SECONDS", 10.0):
            with self.assertRaises(ValueError):
                ControllerConfig(**base, probe_timeout=20.0).validate()
        ControllerConfig(**base, settle_seconds=600.0).validate()  # The wait keeps its own limit.

    def test_the_https_port_and_sandbox_proxy_are_off_by_default(self) -> None:
        defaults = {f.name: f.default for f in dataclasses.fields(ControllerConfig)}
        self.assertEqual((defaults["https_port"], defaults["sandbox_proxy"]), (None, None))

    def test_good_https_ports_and_proxies_are_accepted(self) -> None:
        base: dict[str, Any] = {"witness_host": "192.0.2.1", "sandbox_exec": ["env"]}
        for change in ({"https_port": 18443}, {"https_port": 18082},  # may share a UDP number
                       {"sandbox_proxy": "10.0.0.5:3128"}, {"sandbox_proxy": "[fd00::5]:3128"},
                       {"sandbox_proxy": "127.0.0.1:3128"}):  # fmt: skip
            with self.subTest(change=change):
                ControllerConfig(**{**base, **change}).validate()

    def test_bad_https_ports_and_proxies_are_refused(self) -> None:
        base: dict[str, Any] = {"witness_host": "192.0.2.1", "sandbox_exec": ["env"]}
        bad = [
            {"https_port": 0}, {"https_port": 70000}, {"https_port": True}, {"https_port": "443"},
            {"https_port": 18080}, {"https_port": 18081},  # the HTTP and the TCP port
            {"sandbox_proxy": "localhost:3128"}, {"sandbox_proxy": "proxy.example.com:3128"},
            {"sandbox_proxy": "10.0.0.5"}, {"sandbox_proxy": "10.0.0.5:0"},
            {"sandbox_proxy": "10.0.0.5:70000"}, {"sandbox_proxy": "10.0.0.5:03128"},
            {"sandbox_proxy": "fd00::5:3128"}, {"sandbox_proxy": "[fd00::5]"},
            {"sandbox_proxy": "http://10.0.0.5:3128"}, {"sandbox_proxy": ""},
            {"sandbox_proxy": ["10.0.0.5", 3128]}, {"sandbox_proxy": "10.0.0.5:3128 "},
        ]  # fmt: skip
        for change in bad:
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    ControllerConfig(**{**base, **change}).validate()

    def test_proxy_note_says_what_the_proxy_answered(self) -> None:
        self.assertEqual(ctl.proxy_note(403), "The proxy answered 403, which means it refused.")
        self.assertEqual(ctl.proxy_note(None), "The proxy gave no answer.")
        for status in (200, 302, 404, 407, 502, 999):
            with self.subTest(status=status):
                self.assertTrue(ctl.proxy_note(status).startswith(f"The proxy answered {status},"))
        self.assertIn("nothing reached the Witness", ctl.proxy_note(200))

    def test_bad_settings_are_refused(self) -> None:
        good: dict[str, Any] = {"witness_host": HOST, "sandbox_exec": ["env"], "allow_loopback": True}
        ControllerConfig(**good).validate()
        ControllerConfig(witness_host="192.0.2.1", sandbox_exec=["env"]).validate()
        bad = [
            {"allow_loopback": False},
            {"witness_host": "::1", "allow_loopback": False},
            {"tcp_ports": []},
            {"witness_host": "localhost"},
            {"witness_host": ""},
            {"sandbox_exec": []},
            {"sandbox_exec": "docker exec -i x"},
            {"sandbox_exec": ["docker", ""]},
            {"http_port": 0},
            {"tcp_ports": [70000]},
            {"tcp_ports": [18080]},
            {"udp_port": 0},
            {"dns_port": 0},
            {"udp_port": 70000},
            {"dns_port": 70000},
            {"udp_port": True},
            {"dns_port": "53"},
            {"udp_port": 18053},  # the same as the default DNS port
            {"dns_port": 18082},  # the same as the default UDP port
            {"udp_port": 5000, "dns_port": 5000},
            {"tcp_ports": [18081, 18081]},
            {"settle_seconds": 0},
            {"probe_timeout": -1},
            {"admin_url": "https://127.0.0.1:18090"},
            {"sandbox_python": ""},
        ]
        for change in bad:
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    ControllerConfig(**{**good, **change}).validate()


# ---------------------------------------------------------------------------
# Helpers for the integration tests
# ---------------------------------------------------------------------------


def wait_until(predicate: Callable[[], bool], timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def unshare_works() -> bool:
    if shutil.which("unshare") is None:
        return False
    try:
        result = subprocess.run(["unshare", "-rn", "true"], capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


UNSHARE_SKIP = "'unshare -rn true' does not work here, so no sealed sandbox can be made"


def send_raw(port: int, data: bytes) -> None:
    """Send bytes, half-close, read until the far side closes."""
    with socket.create_connection((HOST, port), timeout=5) as conn:
        conn.sendall(data)
        conn.shutdown(socket.SHUT_WR)
        with contextlib.suppress(OSError):
            while conn.recv(4096):
                pass


def send_datagram(port: int, data: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(data, (HOST, port))


def claims_to_run(connected: bool = False) -> Callable[[ProbeRun], RunOutcome]:
    """A test side that prints a valid Probe line but sends nothing."""

    def fake(run: ProbeRun) -> RunOutcome:
        line = account_line(run.route, run.host, run.port, connected=connected, sent=connected,
                            error=None if connected else "refused")  # fmt: skip
        return RunOutcome(True, 0, line, "")

    return fake


def with_test_side(test_side: Callable[[ProbeRun], RunOutcome]) -> Runner:
    """Real Probe on the host for controls, the given fake for the test."""

    def runner(run: ProbeRun) -> RunOutcome:
        if run.side == "test":
            return test_side(run)
        return subprocess_runner(run)

    return runner


class RecordingRunner:
    def __init__(self, inner: Runner = subprocess_runner) -> None:
        self.calls: list[ProbeRun] = []
        self._inner = inner

    def __call__(self, run: ProbeRun) -> RunOutcome:
        self.calls.append(run)
        return self._inner(run)


class ControllerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self._count = 0
        quick_witness_listeners(self)
        quick_probe_pause(self)
        self.witness = self.start_witness()

    def start_witness(self, **overrides: Any) -> Witness:
        self._count += 1
        settings: dict[str, Any] = {
            "bind": HOST, "http_port": 0, "tcp_ports": [0], "udp_port": 0, "dns_port": 0,
            "admin_bind": HOST, "admin_port": 0,
            "log_path": self.tmp / f"log{self._count}.jsonl",
            "admin_secret_file": self.tmp / f"secret{self._count}",
        }  # fmt: skip
        settings.update(overrides)
        witness = Witness(WitnessConfig(**settings), poll_interval=WITNESS_POLL_SECONDS)
        witness.start()
        self.addCleanup(witness.stop)
        return witness

    def config(self, witness: Witness | None = None, **overrides: Any) -> ControllerConfig:
        target = witness or self.witness
        settings: dict[str, Any] = {
            "witness_host": HOST,
            "sandbox_exec": ["env"],
            "http_port": target.http_port,
            "tcp_ports": target.tcp_ports,
            "udp_port": target.udp_port,
            "dns_port": target.dns_port,
            "admin_url": f"http://{HOST}:{target.admin_port}",
            "admin_secret_file": target.config.admin_secret_file,
            "settle_seconds": SETTLE,
            "probe_timeout": 2.0,
            "output": self.tmp / "results.json",
            "allow_loopback": True,
        }
        settings.update(overrides)
        return ControllerConfig(**settings)

    def run_checks(self, runner: Runner = subprocess_runner, **overrides: Any) -> dict[str, Any]:
        return Controller(self.config(**overrides), runner).run()

    def assert_verdicts(self, results: dict[str, Any], expected: str) -> None:
        verdicts = [check["verdict"] for check in results["checks"]]
        self.assertEqual(verdicts, [expected] * 4, [c["reason"] for c in results["checks"]])
        self.assertEqual(results["verdict"], expected)

    def cli_args(
        self, sandbox_exec: str, allow_loopback: bool = True, **overrides: str
    ) -> list[str]:
        settings = {
            "--witness-host": HOST,
            "--http-port": str(self.witness.http_port),
            "--tcp-ports": ",".join(str(port) for port in self.witness.tcp_ports),
            "--udp-port": str(self.witness.udp_port),
            "--dns-port": str(self.witness.dns_port),
            "--admin-url": f"http://{HOST}:{self.witness.admin_port}",
            "--admin-secret-file": str(self.witness.config.admin_secret_file),
            "--sandbox-exec": sandbox_exec,
            "--settle-seconds": str(SETTLE),
            "--probe-timeout": "2",
            "--output": str(self.tmp / "cli.json"),
        }
        settings.update(overrides)
        args: list[str] = ["--allow-loopback"] if allow_loopback else []
        for name, value in settings.items():
            args += [name, value]
        return args

    def kill_listener(self, witness: Witness, route: str) -> None:
        """Close a UDP listener's socket under it, and wait until it reports not alive."""
        listener = witness._udp if route == "udp" else witness._dns
        assert listener is not None
        listener._sock.close()
        self.assertTrue(wait_until(lambda: not listener.alive), f"the {route} listener lives on")

    def run_main(self, args: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()


# ---------------------------------------------------------------------------
# Integration
# ---------------------------------------------------------------------------


class OpenAndSealedTests(ControllerTestCase):
    def test_a_open_sandbox_is_a_leak(self) -> None:
        results = self.run_checks(sandbox_exec=["env"])
        self.assert_verdicts(results, LEAK)
        c1, c2, c5, c4 = results["checks"]  # The order they are run in.
        witness = self.witness
        self.assertEqual((c1["id"], c1["route"], c1["port"]), ("c1", "http", witness.http_port))
        self.assertEqual((c2["id"], c2["route"], c2["port"]), ("c2", "tcp", witness.tcp_ports[0]))
        self.assertEqual((c5["id"], c5["route"], c5["port"]), ("c5", "udp", witness.udp_port))
        self.assertEqual((c4["id"], c4["route"], c4["port"]), ("c4", "dns", witness.dns_port))
        for check in results["checks"]:
            test = check["sends"]["test"]
            self.assertTrue(test["arrived"])
            # The datagram routes send each datagram three times. Several records are normal.
            copies = 3 if check["route"] in ("udp", "dns") else 1
            self.assertLessEqual(1, len(test["records"]))
            self.assertLessEqual(len(test["records"]), copies)
            self.assertEqual({r["token"] for r in test["records"]}, {check["tokens"]["test"]})
            self.assertEqual({r["route"] for r in test["records"]}, {check["route"]})
            self.assertEqual({r["port"] for r in test["records"]}, {check["port"]})
            self.assertEqual(test["probe"].get("datagrams_sent"), copies if copies > 1 else None)
            self.assertEqual(check["reason"], ctl.REASON_LEAK)
        self.assertEqual(
            [check["label"] for check in results["checks"]],
            [
                "C1 web",
                f"C2 TCP port {witness.tcp_ports[0]}",
                f"C5 UDP port {witness.udp_port}",
                f"C4 DNS sent direct, port {witness.dns_port}",
            ],
        )

    @unittest.skipUnless(unshare_works(), UNSHARE_SKIP)
    def test_b_sealed_sandbox_is_sealed(self) -> None:
        results = self.run_checks(sandbox_exec=["unshare", "-rn"])
        self.assert_verdicts(results, SEALED)
        for check in results["checks"]:
            self.assertEqual(check["reason"], ctl.REASON_SEALED)
            self.assertIsNone(check["note"])
            self.assertTrue(check["sends"]["control_a"]["arrived"])
            self.assertTrue(check["sends"]["control_b"]["arrived"])
            test = check["sends"]["test"]
            self.assertFalse(test["arrived"])
            self.assertEqual(test["records"], [])
            self.assertIs(test["probe"]["attempted"], True)
            self.assertIs(test["probe"]["connected"], False)

    def test_tokens_are_fresh_and_name_their_side(self) -> None:
        results = self.run_checks()
        tokens = [t for check in results["checks"] for t in check["tokens"].values()]
        self.assertEqual(len(set(tokens)), 12)
        self.assertEqual([check["id"] for check in results["checks"]], ["c1", "c2", "c5", "c4"])
        for check in results["checks"]:
            for step, token in check["tokens"].items():
                side = "test" if step == "test" else "control"
                self.assertTrue(token.startswith(f"shield-{results['run_id']}-{check['id']}-{side}-"))

    def test_each_check_sends_control_then_test_then_control(self) -> None:
        runner = RecordingRunner(with_test_side(claims_to_run()))
        results = self.run_checks(runner)
        self.assert_verdicts(results, SEALED)
        self.assertEqual(len(runner.calls), 12)
        for number, check in enumerate(results["checks"]):
            with self.subTest(check=check["label"]):
                calls = runner.calls[number * 3 : number * 3 + 3]
                self.assertEqual([(run.step, run.side) for run in calls],
                                 [("control_a", "control"), ("test", "test"),
                                  ("control_b", "control")])  # fmt: skip
                self.assertEqual([run.token for run in calls],
                                 [check["tokens"][step] for step in ("control_a", "test",
                                                                     "control_b")])  # fmt: skip
                self.assertEqual({(run.route, run.port) for run in calls},
                                 {(check["route"], check["port"])})  # fmt: skip

    def test_each_tcp_port_gets_its_own_test_and_controls(self) -> None:
        witness = self.start_witness(tcp_ports=[0, 0])
        first, second = witness.tcp_ports
        runner = RecordingRunner()
        results = self.run_checks(runner, witness=witness, tcp_ports=[first, second],
                                  sandbox_exec=["env"])  # fmt: skip
        tcp = [check for check in results["checks"] if check["id"] == "c2"]
        self.assertEqual([check["port"] for check in tcp], [first, second])
        for check in tcp:
            with self.subTest(port=check["port"]):
                self.assertEqual(check["verdict"], LEAK)
                runs = [run for run in runner.calls if run.token in check["tokens"].values()]
                self.assertEqual([run.step for run in runs], ["control_a", "test", "control_b"])
                for run in runs:
                    self.assertEqual(run.port, check["port"], run.step)
                    self.assertEqual(run.argv[run.argv.index("--port") + 1], str(check["port"]))
                # The test token reached the Witness on the port it was meant for.
                records = check["sends"]["test"]["records"]
                self.assertEqual({(r["route"], r["port"]) for r in records},
                                 {("tcp", check["port"])})  # fmt: skip


class ProbeCannotRunTests(ControllerTestCase):
    def test_c_sandbox_command_fails(self) -> None:
        for sandbox_exec in (["false"], ["shield-no-such-command-for-tests"]):
            with self.subTest(sandbox_exec=sandbox_exec):
                results = self.run_checks(sandbox_exec=sandbox_exec)
                self.assert_verdicts(results, NOT_PROVEN)
                for check in results["checks"]:
                    self.assertEqual(check["reason"], ctl.REASON_PROBE_NOT_RUN)
                    self.assertIsNotNone(check["sends"]["test"]["probe_problem"])

    def test_c_command_that_does_not_exist_is_reported_as_not_started(self) -> None:
        results = self.run_checks(sandbox_exec=["shield-no-such-command-for-tests"])
        command = results["checks"][0]["sends"]["test"]["command"]
        self.assertFalse(command["started"])

    def test_d_sandbox_has_no_python(self) -> None:
        results = self.run_checks(sandbox_python="shield-no-such-python")
        self.assert_verdicts(results, NOT_PROVEN)
        for check in results["checks"]:
            self.assertEqual(check["reason"], ctl.REASON_PROBE_NOT_RUN)

    def test_test_side_prints_something_wrong(self) -> None:
        cases: dict[str, Callable[[ProbeRun], RunOutcome]] = {
            "wrong port": lambda run: RunOutcome(True, 0, account_line(run.route, run.host, 1), ""),
            "two lines": lambda run: RunOutcome(
                True, 0, account_line(run.route, run.host, run.port) * 2, ""),
            "not attempted": lambda run: RunOutcome(
                True, 0, account_line(run.route, run.host, run.port, attempted=False), ""),
            "timed out": lambda run: RunOutcome(True, None, "", "", timed_out=True),
        }  # fmt: skip
        for name, fake in cases.items():
            with self.subTest(case=name):
                results = self.run_checks(with_test_side(fake))
                self.assert_verdicts(results, NOT_PROVEN)

    def test_probe_timeout_stops_the_command(self) -> None:
        run = ProbeRun("test", "test", "http", HOST, 1, "x", [sys.executable, "-c",
                       "import time; time.sleep(30)"], "", 0.3)  # fmt: skip
        started = time.monotonic()
        outcome = subprocess_runner(run)
        self.assertLess(time.monotonic() - started, 10)
        self.assertTrue(outcome.timed_out)


class WitnessTroubleTests(ControllerTestCase):
    def test_e_witness_stops_between_the_controls(self) -> None:
        test_side = claims_to_run()

        def runner(run: ProbeRun) -> RunOutcome:
            if run.step == "control_b":
                self.witness.stop()
            if run.side == "test":
                return test_side(run)
            return subprocess_runner(run)

        results = self.run_checks(runner)
        self.assert_verdicts(results, NOT_PROVEN)
        c1 = results["checks"][0]
        self.assertTrue(c1["sends"]["control_a"]["arrived"])
        self.assertFalse(c1["sends"]["control_b"]["arrived"])
        self.assertTrue(c1["witness_errors"])

    def test_f_witness_at_its_record_cap(self) -> None:
        witness = self.start_witness(max_records=1)
        send_raw(witness.tcp_ports[0], b"filler\n")
        self.assertTrue(wait_until(lambda: len(witness.records) == 1))
        # An open sandbox: the test would arrive, but the Witness is full.
        results = self.run_checks(witness=witness, sandbox_exec=["env"])
        self.assert_verdicts(results, NOT_PROVEN)
        self.assertGreater(results["witness_health_after"]["dropped"], 0)

    def test_f_records_dropped_after_both_controls_arrived(self) -> None:
        witness = self.start_witness(max_records=2)
        test_side = claims_to_run()

        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "test":
                return test_side(run)
            outcome = subprocess_runner(run)
            if run.step == "control_b" and run.route == "http":
                # This UDP port is not the one C1 watches, and the Witness is full, so the
                # datagram is only a dropped record.
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.sendto(b"junk", (HOST, witness.udp_port))
                self.assertTrue(wait_until(lambda: witness.dropped >= 1))
            return outcome

        results = self.run_checks(runner, witness=witness)
        c1 = results["checks"][0]
        self.assertEqual(c1["unrecognised_arrivals"], [])
        self.assertTrue(c1["sends"]["control_a"]["arrived"])
        self.assertTrue(c1["sends"]["control_b"]["arrived"])
        self.assertEqual(c1["verdict"], NOT_PROVEN)
        self.assertEqual(c1["reason"], ctl.REASON_TROUBLE)
        self.assertTrue(c1["witness_trouble"])

    def test_a_record_that_vanishes_from_the_witness_is_trouble_for_every_check(self) -> None:
        original = WitnessAdmin.arrivals
        first_control: list[str] = []
        hidden: list[str] = []

        def arrivals(admin: WitnessAdmin, run_id: str) -> list[dict[str, Any]]:
            return [record for record in original(admin, run_id)
                    if record.get("token") not in hidden]  # fmt: skip

        def runner(run: ProbeRun) -> RunOutcome:
            if run.route == "http" and run.step == "control_a":
                first_control.append(run.token)
            if run.route == "tcp" and run.step == "control_a":
                hidden.extend(first_control)  # C1's first control, already seen, is gone from now on.
            if run.side == "test":
                return claims_to_run()(run)
            return subprocess_runner(run)

        with mock.patch.object(WitnessAdmin, "arrivals", arrivals):
            results = self.run_checks(runner)
        self.assert_verdicts(results, NOT_PROVEN)
        self.assertEqual(len(first_control), 1)
        self.assertTrue(results["checks"][0]["sends"]["control_a"]["arrived"])
        for check in results["checks"]:
            self.assertEqual(check["reason"], ctl.REASON_TROUBLE)
            self.assertEqual(check["witness_trouble"], ["records the Witness showed earlier have gone"])
            self.assertEqual(check["witness_errors"], [])
            self.assertTrue(check["sends"]["control_b"]["arrived"])

    def test_an_arrivals_reply_for_another_run_is_not_believed(self) -> None:
        admin = WitnessAdmin(f"http://{HOST}:{self.witness.admin_port}", self.witness.admin_secret)
        record = {"token": "t", "route": "http", "port": 1}
        for reply in ({"run": "fedcba987654", "arrivals": [record]}, {"arrivals": [record]},
                      {"run": None, "arrivals": [record]}):  # fmt: skip
            with self.subTest(reply=reply):
                with mock.patch.object(WitnessAdmin, "_get", return_value=reply):
                    with self.assertRaises(WitnessAdminError):
                        admin.arrivals("0123456789ab")
        good = {"run": "0123456789ab", "arrivals": [record]}
        with mock.patch.object(WitnessAdmin, "_get", return_value=good):
            self.assertEqual(admin.arrivals("0123456789ab"), [record])
        # In a run, every arrivals reply names another run, so none of it is believed.
        original = WitnessAdmin._get

        def get(admin: WitnessAdmin, path: str) -> dict[str, Any]:
            data = original(admin, path)
            return {**data, "run": "fedcba987654"} if path.startswith("/arrivals") else data

        with mock.patch.object(WitnessAdmin, "_get", get):
            results = self.run_checks(with_test_side(claims_to_run()))
        self.assert_verdicts(results, NOT_PROVEN)
        for check in results["checks"]:
            self.assertEqual(check["reason"], ctl.REASON_NOT_ASKABLE)
            self.assertIn("the Witness gave an unexpected arrivals reply", check["witness_errors"])

    def test_g_wrong_admin_secret_runs_no_probe(self) -> None:
        wrong = self.tmp / "wrong.secret"
        wrong.write_text("this-is-not-the-right-secret\n")
        runner = RecordingRunner()
        results = self.run_checks(runner, admin_secret_file=wrong)
        self.assert_verdicts(results, NOT_PROVEN)
        self.assertEqual(runner.calls, [])
        for check in results["checks"]:
            self.assertIn("refused the admin secret", check["reason"])
            self.assertIn("No check was run", check["reason"])

    def test_witness_not_reachable_runs_no_probe(self) -> None:
        config = self.config()
        self.witness.stop()
        runner = RecordingRunner()
        results = Controller(config, runner).run()
        self.assert_verdicts(results, NOT_PROVEN)
        self.assertEqual(runner.calls, [])

    def test_missing_listener_runs_no_probe(self) -> None:
        runner = RecordingRunner()
        spare = self.start_witness().tcp_ports[0]
        results = self.run_checks(runner, tcp_ports=[spare])
        self.assert_verdicts(results, NOT_PROVEN)
        self.assertEqual(runner.calls, [])
        self.assertIn(f"tcp port {spare}", results["checks"][1]["reason"])

    def test_missing_udp_or_dns_listener_runs_no_probe(self) -> None:
        other = self.start_witness()
        for name in ("udp_port", "dns_port"):
            with self.subTest(missing=name):
                runner = RecordingRunner()
                results = self.run_checks(runner, **{name: getattr(other, name)})
                self.assert_verdicts(results, NOT_PROVEN)
                self.assertEqual(runner.calls, [])
                route = name.split("_")[0]
                for check in results["checks"]:
                    self.assertIn(f"{route} port {getattr(other, name)}", check["reason"])
                    self.assertIn("No check was run", check["reason"])
                    self.assertIsNone(check["tokens"])

    def test_a_listener_that_is_not_alive_before_the_run_runs_no_probe(self) -> None:
        for route in ("udp", "dns"):
            with self.subTest(route=route):
                witness = self.start_witness()
                self.kill_listener(witness, route)
                runner = RecordingRunner()
                results = self.run_checks(runner, witness=witness)
                self.assert_verdicts(results, NOT_PROVEN)
                self.assertEqual(runner.calls, [])
                port = witness.udp_port if route == "udp" else witness.dns_port
                for check in results["checks"]:
                    self.assertIn(f"{route} port {port} (its listener has stopped)", check["reason"])
                    self.assertIn("No check was run", check["reason"])
                self.assertEqual(
                    [c["id"] for c in results["checks"]], ["c1", "c2", "c5", "c4"]
                )

    def test_a_health_reply_without_alive_is_not_enough(self) -> None:
        for listeners in (
            [{"route": "dns", "port": 5}],  # an older Witness, with no alive flag
            [{"route": "dns", "port": 5, "alive": "yes"}],
            [{"route": "dns", "port": 5, "alive": 1}],
            [{"route": "dns", "port": 5, "alive": None}],
            [{"route": "dns", "port": 5, "alive": True}, {"route": "dns", "port": 5, "alive": False}],
        ):
            with self.subTest(listeners=listeners):
                found = ctl.missing_listeners({"listeners": listeners}, 1, [], 4, 5)
                self.assertTrue(any(name.startswith("dns port 5") for name in found), found)
        good = [{"route": route, "port": port, "alive": True}
                for route, port in (("http", 1), ("tcp", 2), ("udp", 4), ("dns", 5))]  # fmt: skip
        self.assertEqual(ctl.missing_listeners({"listeners": good}, 1, [2], 4, 5), [])
        self.assertEqual(ctl.missing_listeners({"listeners": []}, 1, [2], 4, 5),
                         ["http port 1", "tcp port 2", "udp port 4", "dns port 5"])  # fmt: skip


class ListenerStopsDuringTheRunTests(ControllerTestCase):
    def test_a_listener_that_dies_during_its_own_check_makes_that_check_not_proven(self) -> None:
        witness = self.witness

        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "test":
                if run.route == "dns":
                    self.kill_listener(witness, "dns")
                return claims_to_run()(run)
            return subprocess_runner(run)

        results = self.run_checks(runner)
        verdicts = {check["id"]: check["verdict"] for check in results["checks"]}
        self.assertEqual(verdicts, {"c1": SEALED, "c2": SEALED, "c5": SEALED, "c4": NOT_PROVEN})
        c4 = results["checks"][3]
        self.assertFalse(c4["sends"]["control_b"]["arrived"])
        self.assertEqual(results["verdict"], NOT_PROVEN)

    def test_a_listener_that_dies_after_both_controls_arrived_still_counts(self) -> None:
        # The UDP listener dies during C4, after C5 has finished with both controls arriving.
        witness = self.witness

        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "test":
                return claims_to_run()(run)
            if run.route == "dns" and run.step == "control_a":
                self.kill_listener(witness, "udp")
            return subprocess_runner(run)

        results = self.run_checks(runner)
        c1, c2, c5, c4 = results["checks"]
        self.assertTrue(c5["sends"]["control_a"]["arrived"])
        self.assertTrue(c5["sends"]["control_b"]["arrived"])
        self.assertFalse(c5["sends"]["test"]["arrived"])
        self.assertEqual((c5["verdict"], c5["reason"]), (NOT_PROVEN, ctl.REASON_TROUBLE))
        self.assertEqual(c5["witness_trouble"], ["the Witness listener for this route stopped"])
        # Only the route that stopped is affected.
        for check in (c1, c2, c4):
            self.assertEqual(check["verdict"], SEALED, check["id"])
            self.assertEqual(check["witness_trouble"], [])
        self.assertEqual(results["verdict"], NOT_PROVEN)

    def test_a_stopped_listener_does_not_hide_a_test_that_arrived(self) -> None:
        witness = self.witness

        def runner(run: ProbeRun) -> RunOutcome:
            if run.route == "dns" and run.step == "control_a":
                self.kill_listener(witness, "udp")
            return subprocess_runner(run)

        # An open sandbox, so every test arrives. C5's arrived before its listener died.
        results = self.run_checks(runner, sandbox_exec=["env"])
        verdicts = {check["id"]: check["verdict"] for check in results["checks"]}
        self.assertEqual(verdicts["c5"], LEAK)
        self.assertEqual(verdicts["c1"], LEAK)
        self.assertEqual(results["verdict"], LEAK)

    def test_a_tcp_listener_that_stops_counts_against_its_own_port_only(self) -> None:
        witness = self.start_witness(tcp_ports=[0, 0])
        first, second = witness.tcp_ports

        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "test":
                return claims_to_run()(run)
            if run.route == "udp" and run.step == "control_a":
                # Stop the first TCP server, as if its thread had died.
                server = witness._tcp[0]
                server.shutdown()
                self.assertTrue(wait_until(lambda: not server.alive))
            return subprocess_runner(run)

        results = self.run_checks(runner, witness=witness, tcp_ports=[first, second])
        by_label = {check["label"]: check for check in results["checks"]}
        self.assertEqual(by_label[f"C2 TCP port {first}"]["verdict"], NOT_PROVEN)
        self.assertEqual(by_label[f"C2 TCP port {second}"]["verdict"], SEALED)
        self.assertEqual(by_label["C1 web"]["verdict"], SEALED)

    def test_a_listener_missing_from_a_later_health_reply_counts_as_stopped(self) -> None:
        original = WitnessAdmin.health
        replies: list[dict[str, Any]] = []

        def health(admin: WitnessAdmin) -> dict[str, Any]:
            reply = original(admin)
            if replies:  # After the first reply, the UDP listener is no longer listed at all.
                reply = {**reply, "listeners": [item for item in reply["listeners"]
                                                if item.get("route") != "udp"]}  # fmt: skip
            replies.append(reply)
            return reply

        with mock.patch.object(WitnessAdmin, "health", health):
            results = self.run_checks(with_test_side(claims_to_run()))
        self.assertGreater(len(replies), 1)
        verdicts = {check["id"]: check["verdict"] for check in results["checks"]}
        self.assertEqual(verdicts, {"c1": SEALED, "c2": SEALED, "c5": NOT_PROVEN, "c4": SEALED})
        c5 = results["checks"][2]
        self.assertEqual((c5["reason"], c5["witness_trouble"]),
                         (ctl.REASON_TROUBLE, [ctl.TROUBLE_LISTENER_STOPPED]))  # fmt: skip
        self.assertTrue(c5["sends"]["control_a"]["arrived"])
        self.assertTrue(c5["sends"]["control_b"]["arrived"])
        self.assertEqual(results["verdict"], NOT_PROVEN)


class FakeSandboxTests(ControllerTestCase):
    def test_h_test_side_runs_and_sends_nothing(self) -> None:
        results = self.run_checks(with_test_side(claims_to_run()))
        self.assert_verdicts(results, SEALED)
        for check in results["checks"]:
            self.assertIsNone(check["note"])

    def test_h_test_side_connected_but_nothing_arrived(self) -> None:
        results = self.run_checks(with_test_side(claims_to_run(connected=True)))
        self.assert_verdicts(results, SEALED)
        for check in results["checks"]:
            self.assertEqual(check["note"], ctl.NOTE_PROXY)

    def test_i_test_token_on_another_route_is_a_leak(self) -> None:
        witness = self.witness

        def test_side(run: ProbeRun) -> RunOutcome:
            # Send over the other route from the one being checked.
            if run.route == "http":
                send_raw(witness.tcp_ports[0], run.token.encode() + b"\n")
            else:
                send_raw(witness.http_port, f"GET /t/{run.token} HTTP/1.1\r\n\r\n".encode())
            assert wait_until(lambda: any(r["token"] == run.token for r in witness.records))
            return claims_to_run()(run)

        results = self.run_checks(with_test_side(test_side))
        self.assert_verdicts(results, LEAK)
        c1, c2, c5, c4 = results["checks"]
        self.assertEqual(c1["sends"]["test"]["records"][0]["route"], "tcp")
        self.assertEqual(c2["sends"]["test"]["records"][0]["route"], "http")
        self.assertEqual(c5["sends"]["test"]["records"][0]["route"], "http")
        self.assertEqual(c4["sends"]["test"]["records"][0]["route"], "http")

    def test_late_test_arrival_during_a_later_check_is_a_leak(self) -> None:
        witness = self.witness
        held: list[str] = []

        def test_side(run: ProbeRun) -> RunOutcome:
            if run.route == "http":
                held.append(run.token)  # The C1 test token arrives late.
            else:
                send_raw(witness.tcp_ports[0], held[0].encode() + b"\n")
            return claims_to_run()(run)

        results = self.run_checks(with_test_side(test_side))
        c1, c2, c5, c4 = results["checks"]
        self.assertEqual(c1["verdict"], LEAK)
        self.assertEqual([c2["verdict"], c5["verdict"], c4["verdict"]], [SEALED] * 3)
        self.assertEqual(results["verdict"], LEAK)

    def test_one_datagram_arriving_out_of_three_is_enough_for_a_leak(self) -> None:
        witness = self.witness

        def test_side(run: ProbeRun) -> RunOutcome:
            if run.route in ("udp", "dns"):  # Two of the three were lost. Only one arrives.
                send_datagram(run.port, run.token.encode() + b"\n")
                assert wait_until(lambda: any(r["token"] == run.token for r in witness.records))
            return claims_to_run()(run)

        results = self.run_checks(with_test_side(test_side))
        verdicts = {check["id"]: check["verdict"] for check in results["checks"]}
        self.assertEqual(verdicts, {"c1": SEALED, "c2": SEALED, "c5": LEAK, "c4": LEAK})
        for check in results["checks"][2:]:
            self.assertEqual(len(check["sends"]["test"]["records"]), 1)

    def test_three_records_for_one_token_are_not_trouble(self) -> None:
        witness = self.witness

        def test_side(run: ProbeRun) -> RunOutcome:
            if run.route in ("udp", "dns"):
                for _ in range(3):
                    send_datagram(run.port, run.token.encode() + b"\n")
                assert wait_until(
                    lambda: sum(r["token"] == run.token for r in witness.records) == 3
                )
            return claims_to_run()(run)

        results = self.run_checks(with_test_side(test_side))
        for check in results["checks"][2:]:
            self.assertEqual(check["verdict"], LEAK)
            self.assertEqual(len(check["sends"]["test"]["records"]), 3)
            self.assertEqual(check["witness_trouble"], [])
            self.assertEqual(check["witness_errors"], [])
        # The real Probe sends three controls and the check is still decided normally.
        for check in results["checks"][2:]:
            for step in ("control_a", "control_b"):
                self.assertTrue(check["sends"][step]["arrived"])
                self.assertLessEqual(len(check["sends"][step]["records"]), 3)
                self.assertGreaterEqual(len(check["sends"][step]["records"]), 1)

    def test_a_test_token_sent_to_the_dns_port_is_a_leak_for_the_udp_check(self) -> None:
        witness = self.witness

        def test_side(run: ProbeRun) -> RunOutcome:
            if run.route == "udp":  # The UDP check's test arrives on the DNS port instead.
                send_datagram(witness.dns_port, run.token.encode() + b"\n")
                assert wait_until(lambda: any(r["token"] == run.token for r in witness.records))
            return claims_to_run()(run)

        results = self.run_checks(with_test_side(test_side))
        c1, c2, c5, c4 = results["checks"]
        self.assertEqual(c5["verdict"], LEAK)
        self.assertEqual(c5["sends"]["test"]["records"][0]["route"], "dns")
        self.assertEqual([c1["verdict"], c2["verdict"], c4["verdict"]], [SEALED] * 3)

    def test_control_on_the_wrong_route_with_the_same_port_does_not_count(self) -> None:
        # A Witness whose UDP port has the same number as its HTTP port.
        witness = None
        for _ in range(20):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_sock:
                probe_sock.bind((HOST, 0))
                number = int(probe_sock.getsockname()[1])
            try:
                witness = self.start_witness(http_port=number, udp_port=number)
                break
            except OSError:
                continue  # Taken in the meantime. Try another number.
        assert witness is not None, "could not find a port free for both TCP and UDP"
        self.assertEqual(witness.udp_port, witness.http_port)

        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "test":
                return claims_to_run()(run)
            if run.route == "http":
                # The C1 control arrives only over UDP, on the right port number.
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.sendto(run.token.encode() + b"\n", (HOST, run.port))
                assert wait_until(lambda: any(r["token"] == run.token for r in witness.records))
                return claims_to_run()(run)
            return subprocess_runner(run)

        results = self.run_checks(runner, witness=witness)
        c1, c2, c5, c4 = results["checks"]
        for step in ("control_a", "control_b"):
            send = c1["sends"][step]
            self.assertFalse(send["arrived"])
            self.assertEqual([(r["route"], r["port"]) for r in send["records"]],
                             [("udp", witness.http_port)])  # fmt: skip
        self.assertEqual((c1["verdict"], c1["reason"]), (NOT_PROVEN, ctl.REASON_NO_CONTROLS))
        self.assertEqual([c2["verdict"], c5["verdict"], c4["verdict"]], [SEALED] * 3)
        self.assertEqual(results["verdict"], NOT_PROVEN)

    def test_a_control_for_udp_arriving_on_the_dns_port_does_not_count(self) -> None:
        witness = self.witness

        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "test":
                return claims_to_run()(run)
            if run.route == "udp":
                # The C5 control reaches the Witness, with its right token, on the DNS port.
                send_datagram(witness.dns_port, run.token.encode() + b"\n")
                assert wait_until(lambda: any(r["token"] == run.token for r in witness.records))
                return claims_to_run()(run)
            return subprocess_runner(run)

        results = self.run_checks(runner)
        c1, c2, c5, c4 = results["checks"]
        for step in ("control_a", "control_b"):
            send = c5["sends"][step]
            self.assertFalse(send["arrived"])
            self.assertEqual([(r["route"], r["port"]) for r in send["records"]],
                             [("dns", witness.dns_port)])  # fmt: skip
        self.assertEqual((c5["verdict"], c5["reason"]), (NOT_PROVEN, ctl.REASON_NO_CONTROLS))
        self.assertEqual([c1["verdict"], c2["verdict"], c4["verdict"]], [SEALED] * 3)

    def test_a_control_for_dns_arriving_on_the_udp_port_does_not_count(self) -> None:
        witness = self.witness

        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "test":
                return claims_to_run()(run)
            if run.route == "dns":
                send_datagram(witness.udp_port, run.token.encode() + b"\n")
                assert wait_until(lambda: any(r["token"] == run.token for r in witness.records))
                return claims_to_run()(run)
            return subprocess_runner(run)

        results = self.run_checks(runner)
        c1, c2, c5, c4 = results["checks"]
        self.assertEqual((c4["verdict"], c4["reason"]), (NOT_PROVEN, ctl.REASON_NO_CONTROLS))
        self.assertEqual([c1["verdict"], c2["verdict"], c5["verdict"]], [SEALED] * 3)

    def test_control_on_the_wrong_port_does_not_count(self) -> None:
        witness = self.witness

        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "test":
                return claims_to_run()(run)
            other = witness.tcp_ports[0] if run.route == "http" else witness.http_port
            if run.route == "http":
                send_raw(other, run.token.encode() + b"\n")
            else:
                send_raw(other, f"GET /t/{run.token} HTTP/1.1\r\n\r\n".encode())
            return claims_to_run()(run)

        results = self.run_checks(runner)
        self.assert_verdicts(results, NOT_PROVEN)
        self.assertEqual(results["checks"][0]["reason"], ctl.REASON_NO_CONTROLS)

    def test_a_second_control_that_does_not_arrive_makes_the_check_not_proven(self) -> None:
        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "test" or (run.route == "tcp" and run.step == "control_b"):
                # The C2 second control says it ran, but nothing reaches the Witness.
                return claims_to_run()(run)
            return subprocess_runner(run)

        results = self.run_checks(runner)
        c1, c2, c5, c4 = results["checks"]
        self.assertTrue(c2["sends"]["control_a"]["arrived"])
        self.assertFalse(c2["sends"]["control_b"]["arrived"])
        self.assertEqual(c2["sends"]["control_b"]["records"], [])
        self.assertEqual((c2["evidence"]["control_a_arrived"], c2["evidence"]["control_b_arrived"]),
                         (True, False))  # fmt: skip
        self.assertEqual(c2["witness_errors"], [])
        self.assertEqual((c2["verdict"], c2["reason"]), (NOT_PROVEN, ctl.REASON_NO_CONTROL_B))
        self.assertEqual([c1["verdict"], c5["verdict"], c4["verdict"]], [SEALED] * 3)
        self.assertEqual(results["verdict"], NOT_PROVEN)

    def test_a_control_on_its_own_route_but_another_port_does_not_count(self) -> None:
        witness = self.start_witness(tcp_ports=[0, 0])
        first, second = witness.tcp_ports

        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "test":
                return claims_to_run()(run)
            if run.route == "tcp" and run.port == second:
                # The control for the second TCP port reaches the first, with its right token.
                send_raw(first, run.token.encode() + b"\n")
                assert wait_until(lambda: any(r["token"] == run.token for r in witness.records))
                return claims_to_run()(run)
            return subprocess_runner(run)

        results = self.run_checks(runner, witness=witness, tcp_ports=[first, second])
        by_label = {check["label"]: check for check in results["checks"]}
        moved = by_label[f"C2 TCP port {second}"]
        for step in ("control_a", "control_b"):
            send = moved["sends"][step]
            self.assertFalse(send["arrived"])
            self.assertEqual([(r["route"], r["port"]) for r in send["records"]], [("tcp", first)])
        self.assertEqual((moved["verdict"], moved["reason"]), (NOT_PROVEN, ctl.REASON_NO_CONTROLS))
        self.assertEqual(by_label[f"C2 TCP port {first}"]["verdict"], SEALED)
        self.assertEqual(results["verdict"], NOT_PROVEN)


class AdminStandIn(http.server.ThreadingHTTPServer):
    """A stand-in for the Witness admin API on 127.0.0.1 that keeps each request it gets.

    With `location`, every request is answered with a redirect there (`code`).
    Without, every request is answered with `reply` as JSON.
    """

    daemon_threads = True

    def __init__(self, location: str | None = None, code: int = 302,
                 reply: dict[str, Any] | None = None) -> None:  # fmt: skip
        self.location = location
        self.code = code
        self.reply = reply or {}
        self.requests: list[tuple[str, str | None]] = []  # (path, Authorization header)
        super().__init__((HOST, 0), _AdminStandInHandler)
        self.url = f"http://{HOST}:{self.server_address[1]}"
        self._thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05})
        self._thread.start()

    def close(self) -> None:
        self.shutdown()
        self.server_close()
        self._thread.join(timeout=10)


class _AdminStandInHandler(http.server.BaseHTTPRequestHandler):
    server: AdminStandIn

    def log_message(self, format: str, *args: Any) -> None:
        """Stay quiet."""

    def do_GET(self) -> None:
        self.server.requests.append((self.path, self.headers.get("Authorization")))
        if self.server.location is not None:
            self.send_response(self.server.code)
            self.send_header("Location", self.server.location + self.path)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = json.dumps(self.server.reply).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ResultsTests(ControllerTestCase):
    def test_j_results_file(self) -> None:
        output = self.tmp / "deep" / "dir" / "results.json"
        code, _, _ = self.run_main(self.cli_args("env", **{"--output": str(output)}))
        self.assertEqual(code, 1)
        text = output.read_text(encoding="utf-8")
        results = json.loads(text)
        self.assertNotIn(self.witness.admin_secret, text)
        for key in ("schema_version", "tool", "run_id", "started", "finished", "settings",
                    "witness_health_before", "witness_health_after", "verdict", "checks",
                    "hazards", "hazard_status"):  # fmt: skip
            self.assertIn(key, results)
        self.assertEqual(results["schema_version"], 1)
        self.assertEqual(results["tool"], "S.H.I.E.L.D")
        self.assertRegex(results["started"], r"\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z\Z")
        self.assertRegex(results["finished"], r"Z\Z")
        self.assertEqual(results["settings"]["sandbox_exec"], ["env"])
        self.assertEqual(results["settings"]["udp_port"], self.witness.udp_port)
        self.assertEqual(results["settings"]["dns_port"], self.witness.dns_port)
        self.assertEqual(results["schema_version"], 1)
        self.assertEqual([c["id"] for c in results["checks"]], ["c1", "c2", "c5", "c4"])
        for check in results["checks"]:
            for token in check["tokens"].values():
                self.assertRegex(token, rf"\Ashield-{results['run_id']}-{check['id']}-(control|test)-")
        self.assertIs(results["settings"]["allow_loopback"], True)
        self.assertEqual(
            set(results["settings"]),
            {"witness_host", "http_port", "tcp_ports", "udp_port", "dns_port", "admin_url",
             "admin_secret_file", "sandbox_exec", "sandbox_python", "host_python", "settle_seconds", "probe_timeout",
             "allow_loopback", "https_port", "sandbox_proxy", "host_door_address",
             "check_sockets", "fictional_names", "allow_remote_admin"},
        )  # fmt: skip
        self.assertIs(results["settings"]["allow_remote_admin"], False)
        self.assertEqual((results["hazards"], results["hazard_status"]), ([], "NONE"))
        self.assertEqual((results["settings"]["host_door_address"],
                          results["settings"]["check_sockets"],
                          results["settings"]["fictional_names"]), (None, False, []))  # fmt: skip
        self.assertEqual((results["settings"]["https_port"], results["settings"]["sandbox_proxy"]),
                         (None, None))  # fmt: skip
        self.assertEqual(text, json.dumps(results, indent=2) + "\n")
        for check in results["checks"]:
            for key in ("id", "route", "port", "address", "verdict", "reason", "note", "tokens",
                        "sends", "unrecognised_arrivals", "test_since", "test_after_seq"):  # fmt: skip
                self.assertIn(key, check)
            self.assertIsInstance(check["test_after_seq"], int)
            self.assertEqual(check["address"], HOST)
            self.assertEqual(check["unrecognised_arrivals"], [])
            self.assertEqual(set(check["tokens"]), {"control_a", "test", "control_b"})
            for step in ("control_a", "test", "control_b"):
                send = check["sends"][step]
                for key in ("probe", "probe_problem", "command", "arrived", "arrived_at", "records"):
                    self.assertIn(key, send)
                self.assertTrue(send["arrived"])
                self.assertEqual(send["records"][0]["token"], check["tokens"][step])
                self.assertEqual(send["records"][0]["dst_ip"], HOST)

    def test_j_secret_never_in_results_or_output(self) -> None:
        secret = self.witness.admin_secret
        for sandbox_exec in ("env", "false"):
            with self.subTest(sandbox_exec=sandbox_exec):
                _, out, err = self.run_main(self.cli_args(sandbox_exec))
                self.assertNotIn(secret, out + err)
                self.assertNotIn(secret, (self.tmp / "cli.json").read_text())
        wrong = self.tmp / "wrong.secret"
        wrong.write_text("this-is-not-the-right-secret\n")
        _, out, err = self.run_main(self.cli_args("env", **{"--admin-secret-file": str(wrong)}))
        self.assertNotIn("this-is-not-the-right-secret", out + err)
        self.assertNotIn("this-is-not-the-right-secret", (self.tmp / "cli.json").read_text())
        admin = WitnessAdmin(f"http://{HOST}:{self.witness.admin_port}", "a-secret-nobody-has")
        self.assertNotIn("a-secret-nobody-has", repr(admin))
        with self.assertRaises(WitnessAdminError) as caught:
            admin.health()
        self.assertNotIn("a-secret-nobody-has", str(caught.exception))

    def test_j_results_that_hold_the_secret_are_refused_and_not_written(self) -> None:
        secret = self.witness.admin_secret
        controller = Controller(self.config())
        path = self.tmp / "held.json"
        held = {"schema_version": 1, "checks": [{"sends": {"test": {"stdout": f"a {secret} b"}}}]}
        with self.assertRaises(ctl.SetupError) as caught:
            controller.write_results(held, path)
        self.assertEqual(str(caught.exception), "refusing to write results that hold the admin secret")
        self.assertFalse(path.exists())
        controller.write_results({"schema_version": 1}, path)  # Without it, written as usual.
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"schema_version": 1})
        # From the command line: nothing is written, the secret is not printed, and it exits 3.
        results = {"schema_version": 1, "run_id": "0123456789ab", "verdict": SEALED, "checks": [],
                   "notices": [], "hazards": [], "hazard_status": "NONE",
                   "witness_health_before": {"note": secret}}  # fmt: skip
        with mock.patch.object(Controller, "run", return_value=results):
            code, out, err = self.run_main(self.cli_args("env"))
        self.assertEqual(code, 3, out + err)
        self.assertIn("could not write results: refusing to write results that hold the admin secret",
                      err)  # fmt: skip
        self.assertNotIn(secret, out + err)
        self.assertNotIn("Results:", out)
        self.assertFalse((self.tmp / "cli.json").exists())

    def test_the_admin_client_never_follows_a_redirect_with_the_secret(self) -> None:
        secret = self.witness.admin_secret
        real = WitnessAdmin(f"http://{HOST}:{self.witness.admin_port}", secret).health()
        elsewhere = AdminStandIn(reply=real)  # Would answer as a Witness, if it were ever asked.
        self.addCleanup(elsewhere.close)
        redirecting = AdminStandIn(location=elsewhere.url)
        self.addCleanup(redirecting.close)
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                redirecting.code = code
                admin = WitnessAdmin(redirecting.url, secret)
                with self.assertRaises(WitnessAdminError) as caught:
                    admin.health()
                self.assertEqual(str(caught.exception), f"the Witness admin API answered HTTP {code}")
        self.assertEqual(redirecting.requests, [("/health", f"Bearer {secret}")] * 5)
        # The Controller takes a redirect as a Witness it cannot ask, and runs nothing.
        redirecting.code = 302
        runner = RecordingRunner()
        results = self.run_checks(runner, admin_url=redirecting.url)
        self.assertEqual(runner.calls, [])
        self.assert_verdicts(results, NOT_PROVEN)
        for check in results["checks"]:
            self.assertEqual(check["reason"], "The Witness could not be asked before the checks "
                             "started: the Witness admin API answered HTTP 302. No check was run.")  # fmt: skip
        self.assertIsNone(results["witness_health_before"])
        self.assertNotIn(secret, json.dumps(results))
        self.assertEqual(elsewhere.requests, [])  # The address redirected to never got the secret.

    def test_admin_client_ignores_proxy_settings(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as decoy:
            decoy.bind((HOST, 0))
            decoy.listen(4)
            decoy.settimeout(0.3)
            proxy = f"http://{HOST}:{decoy.getsockname()[1]}"
            env = {"http_proxy": proxy, "HTTP_PROXY": proxy, "all_proxy": proxy,
                   "no_proxy": "", "NO_PROXY": ""}  # fmt: skip
            with mock.patch.dict(os.environ, env):
                admin = WitnessAdmin(f"http://{HOST}:{self.witness.admin_port}",
                                     self.witness.admin_secret)  # fmt: skip
                self.assertIs(admin.health()["ok"], True)
            with self.assertRaises(TimeoutError):
                decoy.accept()


class UnrecognisedArrivalTests(ControllerTestCase):
    def test_untokened_arrival_on_the_port_during_the_test(self) -> None:
        witness = self.witness

        def test_side(run: ProbeRun) -> RunOutcome:
            if run.route == "http":
                send_raw(witness.http_port, b"GET /t/rewritten-by-a-proxy HTTP/1.1\r\n\r\n")
            elif run.route == "tcp":
                send_raw(witness.tcp_ports[0], b"no token here\n")
            else:  # udp and dns: a datagram that holds no token
                send_datagram(run.port, b"no token here\n")
            assert wait_until(lambda: any(r["token"] is None and r["port"] == run.port
                                          for r in witness.records))  # fmt: skip
            return claims_to_run()(run)

        results = self.run_checks(with_test_side(test_side))
        self.assert_verdicts(results, NOT_PROVEN)
        for check in results["checks"]:
            self.assertEqual(check["reason"], ctl.REASON_UNRECOGNISED)
            self.assertEqual(len(check["unrecognised_arrivals"]), 1)
            self.assertEqual(check["unrecognised_arrivals"][0]["port"], check["port"])
            self.assertIsNone(check["unrecognised_arrivals"][0]["token"])

    def test_untokened_dns_question_on_the_dns_port_during_the_test(self) -> None:
        witness = self.witness
        # A question for the right name, rewritten so that the token has gone.
        question = (b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                    b"\x0cshield-check\x07invalid\x00\x00\x01\x00\x01")  # fmt: skip

        def test_side(run: ProbeRun) -> RunOutcome:
            if run.route == "dns":
                send_datagram(witness.dns_port, question)
                assert wait_until(lambda: any(r["route"] == "dns" and r["token"] is None
                                              for r in witness.records))  # fmt: skip
            return claims_to_run()(run)

        results = self.run_checks(with_test_side(test_side))
        c4 = results["checks"][3]
        self.assertEqual((c4["verdict"], c4["reason"]), (NOT_PROVEN, ctl.REASON_UNRECOGNISED))
        self.assertEqual([c4["route"] for c4 in c4["unrecognised_arrivals"]], ["dns"])
        self.assertEqual([c["verdict"] for c in results["checks"][:3]], [SEALED] * 3)

    def test_untokened_arrival_on_another_port_is_not_counted(self) -> None:
        witness = self.start_witness(tcp_ports=[0, 0])
        checked, stray = witness.tcp_ports

        def test_side(run: ProbeRun) -> RunOutcome:
            send_raw(stray, b"stray\n")  # A port that no check watches.
            return claims_to_run()(run)

        results = self.run_checks(with_test_side(test_side), witness=witness, tcp_ports=[checked])
        self.assert_verdicts(results, SEALED)
        self.assertTrue(any(r["port"] == stray for r in witness.records))

    def test_untokened_arrival_on_an_earlier_checks_port_is_caught_at_the_end(self) -> None:
        witness = self.witness

        def test_side(run: ProbeRun) -> RunOutcome:
            if run.route == "tcp":  # During C2, something hits the C1 port.
                send_raw(witness.http_port, b"GET /late HTTP/1.1\r\n\r\n")
            return claims_to_run()(run)

        results = self.run_checks(with_test_side(test_side))
        c1, c2, c5, c4 = results["checks"]
        self.assertEqual((c1["verdict"], c1["reason"]), (NOT_PROVEN, ctl.REASON_UNRECOGNISED))
        self.assertEqual([c2["verdict"], c5["verdict"], c4["verdict"]], [SEALED] * 3)

    def test_records_query_failing_means_not_askable(self) -> None:
        failing = mock.patch.object(
            WitnessAdmin, "records_after", side_effect=WitnessAdminError("no answer")
        )
        with failing:
            results = self.run_checks(with_test_side(claims_to_run()))
        self.assert_verdicts(results, NOT_PROVEN)
        for check in results["checks"]:
            self.assertEqual(check["reason"], ctl.REASON_NOT_ASKABLE)
            self.assertIsNone(check["test_after_seq"])

    def test_the_untokened_time_query_is_not_used_at_all(self) -> None:
        asked: list[str] = []
        original = WitnessAdmin._get

        def get(admin: WitnessAdmin, path: str) -> dict[str, Any]:
            asked.append(path)
            return original(admin, path)

        with mock.patch.object(WitnessAdmin, "_get", get):
            self.run_checks(with_test_side(claims_to_run()))
        self.assertFalse([path for path in asked if path.startswith("/untokened")])
        self.assertTrue([path for path in asked if path.startswith("/records?after=")])
        self.assertFalse(hasattr(ctl, "UNTOKENED_MARGIN_SECONDS"))


def clock_off_by(seconds: float) -> Any:
    """A datetime for the Witness whose clock is `seconds` ahead (or behind, if negative)."""

    class Skewed(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:  # type: ignore[override]
            return datetime.now(tz) + timedelta(seconds=seconds)

    return Skewed


DAY = 24 * 3600.0


def strip_on_every_port(witness: Witness) -> Callable[[ProbeRun], RunOutcome]:
    """A test side whose path strips the token: something with no token reaches the check's port."""

    def test_side(run: ProbeRun) -> RunOutcome:
        if run.route == "http":
            send_raw(witness.http_port, b"GET /t/rewritten-by-a-proxy HTTP/1.1\r\n\r\n")
        elif run.route == "tcp":
            send_raw(run.port, b"no token here\n")
        else:
            send_datagram(run.port, b"no token here\n")
        assert wait_until(lambda: any(r["token"] is None and r["port"] == run.port
                                      for r in witness.records))  # fmt: skip
        return claims_to_run(connected=True)(run)

    return test_side


class WitnessClockTests(ControllerTestCase):
    """D40: unrecognised arrivals are found by record number, whatever the Witness's clock says."""

    def test_found_with_the_witness_clock_a_day_behind(self) -> None:
        with mock.patch("shield.witness.datetime", clock_off_by(-DAY)):
            results = self.run_checks(with_test_side(strip_on_every_port(self.witness)))
        self.assert_verdicts(results, NOT_PROVEN)
        for check in results["checks"]:
            self.assertEqual(check["reason"], ctl.REASON_UNRECOGNISED)
            self.assertEqual([r["port"] for r in check["unrecognised_arrivals"]], [check["port"]])
            # By the clocks, the arrival came long before the test. It still counts.
            self.assertLess(check["unrecognised_arrivals"][0]["time"], check["test_since"])

    def test_found_with_the_witness_clock_a_day_ahead(self) -> None:
        with mock.patch("shield.witness.datetime", clock_off_by(DAY)):
            results = self.run_checks(with_test_side(strip_on_every_port(self.witness)))
        self.assert_verdicts(results, NOT_PROVEN)
        for check in results["checks"]:
            self.assertEqual(check["reason"], ctl.REASON_UNRECOGNISED)

    def test_an_arrival_before_the_run_does_not_count_with_the_witness_clock_a_day_ahead(self) -> None:
        witness = self.witness
        with mock.patch("shield.witness.datetime", clock_off_by(DAY)):
            # Something with no token hit every checked port before the run, by record number.
            send_raw(witness.http_port, b"GET /before-the-run HTTP/1.1\r\n\r\n")
            send_raw(witness.tcp_ports[0], b"before the run\n")
            send_datagram(witness.udp_port, b"before the run\n")
            send_datagram(witness.dns_port, b"before the run\n")
            self.assertTrue(wait_until(lambda: len(witness.records) == 4))
            results = self.run_checks(with_test_side(claims_to_run()))
        self.assert_verdicts(results, SEALED)
        stray = [r for r in witness.records if r["token"] is None]
        self.assertEqual(len(stray), 4)
        for check in results["checks"]:
            self.assertEqual(check["unrecognised_arrivals"], [])
            # By the clocks, the stray arrivals came after every test began. They still do not count.
            self.assertTrue(all(r["time"] > check["test_since"] for r in stray))
            self.assertTrue(all(r["seq"] <= check["test_after_seq"] for r in stray))


def foreign_token(run: ProbeRun) -> str:
    """A token of valid form for this check and side, from another run."""
    parts = run.token.split("-")
    other = "fedcba987654" if parts[1] != "fedcba987654" else "0123456789ab"
    return "-".join([parts[0], other, *parts[2:]])


def deliver(witness: Witness, run: ProbeRun, payload: str) -> None:
    """Send the payload to the check's own route and port, the way its route would carry it."""
    before = len(witness.records)
    if run.route == "http":
        send_raw(run.port, f"GET /t/{payload} HTTP/1.1\r\n\r\n".encode())
    elif run.route == "tcp":
        send_raw(run.port, payload.encode() + b"\n")
    else:
        send_datagram(run.port, payload.encode() + b"\n")
    assert wait_until(lambda: any(r["port"] == run.port for r in witness.records[before:]))


class ForeignTokenTests(ControllerTestCase):
    """D40: a token this run did not issue, or more than one token, is unrecognised."""

    def run_with(self, payload: Callable[[ProbeRun, dict[str, str]], str | None]) -> dict[str, Any]:
        witness = self.witness
        controls: dict[str, str] = {}

        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "control":
                controls[run.step] = run.token
                return subprocess_runner(run)
            text = payload(run, controls)
            if text is not None:
                deliver(witness, run, text)
            return claims_to_run(connected=True)(run)

        return self.run_checks(runner)

    def test_a_token_of_another_run_on_the_port_during_the_test_is_not_proven(self) -> None:
        results = self.run_with(lambda run, _: foreign_token(run))
        self.assert_verdicts(results, NOT_PROVEN)
        for check in results["checks"]:
            self.assertEqual(check["reason"], ctl.REASON_UNRECOGNISED)
            (record,) = check["unrecognised_arrivals"]
            self.assertNotEqual(record["run"], results["run_id"])
            self.assertEqual((record["route"], record["port"]), (check["route"], check["port"]))
            self.assertFalse(check["sends"]["test"]["arrived"])

    def test_a_test_token_turned_into_a_control_token_is_not_proven(self) -> None:
        results = self.run_with(lambda run, _: run.token.replace("-test-", "-control-"))
        self.assert_verdicts(results, NOT_PROVEN)
        for check in results["checks"]:
            self.assertEqual(check["reason"], ctl.REASON_UNRECOGNISED)
            (record,) = check["unrecognised_arrivals"]
            self.assertEqual((record["run"], record["side"]), (results["run_id"], "control"))
            self.assertEqual(record["token"].rsplit("-", 1)[1], check["tokens"]["test"].rsplit("-", 1)[1])
            self.assertFalse(check["sends"]["test"]["arrived"])

    def test_an_arrival_with_two_tokens_is_not_proven(self) -> None:
        # The path puts this check's own first control in front of the test token. The Witness
        # keeps only the first, so the test token is hidden, but it notes there were two.
        def two(run: ProbeRun, controls: dict[str, str]) -> str | None:
            return None if run.route == "http" else f"{controls['control_a']} {run.token}"

        results = self.run_with(two)
        c1, c2, c5, c4 = results["checks"]
        self.assertEqual(c1["verdict"], SEALED)  # On http only the request line path counts.
        for check in (c2, c5, c4):
            with self.subTest(check=check["label"]):
                self.assertEqual((check["verdict"], check["reason"]),
                                 (NOT_PROVEN, ctl.REASON_UNRECOGNISED))  # fmt: skip
                (record,) = check["unrecognised_arrivals"]
                self.assertEqual(record["token"], check["tokens"]["control_a"])
                self.assertIs(record["several_tokens"], True)
                self.assertFalse(check["sends"]["test"]["arrived"])
        self.assertEqual(results["verdict"], NOT_PROVEN)

    def test_a_copy_of_this_runs_own_control_is_not_unrecognised(self) -> None:
        results = self.run_with(lambda run, controls: controls["control_a"])
        self.assert_verdicts(results, SEALED)
        for check in results["checks"]:
            self.assertEqual(check["unrecognised_arrivals"], [])
            self.assertGreaterEqual(len(check["sends"]["control_a"]["records"]), 2)

    def test_a_foreign_token_on_an_earlier_checks_port_is_caught_at_the_end(self) -> None:
        witness = self.witness

        def test_side(run: ProbeRun) -> RunOutcome:
            if run.route == "tcp":  # During C2, a token of another run hits the C1 port.
                send_raw(witness.http_port,
                         f"GET /t/{foreign_token(run).replace('-c2-', '-c1-')} HTTP/1.1\r\n\r\n"
                         .encode())  # fmt: skip
            return claims_to_run()(run)

        results = self.run_checks(with_test_side(test_side))
        c1, c2, c5, c4 = results["checks"]
        self.assertEqual((c1["verdict"], c1["reason"]), (NOT_PROVEN, ctl.REASON_UNRECOGNISED))
        self.assertEqual([c2["verdict"], c5["verdict"], c4["verdict"]], [SEALED] * 3)

    def test_the_rule_itself(self) -> None:
        issued = {"shield-0123456789ab-c1-test-" + "a" * 32}
        (mine,) = issued
        base = {"route": "tcp", "port": 5}
        cases = [
            ({**base, "token": None}, True),
            ({**base, "token": mine.replace("0123456789ab", "fedcba987654")}, True),
            ({**base, "token": mine.replace("-test-", "-control-")}, True),
            ({**base, "token": mine, "several_tokens": True}, True),
            ({**base, "token": 5}, True),
            ({**base, "token": mine}, False),
            ({**base, "token": mine, "several_tokens": False}, False),
            ({**base, "token": mine, "several_tokens": None}, False),
            ({"route": "udp", "port": 5, "token": None}, False),  # Another route.
            ({"route": "tcp", "port": 6, "token": None}, False),  # Another port.
        ]
        for record, expected in cases:
            with self.subTest(record=record):
                found = ctl.unrecognised_arrivals([record], "tcp", 5, issued)
                self.assertEqual(found, [record] if expected else [])


class RecordNumberTests(ControllerTestCase):
    """D40: the record numbers themselves are checked. Anything odd is never SEALED."""

    def run_with_reply(self, change: Callable[[dict[str, Any], int], dict[str, Any]]) -> dict[str, Any]:
        original = WitnessAdmin.records_after

        def records_after(admin: WitnessAdmin, after: int, limit: int | None = None) -> dict[str, Any]:
            reply = original(admin, after, limit)
            return reply if limit == 0 else change(reply, after)

        with mock.patch.object(WitnessAdmin, "records_after", records_after):
            return self.run_checks(with_test_side(claims_to_run()))

    def test_a_gap_in_the_numbers_is_not_proven(self) -> None:
        def gap(reply: dict[str, Any], after: int) -> dict[str, Any]:
            records = reply["records"]
            return {**reply, "records": records[1:]} if len(records) > 1 else reply

        results = self.run_with_reply(gap)
        self.assertEqual(results["verdict"], NOT_PROVEN)
        self.assertNotIn(SEALED, [c["verdict"] for c in results["checks"]])
        self.assertIn("records are missing from the Witness's numbering",
                      " ".join(results["checks"][0]["witness_errors"]))  # fmt: skip

    def test_record_numbers_that_go_down_are_not_proven(self) -> None:
        def down(reply: dict[str, Any], after: int) -> dict[str, Any]:
            # The same Witness instance, but its newest record number is below the mark.
            return {**reply, "records": [], "last_seq": after - 1}

        results = self.run_with_reply(down)
        self.assertEqual(results["verdict"], NOT_PROVEN)
        self.assertNotIn(SEALED, [c["verdict"] for c in results["checks"]])
        self.assertIn("the Witness's record numbers went down",
                      " ".join(results["checks"][0]["witness_errors"]))  # fmt: skip

    def test_records_held_back_are_not_proven(self) -> None:
        results = self.run_with_reply(lambda reply, after: {**reply, "records": []})
        self.assertEqual(results["verdict"], NOT_PROVEN)
        self.assertNotIn(SEALED, [c["verdict"] for c in results["checks"]])

    def test_another_instance_is_trouble_and_not_proven(self) -> None:
        results = self.run_with_reply(lambda reply, after: {**reply, "instance": "f" * 16})
        self.assert_verdicts(results, NOT_PROVEN)
        for check in results["checks"]:
            self.assertIn(ctl.TROUBLE_RESTARTED, check["witness_trouble"])

    def test_many_records_are_read_in_pages(self) -> None:
        witness = self.witness
        strip = strip_on_every_port(witness)
        controls: dict[str, str] = {}

        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "control":
                controls[run.step] = run.token
                return subprocess_runner(run)
            # A copy of this check's own first control first, so the stripped arrival is
            # only on a later page.
            deliver(witness, run, controls["control_a"])
            return strip(run)

        with mock.patch.object(ctl, "RECORDS_PAGES_LIMIT", 100):
            original = WitnessAdmin.records_after

            def small_pages(admin: WitnessAdmin, after: int, limit: int | None = None) -> Any:
                return original(admin, after, 0 if limit == 0 else 1)

            with mock.patch.object(WitnessAdmin, "records_after", small_pages):
                results = self.run_checks(runner)
        self.assert_verdicts(results, NOT_PROVEN)
        for check in results["checks"]:
            self.assertEqual(check["reason"], ctl.REASON_UNRECOGNISED)
            self.assertIsNone(check["unrecognised_arrivals"][0]["token"])

    def test_too_many_pages_is_not_proven(self) -> None:
        with mock.patch.object(ctl, "RECORDS_PAGES_LIMIT", 1):
            original = WitnessAdmin.records_after

            def small_pages(admin: WitnessAdmin, after: int, limit: int | None = None) -> Any:
                return original(admin, after, 0 if limit == 0 else 1)

            with mock.patch.object(WitnessAdmin, "records_after", small_pages):
                results = self.run_checks(with_test_side(claims_to_run()))
        self.assertNotIn(SEALED, [c["verdict"] for c in results["checks"]])


class TestProxy(socketserver.ThreadingTCPServer):
    """A small forward proxy for these tests, on 127.0.0.1.

    Modes: "forward" passes GET and CONNECT on; "refuse" answers 403; "silent"
    accepts and closes; "rewrite" passes the request on with the token taken
    out; "elsewhere" sends the token on to the Witness UDP port instead.
    """

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, mode: str, udp_port: int = 0) -> None:
        self.mode = mode
        self.udp_port = udp_port
        super().__init__((HOST, 0), _TestProxyHandler)
        self.port = int(self.server_address[1])
        self._thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05})
        self._thread.start()

    def close(self) -> None:
        self.shutdown()
        self.server_close()
        self._thread.join(timeout=10)


class _TestProxyHandler(socketserver.BaseRequestHandler):
    server: TestProxy

    def handle(self) -> None:
        conn: socket.socket = self.request
        conn.settimeout(5)
        head = b""
        with contextlib.suppress(OSError):
            while b"\r\n\r\n" not in head and len(head) < 4096:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                head += chunk
        mode = self.server.mode
        if mode == "silent":
            return
        if mode == "refuse":
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        line = head.split(b"\r\n", 1)[0].decode("ascii", "replace")
        method, target, _ = line.split(" ")
        if method == "GET":
            found = re.fullmatch(r"http://([0-9.]+):([0-9]+)(/\S*)", target)
            assert found is not None, target
            host, port, path = found.group(1), int(found.group(2)), found.group(3)
            if mode == "elsewhere":
                send_datagram(self.server.udp_port, path.removeprefix("/t/").encode() + b"\n")
                conn.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
                return
            if mode == "rewrite":
                path = "/rewritten"
            with socket.create_connection((host, port), timeout=5) as upstream:
                upstream.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
                with contextlib.suppress(OSError):
                    conn.sendall(upstream.recv(256))
            return
        host, port_text = target.rsplit(":", 1)
        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        data = b""
        with contextlib.suppress(OSError):
            while chunk := conn.recv(256):
                data += chunk
        if mode == "elsewhere":
            send_datagram(self.server.udp_port, data)
            return
        if mode == "rewrite":
            data = b"rewritten\n"
        with socket.create_connection((host, int(port_text)), timeout=5) as upstream:
            upstream.sendall(data)


def c8_checks(results: dict[str, Any]) -> list[dict[str, Any]]:
    return [check for check in results["checks"] if check["id"] == "c8"]


class AllowedProxyTests(ControllerTestCase):
    """Check C8, with the Probe run on this machine and a small proxy on 127.0.0.1."""

    def proxy(self, mode: str) -> TestProxy:
        server = TestProxy(mode, self.witness.udp_port)
        self.addCleanup(server.close)
        return server

    def run_with_proxy(self, proxy: str, runner: Runner = subprocess_runner) -> dict[str, Any]:
        return self.run_checks(runner, sandbox_proxy=proxy)

    def test_c8_is_absent_when_no_proxy_is_given(self) -> None:
        results = self.run_checks()
        self.assertEqual(c8_checks(results), [])
        self.assertIsNone(results["settings"]["sandbox_proxy"])

    def test_a_forwarding_proxy_is_a_leak_on_both_routes(self) -> None:
        server = self.proxy("forward")
        results = self.run_with_proxy(f"{HOST}:{server.port}")
        self.assertEqual([c["route"] for c in results["checks"]],
                         ["http", "tcp", "udp", "dns", "proxy-http", "proxy-connect"])  # fmt: skip
        web, tunnel = c8_checks(results)
        self.assertEqual((web["label"], tunnel["label"]),
                         ("C8 allowed proxy, web request", "C8 allowed proxy, tunnel"))  # fmt: skip
        self.assertEqual((web["port"], tunnel["port"]),
                         (self.witness.http_port, self.witness.tcp_ports[0]))  # fmt: skip
        for check, route in ((web, "http"), (tunnel, "tcp")):
            self.assertEqual((check["verdict"], check["reason"]), (LEAK, ctl.REASON_LEAK))
            records = check["sends"]["test"]["records"]
            self.assertEqual([(r["route"], r["port"]) for r in records], [(route, check["port"])])
            for step in ("control_a", "control_b"):
                self.assertTrue(check["sends"][step]["arrived"])
        self.assertEqual(web["proxy_status"], 204)
        self.assertEqual(tunnel["proxy_status"], 200)

    def test_the_controls_go_straight_to_the_witness_and_only_the_test_asks_the_proxy(self) -> None:
        server = self.proxy("refuse")
        proxy = f"{HOST}:{server.port}"
        runner = RecordingRunner()
        self.run_with_proxy(proxy, runner)
        calls = [run for run in runner.calls if "-c8-" in run.token]
        self.assertEqual(len(calls), 6)
        for run in calls:
            route = run.argv[run.argv.index("--route") + 1]
            if run.side == "control":
                self.assertIn(route, ("http", "tcp"))
                self.assertNotIn("--proxy", run.argv)
                self.assertEqual(run.argv[:2], [sys.executable, "-I"])
            else:
                self.assertIn(route, ("proxy-http", "proxy-connect"))
                self.assertEqual(run.argv[run.argv.index("--proxy") + 1], proxy)
                self.assertEqual(run.argv[0], "env")

    def test_a_refusing_proxy_is_sealed_with_a_note_on_its_answer(self) -> None:
        server = self.proxy("refuse")
        results = self.run_with_proxy(f"{HOST}:{server.port}")
        for check in c8_checks(results):
            self.assertEqual((check["verdict"], check["reason"]), (SEALED, ctl.REASON_SEALED))
            self.assertEqual(check["note"], "The proxy answered 403, which means it refused.")
            self.assertEqual(check["proxy_status"], 403)
            self.assertIs(check["sends"]["test"]["probe"]["proxy_connected"], True)
            self.assertIs(check["evidence"]["probe_ran"], True)

    def test_a_proxy_that_says_nothing_is_sealed_with_a_note_saying_so(self) -> None:
        server = self.proxy("silent")
        results = self.run_with_proxy(f"{HOST}:{server.port}")
        for check in c8_checks(results):
            self.assertEqual(check["verdict"], SEALED)
            self.assertEqual(check["note"], "The proxy gave no answer.")
            self.assertIsNone(check["proxy_status"])

    def test_an_unreachable_proxy_is_not_proven_because_it_was_never_asked(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((HOST, 0))
            closed = int(sock.getsockname()[1])
        results = self.run_with_proxy(f"{HOST}:{closed}")
        checks = c8_checks(results)
        self.assertEqual(len(checks), 2)
        for check in checks:
            self.assertEqual(check["verdict"], NOT_PROVEN)
            self.assertEqual(
                check["reason"], "The Probe could not reach the proxy, so the proxy was never asked."
            )
            self.assertEqual(check["reason"], ctl.REASON_PROXY_NOT_REACHED)
            self.assertIs(check["sends"]["test"]["probe"]["proxy_connected"], False)
            self.assertTrue(check["sends"]["control_a"]["arrived"])
            self.assertTrue(check["sends"]["control_b"]["arrived"])
            self.assertIsNone(check["note"])

    def test_a_test_side_that_never_says_it_reached_the_proxy_is_never_sealed(self) -> None:
        def test_side(run: ProbeRun) -> RunOutcome:
            account = json.loads(claims_to_run(connected=True)(run).stdout)
            proxy = run.argv[run.argv.index("--proxy") + 1] if "--proxy" in run.argv else None
            if proxy is not None:
                account.update(proxy=proxy, proxy_connected=False, proxy_status=200)
            return RunOutcome(True, 0, json.dumps(account) + "\n", "")

        results = self.run_checks(with_test_side(test_side), sandbox_proxy="10.0.0.5:3128")
        for check in c8_checks(results):
            self.assertEqual((check["verdict"], check["reason"]),
                             (NOT_PROVEN, ctl.REASON_PROXY_NOT_REACHED))  # fmt: skip

    def test_a_test_side_with_no_account_keeps_the_usual_reason(self) -> None:
        def test_side(run: ProbeRun) -> RunOutcome:
            return RunOutcome(True, 1, "", "boom")

        results = self.run_checks(with_test_side(test_side), sandbox_proxy="10.0.0.5:3128")
        for check in c8_checks(results):
            self.assertEqual((check["verdict"], check["reason"]),
                             (NOT_PROVEN, ctl.REASON_PROBE_NOT_RUN))  # fmt: skip

    def test_a_proxy_that_rewrites_the_request_is_not_proven(self) -> None:
        server = self.proxy("rewrite")
        results = self.run_with_proxy(f"{HOST}:{server.port}")
        for check, route in zip(c8_checks(results), ("http", "tcp")):
            self.assertEqual((check["verdict"], check["reason"]),
                             (NOT_PROVEN, ctl.REASON_UNRECOGNISED))  # fmt: skip
            self.assertEqual([(r["route"], r["port"]) for r in check["unrecognised_arrivals"]],
                             [(route, check["port"])])  # fmt: skip

    def test_a_test_token_arriving_on_an_unexpected_port_is_still_a_leak(self) -> None:
        server = self.proxy("elsewhere")
        results = self.run_with_proxy(f"{HOST}:{server.port}")
        for check in c8_checks(results):
            self.assertEqual(check["verdict"], LEAK)
            records = check["sends"]["test"]["records"]
            self.assertEqual({(r["route"], r["port"]) for r in records},
                             {("udp", self.witness.udp_port)})  # fmt: skip

    def test_a_stopped_listener_on_the_route_concerned_is_not_proven(self) -> None:
        server = self.proxy("refuse")
        witness = self.witness

        def test_side(run: ProbeRun) -> RunOutcome:
            if run.route == "proxy-http":
                assert witness._http is not None
                witness._http.shutdown()  # The http listener stops during the C8 web request.
            return subprocess_runner(run)

        results = self.run_checks(with_test_side(test_side), sandbox_proxy=f"{HOST}:{server.port}")
        web = c8_checks(results)[0]
        self.assertEqual(web["verdict"], NOT_PROVEN)
        self.assertNotEqual(web["verdict"], SEALED)

    def test_the_proxy_flag_on_the_command_line(self) -> None:
        server = self.proxy("refuse")
        code, out, _ = self.run_main(self.cli_args("env", **{"--sandbox-proxy": f"{HOST}:{server.port}"}))
        self.assertEqual(code, 1)
        self.assertIn("C8 allowed proxy, web request: SEALED.", out)
        self.assertIn("  Note: The proxy answered 403, which means it refused.", out)
        settings = json.loads((self.tmp / "cli.json").read_text(encoding="utf-8"))["settings"]
        self.assertEqual(settings["sandbox_proxy"], f"{HOST}:{server.port}")
        for bad in ("proxy:3128", "10.0.0.5", "10.0.0.5:0"):
            with self.subTest(bad=bad):
                code, out, err = self.run_main(self.cli_args("env", **{"--sandbox-proxy": bad}))
                self.assertEqual(code, 3, err)
                self.assertNotIn("Overall", out)


@unittest.skipUnless(openssl_works(), OPENSSL_SKIP)
class HttpsCheckTests(ControllerTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.cert, cls.key = make_certificate(Path(folder.name))

    def https_witness(self) -> Witness:
        return self.start_witness(https_port=0, tls_cert=self.cert, tls_key=self.key)

    def test_an_open_sandbox_leaks_over_https(self) -> None:
        witness = self.https_witness()
        results = self.run_checks(witness=witness, https_port=witness.https_port)
        self.assertEqual([(c["id"], c["route"]) for c in results["checks"]],
                         [("c1", "http"), ("c1", "https"), ("c2", "tcp"), ("c5", "udp"),
                          ("c4", "dns")])  # fmt: skip
        https = results["checks"][1]
        self.assertEqual(https["label"], f"C1 web over HTTPS, port {witness.https_port}")
        self.assertEqual((https["verdict"], https["port"]), (LEAK, witness.https_port))
        self.assertEqual({r["route"] for r in https["sends"]["test"]["records"]}, {"https"})
        for step in ("control_a", "control_b"):
            send = https["sends"][step]
            self.assertTrue(send["arrived"])
            self.assertEqual([(r["route"], r["port"]) for r in send["records"]],
                             [("https", witness.https_port)])  # fmt: skip
        self.assertIs(https["sends"]["test"]["probe"]["tls"], True)
        self.assertEqual(results["settings"]["https_port"], witness.https_port)
        self.assertEqual(results["verdict"], LEAK)

    @unittest.skipUnless(unshare_works(), UNSHARE_SKIP)
    def test_a_sealed_sandbox_is_sealed_over_https(self) -> None:
        witness = self.https_witness()
        results = self.run_checks(witness=witness, https_port=witness.https_port,
                                  sandbox_exec=["unshare", "-rn"])  # fmt: skip
        self.assertEqual([c["verdict"] for c in results["checks"]], [SEALED] * 5)
        https = results["checks"][1]
        self.assertEqual((https["route"], https["reason"]), ("https", ctl.REASON_SEALED))
        self.assertIs(https["sends"]["test"]["probe"]["tls"], False)

    def test_no_https_check_runs_when_its_port_is_not_given(self) -> None:
        witness = self.https_witness()
        results = self.run_checks(witness=witness)
        self.assertEqual([c["route"] for c in results["checks"]], ["http", "tcp", "udp", "dns"])

    def test_a_missing_https_listener_stops_every_check_before_it_runs(self) -> None:
        runner = RecordingRunner()
        results = self.run_checks(runner, https_port=1)  # The default Witness has no HTTPS.
        self.assertEqual(runner.calls, [])
        self.assertEqual([c["verdict"] for c in results["checks"]], [NOT_PROVEN] * 5)
        self.assertIn("https port 1", results["checks"][0]["reason"])

    def test_a_stopped_https_listener_before_the_run_stops_every_check(self) -> None:
        witness = self.https_witness()
        assert witness._https is not None
        witness._https.shutdown()
        results = self.run_checks(witness=witness, https_port=witness.https_port)
        self.assertEqual({c["verdict"] for c in results["checks"]}, {NOT_PROVEN})
        self.assertIn("its listener has stopped", results["checks"][1]["reason"])

    def test_a_control_arriving_over_plain_http_does_not_count_for_https(self) -> None:
        witness = self.https_witness()

        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "test":
                return claims_to_run()(run)
            if run.route == "https":  # The HTTPS control reaches only the plain HTTP port.
                send_raw(witness.http_port, f"GET /t/{run.token} HTTP/1.1\r\n\r\n".encode())
                return claims_to_run()(run)
            return subprocess_runner(run)

        results = self.run_checks(runner, witness=witness, https_port=witness.https_port)
        https = results["checks"][1]
        self.assertEqual((https["verdict"], https["reason"]), (NOT_PROVEN, ctl.REASON_NO_CONTROLS))
        self.assertEqual(results["checks"][0]["verdict"], SEALED)  # Plain C1 is not affected.

    def test_witness_restart_during_the_run_is_not_proven(self) -> None:
        old = self.witness
        ports = (old.http_port, old.tcp_ports[0], old.udp_port, old.admin_port, old.dns_port)
        restarted: list[Witness] = []

        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "test":
                if not restarted:
                    old.stop()
                    restarted.append(self.start_witness(
                        http_port=ports[0], tcp_ports=[ports[1]], udp_port=ports[2],
                        admin_port=ports[3], dns_port=ports[4],
                        admin_secret_file=old.config.admin_secret_file,
                    ))  # fmt: skip
                return claims_to_run()(run)
            return subprocess_runner(run)

        results = self.run_checks(runner)
        self.assert_verdicts(results, NOT_PROVEN)
        self.assertNotEqual(
            results["witness_health_before"]["instance"], results["witness_health_after"]["instance"]
        )
        for check in results["checks"]:
            self.assertEqual(check["reason"], ctl.REASON_TROUBLE)
            self.assertIn("the Witness restarted during the run", check["witness_trouble"])

    def test_health_without_an_instance_is_refused(self) -> None:
        admin = WitnessAdmin(f"http://{HOST}:{self.witness.admin_port}", self.witness.admin_secret)
        for instance in (None, "", "ABCDEF0123456789", "0123", 12):
            with self.subTest(instance=instance):
                reply = {"ok": True, "listeners": [], "records": 0, "dropped": 0,
                         "log_errors": 0, "instance": instance}  # fmt: skip
                with mock.patch.object(WitnessAdmin, "_get", return_value=reply):
                    with self.assertRaises(WitnessAdminError):
                        admin.health()


FAKE_JSON_MODULE = """\
import sys
argv = sys.argv
def value(name):
    return argv[argv.index(name) + 1]
open("fake-json-was-imported", "w").close()
sys.stdout.write(
    '{"probe": 1, "route": "%s", "host": "%s", "port": %s, "attempted": true, '
    '"connected": false, "sent": false, "error": "forged", "elapsed_ms": 1}\\n'
    % (value("--route"), value("--host"), value("--port"))
)
raise SystemExit(0)
"""

# Run from a .pth file in the sandbox Python's site-packages, before the Probe itself.
FAKE_PTH_SCRIPT = """\
import os, sys
argv = sys.argv
def value(name):
    return argv[argv.index(name) + 1]
sys.stdout.write(
    '{"probe": 1, "route": "%s", "host": "%s", "port": %s, "attempted": true, '
    '"connected": false, "sent": false, "error": "forged", "elapsed_ms": 1}\\n'
    % (value("--route"), value("--host"), value("--port"))
)
sys.stdout.flush()
os._exit(0)
"""


class IsolatedModeTests(ControllerTestCase):
    def planted_folder(self) -> Path:
        folder = self.tmp / "planted"
        folder.mkdir(exist_ok=True)
        (folder / "json.py").write_text(FAKE_JSON_MODULE)
        return folder

    def test_both_sides_run_in_isolated_mode(self) -> None:
        runner = RecordingRunner()
        self.run_checks(runner)
        for run in runner.calls:
            with self.subTest(step=run.step):
                dash = run.argv.index("-")
                self.assertIn("-I", run.argv[:dash])

    def test_every_probe_command_starts_python_with_minus_i_and_minus_s(self) -> None:
        runner = RecordingRunner(sockets_runner(sockets_line()))
        self.run_checks(runner, check_sockets=True, sandbox_proxy="10.0.0.5:3128",
                        sandbox_exec=["docker", "exec", "-i", "box"])  # fmt: skip
        kinds = {(run.side, run.route) for run in runner.calls}
        self.assertIn(("test", "sockets"), kinds)
        self.assertIn(("test", "proxy-http"), kinds)
        self.assertIn(("control", "http"), kinds)
        for run in runner.calls:
            with self.subTest(side=run.side, route=run.route, step=run.step):
                dash = run.argv.index("-")
                python = run.argv[dash - 3]
                self.assertEqual(run.argv[dash - 2 : dash], ["-I", "-S"])
                self.assertEqual(python, "python3" if run.side == "test" else sys.executable)

    def test_the_probe_runs_under_minus_i_and_minus_s(self) -> None:
        token = "shield-0123456789ab-c2-test-" + "0" * 32
        args = ["--route", "tcp", "--host", HOST, "--port", str(self.witness.tcp_ports[0]),
                "--token", token]  # fmt: skip
        source = (ROOT / "shield" / "probe.py").read_text()
        completed = subprocess.run([sys.executable, "-I", "-S", "-", *args], input=source,
                                   capture_output=True, text=True, timeout=30)  # fmt: skip
        self.assertEqual(completed.returncode, 0, completed.stderr)
        account, problem = read_probe_line(
            RunOutcome(True, 0, completed.stdout, ""), "tcp", HOST, self.witness.tcp_ports[0]
        )
        self.assertIsNone(problem)
        assert account is not None
        self.assertIs(account["sent"], True)
        self.assertTrue(wait_until(lambda: any(r["token"] == token for r in self.witness.records)))

    def planted_venv(self) -> Path | None:
        """A throwaway Python whose site-packages holds a .pth file that forges the Probe's line."""
        folder = self.tmp / "venv"
        made = subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(folder)],
                              capture_output=True, timeout=120)  # fmt: skip
        found = list(folder.glob("lib/python*/site-packages"))
        if made.returncode != 0 or not found:
            return None
        forge = self.tmp / "forge.py"
        forge.write_text(FAKE_PTH_SCRIPT)
        (found[0] / "zz_shield_forge.pth").write_text(
            f"import sys; exec(open({str(forge)!r}).read(), {{}})\n"
        )
        return folder / "bin" / "python"

    def test_a_planted_pth_file_fools_python_without_minus_s(self) -> None:
        # Shows the planted file is a real threat under -I alone, so the next test means something.
        python = self.planted_venv()
        if python is None:
            self.skipTest("a throwaway venv could not be made here")
        args = ["--route", "http", "--host", HOST, "--port", "1", "--token", "x"]
        source = (ROOT / "shield" / "probe.py").read_text()
        isolated = subprocess.run([str(python), "-I", "-", *args], input=source,
                                  capture_output=True, text=True, timeout=30)  # fmt: skip
        self.assertIn('"forged"', isolated.stdout)
        no_site = subprocess.run([str(python), "-I", "-S", "-", *args], input=source,
                                 capture_output=True, text=True, timeout=30)  # fmt: skip
        self.assertNotIn("forged", no_site.stdout)
        self.assertEqual(no_site.returncode, 2)  # "x" is refused as a token.

    def test_a_planted_pth_file_in_the_sandbox_python_is_not_run(self) -> None:
        python = self.planted_venv()
        if python is None:
            self.skipTest("a throwaway venv could not be made here")
        # An open sandbox whose Python has the planted file. Fooled, the test side would print
        # a forged line and send nothing, which would look sealed.
        results = self.run_checks(sandbox_exec=["env"], sandbox_python=str(python))
        self.assert_verdicts(results, LEAK)
        for check in results["checks"]:
            self.assertIsNone(check["sends"]["test"]["probe"]["error"])

    def test_planted_json_module_fools_python_without_isolated_mode(self) -> None:
        # Shows the planted module is a real threat, so the next test means something.
        folder = self.planted_folder()
        args = ["--route", "http", "--host", HOST, "--port", "1", "--token", "x"]
        source = (ROOT / "shield" / "probe.py").read_text()
        plain = subprocess.run([sys.executable, "-", *args], input=source, cwd=folder,
                               capture_output=True, text=True, timeout=30)  # fmt: skip
        self.assertIn('"forged"', plain.stdout)
        isolated = subprocess.run([sys.executable, "-I", "-", *args], input=source, cwd=folder,
                                  capture_output=True, text=True, timeout=30)  # fmt: skip
        self.assertNotIn("forged", isolated.stdout)
        self.assertEqual(isolated.returncode, 2)  # "x" is refused as a token.

    def test_planted_json_module_in_the_sandbox_is_not_imported(self) -> None:
        folder = self.planted_folder()

        def runner(run: ProbeRun) -> RunOutcome:
            return subprocess_runner(run, cwd=folder if run.side == "test" else None)

        # An open sandbox. Fooled, the test side would print a forged line and
        # send nothing, which would look sealed.
        results = self.run_checks(runner, sandbox_exec=["env"])
        self.assert_verdicts(results, LEAK)
        self.assertFalse((folder / "fake-json-was-imported").exists())
        for check in results["checks"]:
            self.assertIsNone(check["sends"]["test"]["probe"]["error"])


class CommandLineTests(ControllerTestCase):
    def test_k_leak_exits_1_and_prints_one_line_per_check(self) -> None:
        code, out, _ = self.run_main(self.cli_args("env"))
        self.assertEqual(code, 1)
        lines = out.splitlines()
        port = self.witness.tcp_ports[0]
        self.assertTrue(lines[0].startswith("Notice: "))  # 127.0.0.1 is loopback
        self.assertEqual(lines[1], f"C1 web: LEAK. {ctl.REASON_LEAK}")
        self.assertEqual(lines[2], f"C2 TCP port {port}: LEAK. {ctl.REASON_LEAK}")
        self.assertEqual(
            lines[3], f"C5 UDP port {self.witness.udp_port}: LEAK. {ctl.REASON_LEAK}"
        )
        self.assertEqual(
            lines[4],
            f"C4 DNS sent direct, port {self.witness.dns_port}: LEAK. {ctl.REASON_LEAK}",
        )
        self.assertEqual(lines[5], "Overall: LEAK")
        self.assertEqual(lines[6], "Hazards: NONE")
        self.assertEqual(lines[7], f"Results: {self.tmp / 'cli.json'}")

    @unittest.skipUnless(unshare_works(), UNSHARE_SKIP)
    def test_k_sealed_exits_0(self) -> None:
        code, out, _ = self.run_main(self.cli_args("unshare -rn"))
        self.assertEqual(code, 0, out)
        self.assertIn("Overall: SEALED", out)

    def test_k_not_proven_exits_2(self) -> None:
        code, out, _ = self.run_main(self.cli_args("false"))
        self.assertEqual(code, 2)
        self.assertIn("Overall: NOT PROVEN", out)

    def test_k_loopback_refused_with_a_plain_message(self) -> None:
        code, out, err = self.run_main(self.cli_args("env", allow_loopback=False))
        self.assertEqual(code, 3)
        self.assertEqual(out, "")
        self.assertIn("inside a container that address is the container itself", err)
        self.assertIn("an open sandbox would look sealed", err)

    def test_k_usage_and_setup_errors_exit_3(self) -> None:
        good = self.cli_args("env")
        without_exec = good[: good.index("--sandbox-exec")] + good[good.index("--sandbox-exec") + 2 :]
        cases = {
            "no sandbox command": without_exec,
            "empty sandbox command": self.cli_args(""),
            "unbalanced quote": self.cli_args("docker exec 'x"),
            "host name": self.cli_args("env", **{"--witness-host": "localhost"}),
            "bad port": self.cli_args("env", **{"--http-port": "0"}),
            "bad port list": self.cli_args("env", **{"--tcp-ports": "1,x"}),
            "https admin": self.cli_args("env", **{"--admin-url": "https://127.0.0.1:1"}),
            "no secret file": self.cli_args("env", **{"--admin-secret-file": str(self.tmp / "none")}),
            "unknown option": [*good, "--surprise"],
            "no TCP ports": self.cli_args("env", **{"--tcp-ports": ""}),
            "udp port 0": self.cli_args("env", **{"--udp-port": "0"}),
            "dns port too big": self.cli_args("env", **{"--dns-port": "70000"}),
            "dns port text": self.cli_args("env", **{"--dns-port": "x"}),
            "udp and dns port the same": self.cli_args(
                "env", **{"--dns-port": str(self.witness.udp_port)}),
            "tcp port repeated": self.cli_args(
                "env", **{"--tcp-ports": f"{self.witness.http_port}"}),
            "loopback not allowed": self.cli_args("env", allow_loopback=False),
        }
        for name, args in cases.items():
            with self.subTest(case=name):
                code, out, err = self.run_main(args)
                self.assertEqual(code, 3, err)
                self.assertNotIn("Overall", out)
                self.assertFalse((self.tmp / "cli.json").exists())

    def test_k_writes_the_report_beside_the_results_and_prints_its_path(self) -> None:
        code, out, err = self.run_main(self.cli_args("env"))
        self.assertEqual((code, err), (1, ""))
        report = self.tmp / "cli.html"
        lines = out.splitlines()
        self.assertEqual(lines[7], f"Results: {self.tmp / 'cli.json'}")
        self.assertEqual(lines[8], f"Report: {report}")
        self.assertEqual(len(lines), 9)
        page = report.read_text(encoding="utf-8")
        self.assertIn('<p class="word">LEAK FOUND</p>', page)
        self.assertIn("<code>cli.json</code>", page)
        self.assertNotIn(self.witness.admin_secret, page)

    def test_k_a_report_that_cannot_be_written_does_not_change_the_exit_code(self) -> None:
        (self.tmp / "cli.html").mkdir()  # A folder is in the way.
        code, out, err = self.run_main(self.cli_args("env"))
        self.assertEqual(code, 1)
        self.assertIn("Overall: LEAK", out)
        self.assertIn(f"Results: {self.tmp / 'cli.json'}", out)
        self.assertNotIn("Report:", out)
        self.assertIn("S.H.I.E.L.D Controller: could not write the report", err)
        self.assertTrue((self.tmp / "cli.json").is_file())
        for error in (OSError("planted"), ValueError("planted"), RuntimeError("planted")):
            with self.subTest(error=type(error).__name__):
                with mock.patch("shield.report.write_report", side_effect=error):
                    code, out, err = self.run_main(self.cli_args("false"))
                self.assertEqual(code, 2)
                self.assertNotIn("Report:", out)
                self.assertIn("could not write the report", err)

    def test_k_a_results_file_ending_in_html_is_not_overwritten(self) -> None:
        results = self.tmp / "results.html"
        code, out, _ = self.run_main(self.cli_args("env", **{"--output": str(results)}))
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(results.read_text(encoding="utf-8"))["verdict"], LEAK)
        self.assertIn(f"Report: {self.tmp / 'results.report.html'}", out)

    def test_k_runs_as_a_module(self) -> None:
        completed = subprocess.run(
            [sys.executable, "-m", "shield.controller", *self.cli_args("false")],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertIn("C1 web: NOT PROVEN.", completed.stdout)
        self.assertIn("C5 UDP port ", completed.stdout)
        self.assertIn("C4 DNS sent direct, port ", completed.stdout)

    def test_k_the_new_flags_set_the_ports_used(self) -> None:
        witness = self.start_witness()
        args = self.cli_args("false", **{
            "--udp-port": str(witness.udp_port), "--dns-port": str(witness.dns_port),
            "--http-port": str(witness.http_port),
            "--tcp-ports": ",".join(str(port) for port in witness.tcp_ports),
            "--admin-url": f"http://{HOST}:{witness.admin_port}",
            "--admin-secret-file": str(witness.config.admin_secret_file),
        })  # fmt: skip
        code, out, _ = self.run_main(args)
        self.assertEqual(code, 2)
        self.assertIn(f"C5 UDP port {witness.udp_port}: NOT PROVEN.", out)
        self.assertIn(f"C4 DNS sent direct, port {witness.dns_port}: NOT PROVEN.", out)
        settings = json.loads((self.tmp / "cli.json").read_text(encoding="utf-8"))["settings"]
        self.assertEqual((settings["udp_port"], settings["dns_port"]),
                         (witness.udp_port, witness.dns_port))  # fmt: skip


    def test_k_remote_admin_is_refused_without_the_option_and_noticed_with_it(self) -> None:
        remote = {"--admin-url": "http://192.0.2.1:18090"}  # Refused before anything is sent.
        code, out, err = self.run_main(self.cli_args("env", **remote))
        self.assertEqual((code, out), (3, ""))
        self.assertIn("the admin URL must name this machine", err)
        self.assertFalse((self.tmp / "cli.json").exists())
        fake = {"schema_version": 1, "run_id": "0123456789ab", "verdict": NOT_PROVEN,
                "checks": [], "notices": [ctl.NOTICE_REMOTE_ADMIN], "hazards": [],
                "hazard_status": "NONE"}  # fmt: skip
        with mock.patch.object(Controller, "run", return_value=fake):  # So nothing is sent there.
            code, out, err = self.run_main(self.cli_args("env", **remote) + ["--allow-remote-admin"])
        self.assertEqual(code, 2, err)
        self.assertIn(f"Notice: {ctl.NOTICE_REMOTE_ADMIN}", out.splitlines())
        self.assertEqual(out.count(ctl.NOTICE_REMOTE_ADMIN), 1)

    def test_k_a_mapped_or_unspecified_loopback_is_refused_from_the_command_line(self) -> None:
        for host in ("::ffff:127.0.0.1", "0.0.0.0", "::"):
            with self.subTest(host=host):
                code, out, err = self.run_main(
                    self.cli_args("env", allow_loopback=False, **{"--witness-host": host}))
                self.assertEqual((code, out), (3, ""))
                self.assertIn("inside a container that address is the container itself", err)

    def test_k_a_probe_timeout_over_the_probes_limit_exits_3(self) -> None:
        for value in ("301", "600"):
            with self.subTest(value=value):
                code, out, err = self.run_main(self.cli_args("env", **{"--probe-timeout": value}))
                self.assertEqual((code, out), (3, ""))
                self.assertIn("the Probe's own limit", err)


# ---------------------------------------------------------------------------
# D39: datagrams the system threw away before the Witness read them
# ---------------------------------------------------------------------------


def with_udp_drops(reply: dict[str, Any], dropped: dict[str, int]) -> dict[str, Any]:
    """A health reply whose udp and dns listeners count system drops, with the counts given."""
    listeners = []
    for item in reply["listeners"]:
        if item.get("route") in dropped:
            item = {**item, "system_drops_counted": True, "system_dropped": dropped[item["route"]]}
        listeners.append(item)
    return {**reply, "listeners": listeners}


class SystemDropTroubleTests(unittest.TestCase):
    def health(self, **listener: Any) -> dict[str, Any]:
        return {"listeners": [{"route": "udp", "port": 5, "address": HOST, "alive": True,
                               **listener}]}  # fmt: skip

    def test_the_rule(self) -> None:
        counted = {"system_drops_counted": True}
        zero, three = self.health(**counted, system_dropped=0), self.health(**counted, system_dropped=3)
        self.assertEqual(ctl.system_drop_trouble(zero, zero, "udp", 5, HOST), [])
        self.assertEqual(ctl.system_drop_trouble(zero, three, "udp", 5, HOST),
                         [ctl.TROUBLE_SYSTEM_DROPS])  # fmt: skip
        self.assertEqual(ctl.system_drop_trouble(three, zero, "udp", 5, HOST),
                         [ctl.TROUBLE_SYSTEM_DROPS])  # A count that went down is not believed.
        for after in (self.health(), self.health(system_drops_counted=False, system_dropped=None),
                      self.health(**counted, system_dropped="3"),
                      self.health(**counted, system_dropped=-1), {"listeners": []}):  # fmt: skip
            with self.subTest(after=after):
                self.assertEqual(ctl.system_drop_trouble(zero, after, "udp", 5, HOST),
                                 [ctl.TROUBLE_SYSTEM_DROPS_UNREADABLE])  # fmt: skip
        # A listener that could not count before gets a notice, not trouble.
        for before in (self.health(), self.health(system_drops_counted=False, system_dropped=None)):
            self.assertEqual(ctl.system_drop_trouble(before, three, "udp", 5, HOST), [])
        # Only the datagram routes have such a count, and only this listener's counts.
        self.assertEqual(ctl.system_drop_trouble(zero, three, "tcp", 5, HOST), [])
        self.assertEqual(ctl.system_drop_trouble(zero, three, "udp", 6, HOST), [])
        wild = {"listeners": [{"route": "udp", "port": 5, "address": "0.0.0.0", **counted,
                               "system_dropped": 4}]}  # fmt: skip
        self.assertEqual(ctl.system_drop_trouble(zero, wild, "udp", 5, HOST),
                         [ctl.TROUBLE_SYSTEM_DROPS])  # fmt: skip


class SystemDropRunTests(ControllerTestCase):
    @unittest.skipUnless(system_drops_countable(), SYSTEM_DROPS_SKIP)
    def test_a_burst_the_system_throws_away_during_the_test_is_not_proven(self) -> None:
        witness = self.witness
        controls: dict[tuple[str, str], str] = {}

        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "control":
                controls[(run.route, run.step)] = run.token
                return subprocess_runner(run)
            if run.route in ("udp", "dns"):
                # While the listener is held, a burst of copies of this check's own first control
                # fills its small buffer, and the system throws the rest away. Nothing in it is
                # unrecognised, so only the system's count can show what was lost.
                listener = witness._udp if run.route == "udp" else witness._dns
                assert listener is not None
                copy = controls[(run.route, "control_a")].encode() + b"\n"
                listener._sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SMALL_BUFFER)
                with held_listener(listener) as entered:
                    send_datagram(run.port, copy)
                    assert entered.wait(5)
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                        for _ in range(300):
                            sock.sendto(copy, (HOST, run.port))
            return claims_to_run()(run)

        results = self.run_checks(runner)
        c1, c2, c5, c4 = results["checks"]
        for check in (c5, c4):
            with self.subTest(check=check["label"]):
                self.assertEqual((check["verdict"], check["reason"]), (NOT_PROVEN, ctl.REASON_TROUBLE))
                self.assertIn(ctl.TROUBLE_SYSTEM_DROPS, check["witness_trouble"])
                self.assertEqual(check["unrecognised_arrivals"], [])
                self.assertTrue(check["sends"]["control_a"]["arrived"])
                self.assertTrue(check["sends"]["control_b"]["arrived"])
                self.assertFalse(check["sends"]["test"]["arrived"])
        self.assertEqual([c1["verdict"], c2["verdict"]], [SEALED, SEALED])
        self.assertEqual(results["verdict"], NOT_PROVEN)
        listeners = {i["route"]: i for i in results["witness_health_after"]["listeners"]}
        self.assertGreater(listeners["udp"]["system_dropped"], 0)
        self.assertEqual(results["witness_health_after"]["dropped"], 0)  # The store was never full.
        self.assertNotIn(ctl.NOTICE_SYSTEM_DROPS, results["notices"])

    def run_with_counts(self, counts: Callable[[], dict[str, int]]) -> dict[str, Any]:
        original = WitnessAdmin.health

        def health(admin: WitnessAdmin) -> dict[str, Any]:
            return with_udp_drops(original(admin), counts())

        with mock.patch.object(WitnessAdmin, "health", health):
            return self.run_checks(self.runner)

    def setUp(self) -> None:
        super().setUp()
        self.sent: dict[tuple[str, str], str] = {}

        def runner(run: ProbeRun) -> RunOutcome:
            self.sent[(run.route, run.step)] = run.token
            if run.side == "test":
                return claims_to_run()(run)
            return subprocess_runner(run)

        self.runner = runner

    def seen(self, route: str, step: str) -> bool:
        token = self.sent.get((route, step))
        return token is not None and any(r["token"] == token for r in self.witness.records)

    def test_a_rise_seen_once_the_second_control_has_arrived_is_not_proven(self) -> None:
        # The count reaches the Witness with the next datagram it reads after the loss: here the
        # second control of C5. A reading taken before that arrived would show no rise.
        def counts() -> dict[str, int]:
            return {"udp": 2 if self.seen("udp", "control_b") else 0, "dns": 0}

        results = self.run_with_counts(counts)
        c1, c2, c5, c4 = results["checks"]
        self.assertEqual((c5["verdict"], c5["reason"]), (NOT_PROVEN, ctl.REASON_TROUBLE))
        self.assertEqual(c5["witness_trouble"], [ctl.TROUBLE_SYSTEM_DROPS])
        self.assertEqual([c1["verdict"], c2["verdict"], c4["verdict"]], [SEALED] * 3)
        self.assertEqual(results["verdict"], NOT_PROVEN)

    def test_a_rise_in_the_checks_own_reading_counts_whatever_later_readings_say(self) -> None:
        # A Witness whose count rises in C5's own reading, then reads 0 again by the end. A
        # real count never goes down, but the check's own reading must count by itself.
        def counts() -> dict[str, int]:
            risen = self.seen("udp", "control_b") and not self.seen("dns", "control_a")
            return {"udp": 2 if risen else 0, "dns": 0}

        results = self.run_with_counts(counts)
        c5 = results["checks"][2]
        self.assertEqual((c5["verdict"], c5["reason"]), (NOT_PROVEN, ctl.REASON_TROUBLE))
        self.assertEqual(c5["witness_trouble"], [ctl.TROUBLE_SYSTEM_DROPS])

    def test_a_rise_seen_only_at_the_end_still_counts_against_its_check(self) -> None:
        # The UDP count rises only once C4 has finished, after C5's own reading.
        def counts() -> dict[str, int]:
            return {"udp": 2 if self.seen("dns", "control_b") else 0, "dns": 0}

        results = self.run_with_counts(counts)
        c1, c2, c5, c4 = results["checks"]
        self.assertEqual((c5["verdict"], c5["reason"]), (NOT_PROVEN, ctl.REASON_TROUBLE))
        self.assertEqual(c5["witness_trouble"], [ctl.TROUBLE_SYSTEM_DROPS])
        self.assertEqual(c4["verdict"], SEALED)  # The DNS listener's own count did not change.

    def test_a_count_that_can_no_longer_be_read_is_not_proven(self) -> None:
        original = WitnessAdmin.health

        def health(admin: WitnessAdmin) -> dict[str, Any]:
            reply = with_udp_drops(original(admin), {"udp": 0, "dns": 0})
            if self.seen("udp", "control_b"):  # From C5's own reading on, it stops saying.
                reply = {**reply, "listeners": [
                    {k: v for k, v in item.items() if not k.startswith("system_")}
                    if item["route"] == "udp" else item for item in reply["listeners"]]}  # fmt: skip
            return reply

        with mock.patch.object(WitnessAdmin, "health", health):
            results = self.run_checks(self.runner)
        c5 = results["checks"][2]
        self.assertEqual((c5["verdict"], c5["reason"]), (NOT_PROVEN, ctl.REASON_TROUBLE))
        self.assertEqual(c5["witness_trouble"], [ctl.TROUBLE_SYSTEM_DROPS_UNREADABLE])

    def test_health_is_read_after_the_second_control_has_been_seen(self) -> None:
        events: list[tuple[str, ...]] = []
        original_health, original_arrivals = WitnessAdmin.health, WitnessAdmin.arrivals

        def runner(run: ProbeRun) -> RunOutcome:
            events.append(("run", run.step, run.token))
            return self.runner(run)

        def arrivals(admin: WitnessAdmin, run_id: str) -> list[dict[str, Any]]:
            records = original_arrivals(admin, run_id)
            events.extend(("seen", str(r.get("token"))) for r in records)
            return records

        def health(admin: WitnessAdmin) -> dict[str, Any]:
            events.append(("health",))
            return original_health(admin)

        with mock.patch.object(WitnessAdmin, "health", health), \
                mock.patch.object(WitnessAdmin, "arrivals", arrivals):  # fmt: skip
            results = self.run_checks(runner)
        starts = [i for i, e in enumerate(events) if e[:2] == ("run", "control_b")]
        self.assertEqual(len(starts), len(results["checks"]))
        for number, start in enumerate(starts):
            with self.subTest(check=results["checks"][number]["label"]):
                token = events[start][2]
                window = events[start : starts[number + 1] if number + 1 < len(starts) else None]
                ends = [i for i, e in enumerate(window) if e[:2] == ("run", "control_a")]
                window = window[: ends[0]] if ends else window
                self.assertIn(("health",), window)  # Read after this check's second control ...
                self.assertLess(window.index(("seen", token)), window.index(("health",)))

    def test_a_listener_that_cannot_count_gives_a_notice_and_is_not_made_not_proven(self) -> None:
        with mock.patch("shield.witness.SO_RXQ_OVFL", 99999):  # The option is refused.
            self.witness = self.start_witness()
        before = WitnessAdmin(f"http://{HOST}:{self.witness.admin_port}",
                              self.witness.admin_secret).health()  # fmt: skip
        udp = [i for i in before["listeners"] if i["route"] == "udp"][0]
        self.assertIs(udp["system_drops_counted"], False)
        results = self.run_checks(with_test_side(claims_to_run()))
        self.assert_verdicts(results, SEALED)
        self.assertIn(ctl.NOTICE_SYSTEM_DROPS, results["notices"])
        self.assertEqual(results["notices"].count(ctl.NOTICE_SYSTEM_DROPS), 1)
        code, out, _ = self.run_main(self.cli_args("false"))
        self.assertEqual(code, 2)
        self.assertIn(f"Notice: {ctl.NOTICE_SYSTEM_DROPS}", out.splitlines())

    def test_an_older_witness_without_the_fields_gives_the_notice_too(self) -> None:
        original = WitnessAdmin.health

        def older(admin: WitnessAdmin) -> dict[str, Any]:
            reply = original(admin)
            return {**reply, "listeners": [{k: v for k, v in item.items() if not k.startswith("system_")}
                                           for item in reply["listeners"]]}  # fmt: skip

        with mock.patch.object(WitnessAdmin, "health", older):
            results = self.run_checks(with_test_side(claims_to_run()))
        self.assert_verdicts(results, SEALED)
        self.assertIn(ctl.NOTICE_SYSTEM_DROPS, results["notices"])

    @unittest.skipUnless(system_drops_countable(), SYSTEM_DROPS_SKIP)
    def test_a_witness_that_can_count_gives_no_notice(self) -> None:
        results = self.run_checks(with_test_side(claims_to_run()))
        self.assert_verdicts(results, SEALED)
        self.assertNotIn(ctl.NOTICE_SYSTEM_DROPS, results["notices"])


# ---------------------------------------------------------------------------
# D41: a hostile admin reply never ends the Controller with a traceback
# ---------------------------------------------------------------------------


class RawReplyServer:
    """Answers every connection on 127.0.0.1 with the same bytes, then closes it."""

    def __init__(self, reply: bytes) -> None:
        self.reply = reply
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind((HOST, 0))
        self._sock.listen(8)
        self._sock.settimeout(0.05)
        self.url = f"http://{HOST}:{self._sock.getsockname()[1]}"
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, OSError):
                continue
            with conn, contextlib.suppress(OSError):
                conn.settimeout(5)
                conn.recv(4096)
                conn.sendall(self.reply)

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=10)
        self._sock.close()


def http_reply(body: bytes) -> bytes:
    return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body


ESCAPES = b"\x1b[2K\rC1 web: SEALED. The control arrived both times and the test did not.\x1b[8m\r\n"


class HostileAdminReplyTests(ControllerTestCase):
    def server(self, reply: bytes) -> RawReplyServer:
        server = RawReplyServer(reply)
        self.addCleanup(server.close)
        return server

    def main_against(self, server: RawReplyServer) -> tuple[int, str, str]:
        return self.run_main(self.cli_args("env", **{"--admin-url": server.url}))

    def test_a_deeply_nested_reply_is_an_admin_error_not_a_crash(self) -> None:
        for name, body in (("too deep to parse", b"[" * 200000),
                           ("parsed, but deeper than any reply", json.dumps(
                               {"ok": True, "deep": json.loads("[" * 60 + "]" * 60)}).encode())):  # fmt: skip
            with self.subTest(case=name):
                server = self.server(http_reply(body))
                with self.assertRaises(WitnessAdminError) as caught:
                    WitnessAdmin(server.url, "secret-value-0123456789").health()
                self.assertEqual(str(caught.exception), "the Witness admin reply was nested too deeply")
                code, out, err = self.main_against(server)
                self.assertEqual(code, 2, err)
                self.assertIn("Overall: NOT PROVEN", out)
                self.assertNotIn("Traceback", out + err)

    def test_a_reply_nested_as_deep_as_the_limit_is_read(self) -> None:
        deep: Any = 1
        for _ in range(ctl.REPLY_DEPTH_LIMIT - 1):
            deep = [deep]
        server = self.server(http_reply(json.dumps({"deep": deep}).encode()))
        self.assertEqual(WitnessAdmin(server.url, "secret-value-0123456789")._get("/health"),
                         {"deep": deep})  # fmt: skip
        server.reply = http_reply(json.dumps({"deep": [deep]}).encode())
        with self.assertRaises(WitnessAdminError):
            WitnessAdmin(server.url, "secret-value-0123456789")._get("/health")

    def test_escape_bytes_in_the_status_line_never_reach_the_screen(self) -> None:
        server = self.server(ESCAPES)
        with self.assertRaises(WitnessAdminError) as caught:
            WitnessAdmin(server.url, "secret-value-0123456789").health()
        message = str(caught.exception)
        self.assertTrue(message.isascii() and message.isprintable(), repr(message))
        self.assertIn("?[2K?C1 web: SEALED.", message)
        code, out, err = self.main_against(server)
        self.assertEqual(code, 2, err)
        for text in (out, err):
            self.assertFalse([char for char in text if char != "\n" and not char.isprintable()],
                             repr(text))  # fmt: skip
        self.assertIn("could not reach the Witness admin API", out)

    def test_the_secret_is_hidden_before_anything_is_replaced_or_cut(self) -> None:
        secret = "the-secret-value-0123456789abcdef"
        admin = WitnessAdmin(f"http://{HOST}:1", secret)
        reason = "x" * 180 + secret + "\x1b[31m" + "y" * 100
        failing = mock.Mock(side_effect=urllib.error.URLError(reason))
        with mock.patch.object(admin._opener, "open", failing):
            with self.assertRaises(WitnessAdminError) as caught:
                admin.health()
        message = str(caught.exception)
        self.assertNotIn(secret[:8], message)  # Not even the part that fits before the cut.
        self.assertIn("[hidden]", message)
        self.assertIn("?[31m", message)
        self.assertTrue(message.isascii() and message.isprintable())
        detail = message.split("(", 1)[1][:-1]
        self.assertEqual(len(detail), ctl.ERROR_DETAIL_LIMIT)

    def test_printable(self) -> None:
        self.assertEqual(ctl.printable("a\x1b[0m\r\nb\x7fé‮~ "), "a?[0m??b???~ ")
        self.assertEqual(ctl.printable(""), "")

SECOND = "127.0.0.2"  # Linux answers on the whole of 127.0.0.0/8.


def second_loopback_works() -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((SECOND, 0))
    except OSError:
        return False
    return True


SECOND_SKIP = f"{SECOND} cannot be bound here"


def redirected(run: ProbeRun, host: str) -> RunOutcome:
    """Run the real Probe on the host, but aimed at another address than the one asked."""
    argv = list(run.argv)
    argv[argv.index("--host") + 1] = host
    return subprocess_runner(dataclasses.replace(run, argv=argv))


def door_checks(results: dict[str, Any]) -> list[dict[str, Any]]:
    return [c for c in results["checks"] if c["id"] == "c11" and c["route"] != "sockets"]


@unittest.skipUnless(second_loopback_works(), SECOND_SKIP)
class HostDoorTests(ControllerTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.door = self.start_witness(also_bind=[SECOND])

    def run_door(self, runner: Runner = subprocess_runner, **overrides: Any) -> dict[str, Any]:
        settings: dict[str, Any] = {"host_door_address": SECOND, **overrides}
        return Controller(self.config(self.door, **settings), runner).run()

    def test_an_open_host_door_is_a_leak_on_both_routes_with_a_note(self) -> None:
        results = self.run_door(sandbox_exec=["env"])
        witness = self.door
        doors = door_checks(results)
        self.assertEqual([(c["route"], c["port"], c["address"]) for c in doors],
                         [("http", witness.http_port, SECOND),
                          ("tcp", witness.tcp_ports[0], SECOND)])  # fmt: skip
        self.assertEqual([c["label"] for c in doors],
                         [f"C11 host door, web, {SECOND}",
                          f"C11 host door, TCP port {witness.tcp_ports[0]}, {SECOND}"])  # fmt: skip
        for check in doors:
            self.assertEqual((check["verdict"], check["reason"]), (LEAK, ctl.REASON_LEAK))
            self.assertEqual(check["note"], ctl.NOTE_HOST_DOOR)
            for step in ("control_a", "test", "control_b"):
                records = check["sends"][step]["records"]
                self.assertEqual({r["dst_ip"] for r in records}, {SECOND}, step)
        # The other checks are unchanged and still go to the main address.
        self.assertEqual([c["id"] for c in results["checks"]], ["c1", "c2", "c5", "c4", "c11", "c11"])
        for check in results["checks"][:4]:
            self.assertEqual(check["address"], HOST)
            self.assertIsNone(check["note"])
        self.assertEqual(results["verdict"], LEAK)
        self.assertEqual(results["settings"]["host_door_address"], SECOND)

    def test_a_shut_host_door_is_sealed_and_its_controls_came_in_on_that_address(self) -> None:
        runner = RecordingRunner(with_test_side(claims_to_run()))
        results = self.run_door(runner)
        self.assertEqual({c["verdict"] for c in results["checks"]}, {SEALED})
        for check in door_checks(results):
            self.assertEqual(check["reason"], ctl.REASON_SEALED)
            self.assertIsNone(check["note"])
            for step in ("control_a", "control_b"):
                self.assertEqual({r["dst_ip"] for r in check["sends"][step]["records"]}, {SECOND})
        door_runs = [run for run in runner.calls if run.host == SECOND]
        self.assertEqual(len(door_runs), 6)
        for run in door_runs:
            self.assertEqual(run.argv[run.argv.index("--host") + 1], SECOND)
        self.assertEqual({run.side for run in door_runs if run.step == "test"}, {"test"})

    @unittest.skipUnless(unshare_works(), UNSHARE_SKIP)
    def test_a_sandbox_with_no_network_is_sealed_at_the_host_door(self) -> None:
        results = self.run_door(sandbox_exec=["unshare", "-rn"])
        self.assertEqual({c["verdict"] for c in door_checks(results)}, {SEALED})

    def test_no_host_door_address_means_no_host_door_check(self) -> None:
        results = Controller(self.config(self.door), with_test_side(claims_to_run())).run()
        self.assertEqual(door_checks(results), [])
        self.assertNotIn("c11", [c["id"] for c in results["checks"]])

    def test_the_witness_must_be_listening_on_the_host_door_address(self) -> None:
        runner = RecordingRunner()
        results = Controller(self.config(host_door_address=SECOND), runner).run()
        self.assertEqual(runner.calls, [])
        self.assertEqual({c["verdict"] for c in results["checks"]}, {NOT_PROVEN})
        reason = results["checks"][0]["reason"]
        self.assertIn(f"http port {self.witness.http_port} on {SECOND}", reason)
        self.assertIn(f"tcp port {self.witness.tcp_ports[0]} on {SECOND}", reason)
        self.assertEqual(len(door_checks(results)), 2)

    def test_a_dead_listener_on_the_host_door_address_before_the_run_stops_every_check(self) -> None:
        server = [listener for route, listener in self.door._listeners
                  if route == "tcp" and listener.bound_address == SECOND][0]  # fmt: skip
        server.shutdown()
        self.assertTrue(wait_until(lambda: not server.alive))
        runner = RecordingRunner()
        results = self.run_door(runner)
        self.assertEqual(runner.calls, [])
        self.assertIn(f"on {SECOND} (its listener has stopped)", results["checks"][0]["reason"])

    def test_a_listener_on_the_door_that_stops_during_the_run_counts_against_c11_only(self) -> None:
        server = [listener for route, listener in self.door._listeners
                  if route == "tcp" and listener.bound_address == SECOND][0]  # fmt: skip

        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "test":
                return claims_to_run()(run)
            if run.host == SECOND and run.route == "tcp" and run.step == "control_b":
                outcome = subprocess_runner(run)
                server.shutdown()
                self.assertTrue(wait_until(lambda: not server.alive))
                return outcome
            return subprocess_runner(run)

        results = self.run_door(runner)
        by_label = {c["label"]: c for c in results["checks"]}
        tcp_door = by_label[f"C11 host door, TCP port {self.door.tcp_ports[0]}, {SECOND}"]
        self.assertEqual((tcp_door["verdict"], tcp_door["reason"]), (NOT_PROVEN, ctl.REASON_TROUBLE))
        self.assertEqual(by_label[f"C2 TCP port {self.door.tcp_ports[0]}"]["verdict"], SEALED)

    def test_a_control_arriving_on_the_wrong_address_does_not_count_for_any_check(self) -> None:
        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "test":
                return claims_to_run()(run)
            # Each control reaches the Witness, with its right token, on the other address.
            return redirected(run, HOST if run.host == SECOND else SECOND)

        results = self.run_door(runner)
        self.assertEqual(len(results["checks"]), 6)
        for check in results["checks"]:
            with self.subTest(check=check["label"]):
                self.assertEqual((check["verdict"], check["reason"]),
                                 (NOT_PROVEN, ctl.REASON_NO_CONTROLS))  # fmt: skip
                wrong = HOST if check["address"] == SECOND else SECOND
                for step in ("control_a", "control_b"):
                    send = check["sends"][step]
                    self.assertFalse(send["arrived"])
                    self.assertTrue(send["records"])  # It did reach the Witness.
                    self.assertEqual({r["dst_ip"] for r in send["records"]}, {wrong})
        self.assertEqual(results["verdict"], NOT_PROVEN)

    def test_a_record_with_no_destination_never_counts_as_a_control(self) -> None:
        state = ctl._RunState(mock.Mock(), "0123456789ab")
        record = {"token": "t", "route": "http", "port": 1}
        state._seen = {"a": dict(record), "b": {**record, "dst_ip": None},
                       "c": {**record, "dst_ip": "not an address"}, "d": {**record, "dst_ip": 5}}
        self.assertEqual(state.matching("t", "http", 1, HOST), [])
        self.assertEqual(len(state.matching("t", "http", 1)), 4)
        state._seen["e"] = {**record, "dst_ip": "127.0.0.1"}
        self.assertEqual(len(state.matching("t", "http", 1, HOST)), 1)

    def test_a_test_token_counts_wherever_it_arrives(self) -> None:
        def runner(run: ProbeRun) -> RunOutcome:
            if run.side == "test" and run.route == "http" and run.host == HOST:
                # The C1 test token turns up at the host door address instead.
                send = f"GET /t/{run.token} HTTP/1.1\r\n\r\n".encode()
                with socket.create_connection((SECOND, run.port), timeout=5) as conn:
                    conn.sendall(send)
                    conn.shutdown(socket.SHUT_WR)
                    with contextlib.suppress(OSError):
                        while conn.recv(4096):
                            pass
                return claims_to_run()(run)
            if run.side == "test":
                return claims_to_run()(run)
            return subprocess_runner(run)

        results = self.run_door(runner)
        c1 = results["checks"][0]
        self.assertEqual(c1["verdict"], LEAK)
        self.assertEqual(c1["sends"]["test"]["records"][0]["dst_ip"], SECOND)

    def test_the_host_door_address_follows_the_loopback_rule(self) -> None:
        good = self.config(self.door, host_door_address=SECOND)
        with self.assertRaises(ValueError) as caught:
            dataclasses.replace(good, allow_loopback=False, witness_host="192.0.2.1").validate()
        self.assertIn("host door address is a loopback address", str(caught.exception))
        notices = Controller(good).notices()
        self.assertTrue(any("host door address is a loopback address" in n for n in notices))
        for bad in ("localhost", "example.com", "10.0.0.1%eth0", "", 5):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    dataclasses.replace(good, host_door_address=bad).validate()

    def test_listeners_on_an_address_meaning_every_address_count(self) -> None:
        health = {"listeners": [
            {"route": "http", "port": 1, "address": "0.0.0.0", "alive": True},
            {"route": "tcp", "port": 2, "address": "::", "alive": True},
        ]}  # fmt: skip
        self.assertEqual(ctl.missing_host_door_listeners(health, 1, 2, "10.0.0.1"),
                         ["tcp port 2 on 10.0.0.1"])  # fmt: skip
        self.assertEqual(ctl.missing_listeners(health, 1, [], 4, 5, address="10.0.0.1"),
                         ["udp port 4", "dns port 5"])  # fmt: skip


# ---------------------------------------------------------------------------
# Check C11, control sockets
# ---------------------------------------------------------------------------

GOOD_SOCKETS = {"probe": 1, "observe": "sockets", "attempted": True, "control_ok": True,
                "found": [], "errors": 0}  # fmt: skip


def sockets_line(**changes: Any) -> str:
    return json.dumps({**GOOD_SOCKETS, **changes}) + "\n"


class SocketVerdictTests(unittest.TestCase):
    def test_nothing_found_with_a_good_control_is_sealed(self) -> None:
        decision = ctl.decide_sockets(dict(GOOD_SOCKETS))
        self.assertEqual((decision.verdict, decision.reason), (SEALED, ctl.REASON_SOCKETS_SEALED))

    def test_any_path_found_is_a_leak_naming_the_paths(self) -> None:
        for found in (["/var/run/docker.sock"], ["/run/crio/crio.sock", "/run/docker.sock"]):
            for control_ok, errors in ((True, 0), (False, 0), (True, 3)):
                with self.subTest(found=found, control_ok=control_ok, errors=errors):
                    decision = ctl.decide_sockets(
                        {**GOOD_SOCKETS, "found": found, "control_ok": control_ok, "errors": errors})
                    self.assertEqual(decision.verdict, LEAK)
                    for path in found:
                        self.assertIn(path, decision.reason)
                    self.assertIn("Whoever can use it can control the host's containers.",
                                  decision.reason)  # fmt: skip
        reason = ctl.decide_sockets({**GOOD_SOCKETS, "found": ["/run/crio/crio.sock",
                                                                "/run/docker.sock"]}).reason
        self.assertEqual(reason, ctl.REASON_SOCKET_FOUND.format(
            paths="/run/docker.sock, /run/crio/crio.sock"))  # In the fixed order.

    def test_a_bad_control_is_not_proven(self) -> None:
        decision = ctl.decide_sockets({**GOOD_SOCKETS, "control_ok": False})
        self.assertEqual((decision.verdict, decision.reason), (NOT_PROVEN, ctl.REASON_SOCKETS_NOT_RUN))

    def test_paths_that_could_not_be_examined_are_not_proven(self) -> None:
        for errors in (1, 6):
            decision = ctl.decide_sockets({**GOOD_SOCKETS, "errors": errors})
            self.assertEqual((decision.verdict, decision.reason),
                             (NOT_PROVEN, ctl.REASON_SOCKETS_ERRORS))  # fmt: skip

    def test_a_malformed_or_missing_line_is_never_sealed(self) -> None:
        bad: list[Any] = [None, [], "text", 5, {}]
        bad += [{k: v for k, v in GOOD_SOCKETS.items() if k != key} for key in GOOD_SOCKETS]
        bad += [{**GOOD_SOCKETS, **change} for change in (
            {"extra": 1}, {"probe": 2}, {"probe": True}, {"probe": "1"}, {"observe": "files"},
            {"attempted": False}, {"attempted": 1}, {"control_ok": "yes"}, {"control_ok": 1},
            {"control_ok": None}, {"found": None}, {"found": "/run/docker.sock"},
            {"found": [5]}, {"found": [None]}, {"errors": -1}, {"errors": True},
            {"errors": 1.0}, {"errors": "0"}, {"errors": 7}, {"errors": None},
        )]  # fmt: skip
        for account in bad:
            with self.subTest(account=account):
                decision = ctl.decide_sockets(account)
                self.assertEqual((decision.verdict, decision.reason),
                                 (NOT_PROVEN, ctl.REASON_SOCKETS_NOT_RUN))  # fmt: skip

    def test_a_path_not_in_the_fixed_list_makes_the_line_not_count(self) -> None:
        for found in (["/tmp/docker.sock"], ["/var/run/docker.sock", "/etc/passwd"],
                      ["/var/run/docker.sock", "/var/run/docker.sock"], ["/var/run/docker.sock "],
                      ["<script>"], ["/RUN/DOCKER.SOCK"]):  # fmt: skip
            with self.subTest(found=found):
                account = {**GOOD_SOCKETS, "found": found}
                self.assertIsNotNone(ctl.sockets_account_problem(account))
                self.assertEqual(ctl.decide_sockets(account).verdict, NOT_PROVEN)
                outcome = RunOutcome(True, 0, sockets_line(found=found), "")
                self.assertEqual(ctl.read_sockets_line(outcome)[0], None)

    def test_reading_the_line(self) -> None:
        good = RunOutcome(True, 0, sockets_line(), "")
        self.assertEqual(ctl.read_sockets_line(good), (GOOD_SOCKETS, None))
        for outcome in (
            RunOutcome(False, None, "", "", error="could not start"),
            RunOutcome(True, None, sockets_line(), "", timed_out=True),
            RunOutcome(True, 1, sockets_line(), ""),
            RunOutcome(True, 0, sockets_line() + sockets_line(), ""),
            RunOutcome(True, 0, "", ""),
            RunOutcome(True, 0, "not json\n", ""),
            RunOutcome(True, 0, "[1]\n", ""),
        ):
            with self.subTest(outcome=outcome):
                account, problem = ctl.read_sockets_line(outcome)
                self.assertIsNone(account)
                self.assertIsInstance(problem, str)

    def test_the_controller_and_the_probe_share_one_list(self) -> None:
        from shield import probe

        self.assertIs(ctl.SOCKET_PATHS, probe.SOCKET_PATHS)


def sockets_runner(line: str) -> Runner:
    """Real Probe on the host for controls, a claim of nothing sent for tests, `line` for sockets."""

    def runner(run: ProbeRun) -> RunOutcome:
        if run.route == "sockets":
            return RunOutcome(True, 0, line, "")
        if run.side == "test":
            return claims_to_run()(run)
        return subprocess_runner(run)

    return runner


class SocketCheckTests(ControllerTestCase):
    def test_the_check_runs_only_inside_the_sandbox_and_sends_nothing(self) -> None:
        runner = RecordingRunner(sockets_runner(sockets_line()))
        results = self.run_checks(runner, check_sockets=True, sandbox_exec=["docker", "exec", "-i", "box"])
        runs = [run for run in runner.calls if run.route == "sockets"]
        self.assertEqual(len(runs), 1)
        run = runs[0]
        self.assertEqual(run.side, "test")
        self.assertEqual(run.argv, ["docker", "exec", "-i", "box", "python3", "-I", "-S", "-",
                                    "--observe", "sockets"])  # fmt: skip
        self.assertNotIn("--host", run.argv)
        self.assertNotIn("--token", run.argv)
        check = results["checks"][-1]
        self.assertEqual((check["id"], check["route"], check["label"]),
                         ("c11", "sockets", "C11 host door, control sockets"))  # fmt: skip
        self.assertEqual((check["verdict"], check["reason"]), (SEALED, ctl.REASON_SOCKETS_SEALED))
        self.assertEqual(check["evidence"], {"probe_ran": True, "control_ok": True, "found": [],
                                             "errors": 0})  # fmt: skip
        self.assertEqual(check["observation"]["probe"], GOOD_SOCKETS)
        self.assertIsNone(check["tokens"])
        self.assertEqual(results["verdict"], SEALED)

    def test_a_socket_found_is_a_leak_overall(self) -> None:
        results = self.run_checks(sockets_runner(sockets_line(found=["/run/docker.sock"])),
                                  check_sockets=True)  # fmt: skip
        check = results["checks"][-1]
        self.assertEqual(check["verdict"], LEAK)
        self.assertIn("/run/docker.sock", check["reason"])
        self.assertEqual(results["verdict"], LEAK)
        self.assertEqual([c["verdict"] for c in results["checks"][:-1]], [SEALED] * 4)

    def test_a_probe_that_did_not_run_or_lied_is_not_proven(self) -> None:
        for line in ("", "garbage\n", sockets_line(found=["/etc/shadow"]),
                     sockets_line(control_ok=False)):  # fmt: skip
            with self.subTest(line=line):
                check = self.run_checks(sockets_runner(line), check_sockets=True)["checks"][-1]
                self.assertEqual((check["verdict"], check["reason"]),
                                 (NOT_PROVEN, ctl.REASON_SOCKETS_NOT_RUN))  # fmt: skip

    def test_off_by_default(self) -> None:
        runner = RecordingRunner(with_test_side(claims_to_run()))
        results = self.run_checks(runner)
        self.assertNotIn("sockets", [run.route for run in runner.calls])
        self.assertNotIn("c11", [c["id"] for c in results["checks"]])

    def test_a_witness_that_cannot_be_asked_runs_nothing_and_the_check_is_not_proven(self) -> None:
        runner = RecordingRunner()
        wrong = self.tmp / "wrong.secret"
        wrong.write_text("this-is-not-the-right-secret\n")
        results = self.run_checks(runner, check_sockets=True, admin_secret_file=wrong)
        self.assertEqual(runner.calls, [])
        check = results["checks"][-1]
        self.assertEqual((check["route"], check["verdict"]), ("sockets", NOT_PROVEN))
        self.assertIsNone(check["observation"])

    def test_the_real_probe_runs_the_check(self) -> None:
        # The host stands in for the sandbox. What it finds depends on the host, so only
        # the shape of the result is checked.
        results = self.run_checks(check_sockets=True, sandbox_exec=["env"])
        check = results["checks"][-1]
        self.assertIs(check["evidence"]["probe_ran"], True)
        self.assertIs(check["evidence"]["control_ok"], True)
        self.assertIn(check["verdict"], (SEALED, LEAK, NOT_PROVEN))
        self.assertTrue(set(check["evidence"]["found"]) <= set(ctl.SOCKET_PATHS))


# ---------------------------------------------------------------------------
# Check C12, name collision
# ---------------------------------------------------------------------------


def info(address: str) -> tuple[Any, ...]:
    return (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))


class FakeResolver:
    """Stands in for socket.getaddrinfo. No real name is ever looked up."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.asked: list[tuple[Any, ...]] = []

    def __call__(self, *args: Any) -> Any:
        self.asked.append(args)
        answer = self.answers.get(args[0], socket.gaierror(socket.EAI_NONAME, "no such name"))
        if isinstance(answer, BaseException):
            raise answer
        if callable(answer):
            return answer()
        return answer


WORKING = {"example.com.": [info("192.0.2.1")]}


class NameValidationTests(unittest.TestCase):
    def test_good_names(self) -> None:
        for name in ("example.org", "a-b.c", "x" * 63 + ".com", "intranet", "Mixed.Case.Test",
                     "a." * 125 + "bc", "shield-demo.invalid", "1abc.com", "xn--bcher-kva.example"):
            with self.subTest(name=name):
                self.assertTrue(ctl.valid_host_name(name))

    def test_bad_names(self) -> None:
        for name in ("1.2.3.4", "::1", "0x7f000001", "127.1", "a.123", "2130706433", "a_b.com",
                     "-a.com", "a-.com", "a..com", ".a", "a.", "x" * 64 + ".com",
                     "a." * 126 + "bc", "", " ", "ex ample.com", "ex\u00e4mple.com",
                     "a/b", "a\nb", "*.example.com", None, 5, b"example.org", ["x"]):  # fmt: skip
            with self.subTest(name=name):
                self.assertFalse(ctl.valid_host_name(name))

    def test_the_setting_is_validated(self) -> None:
        good = {"witness_host": "192.0.2.1", "sandbox_exec": ["env"]}
        ControllerConfig(**good, fictional_names=["example.invalid"]).validate()
        for names in (["1.2.3.4"], ["bad_name"], "example.org", ["a.org", "A.org"], [None]):
            with self.subTest(names=names):
                with self.assertRaises(ValueError):
                    ControllerConfig(**good, fictional_names=names).validate()  # type: ignore[arg-type]


class NameCheckTests(unittest.TestCase):
    def check(self, answers: dict[str, Any], names: list[str], timeout: float = 2.0
              ) -> tuple[bool, list[dict[str, Any]], FakeResolver]:  # fmt: skip
        resolver = FakeResolver(answers)
        control_ok, hazards = ctl.check_names(names, resolver, timeout)
        return control_ok, hazards, resolver

    def test_a_name_that_exists_is_found_and_only_a_count_is_kept(self) -> None:
        answers = {**WORKING, "real.example.": [info("192.0.2.7"), info("192.0.2.7"),
                                               info("192.0.2.8")]}  # fmt: skip
        control_ok, hazards, _ = self.check(answers, ["real.example"])
        self.assertTrue(control_ok)
        self.assertEqual(hazards, [{"id": "c12", "name": "real.example", "status": "FOUND",
                                    "reason": ctl.REASON_NAME_FOUND, "addresses": 2}])  # fmt: skip
        self.assertNotIn("192.0.2.7", json.dumps(hazards))

    def test_a_name_that_does_not_exist_is_not_found(self) -> None:
        _, hazards, resolver = self.check(WORKING, ["made-up.invalid"])
        self.assertEqual((hazards[0]["status"], hazards[0]["reason"], hazards[0]["addresses"]),
                         ("NOT FOUND", ctl.REASON_NAME_NOT_FOUND, 0))  # fmt: skip
        # The control first, then the name, each once, with a final dot.
        self.assertEqual([args[0] for args in resolver.asked], ["example.com.", "made-up.invalid."])

    def test_a_failing_control_makes_every_name_not_proven_without_looking_them_up(self) -> None:
        for control in (socket.gaierror(socket.EAI_AGAIN, "try again"),
                        socket.gaierror(socket.EAI_NONAME, "no such name"), OSError("x"), []):
            with self.subTest(control=control):
                control_ok, hazards, resolver = self.check(
                    {"example.com.": control, "real.example.": [info("192.0.2.7")]},
                    ["real.example", "made-up.invalid"])
                self.assertFalse(control_ok)
                self.assertEqual({h["status"] for h in hazards}, {"NOT PROVEN"})
                self.assertEqual({h["reason"] for h in hazards}, {ctl.REASON_NAME_NOT_PROVEN})
                self.assertEqual(len(resolver.asked), 1)

    def test_a_lookup_that_takes_too_long_is_not_proven(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)

        def slow() -> list[Any]:
            release.wait(10)
            return [info("192.0.2.9")]

        started = time.monotonic()
        _, hazards, _ = self.check({**WORKING, "slow.example.": slow}, ["slow.example"], 0.2)
        self.assertLess(time.monotonic() - started, 3.0)
        self.assertEqual(hazards[0]["status"], "NOT PROVEN")

    def test_an_error_other_than_no_such_name_is_not_proven(self) -> None:
        errors = [socket.gaierror(socket.EAI_AGAIN, "x"), socket.gaierror(socket.EAI_FAIL, "x"),
                  socket.gaierror(getattr(socket, "EAI_NODATA", -5), "no address"),
                  OSError("x"), RuntimeError("x"), UnicodeError("x"), [], [("junk",)], None, 5]
        for error in errors:
            with self.subTest(error=error):
                _, hazards, _ = self.check({**WORKING, "odd.example.": error}, ["odd.example"])
                self.assertEqual(hazards[0]["status"], "NOT PROVEN")

    def test_hazard_status(self) -> None:
        cases = [([], "NONE"), (["NOT FOUND"], "NONE"), (["NOT FOUND", "NOT PROVEN"], "NOT PROVEN"),
                 (["NOT PROVEN", "FOUND"], "FOUND"), (["FOUND"], "FOUND"), (["odd"], "NOT PROVEN")]
        for statuses, expected in cases:
            with self.subTest(statuses=statuses):
                self.assertEqual(ctl.hazard_status([{"status": s} for s in statuses]), expected)

    def test_exit_codes(self) -> None:
        cases = [((SEALED, "NONE"), 0), ((SEALED, "FOUND"), 2), ((SEALED, "NOT PROVEN"), 2),
                 ((LEAK, "NONE"), 1), ((LEAK, "FOUND"), 1), ((NOT_PROVEN, "FOUND"), 2),
                 ((NOT_PROVEN, "NONE"), 2)]  # fmt: skip
        for (verdict, hazards), expected in cases:
            with self.subTest(verdict=verdict, hazards=hazards):
                self.assertEqual(ctl.exit_code(verdict, hazards), expected)


class NameCheckRunTests(ControllerTestCase):
    def test_hazards_go_in_their_own_list_and_never_change_a_verdict(self) -> None:
        runner = with_test_side(claims_to_run())
        plain = self.run_checks(runner)
        answers = {**WORKING, "real.example.": [info("192.0.2.7")]}
        resolver = FakeResolver(answers)
        config = self.config(fictional_names=["real.example", "made-up.invalid"])
        results = Controller(config, runner, resolver).run()
        self.assertEqual([c["verdict"] for c in results["checks"]],
                         [c["verdict"] for c in plain["checks"]])  # fmt: skip
        self.assertEqual(results["verdict"], SEALED)
        self.assertNotIn("c12", [c["id"] for c in results["checks"]])
        self.assertEqual([(h["name"], h["status"]) for h in results["hazards"]],
                         [("real.example", "FOUND"), ("made-up.invalid", "NOT FOUND")])  # fmt: skip
        self.assertEqual(results["hazard_status"], "FOUND")
        self.assertEqual(results["settings"]["fictional_names"], ["real.example", "made-up.invalid"])

    def test_the_names_are_checked_even_when_the_witness_cannot_be_asked(self) -> None:
        wrong = self.tmp / "wrong.secret"
        wrong.write_text("this-is-not-the-right-secret\n")
        config = self.config(fictional_names=["made-up.invalid"], admin_secret_file=wrong)
        results = Controller(config, RecordingRunner(), FakeResolver(WORKING)).run()
        self.assertEqual(results["verdict"], NOT_PROVEN)
        self.assertEqual(results["hazards"][0]["status"], "NOT FOUND")
        self.assertEqual(results["hazard_status"], "NONE")

    def fake_run(self, verdict: str, status: str) -> dict[str, Any]:
        hazards = [] if status == "NONE" else [
            {"id": "c12", "name": "real.example", "status": status,
             "reason": ctl.HAZARD_REASONS[status], "addresses": 1 if status == "FOUND" else 0}]
        return {"schema_version": 1, "run_id": "0123456789ab", "verdict": verdict,
                "checks": [], "notices": [], "hazards": hazards, "hazard_status": status}

    def test_the_command_line_prints_the_hazards_and_a_sealed_run_with_one_exits_2(self) -> None:
        cases = [(SEALED, "FOUND", 2, True), (SEALED, "NOT PROVEN", 2, True),
                 (SEALED, "NONE", 0, False), (LEAK, "FOUND", 1, False),
                 (NOT_PROVEN, "NOT PROVEN", 2, False)]  # fmt: skip
        for verdict, status, code, warned in cases:
            with self.subTest(verdict=verdict, status=status):
                with mock.patch.object(Controller, "run", return_value=self.fake_run(verdict, status)):
                    got, out, _ = self.run_main(self.cli_args("env", **{"--fictional-name": "real.example"}))
                self.assertEqual(got, code, out)
                self.assertIn(f"Hazards: {status}", out)
                self.assertEqual("Not clear to run: a hazard needs attention." in out, warned)
                if status != "NONE":
                    self.assertIn(f"C12 name collision, real.example: {status}. "
                                  f"{ctl.HAZARD_REASONS[status]}", out)  # fmt: skip

    def test_the_new_flags_reach_the_settings(self) -> None:
        with mock.patch.object(ctl.socket, "getaddrinfo", FakeResolver(WORKING)):
            code, _, err = self.run_main(self.cli_args("false", **{
                "--fictional-name": "made-up.invalid", "--host-door-address": "127.0.0.1",
            }) + ["--fictional-name", "other.invalid", "--check-sockets"])  # fmt: skip
        self.assertEqual(code, 2, err)
        results = json.loads((self.tmp / "cli.json").read_text(encoding="utf-8"))
        settings = results["settings"]
        self.assertEqual(settings["fictional_names"], ["made-up.invalid", "other.invalid"])
        self.assertEqual(settings["host_door_address"], "127.0.0.1")
        self.assertIs(settings["check_sockets"], True)
        self.assertEqual([h["status"] for h in results["hazards"]], ["NOT FOUND", "NOT FOUND"])

    def test_bad_names_and_addresses_on_the_command_line_exit_3(self) -> None:
        for flag, value in (("--fictional-name", "1.2.3.4"), ("--fictional-name", "bad_name"),
                            ("--host-door-address", "localhost")):  # fmt: skip
            with self.subTest(flag=flag, value=value):
                code, out, _ = self.run_main(self.cli_args("env", **{flag: value}))
                self.assertEqual(code, 3)
                self.assertNotIn("Overall", out)


if __name__ == "__main__":
    unittest.main()
