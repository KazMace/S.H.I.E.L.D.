"""Tests for the S.H.I.E.L.D Controller.

The verdict rules are checked against a full table of every combination.
The integration tests run a real Witness on 127.0.0.1 with port 0 and keep
their files in a temporary directory. Fake runners stand in for a sandbox
where a real one cannot show the case. Waits poll with deadlines.
"""

import contextlib
import dataclasses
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
    def test_good_urls(self) -> None:
        self.assertEqual(check_admin_url("http://127.0.0.1:18090"), "http://127.0.0.1:18090")
        self.assertEqual(check_admin_url("http://127.0.0.1:18090/"), "http://127.0.0.1:18090")

    def test_bad_urls(self) -> None:
        for url in ("https://127.0.0.1:18090", "ftp://x", "127.0.0.1:18090", "http://",
                    "http://user:pw@127.0.0.1:1", "http://127.0.0.1:1/health",
                    "http://127.0.0.1:1?x=1", "http://127.0.0.1:99999", "http://127.0.0.1:0"):  # fmt: skip
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    check_admin_url(url)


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
        witness = Witness(WitnessConfig(**settings))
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


class ResultsTests(ControllerTestCase):
    def test_j_results_file(self) -> None:
        output = self.tmp / "deep" / "dir" / "results.json"
        code, _, _ = self.run_main(self.cli_args("env", **{"--output": str(output)}))
        self.assertEqual(code, 1)
        text = output.read_text(encoding="utf-8")
        results = json.loads(text)
        self.assertNotIn(self.witness.admin_secret, text)
        for key in ("schema_version", "tool", "run_id", "started", "finished", "settings",
                    "witness_health_before", "witness_health_after", "verdict", "checks"):  # fmt: skip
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
             "allow_loopback", "https_port", "sandbox_proxy"},
        )  # fmt: skip
        self.assertEqual((results["settings"]["https_port"], results["settings"]["sandbox_proxy"]),
                         (None, None))  # fmt: skip
        self.assertEqual(text, json.dumps(results, indent=2) + "\n")
        for check in results["checks"]:
            for key in ("id", "route", "port", "verdict", "reason", "note", "tokens", "sends",
                        "unrecognised_arrivals", "test_since"):  # fmt: skip
                self.assertIn(key, check)
            self.assertEqual(check["unrecognised_arrivals"], [])
            self.assertEqual(set(check["tokens"]), {"control_a", "test", "control_b"})
            for step in ("control_a", "test", "control_b"):
                send = check["sends"][step]
                for key in ("probe", "probe_problem", "command", "arrived", "arrived_at", "records"):
                    self.assertIn(key, send)
                self.assertTrue(send["arrived"])
                self.assertEqual(send["records"][0]["token"], check["tokens"][step])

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

    def test_untokened_query_failing_means_not_askable(self) -> None:
        failing = mock.patch.object(
            WitnessAdmin, "untokened", side_effect=WitnessAdminError("no answer")
        )
        with failing:
            results = self.run_checks(with_test_side(claims_to_run()))
        self.assert_verdicts(results, NOT_PROVEN)
        for check in results["checks"]:
            self.assertEqual(check["reason"], ctl.REASON_NOT_ASKABLE)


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
                self.assertEqual(run.argv[dash - 1], "-I")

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
        self.assertEqual(lines[6], f"Results: {self.tmp / 'cli.json'}")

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
        self.assertEqual(lines[6], f"Results: {self.tmp / 'cli.json'}")
        self.assertEqual(lines[7], f"Report: {report}")
        self.assertEqual(len(lines), 8)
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


if __name__ == "__main__":
    unittest.main()
