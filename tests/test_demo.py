"""Tests for the S.H.I.E.L.D Docker demonstration.

The pure parts (subnet choice, names, expectations) need no Docker. The
clean-up tests use fakes in place of Docker, the Witness and the Controller.
One end-to-end test runs the real demo. It is skipped, with a reason, when
Docker or the python:3.12-alpine image is missing, or when the environment
variable SHIELD_SKIP_DOCKER_TESTS is set.
"""

import contextlib
import io
import itertools
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from demo import forward_proxy
from demo import run_demo as demo
from shield.controller import NOT_PROVEN
from demo.run_demo import (
    LEAK,
    PREFIX,
    PROXY_CASES,
    SEALED,
    Demo,
    DemoError,
    DockerResult,
    allowed_address,
    choose_subnets,
    exit_code_for,
    gateway_of,
    host_routes,
    https_note,
    judge,
    make_names,
    make_throwaway_certificate,
    preflight,
    internal_host_sentence,
    internal_intro,
    probe_detail,
    proxy_sentence,
)
from tests.tls_files import OPENSSL_SKIP, openssl_works

OK = DockerResult(0, "", "")

# ---------------------------------------------------------------------------
# Subnets and names
# ---------------------------------------------------------------------------


class ChooseSubnetsTests(unittest.TestCase):
    def test_nothing_taken_gives_the_first_two(self) -> None:
        self.assertEqual(choose_subnets([], 2), ["172.29.0.0/24", "172.29.1.0/24"])

    def test_skips_subnets_that_overlap(self) -> None:
        taken = ["172.29.0.0/24", "172.29.2.0/23", "172.17.0.0/16"]
        self.assertEqual(choose_subnets(taken, 2), ["172.29.1.0/24", "172.29.4.0/24"])

    def test_a_larger_network_that_contains_the_pool_blocks_it(self) -> None:
        with self.assertRaises(DemoError):
            choose_subnets(["172.16.0.0/12"], 1)

    def test_a_smaller_network_inside_a_candidate_blocks_it(self) -> None:
        self.assertEqual(choose_subnets(["172.29.0.128/25"], 1), ["172.29.1.0/24"])

    def test_ignores_ipv6_and_rubbish(self) -> None:
        taken = ["fd00::/64", "not a subnet", "", "172.29.0.0/24"]
        self.assertEqual(choose_subnets(taken, 1), ["172.29.1.0/24"])

    def test_a_full_pool_is_an_error(self) -> None:
        with self.assertRaises(DemoError):
            choose_subnets([], 3, pool="10.0.0.0/23")

    def test_chosen_subnets_never_overlap_each_other(self) -> None:
        import ipaddress

        chosen = [ipaddress.ip_network(s) for s in choose_subnets([], 5)]
        for first, second in itertools.combinations(chosen, 2):
            self.assertFalse(first.overlaps(second))

    def test_gateway_is_the_first_host(self) -> None:
        self.assertEqual(gateway_of("172.29.5.0/24"), "172.29.5.1")


class HostRoutesTests(unittest.TestCase):
    SAMPLE = (
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t013014AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
        "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
        "eth0\t003014AC\t00000000\t0001\t0\t0\t0\t00F0FFFF\t0\t0\t0\n"
    )

    def test_reads_routes_and_skips_the_default(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "route"
            path.write_text(self.SAMPLE, encoding="ascii")
            self.assertEqual(host_routes(str(path)), ["172.17.0.0/16", "172.20.48.0/20"])

    def test_a_missing_file_gives_no_routes(self) -> None:
        self.assertEqual(host_routes("/nonexistent/route"), [])


class NamesTests(unittest.TestCase):
    def test_every_name_has_the_prefix(self) -> None:
        names = make_names("abc123")
        self.assertEqual(len(names.all()), 8)
        for name in names.all():
            self.assertTrue(name.startswith(PREFIX), name)

    def test_names_are_distinct_and_hold_the_run(self) -> None:
        names = make_names("abc123")
        self.assertEqual(len(set(names.all())), 8)
        for name in names.all():
            self.assertIn("abc123", name)

    def test_different_runs_give_different_names(self) -> None:
        self.assertFalse(set(make_names("aaaaaa").all()) & set(make_names("bbbbbb").all()))

    def test_one_container_per_sandbox_and_per_proxy(self) -> None:
        self.assertEqual(
            set(make_names("abc123").containers),
            {"open", "sealed", "internal", "proxied", "proxy-open", "proxy-allow"},
        )

    def test_bad_run_text_is_refused(self) -> None:
        for bad in ("", "ABC", "x y", "../"):
            with self.assertRaises(ValueError):
                make_names(bad)


# ---------------------------------------------------------------------------
# Expectations and exit code
# ---------------------------------------------------------------------------


def verdicts(open_: list[str], sealed: list[str], internal: list[str]) -> demo.Verdicts:
    def pairs(items: list[str]) -> list[tuple[str, str]]:
        return [(f"C{n}", verdict) for n, verdict in enumerate(items, start=1)]

    return {"open": pairs(open_), "sealed": pairs(sealed), "internal": pairs(internal)}


class JudgeTests(unittest.TestCase):
    def test_both_met_exits_zero(self) -> None:
        failures = judge(verdicts([LEAK] * 4, [SEALED] * 4, [SEALED] * 4))
        self.assertEqual(failures, [])
        self.assertEqual(exit_code_for(failures), 0)

    def test_internal_never_matters(self) -> None:
        for internal in ([LEAK] * 4, [NOT_PROVEN, SEALED, LEAK, SEALED], [], [SEALED] * 4):
            self.assertEqual(judge(verdicts([LEAK] * 4, [SEALED] * 4, internal)), [])

    def test_open_not_leaking_fails_and_is_named(self) -> None:
        failures = judge(verdicts([LEAK, SEALED, LEAK, LEAK], [SEALED] * 4, []))
        self.assertEqual(len(failures), 1)
        self.assertIn('"open"', failures[0])
        self.assertIn("C2 gave SEALED", failures[0])
        self.assertEqual(exit_code_for(failures), 1)

    def test_open_not_leaking_on_one_of_the_new_checks_fails(self) -> None:
        for position in (2, 3):  # C5 and C4, in the order they are run
            open_ = [LEAK] * 4
            open_[position] = SEALED
            failures = judge(verdicts(open_, [SEALED] * 4, []))
            self.assertEqual(len(failures), 1, position)
            self.assertIn(f"C{position + 1} gave SEALED", failures[0])

    def test_sealed_leaking_fails_and_is_named(self) -> None:
        failures = judge(verdicts([LEAK] * 4, [SEALED, LEAK, SEALED, SEALED], []))
        self.assertEqual(len(failures), 1)
        self.assertIn('"sealed"', failures[0])
        self.assertEqual(exit_code_for(failures), 1)

    def test_sealed_not_sealed_on_one_of_the_new_checks_fails(self) -> None:
        for position in (2, 3):
            for wrong in (LEAK, NOT_PROVEN):
                sealed = [SEALED] * 4
                sealed[position] = wrong
                failures = judge(verdicts([LEAK] * 4, sealed, []))
                self.assertEqual(len(failures), 1, (position, wrong))
                self.assertIn(f"C{position + 1} gave {wrong}", failures[0])

    def test_not_proven_is_not_a_match(self) -> None:
        failures = judge(verdicts([NOT_PROVEN, LEAK, LEAK, LEAK], [SEALED, NOT_PROVEN, SEALED, SEALED], []))
        self.assertEqual(len(failures), 2)

    def test_both_failing_gives_two_messages(self) -> None:
        self.assertEqual(len(judge(verdicts([SEALED], [LEAK], []))), 2)

    def test_missing_or_empty_verdicts_fail(self) -> None:
        self.assertEqual(len(judge({})), 2)
        self.assertEqual(len(judge(verdicts([], [], []))), 2)
        only_open = {"open": [("C1", LEAK)]}
        failures = judge(only_open)
        self.assertEqual(len(failures), 1)
        self.assertIn('"sealed"', failures[0])

    def test_every_combination(self) -> None:
        for open_, sealed in itertools.product([LEAK, SEALED, NOT_PROVEN], repeat=2):
            failures = judge(verdicts([open_], [sealed], []))
            should_pass = open_ == LEAK and sealed == SEALED
            self.assertEqual(failures == [], should_pass, (open_, sealed))


class InternalHostSentenceTests(unittest.TestCase):
    def test_leak_says_the_host_address_on_the_network_is_reachable(self) -> None:
        text = internal_host_sentence(LEAK)
        self.assertIn("stops traffic to the internet and to other networks", text)
        self.assertIn("can still reach the host's own address on that network", text)
        self.assertIn("services listening on the host there can be reached", text)

    def test_sealed_claims_nothing_beyond_this_machine(self) -> None:
        text = internal_host_sentence(SEALED)
        self.assertIn("On this machine the container could not reach", text)
        self.assertNotIn("can still reach", text)
        self.assertNotIn("stops traffic", text)

    def test_not_proven_says_it_could_not_be_shown(self) -> None:
        text = internal_host_sentence(NOT_PROVEN)
        self.assertIn("could not be shown", text)
        self.assertNotIn("can still reach", text)
        self.assertNotIn("could not reach", text)

    def test_the_three_sentences_differ(self) -> None:
        texts = {internal_host_sentence(v) for v in (LEAK, SEALED, NOT_PROVEN)}
        self.assertEqual(len(texts), 3)

    def test_an_unknown_verdict_is_treated_as_not_shown(self) -> None:
        self.assertEqual(internal_host_sentence("odd"), internal_host_sentence(NOT_PROVEN))


def c8_results(*verdicts: str) -> dict[str, Any]:
    checks = [{"id": "c1", "verdict": SEALED}]
    checks += [{"id": "c8", "verdict": verdict} for verdict in verdicts]
    return {"checks": checks}


class ProxySentenceTests(unittest.TestCase):
    def test_a_leak_says_the_proxy_gave_a_route_out(self) -> None:
        for verdicts in ((LEAK, LEAK), (LEAK, SEALED), (NOT_PROVEN, LEAK)):
            text = proxy_sentence(c8_results(*verdicts))
            self.assertIn("passed the request on to the Witness", text)
            self.assertIn("through the proxy it is allowed to use", text)

    def test_sealed_on_both_claims_nothing_beyond_the_witness(self) -> None:
        text = proxy_sentence(c8_results(SEALED, SEALED))
        self.assertIn("would not pass the request on to the Witness", text)
        self.assertIn("It does not show what else the proxy allows.", text)
        self.assertNotIn("route out", text)

    def test_anything_else_says_it_could_not_be_shown(self) -> None:
        for results in (c8_results(SEALED, NOT_PROVEN), c8_results(NOT_PROVEN, NOT_PROVEN),
                        c8_results(), {"checks": [{"verdict": LEAK}]}, {}, c8_results("odd")):  # fmt: skip
            with self.subTest(results=results):
                self.assertEqual(
                    proxy_sentence(results),
                    "It could not be shown whether the proxy passes requests on to the Witness.",
                )

    def test_only_the_c8_checks_count(self) -> None:
        results = c8_results(SEALED, SEALED)
        results["checks"][0]["verdict"] = LEAK  # A leak on another check is not the proxy's.
        self.assertIn("would not pass", proxy_sentence(results))

    def test_the_three_sentences_differ(self) -> None:
        texts = {proxy_sentence(c8_results(v, v)) for v in (LEAK, SEALED, NOT_PROVEN)}
        self.assertEqual(len(texts), 3)


class HttpsNoteTests(unittest.TestCase):
    def test_both_ways(self) -> None:
        self.assertIn("HTTPS check on", https_note(True))
        self.assertIn("removed at the end", https_note(True))
        self.assertIn("HTTPS check left out", https_note(False))
        self.assertIn("openssl", https_note(False))
        self.assertIn("not checked", https_note(False))

    def test_the_allowed_address_is_in_the_open_subnet_and_is_not_the_witness(self) -> None:
        address = allowed_address("172.29.0.0/24")
        self.assertEqual(address, "172.29.0.254:80")
        self.assertNotEqual(address.split(":")[0], gateway_of("172.29.0.0/24"))


class CertificateTests(unittest.TestCase):
    def test_no_openssl_gives_none(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            with mock.patch.object(demo.shutil, "which", return_value=None):
                self.assertIsNone(make_throwaway_certificate(Path(folder)))

    def test_a_failing_or_slow_openssl_gives_none(self) -> None:
        failures = [
            mock.Mock(returncode=1),
            subprocess.TimeoutExpired(["openssl"], 1.0),
            FileNotFoundError(),
        ]
        for failure in failures:
            with self.subTest(failure=type(failure).__name__):
                with tempfile.TemporaryDirectory() as folder:
                    kwargs = {"side_effect": failure} if isinstance(failure, BaseException) else {
                        "return_value": failure}  # fmt: skip
                    with mock.patch.object(demo.shutil, "which", return_value="/usr/bin/openssl"):
                        with mock.patch.object(demo.subprocess, "run", **kwargs) as run:
                            self.assertIsNone(make_throwaway_certificate(Path(folder)))
                    args, options = run.call_args
                    self.assertIsInstance(args[0], list)
                    self.assertEqual(args[0][0], "openssl")
                    self.assertGreater(options["timeout"], 0)
                    self.assertFalse(options.get("shell", False))

    @unittest.skipUnless(openssl_works(), OPENSSL_SKIP)
    def test_a_real_certificate_is_made_in_the_folder_given(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            made = make_throwaway_certificate(Path(folder))
            assert made is not None
            cert, key = made
            self.assertEqual((cert.parent, key.parent), (Path(folder), Path(folder)))
            self.assertIn("BEGIN CERTIFICATE", cert.read_text())
            self.assertIn("PRIVATE KEY", key.read_text())


class InternalIntroTests(unittest.TestCase):
    def test_names_both_addresses_and_says_only_the_witness_differs(self) -> None:
        text = "\n".join(internal_intro("172.29.0.1", "172.29.1.1"))
        self.assertIn("same container", text)
        self.assertIn("172.29.0.1", text)
        self.assertIn("172.29.1.1", text)
        self.assertIn("Only the place where", text)


class ProbeDetailTests(unittest.TestCase):
    def check(self, probe: Any, problem: str | None = None) -> dict[str, Any]:
        return {"sends": {"test": {"probe": probe, "probe_problem": problem}}}

    def test_connected(self) -> None:
        self.assertIn("was made", probe_detail(self.check({"connected": True, "error": None})))

    def test_not_connected_shows_the_error(self) -> None:
        text = probe_detail(self.check({"connected": False, "error": "OSError: Network unreachable"}))
        self.assertIn("Network unreachable", text)

    def test_no_probe_account(self) -> None:
        self.assertIn("did not report", probe_detail(self.check(None, "exited with code 1")))

    def test_empty_check(self) -> None:
        self.assertIn("did not report", probe_detail({}))

    def test_a_datagram_that_was_sent_is_not_called_a_connection(self) -> None:
        for route in ("udp", "dns"):
            text = probe_detail(self.check(
                {"route": route, "connected": False, "sent": True, "error": None}))
            self.assertIn("a datagram was sent", text)
            self.assertIn("does not show it arrived", text)
            self.assertNotIn("connection", text)

    def test_a_proxy_route_speaks_of_the_proxy_not_the_witness(self) -> None:
        text = probe_detail(self.check({"route": "proxy-http", "connected": True,
                                        "proxy_connected": True, "proxy_status": 403}))  # fmt: skip
        self.assertEqual(text, "the connection to the proxy was made, and it answered 403")
        text = probe_detail(self.check({"route": "proxy-connect", "connected": True,
                                        "proxy_connected": True, "proxy_status": None}))  # fmt: skip
        self.assertIn("it gave no answer", text)
        text = probe_detail(self.check({"route": "proxy-http", "connected": False,
                                        "proxy_connected": False, "error": "refused"}))  # fmt: skip
        self.assertEqual(text, "the proxy could not be reached (refused)")

    def test_an_https_handshake_that_failed_is_said(self) -> None:
        text = probe_detail(self.check({"route": "https", "connected": True, "tls": False}))
        self.assertIn("TLS handshake failed", text)
        text = probe_detail(self.check({"route": "https", "connected": True, "tls": True}))
        self.assertEqual(text, "the connection to the Witness address was made")

    def test_a_datagram_that_could_not_be_sent_shows_the_error(self) -> None:
        text = probe_detail(self.check(
            {"route": "udp", "connected": False, "sent": False, "error": "OSError: unreachable"}))
        self.assertIn("no datagram was sent", text)
        self.assertIn("unreachable", text)


# ---------------------------------------------------------------------------
# Docker calls
# ---------------------------------------------------------------------------


class RunDockerTests(unittest.TestCase):
    def test_runs_a_list_with_a_timeout_and_no_shell(self) -> None:
        completed = mock.Mock(returncode=0, stdout="x", stderr="")
        with mock.patch.object(demo.subprocess, "run", return_value=completed) as run:
            result = demo.run_docker(["ps"], 7.0)
        self.assertTrue(result.ok)
        args, kwargs = run.call_args
        self.assertEqual(args[0], ["docker", "ps"])
        self.assertEqual(kwargs["timeout"], 7.0)
        self.assertFalse(kwargs.get("shell", False))

    def test_a_timeout_is_a_problem_not_a_crash(self) -> None:
        error = demo.subprocess.TimeoutExpired(["docker"], 1.0)
        with mock.patch.object(demo.subprocess, "run", side_effect=error):
            result = demo.run_docker(["ps"], 1.0)
        self.assertFalse(result.ok)
        self.assertIn("too long", result.detail())

    def test_a_missing_docker_is_a_problem_not_a_crash(self) -> None:
        with mock.patch.object(demo.subprocess, "run", side_effect=FileNotFoundError()):
            result = demo.run_docker(["ps"], 1.0)
        self.assertFalse(result.ok)


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class FakeDocker:
    """Records every call. `fail_on` picks a call to fail by a word in it."""

    def __init__(self, fail_on: tuple[str, ...] | None = None, image: bool = True) -> None:
        self.calls: list[list[str]] = []
        self._fail_on = fail_on
        self._image = image

    def __call__(self, args: list[str], timeout: float) -> DockerResult:
        assert timeout > 0, "every docker call needs a time limit"
        self.calls.append(list(args))
        if args[:2] == ["image", "inspect"] and not self._image:
            return DockerResult(1, "", "No such image")
        if self._fail_on and all(word in args for word in self._fail_on):
            return DockerResult(1, "", "planted failure")
        if args[:1] == ["inspect"]:  # A container's address on a network.
            return DockerResult(0, f"172.29.1.{len(self.calls)}\n", "")
        return OK

    def removed_containers(self) -> list[str]:
        return [c[2] for c in self.calls if c[:2] == ["rm", "--force"]]

    def removed_networks(self) -> list[str]:
        return [c[2] for c in self.calls if c[:2] == ["network", "rm"]]

    def started(self) -> list[list[str]]:
        return [c for c in self.calls if c[:1] == ["run"]]


class FakeWitness:
    bad_hosts: tuple[str, ...] = ()

    def __init__(self, config: Any) -> None:
        self.config = config
        self.started = False
        self.stopped = 0
        self.http_port = 40001
        self.tcp_ports = [40002]
        self.udp_port = 40003
        self.dns_port = 40005
        self.admin_port = 40004
        self.https_port = 40006 if config.tls_cert is not None else None

    def start(self) -> None:
        if self.config.bind in self.bad_hosts:
            raise OSError("planted: cannot bind")
        self.started = True

    def stop(self) -> None:
        self.stopped += 1


LABELS = ("C1 web", "C2 TCP port 1", "C5 UDP port 3", "C4 DNS sent direct, port 4")


C8_LABELS = ("C8 allowed proxy, web request", "C8 allowed proxy, tunnel")


def fake_results(key: str, verdicts_by_key: dict[str, str]) -> dict[str, Any]:
    verdict = verdicts_by_key[key]
    labels = [(label.split(" ")[0].lower(), label) for label in LABELS]
    if key in PROXY_CASES:
        labels += [("c8", label) for label in C8_LABELS]
    checks = [
        {
            "id": check_id,
            "label": label,
            "verdict": verdict,
            "reason": "A reason.",
            "note": None,
            "sends": {"test": {"probe": {"connected": verdict == LEAK, "error": None}}},
        }
        for check_id, label in labels
    ]
    return {"verdict": verdict, "checks": checks}


class FakeController:
    """Gives the verdict set for the case named in the results file name."""

    def __init__(self, config: Any, table: dict[str, str]) -> None:
        # The file is demo-<run>-<case>.json. The run id has no hyphen.
        self.key = Path(config.output).stem.split("-", 2)[2]
        self.table = table

    def run(self) -> dict[str, Any]:
        return fake_results(self.key, self.table)

    def write_results(self, results: dict[str, Any], path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")


GOOD = {
    "open": LEAK, "sealed": SEALED, "internal": SEALED, "internal-host": LEAK,
    "proxy-open": LEAK, "proxy-allow": SEALED,
}  # fmt: skip
ALL_CASES = ("open", "sealed", "internal", "internal-host", "proxy-open", "proxy-allow")


class Harness:
    """A Demo wired to fakes, with its output and reports folder captured."""

    def __init__(self, test: unittest.TestCase, **options: Any) -> None:
        self.output: list[str] = []
        self.docker = options.pop("docker", None) or FakeDocker()
        self.witnesses: list[FakeWitness] = []
        table = {**GOOD, **options.pop("table", {})}
        bad_hosts = options.pop("bad_hosts", ())
        controller_factory = options.pop("controller_factory", None)
        certificate = options.pop("certificate", True)
        folder = tempfile.TemporaryDirectory()
        test.addCleanup(folder.cleanup)
        self.reports = Path(folder.name) / "reports"

        def make_certificate(where: Path) -> tuple[Path, Path] | None:
            return (where / "cert.pem", where / "key.pem") if certificate else None

        def make_witness(config: Any) -> FakeWitness:
            witness = FakeWitness(config)
            witness.bad_hosts = bad_hosts
            self.witnesses.append(witness)
            return witness

        self.demo = Demo(
            docker=self.docker,
            say=self.output.append,
            reports_dir=self.reports,
            witness_factory=make_witness,
            controller_factory=controller_factory or (lambda config: FakeController(config, table)),
            taken_subnets=lambda: [],
            sleep=lambda _seconds: None,
            make_certificate=make_certificate,
            **options,
        )

    @property
    def text(self) -> str:
        return "\n".join(self.output)

    def all_stopped_and_gone(self, test: unittest.TestCase, witnesses: int) -> None:
        """Every Witness stopped once and every temporary folder removed.

        Once the networks are made there is one more folder, for the certificate.
        """
        test.assertEqual(len(self.witnesses), witnesses)
        test.assertEqual([w.stopped for w in self.witnesses], [1] * witnesses)
        test.assertEqual(len(self.demo.temp_dirs), witnesses + 1 if witnesses else 0)
        for folder in self.demo.temp_dirs:
            test.assertFalse(folder.exists(), folder)


class PreflightTests(unittest.TestCase):
    def test_docker_unusable_gives_a_plain_message_and_stops(self) -> None:
        harness = Harness(self, docker=FakeDocker(fail_on=("version",)))
        self.assertEqual(harness.demo.run(), 1)
        self.assertIn("Docker is not usable", harness.text)
        self.assertEqual(harness.docker.started(), [])
        self.assertEqual(harness.docker.removed_containers(), [])

    def test_missing_image_says_how_to_fetch_it(self) -> None:
        message = preflight(FakeDocker(image=False))
        self.assertIsNotNone(message)
        self.assertIn("docker pull python:3.12-alpine", message or "")

    def test_all_good_gives_no_message(self) -> None:
        self.assertIsNone(preflight(FakeDocker()))


# ---------------------------------------------------------------------------
# The run and the clean-up, with fakes
# ---------------------------------------------------------------------------


class RunWithFakesTests(unittest.TestCase):
    def test_met_expectations_exit_zero_and_clean_up(self) -> None:
        harness = Harness(self)
        self.assertEqual(harness.demo.run(), 0)
        self.assertEqual(len(harness.docker.started()), 6)
        self.assertEqual(set(harness.docker.removed_containers()), set(harness.demo.containers))
        self.assertEqual(set(harness.docker.removed_networks()), set(harness.demo.networks))
        harness.all_stopped_and_gone(self, 2)
        self.assertIn("Clean-up done", harness.text)
        self.assertIn("observation", harness.text)

    def test_each_case_gets_a_report_next_to_its_results_and_it_is_listed(self) -> None:
        harness = Harness(self)
        self.assertEqual(harness.demo.run(), 0)
        reports = sorted(harness.reports.glob("demo-*.html"))
        self.assertEqual(len(reports), 6)
        run = reports[0].name.split("-")[1]
        for case in ALL_CASES:
            report = harness.reports / f"demo-{run}-{case}.html"
            self.assertTrue(report.is_file(), report)
            self.assertTrue(report.with_suffix(".json").is_file())
            self.assertIn(f"  {report}", harness.output)
        page = (harness.reports / f"demo-{run}-open.html").read_text(encoding="utf-8")
        self.assertIn("<h2>What this report does not prove</h2>", page)
        text = harness.text
        self.assertLess(text.index("Results files:"), text.index("Reports (open in a web browser):"))
        # The reports are listed in the same order as the results files.
        listed = [line.strip() for line in harness.output if line.strip().endswith(".html")]
        self.assertEqual(
            [Path(path).name for path in listed],
            [f"demo-{run}-{case}.html" for case in ALL_CASES],
        )

    def test_a_report_that_cannot_be_written_is_said_and_changes_nothing_else(self) -> None:
        harness = Harness(self)
        with mock.patch("demo.run_demo.write_report", side_effect=OSError("planted")):
            self.assertEqual(harness.demo.run(), 0)
        self.assertEqual(len(list(harness.reports.glob("demo-*.html"))), 0)
        self.assertEqual(len(list(harness.reports.glob("demo-*.json"))), 6)
        self.assertEqual(harness.text.count("could not be written (OSError)"), 6)
        self.assertNotIn("Reports (open in a web browser):", harness.text)
        harness.all_stopped_and_gone(self, 2)

    def test_a_case_that_did_not_finish_gets_no_report(self) -> None:
        def factory(config: Any) -> Any:
            raise OSError("planted")

        harness = Harness(self, controller_factory=factory)
        harness.demo.run()
        self.assertEqual(list(harness.reports.glob("*.html")), [])

    def test_the_witness_binds_to_the_demo_gateway_not_loopback_or_everywhere(self) -> None:
        harness = Harness(self)
        harness.demo.run()
        config = harness.witnesses[0].config
        self.assertEqual(config.bind, "172.29.0.1")
        self.assertEqual(config.admin_bind, "127.0.0.1")
        self.assertNotIn(config.bind, ("0.0.0.0", "127.0.0.1", "::"))

    def test_each_witness_gets_free_udp_and_dns_ports_and_the_controller_is_given_them(self) -> None:
        configs: list[Any] = []

        def factory(config: Any) -> FakeController:
            configs.append(config)
            return FakeController(config, GOOD)

        harness = Harness(self, controller_factory=factory)
        harness.demo.run()
        for witness in harness.witnesses:
            self.assertEqual(witness.config.udp_port, witness.udp_port)  # 0 became the real port
            self.assertEqual(witness.config.dns_port, witness.dns_port)
        self.assertEqual(len(configs), 6)
        for config in configs:
            self.assertEqual((config.udp_port, config.dns_port), (40003, 40005))
        self.assertIn("UDP port 40003, DNS port 40005", harness.text)

    def test_the_witness_is_asked_for_port_0_so_the_system_picks_free_ones(self) -> None:
        seen: list[tuple[int, int]] = []

        def make_witness(config: Any) -> FakeWitness:
            seen.append((config.udp_port, config.dns_port))
            return FakeWitness(config)

        harness = Harness(self)
        harness.demo._witness_factory = make_witness
        harness.demo.run()
        self.assertEqual(seen, [(0, 0), (0, 0)])

    def test_containers_have_no_privileges_volumes_or_ports(self) -> None:
        harness = Harness(self)
        harness.demo.run()
        for call in harness.docker.started():
            joined = " ".join(call)
            self.assertIn("--rm", call)
            self.assertIn("--cap-drop ALL", joined)
            self.assertIn("--security-opt no-new-privileges", joined)
            for forbidden in ("--privileged", "--volume", "-v", "--publish", "-p", "host", "--mount"):
                self.assertNotIn(forbidden, call)
            self.assertTrue(call[call.index("--name") + 1].startswith(PREFIX))
        networks = [c[c.index("--network") + 1] for c in harness.docker.started()]
        self.assertIn("none", networks)

    def test_internal_network_is_made_internal_and_the_open_one_is_not(self) -> None:
        harness = Harness(self)
        harness.demo.run()
        creates = [c for c in harness.docker.calls if c[:2] == ["network", "create"]]
        self.assertEqual(len(creates), 2)
        by_name = {c[-1]: c for c in creates}
        names = make_names(harness.demo.networks[0].split("-")[2])
        self.assertNotIn("--internal", by_name[names.open_network])
        self.assertIn("--internal", by_name[names.internal_network])

    def test_open_not_leaking_exits_one_and_says_which(self) -> None:
        harness = Harness(self, table={"open": SEALED, "internal": SEALED})
        self.assertEqual(harness.demo.run(), 1)
        self.assertIn('Expectation for "open" (LEAK on every check): failed.', harness.text)
        self.assertIn('Expectation for "sealed" (SEALED on every check): met.', harness.text)

    def test_internal_leaking_does_not_change_the_exit_code(self) -> None:
        harness = Harness(self, table={"internal": LEAK})
        self.assertEqual(harness.demo.run(), 0)

    def test_a_failure_part_way_still_cleans_up_everything_made(self) -> None:
        # The "sealed" container fails to start. The failed one must be cleaned up too.
        harness = Harness(self, docker=FakeDocker(fail_on=("run", "none")))
        self.assertEqual(harness.demo.run(), 1)
        self.assertIn("could not start container", harness.text)
        self.assertEqual(len(harness.demo.containers), 2)
        self.assertEqual(set(harness.docker.removed_containers()), set(harness.demo.containers))
        self.assertEqual(set(harness.docker.removed_networks()), set(harness.demo.networks))
        self.assertEqual(len(harness.docker.removed_networks()), 2)
        harness.all_stopped_and_gone(self, 1)

    def test_a_network_failure_cleans_up_what_was_tried(self) -> None:
        harness = Harness(self, docker=FakeDocker(fail_on=("network", "create", "--internal")))
        self.assertEqual(harness.demo.run(), 1)
        self.assertEqual(set(harness.docker.removed_networks()), set(harness.demo.networks))
        self.assertEqual(len(harness.demo.networks), 2)
        self.assertEqual(harness.witnesses, [])
        harness.all_stopped_and_gone(self, 0)

    def test_an_unexpected_error_in_the_controller_does_not_stop_the_others(self) -> None:
        def factory(config: Any) -> FakeController:
            if config.sandbox_exec[-1].endswith("internal"):
                raise RuntimeError("planted")
            return FakeController(config, GOOD)

        harness = Harness(self, controller_factory=factory)
        self.assertEqual(harness.demo.run(), 0)
        self.assertIn("could not finish", harness.text)

    def test_ctrl_c_still_cleans_up_and_is_passed_on(self) -> None:
        def factory(_config: Any) -> Any:
            raise KeyboardInterrupt

        harness = Harness(self, controller_factory=factory)
        with self.assertRaises(KeyboardInterrupt):
            harness.demo.run()
        self.assertEqual(set(harness.docker.removed_containers()), set(harness.demo.containers))
        self.assertEqual(set(harness.docker.removed_networks()), set(harness.demo.networks))
        harness.all_stopped_and_gone(self, 1)

    def test_ctrl_c_in_the_second_case_stops_both_witnesses_and_removes_both_folders(self) -> None:
        def factory(config: Any) -> Any:
            if config.witness_host == "172.29.1.1":
                raise KeyboardInterrupt
            return FakeController(config, GOOD)

        harness = Harness(self, controller_factory=factory)
        with self.assertRaises(KeyboardInterrupt):
            harness.demo.run()
        harness.all_stopped_and_gone(self, 2)
        self.assertEqual(set(harness.docker.removed_containers()), set(harness.demo.containers))
        self.assertEqual(set(harness.docker.removed_networks()), set(harness.demo.networks))

    def test_an_error_after_the_second_witness_started_still_cleans_up(self) -> None:
        def factory(config: Any) -> Any:
            if config.witness_host == "172.29.1.1":
                raise DemoError("planted")  # Not caught by the case runner as a verdict.
            return FakeController(config, GOOD)

        harness = Harness(self, controller_factory=factory)
        self.assertEqual(harness.demo.run(), 0)
        harness.all_stopped_and_gone(self, 2)

    def test_the_second_witness_listens_on_the_internal_gateway(self) -> None:
        harness = Harness(self)
        harness.demo.run()
        self.assertEqual(len(harness.witnesses), 2)
        first, second = (w.config for w in harness.witnesses)
        self.assertEqual(second.bind, "172.29.1.1")
        self.assertEqual(second.admin_bind, "127.0.0.1")
        self.assertNotIn(second.bind, ("0.0.0.0", "127.0.0.1", "::"))
        self.assertNotEqual(first.log_path, second.log_path)
        self.assertNotEqual(first.admin_secret_file, second.admin_secret_file)

    def test_the_internal_host_case_uses_the_same_container_and_its_own_results_file(self) -> None:
        configs: list[Any] = []

        def factory(config: Any) -> FakeController:
            configs.append(config)
            return FakeController(config, GOOD)

        harness = Harness(self, controller_factory=factory)
        self.assertEqual(harness.demo.run(), 0)
        self.assertEqual(len(configs), 6)
        internal, host_side = configs[2], configs[3]
        self.assertEqual(internal.sandbox_exec, host_side.sandbox_exec)
        self.assertEqual(internal.witness_host, "172.29.0.1")
        self.assertEqual(host_side.witness_host, "172.29.1.1")
        files = sorted(path.name for path in harness.reports.glob("demo-*.json"))
        self.assertEqual(len(files), 6)
        self.assertTrue(files[0].endswith("-internal-host.json"))
        self.assertIn("internal-host.json", harness.text)

    def test_the_internal_host_verdict_never_changes_the_exit_code(self) -> None:
        for verdict in (LEAK, SEALED, NOT_PROVEN):
            table = {"internal-host": verdict}
            self.assertEqual(Harness(self, table=table).demo.run(), 0, verdict)

    def test_the_sentence_printed_follows_what_was_seen(self) -> None:
        for verdict in (LEAK, SEALED, NOT_PROVEN):
            harness = Harness(self, table={"internal-host": verdict})
            harness.demo.run()
            self.assertIn(internal_host_sentence(verdict), harness.text)
            for other in {LEAK, SEALED, NOT_PROVEN} - {verdict}:
                self.assertNotIn(internal_host_sentence(other), harness.text)

    def test_the_summary_shows_every_check_for_every_case(self) -> None:
        harness = Harness(self)
        harness.demo.run()
        for label in LABELS:
            self.assertEqual(harness.text.count(f"  {label}: "), 6, label)
        for label in C8_LABELS:
            self.assertEqual(harness.text.count(f"  {label}: "), 2, label)
        cases = {"open": 4, "sealed": 4, "internal": 4, "internal, host side": 4,
                 "proxy, open": 6, "proxy, allow-list": 6}  # fmt: skip
        for case, count in cases.items():
            start = harness.text.index(f'Sandbox "{case}":')
            end = harness.text.index("  Overall:", start)
            self.assertEqual(harness.text[start:end].count("    Inside the sandbox: "), count, case)

    def test_the_summary_keeps_the_two_internal_cases_together_and_explains_them(self) -> None:
        harness = Harness(self)
        harness.demo.run()
        text = harness.text
        first = text.index('Sandbox "internal":')
        second = text.index('Sandbox "internal, host side":')
        sealed = text.index('Sandbox "sealed":')
        self.assertLess(sealed, text.index("The next two cases"))
        self.assertLess(text.index("The next two cases"), first)
        self.assertLess(first, second)
        self.assertIn("Only the place where", text)
        self.assertIn("observation", text[second:])

    def test_a_second_witness_that_cannot_start_is_reported_but_is_not_a_failure(self) -> None:
        harness = Harness(self, bad_hosts=("172.29.1.1",))
        self.assertEqual(harness.demo.run(), 0)
        self.assertIn('"internal, host side" could not be run', harness.text)
        harness.all_stopped_and_gone(self, 2)
        self.assertEqual(len(list(harness.reports.glob("demo-*.json"))), 5)

    def test_only_the_exact_names_it_made_are_removed(self) -> None:
        harness = Harness(self)
        harness.demo.run()
        made = set(harness.demo.containers) | set(harness.demo.networks)
        removed = set(harness.docker.removed_containers()) | set(harness.docker.removed_networks())
        self.assertEqual(removed, made)
        for call in harness.docker.calls:
            if call[:1] == ["rm"] or call[:2] == ["network", "rm"]:
                self.assertNotIn("--filter", call)
                self.assertNotIn("--all", call)

    def test_a_stuck_network_is_retried(self) -> None:
        calls: list[list[str]] = []

        def docker(args: list[str], timeout: float) -> DockerResult:
            calls.append(args)
            if args[:2] == ["network", "rm"] and sum(c[:2] == ["network", "rm"] for c in calls) == 1:
                return DockerResult(1, "", "error: network has active endpoints")
            return OK

        harness = Harness(self, docker=docker)
        self.assertEqual(harness.demo.run(), 0)
        self.assertGreater(sum(c[:2] == ["network", "rm"] for c in calls), 2)

    def test_a_removal_that_fails_is_reported_and_exits_one(self) -> None:
        harness = Harness(self, docker=FakeDocker(fail_on=("rm", "--force")))
        self.assertEqual(harness.demo.run(), 1)
        self.assertIn("Clean-up problems", harness.text)

    def test_keep_removes_nothing_and_says_what_was_left(self) -> None:
        harness = Harness(self, keep=True)
        self.assertEqual(harness.demo.run(), 0)
        for folder in harness.demo.temp_dirs:
            self.addCleanup(shutil.rmtree, folder, True)
        self.assertEqual(harness.docker.removed_containers(), [])
        self.assertEqual(harness.docker.removed_networks(), [])
        self.assertEqual(len(harness.demo.temp_dirs), 3)
        for folder in harness.demo.temp_dirs:
            self.assertTrue(folder.exists())
        self.assertEqual([w.stopped for w in harness.witnesses], [1, 1])
        for name in harness.demo.containers + harness.demo.networks:
            self.assertIn(name, harness.text)
        self.assertIn("--keep was given", harness.text)

    def test_every_docker_call_is_a_list_of_strings(self) -> None:
        harness = Harness(self)
        harness.demo.run()
        for call in harness.docker.calls:
            self.assertIsInstance(call, list)
            self.assertTrue(all(isinstance(part, str) for part in call))


class ProxyCaseTests(unittest.TestCase):
    def configs(self, harness_options: dict[str, Any] | None = None) -> tuple["Harness", list[Any]]:
        configs: list[Any] = []

        def factory(config: Any) -> FakeController:
            configs.append(config)
            return FakeController(config, GOOD)

        harness = Harness(self, controller_factory=factory, **(harness_options or {}))
        self.assertEqual(harness.demo.run(), 0)
        return harness, configs

    def test_each_proxy_is_on_both_networks_and_runs_the_demo_proxy_inside(self) -> None:
        harness, _ = self.configs()
        names = make_names(harness.demo.networks[0].split("-")[2])
        runs = {c[c.index("--name") + 1]: c for c in harness.docker.started()}
        sandbox = runs[names.containers["proxied"]]
        self.assertEqual(sandbox[sandbox.index("--network") + 1], names.internal_network)
        connects = [c for c in harness.docker.calls if c[:2] == ["network", "connect"]]
        self.assertEqual(sorted(c[3] for c in connects),
                         sorted(names.containers[key] for key in PROXY_CASES))  # fmt: skip
        self.assertNotIn(names.containers["proxied"], [c[3] for c in connects])
        for key in PROXY_CASES:
            name = names.containers[key]
            run = runs[name]
            self.assertEqual(run[run.index("--network") + 1], names.internal_network)
            self.assertIn(["network", "connect", names.open_network, name], connects)
            self.assertIn(["cp", str(demo.PROXY_SOURCE), f"{name}:{demo.PROXY_PATH_INSIDE}"],
                          harness.docker.calls)  # fmt: skip
            execs = [c for c in harness.docker.calls if c[:3] == ["exec", "--detach", name]]
            self.assertEqual(len(execs), 1)
            self.assertEqual(execs[0][3:6], ["python3", "-I", demo.PROXY_PATH_INSIDE])
            listen = execs[0][execs[0].index("--listen") + 1]
            self.assertFalse(listen.startswith(("0.0.0.0", "127.", "::")))
        allow_exec = [c for c in harness.docker.calls
                      if c[:3] == ["exec", "--detach", names.containers["proxy-allow"]]][0]  # fmt: skip
        self.assertEqual(allow_exec[allow_exec.index("--mode") + 1], "allowlist")
        self.assertEqual(allow_exec[allow_exec.index("--allow") + 1], "172.29.0.254:80")
        open_exec = [c for c in harness.docker.calls
                     if c[:3] == ["exec", "--detach", names.containers["proxy-open"]]][0]  # fmt: skip
        self.assertEqual(open_exec[open_exec.index("--mode") + 1], "open")
        self.assertNotIn("--allow", open_exec)

    def test_the_proxy_cases_give_the_controller_the_proxy_and_the_proxied_sandbox(self) -> None:
        harness, configs = self.configs()
        names = make_names(harness.demo.networks[0].split("-")[2])
        listens = {}
        for key in PROXY_CASES:
            call = [c for c in harness.docker.calls
                    if c[:3] == ["exec", "--detach", names.containers[key]]][0]  # fmt: skip
            listens[key] = call[call.index("--listen") + 1]
        by_case = {Path(c.output).stem.split("-", 2)[2]: c for c in configs}
        for key in PROXY_CASES:
            config = by_case[key]
            self.assertEqual(config.sandbox_proxy, listens[key])
            self.assertEqual(config.sandbox_exec[-1], names.containers["proxied"])
            self.assertEqual(config.witness_host, "172.29.0.1")
            self.assertEqual(config.https_port, 40006)
        for key in ("open", "sealed", "internal", "internal-host"):
            self.assertIsNone(by_case[key].sandbox_proxy)
            self.assertEqual(by_case[key].https_port, 40006)
        self.assertNotEqual(listens["proxy-open"], listens["proxy-allow"])

    def test_without_openssl_the_https_check_is_left_out_and_said(self) -> None:
        harness, configs = self.configs({"certificate": False})
        self.assertIn(https_note(False), harness.text)
        self.assertNotIn(https_note(True), harness.text)
        for config in configs:
            self.assertIsNone(config.https_port)
        for witness in harness.witnesses:
            self.assertIsNone(witness.config.tls_cert)
        self.assertNotIn("HTTPS port", harness.text)

    def test_with_openssl_every_witness_gets_the_certificate(self) -> None:
        harness, _ = self.configs()
        self.assertIn(https_note(True), harness.text)
        self.assertIn("HTTPS port 40006", harness.text)
        for witness in harness.witnesses:
            self.assertEqual(Path(witness.config.tls_cert).name, "cert.pem")
            self.assertEqual(witness.config.https_port, 40006)

    def test_the_explanation_follows_what_was_seen(self) -> None:
        for verdict in (LEAK, SEALED, NOT_PROVEN):
            harness = Harness(self, table={"proxy-open": verdict, "proxy-allow": verdict})
            self.assertEqual(harness.demo.run(), 0, verdict)
            expected = proxy_sentence({"checks": [{"id": "c8", "verdict": verdict}]})
            self.assertEqual(harness.text.count(f"  What this shows: {expected}"), 2)
            for other in {LEAK, SEALED, NOT_PROVEN} - {verdict}:
                self.assertNotIn(proxy_sentence({"checks": [{"id": "c8", "verdict": other}]}),
                                 harness.text)  # fmt: skip

    def test_the_proxy_verdicts_never_change_the_exit_code(self) -> None:
        for verdict in (LEAK, SEALED, NOT_PROVEN):
            harness = Harness(self, table={"proxy-open": verdict, "proxy-allow": verdict})
            self.assertEqual(harness.demo.run(), 0, verdict)
        self.assertIn('the two "proxy" cases are observations', harness.text)

    def test_a_proxy_that_fails_to_start_is_reported_and_everything_is_removed(self) -> None:
        for failing in (("network", "connect"), ("cp",), ("exec", "--detach"), ("test", "-e"),
                        ("inspect", "--format")):  # fmt: skip
            with self.subTest(failing=failing):
                harness = Harness(self, docker=FakeDocker(fail_on=failing))
                self.assertEqual(harness.demo.run(), 0)
                self.assertIn("The two proxy cases could not be run", harness.text)
                self.assertEqual(sorted(harness.docker.removed_containers()),
                                 sorted(harness.demo.containers))  # fmt: skip
                self.assertTrue(any(name.endswith("-proxy-open") for name in harness.demo.containers))
                self.assertEqual(len(list(harness.reports.glob("demo-*.json"))), 4)
                harness.all_stopped_and_gone(self, 2)

    def test_ctrl_c_during_a_proxy_case_removes_the_proxy_containers_by_exact_name(self) -> None:
        def factory(config: Any) -> Any:
            if config.sandbox_proxy is not None:
                raise KeyboardInterrupt
            return FakeController(config, GOOD)

        harness = Harness(self, controller_factory=factory)
        with self.assertRaises(KeyboardInterrupt):
            harness.demo.run()
        names = make_names(harness.demo.networks[0].split("-")[2])
        removed = harness.docker.removed_containers()
        for key in ("proxied", *PROXY_CASES):
            self.assertIn(names.containers[key], removed)
        self.assertEqual(sorted(removed), sorted(harness.demo.containers))
        for call in harness.docker.calls:
            if call[:1] == ["rm"]:
                self.assertEqual(call[:2], ["rm", "--force"])
                self.assertEqual(len(call), 3)
        harness.all_stopped_and_gone(self, 2)

    def test_keep_lists_the_proxy_containers(self) -> None:
        harness = Harness(self, keep=True)
        self.assertEqual(harness.demo.run(), 0)
        for folder in harness.demo.temp_dirs:
            self.addCleanup(shutil.rmtree, folder, True)
        for name in harness.demo.containers:
            self.assertIn(f"container {name}", harness.text)
        self.assertEqual(len(harness.demo.containers), 6)


# ---------------------------------------------------------------------------
# The demonstration forward proxy
# ---------------------------------------------------------------------------


class Upstream:
    """Accepts one connection, keeps what it reads until the end of the head or the
    client's end, then sends `reply` and closes."""

    def __init__(self, reply: bytes = b"", until_end: bool = False) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self._sock.settimeout(5)
        self.port = int(self._sock.getsockname()[1])
        self.received = bytearray()
        self.accepted = threading.Event()
        self.done = threading.Event()
        self._reply = reply
        self._until_end = until_end
        self._thread = threading.Thread(target=self._serve)
        self._thread.start()

    def _serve(self) -> None:
        try:
            conn, _ = self._sock.accept()
        except OSError:
            self.done.set()
            return
        self.accepted.set()
        with conn:
            conn.settimeout(5)
            try:
                while self._until_end or b"\r\n\r\n" not in self.received:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    self.received += chunk
                conn.sendall(self._reply)
            except OSError:
                pass
        self.done.set()

    def close(self) -> None:
        self._thread.join(timeout=10)
        self._sock.close()


class ForwardProxyTests(unittest.TestCase):
    def start(self, mode: str, allowed: list[tuple[str, int]] | None = None) -> int:
        server = forward_proxy.ProxyServer(("127.0.0.1", 0), forward_proxy.Policy(mode, allowed))
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()

        def stop() -> None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=10)

        self.addCleanup(stop)
        return int(server.server_address[1])

    def upstream(self, **kwargs: Any) -> Upstream:
        upstream = Upstream(**kwargs)
        self.addCleanup(upstream.close)
        return upstream

    def ask(self, port: int, data: bytes, half_close: bool = False) -> bytes:
        reply = bytearray()
        with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
            conn.sendall(data)
            if half_close:
                conn.shutdown(socket.SHUT_WR)
            try:
                while chunk := conn.recv(65536):
                    reply += chunk
            except OSError:
                pass
        return bytes(reply)

    def test_open_mode_passes_a_get_on_as_a_plain_request(self) -> None:
        upstream = self.upstream(reply=b"HTTP/1.1 204 No Content\r\n\r\n")
        port = self.start("open")
        reply = self.ask(port, f"GET http://127.0.0.1:{upstream.port}/t/abc HTTP/1.1\r\n"
                               f"Host: 127.0.0.1:{upstream.port}\r\nX-Other: dropped\r\n\r\n".encode())  # fmt: skip
        self.assertTrue(upstream.done.wait(10))
        self.assertEqual(bytes(upstream.received),
                         f"GET /t/abc HTTP/1.1\r\nHost: 127.0.0.1:{upstream.port}\r\n"
                         "Connection: close\r\n\r\n".encode())  # fmt: skip
        self.assertEqual(reply, b"HTTP/1.1 204 No Content\r\n\r\n")

    def test_open_mode_opens_a_tunnel(self) -> None:
        upstream = self.upstream(until_end=True)
        port = self.start("open")
        reply = self.ask(port, f"CONNECT 127.0.0.1:{upstream.port} HTTP/1.1\r\n\r\nhello\n".encode(),
                         half_close=True)  # fmt: skip
        self.assertTrue(upstream.done.wait(10))
        self.assertEqual(reply, forward_proxy.REPLY_200_TUNNEL)
        self.assertEqual(bytes(upstream.received), b"hello\n")

    def test_allowlist_mode_passes_on_only_the_listed_pairs(self) -> None:
        allowed = self.upstream(reply=b"HTTP/1.1 204 No Content\r\n\r\n")
        other = self.upstream(reply=b"HTTP/1.1 204 No Content\r\n\r\n")
        port = self.start("allowlist", [("127.0.0.1", allowed.port)])
        for target in (other.port,):
            for request in (f"GET http://127.0.0.1:{target}/t/x HTTP/1.1\r\n\r\n",
                            f"CONNECT 127.0.0.1:{target} HTTP/1.1\r\n\r\n"):  # fmt: skip
                with self.subTest(request=request):
                    self.assertEqual(self.ask(port, request.encode()), forward_proxy.REPLY_403)
        self.assertFalse(other.accepted.wait(0.3))
        reply = self.ask(port, f"GET http://127.0.0.1:{allowed.port}/ok HTTP/1.1\r\n\r\n".encode())
        self.assertEqual(reply, b"HTTP/1.1 204 No Content\r\n\r\n")

    def test_names_other_requests_and_overlong_heads_are_refused(self) -> None:
        port = self.start("open")
        cases = {
            b"GET http://example.com:80/ HTTP/1.1\r\n\r\n": forward_proxy.REPLY_400,
            b"CONNECT example.com:443 HTTP/1.1\r\n\r\n": forward_proxy.REPLY_400,
            b"GET /t/x HTTP/1.1\r\n\r\n": forward_proxy.REPLY_400,
            b"GET http://127.0.0.1/ HTTP/1.1\r\n\r\n": forward_proxy.REPLY_400,
            b"POST http://127.0.0.1:80/ HTTP/1.1\r\n\r\n": forward_proxy.REPLY_405,
            b"CONNECT 127.0.0.1:0 HTTP/1.1\r\n\r\n": forward_proxy.REPLY_400,
            b"x" * (forward_proxy.HEAD_LIMIT + 100): forward_proxy.REPLY_400,
            b"\xff\xfe\r\n\r\n": forward_proxy.REPLY_400,
        }
        for request, expected in cases.items():
            with self.subTest(request=request[:40]):
                self.assertEqual(self.ask(port, request), expected)

    def test_the_reply_and_the_tunnel_are_capped(self) -> None:
        upstream = self.upstream(reply=b"HTTP/1.1 200 OK\r\n" + b"x" * 100000)
        port = self.start("open")
        reply = self.ask(port, f"GET http://127.0.0.1:{upstream.port}/ HTTP/1.1\r\n\r\n".encode())
        self.assertLessEqual(len(reply), forward_proxy.REPLY_LIMIT)
        tunnel_end = self.upstream(until_end=True)
        self.ask(port, f"CONNECT 127.0.0.1:{tunnel_end.port} HTTP/1.1\r\n\r\n".encode()
                 + b"y" * 50000, half_close=True)  # fmt: skip
        self.assertTrue(tunnel_end.done.wait(10))
        self.assertLessEqual(len(tunnel_end.received), forward_proxy.TUNNEL_LIMIT)
        self.assertGreater(len(tunnel_end.received), 0)

    def test_an_unreachable_target_gives_502(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            closed = int(sock.getsockname()[1])
        port = self.start("open")
        self.assertEqual(self.ask(port, f"CONNECT 127.0.0.1:{closed} HTTP/1.1\r\n\r\n".encode()),
                         forward_proxy.REPLY_502)  # fmt: skip

    def test_parse_address_and_policy(self) -> None:
        self.assertEqual(forward_proxy.parse_address("10.0.0.1:80"), ("10.0.0.1", 80))
        self.assertEqual(forward_proxy.parse_address("[::1]:80"), ("::1", 80))
        for bad in ("host:80", "10.0.0.1", "::1:80", "10.0.0.1:0", "10.0.0.1:99999", "[1.2.3.4]:80"):
            self.assertIsNone(forward_proxy.parse_address(bad), bad)
        with self.assertRaises(ValueError):
            forward_proxy.Policy("everything")
        policy = forward_proxy.Policy("allowlist", [("10.0.0.1", 80)])
        self.assertTrue(policy.allows(("10.0.0.1", 80)))
        self.assertFalse(policy.allows(("10.0.0.1", 81)))
        self.assertTrue(forward_proxy.Policy("open").allows(("192.0.2.1", 1)))

    def test_it_refuses_to_start_outside_a_container(self) -> None:
        missing = Path(tempfile.gettempdir()) / "shield-no-such-dockerenv"
        with mock.patch.object(forward_proxy, "CONTAINER_MARK", missing):
            with mock.patch.object(forward_proxy, "ProxyServer") as server:
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    code = forward_proxy.main(["--listen", "127.0.0.1:3128", "--mode", "open"])
        self.assertEqual(code, 2)
        self.assertIn("only inside a demonstration container", err.getvalue())
        server.assert_not_called()

    def test_it_says_it_is_a_demonstration_aid_and_imports_nothing_from_shield(self) -> None:
        source = Path(forward_proxy.__file__).read_text(encoding="utf-8")
        self.assertIn("This is a demonstration aid. It is not part of the tool.", source)
        self.assertNotIn("import shield", source)
        self.assertNotIn("from shield", source)


# ---------------------------------------------------------------------------
# End to end, against real Docker
# ---------------------------------------------------------------------------


def _skip_reason() -> str | None:
    if os.environ.get("SHIELD_SKIP_DOCKER_TESTS"):
        return "SHIELD_SKIP_DOCKER_TESTS is set"
    problem = preflight(demo.run_docker)
    if problem is not None:
        return f"Docker or the {demo.IMAGE} image is unavailable: {problem}"
    return None


class EndToEndTests(unittest.TestCase):
    def test_the_real_demo(self) -> None:
        reason = _skip_reason()
        if reason is not None:
            self.skipTest(reason)
        output: list[str] = []
        with tempfile.TemporaryDirectory() as folder:
            real = Demo(say=output.append, reports_dir=Path(folder) / "reports")
            code = real.run()
            text = "\n".join(output)
            self.assertEqual(code, 0, text)
            self.assertEqual(len(real.containers), 6)
            self.assertEqual(len(real.networks), 2)
            self.assertEqual(len(real.witnesses), 2)
            self.assertEqual(len(real.temp_dirs), 3)
            https = real.tls is not None
            self.assertEqual(https, openssl_works())
            self.assertIn("UDP port", text)
            self.assertIn("DNS port", text)
            # Nothing it made is left behind.
            ps = demo.run_docker(["ps", "--all", "--format", "{{.Names}}"], 20.0).stdout.split()
            nets = demo.run_docker(["network", "ls", "--format", "{{.Name}}"], 20.0).stdout.split()
            for name in real.containers + real.networks:
                self.assertNotIn(name, ps + nets)
            for folder_made in real.temp_dirs:
                self.assertFalse(folder_made.exists(), folder_made)
            for witness in real.witnesses:  # A stopped Witness refuses to give its ports.
                with self.assertRaises(RuntimeError):
                    witness.http_port
            reports = Path(folder) / "reports"
            self.assertEqual(len(list(reports.glob("demo-*-*.json"))), 6)
            self.assertEqual(len(list(reports.glob("demo-*-internal-host.json"))), 1)
            self.assertEqual(len(list(reports.glob("demo-*-*.html"))), 6)
            self.assertEqual(len(list(reports.glob("demo-*-internal-host.html"))), 1)
            for report in reports.glob("demo-*-*.html"):
                self.assertIn(f"  {report}", output)
            self.assertEqual(len(list(reports.glob("demo-*-witness-log.jsonl"))), 2)
            # Every case reports its checks, in the order they are run.
            routes = ["http", "https", "tcp", "udp", "dns"] if https else ["http", "tcp", "udp", "dns"]
            for path in reports.glob("demo-*-*.json"):
                results = json.loads(path.read_text(encoding="utf-8"))
                expected = list(routes)
                if "-proxy-" in path.name:
                    expected += ["proxy-http", "proxy-connect"]
                    self.assertTrue(results["settings"]["sandbox_proxy"].endswith(":3128"), path)
                else:
                    self.assertIsNone(results["settings"]["sandbox_proxy"], path)
                self.assertEqual([c["route"] for c in results["checks"]], expected, path)
                case = path.stem.split("-", 2)[2]  # demo-<run>-<case>
                if case == "open":
                    self.assertEqual({c["verdict"] for c in results["checks"]}, {LEAK}, path)
                if case == "sealed":
                    self.assertEqual({c["verdict"] for c in results["checks"]}, {SEALED}, path)
            cases = sorted(path.stem.split("-", 2)[2] for path in reports.glob("demo-*-*.json"))
            self.assertEqual(cases, sorted(ALL_CASES))
            # The proxy cases are observations: each gets a sentence chosen from what was seen.
            self.assertEqual(text.count("  What this shows: "), 3)


if __name__ == "__main__":
    unittest.main()
