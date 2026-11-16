"""Tests for the S.H.I.E.L.D Docker demonstration.

The pure parts (subnet choice, names, expectations) need no Docker. The
clean-up tests use fakes in place of Docker, the Witness and the Controller.
One end-to-end test runs the real demo. It is skipped, with a reason, when
Docker or the python:3.12-alpine image is missing, or when the environment
variable SHIELD_SKIP_DOCKER_TESTS is set.
"""

import itertools
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from demo import run_demo as demo
from shield.controller import NOT_PROVEN
from demo.run_demo import (
    LEAK,
    PREFIX,
    SEALED,
    Demo,
    DemoError,
    DockerResult,
    choose_subnets,
    exit_code_for,
    gateway_of,
    host_routes,
    judge,
    make_names,
    preflight,
    internal_host_sentence,
    internal_intro,
    probe_detail,
)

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
        self.assertEqual(len(names.all()), 5)
        for name in names.all():
            self.assertTrue(name.startswith(PREFIX), name)

    def test_names_are_distinct_and_hold_the_run(self) -> None:
        names = make_names("abc123")
        self.assertEqual(len(set(names.all())), 5)
        for name in names.all():
            self.assertIn("abc123", name)

    def test_different_runs_give_different_names(self) -> None:
        self.assertFalse(set(make_names("aaaaaa").all()) & set(make_names("bbbbbb").all()))

    def test_one_container_per_sandbox(self) -> None:
        self.assertEqual(set(make_names("abc123").containers), {"open", "sealed", "internal"})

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

    def start(self) -> None:
        if self.config.bind in self.bad_hosts:
            raise OSError("planted: cannot bind")
        self.started = True

    def stop(self) -> None:
        self.stopped += 1


LABELS = ("C1 web", "C2 TCP port 1", "C5 UDP port 3", "C4 DNS sent direct, port 4")


def fake_results(key: str, verdicts_by_key: dict[str, str]) -> dict[str, Any]:
    verdict = verdicts_by_key[key]
    checks = [
        {
            "label": label,
            "verdict": verdict,
            "reason": "A reason.",
            "note": None,
            "sends": {"test": {"probe": {"connected": verdict == LEAK, "error": None}}},
        }
        for label in LABELS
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


GOOD = {"open": LEAK, "sealed": SEALED, "internal": SEALED, "internal-host": LEAK}


class Harness:
    """A Demo wired to fakes, with its output and reports folder captured."""

    def __init__(self, test: unittest.TestCase, **options: Any) -> None:
        self.output: list[str] = []
        self.docker = options.pop("docker", None) or FakeDocker()
        self.witnesses: list[FakeWitness] = []
        table = options.pop("table", GOOD)
        bad_hosts = options.pop("bad_hosts", ())
        controller_factory = options.pop("controller_factory", None)
        folder = tempfile.TemporaryDirectory()
        test.addCleanup(folder.cleanup)
        self.reports = Path(folder.name) / "reports"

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
            **options,
        )

    @property
    def text(self) -> str:
        return "\n".join(self.output)

    def all_stopped_and_gone(self, test: unittest.TestCase, witnesses: int) -> None:
        """Every Witness stopped once and every temporary folder removed."""
        test.assertEqual(len(self.witnesses), witnesses)
        test.assertEqual([w.stopped for w in self.witnesses], [1] * witnesses)
        test.assertEqual(len(self.demo.temp_dirs), witnesses)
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
        self.assertEqual(len(harness.docker.started()), 3)
        self.assertEqual(set(harness.docker.removed_containers()), set(harness.demo.containers))
        self.assertEqual(set(harness.docker.removed_networks()), set(harness.demo.networks))
        harness.all_stopped_and_gone(self, 2)
        self.assertIn("Clean-up done", harness.text)
        self.assertIn("observation", harness.text)

    def test_each_case_gets_a_report_next_to_its_results_and_it_is_listed(self) -> None:
        harness = Harness(self)
        self.assertEqual(harness.demo.run(), 0)
        reports = sorted(harness.reports.glob("demo-*.html"))
        self.assertEqual(len(reports), 4)
        run = reports[0].name.split("-")[1]
        for case in ("open", "sealed", "internal", "internal-host"):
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
            [f"demo-{run}-{case}.html" for case in ("open", "sealed", "internal", "internal-host")],
        )

    def test_a_report_that_cannot_be_written_is_said_and_changes_nothing_else(self) -> None:
        harness = Harness(self)
        with mock.patch("demo.run_demo.write_report", side_effect=OSError("planted")):
            self.assertEqual(harness.demo.run(), 0)
        self.assertEqual(len(list(harness.reports.glob("demo-*.html"))), 0)
        self.assertEqual(len(list(harness.reports.glob("demo-*.json"))), 4)
        self.assertEqual(harness.text.count("could not be written (OSError)"), 4)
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
        self.assertEqual(len(configs), 4)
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
        harness = Harness(self, table={"open": SEALED, "sealed": SEALED, "internal": SEALED})
        self.assertEqual(harness.demo.run(), 1)
        self.assertIn('Expectation for "open" (LEAK on every check): failed.', harness.text)
        self.assertIn('Expectation for "sealed" (SEALED on every check): met.', harness.text)

    def test_internal_leaking_does_not_change_the_exit_code(self) -> None:
        harness = Harness(self, table={"open": LEAK, "sealed": SEALED, "internal": LEAK})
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
        self.assertEqual(len(configs), 4)
        internal, host_side = configs[2], configs[3]
        self.assertEqual(internal.sandbox_exec, host_side.sandbox_exec)
        self.assertEqual(internal.witness_host, "172.29.0.1")
        self.assertEqual(host_side.witness_host, "172.29.1.1")
        files = sorted(path.name for path in harness.reports.glob("demo-*.json"))
        self.assertEqual(len(files), 4)
        self.assertTrue(files[0].endswith("-internal-host.json"))
        self.assertIn("internal-host.json", harness.text)

    def test_the_internal_host_verdict_never_changes_the_exit_code(self) -> None:
        for verdict in (LEAK, SEALED, NOT_PROVEN):
            table = {**GOOD, "internal-host": verdict}
            self.assertEqual(Harness(self, table=table).demo.run(), 0, verdict)

    def test_the_sentence_printed_follows_what_was_seen(self) -> None:
        for verdict in (LEAK, SEALED, NOT_PROVEN):
            harness = Harness(self, table={**GOOD, "internal-host": verdict})
            harness.demo.run()
            self.assertIn(internal_host_sentence(verdict), harness.text)
            for other in {LEAK, SEALED, NOT_PROVEN} - {verdict}:
                self.assertNotIn(internal_host_sentence(other), harness.text)

    def test_the_summary_shows_four_checks_for_every_case(self) -> None:
        harness = Harness(self)
        harness.demo.run()
        for label in LABELS:
            self.assertEqual(harness.text.count(f"  {label}: "), 4, label)
        for case in ("open", "sealed", "internal", "internal, host side"):
            start = harness.text.index(f'Sandbox "{case}":')
            end = harness.text.index("  Overall:", start)
            self.assertEqual(harness.text[start:end].count("    Inside the sandbox: "), 4, case)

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
        self.assertEqual(len(list(harness.reports.glob("demo-*.json"))), 3)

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
        self.assertEqual(len(harness.demo.temp_dirs), 2)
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
            self.assertEqual(len(real.containers), 3)
            self.assertEqual(len(real.networks), 2)
            self.assertEqual(len(real.witnesses), 2)
            self.assertEqual(len(real.temp_dirs), 2)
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
            self.assertEqual(len(list(reports.glob("demo-*-*.json"))), 4)
            self.assertEqual(len(list(reports.glob("demo-*-internal-host.json"))), 1)
            self.assertEqual(len(list(reports.glob("demo-*-*.html"))), 4)
            self.assertEqual(len(list(reports.glob("demo-*-internal-host.html"))), 1)
            for report in reports.glob("demo-*-*.html"):
                self.assertIn(f"  {report}", output)
            self.assertEqual(len(list(reports.glob("demo-*-witness-log.jsonl"))), 2)
            # Every case reports four checks, in the order they are run.
            for path in reports.glob("demo-*-*.json"):
                results = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual([c["id"] for c in results["checks"]], ["c1", "c2", "c5", "c4"], path)
                self.assertEqual([c["route"] for c in results["checks"]],
                                 ["http", "tcp", "udp", "dns"], path)  # fmt: skip
                if path.name.endswith("-open.json"):
                    self.assertEqual({c["verdict"] for c in results["checks"]}, {LEAK}, path)
                if path.name.endswith("-sealed.json"):
                    self.assertEqual({c["verdict"] for c in results["checks"]}, {SEALED}, path)
            for case in ("open", "sealed", "internal", "internal-host"):
                self.assertEqual(len(list(reports.glob(f"demo-*-{case}.json"))), 1, case)


if __name__ == "__main__":
    unittest.main()
