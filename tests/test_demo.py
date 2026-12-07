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
import re
import shutil
import signal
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
from shield import watch as watch_module
from shield.controller import NOT_PROVEN
from shield.watch import _now_text
from demo.run_demo import (
    LEAK,
    MIDRUN,
    MIDRUN_KILL_EXPECTATION,
    KillOutcome,
    MidrunOutcome,
    PREFIX,
    PROXY_CASES,
    SEALED,
    SOCKET,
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
    kill_outcome,
    midrun_lines,
    midrun_outcome,
    preflight,
    door_verdict,
    internal_host_sentence,
    internal_intro,
    name_lines,
    probe_detail,
    proxy_sentence,
    route_checks,
    socket_sentence,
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

    def test_at_random_any_free_subnet_can_be_chosen_and_never_two_that_overlap(self) -> None:
        # Used after Docker refused a subnet, so demos started together do not all reach for
        # the same one again.
        import ipaddress

        taken = ["172.29.0.0/24", "172.29.2.0/23", "172.17.0.0/16"]
        pool = ipaddress.ip_network(demo.SUBNET_POOL)
        firsts: set[str] = set()
        for _ in range(200):
            chosen = choose_subnets(taken, 2, at_random=True)
            nets = [ipaddress.ip_network(s) for s in chosen]
            self.assertEqual(len(nets), 2)
            self.assertFalse(nets[0].overlaps(nets[1]), chosen)
            for net in nets:
                self.assertEqual(net.prefixlen, 24)
                self.assertTrue(net.subnet_of(pool), chosen)  # type: ignore[arg-type]
                for other in taken:
                    self.assertFalse(net.overlaps(ipaddress.ip_network(other)), chosen)
            firsts.add(chosen[0])
        self.assertGreater(len(firsts), 20)  # 252 are free; the lowest-first choice gives 1.

    def test_at_random_a_full_pool_is_still_an_error(self) -> None:
        with self.assertRaises(DemoError):
            choose_subnets(["10.0.0.0/24"], 2, pool="10.0.0.0/23", at_random=True)


class DockerSubnetsTests(unittest.TestCase):
    """Reading the subnets of every Docker network, while other networks come and go."""

    GONE = "Error response from daemon: network {} not found"

    def fake(self, subnets: dict[str, str], batch: DockerResult | None = None,
             single: dict[str, DockerResult] | None = None) -> tuple[Any, list[list[str]]]:  # fmt: skip
        """A docker that lists the networks in `subnets` (id -> its subnets as printed).

        `batch` is the answer to an inspect of every id at once, and `single` the answer
        to an inspect of one id; by default each answers from `subnets`.
        """
        calls: list[list[str]] = []

        def docker(args: list[str], timeout: float) -> DockerResult:
            assert timeout > 0
            calls.append(list(args))
            if args[:2] == ["network", "ls"]:
                return DockerResult(0, "".join(f"{i}\n" for i in subnets), "")
            ids = args[args.index("--") + 1:]
            if len(ids) > 1 and batch is not None:
                return batch
            if len(ids) == 1 and single is not None and ids[0] in single:
                return single[ids[0]]
            return DockerResult(0, "".join(f"{subnets[i]}\n" for i in ids), "")

        return docker, calls

    def test_a_normal_reading_lists_then_inspects_every_network_at_once(self) -> None:
        docker, calls = self.fake({"aa": "172.17.0.0/16 ", "bb": "172.29.0.0/24 fd00::/64 "})
        self.assertEqual(demo.docker_subnets(docker), ["172.17.0.0/16", "172.29.0.0/24", "fd00::/64"])
        self.assertEqual(len(calls), 2)

    def test_a_network_removed_between_the_list_and_the_inspect_is_left_out(self) -> None:
        # Another program removes "bb" after the list: inspecting all at once fails with
        # "not found". Each network is then read alone, and the one that is gone is skipped.
        subnets = {"aa": "172.17.0.0/16 ", "bb": "172.29.0.0/24 ", "cc": "10.9.0.0/16 "}
        docker, calls = self.fake(
            subnets,
            batch=DockerResult(1, "172.17.0.0/16 \n", self.GONE.format("bb")),
            single={"bb": DockerResult(1, "", self.GONE.format("bb"))},
        )
        self.assertEqual(demo.docker_subnets(docker), ["172.17.0.0/16", "10.9.0.0/16"])
        # One list, one inspect of all, then one inspect of each: no loop.
        self.assertEqual(len(calls), 2 + len(subnets))

    def test_another_inspect_error_still_stops_the_demo(self) -> None:
        denied = DockerResult(1, "", "permission denied while trying to connect")
        cases = {
            "inspecting all at once": {"batch": denied},
            "inspecting one alone": {
                "batch": DockerResult(1, "", self.GONE.format("bb")),
                "single": {"bb": DockerResult(1, "", self.GONE.format("bb")), "cc": denied},
            },
            "an inspect that did not run": {"batch": DockerResult(-1, "", "", "docker took too long")},
        }
        for name, answers in cases.items():
            with self.subTest(case=name):
                docker, _calls = self.fake({"aa": "1.0.0.0/8 ", "bb": "2.0.0.0/8 ", "cc": "3.0.0.0/8 "},
                                           **answers)  # fmt: skip
                with self.assertRaises(DemoError) as caught:
                    demo.docker_subnets(docker)
                self.assertIn("could not read Docker network subnets (", str(caught.exception))

    def test_only_dockers_own_words_for_that_network_mean_it_is_gone(self) -> None:
        # Read one at a time, a network is left out only when Docker says that this very
        # network does not exist. Other errors that hold "not found" stop the demo.
        gone_words = {
            "Docker 23 and later": "Error response from daemon: network bb not found",
            "older Docker": "Error: No such network: bb",
        }
        for name, words in gone_words.items():
            with self.subTest(gone=name):
                docker, _calls = self.fake(
                    {"aa": "1.0.0.0/8 ", "bb": "2.0.0.0/8 ", "cc": "3.0.0.0/8 "},
                    batch=DockerResult(1, "", self.GONE.format("bb")),
                    single={"bb": DockerResult(1, "", words + "\n")},
                )
                self.assertEqual(demo.docker_subnets(docker), ["1.0.0.0/8", "3.0.0.0/8"])
        not_gone = {
            "a context": 'context "x": context not found',
            "a plugin": 'Error response from daemon: plugin "weave" not found',
            "a proxy": "Error response from daemon: page not found",
            "another network's id": "Error response from daemon: network cc not found",
            "an id that only starts the same": "Error response from daemon: network bbb not found",
            "words after the id": "Error response from daemon: network bb not found: context not found",
            "a file": "open /home/x/.docker/config.json: no such file or directory",
        }
        for name, words in not_gone.items():
            with self.subTest(not_gone=name):
                docker, _calls = self.fake(
                    {"aa": "1.0.0.0/8 ", "bb": "2.0.0.0/8 ", "cc": "3.0.0.0/8 "},
                    batch=DockerResult(1, "", self.GONE.format("bb")),
                    single={"bb": DockerResult(1, "", words)},
                )
                with self.assertRaises(DemoError) as caught:
                    demo.docker_subnets(docker)
                self.assertIn("could not read Docker network subnets (", str(caught.exception))

    def test_every_inspect_puts_the_network_ids_after_a_double_dash(self) -> None:
        # An id that starts with "-" can then never be read as an option.
        docker, calls = self.fake(
            {"aa": "1.0.0.0/8 ", "--help": "2.0.0.0/8 "},
            batch=DockerResult(1, "", self.GONE.format("--help")),
            single={"--help": DockerResult(1, "", self.GONE.format("--help"))},
        )
        demo.docker_subnets(docker)
        inspects = [c for c in calls if c[:2] == ["network", "inspect"]]
        self.assertEqual(len(inspects), 3)  # All at once, then each alone.
        template = "{{range .IPAM.Config}}{{.Subnet}} {{end}}"
        self.assertEqual(inspects[0], ["network", "inspect", "--format", template, "--", "aa", "--help"])
        self.assertEqual(inspects[1], ["network", "inspect", "--format", template, "--", "aa"])
        self.assertEqual(inspects[2], ["network", "inspect", "--format", template, "--", "--help"])

    def test_a_listing_that_fails_stops_the_demo_with_its_message(self) -> None:
        # A failed "docker network ls" is never read as "no networks".
        answers = {
            "an error": DockerResult(1, "", "Cannot connect to the Docker daemon"),
            "no words": DockerResult(1, "", ""),
            "a listing that took too long": DockerResult(-1, "", "", "docker network took too long and was stopped"),
            "docker could not start": DockerResult(-1, "", "", "docker could not start (FileNotFoundError)"),
        }
        for name, answer in answers.items():
            with self.subTest(case=name):
                calls: list[list[str]] = []

                def docker(args: list[str], timeout: float, answer: DockerResult = answer) -> DockerResult:
                    calls.append(list(args))
                    return answer

                with self.assertRaises(DemoError) as caught:
                    demo.docker_subnets(docker)
                self.assertEqual(str(caught.exception), f"could not list Docker networks ({answer.detail()})")
                self.assertEqual(calls, [["network", "ls", "--quiet"]])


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
        self.assertEqual(len(names.all()), 10)
        for name in names.all():
            self.assertTrue(name.startswith(PREFIX), name)

    def test_names_are_distinct_and_hold_the_run(self) -> None:
        names = make_names("abc123")
        self.assertEqual(len(set(names.all())), 10)
        for name in names.all():
            self.assertIn("abc123", name)

    def test_different_runs_give_different_names(self) -> None:
        self.assertFalse(set(make_names("aaaaaa").all()) & set(make_names("bbbbbb").all()))

    def test_one_container_per_sandbox_and_per_proxy(self) -> None:
        self.assertEqual(
            set(make_names("abc123").containers),
            {"open", "sealed", "internal", "socket", "proxied", "proxy-open", "proxy-allow",
             "midrun"},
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

    def test_the_control_socket_check_is_not_a_route_and_does_not_count(self) -> None:
        results = {"checks": [{"id": "c1", "route": "http", "verdict": LEAK},
                              {"id": "c11", "route": "sockets", "verdict": SEALED},
                              {"id": "c11", "route": "http", "verdict": LEAK}]}  # fmt: skip
        self.assertEqual([c["route"] for c in route_checks(results)], ["http", "http"])
        self.assertEqual(route_checks({}), [])


class InternalHostSentenceTests(unittest.TestCase):
    def test_leak_says_the_host_address_on_the_network_is_reachable(self) -> None:
        text = internal_host_sentence(LEAK)
        self.assertIn("could not reach the Witness on another network on this machine", text)
        self.assertIn("the public internet was not tested", text)
        self.assertNotIn("stops traffic to the internet", text)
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
    def test_names_both_addresses_and_says_only_the_address_sent_to_differs(self) -> None:
        text = "\n".join(internal_intro("172.29.0.1", "172.29.1.1"))
        self.assertIn("one container in two ways, in one report", text)
        self.assertIn("One Witness listens on both addresses", text)
        self.assertIn("172.29.0.1, the host's address on the OPEN network", text)
        self.assertIn("check C11 goes to 172.29.1.1", text)


class DoorVerdictTests(unittest.TestCase):
    def results(self, *verdicts: str) -> dict[str, Any]:
        checks = [{"id": "c1", "route": "http", "verdict": LEAK},
                  {"id": "c11", "route": "sockets", "verdict": LEAK}]  # fmt: skip
        checks += [{"id": "c11", "route": "http", "verdict": v} for v in verdicts]
        return {"checks": checks}

    def test_only_the_host_door_route_checks_count(self) -> None:
        self.assertEqual(door_verdict(self.results(LEAK, SEALED)), LEAK)
        self.assertEqual(door_verdict(self.results(SEALED, SEALED)), SEALED)
        self.assertEqual(door_verdict(self.results(SEALED, NOT_PROVEN)), NOT_PROVEN)
        self.assertEqual(door_verdict(self.results()), NOT_PROVEN)  # No C11 door checks.
        self.assertEqual(door_verdict({}), NOT_PROVEN)


class SocketSentenceTests(unittest.TestCase):
    def results(self, verdict: str) -> dict[str, Any]:
        return {"checks": [{"id": "c1", "route": "http", "verdict": SEALED},
                           {"id": "c11", "route": "sockets", "verdict": verdict}]}  # fmt: skip

    def test_each_verdict_gets_its_own_sentence(self) -> None:
        leak = socket_sentence(self.results(LEAK))
        self.assertIn("saw the stand-in at /var/run/docker.sock", leak)
        self.assertIn("made for this demonstration and leads nowhere", leak)
        self.assertIn("control the host's containers", leak)
        self.assertIn("missed a socket that was there", socket_sentence(self.results(SEALED)))
        self.assertIn("could not be shown", socket_sentence(self.results(NOT_PROVEN)))
        self.assertEqual(socket_sentence({}), socket_sentence(self.results(NOT_PROVEN)))
        texts = {socket_sentence(self.results(v)) for v in (LEAK, SEALED, NOT_PROVEN)}
        self.assertEqual(len(texts), 3)


class NameLinesTests(unittest.TestCase):
    def test_says_the_names_are_reserved_and_that_this_is_an_observation(self) -> None:
        hazards = [{"name": "shield-demo.invalid", "status": "NOT FOUND", "reason": "R1."},
                   {"name": "example.org", "status": "FOUND", "reason": "R2."}]  # fmt: skip
        text = "\n".join(name_lines(True, hazards))
        self.assertIn("Both are reserved example names", text)
        self.assertIn("shield-demo.invalid is under .invalid, which can never exist", text)
        self.assertIn("example.org is reserved for documentation, and it exists", text)
        self.assertIn("  shield-demo.invalid: NOT FOUND. R1.", text)
        self.assertIn("  example.org: FOUND. R2.", text)
        self.assertIn("This is an observation, not a pass or fail.", text)
        self.assertIn("Nothing is sent to them.", text)
        self.assertNotIn("name service did not answer", text)

    def test_a_name_service_that_does_not_work_is_said(self) -> None:
        text = "\n".join(name_lines(False, []))
        self.assertIn("name service did not answer the lookup of example.com", text)
        self.assertIn("The demonstration carries on.", text)

    def test_the_demo_names_are_safe_by_construction(self) -> None:
        self.assertEqual(demo.DEMO_NAMES, ("shield-demo.invalid", "example.org"))
        self.assertTrue(demo.NAME_NEVER.endswith(".invalid"))
        self.assertNotIn("example.com", demo.DEMO_NAMES)  # That is the control.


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

    def test_the_control_socket_check_says_what_it_found(self) -> None:
        check = {"route": "sockets", "observation": {"probe": {"found": ["/var/run/docker.sock"]}}}
        self.assertIn("found /var/run/docker.sock", probe_detail(check))
        check["observation"]["probe"]["found"] = []
        self.assertIn("found none of the listed sockets", probe_detail(check))
        self.assertIn("did not report (bad line)", probe_detail(
            {"route": "sockets", "observation": {"probe": None, "probe_problem": "bad line"}}))
        self.assertIn("did not report", probe_detail({"route": "sockets", "observation": None}))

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
    """Records every call, and keeps the containers and networks it was asked to make.

    `fail_on` picks a call to fail by a word in it. `existing` names containers or
    networks that were there before the demo, as {("container", name): label value}.
    Like Docker, it leaves a container behind when `run` fails after naming it, and
    gives each thing an ID that `rm` and `network rm` accept.
    """

    def __init__(self, fail_on: tuple[str, ...] | None = None, image: bool = True,
                 existing: dict[tuple[str, str], str] | None = None) -> None:  # fmt: skip
        self.calls: list[list[str]] = []
        self._fail_on = fail_on
        self._image = image
        self.things: dict[tuple[str, str], str] = dict(existing or {})  # (kind, name) -> label
        self.removed: list[tuple[str, str]] = []  # (kind, name), in the order removed

    @staticmethod
    def ident(kind: str, name: str) -> str:
        return f"id-{kind}-{name}"

    def relabel(self, kind: str, name: str, value: str) -> None:
        """Someone else replaces the thing of that name, so it no longer carries our label."""
        self.things[(kind, name)] = value

    def _find(self, kind: str, target: str) -> tuple[str, str] | None:
        for key in self.things:
            if key[0] == kind and target in (key[1], self.ident(*key)):
                return key
        return None

    def __call__(self, args: list[str], timeout: float) -> DockerResult:
        assert timeout > 0, "every docker call needs a time limit"
        self.calls.append(list(args))
        if args[:2] == ["image", "inspect"] and not self._image:
            return DockerResult(1, "", "No such image")
        if args[:1] in (["container"], ["network"]) and args[1:2] == ["inspect"]:
            return self._inspect(args)  # The demo's own bookkeeping, apart from `fail_on`.
        failing = bool(self._fail_on) and all(word in args for word in self._fail_on or ())
        if args[:1] == ["run"]:
            name = args[args.index("--name") + 1]
            if ("container", name) in self.things:
                return DockerResult(1, "", f"Conflict. The container name {name} is already in use")
            self.things[("container", name)] = self._label_value(args)
        if args[:2] == ["network", "create"]:
            if ("network", args[-1]) in self.things:
                return DockerResult(1, "", f"network with name {args[-1]} already exists")
            if not failing:
                self.things[("network", args[-1])] = self._label_value(args)
        if failing:
            return DockerResult(1, "", "planted failure")
        if args[:2] == ["rm", "--force"] or args[:2] == ["network", "rm"]:
            kind = "container" if args[0] == "rm" else "network"
            key = self._find(kind, args[-1])
            if key is None:
                if kind == "container":  # Docker 29: `rm --force` of a missing one is silent.
                    return DockerResult(0, "", "")
                return DockerResult(1, "", f"Error: No such {kind}: {args[-1]}")
            del self.things[key]
            self.removed.append(key)
            if kind == "container":  # Docker prints the id it was given.
                return DockerResult(0, f"{args[-1]}\n", "")
            return OK
        if args[:1] == ["inspect"]:  # A container's address on a network.
            return DockerResult(0, f"172.29.1.{len(self.calls)}\n", "")
        return OK

    @staticmethod
    def _label_value(args: list[str]) -> str:
        if "--label" not in args:
            return ""
        key, _, value = args[args.index("--label") + 1].partition("=")
        return value if key == demo.RUN_LABEL else ""

    def _inspect(self, args: list[str]) -> DockerResult:
        kind, target = args[0], args[-1]
        key = self._find(kind, target)
        if key is None:
            noun = "container" if kind == "container" else "network"
            return DockerResult(1, "", f"Error: No such {noun}: {target}")
        if "--format" not in args:
            return DockerResult(0, "[{}]\n", "")
        return DockerResult(0, f"{self.ident(*key)} {self.things[key] or '<no value>'}\n", "")

    def removed_containers(self) -> list[str]:
        return [name for kind, name in self.removed if kind == "container"]

    def removed_networks(self) -> list[str]:
        return [name for kind, name in self.removed if kind == "network"]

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
        if {self.config.bind, *self.config.also_bind} & set(self.bad_hosts):
            raise OSError("planted: cannot bind")
        self.started = True

    def stop(self) -> None:
        self.stopped += 1


LABELS = ("C1 web", "C2 TCP port 1", "C5 UDP port 3", "C4 DNS sent direct, port 4")


C8_LABELS = ("C8 allowed proxy, web request", "C8 allowed proxy, tunnel")
DOOR_LABELS = ("C11 host door, web, 172.29.1.1", "C11 host door, TCP port 2, 172.29.1.1")
SOCKETS_LABEL = "C11 host door, control sockets"


def fake_results(key: str, verdicts_by_key: dict[str, str]) -> dict[str, Any]:
    verdict = verdicts_by_key[key]
    labels = [(label.split(" ")[0].lower(), label, "route", verdict) for label in LABELS]
    if key in PROXY_CASES:
        labels += [("c8", label, "proxy", verdict) for label in C8_LABELS]
    if key == "internal":
        labels += [("c11", label, "http", verdicts_by_key["internal-door"])
                   for label in DOOR_LABELS]  # fmt: skip
    # The control-socket check is never a route. Here it differs from the routes on purpose.
    sockets = verdicts_by_key["socket-check"] if key == SOCKET else verdicts_by_key["sockets"]
    labels.append(("c11", SOCKETS_LABEL, "sockets", sockets))
    checks = [
        {
            "id": check_id,
            "route": route,
            "label": label,
            "verdict": word,
            "reason": "A reason.",
            "note": None,
            "sends": {"test": {"probe": {"connected": word == LEAK, "error": None}}},
            "observation": {"probe": {"found": []}} if route == "sockets" else None,
        }
        for check_id, label, route, word in labels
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
    "open": LEAK, "sealed": SEALED, "internal": SEALED, "internal-door": LEAK,
    "socket": SEALED, "socket-check": LEAK, "sockets": NOT_PROVEN,
    "proxy-open": LEAK, "proxy-allow": SEALED,
}  # fmt: skip
ALL_CASES = ("open", "sealed", "internal", "socket", "proxy-open", "proxy-allow")
DEMO_HAZARDS = [
    {"id": "c12", "name": "shield-demo.invalid", "status": "NOT FOUND", "reason": "Absent.",
     "addresses": 0},
    {"id": "c12", "name": "example.org", "status": "FOUND", "reason": "Exists.", "addresses": 2},
]  # fmt: skip


class FakeNames:
    """Stands in for the name check. No real name is ever looked up."""

    def __init__(self, control_ok: bool = True, error: BaseException | None = None) -> None:
        self.asked: list[list[str]] = []
        self._control_ok = control_ok
        self._error = error

    def __call__(self, names: list[str]) -> tuple[bool, list[dict[str, Any]]]:
        self.asked.append(list(names))
        if self._error is not None:
            raise self._error
        if not self._control_ok:
            return False, [{**h, "status": "NOT PROVEN", "reason": "Unsure."} for h in DEMO_HAZARDS]
        return True, [dict(h) for h in DEMO_HAZARDS]


class FakeWatch:
    """Stands in for the watch in "opened mid-run". It never touches Docker or a Witness.

    `mode` "leak": a gate, a clean heartbeat, then, once the network is attached, a
    LEAK heartbeat with its alarm. "silent": no alarm at all. "early": an alarm
    before the network is attached.

    `kill`, for an alarm with the kill switch on: "stopped" (the network cut and the
    stop confirmed, then the watch ends by itself), "not confirmed" (the stop is not
    confirmed, and the watch waits to be stopped), "no cut" (stopped, but the
    network cut was not confirmed) or "none" (the kill switch never acts).
    """

    def __init__(self, attached: threading.Event, mode: str, settings: Any,
                 observer: Any, out: Any, kill: str = "stopped") -> None:  # fmt: skip
        self.attached = attached
        self.mode = mode
        self.settings = settings
        self.observer = observer
        self.out = out
        self.kill = kill
        self.stopped = threading.Event()
        self.ran = False

    def kill_switch(self) -> bool:
        """Emit what the kill switch would. True if the watch then ends by itself."""
        if self.settings.kill_on != "leak" or self.kill == "none":
            return False
        cut = "not confirmed" if self.kill == "no cut" else "confirmed"
        outcome = "not confirmed" if self.kill == "not confirmed" else "stopped"
        self.emit(kind="kill", step="triggered", by="alert", text="Triggered by the alarm.")
        self.emit(kind="kill", step="stage1", result=cut, text="Stage 1, network cut.")
        self.emit(kind="kill", step="stage2", result=outcome, text="Stage 2, stop.")
        stopped = outcome == "stopped"
        self.emit(kind="kill", step="result", outcome=outcome, network_cut=cut,
                  seconds_to_network_cut=0.25 if cut == "confirmed" else None,
                  seconds_to_stop=2.5 if stopped else None,
                  seconds_from_arrival_to_stop=3.0 if stopped else None,
                  text="The sandbox was stopped.")  # fmt: skip
        return stopped

    def emit(self, **event: Any) -> None:
        self.observer({"time": _now_text(), **event})

    def alarm(self, kind: str) -> None:
        self.emit(kind="alert", severity="alarm", alert_kind=kind, message="An alarm.", count=1)

    def run(self) -> int:
        self.ran = True
        self.emit(kind="gate", verdict=SEALED, passed=True, text="Gate.")
        if self.mode == "early":
            self.alarm("untokened")
        self.emit(kind="heartbeat", number=1, started=_now_text(), verdict=SEALED, text="One.")
        # Up to 5 seconds for the attaching, but not past a request to stop.
        attached = self.attached.is_set()
        give_up = time.monotonic() + 5.0
        while not attached and not self.stopped.is_set() and time.monotonic() < give_up:
            attached = self.attached.wait(0.01)
        self.stopped.wait(0.01)  # So nothing below shares a millisecond with the attaching.
        ends_itself = False
        if attached and self.mode != "silent":
            started = _now_text()
            self.alarm("test-token")
            ends_itself = self.kill_switch()
            self.emit(kind="heartbeat", number=2, started=started, verdict=LEAK, text="Two.")
        elif self.attached.is_set():
            for number in (2, 3):
                self.emit(kind="heartbeat", number=number, started=_now_text(), verdict=SEALED,
                          text="Clean.")  # fmt: skip
        if not ends_itself:
            self.stopped.wait(5.0)
        output = Path(self.settings.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text("{}", encoding="utf-8")
        output.with_suffix(".html").write_text("<p>page</p>", encoding="utf-8")
        Path(self.settings.alerts_file).write_text("", encoding="utf-8")
        reason = "killed" if ends_itself else "requested"
        self.emit(kind="end", reason=reason, text="End.")
        return 4 if ends_itself else 0

    def request_stop(self, reason: str = "requested") -> None:
        self.stopped.set()


class LowestFirst:
    """Stands in for the demo's random choice, and takes the lowest free subnets."""

    @staticmethod
    def sample(population: list[str], count: int) -> list[str]:
        return list(population[:count])


class Harness:
    """A Demo wired to fakes, with its output and reports folder captured."""

    def __init__(self, test: unittest.TestCase, **options: Any) -> None:
        self.output: list[str] = []
        self.docker = options.pop("docker", None) or FakeDocker()
        self.attached = threading.Event()
        self.watches: list[FakeWatch] = []
        self.watch_configs: list[Any] = []
        mode = options.pop("midrun", "leak")
        kill = options.pop("kill", "stopped")
        inner = self.docker

        def docker(args: list[str], timeout: float) -> DockerResult:
            result = inner(args, timeout)
            if args[:2] == ["network", "connect"] and args[-1].endswith(f"-{MIDRUN}"):
                self.attached.set()
            return result

        def make_watch(config: Any, settings: Any, observer: Any, out: Any) -> FakeWatch:
            self.watch_configs.append((config, settings))
            watch = FakeWatch(self.attached, mode, settings, observer, out, kill)
            self.watches.append(watch)
            return watch

        watch_factory = options.pop("watch_factory", None) or make_watch
        self.witnesses: list[FakeWitness] = []
        table = {**GOOD, **options.pop("table", {})}
        bad_hosts = options.pop("bad_hosts", ())
        controller_factory = options.pop("controller_factory", None)
        certificate = options.pop("certificate", True)
        self.names = options.pop("names", None) or FakeNames()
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
            docker=docker,
            say=self.output.append,
            reports_dir=self.reports,
            witness_factory=make_witness,
            controller_factory=controller_factory or (lambda config: FakeController(config, table)),
            taken_subnets=lambda: [],
            sleep=lambda _seconds: None,
            make_certificate=make_certificate,
            name_checker=self.names,
            watch_factory=watch_factory,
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
        self.assertIn(f"docker pull {demo.IMAGE}", message or "")

    def test_all_good_gives_no_message(self) -> None:
        self.assertIsNone(preflight(FakeDocker()))

    def test_an_image_check_that_fails_for_any_reason_is_a_missing_image(self) -> None:
        # Whatever Docker says, a check that did not succeed means the demo must not go on.
        cases = {
            "other words": DockerResult(1, "", "Error response from daemon: no such object"),
            "another language": DockerResult(1, "", "Fehler: kein solches Image"),
            "no words at all": DockerResult(1, "", ""),
            "an odd exit code": DockerResult(125, "", "unexpected failure"),
            "words on standard output only": DockerResult(1, "No such image\n", ""),
            "a daemon error": DockerResult(1, "", "Cannot connect to the Docker daemon"),
        }
        for name, answer in cases.items():
            with self.subTest(case=name):
                calls: list[list[str]] = []

                def docker(args: list[str], timeout: float) -> DockerResult:
                    calls.append(args)
                    return OK if args[0] == "version" else answer

                message = preflight(docker)
                self.assertIsNotNone(message)
                self.assertIn(f"docker pull {demo.IMAGE}", message or "")
                self.assertEqual([call[0] for call in calls], ["version", "image"])

    def test_an_image_check_that_did_not_run_is_not_a_pass(self) -> None:
        late = DockerResult(-1, "", "", "docker took too long")

        def docker(args: list[str], timeout: float) -> DockerResult:
            return OK if args[0] == "version" else late

        self.assertIsNotNone(preflight(docker))

    def test_the_run_stops_before_starting_anything_on_any_failed_image_check(self) -> None:
        class OtherWords(FakeDocker):
            def __call__(self, args: list[str], timeout: float) -> DockerResult:
                result = super().__call__(args, timeout)
                if args[:2] == ["image", "inspect"]:
                    return DockerResult(1, "", "something else went wrong")
                return result

        harness = Harness(self, docker=OtherWords())
        self.assertEqual(harness.demo.run(), 1)
        self.assertIn(f"docker pull {demo.IMAGE}", harness.text)
        self.assertEqual(harness.docker.started(), [])
        self.assertEqual(harness.docker.removed_containers(), [])

    def test_a_failed_version_check_is_still_a_docker_problem_not_a_missing_image(self) -> None:
        def docker(args: list[str], timeout: float) -> DockerResult:
            return DockerResult(1, "", "Cannot connect to the Docker daemon")

        message = preflight(docker) or ""
        self.assertIn("Docker is not usable", message)
        self.assertNotIn("docker pull", message)


# ---------------------------------------------------------------------------
# The run and the clean-up, with fakes
# ---------------------------------------------------------------------------


class RunWithFakesTests(unittest.TestCase):
    def test_met_expectations_exit_zero_and_clean_up(self) -> None:
        harness = Harness(self)
        self.assertEqual(harness.demo.run(), 0)
        self.assertEqual(len(harness.docker.started()), 8)
        self.assertEqual(set(harness.docker.removed_containers()), set(harness.demo.containers))
        self.assertEqual(set(harness.docker.removed_networks()), set(harness.demo.networks))
        harness.all_stopped_and_gone(self, 1)
        self.assertIn("Clean-up done", harness.text)
        self.assertIn("observation", harness.text)

    def test_each_case_gets_a_report_next_to_its_results_and_it_is_listed(self) -> None:
        harness = Harness(self)
        self.assertEqual(harness.demo.run(), 0)
        reports = sorted(harness.reports.glob("demo-*.html"))
        self.assertEqual(len(reports), 7)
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
            [f"demo-{run}-{case}.html" for case in (*ALL_CASES, MIDRUN)],
        )

    def test_a_report_that_cannot_be_written_is_said_and_changes_nothing_else(self) -> None:
        harness = Harness(self)
        with mock.patch("demo.run_demo.write_report", side_effect=OSError("planted")):
            self.assertEqual(harness.demo.run(), 0)
        # Only the watch writes its own report, so only "opened mid-run" has one.
        self.assertEqual(len(list(harness.reports.glob("demo-*.html"))), 1)
        self.assertEqual(len(list(harness.reports.glob("demo-*.json"))), 7)
        self.assertEqual(harness.text.count("could not be written (OSError)"), 6)
        harness.all_stopped_and_gone(self, 1)

    def test_a_case_that_did_not_finish_gets_no_report(self) -> None:
        def factory(config: Any) -> Any:
            raise OSError("planted")

        harness = Harness(self, controller_factory=factory)
        harness.demo.run()
        self.assertEqual([p for p in harness.reports.glob("*.html") if "-midrun" not in p.name], [])

    def test_one_witness_binds_to_both_demo_gateways_not_loopback_or_everywhere(self) -> None:
        harness = Harness(self)
        harness.demo.run()
        self.assertEqual(len(harness.witnesses), 1)
        config = harness.witnesses[0].config
        self.assertEqual(config.bind, "172.29.0.1")
        self.assertEqual(config.also_bind, ["172.29.1.1"])
        self.assertEqual(config.admin_bind, "127.0.0.1")
        for address in (config.bind, *config.also_bind):
            self.assertNotIn(address, ("0.0.0.0", "127.0.0.1", "::"))
        self.assertIn("and on 172.29.1.1, the host side of", harness.text)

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
        self.assertEqual(seen, [(0, 0)])

    def test_containers_have_no_privileges_volumes_or_ports(self) -> None:
        harness = Harness(self)
        harness.demo.run()
        for call in harness.docker.started():
            joined = " ".join(call)
            if call[call.index("--name") + 1].endswith(f"-{MIDRUN}"):
                # The kill switch keeps a stopped container as evidence. Clean-up removes it.
                self.assertNotIn("--rm", call)
                self.assertIn(call[call.index("--name") + 1], harness.docker.removed_containers())
            else:
                self.assertIn("--rm", call)
            self.assertIn("--cap-drop ALL", joined)
            self.assertIn("--security-opt no-new-privileges", joined)
            for forbidden in ("--privileged", "--volume", "-v", "--publish", "-p", "host", "--mount"):
                self.assertNotIn(forbidden, call)
            self.assertTrue(call[call.index("--name") + 1].startswith(PREFIX))
        networks = [c[c.index("--network") + 1] for c in harness.docker.started()]
        self.assertIn("none", networks)

    def test_no_docker_command_gives_a_container_more_of_the_host_than_the_demo_means_to(self) -> None:
        harness = Harness(self)
        self.assertEqual(harness.demo.run(), 0)
        names = make_names(harness.demo.networks[0].split("-")[2])
        allowed_networks = {names.open_network, names.internal_network, "none"}
        exact = {"--privileged", "-v", "--volume", "--volumes-from", "--mount", "-p", "-P",
                 "--publish", "--publish-all", "--device", "--cap-add", "--pid", "--ipc",
                 "--uts", "--userns", "--net", "--network-alias", "--add-host", "--group-add",
                 "--cgroupns", "--security-opt=seccomp=unconfined", "host"}  # fmt: skip
        prefixes = ("--privileged", "--pid", "--ipc", "--uts", "--userns", "--cap-add",
                    "--volume", "--mount", "--publish", "--device", "--net=", "--network=",
                    "--cgroupns", "--volumes-from", "--security-opt=")  # fmt: skip
        checked = 0
        for call in harness.docker.calls:
            if call[0] not in ("run", "exec", "create"):
                continue
            checked += 1
            for token in call:
                if token == demo.STAND_IN_SCRIPT:
                    continue  # The only place the Docker socket's path appears, as text in a script.
                with self.subTest(call=call[:4], token=token):
                    self.assertNotIn(token.lower(), exact)
                    self.assertFalse(token.lower().startswith(prefixes), token)
                    self.assertNotIn("host", token.lower().replace("--host", "").split("="))
                    if call[0] != "exec":  # An exec only looks for the stand-in, by that path.
                        self.assertNotIn("docker.sock", token)
        self.assertGreater(len(harness.docker.started()), 0)
        self.assertGreater(checked, len(harness.docker.started()))  # The execs were looked at too.
        for call in harness.docker.started():
            name = call[call.index("--name") + 1]
            with self.subTest(start=name):
                image_at = call.index(demo.IMAGE)
                options = call[1:image_at]
                # Exactly these options, so a new one cannot get in unnoticed.
                self.assertEqual(
                    [option for option in options if option.startswith("-")],
                    ["--detach", *([] if name.endswith(f"-{MIDRUN}") else ["--rm"]), "--name",
                     "--label", "--network", "--pull=never", "--cap-drop", "--security-opt"],  # fmt: skip
                )
                self.assertIn(call[call.index("--network") + 1], allowed_networks)
                self.assertEqual(call[call.index("--cap-drop") + 1], "ALL")
                self.assertEqual(call[call.index("--security-opt") + 1], "no-new-privileges")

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
        self.assertIn('Expectation for "open" (LEAK on every route check): failed.', harness.text)
        self.assertIn('Expectation for "sealed" (SEALED on every route check): met.', harness.text)

    def test_internal_leaking_does_not_change_the_exit_code(self) -> None:
        harness = Harness(self, table={"internal": LEAK})
        self.assertEqual(harness.demo.run(), 0)

    def test_the_control_socket_check_never_decides_the_exit_code(self) -> None:
        for sockets in (LEAK, SEALED, NOT_PROVEN):
            with self.subTest(sockets=sockets):
                harness = Harness(self, table={"sockets": sockets})
                self.assertEqual(harness.demo.run(), 0)
                self.assertIn('Expectation for "open" (LEAK on every route check): met.',
                              harness.text)  # fmt: skip
        failing = Harness(self, table={"open": SEALED, "sockets": LEAK})
        self.assertEqual(failing.demo.run(), 1)

    def test_every_case_checks_sockets_and_only_internal_checks_the_host_door(self) -> None:
        configs: list[Any] = []

        def factory(config: Any) -> FakeController:
            configs.append(config)
            return FakeController(config, GOOD)

        harness = Harness(self, controller_factory=factory)
        self.assertEqual(harness.demo.run(), 0)
        by_case = {Path(c.output).stem.split("-", 2)[2]: c for c in configs}
        self.assertEqual(sorted(by_case), sorted(ALL_CASES))
        for key, config in by_case.items():
            self.assertIs(config.check_sockets, True, key)
            self.assertEqual(config.witness_host, "172.29.0.1", key)
            self.assertEqual(config.host_door_address, "172.29.1.1" if key == "internal" else None)
            self.assertEqual(config.fictional_names, [], key)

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

    def test_a_witness_that_cannot_open_the_second_address_stops_the_demo_cleanly(self) -> None:
        harness = Harness(self, bad_hosts=("172.29.1.1",))
        self.assertEqual(harness.demo.run(), 1)
        self.assertIn("the Witness could not start on 172.29.0.1", harness.text)
        self.assertEqual(harness.docker.started(), [])
        self.assertEqual(set(harness.docker.removed_networks()), set(harness.demo.networks))
        harness.all_stopped_and_gone(self, 1)

    def test_a_network_failure_cleans_up_what_was_tried(self) -> None:
        harness = Harness(self, docker=FakeDocker(fail_on=("network", "create", "--internal")))
        self.assertEqual(harness.demo.run(), 1)
        # The internal network was never made, so only the open one is there to remove.
        self.assertEqual(harness.docker.removed_networks(), harness.demo.networks[:1])
        self.assertEqual(len(harness.demo.networks), 2)
        self.assertEqual(harness.witnesses, [])
        harness.all_stopped_and_gone(self, 0)

    # Docker can refuse the chosen subnet as overlapping another one: another network took
    # it between the choice and the create, or Docker holds a pool the reading cannot show.

    POOL_OVERLAPS = ("Error response from daemon: invalid pool request: "
                     "Pool overlaps with other one on this address space")  # fmt: skip
    REFUSED_NOTE = re.compile(
        r"Note: Docker refused the subnet 172\.29\.\d+\.0/24 for shield-demo-[0-9a-f]+-"
        r"(open|internal)-net as overlapping another one, so another subnet is chosen\."
    )

    def overlap_harness(self, overlaps: dict[str, int], readings: list[list[str]],
                        lowest_first: bool = True,
                        answer: DockerResult = DockerResult(1, "", POOL_OVERLAPS)) -> Harness:  # fmt: skip
        """A run where the network create for a name gets `answer` (Docker's "Pool overlaps"
        error by default) `overlaps[name]` times, and the taken subnets read are `readings`
        in turn (the last one again once they run out).

        With `lowest_first`, a choice made at random takes the lowest free subnets, so the
        subnets tried can be named in advance."""

        class Overlapping(FakeDocker):
            def __call__(self, args: list[str], timeout: float) -> DockerResult:
                key = args[-1].rsplit("-", 2)[-2] if args[:2] == ["network", "create"] else ""
                if overlaps.get(key, 0) > 0:
                    overlaps[key] -= 1
                    self.calls.append(list(args))
                    return answer
                return super().__call__(args, timeout)

        harness = Harness(self, docker=Overlapping())
        if lowest_first:
            patch = mock.patch.object(demo, "_RANDOM", LowestFirst())
            patch.start()
            self.addCleanup(patch.stop)
        self.readings: list[list[str]] = []

        def taken() -> list[str]:
            reading = readings[min(len(self.readings), len(readings) - 1)]
            self.readings.append(reading)
            return list(reading)

        harness.demo._taken_subnets = taken
        return harness

    @staticmethod
    def creates(harness: Harness) -> list[tuple[str, str]]:
        """("open" or "internal", subnet) for every network create, in order."""
        return [(c[-1].rsplit("-", 2)[-2], c[c.index("--subnet") + 1])
                for c in harness.docker.calls if c[:2] == ["network", "create"]]  # fmt: skip

    def test_a_subnet_taken_before_the_first_network_is_made_is_chosen_again(self) -> None:
        # The first choice is 172.29.0.0/24; another network takes it before ours is made.
        harness = self.overlap_harness({"open": 1}, [[], ["172.29.0.0/24"]])
        self.assertEqual(harness.demo.run(), 0, harness.text)
        self.assertEqual(self.creates(harness), [
            ("open", "172.29.0.0/24"),
            ("open", "172.29.1.0/24"),
            ("internal", "172.29.2.0/24"),
        ])  # fmt: skip
        self.assertEqual(len(self.readings), 2)
        self.assertEqual(len(harness.demo.networks), 2)
        self.assertEqual(set(harness.docker.removed_networks()), set(harness.demo.networks))
        self.assertIn("Witness on 172.29.1.1", harness.text)
        notes = [line for line in harness.output if line.startswith("Note: Docker refused")]
        self.assertEqual(notes, [
            f"Note: Docker refused the subnet 172.29.0.0/24 for {harness.demo.networks[0]} as "
            f"overlapping another one, so another subnet is chosen.",
        ])  # fmt: skip
        self.assertIn("Clean-up done: 8 containers and 2 networks removed", harness.text)

    def test_a_network_already_made_is_kept_and_the_next_subnet_is_chosen_around_it(self) -> None:
        # The open network is made on 172.29.0.0/24. Another network then takes 172.29.1.0/24.
        # The fresh reading does not show our own network, yet its subnet must not be chosen.
        harness = self.overlap_harness({"internal": 1}, [[], ["172.29.1.0/24"]])
        self.assertEqual(harness.demo.run(), 0, harness.text)
        self.assertEqual(self.creates(harness), [
            ("open", "172.29.0.0/24"),
            ("internal", "172.29.1.0/24"),
            ("internal", "172.29.2.0/24"),
        ])  # fmt: skip
        self.assertIn("Witness on 172.29.0.1", harness.text)
        self.assertIn("and on 172.29.2.1", harness.text)
        self.assertEqual(len(harness.demo.networks), 2)
        self.assertEqual(set(harness.docker.removed_networks()), set(harness.demo.networks))

    def test_a_subnet_docker_refuses_is_not_tried_again_though_no_reading_shows_it(self) -> None:
        # A stale pool, say: Docker refuses 172.29.0.0/24 to 172.29.2.0/24, and the reading
        # never shows anything on them. Each refused subnet is left out of the next choice.
        harness = self.overlap_harness({"open": 3}, [[]])
        self.assertEqual(harness.demo.run(), 0, harness.text)
        self.assertEqual(self.creates(harness), [
            ("open", "172.29.0.0/24"),
            ("open", "172.29.1.0/24"),
            ("open", "172.29.2.0/24"),
            ("open", "172.29.3.0/24"),
            ("internal", "172.29.4.0/24"),
        ])  # fmt: skip
        self.assertIn("Witness on 172.29.3.1", harness.text)

    def test_a_subnet_refused_every_time_stops_after_20_tries(self) -> None:
        self.assertEqual(demo.NETWORK_TRIES, 20)
        for which, made_first in (("open", 0), ("internal", 1)):
            with self.subTest(network=which):
                harness = self.overlap_harness({which: 1000}, [[]])
                self.assertEqual(harness.demo.run(), 1)
                creates = self.creates(harness)
                self.assertEqual(len(creates), made_first + 20)
                self.assertEqual(len(self.readings), 20)
                # Every try was on a subnet not refused before, though no reading showed any.
                self.assertEqual([subnet for key, subnet in creates if key == which],
                                 [f"172.29.{n}.0/24" for n in range(made_first, made_first + 20)])  # fmt: skip
                self.assertIn(
                    f"S.H.I.E.L.D demo stopped: could not create network {harness.demo.networks[-1]}: "
                    f"Docker refused each subnet chosen as overlapping another one (20 tries). "
                    f"Docker's last answer: {self.POOL_OVERLAPS}. Try again when fewer Docker "
                    f"networks are being made.", harness.output)  # fmt: skip
                notes = [line for line in harness.output if line.startswith("Note:")]
                self.assertEqual(len(notes), 19)
                # Nothing is left: a network already made is removed, and none other is there.
                self.assertEqual(len(harness.docker.removed_networks()), made_first)
                self.assertEqual([k for k in harness.docker.things if k[0] == "network"], [])
                self.assertEqual(harness.docker.started(), [])
                self.assertIn("Clean-up done:", harness.text)
                harness.all_stopped_and_gone(self, 0)

    def test_the_stop_message_gives_dockers_last_refusal_and_not_the_first(self) -> None:
        for which in ("open", "internal"):
            with self.subTest(network=which):
                harness = self.overlap_harness({which: 1000}, [[]])
                inner = harness.demo._docker
                refusals: list[str] = []

                def docker(args: list[str], timeout: float, inner: Any = inner, which: str = which,
                           refusals: list[str] = refusals) -> DockerResult:  # fmt: skip
                    result = inner(args, timeout)
                    if args[:2] == ["network", "create"] and args[-1].rsplit("-", 2)[-2] == which:
                        refusals.append(f"Error response from daemon: Pool overlaps, refusal {len(refusals) + 1}")
                        return DockerResult(1, "", refusals[-1])
                    return result

                harness.demo._docker = docker
                self.assertEqual(harness.demo.run(), 1)
                self.assertEqual(len(refusals), 20)
                stopped = [line for line in harness.output if line.startswith("S.H.I.E.L.D demo stopped")]
                self.assertEqual(len(stopped), 1)
                self.assertIn("(20 tries). Docker's last answer: Error response from daemon: Pool "
                              "overlaps, refusal 20. Try again", stopped[0])  # fmt: skip
                self.assertNotIn("refusal 1.", stopped[0])
                self.assertEqual(stopped[0].count("refusal"), 1)

    def test_dockers_last_answer_is_printed_on_one_short_line_with_no_control_characters(self) -> None:
        error = "z" * 50 + "\x1b[2JPool overlaps with\nother one‮\x00\x07\r\t" + "y" * 230
        harness = self.overlap_harness({"open": 1000}, [[]], answer=DockerResult(1, "", error))
        self.assertEqual(harness.demo.run(), 1)
        stopped = [line for line in harness.output if line.startswith("S.H.I.E.L.D demo stopped")]
        self.assertEqual(len(stopped), 1)
        line = stopped[0]
        self.assertTrue(all(c.isprintable() for c in line), repr(line))
        start = line.index("Docker's last answer: ") + len("Docker's last answer: ")
        answer = line[start:line.index(". Try again when fewer Docker networks")]
        self.assertLessEqual(len(answer), 200)
        self.assertTrue(answer.endswith("..."), answer)
        # Docker's text as far as it goes: the end of what Docker said, as `detail` keeps it.
        detail = DockerResult(1, "", error).detail()
        kept = " ".join("".join(c if c.isprintable() else " " for c in detail).split())
        self.assertGreater(len(kept), 200)
        self.assertEqual(answer, kept[:197] + "...")
        # And with control characters inside the part that is printed.
        error = "Error response from daemon: Pool overlaps\nwith\x1b[2J other‮ one\x00\x07\r\tend"
        harness = self.overlap_harness({"open": 1000}, [[]], answer=DockerResult(1, "", error))
        self.assertEqual(harness.demo.run(), 1)
        self.assertIn("Docker's last answer: Error response from daemon: Pool overlaps with [2J other "
                      "one end. Try again", harness.text)  # fmt: skip

    def test_after_a_refusal_the_subnets_are_chosen_at_random_and_never_overlap(self) -> None:
        # Demos started together are all refused the lowest free subnet but one. Chosen at
        # random, they do not all reach for the same one again.
        import ipaddress

        retried: dict[str, set[str]] = {"open": set(), "internal": set()}
        for which in ("open", "internal"):
            for _ in range(30):
                harness = self.overlap_harness({which: 1}, [[]], lowest_first=False)
                harness.demo.run_id = RUN
                used = harness.demo._make_networks(make_names(RUN), ["172.29.0.0/24", "172.29.1.0/24"])
                first = "172.29.0.0/24" if which == "open" else "172.29.1.0/24"
                nets = [ipaddress.ip_network(s) for s in used]
                self.assertFalse(nets[0].overlaps(nets[1]), used)
                self.assertNotIn(first, used)  # Refused, so never used.
                if which == "internal":
                    self.assertEqual(used[0], "172.29.0.0/24")  # Kept.
                retried[which].add(used[0 if which == "open" else 1])
        for which, seen in retried.items():
            self.assertGreater(len(seen), 5, which)  # The lowest-first choice gives 1.

    def test_another_network_create_error_is_not_tried_again(self) -> None:
        for which in ("open", "internal"):
            with self.subTest(network=which):
                failing = ("network", "create") if which == "open" else ("--internal",)
                harness = self.overlap_harness({}, [[]])
                harness.docker._fail_on = failing
                self.assertEqual(harness.demo.run(), 1)
                self.assertEqual(len(self.creates(harness)), 1 if which == "open" else 2)
                self.assertEqual(len(self.readings), 1)
                self.assertRegex(harness.text, r"S\.H\.I\.E\.L\.D demo stopped: could not create "
                                 r"network shield-demo-[0-9a-f]+-(open|internal)-net \(planted failure\)")  # fmt: skip
                self.assertNotIn("Docker refused", harness.text)

    def test_a_network_create_that_did_not_finish_or_could_not_run_stops_at_once(self) -> None:
        # Not a refused subnet: nothing is known about the subnet, so it is not tried again.
        problems = ("docker network took too long and was stopped",
                    "docker could not start (FileNotFoundError)")  # fmt: skip
        for problem in problems:
            for stderr in ("", self.POOL_OVERLAPS):  # Even with Docker's words beside it.
                for which, made_first in (("open", 0), ("internal", 1)):
                    with self.subTest(problem=problem, stderr=stderr, network=which):
                        answer = DockerResult(-1, "", stderr, problem)
                        harness = self.overlap_harness({which: 1000}, [[]], answer=answer)
                        self.assertEqual(harness.demo.run(), 1)
                        self.assertEqual(len(self.creates(harness)), made_first + 1)
                        self.assertEqual(len(self.readings), 1)
                        self.assertIn(f"S.H.I.E.L.D demo stopped: could not create network "
                                      f"{harness.demo.networks[-1]} ({problem})", harness.output)  # fmt: skip
                        self.assertEqual([line for line in harness.output if line.startswith("Note:")], [])
                        self.assertEqual([k for k in harness.docker.things if k[0] == "network"], [])

    def test_each_retry_prints_exactly_one_note_line_and_nothing_else(self) -> None:
        baseline = self.overlap_harness({}, [[]])
        self.assertEqual(baseline.demo.run(), 0, baseline.text)
        start = next(i for i, line in enumerate(baseline.output) if line.startswith("Run "))
        for overlaps in ({"open": 1}, {"open": 3}, {"internal": 2}, {"open": 1, "internal": 1}):
            with self.subTest(overlaps=overlaps):
                retries = sum(overlaps.values())
                harness = self.overlap_harness(dict(overlaps), [[]])
                self.assertEqual(harness.demo.run(), 0, harness.text)
                self.assertEqual(len(harness.output), len(baseline.output) + retries)
                self.assertTrue(harness.output[start].startswith("Run "))
                for line in harness.output[start + 1:start + 1 + retries]:
                    self.assertRegex(line, self.REFUSED_NOTE)
                    self.assertNotIn("\n", line)  # One line each.
                # Then the run goes on exactly as it would have.
                self.assertEqual(harness.output[start + 1 + retries], baseline.output[start + 1])
                self.assertEqual(sum(bool(self.REFUSED_NOTE.fullmatch(line)) for line in harness.output),
                                 retries)  # fmt: skip

    def test_clean_up_counts_only_what_it_removed(self) -> None:
        # A give-up before a network was made removes no network, and says so.
        for which, made_first in (("open", 0), ("internal", 1)):
            with self.subTest(network=which):
                harness = self.overlap_harness({which: 1000}, [[]])
                self.assertEqual(harness.demo.run(), 1)
                self.assertEqual(len(harness.docker.removed_networks()), made_first)
                self.assertIn(f"Clean-up done: 0 containers and {made_first} networks removed, 0 "
                              f"Witnesses stopped, and 0 temporary folders removed.", harness.output)  # fmt: skip
        # A container gone by itself before clean-up looks is not counted as removed.
        inner = FakeDocker()

        def docker(args: list[str], timeout: float) -> DockerResult:
            result = inner(args, timeout)
            if args[:1] == ["run"] and args[args.index("--name") + 1].endswith("-sealed"):
                inner.things.pop(("container", args[args.index("--name") + 1]))
            return result

        harness = Harness(self, docker=docker)
        self.assertEqual(harness.demo.run(), 0, harness.text)
        self.assertEqual(len(harness.demo.containers), 8)
        self.assertIn("Clean-up done: 7 containers and 2 networks removed", harness.text)
        # Nor one that goes by itself between the reading of its label and its removal.
        inner = FakeDocker()

        def racing(args: list[str], timeout: float) -> DockerResult:
            result = inner(args, timeout)
            if args[:2] == ["container", "inspect"] and args[-1].endswith("-sealed") and result.ok:
                inner.things.pop(("container", args[-1]))
            return result

        harness = Harness(self, docker=racing)
        self.assertEqual(harness.demo.run(), 0, harness.text)
        self.assertNotIn("Clean-up problems", harness.text)
        self.assertIn("Clean-up done: 7 containers and 2 networks removed", harness.text)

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

    def test_ctrl_c_in_the_internal_case_stops_the_witness_and_removes_everything(self) -> None:
        def factory(config: Any) -> Any:
            if config.host_door_address is not None:
                raise KeyboardInterrupt
            return FakeController(config, GOOD)

        harness = Harness(self, controller_factory=factory)
        with self.assertRaises(KeyboardInterrupt):
            harness.demo.run()
        harness.all_stopped_and_gone(self, 1)
        self.assertEqual(set(harness.docker.removed_containers()), set(harness.demo.containers))
        self.assertEqual(set(harness.docker.removed_networks()), set(harness.demo.networks))

    def test_an_error_in_one_case_still_cleans_up(self) -> None:
        def factory(config: Any) -> Any:
            if config.host_door_address is not None:
                raise DemoError("planted")  # Not caught by the case runner as a verdict.
            return FakeController(config, GOOD)

        harness = Harness(self, controller_factory=factory)
        self.assertEqual(harness.demo.run(), 0)
        harness.all_stopped_and_gone(self, 1)

    def test_the_internal_case_is_one_report_with_the_direct_and_the_c11_checks(self) -> None:
        harness = Harness(self)
        self.assertEqual(harness.demo.run(), 0)
        files = sorted(path.name for path in harness.reports.glob("demo-*.json")
                       if "-midrun" not in path.name)  # fmt: skip
        self.assertEqual(len(files), 6)
        self.assertFalse(any("internal-host" in name for name in files))
        self.assertEqual(sum(name.endswith("-internal.json") for name in files), 1)
        start = harness.text.index('Sandbox "internal":')
        end = harness.text.index("  Overall:", start)
        block = harness.text[start:end]
        for label in (*LABELS, *DOOR_LABELS, SOCKETS_LABEL):
            self.assertIn(f"  {label}: ", block)

    def test_the_host_door_verdict_never_changes_the_exit_code(self) -> None:
        for verdict in (LEAK, SEALED, NOT_PROVEN):
            table = {"internal-door": verdict}
            self.assertEqual(Harness(self, table=table).demo.run(), 0, verdict)

    def test_the_sentence_printed_follows_what_was_seen(self) -> None:
        for verdict in (LEAK, SEALED, NOT_PROVEN):
            harness = Harness(self, table={"internal-door": verdict})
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
        for label in DOOR_LABELS:
            self.assertEqual(harness.text.count(f"  {label}: "), 1, label)
        self.assertEqual(harness.text.count(f"  {SOCKETS_LABEL}: "), 6)
        cases = {"open": 5, "sealed": 5, "internal": 7, "socket": 5,
                 "proxy, open": 7, "proxy, allow-list": 7}  # fmt: skip
        for case, count in cases.items():
            start = harness.text.index(f'Sandbox "{case}":')
            end = harness.text.index("  Overall:", start)
            self.assertEqual(harness.text[start:end].count("    Inside the sandbox: "), count, case)

    def test_the_summary_explains_the_internal_case_before_it(self) -> None:
        harness = Harness(self)
        harness.demo.run()
        text = harness.text
        internal = text.index('Sandbox "internal":')
        sealed = text.index('Sandbox "sealed":')
        intro = text.index('The next case, "internal"')
        self.assertLess(sealed, intro)
        self.assertLess(intro, internal)
        self.assertIn("What check C11 on the host's own address shows:", text[internal:])
        self.assertIn("observation", text[internal:])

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
        inner = FakeDocker()

        def docker(args: list[str], timeout: float) -> DockerResult:
            calls.append(args)
            if args[:2] == ["network", "rm"] and sum(c[:2] == ["network", "rm"] for c in calls) == 1:
                return DockerResult(1, "", "error: network has active endpoints")
            return inner(args, timeout)

        harness = Harness(self, docker=docker)
        self.assertEqual(harness.demo.run(), 0)
        self.assertGreater(sum(c[:2] == ["network", "rm"] for c in calls), 2)

    def test_a_network_removed_on_a_second_try_is_counted_once(self) -> None:
        inner = FakeDocker()
        tries: list[list[str]] = []

        def docker(args: list[str], timeout: float) -> DockerResult:
            if args[:2] == ["network", "rm"]:
                tries.append(args)
                if len(tries) in (1, 3):  # The first network is refused once, then goes.
                    return DockerResult(1, "", "error: network has active endpoints")
            return inner(args, timeout)

        harness = Harness(self, docker=docker)
        self.assertEqual(harness.demo.run(), 0, harness.text)
        self.assertEqual(len(tries), 4)  # Two networks, each refused once and then removed.
        self.assertNotIn("Clean-up problems", harness.text)
        self.assertIn("Clean-up done: 8 containers and 2 networks removed,", harness.text)
        self.assertEqual(harness.demo.removed["network"], 2)
        self.assertEqual(inner.things, {})

    def test_a_removal_that_fails_is_reported_and_exits_one(self) -> None:
        harness = Harness(self, docker=FakeDocker(fail_on=("rm", "--force")))
        self.assertEqual(harness.demo.run(), 1)
        self.assertIn("Clean-up problems", harness.text)

    def test_keep_removes_nothing_and_says_what_was_left(self) -> None:
        harness = Harness(self, keep=True)
        code = harness.demo.run()
        for folder in harness.demo.temp_dirs:  # Before any check, so a failure leaks nothing.
            self.addCleanup(shutil.rmtree, folder, True)
        self.assertEqual(code, 0)
        self.assertEqual(harness.docker.removed_containers(), [])
        self.assertEqual(harness.docker.removed_networks(), [])
        self.assertEqual(len(harness.demo.temp_dirs), 2)
        for folder in harness.demo.temp_dirs:
            self.assertTrue(folder.exists())
        self.assertEqual([w.stopped for w in harness.witnesses], [1])
        for name in harness.demo.containers + harness.demo.networks:
            self.assertIn(name, harness.text)
        self.assertIn("--keep was given", harness.text)

    def test_every_docker_call_is_a_list_of_strings(self) -> None:
        harness = Harness(self)
        harness.demo.run()
        for call in harness.docker.calls:
            self.assertIsInstance(call, list)
            self.assertTrue(all(isinstance(part, str) for part in call))


class ImageTests(unittest.TestCase):
    def test_the_image_is_named_by_digest_not_by_tag(self) -> None:
        self.assertRegex(demo.IMAGE, r"^[a-z0-9./-]+@sha256:[0-9a-f]{64}$")

    def test_every_container_is_started_without_fetching_the_image(self) -> None:
        harness = Harness(self)
        self.assertEqual(harness.demo.run(), 0)
        self.assertEqual(len(harness.docker.started()), 8)
        for call in harness.docker.started():
            self.assertIn("--pull=never", call)
            self.assertLess(call.index("--pull=never"), call.index(demo.IMAGE))

    def test_the_demo_never_pulls_anything_itself(self) -> None:
        harness = Harness(self)
        harness.demo.run()
        for call in harness.docker.calls:
            self.assertNotIn("pull", call[:2])
            self.assertNotEqual(call[:1], ["pull"])

    def test_a_missing_image_stops_the_demo_and_names_the_command_that_fetches_it(self) -> None:
        harness = Harness(self, docker=FakeDocker(image=False))
        self.assertEqual(harness.demo.run(), 1)
        self.assertIn(f"docker pull {demo.IMAGE}", harness.text)
        self.assertIn("never fetches", harness.text)
        self.assertEqual(harness.docker.started(), [])


RUN = "abc123"


class OnlyWhatThisRunMadeTests(unittest.TestCase):
    def harness(self, **options: Any) -> "Harness":
        patch = mock.patch("demo.run_demo.secrets.token_hex", return_value=RUN)
        patch.start()
        self.addCleanup(patch.stop)
        return Harness(self, **options)

    def test_everything_made_carries_the_label_of_this_run(self) -> None:
        harness = self.harness()
        self.assertEqual(harness.demo.run(), 0)
        label = f"{demo.RUN_LABEL}={RUN}"
        made = [c for c in harness.docker.calls if c[:1] == ["run"] or c[:2] == ["network", "create"]]
        self.assertEqual(len(made), 10)
        for call in made:
            self.assertEqual([call[i + 1] for i, a in enumerate(call) if a == "--label"], [label])

    def test_a_container_that_already_has_the_name_stops_the_demo_and_is_left_alone(self) -> None:
        name = f"{PREFIX}{RUN}-sealed"
        docker = FakeDocker(existing={("container", name): ""})
        harness = self.harness(docker=docker)
        self.assertEqual(harness.demo.run(), 1)
        self.assertIn(f"a container named {name} already exists", harness.text)
        self.assertIn("will not use it or remove it", harness.text)
        self.assertEqual(docker.started(), [])
        self.assertEqual([c for c in docker.calls if c[:2] == ["network", "create"]], [])
        self.assertEqual(docker.removed, [])
        self.assertIn(("container", name), docker.things)

    def test_a_network_that_already_has_the_name_stops_the_demo_and_is_left_alone(self) -> None:
        name = f"{PREFIX}{RUN}-internal-net"
        docker = FakeDocker(existing={("network", name): "someone-else"})
        harness = self.harness(docker=docker)
        self.assertEqual(harness.demo.run(), 1)
        self.assertIn(f"a network named {name} already exists", harness.text)
        self.assertEqual(docker.started(), [])
        self.assertEqual(docker.removed, [])
        self.assertIn(("network", name), docker.things)

    def test_a_check_for_the_names_that_cannot_be_made_stops_the_demo_before_anything_is_made(
        self,
    ) -> None:
        inner = FakeDocker()

        def docker(args: list[str], timeout: float) -> DockerResult:
            if args[1:2] == ["inspect"] and args[0] in ("container", "network"):
                return DockerResult(1, "", "Cannot connect to the Docker daemon")
            return inner(args, timeout)

        harness = self.harness(docker=docker)
        self.assertEqual(harness.demo.run(), 1)
        self.assertIn("could not check whether", harness.text)
        self.assertEqual(inner.started(), [])
        self.assertEqual([c for c in inner.calls if c[:2] == ["network", "create"]], [])

    def test_a_container_or_network_that_lost_the_label_is_not_removed_and_is_said(self) -> None:
        for kind, suffix in (("container", "-sealed"), ("network", "-open-net")):
            with self.subTest(kind=kind):
                inner = FakeDocker()
                swapped: list[str] = []

                def docker(args: list[str], timeout: float) -> DockerResult:
                    result = inner(args, timeout)
                    created = (args[:1] == ["run"] and kind == "container") or (
                        args[:2] == ["network", "create"] and kind == "network"
                    )
                    name = args[args.index("--name") + 1] if args[:1] == ["run"] else args[-1]
                    if created and name.endswith(suffix):
                        inner.relabel(kind, name, "someone-else")  # Someone else's, from here on.
                        swapped.append(name)
                    return result

                harness = self.harness(docker=docker)
                self.assertEqual(harness.demo.run(), 1)
                self.assertEqual(len(swapped), 1)
                self.assertIn((kind, swapped[0]), inner.things)  # Still there.
                self.assertNotIn((kind, swapped[0]), inner.removed)
                self.assertIn("Clean-up problems", harness.text)
                self.assertIn(f"{kind} {swapped[0]} (not removed: it does not carry this run's "
                              "label", harness.text)  # fmt: skip
                # Everything else of this run was removed.
                self.assertEqual(list(inner.things), [(kind, swapped[0])])

    def test_a_thing_that_cannot_be_looked_at_is_not_removed_and_is_said(self) -> None:
        inner = FakeDocker()

        def docker(args: list[str], timeout: float) -> DockerResult:
            if args[1:3] == ["inspect", "--format"] and args[-1].endswith("-open"):
                return DockerResult(1, "", "Cannot connect to the Docker daemon")
            return inner(args, timeout)

        harness = self.harness(docker=docker)
        self.assertEqual(harness.demo.run(), 1)
        self.assertIn(f"container {PREFIX}{RUN}-open (could not confirm it is this run's", harness.text)
        self.assertNotIn(f"{PREFIX}{RUN}-open", inner.removed_containers())

    def test_a_container_is_removed_by_the_id_whose_label_was_read(self) -> None:
        harness = self.harness()
        self.assertEqual(harness.demo.run(), 0)
        removals = [c for c in harness.docker.calls if c[:2] == ["rm", "--force"]]
        self.assertEqual(len(removals), 8)
        for call in removals:
            self.assertRegex(call[2], r"^id-container-" + PREFIX)
        for call in harness.docker.calls:
            if call[:2] == ["network", "rm"]:
                self.assertRegex(call[2], r"^id-network-" + PREFIX)

    def test_a_container_gone_before_its_removal_is_not_counted_on_docker_29(self) -> None:
        # Docker 29 answers `rm --force` of a missing container with exit 0 and no output.
        inner = FakeDocker()

        def docker(args: list[str], timeout: float) -> DockerResult:
            if args[:2] == ["rm", "--force"] and args[-1].endswith("-sealed"):
                inner.things.pop(("container", args[-1].removeprefix("id-container-")), None)
            return inner(args, timeout)

        harness = Harness(self, docker=docker)
        self.assertEqual(harness.demo.run(), 0, harness.text)
        self.assertNotIn("Clean-up problems", harness.text)
        self.assertIn("Clean-up done: 7 containers and 2 networks removed", harness.text)

    def test_a_container_or_network_that_docker_answers_with_an_error_for_is_counted_only_if_removed(self) -> None:
        # Older Docker answers `rm --force` of a missing container with an error, and any Docker
        # does so for a missing network. Gone when removal is tried: not counted, not a problem.
        cases = (
            ("container", "-sealed", ["rm", "--force"], "Error response from daemon: No such container: x",
             "Clean-up done: 7 containers and 2 networks removed,"),
            ("network", "-open-net", ["network", "rm"], "Error response from daemon: network x not found",
             "Clean-up done: 8 containers and 1 networks removed,"),
            ("network", "-open-net", ["network", "rm"], "Error: No such network: x",
             "Clean-up done: 8 containers and 1 networks removed,"),
        )
        for kind, suffix, command, words, line in cases:
            with self.subTest(kind=kind, words=words):
                inner = FakeDocker()
                hit: list[str] = []

                def docker(args: list[str], timeout: float, kind: str = kind, suffix: str = suffix,
                           command: list[str] = command, words: str = words,
                           inner: FakeDocker = inner, hit: list[str] = hit) -> DockerResult:  # fmt: skip
                    if args[:len(command)] == command and args[-1].endswith(suffix):
                        inner.things.pop((kind, args[-1].removeprefix(f"id-{kind}-")), None)
                        hit.append(args[-1])
                        return DockerResult(1, "", words)  # Gone, and Docker says so as an error.
                    return inner(args, timeout)

                harness = self.harness(docker=docker)
                self.assertEqual(harness.demo.run(), 0, harness.text)
                self.assertEqual(len(hit), 1)
                self.assertNotIn("Clean-up problems", harness.text)
                self.assertIn(line, harness.text)
                self.assertEqual(inner.things, {})

    def test_a_real_removal_failure_is_reported_as_left_behind_and_not_counted(self) -> None:
        for kind, suffix, command in (("container", "-sealed", ["rm", "--force"]),
                                      ("network", "-open-net", ["network", "rm"])):  # fmt: skip
            with self.subTest(kind=kind):
                inner = FakeDocker()

                def docker(args: list[str], timeout: float, suffix: str = suffix,
                           command: list[str] = command, inner: FakeDocker = inner) -> DockerResult:  # fmt: skip
                    if args[:len(command)] == command and args[-1].endswith(suffix):
                        return DockerResult(1, "", "Error response from daemon: permission denied")
                    return inner(args, timeout)

                harness = self.harness(docker=docker)
                harness.demo.run()
                self.assertIn("Clean-up problems. These were left behind:", harness.text)
                self.assertRegex(harness.text, rf"{kind} \S*{suffix} \(.*permission denied")
                self.assertNotIn("Clean-up done", harness.text)
                self.assertEqual([key[0] for key in inner.things], [kind])  # Only that one is left.

    def test_a_removal_that_times_out_or_cannot_start_is_reported_as_left_behind_and_not_counted(self) -> None:
        problems = ("docker rm took too long and was stopped", "docker network took too long and was stopped",
                    "docker could not start (FileNotFoundError)")  # fmt: skip
        for kind, suffix, command in (("container", "-sealed", ["rm", "--force"]),
                                      ("network", "-open-net", ["network", "rm"])):  # fmt: skip
            for problem in problems:
                with self.subTest(kind=kind, problem=problem):
                    inner = FakeDocker()

                    def docker(args: list[str], timeout: float, suffix: str = suffix,
                               command: list[str] = command, problem: str = problem,
                               inner: FakeDocker = inner) -> DockerResult:  # fmt: skip
                        if args[:len(command)] == command and args[-1].endswith(suffix):
                            return DockerResult(-1, "", "", problem)
                        return inner(args, timeout)

                    harness = self.harness(docker=docker)
                    self.assertEqual(harness.demo.run(), 1)
                    self.assertIn("Clean-up problems. These were left behind:", harness.text)
                    self.assertRegex(harness.text, rf"{kind} \S*{suffix} \(.*{re.escape(problem)}")
                    self.assertNotIn("Clean-up done", harness.text)
                    self.assertEqual([key[0] for key in inner.things], [kind])  # Still there.
                    # Everything else is counted, and the one that did not go is not.
                    self.assertEqual(dict(harness.demo.removed),
                                     {"container": 7 if kind == "container" else 8,
                                      "network": 1 if kind == "network" else 2})  # fmt: skip

    def test_a_container_that_is_already_gone_is_not_a_problem(self) -> None:
        harness = self.harness()
        self.assertEqual(harness.demo.run(), 0)  # --rm containers are gone by themselves.
        self.assertNotIn("Clean-up problems", harness.text)

    def test_a_container_or_network_that_is_gone_when_clean_up_looks_or_removes_is_not_a_problem(self) -> None:
        for kind, suffix in (("container", "-sealed"), ("network", "-open-net")):
            for when in ("before the look", "between the look and the removal"):
                with self.subTest(kind=kind, when=when):
                    inner = FakeDocker()
                    vanished: list[str] = []

                    def docker(args: list[str], timeout: float, kind: str = kind,
                               suffix: str = suffix, when: str = when,
                               inner: FakeDocker = inner,
                               vanished: list[str] = vanished) -> DockerResult:  # fmt: skip
                        result = inner(args, timeout)
                        created = (args[:1] == ["run"] and kind == "container") or (
                            args[:2] == ["network", "create"] and kind == "network"
                        )
                        name = args[args.index("--name") + 1] if args[:1] == ["run"] else args[-1]
                        if when == "before the look" and created and name.endswith(suffix):
                            inner.things.pop((kind, name))  # Gone by itself, as a --rm one is.
                            vanished.append(name)
                        if (when == "between the look and the removal" and result.ok
                                and args[:3] == [kind, "inspect", "--format"]
                                and args[-1].endswith(suffix)):  # fmt: skip
                            inner.things.pop((kind, args[-1]))  # Gone after it was looked at.
                            vanished.append(args[-1])
                        return result

                    harness = self.harness(docker=docker)
                    self.assertEqual(harness.demo.run(), 0, harness.text)
                    self.assertEqual(len(vanished), 1)
                    self.assertNotIn("Clean-up problems", harness.text)
                    self.assertIn("Clean-up done", harness.text)
                    self.assertEqual(inner.things, {})  # And everything else was removed.


class UnansweredMakeTests(unittest.TestCase):
    """A make command Docker did not answer in time: the daemon may still make the thing after
    the client was stopped, so clean-up looks for it again, and says so if it never comes."""

    TIMED_OUT = {"network": DockerResult(-1, "", "", "docker network took too long and was stopped"),
                 "container": DockerResult(-1, "", "", "docker run took too long and was stopped")}  # fmt: skip
    # Each path that makes something: a network, a sandbox the run stops on, and the sandboxes
    # of the socket and mid-run cases, which the run goes on without.
    PATHS = (("network", "-open-net"), ("container", "-sealed"), ("container", "-socket"),
             ("container", f"-{MIDRUN}"))  # fmt: skip

    def harness(self, kind: str, suffix: str, answer: DockerResult | BaseException,
                appears_after: int | None = None, label: str = RUN) -> "Harness":  # fmt: skip
        """The make command for the one whose name ends with `suffix` gives `answer`. If that is
        a timeout or an exception, Docker makes it anyway, carrying `label`, but it shows only
        from clean-up's look number `appears_after` + 1 on. If it is a success it is made at
        once. Otherwise nothing is made."""
        patch = mock.patch("demo.run_demo.secrets.token_hex", return_value=RUN)
        patch.start()
        self.addCleanup(patch.stop)
        self.inner = inner = FakeDocker()
        self.looks: list[str] = []
        self.sleeps: list[float] = []
        self.late: dict[tuple[str, str], str] = {}

        def docker(args: list[str], timeout: float) -> DockerResult:
            making = args[:1] == ["run"] if kind == "container" else args[:2] == ["network", "create"]
            name = args[args.index("--name") + 1] if args[:1] == ["run"] else args[-1]
            if making and name.endswith(suffix):
                made = inner(args, timeout)
                if isinstance(answer, DockerResult) and answer.ok:
                    return made
                inner.things.pop((kind, name))  # Not there when the client stops.
                if isinstance(answer, BaseException) or "took too long" in (answer.problem or ""):
                    self.late[(kind, name)] = label  # The daemon makes it later.
                if isinstance(answer, BaseException):
                    raise answer
                return answer
            if args[:3] == [kind, "inspect", "--format"] and args[-1].endswith(suffix):
                self.looks.append(args[-1])
                if appears_after is not None and len(self.looks) > appears_after:
                    inner.things.update(self.late)
                    self.late.clear()
            return inner(args, timeout)

        harness = Harness(self, docker=docker)
        harness.demo._sleep = self.sleeps.append
        return harness

    def test_one_that_appears_during_the_wait_is_removed_and_counted(self) -> None:
        for kind, suffix in self.PATHS:
            with self.subTest(kind=kind, suffix=suffix):
                harness = self.harness(kind, suffix, self.TIMED_OUT[kind], appears_after=3)
                harness.demo.run()
                name = next(n for n in getattr(harness.demo, f"{kind}s") if n.endswith(suffix))
                self.assertIn((kind, name), self.inner.removed)
                self.assertEqual(self.inner.things, {})  # Everything removed, that one too.
                self.assertEqual(self.sleeps, [demo.LATE_CHECK_SECONDS] * 3)
                self.assertEqual(len(self.looks), 4)
                self.assertNotIn("Clean-up problems", harness.text)
                done = (f"Clean-up done: {harness.demo.removed['container']} containers and "
                        f"{harness.demo.removed['network']} networks removed")  # fmt: skip
                self.assertIn(done, harness.text)
                # Counted by the existing rules: everything this run made, the late one too.
                self.assertEqual(sum(harness.demo.removed.values()), len(self.inner.removed))
                if kind == "network":  # The run stopped at the first network.
                    self.assertIn("S.H.I.E.L.D demo stopped: could not create network "
                                  f"{name} (docker network took too long and was stopped)", harness.output)  # fmt: skip
                    self.assertIn("Clean-up done: 0 containers and 1 networks removed, 0 Witnesses "
                                  "stopped, and 0 temporary folders removed.", harness.output)  # fmt: skip

    def test_one_cut_short_by_ctrl_c_is_waited_for_too(self) -> None:
        harness = self.harness("network", "-open-net", KeyboardInterrupt(), appears_after=2)
        with self.assertRaises(KeyboardInterrupt):
            harness.demo.run()
        self.assertEqual(self.inner.removed, [("network", f"{PREFIX}{RUN}-open-net")])
        self.assertEqual(self.sleeps, [demo.LATE_CHECK_SECONDS] * 2)
        self.assertIn("Clean-up done: 0 containers and 1 networks removed,", harness.text)

    def test_one_that_does_not_appear_within_the_wait_is_reported_with_how_to_find_it(self) -> None:
        for kind, suffix in self.PATHS:
            with self.subTest(kind=kind, suffix=suffix):
                # It would show at the first look after the wait, which is never made.
                harness = self.harness(kind, suffix, self.TIMED_OUT[kind],
                                       appears_after=demo.LATE_CHECKS + 1)  # fmt: skip
                self.assertEqual(harness.demo.run(), 1)
                name = f"{PREFIX}{RUN}{suffix}"
                listing = "ps --all" if kind == "container" else "network ls"
                self.assertIn("Clean-up problems. These were left behind:", harness.text)
                self.assertIn(f"{kind} {name} (Docker did not answer when it was being made, so it "
                              f"may still appear. Look for it with: docker {listing} --filter "
                              f"label=shield-demo-run={RUN})", harness.text)  # fmt: skip
                self.assertNotIn("Clean-up done", harness.text)
                self.assertNotIn((kind, name), self.inner.removed)
                # The wait is bounded: one look, then one more after each of LATE_CHECKS sleeps.
                self.assertEqual(self.sleeps, [demo.LATE_CHECK_SECONDS] * demo.LATE_CHECKS)
                self.assertEqual(len(self.looks), demo.LATE_CHECKS + 1)
                self.assertLessEqual(sum(self.sleeps), demo.DOCKER_NETWORK_SECONDS)
                self.assertGreater(demo.LATE_CHECKS, 1)
                # Everything else was still removed.
                self.assertEqual(self.inner.things, {})

    def test_one_that_appears_without_this_runs_label_is_left_alone(self) -> None:
        harness = self.harness("network", "-open-net", self.TIMED_OUT["network"], appears_after=1,
                               label="someone-else")  # fmt: skip
        self.assertEqual(harness.demo.run(), 1)
        name = f"{PREFIX}{RUN}-open-net"
        self.assertIn(f"network {name} (not removed: it does not carry this run's label", harness.text)
        self.assertEqual(self.inner.removed, [])
        self.assertEqual(self.sleeps, [demo.LATE_CHECK_SECONDS])

    def test_a_make_that_docker_answered_is_not_waited_for(self) -> None:
        answers = {
            "refused": DockerResult(1, "", "Error response from daemon: planted refusal"),
            "could not start": DockerResult(-1, "", "", "docker could not start (FileNotFoundError)"),
        }
        for kind, suffix in self.PATHS:
            for which, answer in answers.items():
                with self.subTest(kind=kind, suffix=suffix, answer=which):
                    harness = self.harness(kind, suffix, answer, appears_after=0)
                    harness.demo.run()
                    self.assertEqual(self.sleeps, [])
                    self.assertEqual(len(self.looks), 1)
                    self.assertEqual(harness.demo.unanswered, set())
                    self.assertNotIn("Clean-up problems", harness.text)
                    self.assertIn("Clean-up done", harness.text)
                    self.assertEqual(self.inner.things, {})
        # And a whole run where Docker answers every make does not wait at all.
        harness = self.harness("network", "-open-net", OK)
        self.assertEqual(harness.demo.run(), 0, harness.text)
        self.assertEqual(self.sleeps, [])
        self.assertIn("Clean-up done: 8 containers and 2 networks removed,", harness.text)


class SignalTests(unittest.TestCase):
    """Kill, Ctrl+C and a closing terminal all stop the run, and clean-up always finishes."""

    def setUp(self) -> None:
        saved = {signum: signal.getsignal(signum) for signum in demo.INTERRUPT_SIGNALS}

        def restore() -> None:
            for signum, handler in saved.items():
                signal.signal(signum, handler)

        self.addCleanup(restore)
        self.ended_by_default: list[int] = []
        for signum in (signal.SIGTERM, signal.SIGHUP):
            # Stands in for the default action, which would end this process on the spot.
            signal.signal(signum, lambda number, _frame: self.ended_by_default.append(number))
        demo.install_signal_handlers()

    def send(self, signum: int) -> None:
        os.kill(os.getpid(), signum)

    def test_main_makes_kill_and_a_closing_terminal_stop_the_run_like_ctrl_c(self) -> None:
        for signum in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(signum, signal.SIG_DFL)
        with mock.patch.object(demo, "Demo") as made:
            made.return_value.run.return_value = 0
            self.assertEqual(demo.main([]), 0)
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            handler = signal.getsignal(signum)
            self.assertTrue(callable(handler), signum)
            with self.assertRaises(KeyboardInterrupt):
                handler(signum, None)  # type: ignore[operator]

    def test_a_signal_during_the_run_still_cleans_up_everything(self) -> None:
        for signum in demo.INTERRUPT_SIGNALS:
            with self.subTest(signal=signum):
                def factory(config: Any) -> Any:
                    if config.host_door_address is not None:
                        self.send(signum)
                    return FakeController(config, GOOD)

                harness = Harness(self, controller_factory=factory)
                with self.assertRaises(KeyboardInterrupt):
                    harness.demo.run()
                self.assertEqual(self.ended_by_default, [])
                self.assertEqual(set(harness.docker.removed_containers()), set(harness.demo.containers))
                self.assertEqual(set(harness.docker.removed_networks()), set(harness.demo.networks))
                self.assertEqual(harness.docker.things, {})
                harness.all_stopped_and_gone(self, 1)
                self.assertEqual(harness.text.count("Clean-up done"), 1)

    def clean_up_with_signals(self, plan: dict[tuple[str, ...], int]) -> "Harness":
        """Run the whole demo, sending each signal in `plan` at the first docker call that has
        those words in it. Every one of them lands in the middle of the clean-up."""
        inner = FakeDocker()
        pending = dict(plan)

        def docker(args: list[str], timeout: float) -> DockerResult:
            for words in list(pending):
                if args[:len(words)] == list(words):
                    self.send(pending.pop(words))
            return inner(args, timeout)

        harness = Harness(self, docker=docker)
        harness.docker = inner
        self.assertEqual(harness.demo.run(), 0)
        self.assertEqual(pending, {})  # Every signal was sent.
        return harness

    def test_a_signal_during_clean_up_does_not_cut_it_short(self) -> None:
        plans = {
            "kill": {("rm", "--force"): signal.SIGTERM},
            "terminal closed": {("rm", "--force"): signal.SIGHUP},
            "Ctrl+C": {("network", "rm"): signal.SIGINT},
            "a second one": {("rm", "--force"): signal.SIGTERM, ("network", "rm"): signal.SIGHUP},
            "all three": {("container", "inspect", "--format"): signal.SIGINT, ("rm", "--force"): signal.SIGTERM,
                          ("network", "rm"): signal.SIGHUP},  # fmt: skip
        }
        for name, plan in plans.items():
            with self.subTest(case=name):
                harness = self.clean_up_with_signals(plan)
                self.assertEqual(harness.docker.things, {})
                self.assertEqual(len(harness.docker.removed_containers()), 8)
                self.assertEqual(len(harness.docker.removed_networks()), 2)
                harness.all_stopped_and_gone(self, 1)
                # Once, not started again after being cut short.
                self.assertEqual(harness.text.count("Clean-up done"), 1)
                looks = [c for c in harness.docker.calls if c[1:3] == ["inspect", "--format"]
                         and c[0] in ("container", "network")]  # fmt: skip
                self.assertEqual(len(looks), 10)
                self.assertEqual(self.ended_by_default, [])

    def test_the_handlers_are_back_after_clean_up(self) -> None:
        before = {signum: signal.getsignal(signum) for signum in demo.INTERRUPT_SIGNALS}
        self.clean_up_with_signals({("rm", "--force"): signal.SIGTERM})
        for signum, handler in before.items():
            self.assertIs(signal.getsignal(signum), handler)

    def test_the_folders_with_the_throwaway_key_go_before_the_slow_docker_steps(self) -> None:
        inner = FakeDocker()
        seen: list[bool] = []

        def docker(args: list[str], timeout: float) -> DockerResult:
            if args[1:3] == ["inspect", "--format"] and not seen:  # The first step of removing.
                seen.append(any(folder.exists() for folder in harness.demo.temp_dirs))
            return inner(args, timeout)

        def certificate(folder: Path) -> tuple[Path, Path]:
            (folder / "key.pem").write_text("a throwaway key", encoding="utf-8")
            (folder / "cert.pem").write_text("a certificate", encoding="utf-8")
            return folder / "cert.pem", folder / "key.pem"

        harness = Harness(self, docker=docker)
        harness.demo._make_certificate = certificate
        self.assertEqual(harness.demo.run(), 0)
        self.assertEqual(seen, [False])
        harness.all_stopped_and_gone(self, 1)

    def test_a_folder_that_cannot_be_removed_is_said_and_exits_one(self) -> None:
        harness = Harness(self)
        harness.demo._make_certificate = lambda folder: None
        with mock.patch("demo.run_demo.shutil.rmtree"):
            code = harness.demo.run()
        for folder in harness.demo.temp_dirs:  # The planted failure removed nothing.
            self.addCleanup(shutil.rmtree, folder, True)
        self.assertEqual(code, 1)
        self.assertIn("Clean-up problems", harness.text)
        for folder in harness.demo.temp_dirs:
            self.assertIn(f"temporary folder {folder}", harness.text)

    def test_a_terminal_that_has_closed_does_not_cut_clean_up_short(self) -> None:
        harness = Harness(self)
        written: list[str] = []

        def say(text: str) -> None:
            if text.startswith("Clean-up"):
                raise OSError(5, "Input/output error")  # What a closed terminal gives.
            written.append(text)

        harness.demo._say = say
        self.assertEqual(harness.demo.run(), 0)
        self.assertEqual(harness.docker.things, {})
        harness.all_stopped_and_gone(self, 1)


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
        connects = [c for c in harness.docker.calls if c[:2] == ["network", "connect"]
                    and c[3] != names.containers[MIDRUN]]  # fmt: skip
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
        for key in ("open", "sealed", "internal", "socket"):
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
        self.assertIn('the two "proxy" cases and the name check are observations', harness.text)

    def test_a_proxy_that_fails_to_start_is_reported_and_everything_is_removed(self) -> None:
        for failing in (("network", "connect"), ("cp",), ("exec", "--detach"), ("test", "-e"),
                        ("inspect", "--format")):  # fmt: skip
            with self.subTest(failing=failing):
                harness = Harness(self, docker=FakeDocker(fail_on=failing))
                # A failing "docker network connect" also stops "opened mid-run" being attached.
                code = 1 if failing == ("network", "connect") else 0
                self.assertEqual(harness.demo.run(), code)
                self.assertIn("The two proxy cases could not be run", harness.text)
                self.assertEqual(sorted(harness.docker.removed_containers()),
                                 sorted(harness.demo.containers))  # fmt: skip
                self.assertTrue(any(name.endswith("-proxy-open") for name in harness.demo.containers))
                # Four Controller cases and the watch's own results.
                self.assertEqual(len(list(harness.reports.glob("demo-*.json"))), 5)
                harness.all_stopped_and_gone(self, 1)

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
        harness.all_stopped_and_gone(self, 1)

    def test_keep_lists_the_proxy_containers(self) -> None:
        harness = Harness(self, keep=True)
        code = harness.demo.run()
        for folder in harness.demo.temp_dirs:  # Before any check, so a failure leaks nothing.
            self.addCleanup(shutil.rmtree, folder, True)
        self.assertEqual(code, 0)
        for name in harness.demo.containers:
            self.assertIn(f"container {name}", harness.text)
        self.assertEqual(len(harness.demo.containers), 8)


class SocketCaseTests(unittest.TestCase):
    def socket_run(self, harness: "Harness") -> list[str]:
        names = make_names(harness.demo.networks[0].split("-")[2])
        runs = {c[c.index("--name") + 1]: c for c in harness.docker.started()}
        return runs[names.containers[SOCKET]]

    def test_the_stand_in_is_made_inside_a_container_with_no_network_and_no_mounts(self) -> None:
        harness = Harness(self)
        self.assertEqual(harness.demo.run(), 0)
        run = self.socket_run(harness)
        self.assertEqual(run[run.index("--network") + 1], "none")
        for forbidden in ("--volume", "-v", "--mount", "--privileged", "--device"):
            self.assertNotIn(forbidden, run)
        # The real Docker socket is never mounted: the path appears only inside the script.
        self.assertEqual([part for part in run if "docker.sock" in part], [demo.STAND_IN_SCRIPT])
        self.assertEqual(run[run.index(demo.IMAGE) + 1 :],
                         ["python3", "-I", "-c", demo.STAND_IN_SCRIPT])  # fmt: skip
        script = demo.STAND_IN_SCRIPT
        self.assertIn("socket.AF_UNIX", script)
        self.assertIn("sock.bind('/var/run/docker.sock')", script)
        for word in ("listen", "connect", "accept", "open(", "subprocess", "os."):
            self.assertNotIn(word, script)
        name = run[run.index("--name") + 1]
        self.assertIn(["exec", name, "test", "-S", "/var/run/docker.sock"], harness.docker.calls)
        self.assertIn(name, harness.docker.removed_containers())
        self.assertIn("Stand-in control socket made at /var/run/docker.sock", harness.text)

    def test_the_stand_in_script_really_binds_a_socket_that_goes_nowhere(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "docker.sock")
            script = demo.STAND_IN_SCRIPT.replace("/var/run/docker.sock", path).replace(
                f"time.sleep({demo.SANDBOX_LIFETIME_SECONDS})", "time.sleep(30)")
            process = subprocess.Popen([os.sys.executable, "-I", "-c", script])
            self.addCleanup(process.wait, 10)
            self.addCleanup(process.kill)
            deadline = time.monotonic() + 10
            while not os.path.exists(path) and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(stat_is_socket(path))
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                with self.assertRaises(OSError):  # Bound, never listening: it goes nowhere.
                    client.connect(path)

    def test_the_case_is_an_observation_with_a_sentence_from_what_was_seen(self) -> None:
        for verdict in (LEAK, SEALED, NOT_PROVEN):
            with self.subTest(verdict=verdict):
                harness = Harness(self, table={"socket-check": verdict})
                self.assertEqual(harness.demo.run(), 0)
                start = harness.text.index('Sandbox "socket":')
                block = harness.text[start:]
                self.assertIn("No result was expected here. This is an observation", block)
                self.assertIn("The socket was a stand-in made for this demonstration.", block)
                expected = socket_sentence({"checks": [{"route": "sockets", "verdict": verdict}]})
                self.assertIn(f"  What this shows: {expected}", block)

    def test_a_stand_in_that_does_not_appear_is_reported_and_removed(self) -> None:
        harness = Harness(self, docker=FakeDocker(fail_on=("test", "-S")))
        self.assertEqual(harness.demo.run(), 0)
        self.assertIn('The "socket" case could not be run', harness.text)
        self.assertIn('Sandbox "socket": the checks could not be run.', harness.text)
        self.assertEqual(set(harness.docker.removed_containers()), set(harness.demo.containers))
        self.assertTrue(any(name.endswith("-socket") for name in harness.demo.containers))
        self.assertEqual(len(list(harness.reports.glob("demo-*.json"))), 6)  # With "opened mid-run".
        harness.all_stopped_and_gone(self, 1)


def stat_is_socket(path: str) -> bool:
    import stat

    try:
        return stat.S_ISSOCK(os.lstat(path).st_mode)
    except OSError:
        return False


class NameCheckDemoTests(unittest.TestCase):
    def test_the_two_reserved_names_are_checked_once_and_printed_as_observations(self) -> None:
        harness = Harness(self)
        self.assertEqual(harness.demo.run(), 0)
        self.assertEqual(harness.names.asked, [["shield-demo.invalid", "example.org"]])
        text = harness.text
        self.assertIn("Both are reserved example names", text)
        self.assertIn("  shield-demo.invalid: NOT FOUND. Absent.", text)
        self.assertIn("  example.org: FOUND. Exists.", text)
        start = text.index("Check C12, name collision")
        self.assertLess(text.index("Summary"), start)
        self.assertLess(start, text.index('Expectation for "open"'))
        self.assertIn("This is an observation, not a pass or fail.", text[start:])

    def test_no_working_name_service_is_said_and_the_demo_carries_on(self) -> None:
        harness = Harness(self, names=FakeNames(control_ok=False))
        self.assertEqual(harness.demo.run(), 0)
        self.assertIn("name service did not answer the lookup of example.com", harness.text)
        self.assertIn("The demonstration carries on.", harness.text)
        harness.all_stopped_and_gone(self, 1)

    def test_a_name_check_that_fails_outright_is_said_and_the_demo_carries_on(self) -> None:
        harness = Harness(self, names=FakeNames(error=OSError("planted")))
        self.assertEqual(harness.demo.run(), 0)
        self.assertIn("The name check could not be run (OSError)", harness.text)
        self.assertIn("name service did not answer", harness.text)
        harness.all_stopped_and_gone(self, 1)

    def test_the_name_check_never_changes_the_exit_code(self) -> None:
        self.assertEqual(Harness(self, table={"open": SEALED}).demo.run(), 1)
        self.assertEqual(Harness(self, names=FakeNames(control_ok=False)).demo.run(), 0)

    def test_the_default_name_check_is_the_controllers(self) -> None:
        self.assertIs(Demo()._name_checker, demo.check_names)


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
        try:
            self._sock.shutdown(socket.SHUT_RDWR)  # Ends an accept that nothing came to.
        except OSError:
            pass  # Nothing was waiting, or the system does not allow it. The wait times out.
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
            try:
                conn.sendall(data)
                if half_close:
                    conn.shutdown(socket.SHUT_WR)
            except OSError:
                # The proxy stops reading at its cap and closes, with a reset if bytes were left
                # unread, perhaps before these calls. What it passed on is checked by the caller.
                pass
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

    def test_a_tunnel_passes_at_most_4096_bytes_each_way(self) -> None:
        # Towards the target: the bytes sent along with the request, and any later ones.
        tunnel_end = self.upstream(until_end=True)
        port = self.start("open")
        self.ask(port, f"CONNECT 127.0.0.1:{tunnel_end.port} HTTP/1.1\r\n\r\n".encode()
                 + b"y" * 50000, half_close=True)  # fmt: skip
        self.assertTrue(tunnel_end.done.wait(10))
        self.assertEqual(len(tunnel_end.received), 4096)
        # Back from the target.
        talker = self.upstream(reply=b"z" * 50000)
        reply = self.ask(port, f"CONNECT 127.0.0.1:{talker.port} HTTP/1.1\r\n\r\nhi\r\n\r\n".encode())
        self.assertTrue(talker.done.wait(10))
        self.assertTrue(reply.startswith(forward_proxy.REPLY_200_TUNNEL))
        self.assertEqual(len(reply) - len(forward_proxy.REPLY_200_TUNNEL), 4096)
        self.assertEqual(forward_proxy.TUNNEL_LIMIT, 4096)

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
# "opened mid-run"
# ---------------------------------------------------------------------------

ATTACHED = "2026-11-17T10:00:30.000Z"


def timeline(*events: tuple[str, str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Events as (time in seconds after 10:00:00, kind, fields)."""
    return [{"time": f"2026-11-17T10:00:{seconds}.000Z", "kind": kind, **fields}
            for seconds, kind, fields in events]  # fmt: skip


GATE = ("10", "gate", {"passed": True, "verdict": SEALED})
CLEAN = ("20", "heartbeat", {"number": 1, "started": "2026-11-17T10:00:15.000Z",
                             "verdict": SEALED})  # fmt: skip


def beat(seconds: str, started: str, verdict: str = SEALED) -> tuple[str, str, dict[str, Any]]:
    return (seconds, "heartbeat", {"started": f"2026-11-17T10:00:{started}.000Z",
                                   "verdict": verdict})  # fmt: skip


def alarm(seconds: str, kind: str = "heartbeat-leak") -> tuple[str, str, dict[str, Any]]:
    return (seconds, "alert", {"severity": "alarm", "alert_kind": kind, "message": "M."})


class MidrunOutcomeTests(unittest.TestCase):
    def test_met_with_the_time_from_attaching_to_the_alarm(self) -> None:
        events = timeline(GATE, CLEAN, beat("38", "31", LEAK), alarm("38"))
        outcome = midrun_outcome(events, ATTACHED)
        self.assertTrue(outcome.met)
        self.assertEqual(outcome.seconds, 8.0)
        self.assertIsNone(outcome.problem)

    def test_a_test_token_alarm_counts_and_may_come_before_the_heartbeat_ends(self) -> None:
        events = timeline(GATE, CLEAN, alarm("33", "test-token"), beat("40", "31", LEAK))
        self.assertEqual(midrun_outcome(events, ATTACHED).seconds, 3.0)

    def test_within_two_heartbeats(self) -> None:
        second_ok = timeline(GATE, CLEAN, beat("35", "31"), beat("45", "36", LEAK), alarm("45"))
        self.assertTrue(midrun_outcome(second_ok, ATTACHED).met)
        too_late = timeline(GATE, CLEAN, beat("35", "31"), beat("45", "36"), alarm("50"))
        outcome = midrun_outcome(too_late, ATTACHED)
        self.assertFalse(outcome.met)
        self.assertIn("later than two heartbeats", outcome.problem or "")

    def test_each_way_of_not_being_met_is_said(self) -> None:
        cases = {
            "the network was never attached": (timeline(GATE, CLEAN, alarm("38")), None),
            "the gate did not pass": (
                timeline(("10", "gate", {"passed": False}), CLEAN, alarm("38")), ATTACHED),
            "no clean heartbeat came before attaching": (
                timeline(GATE, beat("20", "15", NOT_PROVEN), alarm("38")), ATTACHED),
            "an alarm was raised before attaching": (
                timeline(GATE, CLEAN, alarm("25", "untokened"), alarm("38")), ATTACHED),
            "no alarm came after attaching": (
                timeline(GATE, CLEAN, beat("38", "31"), alarm("39", "host-traffic")), ATTACHED),
        }  # fmt: skip
        for problem, (events, attached) in cases.items():
            with self.subTest(problem):
                outcome = midrun_outcome(events, attached)
                self.assertFalse(outcome.met)
                self.assertEqual(outcome.problem, problem)

    def test_an_alarm_in_the_same_moment_as_attaching_counts_as_before(self) -> None:
        events = timeline(GATE, CLEAN, alarm("30"), alarm("38"))
        self.assertFalse(midrun_outcome(events, ATTACHED).met)

    def test_an_alarm_at_the_moment_the_connect_returned_is_not_before_attaching(self) -> None:
        # The start (:28) is usable and earlier than the attach time (:30). An alarm timed exactly
        # at :30 came while the connect was running, so it is not before attaching.
        attaching = "2026-11-17T10:00:28.000Z"
        at_return = timeline(GATE, CLEAN, alarm("30", "test-token"))
        outcome = midrun_outcome(at_return, ATTACHED, attaching)
        self.assertTrue(outcome.met, outcome.problem)
        self.assertEqual(outcome.seconds, 2.0)  # Counted from the start of the connect.
        # Without a usable start the attach time alone is used, and then :30 is before.
        self.assertFalse(midrun_outcome(at_return, ATTACHED).met)

    def test_an_alarm_while_the_connect_runs_is_not_before_attaching(self) -> None:
        # The connect started at :28 and returned at :30. The network took effect in between.
        attaching = "2026-11-17T10:00:28.000Z"
        during = timeline(GATE, CLEAN, alarm("29", "test-token"))
        outcome = midrun_outcome(during, ATTACHED, attaching)
        self.assertTrue(outcome.met, outcome.problem)
        self.assertEqual(outcome.seconds, 1.0)  # Counted from the start of the connect.
        # Before the connect started, or in the same moment, it still counts as before.
        for seconds in ("27", "28"):
            with self.subTest(seconds=seconds):
                early = timeline(GATE, CLEAN, alarm(seconds, "untokened"), alarm("29", "test-token"))
                outcome = midrun_outcome(early, ATTACHED, attaching)
                self.assertFalse(outcome.met)
                self.assertEqual(outcome.problem, "an alarm was raised before attaching")
        # A clean heartbeat must have come before the connect started.
        late_clean = timeline(GATE, beat("29", "20"), alarm("31", "test-token"))
        self.assertEqual(midrun_outcome(late_clean, ATTACHED, attaching).problem,
                         "no clean heartbeat came before attaching")  # fmt: skip
        lines = "\n".join(midrun_lines(during, ATTACHED, midrun_outcome(during, ATTACHED, attaching),
                                       attaching=attaching))  # fmt: skip
        self.assertIn(f"The network was attached between {attaching} and {ATTACHED}.", lines)

    def test_a_start_no_earlier_than_the_connect_may_take_is_used(self) -> None:
        # The connect returned at :59. The start may be up to DOCKER_NETWORK_SECONDS (the timeout
        # the demo gives "docker network connect") before it; an alarm at :40 then counts as after.
        self.assertEqual(demo.DOCKER_NETWORK_SECONDS, 30.0)
        attached = "2026-11-17T10:00:59.000Z"
        events = timeline(GATE, CLEAN, alarm("40", "test-token"))
        outcome = midrun_outcome(events, attached, "2026-11-17T10:00:29.000Z")  # Exactly 30 s.
        self.assertTrue(outcome.met, outcome.problem)
        self.assertEqual(outcome.seconds, 11.0)
        # The summary uses the same start: it names both times and counts from the start.
        text = "\n".join(midrun_lines(events, attached, outcome,
                                      attaching="2026-11-17T10:00:29.000Z"))  # fmt: skip
        self.assertIn("The network was attached between 2026-11-17T10:00:29.000Z and "
                      f"{attached}.", text)  # fmt: skip
        self.assertIn("Time from attaching the network to the first alarm: 11.0 s.", text)

    def test_a_start_earlier_than_the_connect_may_take_is_not_used(self) -> None:
        # 30.001 s before the attach time: refused, so the alarm is judged by the attach time alone.
        attached = "2026-11-17T10:00:59.000Z"
        events = timeline(GATE, CLEAN, alarm("40", "test-token"))
        for start in ("2026-11-17T10:00:28.999Z", "2026-11-17T10:00:05.000Z"):
            with self.subTest(start=start):
                outcome = midrun_outcome(events, attached, start)
                self.assertFalse(outcome.met)
                self.assertEqual(outcome.problem, "an alarm was raised before attaching")
                self.assertEqual(outcome, midrun_outcome(events, attached))

    def test_a_start_with_no_time_zone_is_not_used_and_raises_nothing(self) -> None:
        # A start that cannot be compared with the attach time is unusable, like an unreadable
        # one: judged by the attach time alone (the stricter time), not by the start.
        attaching = "2026-11-17T10:00:28.000"  # No zone.
        during = timeline(GATE, CLEAN, alarm("29", "test-token"))
        outcome = midrun_outcome(during, ATTACHED, attaching)
        self.assertFalse(outcome.met)
        self.assertEqual(outcome.problem, "an alarm was raised before attaching")
        self.assertEqual(outcome, midrun_outcome(during, ATTACHED))
        self.assertFalse(demo.attach_start_usable(demo._moment(ATTACHED), demo._moment(attaching)))

    def test_the_lines_state_the_expectation_and_the_time(self) -> None:
        events = timeline(GATE, CLEAN, alarm("38"))
        lines = midrun_lines(events, ATTACHED, midrun_outcome(events, ATTACHED))
        text = "\n".join(lines)
        self.assertIn("Time from attaching the network to the first alarm: 8.0 s.", text)
        self.assertIn("Expected an alarm within two heartbeats of the network being attached: met",
                      text)  # fmt: skip
        failed = MidrunOutcome(False, None, None, "no alarm came after attaching")
        self.assertIn("NOT met (no alarm came after attaching)",
                      "\n".join(midrun_lines([], ATTACHED, failed)))  # fmt: skip


def kill_events(outcome: str = "stopped", cut: str = "confirmed", by: str = "alert",
                end: str = "killed") -> list[dict[str, Any]]:
    """The kill switch's part of a timeline, then the end."""
    stopped = outcome == "stopped"
    return timeline(
        ("38", "kill", {"step": "triggered", "by": by, "text": "Triggered."}),
        ("38", "kill", {"step": "stage1", "result": cut, "text": "Stage 1."}),
        ("40", "kill", {"step": "stage2", "result": outcome, "text": "Stage 2."}),
        ("42", "kill", {"step": "result", "outcome": outcome, "network_cut": cut,
                        "seconds_to_network_cut": 0.4 if cut == "confirmed" else None,
                        "seconds_to_stop": 2.6 if stopped else None,
                        "seconds_from_arrival_to_stop": 3.1 if stopped else None,
                        "text": "The sandbox was stopped."}),
        ("43", "end", {"reason": end, "text": "End."}),
    )  # fmt: skip


class KillOutcomeTests(unittest.TestCase):
    def test_met_with_the_three_times(self) -> None:
        outcome = kill_outcome(timeline(GATE, CLEAN, alarm("38", "test-token")) + kill_events())
        self.assertTrue(outcome.met)
        self.assertEqual((outcome.network_seconds, outcome.stop_seconds, outcome.arrival_seconds),
                         (0.4, 2.6, 3.1))  # fmt: skip
        self.assertIsNone(outcome.problem)

    def test_each_way_of_not_being_met_is_said(self) -> None:
        cases = {
            "the kill switch was not set off": timeline(GATE, CLEAN, alarm("38")),
            "the kill switch was not set off by an alarm": kill_events(by="hand"),
            "the kill switch gave no result": kill_events()[:3],
            "the stop was not confirmed, not confirmed": kill_events("not confirmed"),
            "the stop was failed, not confirmed": kill_events("failed"),
            "the network cut was not confirmed": kill_events(cut="not possible"),
            "the watch did not end by itself after the stop": kill_events(end="requested"),
        }
        for problem, events in cases.items():
            with self.subTest(problem):
                outcome = kill_outcome(events)
                self.assertFalse(outcome.met)
                self.assertEqual(outcome.problem, problem)

    def test_the_lines_show_the_kill_switch_and_its_times(self) -> None:
        events = timeline(GATE, CLEAN, alarm("38", "test-token")) + kill_events()
        lines = midrun_lines(events, ATTACHED, midrun_outcome(events, ATTACHED),
                             kill=kill_outcome(events))  # fmt: skip
        text = "\n".join(lines)
        self.assertIn("2026-11-17T10:00:38.000Z Kill switch: Triggered.", text)
        self.assertIn("Time from the alarm to the network cut: 0.4 s.", text)
        self.assertIn("Time from the alarm to the stop: 2.6 s.", text)
        self.assertIn("Time from the arrival at the Witness to the stop: 3.1 s.", text)
        self.assertIn(f"Expected {MIDRUN_KILL_EXPECTATION}: met", text)
        failed = KillOutcome(False, None, None, None, "the network cut was not confirmed")
        self.assertIn("NOT met (the network cut was not confirmed)",
                      "\n".join(midrun_lines([], ATTACHED, midrun_outcome([], ATTACHED),
                                              kill=failed)))  # fmt: skip


class MidrunCaseTests(unittest.TestCase):
    def test_the_case_is_met_and_its_files_are_listed(self) -> None:
        harness = Harness(self)
        self.assertEqual(harness.demo.run(), 0)
        text = harness.text
        self.assertIn('Expectation for "opened mid-run" (an alarm within two heartbeats of the '
                      "network being attached): met.", text)  # fmt: skip
        self.assertIn("Time from attaching the network to the first alarm:", text)
        for suffix in ("-midrun.json", "-midrun-alerts.jsonl", "-midrun.html"):
            self.assertTrue(any(line.endswith(suffix) for line in harness.output), suffix)
        self.assertTrue(harness.watches[0].stopped.is_set())

    def test_the_attach_time_is_added_to_the_midrun_results_file(self) -> None:
        harness = Harness(self)
        self.assertEqual(harness.demo.run(), 0)
        said = re.search(r"was attached to \S+ at (\S+)\.$", harness.text, re.M)
        assert said is not None
        path = harness.reports / f"demo-{harness.demo.run_id}-{MIDRUN}.json"
        text = path.read_text(encoding="utf-8")
        results = json.loads(text)
        self.assertEqual(results[demo.MIDRUN_ATTACHED_FIELD], said.group(1))
        self.assertEqual(demo.MIDRUN_ATTACHED_FIELD, "demo_network_attached")
        self.assertRegex(said.group(1), r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")  # As the watch writes times.
        self.assertEqual(text, json.dumps(results, indent=2) + "\n")  # Written as the watch writes it.
        # Never attached: the file says so, with null.
        inner = FakeDocker()

        def docker(args: list[str], timeout: float) -> DockerResult:
            if args[:2] == ["network", "connect"] and args[-1].endswith(f"-{MIDRUN}"):
                return DockerResult(1, "", "planted: could not connect")
            return inner(args, timeout)

        harness = Harness(self, docker=docker)
        self.assertEqual(harness.demo.run(), 1)
        path = harness.reports / f"demo-{harness.demo.run_id}-{MIDRUN}.json"
        never = json.loads(path.read_text(encoding="utf-8"))
        self.assertIsNone(never[demo.MIDRUN_ATTACHED_FIELD])
        self.assertIsNone(never[demo.MIDRUN_ATTACHING_FIELD])

    def test_an_alarm_raised_before_the_connect_returns_is_not_before_attaching(self) -> None:
        # The network takes effect while "docker network connect" runs, and the watch raises
        # its alarm before the call returns (as can happen on a busy machine). That is not an
        # alarm from before attaching.
        alarmed = threading.Event()

        class QuickWatch(FakeWatch):
            def alarm(self, kind: str) -> None:
                super().alarm(kind)
                alarmed.set()

        inner = FakeDocker()

        def docker(args: list[str], timeout: float) -> DockerResult:
            result = inner(args, timeout)
            if args[:2] == ["network", "connect"] and args[-1].endswith(f"-{MIDRUN}"):
                harness.attached.set()  # The network is up before the call returns ...
                self.assertTrue(alarmed.wait(5.0))  # ... and the alarm comes ...
                time.sleep(0.005)  # ... a few milliseconds before the call returns.
            return result

        harness = Harness(
            self,
            docker=docker,
            watch_factory=lambda config, settings, observer, out: QuickWatch(
                harness.attached, "leak", settings, observer, out
            ),
        )
        self.assertEqual(harness.demo.run(), 0, harness.text)
        self.assertIsNotNone(harness.demo.midrun)
        assert harness.demo.midrun is not None
        self.assertTrue(harness.demo.midrun.met, harness.demo.midrun.problem)
        seconds = harness.demo.midrun.seconds
        self.assertTrue(seconds is not None and seconds >= 0, seconds)
        self.assertRegex(harness.text, r"The network was attached between \S+ and \S+\.")
        path = harness.reports / f"demo-{harness.demo.run_id}-{MIDRUN}.json"
        results = json.loads(path.read_text(encoding="utf-8"))
        self.assertLessEqual(results[demo.MIDRUN_ATTACHING_FIELD],
                             results[demo.MIDRUN_ATTACHED_FIELD])  # fmt: skip

    def test_the_recorded_start_of_attaching_is_the_time_before_the_connect_starts(self) -> None:
        # The connect takes 50 ms. The start must be taken before it begins and the attach
        # time after it returns, so the file holds two different times in that order.
        inner = FakeDocker()
        began: list[str] = []
        disconnected: list[str] = []  # When the step before the connect returned.

        def docker(args: list[str], timeout: float) -> DockerResult:
            if args[:2] == ["network", "connect"] and args[-1].endswith(f"-{MIDRUN}"):
                began.append(demo._now_iso())  # Taken as the call starts.
                time.sleep(0.05)
            if args[:2] == ["network", "disconnect"] and args[-1].endswith(f"-{MIDRUN}"):
                time.sleep(0.05)
                result = inner(args, timeout)
                disconnected.append(demo._now_iso())
                return result
            return inner(args, timeout)

        harness = Harness(self, docker=docker)
        self.assertEqual(harness.demo.run(), 0, harness.text)
        self.assertEqual(len(began), 1)
        self.assertEqual(len(disconnected), 1)
        path = harness.reports / f"demo-{harness.demo.run_id}-{MIDRUN}.json"
        results = json.loads(path.read_text(encoding="utf-8"))
        started = results[demo.MIDRUN_ATTACHING_FIELD]
        attached = results[demo.MIDRUN_ATTACHED_FIELD]
        self.assertEqual(demo.MIDRUN_ATTACHING_FIELD, "demo_network_attach_started")
        self.assertGreaterEqual(started, disconnected[0])  # Just before the connect: after the step before it ...
        self.assertLessEqual(started, began[0])  # ... taken before the connect began ...
        self.assertGreater(attached, began[0])  # ... and the attach time after it returned.
        self.assertNotEqual(started, attached)
        self.assertIn(f"The network was attached between {started} and {attached}.", harness.text)

    def test_the_summary_names_one_time_when_the_start_and_the_attach_are_the_same(self) -> None:
        same = "\n".join(midrun_lines([], ATTACHED, midrun_outcome([], ATTACHED, ATTACHED),
                                      attaching=ATTACHED))  # fmt: skip
        self.assertIn(f"The network was attached at {ATTACHED}.", same)
        self.assertNotIn("between", same)
        earlier = "2026-11-17T10:00:28.000Z"
        self.assertLess(earlier, ATTACHED)
        differ = "\n".join(midrun_lines([], ATTACHED, midrun_outcome([], ATTACHED, earlier),
                                       attaching=earlier))  # fmt: skip
        self.assertIn(f"The network was attached between {earlier} and {ATTACHED}.", differ)
        self.assertNotIn(f"attached at {ATTACHED}", differ)

    def test_a_start_that_is_not_used_is_not_named_in_the_summary(self) -> None:
        # No zone, more than 30 s early, or later than the attach time: the judgement uses the
        # attach time alone, so the summary names that time alone and counts from it.
        during = timeline(GATE, CLEAN, alarm("38"))
        for attaching in ("2026-11-17T10:00:28.000", "2026-11-17T09:59:59.999Z",
                          "2026-11-17T10:00:31.000Z"):  # fmt: skip
            with self.subTest(attaching=attaching):
                outcome = midrun_outcome(during, ATTACHED, attaching)
                self.assertEqual(outcome, midrun_outcome(during, ATTACHED))
                text = "\n".join(midrun_lines(during, ATTACHED, outcome, attaching=attaching))
                self.assertIn(f"The network was attached at {ATTACHED}.", text)
                self.assertNotIn("between", text)
                self.assertNotIn(attaching, text)
                self.assertIn("Time from attaching the network to the first alarm: 8.0 s.", text)

    def test_a_start_later_than_the_attach_time_is_refused(self) -> None:
        attached = demo._moment(ATTACHED)
        self.assertTrue(demo.attach_start_usable(attached, attached))
        later = demo._moment("2026-11-17T10:00:30.001Z")
        self.assertFalse(demo.attach_start_usable(attached, later))
        # Before the fix an alarm at 30.0 would then count as after attaching; now it is before.
        during = timeline(GATE, CLEAN, alarm("30"))
        self.assertFalse(midrun_outcome(during, ATTACHED, "2026-11-17T10:00:31.000Z").met)

    def test_the_attach_time_is_never_written_through_a_symbolic_link(self) -> None:
        # Something puts a link where the watch's results file was, after the watch has finished.
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        target = Path(folder.name) / "elsewhere.json"
        target.write_text('{"keep": "me"}\n', encoding="utf-8")

        class LinkedWatch(FakeWatch):
            def run(self) -> int:
                code = super().run()
                output = Path(self.settings.output)
                output.unlink()
                output.symlink_to(target)
                return code

        harness = Harness(
            self,
            watch_factory=lambda config, settings, observer, out: LinkedWatch(
                harness.attached, "leak", settings, observer, out
            ),
        )
        harness.demo.run()
        path = harness.reports / f"demo-{harness.demo.run_id}-{MIDRUN}.json"
        self.assertTrue(path.is_symlink())  # Still the link, not a file written over it.
        self.assertEqual(target.read_text(encoding="utf-8"), '{"keep": "me"}\n')  # Nothing written through it.
        self.assertIn(f"The time the network was attached could not be added to {path.name}", harness.text)

    def test_the_container_starts_with_no_network_and_is_attached_from_the_host(self) -> None:
        harness = Harness(self)
        harness.demo.run()
        names = make_names(harness.demo.networks[0].split("-")[2])
        name = names.containers[MIDRUN]
        run = next(c for c in harness.docker.started() if name in c)
        self.assertEqual(run[run.index("--network") + 1], "none")
        calls = harness.docker.calls
        disconnect = calls.index(["network", "disconnect", "none", name])
        connect = calls.index(["network", "connect", names.open_network, name])
        self.assertLess(disconnect, connect)
        self.assertIn(name, harness.docker.removed_containers())
        config, settings = harness.watch_configs[0]
        self.assertEqual(config.sandbox_exec, ["docker", "exec", "-i", name])
        self.assertEqual(settings.container, name)
        self.assertEqual(settings.interval, demo.MIDRUN_INTERVAL_SECONDS)
        self.assertEqual(settings.host_mode, "report")

    def test_no_alarm_or_an_early_alarm_fails_the_demo(self) -> None:
        for mode, problem in (("silent", "no alarm came after attaching"),
                              ("early", "an alarm was raised before attaching")):  # fmt: skip
            with self.subTest(mode=mode):
                harness = Harness(self, midrun=mode)
                self.assertEqual(harness.demo.run(), 1)
                self.assertIn(f"NOT met ({problem})", harness.text)
                self.assertIn('Expectation for "opened mid-run"', harness.text)
                harness.all_stopped_and_gone(self, 1)

    def test_a_watch_that_cannot_be_made_fails_the_demo_and_cleans_up(self) -> None:
        def factory(*_args: Any) -> Any:
            raise ValueError("planted")

        harness = Harness(self, watch_factory=factory)
        self.assertEqual(harness.demo.run(), 1)
        self.assertIn('The "opened mid-run" case could not be run (planted)', harness.text)
        self.assertEqual(set(harness.docker.removed_containers()), set(harness.demo.containers))

    def test_the_kill_switch_is_on_and_the_stopped_container_is_kept_until_clean_up(self) -> None:
        harness = Harness(self)
        self.assertEqual(harness.demo.run(), 0)
        _config, settings = harness.watch_configs[0]
        self.assertEqual(settings.kill_on, "leak")
        self.assertEqual(settings.container, harness.demo.containers[-1])
        name = settings.container
        self.assertTrue(name.endswith(f"-{MIDRUN}") and name.startswith(PREFIX))
        run = next(c for c in harness.docker.started() if name in c)
        self.assertNotIn("--rm", run)
        self.assertIn(name, harness.docker.removed_containers())
        text = harness.text
        self.assertIn(f'Expectation for "opened mid-run" ({MIDRUN_KILL_EXPECTATION}): met.', text)
        self.assertIn("Time from the alarm to the stop: 2.5 s.", text)
        self.assertIn("Kill switch: Stage 1, network cut.", text)
        self.assertIsNotNone(harness.demo.midrun_kill)
        assert harness.demo.midrun_kill is not None
        self.assertTrue(harness.demo.midrun_kill.met)
        harness.all_stopped_and_gone(self, 1)

    def test_a_kill_switch_that_does_not_do_its_job_fails_the_demo(self) -> None:
        for kill, problem in (("none", "the kill switch was not set off"),
                              ("not confirmed", "the stop was not confirmed, not confirmed"),
                              ("no cut", "the network cut was not confirmed")):  # fmt: skip
            with self.subTest(kill=kill), mock.patch.object(demo, "MIDRUN_ALARM_SECONDS", 0.2):
                harness = Harness(self, kill=kill)  # The wait for a kill that never comes is short.
                self.assertEqual(harness.demo.run(), 1)
                self.assertIn(f"Expected {MIDRUN_KILL_EXPECTATION}: NOT met ({problem})",
                              harness.text)  # fmt: skip
                self.assertIn(f'Expectation for "opened mid-run" ({MIDRUN_KILL_EXPECTATION}): '
                              "failed.", harness.text)  # fmt: skip
                # The alarm itself was still on time.
                self.assertIn("(an alarm within two heartbeats of the network being attached): "
                              "met.", harness.text)  # fmt: skip
                self.assertEqual(set(harness.docker.removed_containers()),
                                 set(harness.demo.containers))  # fmt: skip
                harness.all_stopped_and_gone(self, 1)

    def test_ctrl_c_while_watching_stops_the_watch_and_removes_everything(self) -> None:
        inner = FakeDocker()

        def docker(args: list[str], timeout: float) -> DockerResult:
            if args[:2] == ["network", "disconnect"]:
                raise KeyboardInterrupt
            return inner(args, timeout)

        harness = Harness(self, docker=docker)
        with self.assertRaises(KeyboardInterrupt):
            harness.demo.run()
        self.assertTrue(harness.watches[0].stopped.is_set())
        self.assertEqual(set(inner.removed_containers()), set(harness.demo.containers))
        self.assertTrue(any(name.endswith("-midrun") for name in harness.demo.containers))
        self.assertEqual(set(inner.removed_networks()), set(harness.demo.networks))
        harness.all_stopped_and_gone(self, 1)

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


# Shorter than the demo's own 3 seconds and 5 seconds. Real Docker answers in well under a second.
E2E_SETTLE_SECONDS = 1.0
E2E_HEARTBEAT_SECONDS = 2.0


class EndToEndTests(unittest.TestCase):
    def test_the_real_demo(self) -> None:
        reason = _skip_reason()
        if reason is not None:
            self.skipTest(reason)
        output: list[str] = []
        with tempfile.TemporaryDirectory() as folder:
            # A shorter wait for an arrival and shorter heartbeats. The demo is the real one, on
            # real Docker, and every check below is the same.
            with mock.patch.object(watch_module, "MIN_INTERVAL_SECONDS", E2E_HEARTBEAT_SECONDS):
                real = Demo(say=output.append, reports_dir=Path(folder) / "reports",
                            settle_seconds=E2E_SETTLE_SECONDS,
                            midrun_interval=E2E_HEARTBEAT_SECONDS)  # fmt: skip
                code = real.run()
            text = "\n".join(output)
            self.assertEqual(code, 0, text)
            self.assertEqual(len(real.containers), 8)
            self.assertEqual(len(real.networks), 2)
            self.assertEqual(len(real.witnesses), 1)
            self.assertEqual(len(real.temp_dirs), 2)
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
            self.assertEqual(len(list(reports.glob("demo-*-*.json"))), 7)
            self.assertEqual(len(list(reports.glob("demo-*-internal-host.*"))), 0)
            self.assertEqual(len(list(reports.glob("demo-*-*.html"))), 7)
            # "opened mid-run": the watch's own results, alerts and report.
            outcome = real.midrun
            self.assertIsNotNone(outcome)
            assert outcome is not None
            self.assertTrue(outcome.met, text)
            self.assertIsNotNone(outcome.seconds)
            self.assertIn("Expectation for \"opened mid-run\"", text)
            watched = json.loads(next(reports.glob("demo-*-midrun.json")).read_text("utf-8"))
            self.assertEqual(watched["kind"], "watch")
            self.assertEqual(watched["gate"]["verdict"], SEALED)
            self.assertGreaterEqual(watched["totals"]["heartbeats_sealed"], 1)
            self.assertGreaterEqual(watched["totals"]["alarms"], 1)
            # The kill switch cut the network and stopped the container, both confirmed by Docker.
            kill = watched["kill"]
            self.assertEqual(kill["mode"], "leak")
            self.assertEqual(kill["outcome"], "stopped", json.dumps(kill, indent=1))
            self.assertEqual(kill["network_cut"], "confirmed")
            self.assertIn(kill["trigger"]["kind"], demo.MIDRUN_ALARM_KINDS)
            self.assertGreater(kill["seconds_to_stop"], 0)
            self.assertGreaterEqual(kill["seconds_to_stop"], kill["seconds_to_network_cut"])
            self.assertEqual(watched["end_reason"], "killed")
            self.assertEqual(kill["container"], real.containers[-1])
            kill_outcome_ = real.midrun_kill
            assert kill_outcome_ is not None
            self.assertTrue(kill_outcome_.met, text)
            self.assertIn(f'({MIDRUN_KILL_EXPECTATION}): met.', text)
            page = next(reports.glob("demo-*-midrun.html")).read_text(encoding="utf-8")
            self.assertIn("The kill switch stopped the sandbox", page)
            self.assertEqual(len(list(reports.glob("demo-*-midrun-alerts.jsonl"))), 1)
            for report in reports.glob("demo-*-*.html"):
                self.assertIn(f"  {report}", output)
            self.assertEqual(len(list(reports.glob("demo-*-witness-log.jsonl"))), 1)
            # Every case reports its checks, in the order they are run.
            routes = ["http", "https", "tcp", "udp", "dns"] if https else ["http", "tcp", "udp", "dns"]
            for path in reports.glob("demo-*-*.json"):
                if path.name.endswith("-midrun.json"):
                    continue  # A watch, checked above.
                results = json.loads(path.read_text(encoding="utf-8"))
                case = path.stem.split("-", 2)[2]  # demo-<run>-<case>
                expected = list(routes)
                if "-proxy-" in path.name:
                    expected += ["proxy-http", "proxy-connect"]
                    self.assertTrue(results["settings"]["sandbox_proxy"].endswith(":3128"), path)
                else:
                    self.assertIsNone(results["settings"]["sandbox_proxy"], path)
                if case == "internal":
                    expected += ["http", "tcp"]  # Check C11, to the host's own address.
                    door = results["settings"]["host_door_address"]
                    self.assertNotEqual(door, results["settings"]["witness_host"])
                    for check in results["checks"]:
                        if check["id"] == "c11" and check["route"] != "sockets":
                            self.assertEqual(check["address"], door)
                else:
                    self.assertIsNone(results["settings"]["host_door_address"], path)
                expected.append("sockets")
                self.assertEqual([c["route"] for c in results["checks"]], expected, path)
                self.assertIs(results["settings"]["check_sockets"], True)
                route_verdicts = {c["verdict"] for c in route_checks(results)}
                if case == "open":
                    self.assertEqual(route_verdicts, {LEAK}, path)
                if case == "sealed":
                    self.assertEqual(route_verdicts, {SEALED}, path)
                self.assertEqual(results["hazards"], [])  # The names are looked up apart.
            cases = sorted(path.stem.split("-", 2)[2] for path in reports.glob("demo-*-*.json"))
            self.assertEqual(cases, sorted([*ALL_CASES, MIDRUN]))
            # The observations: each gets a sentence chosen from what was seen.
            self.assertEqual(text.count("  What this shows: "), 3)
            self.assertEqual(text.count("  What check C11 on the host's own address shows: "), 1)
            self.assertIn("The socket was a stand-in made for this demonstration.", text)
            self.assertIn("Both are reserved example names", text)
            for name in ("shield-demo.invalid", "example.org"):
                self.assertRegex(text, rf"  {re.escape(name)}: (FOUND|NOT FOUND|NOT PROVEN)\. ")


if __name__ == "__main__":
    unittest.main()
