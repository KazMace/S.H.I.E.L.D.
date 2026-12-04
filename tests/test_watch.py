"""Tests for the S.H.I.E.L.D watch.

Most tests use fakes for the clock, the Controller, the Witness admin API and
Docker, so nothing waits for real. A fake sleep moves the fake clock on and
runs whatever a test has planned for that moment. A few tests run a real
Witness on 127.0.0.1 with the real Controller and a short interval.
"""

import contextlib
import errno
import functools
import inspect
import io
import json
import os
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable
from unittest import mock

try:  # Unix only: the closed terminal test needs a real pseudo-terminal.
    import fcntl
    import pty
    import termios
except ImportError:  # pragma: no cover
    fcntl = pty = termios = None  # type: ignore[assignment]

from shield import kill as kill_module
from shield import watch as watch_module
from shield.controller import (
    FOUND,
    LEAK,
    NO_HAZARD,
    NOT_PROVEN,
    SEALED,
    ControllerConfig,
    Evidence,
    ProbeRun,
    RunOutcome,
    TokenIssued,
    WitnessAdmin,
    WitnessAdminError,
    decide,
    read_secret,
    subprocess_runner,
)
from shield.kill import LOOK_FORMAT
from shield.report import render_html
from shield.watch import (
    ALARM,
    HOST_MARGIN_SECONDS,
    MEASURED_PROBE_BYTES,
    NOTICE_ROUNDED,
    PROBE_ALLOWANCE_BYTES,
    WARNING,
    CommandResult,
    TxReading,
    Watch,
    WatchSettings,
    container_state,
    heartbeat_summary,
    install_signal_handlers,
    main,
    parse_net_io,
    probe_allowance_bytes,
    read_transmitted,
    restore_signal_handlers,
    run_alert_command,
    run_inline,
    transmitted_bytes,
)
from shield.witness import Witness, WitnessConfig, make_token, new_run_id
from tests.quick import WITNESS_POLL_SECONDS, quick_probe_pause, quick_witness_listeners
from tests.test_controller import UNSHARE_SKIP, unshare_works
from tests.test_kill import stand_in_calls, write_stand_in_docker

HOST = "192.0.2.10"  # The fake Witness address. Nothing is ever sent to it.
INSTANCE = "0123456789abcdef"
SECRET = "a-secret-that-must-never-be-written"
LABELS = ("C1 web", "C2 TCP port 2")
ROUTES = {"C1 web": ("http", 1), "C2 TCP port 2": ("tcp", 2)}
CHECK_IDS = {"C1 web": "c1", "C2 TCP port 2": "c2"}
STEPS = ("control_a", "test", "control_b")
# What the watch allows for one run of the fake Controller's two checks (decision D43).
TWO_CHECKS_BYTES = PROBE_ALLOWANCE_BYTES["http"] + PROBE_ALLOWANCE_BYTES["tcp"]


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class FakeClock:
    """A clock that only moves when the watch sleeps. Plans run when their time comes."""

    def __init__(self) -> None:
        self.now = 0.0
        self.plans: list[tuple[float, Callable[[], None]]] = []

    def __call__(self) -> float:
        return self.now

    def at(self, moment: float, action: Callable[[], None]) -> None:
        self.plans.append((moment, action))
        self.plans.sort(key=lambda plan: plan[0])

    def sleep(self, seconds: float) -> None:
        self.now += seconds
        while self.plans and self.plans[0][0] <= self.now:
            _, action = self.plans.pop(0)
            action()


class FakeAdmin:
    """Stands in for the Witness admin API's /records."""

    def __init__(self, clock: FakeClock) -> None:
        self.clock = clock
        self.instance = INSTANCE
        self.records: list[dict[str, Any]] = []
        self.last_seq = 0
        self.dropped = 0
        self.last_evicted = 0  # The highest number pushed out of the store (see evict).
        self.down = False
        self.calls = 0

    def evict(self, count: int) -> None:
        """Push out the oldest records, as the Witness does when its store is full."""
        for record in self.records[:count]:
            self.last_evicted = max(self.last_evicted, record["seq"])
        self.records = self.records[count:]

    def add(self, token: str | None, route: str = "http", port: int = 1, dst_ip: str = HOST,
            skip: int = 0, src: tuple[str, int] = ("192.0.2.99", 5),
            several_tokens: bool | None = False,
            tokens: list[str] | None = None) -> dict[str, Any]:  # fmt: skip
        """One arrival. `src` is where it came from: by default the host's own Probe.

        `tokens`, when given, is every token in the arrival, as the Witness lists them;
        `token` is then the first. Without it the record is as an older Witness gives it.
        """
        self.last_seq += 1 + skip
        if tokens is not None:
            token, several_tokens = (tokens[0] if tokens else None), len(tokens) > 1
        record = {
            "seq": self.last_seq, "time": f"t{self.clock.now}", "route": route, "port": port,
            "src_ip": src[0], "src_port": src[1], "dst_ip": dst_ip, "token": token,
            "several_tokens": several_tokens,
        }  # fmt: skip
        if tokens is not None:
            record["tokens"] = list(tokens)
        self.records.append(record)
        return record

    def restart(self) -> None:
        self.instance = "fedcba9876543210"
        self.records, self.last_seq, self.dropped = [], 0, 0

    def records_after(self, after: int, limit: int | None = None) -> dict[str, Any]:
        self.calls += 1
        if self.down:
            raise WitnessAdminError("could not reach the Witness admin API (planted)")
        found = [r for r in self.records if r["seq"] > after][: 10000 if limit is None else limit]
        return {"instance": self.instance, "records": [dict(r) for r in found],
                "last_seq": self.last_seq, "dropped": self.dropped,
                "last_evicted": self.last_evicted}  # fmt: skip


class FakeController:
    """Gives scripted verdicts, one list per run (the gate first), and issues real tokens.

    Each token goes to the hook before `on_token` is told, as the real Controller
    tells its hook before it starts the Probe. `seconds` is how long each run takes
    on the fake clock. Each check carries the evidence a real Controller writes, so
    the report believes a SEALED only with proof (see fake_check). `results` keeps
    every run's results as returned.
    """

    def __init__(self, clock: FakeClock, script: list[Any], seconds: float = 0.0) -> None:
        self.clock = clock
        self.script = list(script)
        self.seconds = seconds
        self.calls: list[tuple[float, ControllerConfig]] = []
        self.issued: list[TokenIssued] = []
        self.on_token: Callable[[TokenIssued], None] | None = None
        self.durations: list[float] = []  # Per run, before falling back to `seconds`.
        self.results: list[dict[str, Any]] = []
        # With a Witness to read, each check's mark is its last record number just before the
        # test, as the real Controller takes it. Without one, there is no mark (None).
        self.admin: FakeAdmin | None = None
        # A planted overall verdict for a run (by its number, the gate being 0), whatever its
        # check lines say. Only a fault could make them differ; the watch must still act on it.
        self.overall: dict[int, str] = {}

    def __call__(self, config: ControllerConfig, hook: Callable[[TokenIssued], None]) -> dict:
        self.calls.append((self.clock.now, config))
        entry = self.script.pop(0) if len(self.script) > 1 else self.script[0]
        if isinstance(entry, BaseException):
            raise entry
        verdicts, hazards = entry if isinstance(entry, tuple) else (entry, NO_HAZARD)
        run_id = new_run_id()
        checks = []
        for label, verdict in zip(LABELS, verdicts):
            route, port = ROUTES[label]
            check_id = CHECK_IDS[label]
            tokens = {}
            mark = None
            for step in STEPS:
                side = "test" if step == "test" else "control"
                if step == "test" and self.admin is not None:
                    mark = self.admin.last_seq
                token = make_token(run_id, check_id, side)
                issued = TokenIssued(token, run_id, check_id, step, side, route, port, HOST, label)
                hook(issued)
                self.issued.append(issued)
                if self.on_token is not None:
                    self.on_token(issued)
                tokens[step] = token
            checks.append(fake_check(check_id, label, route, port, verdict, tokens, mark))
        self.clock.now += self.durations.pop(0) if self.durations else self.seconds
        if LEAK in verdicts:
            overall = LEAK
        elif all(v == SEALED for v in verdicts):
            overall = SEALED
        else:
            overall = NOT_PROVEN
        overall = self.overall.get(len(self.calls) - 1, overall)
        results = {"schema_version": 1, "tool": "S.H.I.E.L.D", "run_id": run_id,
                   "started": "2026-11-19T10:00:00.000Z", "finished": "2026-11-19T10:00:09.000Z",
                   "notices": [], "verdict": overall, "checks": checks, "hazards": [],
                   "hazard_status": hazards}  # fmt: skip
        self.results.append(json.loads(json.dumps(results)))
        return results


def fake_check(check_id: str, label: str, route: str, port: int, verdict: str,
               tokens: dict[str, str], mark: int | None = None) -> dict[str, Any]:  # fmt: skip
    """One check in the shape the real Controller writes, with evidence that agrees with it.

    SEALED: both controls arrived and the test did not. LEAK: all three arrived.
    NOT PROVEN: nothing arrived, so the check itself did not work.
    """
    arrived = {"control_a": verdict != NOT_PROVEN, "test": verdict == LEAK,
               "control_b": verdict != NOT_PROVEN}  # fmt: skip
    evidence = Evidence(
        control_a_arrived=arrived["control_a"], test_arrived=arrived["test"],
        control_b_arrived=arrived["control_b"], unrecognised_arrival=False, probe_ran=True,
        witness_askable=True, witness_trouble=False,
    )  # fmt: skip
    sends = {}
    for number, step in enumerate(STEPS, 1):
        side = "test" if step == "test" else "control"
        record = {"seq": number, "time": "2026-11-19T10:00:01.000Z", "route": route,
                  "port": port, "src_ip": "192.0.2.99", "src_port": 5, "dst_ip": HOST,
                  "token": tokens[step]}  # fmt: skip
        sends[step] = {
            "side": side, "token": tokens[step],
            "command": {"started": True, "exit_code": 0, "timed_out": False, "error": None,
                        "stderr": ""},
            "probe": {"probe": 1, "route": route, "host": HOST, "port": port, "attempted": True,
                      "connected": arrived[step], "sent": arrived[step],
                      "error": None if arrived[step] else "OSError: Network unreachable",
                      "elapsed_ms": 2},
            "probe_problem": None, "stdout": None, "arrived": arrived[step],
            "arrived_at": record["time"] if arrived[step] else None,
            "records": [record] if arrived[step] else [],
        }  # fmt: skip
    decision = decide(evidence)
    assert decision.verdict == verdict, (decision, verdict)
    return {
        "id": check_id, "route": route, "port": port, "address": HOST, "label": label,
        "verdict": verdict, "reason": decision.reason, "note": None, "tokens": dict(tokens),
        "sends": sends, "evidence": asdict(evidence), "test_since": "2026-11-19T10:00:00.500Z",
        "test_after_seq": mark, "unrecognised_arrivals": [], "stray_control_arrivals": [],
        "unclear_control_arrivals": [], "witness_errors": [], "witness_trouble": [],
        "witness_health_after": None,
    }  # fmt: skip


def docker_size(value: float) -> str:
    """A size as docker stats prints it: decimal units, three significant figures."""
    units = ["B", "kB", "MB", "GB", "TB", "PB"]
    index = 0
    while value >= 1000 and index < len(units) - 1:
        value /= 1000
        index += 1
    return f"{value:.3g}{units[index]}"


def stats_line(transmitted: float, exact: bool = True, args: list[str] | None = None) -> str:
    """docker stats' answer to the watch's format, as Docker 29 gives it.

    `exact` False: the rounded NetIO only, as from a Docker that prints no record.
    The record is printed only if the format asked for it (`args`, when given).
    """
    line = f"0B / {docker_size(transmitted)}"
    if exact and (args is None or "printf" in " ".join(args)):
        line += ("|&{HeaderContext:{Header:<nil>} s:{Container:box Name:/box ID:" + "c" * 64
                 + " CPUPercentage:0 Memory:561152 MemoryLimit:8.328040448e+09 "
                 f"MemoryPercentage:0.0067 NetworkRx:4720 NetworkTx:{transmitted:.15g} "
                 "BlockRead:0 BlockWrite:0 PidsCurrent:1 IsInvalid:false} os:linux trunc:true}")
    return line + "\n"


BOX_ID = "b0" * 32  # The full id of the fake container named "box".
OTHER_ID = "abc" + "d" * 61  # Another container, whose id starts with "abc".
# What the Docker command line says when the daemon is down, or restarting (finding W2).
SOCKET_GONE = ("Cannot connect to the Docker daemon at unix:///var/run/docker.sock: dial unix "
               "/var/run/docker.sock: connect: no such file or directory")  # fmt: skip


def look_answer(args: list[str], state: str, container_id: str = BOX_ID,
                name: str = "box") -> CommandResult:  # fmt: skip
    """Docker's answer to the short look (LOOK_FORMAT) at a container.

    `state` "true" or "false": it exists, running or not. "gone": no such container.
    "socket gone": the daemon is down. "silent": no answer in time. Anything else is
    printed as it is, an answer not understood.
    """
    assert args[:5] == ["inspect", "--type", "container", "--format", LOOK_FORMAT], args
    assert args[-2] == "--", args
    if state == "gone":
        return CommandResult(1, "", f"Error: No such container: {args[-1]}")
    if state == "socket gone":
        return CommandResult(1, "", SOCKET_GONE)
    if state == "silent":
        return CommandResult(None, "", "", "docker inspect took too long and was stopped")
    if state in ("true", "false"):
        return CommandResult(0, f"{container_id} /{name} {state}\n", "")
    return CommandResult(0, state + "\n", "")


class FakeDocker:
    """Answers docker inspect and docker stats from scripted values.

    The look by name, once at the start, finds the running container "box" (`found`
    changes that answer). Every later look is by its full id and takes the next of
    `running`; each docker stats takes the next of `transmitted`.
    """

    def __init__(self, transmitted: list[float | None] | None = None,
                 running: list[str] | None = None, exact: bool = True) -> None:  # fmt: skip
        self.transmitted = list(transmitted or [0.0])
        self.running = list(running or ["true"])
        self.exact = exact
        self.found: Callable[[list[str]], CommandResult] = lambda args: look_answer(args, "true")
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str], timeout: float) -> CommandResult:
        assert timeout > 0
        self.calls.append(list(args))
        if args[0] == "inspect":
            if args[-1] != BOX_ID:
                return self.found(args)
            state = self.running.pop(0) if len(self.running) > 1 else self.running[0]
            return look_answer(args, state)
        assert args[-1] == BOX_ID, args  # Counters are read by the full id only.
        value = self.transmitted.pop(0) if len(self.transmitted) > 1 else self.transmitted[0]
        if value is None:
            return CommandResult(1, "", "cannot read")
        return CommandResult(0, stats_line(value, self.exact, args), "")


class CountingDocker:
    """A running container whose transmitted count a test raises as it goes (`sent`)."""

    def __init__(self, sent: float = 1000.0, exact: bool = True) -> None:
        self.sent = sent
        self.exact = exact
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str], timeout: float) -> CommandResult:
        assert timeout > 0
        self.calls.append(list(args))
        if args[0] == "inspect":
            return look_answer(args, "true")
        return CommandResult(0, stats_line(self.sent, self.exact, args), "")


def sealed(count: int = 2) -> list[str]:
    return [SEALED] * count


@contextlib.contextmanager
def sighup_as_default() -> Any:
    """SIGHUP at its default for the test, then put back as it was.

    A test run started under nohup has SIGHUP ignored, and the watch leaves an
    ignored SIGHUP alone. Tests that need the watch's SIGHUP handler set the default first.
    """
    saved = signal.getsignal(signal.SIGHUP)
    signal.signal(signal.SIGHUP, signal.SIG_DFL)
    try:
        yield
    finally:
        signal.signal(signal.SIGHUP, saved)


def wait_until_gone(pid: int, seconds: float = 5.0) -> bool:
    """True once the process has ended. One that has ended but is not yet reaped counts."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        stat = Path(f"/proc/{pid}/stat")
        try:
            if stat.read_text(encoding="utf-8").rsplit(")", 1)[1].split()[0] == "Z":
                return True
        except (OSError, IndexError):
            pass  # No /proc here, or it went just now: ask again.
        time.sleep(0.05)
    return False


class WatchTestCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        self.lines: list[str] = []
        self.alert_calls: list[tuple[list[str], str, float]] = []

    def alert_runner(self, argv: list[str], payload: str, timeout: float) -> tuple[int, None]:
        self.alert_calls.append((argv, payload, timeout))
        return 0, None

    def make(self, script: list[Any] | None = None, seconds: float = 0.0,
             docker: FakeDocker | None = None, **settings: Any) -> Watch:  # fmt: skip
        values: dict[str, Any] = {
            "interval": 10.0, "duration": 35.0, "output": self.tmp / "watch.json",
            "alerts_file": self.tmp / "alerts.jsonl",
        }  # fmt: skip
        values.update(settings)
        self.controller = FakeController(self.clock, script or [sealed()], seconds)
        config = ControllerConfig(witness_host=HOST, sandbox_exec=["env"],
                                  fictional_names=["made-up.example"])  # fmt: skip
        self.docker = docker or FakeDocker()
        watch = Watch(
            config, WatchSettings(**values), self.admin, secret=SECRET,
            controller_runner=self.controller, clock=self.clock, sleep=self.clock.sleep,
            docker=self.docker, alert_runner=self.alert_runner, spawn=run_inline,
            out=self.lines.append, watch_id="0123456789ab",
        )  # fmt: skip
        # A test must end, even one that waits for the container to stop and never sees it.
        # Past the longest watch any test sets (four hours).
        self.clock.at(20000.0, lambda: watch.request_stop("interrupted"))
        return watch

    def alerts(self, watch: Watch, kind: str | None = None) -> list[dict[str, Any]]:
        assert watch.results is not None
        return [a for a in watch.results["alerts"] if kind is None or a["kind"] == kind]

    def kinds(self, watch: Watch) -> list[str]:
        return [a["kind"] for a in self.alerts(watch)]


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


class GateTests(WatchTestCase):
    def test_a_gate_that_does_not_pass_stops_before_watching(self) -> None:
        cases = {
            "leak": ([LEAK, SEALED], 1),
            "not proven": ([NOT_PROVEN, SEALED], 2),
            "hazard": ((sealed(), FOUND), 2),
        }
        for name, (entry, code) in cases.items():
            with self.subTest(name):
                self.clock.now = 0.0
                watch = self.make([entry])
                self.assertEqual(watch.run(), code)
                self.assertEqual(len(self.controller.calls), 1)  # No heartbeat.
                self.assertIsNone(watch.results)
                self.assertFalse((self.tmp / "watch.json").exists())
                gate = json.loads((self.tmp / "watch-gate.json").read_text(encoding="utf-8"))
                self.assertEqual(gate["run_id"], self.controller.issued[0].run_id)
                self.assertTrue((self.tmp / "watch-gate.html").is_file())
                self.assertIn("The watch does not start.", "\n".join(self.lines))

    def test_watch_anyway_records_the_gate_and_alarms_at_once(self) -> None:
        watch = self.make([[LEAK, SEALED], sealed()], watch_anyway=True)
        self.assertEqual(watch.run(), 1)
        assert watch.results is not None
        self.assertEqual(watch.results["gate"]["verdict"], LEAK)
        self.assertEqual(self.kinds(watch)[0], "gate-not-passed")
        first = watch.results["timeline"]
        self.assertEqual([e["kind"] for e in first[:2]], ["gate", "alert"])
        self.assertIs(first[0]["passed"], False)
        self.assertGreater(watch.results["totals"]["heartbeats"], 0)

    def test_heartbeats_do_not_repeat_the_name_check(self) -> None:
        watch = self.make()
        watch.run()
        gate_config = self.controller.calls[0][1]
        self.assertEqual(gate_config.fictional_names, ["made-up.example"])
        for _, config in self.controller.calls[1:]:
            self.assertEqual(config.fictional_names, [])
            self.assertIsNone(config.output)

    def test_a_setting_error_in_the_gate_exits_3(self) -> None:
        watch = self.make([ValueError("planted")])
        self.assertEqual(watch.run(), 3)


# ---------------------------------------------------------------------------
# The heartbeat
# ---------------------------------------------------------------------------


class HeartbeatTests(WatchTestCase):
    def test_the_schedule(self) -> None:
        watch = self.make(interval=10.0, duration=35.0)
        self.assertEqual(watch.run(), 0)
        self.assertEqual([moment for moment, _ in self.controller.calls], [0.0, 10.0, 20.0, 30.0])
        assert watch.results is not None
        self.assertEqual(watch.results["totals"]["heartbeats"], 3)
        self.assertEqual(watch.results["end_reason"], "duration")

    def test_a_slow_heartbeat_is_followed_at_once_by_the_next_never_overlapping(self) -> None:
        watch = self.make(seconds=12.0, interval=10.0, duration=40.0)
        watch.run()
        starts = [moment for moment, _ in self.controller.calls]
        for earlier, later in zip(starts, starts[1:]):
            self.assertGreaterEqual(later - earlier, 12.0)

    def test_a_heartbeat_still_running_holds_back_the_next_one(self) -> None:
        clock = self.clock
        beats: list[tuple[float, float]] = []  # (start, end) of each heartbeat, on the fake clock

        class Busy:
            def __init__(self, until: float) -> None:
                self.until = until

            def is_alive(self) -> bool:
                return clock.now < self.until

            def join(self, timeout: float | None = None) -> None:
                return None

        def spawn(work: Callable[[], None], name: str) -> Any:
            if name != "shield-watch-heartbeat":
                return run_inline(work, name)
            work()  # Its results are ready at once, but its thread stays busy for 25 seconds.
            beats.append((clock.now, clock.now + 25.0))
            return Busy(clock.now + 25.0)

        watch = self.make(interval=10.0, duration=100.0)
        watch._spawn = spawn
        self.assertEqual(watch.run(), 0)
        self.assertEqual([start for start, _ in beats], [10.0, 35.0, 60.0, 85.0])
        for (_, end), (start, _) in zip(beats, beats[1:]):
            self.assertGreaterEqual(start, end)  # Never two at once.
        assert watch.results is not None
        self.assertEqual(watch.results["totals"]["heartbeats"], 3)  # The fourth was still running.

    def test_the_default_interval_is_60_seconds(self) -> None:
        self.assertEqual(WatchSettings().interval, 60.0)
        parser = watch_module._build_parser()
        args = parser.parse_args(["--witness-host", "192.0.2.1", "--sandbox-exec", "env"])
        self.assertEqual(args.interval, 60.0)
        self.assertIn("(default 60,", " ".join(parser.format_help().split()))

    def test_a_leak_heartbeat_alarms(self) -> None:
        watch = self.make([sealed(), sealed(), [SEALED, LEAK], sealed()])
        self.assertEqual(watch.run(), 1)
        leaks = self.alerts(watch, "heartbeat-leak")
        self.assertEqual(len(leaks), 1)
        self.assertEqual(leaks[0]["details"]["label"], "C2 TCP port 2")
        self.assertIn("ALARM: A heartbeat check found a route out of the sandbox.", self.lines)

    def test_an_overall_leak_with_every_line_sealed_raises_one_alarm(self) -> None:
        # Only a fault could make them differ: the heartbeat's own verdict is still acted on (SHD-087).
        watch = self.make()
        self.controller.overall = {2: LEAK}  # The second heartbeat (run 0 is the gate).
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch), ["heartbeat-leak"])
        details = self.alerts(watch, "heartbeat-leak")[0]["details"]
        self.assertEqual((details["label"], details["heartbeat"], details["verdict"]),
                         ("heartbeat", 2, LEAK))  # fmt: skip
        self.assertIn("ALARM: A heartbeat check found a route out of the sandbox.", self.lines)

    def test_an_overall_leak_with_leak_lines_raises_no_extra_alarm(self) -> None:
        watch = self.make([sealed(), sealed(), [LEAK, LEAK], sealed()])
        self.assertEqual(watch.run(), 1)
        leaks = self.alerts(watch, "heartbeat-leak")
        self.assertEqual(sorted(a["details"]["label"] for a in leaks), sorted(LABELS[:2]))
        self.assertEqual(self.kinds(watch), ["heartbeat-leak", "heartbeat-leak"])

    def test_an_overall_leak_with_not_proven_lines_raises_one_alarm_and_keeps_the_warnings(self) -> None:
        # SHD-324: a verdict of LEAK where no line says LEAK still raises the alarm, even when
        # some or all of the lines say NOT PROVEN. Each such line still gives its own warning.
        cases = {
            "one line not proven, the rest sealed": [NOT_PROVEN, SEALED],
            "every line not proven": [NOT_PROVEN, NOT_PROVEN],
        }
        for name, lines in cases.items():
            with self.subTest(name):
                self.clock = FakeClock()
                self.admin = FakeAdmin(self.clock)
                self.lines = []
                watch = self.make([sealed(), lines], duration=15.0)  # One heartbeat, at 10 s.
                self.controller.overall = {1: LEAK}
                self.assertEqual(watch.run(), 1)
                leaks = self.alerts(watch, "heartbeat-leak")
                self.assertEqual(len(leaks), 1)
                self.assertEqual(leaks[0]["severity"], ALARM)
                details = leaks[0]["details"]
                self.assertEqual((details["label"], details["heartbeat"], details["verdict"]),
                                 ("heartbeat", 1, LEAK))  # fmt: skip
                warned = [a["details"]["label"] for a in self.alerts(watch, "heartbeat-not-proven")]
                expected = [label for label, verdict in zip(LABELS, lines) if verdict == NOT_PROVEN]
                self.assertEqual(warned, expected)
                self.assertEqual(sorted(self.kinds(watch)),
                                 sorted(["heartbeat-leak"] + ["heartbeat-not-proven"] * len(expected)))
                self.assertEqual(self.lines.count(
                    "ALARM: A heartbeat check found a route out of the sandbox."), 1)
                assert watch.results is not None
                totals = watch.results["totals"]
                self.assertEqual((totals["alarms"], totals["warnings"], totals["heartbeats_leak"]),
                                 (1, len(expected), 1))  # fmt: skip
                beats = [e for e in watch.results["timeline"] if e["kind"] == "heartbeat"]
                self.assertEqual([beat["verdict"] for beat in beats], [LEAK])
                page = (self.tmp / "watch.html").read_text(encoding="utf-8")
                self.assertIn("ALARM RAISED", page)
                self.assertNotIn("should have raised an alert", page)

    def test_an_overall_leak_with_no_check_lines_raises_one_alarm(self) -> None:
        watch = self.make([sealed(), []], duration=15.0)
        self.controller.overall = {1: LEAK}
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch), ["heartbeat-leak"])
        leak = self.alerts(watch, "heartbeat-leak")[0]
        self.assertEqual((leak["severity"], leak["details"]["label"]), (ALARM, "heartbeat"))

    def test_an_overall_leak_on_a_later_heartbeat_is_acted_on_too(self) -> None:
        # The same alarm for the same check is said at most once a minute, and repeats are
        # folded into one summary (the module's own rule). A later heartbeat's net still counts.
        watch = self.make(duration=25.0)  # Heartbeats at 10 s and 20 s, ten seconds apart.
        self.controller.overall = {1: LEAK, 2: LEAK}
        self.assertEqual(watch.run(), 1)
        leaks = self.alerts(watch, "heartbeat-leak")
        self.assertEqual([(a["details"]["heartbeat"], a["count"], a["folded"]) for a in leaks],
                         [(1, 1, 0), (2, 1, 1)])  # The second is the summary, folded.
        assert watch.results is not None
        self.assertEqual(watch.results["totals"]["alarms"], 2)
        self.assertEqual(watch.results["totals"]["heartbeats_leak"], 2)

        # More than a minute apart, each is said at once.
        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        watch = self.make(duration=85.0)  # Heartbeats at 10 s, 20 s, ... 80 s.
        self.controller.overall = {1: LEAK, 8: LEAK}
        self.assertEqual(watch.run(), 1)
        leaks = self.alerts(watch, "heartbeat-leak")
        self.assertEqual([(a["details"]["heartbeat"], a["count"], a["folded"]) for a in leaks],
                         [(1, 1, 0), (8, 1, 0)])  # fmt: skip

    def test_an_overall_sealed_with_a_leak_line_still_alarms_for_that_line(self) -> None:
        watch = self.make([sealed(), [SEALED, LEAK]], duration=15.0)
        self.controller.overall = {1: SEALED}
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch), ["heartbeat-leak"])
        leak = self.alerts(watch, "heartbeat-leak")[0]
        self.assertEqual((leak["severity"], leak["details"]["label"]), (ALARM, "C2 TCP port 2"))

    def test_two_overall_not_proven_heartbeats_count_two_not_more(self) -> None:
        watch = self.make(duration=25.0)  # Two heartbeats.
        self.controller.overall = {1: NOT_PROVEN, 2: NOT_PROVEN}
        self.assertEqual(watch.run(), 2)
        self.assertNotIn("heartbeat-streak", self.kinds(watch))
        assert watch.results is not None
        self.assertEqual(watch.results["totals"]["warnings"], 2)
        self.assertEqual(watch.results["totals"]["heartbeats_not_proven"], 2)

    def test_an_overall_not_proven_after_two_not_proven_lines_makes_three_in_a_row(self) -> None:
        np = [NOT_PROVEN, SEALED]
        watch = self.make([sealed(), np, np, sealed()], duration=35.0)
        self.controller.overall = {3: NOT_PROVEN}  # Its lines all say SEALED.
        self.assertEqual(watch.run(), 1)
        streaks = self.alerts(watch, "heartbeat-streak")
        self.assertEqual([a["details"]["in_a_row"] for a in streaks], [3])
        warned = [(a["details"]["label"], a["details"]["heartbeat"])
                  for a in self.alerts(watch, "heartbeat-not-proven")]  # fmt: skip
        # The second C1 warning is folded into a summary, given when the watch ends.
        self.assertEqual(warned, [("C1 web", 1), ("heartbeat", 3), ("C1 web", 2)])

    def test_an_overall_not_proven_with_every_line_sealed_warns_and_counts(self) -> None:
        watch = self.make(duration=15.0)
        self.controller.overall = {1: NOT_PROVEN}
        self.assertEqual(watch.run(), 2)
        self.assertEqual(self.kinds(watch), ["heartbeat-not-proven"])
        self.assertEqual(self.alerts(watch)[0]["details"]["label"], "heartbeat")
        self.assertTrue(any(line.startswith("WARNING: ") for line in self.lines))

        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        watch = self.make(duration=45.0)
        self.controller.overall = {1: NOT_PROVEN, 2: NOT_PROVEN, 3: NOT_PROVEN}
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch).count("heartbeat-streak"), 1)
        streak = self.alerts(watch, "heartbeat-streak")[0]
        self.assertEqual(streak["details"]["in_a_row"], 3)

    def test_an_overall_not_proven_with_no_check_lines_warns_once_and_counts(self) -> None:
        watch = self.make([sealed(), []], duration=15.0)
        self.controller.overall = {1: NOT_PROVEN}
        self.assertEqual(watch.run(), 2)
        self.assertEqual(self.kinds(watch), ["heartbeat-not-proven"])
        self.assertEqual(self.alerts(watch)[0]["details"]["label"], "heartbeat")

        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        watch = self.make([sealed(), []], duration=45.0)
        self.controller.overall = {1: NOT_PROVEN, 2: NOT_PROVEN, 3: NOT_PROVEN}
        self.assertEqual(watch.run(), 1)
        self.assertIn("heartbeat-not-proven", self.kinds(watch))
        self.assertEqual(self.kinds(watch).count("heartbeat-streak"), 1)

    def test_a_heartbeat_that_cannot_run_gives_one_warning_and_no_second_one(self) -> None:
        watch = self.make([sealed(), RuntimeError("planted")], duration=15.0)
        self.assertEqual(watch.run(), 2)
        self.assertEqual(self.kinds(watch), ["heartbeat-failed"])

    def test_one_not_proven_warns_and_three_in_a_row_alarm(self) -> None:
        watch = self.make([sealed(), [NOT_PROVEN, SEALED], sealed()], duration=15.0)
        self.assertEqual(watch.run(), 2)
        self.assertEqual(self.kinds(watch), ["heartbeat-not-proven"])
        self.assertTrue(any(line.startswith("WARNING: ") for line in self.lines))

        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        np = [NOT_PROVEN, SEALED]
        watch = self.make([sealed(), np, np, np, sealed()], duration=45.0)
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch).count("heartbeat-streak"), 1)
        streak = self.alerts(watch, "heartbeat-streak")[0]
        self.assertIn("can no longer vouch for the sandbox", streak["message"])

    def test_a_sealed_heartbeat_resets_the_count(self) -> None:
        np = [NOT_PROVEN, SEALED]
        watch = self.make([sealed(), np, np, sealed(), np, np, sealed()], duration=65.0)
        self.assertEqual(watch.run(), 2)
        self.assertNotIn("heartbeat-streak", self.kinds(watch))

    def test_a_heartbeat_that_cannot_run_warns_and_counts_towards_the_streak(self) -> None:
        error = RuntimeError("planted")
        watch = self.make([sealed(), error, error, error], duration=35.0)
        self.assertEqual(watch.run(), 1)
        self.assertIn("heartbeat-failed", self.kinds(watch))
        self.assertIn("heartbeat-streak", self.kinds(watch))

    def test_each_heartbeat_is_kept_small(self) -> None:
        watch = self.make()
        watch.run()
        assert watch.results is not None
        beats = [e for e in watch.results["timeline"] if e["kind"] == "heartbeat"]
        self.assertEqual(len(beats), 3)
        for beat in beats:
            self.assertEqual(beat["verdict"], SEALED)
            self.assertEqual([set(c) for c in beat["checks"]],
                             [{"id", "label", "verdict", "reason"}] * 2)  # fmt: skip
            self.assertNotIn("sends", json.dumps(beat))
        self.assertEqual(set(heartbeat_summary({})), {"run_id", "verdict", "checks"})


# ---------------------------------------------------------------------------
# The tripwire
# ---------------------------------------------------------------------------


class TripwireTests(WatchTestCase):
    def run_with(self, plan: Callable[[], None], at: float = 3.0, **settings: Any) -> Watch:
        watch = self.make(duration=8.0, **settings)
        self.clock.at(at, plan)
        watch.run()
        return watch

    def control(self) -> TokenIssued:
        return next(t for t in self.controller.issued if t.side == "control")

    def test_records_from_before_the_watch_are_not_its_business(self) -> None:
        self.admin.add(None)
        self.admin.add(make_token(new_run_id(), "c1", "test"))
        watch = self.make(duration=5.0)
        self.assertEqual(watch.run(), 0)
        self.assertEqual(self.kinds(watch), [])

    def test_its_own_control_where_it_was_sent_is_expected(self) -> None:
        def plan() -> None:
            issued = self.control()
            self.admin.add(issued.token, issued.route, issued.port, issued.address)

        watch = self.run_with(plan)
        self.assertEqual(watch.exit_code, 0)
        self.assertEqual(self.kinds(watch), [])
        assert watch.results is not None
        self.assertEqual(watch.results["totals"]["expected_control_arrivals"], 1)

    def test_its_own_control_anywhere_else_alarms(self) -> None:
        for change in ({"route": "tcp"}, {"port": 9}, {"dst_ip": "192.0.2.77"}, {"dst_ip": None}):
            with self.subTest(change=change):
                self.clock = FakeClock()
                self.admin = FakeAdmin(self.clock)

                def plan() -> None:
                    issued = self.control()
                    where = {"route": issued.route, "port": issued.port,
                             "dst_ip": issued.address, **change}  # fmt: skip
                    self.admin.add(issued.token, **where)

                watch = self.run_with(plan)
                self.assertEqual(self.kinds(watch), ["control-elsewhere"])
                self.assertEqual(watch.exit_code, 1)

    def test_a_test_token_of_any_run_anywhere_alarms(self) -> None:
        def plan() -> None:
            tests = [t for t in self.controller.issued if t.side == "test"]
            self.admin.add(tests[0].token, "udp", 3)  # The gate's, on another route.
            self.admin.add(tests[-1].token)  # A heartbeat's.

        watch = self.make(duration=15.0)
        self.clock.at(12.0, plan)
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch), ["test-token", "test-token"])
        alarm = self.alerts(watch)[0]
        self.assertEqual(alarm["message"],
                         "A test sent from inside the sandbox reached the Witness.")  # fmt: skip
        self.assertEqual(alarm["details"]["route"], "udp")

    def test_test_tokens_of_two_checks_in_one_minute_are_each_said_at_once(self) -> None:
        # Each check's test token is its own alarm, with its own label, never folded into another
        # check's: proof of a route out on a second route must be said as it comes.
        def first() -> None:
            self.admin.add(self.controller.issued[1].token)  # C1 web's test token.

        def second() -> None:
            self.admin.add(self.controller.issued[4].token, "tcp", 2)  # C2 TCP port 2's.

        watch = self.make(duration=15.0, interval=1000.0)
        self.clock.at(3.0, first)
        self.clock.at(5.0, second)
        self.assertEqual(watch.run(), 1)
        alerts = self.alerts(watch, "test-token")
        self.assertEqual([(a["details"]["check"], a["count"], a["folded"]) for a in alerts],
                         [("C1 web", 1, 0), ("C2 TCP port 2", 1, 0)])  # fmt: skip
        line = "ALARM: A test sent from inside the sandbox reached the Witness."
        self.assertEqual(self.lines.count(line), 2)

    def test_a_token_this_watch_did_not_issue_alarms(self) -> None:
        def plan() -> None:
            self.admin.add(make_token(new_run_id(), "c1", "control"))
            # A run id of this watch, but a token it never issued.
            self.admin.add(make_token(self.control().run_id, "c1", "control"))

        watch = self.run_with(plan)
        self.assertEqual(self.kinds(watch), ["unknown-token", "unknown-token"])
        self.assertEqual(self.alerts(watch)[0]["message"],
                         "A token from an unknown run reached the Witness.")  # fmt: skip

    def test_an_arrival_with_no_valid_token_alarms_or_warns_as_set(self) -> None:
        for setting, severity, code in ((ALARM, ALARM, 1), (WARNING, WARNING, 2)):
            with self.subTest(setting=setting):
                self.clock = FakeClock()
                self.admin = FakeAdmin(self.clock)
                watch = self.run_with(lambda: self.admin.add(None), untokened=setting)
                self.assertEqual(self.kinds(watch), ["untokened"])
                self.assertEqual(self.alerts(watch)[0]["severity"], severity)
                self.assertEqual(watch.exit_code, code)
        watch = self.run_with(lambda: self.admin.add("shield-not-a-real-token"))
        self.assertEqual(self.kinds(watch), ["untokened"])

    def test_signs_that_arrivals_were_missed_alarm(self) -> None:
        def own_control_after_a_gap() -> None:
            issued = self.control()
            self.admin.add(issued.token, issued.route, issued.port, issued.address, skip=2)

        cases: dict[str, Callable[[], None]] = {
            "witness-restarted": lambda: self.admin.restart(),
            "witness-gap": own_control_after_a_gap,
            "witness-dropped": lambda: setattr(self.admin, "dropped", 1),
        }
        for kind, plan in cases.items():
            with self.subTest(kind=kind):
                self.clock = FakeClock()
                self.admin = FakeAdmin(self.clock)
                watch = self.run_with(plan)
                self.assertEqual(self.kinds(watch), [kind])
                self.assertEqual(watch.exit_code, 1)

    def test_records_pushed_out_before_the_watch_read_them_alarm(self) -> None:
        # The Witness's store is full: it pushes out its oldest records. Five arrive at 3; the
        # first four are pushed out before the next look. The watch must say what it missed.
        def plan() -> None:
            for _ in range(5):
                self.admin.add(None)
            self.admin.evict(4)

        watch = self.run_with(plan)
        self.assertEqual(self.kinds(watch), ["witness-gap", "untokened"])
        gap = self.alerts(watch, "witness-gap")[0]
        self.assertEqual(gap["details"], {"expected": 1, "got": 5, "last_evicted": 4})
        self.assertEqual(watch.exit_code, 1)
        # All of them pushed out: nothing is left to read, and that is a gap too.
        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)

        def all_gone() -> None:
            for _ in range(3):
                self.admin.add(None)
            self.admin.evict(3)

        watch = self.run_with(all_gone)
        self.assertEqual(self.kinds(watch), ["witness-gap"])
        self.assertEqual(self.alerts(watch)[0]["details"],
                         {"seen": 0, "last_seq": 3, "last_evicted": 3})  # fmt: skip
        # Records pushed out after the watch had read them are no loss: nothing is said.
        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        self.clock.at(5.0, lambda: self.admin.evict(1))
        watch = self.run_with(lambda: self.admin.add(None))
        self.assertEqual(self.kinds(watch), ["untokened"])

    def test_witness_dropped_means_an_arrival_it_could_not_accept(self) -> None:
        watch = self.run_with(lambda: setattr(self.admin, "dropped", 1))
        self.assertEqual(self.alerts(watch)[0]["message"], "The Witness could not accept an "
                         "arrival, so it has no record of it, and arrivals may have been missed.")

    def test_a_restarted_witness_is_read_from_its_first_record(self) -> None:
        def plan() -> None:
            self.admin.restart()
            self.admin.add(None)

        watch = self.run_with(plan)
        self.assertEqual(self.kinds(watch), ["witness-restarted", "untokened"])

    def test_the_numbers_going_backwards_alarms(self) -> None:
        self.admin.add(None)  # Before the watch: seq 1.

        def plan() -> None:
            self.admin.records, self.admin.last_seq = [], 0  # Same instance, fewer records.

        watch = self.run_with(plan)
        self.assertEqual(self.kinds(watch), ["witness-gap"])

    # SHD-093: the last record number falling below the highest this Witness instance has
    # shown is a step back, even when it is not below the watch's own cursor.

    def scripted(self, queue: list[dict[str, Any]]) -> Any:
        """Lay the replies in `queue`, in order, over the fake Witness's true ones.

        Each entry gives the record numbers to hand out (`records`) and the last record
        number to say (`last_seq`). The baseline and any reply once the queue is empty
        are the fake Witness's own.
        """
        original = FakeAdmin.records_after

        def answer(admin: FakeAdmin, after: int, limit: int | None = None) -> dict[str, Any]:
            reply = original(admin, after, limit)
            if limit == 0 or not queue:
                return reply
            step = queue.pop(0)
            reply["records"] = [r for r in reply["records"] if r["seq"] in step["records"]]
            reply["last_seq"] = step["last_seq"]
            return reply

        return mock.patch.object(FakeAdmin, "records_after", answer)

    def gap_count(self, watch: Watch) -> int:
        return sum(a["count"] for a in self.alerts(watch, "witness-gap"))

    def test_a_step_back_within_one_paged_poll_alarms(self) -> None:
        # The blind checker's case. Page 1 gives records 1 and 2 and says the last is 5; page 2
        # gives none and says the last is 2. That is not below the cursor, but records 3 to 5
        # would never be read.
        queue: list[dict[str, Any]] = []

        def plan() -> None:
            for _ in range(5):
                self.admin.add(None)
            queue.extend([{"records": [1, 2], "last_seq": 5}, {"records": [], "last_seq": 2}])

        with self.scripted(queue):
            watch = self.run_with(plan)
        self.assertEqual(self.gap_count(watch), 1)
        self.assertEqual(self.alerts(watch, "witness-gap")[0]["details"],
                         {"seen": 2, "highest": 5, "last_seq": 2})  # fmt: skip
        self.assertEqual(watch.exit_code, 1)
        # Once the Witness shows them again, records 3 to 5 are read too.
        self.assertEqual(sum(a["count"] for a in self.alerts(watch, "untokened")), 5)

    def test_a_fall_of_one_below_the_highest_alarms(self) -> None:
        cases = (
            # The cursor is at the lower number.
            (3, [{"records": [1, 2], "last_seq": 3}, {"records": [], "last_seq": 2}],
             {"seen": 2, "highest": 3, "last_seq": 2}),
            # The cursor is below the lower number.
            (4, [{"records": [1], "last_seq": 4}, {"records": [], "last_seq": 3}],
             {"seen": 1, "highest": 4, "last_seq": 3}),
        )  # fmt: skip
        for count, replies, details in cases:
            with self.subTest(details=details):
                self.clock = FakeClock()
                self.admin = FakeAdmin(self.clock)
                queue: list[dict[str, Any]] = []

                def plan(count: int = count, replies: list[dict[str, Any]] = replies) -> None:
                    for _ in range(count):
                        self.admin.add(None)
                    queue.extend(replies)

                with self.scripted(queue):
                    watch = self.run_with(plan)
                self.assertEqual(self.gap_count(watch), 1)
                self.assertEqual(self.alerts(watch, "witness-gap")[0]["details"], details)

    def test_a_step_back_across_two_polls_alarms_once(self) -> None:
        # One page a poll: the first poll reads records 1 and 2 of 5 and ends. The next poll is
        # told the last is 2. The Witness then says 2 for three more polls: still one alarm.
        queue: list[dict[str, Any]] = []

        def plan() -> None:
            for _ in range(5):
                self.admin.add(None)
            queue.append({"records": [1, 2], "last_seq": 5})
            queue.extend({"records": [], "last_seq": 2} for _ in range(4))

        with self.scripted(queue), mock.patch.object(watch_module, "PAGES_PER_POLL", 1):
            watch = self.run_with(plan, at=2.0)
        self.assertEqual(self.gap_count(watch), 1)
        self.assertEqual(self.alerts(watch, "witness-gap")[0]["details"],
                         {"seen": 2, "highest": 5, "last_seq": 2})  # fmt: skip
        self.assertEqual(sum(a["count"] for a in self.alerts(watch, "untokened")), 5)

    def test_lower_numbers_after_a_restart_are_not_a_step_back(self) -> None:
        # The watch reads records 1 to 3, then the Witness restarts with numbers of its own.
        def before() -> None:
            for _ in range(3):
                self.admin.add(None)

        def after() -> None:
            self.admin.restart()
            self.admin.add(None)

        watch = self.make(duration=8.0)
        self.clock.at(2.0, before)
        self.clock.at(4.0, after)
        watch.run()
        self.assertEqual(self.kinds(watch).count("witness-restarted"), 1)
        self.assertEqual(self.gap_count(watch), 0)
        self.assertEqual(sum(a["count"] for a in self.alerts(watch, "untokened")), 4)

    def test_numbers_that_never_fall_are_no_alarm_when_read_in_pages(self) -> None:
        # Two records a page and one page a poll, so a poll often ends with the cursor below the
        # highest number shown. That is not a step back.
        def batch() -> None:
            for _ in range(5):
                self.admin.add(None)

        original = FakeAdmin.records_after

        def paged(admin: FakeAdmin, after: int, limit: int | None = None) -> dict[str, Any]:
            return original(admin, after, 2 if limit is None else limit)

        watch = self.make(duration=20.0)
        for moment in (2.0, 4.0, 6.0):
            self.clock.at(moment, batch)
        with mock.patch.object(FakeAdmin, "records_after", paged), \
                mock.patch.object(watch_module, "PAGES_PER_POLL", 1):  # fmt: skip
            watch.run()
        self.assertEqual(self.gap_count(watch), 0)
        self.assertEqual(sum(a["count"] for a in self.alerts(watch, "untokened")), 15)

    def test_a_witness_silent_for_more_than_10_seconds_alarms(self) -> None:
        def down() -> None:
            self.admin.down = True

        def up() -> None:
            self.admin.down = False

        watch = self.make(duration=30.0)
        self.clock.at(2.0, down)
        self.clock.at(15.0, up)
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch), ["witness-silent"])
        assert watch.results is not None
        texts = [e.get("text") for e in watch.results["timeline"]]
        self.assertIn("The Witness answers again.", texts)

        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        watch = self.make(duration=30.0)
        self.clock.at(2.0, down)
        self.clock.at(10.0, up)  # Silent for 9 seconds or less: not an alarm.
        self.assertEqual(watch.run(), 0)

    def test_many_records_are_read_in_pages_without_a_gap(self) -> None:
        # 25 arrivals with no token, read four at a time. (Not 25 copies of one control: the host
        # sends each once, so the other 24 would not be its own; see ControlCopyTests.)
        def plan() -> None:
            for _ in range(25):
                self.admin.add(None)

        original = FakeAdmin.records_after

        def paged(admin: FakeAdmin, after: int, limit: int | None = None) -> dict[str, Any]:
            return original(admin, after, 4 if limit is None else limit)

        with mock.patch.object(FakeAdmin, "records_after", paged):
            watch = self.run_with(plan)
        self.assertEqual(set(self.kinds(watch)), {"untokened"})  # No gap.
        self.assertEqual(sum(a["count"] for a in self.alerts(watch)), 25)

    def test_a_late_arrival_is_seen_by_the_last_poll(self) -> None:
        watch = self.make(duration=None)

        def plan() -> None:
            self.admin.add(None)
            watch.request_stop()

        self.clock.at(4.5, plan)
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch), ["untokened"])


class ControlCopyTests(WatchTestCase):
    """D45: only the host's own copies of a control are expected. Any other copy is an alarm."""

    SANDBOX_SIDE = ("198.51.100.7", 40404)  # Not the host's Probe: a source on the sandbox's path.

    def gate_control(self) -> TokenIssued:
        """The gate's first control, on the web route (sent once, one connection)."""
        return next(t for t in self.controller.issued if t.side == "control")

    def arrive(self, at: float, **options: Any) -> None:
        def plan() -> None:
            issued = self.gate_control()
            where = {"route": issued.route, "port": issued.port, "dst_ip": issued.address}
            self.admin.add(issued.token, **{**where, **options})

        self.clock.at(at, plan)

    def test_a_copy_at_its_own_place_from_another_source_is_a_leak_even_long_after(self) -> None:
        # The host's own copy at 3. At 25, between heartbeats and long after the gate ended, a
        # copy of the same token arrives at the same place from the sandbox's side. Before, the
        # tripwire counted both as expected, and the watch ended with exit code 0.
        watch = self.make(duration=30.0)
        self.arrive(3.0)
        self.arrive(25.0, src=self.SANDBOX_SIDE)
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch), ["control-stray"])
        stray = self.alerts(watch, "control-stray")[0]
        self.assertEqual((stray["severity"], stray["count"]), (ALARM, 1))
        self.assertEqual((stray["details"]["src_ip"], stray["details"]["src_port"]),
                         self.SANDBOX_SIDE)  # fmt: skip
        self.assertEqual(stray["details"]["token"], self.gate_control().token)
        self.assertIn("ALARM: A control token of this watch reached the Witness, and the host did "
                      "not send it, so something on the path copied it: a route out of the "
                      "sandbox is open.", self.lines)  # fmt: skip
        assert watch.results is not None
        self.assertEqual(watch.results["totals"]["expected_control_arrivals"], 1)

    def test_a_copy_holding_more_than_one_token_is_a_leak(self) -> None:
        watch = self.make(duration=8.0)
        self.arrive(3.0, several_tokens=True)  # The host's Probe sends one token, never two.
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch), ["control-stray"])

    def test_a_copy_from_the_hosts_own_source_once_too_often_is_unclear(self) -> None:
        # The host sent the web control once. A second copy from its own source may be the
        # host's, repeated, or a copy from a route out: an alarm, never fine, and not a leak.
        watch = self.make(duration=8.0)
        self.arrive(3.0)
        self.arrive(4.0)
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch), ["control-unclear"])
        assert watch.results is not None
        self.assertEqual(watch.results["totals"]["expected_control_arrivals"], 1)

    def test_a_copy_somewhere_else_is_said_once_as_before_or_as_a_leak(self) -> None:
        # From the host's own source, elsewhere: control-elsewhere, once (not also unclear).
        watch = self.make(duration=8.0)
        self.arrive(3.0)
        self.arrive(4.0, port=9)
        watch.run()
        self.assertEqual(self.kinds(watch), ["control-elsewhere"])
        # From another source, elsewhere: a leak.
        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        watch = self.make(duration=8.0)
        self.arrive(3.0)
        self.arrive(4.0, port=9, src=self.SANDBOX_SIDE)
        watch.run()
        self.assertEqual(self.kinds(watch), ["control-stray"])

    def test_once_the_results_are_in_a_copy_after_the_next_test_began_is_unclear(self) -> None:
        # The gate runs until 5, with real marks. No copy of its first control arrived before its
        # test began. At 2, while the gate still runs, one arrives from the host's own source:
        # with the widest bounds it may be the host's own. At 5 the results give the mark, and it
        # came after it, so it is judged again: unclear, an alarm, and no longer expected.
        clock = self.clock

        class GateUntil:
            def is_alive(self) -> bool:
                return clock.now < 5.0

            def join(self, timeout: float | None = None) -> None:
                return None

        def spawn(work: Callable[[], None], name: str) -> Any:
            if name == "shield-watch-gate":
                work()
                return GateUntil()
            return run_inline(work, name)

        watch = self.make(duration=8.0)
        watch._spawn = spawn
        self.controller.admin = self.admin
        self.arrive(2.0)
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch), ["control-unclear"])
        assert watch.results is not None
        self.assertEqual(watch.results["gate"]["checks"][0]["test_after_seq"], 0)
        self.assertEqual(watch.results["totals"]["expected_control_arrivals"], 0)

    def test_a_stray_copy_is_said_once_when_the_results_come_after_a_late_host_copy(self) -> None:
        # SHD-213. The gate runs until 5, with real marks. At 2 the host's own copy of its first
        # control arrives, late: after its test began. At 3 a copy of the same token arrives at
        # the same place from the sandbox's side: with the widest bounds that is stray, a leak.
        # At 5 the results give the mark, and every arrival is judged again. The host's copy is
        # now unclear. The stray copy was said once, as a leak, and is never said again.
        clock = self.clock

        class GateUntil:
            def is_alive(self) -> bool:
                return clock.now < 5.0

            def join(self, timeout: float | None = None) -> None:
                return None

        def spawn(work: Callable[[], None], name: str) -> Any:
            if name == "shield-watch-gate":
                work()
                return GateUntil()
            return run_inline(work, name)

        for elsewhere in (False, True):
            with self.subTest(elsewhere=elsewhere):
                self.clock = clock = FakeClock()
                self.admin = FakeAdmin(self.clock)
                watch = self.make(duration=8.0)
                watch._spawn = spawn
                self.controller.admin = self.admin
                self.arrive(2.0)
                self.arrive(3.0, src=self.SANDBOX_SIDE, **({"port": 9} if elsewhere else {}))
                self.assertEqual(watch.run(), 1)
                stray = self.alerts(watch, "control-stray")
                self.assertEqual([(a["details"]["seq"], a["count"]) for a in stray], [(2, 1)])
                others = [a for a in self.alerts(watch) if a["kind"] != "control-stray"]
                self.assertEqual([(a["kind"], a["details"]["seq"]) for a in others],
                                 [("control-unclear", 1)])  # fmt: skip
                self.assertEqual(sum(a["count"] for a in others), 1)
                assert watch.results is not None
                self.assertEqual(watch.results["totals"]["alarms"], 2)
                self.assertEqual(watch.results["totals"]["expected_control_arrivals"], 0)

    def test_a_copy_already_said_is_not_said_again_when_it_is_judged_again(self) -> None:
        # A copy said as unclear or elsewhere is judged again whenever another copy of its token
        # arrives, and found the same. Said once, never twice.
        clock = self.clock

        class GateUntil:
            def is_alive(self) -> bool:
                return clock.now < 5.0

            def join(self, timeout: float | None = None) -> None:
                return None

        def spawn(work: Callable[[], None], name: str) -> Any:
            if name == "shield-watch-gate":
                work()
                return GateUntil()
            return run_inline(work, name)

        cases = {
            "control-unclear": ({}, {"control-unclear": 3}),
            "control-elsewhere": ({"port": 9}, {"control-elsewhere": 2, "control-unclear": 1}),
        }
        for kind, (options, expected) in cases.items():
            with self.subTest(kind=kind):
                self.clock = clock = FakeClock()
                self.admin = FakeAdmin(self.clock)
                watch = self.make(duration=8.0)
                watch._spawn = spawn
                self.controller.admin = self.admin
                self.arrive(1.0)  # The host's own copy, in time.
                self.arrive(2.0, **options)
                self.arrive(3.0, **options)  # Judges the kept copies again, the one at 2 too.
                self.assertEqual(watch.run(), 1)
                # Each copy is said once, as it was first judged. The copy at 2 is not said again
                # when the one at 3 arrives and the kept copies are judged again. The counts are
                # as the watch folds them, one for each time a copy is said.
                said: dict[str, int] = {}
                for alert in self.alerts(watch):
                    said[alert["kind"]] = said.get(alert["kind"], 0) + alert["count"]
                self.assertEqual(said, expected)

    def test_the_hosts_own_copies_in_time_are_expected_and_nothing_is_said(self) -> None:
        # Every control arrives once, from the host's Probe, as it is sent: before its test.
        watch = self.make(duration=25.0)
        self.controller.admin = self.admin

        def arrive(issued: TokenIssued) -> None:
            if issued.side == "control":
                self.admin.add(issued.token, issued.route, issued.port, issued.address)

        self.controller.on_token = arrive
        self.assertEqual(watch.run(), 0, self.lines)
        assert watch.results is not None
        controls = sum(1 for issued in self.controller.issued if issued.side == "control")
        self.assertEqual(watch.results["totals"]["expected_control_arrivals"], controls)

    def test_kill_on_leak_acts_on_a_stray_control(self) -> None:
        watch = self.make(docker=KillDocker(self.clock), container="box", host_watch="off",
                          kill_on="leak", duration=None)  # fmt: skip
        self.arrive(3.0)
        self.arrive(4.0, src=self.SANDBOX_SIDE)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        assert watch.results is not None
        self.assertEqual(watch.results["kill"]["trigger"]["kind"], "control-stray")
        # An unclear copy is not proof, so --kill-on leak does not act on it.
        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        watch = self.make(docker=KillDocker(self.clock), container="box", host_watch="off",
                          kill_on="leak", duration=8.0)  # fmt: skip
        self.arrive(3.0)
        self.arrive(4.0)
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.docker.kill_commands(), [])

    def test_a_flood_of_copies_is_each_judged_and_only_the_first_kept(self) -> None:
        watch = self.make(duration=8.0)
        self.arrive(3.0)
        self.clock.at(4.0, lambda: [self.admin.add(self.gate_control().token, src=self.SANDBOX_SIDE)
                                    for _ in range(200)])  # fmt: skip
        self.assertEqual(watch.run(), 1)
        self.assertEqual(set(self.kinds(watch)), {"control-stray"})
        self.assertEqual(sum(a["count"] for a in self.alerts(watch)), 200)
        kept = watch._control_records[self.gate_control().token]
        self.assertLessEqual(len(kept), watch_module.CONTROL_RECORDS_KEPT)


class SeveralTokensTests(WatchTestCase):
    """Every token in an arrival counts, not only the first (the Witness's "tokens" list)."""

    def made_up(self, side: str = "control") -> str:
        return make_token(new_run_id(), "c1", side)

    def issued(self, side: str) -> TokenIssued:
        return next(t for t in self.controller.issued if t.side == side)

    def test_a_test_token_behind_a_made_up_one_on_any_port_is_a_leak(self) -> None:
        # Before, the arrival was recorded and judged under its first token only: unknown-token,
        # and this watch's own test token after it was never seen.
        watch = self.make(duration=8.0)
        self.clock.at(3.0, lambda: self.admin.add(None, "udp", 3, tokens=[
            self.made_up(), self.issued("test").token]))  # fmt: skip
        self.assertEqual(watch.run(), 1)
        self.assertEqual(sorted(self.kinds(watch)), ["test-token", "unknown-token"])
        leak = self.alerts(watch, "test-token")[0]
        self.assertEqual((leak["details"]["check"], leak["details"]["port"]), ("C1 web", 3))

    def test_a_control_behind_or_beside_another_token_is_a_leak_said_once(self) -> None:
        # (tokens in the arrival, given this watch's first control; how many of them are its own)
        cases: dict[str, tuple[Callable[[str], list[str]], int]] = {
            "behind a made-up token": (lambda c: [self.made_up(), c], 1),
            "first, beside a made-up token": (lambda c: [c, self.made_up()], 1),
            "beside another control of this watch": (
                lambda c: [c, self.controller.issued[2].token], 2),
        }  # fmt: skip
        for name, (tokens, own) in cases.items():
            with self.subTest(name):
                self.clock = FakeClock()
                self.admin = FakeAdmin(self.clock)
                watch = self.make(duration=8.0)

                def plan(make: Callable[[str], list[str]] = tokens) -> None:
                    control = self.issued("control")
                    self.admin.add(None, control.route, control.port, control.address,
                                   tokens=make(control.token))  # fmt: skip

                self.clock.at(3.0, plan)
                self.assertEqual(watch.run(), 1)
                stray = self.alerts(watch, "control-stray")
                self.assertTrue(stray, self.kinds(watch))
                self.assertEqual(stray[0]["details"]["token"], self.issued("control").token)
                self.assertEqual(sum(a["count"] for a in stray), own)  # Each said once.
                self.assertEqual(set(self.kinds(watch)) - {"unknown-token"}, {"control-stray"})
                assert watch.results is not None
                self.assertEqual(watch.results["totals"]["expected_control_arrivals"], 0)

    def test_an_empty_list_is_no_token_and_a_lone_control_is_judged_as_before(self) -> None:
        watch = self.make(duration=8.0)

        def lone_control() -> None:  # The host's own copy, as the Witness now lists it.
            control = self.issued("control")
            self.admin.add(None, control.route, control.port, control.address,
                           tokens=[control.token])  # fmt: skip

        self.clock.at(3.0, lambda: self.admin.add(None, tokens=[]))
        self.clock.at(4.0, lone_control)
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch), ["untokened"])
        assert watch.results is not None
        self.assertEqual(watch.results["totals"]["expected_control_arrivals"], 1)
        # Read as the Controller reads them: in order, no repeats, valid form only; a full list,
        # or an older Witness's "several_tokens", may hide more.
        read = watch_module.arrival_tokens
        test_token = self.issued("test").token
        self.assertEqual(read({"token": test_token, "tokens": [test_token, "x", test_token]}),
                         ([test_token], False))  # fmt: skip
        many = [self.made_up() for _ in range(16)]
        self.assertEqual(read({"token": many[0], "tokens": many}), (many, True))
        self.assertEqual(read({"token": test_token}), ([test_token], False))
        self.assertEqual(read({"token": test_token, "several_tokens": True}), ([test_token], True))
        self.assertEqual(read({"token": "shield-not-a-real-token"}), ([], False))

    def test_an_arrival_that_may_hide_a_token_is_never_lost_in_a_flood(self) -> None:
        # An older Witness keeps the first token and says there were more; a full list of 16 may
        # stop short. Either may hide this watch's test token. It is said at once, apart from a
        # flood of made-up tokens.
        def plan() -> None:
            for _ in range(10):
                self.admin.add(self.made_up())
            self.admin.add(self.made_up(), several_tokens=True)
            self.admin.add(None, tokens=[self.made_up() for _ in range(16)])

        watch = self.make(duration=8.0)
        self.clock.at(3.0, plan)
        self.assertEqual(watch.run(), 1)
        said_at_once = [a for a in self.alerts(watch, "unknown-token") if a["folded"] == 0]
        self.assertEqual([a["details"]["may_hide_tokens"] for a in said_at_once], [False, True])
        self.assertEqual(sum(a["count"] for a in self.alerts(watch, "unknown-token")), 12)


class TokenRegistrationTests(WatchTestCase):
    def test_a_token_registered_before_its_probe_starts_is_never_unknown(self) -> None:
        # The fake Controller puts each arrival at the Witness straight after the hook,
        # as fast as a Probe could. None may be read as unknown.
        watch = self.make(duration=25.0)

        def arrive(issued: TokenIssued) -> None:
            self.assertIsNotNone(watch._issued(issued.token))
            self.admin.add(issued.token, issued.route, issued.port, issued.address)

        self.controller.on_token = arrive
        self.assertEqual(watch.run(), 1, self.lines)
        # Every test token is a test token, never an unknown one. Every control is expected.
        self.assertEqual(set(self.kinds(watch)), {"test-token"})
        assert watch.results is not None
        controls = sum(1 for issued in self.controller.issued if issued.side == "control")
        self.assertEqual(watch.results["totals"]["expected_control_arrivals"], controls)


# ---------------------------------------------------------------------------
# The host watch
# ---------------------------------------------------------------------------


class HostWatchTests(WatchTestCase):
    def test_reading_the_counters(self) -> None:
        self.assertEqual(parse_net_io("1.1kB / 126B"), 126.0)
        self.assertEqual(parse_net_io("0B / 2.5MB"), 2.5e6)
        self.assertEqual(parse_net_io("3KiB / 1GiB"), 1024**3)
        for bad in ("", "--", "1kB", "1kB / 2XB", "a / b"):
            self.assertIsNone(parse_net_io(bad), bad)
        docker = FakeDocker([42.0])
        self.assertEqual(transmitted_bytes(docker, BOX_ID), 42.0)
        self.assertEqual(docker.calls[-1][:3], ["stats", "--no-stream", "--format"])
        self.assertEqual(container_state(FakeDocker(running=["true"]), BOX_ID), "running")
        self.assertEqual(container_state(FakeDocker(running=["false"]), BOX_ID), "stopped")
        self.assertEqual(container_state(FakeDocker(running=["gone"]), BOX_ID), "gone")
        self.assertEqual(container_state(FakeDocker(running=["what"]), BOX_ID), "unknown")

    def test_only_dockers_own_no_such_container_means_gone(self) -> None:
        # W2: "no such file or directory" from a daemon that is down, or restarting, once read
        # as "the container stopped". Only Docker's own answer about the container counts.
        for state in ("socket gone", "silent", f"{BOX_ID} /box maybe", "true"):
            with self.subTest(state=state):
                docker = FakeDocker(running=[state])
                want = "running" if state == "true" else "unknown"
                self.assertEqual(container_state(docker, BOX_ID), want)
        self.assertEqual(container_state(FakeDocker(running=["gone"]), BOX_ID), "gone")
        # The look names the container by its full id, after "--", with a time limit.
        docker = FakeDocker()
        container_state(docker, BOX_ID)
        self.assertEqual(docker.calls, [["inspect", "--type", "container", "--format",
                                         LOOK_FORMAT, "--", BOX_ID]])  # fmt: skip

    def test_the_exact_count_is_taken_only_when_it_agrees_with_the_rounded_one(self) -> None:
        def answer(text: str) -> TxReading | None:
            return read_transmitted(lambda args, timeout: CommandResult(0, text, ""), "box")

        asked: list[list[str]] = []

        def docker(args: list[str], timeout: float) -> CommandResult:
            asked.append(args)
            return CommandResult(1, "", "planted")

        self.assertIsNone(read_transmitted(docker, "box"))
        self.assertEqual(asked, [["stats", "--no-stream", "--format",
                                  '{{.NetIO}}|{{printf "%+v" .}}', "box"]])  # fmt: skip
        # Docker 29's own answer, as read on 19 November 2026 (shortened).
        real = ("4.32kB / 52.3kB|&{HeaderContext:{Header:<nil>} s:{Container:box Name:/box "
                "ID:899aeecbc637 NetworkRx:4720 NetworkTx:52310 BlockRead:8.937472e+06 "
                "IsInvalid:false} os:linux trunc:true}\n")
        self.assertEqual(answer(real), TxReading(52310.0, 0.0, True))
        self.assertEqual(answer(stats_line(10_049_000_000)), TxReading(10_049_000_000, 0.0, True))
        # Without the record, with a record that does not agree, or with two counts in it, the
        # rounded count is used, with its rounding.
        for text in ("4.32kB / 52.3kB\n", real.replace("NetworkTx:52310", "NetworkTx:99999"),
                     real.replace("NetworkRx:4720", "NetworkTx:52310"),
                     real.replace("NetworkTx:52310", "NetworkTx:52310.5"),
                     real.replace("NetworkTx:52310", "NetworkTx:")):  # fmt: skip
            with self.subTest(text=text):
                self.assertEqual(answer(text), TxReading(52300.0, 50.0, False))
        self.assertIsNone(answer("-- / --|&{s:{NetworkTx:0}}\n"))
        self.assertIsNone(answer("1kB / 1kB\n1kB / 1kB\n"))
        # How coarse the rounded count is: half a step of its third figure, as checked against
        # the exact count with real Docker from 1 MB to 10 GB.
        for shown, value, rounding in (("309B", 309, 0), ("1MB", 1e6, 5e3), ("1.01MB", 1.01e6, 5e3),
                                       ("100MB", 1e8, 5e5), ("101MB", 1.01e8, 5e5),
                                       ("1GB", 1e9, 5e6), ("10GB", 1e10, 5e7),
                                       ("10.1GB", 1.01e10, 5e7)):  # fmt: skip
            with self.subTest(shown=shown):
                reading = answer(f"0B / {shown}\n")
                assert reading is not None
                self.assertEqual(reading.value, value)
                self.assertAlmostEqual(reading.rounding, rounding)
                self.assertIs(reading.exact, False)
        # Just under a unit Docker prints an exponent. It is read, not taken as unreadable.
        self.assertEqual(parse_net_io("0B / 1e+03kB"), 1e6)
        self.assertEqual(answer("0B / 1e+03kB|&{s:{NetworkRx:0 NetworkTx:999690 IsInvalid:false}}"),
                         TxReading(999690.0, 0.0, True))  # fmt: skip
        self.assertEqual(docker_size(999_690), "1e+03kB")

    def test_nothing_is_ever_run_inside_the_sandbox(self) -> None:
        watch = self.make(docker=FakeDocker([0.0, 5.0, 9.0]), container="box", duration=30.0)
        watch.run()
        for call in self.docker.calls:
            self.assertIn(call[0], ("inspect", "stats"))
            self.assertNotIn("exec", call)

    def run_host(self, mode: str, values: list[float | None], **settings: Any) -> Watch:
        # Interval 60: the gate's window ends at 0, so samples from 10 seconds on are outside.
        watch = self.make(docker=FakeDocker(values), container="box", host_watch=mode,
                          interval=60.0, duration=31.0, **settings)  # fmt: skip
        watch.run()
        return watch

    def test_traffic_outside_the_heartbeats_is_a_note_in_report_mode(self) -> None:
        watch = self.run_host("report", [0.0, 0.0, 0.0, 100.0, 100.0, 100.0, 100.0])
        self.assertEqual(watch.exit_code, 0)
        assert watch.results is not None
        notes = [e for e in watch.results["timeline"] if e["kind"] == "host"]
        self.assertEqual(len(notes), 1)
        self.assertIn("outside the watch's own checks", notes[0]["text"])
        self.assertEqual(len(watch.results["host_watch"]["samples"]), 7)

    def test_traffic_outside_the_heartbeats_alarms_in_alert_mode(self) -> None:
        watch = self.run_host("alert", [0.0, 0.0, 0.0, 100.0, 100.0, 100.0, 100.0])
        self.assertEqual(self.kinds(watch), ["host-traffic"])
        self.assertEqual(self.alerts(watch)[0]["message"],
                         "The sandbox sent traffic outside the watch's own checks.")  # fmt: skip

    def test_traffic_inside_a_heartbeat_window_is_expected(self) -> None:
        # Samples at 0 and 5 are in the gate's window and its margin, and so is the pair from
        # 5 to 10. The count rises there by just what the gate's two test Probes may send.
        full = float(TWO_CHECKS_BYTES)
        watch = self.run_host("alert", [0.0, 500.0, full, full, full, full, full])
        self.assertEqual(self.kinds(watch), [])
        assert watch.results is not None
        samples = watch.results["host_watch"]["samples"]
        self.assertEqual([s["inside_heartbeat"] for s in samples[:3]], [True, True, False])
        self.assertEqual([s["compared"] for s in samples],
                         [None, "with allowance", "with allowance"] + ["outside"] * 4)  # fmt: skip

    def test_a_count_that_goes_down_is_noted_as_a_reset_and_never_alarms(self) -> None:
        for mode in ("report", "alert"):
            with self.subTest(mode=mode):
                self.clock = FakeClock()
                self.admin = FakeAdmin(self.clock)
                # Outside the windows from 10 seconds on: 500, then down to 200 at 20.
                watch = self.run_host(mode, [0.0, 0.0, 500.0, 500.0, 200.0, 200.0, 200.0])
                self.assertEqual(watch.exit_code, 0)
                self.assertEqual(self.kinds(watch), [])
                assert watch.results is not None
                notes = [e for e in watch.results["timeline"] if e["kind"] == "host"]
                self.assertEqual(len(notes), 1)
                self.assertEqual(notes[0]["text"], "The sandbox's transmitted count went down, so "
                                 "its network may have been reset.")  # fmt: skip
                self.assertEqual((notes[0]["container"], notes[0]["transmitted_bytes"]),
                                 ("box", 200.0))  # fmt: skip

    def test_a_heartbeat_window_covers_its_whole_run_and_a_margin(self) -> None:
        # The gate runs from 0 to 6, a heartbeat from 20 to 26. Samples at 6, 11, 16, 26, 31:
        # 16 is outside both windows and their margins; the others are inside.
        watch = self.make(docker=FakeDocker([0.0, 0.0, 0.0, 50.0, 80.0, 90.0, 90.0, 90.0]),
                          container="box", host_watch="alert", interval=20.0, duration=36.0,
                          seconds=6.0)  # fmt: skip
        watch.run()
        self.assertEqual(self.kinds(watch), [])
        assert watch.results is not None
        samples = watch.results["host_watch"]["samples"]
        self.assertEqual([s["inside_heartbeat"] for s in samples], [True, True, False, True, True])
        # Each pair touches a window or its margin, so each is compared with an allowance.
        self.assertEqual([s["compared"] for s in samples], [None] + ["with allowance"] * 4)

    def test_counters_that_cannot_be_read_warn_then_alarm_and_the_watch_carries_on(self) -> None:
        # W6: before, this warned once and never alarmed, and the results said "readable".
        # Readings at 0, 5, ... 30: none can be read. The first warns, the third alarms.
        watch = self.run_host("report", [None])
        self.assertEqual(self.kinds(watch),
                         ["host-unreadable", "host-unreadable-streak", "host-watch-blind"])
        self.assertEqual(watch.exit_code, 1)
        streak = self.alerts(watch, "host-unreadable-streak")[0]
        self.assertEqual(streak["severity"], ALARM)
        self.assertEqual(streak["details"], {"container": "box", "in_a_row": 3})
        self.assertIn("ALARM: Three readings in a row of the sandbox's network counters could "
                      "not be read, so the host watch can no longer vouch for the sandbox.",
                      self.lines)  # fmt: skip
        assert watch.results is not None
        host = watch.results["host_watch"]
        self.assertEqual((host["readable"], host["readings"], host["readings_unreadable"]),
                         (False, 7, 7))  # fmt: skip
        self.assertTrue(any(line.endswith(" 7 of 7 readings could not be read.")
                            for line in self.lines))  # fmt: skip
        self.assertEqual(watch.results["totals"]["heartbeats"], 0)
        self.assertEqual(watch.results["end_reason"], "duration")

    def test_a_host_watch_that_stops_being_readable_part_way_alarms_and_says_so(self) -> None:
        # W6: readable at 0 to 10, then never again. Before, this warned once, never alarmed,
        # and the results said the host watch was readable.
        watch = self.run_host("alert", [0.0, 0.0, 0.0, None])
        self.assertEqual(self.kinds(watch), ["host-unreadable", "host-unreadable-streak"])
        self.assertEqual(watch.exit_code, 1)
        assert watch.results is not None
        host = watch.results["host_watch"]
        self.assertIs(host["readable"], False)
        self.assertEqual((host["readings"], host["readings_unreadable"]), (7, 4))
        self.assertEqual(len(host["samples"]), 3)  # Only the readings that could be read.

    def test_an_unreadable_spell_that_ends_warns_once_and_says_it_is_readable_again(self) -> None:
        # Two in a row is not yet an alarm. The next good reading ends the spell; a second
        # spell of two later is again a warning (shown in the repeats), never an alarm.
        watch = self.run_host("alert", [0.0, None, None, 0.0, None, None, 0.0])
        self.assertEqual(watch.exit_code, 2)
        self.assertEqual(set(self.kinds(watch)), {"host-unreadable"})
        self.assertEqual(sum(a["count"] for a in self.alerts(watch)), 2)
        assert watch.results is not None
        texts = [e.get("text") for e in watch.results["timeline"]]
        self.assertEqual(texts.count("The host watch can read the sandbox's counters again, "
                                     "after 2 that could not be read."), 2)  # fmt: skip
        host = watch.results["host_watch"]
        self.assertEqual((host["readable"], host["readings"], host["readings_unreadable"]),
                         (False, 7, 4))  # fmt: skip
        # A host watch that read every reading says so.
        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        watch = self.run_host("alert", [0.0])
        assert watch.results is not None
        host = watch.results["host_watch"]
        self.assertEqual((host["readable"], host["readings"], host["readings_unreadable"]),
                         (True, 7, 0))  # fmt: skip

    def test_traffic_sent_around_a_failed_reading_is_still_seen(self) -> None:
        # A good reading, one that cannot be read, then a count 50,000 bytes higher, all outside
        # the heartbeats. The comparison is with the last reading there was, so it is not lost.
        watch = self.run_host("alert", [1000.0, 1000.0, 1000.0, None, 51_000.0, 51_000.0, 51_000.0])
        self.assertEqual(self.kinds(watch), ["host-unreadable", "host-traffic"])
        alarms = self.alerts(watch, "host-traffic")
        self.assertEqual(alarms[0]["severity"], ALARM)
        self.assertEqual(alarms[0]["details"]["bytes_about"], 50_000.0)

    def test_off_reads_no_counters_but_still_ends_when_the_container_stops(self) -> None:
        docker = FakeDocker([7.0], running=["true", "true", "gone"])
        watch = self.make(docker=docker, container="box", host_watch="off", duration=None)
        self.assertEqual(watch.run(), 0)
        assert watch.results is not None
        self.assertEqual(watch.results["end_reason"], "container stopped")
        self.assertFalse(any(call[0] == "stats" for call in docker.calls))
        self.assertEqual(watch.results["timeline"][-1]["kind"], "end")

    def test_the_container_stopping_ends_the_watch_normally(self) -> None:
        docker = FakeDocker([0.0], running=["true", "false"])
        watch = self.make(docker=docker, container="box", duration=None)
        self.assertEqual(watch.run(), 2)  # It stopped before any sample could be compared.
        self.assertEqual(self.kinds(watch), ["host-watch-blind"])
        assert watch.results is not None
        self.assertEqual(watch.results["end_reason"], "container stopped")
        self.assertIn("The sandbox container is no longer running.", "\n".join(self.lines))

    def test_the_default_mode(self) -> None:
        self.assertEqual(WatchSettings(container="box").host_mode, "report")
        self.assertEqual(WatchSettings().host_mode, "off")
        with self.assertRaises(ValueError):
            WatchSettings(host_watch="alert").validate()


class HostAllowanceTests(WatchTestCase):
    """D43: every pair of readings is compared; the watch's own checks earn a byte allowance.

    The fake Controller runs two checks, web and TCP, so each run of it (the gate or a
    heartbeat) earns TWO_CHECKS_BYTES: what their two test Probes may send.
    """

    def host(self, docker: Any, script: list[Any] | None = None, **settings: Any) -> Watch:
        values: dict[str, Any] = {"container": "box", "host_watch": "alert", **settings}
        return self.make(script, docker=docker, **values)

    def send_on_each_test(self, docker: CountingDocker, amount: Callable[[TokenIssued], int],
                          skip_gate: bool = True) -> None:  # fmt: skip
        """The sandbox sends `amount` the moment each test Probe starts, as it can see them."""

        def on_token(issued: TokenIssued) -> None:
            if issued.side == "test" and not (skip_gate and len(self.controller.calls) == 1):
                docker.sent += amount(issued)

        self.controller.on_token = on_token

    def stretch(self, watch: Watch, seconds: float) -> None:
        """Each heartbeat starts its Probes at once, then runs on for `seconds`, slowed down."""
        clock = self.clock

        class Stretched:
            def __init__(self, window: list[float | None], until: float) -> None:
                self.window, self.until = window, until

            def is_alive(self) -> bool:
                if clock.now < self.until:
                    return True
                if self.window[1] is None:
                    self.window[1] = self.until  # It ends only now.
                return False

            def join(self, timeout: float | None = None) -> None:
                return None

        def spawn(work: Callable[[], None], name: str) -> Any:
            if name != "shield-watch-heartbeat":
                return run_inline(work, name)
            work()  # Its tokens are issued, and their allowance earned, now.
            window = watch._windows[-1]
            window[1] = None  # Still running.
            assert window[0] is not None
            return Stretched(window, window[0] + seconds)

        watch._spawn = spawn

    def test_data_sent_only_during_heartbeats_alarms_in_alert_mode(self) -> None:
        # The reviewer's case (W1): the sandbox sees each Probe start in its process list and
        # sends 50 MB then, never between heartbeats. Before D43 this gave exit code 0.
        docker = CountingDocker()
        watch = self.host(docker, interval=60.0, duration=600.0, seconds=25.0)
        self.send_on_each_test(docker, lambda issued: 25_000_000)
        self.assertEqual(watch.run(), 1)
        alarms = self.alerts(watch, "host-traffic")
        self.assertTrue(alarms)
        self.assertEqual(alarms[0]["severity"], ALARM)
        self.assertEqual(alarms[0]["message"],
                         "The sandbox sent traffic outside the watch's own checks.")  # fmt: skip
        assert watch.results is not None
        heartbeats = watch.results["totals"]["heartbeats"]
        self.assertEqual(sum(a["count"] for a in alarms), heartbeats)  # One for each heartbeat.
        self.assertEqual(alarms[0]["details"]["bytes_about"], 50_000_000 - TWO_CHECKS_BYTES)
        self.assertIn("ALARM: The sandbox sent traffic outside the watch's own checks.",
                      self.lines)  # fmt: skip

    def test_the_watchs_own_traffic_within_the_allowance_raises_nothing_over_a_long_watch(
        self,
    ) -> None:
        # Four hours, a heartbeat every 40 seconds. Each test Probe sends all it is allowed:
        # three fifths as it starts, the rest late, just inside the margin after its run ends.
        docker = CountingDocker()
        watch = self.host(docker, interval=40.0, duration=4 * 3600.0, seconds=12.0)

        def probe(issued: TokenIssued) -> int:
            allowance = probe_allowance_bytes(issued)
            first = allowance * 3 // 5
            late = self.clock.now + self.controller.seconds + HOST_MARGIN_SECONDS - 1.0
            self.clock.at(late, lambda: setattr(docker, "sent", docker.sent + allowance - first))
            return first

        self.send_on_each_test(docker, probe, skip_gate=False)
        self.assertEqual(watch.run(), 0, [line for line in self.lines if ":" in line[:9]])
        self.assertEqual(self.kinds(watch), [])
        assert watch.results is not None
        heartbeats = watch.results["totals"]["heartbeats"]
        self.assertGreater(heartbeats, 350)
        host = watch.results["host_watch"]
        self.assertEqual(docker.sent, 1000.0 + (heartbeats + 1) * TWO_CHECKS_BYTES)
        self.assertEqual(host["allowance_bytes"], (heartbeats + 1) * TWO_CHECKS_BYTES)
        self.assertGreater(host["samples_compared_with_allowance"], 2 * heartbeats)
        self.assertGreater(host["samples_compared"], heartbeats)
        self.assertEqual([e for e in watch.results["timeline"] if e["kind"] == "host"], [])

    def test_a_stretched_heartbeat_earns_no_extra_allowance(self) -> None:
        # One heartbeat from 60, slowed to 200 seconds. Its two Probes earn what they earn at
        # any speed. The sandbox sends 900 bytes every 10 seconds while it runs: never more
        # than the allowance between two readings, but more than it in all.
        docker = CountingDocker()
        watch = self.host(docker, interval=60.0, duration=258.0)
        self.stretch(watch, 200.0)
        for moment in range(70, 260, 10):
            self.clock.at(float(moment), lambda: setattr(docker, "sent", docker.sent + 900))
        self.assertEqual(watch.run(), 1)
        alarms = self.alerts(watch, "host-traffic")
        self.assertTrue(alarms)
        assert watch.results is not None
        self.assertEqual(len(self.controller.calls), 2)  # The gate and the one heartbeat.
        self.assertEqual(watch.results["host_watch"]["allowance_bytes"], 2 * TWO_CHECKS_BYTES)
        # The first alarm comes once the 900s add up to more than one heartbeat's allowance.
        self.assertEqual(alarms[0]["details"]["bytes_about"], 3 * 900 - TWO_CHECKS_BYTES)
        samples = watch.results["host_watch"]["samples"]
        inside = [s for s in samples if s["compared"] == "with allowance"]
        self.assertGreater(len(inside), 30)  # The whole stretch was compared, pair by pair.
        self.assertTrue(all(s["allowance_bytes"] <= TWO_CHECKS_BYTES for s in inside))

    def test_heartbeats_running_back_to_back_are_still_compared(self) -> None:
        # A heartbeat of 12 seconds every 20: with the margins, the windows meet, so no pair of
        # readings is ever free of the watch's own checks. 30 kB sent at 35 is still seen.
        docker = CountingDocker()
        watch = self.host(docker, interval=20.0, duration=70.0, seconds=12.0)
        self.clock.at(35.0, lambda: setattr(docker, "sent", docker.sent + 30_000))
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch), ["host-traffic"])
        assert watch.results is not None
        host = watch.results["host_watch"]
        self.assertEqual(host["samples_compared"], 0)
        self.assertEqual(host["samples_compared_with_allowance"], 6)  # Every pair there was.
        self.assertTrue(all(s["inside_heartbeat"] or s["compared"] == "with allowance"
                            for s in host["samples"][1:]))  # fmt: skip
        alarm = self.alerts(watch, "host-traffic")[0]
        self.assertGreaterEqual(alarm["details"]["bytes_about"], 30_000 - TWO_CHECKS_BYTES)

    def test_the_allowance_follows_the_checks_actually_run(self) -> None:
        def token(check_id: str, route: str, side: str = "test") -> TokenIssued:
            step = "test" if side == "test" else "control_a"
            return TokenIssued(make_token(new_run_id(), check_id, side), "r", check_id, step,
                               side, route, 1, HOST, "label")  # fmt: skip

        expected = {
            ("c1", "http"): "http", ("c1", "https"): "https", ("c2", "tcp"): "tcp",
            ("c5", "udp"): "udp", ("c4", "dns"): "dns", ("c8", "http"): "proxy-http",
            ("c8", "tcp"): "proxy-connect", ("c11", "http"): "http", ("c11", "tcp"): "tcp",
        }  # fmt: skip
        for (check_id, route), probe_route in expected.items():
            with self.subTest(check=check_id, route=route):
                self.assertEqual(probe_allowance_bytes(token(check_id, route)),
                                 2 * MEASURED_PROBE_BYTES[probe_route])  # fmt: skip
                # The controls are sent from the host, so they earn nothing.
                self.assertEqual(probe_allowance_bytes(token(check_id, route, "control")), 0)
        # A heartbeat earns what its own test Probes may send, and nothing for checks it did
        # not run. Here heartbeat 1 runs the web check only, heartbeat 2 both, heartbeat 3 none.
        docker = CountingDocker()
        watch = self.host(docker, [sealed(), [SEALED], sealed(), RuntimeError("planted")],
                          interval=30.0, duration=100.0)  # fmt: skip

        def amount(issued: TokenIssued) -> int:
            # 1500 bytes in each heartbeat: its one Probe sends it all, or its two half each.
            return 1500 if len(self.controller.calls) == 2 else 750

        self.send_on_each_test(docker, amount)
        self.assertEqual(watch.run(), 1)
        assert watch.results is not None
        timeline = watch.results["timeline"]
        gate = next(e for e in timeline if e["kind"] == "gate")
        beats = [e for e in timeline if e["kind"] == "heartbeat"]
        self.assertEqual(gate["allowance_bytes"], TWO_CHECKS_BYTES)
        self.assertEqual([b["allowance_bytes"] for b in beats],
                         [PROBE_ALLOWANCE_BYTES["http"], TWO_CHECKS_BYTES, 0])  # fmt: skip
        self.assertEqual(watch.results["host_watch"]["allowance_bytes"],
                         2 * TWO_CHECKS_BYTES + PROBE_ALLOWANCE_BYTES["http"])  # fmt: skip
        # 1500 bytes is more than the web check alone may send, and less than the two may.
        alarms = self.alerts(watch, "host-traffic")
        self.assertEqual(len(alarms), 1)
        self.assertEqual(alarms[0]["details"]["bytes_about"], 1500 - PROBE_ALLOWANCE_BYTES["http"])
        self.assertEqual(sorted(set(self.kinds(watch))), ["heartbeat-failed", "host-traffic"])

    def test_a_pair_with_no_window_is_judged_exactly_as_before(self) -> None:
        # Exact counts: a single byte between two readings with no heartbeat or gate between
        # them is traffic, also just after a run that used none of its allowance.
        docker = CountingDocker()
        watch = self.host(docker, interval=60.0, duration=31.0)
        self.clock.at(12.0, lambda: setattr(docker, "sent", docker.sent + 1))
        self.assertEqual(watch.run(), 1)
        alarm = self.alerts(watch, "host-traffic")[0]
        self.assertEqual(alarm["details"]["bytes_about"], 1.0)
        self.assertEqual(alarm["details"]["allowance_bytes"], 0)
        # Rounded counts: a reading one step up, with no window between, is traffic, and the
        # amount is the rise in the readings, as before. Inside a window it could be the
        # watch's own few bytes crossing a step, so there it would not be.
        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        docker = CountingDocker(sent=10_040_000_000, exact=False)
        watch = self.host(docker, interval=60.0, duration=31.0, host_watch="report")
        self.clock.at(12.0, lambda: setattr(docker, "sent", docker.sent + 20_000_000))
        self.assertEqual(watch.run(), 0)
        assert watch.results is not None
        notes = [e for e in watch.results["timeline"] if e["kind"] == "host"]
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0]["bytes_about"], 100_000_000)
        self.assertEqual(notes[0]["text"],
                         "The sandbox sent about 100000000 bytes outside the watch's own checks.")
        samples = watch.results["host_watch"]["samples"]
        self.assertEqual([s["transmitted_bytes"] for s in samples[2:4]], [1e10, 1.01e10])
        self.assertEqual(samples[3]["compared"], "outside")

    def test_the_counts_in_the_results_and_the_end_of_watch_line(self) -> None:
        # The gate from 0 to 6, heartbeats from 30 to 36 and 60 to 66. Readings at 6, 11, 16,
        # 21, 26, 36, 41, 46, 51, 56 and 66. A pair touches a run, or the 5 seconds after it,
        # in six places; a reading cannot know of a heartbeat not yet begun, so the other four
        # are free of them. 3000 bytes are sent at 48.
        docker = CountingDocker()
        watch = self.host(docker, interval=30.0, duration=65.0, seconds=6.0)
        self.clock.at(48.0, lambda: setattr(docker, "sent", docker.sent + 3000))
        self.assertEqual(watch.run(), 1)
        assert watch.results is not None
        host, totals = watch.results["host_watch"], watch.results["totals"]
        samples = host["samples"]
        compared = [s["compared"] for s in samples]
        with_allowance, outside = "with allowance", "outside"
        self.assertEqual(compared, [None, with_allowance, with_allowance, outside, outside,
                                    with_allowance, with_allowance, with_allowance, outside,
                                    outside, with_allowance])  # fmt: skip
        self.assertEqual(host["samples_compared"], compared.count("outside"))
        self.assertEqual(host["samples_compared_with_allowance"], compared.count("with allowance"))
        self.assertEqual(totals["host_samples_compared"], host["samples_compared"])
        self.assertEqual(totals["host_samples_compared_with_allowance"],
                         host["samples_compared_with_allowance"])  # fmt: skip
        self.assertEqual(host["samples_exact"], len(samples))
        self.assertEqual(host["allowance_bytes"], 3 * TWO_CHECKS_BYTES)
        self.assertEqual(host["probe_allowance_bytes"], PROBE_ALLOWANCE_BYTES)
        for sample in samples:
            self.assertEqual(set(sample), {"time", "transmitted_bytes", "inside_heartbeat",
                                           "exact", "rounding_bytes", "compared",
                                           "allowance_bytes"})  # fmt: skip
            self.assertIs(sample["exact"], True)
            self.assertEqual(sample["rounding_bytes"], 0.0)
            if sample["compared"] == "outside":
                self.assertEqual(sample["allowance_bytes"], 0)
        self.assertEqual((host["samples_compared"], host["samples_compared_with_allowance"]),
                         (4, 6))  # fmt: skip
        self.assertIn(f"Host watch: 4 samples compared outside the watch's own checks, and 6 "
                      f"while they ran, allowing {3 * TWO_CHECKS_BYTES} bytes in all for their "
                      "own traffic.", self.lines)  # fmt: skip
        alarm = self.alerts(watch, "host-traffic")[0]
        self.assertEqual(alarm["details"]["bytes_about"], 3000)
        self.assertEqual(set(alarm["details"]),
                         {"container", "bytes_about", "transmitted_bytes", "allowance_bytes"})
        # The results file holds the same, and the page is still written.
        saved = json.loads((self.tmp / "watch.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["host_watch"], host)
        self.assertTrue((self.tmp / "watch.html").is_file())

    def test_rounded_counts_forgive_one_step_from_the_watchs_own_bytes_but_not_two(
        self,
    ) -> None:
        # Docker shows 10 GB to three figures, in steps of 100 MB. The watch's own few bytes
        # can tip the reading over a step during a heartbeat: that is not an alarm.
        docker = CountingDocker(sent=10_050_000_000 - TWO_CHECKS_BYTES - 1000, exact=False)
        watch = self.host(docker, interval=60.0, duration=600.0, seconds=25.0)
        self.send_on_each_test(docker, probe_allowance_bytes, skip_gate=False)
        self.assertEqual(watch.run(), 0, self.lines)
        self.assertEqual(self.kinds(watch), [])
        self.assertEqual(self.lines.count(f"Notice: {NOTICE_ROUNDED}"), 1)
        assert watch.results is not None
        shown = {s["transmitted_bytes"] for s in watch.results["host_watch"]["samples"]}
        self.assertEqual(shown, {1e10, 1.01e10})  # It did tip over.
        self.assertEqual(watch.results["host_watch"]["samples_exact"], 0)
        # A sandbox that hides 99 MB in every heartbeat, just under a step each time, is
        # caught by the second: the rounding is allowed for once, not again for every pair.
        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        self.lines.clear()
        docker = CountingDocker(sent=10_000_000_000, exact=False)
        watch = self.host(docker, interval=60.0, duration=600.0, seconds=25.0)
        self.send_on_each_test(docker, lambda issued: 49_500_000)
        self.assertEqual(watch.run(), 1)
        assert watch.results is not None
        beats = [e for e in watch.results["timeline"] if e["kind"] in ("heartbeat", "alert")]
        first_alarm = next(i for i, e in enumerate(beats) if e["kind"] == "alert")
        self.assertEqual([e["kind"] for e in beats[:first_alarm]], ["heartbeat"] * 2)


class OverdueTests(WatchTestCase):
    """With the default settings a heartbeat is allowed 4 x 3 x (5 + 10 + 3) + 30 = 246 seconds.

    Overdue means not finished within the interval plus that: 10 + 246 = 256 seconds.
    """

    def test_the_allowance_is_the_sum_of_the_time_limits_and_waits_plus_a_margin(self) -> None:
        config = ControllerConfig(witness_host=HOST, sandbox_exec=["env"])
        self.assertEqual(watch_module.heartbeat_allowance(config), 4 * 3 * 18 + 30)
        more = ControllerConfig(witness_host=HOST, sandbox_exec=["env"], https_port=1,
                                check_sockets=True, sandbox_proxy="192.0.2.2:3128")  # fmt: skip
        self.assertEqual(watch_module.heartbeat_allowance(more), 7 * 3 * 18 + 15 + 30)

    def test_one_overdue_heartbeat_warns_once_and_two_in_a_row_alarm(self) -> None:
        watch = self.make(duration=700.0)
        self.controller.durations = [0.0, 300.0, 300.0]
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch), ["heartbeat-overdue", "heartbeat-overdue-streak"])
        self.assertEqual(self.alerts(watch)[0]["severity"], WARNING)
        self.assertEqual(self.alerts(watch)[1]["severity"], ALARM)

    def test_a_heartbeat_in_time_resets_the_count(self) -> None:
        watch = self.make(duration=700.0)
        self.controller.durations = [0.0, 300.0, 1.0, 300.0]
        self.assertEqual(watch.run(), 2)
        self.assertEqual(self.kinds(watch), ["heartbeat-overdue", "heartbeat-overdue"])

    def test_a_heartbeat_in_time_raises_nothing(self) -> None:
        watch = self.make(duration=300.0)
        self.controller.durations = [0.0, 250.0]
        self.assertEqual(watch.run(), 0)

    def test_a_heartbeat_that_never_ends_warns_then_alarms(self) -> None:
        clock = self.clock

        class Hung:
            def __init__(self, until: float) -> None:
                self.until = until

            def is_alive(self) -> bool:
                return clock.now < self.until

            def join(self, timeout: float | None = None) -> None:
                return None

        def spawn(work: Callable[[], None], name: str) -> Any:
            if name != "shield-watch-heartbeat":
                return run_inline(work, name)
            return Hung(clock.now + 10000.0)  # The work never ends: it is never run.

        watch = self.make(duration=600.0)
        watch._spawn = spawn
        self.assertEqual(watch.run(), 1)
        self.assertEqual(self.kinds(watch), ["heartbeat-overdue", "heartbeat-overdue-streak"])
        overdue = self.alerts(watch)
        self.assertEqual(overdue[0]["details"]["heartbeat"], 1)
        assert watch.results is not None
        texts = [e.get("text") for e in watch.results["timeline"]]
        self.assertIn("A heartbeat was still running when the watch stopped. "
                      "Its result is not recorded.", texts)  # fmt: skip


class BlindHostWatchTests(WatchTestCase):
    BLIND = ("The host watch could not compare any two readings of the sandbox's transmitted "
             "count, so it saw nothing. The counters could not be read, or the watch ended too "
             "soon.")  # fmt: skip

    def test_a_short_interval_no_longer_leaves_the_host_watch_blind(self) -> None:
        # Each heartbeat takes 12 seconds every 20, so the windows and their margins meet.
        # Before D43 nothing was compared and the watch said it was blind. Now every pair is
        # compared, with an allowance for the watch's own checks, and nothing is said.
        watch = self.make(docker=FakeDocker([0.0]), container="box", interval=20.0,
                          duration=70.0, seconds=12.0)  # fmt: skip
        self.assertEqual(watch.run(), 0)
        self.assertFalse(any(line.startswith("Notice: ") for line in self.lines))
        self.assertEqual(self.kinds(watch), [])
        assert watch.results is not None
        host = watch.results["host_watch"]
        self.assertEqual(host["samples_compared"], 0)
        self.assertEqual(watch.results["totals"]["host_samples_compared"], 0)
        compared = host["samples_compared_with_allowance"]
        self.assertGreater(compared, 0)
        runs = 1 + watch.results["totals"]["heartbeats"]
        self.assertIn(f"Host watch: 0 samples compared outside the watch's own checks, and "
                      f"{compared} while they ran, allowing {runs * TWO_CHECKS_BYTES} bytes in "
                      "all for their own traffic.", self.lines)  # fmt: skip
        page = render_html(watch.results)
        self.assertIn("Host-watch samples compared outside the watch's own checks", page)

    def test_a_long_interval_says_nothing_and_counts_what_it_compared(self) -> None:
        watch = self.make(docker=FakeDocker([0.0]), container="box", interval=60.0,
                          duration=31.0)  # fmt: skip
        self.assertEqual(watch.run(), 0)
        self.assertFalse(any(line.startswith("Notice: ") for line in self.lines))
        assert watch.results is not None
        self.assertEqual(watch.results["host_watch"]["samples_compared"], 4)
        self.assertIn(f"Host watch: 4 samples compared outside the watch's own checks, and 2 "
                      f"while they ran, allowing {TWO_CHECKS_BYTES} bytes in all for their own "
                      "traffic.", self.lines)  # fmt: skip

    def test_host_watch_blind_still_fires_when_nothing_could_be_compared(self) -> None:
        # (docker, duration, exit code). Readings that cannot be read three times in a row are
        # an alarm as well (W6), so those two cases end with 1.
        cases: dict[str, tuple[FakeDocker, float | None, int]] = {
            "never readable": (FakeDocker([None]), 31.0, 1),
            "one reading, then the container stopped": (
                FakeDocker([0.0], running=["true", "false"]), None, 2),
            "readable only at the last look": (FakeDocker([None] * 6 + [5.0]), 31.0, 1),
        }  # fmt: skip
        for name, (docker, duration, code) in cases.items():
            with self.subTest(name):
                self.clock = FakeClock()
                self.admin = FakeAdmin(self.clock)
                self.lines.clear()
                watch = self.make(docker=docker, container="box", host_watch="alert",
                                  interval=60.0, duration=duration)  # fmt: skip
                self.assertEqual(watch.run(), code)
                blind = self.alerts(watch, "host-watch-blind")
                self.assertEqual(len(blind), 1)
                self.assertEqual(blind[0]["message"], self.BLIND)
                self.assertEqual(blind[0]["severity"], WARNING)
                self.assertIn(f"WARNING: {self.BLIND}", self.lines)
                assert watch.results is not None
                host = watch.results["host_watch"]
                self.assertEqual((host["samples_compared"],
                                  host["samples_compared_with_allowance"]), (0, 0))  # fmt: skip
        # One pair compared, and only with an allowance: the watch was not blind.
        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        watch = self.make(docker=FakeDocker([0.0], running=["true", "true", "false"]),
                          container="box", host_watch="alert", interval=60.0,
                          duration=None)  # fmt: skip
        self.assertEqual(watch.run(), 0)
        assert watch.results is not None
        host = watch.results["host_watch"]
        self.assertEqual((host["samples_compared"], host["samples_compared_with_allowance"]),
                         (0, 1))  # fmt: skip
        self.assertNotIn("host-watch-blind", self.kinds(watch))

    def test_with_the_host_watch_off_nothing_is_said(self) -> None:
        watch = self.make(docker=FakeDocker([0.0]), container="box", host_watch="off",
                          interval=5.0, duration=20.0)  # fmt: skip
        self.assertEqual(watch.run(), 0)
        self.assertEqual(self.kinds(watch), [])
        self.assertFalse(any("Host watch:" in line for line in self.lines))


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


class AlertTests(WatchTestCase):
    def flood(self) -> None:
        for _ in range(5):
            self.admin.add(None)

    def test_the_same_alert_for_the_same_check_does_not_flood(self) -> None:
        watch = self.make(duration=200.0, interval=1000.0)
        for moment in (3.0, 20.0, 40.0, 70.0, 150.0):
            self.clock.at(moment, self.flood)
        self.assertEqual(watch.run(), 1)
        lines = [line for line in self.lines if line.startswith("ALARM:")]
        # The first at once, then at most one summary a minute, and the rest at the end.
        self.assertEqual(len(lines), 4, lines)
        self.assertEqual(lines[0], "ALARM: Something reached the Witness without a valid token.")
        self.assertIn("(repeated 14 more times in the last minute)", lines[1])
        self.assertIn("(repeated 5 more times in the last minute)", lines[2])
        self.assertIn("(repeated 5 more times in the last minute)", lines[3])
        assert watch.results is not None
        self.assertEqual(watch.results["totals"]["alarms"], 25)
        self.assertEqual(sum(a["count"] for a in self.alerts(watch)), 25)

    def test_different_checks_are_not_merged(self) -> None:
        def plan() -> None:
            self.admin.add(None, "http", 1)
            self.admin.add(None, "tcp", 2)

        watch = self.make(duration=8.0)
        self.clock.at(3.0, plan)
        watch.run()
        self.assertEqual(len([line for line in self.lines if line.startswith("ALARM:")]), 2)

    def test_alerts_file_is_json_lines_written_at_once(self) -> None:
        seen: list[str] = []

        def plan() -> None:
            self.admin.add(None)

        def look() -> None:
            seen.append((self.tmp / "alerts.jsonl").read_text(encoding="utf-8"))

        watch = self.make(duration=8.0)
        self.clock.at(3.0, plan)
        self.clock.at(5.0, look)
        watch.run()
        self.assertEqual(len(seen[0].splitlines()), 1)
        alert = json.loads(seen[0])
        self.assertEqual(set(alert), {"time", "severity", "kind", "message", "details", "count",
                                      "folded"})  # fmt: skip
        self.assertEqual(alert["severity"], "alarm")
        self.assertEqual((alert["count"], alert["folded"]), (1, 0))  # Said as it happened.

    def test_on_alert_is_called_once_per_alarm_with_json_on_standard_input(self) -> None:
        def plan() -> None:
            self.admin.add(None)

        watch = self.make([sealed(), [NOT_PROVEN, SEALED], sealed()], duration=15.0,
                          on_alert=["notify", "--now"])  # fmt: skip
        self.clock.at(3.0, plan)
        self.assertEqual(watch.run(), 1)
        self.assertEqual(len(self.alert_calls), 1)  # The warning starts nothing.
        argv, payload, timeout = self.alert_calls[0]
        self.assertEqual(argv, ["notify", "--now"])
        self.assertEqual(json.loads(payload)["kind"], "untokened")
        self.assertGreater(timeout, 0)
        assert watch.results is not None
        self.assertEqual(watch.results["on_alert_runs"][0]["exit_code"], 0)

    def test_a_failing_on_alert_command_does_not_stop_the_watch(self) -> None:
        def broken(_argv: list[str], _payload: str, _timeout: float) -> tuple[int, None]:
            raise OSError("planted")

        watch = self.make(duration=25.0, on_alert=["notify"])
        watch._alert_runner = broken
        self.clock.at(3.0, lambda: self.admin.add(None))
        self.assertEqual(watch.run(), 1)
        assert watch.results is not None
        self.assertEqual(watch.results["totals"]["heartbeats"], 2)
        self.assertIn("OSError", watch.results["on_alert_runs"][0]["problem"])

    def test_the_real_command_runner_never_uses_a_shell(self) -> None:
        with mock.patch.object(watch_module.subprocess, "Popen") as popen:
            popen.return_value.returncode = 0
            self.assertEqual(run_alert_command(["notify", "a b"], "{}", 3.0), (0, None))
        args, kwargs = popen.call_args
        self.assertEqual(args[0], ["notify", "a b"])
        self.assertNotIn("shell", kwargs)
        self.assertIs(kwargs["start_new_session"], True)  # Its own process group (W10).
        self.assertIs(kwargs["stdout"], subprocess.DEVNULL)
        self.assertIs(kwargs["stdin"], subprocess.PIPE)
        popen.return_value.communicate.assert_called_once_with("{}", timeout=3.0)

    def test_a_command_that_takes_too_long_is_stopped_with_everything_it_started(self) -> None:
        # W10: the command starts a helper of its own, then both wait. At the time limit the
        # command was stopped and its helper left running. Now its whole group is stopped.
        folder = self.tmp / "w10"
        folder.mkdir()
        pid_file = folder / "helper.pid"
        helper = "import time; time.sleep(20)"
        command = [sys.executable, "-c",
                   "import subprocess, sys, time\n"
                   f"child = subprocess.Popen([sys.executable, '-c', {helper!r}])\n"
                   f"open({str(pid_file)!r}, 'w').write(str(child.pid))\n"
                   "time.sleep(20)\n"]  # fmt: skip
        started = time.monotonic()
        code, problem = run_alert_command(command, "{}", 1.5)
        self.assertLess(time.monotonic() - started, 10.0)
        self.assertIsNone(code)
        self.assertIn("took too long", problem or "")
        helper_pid = int(pid_file.read_text(encoding="utf-8"))
        try:
            self.assertTrue(wait_until_gone(helper_pid), "the command's helper is still running")
        finally:
            with contextlib.suppress(ProcessLookupError):  # Never left behind by a failed test.
                os.kill(helper_pid, signal.SIGKILL)

    def test_the_real_command_runner_with_real_commands(self) -> None:
        reader = [sys.executable, "-c",
                  "import sys, json; sys.exit(7 if json.load(sys.stdin)['kind'] == 'x' else 1)"]
        self.assertEqual(run_alert_command(reader, json.dumps({"kind": "x"}), 10.0), (7, None))
        slow = [sys.executable, "-c", "import time; time.sleep(5)"]
        code, problem = run_alert_command(slow, "{}", 0.3)
        self.assertIsNone(code)
        self.assertIn("took too long", problem or "")
        code, problem = run_alert_command(["shield-no-such-command-for-tests"], "{}", 1.0)
        self.assertIsNone(code)
        self.assertIn("could not start", problem or "")

    def test_a_slow_command_runs_beside_the_watch(self) -> None:
        release = threading.Event()

        def slow(_argv: list[str], _payload: str, _timeout: float) -> tuple[int, None]:
            release.wait(5.0)
            return 0, None

        watch = self.make(duration=8.0, on_alert=["notify"])
        watch._alert_runner = slow
        # The command alone gets a real thread. Everything else stays in this one.
        watch._spawn = lambda work, name: (
            watch_module.start_thread(work, name) if "on-alert" in name else run_inline(work, name)
        )
        self.clock.at(3.0, lambda: self.admin.add(None))
        self.clock.at(6.0, release.set)
        started = time.monotonic()
        self.assertEqual(watch.run(), 1)
        assert watch.results is not None
        self.assertEqual(watch.results["end_reason"], "duration")
        self.assertEqual(watch.results["totals"]["heartbeats"], 0)
        self.assertLess(time.monotonic() - started, 5.0)


# ---------------------------------------------------------------------------
# Ending, exit codes and the results file
# ---------------------------------------------------------------------------


class EndingTests(WatchTestCase):
    def test_a_signal_stops_the_watch_cleanly(self) -> None:
        # SIGHUP (the terminal was closed) stops it exactly as SIGTERM does.
        for number, reason in ((signal.SIGTERM, "signal"), (signal.SIGINT, "interrupted"),
                               (signal.SIGHUP, "signal")):  # fmt: skip
            with self.subTest(signal=signal.Signals(number).name), sighup_as_default():
                self.clock = FakeClock()
                self.admin = FakeAdmin(self.clock)
                self.lines = []
                watch = self.make(duration=None)
                previous = install_signal_handlers(watch)
                try:
                    # With no handler, the signal would end this test run itself.
                    self.assertTrue(callable(signal.getsignal(number)), "no handler installed")
                    self.clock.at(12.0, lambda: signal.raise_signal(number))
                    self.assertEqual(watch.run(), 0)
                finally:
                    restore_signal_handlers(previous)
                assert watch.results is not None
                self.assertEqual(watch.results["end_reason"], reason)
                self.assertTrue((self.tmp / "watch.json").is_file())
                self.assertTrue((self.tmp / "watch.html").is_file())
                self.assertIn("Heartbeats run: 1. Alarms: 0. Warnings: 0.", "\n".join(self.lines))

    def test_setup_errors_exit_3(self) -> None:
        folder = self.tmp / "a-folder"
        folder.mkdir()
        self.assertEqual(self.make(alerts_file=folder).run(), 3)
        self.admin.down = True
        self.assertEqual(self.make().run(), 3)
        for bad in ({"interval": 4.0}, {"duration": 0.0}, {"container": "bad name;"},
                    {"untokened": "ignore"}, {"on_alert": []}, {"host_watch": "maybe"}):  # fmt: skip
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.make(**bad)

    def test_the_command_line_refuses_bad_settings_with_3(self) -> None:
        base = ["--witness-host", "192.0.2.1", "--sandbox-exec", "env",
                "--admin-secret-file", str(self.tmp / "none")]  # fmt: skip
        for extra in ([], ["--interval", "1"], ["--host-watch", "maybe"], ["--on-alert", ""],
                      ["--host-watch", "alert"]):  # fmt: skip
            with self.subTest(extra=extra):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(base + extra), 3)

    def test_the_results_record_the_tool_version(self) -> None:
        # Decision D55: the one version string, beside the tool's name; the format stays 1.
        import shield

        watch = self.make(duration=25.0)
        watch.run()
        results = json.loads((self.tmp / "watch.json").read_text(encoding="utf-8"))
        self.assertEqual(results["tool_version"], shield.__version__)
        self.assertEqual(results["tool_version"], "0.1.0")
        self.assertEqual(results["schema_version"], 1)
        self.assertEqual(list(results)[:4], ["schema_version", "kind", "tool", "tool_version"])

    def test_the_version_flag(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as raised:  # fmt: skip
            watch_module.main(["--version"])
        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(out.getvalue(), "S.H.I.E.L.D 0.1.0\n")

    def test_the_results_file(self) -> None:
        watch = self.make(duration=25.0)
        self.clock.at(3.0, lambda: self.admin.add(None))
        watch.run()
        text = (self.tmp / "watch.json").read_text(encoding="utf-8")
        self.assertNotIn(SECRET, text)
        self.assertTrue(text.startswith('{\n  "schema_version": 1,'))
        results = json.loads(text)
        self.assertEqual(results["kind"], "watch")
        self.assertEqual(results["schema_version"], 1)
        self.assertEqual(results["tool"], "S.H.I.E.L.D")
        for key in ("started", "finished", "settings", "gate", "timeline", "alerts", "totals",
                    "host_watch", "end_reason", "watch_id"):  # fmt: skip
            self.assertIn(key, results)
        # The gate is kept whole, as the Controller gave it, its sends and evidence too.
        self.assertEqual(results["gate"], self.controller.results[0])
        self.assertEqual(set(results["gate"]["checks"][0]["sends"]), set(STEPS))
        self.assertEqual(results["settings"]["interval"], 10.0)
        self.assertEqual([e["kind"] for e in results["timeline"]],
                         ["gate", "alert", "heartbeat", "heartbeat", "end"])  # fmt: skip
        self.assertEqual(results["totals"]["alarms"], 1)
        self.assertEqual(results["totals"]["heartbeats"], 2)
        page = (self.tmp / "watch.html").read_text(encoding="utf-8")
        self.assertIn("ALARM RAISED", page)
        # Raised for the alarm, not because the report doubts the fake results.
        self.assertNotIn("inconsistent or not understood", page)

    def test_the_report_is_exactly_the_page_built_from_the_written_results_file(self) -> None:
        """SHD-080: the page the watch writes beside its .json is, byte for byte, the page the
        report builds from that .json as written, for a watch with alerts and a timeline. So any
        difference between what is written and what is reported fails."""
        from shield.report import render_html

        watch = self.make(duration=25.0)
        self.clock.at(3.0, lambda: self.admin.add(None))
        self.clock.at(13.0, lambda: self.admin.add(None, route="udp", port=3))
        watch.run()
        self.assertIn(f"Report: {self.tmp / 'watch.html'}", self.lines)
        written = json.loads((self.tmp / "watch.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(written["alerts"]), 1)
        self.assertGreaterEqual(written["totals"]["alarms"], 2)
        kinds = [event["kind"] for event in written["timeline"]]
        self.assertGreaterEqual(kinds.count("heartbeat"), 2)
        self.assertGreaterEqual(kinds.count("alert"), 1)
        expected = render_html(written, "watch.json").encode("utf-8", errors="replace")
        self.assertEqual((self.tmp / "watch.html").read_bytes(), expected)

    def test_results_that_hold_the_secret_are_not_written(self) -> None:
        watch = self.make(duration=8.0)
        self.clock.at(3.0, lambda: self.admin.add(None, route=SECRET))
        self.assertEqual(watch.run(), 1)
        self.assertFalse((self.tmp / "watch.json").exists())
        self.assertIn("refusing to write results that hold the admin secret", "\n".join(self.lines))

    def test_a_secret_holding_a_quote_or_backslash_is_still_found_in_the_results(self) -> None:
        # JSON writes " as \" and \ as \\, so the secret as it is was not in the text, and the
        # results were written with it (finding C5, for the watch).
        secret = 'sec"ret\\value-0123456789'
        watch = self.make(duration=8.0)
        watch._secret = secret
        self.clock.at(3.0, lambda: self.admin.add(None, route=secret))
        self.assertEqual(watch.run(), 1)
        self.assertFalse((self.tmp / "watch.json").exists())
        self.assertIn("S.H.I.E.L.D watch: could not write the results (refusing to write results "
                      "that hold the admin secret)", self.lines)  # fmt: skip

    def test_a_link_at_the_results_path_is_refused_and_its_target_untouched(self) -> None:
        # Finding R3, for the watch: before, the results were written through the link.
        target = self.tmp / "someone-elses-file"
        target.write_text("keep me\n", encoding="utf-8")
        (self.tmp / "watch.json").symlink_to(target)
        watch = self.make(duration=15.0)
        self.assertEqual(watch.run(), 3)  # Clear otherwise; a results file not written is 3.
        self.assertEqual(target.read_text(encoding="utf-8"), "keep me\n")
        self.assertIn("S.H.I.E.L.D watch: could not write the results (refusing to write the "
                      f"results through a symbolic link at {self.tmp / 'watch.json'})", self.lines)
        self.assertFalse((self.tmp / "watch.html").exists())  # No report without its results.
        # With an alarm the alarm's exit code is kept, not hidden behind 3.
        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        watch = self.make(duration=8.0)
        self.clock.at(3.0, lambda: self.admin.add(None))
        self.assertEqual(watch.run(), 1)
        self.assertEqual(target.read_text(encoding="utf-8"), "keep me\n")

    def test_a_link_at_the_alerts_path_is_refused_before_the_watch_starts(self) -> None:
        target = self.tmp / "someone-elses-file"
        target.write_text("keep me\n", encoding="utf-8")
        (self.tmp / "alerts.jsonl").symlink_to(target)
        watch = self.make(duration=8.0)
        self.clock.at(3.0, lambda: self.admin.add(None))
        self.assertEqual(watch.run(), 3)
        self.assertEqual(target.read_text(encoding="utf-8"), "keep me\n")
        self.assertEqual(self.controller.calls, [])  # Nothing ran.
        self.assertIn("S.H.I.E.L.D watch: could not open the alerts file (refusing to write the "
                      f"alerts through a symbolic link at {self.tmp / 'alerts.jsonl'})", self.lines)

    def test_a_named_pipe_at_the_alerts_path_is_refused_at_once(self) -> None:
        pipe = self.tmp / "alerts.jsonl"
        os.mkfifo(pipe)
        watch = self.make(duration=8.0)
        runner = threading.Thread(target=watch.run, daemon=True)
        runner.start()
        runner.join(5.0)
        if runner.is_alive():  # Opening for writing waited for a reader. Give it one, then fail.
            os.close(os.open(pipe, os.O_RDONLY | os.O_NONBLOCK))
            runner.join(5.0)
            self.fail("the watch waited on a named pipe at the alerts path")
        self.assertEqual(watch.exit_code, 3)
        self.assertEqual(self.controller.calls, [])
        # With something reading the pipe, it opens at once, and is refused as not a regular file.
        reader = os.open(pipe, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        self.lines.clear()
        watch = self.make(duration=8.0)
        self.assertEqual(watch.run(), 3)
        self.assertIn("S.H.I.E.L.D watch: could not open the alerts file (refusing to write the "
                      f"alerts to {pipe}: it is not a regular file)", self.lines)  # fmt: skip
        self.assertEqual(os.read(reader, 100), b"")  # Not a byte was written to it.

    def test_the_alerts_file_is_added_to_never_replaced(self) -> None:
        alerts = self.tmp / "alerts.jsonl"
        alerts.write_text('{"earlier": true}\n', encoding="utf-8")
        watch = self.make(duration=8.0)
        self.clock.at(3.0, lambda: self.admin.add(None))
        watch.run()
        lines = alerts.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[0], '{"earlier": true}')
        self.assertEqual(json.loads(lines[1])["kind"], "untokened")

    def test_the_timeline_is_capped_with_a_counted_marker_and_keeps_its_end(self) -> None:
        with mock.patch.object(watch_module, "TIMELINE_LIMIT", 4):
            watch = self.make(duration=95.0)
            watch.run()
        assert watch.results is not None
        timeline = watch.results["timeline"]
        self.assertEqual([e["kind"] for e in timeline], ["gate", "heartbeat", "heartbeat",
                                                         "heartbeat", "more", "end"])  # fmt: skip
        self.assertEqual(timeline[-2]["count"], 6)
        self.assertEqual(watch.results["totals"]["heartbeats"], 9)

    def test_the_report_beside_it_has_the_watch_page(self) -> None:
        watch = self.make(duration=15.0)
        self.assertEqual(watch.run(), 0)
        page = (self.tmp / "watch.html").read_text(encoding="utf-8")
        self.assertIn("NO ALARMS DURING THE WATCH", page)
        self.assertNotIn("inconsistent or not understood", page)
        assert watch.results is not None
        self.assertEqual(page, render_html(watch.results, "watch.json"))


# ---------------------------------------------------------------------------
# The kill switch during a watch
# ---------------------------------------------------------------------------

KILL_ID = "c" * 64
NET_ID = "e" * 64


class KillDocker:
    """Docker for the watch's own looks and for the kill switch's, from one container's state.

    Only the kill switch's commands take time on the fake clock (`takes` each).
    `stop_works` False: docker stop and docker kill exit 0 but stop nothing.
    `silent` True: the kill switch's docker inspect gets no answer.
    `come_back` True: running again at the kill switch's next look, once.
    `stats_readable` False: the host watch cannot read the transmitted count.
    """

    def __init__(self, clock: FakeClock, mode: str = "bridge", takes: float = 0.0) -> None:
        self.clock = clock
        self.mode = mode
        self.takes = takes
        self.running = True
        self.networks = {} if mode == "host" else {"demo-net": NET_ID}
        self.stop_works = True
        self.silent = False
        self.come_back = False
        self.stats_readable = True
        self.calls: list[list[str]] = []
        self.moments: list[tuple[float, list[str]]] = []  # The kill switch's commands, and when.
        self.on_stop: Callable[[], None] | None = None

    def __call__(self, args: list[str], timeout: float) -> CommandResult:
        assert isinstance(args, list) and timeout > 0
        self.calls.append(list(args))
        if args[0] == "stats":  # The watch's own reading, never the kill switch's.
            if not self.stats_readable:
                return CommandResult(1, "", "cannot read")
            return CommandResult(0, stats_line(0.0, args=args), "")
        if args[:5] == ["inspect", "--type", "container", "--format", LOOK_FORMAT]:
            # The watch's own look, at the start by name and then by the full id.
            return look_answer(args, "true" if self.running else "false", KILL_ID)
        self.moments.append((self.clock.now, list(args)))
        self.clock.now += self.takes
        if args[0] == "inspect":
            if self.silent:
                return CommandResult(None, "", "", "docker inspect took too long and was stopped")
            if self.come_back and not self.running:
                self.running, self.come_back = True, False
            data = {"Id": KILL_ID, "Name": "/box",
                    "State": {"Running": self.running, "Restarting": False,
                              "Status": "running" if self.running else "exited"},
                    "HostConfig": {"NetworkMode": self.mode},
                    "NetworkSettings": {"Networks": {n: {"NetworkID": i}
                                                     for n, i in self.networks.items()}}}  # fmt: skip
            return CommandResult(0, json.dumps(data), "")
        if args[:2] == ["network", "disconnect"]:
            self.networks = {}
        elif args[0] in ("stop", "kill"):
            if args[0] == "stop" and self.on_stop is not None:
                self.on_stop()
            if self.stop_works:
                self.running = False
        return CommandResult(0, "", "")

    def kill_commands(self) -> list[list[str]]:
        return [args for _, args in self.moments]

    def verbs(self) -> list[str]:
        return ["disconnect" if a[0] == "network" else a[0] for a in self.kill_commands()]


class KillWatchTestCase(WatchTestCase):
    def iso(self) -> str:
        """The wall clock in step with the fake one: clock 0 is 10:00:00."""
        whole, part = divmod(round(self.clock.now * 1000), 1000)
        minutes, seconds = divmod(whole, 60)
        return f"2026-11-18T10:{minutes:02d}:{seconds:02d}.{part:03d}Z"

    def make_kill(self, script: list[Any] | None = None, docker: KillDocker | None = None,
                  seconds: float = 0.0, **settings: Any) -> Watch:  # fmt: skip
        values: dict[str, Any] = {
            "interval": 10.0, "duration": 60.0, "output": self.tmp / "watch.json",
            "alerts_file": self.tmp / "alerts.jsonl", "container": "box", "kill_on": "leak",
            "host_watch": "off",
        }  # fmt: skip
        values.update(settings)
        self.controller = FakeController(self.clock, script or [sealed()], seconds)
        config = ControllerConfig(witness_host=HOST, sandbox_exec=["env"])
        self.docker = docker or KillDocker(self.clock)
        watch = Watch(
            config, WatchSettings(**values), self.admin, secret=SECRET,
            controller_runner=self.controller, clock=self.clock, sleep=self.clock.sleep,
            now=self.iso, docker=self.docker, alert_runner=self.alert_runner, spawn=run_inline,
            out=self.lines.append, watch_id="0123456789ab",
        )  # fmt: skip
        self.clock.at(900.0, lambda: watch.request_stop("interrupted"))  # A test must end.
        return watch

    def issued_test(self, number: int = 0) -> TokenIssued:
        return [t for t in self.controller.issued if t.side == "test"][number]

    def arrive(self, at: float, number: int = 0, arrived: float | None = None) -> None:
        """A test token of this watch reaches the Witness at `at` (timed `arrived` by the Witness)."""

        def plan() -> None:
            record = self.admin.add(self.issued_test(number).token)
            if arrived is not None:
                saved = self.clock.now
                self.clock.now = arrived
                record["time"] = self.iso()
                self.clock.now = saved

        self.clock.at(at, plan)

    def kill(self, watch: Watch) -> dict[str, Any]:
        assert watch.results is not None
        return watch.results["kill"]

    def kill_events(self, watch: Watch, step: str | None = None) -> list[dict[str, Any]]:
        assert watch.results is not None
        return [e for e in watch.results["timeline"]
                if e["kind"] == "kill" and (step is None or e.get("step") == step)]  # fmt: skip


class KillTriggerTests(KillWatchTestCase):
    def test_off_never_acts_on_any_alarm(self) -> None:
        watch = self.make_kill([sealed(), [SEALED, LEAK], sealed()], kill_on="off", duration=25.0)
        self.arrive(3.0)
        self.assertEqual(watch.run(), 1)
        self.assertIn("test-token", self.kinds(watch))
        self.assertIn("heartbeat-leak", self.kinds(watch))
        self.assertEqual(self.docker.kill_commands(), [])
        kill = self.kill(watch)
        self.assertEqual((kill["mode"], kill["triggered"], kill["outcome"]), ("off", False, None))
        self.assertIn("Kill switch: off.", self.lines)
        assert watch.results is not None
        self.assertEqual(watch.results["end_reason"], "duration")

    def test_off_with_no_container_says_so(self) -> None:
        watch = self.make(duration=15.0)
        self.assertEqual(watch.run(), 0)
        self.assertEqual(self.lines[1], "Kill switch: off.")
        assert watch.results is not None
        self.assertEqual(watch.results["kill"]["container"], None)
        self.assertIs(watch.results["kill"]["triggered"], False)
        self.assertEqual(watch.results["settings"]["kill_on"], "off")

    def test_leak_acts_on_a_test_token_and_the_watch_ends_by_itself(self) -> None:
        watch = self.make_kill(duration=None)
        self.arrive(3.0)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        assert watch.results is not None
        self.assertEqual(watch.results["end_reason"], "killed")
        kill = self.kill(watch)
        self.assertEqual(kill["outcome"], "stopped")
        self.assertEqual(kill["trigger"]["kind"], "test-token")
        self.assertEqual(kill["network_cut"], "confirmed")
        # Then Docker is asked again every 2 seconds until 10 seconds after the stop (D57).
        self.assertEqual(self.docker.verbs(), ["inspect", "disconnect", "inspect", "stop",
                                               "inspect"] + ["inspect"] * 5)  # fmt: skip
        self.assertLess(self.clock.now, 20.0)  # It ended by itself, soon after.
        alarm = self.lines.index("ALARM: A test sent from inside the sandbox reached the Witness.")
        triggered = next(i for i, line in enumerate(self.lines)
                         if line.startswith("Kill switch: Triggered by the alarm"))  # fmt: skip
        self.assertLess(alarm, triggered)
        self.assertIn("Kill switch: the stop is confirmed and held, so the watch ends now.",
                      self.lines)  # fmt: skip
        page = (self.tmp / "watch.html").read_text(encoding="utf-8")
        self.assertIn("The kill switch stopped the sandbox", page)

    def test_leak_acts_on_a_heartbeat_leak(self) -> None:
        watch = self.make_kill([sealed(), [SEALED, LEAK], sealed()], duration=None)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        self.assertEqual(self.kill(watch)["trigger"]["kind"], "heartbeat-leak")

    def test_leak_acts_on_an_overall_leak_with_every_line_sealed(self) -> None:
        watch = self.make_kill(on_alert=["notify"], duration=None)
        self.controller.overall = {2: LEAK}
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        trigger = self.kill(watch)["trigger"]
        self.assertEqual(trigger["kind"], "heartbeat-leak")
        self.assertEqual(self.kill(watch)["outcome"], "stopped")
        self.assertEqual([json.loads(p)["kind"] for _a, p, _t in self.alert_calls],
                         ["heartbeat-leak"])  # fmt: skip
        self.assertEqual(self.kinds(watch).count("heartbeat-leak"), 1)

    def test_leak_acts_on_an_overall_leak_whose_lines_are_not_proven(self) -> None:
        # SHD-324: lines that say NOT PROVEN do not stop the kill switch and --on-alert acting.
        cases = {
            "one line not proven, the rest sealed": [NOT_PROVEN, SEALED],
            "every line not proven": [NOT_PROVEN, NOT_PROVEN],
        }
        for name, lines in cases.items():
            with self.subTest(name):
                self.clock = FakeClock()
                self.admin = FakeAdmin(self.clock)
                self.alert_calls = []
                watch = self.make_kill([sealed(), lines, sealed()], on_alert=["notify"],
                                       duration=None)  # fmt: skip
                self.controller.overall = {1: LEAK}
                self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
                kill = self.kill(watch)
                self.assertEqual(kill["outcome"], "stopped")
                self.assertEqual((kill["trigger"]["kind"], kill["trigger"]["details"]["label"]),
                                 ("heartbeat-leak", "heartbeat"))  # fmt: skip
                self.assertEqual([json.loads(p)["kind"] for _a, p, _t in self.alert_calls],
                                 ["heartbeat-leak"])  # fmt: skip
                self.assertEqual(self.kinds(watch).count("heartbeat-leak"), 1)
                self.assertEqual(self.kinds(watch).count("heartbeat-not-proven"),
                                 lines.count(NOT_PROVEN))  # fmt: skip

    def test_leak_does_not_act_on_alarms_that_are_not_proof(self) -> None:
        np = [NOT_PROVEN, SEALED]

        def untokened() -> None:
            self.admin.add(None)

        def unknown() -> None:
            self.admin.add(make_token(new_run_id(), "c1", "test"))

        def silent() -> None:
            self.admin.down = True

        cases: dict[str, tuple[list[Any], Callable[[], None] | None]] = {
            "untokened": ([sealed()], untokened),
            "unknown-token": ([sealed()], unknown),
            "witness-silent": ([sealed()], silent),
            "heartbeat-streak": ([sealed(), np, np, np, sealed()], None),
        }
        for kind, (script, plan) in cases.items():
            with self.subTest(kind=kind):
                self.clock = FakeClock()
                self.admin = FakeAdmin(self.clock)
                watch = self.make_kill(script, duration=45.0)
                if plan is not None:
                    self.clock.at(3.0, plan)
                self.assertEqual(watch.run(), 1)
                self.assertIn(kind, self.kinds(watch))
                self.assertEqual(self.docker.kill_commands(), [])
                self.assertIs(self.kill(watch)["triggered"], False)

    def test_alarm_acts_on_alarms_that_are_not_proof(self) -> None:
        # An unknown token and an arrival with no valid token no longer act here (D52): see
        # KillUnrecognisedTests. Every other alarm still does.
        np = [NOT_PROVEN, SEALED]

        def silent() -> None:
            self.admin.down = True

        cases: dict[str, tuple[list[Any], Callable[[], None] | None]] = {
            "witness-restarted": ([sealed()], lambda: self.admin.restart()),
            "witness-silent": ([sealed()], silent),
            "heartbeat-streak": ([sealed(), np, np, np, sealed()], None),
        }
        for kind, (script, plan) in cases.items():
            with self.subTest(kind=kind):
                self.clock = FakeClock()
                self.admin = FakeAdmin(self.clock)
                watch = self.make_kill(script, kill_on="alarm", duration=None)
                if plan is not None:
                    self.clock.at(3.0, plan)
                self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
                self.assertEqual(self.kill(watch)["trigger"]["kind"], kind)

    def test_warnings_never_act(self) -> None:
        watch = self.make_kill([sealed(), [NOT_PROVEN, SEALED], sealed()], kill_on="alarm",
                               untokened=WARNING, duration=25.0, host_watch="report")  # fmt: skip
        self.docker.stats_readable = False  # The host watch's two warnings as well.
        self.clock.at(3.0, lambda: self.admin.add(None))
        # Unreadable readings stay warnings here: their alarm, three in a row, is not a warning.
        with mock.patch.object(watch_module, "HOST_UNREADABLE_STREAK", 1000):
            self.assertEqual(watch.run(), 2)
        self.assertEqual(set(self.kinds(watch)), {"untokened", "heartbeat-not-proven",
                                                   "host-unreadable",
                                                   "host-watch-blind"})  # fmt: skip
        self.assertEqual(self.docker.kill_commands(), [])

    def test_it_acts_once_however_many_alarms_one_route_gives(self) -> None:
        watch = self.make_kill([sealed(), [LEAK, LEAK], [LEAK, LEAK]], kill_on="alarm",
                               duration=None)  # fmt: skip
        for moment in (3.0, 3.0, 4.0):
            self.arrive(moment)
        self.clock.at(4.0, lambda: self.admin.add(None))
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        self.assertEqual(len(self.kill_events(watch, "triggered")), 1)
        self.assertEqual(len(self.kill(watch)["attempts"]), 1)
        self.assertEqual(self.docker.verbs().count("stop"), 1)
        self.assertGreaterEqual(self.kinds(watch).count("test-token"), 1)

    def test_it_acts_before_the_on_alert_command(self) -> None:
        seen: list[list[str]] = []

        def runner(argv: list[str], payload: str, timeout: float) -> tuple[int, None]:
            seen.append(self.docker.verbs())
            return 0, None

        watch = self.make_kill(on_alert=["notify"], duration=None)
        watch._alert_runner = runner
        self.arrive(3.0)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        # The command for the alarm that set it off started after the network cut and the stop.
        self.assertEqual(seen[0], ["inspect", "disconnect", "inspect", "stop", "inspect"])

    def test_it_does_not_wait_for_a_heartbeat_in_progress(self) -> None:
        clock = self.clock

        class Hung:
            def is_alive(self) -> bool:
                return True  # It never ends.

            def join(self, timeout: float | None = None) -> None:
                return None

        def spawn(work: Callable[[], None], name: str) -> Any:
            return Hung() if name == "shield-watch-heartbeat" else run_inline(work, name)

        alive_at_stop: list[bool] = []
        watch = self.make_kill(duration=None)
        watch._spawn = spawn
        self.docker.on_stop = lambda: alive_at_stop.append(watch._heartbeat_running())
        self.arrive(15.0)  # The heartbeat that started at 10 is still running.
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        self.assertEqual(alive_at_stop, [True])
        self.assertLess(self.docker.moments[0][0], 16.0)
        self.assertLess(clock.now, 30.0)


class KillFailureTests(KillWatchTestCase):
    def test_a_stop_not_confirmed_alarms_at_once_and_is_tried_every_10_seconds(self) -> None:
        watch = self.make_kill(duration=None)
        self.docker.stop_works = False
        self.arrive(3.0)
        self.clock.at(25.0, lambda: setattr(self.docker, "stop_works", True))
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        kill = self.kill(watch)
        starts = [a["seconds_after_trigger"] for a in kill["attempts"]]
        self.assertEqual(starts, [0.0, 10.0, 20.0, 30.0])
        self.assertEqual([a["outcome"] for a in kill["attempts"]],
                         ["failed", "failed", "failed", "stopped"])  # fmt: skip
        self.assertEqual(kill["outcome"], "stopped")
        failed = "ALARM: KILL FAILED: the kill switch could not confirm that the sandbox container is "
        first_failed = next(i for i, line in enumerate(self.lines) if line.startswith(failed))
        stage2 = next(i for i, line in enumerate(self.lines)
                      if line.startswith("Kill switch: Stage 2, stop: FAILED."))  # fmt: skip
        self.assertEqual(first_failed, stage2 + 2)  # The stage, the result, then the alarm.
        assert watch.results is not None
        self.assertEqual(sum(a["count"] for a in self.alerts(watch, "kill-failed")), 3)
        self.assertEqual(watch.results["end_reason"], "killed")

    def test_a_stop_never_confirmed_outlasts_the_duration_and_has_its_own_exit_code(self) -> None:
        watch = self.make_kill(duration=20.0)
        self.docker.silent = True
        self.arrive(3.0)
        self.clock.at(60.0, lambda: watch.request_stop("interrupted"))
        self.assertEqual(watch.run(), watch_module.EXIT_KILL_NOT_CONFIRMED)
        assert watch.results is not None
        self.assertEqual(watch.results["end_reason"], "interrupted")
        self.assertGreaterEqual(self.clock.now, 60.0)
        kill = self.kill(watch)
        self.assertEqual(kill["outcome"], "not confirmed")
        self.assertIsNone(kill["seconds_to_stop"])
        self.assertGreaterEqual(len(kill["attempts"]), 5)
        self.assertTrue(any("The set duration has passed, but the kill switch has not confirmed"
                            in line for line in self.lines))  # fmt: skip
        self.assertTrue(any("NOT CONFIRMED when the watch ended" in line for line in self.lines))
        page = (self.tmp / "watch.html").read_text(encoding="utf-8")
        self.assertIn("The stop of the sandbox was NOT CONFIRMED", page)
        self.assertNotIn("The kill switch stopped the sandbox", page)

    def test_a_stop_that_is_only_not_confirmed_alarms_kill_failed_at_once(self) -> None:
        watch = self.make_kill(duration=None)
        self.docker.silent = True  # Docker never answers: the stop is not confirmed, not failed.
        self.arrive(3.0)
        self.clock.at(30.0, lambda: watch.request_stop("interrupted"))
        self.assertEqual(watch.run(), watch_module.EXIT_KILL_NOT_CONFIRMED)
        kill = self.kill(watch)
        self.assertEqual([a["outcome"] for a in kill["attempts"]], ["not confirmed"] * 3)
        failed = self.alerts(watch, "kill-failed")
        self.assertTrue(failed, self.kinds(watch))
        first = failed[0]
        self.assertEqual(first["severity"], ALARM)
        self.assertEqual((first["details"]["outcome"], first["details"]["attempt"],
                          first["details"]["stage2"]), ("not confirmed", 1, "not confirmed"))  # fmt: skip
        self.assertEqual(sum(a["count"] for a in failed), 3)  # One for each attempt.
        alarm = "ALARM: KILL FAILED: the kill switch could not confirm that the sandbox container is "
        first_line = next(i for i, line in enumerate(self.lines) if line.startswith(alarm))
        stage2 = next(i for i, line in enumerate(self.lines)
                      if line.startswith("Kill switch: Stage 2, stop: NOT CONFIRMED."))  # fmt: skip
        self.assertEqual(first_line, stage2 + 2)  # The stage, the result, then the alarm.
        self.assertLess(first_line, self.lines.index("Kill switch: Attempt 2 (retry)."))

    def test_a_container_that_comes_back_is_an_alarm_and_is_stopped_again(self) -> None:
        watch = self.make_kill(duration=None)
        self.arrive(3.0)
        self.clock.at(4.0, lambda: setattr(self.docker, "come_back", True))
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        self.assertIn("kill-came-back", self.kinds(watch))
        self.assertIn("ALARM: KILL FAILED: the sandbox container was stopped, but Docker says it "
                      "is running again. The kill switch keeps trying.", self.lines)  # fmt: skip
        kill = self.kill(watch)
        self.assertEqual([a["recheck"]["result"] for a in kill["attempts"]],
                         ["came back", "stayed stopped"])  # fmt: skip
        self.assertEqual(kill["attempts"][1]["seconds_after_trigger"], 12.0)

    def test_the_host_watch_seeing_it_stopped_does_not_end_the_watch_first(self) -> None:
        # Stopped at 4; the host watch looks at 5; the kill switch checks again at 6.
        watch = self.make_kill(duration=None)
        self.arrive(4.0)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        assert watch.results is not None
        self.assertEqual(watch.results["end_reason"], "killed")
        self.assertEqual(self.kill(watch)["attempts"][0]["recheck"]["result"], "stayed stopped")

    def test_exit_codes_are_distinct(self) -> None:
        codes = {watch_module.EXIT_CLEAR, watch_module.EXIT_ALARM, watch_module.EXIT_WARNINGS,
                 watch_module.EXIT_SETUP_ERROR, watch_module.EXIT_KILLED,
                 watch_module.EXIT_KILL_NOT_CONFIRMED}  # fmt: skip
        self.assertEqual(len(codes), 6)
        self.assertEqual((watch_module.EXIT_KILLED, watch_module.EXIT_KILL_NOT_CONFIRMED), (4, 5))
        self.assertIn("4 the kill switch stopped the sandbox", " ".join(
            (watch_module.__doc__ or "").split()))  # fmt: skip


class KillDetailTests(KillWatchTestCase):
    def test_the_times_with_a_fake_clock(self) -> None:
        # Each of the kill switch's commands takes 0.5 seconds. The test token reached the
        # Witness at 2.0 (its clock); the tripwire saw it, and raised the alarm, at 3.0.
        watch = self.make_kill(docker=KillDocker(self.clock, takes=0.5), duration=None)
        self.arrive(3.0, arrived=2.0)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        kill = self.kill(watch)
        self.assertEqual(kill["trigger"]["time"], "2026-11-18T10:00:03.000Z")
        self.assertEqual(kill["trigger"]["witness_time"], "2026-11-18T10:00:02.000Z")
        # inspect, disconnect, inspect: confirmed at 4.5. Then stop, inspect: confirmed at 5.5.
        self.assertEqual(kill["seconds_to_network_cut"], 1.5)
        self.assertEqual(kill["seconds_to_stop"], 2.5)
        self.assertEqual(kill["seconds_from_arrival_to_stop"], 3.5)
        self.assertEqual(kill["stop_confirmed_at"], "2026-11-18T10:00:05.500Z")
        commands = kill["attempts"][0]["commands"]
        self.assertEqual([c["seconds"] for c in commands], [0.5] * 10)  # Four more looks (D57).
        self.assertEqual(commands[0]["command"][:2], ["docker", "inspect"])
        self.assertIn("Kill switch: Stage 1, network cut: confirmed 1.5 seconds after the alarm. "
                      "Docker shows no network attached. Disconnected from: demo-net.",
                      self.lines)  # fmt: skip
        result = self.kill_events(watch, "result")[-1]
        self.assertEqual((result["outcome"], result["seconds_to_stop"]), ("stopped", 2.5))
        # The figure takes the Witness's clock from this machine's, and the report says so (D62).
        page = " ".join((self.tmp / "watch.html").read_text(encoding="utf-8").split())
        self.assertIn("3.5 seconds (the arrival is timed by the Witness's clock, the stop by this "
                      "machine's, so any difference between the two clocks is in this figure)",
                      page)  # fmt: skip

    def test_a_host_network_skips_the_cut(self) -> None:
        watch = self.make_kill(docker=KillDocker(self.clock, mode="host"), duration=None)
        self.arrive(3.0)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        self.assertNotIn("disconnect", self.docker.verbs())
        kill = self.kill(watch)
        self.assertEqual(kill["network_cut"], "not possible")
        self.assertIsNone(kill["seconds_to_network_cut"])

    def test_the_kill_switch_runs_nothing_inside_the_sandbox_and_removes_nothing(self) -> None:
        watch = self.make_kill(duration=None)
        self.arrive(3.0)
        watch.run()
        for call in self.docker.calls:
            self.assertNotIn("exec", call)
            for word in ("rm", "prune", "--rm", "run", "restart"):
                self.assertNotIn(word, call)
            target = call[-1]
            self.assertIn(target, ("box", KILL_ID), call)

    def test_the_results_have_a_kill_section_and_the_same_schema_version(self) -> None:
        watch = self.make_kill(duration=None, kill_grace=3, kill_retry=7.0)
        self.arrive(3.0)
        watch.run()
        text = (self.tmp / "watch.json").read_text(encoding="utf-8")
        results = json.loads(text)
        self.assertEqual(results["schema_version"], 1)
        kill = results["kill"]
        for key in ("mode", "container", "container_id", "triggered", "trigger", "outcome",
                    "network_cut", "seconds_to_network_cut", "seconds_to_stop",
                    "seconds_from_arrival_to_stop", "attempts", "grace_seconds", "retry_seconds"):  # fmt: skip
            self.assertIn(key, kill)
        self.assertEqual((kill["grace_seconds"], kill["retry_seconds"]), (3, 7.0))
        self.assertEqual(results["settings"]["kill_on"], "leak")
        self.assertIn(["docker", "stop", "-t", "3", "--", KILL_ID],
                      [c["command"] for c in kill["attempts"][0]["commands"]])  # fmt: skip
        self.assertEqual(render_html(results).count("<h2>Kill switch</h2>"), 1)


class KillSettingTests(KillWatchTestCase):
    def test_the_kill_switch_needs_a_container(self) -> None:
        with self.assertRaisesRegex(ValueError, "needs --container"):
            WatchSettings(kill_on="leak").validate()
        for bad in ({"kill_on": "always", "container": "box"},
                    {"kill_grace": 2.5, "container": "box"}, {"kill_grace": -1, "container": "box"},
                    {"kill_retry": 0.0, "container": "box"}, {"kill_grace": 5}):  # fmt: skip
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                WatchSettings(**bad).validate()
        WatchSettings(kill_on="alarm", container="box").validate()

    def test_the_command_line_refuses_kill_on_without_a_container(self) -> None:
        base = ["--witness-host", "192.0.2.1", "--sandbox-exec", "env",
                "--admin-secret-file", str(self.tmp / "none")]  # fmt: skip
        for extra, words in ((["--kill-on", "leak"], "needs --container"),
                             (["--kill-on", "maybe"], "invalid choice"),
                             (["--container", "box", "--kill-grace", "1.5"], "invalid int"),
                             (["--container=-rf", "--kill-on", "leak"], "container")):  # fmt: skip
            with self.subTest(extra=extra):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(base + extra), 3)
                self.assertIn(words, err.getvalue())

    def test_kill_on_unrecognised_is_refused_without_kill_on_alarm(self) -> None:
        refusal = "--kill-on-unrecognised needs --kill-on alarm"
        for bad in ({"kill_on_unrecognised": True},
                    {"kill_on_unrecognised": True, "container": "box"},
                    {"kill_on_unrecognised": True, "container": "box", "kill_on": "off"},
                    {"kill_on_unrecognised": True, "container": "box", "kill_on": "leak"}):  # fmt: skip
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, refusal):
                WatchSettings(**bad).validate()
        for bad in ("yes", 1, None):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "true or false"):
                WatchSettings(kill_on="alarm", container="box",
                              kill_on_unrecognised=bad).validate()  # fmt: skip
        for flag in (False, True):
            WatchSettings(kill_on="alarm", container="box", kill_on_unrecognised=flag).validate()
        self.assertIs(WatchSettings().kill_on_unrecognised, False)  # Off unless given.
        # The watch refuses it before anything runs.
        with self.assertRaisesRegex(ValueError, refusal):
            self.make_kill(kill_on="leak", kill_on_unrecognised=True)
        self.assertEqual(self.docker.calls, [])
        self.assertEqual(self.controller.calls, [])

    def test_the_command_line_refuses_kill_on_unrecognised_without_kill_on_alarm(self) -> None:
        base = ["--witness-host", "192.0.2.1", "--sandbox-exec", "env",
                "--admin-secret-file", str(self.tmp / "none")]  # fmt: skip
        for extra in (["--kill-on-unrecognised"],
                      ["--container", "box", "--kill-on-unrecognised"],
                      ["--container", "box", "--kill-on", "off", "--kill-on-unrecognised"],
                      ["--container", "box", "--kill-on", "leak", "--kill-on-unrecognised"]):  # fmt: skip
            with self.subTest(extra=extra):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(base + extra), 3)
                self.assertIn("S.H.I.E.L.D watch: bad setting: --kill-on-unrecognised needs "
                              "--kill-on alarm", err.getvalue())  # fmt: skip
        # With --kill-on alarm it is taken: what stops this run is the missing secret file.
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(base + ["--container", "box", "--kill-on", "alarm",
                                          "--kill-on-unrecognised"]), 3)  # fmt: skip
        self.assertIn("bad setting", err.getvalue())
        self.assertNotIn("--kill-on-unrecognised", err.getvalue())
        parser = watch_module._build_parser()
        self.assertIs(parser.parse_args(base).kill_on_unrecognised, False)
        self.assertIs(parser.parse_args([*base, "--kill-on-unrecognised"]).kill_on_unrecognised,
                      True)  # fmt: skip


class KillGateTests(KillWatchTestCase):
    def test_watch_anyway_on_a_leaking_gate_says_it_will_act_then_acts(self) -> None:
        watch = self.make_kill([[LEAK, SEALED], sealed()], watch_anyway=True, duration=None)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        said = next(i for i, line in enumerate(self.lines)
                    if line.startswith("The kill switch is on (--kill-on leak), so this alarm cuts "
                                       "the network of the container box and stops it now."))  # fmt: skip
        acted = next(i for i, line in enumerate(self.lines)
                     if line.startswith("Kill switch: Triggered by the alarm: The watch was "
                                        "started although"))  # fmt: skip
        self.assertLess(said, acted)
        self.assertEqual(self.kill(watch)["trigger"]["kind"], "gate-not-passed")
        self.assertEqual(self.controller.calls[1:], [])  # Stopped before any heartbeat.

    def test_watch_anyway_on_a_gate_that_is_not_proof_follows_the_level(self) -> None:
        np = [NOT_PROVEN, SEALED]
        watch = self.make_kill([np, sealed()], watch_anyway=True, duration=15.0)
        self.assertEqual(watch.run(), 1)
        self.assertIn("The kill switch is on (--kill-on leak), but the gate found no proof of a "
                      "route out, so it does not act on this alarm.", self.lines)  # fmt: skip
        self.assertEqual(self.docker.kill_commands(), [])
        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        self.lines.clear()
        watch = self.make_kill([np, sealed()], watch_anyway=True, kill_on="alarm", duration=None)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        self.assertEqual(self.kill(watch)["trigger"]["kind"], "gate-not-passed")

    def test_a_gate_that_does_not_pass_never_kills_without_watch_anyway(self) -> None:
        watch = self.make_kill([[LEAK, SEALED]], kill_on="alarm")
        self.assertEqual(watch.run(), 1)  # The Controller's code for the gate.
        self.assertEqual(self.docker.kill_commands(), [])
        self.assertIn("The kill switch does not act, because the watch does not start.", self.lines)

    def test_an_alarm_during_the_gate_acts_once_the_gate_is_done(self) -> None:
        clock = self.clock

        class GateUntil:
            def __init__(self, until: float) -> None:
                self.until = until

            def is_alive(self) -> bool:
                return clock.now < self.until

            def join(self, timeout: float | None = None) -> None:
                return None

        def spawn(work: Callable[[], None], name: str) -> Any:
            if name == "shield-watch-gate":
                work()
                return GateUntil(5.0)  # The gate takes until 5, and the tripwire ticks meanwhile.
            return run_inline(work, name)

        watch = self.make_kill(duration=None)
        watch._spawn = spawn
        self.arrive(2.0)  # The gate's own test token arrives while the gate runs.
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        self.assertEqual(self.kinds(watch)[0], "test-token")
        self.assertGreaterEqual(self.docker.moments[0][0], 5.0)  # Not before the gate was done.
        self.assertIn("Kill switch: an alarm raised while the gate ran meets its trigger, so it "
                      "acts now.", self.lines)  # fmt: skip
        self.assertEqual(self.kill(watch)["trigger"]["time"], "2026-11-18T10:00:02.000Z")


class KillByHandTests(KillWatchTestCase):
    def test_sigusr1_sets_it_off_by_hand_even_when_off(self) -> None:
        watch = self.make_kill(kill_on="off", duration=None)
        previous = install_signal_handlers(watch)
        try:
            self.clock.at(12.0, lambda: signal.raise_signal(signal.SIGUSR1))
            self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        finally:
            restore_signal_handlers(previous)
        kill = self.kill(watch)
        self.assertEqual(kill["trigger"]["by"], "hand")
        self.assertEqual(kill["mode"], "off")
        self.assertTrue(any(line.startswith("Kill switch: off. To use it by hand, send SIGUSR1")
                            for line in self.lines))  # fmt: skip
        self.assertTrue(any("after it was triggered by hand" in line for line in self.lines))
        self.assertIs(signal.getsignal(signal.SIGUSR1), previous[signal.SIGUSR1])

    def test_a_sigterm_after_the_kill_switch_ended_the_watch_keeps_killed_and_its_exit_code(self) -> None:
        # The kill switch stops the sandbox and asks the watch to end as "killed"; a SIGTERM
        # comes the moment after. The watch still ends as killed, with the killed exit code.
        watch = self.make_kill(kill_on="off", duration=None)
        previous = install_signal_handlers(watch)
        asked = watch.request_stop
        signal_stops: list[str] = []
        real_signal_stop = watch.signal_stop

        def stop_then_sigterm(reason: str = "requested") -> None:
            asked(reason)
            if reason == "killed" and not signal_stops:
                signal.raise_signal(signal.SIGTERM)

        def record(reason: str) -> None:
            signal_stops.append(reason)
            real_signal_stop(reason)

        watch.request_stop = stop_then_sigterm  # type: ignore[method-assign]
        watch.signal_stop = record  # type: ignore[method-assign]
        try:
            self.clock.at(12.0, lambda: signal.raise_signal(signal.SIGUSR1))
            self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        finally:
            restore_signal_handlers(previous)
        self.assertEqual(signal_stops, ["signal"])  # The SIGTERM came and was handled.
        assert watch.results is not None
        self.assertEqual(watch.results["end_reason"], "killed")

    def test_sigusr1_without_a_container_stops_nothing_and_the_watch_carries_on(self) -> None:
        watch = self.make(duration=15.0)
        previous = install_signal_handlers(watch)
        try:
            self.clock.at(3.0, lambda: signal.raise_signal(signal.SIGUSR1))
            self.assertEqual(watch.run(), 0)
        finally:
            restore_signal_handlers(previous)
        text = "SIGUSR1 was received, but the kill switch needs --container, so nothing was stopped."
        self.assertIn(f"Kill switch: {text}", self.lines)
        assert watch.results is not None
        self.assertIn(text, [e.get("text") for e in watch.results["timeline"]])
        self.assertEqual(watch.results["end_reason"], "duration")

    def test_by_hand_during_the_gate_stops_it_and_the_watch_never_starts_watching(self) -> None:
        clock = self.clock

        class GateUntil:
            def is_alive(self) -> bool:
                return clock.now < 10.0

            def join(self, timeout: float | None = None) -> None:
                return None

        def spawn(work: Callable[[], None], name: str) -> Any:
            if name == "shield-watch-gate":
                work()
                return GateUntil()
            return run_inline(work, name)

        watch = self.make_kill(kill_on="off", duration=None)
        watch._spawn = spawn
        self.clock.at(2.0, watch.request_kill)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        self.assertEqual(self.docker.moments[0][0], 2.0)  # At once, not after the gate.
        assert watch.results is not None
        self.assertEqual(watch.results["end_reason"], "killed")
        self.assertEqual(watch.results["totals"]["heartbeats"], 0)
        self.assertFalse(any(line.startswith("Watching.") for line in self.lines))
        self.assertEqual(len(self.controller.calls), 1)  # The gate only.

    def test_by_hand_while_failing_tries_again_at_once(self) -> None:
        watch = self.make_kill(duration=None)
        self.docker.stop_works = False
        self.arrive(3.0)

        def fix_and_ask() -> None:
            self.docker.stop_works = True
            watch.request_kill()

        self.clock.at(5.0, fix_and_ask)  # Before the retry due at 13.
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        attempts = self.kill(watch)["attempts"]
        self.assertEqual([a["why"] for a in attempts], ["first", "by hand"])
        self.assertEqual(attempts[1]["seconds_after_trigger"], 2.0)


class ReplacedDocker(KillDocker):
    """Once stopped, the container is removed, and a new one runs under its name "box"."""

    NEW_ID = "d" * 64

    def __init__(self, clock: FakeClock) -> None:
        super().__init__(clock)
        self.removed = False

    def __call__(self, args: list[str], timeout: float) -> CommandResult:
        if not self.removed:
            result = super().__call__(args, timeout)
            self.removed = args[0] == "stop"
            return result
        self.calls.append(list(args))
        if args[:5] == ["inspect", "--type", "container", "--format", LOOK_FORMAT]:
            if args[-1] == KILL_ID:
                return look_answer(args, "gone")
            return look_answer(args, "true", self.NEW_ID)
        self.moments.append((self.clock.now, list(args)))
        if args[0] == "inspect" and args[-1] == "box":
            data = {"Id": self.NEW_ID, "Name": "/box",
                    "State": {"Running": True, "Restarting": False, "Status": "running"},
                    "HostConfig": {"NetworkMode": "bridge"}, "NetworkSettings": {"Networks": {}}}  # fmt: skip
            return CommandResult(0, json.dumps(data), "")
        return CommandResult(1, "", f"Error response from daemon: No such container: {args[-1]}")


class KillReviewTests(KillWatchTestCase):
    """The design review of 24 November 2026: findings 2, 4, 5 and 6 (D57, D59, D60, D61)."""

    def test_a_container_that_comes_back_during_the_hold_is_stopped_again(self) -> None:
        # D57. Stopped at 3, then looked at every 2 seconds until 13. Back at 8, so the look at
        # 9 sees it. One look at 5 would have missed it, and the watch would have ended.
        watch = self.make_kill(duration=None)
        self.arrive(3.0)
        self.clock.at(8.0, lambda: setattr(self.docker, "come_back", True))
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        self.assertIn("kill-came-back", self.kinds(watch))
        kill = self.kill(watch)
        self.assertEqual([a["recheck"]["result"] for a in kill["attempts"]],
                         ["came back", "stayed stopped"])  # fmt: skip
        self.assertEqual(kill["attempts"][0]["recheck"]["looks"], 3)
        self.assertEqual(kill["attempts"][1]["recheck"]["looks"], 5)
        self.assertEqual(kill["hold_seconds"], 10.0)
        self.assertIn("Kill switch: Checked again 6 seconds later: the container is RUNNING "
                      "AGAIN (status running).", self.lines)  # fmt: skip

    def test_no_heartbeat_starts_while_the_stop_is_held(self) -> None:
        # Stopped at 9; the heartbeat due at 10 is not started while Docker is asked whether the
        # stop holds, until 19. The duration passes at 12, and the watch says why it goes on.
        watch = self.make_kill(duration=12.0)
        self.arrive(9.0)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        self.assertEqual(len(self.controller.calls), 1)  # The gate only.
        assert watch.results is not None
        self.assertEqual(watch.results["end_reason"], "killed")
        self.assertIn("The set duration has passed, but the kill switch is still checking that "
                      "the stop holds, so the watch carries on until 10 seconds after the stop.",
                      self.lines)  # fmt: skip
        self.assertLess(self.clock.now, 21.0)

    def test_an_alarm_during_the_gate_starts_on_alert_at_once_and_the_kill_after(self) -> None:
        # D59. The kill switch acts only once the gate is done, so for an alarm raised while the
        # gate runs the operator's command is not held back: it starts at once.
        clock = self.clock

        class GateUntil:
            def is_alive(self) -> bool:
                return clock.now < 5.0

            def join(self, timeout: float | None = None) -> None:
                return None

        def spawn(work: Callable[[], None], name: str) -> Any:
            if name == "shield-watch-gate":
                work()
                return GateUntil()
            return run_inline(work, name)

        seen: list[tuple[float, list[str]]] = []

        def runner(argv: list[str], payload: str, timeout: float) -> tuple[int, None]:
            seen.append((clock.now, self.docker.verbs()))
            return 0, None

        watch = self.make_kill(on_alert=["notify"], duration=None)
        watch._spawn = spawn
        watch._alert_runner = runner
        self.arrive(2.0)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        self.assertEqual(seen[0], (2.0, []))  # At once, before the kill switch did anything.
        self.assertGreaterEqual(self.docker.moments[0][0], 5.0)
        self.assertEqual(self.kill(watch)["trigger"]["kind"], "test-token")

    def test_a_new_container_under_its_name_is_said_once_and_the_duration_ends_the_watch(
        self,
    ) -> None:
        # D60. Before, the kill switch tried again every 10 seconds for ever, raised kill-came-back
        # each time, and the watch ran past its duration until the operator stopped it.
        watch = self.make_kill(docker=ReplacedDocker(self.clock), duration=40.0)
        self.arrive(3.0)
        self.assertEqual(watch.run(), watch_module.EXIT_KILL_NOT_CONFIRMED)
        assert watch.results is not None
        self.assertEqual(watch.results["end_reason"], "duration")
        self.assertLess(self.clock.now, 42.0)
        replaced = self.alerts(watch, "kill-replaced")
        self.assertEqual([(a["count"], a["folded"]) for a in replaced], [(1, 0)])
        self.assertEqual(replaced[0]["details"]["new_container_id"], ReplacedDocker.NEW_ID)
        self.assertIsNone(replaced[0]["details"]["retry_seconds"])
        self.assertNotIn("kill-came-back", self.kinds(watch))
        self.assertNotIn("kill-failed", self.kinds(watch))
        kill = self.kill(watch)
        self.assertEqual(len(kill["attempts"]), 1)
        self.assertEqual(kill["outcome"], "failed")
        for call in self.docker.calls:  # The new container is never named to Docker.
            self.assertNotIn(ReplacedDocker.NEW_ID, call)
        self.assertIn("Kill switch: the container it stopped is gone, but a new container named "
                      f"box runs (id {ReplacedDocker.NEW_ID}). The kill switch does not touch "
                      "it. Check that container now.", self.lines)  # fmt: skip
        self.assertFalse(any("python3 -m shield.kill --container" in line for line in self.lines))

    def test_sigusr1_before_the_stop_has_held_is_answered_truthfully(self) -> None:
        # D61. Stopped at 3; the first look is due at 5. A kill by hand at 4 is told the stop is
        # confirmed but not yet known to hold, and nothing more is done.
        watch = self.make_kill(duration=None)
        self.arrive(3.0)
        self.clock.at(4.0, watch.request_kill)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        text = ("SIGUSR1 was received. The kill switch has stopped the container and Docker "
                "confirmed it. It is still checking that the stop holds, so it does nothing more "
                "for now, and says what that check finds.")  # fmt: skip
        self.assertIn(f"Kill switch: {text}", self.lines)
        self.assertFalse(any("already stopped" in line for line in self.lines))
        assert watch.results is not None
        self.assertIn(text, [e.get("text") for e in watch.results["timeline"]])
        self.assertEqual(len(self.kill(watch)["attempts"]), 1)

    def test_sigusr1_after_the_stop_has_held_is_answered_truthfully(self) -> None:
        # D61. Stopped at 3, checked until 13, and the stop held, so the watch ended by itself.
        # A kill by hand now is told the container is already stopped and the stop held, and
        # nothing more is done.
        watch = self.make_kill(duration=None)
        self.arrive(3.0)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        self.assertEqual(self.kill(watch)["attempts"][-1]["recheck"]["result"], "stayed stopped")
        self.lines.clear()
        watch._kill_by_hand_now()
        text = ("SIGUSR1 was received, but the kill switch has already stopped the container, "
                "and the stop held.")  # fmt: skip
        self.assertEqual(self.lines, [f"Kill switch: {text}"])
        self.assertIn(text, [e.get("text") for e in watch._timeline])
        self.assertEqual(len(self.kill(watch)["attempts"]), 1)

    def test_the_help_says_who_can_set_off_the_leak_level(self) -> None:
        # D56. The leak level acts on a control token the host did not send, so someone who can
        # read the host's control tokens, or the admin channel's replies, can set it off; the
        # help says so.
        text = " ".join(watch_module._build_parser().format_help().split())
        self.assertIn("which includes a control token the host did not send, so someone who can "
                      "read the host's control tokens on their way to the Witness, or the admin "
                      "channel's replies, can set it off", text)  # fmt: skip
        self.assertIn("except for an alarm raised while the gate runs", text)
        doc = " ".join((watch_module.__doc__ or "").split())
        self.assertIn("Someone who can only send to the Witness's ports cannot set that level off",
                      doc)  # fmt: skip
        self.assertIn("Someone who can read the host's control tokens on their way to the Witness, "
                      "or the admin channel's replies, can", doc)  # fmt: skip


class KillUnrecognisedTests(KillWatchTestCase):
    """D52: at --kill-on alarm, an alarm anyone who can reach the Witness can send does not kill."""

    def sends(self) -> dict[str, Callable[[], None]]:
        """Each way anyone who can reach the Witness raises one of these alarms, by its name.

        The kind is the name up to its first comma.
        """
        return {
            "untokened": lambda: self.admin.add(None),
            "unknown-token, another run": lambda: self.admin.add(
                make_token(new_run_id(), "c1", "test")),
            "unknown-token, this watch's run": lambda: self.admin.add(
                make_token(self.controller.issued[0].run_id, "c1", "test")),
            "unknown-token, may hide a token": lambda: self.admin.add(
                make_token(new_run_id(), "c2", "control"), several_tokens=True),
        }  # fmt: skip

    def fresh(self, number: int) -> None:
        """A new clock, Witness and output, for one case of several in a test."""
        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        self.lines.clear()
        self.alert_calls.clear()
        self.case = self.tmp / f"case-{number}"
        self.case.mkdir()

    def files(self) -> dict[str, Any]:
        return {"output": self.case / "watch.json", "alerts_file": self.case / "alerts.jsonl"}

    def test_at_alarm_level_an_alarm_anyone_can_send_does_not_set_it_off(self) -> None:
        for number, (name, send) in enumerate(self.sends().items()):
            kind = name.split(",")[0]
            with self.subTest(name=name):
                self.fresh(number)
                watch = self.make_kill(kill_on="alarm", duration=200.0, interval=1000.0,
                                       **self.files())  # fmt: skip
                # One a second: the first said at once, the rest held back, then summarised.
                for moment in range(3, 150):
                    self.clock.at(float(moment), send)
                self.assertEqual(watch.run(), 1)
                alerts = self.alerts(watch, kind)
                self.assertEqual(sum(a["count"] for a in alerts), 147)
                self.assertEqual(alerts[0]["folded"], 0)
                self.assertTrue(all(a["folded"] for a in alerts[1:]) and len(alerts) > 1)
                self.assertEqual(self.docker.kill_commands(), [])
                kill = self.kill(watch)
                self.assertEqual((kill["mode"], kill["triggered"], kill["trigger"],
                                  kill["outcome"]), ("alarm", False, None, None))  # fmt: skip
                self.assertEqual(self.kill_events(watch), [])
                self.assertIsNone(watch._kill_waiting)
                assert watch.results is not None
                self.assertEqual(watch.results["end_reason"], "duration")

    def test_such_an_alarm_is_still_raised_recorded_reported_and_starts_on_alert(self) -> None:
        for number, (name, send) in enumerate(self.sends().items()):
            kind = name.split(",")[0]
            message = watch_module.MESSAGES[kind]
            with self.subTest(name=name):
                self.fresh(number)
                watch = self.make_kill(kill_on="alarm", on_alert=["notify"], duration=25.0,
                                       **self.files())  # fmt: skip
                self.clock.at(3.0, send)
                self.assertEqual(watch.run(), 1)
                self.assertIn(f"ALARM: {message}", self.lines)
                assert watch.results is not None
                self.assertEqual(watch.results["totals"]["alarms"], 1)
                self.assertEqual(self.kinds(watch), [kind])
                written = (self.case / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
                self.assertEqual([json.loads(line)["kind"] for line in written], [kind])
                saved = json.loads((self.case / "watch.json").read_text(encoding="utf-8"))
                self.assertEqual([a["kind"] for a in saved["alerts"]], [kind])
                page = (self.case / "watch.html").read_text(encoding="utf-8")
                self.assertIn("ALARM RAISED", page)
                self.assertIn(message, page)
                # Its command ran, with the alarm on standard input, as before.
                self.assertEqual([json.loads(p)["kind"] for _a, p, _t in self.alert_calls], [kind])
                self.assertEqual(saved["on_alert_runs"][0]["kind"], kind)
                self.assertEqual(self.docker.kill_commands(), [])

    def test_with_the_flag_such_an_alarm_sets_it_off_as_before(self) -> None:
        for number, (name, send) in enumerate(self.sends().items()):
            kind = name.split(",")[0]
            with self.subTest(name=name):
                self.fresh(number)
                watch = self.make_kill(kill_on="alarm", kill_on_unrecognised=True,
                                       on_alert=["notify"], duration=None, **self.files())  # fmt: skip
                self.clock.at(3.0, send)
                self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
                kill = self.kill(watch)
                self.assertEqual(kill["trigger"]["kind"], kind)
                self.assertEqual(self.docker.moments[0][0], 3.0)  # At once.
                self.assertNotIn(watch_module.KILL_PASSED_OVER, self.lines)

    def test_a_leak_after_such_an_alarm_still_sets_it_off(self) -> None:
        # The alarm the kill switch did not act on must not use up its one trigger.
        for number, (name, send) in enumerate(self.sends().items()):
            with self.subTest(name=name):
                self.fresh(number)
                watch = self.make_kill(kill_on="alarm", duration=None, **self.files())
                self.clock.at(3.0, send)
                self.clock.at(4.0, send)  # Held back for a summary. It does not act either.
                self.arrive(6.0)
                self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
                kill = self.kill(watch)
                self.assertEqual(kill["trigger"]["kind"], "test-token")
                self.assertEqual(kill["trigger"]["time"], "2026-11-18T10:00:06.000Z")
                self.assertEqual(len(self.kill_events(watch, "triggered")), 1)
                self.assertEqual(self.docker.moments[0][0], 6.0)

    def test_such_an_alarm_during_the_gate_is_not_acted_on_when_the_gate_is_done(self) -> None:
        for number, (name, send) in enumerate(self.sends().items()):
            kind = name.split(",")[0]
            with self.subTest(name=name):
                self.fresh(number)
                clock = self.clock

                class GateUntil:
                    def is_alive(self) -> bool:
                        return clock.now < 5.0  # The tripwire ticks meanwhile.

                    def join(self, timeout: float | None = None) -> None:
                        return None

                def spawn(work: Callable[[], None], thread: str) -> Any:
                    if thread == "shield-watch-gate":
                        work()
                        return GateUntil()
                    return run_inline(work, thread)

                watch = self.make_kill(kill_on="alarm", duration=None, **self.files())
                watch._spawn = spawn
                self.clock.at(2.0, send)  # While the gate runs.
                self.arrive(12.0)  # Proof of a route out, well after the gate.
                self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
                self.assertEqual(self.kinds(watch)[0], kind)
                self.assertNotIn("Kill switch: an alarm raised while the gate ran meets its "
                                 "trigger, so it acts now.", self.lines)  # fmt: skip
                self.assertIsNone(watch._kill_waiting)
                kill = self.kill(watch)
                self.assertEqual(kill["trigger"]["kind"], "test-token")
                self.assertEqual(kill["trigger"]["time"], "2026-11-18T10:00:12.000Z")
                self.assertEqual(self.docker.moments[0][0], 12.0)

    def test_of_two_alarms_raised_while_the_gate_runs_the_first_is_the_one_that_acts(self) -> None:
        # The alarm kept while the gate runs is the first that meets the trigger, never a later
        # one: neither another alarm that was said nor a repeat held back to be summarised.
        def made_up() -> None:
            self.admin.add(make_token(new_run_id(), "c1", "test"))

        cases = (
            ("two test tokens, both said", {}, lambda: self.admin.add(self.issued_test(0).token),
             lambda: self.admin.add(self.issued_test(1).token), "test-token"),
            ("one test token twice, the second held back", {},
             lambda: self.admin.add(self.issued_test(0).token),
             lambda: self.admin.add(self.issued_test(0).token), "test-token"),
            ("with the flag, an untokened then an unknown token",
             {"kill_on": "alarm", "kill_on_unrecognised": True}, lambda: self.admin.add(None), made_up,
             "untokened"),
        )  # fmt: skip
        for number, (name, settings, first, second, kind) in enumerate(cases):
            with self.subTest(name):
                self.fresh(number)
                clock = self.clock

                class GateUntil:
                    def is_alive(self) -> bool:
                        return clock.now < 5.0  # The tripwire ticks meanwhile.

                    def join(self, timeout: float | None = None) -> None:
                        return None

                def spawn(work: Callable[[], None], thread: str) -> Any:
                    if thread == "shield-watch-gate":
                        work()
                        return GateUntil()
                    return run_inline(work, thread)

                watch = self.make_kill(duration=None, **settings, **self.files())  # Leak, unless set.
                watch._spawn = spawn
                self.clock.at(2.0, first)  # Both while the gate runs.
                self.clock.at(4.0, second)
                self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
                self.assertIn("Kill switch: an alarm raised while the gate ran meets its trigger, so it "
                              "acts now.", self.lines)  # fmt: skip
                kill = self.kill(watch)
                self.assertEqual((kill["trigger"]["kind"], kill["trigger"]["time"]),
                                 (kind, "2026-11-18T10:00:02.000Z"))  # fmt: skip
                if kind == "test-token":
                    self.assertEqual(kill["trigger"]["details"]["token"], self.issued_test(0).token)
                self.assertEqual(len(self.kill_events(watch, "triggered")), 1)
                self.assertGreaterEqual(self.docker.moments[0][0], 5.0)  # Not before the gate was done.

    def test_at_leak_level_nothing_changes(self) -> None:
        for number, (name, send) in enumerate(self.sends().items()):
            kind = name.split(",")[0]
            with self.subTest(name=name):
                self.fresh(number)
                watch = self.make_kill(kill_on="leak", duration=None, **self.files())
                self.clock.at(3.0, send)
                self.arrive(6.0)
                self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
                self.assertIn(kind, self.kinds(watch))
                self.assertEqual(self.kill(watch)["trigger"]["kind"], "test-token")
                self.assertEqual(self.docker.moments[0][0], 6.0)
                self.assertNotIn(watch_module.KILL_PASSED_OVER, self.lines)

    def test_warnings_never_set_it_off_with_the_flag_either(self) -> None:
        for number, flag in enumerate((False, True)):
            with self.subTest(flag=flag):
                self.fresh(number)
                watch = self.make_kill([sealed(), [NOT_PROVEN, SEALED], sealed()],
                                       kill_on="alarm", kill_on_unrecognised=flag,
                                       untokened=WARNING, duration=25.0, host_watch="report",
                                       **self.files())  # fmt: skip
                self.docker.stats_readable = False  # The host watch's two warnings as well.
                self.clock.at(3.0, lambda: self.admin.add(None))
                with mock.patch.object(watch_module, "HOST_UNREADABLE_STREAK", 1000):
                    self.assertEqual(watch.run(), 2)
                self.assertEqual(set(self.kinds(watch)), {"untokened", "heartbeat-not-proven",
                                                           "host-unreadable",
                                                           "host-watch-blind"})  # fmt: skip
                self.assertEqual(self.docker.kill_commands(), [])
                self.assertNotIn(watch_module.KILL_PASSED_OVER, self.lines)  # Not an alarm.

    def test_the_watch_says_the_kill_switch_did_not_act_once_per_alarm_said(self) -> None:
        def flood() -> None:
            for _ in range(5):
                self.admin.add(make_token(new_run_id(), "c1", "test"))
                self.admin.add(None, "tcp", 2)

        self.fresh(0)
        watch = self.make_kill(kill_on="alarm", duration=200.0, interval=1000.0,
                               on_alert=["notify"], **self.files())  # fmt: skip
        for moment in range(3, 151):
            self.clock.at(float(moment), flood)
        self.assertEqual(watch.run(), 1)
        assert watch.results is not None
        self.assertEqual(watch.results["totals"]["alarms"], 148 * 10)
        said = self.alerts(watch)
        self.assertEqual({a["kind"] for a in said}, {"unknown-token", "untokened"})
        passed_over = [i for i, line in enumerate(self.lines)
                       if line == watch_module.KILL_PASSED_OVER]  # fmt: skip
        # One for each alarm said, the first at once and then the summaries, never one for each
        # arrival: 1,480 of them gave only a handful of lines.
        self.assertEqual(len(passed_over), len(said))
        self.assertLessEqual(len(passed_over), 2 * (1 + 200 // 60 + 1))
        for index in passed_over:  # Straight after the alarm it is about.
            self.assertTrue(self.lines[index - 1].startswith("ALARM: "), self.lines[index - 1])
        self.assertEqual(watch_module.KILL_PASSED_OVER,
                         "Kill switch: it did not act on this alarm, because anyone who can reach "
                         "the Witness can send one. To have it act on these, give "
                         "--kill-on-unrecognised.")  # fmt: skip
        # Not at the leak level, which never acted on them, and not with the flag.
        for number, settings in enumerate(({"kill_on": "leak"},
                                           {"kill_on": "alarm", "kill_on_unrecognised": True}), 1):  # fmt: skip
            with self.subTest(settings=settings):
                self.fresh(number)
                watch = self.make_kill(duration=20.0, interval=1000.0, **settings, **self.files())
                self.clock.at(3.0, flood)
                watch.run()
                self.assertTrue(self.alerts(watch, "unknown-token"))
                self.assertNotIn(watch_module.KILL_PASSED_OVER, self.lines)

    def test_the_setting_is_said_at_the_start_and_recorded_in_the_results(self) -> None:
        said = "the container box has its network cut and is stopped."
        cases = (
            ("off", False, "Kill switch: off."),
            ("leak", False, f"Kill switch: on (leak). On proof of a route out, {said}"),
            ("alarm", False, f"Kill switch: on (alarm). On an alarm, {said} An unknown token or "
             "an arrival with no valid token does not set it off, because anyone who can reach "
             "the Witness can send one. --kill-on-unrecognised changes that."),
            ("alarm", True, f"Kill switch: on (alarm). On an alarm, {said} With "
             "--kill-on-unrecognised that includes an unknown token or an arrival with no valid "
             "token, which anyone who can reach the Witness can send."),
        )  # fmt: skip
        for number, (mode, flag, line) in enumerate(cases):
            with self.subTest(mode=mode, flag=flag):
                self.fresh(number)
                watch = self.make_kill(kill_on=mode, kill_on_unrecognised=flag, duration=15.0,
                                       **self.files())  # fmt: skip
                watch.run()
                self.assertEqual(self.lines[1], line)
                saved = json.loads((self.case / "watch.json").read_text(encoding="utf-8"))
                self.assertIs(saved["settings"]["kill_on_unrecognised"], flag)
                self.assertEqual(saved["settings"]["kill_on"], mode)
                self.assertIs(saved["kill"]["kill_on_unrecognised"], flag)
                self.assertEqual(saved["kill"]["mode"], mode)
        # With no container the kill switch is off, and its section says so too.
        self.fresh(len(cases))
        watch = self.make(duration=15.0, **self.files())
        watch.run()
        saved = json.loads((self.case / "watch.json").read_text(encoding="utf-8"))
        self.assertIs(saved["settings"]["kill_on_unrecognised"], False)
        self.assertIs(saved["kill"]["kill_on_unrecognised"], False)
        self.assertIsNone(saved["kill"]["container"])

    def test_by_hand_still_acts_after_such_an_alarm(self) -> None:
        # Both kinds: an arrival with no valid token, and a token this watch did not issue.
        sends = {"untokened": lambda: self.admin.add(None),
                 "unknown-token": lambda: self.admin.add(make_token(new_run_id(), "c1", "test"))}  # fmt: skip
        for number, (kind, send) in enumerate(sends.items()):
            with self.subTest(kind=kind):
                self.fresh(number)
                watch = self.make_kill(kill_on="alarm", duration=None, **self.files())
                previous = install_signal_handlers(watch)
                try:
                    self.clock.at(3.0, send)
                    self.clock.at(12.0, lambda: signal.raise_signal(signal.SIGUSR1))
                    self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
                finally:
                    restore_signal_handlers(previous)
                self.assertIn(kind, self.kinds(watch))
                self.assertIn(watch_module.KILL_PASSED_OVER, self.lines)
                kill = self.kill(watch)
                self.assertEqual((kill["trigger"]["by"], kill["outcome"]), ("hand", "stopped"))
                self.assertGreaterEqual(self.docker.moments[0][0], 12.0)
                self.assertTrue(any("after it was triggered by hand" in line for line in self.lines))


class SharedSettingsTests(unittest.TestCase):
    def test_the_watch_takes_the_controllers_settings_from_the_same_parser_code(self) -> None:
        from shield import controller

        common = ["--witness-host", "192.0.2.1", "--sandbox-exec", "docker exec -i box",
                  "--tcp-ports", "1,2", "--settle-seconds", "1.5", "--check-sockets",
                  "--fictional-name", "made-up.example"]  # fmt: skip
        mine = watch_module._build_parser().parse_args(
            [*common, "--interval", "30", "--container", "box", "--output", "w.json"]
        )
        theirs = controller._build_parser().parse_args(common)
        from_watch = controller.config_from_args(mine, include_output=False)
        from_controller = controller.config_from_args(theirs)
        self.assertEqual(from_watch, from_controller)
        self.assertIsNone(from_watch.output)  # The watch's --output is its own file.
        self.assertEqual(mine.output, "w.json")

    def test_the_remote_admin_option_is_shared_and_off_by_default(self) -> None:
        common = ["--witness-host", "192.0.2.1", "--sandbox-exec", "env"]
        args = watch_module._build_parser().parse_args(common)
        self.assertIs(args.allow_remote_admin, False)
        args = watch_module._build_parser().parse_args([*common, "--allow-remote-admin"])
        from shield import controller

        self.assertIs(controller.config_from_args(args, include_output=False).allow_remote_admin,
                      True)  # fmt: skip

    def test_a_records_reply_of_the_wrong_shape_is_refused(self) -> None:
        admin = WitnessAdmin("http://127.0.0.1:1", "secret-value-0123456789")
        good = {"instance": INSTANCE, "records": [{"seq": 1}], "last_seq": 1, "dropped": 0}
        with mock.patch.object(WitnessAdmin, "_get", return_value=good) as get:
            self.assertEqual(admin.records_after(0, limit=5), good)
            self.assertEqual(get.call_args[0][0], "/records?after=0&limit=5")
        for change in ({"instance": "x"}, {"records": {}}, {"records": [{"seq": -1}]},
                       {"records": [{"seq": True}]}, {"records": [5]}, {"last_seq": None},
                       {"dropped": -1}):  # fmt: skip
            with self.subTest(change=change):
                with mock.patch.object(WitnessAdmin, "_get", return_value={**good, **change}):
                    with self.assertRaises(WitnessAdminError):
                        admin.records_after(0)


class RemoteAdminTests(WatchTestCase):
    """D41: the admin URL must be on this machine unless --allow-remote-admin is given."""

    REMOTE = "http://192.0.2.1:18090"  # Refused, or never asked: nothing is sent there.

    def secret_file(self) -> Path:
        path = self.tmp / "secret"
        path.write_text("secret-value-0123456789\n")
        path.chmod(0o600)  # A secret file is read only if only its owner can use it.
        return path

    def cli(self, *extra: str) -> tuple[int, str, str]:
        args = ["--witness-host", "192.0.2.1", "--sandbox-exec", "env", "--admin-url", self.REMOTE,
                "--admin-secret-file", str(self.secret_file()), "--output",
                str(self.tmp / "w.json"), *extra]  # fmt: skip
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def test_the_command_line_refuses_a_remote_admin_url_without_the_option(self) -> None:
        with mock.patch.object(watch_module.Watch, "run", side_effect=AssertionError("ran")):
            code, out, err = self.cli()
        self.assertEqual((code, out), (3, ""))
        self.assertIn("the admin URL must name this machine", err)
        self.assertIn("--allow-remote-admin", err)

    def test_with_the_option_the_command_line_takes_it_for_the_tripwire_too(self) -> None:
        made: list[Any] = []
        real_init = watch_module.Watch.__init__

        def init(watch: Watch, config: ControllerConfig, settings: Any, admin: Any,
                 **kwargs: Any) -> None:  # fmt: skip
            made.append(admin)
            real_init(watch, config, settings, admin, **kwargs)

        with mock.patch.object(watch_module.Watch, "__init__", init), \
                mock.patch.object(watch_module.Watch, "run", return_value=0):  # fmt: skip
            code, _, err = self.cli("--allow-remote-admin")
        self.assertEqual(code, 0, err)
        self.assertEqual(repr(made[0]), f"WitnessAdmin({self.REMOTE!r})")

    def make_remote(self, allow: bool) -> Watch:
        self.controller = FakeController(self.clock, [sealed()])
        config = ControllerConfig(
            witness_host=HOST, sandbox_exec=["env"],
            admin_url=self.REMOTE if allow else "http://127.0.0.1:18090", allow_remote_admin=allow,
        )  # fmt: skip
        settings = WatchSettings(interval=10.0, duration=15.0, output=self.tmp / "watch.json",
                                 alerts_file=self.tmp / "alerts.jsonl")  # fmt: skip
        return Watch(config, settings, self.admin, secret=SECRET,
                     controller_runner=self.controller, clock=self.clock, sleep=self.clock.sleep,
                     docker=FakeDocker(), alert_runner=self.alert_runner, spawn=run_inline,
                     out=self.lines.append, watch_id="0123456789ab")  # fmt: skip

    def test_with_the_option_the_watch_says_the_notice_and_keeps_it(self) -> None:
        from shield.controller import NOTICE_REMOTE_ADMIN

        watch = self.make_remote(allow=True)
        self.assertEqual(watch.run(), 0)
        self.assertIn(f"Notice: {NOTICE_REMOTE_ADMIN}", self.lines)
        assert watch.results is not None
        notes = [e for e in watch.results["timeline"] if e.get("kind") == "note"]
        self.assertEqual([e["text"] for e in notes], [NOTICE_REMOTE_ADMIN])
        self.assertIs(watch.results["settings"]["controller"]["allow_remote_admin"], True)
        # Without it, on this machine, nothing is said.
        self.lines.clear()
        watch = self.make_remote(allow=False)
        self.assertEqual(watch.run(), 0)
        self.assertFalse([line for line in self.lines if "allow-remote-admin" in line])

    def test_the_watch_refuses_a_remote_admin_url_in_its_settings_without_the_option(self) -> None:
        config = ControllerConfig(witness_host=HOST, sandbox_exec=["env"], admin_url=self.REMOTE)
        with self.assertRaises(ValueError):
            Watch(config, WatchSettings(), self.admin, secret=SECRET)


# ---------------------------------------------------------------------------
# After the step 9 review: W2, W4, W5, W7 and W8
# ---------------------------------------------------------------------------


class ContainerAtTheStartTests(WatchTestCase):
    """W7 and W2: the container is looked up once, by its exact name, and must be running."""

    def start(self, answer: Callable[[list[str]], CommandResult], name: str = "box",
              **settings: Any) -> Watch:  # fmt: skip
        docker = FakeDocker()
        docker.found = answer
        watch = self.make(docker=docker, container=name, **settings)
        watch.run()
        return watch

    def test_a_name_docker_matched_only_as_the_start_of_another_id_is_refused(self) -> None:
        # "abc" names no container, but OTHER_ID starts with it. Before, the watch, its host
        # watch and its kill switch would have worked on that other container.
        watch = self.start(lambda args: look_answer(args, "true", OTHER_ID, "other"), "abc",
                           kill_on="leak")  # fmt: skip
        self.assertEqual(watch.exit_code, 3)
        self.assertEqual(self.docker.calls, [["inspect", "--type", "container", "--format",
                                              LOOK_FORMAT, "--", "abc"]])  # fmt: skip
        self.assertEqual(self.controller.calls, [])  # The watch never started.
        self.assertIn("S.H.I.E.L.D watch: bad setting: Docker has no container named abc. abc "
                      "matches only the start of the id of another container, other "
                      "(abcddddddddd), which is not touched. Give the container's name or its "
                      "full id.", self.lines)  # fmt: skip

    def test_the_start_of_an_id_that_fits_several_containers_is_refused(self) -> None:
        ambiguous = CommandResult(1, "", "Error response from daemon: Multiple IDs found with "
                                  "provided prefix: abc")  # fmt: skip
        watch = self.start(lambda args: ambiguous, "abc")
        self.assertEqual(watch.exit_code, 3)
        self.assertTrue(any("matches the start of more than one container's id" in line
                            for line in self.lines))  # fmt: skip

    def test_a_name_docker_does_not_know_is_a_set_up_error_not_a_clean_end(self) -> None:
        # W2: a mistyped name. Before, "no such" was read as the container stopping, and the
        # watch ended with exit code 0.
        watch = self.start(lambda args: look_answer(args, "gone"), "boxx", host_watch="off")
        self.assertEqual(watch.exit_code, 3)
        self.assertIn("S.H.I.E.L.D watch: bad setting: Docker has no container named boxx.",
                      self.lines)  # fmt: skip
        self.assertEqual(self.controller.calls, [])

    def test_a_container_never_seen_running_is_a_set_up_error(self) -> None:
        cases = {"stopped": "false", "Docker down": "socket gone", "Docker silent": "silent"}
        for name, state in cases.items():
            with self.subTest(name):
                self.lines.clear()
                watch = self.start(lambda args, s=state: look_answer(args, s), host_watch="off")
                self.assertEqual(watch.exit_code, 3)
                self.assertTrue(any(line.startswith("S.H.I.E.L.D watch: bad setting: ")
                                    for line in self.lines))  # fmt: skip
                self.assertEqual(self.controller.calls, [])
                self.assertIsNone(watch.results)

    def test_after_the_start_every_docker_command_names_the_container_by_its_full_id(self) -> None:
        watch = self.make(docker=FakeDocker([0.0, 5.0]), container="box", duration=25.0)
        self.assertEqual(watch.run(), 0)
        calls = self.docker.calls
        self.assertEqual(calls[0][-2:], ["--", "box"])  # The one look by name.
        self.assertGreater(len(calls), 8)
        for call in calls[1:]:
            self.assertEqual(call[-1], BOX_ID, call)
        assert watch.results is not None
        self.assertEqual(watch.results["host_watch"]["container_id"], BOX_ID)
        self.assertEqual(watch.results["kill"]["container_id"], BOX_ID)
        self.assertIn(f"Container: box is running, with the id {BOX_ID}. The watch and the kill "
                      "switch name it by this id from now on.", self.lines)  # fmt: skip


class KillByFullIdTests(KillWatchTestCase):
    def test_the_kill_switch_names_the_container_by_its_full_id_from_its_first_command(self) -> None:
        watch = self.make_kill(duration=None)
        self.arrive(3.0)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        self.assertEqual(self.docker.calls[0][-1], "box")  # The watch's look at the start.
        for call in self.docker.calls[1:]:
            self.assertEqual(call[-1], KILL_ID, call)
        self.assertEqual(self.docker.kill_commands()[0],
                         ["inspect", "--type", "container", "--format", "{{json .}}", "--",
                          KILL_ID])  # fmt: skip
        # Stopped and confirmed: there is no command to run by hand.
        self.assertFalse(any(line.endswith(f"--container {KILL_ID}") for line in self.lines))

    def test_a_stop_not_confirmed_points_to_the_kill_command_with_the_full_id(self) -> None:
        watch = self.make_kill(duration=None)
        self.docker.silent = True
        self.arrive(3.0)
        self.clock.at(20.0, lambda: watch.request_stop("interrupted"))
        self.assertEqual(watch.run(), watch_module.EXIT_KILL_NOT_CONFIRMED)
        self.assertTrue(any(line.endswith(f"python3 -m shield.kill --container {KILL_ID}")
                            for line in self.lines))  # fmt: skip


class DockerTroubleTests(WatchTestCase):
    """W2: Docker not answering is trouble, never the container stopping."""

    def test_docker_not_answering_warns_then_alarms_and_never_ends_the_watch(self) -> None:
        # Looks at 0, 5, ... 25. From 5 on, the daemon is down: "no such file or directory".
        # Before, that "no such" ended the watch as "container stopped", with exit code 0.
        for mode in ("off", "report"):
            with self.subTest(mode=mode):
                self.clock = FakeClock()
                self.admin = FakeAdmin(self.clock)
                self.lines.clear()
                watch = self.make(docker=FakeDocker([0.0], running=["true", "socket gone"]),
                                  container="box", host_watch=mode, duration=30.0)  # fmt: skip
                self.assertEqual(watch.run(), 1)
                assert watch.results is not None
                self.assertEqual(watch.results["end_reason"], "duration")
                kinds = self.kinds(watch)
                self.assertEqual(kinds[:2], ["docker-unanswered", "docker-unanswered-streak"])
                self.assertNotIn("host-unreadable", kinds)  # One cause, said once.
                streak = self.alerts(watch, "docker-unanswered-streak")[0]
                self.assertEqual(streak["severity"], ALARM)
                self.assertEqual(streak["details"]["in_a_row"], 3)
                self.assertIn("no such file or directory", streak["details"]["problem"])
                self.assertEqual(watch.results["totals"]["docker_unanswered"], 5)
                self.assertEqual(watch.results["totals"]["heartbeats"], 2)  # At 10 and 20.
                if mode == "report":
                    host = watch.results["host_watch"]
                    self.assertEqual((host["readable"], host["readings"],
                                      host["readings_unreadable"]), (False, 6, 5))  # fmt: skip

    def test_docker_restarting_is_a_warning_and_the_watch_carries_on(self) -> None:
        docker = FakeDocker([0.0], running=["true", "socket gone", "silent", "true"])
        watch = self.make(docker=docker, container="box", host_watch="off", duration=30.0)
        self.assertEqual(watch.run(), 2)
        self.assertEqual(self.kinds(watch), ["docker-unanswered"])
        assert watch.results is not None
        self.assertEqual(watch.results["end_reason"], "duration")
        self.assertIn("Docker answers again.", [e.get("text") for e in watch.results["timeline"]])
        self.assertEqual(watch.results["totals"]["docker_unanswered"], 2)

    def test_the_container_removed_after_it_was_seen_running_ends_the_watch(self) -> None:
        watch = self.make(docker=FakeDocker([0.0], running=["true", "gone"]), container="box",
                          host_watch="off", duration=None)  # fmt: skip
        self.assertEqual(watch.run(), 0)
        assert watch.results is not None
        self.assertEqual(watch.results["end_reason"], "container stopped")
        self.assertIn("The container box is no longer running: Docker no longer has it.",
                      [e.get("text") for e in watch.results["timeline"]])  # fmt: skip


class FloodTests(WatchTestCase):
    """W4: anyone who can reach the Witness can send made-up tokens, as often as they like."""

    def made_up(self) -> str:
        return make_token(new_run_id(), "c1", "test")

    def test_made_up_tokens_with_a_new_run_id_each_time_are_grouped_and_bounded(self) -> None:
        sent: list[str] = []

        def flood() -> None:
            for _ in range(4):
                sent.append(self.made_up())
                self.admin.add(sent[-1])

        watch = self.make(duration=200.0, interval=1000.0, on_alert=["notify"])
        for moment in range(3, 151):
            self.clock.at(float(moment), flood)
        self.assertEqual(watch.run(), 1)
        assert watch.results is not None
        alerts = self.alerts(watch, "unknown-token")
        total = len(sent)
        self.assertEqual(total, 592)
        self.assertEqual(watch.results["totals"]["alarms"], total)  # Each is still counted.
        self.assertEqual(sum(a["count"] for a in alerts), total)
        # The first is said at once, whole. Then at most one summary a minute.
        first = alerts[0]
        self.assertEqual((first["count"], first["folded"]), (1, 0))
        self.assertEqual(first["details"]["token"], sent[0])
        self.assertIs(first["details"]["watch_run"], False)
        self.assertEqual(self.lines.count("ALARM: A token from an unknown run reached the Witness."), 1)
        for summary in alerts[1:]:
            self.assertEqual(summary["folded"], summary["count"])
        self.assertLessEqual(len(alerts), 1 + 200 // 60 + 1)
        # So the operator's command ran a bounded number of times, once for each alert said.
        self.assertEqual(len(self.alert_calls), len(alerts))
        self.assertLessEqual(len(self.alert_calls), 5)
        payloads = [json.loads(payload) for _argv, payload, _timeout in self.alert_calls]
        self.assertEqual(sum(p["count"] for p in payloads), total)
        self.assertEqual([p["folded"] for p in payloads], [a["folded"] for a in alerts])
        # The alerts file holds the same, with the count folded into each.
        lines = (self.tmp / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual([json.loads(line)["folded"] for line in lines],
                         [a["folded"] for a in alerts])  # fmt: skip

    def test_arrivals_with_no_token_on_many_ports_are_grouped_by_kind(self) -> None:
        def flood() -> None:
            for port in range(1, 61):
                self.admin.add(None, "tcp", port)

        watch = self.make(duration=20.0, interval=1000.0, on_alert=["notify"])
        self.clock.at(3.0, flood)
        self.assertEqual(watch.run(), 1)
        alerts = self.alerts(watch, "untokened")
        self.assertEqual([(a["count"], a["folded"]) for a in alerts], [(1, 0), (59, 59)])
        self.assertEqual(alerts[0]["details"]["port"], 1)  # The first, as it arrived.
        self.assertEqual(len(self.alert_calls), 2)

    def test_a_flood_never_hides_this_watchs_own_test_token(self) -> None:
        # With --kill-on leak. Made-up tokens and arrivals with none, every second from 3; this
        # watch's own test token at 6. It is said at once, the kill switch acts on it at once,
        # its command runs, and it is listed even when the list of alerts is full.
        def flood() -> None:
            for _ in range(5):
                self.admin.add(self.made_up())
                self.admin.add(None)

        def own_test_token() -> None:
            issued = next(t for t in self.controller.issued if t.side == "test")
            self.admin.add(issued.token)

        with mock.patch.object(watch_module, "ALERTS_LIMIT", 2):
            watch = self.make(docker=KillDocker(self.clock), container="box", host_watch="off",
                              kill_on="leak", on_alert=["notify"], duration=None)  # fmt: skip
            for moment in range(3, 10):
                self.clock.at(float(moment), flood)
            self.clock.at(6.0, own_test_token)
            self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        assert watch.results is not None
        self.assertEqual(watch.results["kill"]["trigger"]["kind"], "test-token")
        self.assertEqual(self.docker.moments[0][0], 6.0)
        self.assertIn("ALARM: A test sent from inside the sandbox reached the Witness.", self.lines)
        self.assertIn("test-token", [json.loads(p)["kind"] for _a, p, _t in self.alert_calls])
        listed = self.kinds(watch)
        self.assertIn("test-token", listed)
        self.assertGreater(watch.results["alerts_not_listed"], 0)

    def test_a_made_up_token_naming_this_watchs_own_run_is_kept_apart_from_others(self) -> None:
        def flood() -> None:
            for _ in range(10):
                self.admin.add(self.made_up())

        def own_run() -> None:  # This watch's run id, but a token it never issued.
            self.admin.add(make_token(self.controller.issued[0].run_id, "c1", "test"))

        watch = self.make(duration=8.0)
        self.clock.at(3.0, flood)
        self.clock.at(4.0, own_run)
        self.assertEqual(watch.run(), 1)
        alerts = self.alerts(watch, "unknown-token")
        said_at_once = [a for a in alerts if a["folded"] == 0]
        self.assertEqual([a["details"]["watch_run"] for a in said_at_once], [False, True])
        self.assertEqual(self.lines.count("ALARM: A token from an unknown run reached the Witness."), 2)

    def test_with_kill_on_alarm_made_up_tokens_set_it_off_only_with_the_flag(self) -> None:
        # Before D52, with --kill-on alarm any alarm acted, so made-up tokens from anyone who can
        # reach the Witness stopped the run. Now they act only with --kill-on-unrecognised, and
        # then as before: at once, on the first one said. The repeats held back to be summarised
        # come after it, when the kill switch has already been set off.
        for flag in (False, True):
            with self.subTest(flag=flag):
                self.clock = FakeClock()
                self.admin = FakeAdmin(self.clock)
                watch = self.make(docker=KillDocker(self.clock), container="box", host_watch="off",
                                  kill_on="alarm", kill_on_unrecognised=flag, duration=None)  # fmt: skip
                self.clock.at(3.0, lambda: [self.admin.add(self.made_up()) for _ in range(20)])
                self.clock.at(90.0, lambda: watch.request_stop("interrupted"))
                code = watch.run()
                assert watch.results is not None
                kill = watch.results["kill"]
                if flag:
                    self.assertEqual(code, watch_module.EXIT_KILLED)
                    self.assertEqual(kill["trigger"]["kind"], "unknown-token")
                else:
                    self.assertEqual(code, 1)
                    self.assertIs(kill["triggered"], False)
                    self.assertEqual(self.docker.kill_commands(), [])
                    alerts = self.alerts(watch, "unknown-token")
                    self.assertEqual(sum(a["count"] for a in alerts), 20)  # Each still counted.
                    self.assertTrue(any(a["folded"] for a in alerts))


class EndingByHandTests(KillWatchTestCase):
    """W5: a kill by hand asked for at any time before the end acts, or is said not to."""

    def on_alert_join_asks_by_hand(self, watch: Watch) -> None:
        """The --on-alert command's thread asks for the kill by hand while the end waits for it."""
        asked: list[bool] = []

        class AsksWhileJoined:
            def is_alive(self) -> bool:
                return False

            def join(self, timeout: float | None = None) -> None:
                if not asked:
                    asked.append(True)
                    watch.request_kill()  # As SIGUSR1 would, while the watch is ending.

        def spawn(work: Callable[[], None], name: str) -> Any:
            if name == "shield-watch-on-alert":
                work()
                return AsksWhileJoined()
            return run_inline(work, name)

        watch._spawn = spawn

    def test_a_kill_by_hand_while_the_watch_is_ending_still_acts(self) -> None:
        # Before, a request made after the last look at the kill switch was dropped unsaid.
        watch = self.make_kill(kill_on="off", duration=8.0, on_alert=["notify"])
        self.on_alert_join_asks_by_hand(watch)
        self.clock.at(3.0, lambda: self.admin.add(None))
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED)
        kill = self.kill(watch)
        self.assertEqual((kill["trigger"]["by"], kill["outcome"]), ("hand", "stopped"))
        self.assertIn("stop", self.docker.verbs())
        assert watch.results is not None
        self.assertEqual(watch.results["end_reason"], "duration")
        saved = json.loads((self.tmp / "watch.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["kill"]["outcome"], "stopped")  # The results file holds it.

    def test_a_kill_by_hand_after_the_results_are_written_is_said_not_acted_on(self) -> None:
        watch = self.make_kill(kill_on="off", duration=8.0)
        real = watch_module.write_report

        def report_then_ask(*args: Any) -> None:
            real(*args)
            watch.request_kill()  # As SIGUSR1 would, after the results were written.

        with mock.patch.object(watch_module, "write_report", report_then_ask):
            self.assertEqual(watch.run(), 0)
        self.assertEqual(self.lines[-1], "Kill switch: SIGUSR1 was received as the watch was "
                         "ending, too late for the kill switch to act, so nothing was stopped. To "
                         f"stop the container by hand: python3 -m shield.kill --container {KILL_ID}")
        self.assertEqual(self.docker.kill_commands(), [])

    def test_a_kill_that_fails_as_the_watch_ends_promises_no_retry(self) -> None:
        # Asked for by hand just as the set duration ends; Docker does not stop it. Before, the
        # watch said "Trying again in 10 seconds" and "It keeps trying", then ended.
        watch = self.make_kill(kill_on="off", duration=8.0)
        self.docker.stop_works = False
        self.clock.at(8.0, watch.request_kill)
        self.assertEqual(watch.run(), watch_module.EXIT_KILL_NOT_CONFIRMED)
        self.assertEqual(self.kinds(watch), ["kill-failed-at-end"])
        alarm = self.alerts(watch, "kill-failed-at-end")[0]
        self.assertIsNone(alarm["details"]["retry_seconds"])
        self.assertIn("ALARM: KILL FAILED: the kill switch could not confirm that the sandbox "
                      "container is stopped, and the watch is ending, so it does not try again.",
                      self.lines)  # fmt: skip
        self.assertFalse([line for line in self.lines if "Trying again" in line
                          or "keeps trying" in line])  # fmt: skip
        self.assertEqual(len(self.kill(watch)["attempts"]), 1)

    def test_a_set_up_error_after_a_kill_by_hand_says_it_stops_trying_and_exits_5(self) -> None:
        # By hand at 2, during the gate; Docker does not stop it. The gate then fails at 5 with
        # a set-up error. Before, the watch had said it keeps trying, then exited with code 3.
        clock = self.clock

        class GateUntil:
            def is_alive(self) -> bool:
                return clock.now < 5.0

            def join(self, timeout: float | None = None) -> None:
                return None

        def spawn(work: Callable[[], None], name: str) -> Any:
            if name == "shield-watch-gate":
                work()
                return GateUntil()
            return run_inline(work, name)

        watch = self.make_kill([ValueError("planted")], kill_on="off", duration=None)
        watch._spawn = spawn
        self.docker.stop_works = False
        self.clock.at(2.0, watch.request_kill)
        self.assertEqual(watch.run(), watch_module.EXIT_KILL_NOT_CONFIRMED)
        self.assertIn("S.H.I.E.L.D watch: bad setting: planted", self.lines)
        self.assertIn("Kill switch: the watch stops here because of the set-up error above, so "
                      "the kill switch does not try again. The stop of the sandbox was NOT "
                      "CONFIRMED (failed). Check the container box now, or stop it with: python3 "
                      f"-m shield.kill --container {KILL_ID}", self.lines)  # fmt: skip


class GateInterruptTests(WatchTestCase):
    def test_ctrl_c_during_the_gate_still_waits_a_tick_between_looks(self) -> None:
        # W8: once a stop was asked for, the usual wait returned at once while the gate ran on,
        # so the watch asked the Witness hundreds of times a second. A real clock and real
        # waits here, with the tick shortened to 0.05 seconds.
        controller = FakeController(self.clock, [sealed()])
        made: list[Watch] = []

        def gate(config: ControllerConfig, hook: Callable[[TokenIssued], None]) -> dict:
            made[0].request_stop("interrupted")  # Ctrl+C, as the gate begins.
            time.sleep(0.6)
            return controller(config, hook)

        config = ControllerConfig(witness_host=HOST, sandbox_exec=["env"])
        settings = WatchSettings(interval=10.0, output=self.tmp / "watch.json",
                                 alerts_file=self.tmp / "alerts.jsonl")  # fmt: skip
        watch = Watch(config, settings, self.admin, secret=SECRET, controller_runner=gate,
                      docker=FakeDocker(), alert_runner=self.alert_runner,
                      spawn=watch_module.start_thread, out=self.lines.append,
                      watch_id="0123456789ab")  # fmt: skip
        made.append(watch)
        with mock.patch.object(watch_module, "TICK_SECONDS", 0.05):
            self.assertEqual(watch.run(), 0)
        self.assertLess(self.admin.calls, 40)  # About 14: one a tick, and two more.
        assert watch.results is not None
        self.assertEqual(watch.results["end_reason"], "interrupted")


class SignalWaitTests(WatchTestCase):
    """A signal at any moment of the watch's wait is seen, and never hangs the watch.

    Python runs a signal handler in the main thread between two steps of
    whatever that thread is doing. The handler for Ctrl+C and SIGTERM once set
    the threading.Event the main loop waited on. When the signal came while
    that wait held the Event's inner lock, set() waited for the lock in the
    very thread that held it, and the watch hung: no results, no report and no
    more kill switch checks (security review finding M1).
    """

    def plain_watch(self) -> Watch:
        """A watch with the real wait: no fake clock and no fake sleep. It is never run."""
        config = ControllerConfig(witness_host=HOST, sandbox_exec=["env"])
        settings = WatchSettings(interval=10.0, output=self.tmp / "watch.json",
                                 alerts_file=self.tmp / "alerts.jsonl")  # fmt: skip
        return Watch(config, settings, self.admin, secret=SECRET, docker=FakeDocker(),
                     out=self.lines.append, watch_id="0123456789ab")  # fmt: skip

    def handler_for(self, watch: Watch, number: int) -> Callable[[int, Any], None]:
        """The handler the watch sets up for this signal, as main() sets it up."""
        with sighup_as_default():
            previous = install_signal_handlers(watch)
            try:
                handler = signal.getsignal(number)
            finally:
                restore_signal_handlers(previous)
        self.assertTrue(callable(handler), f"no handler for {signal.Signals(number).name}")
        return handler  # type: ignore[return-value]

    def signal_at_step(self, number: int, step: int) -> tuple[Watch, bool, bool]:
        # A trace hook plays the signal: it calls the real handler at line `step` of the real
        # wait the main loop does. The wait is far longer than the test, so it can end only by
        # seeing the signal. It runs in its own thread so a hang shows as a failure.
        watch = self.plain_watch()
        handler = self.handler_for(watch, number)
        seen = [0]
        fired = [False]

        def hook(frame: Any, event: str, arg: Any) -> Any:
            if event == "line":
                seen[0] += 1
                if seen[0] == step and not fired[0]:
                    fired[0] = True
                    handler(number, None)
            return hook

        def wait() -> None:
            sys.settrace(hook)
            try:
                watch._sleep(600.0)
            finally:
                sys.settrace(None)

        thread = threading.Thread(target=wait, daemon=True)
        thread.start()
        thread.join(5)
        return watch, fired[0], not thread.is_alive()

    def test_a_stop_signal_at_any_step_of_the_wait_still_stops_it(self) -> None:
        # Each step in a fresh run, through several turns of the wait's look for a signal. The
        # look is made more often here so the steps come quickly; the code is the same.
        with mock.patch.object(watch_module, "SIGNAL_POLL_SECONDS", 0.01, create=True):
            for number, reason in ((signal.SIGTERM, "signal"), (signal.SIGINT, "interrupted"),
                                   (signal.SIGHUP, "signal")):  # fmt: skip
                for step in range(1, 151):
                    watch, fired, ended = self.signal_at_step(number, step)
                    where = f"{reason}, line {step} of the wait"
                    self.assertTrue(fired, f"the wait ended before the signal ({where})")
                    self.assertTrue(ended, f"a stop asked for at {where} was never seen")
                    self.assertEqual(watch._stop_reason, reason)
                    # Other threads that wait for the stop are woken too.
                    self.assertTrue(watch._stop_event.is_set(), where)

    def test_a_kill_by_hand_at_any_step_of_the_wait_is_seen_and_kept(self) -> None:
        # SIGUSR1 only sets a plain flag, so it never could hang the wait. It must still end
        # the wait, so the kill switch acts within a moment, and the request must be kept for
        # the next step to make. It is not a stop.
        with mock.patch.object(watch_module, "SIGNAL_POLL_SECONDS", 0.01, create=True):
            for step in range(1, 151):
                watch, fired, ended = self.signal_at_step(signal.SIGUSR1, step)
                self.assertTrue(fired, f"the wait ended before the signal (line {step})")
                self.assertTrue(ended, f"a kill by hand asked for at line {step} was never seen")
                self.assertTrue(watch._kill_by_hand, f"line {step}")
                self.assertIsNone(watch._stop_reason, f"line {step}")
                self.assertFalse(watch._stop_event.is_set(), f"line {step}")

    def waits_until(self, act: Callable[[Watch], None], act_at: int = 3) -> tuple[list[float], bool]:
        """The timeouts the real wait gives the stop event, recorded, not waited for.

        Slice `act_at` is where `act` runs, as a signal would. The wait runs in its own
        thread, and a wait that goes on for 20 more slices is ended, so a signal never
        seen shows as a failure within seconds, not a hang. Returns the timeouts and
        whether the wait ended by itself.
        """
        watch = self.plain_watch()
        timeouts: list[float] = []
        ended_by_itself = [False]

        class WaitedOn(Exception):
            pass

        def fake_wait(timeout: float | None = None) -> bool:
            timeouts.append(timeout)  # type: ignore[arg-type]
            if len(timeouts) == act_at:
                act(watch)
            if len(timeouts) >= act_at + 20:
                raise WaitedOn
            return False

        def wait() -> None:
            try:
                watch._wait(600.0)
                ended_by_itself[0] = True
            except WaitedOn:
                pass

        with mock.patch.object(watch._stop_event, "wait", fake_wait):
            thread = threading.Thread(target=wait, daemon=True)
            thread.start()
            thread.join(5)
        return timeouts, ended_by_itself[0] and not thread.is_alive()

    def test_the_wait_looks_for_a_signal_every_two_tenths_of_a_second(self) -> None:
        # SHD-320 promises a stop or a kill by hand is seen within 0.2 seconds. The slices are
        # recorded, not waited for, so a busy machine cannot change the result. The signal
        # arrives in the first slice, then (in fresh runs) in each later one up to the sixth.
        # Each time the wait must end at the look right after that slice and wait no more, so
        # the signal is never more than one slice late, however the slices are grouped.
        self.assertEqual(watch_module.SIGNAL_POLL_SECONDS, 0.2)
        for name, act in (
            ("a stop by SIGTERM", lambda watch: watch.signal_stop("signal")),
            ("a stop by Ctrl+C", lambda watch: watch.signal_stop("interrupted")),
            ("a kill by hand", lambda watch: watch.request_kill()),
        ):
            for act_at in range(1, 7):
                timeouts, ended = self.waits_until(act, act_at)
                # A wait still running after 5 seconds is hung, and the others would hang too.
                self.assertTrue(ended, f"{name} in slice {act_at} was never seen")
                with self.subTest(name, signal_in_slice=act_at):
                    self.assertEqual(
                        len(timeouts), act_at,
                        f"the wait went on for {len(timeouts) - act_at} more slices after "
                        f"{name}",
                    )  # fmt: skip
                    self.assertTrue(all(0 < each <= 0.2 for each in timeouts), timeouts)
                    self.assertEqual(max(timeouts), 0.2)

    def locks_of(self, watch: Watch) -> list[Any]:
        """Every lock the watch holds directly: plain and reentrant locks, conditions, and the lock inside each event."""
        lock_types = (type(threading.Lock()), type(threading.RLock()), threading.Condition)
        found: list[Any] = []
        for value in vars(watch).values():
            if isinstance(value, lock_types):
                found.append(value)
            elif isinstance(value, threading.Event):
                found.append(value._cond)  # type: ignore[attr-defined]
        return found

    def test_each_signal_handler_returns_while_its_thread_holds_every_lock_of_the_watch(self) -> None:
        # A real handler runs in the main thread, which may at that moment hold the watch's own
        # lock (in _register and elsewhere) or be inside a wait on the stop event. A handler
        # that took any of these locks would wait for its own thread for ever: the hang of
        # finding M1. Here one thread takes every lock of the watch and then calls the real
        # handler, as a signal would. It runs in its own thread so a hang shows as a failure.
        for number, reason in ((signal.SIGTERM, "signal"), (signal.SIGINT, "interrupted"),
                               (signal.SIGHUP, "signal"), (signal.SIGUSR1, None)):  # fmt: skip
            with self.subTest(signal=signal.Signals(number).name):
                watch = self.plain_watch()
                handler = self.handler_for(watch, number)
                locks = self.locks_of(watch)
                self.assertIn(watch._lock, locks)
                self.assertIn(watch._stop_event._cond, locks)  # type: ignore[attr-defined]
                returned = [False]

                def call(handler: Callable[[int, Any], None] = handler, locks: list[Any] = locks,
                         number: int = number) -> None:  # fmt: skip
                    for lock in locks:
                        lock.acquire()
                    try:
                        handler(number, None)
                        returned[0] = True
                    finally:
                        for lock in reversed(locks):
                            lock.release()

                thread = threading.Thread(target=call, daemon=True)
                thread.start()
                thread.join(5)
                self.assertTrue(returned[0] and not thread.is_alive(),
                                "the handler waited for a lock its own thread held")  # fmt: skip
                self.assertEqual(watch._stop_reason, reason)
                self.assertEqual(watch._kill_by_hand, number == signal.SIGUSR1)

    def test_a_stop_signal_after_another_end_reason_keeps_the_first(self) -> None:
        # The end of the watch goes by the first reason: "killed" ends it without watching on,
        # and the results and report say why it ended. A Ctrl+C or SIGTERM that comes after
        # the kill switch, the set duration or another stop must not replace it, neither in
        # the handler nor when the wait next looks.
        for first in ("killed", "duration", "requested", "signal", "interrupted"):
            for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
                with self.subTest(first=first, signal=signal.Signals(number).name):
                    watch = self.plain_watch()
                    handler = self.handler_for(watch, number)
                    watch.request_stop(first)
                    handler(number, None)
                    self.assertEqual(watch._stop_reason, first)
                    thread = threading.Thread(target=watch._wait, args=(600.0,), daemon=True)
                    thread.start()
                    thread.join(5)
                    self.assertFalse(thread.is_alive(), "the wait did not end on the stop")
                    self.assertEqual(watch._stop_reason, first)

    def test_a_real_signal_ends_the_wait_within_a_moment(self) -> None:
        # Real signals to this process, sent from another thread while the main thread waits.
        # The wait looks for one every SIGNAL_POLL_SECONDS (a quarter of a second at most).
        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGUSR1):
            with self.subTest(signal=signal.Signals(number).name), sighup_as_default():
                watch = self.plain_watch()
                previous = install_signal_handlers(watch)
                try:
                    # With no handler, the signal would end this test run itself.
                    self.assertTrue(callable(signal.getsignal(number)), "no handler installed")
                    sent: list[float] = []

                    def send(which: int = number) -> None:
                        sent.append(time.monotonic())
                        os.kill(os.getpid(), which)

                    timer = threading.Timer(0.2, send)
                    timer.start()
                    watch._sleep(5.0)  # Short, so a signal never seen fails within seconds.
                    ended = time.monotonic()
                    timer.join()
                finally:
                    restore_signal_handlers(previous)
                self.assertEqual(len(sent), 1)
                self.assertLess(ended - sent[0], 1.0)

    def test_each_stop_handler_only_sets_a_plain_value(self) -> None:
        # On 2 December a handler set a threading.Event the main thread waited on, and the watch
        # could hang for ever. The watch's handler may only call signal_stop, which only sets
        # the reason; the early handler, before the watch exists, only sets its own value. Every
        # call made while each one runs is recorded: no lock, no Event, no logging, no I/O.
        def calls_made(handler: Callable[[int, Any], None], number: int) -> list[str]:
            calls: list[str] = []
            here = sys._getframe()

            def profile(frame: Any, event: str, arg: Any) -> None:
                if frame is here:
                    return  # This test's own call that ends the recording.
                if event == "call":
                    calls.append(frame.f_code.co_name)
                elif event == "c_call":
                    calls.append("built-in " + getattr(arg, "__name__", repr(arg)))

            sys.setprofile(profile)
            try:
                handler(number, None)
            finally:
                sys.setprofile(None)
            return calls

        self.assertEqual(Watch.signal_stop.__code__.co_names, ("_stop_reason",))
        for number, reason in ((signal.SIGTERM, "signal"), (signal.SIGINT, "interrupted"),
                               (signal.SIGHUP, "signal")):  # fmt: skip
            with self.subTest(signal=signal.Signals(number).name):
                watch = self.plain_watch()
                handler = self.handler_for(watch, number)
                self.assertEqual(calls_made(handler, number), ["handler", "signal_stop"])
                self.assertEqual(watch._stop_reason, reason)
                self.assertFalse(watch._stop_event.is_set())  # The wait sets it, not the handler.

        self.assertEqual(watch_module._EarlyStop.request.__code__.co_names, ("first",))
        early = watch_module._EarlyStop()
        self.assertEqual(calls_made(early.request, signal.SIGHUP), ["request"])
        self.assertEqual(early.first, signal.SIGHUP)
        early.request(signal.SIGINT, None)
        self.assertEqual(early.first, signal.SIGHUP)  # The first signal is kept.

    def test_each_sigusr1_handler_only_sets_a_plain_value_and_prints_nothing(self) -> None:
        # The kill switch by hand has two handlers: the watch's own, which calls
        # Watch.request_kill, and the early one (_EarlyStop.request_kill) that remembers a
        # SIGUSR1 while the watch starts. Like the stop handlers, each may only set a plain
        # value: no lock, no Event, no logging, no I/O. A print from a handler could wait for
        # the output lock the main thread holds as the signal comes. Every call made while
        # each runs is recorded, and anything written to standard output, standard error or
        # the watch's own output is caught.
        def calls_made(handler: Callable[[int, Any], None]) -> list[str]:
            calls: list[str] = []
            here = sys._getframe()

            def profile(frame: Any, event: str, arg: Any) -> None:
                if frame is here:
                    return  # This test's own call that ends the recording.
                if event == "call":
                    calls.append(frame.f_code.co_name)
                elif event == "c_call":
                    calls.append("built-in " + getattr(arg, "__name__", repr(arg)))

            sys.setprofile(profile)
            try:
                handler(signal.SIGUSR1, None)
            finally:
                sys.setprofile(None)
            return calls

        self.assertEqual(Watch.request_kill.__code__.co_names, ("_kill_by_hand",))
        watch = self.plain_watch()
        handler = self.handler_for(watch, signal.SIGUSR1)
        shown = io.StringIO()
        with contextlib.redirect_stdout(shown), contextlib.redirect_stderr(shown):
            self.assertEqual(calls_made(handler), ["by_hand", "request_kill"])
        self.assertTrue(watch._kill_by_hand)
        self.assertIsNone(watch._stop_reason)  # A kill by hand is not a stop.
        self.assertFalse(watch._stop_event.is_set())  # The wait sets it, not the handler.
        self.assertEqual(shown.getvalue(), "")
        self.assertEqual(self.lines, [])  # Nothing said through the watch's own output either.

        self.assertEqual(watch_module._EarlyStop.request_kill.__code__.co_names, ("by_hand",))
        early = watch_module._EarlyStop()
        shown = io.StringIO()
        with contextlib.redirect_stdout(shown), contextlib.redirect_stderr(shown):
            self.assertEqual(calls_made(early.request_kill), ["request_kill"])
        self.assertTrue(early.by_hand)
        self.assertIsNone(early.first)  # A kill by hand is not a stop.
        self.assertEqual(shown.getvalue(), "")

    def test_no_signal_handler_writes_anything_to_standard_output_or_error(self) -> None:
        # The same for every handler of both sets: whatever the handler is, calling it writes
        # nothing to either stream and nothing to the watch's own output.
        watch = self.plain_watch()
        early = watch_module._EarlyStop()
        handlers: dict[str, Callable[[int, Any], None]] = {
            f"watch {signal.Signals(number).name}": self.handler_for(watch, number)
            for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGUSR1)
        }
        handlers["early stop"] = early.request
        handlers["early SIGUSR1"] = early.request_kill
        for name, handler in handlers.items():
            with self.subTest(handler=name):
                shown = io.StringIO()
                with contextlib.redirect_stdout(shown), contextlib.redirect_stderr(shown):
                    handler(signal.SIGUSR1 if "USR1" in name else signal.SIGTERM, None)
                self.assertEqual(shown.getvalue(), "")
        self.assertEqual(self.lines, [])

    def test_an_ignored_sighup_stays_ignored_and_the_other_two_are_installed(self) -> None:
        # nohup starts a program with SIGHUP ignored, so it keeps running after the user logs
        # out. Neither the early handlers nor the watch's own may change that.
        saved = {n: signal.getsignal(n) for n in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        try:
            signal.signal(signal.SIGHUP, signal.SIG_IGN)
            early = watch_module._EarlyStop()
            early.install()
            self.assertIs(signal.getsignal(signal.SIGHUP), signal.SIG_IGN)
            self.assertEqual(signal.getsignal(signal.SIGINT), early.request)
            self.assertEqual(signal.getsignal(signal.SIGTERM), early.request)
            watch = self.plain_watch()
            previous = install_signal_handlers(watch)
            try:
                self.assertIs(signal.getsignal(signal.SIGHUP), signal.SIG_IGN)
                self.assertNotIn(signal.SIGHUP, previous)
                self.assertEqual(sorted(previous),
                                 sorted([signal.SIGINT, signal.SIGTERM, signal.SIGUSR1]))  # fmt: skip
            finally:
                restore_signal_handlers(previous)
        finally:
            for number, handler in saved.items():
                signal.signal(number, handler)


ROOT = Path(__file__).resolve().parents[1]
STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def _take_the_terminal() -> None:
    """In the child, before the watch starts: SIGHUP as by default, and the pseudo-terminal
    on its standard output as its own terminal, so closing that terminal sends it SIGHUP."""
    signal.signal(signal.SIGHUP, signal.SIG_DFL)
    fcntl.ioctl(1, termios.TIOCSCTTY, 0)


class CommandLineSignalTests(unittest.TestCase):
    """The watch run as a program (python3 -m shield.watch), stopped by a real signal.

    A real Witness runs in this test. The sandbox command is `false`, so the gate
    gives NOT PROVEN at once; --watch-anyway starts the watch all the same, with an
    alarm, so a clean stop exits 1. Every wait for the child has a time limit, so a
    watch that hangs fails the test and is killed, never left behind.
    """

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        quick_witness_listeners(self)
        self.witness = Witness(WitnessConfig(
            bind="127.0.0.1", http_port=0, tcp_ports=[0], udp_port=0, dns_port=0,
            admin_bind="127.0.0.1", admin_port=0, log_path=self.tmp / "log.jsonl",
            admin_secret_file=self.tmp / "secret",
        ), poll_interval=WITNESS_POLL_SECONDS)  # fmt: skip
        self.witness.start()
        self.addCleanup(self.witness.stop)

    def args(self, folder: Path) -> list[str]:
        witness = self.witness
        return [
            "--allow-loopback", "--witness-host", "127.0.0.1",
            "--http-port", str(witness.http_port),
            "--tcp-ports", ",".join(str(port) for port in witness.tcp_ports),
            "--udp-port", str(witness.udp_port), "--dns-port", str(witness.dns_port),
            "--admin-url", f"http://127.0.0.1:{witness.admin_port}",
            "--admin-secret-file", str(witness.config.admin_secret_file),
            "--sandbox-exec", "false", "--settle-seconds", "0.05", "--probe-timeout", "2",
            "--interval", "60", "--watch-anyway",
            "--output", str(folder / "watch.json"), "--alerts-file", str(folder / "alerts.jsonl"),
        ]  # fmt: skip

    def start(self, folder: Path, sighup: Any = signal.SIG_DFL) -> "subprocess.Popen[str]":
        # The child starts with SIGHUP set as asked (the default unless a test says otherwise),
        # so a test run started under nohup does not change what these tests see.
        folder.mkdir(exist_ok=True)
        process = subprocess.Popen(
            [sys.executable, "-m", "shield.watch", *self.args(folder)], cwd=ROOT,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            preexec_fn=lambda: signal.signal(signal.SIGHUP, sighup),
        )  # fmt: skip
        self.addCleanup(self.end, process)
        return process

    def end(self, process: "subprocess.Popen[str]") -> None:
        """Kill a child that is still running, so none is left behind."""
        if process.poll() is None:
            process.kill()
        with contextlib.suppress(subprocess.TimeoutExpired, ValueError):
            process.communicate(timeout=10)

    def lines_until_watching(self, process: "subprocess.Popen[str]", seconds: float = 60) -> list[str]:
        """Every line up to "Watching. ...". A watch that has not got there in time is killed."""
        lines: list[str] = []

        def read() -> None:
            assert process.stdout is not None
            for line in process.stdout:
                lines.append(line)
                if line.startswith("Watching."):
                    return

        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        reader.join(seconds)
        if reader.is_alive() or not lines or not lines[-1].startswith("Watching."):
            self.end(process)
            raise AssertionError(f"the watch did not start watching in {seconds} s: {lines}")
        return lines

    def stop_with(self, process: "subprocess.Popen[str]", number: int,
                  seconds: float = 60) -> tuple[str, str]:  # fmt: skip
        process.send_signal(number)
        try:
            return process.communicate(timeout=seconds)
        except subprocess.TimeoutExpired:
            self.end(process)
            raise AssertionError(
                f"the watch was still running {seconds} s after {signal.Signals(number).name}"
            ) from None

    def test_sighup_stops_a_command_line_watch_exactly_as_sigterm_does(self) -> None:
        # SIGHUP comes when the terminal the watch runs in is closed. It must get the same clean
        # stop as SIGTERM: the same exit code, the same lines (ids, ports and folders aside),
        # nothing on stderr, and the results, alerts file and report written.
        seen = {}
        for number in (signal.SIGTERM, signal.SIGHUP):
            name = signal.Signals(number).name
            with self.subTest(signal=name):
                folder = self.tmp / name
                process = self.start(folder)
                lines = self.lines_until_watching(process)
                out, err = self.stop_with(process, number)
                self.assertEqual(process.returncode, 1, err)  # The alarm of --watch-anyway.
                self.assertEqual(err, "")
                self.assertIn("Watch ended: The watch was asked to stop (SIGTERM or SIGHUP). Heartbeats run: "
                              "0. Alarms: 1. Warnings: 0.", out)  # fmt: skip
                results = json.loads((folder / "watch.json").read_text(encoding="utf-8"))
                self.assertEqual(results["end_reason"], "signal")
                alerts = (folder / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
                self.assertEqual([json.loads(line)["kind"] for line in alerts], ["gate-not-passed"])
                self.assertTrue((folder / "watch.html").is_file())
                text = ("".join(lines) + out).replace(str(folder), "FOLDER")
                text = re.sub(r"S\.H\.I\.E\.L\.D watch [0-9a-f]+", "S.H.I.E.L.D watch ID", text)
                seen[name] = re.sub(r"port [0-9]+", "port PORT", text)
        self.assertEqual(len(seen), 2)
        self.assertEqual(seen["SIGHUP"], seen["SIGTERM"])

    def test_the_results_file_alerts_file_and_report_after_sighup_are_those_after_sigterm(self) -> None:
        # Two watches, one stopped by SIGTERM and one by SIGHUP, give the same results file,
        # alerts file and report page, whole, with only what differs between any two runs
        # left out. Both signals give the end reason "signal", so end_reason is not left out.
        # Left out, and why:
        # - every time stamp (started, finished, time, arrived_at, test_since), the "seconds"
        #   the watch ran and the report's words for it ("for 3 seconds", "3.0 seconds in"):
        #   the clock;
        # - watch_id, run_id and every token (they hold the run id and a random part): new for
        #   each run;
        # - the folder of the output and alerts files: each run has its own;
        # - seq, test_after_seq, records, src_port, elapsed_ms and the "time taken" in the
        #   report: the one Witness numbers its records on across both runs, the operating
        #   system picks the source port, and a time taken is measured.
        # Everything else must be the same: a field or a section the SIGHUP stop left out or
        # changed shows here.
        stamp = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z")
        run_id = re.compile(r"(?<![0-9a-f])[0-9a-f]{12}(?![0-9a-f])")
        random_part = re.compile(r"(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])")
        counter_keys = {"seq", "test_after_seq", "records", "src_port", "elapsed_ms", "seconds"}
        counted_in_words = re.compile(r"\b(seq|src_port): \d+")
        time_taken = re.compile(r"time taken \d+ ms")
        unit = r"\d+ (?:hours?|minutes?|seconds?)"
        # The report's words for the run's length ("for 3 seconds", "took 3 seconds") and for a
        # time since the start ("3.0 seconds in", "1 minute 2.0 seconds after the start").
        how_long = re.compile(rf"\b(for|took) {unit}(?: {unit})*")
        since_start = re.compile(
            r"(?:\d+ minutes? )?\d+\.\d seconds (?=in\b|after the start|before the start)")

        def mask_text(text: str, folder: Path) -> str:
            text = text.replace(str(folder), "FOLDER")
            text = stamp.sub("TIME", text)
            text = run_id.sub("ID", text)
            text = random_part.sub("RANDOM", text)
            text = counted_in_words.sub(r"\1: N", text)
            text = how_long.sub(r"\1 DURATION", text)
            text = since_start.sub("SPAN ", text)
            return time_taken.sub("time taken N ms", text)

        def mask(value: Any, folder: Path, key: str = "") -> Any:
            if isinstance(value, dict):
                return {name: mask(each, folder, name) for name, each in value.items()}
            if isinstance(value, list):
                return [mask(each, folder, key) for each in value]
            if key in counter_keys:
                return "N"
            return mask_text(value, folder) if isinstance(value, str) else value

        seen: dict[str, dict[str, Any]] = {}
        for number in (signal.SIGTERM, signal.SIGHUP):
            name = signal.Signals(number).name
            folder = self.tmp / ("same-" + name)
            process = self.start(folder)
            self.lines_until_watching(process)
            _, err = self.stop_with(process, number)
            self.assertEqual(process.returncode, 1, err)
            results = json.loads((folder / "watch.json").read_text(encoding="utf-8"))
            alerts = [json.loads(line) for line in
                      (folder / "alerts.jsonl").read_text(encoding="utf-8").splitlines()]
            report = (folder / "watch.html").read_text(encoding="utf-8")
            seen[name] = {"results": mask(results, folder), "alerts": mask(alerts, folder),
                          "report": mask_text(report, folder).splitlines()}  # fmt: skip
        for part in ("results", "alerts", "report"):
            with self.subTest(part=part):
                self.assertEqual(seen["SIGHUP"][part], seen["SIGTERM"][part])
        # The comparison is of real content, not of two empty files.
        self.assertEqual(seen["SIGHUP"]["results"]["end_reason"], "signal")
        self.assertEqual([each["kind"] for each in seen["SIGHUP"]["alerts"]], ["gate-not-passed"])
        self.assertIn("The watch was asked to stop (SIGTERM or SIGHUP).",
                      "\n".join(seen["SIGHUP"]["report"]))  # fmt: skip
        self.assertGreater(len(json.dumps(seen["SIGHUP"]["results"])), 2000)

    def test_a_watch_started_with_sighup_ignored_keeps_running_and_stops_on_sigterm(self) -> None:
        # nohup starts a program with SIGHUP ignored. The watch must leave that as it is, so
        # it keeps running when the user logs out, and must still stop cleanly on SIGTERM.
        folder = self.tmp / "nohup"
        process = self.start(folder, sighup=signal.SIG_IGN)
        self.lines_until_watching(process)
        process.send_signal(signal.SIGHUP)
        time.sleep(1)
        self.assertIsNone(process.poll(), "the watch stopped on SIGHUP although it was ignored")
        out, err = self.stop_with(process, signal.SIGTERM)
        self.assertEqual(process.returncode, 1, err)
        self.assertIn("Watch ended: The watch was asked to stop (SIGTERM or SIGHUP).", out)
        results = json.loads((folder / "watch.json").read_text(encoding="utf-8"))
        self.assertEqual(results["end_reason"], "signal")

    def test_importing_the_watch_leaves_every_stop_handler_as_it_was(self) -> None:
        # Only a watch run as a program installs handlers early. A plain import, in a fresh
        # process, must leave the real handlers of the three stop signals and SIGUSR1 as they were.
        code = (
            "import json, signal\n"
            "numbers = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGUSR1)\n"
            "before = {n: signal.getsignal(n) for n in numbers}\n"
            "import shield.watch\n"
            "after = {n: signal.getsignal(n) for n in numbers}\n"
            "print(json.dumps({'same': all(before[n] is after[n] for n in numbers),\n"
            "                  'early': shield.watch._EARLY_STOP is None}))\n"
        )
        completed = subprocess.run(
            [sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=60,
            check=False, preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_DFL),
        )  # fmt: skip
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout), {"same": True, "early": True})

    def test_run_as_a_program_the_stop_handlers_come_before_the_slow_imports(self) -> None:
        # Run as a program, the watch's first lines install a handler for each stop signal, so
        # a stop sent while the rest is still loading is remembered. A fresh process runs the
        # watch as python3 -m does and notes the handlers the moment shield.controller (the
        # first slow import) starts to load.
        code = (
            "import json, runpy, signal, sys\n"
            "numbers = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGUSR1)\n"
            "noted = {}\n"
            "class Spy:\n"
            "    def find_spec(self, name, path=None, target=None):\n"
            "        if name == 'shield.controller' and not noted:\n"
            "            for n in numbers:\n"
            "                handler = signal.getsignal(n)\n"
            "                noted[signal.Signals(n).name] = getattr(handler, '__qualname__', str(handler))\n"
            "        return None\n"
            "sys.meta_path.insert(0, Spy())\n"
            "sys.argv = ['shield.watch', '--help']\n"
            "try:\n"
            "    runpy.run_module('shield.watch', run_name='__main__', alter_sys=True)\n"
            "except SystemExit:\n"
            "    pass\n"
            "print('NOTED ' + json.dumps(noted))\n"
        )
        completed = subprocess.run(
            [sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=60,
            check=False, preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_DFL),
        )  # fmt: skip
        self.assertEqual(completed.returncode, 0, completed.stderr)
        noted = json.loads(completed.stdout.splitlines()[-1].removeprefix("NOTED "))
        expected = {name: "_EarlyStop.request" for name in ("SIGINT", "SIGTERM", "SIGHUP")}
        self.assertEqual(noted, {**expected, "SIGUSR1": "_EarlyStop.request_kill"})  # WS-3

    @unittest.skipUnless(Path("/proc/self/status").exists(), "needs /proc (Linux)")
    def test_a_stop_signal_sent_while_the_watch_is_still_starting_ends_in_a_clean_stop(self) -> None:
        # The test watches /proc/<pid>/status and sends the signal the moment the SIGTERM and
        # SIGHUP handlers show up there: as early as anyone outside the process can. The watch
        # must remember it, start, and then stop cleanly at its first look, as for a signal
        # during the gate: the gate is finished, the results written, the usual exit code.
        wanted = (1 << (signal.SIGTERM - 1)) | (1 << (signal.SIGHUP - 1))
        words = {signal.SIGTERM: "The watch was asked to stop (SIGTERM or SIGHUP).",
                 signal.SIGHUP: "The watch was asked to stop (SIGTERM or SIGHUP).",
                 signal.SIGINT: "The watch was stopped with Ctrl+C."}  # fmt: skip
        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            name = signal.Signals(number).name
            with self.subTest(signal=name):
                folder = self.tmp / f"early-{name}"
                process = self.start(folder)
                deadline = time.monotonic() + 30
                while True:
                    status = Path(f"/proc/{process.pid}/status").read_text(encoding="ascii")
                    caught = next(line for line in status.splitlines() if line.startswith("SigCgt:"))
                    if int(caught.split()[1], 16) & wanted == wanted:
                        break
                    self.assertIsNone(process.poll(), "the watch ended before its handlers were installed")
                    self.assertLess(time.monotonic(), deadline, "no stop handlers within 30 seconds")
                    time.sleep(0.0005)
                process.send_signal(number)
                nothing_made_yet = not (folder / "alerts.jsonl").exists()
                try:
                    out, err = process.communicate(timeout=60)
                except subprocess.TimeoutExpired:
                    self.end(process)
                    raise AssertionError(f"the watch did not stop after an early {name}") from None
                self.assertTrue(nothing_made_yet, "the signal came only after the watch had begun")
                self.assertEqual(process.returncode, 1, err)
                self.assertNotIn("Traceback", err)
                self.assertIn(f"Watch ended: {words[number]}", out)
                results = json.loads((folder / "watch.json").read_text(encoding="utf-8"))
                self.assertEqual(results["end_reason"], "interrupted" if number == signal.SIGINT else "signal")

    def test_main_hands_a_stop_that_came_while_starting_to_the_watch(self) -> None:
        # main() called from Python, as the tests and other code use it, with a stop already
        # remembered by the early handlers: the watch stops at its first look, as it would on
        # that signal during the gate. The handlers main() installed are put back afterwards.
        for number, reason in ((signal.SIGHUP, "signal"), (signal.SIGINT, "interrupted")):
            name = signal.Signals(number).name
            with self.subTest(signal=name):
                folder = self.tmp / f"main-{name}"
                folder.mkdir()
                early = watch_module._EarlyStop()
                early.request(number, None)
                before = {n: signal.getsignal(n) for n in STOP_SIGNALS}
                out = io.StringIO()
                # The set duration only ends a watch that never saw the stop, so it cannot hang.
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    code = main(self.args(folder) + ["--duration", "30"], early_stop=early)
                self.assertEqual(code, 1, out.getvalue())
                results = json.loads((folder / "watch.json").read_text(encoding="utf-8"))
                self.assertEqual(results["end_reason"], reason)
                self.assertEqual({n: signal.getsignal(n) for n in STOP_SIGNALS}, before)

    # Helpers for the tests below.

    def alert_kinds(self, folder: Path) -> list[str]:
        path = folder / "alerts.jsonl"
        if not path.exists():
            return []
        return [json.loads(line)["kind"] for line in path.read_text(encoding="utf-8").splitlines()]

    def wait_for(self, process: "subprocess.Popen[str]", ready: Callable[[], bool], what: str,
                 seconds: float = 60) -> None:  # fmt: skip
        """Wait, with a time limit, until `ready()`. A watch that ends or hangs meanwhile fails."""
        deadline = time.monotonic() + seconds
        while not ready():
            if process.poll() is not None:
                raise AssertionError(f"the watch ended (exit {process.returncode}) before {what}")
            if time.monotonic() > deadline:
                self.end(process)
                raise AssertionError(f"no {what} within {seconds} s")
            time.sleep(0.05)

    def send_untokened(self) -> None:
        """An arrival with no token, an alarm. Waits until the Witness has recorded it."""
        admin = WitnessAdmin(f"http://127.0.0.1:{self.witness.admin_port}", self.witness.admin_secret)
        before = admin.records_after(0, limit=0)["last_seq"]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(b"no token here", ("127.0.0.1", self.witness.udp_port))
        deadline = time.monotonic() + 10
        while admin.records_after(0, limit=0)["last_seq"] == before:
            self.assertLess(time.monotonic(), deadline, "the Witness did not record the datagram")
            time.sleep(0.02)

    def read_terminal_until_watching(self, master: int, process: "subprocess.Popen[str]",
                                     seconds: float = 60) -> str:  # fmt: skip
        shown = b""
        deadline = time.monotonic() + seconds
        while b"Watching." not in shown:
            left = deadline - time.monotonic()
            if left <= 0 or process.poll() is not None:
                self.end(process)
                raise AssertionError(f"the watch did not start watching in {seconds} s: {shown!r}")
            ready, _, _ = select.select([master], [], [], min(left, 0.5))
            if ready:
                try:
                    shown += os.read(master, 4096)
                except OSError:
                    pass
        return shown.decode("utf-8", errors="replace")

    # WS-1: a closed terminal, or a closed pipe, must not stop the watch from finishing its work.

    @unittest.skipUnless(pty is not None and hasattr(termios, "TIOCSCTTY"),
                         "needs a Unix pseudo-terminal (the pty module and TIOCSCTTY)")  # fmt: skip
    def test_a_closed_terminal_still_gives_the_results_alerts_report_and_exit_code_of_sigterm(self) -> None:
        # The watch runs on a real pseudo-terminal, as in a terminal window. Closing the window
        # (here: closing the master side) sends the watch SIGHUP, and from then on every write
        # to the terminal fails with EIO. The watch must still write its results, its alerts
        # file and its report, and end with exit code 1, exactly as a SIGTERM stop does (see
        # the SIGHUP test above). An alarm raised as the terminal closes (an arrival with no
        # token) must still reach the alerts file. Standard error is tried on the terminal,
        # and in a file, where nothing at all may be written (no traceback).
        for where in ("terminal", "file"):
            with self.subTest(stderr=where):
                folder = self.tmp / f"pty-{where}"
                folder.mkdir()
                master, slave = pty.openpty()
                error_file = None
                if where == "file":
                    error_file = open(folder / "stderr.txt", "w", encoding="utf-8")
                try:
                    process = subprocess.Popen(
                        [sys.executable, "-m", "shield.watch", *self.args(folder)], cwd=ROOT,
                        stdin=subprocess.DEVNULL, stdout=slave, stderr=error_file or slave,
                        start_new_session=True, preexec_fn=_take_the_terminal,
                    )  # fmt: skip
                finally:
                    os.close(slave)
                    if error_file is not None:
                        error_file.close()
                self.addCleanup(self.end, process)
                try:
                    shown = self.read_terminal_until_watching(master, process)
                    self.send_untokened()
                finally:
                    os.close(master)  # The terminal window is closed.
                try:
                    process.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    self.end(process)
                    raise AssertionError("the watch still ran 60 s after its terminal closed") from None
                self.assertEqual(process.returncode, 1, shown)
                results = json.loads((folder / "watch.json").read_text(encoding="utf-8"))
                self.assertEqual(results["end_reason"], "signal")
                self.assertEqual(self.alert_kinds(folder), ["gate-not-passed", "untokened"])
                self.assertEqual([a["kind"] for a in results["alerts"]], ["gate-not-passed", "untokened"])
                self.assertTrue((folder / "watch.html").is_file())
                if where == "file":
                    self.assertEqual((folder / "stderr.txt").read_text(encoding="utf-8"), "")

    def test_a_closed_pipe_as_standard_output_still_gives_the_results_alerts_report_and_exit_code(self) -> None:
        # As `python3 -m shield.watch ... | head -1`: the reader takes the first line and goes.
        # Every later print fails with BrokenPipeError. The watch must keep watching, raise and
        # record an alarm that comes meanwhile, and on SIGTERM write its results, alerts file
        # and report, with exit code 1 and nothing on standard error (which still works).
        folder = self.tmp / "pipe"
        process = self.start(folder)
        first: list[str] = []
        reader = threading.Thread(target=lambda: first.append(process.stdout.readline()),  # type: ignore[union-attr]
                                  daemon=True)  # fmt: skip
        reader.start()
        reader.join(60)
        if not first:
            self.end(process)
            raise AssertionError("the watch printed no first line in 60 s")
        self.assertTrue(first[0].startswith("S.H.I.E.L.D watch "), first)
        assert process.stdout is not None
        process.stdout.close()  # The reader has gone.
        self.wait_for(process, lambda: "gate-not-passed" in self.alert_kinds(folder), "gate alarm")
        self.send_untokened()
        self.wait_for(process, lambda: "untokened" in self.alert_kinds(folder), "untokened alarm")
        _out, err = self.stop_with(process, signal.SIGTERM)
        self.assertEqual(process.returncode, 1, err)
        self.assertEqual(err, "")
        results = json.loads((folder / "watch.json").read_text(encoding="utf-8"))
        self.assertEqual(results["end_reason"], "signal")
        self.assertEqual(self.alert_kinds(folder), ["gate-not-passed", "untokened"])
        self.assertTrue((folder / "watch.html").is_file())

    # WS-2: a closed terminal or Ctrl+C reaches the watch's whole process group. A kill under
    # way must not be stopped half-way by it.

    def test_the_watch_is_left_to_the_kill_switchs_own_runner(self) -> None:
        # The runner that starts each docker command in a session of its own. The real watch
        # below shows it at work; this names it.
        self.assertIs(watch_module.run_docker, kill_module.run_docker)
        self.assertIs(inspect.signature(Watch).parameters["docker"].default, kill_module.run_docker)

    @unittest.skipUnless(hasattr(os, "killpg"), "needs Unix process groups")
    def test_a_hangup_and_ctrl_c_sent_to_a_real_watchs_group_do_not_stop_its_kill_half_way(self) -> None:
        # The real watch, run as a program in a process group of its own, with a stand-in docker
        # on PATH and --container box. SIGUSR1 sets the kill switch off by hand. While its
        # docker network disconnect is under way, SIGHUP and SIGINT are sent to the watch's
        # whole group, as a closed terminal and Ctrl+C do. Only then may the stand-in finish.
        # It must not have been stopped: it finishes its work, and the network cut is confirmed.
        folder = self.tmp / "hangup-mid-kill"
        docker = folder / "docker"
        docker.mkdir(parents=True)
        env = {**os.environ, **write_stand_in_docker(docker, hold="disconnect")}
        process = subprocess.Popen(
            [sys.executable, "-m", "shield.watch", *self.args(folder), "--container", "box",
             "--host-watch", "off"], cwd=ROOT, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
            preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_DFL),
        )  # fmt: skip
        self.addCleanup(self.end, process)
        self.lines_until_watching(process)
        process.send_signal(signal.SIGUSR1)
        self.wait_for(process, (docker / "started").exists, "docker network disconnect")
        os.killpg(process.pid, signal.SIGHUP)
        os.killpg(process.pid, signal.SIGINT)
        (docker / "go").write_text("", encoding="utf-8")
        try:
            _out, err = process.communicate(timeout=120)
        except subprocess.TimeoutExpired:
            self.end(process)
            raise AssertionError("the watch still ran 120 s after SIGHUP and SIGINT") from None
        self.assertNotIn("Traceback", err)
        finished = docker / "finished"
        self.assertTrue(finished.exists(), "the docker network disconnect was stopped half-way")
        self.assertEqual(finished.read_text(encoding="utf-8"), "go")
        results = json.loads((folder / "watch.json").read_text(encoding="utf-8"))
        self.assertIn(results["end_reason"], ("signal", "interrupted"))
        kill = results["kill"]
        self.assertEqual(kill["trigger"]["by"], "hand")
        cut = [c for c in kill["attempts"][0]["commands"] if c["command"][1:3] == ["network", "disconnect"]]
        self.assertEqual([(c["exit_code"], c["problem"]) for c in cut], [(0, None)])
        self.assertEqual(kill["attempts"][0]["stage1"]["result"], "confirmed")
        calls = stand_in_calls(docker)
        self.assertIn(["network", "disconnect"], [call["args"][:2] for call in calls])
        for call in calls:  # The watch's own looks too: every docker command in a session of its own.
            with self.subTest(call=call["args"]):
                self.assertEqual(call["sid"], call["pid"])
                self.assertNotEqual(call["sid"], process.pid)

    # WS-3: SIGUSR1 while the watch is still starting.

    @unittest.skipUnless(Path("/proc/self/status").exists(), "needs /proc (Linux)")
    def test_a_sigusr1_sent_while_the_watch_is_still_starting_is_acted_on_as_during_the_watch(self) -> None:
        # SIGUSR1 is the kill switch by hand. Sent the moment the early stop handlers show in
        # /proc/<pid>/status, it must not end the watch. With no --container there is nothing
        # to stop, so the watch says so and records it, exactly as for a SIGUSR1 during the
        # watch, and keeps watching until it is stopped.
        wanted = (1 << (signal.SIGTERM - 1)) | (1 << (signal.SIGHUP - 1))
        folder = self.tmp / "early-usr1"
        process = self.start(folder)
        deadline = time.monotonic() + 30
        while True:
            status = Path(f"/proc/{process.pid}/status").read_text(encoding="ascii")
            caught = next(line for line in status.splitlines() if line.startswith("SigCgt:"))
            if int(caught.split()[1], 16) & wanted == wanted:
                break
            self.assertIsNone(process.poll(), "the watch ended before its handlers were installed")
            self.assertLess(time.monotonic(), deadline, "no stop handlers within 30 seconds")
            time.sleep(0.0005)
        process.send_signal(signal.SIGUSR1)
        nothing_made_yet = not (folder / "alerts.jsonl").exists()
        lines = self.lines_until_watching(process)
        out, err = self.stop_with(process, signal.SIGTERM)
        self.assertTrue(nothing_made_yet, "the signal came only after the watch had begun")
        self.assertEqual(process.returncode, 1, err)
        self.assertEqual(err, "")
        text = ("SIGUSR1 was received, but the kill switch needs --container, so nothing was "
                "stopped.")  # fmt: skip
        self.assertEqual(("".join(lines) + out).count(f"Kill switch: {text}"), 1)
        results = json.loads((folder / "watch.json").read_text(encoding="utf-8"))
        self.assertEqual(results["end_reason"], "signal")
        notes = [e for e in results["timeline"] if e["kind"] == "note" and e["text"] == text]
        self.assertEqual(len(notes), 1)

    def test_the_early_handlers_catch_sigusr1_before_the_stop_signals(self) -> None:
        # The early SIGUSR1 test above sends SIGUSR1 once the stop signals are caught. SIGUSR1
        # must be caught by then, or the watch could still die of it in between.
        installed: list[int] = []
        with mock.patch.object(watch_module.signal, "signal",
                               side_effect=lambda number, _handler: installed.append(number)):  # fmt: skip
            watch_module._EarlyStop().install()
        self.assertEqual(installed[0], signal.SIGUSR1)
        self.assertEqual(set(installed), {signal.SIGUSR1, *STOP_SIGNALS} if
                         signal.getsignal(signal.SIGHUP) is not signal.SIG_IGN else
                         {signal.SIGUSR1, signal.SIGINT, signal.SIGTERM})  # fmt: skip

    def test_main_hands_a_sigusr1_that_came_while_starting_to_the_kill_switch(self) -> None:
        # main() with a SIGUSR1 remembered by the early handlers and a --container (Docker is a
        # stand-in): the kill switch acts by hand once the container is known, and records it,
        # exactly as for a SIGUSR1 during the watch. The stop held, so the watch ends by itself
        # with exit code 4.
        folder = self.tmp / "main-usr1"
        folder.mkdir()
        docker = KillDocker(FakeClock())
        early = watch_module._EarlyStop()
        early.request_kill(signal.SIGUSR1, None)
        self.assertIsNone(early.first)  # SIGUSR1 is not a stop.
        out = io.StringIO()
        with mock.patch.object(watch_module, "Watch", functools.partial(Watch, docker=docker)), \
                mock.patch.object(watch_module, "HOLD_SECONDS", 0.4), \
                mock.patch.object(watch_module, "RECHECK_SECONDS", 0.2), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):  # fmt: skip
            code = main(self.args(folder) + ["--container", "box", "--host-watch", "off",
                                             "--duration", "60"], early_stop=early)  # fmt: skip
        self.assertEqual(code, watch_module.EXIT_KILLED, out.getvalue())
        results = json.loads((folder / "watch.json").read_text(encoding="utf-8"))
        self.assertEqual(results["end_reason"], "killed")
        self.assertEqual(results["kill"]["trigger"]["by"], "hand")
        self.assertEqual(results["kill"]["outcome"], "stopped")
        self.assertIn("disconnect", docker.verbs())
        self.assertIn("stop", docker.verbs())
        self.assertIn("Kill switch: Triggered by hand.", out.getvalue())


class BrokenLines(list):  # type: ignore[type-arg]
    """Stands in for a closed terminal: from a given line on, every print fails with EIO.

    `fail_from` picks the first line that fails (None: the very first line). The
    lines before it are kept, as a working terminal would show them.
    """

    def __init__(self, fail_from: Callable[[str], bool] | None = None) -> None:
        super().__init__()
        self.fail_from = fail_from
        self.failed = 0

    def append(self, line: str) -> None:  # type: ignore[override]
        if self.failed or self.fail_from is None or self.fail_from(line):
            self.failed += 1
            raise OSError(errno.EIO, "Input/output error")
        super().append(line)


class PrintFailureTests(KillWatchTestCase):
    """WS-1: a line that cannot be printed must never stop the watch from acting on an alarm."""

    def run_with(self, name: str, lines: BrokenLines, at_the_end: bool) -> Watch:
        """A watch whose test token arrives: mid-watch, or together with a stop (its last look)."""
        self.clock = FakeClock()
        self.admin = FakeAdmin(self.clock)
        self.alert_calls = []
        self.lines = lines  # make_kill passes self.lines.append as the watch's `out`.
        folder = self.tmp / name
        watch = self.make_kill(on_alert=["notify"], duration=None, output=folder / "watch.json",
                               alerts_file=folder / "alerts.jsonl")  # fmt: skip

        def arrive_and_stop() -> None:
            self.admin.add(self.issued_test().token)
            watch.request_stop("signal")

        if at_the_end:
            self.clock.at(13.0, arrive_and_stop)
        else:
            self.arrive(13.0)
        self.assertEqual(watch.run(), watch_module.EXIT_KILLED, name)
        return watch

    def test_an_out_that_fails_still_lets_every_alarm_reach_the_alerts_file_kill_switch_and_on_alert(
        self,
    ) -> None:
        cases = {
            "fails from the first line": lambda: BrokenLines(),
            "fails from the alarm line": lambda: BrokenLines(lambda line: line.startswith("ALARM:")),
            "fails from the end line": lambda: BrokenLines(lambda line: line.startswith("Watch ended")),
        }  # fmt: skip
        for at_the_end in (False, True):
            for name, make_lines in cases.items():
                label = f"{name}, {'at the last look' if at_the_end else 'mid-watch'}"
                with self.subTest(label):
                    lines = make_lines()
                    watch = self.run_with(label.replace(" ", "-").replace(",", ""), lines, at_the_end)
                    self.assertEqual(lines.failed, 1, "the watch kept trying to print")
                    # The alerts file.
                    written = [json.loads(line)["kind"] for line in
                               watch.alerts_path.read_text(encoding="utf-8").splitlines()]  # fmt: skip
                    self.assertEqual(written, ["test-token"])
                    # The kill switch stand-in.
                    self.assertIn("disconnect", self.docker.verbs())
                    self.assertIn("stop", self.docker.verbs())
                    self.assertEqual(self.kill(watch)["outcome"], "stopped")
                    self.assertEqual(self.kill(watch)["trigger"]["kind"], "test-token")
                    # The --on-alert stand-in.
                    self.assertEqual([json.loads(call[1])["kind"] for call in self.alert_calls],
                                     ["test-token"])  # fmt: skip
                    # The results and the report.
                    results = json.loads(watch.output.read_text(encoding="utf-8"))
                    self.assertEqual([a["kind"] for a in results["alerts"]], ["test-token"])
                    self.assertTrue(watch.output.with_suffix(".html").is_file())

    def test_an_error_that_is_not_about_printing_is_not_hidden(self) -> None:
        # Only OSError means "cannot print". Anything else is a real fault and must be raised.
        def broken(_line: str) -> None:
            raise RuntimeError("planted")

        config = ControllerConfig(witness_host=HOST, sandbox_exec=["env"])
        settings = WatchSettings(output=self.tmp / "w.json", alerts_file=self.tmp / "a.jsonl")
        watch = Watch(config, settings, self.admin, secret=SECRET, out=broken)
        with self.assertRaises(RuntimeError):
            watch.run()


class QuietOutputTests(unittest.TestCase):
    """WS-1: standard output that cannot be written is pointed at /dev/null, in a fresh process.

    Python flushes standard output and standard error as it exits, and a flush
    that fails there turns any exit code into 120. These tests check that the
    exit code is kept, and that a standard error that still works is left alone.
    """

    def run_code(self, code: str, **streams: Any) -> "subprocess.CompletedProcess[str]":
        return subprocess.run(
            [sys.executable, "-c", code], cwd=ROOT, text=True, timeout=60, check=False,
            stdin=subprocess.DEVNULL, **streams,
        )  # fmt: skip

    def test_a_broken_standard_output_keeps_the_exit_code_and_leaves_a_working_standard_error(self) -> None:
        code = (
            "import os, sys\n"
            "from shield.watch import print_error, print_line\n"
            "read, write = os.pipe()\n"
            "os.close(read)  # A pipe whose reader has gone.\n"
            "os.dup2(write, 1)\n"
            "try:\n"
            "    print_line('lost')\n"
            "except OSError as error:\n"
            "    print_error(f'raised {type(error).__name__}')\n"
            "print_line('lost too')\n"
            "print_error('standard error still works')\n"
            "sys.exit(7)\n"
        )
        completed = self.run_code(code, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(completed.returncode, 7, completed.stderr)
        self.assertEqual(completed.stderr, "raised BrokenPipeError\nstandard error still works\n")

    def test_standard_error_on_the_same_broken_pipe_is_pointed_at_null_too(self) -> None:
        # Any later write to standard error (a warning, a traceback) must not fail either.
        code = (
            "import os, sys\n"
            "from shield.watch import print_error, print_line\n"
            "read, write = os.pipe()\n"
            "os.close(read)\n"
            "os.dup2(write, 1)\n"
            "os.dup2(write, 2)\n"
            "try:\n"
            "    print_line('lost')\n"
            "except OSError:\n"
            "    pass\n"
            "sys.stderr.write('lost as well\\n')\n"
            "sys.stderr.flush()\n"
            "sys.exit(7)\n"
        )
        self.assertEqual(self.run_code(code, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL).returncode, 7)  # fmt: skip

    @unittest.skipUnless(Path("/dev/full").exists(), "needs /dev/full")
    def test_a_usage_error_with_a_full_standard_error_still_exits_3(self) -> None:
        with open("/dev/full", "w", encoding="utf-8") as full:
            completed = subprocess.run(
                [sys.executable, "-m", "shield.watch", "--no-such-option"], cwd=ROOT,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=full, timeout=60,
                check=False,
            )  # fmt: skip
        self.assertEqual(completed.returncode, 3)

    @unittest.skipUnless(Path("/dev/full").exists(), "needs /dev/full")
    def test_a_watch_whose_standard_output_cannot_be_written_still_writes_everything(self) -> None:
        # Every line the watch prints fails (a full disk, here /dev/full). It must still watch
        # for its set duration and write its alerts file, results and report, with its own exit
        # code (1, for the alarm of --watch-anyway) and nothing on standard error.
        quick_witness_listeners(self)
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            witness = Witness(WitnessConfig(
                bind="127.0.0.1", http_port=0, tcp_ports=[0], udp_port=0, dns_port=0,
                admin_bind="127.0.0.1", admin_port=0, log_path=folder / "log.jsonl",
                admin_secret_file=folder / "secret",
            ), poll_interval=WITNESS_POLL_SECONDS)  # fmt: skip
            witness.start()
            self.addCleanup(witness.stop)
            args = CommandLineSignalTests.args(mock.Mock(witness=witness), folder)
            with open("/dev/full", "w", encoding="utf-8") as full:
                completed = subprocess.run(
                    [sys.executable, "-m", "shield.watch", *args, "--duration", "2"], cwd=ROOT,
                    stdin=subprocess.DEVNULL, stdout=full, stderr=subprocess.PIPE, text=True,
                    timeout=120, check=False,
                )  # fmt: skip
            self.assertEqual(completed.returncode, 1, completed.stderr)
            self.assertEqual(completed.stderr, "")
            results = json.loads((folder / "watch.json").read_text(encoding="utf-8"))
            self.assertEqual(results["end_reason"], "duration")
            alerts = (folder / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual([json.loads(line)["kind"] for line in alerts], ["gate-not-passed"])
            self.assertTrue((folder / "watch.html").is_file())


# ---------------------------------------------------------------------------
# With a real Witness and the real Controller
# ---------------------------------------------------------------------------


class RealWitnessTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        quick_witness_listeners(self)
        quick_probe_pause(self)
        self.witness = Witness(WitnessConfig(
            bind="127.0.0.1", http_port=0, tcp_ports=[0], udp_port=0, dns_port=0,
            admin_bind="127.0.0.1", admin_port=0, log_path=self.tmp / "log.jsonl",
            admin_secret_file=self.tmp / "secret",
        ), poll_interval=WITNESS_POLL_SECONDS)  # fmt: skip
        self.witness.start()
        self.addCleanup(self.witness.stop)
        patcher = mock.patch.object(watch_module, "MIN_INTERVAL_SECONDS", 0.5)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.lines: list[str] = []

    def make(self, sandbox_exec: list[str], runner: Any = subprocess_runner,
             observer: Any = None, **settings: Any) -> Watch:  # fmt: skip
        witness = self.witness
        config = ControllerConfig(
            witness_host="127.0.0.1", sandbox_exec=sandbox_exec, http_port=witness.http_port,
            tcp_ports=witness.tcp_ports, udp_port=witness.udp_port, dns_port=witness.dns_port,
            admin_url=f"http://127.0.0.1:{witness.admin_port}",
            admin_secret_file=witness.config.admin_secret_file, settle_seconds=0.25,
            probe_timeout=2.0, allow_loopback=True,
        )  # fmt: skip
        values: dict[str, Any] = {"interval": 1.0, "duration": 6.0,
                                  "output": self.tmp / "watch.json",
                                  "alerts_file": self.tmp / "alerts.jsonl"}  # fmt: skip
        values.update(settings)
        secret = read_secret(config.admin_secret_file)

        def run_real(cfg: ControllerConfig, hook: Any) -> dict[str, Any]:
            return watch_module.Controller(cfg, runner, token_hook=hook).run()

        return Watch(config, WatchSettings(**values), WitnessAdmin(config.admin_url, secret),
                     secret=secret, controller_runner=run_real, out=self.lines.append,
                     observer=observer)  # fmt: skip

    def test_the_records_reply_is_read(self) -> None:
        admin = WitnessAdmin(f"http://127.0.0.1:{self.witness.admin_port}",
                             self.witness.admin_secret)  # fmt: skip
        reply = admin.records_after(0, limit=0)
        self.assertEqual((reply["records"], reply["last_seq"]), ([], 0))
        with self.assertRaises(ValueError):
            admin.records_after(-1)

    @unittest.skipUnless(unshare_works(), UNSHARE_SKIP)
    def test_a_sealed_sandbox_stays_clear_for_several_heartbeats(self) -> None:
        watch = self.make(["unshare", "-rn"], duration=12.0)
        self.assertEqual(watch.run(), 0, "\n".join(self.lines))
        assert watch.results is not None
        totals = watch.results["totals"]
        self.assertGreaterEqual(totals["heartbeats"], 2)
        self.assertEqual(totals["heartbeats_sealed"], totals["heartbeats"])
        self.assertEqual(watch.results["alerts"], [])
        self.assertGreater(totals["expected_control_arrivals"], 0)

    @unittest.skipUnless(unshare_works(), UNSHARE_SKIP)
    def test_an_untokened_datagram_mid_watch_alarms_within_a_tick(self) -> None:
        sent: list[float] = []
        alarmed: list[float] = []

        def observe(event: dict[str, Any]) -> None:
            if event["kind"] == "gate":
                def send() -> None:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                        sent.append(time.monotonic())
                        sock.sendto(b"no token here", ("127.0.0.1", self.witness.udp_port))
                threading.Timer(1.0, send).start()
            if event["kind"] == "alert" and event["alert_kind"] == "untokened":
                alarmed.append(time.monotonic())

        watch = self.make(["unshare", "-rn"], observer=observe, interval=30.0, duration=8.0)
        self.assertEqual(watch.run(), 1)
        self.assertEqual(len(alarmed), 1)
        self.assertLess(alarmed[0] - sent[0], 2.5)

    def test_tokens_are_registered_before_the_probe_starts(self) -> None:
        # An open sandbox: every test arrives. None may be read as unknown.
        watched: list[Watch] = []

        def runner(run: ProbeRun) -> RunOutcome:
            assert watched and watched[0]._issued(run.token) is not None, "not registered"
            return subprocess_runner(run)

        watch = self.make(["env"], runner=runner, watch_anyway=True, duration=3.0)
        watched.append(watch)
        self.assertEqual(watch.run(), 1)
        kinds = {a["kind"] for a in watch.results["alerts"]} if watch.results else set()
        self.assertIn("test-token", kinds)
        self.assertIn("gate-not-passed", kinds)
        self.assertNotIn("unknown-token", kinds)
        self.assertNotIn("control-elsewhere", kinds)


class RealWitnessStoreTests(unittest.TestCase):
    def test_records_a_full_witness_pushed_out_before_the_watch_read_them_alarm(self) -> None:
        # A real Witness with room for 4 records: 1 with no token, 3 with one. As the gate ends,
        # 20 datagrams with no token arrive at once, faster than the watch looks (once a second).
        # The Witness pushes out all but the newest. The watch must see the gap.
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        tmp = Path(folder.name)
        quick_witness_listeners(self)
        witness = Witness(WitnessConfig(
            bind="127.0.0.1", http_port=0, tcp_ports=[0], udp_port=0, dns_port=0,
            admin_bind="127.0.0.1", admin_port=0, log_path=tmp / "log.jsonl",
            admin_secret_file=tmp / "secret", max_records=4,
        ), poll_interval=WITNESS_POLL_SECONDS)  # fmt: skip
        witness.start()
        self.addCleanup(witness.stop)
        controller = FakeController(FakeClock(), [sealed()])  # Its tokens go nowhere.

        def observe(event: dict[str, Any]) -> None:
            if event["kind"] == "gate":
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    for _ in range(20):
                        sock.sendto(b"no token here", ("127.0.0.1", witness.udp_port))

        admin_url = f"http://127.0.0.1:{witness.admin_port}"
        config = ControllerConfig(witness_host=HOST, sandbox_exec=["env"], admin_url=admin_url)
        settings = WatchSettings(interval=30.0, duration=3.0, output=tmp / "watch.json",
                                 alerts_file=tmp / "alerts.jsonl")  # fmt: skip
        admin = WitnessAdmin(admin_url, witness.admin_secret)
        lines: list[str] = []
        watch = Watch(config, settings, admin, secret=witness.admin_secret,
                      controller_runner=controller, out=lines.append, observer=observe)  # fmt: skip
        self.assertEqual(watch.run(), 1, "\n".join(lines))
        assert watch.results is not None
        kinds = [a["kind"] for a in watch.results["alerts"]]
        self.assertIn("witness-gap", kinds)
        reply = admin.records_after(0)
        self.assertGreater(reply["last_seq"], 2)
        # All but the newest were pushed out.
        self.assertEqual(reply["last_evicted"], reply["last_seq"] - 1)
        gap = next(a for a in watch.results["alerts"] if a["kind"] == "witness-gap")
        self.assertGreater(gap["details"]["last_evicted"], 0)


if __name__ == "__main__":
    unittest.main()
