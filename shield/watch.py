"""The watch during a run, for S.H.I.E.L.D.

The watch keeps checking a sandbox while the software under test runs in it.
It has four parts:

* Gate. One full Controller run first. If its route verdict is not SEALED, or a
  hazard needs attention, the watch does not start (unless --watch-anyway is
  given, in which case an alarm is raised for it at once).
* Heartbeat. Every --interval seconds the Controller's checks are run again,
  each with a fresh run id: control, test, control on every route. A LEAK is
  an alarm. A NOT PROVEN is a warning, because the watch itself may be
  failing. Three NOT PROVEN heartbeats in a row are an alarm. The name check
  (C12) is not repeated.
* Tripwire. About once a second the watch asks the Witness for every record
  it has not seen yet (/records?after=N). A control token this watch sent,
  arriving where it was sent, is expected. Anything else is an alert: a test
  token, a token this watch did not issue, an arrival with no valid token, a
  Witness restart, a gap in the record numbers, dropped records, or a Witness
  that has not answered for more than 10 seconds.
* Host watch, with --container only. From the host, through the Docker
  command line, the container's transmitted byte count is read every few
  seconds: the exact count where Docker gives it, otherwise the rounded one it
  prints. Nothing is run inside the sandbox for this. Every two readings in a
  row are compared (decision D43). Where the gate or a heartbeat ran between
  them, the count may rise by what the watch's own test Probes can send: a
  fixed number of bytes for each check run, however long it took. A rise
  beyond that, or any rise where none ran, is written down as a note, or with
  --host-watch alert is an alarm.

Every token is registered before the Probe that carries it is started, so its
arrival is never read as unknown.

Each alert is printed at once, on a line that starts "ALARM:" or "WARNING:",
added to the alerts file (JSON Lines) and to the results, and for an alarm
passed as JSON on standard input to the --on-alert command, if one is given.
The same alert for the same check is not repeated more than once a minute; the
repeats are counted and summarised.

The kill switch (shield/kill.py) is off unless --kill-on is given, and needs
--container. With --kill-on leak it acts only on proof of a route out: a
heartbeat LEAK, a test token of this watch arriving at the Witness, or (with
--watch-anyway) a gate that gave LEAK. With --kill-on alarm it acts on any
alarm. Warnings never set it off. It acts at most once per watch, after the
gate, before the --on-alert command for that alarm is started, and without
waiting for a heartbeat in progress. It cuts the container's network, then
stops it, and confirms each stage with Docker. Once the stop is confirmed and
has held for about 2 seconds, the watch ends by itself. If the stop cannot be
confirmed, a KILL FAILED alarm is raised at once and the kill switch tries
again every --kill-retry seconds until it is confirmed or the watch is stopped;
a set --duration does not end the watch meanwhile. With --container, SIGUSR1
sets the kill switch off by hand, even with --kill-on off.

Run it with: python3 -m shield.watch --witness-host ADDRESS \\
    --sandbox-exec "docker exec -i NAME" --container NAME [--kill-on leak]

Exit codes: 0 no alarms and no warnings, 1 at least one alarm, 2 warnings only,
3 a usage or setup error, 4 the kill switch stopped the sandbox and Docker
confirmed it, 5 the kill switch was set off but the stop was not confirmed when
the watch ended. When the gate does not pass and --watch-anyway is not given,
the exit code is the Controller's for the gate run.
"""

import argparse
import json
import math
import os
import re
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from types import FrameType
from typing import Any, Callable, Protocol

from shield.controller import (
    EXIT_SETUP_ERROR,
    LEAK,
    MESSAGE_HAZARD,
    NO_HAZARD,
    NOT_PROVEN,
    RUN_MARGIN_SECONDS,
    SCHEMA_VERSION,
    SEALED,
    TOOL_NAME,
    WITNESS_ROUTES,
    Controller,
    ControllerConfig,
    SetupError,
    TokenHook,
    TokenIssued,
    WitnessAdmin,
    WitnessAdminError,
    _parse_command,
    _Parser,
    _UsageError,
    add_controller_arguments,
    admin_notices,
    config_from_args,
    config_settings,
    exit_code,
    read_secret,
    same_address,
)
from shield.kill import (
    CAME_BACK,
    DEFAULT_GRACE_SECONDS,
    DEFAULT_RETRY_SECONDS,
    FAILED,
    KILL_MODES,
    KILL_OFF,
    METHOD as KILL_METHOD,
    NOT_CONFIRMED,
    PENDING,
    RECHECK_SECONDS,
    STOPPED,
    CommandResult,  # noqa: F401  Docker on the host is shared with the kill switch.
    DockerFn,
    KillSwitch,
    check_settings as check_kill_settings,
    run_docker,
    triggers as kill_triggers,
    valid_container_name,
)
from shield.report import default_report_path, write_report
from shield.witness import new_run_id, parse_token

ALARM = "alarm"
WARNING = "warning"
SEVERITIES = (ALARM, WARNING)
HOST_MODES = ("off", "report", "alert")
EXIT_CLEAR = 0
EXIT_ALARM = 1
EXIT_WARNINGS = 2
EXIT_KILLED = 4
EXIT_KILL_NOT_CONFIRMED = 5

DEFAULT_INTERVAL_SECONDS = 60.0
MIN_INTERVAL_SECONDS = 5.0
MAX_SECONDS = 365 * 24 * 3600.0
TICK_SECONDS = 1.0
SILENT_SECONDS = 10.0
NOT_PROVEN_STREAK = 3
REPEAT_WINDOW_SECONDS = 60.0
HOST_SAMPLE_SECONDS = 5.0
HOST_MARGIN_SECONDS = 5.0  # Around each heartbeat and the gate, for late counters and stragglers.
DOCKER_SECONDS = 15.0
ON_ALERT_SECONDS = 10.0
HEARTBEAT_JOIN_SECONDS = 120.0
HEARTBEAT_ALLOWANCE_MARGIN_SECONDS = 30.0  # Added to the sum of a heartbeat's own time limits.
OVERDUE_IN_A_ROW = 2
PAGES_PER_POLL = 20
TIMELINE_LIMIT = 5000
ALERTS_LIMIT = 2000
SAMPLES_LIMIT = 2000
REPORTS_DIR = Path("reports")

# The host watch's allowance for the watch's own traffic (decision D43).
#
# MEASURED_PROBE_BYTES is the most one test Probe made the sandbox container transmit on each
# route, as Docker counts it: whole frames, with their Ethernet, IP and TCP or UDP headers, and
# one ARP exchange (42 bytes) where one happened. Measured on 19 November 2026 with the
# demonstration's own throwaway containers and Witness (Docker 29.5.2 on Linux,
# python:3.12-alpine with OpenSSL 3.5, IPv4, the default 5 second time limit). Every check was
# run three times against an open route, a route with no way out, an open proxy and an
# allow-list proxy, and the container's exact count was read just before each test Probe and
# one second after it ended. The open route sent the most on every route; a route with no way
# out sent nothing at all. Whole runs of the Controller sent exactly the sum of their Probes,
# and an idle container sent nothing in 30 seconds.
# HTTPS is the largest because the TLS 1.3 handshake carries a post-quantum key share. The
# control-socket check and the name check send nothing on any network, so they earn nothing.
MEASURED_PROBE_BYTES = {
    "http": 503, "https": 2283, "tcp": 400, "udp": 309, "dns": 423,
    "proxy-http": 550, "proxy-connect": 592,
}  # fmt: skip
# Twice the measured figure, and deliberately no more: room for IPv6's longer headers, a
# longer address in the request, another ARP exchange, a TLS library with a bigger handshake,
# or a packet or two sent again. A path that takes the connection and then drops what is
# sent can make a Probe send again for its whole time limit. That is more than this, and is
# reported as traffic: the safe side.
PROBE_BYTES_MULTIPLE = 2
PROBE_ALLOWANCE_BYTES = {
    route: PROBE_BYTES_MULTIPLE * measured for route, measured in MEASURED_PROBE_BYTES.items()
}
PROXY_CHECK_ID = "c8"  # Its test asks the proxy: the Witness route is http or tcp.
_PROXY_PROBE_ROUTES = {witness: probe for probe, witness in WITNESS_ROUTES.items()}

# docker stats prints NetIO as "received / transmitted", in decimal units rounded to three
# significant figures (Docker's go-units HumanSizeWithPrecision): "309B", "52.3kB", "103MB",
# "10.1GB". Whole bytes below 1000 are exact. Just below a unit it prints an exponent:
# 999,700 bytes is "1e+03kB". This was checked against the exact count, from 1 MB to 10 GB.
DOCKER_SIGNIFICANT_FIGURES = 3
_NUMBER = r"[0-9]+(?:\.[0-9]+)?(?:e\+[0-9]+)?"
_NET_IO_RE = re.compile(
    rf"\s*({_NUMBER})\s*([A-Za-z]{{0,3}})\s*/\s*({_NUMBER})\s*([A-Za-z]{{0,3}})\s*"
)
_UNITS = {
    "": 1, "B": 1, "kB": 1e3, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12, "PB": 1e15,
    "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3, "TiB": 1024**4, "PiB": 1024**5,
}  # fmt: skip
# The same docker stats call also prints its whole record with Go's %+v. That record holds the
# transmitted count the Docker daemon gave, not rounded, as "NetworkTx:52310". It is not a
# documented format, so it is used only when it is there exactly once and agrees with the
# rounded count printed beside it. Otherwise the rounded count is used, and that is said.
HOST_FORMAT = '{{.NetIO}}|{{printf "%+v" .}}'
_RAW_TX_RE = re.compile(rf"(?<=[ {{])NetworkTx:({_NUMBER})(?=[ }}])")
HOST_METHOD = (
    f"docker stats --no-stream --format '{HOST_FORMAT}', read from the host: the exact "
    "transmitted count where Docker gives it, otherwise the rounded one"
)
NOTICE_ROUNDED = (
    "Docker did not give the sandbox's exact transmitted count, so the host watch uses the "
    "rounded count docker stats prints. Up to about two steps of its rounding can pass unseen "
    "in a watch: a step is 10 kB once 1 MB has been sent, 1 MB at 100 MB, 10 MB at 1 GB and "
    "100 MB at 10 GB."
)

# Alert kinds, and their plain-English messages.
MESSAGES = {
    "gate-not-passed": "The watch was started although the checks before the run did not pass.",
    "heartbeat-leak": "A heartbeat check found a route out of the sandbox.",
    "heartbeat-not-proven": (
        "A heartbeat check could not be completed. The watch itself may be failing."
    ),
    "heartbeat-failed": (
        "A heartbeat could not be run at all. The watch itself may be failing."
    ),
    "heartbeat-overdue": (
        "A heartbeat has not finished in the time it is allowed. The watch itself may be failing."
    ),
    "heartbeat-overdue-streak": (
        "Two heartbeats in a row took longer than they are allowed, so the watch can no longer "
        "vouch for the sandbox."
    ),
    "host-watch-blind": (
        "The host watch could not compare any two readings of the sandbox's transmitted "
        "count, so it saw nothing. The counters could not be read, or the watch ended too soon."
    ),
    "heartbeat-streak": (
        "Three heartbeats in a row could not be completed, so the watch can no longer "
        "vouch for the sandbox."
    ),
    "test-token": "A test sent from inside the sandbox reached the Witness.",
    "unknown-token": "A token from an unknown run reached the Witness.",
    "untokened": "Something reached the Witness without a valid token.",
    "control-elsewhere": (
        "A control token reached the Witness somewhere other than where it was sent."
    ),
    "witness-restarted": "The Witness restarted, so arrivals may have been missed.",
    "witness-gap": (
        "Records are missing from the Witness's numbering, so arrivals may have been missed."
    ),
    "witness-dropped": (
        "The Witness dropped records because it was full, so arrivals may have been missed."
    ),
    "witness-silent": (
        "The Witness has not answered for more than 10 seconds, so arrivals may have been "
        "missed."
    ),
    "host-traffic": "The sandbox sent traffic outside the watch's own checks.",
    "host-unreadable": (
        "The sandbox's network counters could not be read from the host, so the host watch "
        "is not working."
    ),
    "kill-failed": (
        "KILL FAILED: the kill switch could not confirm that the sandbox container is stopped. "
        "It keeps trying until Docker confirms the stop or the watch is stopped."
    ),
    "kill-came-back": (
        "KILL FAILED: the sandbox container was stopped, but Docker says it is running again. "
        "The kill switch keeps trying."
    ),
}
END_WORDS = {
    "duration": "The watch reached the end of its set duration.",
    "interrupted": "The watch was stopped with Ctrl+C.",
    "signal": "The watch was asked to stop (SIGTERM).",
    "container stopped": "The sandbox container is no longer running.",
    "requested": "The watch was asked to stop.",
    "killed": "The kill switch stopped the sandbox container, and Docker confirmed it.",
}
KILL_MODE_WORDS = {
    "leak": "on proof of a route out",
    "alarm": "on any alarm",
}


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


@dataclass
class WatchSettings:
    """The watch's own settings. The checks themselves use a ControllerConfig."""

    interval: float = DEFAULT_INTERVAL_SECONDS
    duration: float | None = None  # None: run until stopped.
    container: str | None = None
    host_watch: str | None = None  # None: "report" with a container, else "off".
    on_alert: list[str] | None = None  # A command as a list, never run through a shell.
    alerts_file: str | Path | None = None
    output: str | Path | None = None
    untokened: str = ALARM  # Or WARNING, for a Witness that sees stray traffic.
    watch_anyway: bool = False
    kill_on: str = KILL_OFF  # Or "leak" or "alarm". Needs a container.
    kill_grace: int = DEFAULT_GRACE_SECONDS  # Whole seconds docker stop waits before it kills.
    kill_retry: float = DEFAULT_RETRY_SECONDS  # Seconds between tries when a stop is not confirmed.

    @property
    def host_mode(self) -> str:
        if self.host_watch is not None:
            return self.host_watch
        return "report" if self.container else "off"

    def validate(self) -> None:
        for name in ("interval", "duration"):
            value = getattr(self, name)
            if name == "duration" and value is None:
                continue
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                raise ValueError(f"{name} must be a number of seconds")
            if not 0 < value <= MAX_SECONDS:
                raise ValueError(f"{name} must be above 0 and at most {MAX_SECONDS:g} seconds")
        if self.interval < MIN_INTERVAL_SECONDS:
            raise ValueError(f"interval must be at least {MIN_INTERVAL_SECONDS:g} seconds")
        if self.container is not None and not valid_container_name(self.container):
            raise ValueError("container must be a Docker container name or id")
        if self.host_mode not in HOST_MODES:
            raise ValueError("host_watch must be off, report or alert")
        if self.host_mode != "off" and self.container is None:
            raise ValueError("the host watch needs --container")
        if self.on_alert is not None:
            if not isinstance(self.on_alert, list) or not self.on_alert:
                raise ValueError("on_alert must be a non-empty list of strings")
            for part in self.on_alert:
                if not isinstance(part, str) or not part or "\x00" in part:
                    raise ValueError("on_alert must be a non-empty list of strings")
        if self.untokened not in SEVERITIES:
            raise ValueError("untokened must be alarm or warning")
        if not isinstance(self.watch_anyway, bool):
            raise ValueError("watch_anyway must be true or false")
        if self.kill_on not in KILL_MODES:
            raise ValueError("kill_on must be off, leak or alarm")
        if self.kill_on != KILL_OFF and self.container is None:
            raise ValueError(
                "the kill switch (--kill-on) needs --container, the Docker container to stop"
            )
        if self.container is not None:
            check_kill_settings(self.container, self.kill_grace, self.kill_retry)
        elif self.kill_grace != DEFAULT_GRACE_SECONDS or self.kill_retry != DEFAULT_RETRY_SECONDS:
            raise ValueError("the kill switch settings need --container")


# ---------------------------------------------------------------------------
# Commands: Docker on the host (shared with shield/kill.py), and the --on-alert command
# ---------------------------------------------------------------------------


AlertRunner = Callable[[list[str], str, float], tuple[int | None, str | None]]


def run_alert_command(
    argv: list[str], payload: str, timeout: float
) -> tuple[int | None, str | None]:
    """Run the --on-alert command with the alert on standard input. Never through a shell.

    Its output is thrown away. Returns (exit code, None) or (None, what went wrong).
    """
    try:
        completed = subprocess.run(
            argv,
            input=payload,
            text=True,
            encoding="utf-8",
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "the command took too long and was stopped"
    except OSError as error:
        return None, f"the command could not start ({type(error).__name__})"
    return completed.returncode, None


@dataclass(frozen=True)
class TxReading:
    """One reading of the container's transmitted bytes, taken from the host."""

    value: float  # As Docker gave it.
    rounding: float  # The most the true count can be from `value`: 0 when it is exact.
    exact: bool


def _shown_size(number: str, unit: str) -> tuple[float, float] | None:
    """(bytes, rounding) for one size as docker stats prints it, or None.

    Whole bytes are printed exactly. Anything larger is rounded to
    DOCKER_SIGNIFICANT_FIGURES, so the true count may be up to half a step of
    the last figure away: 5 kB either side of "1.23MB", 50 MB of "10.1GB".
    """
    if unit not in _UNITS:
        return None
    shown, size = float(number), _UNITS[unit]
    if size == 1 or shown == 0:
        return shown, 0.0
    step = 10.0 ** (math.floor(math.log10(shown)) - (DOCKER_SIGNIFICANT_FIGURES - 1))
    return shown * size, step * size / 2


def _parse_transmitted(text: str) -> tuple[float, float] | None:
    match = _NET_IO_RE.fullmatch(text)
    return None if match is None else _shown_size(match.group(3), match.group(4))


def parse_net_io(text: str) -> float | None:
    """The transmitted bytes from docker stats' NetIO ("received / transmitted"), or None.

    Docker rounds these to three significant figures, so the value is approximate.
    """
    found = _parse_transmitted(text)
    return None if found is None else found[0]


def container_state(docker: DockerFn, name: str) -> str:
    """"running", "stopped" (including gone) or "unknown", asked from the host."""
    result = docker(["inspect", "--format", "{{.State.Running}}", name], DOCKER_SECONDS)
    if result.ok:
        answer = result.stdout.strip()
        if answer == "true":
            return "running"
        if answer == "false":
            return "stopped"
        return "unknown"
    if result.problem is None and "no such" in result.detail().lower():
        return "stopped"
    return "unknown"


def read_transmitted(docker: DockerFn, name: str) -> TxReading | None:
    """The container's transmitted bytes, read from the host, or None if they cannot be read.

    This uses "docker stats --no-stream": the Docker daemon reads the counters of
    the container's network from outside it. Nothing is run inside the sandbox.
    "docker inspect" does not give network counters, so it is used only for the
    container's state. The exact count is taken from the record printed beside
    the rounded one only if it is there once and agrees with it (see HOST_FORMAT).
    """
    result = docker(["stats", "--no-stream", "--format", HOST_FORMAT, name], DOCKER_SECONDS)
    if not result.ok:
        return None
    lines = result.stdout.strip().splitlines()
    if len(lines) != 1:
        return None
    shown, _, record = lines[0].partition("|")
    rounded = _parse_transmitted(shown)
    if rounded is None:
        return None
    value, rounding = rounded
    raw = _RAW_TX_RE.findall(record)
    if len(raw) == 1:
        exact = float(raw[0])
        if exact.is_integer() and abs(exact - value) <= rounding + 1.0:
            return TxReading(exact, 0.0, True)
    return TxReading(value, rounding, False)


def transmitted_bytes(docker: DockerFn, name: str) -> float | None:
    """The container's transmitted bytes as read_transmitted gives them, or None."""
    reading = read_transmitted(docker, name)
    return None if reading is None else reading.value


# ---------------------------------------------------------------------------
# Seams, so every time-based part can be tested without real waiting
# ---------------------------------------------------------------------------


class Handle(Protocol):
    def is_alive(self) -> bool: ...

    def join(self, timeout: float | None = None) -> None: ...


Spawn = Callable[[Callable[[], None], str], Handle]
ControllerRunner = Callable[[ControllerConfig, TokenHook], dict[str, Any]]


class RecordsSource(Protocol):
    def records_after(self, after: int, limit: int | None = None) -> dict[str, Any]: ...


def start_thread(work: Callable[[], None], name: str) -> Handle:
    thread = threading.Thread(target=work, name=name, daemon=True)
    thread.start()
    return thread


def run_controller(config: ControllerConfig, hook: TokenHook) -> dict[str, Any]:
    """One full Controller run, telling `hook` of each token before its Probe starts."""
    return Controller(config, token_hook=hook).run()


def _now_text() -> str:
    moment = datetime.now(timezone.utc)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


class _Repeats:
    """Counts repeats of the same thing, so it is said at most once per window.

    The first time is said at once. Later times within the window are counted,
    then said as one summary once the window has passed.
    """

    def __init__(self, window: float) -> None:
        self._window = window
        self._state: dict[tuple[str, ...], list[Any]] = {}  # key -> [last said, pending, payload]

    def offer(self, key: tuple[str, ...], now: float, payload: Any) -> int | None:
        """How many times to say it now (1 or more), or None to stay quiet for now."""
        state = self._state.get(key)
        if state is None:
            self._state[key] = [now, 0, payload]
            return 1
        if now - state[0] >= self._window:
            count = state[1] + 1
            self._state[key] = [now, 0, payload]
            return count
        state[1] += 1
        state[2] = payload
        return None

    def due(self, now: float, force: bool = False) -> list[tuple[tuple[str, ...], int, Any]]:
        """Summaries whose window has passed (or all of them, with force)."""
        found = []
        for key, state in self._state.items():
            if state[1] > 0 and (force or now - state[0] >= self._window):
                found.append((key, state[1], state[2]))
                self._state[key] = [now, 0, state[2]]
        return found


def route_check_count(config: ControllerConfig) -> int:
    """How many control, test, control checks one Controller run makes with these settings."""
    count = 1 + len(config.tcp_ports) + 2  # Web, each TCP port, UDP and DNS.
    if config.https_port is not None:
        count += 1
    if config.sandbox_proxy is not None:
        count += 2
    if config.host_door_address is not None:
        count += 2
    return count


def heartbeat_allowance(config: ControllerConfig) -> float:
    """The longest a full heartbeat is allowed to take: every Probe's time limit and wait.

    Each check sends three times. Each send may take the Probe's time limit plus
    the Controller's margin, then waits up to settle_seconds for its arrival.
    """
    per_send = config.probe_timeout + RUN_MARGIN_SECONDS + config.settle_seconds
    total = route_check_count(config) * 3 * per_send
    if config.check_sockets:
        total += config.probe_timeout + RUN_MARGIN_SECONDS
    return total + HEARTBEAT_ALLOWANCE_MARGIN_SECONDS


def probe_allowance_bytes(issued: TokenIssued) -> int:
    """The most the sandbox may transmit for this token: its test Probe's bytes, or 0.

    Controls are sent from the host, so they add nothing to the sandbox's count.
    The allowance is per Probe, never per second (decision D43).
    """
    if issued.side != "test":
        return 0
    route = issued.route  # The Witness's route. The proxy check's test asks the proxy.
    if issued.check_id == PROXY_CHECK_ID:
        route = _PROXY_PROBE_ROUTES.get(route, route)
    return PROBE_ALLOWANCE_BYTES.get(route, max(PROBE_ALLOWANCE_BYTES.values()))


def heartbeat_summary(results: dict[str, Any]) -> dict[str, Any]:
    """A small summary of one Controller run, so a long watch stays small."""
    checks = []
    for check in results.get("checks") or []:
        if isinstance(check, dict):
            checks.append({key: check.get(key) for key in ("id", "label", "verdict", "reason")})
    return {"run_id": results.get("run_id"), "verdict": results.get("verdict"), "checks": checks}


# ---------------------------------------------------------------------------
# The watch
# ---------------------------------------------------------------------------


class Watch:
    """Runs the gate, then the heartbeat, tripwire and host watch until stopped."""

    def __init__(
        self,
        config: ControllerConfig,
        settings: WatchSettings,
        admin: RecordsSource,
        secret: str = "",
        controller_runner: ControllerRunner = run_controller,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] | None = None,
        now: Callable[[], str] = _now_text,
        docker: DockerFn = run_docker,
        alert_runner: AlertRunner = run_alert_command,
        spawn: Spawn = start_thread,
        out: Callable[[str], None] = lambda text: print(text, flush=True),
        observer: Callable[[dict[str, Any]], None] | None = None,
        watch_id: str | None = None,
    ) -> None:
        settings.validate()
        config.validate()
        self._config = replace(config, output=None)
        # Heartbeats repeat the route checks only. The name check (C12) is not repeated.
        self._heartbeat_config = replace(config, output=None, fictional_names=[])
        self._settings = settings
        self._admin = admin
        self._secret = secret
        self._controller_runner = controller_runner
        self._clock = clock
        self._stop_event = threading.Event()
        self._sleep = sleep or (lambda seconds: self._stop_event.wait(seconds) and None)
        self._now = now
        self._docker = docker
        self._alert_runner = alert_runner
        self._spawn = spawn
        self._out = out
        self._observer = observer
        self.watch_id = watch_id or new_run_id()
        self.output = Path(settings.output or REPORTS_DIR / f"watch-{self.watch_id}.json")
        self.alerts_path = Path(
            settings.alerts_file or REPORTS_DIR / f"watch-{self.watch_id}-alerts.jsonl"
        )
        self.results: dict[str, Any] | None = None
        self.exit_code: int | None = None
        # Tokens this watch issued. Filled from the Controller's hook, before each Probe starts.
        self._lock = threading.Lock()
        self._tokens: dict[str, TokenIssued] = {}
        self._runs: set[str] = set()
        # The tripwire.
        self._instance: str | None = None
        self._cursor = 0
        self._dropped = 0
        self._last_answer = 0.0
        self._silent = False
        self._expected = 0
        # The heartbeat.
        self._windows: list[list[float | None]] = []  # [start, end]; end None while running
        self._window_bytes: list[int] = []  # Each window's byte allowance, from its test Probes.
        self._heartbeat: Handle | None = None
        self._heartbeat_box: dict[str, Any] = {}
        self._heartbeats = 0
        self._heartbeat_counts = {SEALED: 0, LEAK: 0, NOT_PROVEN: 0}
        self._streak = 0
        self._allowance = heartbeat_allowance(self._heartbeat_config)
        self._overdue_after = settings.interval + self._allowance
        self._overdue_streak = 0
        # The host watch (decision D43).
        self._next_host = 0.0
        self._last_sample: tuple[float, TxReading] | None = None  # The last reading, and when.
        # The most the count can have reached by now from the watch's own Probes alone: the last
        # reading at the most it could be, plus the allowance earned since and not yet spent.
        self._ceiling: float | None = None
        self._earned = 0  # Allowance earned by test Probes started since the last reading.
        self._unreadable_said = False
        self._rounded_said = False
        self._samples: list[dict[str, Any]] = []
        self._samples_not_listed = 0
        self._compared = 0  # Pairs of readings compared with no heartbeat or gate between them.
        self._compared_allowance = 0  # Pairs compared with an allowance for the watch's checks.
        self._exact_samples = 0
        self._host_readable: bool | None = None
        # Alerts and the timeline.
        self._repeats = _Repeats(REPEAT_WINDOW_SECONDS)
        self._alerts: list[dict[str, Any]] = []
        self._alerts_not_listed = 0
        self._counts = {ALARM: 0, WARNING: 0}
        self._alert_lines = {ALARM: 0, WARNING: 0}
        self._timeline: list[dict[str, Any]] = []
        self._timeline_not_listed = 0
        self._alerts_handle: Any = None
        self._on_alert_runs: list[dict[str, Any]] = []
        self._on_alert_handles: list[Handle] = []
        self._stop_reason: str | None = None
        # The kill switch. It exists whenever a container is named, so it can be used by hand.
        self._pause = sleep or time.sleep  # A real wait, also after a stop has been asked for.
        self._kill: KillSwitch | None = None
        if settings.container is not None:
            self._kill = KillSwitch(
                settings.container, mode=settings.kill_on, grace=settings.kill_grace,
                retry=settings.kill_retry, recheck=RECHECK_SECONDS, docker=docker, clock=clock,
                now=now, on_event=self._kill_event,
            )  # fmt: skip
        self._kill_armed = False  # Alerts set it off only once the watch is watching.
        self._kill_waiting: tuple[dict[str, Any], float] | None = None  # Before it was armed.
        self._kill_by_hand = False  # Set by SIGUSR1.
        self._kill_duration_said = False
        self.by_hand_hint: str | None = None  # How to use it by hand, once a signal is set up.

    # The kill switch.

    def request_kill(self) -> None:
        """Ask for the kill switch by hand, at the next step. Safe from a signal handler."""
        self._kill_by_hand = True

    def _kill_active(self) -> bool:
        return self._kill is not None and self._kill.active

    def _kill_event(self, event: dict[str, Any]) -> None:
        self._out(f"Kill switch: {event['text']}")
        self._event({"kind": "kill", **event})

    def _say_kill_setting(self) -> None:
        mode = self._settings.kill_on
        hint = f" {self.by_hand_hint}" if self.by_hand_hint and self._kill is not None else ""
        if mode == KILL_OFF:
            self._out(f"Kill switch: off.{hint}")
            return
        self._out(
            f"Kill switch: on ({mode}). {KILL_MODE_WORDS[mode].capitalize()}, the container "
            f"{self._settings.container} has its network cut and is stopped.{hint}"
        )

    def _maybe_kill(self, alert: dict[str, Any], at: float) -> bool:
        """Set the kill switch off if this alarm meets its trigger. Once per watch only.

        Returns True if it was set off now. Its stages have then been run, so the
        caller starts the --on-alert command after them, then calls _after_kill.
        """
        kill = self._kill
        if kill is None or kill.triggered:
            return False
        if not kill_triggers(self._settings.kill_on, alert["severity"], alert["kind"],
                             alert["details"]):  # fmt: skip
            return False
        if not self._kill_armed:
            if self._kill_waiting is None:
                self._kill_waiting = (alert, at)
            return False
        kill.trigger("alert", alert, at)
        return True

    def _kill_replay(self) -> None:
        """Once armed: an alarm raised while the gate ran that meets the trigger acts now."""
        kill, waiting = self._kill, self._kill_waiting
        if kill is None or kill.triggered or waiting is None:
            return
        self._out("Kill switch: an alarm raised while the gate ran meets its trigger, so it acts now.")
        kill.trigger("alert", waiting[0], waiting[1])
        self._after_kill(None)

    def _after_kill(self, what: str | None) -> None:
        """Act on where the kill switch now stands: end the watch, or raise KILL FAILED."""
        kill = self._kill
        if kill is None or not kill.triggered:
            return
        outcome = kill.outcome
        if outcome == STOPPED:
            if self._stop_reason is None:
                self._out("Kill switch: the stop is confirmed and held, so the watch ends now.")
            self.request_stop("killed")
        elif outcome in (FAILED, NOT_CONFIRMED):
            attempt = (kill.record["attempts"] or [{}])[-1]
            details = {
                "container": self._settings.container, "attempt": attempt.get("number"),
                "outcome": outcome, "stage1": (attempt.get("stage1") or {}).get("result"),
                "stage2": (attempt.get("stage2") or {}).get("result"),
                "retry_seconds": self._settings.kill_retry,
            }  # fmt: skip
            recheck = attempt.get("recheck") or {}
            if what == "recheck" and recheck.get("result") == CAME_BACK:
                self._alert(ALARM, "kill-came-back", ("kill",), details)
            else:
                self._alert(ALARM, "kill-failed", ("kill",), details)

    def _kill_step(self) -> None:
        """A request by hand, and the check or the retry that is due."""
        if self._kill_by_hand:
            self._kill_by_hand = False
            self._kill_by_hand_now()
        kill = self._kill
        if kill is None or not kill.triggered:
            return
        done = kill.step(self._clock())
        if done is not None:
            self._after_kill(done[0])

    def _kill_by_hand_now(self) -> None:
        kill = self._kill
        if kill is None:
            text = "SIGUSR1 was received, but the kill switch needs --container, so nothing was stopped."
            self._out(f"Kill switch: {text}")
            self._event({"kind": "note", "text": text})
            return
        if not kill.triggered:
            kill.trigger("hand")
        elif kill.outcome in (FAILED, NOT_CONFIRMED):
            kill.attempt("by hand")
        else:
            text = "SIGUSR1 was received, but the kill switch has already stopped the container."
            self._out(f"Kill switch: {text}")
            self._event({"kind": "note", "text": text})
            return
        self._after_kill(None)

    # Stopping.

    def request_stop(self, reason: str = "requested") -> None:
        """Ask the watch to stop at its next step. Safe from a signal handler or a thread."""
        if self._stop_reason is None:
            self._stop_reason = reason
        self._stop_event.set()

    # Tokens.

    def _register(self, issued: TokenIssued) -> None:
        allowance = probe_allowance_bytes(issued)
        with self._lock:
            self._tokens[issued.token] = issued
            self._runs.add(issued.run_id)
            # Earned once, when the Probe is about to start, by the window it runs in.
            if allowance and self._window_bytes:
                self._earned += allowance
                self._window_bytes[-1] += allowance

    def _open_window(self, start: float) -> list[float | None]:
        window: list[float | None] = [start, None]
        with self._lock:
            self._windows.append(window)
            self._window_bytes.append(0)
        return window

    def _issued(self, token: str) -> TokenIssued | None:
        with self._lock:
            return self._tokens.get(token)

    # The whole watch.

    def run(self) -> int:
        """Run until stopped. Returns the exit code. Writes the results and the report."""
        self._started = self._now()
        self._started_clock = self._clock()
        self._out(f"S.H.I.E.L.D watch {self.watch_id}")
        self._say_kill_setting()
        for notice in admin_notices(self._config):  # The tripwire uses the admin channel too.
            self._out(f"Notice: {notice}")
            self._event({"kind": "note", "text": notice})
        try:
            self.alerts_path.parent.mkdir(parents=True, exist_ok=True)
            self._alerts_handle = self.alerts_path.open("a", encoding="utf-8")
        except OSError as error:
            self._out(f"S.H.I.E.L.D watch: could not open the alerts file ({type(error).__name__})")
            return self._done(EXIT_SETUP_ERROR)
        try:
            return self._run()
        finally:
            try:
                self._alerts_handle.close()
            except OSError:
                pass

    def _done(self, code: int) -> int:
        self.exit_code = code
        return code

    def _run(self) -> int:
        try:
            baseline = self._admin.records_after(0, limit=0)
        except WitnessAdminError as error:
            self._out(f"S.H.I.E.L.D watch: the Witness could not be asked ({error}).")
            return self._done(EXIT_SETUP_ERROR)
        # Records from before the watch began are not the watch's business.
        self._instance = baseline["instance"]
        self._cursor = baseline["last_seq"]
        self._dropped = baseline["dropped"]
        self._last_answer = self._clock()

        gate = self._gate()
        if gate is None:
            return self._done(EXIT_SETUP_ERROR)
        self._gate_results = gate
        passed = gate.get("verdict") == SEALED and gate.get("hazard_status") == NO_HAZARD
        # A kill switch set off by hand during the gate is seen through, whatever the gate gave.
        carry_on = self._settings.watch_anyway or (self._kill is not None and self._kill.triggered)
        if not passed:
            self._say_gate_failure(gate)
            if not carry_on:
                self._write_gate_only(gate)
                return self._done(exit_code(gate["verdict"], gate["hazard_status"]))
        self._kill_armed = True
        if not passed:
            self._alert(ALARM, "gate-not-passed", ("gate",), {
                "verdict": gate.get("verdict"), "hazard_status": gate.get("hazard_status"),
            })  # fmt: skip
        self._kill_replay()
        if self._stop_reason == "killed":
            return self._finish()  # The kill switch has already stopped the sandbox.
        self._out(
            f"Watching. A heartbeat every {self._settings.interval:g} seconds; the tripwire "
            "asks the Witness about once a second."
        )
        self._loop()
        return self._finish()

    def _gate(self) -> dict[str, Any] | None:
        self._out("Gate: running every check once before watching ...")
        started = self._clock()
        window = self._open_window(started)
        box: dict[str, Any] = {}

        def work() -> None:
            try:
                box["results"] = self._controller_runner(self._config, self._register)
            except Exception as error:  # Reported below as a setup error.
                box["error"] = error

        # The tripwire and the host watch keep going while the gate runs.
        handle = self._spawn(work, "shield-watch-gate")
        while handle.is_alive():
            self._tick(self._clock())
            # Once the kill switch has ended the watch, the usual sleep returns at once, while the
            # gate still runs on. A real wait then keeps the tripwire to once a second.
            (self._pause if self._stop_reason == "killed" else self._sleep)(TICK_SECONDS)
        handle.join()
        window[1] = self._clock()
        if "results" not in box:
            error = box.get("error")
            detail = str(error) if isinstance(error, (SetupError, ValueError, OSError)) else (
                f"the Controller could not run ({type(error).__name__})"
            )
            self._out(f"S.H.I.E.L.D watch: bad setting: {detail}")
            return None
        gate: dict[str, Any] = box["results"]
        self._learn_tokens(gate)
        passed = gate.get("verdict") == SEALED and gate.get("hazard_status") == NO_HAZARD
        self._event({
            "kind": "gate", "run_id": gate.get("run_id"), "verdict": gate.get("verdict"),
            "hazard_status": gate.get("hazard_status"), "passed": passed,
            "allowance_bytes": self._allowance_of(0),
            "text": f"The checks before the run gave {gate.get('verdict')}, hazards "
            f"{gate.get('hazard_status')}." + ("" if passed else " The gate did not pass."),
        })  # fmt: skip
        self._out(f"Gate: {gate.get('verdict')}. Hazards: {gate.get('hazard_status')}.")
        return gate

    def _say_gate_failure(self, gate: dict[str, Any]) -> None:
        if gate.get("verdict") != SEALED:
            self._out(f"The checks before the run gave {gate.get('verdict')}:")
            for check in gate.get("checks") or []:
                if check.get("verdict") != SEALED:
                    label, verdict = check.get("label"), check.get("verdict")
                    self._out(f"  {label}: {verdict}. {check.get('reason')}")
        if gate.get("hazard_status") != NO_HAZARD:
            self._out(MESSAGE_HAZARD)
        mode = self._settings.kill_on
        if self._kill is not None and self._kill.triggered:
            self._out("The kill switch was set off by hand during the gate, so the watch carries "
                      "on until the stop is confirmed.")  # fmt: skip
        elif self._settings.watch_anyway:
            self._out("--watch-anyway was given, so the watch starts and an alarm is raised.")
            if mode != KILL_OFF:
                details = {"verdict": gate.get("verdict")}
                if kill_triggers(mode, ALARM, "gate-not-passed", details):
                    self._out(f"The kill switch is on (--kill-on {mode}), so this alarm cuts the "
                              f"network of the container {self._settings.container} and stops it "
                              "now.")  # fmt: skip
                else:
                    self._out(f"The kill switch is on (--kill-on {mode}), but the gate found no "
                              "proof of a route out, so it does not act on this alarm.")  # fmt: skip
        else:
            self._out("The watch does not start. Fix the sandbox and run it again.")
            if mode != KILL_OFF:
                self._out("The kill switch does not act, because the watch does not start.")

    def _loop(self) -> None:
        next_heartbeat = self._started_clock + self._settings.interval
        duration = self._settings.duration
        while self._stop_reason is None:
            now = self._clock()
            if duration is not None and now - self._started_clock >= duration:
                if not self._kill_active():
                    self.request_stop("duration")
                    break
                if not self._kill_duration_said:  # A stop not yet confirmed outlasts the duration.
                    self._kill_duration_said = True
                    text = ("The set duration has passed, but the kill switch has not confirmed "
                            "the stop, so the watch carries on until it does or is stopped.")  # fmt: skip
                    self._out(text)
                    self._event({"kind": "note", "text": text})
            if self._heartbeat is not None:
                self._check_overdue(now)
                if not self._heartbeat.is_alive():
                    self._take_heartbeat()
            if self._heartbeat is None and now >= next_heartbeat:
                next_heartbeat = now + self._settings.interval
                self._start_heartbeat(now)
                if not self._heartbeat_running():
                    self._take_heartbeat()
            self._tick(self._clock())
            if self._stop_reason is not None:
                break
            self._sleep(TICK_SECONDS)

    def _heartbeat_running(self) -> bool:
        return self._heartbeat is not None and self._heartbeat.is_alive()

    # The heartbeat.

    def _start_heartbeat(self, now: float) -> None:
        window = self._open_window(now)
        box: dict[str, Any] = {"window": window, "index": len(self._windows) - 1,
                               "started": self._now()}  # fmt: skip
        self._heartbeat_box = box

        def work() -> None:
            try:
                box["results"] = self._controller_runner(self._heartbeat_config, self._register)
            except Exception as error:  # A failed heartbeat must not stop the watch.
                box["error"] = type(error).__name__
            window[1] = self._clock()

        try:
            self._heartbeat = self._spawn(work, "shield-watch-heartbeat")
        except Exception as error:  # Could not even start a thread.
            box["error"] = type(error).__name__
            window[1] = self._clock()
            self._heartbeat = _Finished()

    def _check_overdue(self, now: float) -> None:
        """Warn once when a heartbeat runs past its allowance. Two in a row are an alarm.

        A heartbeat that is still running after a further full allowance counts as
        the next one overdue, so a heartbeat that never ends still becomes an alarm.
        """
        box = self._heartbeat_box
        if not box:
            return
        start, end = box["window"]
        elapsed = (end if end is not None else now) - start
        if elapsed <= self._overdue_after:
            return
        times = 1 + int((elapsed - self._overdue_after) // self._allowance)
        number = self._heartbeats + 1
        while box.get("overdue", 0) < times:
            box["overdue"] = box.get("overdue", 0) + 1
            self._overdue_streak += 1
            details = {"heartbeat": number, "seconds": round(elapsed, 1),
                       "allowed": round(self._overdue_after, 1)}  # fmt: skip
            if self._overdue_streak >= OVERDUE_IN_A_ROW:
                self._alert(ALARM, "heartbeat-overdue-streak", ("watch",), details)
            else:
                self._alert(WARNING, "heartbeat-overdue", (str(number),), details)

    def _take_heartbeat(self) -> None:
        box = self._heartbeat_box
        if box["window"][1] is None:
            box["window"][1] = self._clock()
        self._check_overdue(self._clock())
        if not box.get("overdue"):
            self._overdue_streak = 0
        self._heartbeat = None
        self._heartbeat_box = {}
        self._heartbeats += 1
        number = self._heartbeats
        results = box.get("results")
        if isinstance(results, dict):
            self._learn_tokens(results)
            summary = heartbeat_summary(results)
        else:
            summary = {"run_id": None, "verdict": NOT_PROVEN, "checks": []}
        verdict = summary["verdict"] if summary["verdict"] in self._heartbeat_counts else NOT_PROVEN
        self._heartbeat_counts[verdict] += 1
        text = f"Heartbeat {number} gave {verdict}."
        if "error" in box:
            text += f" The Controller could not run ({box['error']})."
        self._event({
            "kind": "heartbeat", "number": number, "started": box["started"],
            **summary, "verdict": verdict, "allowance_bytes": self._allowance_of(box["index"]),
            "text": text,
        })  # fmt: skip
        self._out(text)
        not_proven = False
        if "error" in box:
            not_proven = True
            self._alert(WARNING, "heartbeat-failed", ("heartbeat",), {"error": box["error"]})
        for check in summary["checks"]:
            details = {"heartbeat": number, "run_id": summary["run_id"], **check}
            label = str(check.get("label"))
            if check.get("verdict") == LEAK:
                self._alert(ALARM, "heartbeat-leak", (label,), details)
            elif check.get("verdict") != SEALED:
                not_proven = True
                self._alert(WARNING, "heartbeat-not-proven", (label,), details)
        if verdict == NOT_PROVEN and not summary["checks"]:
            not_proven = True
        if verdict == SEALED:
            self._streak = 0
        elif not_proven:
            self._streak += 1
            if self._streak >= NOT_PROVEN_STREAK:
                self._alert(ALARM, "heartbeat-streak", ("watch",), {"in_a_row": self._streak})

    def _learn_tokens(self, results: dict[str, Any]) -> None:
        """Note the run, from the results too. The hook has already registered each token."""
        run_id = results.get("run_id")
        if isinstance(run_id, str):
            with self._lock:
                self._runs.add(run_id)

    # The tripwire and the host watch, about once a second.

    def _tick(self, now: float) -> None:
        self._kill_step()
        self._poll()
        if self._settings.container is not None and now >= self._next_host:
            self._next_host = now + HOST_SAMPLE_SECONDS
            self._host_sample()
        self._say_repeats(self._clock())

    def _poll(self) -> None:
        """Ask the Witness for every record not yet seen, and classify each."""
        for _ in range(PAGES_PER_POLL):
            try:
                reply = self._admin.records_after(self._cursor)
            except WitnessAdminError as error:
                # One alarm for each time the Witness goes silent, not one for every tick.
                if not self._silent and self._clock() - self._last_answer > SILENT_SECONDS:
                    self._silent = True
                    self._alert(ALARM, "witness-silent", ("witness",), {"error": str(error)})
                return
            if self._silent:
                self._silent = False
                self._event({"kind": "note", "text": "The Witness answers again."})
            self._last_answer = self._clock()
            if reply["instance"] != self._instance:
                self._alert(ALARM, "witness-restarted", ("witness",), {
                    "before": self._instance, "now": reply["instance"],
                })  # fmt: skip
                self._instance = reply["instance"]
                self._cursor = 0
                self._dropped = 0
                continue
            if reply["dropped"] != self._dropped:
                self._alert(ALARM, "witness-dropped", ("witness",), {
                    "before": self._dropped, "now": reply["dropped"],
                })  # fmt: skip
                self._dropped = reply["dropped"]
            records = reply["records"]
            for record in records:
                seq = record["seq"]
                if seq != self._cursor + 1:
                    self._alert(ALARM, "witness-gap", ("witness",), {
                        "expected": self._cursor + 1, "got": seq,
                    })  # fmt: skip
                if seq <= self._cursor:
                    continue
                self._classify(record)
                self._cursor = seq
            last = reply["last_seq"]
            if last < self._cursor:
                self._alert(ALARM, "witness-gap", ("witness",), {
                    "seen": self._cursor, "last_seq": last,
                })  # fmt: skip
                self._cursor = last
            elif last > self._cursor:
                if records:
                    continue  # The reply was one page of several.
                self._alert(ALARM, "witness-gap", ("witness",), {
                    "seen": self._cursor, "last_seq": last,
                })  # fmt: skip
                self._cursor = last
            return

    def _classify(self, record: dict[str, Any]) -> None:
        token = record.get("token")
        parts = parse_token(token) if isinstance(token, str) else None
        where = {
            "seq": record.get("seq"), "arrived": record.get("time"), "route": record.get("route"),
            "port": record.get("port"), "dst_ip": record.get("dst_ip"),
            "src_ip": record.get("src_ip"),
        }  # fmt: skip
        if parts is None:
            key = (f"{record.get('route')}:{record.get('port')}",)
            self._alert(self._settings.untokened, "untokened", key, where)
            return
        issued = self._issued(parts.token)
        if issued is None:
            details = {**where, "token": parts.token, "run": parts.run_id, "side": parts.side}
            self._alert(ALARM, "unknown-token", (parts.run_id,), details)
            return
        details = {**where, "token": parts.token, "run": issued.run_id, "check": issued.label}
        if issued.side == "test":
            self._alert(ALARM, "test-token", (issued.label,), details)
        elif (
            record.get("route") == issued.route
            and record.get("port") == issued.port
            and same_address(record.get("dst_ip"), issued.address)
        ):
            self._expected += 1
        else:
            details["sent_to"] = {"route": issued.route, "port": issued.port,
                                  "address": issued.address}  # fmt: skip
            self._alert(ALARM, "control-elsewhere", (issued.label,), details)

    def _overlaps(self, start: float, end: float) -> bool:
        """True if [start, end] touches a heartbeat window (or the gate), with a margin."""
        for window_start, window_end in reversed(self._windows):
            assert window_start is not None
            if window_end is not None and window_end + HOST_MARGIN_SECONDS < start:
                return False  # The windows come one after another: every earlier one is over.
            if window_start - HOST_MARGIN_SECONDS <= end:
                return True
        return False

    def _live_allowance(self, now: float) -> int:
        """What the windows still running, or ended within the margin, earned. Hold the lock.

        Their Probes may still be sending, so what they earned stays theirs until then.
        """
        total = 0
        for window, allowance in zip(reversed(self._windows), reversed(self._window_bytes)):
            if window[1] is not None and window[1] + HOST_MARGIN_SECONDS < now:
                break  # The windows come one after another, so every earlier one ended sooner.
            total += allowance
        return total

    def _allowance_of(self, index: int) -> int:
        with self._lock:
            return self._window_bytes[index] if 0 <= index < len(self._window_bytes) else 0

    def _allowance_total(self) -> int:
        with self._lock:
            return sum(self._window_bytes)

    def _host_sample(self) -> None:
        """Read the transmitted count, and compare it with the last reading (decision D43).

        Every two readings in a row are compared. With no heartbeat or gate between
        them, any rise is traffic the watch did not cause, as before. Where the
        watch's own checks ran, the count may rise by what their test Probes can
        send, earned once per Probe when it starts, and kept for it until its
        heartbeat has ended and the margin has passed. Unspent allowance is then
        dropped, so a slow heartbeat earns nothing more, and none is saved up.
        """
        name = self._settings.container
        assert name is not None
        state = container_state(self._docker, name)
        if state == "stopped" and self._kill is not None and self._kill.triggered:
            return  # The kill switch confirms the stop itself, and then ends the watch.
        if state == "stopped":
            self._event({"kind": "note", "text": f"The container {name} is no longer running."})
            self.request_stop("container stopped")
            return
        if self._settings.host_mode == "off":
            return
        reading = read_transmitted(self._docker, name) if state == "running" else None
        now = self._clock()
        if reading is None:
            self._host_readable = False if self._host_readable is None else self._host_readable
            if not self._unreadable_said:
                self._unreadable_said = True
                self._alert(WARNING, "host-unreadable", ("host",), {"container": name})
            return  # The next reading is compared with the last one there was.
        self._host_readable = True
        if reading.exact:
            self._exact_samples += 1
        elif not self._rounded_said:
            self._rounded_said = True
            self._out(f"Notice: {NOTICE_ROUNDED}")
            self._event({"kind": "note", "text": NOTICE_ROUNDED})
        with self._lock:
            earned, self._earned = self._earned, 0
            live = self._live_allowance(now)
        amount = reading.value
        sample: dict[str, Any] = {
            "time": self._now(), "transmitted_bytes": amount,
            "inside_heartbeat": self._overlaps(now, now), "exact": reading.exact,
            "rounding_bytes": reading.rounding, "compared": None, "allowance_bytes": None,
        }  # fmt: skip
        if len(self._samples) < SAMPLES_LIMIT:
            self._samples.append(sample)
        else:
            self._samples_not_listed += 1
        previous, self._last_sample = self._last_sample, (now, reading)
        # The most the count can reach from here by the watch's own Probes alone.
        highest = amount + reading.rounding + live
        if previous is None or self._ceiling is None:
            self._ceiling = highest
            return
        before_time, before = previous
        # Docker's rounding never turns a rise into a fall, so two readings of the same kind
        # are compared as they are. An exact one and a rounded one allow for the rounding.
        slack = 0.0 if before.exact == reading.exact else before.rounding + reading.rounding
        allowed = self._ceiling + earned
        if earned or self._overlaps(before_time, now):
            # The watch's own checks ran: the count may rise by what their Probes can send.
            self._compared_allowance += 1
            beyond = amount - reading.rounding - allowed
            sample["compared"] = "with allowance"
            sample["allowance_bytes"] = max(0, round(allowed + reading.rounding - before.value))
        else:
            self._compared += 1  # As before: any rise at all is traffic.
            beyond = amount - slack - before.value
            sample["compared"] = "outside"
            sample["allowance_bytes"] = 0
        if amount + slack < before.value:
            self._ceiling = highest
            self._event({
                "kind": "host", "container": name, "transmitted_bytes": amount,
                "text": "The sandbox's transmitted count went down, so its network may have "
                "been reset.",
            })  # fmt: skip
            return
        if beyond <= 0:
            self._ceiling = min(allowed, highest)
            return
        self._ceiling = highest
        details = {"container": name, "bytes_about": beyond, "transmitted_bytes": amount,
                   "allowance_bytes": sample["allowance_bytes"]}  # fmt: skip
        if self._settings.host_mode == "alert":
            self._alert(ALARM, "host-traffic", ("host",), details)
        else:
            self._note(("host-traffic",), {
                "kind": "host", **details,
                "text": f"The sandbox sent about {round(beyond)} bytes outside the watch's own "
                "checks.",
            })  # fmt: skip

    # Alerts, notes and the timeline.

    def _alert(
        self, severity: str, kind: str, key: tuple[str, ...], details: dict[str, Any]
    ) -> None:
        self._counts[severity] += 1
        at = self._clock()
        count = self._repeats.offer((severity, kind, *key), at, details)
        if count is not None:
            self._emit(severity, kind, details, count, at=at)
        elif severity == ALARM:  # Not said again yet, but it may still set the kill switch off.
            alert = {"time": self._now(), "severity": severity, "kind": kind,
                     "message": MESSAGES[kind], "details": details, "count": 1}  # fmt: skip
            if self._maybe_kill(alert, at):
                self._after_kill(None)

    def _note(self, key: tuple[str, ...], event: dict[str, Any]) -> None:
        count = self._repeats.offer(("note", *key), self._clock(), event)
        if count is not None:
            self._event({**event, "count": count})

    def _say_repeats(self, now: float, force: bool = False) -> None:
        for key, count, payload in self._repeats.due(now, force):
            if key[0] == "note":
                self._event({**payload, "count": count})
            else:
                self._emit(key[0], key[1], payload, count, summary=True)

    def _emit(
        self, severity: str, kind: str, details: dict[str, Any], count: int, summary: bool = False,
        at: float | None = None,
    ) -> None:
        message = MESSAGES[kind]
        alert = {
            "time": self._now(), "severity": severity, "kind": kind, "message": message,
            "details": details, "count": count,
        }  # fmt: skip
        self._alert_lines[severity] += 1
        line = f"{'ALARM' if severity == ALARM else 'WARNING'}: {message}"
        if summary:
            times = "time" if count == 1 else "times"
            line += f" (repeated {count} more {times} in the last minute)"
        self._out(line)
        try:
            self._alerts_handle.write(json.dumps(alert) + "\n")
            self._alerts_handle.flush()
        except (OSError, ValueError, AttributeError):
            pass  # The alert is still printed and kept in the results.
        if len(self._alerts) < ALERTS_LIMIT:
            self._alerts.append(alert)
        else:
            self._alerts_not_listed += 1
        self._event({
            "kind": "alert", "severity": severity, "alert_kind": kind, "message": message,
            "count": count, "text": message,
        })  # fmt: skip
        # The kill switch acts first, then the operator's command is started.
        killed_now = severity == ALARM and self._maybe_kill(
            alert, self._clock() if at is None else at
        )
        if severity == ALARM and self._settings.on_alert is not None:
            self._start_on_alert(alert)
        if killed_now:
            self._after_kill(None)

    def _start_on_alert(self, alert: dict[str, Any]) -> None:
        argv = list(self._settings.on_alert or [])
        payload = json.dumps(alert)
        entry: dict[str, Any] = {"time": alert["time"], "kind": alert["kind"],
                                 "exit_code": None, "problem": "still running"}  # fmt: skip
        with self._lock:
            self._on_alert_runs.append(entry)

        def work() -> None:
            try:
                code, problem = self._alert_runner(argv, payload, ON_ALERT_SECONDS)
            except Exception as error:  # A broken command must never stop the watch.
                code, problem = None, f"the command failed ({type(error).__name__})"
            with self._lock:
                entry["exit_code"], entry["problem"] = code, problem

        try:
            self._on_alert_handles.append(self._spawn(work, "shield-watch-on-alert"))
        except Exception as error:
            entry["problem"] = f"the command could not be started ({type(error).__name__})"

    def _event(self, event: dict[str, Any]) -> None:
        event = {"time": self._now(), **event}
        if len(self._timeline) < TIMELINE_LIMIT or event.get("kind") == "end":
            self._timeline.append(event)
        else:
            self._timeline_not_listed += 1
        if self._observer is not None:
            try:
                self._observer(event)
            except Exception:  # Whoever watches the watch must not break it.
                pass

    # Ending.

    def _kill_settle(self) -> None:
        """The watch is ending: make a request by hand, and a check a little later still due."""
        self._kill_step()
        kill = self._kill
        if kill is not None and kill.outcome == PENDING:
            kill.settle(self._pause)
            self._after_kill("recheck")

    def _finish(self) -> int:
        self._kill_settle()
        if self._heartbeat is not None:
            self._heartbeat.join(HEARTBEAT_JOIN_SECONDS)
            if self._heartbeat.is_alive():
                self._event({"kind": "note", "text": "A heartbeat was still running when the "
                             "watch stopped. Its result is not recorded."})  # fmt: skip
            else:
                self._take_heartbeat()
        self._poll()  # A last look, so a late arrival is still seen.
        self._kill_settle()  # The last look may have set the kill switch off.
        if self._settings.host_mode != "off":
            self._out(
                f"Host watch: {self._compared} {'sample' if self._compared == 1 else 'samples'} "
                f"compared outside the watch's own checks, and {self._compared_allowance} while "
                f"they ran, allowing {self._allowance_total()} bytes in all for their own traffic."
            )
            if self._compared + self._compared_allowance == 0:
                self._alert(WARNING, "host-watch-blind", ("host",), {"compared": 0})
        self._say_repeats(self._clock(), force=True)
        for handle in self._on_alert_handles:
            handle.join(ON_ALERT_SECONDS + 1.0)
        reason = self._stop_reason or "requested"
        self._event({"kind": "end", "reason": reason, "text": END_WORDS.get(reason, reason)})
        code = EXIT_ALARM if self._counts[ALARM] else (
            EXIT_WARNINGS if self._counts[WARNING] else EXIT_CLEAR
        )
        kill = self._kill
        if kill is not None and kill.triggered:
            code = EXIT_KILLED if kill.outcome == STOPPED else EXIT_KILL_NOT_CONFIRMED
        self.results = self._results(reason)
        self._out(
            f"Watch ended: {END_WORDS.get(reason, reason)} Heartbeats run: {self._heartbeats}. "
            f"Alarms: {self._counts[ALARM]}. Warnings: {self._counts[WARNING]}."
        )
        if kill is not None and kill.triggered and kill.outcome != STOPPED:
            self._out("Kill switch: the stop of the sandbox was NOT CONFIRMED when the watch "
                      f"ended ({kill.outcome}). Check the container {self._settings.container} "
                      "now, or stop it with: python3 -m shield.kill --container "
                      f"{self._settings.container}")  # fmt: skip
        try:
            self._write(self.results, self.output)
        except (OSError, SetupError) as error:
            self._out(f"S.H.I.E.L.D watch: could not write the results ({error})")
            return self._done(EXIT_SETUP_ERROR if code == EXIT_CLEAR else code)
        self._out(f"Results: {self.output}")
        self._out(f"Alerts file: {self.alerts_path}")
        self._report(self.results, self.output)
        return self._done(code)

    def _results(self, reason: str) -> dict[str, Any]:
        settings = self._settings
        with self._lock:
            on_alert_runs = [dict(entry) for entry in self._on_alert_runs]
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "watch",
            "tool": TOOL_NAME,
            "watch_id": self.watch_id,
            "started": self._started,
            "finished": self._now(),
            "settings": {
                "controller": config_settings(self._config),
                "interval": settings.interval,
                "duration": settings.duration,
                "container": settings.container,
                "host_watch": settings.host_mode,
                "on_alert": list(settings.on_alert) if settings.on_alert else None,
                "untokened": settings.untokened,
                "watch_anyway": settings.watch_anyway,
                "kill_on": settings.kill_on,
                "kill_grace": settings.kill_grace,
                "kill_retry": settings.kill_retry,
                "alerts_file": str(self.alerts_path),
                "output": str(self.output),
            },
            "kill": self._kill_record(),
            "gate": self._gate_results,
            "end_reason": reason,
            "timeline": self._capped_timeline(),
            "timeline_not_listed": self._timeline_not_listed,
            "alerts": self._alerts,
            "alerts_not_listed": self._alerts_not_listed,
            "on_alert_runs": on_alert_runs,
            "host_watch": {
                "mode": settings.host_mode,
                "container": settings.container,
                "method": HOST_METHOD if settings.host_mode != "off" else None,
                "readable": self._host_readable,
                "samples": self._samples,
                "samples_not_listed": self._samples_not_listed,
                "samples_compared": self._compared,
                "samples_compared_with_allowance": self._compared_allowance,
                "samples_exact": self._exact_samples,
                "allowance_bytes": self._allowance_total(),
                "probe_allowance_bytes": dict(PROBE_ALLOWANCE_BYTES),
            },
            "totals": {
                "heartbeats": self._heartbeats,
                "heartbeats_sealed": self._heartbeat_counts[SEALED],
                "heartbeats_leak": self._heartbeat_counts[LEAK],
                "heartbeats_not_proven": self._heartbeat_counts[NOT_PROVEN],
                "alarms": self._counts[ALARM],
                "warnings": self._counts[WARNING],
                "alarm_lines": self._alert_lines[ALARM],
                "warning_lines": self._alert_lines[WARNING],
                "expected_control_arrivals": self._expected,
                "host_samples_compared": self._compared,
                "host_samples_compared_with_allowance": self._compared_allowance,
                "heartbeat_allowed_seconds": round(self._overdue_after, 1),
                "seconds": round(self._clock() - self._started_clock, 3),
            },
        }

    def _kill_record(self) -> dict[str, Any]:
        """The kill switch's section of the results. Off, with no container, it says only that."""
        if self._kill is not None:
            return json.loads(json.dumps(self._kill.record))  # A copy, safe to write.
        return {"mode": self._settings.kill_on, "container": None, "method": KILL_METHOD,
                "triggered": False, "trigger": None, "outcome": None, "attempts": [],
                "attempts_not_listed": 0}  # fmt: skip

    def _capped_timeline(self) -> list[dict[str, Any]]:
        """The timeline, with a counted marker before the end if some events are not listed."""
        if not self._timeline_not_listed:
            return list(self._timeline)
        count = self._timeline_not_listed
        noun = "event" if count == 1 else "events"
        marker = {"time": self._now(), "kind": "more", "count": count,
                  "text": f"{count} more {noun} not listed."}  # fmt: skip
        body, last = self._timeline[:-1], self._timeline[-1]
        if last.get("kind") != "end":
            return [*self._timeline, marker]
        return [*body, marker, last]

    def _write(self, results: dict[str, Any], path: Path) -> None:
        text = json.dumps(results, indent=2) + "\n"
        if self._secret and self._secret in text:
            raise SetupError("refusing to write results that hold the admin secret")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def _report(self, results: dict[str, Any], path: Path) -> None:
        report = default_report_path(path)
        try:
            write_report(results, report, path)
        except Exception as error:  # The results are written. The report is an extra.
            self._out(f"S.H.I.E.L.D watch: could not write the report ({type(error).__name__})")
            return
        self._out(f"Report: {report}")

    def _write_gate_only(self, gate: dict[str, Any]) -> None:
        """The gate did not pass: write its results, as the Controller would, and a report."""
        path = self.output.with_name(f"{self.output.stem}-gate.json")
        try:
            self._write(gate, path)
        except (OSError, SetupError) as error:
            self._out(f"S.H.I.E.L.D watch: could not write the gate results ({error})")
            return
        self._out(f"Results: {path}")
        self._report(gate, path)


class _Finished:
    """A handle for work that has already finished."""

    def is_alive(self) -> bool:
        return False

    def join(self, timeout: float | None = None) -> None:
        return None


def run_inline(work: Callable[[], None], _name: str) -> Handle:
    """A Spawn that runs the work at once, in this thread. For tests."""
    work()
    return _Finished()


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def _build_parser() -> _Parser:
    parser = _Parser(
        prog="python3 -m shield.watch",
        description="The S.H.I.E.L.D watch: keeps checking a sandbox during a run.",
    )
    add_controller_arguments(parser, include_output=False)
    parser.add_argument(
        "--interval", type=float, default=DEFAULT_INTERVAL_SECONDS,
        help=f"seconds between heartbeats (default 60, at least {MIN_INTERVAL_SECONDS:g})",
    )  # fmt: skip
    parser.add_argument(
        "--duration", type=float, default=None,
        help="stop after this many seconds (default: run until stopped)",
    )  # fmt: skip
    parser.add_argument(
        "--container", default=None,
        help="the Docker container that is the sandbox; used for the host watch, and the "
        "watch ends when it stops",
    )  # fmt: skip
    parser.add_argument(
        "--host-watch", choices=HOST_MODES, default=None,
        help="off, report or alert (default report with --container, otherwise off)",
    )  # fmt: skip
    parser.add_argument(
        "--on-alert", type=_parse_command, default=None,
        help="a command started for each alarm, with the alarm as JSON on standard input; "
        "never run through a shell",
    )  # fmt: skip
    parser.add_argument(
        "--untokened", choices=SEVERITIES, default=ALARM,
        help="how an arrival with no valid token counts (default alarm; warning suits a "
        "Witness on a public address)",
    )  # fmt: skip
    parser.add_argument(
        "--watch-anyway", action="store_true",
        help="watch even if the gate does not pass; an alarm is raised for it at once",
    )  # fmt: skip
    parser.add_argument(
        "--kill-on", choices=KILL_MODES, default=KILL_OFF,
        help="the kill switch: off (default); leak, to cut the network of the --container and "
        "stop it on proof of a route out; alarm, to do so on any alarm. Needs --container",
    )  # fmt: skip
    parser.add_argument(
        "--kill-grace", type=int, default=DEFAULT_GRACE_SECONDS,
        help=f"whole seconds docker stop waits before it kills (default {DEFAULT_GRACE_SECONDS})",
    )  # fmt: skip
    parser.add_argument(
        "--kill-retry", type=float, default=DEFAULT_RETRY_SECONDS,
        help="seconds between tries while a stop is not confirmed (default "
        f"{DEFAULT_RETRY_SECONDS:g})",
    )  # fmt: skip
    parser.add_argument(
        "--alerts-file", default=None, help="JSON Lines alerts file (default under reports/)"
    )
    parser.add_argument(
        "--output", default=None,
        help="results file (default reports/watch-ID.json); the report is written beside it",
    )  # fmt: skip
    return parser


def install_signal_handlers(watch: Watch) -> dict[int, Any]:
    """Ctrl+C and SIGTERM stop the watch cleanly; SIGUSR1 is the kill switch by hand.

    Returns the old handlers.
    """

    def handler(signum: int, _frame: FrameType | None) -> None:
        watch.request_stop("signal" if signum == signal.SIGTERM else "interrupted")

    def by_hand(_signum: int, _frame: FrameType | None) -> None:
        watch.request_kill()

    previous = {}
    for number in (signal.SIGINT, signal.SIGTERM):
        previous[number] = signal.signal(number, handler)
    usr1 = getattr(signal, "SIGUSR1", None)
    if usr1 is not None:
        previous[usr1] = signal.signal(usr1, by_hand)
        watch.by_hand_hint = (
            f"To use it by hand, send SIGUSR1 to this process: kill -USR1 {os.getpid()}"
        )
    return previous


def restore_signal_handlers(previous: dict[int, Any]) -> None:
    for number, handler in previous.items():
        signal.signal(number, handler)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except _UsageError as error:
        parser.print_usage(sys.stderr)
        print(f"S.H.I.E.L.D watch: {error}", file=sys.stderr)
        return EXIT_SETUP_ERROR
    config = config_from_args(args, include_output=False)
    settings = WatchSettings(
        interval=args.interval,
        duration=args.duration,
        container=args.container,
        host_watch=args.host_watch,
        on_alert=args.on_alert,
        alerts_file=args.alerts_file,
        output=args.output,
        untokened=args.untokened,
        watch_anyway=args.watch_anyway,
        kill_on=args.kill_on,
        kill_grace=args.kill_grace,
        kill_retry=args.kill_retry,
    )
    try:
        settings.validate()
        Controller(config)  # Checks every setting and the secret file before anything runs.
        secret = read_secret(config.admin_secret_file)
        admin = WitnessAdmin(config.admin_url, secret, allow_remote=config.allow_remote_admin)
        watch = Watch(config, settings, admin, secret=secret)
    except (ValueError, SetupError, OSError) as error:
        print(f"S.H.I.E.L.D watch: bad setting: {error}", file=sys.stderr)
        return EXIT_SETUP_ERROR
    previous = install_signal_handlers(watch)
    try:
        return watch.run()
    finally:
        restore_signal_handlers(previous)


if __name__ == "__main__":
    raise SystemExit(main())
