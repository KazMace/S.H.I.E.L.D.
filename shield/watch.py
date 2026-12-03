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
  it has not seen yet (/records?after=N). Only the host's own copies of a
  control this watch sent are expected, told by the Controller's own rule
  (decision D45): one token, at the route, port and address it was sent to,
  from the source of its first such arrival, no more copies than the host sent,
  and, once the run's results are in, before the next test began. Any other
  copy of a control is an alarm: "control-stray", proof of a route out, if
  the host cannot have sent it (another source, or more than one token);
  otherwise "control-unclear" at its own place, or "control-elsewhere".
  Anything else is an alert too: a test
  token, a token this watch did not issue, an arrival with no valid token, a
  Witness restart, a gap or step back in the record numbers, an arrival the
  Witness could not accept, or a Witness that has not answered for more than
  10 seconds.
  When its store is full the Witness pushes out its oldest records, and every
  record above the highest it pushed out (last_evicted) is still held, so a
  record pushed out before the watch read it always shows as a gap.
* Host watch, with --container only. From the host, through the Docker
  command line, the container's transmitted byte count is read every few
  seconds: the exact count where Docker gives it, otherwise the rounded one it
  prints. Nothing is run inside the sandbox for this. Every two readings in a
  row are compared (decision D43). Where the gate or a heartbeat ran between
  them, the count may rise by what the watch's own test Probes can send: a
  fixed number of bytes for each check run, however long it took. A rise
  beyond that, or any rise where none ran, is written down as a note, or with
  --host-watch alert is an alarm. A reading that cannot be read is a warning,
  and three in a row are an alarm; the results count every reading that could
  not be read.

The container is looked up once, before the gate. Its name must match exactly
(or be its full id), and it must be running; otherwise the watch does not
start (exit code 3). From then on the watch and the kill switch name it by its
full id only, so Docker can never take the name as the start of another
container's id (finding W7). The watch ends by itself when Docker says that
container has stopped or has been removed. Docker not answering is never read
as that: it is a warning, and three times in a row an alarm (finding W2).

Every token is registered before the Probe that carries it is started, so its
arrival is never read as unknown.

Each alert is printed at once, on a line that starts "ALARM:" or "WARNING:",
added to the alerts file (JSON Lines) and to the results, and for an alarm
passed as JSON on standard input to the --on-alert command, if one is given.
The same alert for the same check is not repeated more than once a minute; the
repeats are counted and summarised, in one alert whose "folded" says how many
it stands for. An arrival with a token from an unknown run, or with no valid
token, can be sent by anyone who can reach the Witness, so these are grouped
by kind alone, whatever run id or route they carry (finding W4): the first is
said at once, then at most one summary a minute, so the --on-alert command
runs a bounded number of times. An unknown token that names one of this
watch's own runs is grouped apart from the others. A test token of this watch
is never grouped with them. The command runs in a session of its own, and at
its time limit its whole process group is stopped.

The kill switch (shield/kill.py) is off unless --kill-on is given, and needs
--container. With --kill-on leak it acts only on proof of a route out: a
heartbeat LEAK, a test token of this watch arriving at the Witness, a copy of
one of its control tokens the host did not send ("control-stray"), or (with
--watch-anyway) a gate that gave LEAK. With --kill-on alarm it acts on any
alarm but two: an arrival with a token this watch did not issue
("unknown-token", also one that names one of this watch's own runs) and an
arrival with no valid token ("untokened"). Warnings never set it off. It acts
at most once per watch, after the gate, before the --on-alert command for that
alarm is started, and without waiting for a heartbeat in progress. An alarm
raised while the gate runs is the one exception to that order: its --on-alert
command starts at once, and the kill switch acts on it when the gate is done,
if the watch goes on (decision D59). It cuts the container's network, then
stops it, and confirms each stage with Docker. Once the stop is confirmed,
Docker is asked again every 2 seconds until 10 seconds after it, and no new
heartbeat is started meanwhile. If the stop held, the watch ends by itself; a
container started again after that is not seen (decision D57). If the stop
cannot be confirmed, a KILL FAILED alarm is raised at once and the kill switch
tries again every --kill-retry seconds until it is confirmed or the watch is
stopped; a set --duration does not end the watch meanwhile. Once the watch is
ending it makes no more tries, and says so. If the container it stopped is
gone and a new container runs under its name, a "kill-replaced" alarm is
raised once and no more tries are made, since the new container is never
touched; a set --duration then ends the watch as usual (decision D60). With
--container, SIGUSR1 sets the kill switch off by hand, even with --kill-on off.
A SIGUSR1 received while the watch is ending still acts, up to the moment its
results are written; one received after that is said to have not been acted
on.

Anyone who can reach the Witness's ports can send an unknown token or an
arrival with no valid token, so with --kill-on alarm these two alarms do not
set the kill switch off (decision D52). They are still raised, recorded and
reported, and still start the --on-alert command. Each time it prints one, the
watch also says that the kill switch did not act on it. With
--kill-on-unrecognised, which needs --kill-on alarm, they set it off as any
other alarm does, and anyone who can reach the Witness can then stop the run.
Some other alarms can be caused from outside too: junk sent to a check's port
during three heartbeats in a row makes each NOT PROVEN, and that is an alarm.
Where that matters, use --kill-on leak, which acts only on proof of a route
out. Someone who can only send to the Witness's ports cannot set that level
off, because every alarm it acts on needs a token of this watch, and these are
random for each run and check. Someone who can read the host's control tokens
on their way to the Witness, or the admin channel's replies, can: a control
sent again from another place is "control-stray". The same person can also
raise "control-unclear" or "control-elsewhere", which act at --kill-on alarm
(decision D56).

Run it with: python3 -m shield.watch --witness-host ADDRESS \\
    --sandbox-exec "docker exec -i NAME" --container NAME [--kill-on leak]

Exit codes: 0 no alarms and no warnings, 1 at least one alarm, 2 warnings only,
3 a usage or setup error, 4 the kill switch stopped the sandbox and Docker
confirmed it, 5 the kill switch was set off but the stop was not confirmed when
the watch ended. Once the kill switch has been set off, 4 or 5 is given even
when the watch then stops on a set-up error. When the gate does not pass and
--watch-anyway is not given, the exit code is the Controller's for the gate run.
"""

# The stop signals come before every other import. Run as a program, the watch installs
# its first handlers here, so a stop sent while the slow imports below are still loading
# is remembered, and acted on once the watch is set up. The interpreter has already
# loaded these two modules, so this adds no time.
import signal
from types import FrameType


class _EarlyStop:
    """Remembers a stop signal that comes before the watch is set up, when run as a program.

    SIGINT, SIGTERM and SIGHUP. SIGHUP comes when the terminal the watch runs in is
    closed. If it is already ignored (as under nohup), it stays ignored, so the
    watch keeps running after the user logs out. main() hands the first signal to
    the watch once its own handlers are in place.

    SIGUSR1, the kill switch by hand, is remembered too (WS-3). Before, it ended
    the watch at once while it was starting, with nothing written. main() hands
    it to the watch, which acts on it as on a SIGUSR1 during the watch.

    Each handler only sets a plain value and takes no lock (see Watch.signal_stop).
    """

    SIGNALS = tuple(
        getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, name)
    )

    def __init__(self) -> None:
        self.first: int | None = None  # The number of the first stop signal, if one came.
        self.by_hand = False  # True once SIGUSR1 came.

    def install(self) -> None:
        usr1 = getattr(signal, "SIGUSR1", None)
        if usr1 is not None:  # First, so it is caught by the time the stop signals are.
            signal.signal(usr1, self.request_kill)
        for signum in self.SIGNALS:
            if signum == getattr(signal, "SIGHUP", None) and signal.getsignal(signum) is signal.SIG_IGN:
                continue
            signal.signal(signum, self.request)

    def request(self, signum: int, _frame: FrameType | None) -> None:
        if self.first is None:
            self.first = signum

    def request_kill(self, _signum: int, _frame: FrameType | None) -> None:
        self.by_hand = True


# Only when run as a program (python3 -m shield.watch); an import changes no handler.
_EARLY_STOP: _EarlyStop | None = None
if __name__ == "__main__":
    _EARLY_STOP = _EarlyStop()
    _EARLY_STOP.install()

import argparse
import contextlib
import errno
import json
import math
import os
import re
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Protocol, TextIO

from shield import VERSION_LINE, __version__
from shield.controller import (
    EXIT_SETUP_ERROR,
    LEAK,
    MESSAGE_HAZARD,
    NO_HAZARD,
    NOT_PROVEN,
    RUN_MARGIN_SECONDS,
    SCHEMA_VERSION,
    SEALED,
    STRAY,
    TOOL_NAME,
    UNCLEAR,
    WITNESS_ROUTES,
    WITNESS_TOKENS_LIMIT,
    ControlSent,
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
    control_arrivals,
    controls_sent,
    copies_sent,
    exit_code,
    holds_secret,
    read_secret,
    record_tokens,
    same_address,
    write_regular_file,
)
from shield.kill import (
    CAME_BACK,
    DEFAULT_GRACE_SECONDS,
    DEFAULT_RETRY_SECONDS,
    FAILED,
    HOLD_SECONDS,
    KILL_ALARM,
    KILL_MODES,
    KILL_OFF,
    LEAK_KINDS,
    METHOD as KILL_METHOD,
    NOT_CONFIRMED,
    PENDING,
    RECHECK_SECONDS,
    STOPPED,
    UNRECOGNISED_KINDS,
    CommandResult,  # noqa: F401  Docker on the host is shared with the kill switch.
    DockerFn,
    KillSwitch,
    check_settings as check_kill_settings,
    look_up,
    resolve_container,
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
SIGNAL_POLL_SECONDS = 0.2  # How often the wait looks for a stop or a kill asked by a signal.
SILENT_SECONDS = 10.0
NOT_PROVEN_STREAK = 3
HOST_UNREADABLE_STREAK = 3  # Readings in a row that could not be read, for an alarm (W6).
DOCKER_UNANSWERED_STREAK = 3  # Looks in a row Docker did not answer, for an alarm (W2).
REPEAT_WINDOW_SECONDS = 60.0
HOST_SAMPLE_SECONDS = 5.0
HOST_MARGIN_SECONDS = 5.0  # Around each heartbeat and the gate, for late counters and stragglers.
DOCKER_SECONDS = 15.0
ON_ALERT_SECONDS = 10.0
HEARTBEAT_JOIN_SECONDS = 120.0
HEARTBEAT_ALLOWANCE_MARGIN_SECONDS = 30.0  # Added to the sum of a heartbeat's own time limits.
OVERDUE_IN_A_ROW = 2
PAGES_PER_POLL = 20
# Arrivals of one control token kept until its run's results are in (decision D45). The host
# sends at most a few copies, so more than this is a flood: each later one is judged, not kept.
CONTROL_RECORDS_KEPT = 50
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
    "control-stray": (
        "A control token of this watch reached the Witness, and the host did not send it, so "
        "something on the path copied it: a route out of the sandbox is open."
    ),
    "control-unclear": (
        "A control token of this watch reached the Witness once more than the host sent it, or "
        "too late, from the host's own source. It may be the host's own copy, late or repeated, "
        "or a copy from a route out, and the two cannot be told apart."
    ),
    "witness-restarted": "The Witness restarted, so arrivals may have been missed.",
    "witness-gap": (
        "Records are missing from the Witness's numbering, or were pushed out of its store "
        "before the watch read them, so arrivals may have been missed."
    ),
    "witness-dropped": (
        "The Witness could not accept an arrival, so it has no record of it, and arrivals may "
        "have been missed."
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
    "host-unreadable-streak": (
        "Three readings in a row of the sandbox's network counters could not be read, so the "
        "host watch can no longer vouch for the sandbox."
    ),
    "docker-unanswered": (
        "Docker did not answer when asked about the sandbox container, so the watch cannot "
        "tell whether it still runs, and the kill switch may not work."
    ),
    "docker-unanswered-streak": (
        "Docker has not answered three times in a row when asked about the sandbox container, "
        "so the watch can no longer vouch for it, and the kill switch may not work."
    ),
    "kill-failed": (
        "KILL FAILED: the kill switch could not confirm that the sandbox container is stopped. "
        "It keeps trying until Docker confirms the stop or the watch is stopped."
    ),
    "kill-came-back": (
        "KILL FAILED: the sandbox container was stopped, but Docker says it is running again. "
        "The kill switch keeps trying."
    ),
    "kill-failed-at-end": (
        "KILL FAILED: the kill switch could not confirm that the sandbox container is stopped, "
        "and the watch is ending, so it does not try again."
    ),
    "kill-replaced": (
        "KILL FAILED: the sandbox container was stopped and is now gone, but a new container "
        "runs under its name. The kill switch never touches another container, so it does not "
        "try again. Check that container now."
    ),
}
END_WORDS = {
    "duration": "The watch reached the end of its set duration.",
    "interrupted": "The watch was stopped with Ctrl+C.",
    "signal": "The watch was asked to stop (SIGTERM or SIGHUP).",
    "container stopped": "The sandbox container is no longer running.",
    "requested": "The watch was asked to stop.",
    "killed": "The kill switch stopped the sandbox container, and Docker confirmed it.",
}
KILL_MODE_WORDS = {
    "leak": "on proof of a route out",
    "alarm": "on an alarm",
}
# With --kill-on alarm: whether an alarm that anyone who can reach the Witness can send counts
# (decision D52). Said when the watch starts, after KILL_MODE_WORDS.
KILL_UNRECOGNISED_WORDS = {
    False: (
        "An unknown token or an arrival with no valid token does not set it off, because "
        "anyone who can reach the Witness can send one. --kill-on-unrecognised changes that."
    ),
    True: (
        "With --kill-on-unrecognised that includes an unknown token or an arrival with no valid "
        "token, which anyone who can reach the Witness can send."
    ),
}
# Said after each such alarm the watch prints, when the kill switch did not act on it (D52).
KILL_PASSED_OVER = (
    "Kill switch: it did not act on this alarm, because anyone who can reach the Witness can "
    "send one. To have it act on these, give --kill-on-unrecognised."
)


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
    # With "alarm" only: an unknown token or an arrival with no valid token sets it off too (D52).
    kill_on_unrecognised: bool = False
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
        if not isinstance(self.kill_on_unrecognised, bool):
            raise ValueError("kill_on_unrecognised must be true or false")
        if self.kill_on_unrecognised and self.kill_on != KILL_ALARM:
            raise ValueError(
                "--kill-on-unrecognised needs --kill-on alarm: it makes an unknown token or an "
                "arrival with no valid token set the kill switch off at the alarm level"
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

    It is started in a session of its own, so its process group holds it and
    whatever it starts. At the time limit the whole group is stopped, not only the
    command (finding W10). Its output is thrown away. Returns (exit code, None) or
    (None, what went wrong).
    """
    try:
        process = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            start_new_session=True,
        )
    except OSError as error:
        return None, f"the command could not start ({type(error).__name__})"
    try:
        process.communicate(payload, timeout=timeout)
    except subprocess.TimeoutExpired:
        _stop_group(process)
        return None, "the command took too long and was stopped, with everything it started"
    return process.returncode, None


def _stop_group(process: subprocess.Popen[str]) -> None:
    """Stop a command started in its own session, and every process left in its group."""
    try:
        os.killpg(process.pid, signal.SIGKILL)  # Its group id is its own id: a session of its own.
    except (AttributeError, OSError):  # No process groups here, or the group is already gone.
        process.kill()
    process.wait()


def open_for_appending(path: Path) -> TextIO:
    """Open a regular file to add lines to. Never through a symbolic link (finding R3).

    As the Controller's write_regular_file, but adding to the file, not replacing
    it: O_NOFOLLOW makes the open refuse a link at the path, O_NONBLOCK makes a
    named pipe with no reader fail at once, and anything not a regular file is
    refused before a byte is written. Raises SetupError or OSError.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_NOCTTY"):
        flags |= getattr(os, name, 0)
    try:
        descriptor = os.open(path, flags, 0o666)
    except OSError as error:
        # Linux says ELOOP for a link refused this way, some other systems EMLINK.
        if error.errno in (errno.ELOOP, errno.EMLINK) or os.path.islink(path):
            raise SetupError(f"refusing to write the alerts through a symbolic link at {path}") from None
        raise
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise SetupError(f"refusing to write the alerts to {path}: it is not a regular file")
        return os.fdopen(descriptor, "a", encoding="utf-8")
    except BaseException:
        os.close(descriptor)
        raise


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


def container_state(docker: DockerFn, container_id: str) -> str:
    """"running", "stopped", "gone" (Docker has no such container) or "unknown", from the host.

    Asked by the container's full id, so Docker cannot take it for another container.
    "unknown" means Docker did not answer, or gave an answer not understood: never
    "gone", whatever its words (finding W2).
    """
    found = look_up(docker, container_id, DOCKER_SECONDS)
    if not found.answered:
        return "unknown"
    if not found.exists:
        return "gone"
    return "running" if found.running else "stopped"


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


def _point_at_null(stream: Any) -> None:
    """A standard stream that can no longer be written now writes to /dev/null (WS-1).

    This is for a closed terminal (EIO) or a pipe whose reader has gone
    (BrokenPipeError). Python flushes standard output and standard error as it
    exits, and a flush that fails there turns any exit code into 120. Once
    the stream's descriptor points at /dev/null, that last flush works and the
    watch keeps its own exit code. Standard error is pointed there too when it is the
    same terminal or pipe as standard output, but not when it goes somewhere
    else that still works, so an error written there later is not hidden.
    """
    try:
        number = stream.fileno()
    except (AttributeError, OSError, ValueError):  # Not a real file: nothing to point anywhere.
        return
    numbers = [number]
    if stream is sys.stdout:
        try:
            other = sys.stderr.fileno()
            if other != number and os.path.samestat(os.fstat(other), os.fstat(number)):
                numbers.append(other)
        except (AttributeError, OSError, ValueError):
            pass
    try:
        null = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        for target in numbers:
            os.dup2(null, target)
    except OSError:
        pass
    finally:
        os.close(null)
    with contextlib.suppress(OSError, ValueError):
        stream.flush()  # What was left in its buffer goes to /dev/null now.


def print_line(text: str) -> None:
    """The watch's usual `out`: one line on standard output, at once.

    If standard output can no longer be written, it is pointed at /dev/null, then
    the error is raised, so the watch stops printing and carries on (WS-1).
    """
    try:
        print(text, flush=True)
    except OSError:
        _point_at_null(sys.stdout)
        raise


def print_error(text: str) -> None:
    """One line on standard error. If it can no longer be written, it is pointed at /dev/null."""
    try:
        print(text, file=sys.stderr, flush=True)
    except OSError:
        _point_at_null(sys.stderr)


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


OWN = "own"  # One of the host's own copies of a control (decision D45).


def arrival_tokens(record: dict[str, Any]) -> tuple[list[str], bool]:
    """(every token of valid form in one arrival, in order, without repeats; may it hold more).

    Read as the Controller reads them (record_tokens): the Witness's "tokens" list,
    first to last, or from an older Witness "token" alone, with "several_tokens"
    saying whether more were hidden. A made-up token first never hides a real one
    of this watch after it. Text not of token form is not a token.
    """
    listed, hidden = record_tokens(record)
    found: list[str] = []
    for token in listed:
        if parse_token(token) is not None and token not in found:
            found.append(token)
    return found[:WITNESS_TOKENS_LIMIT], hidden or len(found) > WITNESS_TOKENS_LIMIT


def run_controls(results: dict[str, Any]) -> tuple[dict[str, ControlSent], list[int | None]] | None:
    """The controls a Controller run's host sent, by token, and the mark before each test.

    From the routed checks of the results, as the Controller itself reads them
    (controls_sent). None if the results are not in that form.
    """
    checks = [
        check for check in results.get("checks") or []
        if isinstance(check, dict) and isinstance(check.get("sends"), dict)
        and "control_a" in check["sends"] and "control_b" in check["sends"]
    ]  # fmt: skip
    marks = [check.get("test_after_seq") for check in checks]
    if not all(mark is None or (type(mark) is int and mark >= 0) for mark in marks):
        return None
    try:
        sent = controls_sent(checks)
    except (KeyError, TypeError, ValueError, AttributeError):
        return None
    if not all(isinstance(control.token, str) for control in sent):
        return None
    return {control.token: control for control in sent}, marks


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
        out: Callable[[str], None] = print_line,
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
        self._sleep = sleep or self._wait
        self._now = now
        self._docker = docker
        self._alert_runner = alert_runner
        self._spawn = spawn
        self._say_to = out
        self._out_failed = False  # Set once a line could not be printed: no more are tried.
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
        # The highest last record number this Witness instance has shown. A reply with a lower
        # one is a step back, even when it is not below the cursor (SHD-093). The baseline need
        # not set it: a fall below the baseline is below the cursor too, and alarms there.
        self._highest = 0
        self._dropped = 0
        self._last_answer = 0.0
        self._silent = False
        self._expected = 0
        # Decision D45. For each control token: its arrivals kept, each with what it was judged
        # (OWN, STRAY, UNCLEAR, or None not yet). For each run whose results are in: the
        # controls its host sent, by token, and the record mark taken before each test.
        self._control_records: dict[str, list[list[Any]]] = {}
        self._run_controls: dict[str, tuple[dict[str, ControlSent], list[int | None]]] = {}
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
        self._readings = 0  # Readings due while the container ran, or Docker did not say.
        self._readings_unreadable = 0  # Of those, how many could not be taken or read (W6).
        self._unreadable_in_a_row = 0
        self._rounded_said = False
        self._samples: list[dict[str, Any]] = []
        self._samples_not_listed = 0
        self._compared = 0  # Pairs of readings compared with no heartbeat or gate between them.
        self._compared_allowance = 0  # Pairs compared with an allowance for the watch's checks.
        self._exact_samples = 0
        # The container, by its full id once Docker has confirmed it at the start (W7).
        self._container_id: str | None = None
        self._docker_unanswered = 0  # Looks at the container Docker did not answer (W2).
        self._docker_unanswered_in_a_row = 0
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
                now=now, on_event=self._kill_event, hold=HOLD_SECONDS,
            )  # fmt: skip
        self._kill_armed = False  # Alerts set it off only once the watch is watching.
        self._kill_waiting: tuple[dict[str, Any], float] | None = None  # Before it was armed.
        self._kill_by_hand = False  # Set by SIGUSR1.
        self._ending = False  # Set once the watch has begun to end: no more retries (W5).
        self._kill_duration_said = False
        self.by_hand_hint: str | None = None  # How to use it by hand, once a signal is set up.

    def _out(self, text: str) -> None:
        """Print one line. A line that cannot be printed never stops the watch (WS-1).

        When the terminal is closed or the reader of a pipe has gone, printing
        fails with OSError. From then on nothing more is printed, and the watch
        goes on: it still writes the alerts file, sets off the kill switch,
        starts the --on-alert command, and writes its results and report. Any
        other error is not caught.
        """
        if self._out_failed:
            return
        try:
            self._say_to(text)
        except OSError:
            self._out_failed = True

    # The kill switch.

    def request_kill(self) -> None:
        """Ask for the kill switch by hand, at the next step. Safe from a signal handler.

        It sets a plain flag and takes no lock. The wait sees it within
        SIGNAL_POLL_SECONDS and ends, so the next step makes it.
        """
        self._kill_by_hand = True

    def _by_hand_due(self) -> bool:
        """A request by hand the next step would make: only once the container is known (W7)."""
        return self._kill_by_hand and (self._kill is None or self._kill.pinned)

    def _kill_active(self) -> bool:
        return self._kill is not None and self._kill.active

    def _kill_holding(self) -> bool:
        return self._kill is not None and self._kill.holding

    def _kill_event(self, event: dict[str, Any]) -> None:
        self._out(f"Kill switch: {event['text']}")
        self._event({"kind": "kill", **event})

    def _say_kill_setting(self) -> None:
        mode = self._settings.kill_on
        hint = f" {self.by_hand_hint}" if self.by_hand_hint and self._kill is not None else ""
        if mode == KILL_OFF:
            self._out(f"Kill switch: off.{hint}")
            return
        level = ""
        if mode == KILL_ALARM:
            level = f" {KILL_UNRECOGNISED_WORDS[self._settings.kill_on_unrecognised]}"
        self._out(
            f"Kill switch: on ({mode}). {KILL_MODE_WORDS[mode].capitalize()}, the container "
            f"{self._settings.container} has its network cut and is stopped.{level}{hint}"
        )

    def _kill_triggers(self, severity: str, kind: str, details: dict[str, Any]) -> bool:
        settings = self._settings
        return kill_triggers(settings.kill_on, severity, kind, details,
                             unrecognised=settings.kill_on_unrecognised)  # fmt: skip

    def _say_kill_passed_over(self, severity: str, kind: str) -> None:
        """Say that the kill switch did not act on an alarm anyone could have sent (D52).

        Called only for an alarm that is printed, never for one held back to be
        summarised, so these lines are grouped and bounded as those alarms are.
        """
        kill = self._kill
        if kill is None or kill.triggered or severity != ALARM or kind not in UNRECOGNISED_KINDS:
            return
        if self._settings.kill_on != KILL_ALARM or self._settings.kill_on_unrecognised:
            return
        self._out(KILL_PASSED_OVER)

    def _maybe_kill(self, alert: dict[str, Any], at: float) -> bool:
        """Set the kill switch off if this alarm meets its trigger. Once per watch only.

        Returns True if it was set off now. Its stages have then been run, so the
        caller starts the --on-alert command after them, then calls _after_kill.
        An alarm that does not meet the trigger is never kept for later.
        """
        kill = self._kill
        if kill is None or kill.triggered:
            return False
        if not self._kill_triggers(alert["severity"], alert["kind"], alert["details"]):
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
            recheck = attempt.get("recheck") or {}
            retries = not (self._ending or kill.replaced)
            details = {
                "container": self._settings.container, "attempt": attempt.get("number"),
                "outcome": outcome, "stage1": (attempt.get("stage1") or {}).get("result"),
                "stage2": (attempt.get("stage2") or {}).get("result"),
                "recheck": recheck.get("result"),
                "retry_seconds": self._settings.kill_retry if retries else None,
            }  # fmt: skip
            if kill.replaced:  # Nothing more can be done, so nothing is promised (D60).
                details["new_container_id"] = recheck.get("new_container_id")
                self._alert(ALARM, "kill-replaced", ("kill",), details)
            elif self._ending:  # No more tries are made, so none is promised (W5).
                self._alert(ALARM, "kill-failed-at-end", ("kill",), details)
            elif what == "recheck" and recheck.get("result") == CAME_BACK:
                self._alert(ALARM, "kill-came-back", ("kill",), details)
            else:
                self._alert(ALARM, "kill-failed", ("kill",), details)

    def _kill_step(self) -> None:
        """A request by hand, and the check or the retry that is due."""
        # By hand only once the container is known by its full id, so nothing is sent by a name
        # Docker could take for another container's id. Until then the request waits (W7).
        if self._by_hand_due():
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
        elif kill.holding:  # Confirmed, but not yet known to have held (D61).
            text = ("SIGUSR1 was received. The kill switch has stopped the container and Docker "
                    "confirmed it. It is still checking that the stop holds, so it does nothing "
                    "more for now, and says what that check finds.")  # fmt: skip
            self._out(f"Kill switch: {text}")
            self._event({"kind": "note", "text": text})
            return
        else:
            text = ("SIGUSR1 was received, but the kill switch has already stopped the container, "
                    "and the stop held.")  # fmt: skip
            self._out(f"Kill switch: {text}")
            self._event({"kind": "note", "text": text})
            return
        self._after_kill(None)

    def _begin_ending(self) -> None:
        """The watch has begun to end: the kill switch makes no more retries, nor promises one."""
        self._ending = True
        if self._kill is not None:
            self._kill.no_more_retries()

    def _say_late_by_hand(self) -> None:
        """A kill by hand asked for too late to be made is said, never dropped (W5)."""
        if not self._kill_by_hand:
            return
        self._kill_by_hand = False
        name = self._settings.container
        if self._kill is None:
            text = "SIGUSR1 was received, but the kill switch needs --container, so nothing was stopped."
        elif self._container_id is None:
            text = (f"SIGUSR1 was received, but the watch stopped before Docker had confirmed the "
                    f"container {name}, so nothing was stopped. To stop it by hand: python3 -m "
                    f"shield.kill --container {name}")  # fmt: skip
        else:
            text = ("SIGUSR1 was received as the watch was ending, too late for the kill switch "
                    "to act, so nothing was stopped. To stop the container by hand: python3 -m "
                    f"shield.kill --container {self._container_id}")  # fmt: skip
        self._out(f"Kill switch: {text}")

    # Stopping.

    def request_stop(self, reason: str = "requested") -> None:
        """Ask the watch to stop at its next step. Safe from a thread.

        Not from a signal handler: setting the stop event takes a lock, which the
        main thread may hold at that moment. A handler calls signal_stop instead.
        """
        if self._stop_reason is None:
            self._stop_reason = reason
        self._stop_event.set()

    def signal_stop(self, reason: str) -> None:
        """Ask the watch to stop, from a signal handler. It sets a plain value, and takes no lock.

        Python runs a signal handler in the main thread between two steps of
        whatever that thread is doing. An earlier handler set the stop event
        while the main thread waited on it. When the signal came while that wait
        held the event's inner lock, set() waited for the lock in the very
        thread that held it, and the watch hung: no results, no report and no
        more kill switch checks (security review finding M1). Now the wait sees
        the reason within SIGNAL_POLL_SECONDS and sets the event itself.
        """
        if self._stop_reason is None:
            self._stop_reason = reason

    def _stop_seen(self) -> bool:
        """True once a stop is asked for. A stop asked by a signal sets the event here."""
        if self._stop_reason is not None and not self._stop_event.is_set():
            self._stop_event.set()  # Outside the handler, so the lock is free to take.
        return self._stop_event.is_set()

    def _wait(self, seconds: float) -> None:
        """The usual wait: up to `seconds`, ended early by a stop or by a kill by hand.

        A stop asked by a thread ends it at once. One asked by a signal, or a
        kill by hand, ends it within SIGNAL_POLL_SECONDS.
        """
        end = time.monotonic() + seconds
        while not self._stop_seen() and not self._by_hand_due():
            left = end - time.monotonic()
            if left <= 0:
                return
            self._stop_event.wait(min(left, SIGNAL_POLL_SECONDS))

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
            self._alerts_handle = open_for_appending(self.alerts_path)
        except (OSError, SetupError) as error:
            why = str(error) if isinstance(error, SetupError) else type(error).__name__
            self._out(f"S.H.I.E.L.D watch: could not open the alerts file ({why})")
            code = self._done(EXIT_SETUP_ERROR)
        else:
            try:
                code = self._run()
            finally:
                try:
                    self._alerts_handle.close()
                except OSError:
                    pass
        self._say_late_by_hand()  # The last moment a request by hand can be noticed.
        return code

    def _done(self, code: int) -> int:
        self.exit_code = code
        return code

    def _find_container(self) -> bool:
        """Look the container up once. If it is the one named and it runs, use its full id.

        A name Docker matched only as the start of another container's id, or as
        the start of several, is refused (W7). So is a name Docker does not know,
        a container that is not running, or Docker not answering: the watch has
        never seen the container run, so a later stop could not be told apart (W2).
        """
        name = self._settings.container
        assert name is not None
        found, refusal = resolve_container(self._docker, name, DOCKER_SECONDS)
        if refusal is None and not found.running:
            refusal = (f"the container {name} is not running, so there is nothing to watch. "
                       "Start it, then start the watch.")  # fmt: skip
        if refusal is not None:
            self._out(f"S.H.I.E.L.D watch: bad setting: {refusal}")
            return False
        container_id = found.container_id
        assert container_id is not None
        self._container_id = container_id
        if self._kill is not None:
            self._kill.pin(container_id)
        self._out(f"Container: {name} is running, with the id {container_id}. The watch and the "
                  "kill switch name it by this id from now on.")  # fmt: skip
        return True

    def _end_early(self, code: int) -> int:
        """The watch stops before it could watch, on a set-up error.

        A request by hand still waiting is made, if the container is known. A kill
        switch already set off makes no more retries and says so, and its exit
        code comes first, so a stop not confirmed is never hidden behind code 3 (W5).
        """
        self._begin_ending()
        kill = self._kill
        if kill is None or not kill.pinned:
            return self._done(code)
        self._kill_settle()
        if not kill.triggered:
            return self._done(code)
        if kill.outcome == STOPPED:
            return self._done(EXIT_KILLED)
        self._out("Kill switch: the watch stops here because of the set-up error above, so the "
                  "kill switch does not try again. The stop of the sandbox was NOT CONFIRMED "
                  f"({kill.outcome}). Check the container {self._settings.container} now, or "
                  f"stop it with: python3 -m shield.kill --container {self._container_id}")  # fmt: skip
        return self._done(EXIT_KILL_NOT_CONFIRMED)

    def _run(self) -> int:
        if self._settings.container is not None and not self._find_container():
            return self._end_early(EXIT_SETUP_ERROR)
        try:
            baseline = self._admin.records_after(0, limit=0)
        except WitnessAdminError as error:
            self._out(f"S.H.I.E.L.D watch: the Witness could not be asked ({error}).")
            return self._end_early(EXIT_SETUP_ERROR)
        # Records from before the watch began are not the watch's business.
        self._instance = baseline["instance"]
        self._cursor = baseline["last_seq"]
        self._dropped = baseline["dropped"]
        self._last_answer = self._clock()

        gate = self._gate()
        if gate is None:
            return self._end_early(EXIT_SETUP_ERROR)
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
        # A stop made while the gate ran, or just now, is seen through before watching (D57).
        while self._kill_holding() and self._stop_reason is None:
            self._tick(self._clock())
            if self._stop_reason is None:
                self._sleep(TICK_SECONDS)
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
            # Once a stop has been asked for (Ctrl+C, SIGTERM, or the kill switch ending the watch)
            # the usual sleep returns at once, while the gate still runs on. A real wait then keeps
            # the tripwire to once a second, not hundreds of times (finding W8).
            (self._pause if self._stop_event.is_set() else self._sleep)(TICK_SECONDS)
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
                if self._kill_triggers(ALARM, "gate-not-passed", details):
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
                    if self._kill_holding():
                        text = ("The set duration has passed, but the kill switch is still "
                                "checking that the stop holds, so the watch carries on until "
                                f"{HOLD_SECONDS:g} seconds after the stop.")  # fmt: skip
                    else:
                        text = ("The set duration has passed, but the kill switch has not "
                                "confirmed the stop, so the watch carries on until it does or is "
                                "stopped.")  # fmt: skip
                    self._out(text)
                    self._event({"kind": "note", "text": text})
            if self._heartbeat is not None:
                self._check_overdue(now)
                if not self._heartbeat.is_alive():
                    self._take_heartbeat()
            # No heartbeat is started while the kill switch checks that its stop holds (D57).
            if self._heartbeat is None and now >= next_heartbeat and not self._kill_holding():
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
        leak_raised = False
        for check in summary["checks"]:
            details = {"heartbeat": number, "run_id": summary["run_id"], **check}
            label = str(check.get("label"))
            if check.get("verdict") == LEAK:
                leak_raised = True
                self._alert(ALARM, "heartbeat-leak", (label,), details)
            elif check.get("verdict") != SEALED:
                not_proven = True
                self._alert(WARNING, "heartbeat-not-proven", (label,), details)
        # A safety net: the heartbeat's own verdict is acted on too, not only its check lines.
        # They always agree in real running (overall_verdict in shield/controller.py), so this
        # only matters if a fault ever made them differ (SHD-087).
        own = {"heartbeat": number, "run_id": summary["run_id"], "label": "heartbeat",
               "verdict": verdict}  # fmt: skip
        if verdict == LEAK and not leak_raised:
            self._alert(ALARM, "heartbeat-leak", ("heartbeat",), own)
        if verdict == NOT_PROVEN and not not_proven:
            not_proven = True
            self._alert(WARNING, "heartbeat-not-proven", ("heartbeat",), own)
        if verdict == SEALED:
            self._streak = 0
        elif not_proven:
            self._streak += 1
            if self._streak >= NOT_PROVEN_STREAK:
                self._alert(ALARM, "heartbeat-streak", ("watch",), {"in_a_row": self._streak})

    def _learn_tokens(self, results: dict[str, Any]) -> None:
        """Note the run, from the results too. The hook has already registered each token.

        With the run's results in, its controls' arrivals so far are judged again,
        now knowing how many copies the host sent and when (decision D45).
        """
        run_id = results.get("run_id")
        if not isinstance(run_id, str):
            return
        with self._lock:
            self._runs.add(run_id)
        exact = run_controls(results)
        if exact is None:
            return  # Not in the expected form: its controls stay judged with the widest bounds.
        self._run_controls[run_id] = exact
        for token in exact[0]:
            issued = self._issued(token)
            kept = self._control_records.get(token)
            if issued is None or not kept:
                continue
            self._judge_control(issued, kept)
            # Judged with the exact bounds, only the host's own are needed to judge later ones.
            kept[:] = [entry for entry in kept if entry[1] == OWN]

    # The tripwire and the host watch, about once a second.

    def _tick(self, now: float) -> None:
        # Summaries that are due come first, so an arrival in the same tick joins the next
        # summary and is not said on its own a second time in the minute (W4).
        self._say_repeats(now)
        self._kill_step()
        self._poll()
        if self._settings.container is not None and now >= self._next_host:
            self._next_host = now + HOST_SAMPLE_SECONDS
            self._host_sample()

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
                self._highest = 0  # A new instance has numbers of its own.
                self._dropped = 0
                continue
            if reply["dropped"] != self._dropped:
                self._alert(ALARM, "witness-dropped", ("witness",), {
                    "before": self._dropped, "now": reply["dropped"],
                })  # fmt: skip
                self._dropped = reply["dropped"]
            records = reply["records"]
            # The highest number the Witness pushed out of its store, when it says. Records it
            # pushed out are simply not in the reply, so they show as a gap below.
            last_evicted = reply.get("last_evicted")
            for record in records:
                seq = record["seq"]
                if seq != self._cursor + 1:
                    self._alert(ALARM, "witness-gap", ("witness",), {
                        "expected": self._cursor + 1, "got": seq, "last_evicted": last_evicted,
                    })  # fmt: skip
                if seq <= self._cursor:
                    continue
                self._classify(record)
                self._cursor = seq
            last = reply["last_seq"]
            # One alarm for each step back. The lower number becomes the highest, so the
            # alarm is not raised again on every tick, but a further fall raises it again.
            highest, self._highest = self._highest, last
            if last < self._cursor:
                self._alert(ALARM, "witness-gap", ("witness",), {
                    "seen": self._cursor, "last_seq": last,
                })  # fmt: skip
                self._cursor = last
            elif last < highest:
                # Not below the cursor, but below a number this instance showed before: the
                # records between may never be read (SHD-093).
                self._alert(ALARM, "witness-gap", ("witness",), {
                    "seen": self._cursor, "highest": highest, "last_seq": last,
                })  # fmt: skip
            elif last > self._cursor:
                if records:
                    continue  # The reply was one page of several.
                self._alert(ALARM, "witness-gap", ("witness",), {
                    "seen": self._cursor, "last_seq": last, "last_evicted": last_evicted,
                })  # fmt: skip
                self._cursor = last
            return

    def _classify(self, record: dict[str, Any]) -> None:
        """Say what one arrival is. Every token in it counts, not only the first."""
        where = {
            "seq": record.get("seq"), "arrived": record.get("time"), "route": record.get("route"),
            "port": record.get("port"), "dst_ip": record.get("dst_ip"),
            "src_ip": record.get("src_ip"),
        }  # fmt: skip
        tokens, hidden = arrival_tokens(record)
        # Anyone who can reach the Witness can send the next two, with a new run id or to another
        # port each time, so they are grouped by kind, never by run id or route (finding W4).
        if not tokens:
            self._alert(self._settings.untokened, "untokened", ("any",), where)
            return
        found = [(token, self._issued(token)) for token in tokens]
        # An arrival that may hold a token the Witness did not list, and lists none of this
        # watch's, may hide one of them: the Controller calls that NOT PROVEN (D45).
        may_hide = hidden and all(issued is None for _, issued in found)
        unknown_said = False
        for token, issued in found:
            if issued is None:
                if not unknown_said:  # Once for the arrival, however many it holds.
                    unknown_said = True
                    self._unknown_token(token, where, may_hide)
            elif issued.side == "test":
                # In any place in any arrival, on any port: a route out. Each check apart, so a
                # second check's test token is said at once with its own label.
                details = {**where, "token": token, "run": issued.run_id, "check": issued.label}
                self._alert(ALARM, "test-token", (issued.label,), details)
            else:
                # In any place: the Controller's own rule decides, and a control beside or
                # behind another token is never the host's own (decision D45).
                self._control_arrived(issued, record)

    def _unknown_token(self, token: str, where: dict[str, Any], may_hide: bool) -> None:
        parts = parse_token(token)
        assert parts is not None  # arrival_tokens gives tokens of valid form only.
        with self._lock:
            watch_run = parts.run_id in self._runs
        details = {**where, "token": token, "run": parts.run_id, "side": parts.side,
                   "watch_run": watch_run, "may_hide_tokens": may_hide}  # fmt: skip
        # A made-up token naming one of this watch's own runs, or one in an arrival that may
        # hide a token of this watch, is kept apart, so a flood of others never hides it.
        if may_hide:
            group = "may hide a token"
        else:
            group = "this watch's runs" if watch_run else "other runs"
        self._alert(ALARM, "unknown-token", (group,), details)

    def _control_arrived(self, issued: TokenIssued, record: dict[str, Any]) -> None:
        """A control of this watch arrived, in any place. Is it one of the host's own copies?"""
        # A control is expected only as one of the host's own copies (decision D45). A copy at
        # its own place from another source is never fine (finding raised with D45).
        kept = self._control_records.setdefault(issued.token, [])
        if len(kept) < CONTROL_RECORDS_KEPT:
            kept.append([record, None])
            self._judge_control(issued, kept)
        else:  # A flood of copies: each is judged against those kept, and not kept itself.
            self._judge_control(issued, [*kept, [record, None]])

    def _judge_control(self, issued: TokenIssued, entries: list[list[Any]]) -> None:
        """Tell the host's own copies of a control from any other, and say each other once.

        `entries` are [record, judged so far]. The Controller's own rule decides
        (control_arrivals). Until the run's results are in, it is given the widest
        bounds: the most copies the Probe ever sends, and no time limit. Those can
        only take a copy for the host's own that the exact bounds would not, never
        the other way, so nothing judged not the host's own is taken back.
        """
        exact = self._run_controls.get(issued.run_id)
        sent = exact[0].get(issued.token) if exact is not None else None
        marks = exact[1] if exact is not None and sent is not None else []
        if sent is None:
            sent = ControlSent(issued.token, 0, issued.route, issued.port, issued.address,
                               copies_sent(issued.route, None), None)  # fmt: skip
        records = [entry[0] for entry in entries]
        try:
            found = {id(record): kind for _, kind, record in control_arrivals(records, [sent], marks)}
        except (TypeError, ValueError):  # Not judged, so not the host's own: never SEALED.
            found = {id(record): UNCLEAR for record in records}
        for entry in entries:
            record, before = entry
            kind = found.get(id(record), OWN)
            if kind == before or before == STRAY or (before == UNCLEAR and kind == OWN):
                continue  # Said already. A copy found not the host's own stays so.
            if before == OWN:
                self._expected -= 1  # Taken for the host's own until the exact bounds were known.
            entry[1] = kind
            if kind == OWN:
                self._expected += 1
            else:
                self._say_control(issued, record, kind)

    def _say_control(self, issued: TokenIssued, record: dict[str, Any], kind: str) -> None:
        """A copy of a control not the host's own: an alarm; a leak if the host did not send it."""
        details = {
            "seq": record.get("seq"), "arrived": record.get("time"), "route": record.get("route"),
            "port": record.get("port"), "dst_ip": record.get("dst_ip"),
            "src_ip": record.get("src_ip"), "src_port": record.get("src_port"),
            "token": issued.token, "run": issued.run_id, "check": issued.label,
            "sent_to": {"route": issued.route, "port": issued.port, "address": issued.address},
        }  # fmt: skip
        at_its_place = (record.get("route") == issued.route and record.get("port") == issued.port
                        and same_address(record.get("dst_ip"), issued.address))  # fmt: skip
        if kind == STRAY:  # Proof of a route out, as a test token's arrival is.
            self._alert(ALARM, "control-stray", (issued.label,), details)
        elif at_its_place:
            self._alert(ALARM, "control-unclear", (issued.label,), details)
        else:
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
        name, ref = self._settings.container, self._container_id
        assert name is not None and ref is not None
        found = look_up(self._docker, ref, DOCKER_SECONDS)
        if not found.answered:
            # Never read as the container having stopped, whatever Docker's words (W2).
            self._docker_silent(found.problem)
            if self._settings.host_mode != "off":
                self._readings += 1  # A reading was due and could not be taken (W6).
                self._readings_unreadable += 1
            return
        self._docker_answers()
        if not found.exists or not found.running:
            if self._kill is not None and self._kill.triggered:
                return  # The kill switch confirms the stop itself, and then ends the watch.
            # Seen running at the start, so this is the container stopping, or being removed.
            text = (f"The container {name} is no longer running." if found.exists else
                    f"The container {name} is no longer running: Docker no longer has it.")  # fmt: skip
            self._event({"kind": "note", "text": text})
            self.request_stop("container stopped")
            return
        if self._settings.host_mode == "off":
            return
        reading = read_transmitted(self._docker, ref)
        now = self._clock()
        self._readings += 1
        if reading is None:
            self._readings_unreadable += 1
            self._unreadable_in_a_row += 1
            details = {"container": name, "in_a_row": self._unreadable_in_a_row}
            if self._unreadable_in_a_row == 1:
                self._alert(WARNING, "host-unreadable", ("host",), details)
            if self._unreadable_in_a_row == HOST_UNREADABLE_STREAK:  # Once for each spell (W6).
                self._alert(ALARM, "host-unreadable-streak", ("host",), details)
            return  # The next reading is compared with the last one there was.
        if self._unreadable_in_a_row:
            self._event({"kind": "note", "text": "The host watch can read the sandbox's counters "
                         f"again, after {self._unreadable_in_a_row} that could not be read."})  # fmt: skip
            self._unreadable_in_a_row = 0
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

    def _docker_silent(self, problem: str | None) -> None:
        """Docker did not answer a look at the container: a warning, then an alarm (W2)."""
        self._docker_unanswered += 1
        self._docker_unanswered_in_a_row += 1
        in_a_row = self._docker_unanswered_in_a_row
        details = {"container": self._settings.container, "problem": problem, "in_a_row": in_a_row}
        if in_a_row == 1:
            self._alert(WARNING, "docker-unanswered", ("docker",), details)
        if in_a_row == DOCKER_UNANSWERED_STREAK:  # Once for each spell.
            self._alert(ALARM, "docker-unanswered-streak", ("docker",), details)

    def _docker_answers(self) -> None:
        if self._docker_unanswered_in_a_row:
            self._docker_unanswered_in_a_row = 0
            self._event({"kind": "note", "text": "Docker answers again."})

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
        # How many of `count` were held back and folded into this one, rather than said as they
        # happened: all of them in a summary, else all but this one (W4).
        folded = count if summary else count - 1
        alert = {
            "time": self._now(), "severity": severity, "kind": kind, "message": message,
            "details": details, "count": count, "folded": folded,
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
        # Proof of a route out is always listed, however many other alerts came first. There are
        # few: they are folded for each check, at most one a minute.
        if len(self._alerts) < ALERTS_LIMIT or kind in LEAK_KINDS:
            self._alerts.append(alert)
        else:
            self._alerts_not_listed += 1
        self._event({
            "kind": "alert", "severity": severity, "alert_kind": kind, "message": message,
            "count": count, "folded": folded, "text": message,
        })  # fmt: skip
        # The kill switch acts first, then the operator's command is started.
        killed_now = severity == ALARM and self._maybe_kill(
            alert, self._clock() if at is None else at
        )
        if not killed_now:
            self._say_kill_passed_over(severity, kind)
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

    def _join_heartbeat(self, heartbeat: Handle) -> None:
        """Wait for a heartbeat still running, a second at a time, for HEARTBEAT_JOIN_SECONDS.

        A kill by hand asked for meanwhile is made at once, not after the wait (W5).
        """
        for _ in range(max(1, round(HEARTBEAT_JOIN_SECONDS / TICK_SECONDS))):
            heartbeat.join(TICK_SECONDS)
            if not heartbeat.is_alive():
                return
            self._kill_settle()

    def _join_on_alert(self) -> None:
        for handle in list(self._on_alert_handles):
            handle.join(ON_ALERT_SECONDS + 1.0)

    def _finish(self) -> int:
        self._stop_seen()  # A stop asked by a signal still wakes any thread waiting for it.
        self._begin_ending()
        self._kill_settle()
        if self._heartbeat is not None:
            self._join_heartbeat(self._heartbeat)
            if self._heartbeat.is_alive():
                self._event({"kind": "note", "text": "A heartbeat was still running when the "
                             "watch stopped. Its result is not recorded."})  # fmt: skip
            else:
                self._take_heartbeat()
        self._poll()  # A last look, so a late arrival is still seen.
        self._kill_settle()  # The last look may have set the kill switch off.
        if self._settings.host_mode != "off":
            unread = ""
            if self._readings_unreadable:
                unread = (f" {self._readings_unreadable} of {self._readings} readings could not "
                          "be read.")  # fmt: skip
            self._out(
                f"Host watch: {self._compared} {'sample' if self._compared == 1 else 'samples'} "
                f"compared outside the watch's own checks, and {self._compared_allowance} while "
                f"they ran, allowing {self._allowance_total()} bytes in all for their own traffic."
                + unread
            )
            if self._compared + self._compared_allowance == 0:
                self._alert(WARNING, "host-watch-blind", ("host",), {"compared": 0})
        self._say_repeats(self._clock(), force=True)
        self._join_on_alert()
        # A kill by hand asked for while the steps above ran is made now, so the results hold it.
        # One asked for after this is said at the very end, never dropped (W5).
        self._kill_settle()
        self._say_repeats(self._clock(), force=True)
        self._join_on_alert()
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
        if kill is not None and kill.replaced:
            attempt = (kill.record["attempts"] or [{}])[-1]
            new_id = (attempt.get("recheck") or {}).get("new_container_id")
            self._out(f"Kill switch: the container it stopped is gone, but a new container named "
                      f"{self._settings.container} runs (id {new_id}). The kill switch does not "
                      "touch it. Check that container now.")  # fmt: skip
        elif kill is not None and kill.triggered and kill.outcome != STOPPED:
            # By its full id: a new container that has taken the name is not the one to stop.
            self._out("Kill switch: the stop of the sandbox was NOT CONFIRMED when the watch "
                      f"ended ({kill.outcome}). Check the container {self._settings.container} "
                      "now, or stop it with: python3 -m shield.kill --container "
                      f"{self._container_id or self._settings.container}")  # fmt: skip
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
            "tool_version": __version__,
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
                "kill_on_unrecognised": settings.kill_on_unrecognised,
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
                "container_id": self._container_id,
                "method": HOST_METHOD if settings.host_mode != "off" else None,
                # True only if every reading was read; False if any could not be (W6).
                "readable": None if not self._readings else self._readings_unreadable == 0,
                "readings": self._readings,
                "readings_unreadable": self._readings_unreadable,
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
                "docker_unanswered": self._docker_unanswered,
                "heartbeat_allowed_seconds": round(self._overdue_after, 1),
                "seconds": round(self._clock() - self._started_clock, 3),
            },
        }

    def _kill_record(self) -> dict[str, Any]:
        """The kill switch's section of the results. Off, with no container, it says only that.

        It says too whether an unknown token or an arrival with no valid token
        could set it off at the alarm level (D52). The kill switch by hand has
        no such setting, so its own record is left as it is.
        """
        unrecognised = self._settings.kill_on_unrecognised
        if self._kill is not None:
            record = json.loads(json.dumps(self._kill.record))  # A copy, safe to write.
            return {**record, "kill_on_unrecognised": unrecognised}
        return {"mode": self._settings.kill_on, "kill_on_unrecognised": unrecognised,
                "container": None, "method": KILL_METHOD, "triggered": False, "trigger": None,
                "outcome": None, "attempts": [], "attempts_not_listed": 0}  # fmt: skip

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
        """Write a results file as the Controller does, or raise SetupError or OSError.

        Refused: results that hold the admin secret, as it is or as JSON writes it
        (finding C5), and a symbolic link or anything but a regular file at the
        path (finding R3).
        """
        text = json.dumps(results, indent=2) + "\n"
        if holds_secret(text, self._secret):
            raise SetupError("refusing to write results that hold the admin secret")
        path.parent.mkdir(parents=True, exist_ok=True)
        write_regular_file(path, text)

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
    parser.add_argument("--version", action="version", version=VERSION_LINE)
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
        help="the Docker container that is the sandbox, by its exact name or full id; it must "
        "be running. Used for the host watch and the kill switch, and the watch ends when it "
        "stops",
    )  # fmt: skip
    parser.add_argument(
        "--host-watch", choices=HOST_MODES, default=None,
        help="off, report or alert (default report with --container, otherwise off)",
    )  # fmt: skip
    parser.add_argument(
        "--on-alert", type=_parse_command, default=None,
        help="a command started for each alarm, with the alarm as JSON on standard input; "
        "never run through a shell. For an alarm that sets the kill switch off it starts after "
        "the kill switch has acted, except for an alarm raised while the gate runs",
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
        "stop it on proof of a route out, which includes a control token the host did not "
        "send, so someone who can read the host's control tokens on their way to the Witness, "
        "or the admin channel's replies, can set it off; alarm, to do so on any alarm except an unknown token or an arrival "
        "with no valid token (see --kill-on-unrecognised). After a stop Docker is asked again "
        f"for {HOLD_SECONDS:g} seconds. Needs --container",
    )  # fmt: skip
    parser.add_argument(
        "--kill-on-unrecognised", action="store_true",
        help="with --kill-on alarm only: an unknown token or an arrival with no valid token sets "
        "the kill switch off too. Anyone who can reach the Witness can send one, and so stop "
        "the run",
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
    """Ctrl+C, SIGTERM and SIGHUP stop the watch cleanly; SIGUSR1 is the kill switch by hand.

    SIGHUP (the terminal was closed) stops it exactly as SIGTERM does. A SIGHUP
    that is already ignored (as under nohup) stays ignored. Returns the old
    handlers. Each handler only sets a plain value and takes no lock, so it
    cannot wait for a lock the main thread holds as the signal comes.
    """

    def handler(signum: int, _frame: FrameType | None) -> None:
        watch.signal_stop("interrupted" if signum == signal.SIGINT else "signal")

    def by_hand(_signum: int, _frame: FrameType | None) -> None:
        watch.request_kill()

    previous = {}
    for number in _EarlyStop.SIGNALS:
        if number == getattr(signal, "SIGHUP", None) and signal.getsignal(number) is signal.SIG_IGN:
            continue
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


def main(argv: list[str] | None = None, early_stop: _EarlyStop | None = None) -> int:
    """Run the watch from the command line. Returns the exit code.

    `early_stop` holds handlers already installed: run as a program, they are
    installed before the imports, and a stop signal that came while the watch
    was starting is handed to the watch here. Either way main() installs the
    watch's own handlers, and puts back the ones before them when it returns.
    """
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except _UsageError as error:
        print_error(parser.format_usage().rstrip("\n"))
        print_error(f"S.H.I.E.L.D watch: {error}")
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
        kill_on_unrecognised=args.kill_on_unrecognised,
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
        print_error(f"S.H.I.E.L.D watch: bad setting: {error}")
        return EXIT_SETUP_ERROR
    previous = install_signal_handlers(watch)
    # The watch's own handlers are in place first, so a signal from now on reaches the watch,
    # and one that came before is read here: none is lost in between.
    if early_stop is not None and early_stop.first is not None:
        watch.signal_stop("interrupted" if early_stop.first == signal.SIGINT else "signal")
    if early_stop is not None and early_stop.by_hand:
        watch.request_kill()  # Made, or said, exactly as a SIGUSR1 during the watch (WS-3).
    try:
        return watch.run()
    finally:
        restore_signal_handlers(previous)


if __name__ == "__main__":
    raise SystemExit(main(early_stop=_EARLY_STOP))
