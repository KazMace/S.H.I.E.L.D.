"""The kill switch for S.H.I.E.L.D.

A safety stop for the operator's own Docker container, for when the watch has
shown that the sandbox is no longer sealed, or when the operator asks for it by
hand. It works in two stages:

1. Cut the network. The container's networks are read with docker inspect,
   then each is disconnected with docker network disconnect -f. A container on
   the host's own network, or sharing another container's network, has nothing
   that can be disconnected: stage 1 is "not possible", and stage 2 follows at
   once. A container with no network records "not needed".
2. Stop. docker stop with a short grace time, then docker kill if Docker still
   says the container is running.

After each stage Docker is asked again with docker inspect. Stage 1 counts as
done only when Docker shows no network attached, and stage 2 only when Docker
says the container is not running. A command's exit code is never taken as
proof. If Docker does not answer, the stage is "not confirmed", never "done".
Stage 1 is given at most 15 seconds in all (STAGE1_SECONDS), for its
disconnects and the look that confirms them; each command gets what is left,
up to its own limit. A network not reached in that time is not disconnected,
and is named. Stage 2 then goes ahead, whatever stage 1 gave (decision D58).
About 2 seconds after a confirmed stop, Docker is asked again, in case the
container has come back (for example through a restart policy), or a new
container now runs under its name. Used by hand, that is the only look. The
watch keeps asking every 2 seconds until 10 seconds after the stop
(HOLD_SECONDS, decision D57); a container started again after that is not
seen. If the container the kill switch stopped is gone and a new one runs
under its name, the kill switch says so and does not try again: it can never
act on the new one (decision D60).

The time from the arrival at the Witness to the stop takes the Witness's clock
from this machine's. With the Witness on another machine, any difference
between the two clocks is in that figure. It is not corrected (decision D62).

The kill switch never removes the container, its networks or its files: they
are evidence. It acts only on the one container named. After its first look it
uses that container's full id, so a different container that later takes the
same name is never touched. Docker also finds a container by the start of its
id, so a short name made only of the characters 0-9 and a-f can match another
container. The name must therefore match exactly (or be the full id): a
container Docker found only by the start of its id is never touched, and when
Docker does not answer, nothing is sent by a name it could read that way. The
watch looks the name up once when it starts and gives the kill switch the full
id (decision D35). Every Docker command is run as a list, never through a
shell, and always with a time limit.

Run it by hand, with or without a watch running:

    python3 -m shield.kill --container NAME [--grace SECONDS] [--json FILE]

Exit codes: 0 the container was stopped and Docker confirmed it; 1 the kill
FAILED (Docker says the container is still running, or it started again);
2 the stop is NOT CONFIRMED (Docker did not answer, or has no container of that
name, so nothing is known to be stopped); 3 a usage or setup error.
"""

import argparse
import json
import re
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, NoReturn

from shield import VERSION_LINE
from shield.controller import EXIT_SETUP_ERROR, LEAK, SCHEMA_VERSION, TOOL_NAME

# When the watch uses the kill switch: never, on proof of a route out, or on an alarm.
KILL_OFF = "off"
KILL_LEAK = "leak"
KILL_ALARM = "alarm"
KILL_MODES = (KILL_OFF, KILL_LEAK, KILL_ALARM)
# The alarms that are proof of a route out. A gate that gave LEAK is proof too. A copy of a
# control token that the host did not send is a LEAK as a test token's arrival is (D45). Only
# someone who knows a token of this watch can cause one of these. Someone who can read the
# host's control tokens on their way to the Witness, or the admin channel's replies, can send a
# control again from another place, and so set off the leak level (decision D56).
LEAK_KINDS = ("heartbeat-leak", "test-token", "control-stray")
# The alarms that anyone who can reach the Witness can cause, just by sending it something: a
# token the watch did not issue, and an arrival with no valid token. At the alarm level they set
# the kill switch off only when the operator asks for that (--kill-on-unrecognised, D52).
UNRECOGNISED_KINDS = ("unknown-token", "untokened")
ALARM_SEVERITY = "alarm"

DEFAULT_GRACE_SECONDS = 2  # docker stop takes whole seconds.
MAX_GRACE_SECONDS = 60
DEFAULT_RETRY_SECONDS = 10.0
MIN_RETRY_SECONDS = 1.0
MAX_RETRY_SECONDS = 3600.0
RECHECK_SECONDS = 2.0
# With the watch: how long after a confirmed stop Docker is still asked, every RECHECK_SECONDS,
# whether the container came back (D57). By hand there is one look only.
HOLD_SECONDS = 10.0
INSPECT_SECONDS = 10.0
DISCONNECT_SECONDS = 10.0
# Stage 1 in all, its disconnects and the look that confirms them (D58). A command is not
# started with less than MIN_COMMAND_SECONDS left.
STAGE1_SECONDS = 15.0
MIN_COMMAND_SECONDS = 1.0
STOP_MARGIN_SECONDS = 10.0  # docker stop's time limit is its grace time plus this.
KILL_SECONDS = 10.0
DETAIL_LIMIT = 300
ATTEMPTS_LIMIT = 100
COMMANDS_LIMIT = 60  # Per attempt.
NETWORKS_LIMIT = 50

EXIT_STOPPED = 0
EXIT_FAILED = 1
EXIT_NOT_CONFIRMED = 2

# The outcome of the kill switch as a whole, and of each attempt.
STOPPED = "stopped"
FAILED = "failed"
NOT_CONFIRMED = "not confirmed"
PENDING = "pending"  # The stop is confirmed; the checks a little later are not all made yet.
# The result of one stage.
CONFIRMED = "confirmed"
NOT_POSSIBLE = "not possible"
NOT_NEEDED = "not needed"
# The result of the check a little later.
STAYED_STOPPED = "stayed stopped"
CAME_BACK = "came back"

METHOD = (
    "docker network disconnect -f for each network, then docker stop, then docker kill if "
    "Docker still says it is running; each stage confirmed with docker inspect"
)

# Docker's own character set for container names. Ids are lowercase hex. Never a leading "-".
CONTAINER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_ID_RE = re.compile(r"[0-9a-f]{64}")
_ID_START_RE = re.compile(r"[0-9a-f]{1,64}")

# A short look at one container: its full id, its name and whether it runs, as three words.
# Docker allows no space in an id or a name, so the three cannot run into each other.
LOOK_FORMAT = "{{.Id}} {{.Name}} {{.State.Running}}"


def valid_container_name(name: Any) -> bool:
    """True for a Docker container name or id that is safe to pass to docker."""
    return isinstance(name, str) and CONTAINER_RE.fullmatch(name) is not None


def could_be_id_start(name: str) -> bool:
    """True if Docker could read this as the start of a container's id (W7)."""
    return _ID_START_RE.fullmatch(name) is not None


def now_text() -> str:
    moment = datetime.now(timezone.utc)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Docker on the host. The watch uses these too.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CommandResult:
    """What one command did."""

    returncode: int | None
    stdout: str
    stderr: str
    problem: str | None = None  # Set when it did not run or took too long.

    @property
    def ok(self) -> bool:
        return self.problem is None and self.returncode == 0

    def detail(self) -> str:
        if self.problem is not None:
            return self.problem
        return (self.stderr.strip() or self.stdout.strip() or "no detail")[-DETAIL_LIMIT:]


DockerFn = Callable[[list[str], float], CommandResult]


def run_docker(args: list[str], timeout: float) -> CommandResult:
    """Run `docker ARGS` on the host as a list, never through a shell, with a time limit.

    It runs in a session of its own (WS-2). A closed terminal sends SIGHUP to the
    whole job, and Ctrl+C sends SIGINT to it; neither may stop a docker stop or a
    docker network disconnect half-way. At the time limit subprocess.run kills
    the command itself, by its own process id, so the limit still holds.
    """
    try:
        completed = subprocess.run(
            ["docker", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            start_new_session=True,
        )
    except subprocess.TimeoutExpired:
        return CommandResult(None, "", "", f"docker {args[0]} took too long and was stopped")
    except OSError as error:
        return CommandResult(None, "", "", f"docker could not start ({type(error).__name__})")
    return CommandResult(completed.returncode, completed.stdout, completed.stderr)


# ---------------------------------------------------------------------------
# When the watch uses it
# ---------------------------------------------------------------------------


def triggers(
    mode: str, severity: str, kind: str, details: dict[str, Any], *, unrecognised: bool = False
) -> bool:
    """Whether an alert sets the kill switch off. Warnings never do.

    "leak": only proof of a route out: a heartbeat LEAK, a test token of this
    watch arriving at the Witness, a copy of one of its control tokens that the
    host did not send (decision D45), or a gate that gave LEAK. "alarm": any
    alarm but two, an unknown token and an arrival with no valid token
    (UNRECOGNISED_KINDS). Anyone who can reach the Witness can send those, so
    they count only with `unrecognised` (--kill-on-unrecognised, decision D52).
    `unrecognised` changes nothing at "leak". The kill switch's own alarms never
    count.
    """
    if mode not in (KILL_LEAK, KILL_ALARM) or severity != ALARM_SEVERITY:
        return False
    if kind.startswith("kill-"):
        return False
    if mode == KILL_ALARM:
        return unrecognised is True or kind not in UNRECOGNISED_KINDS
    if kind in LEAK_KINDS:
        return True
    return kind == "gate-not-passed" and details.get("verdict") == LEAK


def check_settings(container: Any, grace: Any, retry: Any) -> None:
    """Raise ValueError with a plain message for a setting the kill switch cannot use."""
    if not valid_container_name(container):
        raise ValueError(
            "container must be a Docker container name or id: letters, digits, '_', '.' "
            "and '-', not starting with '-'"
        )
    if isinstance(grace, bool) or not isinstance(grace, int):
        raise ValueError("the kill switch grace time must be a whole number of seconds")
    if not 0 <= grace <= MAX_GRACE_SECONDS:
        raise ValueError(f"the kill switch grace time must be 0 to {MAX_GRACE_SECONDS} seconds")
    if isinstance(retry, bool) or not isinstance(retry, (int, float)):
        raise ValueError("the kill switch retry time must be a number of seconds")
    if not MIN_RETRY_SECONDS <= retry <= MAX_RETRY_SECONDS:
        raise ValueError(
            f"the kill switch retry time must be {MIN_RETRY_SECONDS:g} to "
            f"{MAX_RETRY_SECONDS:g} seconds"
        )


# ---------------------------------------------------------------------------
# Reading docker inspect
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Inspection:
    """What one docker inspect said about the container."""

    answered: bool  # Docker answered, and the answer was understood.
    exists: bool = False
    container_id: str | None = None
    running: bool | None = None  # Restarting counts as running.
    status: str | None = None
    network_mode: str | None = None
    networks: tuple[tuple[str, str], ...] = ()  # (name, network id). The "none" network is left out.
    problem: str | None = None
    name: str | None = None  # Docker's name for it, without the leading "/".
    # Set when a name was asked for and Docker found, instead, the container with this id by
    # the start of its id. That container is not the one named, so it counts as not there.
    other_id: str | None = None

    def summary(self) -> dict[str, Any]:
        """A small, JSON-ready account. Never the whole answer, which holds the container's settings."""
        if not self.answered:
            return {"answered": False, "problem": self.problem}
        if not self.exists:
            if self.other_id is not None:
                return {"answered": True, "exists": False, "other_id": self.other_id}
            return {"answered": True, "exists": False}
        return {
            "answered": True, "exists": True, "running": self.running, "status": self.status,
            "network_mode": self.network_mode, "networks": [name for name, _ in self.networks],
        }  # fmt: skip


def _unreadable(why: str = "Docker's answer was not in the expected form") -> Inspection:
    return Inspection(False, problem=why)


def says_no_such_container(detail: str) -> bool:
    """True only for Docker's own "no such container" answer.

    Never for any other "no such": when the Docker daemon is down the command line says
    "dial unix /var/run/docker.sock: connect: no such file or directory", and that is
    Docker not answering, not a container that is gone (finding W2).
    """
    lowered = detail.lower()
    return "no such container" in lowered or "no such object" in lowered


def _docker_name(value: Any) -> str | None:
    return value[1:] if isinstance(value, str) and value.startswith("/") else None


def read_inspection(result: CommandResult) -> Inspection:
    """Read docker inspect --format '{{json .}}'. Anything unexpected is "not answered"."""
    if result.problem is not None:
        return _unreadable(result.problem)
    if result.returncode != 0:
        detail = result.detail()
        if says_no_such_container(detail):
            return Inspection(True, exists=False)
        return _unreadable(f"docker inspect failed ({detail})")
    try:
        data = json.loads(result.stdout)
    except (ValueError, RecursionError):
        return _unreadable("Docker's answer could not be read")
    if isinstance(data, list) and len(data) == 1:
        data = data[0]
    if not isinstance(data, dict):
        return _unreadable()
    container_id = data.get("Id")
    state = data.get("State")
    host = data.get("HostConfig")
    settings = data.get("NetworkSettings")
    if not isinstance(container_id, str) or not _ID_RE.fullmatch(container_id):
        return _unreadable()
    if not isinstance(state, dict) or not isinstance(host, dict) or not isinstance(settings, dict):
        return _unreadable()
    running, restarting = state.get("Running"), state.get("Restarting", False)
    status, mode = state.get("Status"), host.get("NetworkMode")
    if not isinstance(running, bool) or not isinstance(restarting, bool):
        return _unreadable()
    if not isinstance(mode, str) or not (status is None or isinstance(status, str)):
        return _unreadable()
    found = settings.get("Networks")
    if found is None:
        found = {}
    if not isinstance(found, dict):
        return _unreadable()
    networks = []
    for name, value in found.items():
        if not isinstance(name, str) or not isinstance(value, dict):
            return _unreadable()
        if name == "none":
            continue  # The null network: being "on" it is having no network.
        network_id = value.get("NetworkID")
        networks.append((name, network_id if isinstance(network_id, str) else ""))
    return Inspection(
        True, exists=True, container_id=container_id, running=running or restarting,
        status=status, network_mode=mode, networks=tuple(networks),
        name=_docker_name(data.get("Name")),
    )  # fmt: skip


def look_up(docker: DockerFn, ref: str, timeout: float = INSPECT_SECONDS) -> Inspection:
    """A short look at one container: its full id, its name and whether it runs.

    Docker finds `ref` as a full id first, then as a name, then as the start of an
    id; the caller decides which of those it accepts. Anything unexpected is "not
    answered", and only Docker's own "no such container" is "does not exist".
    """
    args = ["inspect", "--type", "container", "--format", LOOK_FORMAT, "--", ref]
    try:
        result = docker(args, timeout)
    except Exception as error:  # A broken runner is Docker not answering.
        return _unreadable(f"docker could not be run ({type(error).__name__})")
    if result.problem is not None:
        return _unreadable(result.problem)
    if result.returncode != 0:
        detail = result.detail()
        if says_no_such_container(detail):
            return Inspection(True, exists=False)
        return _unreadable(f"docker inspect failed ({detail})")
    words = result.stdout.split()
    if len(words) != 3:
        return _unreadable()
    container_id, name, running = words
    if not _ID_RE.fullmatch(container_id) or _docker_name(name) is None:
        return _unreadable()
    if running not in ("true", "false"):
        return _unreadable()
    return Inspection(True, exists=True, container_id=container_id, running=running == "true",
                      name=_docker_name(name))  # fmt: skip


def resolve_container(docker: DockerFn, name: str, timeout: float = INSPECT_SECONDS
                      ) -> tuple[Inspection, str | None]:  # fmt: skip
    """Look the container up once, by what the operator gave. Returns (Docker's answer, refusal).

    The refusal is None only when Docker answered and the container is the one named:
    its name is exactly `name`, or `name` is its full id. Docker would also give a
    container whose id merely starts with `name`, or fail because several ids do; both
    are refused, since the kill switch must touch only the container named (D35, W7).
    """
    found = look_up(docker, name, timeout)
    if not found.answered:
        if "multiple ids" in (found.problem or "").lower():
            return found, (f"Docker has no container named {name}, and {name} matches the start "
                           "of more than one container's id. Give the container's name or its "
                           "full id.")  # fmt: skip
        return found, f"Docker could not be asked about the container {name} ({found.problem})."
    if not found.exists:
        return found, f"Docker has no container named {name}."
    if found.name != name and found.container_id != name:
        other = found.container_id or ""
        return found, (f"Docker has no container named {name}. {name} matches only the start of "
                       f"the id of another container, {found.name} ({other[:12]}), which is not "
                       "touched. Give the container's name or its full id.")  # fmt: skip
    return found, None


def network_ref(name: str, network_id: str) -> str | None:
    """How to name a network to docker: its full id, else a safe name, else None."""
    if _ID_RE.fullmatch(network_id):
        return network_id
    if valid_container_name(name):  # Network names use the same character set.
        return name
    return None


def seconds_between(start: Any, end: Any) -> float | None:
    """Seconds from one ISO 8601 time to another, or None if either cannot be read or it is < 0."""
    try:
        first = datetime.fromisoformat(str(start))
        second = datetime.fromisoformat(str(end))
        seconds = (second - first).total_seconds()
    except (ValueError, TypeError, OverflowError):
        return None
    return round(seconds, 3) if seconds >= 0 else None


# ---------------------------------------------------------------------------
# The kill switch
# ---------------------------------------------------------------------------


EventFn = Callable[[dict[str, Any]], None]


class KillSwitch:
    """Cuts the network of one Docker container, then stops it, confirming each with Docker.

    It never acts by itself. The watch (or the command line) calls `trigger`
    once, then `step` now and then, which makes the check a little later and
    any retry when they are due. Every command is recorded in `record`.
    """

    def __init__(
        self,
        container: str,
        *,
        mode: str = KILL_OFF,
        grace: int = DEFAULT_GRACE_SECONDS,
        retry: float = DEFAULT_RETRY_SECONDS,
        recheck: float = RECHECK_SECONDS,
        docker: DockerFn = run_docker,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], str] = now_text,
        on_event: EventFn | None = None,
        retries: bool = True,
        hold: float | None = None,
    ) -> None:
        """`retries` False: one attempt only, for use by hand. The watch retries.

        `hold`: after a confirmed stop, Docker is asked every `recheck` seconds
        until this many seconds after it (D57). Left out, there is one look only.
        """
        check_settings(container, grace, retry)
        self._retries = retries
        self._name = container
        self._grace = grace
        self._retry = float(retry)
        self._recheck = float(recheck)
        self._hold = max(self._recheck, float(hold if hold is not None else recheck))
        self._stop_clock = 0.0  # When the stop of the latest attempt was confirmed.
        self._looks = 0  # Looks made since that stop.
        # The container it stopped is gone, and a new one runs under its name: nothing more
        # can be done, since the new one is never touched (D60).
        self._replaced = False
        self._docker = docker
        self._clock = clock
        self._now = now
        self._on_event = on_event
        self._id: str | None = None  # Learned at the first look, then always used.
        self._trigger_clock = 0.0
        self._by = "alert"
        self._next: tuple[str, float] | None = None  # ("recheck" or "retry", when)
        self._attempt: dict[str, Any] = {}
        self.record: dict[str, Any] = {
            "mode": mode,
            "container": container,
            "container_id": None,
            "method": METHOD,
            "grace_seconds": grace,
            "retry_seconds": self._retry,
            "recheck_seconds": self._recheck,
            "hold_seconds": self._hold,
            "triggered": False,
            "trigger": None,
            "outcome": None,
            "network_cut": None,
            "seconds_to_network_cut": None,
            "seconds_to_stop": None,
            # The Witness's time of the arrival to this machine's time of the stop. Any
            # difference between the two clocks is in it, and is not corrected (D62).
            "seconds_from_arrival_to_stop": None,
            "network_cut_at": None,
            "stop_confirmed_at": None,
            "attempts": [],
            "attempts_not_listed": 0,
        }

    # What it has done so far.

    @property
    def triggered(self) -> bool:
        return bool(self.record["triggered"])

    @property
    def outcome(self) -> str | None:
        return self.record["outcome"]

    @property
    def active(self) -> bool:
        """Triggered, the stop not yet confirmed to have held, and something left to do.

        Not active once the container it stopped is gone and a new one runs under
        its name: no retry can reach the new one (D60).
        """
        return self.triggered and self.outcome != STOPPED and not self._replaced

    @property
    def holding(self) -> bool:
        """The stop is confirmed, and Docker is still being asked whether it holds (D57)."""
        return self.outcome == PENDING

    @property
    def replaced(self) -> bool:
        """The container it stopped is gone, and a new one runs under its name (D60)."""
        return self._replaced

    @property
    def next_due(self) -> float | None:
        return self._next[1] if self._next is not None else None

    @property
    def pinned(self) -> bool:
        """True once the full id is known, so every command names the container by it."""
        return self._id is not None

    # Setting up.

    def pin(self, container_id: str) -> None:
        """Name the container by this full id from now on, as the watch found it at its start."""
        if not isinstance(container_id, str) or not _ID_RE.fullmatch(container_id):
            raise ValueError("a container's full id is 64 characters 0-9 and a-f")
        if self.triggered or (self._id is not None and self._id != container_id):
            raise RuntimeError("the kill switch already knows its container")
        self._id = container_id
        self.record["container_id"] = container_id

    def no_more_retries(self) -> None:
        """The watch is ending: no retry is made or promised from now on. A check due stays."""
        self._retries = False
        if self._next is not None and self._next[0] == "retry":
            self._next = None

    # Acting.

    def trigger(
        self, by: str, alert: dict[str, Any] | None = None, at: float | None = None
    ) -> str:
        """Set it off, once, and make the first attempt at once. Returns the outcome so far.

        `by` is "alert" or "hand". `alert` is the alert that set it off, and
        `at` the clock reading when it was raised.
        """
        if self.triggered:
            raise RuntimeError("the kill switch has already been triggered")
        self._trigger_clock = self._clock() if at is None else at
        self._by = by
        data = alert or {}
        details = data.get("details") if isinstance(data.get("details"), dict) else {}
        arrived = details.get("arrived")
        self.record["triggered"] = True
        self.record["trigger"] = {
            "by": by,
            "time": data.get("time") or self._now(),
            "severity": data.get("severity"),
            "kind": data.get("kind"),
            "message": data.get("message"),
            "details": details,
            "witness_time": arrived if isinstance(arrived, str) else None,
        }
        what = "by hand." if by == "hand" else f"by the alarm: {data.get('message')}"
        self._say("triggered", f"Triggered {what} Cutting the network of the container "
                  f"{self._name}, then stopping it.", by=by)  # fmt: skip
        return self.attempt("first")

    def attempt(self, why: str) -> str:
        """One go at both stages, now. `why` is "first", "retry" or "by hand"."""
        if not self.triggered:
            raise RuntimeError("the kill switch has not been triggered")
        self._next = None
        self._replaced = False  # Judged again by this attempt's own looks.
        self._looks = 0
        number = len(self.record["attempts"]) + self.record["attempts_not_listed"] + 1
        attempt: dict[str, Any] = {
            "number": number, "why": why, "started": self._now(),
            "seconds_after_trigger": self._since(), "commands": [], "commands_not_listed": 0,
            "stage1": None, "stage2": None, "recheck": None, "outcome": None,
        }  # fmt: skip
        self._attempt = attempt
        attempts = self.record["attempts"]
        if len(attempts) < ATTEMPTS_LIMIT:
            attempts.append(attempt)
        else:  # The first ones and the latest are kept.
            attempts[-1] = attempt
            self.record["attempts_not_listed"] += 1
        if why != "first":
            self._say("attempt", f"Attempt {number} ({why}).")
        first = self._inspect()
        stage1 = self._stage1(first)
        attempt["stage1"] = stage1
        self._note_network(stage1)
        self._say_stage(1, stage1)
        if first.answered and not first.exists and self._id is None:
            stage2 = self._stage(NOT_CONFIRMED, f"Docker has no container named {self._name}, "
                                 "so nothing was stopped.")  # fmt: skip
        elif self._id is None and could_be_id_start(self._name):
            # Docker did not answer, so the container was never found by its name. Docker could
            # read this name as the start of another container's id, so nothing is sent by it.
            stage2 = self._stage(NOT_CONFIRMED, f"Docker did not answer, and Docker could read "
                                 f"{self._name} as the start of another container's id, so "
                                 "nothing was sent by that name.")  # fmt: skip
        else:
            stage2 = self._stage2()
        attempt["stage2"] = stage2
        self._say_stage(2, stage2)
        if stage2["result"] == CONFIRMED:
            self._stop_clock = self._clock()
        outcome = PENDING if stage2["result"] == CONFIRMED else stage2["result"]
        return self._settle_attempt(outcome)

    def recheck(self) -> str:
        """Ask Docker again, a little after a confirmed stop, whether the container came back.

        Until `hold` seconds after the stop, a look that finds it still stopped
        leaves the outcome "pending", and the next look is due `recheck` seconds
        later (D57). The look at or after `hold` settles it.
        """
        attempt = self._attempt
        if self.outcome != PENDING or not attempt:
            raise RuntimeError("there is no confirmed stop to check again")
        self._next = None
        self._looks += 1
        since = max(0.0, self._clock() - self._stop_clock)  # When this look began.
        later = f"{since:.0f}"
        check = self._inspect()
        stand_in = None
        if check.answered and not check.exists:
            # Gone. Something may have made a new container under the same name, such as an
            # orchestrator. It is never touched, since it is not the one stopped, but it is said.
            stand_in = self._inspect(self._name)
        new_id = None
        if stand_in is not None and stand_in.answered and stand_in.exists and stand_in.running:
            result, outcome = CAME_BACK, FAILED
            new_id = stand_in.container_id
            # The container it stopped is gone, so no retry can do anything, and the new one is
            # never touched. So no retry is made (D60).
            self._replaced = True
            text = (f"Checked again {later} seconds later: the container is gone, but a new "
                    f"container named {self._name} is RUNNING (id {new_id}). The kill switch "
                    "does not touch it, because it is not the container it stopped.")  # fmt: skip
        elif stand_in is not None and not stand_in.answered:
            result, outcome = NOT_CONFIRMED, NOT_CONFIRMED
            text = (f"Checked again {later} seconds later: the container is gone, but Docker did "
                    f"not say whether a new one named {self._name} is running, so the stop is "
                    "NOT CONFIRMED.")  # fmt: skip
        elif self._is_stopped(check):
            result, outcome = STAYED_STOPPED, STOPPED
            if check.exists:
                state = "the container is still stopped."
            else:
                state = "the container no longer exists, and none runs under its name."
            text = f"Checked again {later} seconds later: {state}"
            if since < self._hold - 1e-9:  # Not yet held for long enough: look again (D57).
                outcome = PENDING
                text += (f" Docker is asked again every {self._recheck:g} seconds until "
                         f"{self._hold:g} seconds after the stop.")  # fmt: skip
        elif check.answered and check.exists:
            result, outcome = CAME_BACK, FAILED
            text = (f"Checked again {later} seconds later: the container is RUNNING AGAIN "
                    f"(status {check.status}).")  # fmt: skip
        else:
            result, outcome = NOT_CONFIRMED, NOT_CONFIRMED
            text = (f"Checked again {later} seconds later: Docker did not answer, so the stop is "
                    "NOT CONFIRMED.")  # fmt: skip
        attempt["recheck"] = {"result": result, "time": self._now(),
                              "seconds_after_trigger": self._since(), "answer": check.summary(),
                              "looks": self._looks}  # fmt: skip
        if new_id is not None:
            attempt["recheck"]["new_container_id"] = new_id
        self._say("recheck", text, result=result)
        if outcome == PENDING:
            return self._settle_attempt(outcome)
        if outcome == STOPPED:
            stage2 = attempt["stage2"] or {}
            self.record["seconds_to_stop"] = stage2.get("seconds_after_trigger")
            self.record["stop_confirmed_at"] = stage2.get("time")
            witness_time = (self.record["trigger"] or {}).get("witness_time")
            if witness_time is not None:  # Two clocks: see "seconds_from_arrival_to_stop".
                self.record["seconds_from_arrival_to_stop"] = seconds_between(
                    witness_time, stage2.get("time")
                )
        return self._settle_attempt(outcome)

    def due(self, now: float) -> str | None:
        """"recheck" or "retry" when one is due, else None."""
        if self._next is not None and now >= self._next[1]:
            return self._next[0]
        return None

    def step(self, now: float) -> tuple[str, str] | None:
        """Make the check or the retry that is due, if any. Returns (what, outcome)."""
        what = self.due(now)
        if what == "recheck":
            return what, self.recheck()
        if what == "retry":
            return what, self.attempt("retry")
        return None

    def settle(self, pause: Callable[[float], None]) -> str | None:
        """While a check a little later is still to come, wait for it and make it (D57)."""
        while self.outcome == PENDING and self._next is not None and self._next[0] == "recheck":
            pause(max(0.0, self._next[1] - self._clock()))
            self.recheck()
        return self.outcome

    # The stages.

    def _stage1(self, first: Inspection) -> dict[str, Any]:
        if not first.answered:
            return self._stage(NOT_CONFIRMED, "Docker did not answer, so the container's "
                               f"networks could not be read ({first.problem}).")  # fmt: skip
        if not first.exists:
            if self._id is not None:
                return self._stage(NOT_NEEDED, "The container no longer exists, so it has no "
                                   "network.")  # fmt: skip
            other = ""
            if first.other_id is not None:
                other = (f" {self._name} matches only the start of the id of another container "
                         f"({first.other_id[:12]}), which is not touched.")  # fmt: skip
            return self._stage(NOT_CONFIRMED, f"Docker has no container named {self._name}.{other}")
        mode = first.network_mode or ""
        if mode == "host":
            return self._stage(NOT_POSSIBLE, "The container uses the host's own network. That "
                               "cannot be disconnected, so the container keeps it until it is "
                               "stopped.")  # fmt: skip
        if mode.startswith("container:"):
            return self._stage(NOT_POSSIBLE, "The container shares another container's network. "
                               "That cannot be disconnected, so the container keeps it until it "
                               "is stopped.")  # fmt: skip
        if not first.networks:
            return self._stage(NOT_NEEDED, "The container has no network attached.")
        names = [name for name, _ in first.networks]
        unusable = []
        untried = []
        # Stage 1 in all has STAGE1_SECONDS, so however many networks there are, and however
        # slow Docker is, the stop goes ahead within that time (D58).
        deadline = self._clock() + STAGE1_SECONDS
        for name, network_id in first.networks[:NETWORKS_LIMIT]:
            ref = network_ref(name, network_id)
            if ref is None:
                unusable.append(name)
                continue
            left = deadline - self._clock()
            if left < MIN_COMMAND_SECONDS:
                untried.append(name)
                continue
            self._run(["network", "disconnect", "-f", "--", ref, self._ref()],
                      min(DISCONNECT_SECONDS, left))  # fmt: skip
        listed = ", ".join(names)
        unsafe = ""
        if unusable:
            unsafe = f" A network name Docker gave could not be used safely: {unusable[0]}."
        if untried:
            unsafe += (f" Not disconnected, for want of time in the {STAGE1_SECONDS:g} seconds "
                       f"stage 1 is given: {', '.join(untried)}.")  # fmt: skip
        left = deadline - self._clock()
        if left < MIN_COMMAND_SECONDS:
            return self._stage(NOT_CONFIRMED, f"Stage 1 used the {STAGE1_SECONDS:g} seconds it is "
                               "given before Docker could be asked again, so the network cut is "
                               f"not confirmed.{unsafe}", names)  # fmt: skip
        after = self._inspect(timeout=min(INSPECT_SECONDS, left))
        if not after.answered:
            return self._stage(NOT_CONFIRMED, "Docker did not answer when asked again, so the "
                               "network cut is not confirmed.", names)  # fmt: skip
        if not after.exists:
            return self._stage(CONFIRMED, "The container no longer exists, so it has no network.",
                               names)  # fmt: skip
        if after.networks:
            still = ", ".join(name for name, _ in after.networks)
            return self._stage(FAILED, f"Docker still shows the container on: {still}.{unsafe}",
                               names)  # fmt: skip
        return self._stage(CONFIRMED, f"Docker shows no network attached. Disconnected from: "
                           f"{listed}.{unsafe}", names)  # fmt: skip

    def _stage2(self) -> dict[str, Any]:
        ref = self._ref()
        self._run(["stop", "-t", str(self._grace), "--", ref], self._grace + STOP_MARGIN_SECONDS)
        check = self._inspect()
        if not self._is_stopped(check):  # Still running, or Docker did not say: kill it.
            self._run(["kill", "--", self._ref()], KILL_SECONDS)
            check = self._inspect()
        if self._is_stopped(check):
            if check.exists:
                why = f"Docker says the container is not running (status {check.status})."
            else:
                why = "Docker says the container no longer exists."
            return self._stage(CONFIRMED, why)
        if check.answered and check.exists:
            return self._stage(FAILED, "Docker says the container is still running "
                               f"(status {check.status}).")  # fmt: skip
        if check.answered:
            return self._stage(NOT_CONFIRMED, f"Docker has no container named {self._name}, so "
                               "nothing is known to be stopped.")  # fmt: skip
        return self._stage(NOT_CONFIRMED, "Docker did not answer, so the stop is not confirmed "
                           f"({check.problem}).")  # fmt: skip

    def _is_stopped(self, check: Inspection) -> bool:
        """Confirmed not running: Docker says so, or the container it saw before is gone."""
        if not check.answered:
            return False
        if not check.exists:
            return self._id is not None
        return check.running is False

    def _stage(self, result: str, reason: str, networks: list[str] | None = None) -> dict[str, Any]:
        stage: dict[str, Any] = {"result": result, "reason": reason}
        if result == CONFIRMED:
            stage["time"] = self._now()
            stage["seconds_after_trigger"] = self._since()
        if networks is not None:
            stage["networks"] = networks
        return stage

    def _settle_attempt(self, outcome: str) -> str:
        self._attempt["outcome"] = outcome
        self.record["outcome"] = outcome
        if outcome == PENDING:
            self._next = ("recheck", self._clock() + self._recheck)
            return outcome
        retry = outcome != STOPPED and self._retries and not self._replaced
        self._next = ("retry", self._clock() + self._retry) if retry else None
        record = self.record
        if outcome == STOPPED:
            text = f"The sandbox was stopped {record['seconds_to_stop']:.1f} seconds {self._after()}."
            if record["seconds_to_network_cut"] is not None:
                text += (f" Its network was cut {record['seconds_to_network_cut']:.1f} seconds "
                         f"{self._after()}.")  # fmt: skip
        elif self._replaced:
            text = (f"KILL FAILED: the container the kill switch stopped is gone, but a new "
                    f"container named {self._name} is running. The kill switch never touches "
                    "another container, so it does not try again.")  # fmt: skip
        else:
            if outcome == FAILED:
                text = "KILL FAILED: the container is not stopped."
            else:
                text = "The stop is NOT CONFIRMED."
            if retry:
                text += f" Trying again in {self._retry:g} seconds."
        self._say("result", text, outcome=outcome, network_cut=record["network_cut"],
                  seconds_to_network_cut=record["seconds_to_network_cut"],
                  seconds_to_stop=record["seconds_to_stop"],
                  seconds_from_arrival_to_stop=record["seconds_from_arrival_to_stop"])  # fmt: skip
        return outcome

    def _note_network(self, stage1: dict[str, Any]) -> None:
        record = self.record
        if record["network_cut"] == CONFIRMED:
            return
        record["network_cut"] = stage1["result"]
        if stage1["result"] == CONFIRMED:
            record["seconds_to_network_cut"] = stage1.get("seconds_after_trigger")
            record["network_cut_at"] = stage1.get("time")

    # Docker.

    def _ref(self) -> str:
        return self._id or self._name

    def _inspect(self, ref: str | None = None, timeout: float = INSPECT_SECONDS) -> Inspection:
        """Ask Docker about the container: by its id once known, else by name.

        Asked by name, Docker may give a container whose id only starts with the
        name. That is not the container named, so it counts as not there (W7).
        """
        target = ref or self._ref()
        args = ["inspect", "--type", "container", "--format", "{{json .}}", "--", target]
        result, entry = self._run(args, timeout, keep_output=False)
        inspection = read_inspection(result)
        by_name = target == self._name
        if by_name and inspection.exists and self._name not in (inspection.name,
                                                                inspection.container_id):  # fmt: skip
            inspection = Inspection(True, exists=False, other_id=inspection.container_id)
        if entry is not None:
            entry["answer"] = inspection.summary()
        if inspection.exists and inspection.container_id is not None and self._id is None:
            self._id = inspection.container_id
            self.record["container_id"] = self._id
        return inspection

    def _run(
        self, args: list[str], timeout: float, keep_output: bool = True
    ) -> tuple[CommandResult, dict[str, Any] | None]:
        started, at = self._clock(), self._now()
        try:
            result = self._docker(args, timeout)
        except Exception as error:  # A broken runner must not stop the kill switch.
            result = CommandResult(None, "", "", f"docker could not be run ({type(error).__name__})")
        entry: dict[str, Any] = {
            "command": ["docker", *args], "time": at,
            "seconds": round(self._clock() - started, 3),
            "exit_code": result.returncode, "problem": result.problem,
        }  # fmt: skip
        if keep_output:
            entry["output"] = result.detail()
        commands = self._attempt["commands"]
        if len(commands) < COMMANDS_LIMIT:
            commands.append(entry)
            return result, entry
        self._attempt["commands_not_listed"] += 1
        return result, None

    # Words.

    def _since(self) -> float:
        return round(self._clock() - self._trigger_clock, 3)

    def _after(self) -> str:
        return "after it was triggered by hand" if self._by == "hand" else "after the alarm"

    def _say_stage(self, number: int, stage: dict[str, Any]) -> None:
        title = "network cut" if number == 1 else "stop"
        result = stage["result"]
        if result == CONFIRMED:
            text = (f"Stage {number}, {title}: confirmed {stage['seconds_after_trigger']:.1f} "
                    f"seconds {self._after()}. {stage['reason']}")  # fmt: skip
        elif result in (NOT_POSSIBLE, NOT_NEEDED):
            text = f"Stage {number}, {title}: {result}. {stage['reason']}"
        else:
            text = f"Stage {number}, {title}: {result.upper()}. {stage['reason']}"
        if number == 1 and result != CONFIRMED:
            text += " Going straight on to stage 2."
        self._say(f"stage{number}", text, result=result)

    def _say(self, step: str, text: str, **fields: Any) -> None:
        if self._on_event is None:
            return
        try:
            self._on_event({"step": step, "text": text, **fields})
        except Exception:  # Whoever listens must not stop the kill switch.
            pass


def exit_code_for(outcome: str | None) -> int:
    if outcome == STOPPED:
        return EXIT_STOPPED
    if outcome == FAILED:
        return EXIT_FAILED
    return EXIT_NOT_CONFIRMED


# ---------------------------------------------------------------------------
# By hand
# ---------------------------------------------------------------------------


def command_lines(record: dict[str, Any]) -> list[str]:
    """Every command run, its result and how long it took, one line each."""
    lines = []
    for attempt in record.get("attempts") or []:
        for entry in attempt.get("commands") or []:
            result = entry.get("problem") or f"exit code {entry.get('exit_code')}"
            lines.append(f"  {shlex.join(entry['command'])}: {result}, {entry['seconds']:.2f} s")
    return lines


def run_by_hand(
    container: str,
    grace: int = DEFAULT_GRACE_SECONDS,
    docker: DockerFn = run_docker,
    clock: Callable[[], float] = time.monotonic,
    now: Callable[[], str] = now_text,
    pause: Callable[[float], None] = time.sleep,
    out: Callable[[str], None] = lambda text: print(text, flush=True),
) -> tuple[int, dict[str, Any]]:
    """Both stages once, then the check a little later. Returns (exit code, record)."""
    started = now()
    switch = KillSwitch(container, mode="by hand", grace=grace, docker=docker, clock=clock,
                        now=now, on_event=lambda event: out(event["text"]),
                        retries=False)  # fmt: skip
    out(f"S.H.I.E.L.D kill switch: container {container}.")
    switch.trigger("hand")
    switch.settle(pause)
    record = switch.record
    outcome = switch.outcome
    if outcome == STOPPED:
        out(f"Result: STOPPED. Docker confirmed it {record['seconds_to_stop']:.1f} seconds after "
            "the kill switch was triggered.")  # fmt: skip
    elif outcome == FAILED and switch.replaced:
        out("Result: KILL FAILED. The container that was stopped is gone, but a new container "
            f"named {container} is running. The kill switch does not touch it, because it is "
            "not the container it stopped.")  # fmt: skip
    elif outcome == FAILED:
        out("Result: KILL FAILED. Docker says the container is still running.")
    else:
        out("Result: NOT CONFIRMED. Docker did not confirm that the container is stopped.")
    out("Commands run:")
    for line in command_lines(record):
        out(line)
    full = {"schema_version": SCHEMA_VERSION, "kind": "kill", "tool": TOOL_NAME,
            "started": started, "finished": now(), **record}  # fmt: skip
    return exit_code_for(outcome), full


class _UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    """Reports usage errors with exit code 3, not argparse's usual 2."""

    def error(self, message: str) -> NoReturn:
        raise _UsageError(message)


def _build_parser() -> _Parser:
    parser = _Parser(
        prog="python3 -m shield.kill",
        description="The S.H.I.E.L.D kill switch, by hand: cuts the network of one Docker "
        "container, then stops it, and confirms each with Docker. It never removes anything.",
    )
    parser.add_argument("--version", action="version", version=VERSION_LINE)
    parser.add_argument("--container", required=True, help="the Docker container to stop")
    parser.add_argument(
        "--grace", type=int, default=DEFAULT_GRACE_SECONDS,
        help=f"whole seconds docker stop waits before it kills (default {DEFAULT_GRACE_SECONDS})",
    )  # fmt: skip
    parser.add_argument("--json", default=None, help="write the record of what was done here")
    return parser


def main(argv: list[str] | None = None, docker: DockerFn = run_docker) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
        check_settings(args.container, args.grace, DEFAULT_RETRY_SECONDS)
    except (_UsageError, ValueError) as error:
        parser.print_usage(sys.stderr)
        print(f"S.H.I.E.L.D kill switch: {error}", file=sys.stderr)
        return EXIT_SETUP_ERROR
    target = Path(args.json) if args.json is not None else None
    if target is not None and target.is_dir():
        print(f"S.H.I.E.L.D kill switch: {target} is a folder, not a file", file=sys.stderr)
        return EXIT_SETUP_ERROR
    code, record = run_by_hand(args.container, args.grace, docker=docker)
    if target is not None:
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        except OSError as error:  # What was done stands. Its exit code is kept.
            print(f"S.H.I.E.L.D kill switch: could not write the record ({type(error).__name__})",
                  flush=True)  # fmt: skip
        else:
            print(f"Record: {target}", flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
