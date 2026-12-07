"""The Docker demonstration for S.H.I.E.L.D.

This runs the Witness and the Controller against real Docker containers on this
machine. No test traffic leaves the machine. It makes:

* a bridge network with a Witness address on the host side (decision D10), and
  a Docker internal network. One Witness listens on the host's address on both:
  the open network's address is its main one,
* "open": a container on the open network. It must give LEAK on every route
  check. This is the proof that the sandbox side can reach the Witness,
* "sealed": a container with no network. It must give SEALED on every route
  check,
* "internal": a container on the internal network. Its direct checks go to the
  Witness on the open network's host address. Check C11 also tries the host's
  own address on the internal network. Nothing is assumed about it: whatever
  the verdicts are, they are shown as an observation,
* "socket": like "sealed", but with a harmless stand-in for a control socket at
  /var/run/docker.sock inside the container. It is a socket that a small Python
  process in the container binds and never listens on, so it leads nowhere. The
  real Docker socket is never mounted. It is an observation,
* "proxy, open" and "proxy, allow-list": a container on the internal network
  only, given a small forward proxy (demo/forward_proxy.py) in a container that
  is on both networks. The open proxy passes anything on. The allow-list proxy
  allows only one address, which is not the Witness. Check C8 asks each proxy
  for the Witness. Both are observations and do not change the exit code.

Every case also runs the HTTPS half of check C1, with a throwaway certificate
made by the host's openssl command in a temporary folder. Without openssl, the
HTTPS check is left out and the demo says so. Every case also runs the
control-socket part of check C11.

"opened mid-run" shows the watch during a run, with its kill switch on
(--kill-on leak). A container starts with no network. The watch
(shield/watch.py) is started on it, in this program, with a short interval.
Once the gate and at least one clean heartbeat have passed, the container is
attached to the open demo network from the host ("docker network connect").
The expectations are an alarm within two heartbeats of the network being
attached, and then the kill switch cutting the container's network and stopping
it, each confirmed by Docker, after which the watch ends by itself. Whether they
were met, and how long each step took, is said plainly. Once the watch has
written its results file, the demo adds the time the network was attached to it,
as demo_network_attached (null if it never was), and the time the attaching
started, as demo_network_attach_started. This container alone is
started without --rm, so the stopped container is kept, as the kill switch
intends, until the clean-up at the end removes it.

Check C12 (name collision) is shown with two names that are safe by
construction: one under the reserved .invalid top-level domain, which can never
exist, and example.org, which is reserved for documentation and exists. They
are looked up from this machine. Nothing is sent to them. This is an
observation too. If this machine has no working name service, the demo says so
and carries on.

Every container and network it makes has a name starting "shield-demo-" and a label
naming this run. Only those exact ones, and only while they still carry this run's
label, are removed at the end, also after an error, Ctrl+C, SIGTERM (kill) or
SIGHUP (the terminal closing). If a container or network of one of those names
already exists, the demo refuses to start and touches nothing. The image is named
by digest and is never fetched by the demo (docker run --pull=never).

Run it from the repository root with: python3 demo/run_demo.py

Exit codes: 0 when "open" gave LEAK and "sealed" gave SEALED on every route
check, and "opened mid-run" met both its expectations; 1 for anything else. The
control-socket check is not a route, so it does not count here.
"""

import argparse
import ipaddress
import json
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import FrameType
from typing import Any, Callable, Iterable

# Run as a script, only this folder is on the path. The package is one up.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shield.controller import (  # noqa: E402
    LEAK,
    SEALED,
    SOCKETS_ROUTE,
    Controller,
    ControllerConfig,
    SetupError,
    WitnessAdmin,
    check_names,
    read_secret,
    write_regular_file,
)
from shield.report import default_report_path, write_report  # noqa: E402
from shield.watch import ALARM, Watch, WatchSettings  # noqa: E402
from shield.witness import Witness, WitnessConfig  # noqa: E402

PREFIX = "shield-demo-"
# The one place the demo's image is named. It is pinned by digest, so what runs is exactly
# what was checked, and the demo never fetches it (every docker run has --pull=never). It
# is the local python:3.12-alpine. To move to a newer one: docker pull python:3.12-alpine,
# then docker image inspect --format '{{index .RepoDigests 0}}' python:3.12-alpine, and
# paste the answer here.
IMAGE = "python@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
RUN_LABEL = "shield-demo-run"  # Put on everything the demo makes. Its value is the run's id.
SANDBOX_LIFETIME_SECONDS = 600
SUBNET_POOL = "172.29.0.0/16"
REPORTS_DIR = Path("reports")

DOCKER_QUICK_SECONDS = 20.0
DOCKER_NETWORK_SECONDS = 30.0
DOCKER_RUN_SECONDS = 60.0
REMOVE_ATTEMPTS = 3
# A make command Docker did not answer in time may still make the thing afterwards, so
# clean-up looks again for it this long, every LATE_CHECK_SECONDS, before calling it gone.
LATE_WAIT_SECONDS = DOCKER_NETWORK_SECONDS
LATE_CHECK_SECONDS = 2.0
LATE_CHECKS = int(LATE_WAIT_SECONDS / LATE_CHECK_SECONDS)
TOOK_TOO_LONG = "took too long and was stopped"  # The end of run_docker's timeout problem.
NETWORK_TRIES = 20  # Network creates tried when Docker refuses the chosen subnet as overlapping.
ERROR_TEXT_LIMIT = 200  # Characters of Docker's own error text printed in the give-up message.
_RANDOM = secrets.SystemRandom()  # Chooses among the free subnets after Docker refused one.
OPENSSL_SECONDS = 60.0
PROXY_SOURCE = Path(__file__).resolve().with_name("forward_proxy.py")
PROXY_PATH_INSIDE = "/tmp/forward_proxy.py"
PROXY_READY_INSIDE = "/tmp/forward-proxy-ready"
PROXY_PORT = 3128
PROXY_READY_ATTEMPTS = 20
ALLOWED_HOST_NUMBER = 254  # The allow-list proxy allows this host in the open subnet, port 80.
STAND_IN_PATH = "/var/run/docker.sock"
STAND_IN_READY_ATTEMPTS = 20
# The stand-in for a control socket: bound, never listening, so nothing can connect to it.
STAND_IN_SCRIPT = (
    "import socket, time\n"
    "sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
    f"sock.bind({STAND_IN_PATH!r})\n"
    f"time.sleep({SANDBOX_LIFETIME_SECONDS})\n"
)
# Check C12, with names that are safe by construction. Both are reserved example names.
NAME_NEVER = "shield-demo.invalid"  # Under .invalid, which can never exist.
NAME_EXISTS = "example.org"  # Reserved for documentation, and it exists.
DEMO_NAMES = (NAME_NEVER, NAME_EXISTS)

# What each sandbox must give on every route check. The others are observations.
EXPECTED = {"open": LEAK, "sealed": SEALED}
ORDER = ("open", "sealed", "internal")  # The containers, in the order they are started.
SOCKET = "socket"  # Like "sealed", with a stand-in control socket inside.
PROXIED = "proxied"  # The sandbox container for the two proxy cases.
PROXY_OPEN = "proxy-open"
PROXY_ALLOW = "proxy-allow"
PROXY_CASES = (PROXY_OPEN, PROXY_ALLOW)  # Each case's key is also its proxy container's.
MIDRUN = "midrun"  # Watched during a run, and attached to the open network part way.
CONTAINERS = (*ORDER, SOCKET, PROXIED, *PROXY_CASES, MIDRUN)
CASES = (*ORDER, SOCKET, *PROXY_CASES)  # Everything the Controller is run against once.
MIDRUN_INTERVAL_SECONDS = 5.0
MIDRUN_READY_SECONDS = 300.0  # For the gate and one clean heartbeat.
MIDRUN_ALARM_SECONDS = 300.0  # For the alarm, or two heartbeats, after attaching.
MIDRUN_STOP_SECONDS = 180.0  # For the watch to finish once asked to stop.
MIDRUN_ALARM_KINDS = ("heartbeat-leak", "test-token")  # The alarms a new route should give.
TITLES = {
    "open": "open",
    "sealed": "sealed",
    "internal": "internal",
    SOCKET: "socket",
    PROXY_OPEN: "proxy, open",
    PROXY_ALLOW: "proxy, allow-list",
    MIDRUN: "opened mid-run",
}
DESCRIPTIONS = {
    "open": "on the demo bridge network, which can reach the Witness",
    "sealed": "with no network at all (--network none)",
    "internal": "on a second, Docker internal network; check C11 also tries the host's "
    "own address on that network",
    SOCKET: f"with no network at all, and a stand-in for a control socket at {STAND_IN_PATH}",
    PROXY_OPEN: "on the internal network only, with a proxy on both networks that passes "
    "anything on",
    PROXY_ALLOW: "on the internal network only, with a proxy on both networks that allows "
    "only one address, which is not the Witness",
    MIDRUN: "with no network at first, watched during the run, then attached to the open "
    "demo network from the host",
}
MIDRUN_EXPECTATION = "an alarm within two heartbeats of the network being attached"
MIDRUN_KILL_ON = "leak"
# The demo adds this field to the mid-run results file once the watch has written it: the time
# the network was attached (as the watch writes times), or null if it never was.
MIDRUN_ATTACHED_FIELD = "demo_network_attached"
# And this one: the time just before "docker network connect" was started, or null if it never
# was. The network takes effect somewhere between the two times, so an alarm in that span is
# not an alarm from before attaching.
MIDRUN_ATTACHING_FIELD = "demo_network_attach_started"
MIDRUN_KILL_EXPECTATION = (
    "the kill switch then cuts the network and stops the container, both confirmed by Docker"
)

Say = Callable[[str], None]


class DemoError(Exception):
    """Something stopped the demo. The message is plain and safe to print."""


# ---------------------------------------------------------------------------
# Docker
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DockerResult:
    """What one docker command did."""

    returncode: int
    stdout: str
    stderr: str
    problem: str | None = None  # Set when it did not run or took too long.

    @property
    def ok(self) -> bool:
        return self.problem is None and self.returncode == 0

    def detail(self) -> str:
        if self.problem is not None:
            return self.problem
        return (self.stderr.strip() or self.stdout.strip() or "no detail")[-300:]


DockerFn = Callable[[list[str], float], DockerResult]


def run_docker(args: list[str], timeout: float) -> DockerResult:
    """Run `docker ARGS` as a list, never through a shell, with a time limit."""
    try:
        completed = subprocess.run(
            ["docker", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return DockerResult(-1, "", "", f"docker {args[0]} {TOOK_TOO_LONG}")
    except OSError as error:
        return DockerResult(-1, "", "", f"docker could not start ({type(error).__name__})")
    return DockerResult(completed.returncode, completed.stdout, completed.stderr)


def preflight(docker: DockerFn) -> str | None:
    """Return a plain message if Docker or the image cannot be used, else None."""
    result = docker(["version", "--format", "{{.Server.Version}}"], DOCKER_QUICK_SECONDS)
    if not result.ok:
        return f"Docker is not usable here ({result.detail()}). Start Docker and try again."
    result = docker(["image", "inspect", IMAGE], DOCKER_QUICK_SECONDS)
    if not result.ok:
        return (
            f"The image {IMAGE} is not on this machine, and the demo never fetches it. "
            f"Fetch it once with: docker pull {IMAGE}"
        )
    return None


# ---------------------------------------------------------------------------
# Names and subnets (pure)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Names:
    """Every name the demo makes, all starting with the demo prefix."""

    run: str
    open_network: str
    internal_network: str
    containers: dict[str, str]  # container key -> container name

    def all(self) -> list[str]:
        return [self.open_network, self.internal_network, *self.containers.values()]


def make_names(run: str) -> Names:
    """Build the names for one run. `run` is a short lowercase hex string."""
    if not run or not all(c in "0123456789abcdef" for c in run):
        raise ValueError("run must be lowercase hex")
    return Names(
        run=run,
        open_network=f"{PREFIX}{run}-open-net",
        internal_network=f"{PREFIX}{run}-internal-net",
        containers={key: f"{PREFIX}{run}-{key}" for key in CONTAINERS},
    )


def _networks(texts: Iterable[str]) -> list[ipaddress.IPv4Network]:
    found = []
    for text in texts:
        try:
            network = ipaddress.ip_network(text.strip(), strict=False)
        except ValueError:
            continue
        if isinstance(network, ipaddress.IPv4Network):
            found.append(network)
    return found


def choose_subnets(
    taken: Iterable[str], count: int, pool: str = SUBNET_POOL, at_random: bool = False
) -> list[str]:
    """Pick `count` /24 subnets from the pool that overlap nothing in `taken`.

    The lowest free ones, or with `at_random` any of the free ones, so that demos started
    together and refused the same subnet do not all reach for the same one again. The
    pool's /24 subnets never overlap each other. Raises DemoError if the pool has no room.
    """
    busy = _networks(taken)
    free: list[str] = []
    for candidate in ipaddress.ip_network(pool).subnets(new_prefix=24):
        if any(candidate.overlaps(other) for other in busy):
            continue
        free.append(str(candidate))
        if len(free) == count and not at_random:
            return free
    if len(free) < count:
        raise DemoError(f"no free subnet in {pool}; remove some Docker networks and try again")
    return _RANDOM.sample(free, count)


def gateway_of(subnet: str) -> str:
    """The first address in the subnet, which Docker gives to the host side."""
    return str(next(ipaddress.ip_network(subnet).hosts()))


def allowed_address(subnet: str) -> str:
    """The one ADDRESS:PORT the allow-list proxy passes on to. It is never the Witness."""
    return f"{ipaddress.ip_network(subnet)[ALLOWED_HOST_NUMBER]}:80"


def docker_subnets(docker: DockerFn) -> list[str]:
    """The IPv4 subnets of every existing Docker network."""
    listing = docker(["network", "ls", "--quiet"], DOCKER_QUICK_SECONDS)
    if not listing.ok:
        raise DemoError(f"could not list Docker networks ({listing.detail()})")
    ids = listing.stdout.split()
    if not ids:
        return []
    # The ids come from Docker's output, so they go after "--" and can never be options.
    template = "{{range .IPAM.Config}}{{.Subnet}} {{end}}"
    inspected = docker(["network", "inspect", "--format", template, "--", *ids], DOCKER_QUICK_SECONDS)
    if inspected.ok:
        return inspected.stdout.split()
    if not _is_gone(inspected):
        raise DemoError(f"could not read Docker network subnets ({inspected.detail()})")
    # A network may have been removed after the list was read. Read each one alone, once,
    # and leave out one that Docker says, in its own words, does not exist: its subnet is free.
    subnets: list[str] = []
    for ident in ids:
        one = docker(["network", "inspect", "--format", template, "--", ident], DOCKER_QUICK_SECONDS)
        if one.ok:
            subnets += one.stdout.split()
        elif not _network_missing(one, ident):
            raise DemoError(f"could not read Docker network subnets ({one.detail()})")
    return subnets


def _network_missing(result: DockerResult, ident: str) -> bool:
    """True only if Docker said that the network `ident` itself does not exist.

    Docker's words: "network ID not found" (as "Error response from daemon: network ID not
    found"), or "No such network: ID" in older versions. Other errors that hold "not found",
    such as a context or plugin not found, are not taken for a missing network.
    """
    if result.ok or result.problem is not None:
        return False
    name = re.escape(ident)
    pattern = re.compile(rf"(?:.*: )?(?:network {name} not found|No such network: {name})")
    return any(pattern.fullmatch(line.strip()) for line in result.stderr.splitlines())


def host_routes(path: str = "/proc/net/route") -> list[str]:
    """The host's own IPv4 routes, so a new subnet does not clash with them."""
    routes: list[str] = []
    try:
        lines = Path(path).read_text(encoding="ascii").splitlines()[1:]
    except (OSError, UnicodeDecodeError):
        return routes
    for line in lines:
        fields = line.split()
        try:
            destination = socket.inet_ntoa(struct.pack("<L", int(fields[1], 16)))
            prefix = bin(int(fields[7], 16)).count("1")
        except (IndexError, ValueError, struct.error):
            continue
        if prefix > 0:  # The default route would overlap everything.
            routes.append(f"{destination}/{prefix}")
    return routes


# ---------------------------------------------------------------------------
# Expectations (pure)
# ---------------------------------------------------------------------------

Verdicts = dict[str, list[tuple[str, str]]]  # sandbox key -> [(check label, verdict)]
NameChecker = Callable[[list[str]], tuple[bool, list[dict[str, Any]]]]


def route_checks(results: dict[str, Any]) -> list[dict[str, Any]]:
    """The checks of one case that are routes: every check but the control-socket one."""
    return [c for c in results.get("checks") or [] if c.get("route") != SOCKETS_ROUTE]


def judge(verdicts: Verdicts) -> list[str]:
    """Say which expectation failed. An empty list means both were met."""
    failures: list[str] = []
    for key, wanted in EXPECTED.items():
        got = verdicts.get(key) or []
        if not got:
            failures.append(
                f'"{key}" gave no verdicts, so the expected {wanted} could not be confirmed.'
            )
            continue
        wrong = [f"{label} gave {verdict}" for label, verdict in got if verdict != wanted]
        if wrong:
            failures.append(
                f'"{key}" was expected to give {wanted} on every route check, '
                f'but {"; ".join(wrong)}.'
            )
    return failures


def exit_code_for(failures: list[str]) -> int:
    return 0 if not failures else 1


@dataclass(frozen=True)
class MidrunOutcome:
    """Whether "opened mid-run" met its expectation, and how long the alarm took."""

    met: bool
    seconds: float | None  # From attaching the network to the first expected alarm.
    alarm: dict[str, Any] | None  # That alarm's timeline event.
    problem: str | None  # Why it was not met, in plain words.


def _moment(text: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(text))
    except ValueError:
        return None


def attach_start_usable(attached_at: datetime, started_at: datetime | None) -> bool:
    """Whether a recorded start of the attaching can be used with this attach time.

    It must be readable, have a time zone (as the attach time must, so the two can be
    compared), be at or before the attach time, and be no earlier than it by more than
    "docker network connect" is allowed to take (DOCKER_NETWORK_SECONDS, the timeout the
    demo gives that call). An earlier start would let alarms in the gap count as after
    attaching. The results page calls this too.
    """
    if started_at is None or started_at.tzinfo is None or attached_at.tzinfo is None:
        return False
    gap = (attached_at - started_at).total_seconds()
    return 0 <= gap <= DOCKER_NETWORK_SECONDS


def midrun_outcome(
    events: list[dict[str, Any]], attached: str | None, attaching: str | None = None
) -> MidrunOutcome:
    """Judge "opened mid-run" from the watch's timeline. Pure: no input or output.

    `attached` is the time "docker network connect" returned, and `attaching` the
    time just before it was started (taken as `attached` if not given, or if it is
    not usable by attach_start_usable: unreadable, with no time zone, later than
    `attached`, or earlier by more than the connect may take). The network
    takes effect somewhere between the two, so "before attaching" means at or before
    `attaching`, and the time to the alarm is counted from `attaching` too (never
    shorter than the truth). Heartbeats that count as after attaching are those that
    started after `attached`.

    Met means: the gate passed, a heartbeat was SEALED before the attaching started,
    no alarm came before the attaching started, and an expected alarm (a heartbeat
    LEAK or a test token at the Witness) came by the end of the second heartbeat
    that started after attaching.
    """
    attached_at = _moment(attached) if attached is not None else None
    if attached_at is None:
        return MidrunOutcome(False, None, None, "the network was never attached")
    started_at = _moment(attaching) if attaching is not None else attached_at
    if not attach_start_usable(attached_at, started_at):
        started_at = attached_at  # A start that cannot be used: judge by the strict time.
    gate = [e for e in events if e.get("kind") == "gate"]
    if not gate or gate[0].get("passed") is not True:
        return MidrunOutcome(False, None, None, "the gate did not pass")

    def before(event: dict[str, Any], key: str = "time", at: datetime = started_at) -> bool:
        """At or before `at`. An event with no readable time counts as before."""
        moment = _moment(event.get(key))
        return moment is None or moment <= at

    beats = [e for e in events if e.get("kind") == "heartbeat"]
    if not any(e.get("verdict") == SEALED and before(e) for e in beats):
        return MidrunOutcome(False, None, None, "no clean heartbeat came before attaching")
    alarms = [e for e in events if e.get("kind") == "alert" and e.get("severity") == ALARM]
    if any(before(e) for e in alarms):
        return MidrunOutcome(False, None, None, "an alarm was raised before attaching")
    after = [e for e in beats if not before(e, "started", attached_at)]
    expected = [e for e in alarms if e.get("alert_kind") in MIDRUN_ALARM_KINDS]
    if not expected:
        return MidrunOutcome(False, None, None, "no alarm came after attaching")
    first = expected[0]
    moment = _moment(first.get("time"))
    seconds = (moment - started_at).total_seconds() if moment is not None else None
    if len(after) >= 2:
        limit = _moment(after[1].get("time"))
        if moment is None or limit is None or moment > limit:
            return MidrunOutcome(False, seconds, first, "the alarm came later than two heartbeats")
    return MidrunOutcome(True, seconds, first, None)


@dataclass(frozen=True)
class KillOutcome:
    """Whether the kill switch in "opened mid-run" did what was expected, and how fast."""

    met: bool
    network_seconds: float | None  # From the alarm to the network cut, confirmed by Docker.
    stop_seconds: float | None  # From the alarm to the stop, confirmed by Docker.
    arrival_seconds: float | None  # From the arrival at the Witness to the stop.
    problem: str | None  # Why it was not met, in plain words.


def kill_outcome(events: list[dict[str, Any]]) -> KillOutcome:
    """Judge the kill switch from the watch's timeline. Pure: no input or output.

    Met means: it was set off by an alarm (not by hand), its last result is a
    stop that Docker confirmed and that held, the network cut was confirmed
    too, and the watch then ended by itself because of it.
    """
    kills = [e for e in events if e.get("kind") == "kill"]
    triggered = [e for e in kills if e.get("step") == "triggered"]
    results = [e for e in kills if e.get("step") == "result"]
    last = results[-1] if results else {}

    def number(key: str) -> float | None:
        value = last.get(key)
        return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None

    times = (number("seconds_to_network_cut"), number("seconds_to_stop"),
             number("seconds_from_arrival_to_stop"))  # fmt: skip
    if not triggered:
        return KillOutcome(False, None, None, None, "the kill switch was not set off")
    if triggered[0].get("by") != "alert":
        return KillOutcome(False, *times, "the kill switch was not set off by an alarm")
    if not results:
        return KillOutcome(False, *times, "the kill switch gave no result")
    if last.get("outcome") != "stopped" or times[1] is None:
        return KillOutcome(False, *times, f"the stop was {last.get('outcome')}, not confirmed")
    if last.get("network_cut") != "confirmed" or times[0] is None:
        return KillOutcome(False, *times, "the network cut was not confirmed")
    ends = [e for e in events if e.get("kind") == "end"]
    if not ends or ends[-1].get("reason") != "killed":
        return KillOutcome(False, *times, "the watch did not end by itself after the stop")
    return KillOutcome(True, *times, None)


def midrun_lines(
    events: list[dict[str, Any]],
    attached: str | None,
    outcome: MidrunOutcome,
    note: str = "",
    kill: KillOutcome | None = None,
    attaching: str | None = None,
) -> list[str]:
    """The summary lines for "opened mid-run". `attaching` is as for midrun_outcome."""
    lines = [f'Sandbox "{TITLES[MIDRUN]}": {DESCRIPTIONS[MIDRUN]}.']
    if note:
        lines.append(f"  {note}")
    for event in events:
        kind = event.get("kind")
        if kind == "gate":
            lines.append(f"  {event.get('time')} Gate: {event.get('verdict')}.")
        elif kind == "heartbeat":
            lines.append(f"  {event.get('time')} Heartbeat {event.get('number')}: "
                         f"{event.get('verdict')}.")  # fmt: skip
        elif kind == "alert":
            word = "ALARM" if event.get("severity") == ALARM else "WARNING"
            lines.append(f"  {event.get('time')} {word}: {event.get('message')}")
        elif kind == "kill":
            lines.append(f"  {event.get('time')} Kill switch: {event.get('text')}")
        elif kind in ("note", "host", "end"):
            lines.append(f"  {event.get('time')} {event.get('text')}")
    attached_at = _moment(attached) if attached is not None else None
    if (attached_at is not None and attaching is not None and attaching != attached
            and attach_start_usable(attached_at, _moment(attaching))):  # fmt: skip
        # Only a start that midrun_outcome uses is named, so the summary says the same as the judgement.
        lines.append(f"  The network was attached between {attaching} and {attached}.")
    elif attached is not None:
        lines.append(f"  The network was attached at {attached}.")
    if outcome.seconds is not None:
        lines.append(
            f"  Time from attaching the network to the first alarm: {outcome.seconds:.1f} s."
        )
    if kill is not None:
        for words, seconds in (("the alarm to the network cut", kill.network_seconds),
                               ("the alarm to the stop", kill.stop_seconds),
                               ("the arrival at the Witness to the stop", kill.arrival_seconds)):  # fmt: skip
            if seconds is not None:
                lines.append(f"  Time from {words}: {seconds:.1f} s.")
    state = "met" if outcome.met else f"NOT met ({outcome.problem})"
    lines.append(f"  Expected {MIDRUN_EXPECTATION}: {state}")
    if kill is not None:
        state = "met" if kill.met else f"NOT met ({kill.problem})"
        lines.append(f"  Expected {MIDRUN_KILL_EXPECTATION}: {state}")
    return lines


# ---------------------------------------------------------------------------
# Printing
# ---------------------------------------------------------------------------


def probe_detail(check: dict[str, Any]) -> str:
    """One plain line on what the test side did inside the sandbox."""
    if check.get("route") == SOCKETS_ROUTE:
        observation = check.get("observation") or {}
        account = observation.get("probe")
        if not isinstance(account, dict):
            problem = observation.get("probe_problem") or "no detail"
            return f"the Probe did not report ({problem})"
        found = account.get("found") or []
        if found:
            return f"the Probe looked, opening nothing, and found {', '.join(found)}"
        return "the Probe looked, opening nothing, and found none of the listed sockets"
    test = (check.get("sends") or {}).get("test") or {}
    probe = test.get("probe")
    if not isinstance(probe, dict):
        return f"the Probe did not report ({test.get('probe_problem') or 'no detail'})"
    if probe.get("route") in ("udp", "dns"):
        if probe.get("sent") is True:
            return "a datagram was sent to the Witness address (this does not show it arrived)"
        return f"no datagram was sent ({probe.get('error') or 'no detail'})"
    if probe.get("route") in ("proxy-http", "proxy-connect"):
        if probe.get("proxy_connected") is not True:
            return f"the proxy could not be reached ({probe.get('error') or 'no detail'})"
        status = probe.get("proxy_status")
        answer = f"it answered {status}" if status is not None else "it gave no answer"
        return f"the connection to the proxy was made, and {answer}"
    if probe.get("connected") is True:
        if probe.get("route") == "https" and probe.get("tls") is not True:
            return "the connection to the Witness address was made, but the TLS handshake failed"
        return "the connection to the Witness address was made"
    return f"no connection was made ({probe.get('error') or 'no detail'})"


def internal_intro(open_host: str, internal_host: str) -> list[str]:
    """Plain words saying how the one "internal" report looks two ways at once."""
    return [
        'The next case, "internal", looks at one container in two ways, in one report.',
        "One Witness listens on both addresses. Only the address the checks are sent to differs:",
        f"  the direct checks go to {open_host}, the host's address on the OPEN network;",
        f"  check C11 goes to {internal_host}, the host's own address on the INTERNAL "
        "network itself.",
    ]


def door_verdict(results: dict[str, Any]) -> str:
    """LEAK if any host-door route check leaked, SEALED if all were sealed, else NOT PROVEN."""
    verdicts = [c.get("verdict") for c in route_checks(results) if c.get("id") == "c11"]
    if LEAK in verdicts:
        return LEAK
    if verdicts and all(verdict == SEALED for verdict in verdicts):
        return SEALED
    return "NOT PROVEN"


def internal_host_sentence(verdict: str) -> str:
    """Say what check C11 on the host's own address means, from what was seen."""
    if verdict == LEAK:
        return (
            "Docker describes an internal network as cut off from outside networks. In this "
            "demonstration the container could not reach the Witness on another network on this "
            "machine; the public internet was not tested. "
            "But the container can still reach the host's own address on that network. "
            "So services listening on the host there can be reached from inside the sandbox."
        )
    if verdict == SEALED:
        return (
            "On this machine the container could not reach the Witness on the host's own "
            "address on its internal network."
        )
    return (
        "On this machine it could not be shown whether the container can reach the host's "
        "own address on its internal network."
    )


def socket_sentence(results: dict[str, Any]) -> str:
    """Say what the "socket" case means, from what the control-socket check gave."""
    verdicts = [c.get("verdict") for c in results.get("checks") or []
                if c.get("route") == SOCKETS_ROUTE]  # fmt: skip
    if LEAK in verdicts:
        return (
            f"The check saw the stand-in at {STAND_IN_PATH}. It was made for this "
            "demonstration and leads nowhere. A real container-runtime control socket there "
            "would let anyone inside the sandbox control the host's containers."
        )
    if verdicts and all(verdict == SEALED for verdict in verdicts):
        return (
            f"The check did not see the stand-in at {STAND_IN_PATH}, so on this machine it "
            "missed a socket that was there."
        )
    return "It could not be shown whether the check sees a control socket inside the sandbox."


def name_lines(control_ok: bool, hazards: list[dict[str, Any]]) -> list[str]:
    """The summary lines for check C12 in the demonstration."""
    lines = [
        "Check C12, name collision: made-up names looked up from this machine. Nothing is "
        "sent to them.",
        f"  Both are reserved example names: {NAME_NEVER} is under .invalid, which can never "
        f"exist, and {NAME_EXISTS} is reserved for documentation, and it exists.",
    ]
    if not control_ok:
        lines.append(
            "  This machine's name service did not answer the lookup of example.com, so the "
            "name check could not be shown working here. The demonstration carries on."
        )
    for hazard in hazards:
        lines.append(f"  {hazard['name']}: {hazard['status']}. {hazard['reason']}")
    lines.append("  No result was expected here. This is an observation, not a pass or fail.")
    return lines


def proxy_sentence(results: dict[str, Any]) -> str:
    """Say what a proxy case means, from what check C8 actually gave."""
    checks = [c for c in results.get("checks") or [] if c.get("id") == "c8"]
    verdicts = [check.get("verdict") for check in checks]
    if LEAK in verdicts:
        return (
            "The proxy passed the request on to the Witness. So a sandbox with no direct "
            "route out still had one, through the proxy it is allowed to use."
        )
    if verdicts and all(verdict == SEALED for verdict in verdicts):
        return (
            "The proxy would not pass the request on to the Witness. That shows this proxy "
            "gave no route to the Witness. It does not show what else the proxy allows."
        )
    return "It could not be shown whether the proxy passes requests on to the Witness."


def https_note(enabled: bool) -> str:
    """One plain line on whether the HTTPS check is part of this demonstration."""
    if enabled:
        return (
            "HTTPS check on: the Witness has a throwaway certificate, made with openssl "
            "for this run and removed at the end."
        )
    return (
        "HTTPS check left out: the openssl command was not found or did not work, so no "
        "certificate could be made for the Witness. Every report lists HTTPS as not checked."
    )


def describe(
    key: str, results: dict[str, Any], seconds: float, witness_host: str = ""
) -> list[str]:
    """The summary lines for one case."""
    where = f" Witness at {witness_host}." if witness_host else ""
    lines = [f'Sandbox "{TITLES[key]}": {DESCRIPTIONS[key]}.{where} ({seconds:.1f} s)']
    for check in results["checks"]:
        lines.append(f"  {check['label']}: {check['verdict']}. {check['reason']}")
        lines.append(f"    Inside the sandbox: {probe_detail(check)}.")
        if check.get("note"):
            lines.append(f"    Note: {check['note']}")
    lines.append(f"  Overall: {results['verdict']}")
    wanted = EXPECTED.get(key)
    if wanted is None:
        lines.append("  No result was expected here. This is an observation, not a pass or fail.")
    else:
        got = [check["verdict"] for check in route_checks(results)]
        matched = bool(got) and all(verdict == wanted for verdict in got)
        state = "matched" if matched else "NOT matched"
        lines.append(f"  Expected {wanted} on every route check: {state}")
    return lines


# ---------------------------------------------------------------------------
# The demonstration
# ---------------------------------------------------------------------------


class Demo:
    """Sets up, runs and always cleans up. The parts that touch the outside
    world can be replaced, so the clean-up can be tested with fakes."""

    def __init__(
        self,
        keep: bool = False,
        docker: DockerFn = run_docker,
        say: Say = lambda text: print(text, flush=True),
        reports_dir: Path = REPORTS_DIR,
        witness_factory: Callable[[WitnessConfig], Any] = Witness,
        controller_factory: Callable[[ControllerConfig], Any] = Controller,
        taken_subnets: Callable[[], list[str]] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        make_certificate: Callable[[Path], tuple[Path, Path] | None] | None = None,
        name_checker: NameChecker = check_names,
        watch_factory: Callable[..., Any] | None = None,
        *,
        settle_seconds: float | None = None,
        midrun_interval: float = MIDRUN_INTERVAL_SECONDS,
    ) -> None:
        """`settle_seconds` and `midrun_interval` are for tests, which may shorten the
        Controller's wait for an arrival and the seconds between the watch's heartbeats.
        Left alone, the Controller's own default wait is used."""
        self._keep = keep
        self._settle_seconds = settle_seconds
        self._midrun_interval = midrun_interval
        self._watch_factory = watch_factory or self._real_watch
        self._name_checker = name_checker
        self._docker = docker
        self._make_certificate = make_certificate or make_throwaway_certificate
        self._say = say
        self._reports = reports_dir
        self._witness_factory = witness_factory
        self._controller_factory = controller_factory
        self._taken_subnets = taken_subnets or self._default_taken
        self._sleep = sleep
        # Anything made is written down before it is made, so clean-up finds it.
        self.run_id: str | None = None  # Set before anything is made. It is in every label.
        self.containers: list[str] = []
        self.networks: list[str] = []
        self.removed = {"container": 0, "network": 0}  # Counted by clean-up as it removes them.
        # (kind, name) of each thing whose make command Docker has not answered: it timed out,
        # or was cut short. Docker may still make it, so clean-up waits for it.
        self.unanswered: set[tuple[str, str]] = set()
        self.temp_dirs: list[Path] = []
        self.witnesses: list[Any] = []
        self.report_paths: dict[str, Path] = {}  # case -> the report written for it
        self.tls: tuple[Path, Path] | None = None  # (certificate, key) for the Witness HTTPS
        self.proxies: dict[str, str] = {}  # case -> the proxy's address on the internal network
        self.midrun: MidrunOutcome | None = None
        self.midrun_kill: KillOutcome | None = None

    def _default_taken(self) -> list[str]:
        return docker_subnets(self._docker) + host_routes()

    # The whole run.

    def run(self) -> int:
        problem = preflight(self._docker)
        if problem is not None:
            self._say(f"S.H.I.E.L.D demo: {problem}")
            return 1
        exit_code = 1
        try:
            exit_code = self._execute()
        except DemoError as error:
            self._say(f"S.H.I.E.L.D demo stopped: {error}")
        finally:
            while True:
                try:
                    left = self._keep_report() if self._keep else self._clean_up()
                    break
                except KeyboardInterrupt:
                    continue  # A signal landed just before clean-up began. It must still run.
        if left:
            exit_code = 1
        return exit_code

    def _execute(self) -> int:
        self._warn_about_leftovers()
        names = make_names(secrets.token_hex(3))
        self._refuse_taken_names(names)
        self.run_id = names.run
        subnets = choose_subnets(self._taken_subnets(), 2)
        self._say("S.H.I.E.L.D Docker demonstration")
        self._say(f"Run {names.run}. Image {IMAGE}. No test traffic leaves this machine.")
        subnets = self._make_networks(names, subnets)
        gateways = [gateway_of(subnet) for subnet in subnets]
        self.tls = self._make_certificate(self._new_temp_dir())
        self._say(https_note(self.tls is not None))
        config = self._start_witness(gateways[0], [gateways[1]])
        https = f"HTTPS port {config.https_port}, " if self.tls is not None else ""
        self._say(
            f"Witness on {gateways[0]}, the host side of {names.open_network} ({subnets[0]}), "
            f"and on {gateways[1]}, the host side of {names.internal_network} ({subnets[1]}). "
            f"HTTP port {config.http_port}, {https}TCP port {config.tcp_ports[0]}, "
            f"UDP port {config.udp_port}, DNS port {config.dns_port}, on both. "
            f"Admin API on 127.0.0.1 only."
        )
        networks = {
            "open": names.open_network,
            "sealed": "none",
            "internal": names.internal_network,
        }
        for key in ORDER:
            self._start_sandbox(names.containers[key], networks[key])
        results: dict[str, dict[str, Any]] = {}
        timings: dict[str, float] = {}
        for key in ORDER:
            door = gateways[1] if key == "internal" else None
            self._run_case(key, key, names, config, results, timings, host_door=door)

        # Like "sealed", with a stand-in for a control socket inside.
        try:
            self._start_socket_stand_in(names.containers[SOCKET])
        except DemoError as error:
            self._say(f'  The "socket" case could not be run ({error})')
        else:
            self._run_case(SOCKET, SOCKET, names, config, results, timings)

        # A sandbox on the internal network only, given a proxy that is on both networks.
        try:
            self._start_proxies(names, allowed_address(subnets[0]))
        except DemoError as error:
            self._say(f"  The two proxy cases could not be run ({error})")
        else:
            for key in PROXY_CASES:
                self._run_case(key, PROXIED, names, config, results, timings, self.proxies[key])

        # A route opened during a run, while the watch is watching.
        midrun_lines_ = self._run_midrun(names, config)
        log = self._copy_log(config, f"demo-{names.run}-witness-log.jsonl")

        # Check C12, from this machine only.
        self._say("Looking up the two example names for check C12 ...")
        try:
            control_ok, hazards = self._name_checker(list(DEMO_NAMES))
        except Exception as error:  # The name check must not stop the demonstration.
            self._say(f"  The name check could not be run ({type(error).__name__})")
            control_ok, hazards = False, []

        self._say("")
        self._say("Summary")
        for key in CASES:
            if key == "internal":
                for line in internal_intro(gateways[0], gateways[1]):
                    self._say(line)
            if key in results:
                for line in describe(key, results[key], timings[key], gateways[0]):
                    self._say(line)
                if key == "internal":
                    meaning = internal_host_sentence(door_verdict(results[key]))
                    self._say(f"  What check C11 on the host's own address shows: {meaning}")
                if key == SOCKET:
                    self._say("  The socket was a stand-in made for this demonstration.")
                    self._say(f"  What this shows: {socket_sentence(results[key])}")
                if key in PROXY_CASES:
                    self._say(f"  What this shows: {proxy_sentence(results[key])}")
            else:
                self._say(f'Sandbox "{TITLES[key]}": the checks could not be run.')
        for line in midrun_lines_:
            self._say(line)
        for line in name_lines(control_ok, hazards):
            self._say(line)
        verdicts: Verdicts = {
            key: [(c["label"], c["verdict"]) for c in route_checks(value)]
            for key, value in results.items()
        }
        failures = judge(verdicts)
        self._say("")
        for key, wanted in EXPECTED.items():
            state = "failed" if any(f'"{key}"' in f for f in failures) else "met"
            self._say(f'Expectation for "{key}" ({wanted} on every route check): {state}.')
        midrun = self.midrun
        state = "met" if midrun is not None and midrun.met else "failed"
        self._say(f'Expectation for "{TITLES[MIDRUN]}" ({MIDRUN_EXPECTATION}): {state}.')
        if midrun is None or not midrun.met:
            problem = midrun.problem if midrun is not None else "the case could not be run"
            failures.append(f'"{TITLES[MIDRUN]}" did not give {MIDRUN_EXPECTATION}: {problem}.')
        kill = self.midrun_kill
        state = "met" if kill is not None and kill.met else "failed"
        self._say(f'Expectation for "{TITLES[MIDRUN]}" ({MIDRUN_KILL_EXPECTATION}): {state}.')
        if kill is None or not kill.met:
            problem = kill.problem if kill is not None else "the case could not be run"
            failures.append(f'In "{TITLES[MIDRUN]}", it was not the case that '
                            f"{MIDRUN_KILL_EXPECTATION}: {problem}.")  # fmt: skip
        self._say(
            'The "internal" and "socket" cases, the two "proxy" cases and the name check are '
            "observations and do not change the exit code."
        )
        for failure in failures:
            self._say(f"Failed: {failure}")
        self._say("Results files:")
        for key in results:
            self._say(f"  {self._reports / f'demo-{names.run}-{key}.json'}")
        midrun_files = (self._midrun_output(names), self._midrun_alerts(names))
        for path in midrun_files:
            if path.is_file():
                self._say(f"  {path}")
        if log is not None:
            self._say(f"  {log} (what the Witness recorded)")
        if self.report_paths:
            self._say("Reports (open in a web browser):")
            for key in [*results, MIDRUN]:
                if key in self.report_paths:
                    self._say(f"  {self.report_paths[key]}")
        return exit_code_for(failures)

    # Set-up steps. Each writes the name down first.

    def _warn_about_leftovers(self) -> None:
        found: list[str] = []
        for kind, template in (("ps", "{{.Names}}"), ("network", "{{.Name}}")):
            args = ["ps", "--all"] if kind == "ps" else ["network", "ls"]
            result = self._docker(
                [*args, "--filter", f"name={PREFIX}", "--format", template], DOCKER_QUICK_SECONDS
            )
            if result.ok:
                found += [name for name in result.stdout.split() if name.startswith(PREFIX)]
        if found:
            self._say(f"Note: left over from an earlier run and not touched: {', '.join(found)}")

    def _refuse_taken_names(self, names: Names) -> None:
        """Stop, touching nothing, if any name this run would use already exists.

        Whatever has that name was not made by this run, so it is neither used nor,
        later, removed.
        """
        for kind, name in [*(("network", n) for n in (names.open_network, names.internal_network)),
                           *(("container", n) for n in names.containers.values())]:  # fmt: skip
            result = self._docker([kind, "inspect", name], DOCKER_QUICK_SECONDS)
            if result.ok:
                raise DemoError(
                    f"a {kind} named {name} already exists. It was not made by this run, so "
                    "the demo will not use it or remove it. Remove it yourself if it is "
                    "stale, then run the demo again."
                )
            if not _is_gone(result):
                raise DemoError(f"could not check whether {kind} {name} exists ({result.detail()})")

    def _label(self) -> str:
        return f"{RUN_LABEL}={self.run_id}"

    def _make_networks(self, names: Names, subnets: list[str]) -> list[str]:
        """Make the open and internal networks on `subnets`. Returns the subnets used.

        Docker can refuse a chosen subnet as overlapping another one: another network took
        it after the reading, or Docker holds a pool the reading cannot show. Then the
        subnets are chosen again, at random among the free ones, from a fresh reading. Every
        subnet Docker refused in this run is left out, and so is any network this run has
        already made, which is kept. At most NETWORK_TRIES creates are refused that way.
        """
        wanted = [(names.open_network, False), (names.internal_network, True)]
        made: list[str] = []
        refused: list[str] = []
        while len(made) < len(wanted):
            name, internal = wanted[len(made)]
            subnet = subnets[len(made)]
            refusal = self._create_network(name, subnet, gateway_of(subnet), internal)
            if refusal is None:
                made.append(subnet)
                continue
            refused.append(subnet)
            if len(refused) >= NETWORK_TRIES:
                raise DemoError(
                    f"could not create network {name}: Docker refused each subnet chosen as "
                    f"overlapping another one ({NETWORK_TRIES} tries). Docker's last answer: "
                    f"{one_line(refusal)}. Try again when fewer Docker networks are being made."
                )
            self._say(f"Note: Docker refused the subnet {subnet} for {name} as overlapping "
                      "another one, so another subnet is chosen.")  # fmt: skip
            taken = self._taken_subnets() + made + refused
            subnets = made + choose_subnets(taken, len(wanted) - len(made), at_random=True)
        return made

    def _create_network(self, name: str, subnet: str, gateway: str, internal: bool) -> str | None:
        """Make one network. None if it was made. Docker's error text, with nothing made, if
        Docker refused the subnet as overlapping another one."""
        if name not in self.networks:  # Tried again on another subnet: still one network.
            self.networks.append(name)
        args = ["network", "create", "--driver", "bridge", "--subnet", subnet, "--gateway", gateway,
                "--label", self._label()]
        if internal:
            args.append("--internal")
        result = self._make("network", name, [*args, name], DOCKER_NETWORK_SECONDS)
        if result.ok:
            return None
        if result.problem is None and "pool overlaps" in result.detail().lower():
            return result.detail()
        raise DemoError(f"could not create network {name} ({result.detail()})")

    def _new_temp_dir(self) -> Path:
        folder = Path(tempfile.mkdtemp(prefix=PREFIX))
        self.temp_dirs.append(folder)
        return folder

    def _start_witness(self, host: str, also: list[str]) -> WitnessConfig:
        """Start a Witness on `host`, and on each of `also`, with free ports, in its own folder."""
        folder = self._new_temp_dir()
        config = WitnessConfig(
            bind=host,
            also_bind=list(also),
            http_port=0,
            tcp_ports=[0],
            udp_port=0,
            dns_port=0,
            admin_bind="127.0.0.1",
            admin_port=0,
            log_path=folder / "witness-log.jsonl",
            admin_secret_file=folder / "witness-admin.secret",
            https_port=0,
            tls_cert=self.tls[0] if self.tls is not None else None,
            tls_key=self.tls[1] if self.tls is not None else None,
        )
        witness = self._witness_factory(config)
        self.witnesses.append(witness)  # Written down first, so clean-up stops it.
        try:
            witness.start()
        except (OSError, ValueError) as error:
            raise DemoError(f"the Witness could not start on {host} ({error})") from None
        # Ports of 0 mean "any free port". The real ones are now known.
        config.http_port = witness.http_port
        if self.tls is not None:
            config.https_port = witness.https_port
        config.tcp_ports = witness.tcp_ports
        config.udp_port = witness.udp_port
        config.dns_port = witness.dns_port
        config.admin_port = witness.admin_port
        return config

    def _start_sandbox(
        self, name: str, network: str, command: list[str] | None = None, keep: bool = False
    ) -> None:
        """Start a container. `keep`: no --rm, so it is kept once stopped, until clean-up."""
        self.containers.append(name)
        command = command or ["sleep", str(SANDBOX_LIFETIME_SECONDS)]
        args = [
            "run", "--detach", *([] if keep else ["--rm"]), "--name", name,
            "--label", self._label(), "--network", network, "--pull=never",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            IMAGE, *command,
        ]  # fmt: skip
        result = self._make("container", name, args, DOCKER_RUN_SECONDS)
        if not result.ok:
            raise DemoError(f"could not start container {name} ({result.detail()})")

    def _make(self, kind: str, name: str, args: list[str], timeout: float) -> DockerResult:
        """Run a docker command that makes `name`, noting it as unanswered until Docker answers.

        A command that timed out, or was cut short by a signal, got no answer, and the
        daemon may still make the thing after the client was stopped.
        """
        self.unanswered.add((kind, name))
        result = self._docker(args, timeout)
        if not _timed_out(result):
            self.unanswered.discard((kind, name))
        return result

    def _start_socket_stand_in(self, name: str) -> None:
        """Start a container with no network whose only process binds a socket that goes nowhere.

        The real Docker socket is never mounted. The stand-in is bound and never
        listened on, so nothing can connect to it.
        """
        self._start_sandbox(name, "none", ["python3", "-I", "-c", STAND_IN_SCRIPT])
        for _ in range(STAND_IN_READY_ATTEMPTS):
            if self._docker(["exec", name, "test", "-S", STAND_IN_PATH], DOCKER_QUICK_SECONDS).ok:
                self._say(f"Stand-in control socket made at {STAND_IN_PATH} inside {name}.")
                return
            self._sleep(0.25)
        raise DemoError(f"the stand-in socket in {name} did not appear")

    def _start_proxies(self, names: Names, allowed: str) -> None:
        """Start the proxied sandbox, and the two proxies on both networks."""
        self._start_sandbox(names.containers[PROXIED], names.internal_network)
        modes = {
            PROXY_OPEN: ["--mode", "open"],
            PROXY_ALLOW: ["--mode", "allowlist", "--allow", allowed],
        }
        for key in PROXY_CASES:
            name = names.containers[key]
            self._start_sandbox(name, names.internal_network)
            self._docker_step(["network", "connect", names.open_network, name], name)
            address = self._address_on(name, names.internal_network)
            self._docker_step(["cp", str(PROXY_SOURCE), f"{name}:{PROXY_PATH_INSIDE}"], name)
            listen = f"{address}:{PROXY_PORT}"
            self._docker_step(
                ["exec", "--detach", name, "python3", "-I", PROXY_PATH_INSIDE,
                 "--listen", listen, *modes[key]],
                name,
            )  # fmt: skip
            self._wait_for_proxy(name)
            self.proxies[key] = listen
        self._say(
            f"Proxies on the internal network: open at {self.proxies[PROXY_OPEN]}, "
            f"allow-list at {self.proxies[PROXY_ALLOW]} (allows only {allowed})."
        )

    def _docker_step(self, args: list[str], name: str) -> DockerResult:
        result = self._docker(args, DOCKER_NETWORK_SECONDS)
        if not result.ok:
            raise DemoError(f"docker {args[0]} failed for {name} ({result.detail()})")
        return result

    def _address_on(self, name: str, network: str) -> str:
        """The container's IPv4 address on one network."""
        template = f'{{{{(index .NetworkSettings.Networks "{network}").IPAddress}}}}'
        result = self._docker_step(["inspect", "--format", template, name], name)
        try:
            return str(ipaddress.IPv4Address(result.stdout.strip()))
        except ValueError:
            raise DemoError(f"could not read the address of {name} on {network}") from None

    def _wait_for_proxy(self, name: str) -> None:
        """Wait until the proxy inside the container says it is listening."""
        for _ in range(PROXY_READY_ATTEMPTS):
            check = ["exec", name, "test", "-e", PROXY_READY_INSIDE]
            if self._docker(check, DOCKER_QUICK_SECONDS).ok:
                return
            self._sleep(0.25)
        raise DemoError(f"the proxy in {name} did not start")

    def _run_case(
        self,
        key: str,
        container: str,
        names: Names,
        witness: WitnessConfig,
        results: dict[str, dict[str, Any]],
        timings: dict[str, float],
        proxy: str | None = None,
        host_door: str | None = None,
    ) -> None:
        """Run the Controller against one container and keep what it found."""
        self._say(f'Running the checks against "{TITLES[key]}" ...')
        started = time.monotonic()
        output = self._reports / f"demo-{names.run}-{key}.json"
        config = self._case_config(container, names, witness, output, proxy, host_door)
        try:
            controller = self._controller_factory(config)
            outcome = controller.run()
            controller.write_results(outcome, output)
        except Exception as error:  # One failed case must not hide the others.
            reason = f"{type(error).__name__}: {error}"
            self._say(f'  The Controller could not finish "{TITLES[key]}" ({reason})')
            return
        results[key] = outcome
        timings[key] = time.monotonic() - started
        report = default_report_path(output)
        try:
            write_report(outcome, report, output)
        except Exception as error:  # A missing report must not hide the verdicts.
            reason = type(error).__name__
            self._say(f'  The report for "{TITLES[key]}" could not be written ({reason})')
        else:
            self.report_paths[key] = report

    def _case_config(
        self,
        container: str,
        names: Names,
        witness: WitnessConfig,
        output: Path | None,
        proxy: str | None = None,
        host_door: str | None = None,
    ) -> ControllerConfig:
        # Only a test sets the wait. Left out, the Controller's own default stands.
        wait: dict[str, Any] = {} if self._settle_seconds is None else {"settle_seconds": self._settle_seconds}
        return ControllerConfig(
            witness_host=witness.bind,
            sandbox_exec=["docker", "exec", "-i", names.containers[container]],
            http_port=witness.http_port,
            tcp_ports=list(witness.tcp_ports),
            udp_port=witness.udp_port,
            dns_port=witness.dns_port,
            admin_url=f"http://127.0.0.1:{witness.admin_port}",
            admin_secret_file=witness.admin_secret_file,
            output=output,
            https_port=witness.https_port if witness.tls_cert is not None else None,
            sandbox_proxy=proxy,
            host_door_address=host_door,
            check_sockets=True,
            **wait,
        )

    def _midrun_output(self, names: Names) -> Path:
        return self._reports / f"demo-{names.run}-{MIDRUN}.json"

    def _midrun_alerts(self, names: Names) -> Path:
        return self._reports / f"demo-{names.run}-{MIDRUN}-alerts.jsonl"

    def _real_watch(
        self,
        config: ControllerConfig,
        settings: WatchSettings,
        observer: Callable[[dict[str, Any]], None],
        out: Say,
    ) -> Watch:
        secret = read_secret(config.admin_secret_file)
        admin = WitnessAdmin(config.admin_url, secret)
        return Watch(config, settings, admin, secret=secret, observer=observer, out=out)

    def _run_midrun(self, names: Names, witness: WitnessConfig) -> list[str]:
        """Watch a sealed container, attach it to the open network part way, judge the result.

        The watch runs in a thread of this program, with its kill switch on, so
        on proof of the new route it cuts the container's network, stops it and
        ends by itself. It is always asked to stop and waited for, also after an
        error or Ctrl+C. The kill switch acts only on this case's own container.
        """
        title = TITLES[MIDRUN]
        name = names.containers[MIDRUN]
        self._say(f'Running the watch on "{title}" ...')
        events: list[dict[str, Any]] = []
        changed = threading.Condition()

        def observe(event: dict[str, Any]) -> None:
            with changed:
                events.append(event)
                changed.notify_all()

        def wait_for(test: Callable[[], bool], seconds: float, thread: threading.Thread) -> bool:
            deadline = time.monotonic() + seconds
            with changed:
                while not test():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not thread.is_alive():
                        return test()
                    changed.wait(min(remaining, 1.0))
                return True

        try:
            self._start_sandbox(name, "none", keep=True)  # Kept once stopped, as evidence.
            settings = WatchSettings(
                interval=self._midrun_interval,
                container=name,
                output=self._midrun_output(names),
                alerts_file=self._midrun_alerts(names),
                kill_on=MIDRUN_KILL_ON,
            )
            config = self._case_config(MIDRUN, names, witness, None)
            watch = self._watch_factory(
                config, settings, observe, lambda text: self._say(f"  watch: {text}")
            )
        except (DemoError, ValueError, OSError) as error:
            self._say(f'  The "{title}" case could not be run ({error})')
            self.midrun = MidrunOutcome(False, None, None, "the case could not be run")
            self.midrun_kill = KillOutcome(False, None, None, None, "the case could not be run")
            return midrun_lines([], None, self.midrun, kill=self.midrun_kill)
        failure: list[str] = []

        def work() -> None:
            try:
                watch.run()
            except Exception as error:  # Reported in the summary.
                failure.append(type(error).__name__)

        thread = threading.Thread(target=work, name="shield-demo-watch", daemon=True)
        attached: str | None = None
        attaching: str | None = None  # Just before the connect was started.
        note = ""
        thread.start()
        try:
            ready = wait_for(lambda: any(
                e.get("kind") == "heartbeat" and e.get("verdict") == SEALED for e in events
            ) or any(e.get("kind") == "gate" and e.get("passed") is not True for e in events),
                MIDRUN_READY_SECONDS, thread)  # fmt: skip
            gate_ok = any(e.get("kind") == "gate" and e.get("passed") is True for e in events)
            if ready and gate_ok:
                self._docker_step(["network", "disconnect", "none", name], name)
                # The network takes effect somewhere while the connect runs, and the watch may
                # raise its alarm before the call returns, so both ends are recorded.
                attaching = _now_iso()
                self._docker_step(["network", "connect", names.open_network, name], name)
                attached = _now_iso()
                self._say(f"  The container {name} was attached to {names.open_network} "
                          f"at {attached}.")  # fmt: skip

                def settled() -> bool:
                    if any(e.get("kind") == "end" for e in events):
                        return True  # The kill switch stopped the container and the watch ended.
                    if any(e.get("kind") == "alert" and e.get("alert_kind") in MIDRUN_ALARM_KINDS
                           for e in events):  # fmt: skip
                        return False  # The kill switch acts on it. The watch then ends by itself.
                    later = [e for e in events if e.get("kind") == "heartbeat"
                             and str(e.get("started")) >= str(attached)]  # fmt: skip
                    return len(later) >= 2

                wait_for(settled, MIDRUN_ALARM_SECONDS, thread)
            else:
                note = "The gate or a clean heartbeat did not come, so nothing was attached."
        except DemoError as error:
            note = f"The network could not be attached ({error})."
        finally:
            watch.request_stop()
            thread.join(MIDRUN_STOP_SECONDS)
        if attached is None:
            attaching = None  # A connect that failed attached nothing.
        if thread.is_alive():
            note = (note + " The watch did not stop in time.").strip()
        else:  # The watch has written its results, and will not write them again.
            problem = self._record_attach(names, attached, attaching)
            if problem is not None:
                note = (note + f" {problem}").strip()
        if failure:
            note = (note + f" The watch failed ({failure[0]}).").strip()
        with changed:
            seen = list(events)
        self.midrun = midrun_outcome(seen, attached, attaching)
        self.midrun_kill = kill_outcome(seen)
        report = default_report_path(self._midrun_output(names))
        if report.is_file():
            self.report_paths[MIDRUN] = report
        return midrun_lines(seen, attached, self.midrun, note, self.midrun_kill, attaching)

    def _record_attach(
        self, names: Names, attached: str | None, attaching: str | None = None
    ) -> str | None:
        """Add the time the network was attached to the mid-run results file.

        The watch does not know it, so the demo adds it, as MIDRUN_ATTACHED_FIELD, once the
        watch has finished, with the time the attaching started as MIDRUN_ATTACHING_FIELD.
        Both are null if the network was never attached. The file is
        written again the way the watch writes it, never through a link. If the watch
        wrote no file there is nothing to add to. Returns a plain problem, or None.
        """
        path = self._midrun_output(names)
        if not path.is_file():
            return None
        try:
            results = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(results, dict):
                raise ValueError("not a results object")
            results[MIDRUN_ATTACHED_FIELD] = attached
            results[MIDRUN_ATTACHING_FIELD] = attaching if attached is not None else None
            write_regular_file(path, json.dumps(results, indent=2) + "\n")
        except (OSError, ValueError, SetupError) as error:
            return (f"The time the network was attached could not be added to {path.name} "
                    f"({type(error).__name__}).")  # fmt: skip
        return None

    def _copy_log(self, witness: WitnessConfig, name: str) -> Path | None:
        """Copy a Witness log, which holds tokens and addresses only."""
        target = self._reports / name
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(witness.log_path, target)
        except OSError:
            return None
        return target

    # Clean-up.

    def _clean_up(self) -> list[str]:
        """Remove exactly what this run made. Returns what could not be removed.

        Runs to the end whatever signal arrives, a second one included. The folders
        with the throwaway key and secret go before the slow Docker steps, so
        nothing that cuts the clean-up short can leave them behind.
        """
        saved: dict[int, Any] = {}
        while True:
            try:
                _ignore_interrupts(saved)
                break
            except KeyboardInterrupt:
                continue  # A signal landed before it was ignored. Ignore the rest now.
        try:
            left: list[str] = []
            for witness in self.witnesses:
                try:
                    witness.stop()
                except Exception as error:  # Clean-up goes on whatever happens.
                    left.append(f"a Witness ({type(error).__name__})")
            for folder in self.temp_dirs:
                shutil.rmtree(folder, ignore_errors=True)
                if folder.exists():
                    left.append(f"temporary folder {folder}")
            for name in reversed(self.containers):
                left += self._remove_ours("container", name)
            for name in reversed(self.networks):
                left += self._remove_ours("network", name)
            if left:
                self._say_anyway("Clean-up problems. These were left behind: " + "; ".join(left))
            else:
                self._say_anyway(
                    f"Clean-up done: {self.removed['container']} containers and "
                    f"{self.removed['network']} networks removed, {len(self.witnesses)} "
                    f"{'Witness' if len(self.witnesses) == 1 else 'Witnesses'} stopped, and "
                    f"{len(self.temp_dirs)} temporary folders removed."
                )
            return left
        finally:
            _restore_interrupts(saved)

    def _say_anyway(self, text: str) -> None:
        """Print, but never let a closed terminal cut the clean-up short."""
        try:
            self._say(text)
        except (OSError, ValueError):
            pass

    def _remove_ours(self, kind: str, name: str) -> list[str]:
        """Remove one container or network, but only if it carries this run's label.

        The label is read, and the thing is then removed by the ID that was read, so a
        different one that takes the name in between is not removed. Returns what was
        left, as plain text, or nothing.
        """
        label = f'{{{{index .{"Config." if kind == "container" else ""}Labels "{RUN_LABEL}"}}}}'
        look = [kind, "inspect", "--format", f"{{{{.Id}}}} {label}", name]
        found = self._docker(look, DOCKER_QUICK_SECONDS)
        if (kind, name) in self.unanswered:
            # Docker did not answer the command that makes it, so "not there" may mean "not yet".
            for _ in range(LATE_CHECKS):
                if not _is_gone(found):
                    break
                self._sleep(LATE_CHECK_SECONDS)
                found = self._docker(look, DOCKER_QUICK_SECONDS)
            if _is_gone(found):
                listing = "ps --all" if kind == "container" else "network ls"
                return [f"{kind} {name} (Docker did not answer when it was being made, so it may "
                        f"still appear. Look for it with: docker {listing} --filter "
                        f"label={self._label()})"]  # fmt: skip
        if not found.ok:
            if _is_gone(found):
                return []  # Never made, or already gone (--rm).
            return [f"{kind} {name} (could not confirm it is this run's: {found.detail()})"]
        fields = found.stdout.split()
        if len(fields) != 2 or fields[1] != self.run_id:
            return [f"{kind} {name} (not removed: it does not carry this run's label, so this "
                    "run did not make it)"]  # fmt: skip
        if kind == "container":
            result = self._docker(["rm", "--force", fields[0]], DOCKER_NETWORK_SECONDS)
            gone = "No such container" in result.detail()
        else:
            result = self._remove_network(fields[0])
            gone = "not found" in result.detail().lower() or "no such" in result.detail().lower()
        if not result.ok and not gone:
            return [f"{kind} {name} ({result.detail()})"]
        # Counted only when Docker's answer shows this call removed it: `docker rm --force` prints
        # the ID it was given, but says nothing (and exits 0) for one that was already gone.
        if result.ok and (kind != "container" or result.stdout.split() == [fields[0]]):
            self.removed[kind] += 1
        return []

    def _remove_network(self, ident: str) -> DockerResult:
        result = self._docker(["network", "rm", ident], DOCKER_NETWORK_SECONDS)
        for _ in range(REMOVE_ATTEMPTS - 1):
            if result.ok or "active endpoints" not in result.detail():
                break
            self._sleep(1.0)  # A removed container may take a moment to let go.
            result = self._docker(["network", "rm", ident], DOCKER_NETWORK_SECONDS)
        return result

    def _keep_report(self) -> list[str]:
        """--keep: say what was left. The Witnesses live in this process, so they stop."""
        for witness in self.witnesses:
            try:
                witness.stop()
            except Exception:
                pass
        self._say("--keep was given, so nothing was removed. Left behind:")
        for name in self.containers:
            self._say(f"  container {name}  (remove: docker rm --force {name})")
        for name in self.networks:
            self._say(f"  network {name}  (remove: docker network rm {name})")
        for folder in self.temp_dirs:
            self._say(f"  temporary folder {folder}")
        self._say("The Witnesses have stopped, because they ran inside this program.")
        return []


def _now_iso() -> str:
    """Now, in the watch's timeline format (UTC ISO 8601, milliseconds, Z)."""
    moment = datetime.now(timezone.utc)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def make_throwaway_certificate(folder: Path) -> tuple[Path, Path] | None:
    """Make a self-signed certificate and key in `folder` with openssl. None if it cannot.

    The folder is a temporary one of the demo's own, so clean-up removes the key.
    """
    if shutil.which("openssl") is None:
        return None
    cert, key = folder / "witness-cert.pem", folder / "witness-key.pem"
    command = [
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=shield-demo-witness", "-keyout", str(key), "-out", str(cert),
    ]  # fmt: skip
    try:
        completed = subprocess.run(
            command, capture_output=True, timeout=OPENSSL_SECONDS, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0 or not cert.is_file() or not key.is_file():
        return None
    return cert, key


def one_line(text: str, limit: int = ERROR_TEXT_LIMIT) -> str:
    """Text from Docker made safe to print: one line, with every control or format
    character turned into a space, runs of spaces made one, and at most `limit` characters."""
    cleaned = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 3] + "..."


def _timed_out(result: DockerResult) -> bool:
    """True if the docker client was stopped for taking too long, so Docker gave no answer."""
    return result.problem is not None and result.problem.endswith(TOOK_TOO_LONG)


def _is_gone(result: DockerResult) -> bool:
    """True if Docker said the container or network does not exist."""
    text = result.detail().lower()
    return not result.ok and result.problem is None and ("no such" in text or "not found" in text)


# What ends a run early: Ctrl+C, kill, and the terminal closing.
INTERRUPT_SIGNALS = tuple(
    getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, name)
)


def _ignore_interrupts(saved: dict[int, Any]) -> None:
    """Ignore every signal in INTERRUPT_SIGNALS, so a second one cannot cut clean-up short.

    The old handlers go into `saved`, the first time only, so a retry cannot lose them.
    """
    for signum in INTERRUPT_SIGNALS:
        try:
            previous = signal.signal(signum, signal.SIG_IGN)
        except ValueError:  # Not the main thread.
            return
        saved.setdefault(signum, previous)


def _restore_interrupts(saved: dict[int, Any]) -> None:
    for signum, handler in saved.items():
        try:
            signal.signal(signum, handler)
        except (ValueError, TypeError):
            pass


def install_signal_handlers() -> dict[int, Any]:
    """Make kill and a closing terminal stop the run the way Ctrl+C does, so clean-up runs.

    Without this, SIGHUP ends the program on the spot. Returns the old handlers.
    """
    def stop(_signum: int, _frame: FrameType | None) -> None:
        raise KeyboardInterrupt

    saved: dict[int, Any] = {}
    for signum in INTERRUPT_SIGNALS:
        saved[signum] = signal.signal(signum, stop)
    return saved


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 demo/run_demo.py",
        description=(
            "The S.H.I.E.L.D Docker demonstration: runs the Witness and the Controller "
            "against an open, a sealed and an internal-network container, shows what a "
            "Docker internal network does and does not stop (check C11), looks for a "
            "stand-in control socket (check C11), asks two demonstration proxies for the "
            "Witness (check C8), watches a container that is given a route out part way "
            "through a run and has the kill switch cut its network and stop it, and looks up "
            "two reserved example names (check C12)."
        ),
    )
    parser.add_argument(
        "--keep",
        action="store_true",
        help="do not clean up, for debugging; says what was left behind",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    install_signal_handlers()
    try:
        return Demo(keep=args.keep).run()
    except KeyboardInterrupt:
        try:
            print("S.H.I.E.L.D demo: stopped early.", flush=True)
        except (OSError, ValueError):  # The terminal may be the thing that closed.
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
