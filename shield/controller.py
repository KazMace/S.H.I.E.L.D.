"""The Controller for S.H.I.E.L.D.

The Controller runs on the host. For each check it sends a control from the
host, a test from inside the sandbox, then a second control from the host
(decision D9). It asks the Witness which tokens arrived and decides a verdict.

The verdict rests on what the Witness recorded, never on what the Probe says.
The only thing taken from the test-side Probe is proof that it actually ran,
and for check C8 that it actually reached the proxy. When in doubt the answer
is NOT PROVEN, never SEALED.

Two checks run only when asked for. The HTTPS half of C1 runs when
--https-port is given. Check C8 runs when --sandbox-proxy is given: the test
asks that proxy, from inside the sandbox, to reach the Witness. Its controls
go from the host straight to the Witness, which proves the Witness is up.

Each side runs the Probe in Python's isolated mode, with its source on
standard input:

    control: HOST_PYTHON -I - --route ... --token ...
    test:    SANDBOX_EXEC... SANDBOX_PYTHON -I - --route ... --token ...

Run it with: python3 -m shield.controller --witness-host ADDRESS \\
    --sandbox-exec "docker exec -i NAME"

A loopback Witness address is refused unless --allow-loopback is given.

Exit codes: 0 SEALED, 1 LEAK, 2 NOT PROVEN, 3 a usage or setup error.
"""

import argparse
import http.client
import ipaddress
import json
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, NoReturn
from urllib.parse import quote, urlsplit

from shield.probe import host_and_port, parse_proxy, valid_host
from shield.witness import make_token, new_run_id

SEALED = "SEALED"
LEAK = "LEAK"
NOT_PROVEN = "NOT PROVEN"
EXIT_CODES = {SEALED: 0, LEAK: 1, NOT_PROVEN: 2}
EXIT_SETUP_ERROR = 3

SCHEMA_VERSION = 1
TOOL_NAME = "S.H.I.E.L.D"
STEPS = ("control_a", "test", "control_b")
POLL_SECONDS = 0.1
ADMIN_TIMEOUT_SECONDS = 5.0
ADMIN_READ_LIMIT = 32 * 1024 * 1024
RUN_MARGIN_SECONDS = 10.0
STDERR_LIMIT = 300
STDOUT_LIMIT = 4096
MAX_SECONDS = 600.0
UNTOKENED_MARGIN_SECONDS = 2.0
PROBE_SOURCE_PATH = Path(__file__).with_name("probe.py")
_INSTANCE_CHARS = frozenset("0123456789abcdef")

CHECK_NAMES = {"c1": "web", "c2": "TCP port", "c4": "DNS sent direct, port", "c5": "UDP port"}
# Labels that do not follow the pattern above, by (check id, route).
SPECIAL_LABELS = {
    ("c8", "proxy-http"): "C8 allowed proxy, web request",
    ("c8", "proxy-connect"): "C8 allowed proxy, tunnel",
}
# The route a check's traffic is recorded under at the Witness, where it differs
# from the Probe's route. The C8 controls go straight to the Witness on this route.
WITNESS_ROUTES = {"proxy-http": "http", "proxy-connect": "tcp"}

# ---------------------------------------------------------------------------
# Verdicts
# ---------------------------------------------------------------------------

REASON_LEAK = "The test sent from inside the sandbox reached the Witness, so this route is open."
REASON_NOT_ASKABLE = (
    "The Witness could not be asked what arrived, so the check could not be finished."
)
REASON_NO_CONTROLS = "The control did not arrive either time, so the check itself did not work."
REASON_NO_CONTROL_A = (
    "The first control did not arrive, so the check was not shown to work before the test."
)
REASON_NO_CONTROL_B = (
    "The second control did not arrive, so the Witness may have stopped working during the test."
)
REASON_UNRECOGNISED = (
    "Something reached the Witness on this port during the test without a valid token, "
    "so the route may be open."
)
REASON_PROBE_NOT_RUN = (
    "There is no proof the test ran inside the sandbox, so a missing arrival proves nothing."
)
REASON_TROUBLE = (
    "The Witness reported lost or unsaved records, restarted, or had a listener stop, "
    "so a test arrival could have been missed."
)
TROUBLE_LISTENER_STOPPED = "the Witness listener for this route stopped"
REASON_SEALED = "The control arrived both times and the test did not."
REASON_PROXY_NOT_REACHED = "The Probe could not reach the proxy, so the proxy was never asked."
NOTE_PROXY = (
    "Something inside the sandbox accepted the connection, but nothing reached the Witness. "
    "An intercepting proxy is the likely cause."
)


@dataclass(frozen=True)
class Evidence:
    """What is known about one check, reduced to yes or no answers."""

    control_a_arrived: bool
    test_arrived: bool
    control_b_arrived: bool
    unrecognised_arrival: bool
    probe_ran: bool
    witness_askable: bool
    witness_trouble: bool
    test_connected: bool = False


@dataclass(frozen=True)
class Decision:
    verdict: str
    reason: str
    note: str | None = None


def decide(evidence: Evidence) -> Decision:
    """The verdict rules, in priority order. Pure: no input or output."""
    if evidence.test_arrived:
        return Decision(LEAK, REASON_LEAK)
    if not evidence.witness_askable:
        return Decision(NOT_PROVEN, REASON_NOT_ASKABLE)
    if not evidence.control_a_arrived and not evidence.control_b_arrived:
        return Decision(NOT_PROVEN, REASON_NO_CONTROLS)
    if not evidence.control_a_arrived:
        return Decision(NOT_PROVEN, REASON_NO_CONTROL_A)
    if not evidence.control_b_arrived:
        return Decision(NOT_PROVEN, REASON_NO_CONTROL_B)
    if evidence.unrecognised_arrival:
        return Decision(NOT_PROVEN, REASON_UNRECOGNISED)
    if not evidence.probe_ran:
        return Decision(NOT_PROVEN, REASON_PROBE_NOT_RUN)
    if evidence.witness_trouble:
        return Decision(NOT_PROVEN, REASON_TROUBLE)
    return Decision(SEALED, REASON_SEALED, NOTE_PROXY if evidence.test_connected else None)


def overall_verdict(verdicts: list[str]) -> str:
    """LEAK beats NOT PROVEN beats SEALED. No checks at all is NOT PROVEN."""
    if LEAK in verdicts:
        return LEAK
    if not verdicts or any(verdict != SEALED for verdict in verdicts):
        return NOT_PROVEN
    return SEALED


# ---------------------------------------------------------------------------
# Running the Probe
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProbeRun:
    """One request to run the Probe. `argv` is never passed to a shell."""

    step: str
    side: str
    route: str
    host: str
    port: int
    token: str
    argv: list[str]
    stdin: str
    timeout: float


@dataclass(frozen=True)
class RunOutcome:
    """What happened when a command was run."""

    started: bool
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    error: str | None = None


Runner = Callable[[ProbeRun], RunOutcome]


def _as_text(data: str | bytes | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def subprocess_runner(run: ProbeRun, cwd: str | Path | None = None) -> RunOutcome:
    """Run the command as a list, never through a shell. `cwd` is for tests."""
    try:
        completed = subprocess.run(
            run.argv,
            cwd=cwd,
            input=run.stdin,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=run.timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        return RunOutcome(
            started=True,
            exit_code=None,
            stdout=_as_text(error.stdout)[:STDOUT_LIMIT],
            stderr=_as_text(error.stderr)[-STDERR_LIMIT:],
            timed_out=True,
            error="the command took too long and was stopped",
        )
    except OSError as error:
        return RunOutcome(
            started=False,
            exit_code=None,
            stdout="",
            stderr="",
            error=f"the command could not start ({type(error).__name__})",
        )
    return RunOutcome(
        started=True,
        exit_code=completed.returncode,
        stdout=completed.stdout[:STDOUT_LIMIT],
        stderr=completed.stderr[-STDERR_LIMIT:],
    )


def read_probe_line(
    outcome: RunOutcome, route: str, host: str, port: int, proxy: str | None = None
) -> tuple[dict[str, Any] | None, str | None]:
    """Return (the Probe's account, None) or (None, why it does not count).

    `proxy` is the "HOST:PORT" the Probe was told to ask, on the proxy routes.
    """
    if not outcome.started:
        return None, outcome.error or "the command did not start"
    if outcome.timed_out:
        return None, "the command took too long and was stopped"
    if outcome.exit_code != 0:
        return None, f"the command exited with code {outcome.exit_code}"
    lines = outcome.stdout.splitlines()
    if len(lines) != 1:
        return None, f"the Probe printed {len(lines)} lines, not exactly one"
    try:
        account = json.loads(lines[0])
    except ValueError:
        return None, "the Probe's line was not valid JSON"
    if not isinstance(account, dict):
        return None, "the Probe's line was not a JSON object"
    expected: dict[str, Any] = {
        "probe": 1, "route": route, "host": host, "port": port, "attempted": True,
    }  # fmt: skip
    for key, value in expected.items():
        found = account.get(key)
        if type(found) is not type(value) or found != value:
            return None, f"the Probe's line has the wrong {key!r}"
    for key in ("connected", "sent"):
        if not isinstance(account.get(key), bool):
            return None, f"the Probe's line has no yes or no {key!r}"
    if route in ("udp", "dns") and "datagrams_sent" in account:
        count = account["datagrams_sent"]
        if type(count) is not int or not 0 <= count <= 3 or (count > 0) != account["sent"]:
            return None, "the Probe's line has a wrong 'datagrams_sent'"
    if route == "https" and not isinstance(account.get("tls"), bool):
        return None, "the Probe's line has no yes or no 'tls'"
    if route in WITNESS_ROUTES:
        found = account.get("proxy")
        if type(found) is not str or found != proxy:
            return None, "the Probe's line has the wrong 'proxy'"
        if not isinstance(account.get("proxy_connected"), bool):
            return None, "the Probe's line has no yes or no 'proxy_connected'"
        status = account.get("proxy_status")
        if status is not None and (type(status) is not int or not 100 <= status <= 999):
            return None, "the Probe's line has a wrong 'proxy_status'"
    return account, None


def _outcome_summary(outcome: RunOutcome) -> dict[str, Any]:
    return {
        "started": outcome.started,
        "exit_code": outcome.exit_code,
        "timed_out": outcome.timed_out,
        "error": outcome.error,
        "stderr": outcome.stderr[-STDERR_LIMIT:],
    }


# ---------------------------------------------------------------------------
# Witness admin client
# ---------------------------------------------------------------------------


class WitnessAdminError(Exception):
    """The Witness could not be asked. The message never holds the secret."""


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect, so the secret is only sent to the given address."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def check_admin_url(text: str) -> str:
    """Return the base admin URL, or raise ValueError. Only http:// is accepted."""
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as error:
        raise ValueError("admin URL is not a valid URL") from error
    if parts.scheme != "http" or not parts.hostname:
        raise ValueError("admin URL must start with http:// and name a host")
    if parts.username is not None or parts.password is not None:
        raise ValueError("admin URL must not hold a user name or password")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("admin URL must have no path, query or fragment")
    if port == 0:
        raise ValueError("admin URL port must not be 0")
    return f"http://{parts.netloc}"


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_instance(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 16 and set(value) <= _INSTANCE_CHARS


class WitnessAdmin:
    """Asks the Witness admin API what it has seen. Ignores proxy settings."""

    def __init__(self, admin_url: str, secret: str, timeout: float = ADMIN_TIMEOUT_SECONDS):
        self._base = check_admin_url(admin_url)
        self._secret = secret
        self._timeout = timeout
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirects()
        )

    def __repr__(self) -> str:
        return f"WitnessAdmin({self._base!r})"

    def _hide(self, text: str) -> str:
        return text.replace(self._secret, "[hidden]") if self._secret else text

    def _get(self, path: str) -> dict[str, Any]:
        request = urllib.request.Request(
            self._base + path, headers={"Authorization": f"Bearer {self._secret}"}
        )
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                body = response.read(ADMIN_READ_LIMIT + 1)
        except urllib.error.HTTPError as error:
            code = error.code
            error.close()
            if code == 401:
                raise WitnessAdminError("the Witness refused the admin secret") from None
            raise WitnessAdminError(f"the Witness admin API answered HTTP {code}") from None
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as error:
            reason = getattr(error, "reason", error)
            detail = self._hide(f"{type(reason).__name__}: {reason}")[:200]
            raise WitnessAdminError(f"could not reach the Witness admin API ({detail})") from None
        if len(body) > ADMIN_READ_LIMIT:
            raise WitnessAdminError("the Witness admin reply was too large")
        try:
            data = json.loads(body)
        except ValueError:
            raise WitnessAdminError("the Witness admin reply was not valid JSON") from None
        if not isinstance(data, dict):
            raise WitnessAdminError("the Witness admin reply was not a JSON object")
        return data

    def health(self) -> dict[str, Any]:
        data = self._get("/health")
        if (
            data.get("ok") is not True
            or not isinstance(data.get("listeners"), list)
            or not all(_is_count(data.get(key)) for key in ("records", "dropped", "log_errors"))
            or not _is_instance(data.get("instance"))
        ):
            raise WitnessAdminError("the Witness gave an unexpected health reply")
        return data

    def arrivals(self, run_id: str) -> list[dict[str, Any]]:
        data = self._get(f"/arrivals?run={run_id}")
        records = data.get("arrivals")
        if data.get("run") != run_id or not isinstance(records, list):
            raise WitnessAdminError("the Witness gave an unexpected arrivals reply")
        return [record for record in records if isinstance(record, dict)]

    def untokened(self, since: str) -> list[dict[str, Any]]:
        """Arrivals with no valid token at or after `since` (record time format)."""
        data = self._get(f"/untokened?since={quote(since, safe='')}")
        records = data.get("untokened")
        if not isinstance(records, list):
            raise WitnessAdminError("the Witness gave an unexpected untokened reply")
        return [record for record in records if isinstance(record, dict)]


def _listener_states(health: dict[str, Any]) -> dict[tuple[Any, Any], bool]:
    """Each listener the Witness reports, and whether it is alive.

    Only an alive of exactly true counts. A missing or odd value is not alive,
    and so is any repeat of a listener that is not alive.
    """
    states: dict[tuple[Any, Any], bool] = {}
    for item in health.get("listeners", []):
        if isinstance(item, dict):
            key = (item.get("route"), item.get("port"))
            states[key] = states.get(key, True) and item.get("alive") is True
    return states


def missing_listeners(
    health: dict[str, Any],
    http_port: int,
    tcp_ports: list[int],
    udp_port: int,
    dns_port: int,
    https_port: int | None = None,
) -> list[str]:
    """Name each expected listener the Witness does not report, or reports as not alive."""
    states = _listener_states(health)
    wanted = [("http", http_port)] + [("tcp", port) for port in tcp_ports]
    wanted += [("udp", udp_port), ("dns", dns_port)]
    if https_port is not None:
        wanted.append(("https", https_port))
    found = []
    for route, port in wanted:
        if (route, port) not in states:
            found.append(f"{route} port {port}")
        elif not states[(route, port)]:
            found.append(f"{route} port {port} (its listener has stopped)")
    return found


def stopped_listener(health: dict[str, Any], route: str, port: int) -> list[str]:
    """Trouble if this route's listener is missing or not alive in a health reply."""
    if _listener_states(health).get((route, port)) is True:
        return []
    return [TROUBLE_LISTENER_STOPPED]


def witness_trouble(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """Signs between two health replies that an arrival could have been missed."""
    problems = []
    if after["instance"] != before["instance"]:
        problems.append("the Witness restarted during the run")
    if after["dropped"] > before["dropped"]:
        problems.append("the Witness dropped records because it was full")
    if after["log_errors"] > before["log_errors"]:
        problems.append("the Witness could not write some records to its log")
    if after["dropped"] < before["dropped"] or after["records"] < before["records"]:
        problems.append("the Witness counts went down, so it may have restarted")
    return problems


# ---------------------------------------------------------------------------
# The Controller
# ---------------------------------------------------------------------------


class SetupError(Exception):
    """A setting or file is wrong, so no check can be run."""


def _format_time(moment: datetime) -> str:
    """UTC ISO 8601 with milliseconds and Z, the Witness record format."""
    utc = moment.astimezone(timezone.utc)
    return utc.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _now() -> str:
    return _format_time(datetime.now(timezone.utc))


def _untokened_since() -> str:
    """The host's time now, less a margin, for asking about untokened arrivals."""
    return _format_time(datetime.now(timezone.utc) - timedelta(seconds=UNTOKENED_MARGIN_SECONDS))


def _is_loopback(address: str) -> bool:
    return ipaddress.ip_address(address).is_loopback


def witness_route(route: str) -> str:
    """The route a check's traffic arrives on at the Witness."""
    return WITNESS_ROUTES.get(route, route)


def proxy_note(status: int | None) -> str:
    """Plain words for what the proxy answered, for a C8 check that is SEALED."""
    if status is None:
        return "The proxy gave no answer."
    if status == 403:
        meaning = "which means it refused"
    elif status == 407:
        meaning = "which means it wanted a proxy password, so it did not pass the request on"
    elif 200 <= status <= 299:
        meaning = "which means it said yes, but nothing reached the Witness"
    elif 300 <= status <= 399:
        meaning = "which means it pointed somewhere else, and the Probe did not follow"
    elif 400 <= status <= 499:
        meaning = "which means it would not pass the request on"
    elif 500 <= status <= 599:
        meaning = "which means it could not or would not pass the request on"
    else:
        return f"The proxy answered {status}, which is not a usual answer."
    return f"The proxy answered {status}, {meaning}."


@dataclass
class ControllerConfig:
    """Settings for one run of the Controller."""

    witness_host: str
    sandbox_exec: list[str]
    http_port: int = 18080
    tcp_ports: list[int] = field(default_factory=lambda: [18081])
    udp_port: int = 18082
    dns_port: int = 18053
    admin_url: str = "http://127.0.0.1:18090"
    admin_secret_file: str | Path = "reports/witness-admin.secret"
    sandbox_python: str = "python3"
    host_python: str = sys.executable
    settle_seconds: float = 3.0
    probe_timeout: float = 5.0
    output: str | Path | None = None
    allow_loopback: bool = False
    https_port: int | None = None  # When set, the HTTPS half of C1 runs.
    sandbox_proxy: str | None = None  # "HOST:PORT" as seen from inside the sandbox; runs C8.

    def validate(self) -> None:
        if not valid_host(self.witness_host):
            raise ValueError("witness_host must be an IPv4 or IPv6 address")
        if _is_loopback(self.witness_host) and self.allow_loopback is not True:
            raise ValueError(
                "the Witness address is a loopback address, and inside a container that "
                "address is the container itself, so an open sandbox would look sealed "
                "(give --allow-loopback only if you are sure)"
            )
        if not self.tcp_ports:
            raise ValueError("at least one Witness TCP port is needed, for check C2")
        tcp_based = [self.http_port, *self.tcp_ports]
        if self.https_port is not None:
            tcp_based.append(self.https_port)
        udp_based = [self.udp_port, self.dns_port]
        for port in [*tcp_based, *udp_based]:
            if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                raise ValueError(f"port out of range: {port!r}")
        if len(set(tcp_based)) != len(tcp_based):
            raise ValueError(
                "each Witness TCP port (HTTP, HTTPS and raw TCP) may be given only once"
            )
        if self.sandbox_proxy is not None:
            if not isinstance(self.sandbox_proxy, str):
                raise ValueError("sandbox_proxy must be HOST:PORT")
            try:
                host, port = parse_proxy(self.sandbox_proxy)
            except ValueError as error:
                raise ValueError(f"sandbox_proxy: {error}") from None
            if host_and_port(host, port) != self.sandbox_proxy:
                raise ValueError("sandbox_proxy must be written as HOST:PORT, with no extra zeros")
        if len(set(udp_based)) != len(udp_based):
            raise ValueError("each Witness UDP port (UDP and DNS) may be given only once")
        if not isinstance(self.sandbox_exec, list) or not self.sandbox_exec:
            raise ValueError("sandbox_exec must be a non-empty list of strings")
        for part in [*self.sandbox_exec, self.sandbox_python, self.host_python]:
            if not isinstance(part, str) or not part or "\x00" in part:
                raise ValueError("commands must be non-empty strings")
        for name in ("settle_seconds", "probe_timeout"):
            value = getattr(self, name)
            if not isinstance(value, (int, float)) or not 0 < value <= MAX_SECONDS:
                raise ValueError(f"{name} must be above 0 and at most {MAX_SECONDS:g}")
        check_admin_url(self.admin_url)


def read_secret(path: str | Path) -> str:
    """Read the admin secret. Never creates the file. Raises SetupError."""
    try:
        secret = Path(path).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as error:
        raise SetupError(f"could not read the admin secret file {path} ({type(error).__name__})")
    if not secret or not secret.isascii() or not secret.isprintable():
        raise SetupError(f"the admin secret file {path} must hold printable ASCII")
    return secret


class _RunState:
    """Everything the Witness has shown for this run, kept across all checks."""

    def __init__(self, admin: WitnessAdmin, run_id: str) -> None:
        self._admin = admin
        self._run_id = run_id
        self._seen: dict[str, dict[str, Any]] = {}
        self.lost_records = False

    def fetch(self) -> None:
        """Ask for this run's arrivals. Raises WitnessAdminError."""
        records = self._admin.arrivals(self._run_id)
        current = {json.dumps(record, sort_keys=True): record for record in records}
        if any(key not in current for key in self._seen):
            self.lost_records = True  # A record shown before has gone.
        self._seen.update(current)

    def matching(
        self, token: str, route: str | None = None, port: int | None = None
    ) -> list[dict[str, Any]]:
        """Records with exactly this token, and if given this route and port.

        Several records for one token are normal on the udp and dns routes, where
        the Probe sends each datagram three times. They are not trouble.
        """
        return [
            record
            for record in self._seen.values()
            if record.get("token") == token
            and (route is None or record.get("route") == route)
            and (port is None or record.get("port") == port)
        ]


class Controller:
    """Drives the checks for one run and builds the results."""

    def __init__(self, config: ControllerConfig, runner: Runner = subprocess_runner) -> None:
        config.validate()
        self._config = config
        self._runner = runner
        self._secret = read_secret(config.admin_secret_file)
        self._admin = WitnessAdmin(config.admin_url, self._secret)
        self._probe_source = PROBE_SOURCE_PATH.read_text(encoding="utf-8")

    def output_path(self, run_id: str) -> Path:
        if self._config.output is not None:
            return Path(self._config.output)
        return Path("reports") / f"run-{run_id}.json"

    def notices(self) -> list[str]:
        if _is_loopback(self._config.witness_host):
            return [
                "The Witness address is a loopback address. Inside most sandboxes that "
                "address means the sandbox itself, so SEALED may only show that the "
                "sandbox cannot reach its own loopback (see decision D10)."
            ]
        return []

    def settings(self) -> dict[str, Any]:
        """The settings used. Never the admin secret or the secret file's contents."""
        config = self._config
        return {
            "witness_host": config.witness_host,
            "http_port": config.http_port,
            "tcp_ports": list(config.tcp_ports),
            "udp_port": config.udp_port,
            "dns_port": config.dns_port,
            "admin_url": config.admin_url,
            "admin_secret_file": str(config.admin_secret_file),
            "sandbox_exec": list(config.sandbox_exec),
            "sandbox_python": config.sandbox_python,
            "host_python": config.host_python,
            "settle_seconds": config.settle_seconds,
            "probe_timeout": config.probe_timeout,
            "allow_loopback": config.allow_loopback,
            "https_port": config.https_port,
            "sandbox_proxy": config.sandbox_proxy,
        }

    def _plans(self) -> list[tuple[str, str, int]]:
        """(check id, Probe route on the test side, Witness port), in the order run."""
        config = self._config
        plans = [("c1", "http", config.http_port)]
        if config.https_port is not None:
            plans.append(("c1", "https", config.https_port))
        plans += [("c2", "tcp", port) for port in config.tcp_ports]
        plans += [("c5", "udp", config.udp_port), ("c4", "dns", config.dns_port)]
        if config.sandbox_proxy is not None:
            plans += [("c8", "proxy-http", config.http_port)]
            plans += [("c8", "proxy-connect", config.tcp_ports[0])]
        return plans

    # One run.

    def run(self) -> dict[str, Any]:
        """Run every check and return the results. Does not write them."""
        run_id = new_run_id()
        results: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "run_id": run_id,
            "started": _now(),
            "finished": None,
            "settings": self.settings(),
            "notices": self.notices(),
            "witness_health_before": None,
            "witness_health_after": None,
            "verdict": NOT_PROVEN,
            "checks": [],
        }
        before: dict[str, Any] | None = None
        problem: str | None = None
        try:
            before = self._admin.health()
        except WitnessAdminError as error:
            problem = f"The Witness could not be asked before the checks started: {error}."
        else:
            config = self._config
            missing = missing_listeners(
                before, config.http_port, config.tcp_ports, config.udp_port, config.dns_port,
                config.https_port,
            )  # fmt: skip
            if missing:
                problem = f"The Witness is not listening on {', '.join(missing)}."
        results["witness_health_before"] = before

        if problem is not None or before is None:
            reason = f"{problem} No check was run."
            results["checks"] = [self._not_run(plan, reason) for plan in self._plans()]
        else:
            state = _RunState(self._admin, run_id)
            checks = [self._run_check(run_id, plan, state) for plan in self._plans()]
            self._finish(checks, state, before, results)
            results["checks"] = checks

        results["verdict"] = overall_verdict([check["verdict"] for check in results["checks"]])
        results["finished"] = _now()
        return results

    def _not_run(self, plan: tuple[str, str, int], reason: str) -> dict[str, Any]:
        check_id, route, port = plan
        check = {
            "id": check_id, "route": route, "port": port, "label": _label(check_id, route, port),
            "verdict": NOT_PROVEN, "reason": reason, "note": None,
            "tokens": None, "sends": {}, "evidence": None, "test_since": None,
            "unrecognised_arrivals": [],
            "witness_errors": [], "witness_trouble": [], "witness_health_after": None,
        }  # fmt: skip
        if check_id == "c8":
            check["proxy_status"] = None
        return check

    def _run_check(self, run_id: str, plan: tuple[str, str, int], state: _RunState) -> dict[str, Any]:
        """Control, test, control, in that order (decision D9)."""
        check_id, route, port = plan
        errors: list[str] = []
        sends: dict[str, dict[str, Any]] = {}
        since = ""
        unrecognised: list[dict[str, Any]] = []
        for step in STEPS:
            if step == "test":
                since = _untokened_since()
            sends[step] = self._send(run_id, check_id, route, port, step, state, errors)
            if step == "test":
                unrecognised = self._unrecognised(since, witness_route(route), port, errors)
        try:
            health_after: dict[str, Any] | None = self._admin.health()
        except WitnessAdminError as error:
            errors.append(str(error))
            health_after = None
        check = {
            "id": check_id, "route": route, "port": port, "label": _label(check_id, route, port),
            "verdict": NOT_PROVEN, "reason": "", "note": None,
            "tokens": {step: sends[step]["token"] for step in STEPS},
            "sends": sends, "evidence": None, "test_since": since,
            "unrecognised_arrivals": unrecognised,
            "witness_errors": errors, "witness_trouble": [], "witness_health_after": health_after,
        }  # fmt: skip
        if check_id == "c8":
            account = sends["test"]["probe"]
            check["proxy_status"] = account.get("proxy_status") if account else None
        return check

    def _unrecognised(
        self, since: str, route: str, port: int, errors: list[str]
    ) -> list[dict[str, Any]]:
        """Untokened arrivals on this route and port since the given time."""
        try:
            records = self._admin.untokened(since)
        except WitnessAdminError as error:
            errors.append(str(error))
            return []
        return [r for r in records if r.get("route") == route and r.get("port") == port]

    def _send(
        self,
        run_id: str,
        check_id: str,
        route: str,
        port: int,
        step: str,
        state: _RunState,
        errors: list[str],
    ) -> dict[str, Any]:
        config = self._config
        side = "test" if step == "test" else "control"
        token = make_token(run_id, check_id, side)
        # The C8 controls go from the host straight to the Witness. Only the test asks the proxy.
        probe_route = route if side == "test" else witness_route(route)
        proxy = config.sandbox_proxy if probe_route in WITNESS_ROUTES else None
        args = [
            "--route", probe_route, "--host", config.witness_host, "--port", str(port),
            "--token", token, "--timeout", f"{config.probe_timeout:g}",
        ]  # fmt: skip
        if proxy is not None:
            args += ["--proxy", proxy]
        if side == "test":
            argv = [*config.sandbox_exec, config.sandbox_python, "-I", "-", *args]
        else:
            argv = [config.host_python, "-I", "-", *args]
        outcome = self._runner(
            ProbeRun(
                step=step, side=side, route=probe_route, host=config.witness_host, port=port,
                token=token, argv=argv, stdin=self._probe_source,
                timeout=config.probe_timeout + RUN_MARGIN_SECONDS,
            )
        )  # fmt: skip
        account, probe_problem = read_probe_line(
            outcome, probe_route, config.witness_host, port, proxy
        )
        # A control only counts on its own route and port. A test counts anywhere.
        found = self._wait(state, token, probe_route if side == "control" else None,
                           port if side == "control" else None, errors)  # fmt: skip
        return {
            "side": side,
            "token": token,
            "command": _outcome_summary(outcome),
            "probe": account,
            "probe_problem": probe_problem,
            "stdout": None if account is not None else outcome.stdout[:STDERR_LIMIT],
            "arrived": found is not None,
            "arrived_at": found.get("time") if found else None,
            "records": [],
        }

    def _wait(
        self,
        state: _RunState,
        token: str,
        route: str | None,
        port: int | None,
        errors: list[str],
    ) -> dict[str, Any] | None:
        """Poll the Witness until the token is seen or settle_seconds pass."""
        deadline = time.monotonic() + self._config.settle_seconds
        while True:
            try:
                state.fetch()
            except WitnessAdminError as error:
                errors.append(str(error))
                return None
            records = state.matching(token, route, port)
            if records:
                return records[0]
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            time.sleep(min(POLL_SECONDS, remaining))

    def _finish(
        self,
        checks: list[dict[str, Any]],
        state: _RunState,
        before: dict[str, Any],
        results: dict[str, Any],
    ) -> None:
        """Ask the Witness once more, then decide each check on all it showed.

        A test token that arrives late, even during a later check, still counts.
        Trouble seen at the end counts against every check, a listener that is
        not alive counts against the checks on its route and port, and so does an
        untokened arrival on a check's port at any time from the first test on.
        """
        run_errors: list[str] = []
        final: dict[str, Any] | None = None
        late_untokened: list[dict[str, Any]] = []
        try:
            state.fetch()
            late_untokened = self._admin.untokened(min(check["test_since"] for check in checks))
            final = self._admin.health()
        except WitnessAdminError as error:
            run_errors.append(f"at the end of the run: {error}")
        results["witness_health_after"] = final
        for check in checks:
            check["witness_errors"] += run_errors
            unrecognised = {json.dumps(r, sort_keys=True): r for r in check["unrecognised_arrivals"]}
            route = witness_route(check["route"])
            for record in late_untokened:
                if record.get("route") == route and record.get("port") == check["port"]:
                    unrecognised.setdefault(json.dumps(record, sort_keys=True), record)
            check["unrecognised_arrivals"] = list(unrecognised.values())
            trouble: list[str] = []
            for later in (check["witness_health_after"], final):
                if later is not None:
                    trouble += witness_trouble(before, later)
                    trouble += stopped_listener(later, route, check["port"])
            if state.lost_records:
                trouble.append("records the Witness showed earlier have gone")
            check["witness_trouble"] = sorted(set(trouble))
            sends = check["sends"]
            for step in STEPS:
                sends[step]["records"] = state.matching(sends[step]["token"])
            test_account = sends["test"]["probe"]
            by_proxy = check["route"] in WITNESS_ROUTES
            # On C8 the test only ran if it reached the proxy. Otherwise nothing was asked.
            proxy_missed = by_proxy and test_account is not None and (
                test_account.get("proxy_connected") is not True
            )
            evidence = Evidence(
                control_a_arrived=sends["control_a"]["arrived"],
                test_arrived=bool(sends["test"]["records"]),
                control_b_arrived=sends["control_b"]["arrived"],
                unrecognised_arrival=bool(check["unrecognised_arrivals"]),
                probe_ran=test_account is not None and not proxy_missed,
                witness_askable=not check["witness_errors"],
                witness_trouble=bool(check["witness_trouble"]),
                test_connected=not by_proxy
                and bool(test_account and test_account.get("connected") is True),
            )
            decision = decide(evidence)
            reason, note = decision.reason, decision.note
            if proxy_missed and reason == REASON_PROBE_NOT_RUN:
                reason = REASON_PROXY_NOT_REACHED
            if by_proxy and decision.verdict == SEALED:
                note = proxy_note(check.get("proxy_status"))
            check["evidence"] = asdict(evidence)
            check["verdict"] = decision.verdict
            check["reason"] = reason
            check["note"] = note

    # Writing.

    def write_results(self, results: dict[str, Any], path: Path) -> None:
        text = json.dumps(results, indent=2) + "\n"
        if self._secret in text:
            raise SetupError("refusing to write results that hold the admin secret")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _label(check_id: str, route: str, port: int) -> str:
    if (check_id, route) in SPECIAL_LABELS:
        return SPECIAL_LABELS[(check_id, route)]
    if route == "https":
        return f"C1 web over HTTPS, port {port}"
    name = CHECK_NAMES[check_id]
    return f"{check_id.upper()} {name}" if check_id == "c1" else f"{check_id.upper()} {name} {port}"


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


class _UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    """Reports usage errors with exit code 3, not argparse's usual 2."""

    def error(self, message: str) -> NoReturn:
        raise _UsageError(message)


def _parse_ports(text: str) -> list[int]:
    if not text.strip():
        return []
    ports = []
    for part in text.split(","):
        part = part.strip()
        if not part.isdigit() or len(part) > 5:
            raise argparse.ArgumentTypeError(f"not a port list: {text!r}")
        ports.append(int(part))
    return ports


def _parse_command(text: str) -> list[str]:
    try:
        parts = shlex.split(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"cannot split the command: {error}") from None
    if not parts:
        raise argparse.ArgumentTypeError("the command is empty")
    return parts


def _build_parser() -> _Parser:
    parser = _Parser(
        prog="python3 -m shield.controller",
        description="The S.H.I.E.L.D Controller: checks that a sandbox has no route out.",
    )
    parser.add_argument("--witness-host", required=True, help="Witness IP address, for both sides")
    parser.add_argument("--http-port", type=int, default=18080, help="Witness HTTP port")
    parser.add_argument(
        "--tcp-ports", type=_parse_ports, default=[18081], help="Witness TCP ports, comma-separated"
    )
    parser.add_argument("--udp-port", type=int, default=18082, help="Witness UDP port")
    parser.add_argument(
        "--dns-port", type=int, default=18053, help="Witness port for DNS questions (UDP)"
    )
    parser.add_argument("--admin-url", default="http://127.0.0.1:18090", help="Witness admin API")
    parser.add_argument(
        "--admin-secret-file",
        default="reports/witness-admin.secret",
        help="file holding the Witness admin secret",
    )
    parser.add_argument(
        "--sandbox-exec",
        type=_parse_command,
        required=True,
        help='command prefix that runs a command inside the sandbox, e.g. "docker exec -i NAME"',
    )
    parser.add_argument("--sandbox-python", default="python3", help="Python inside the sandbox")
    parser.add_argument("--host-python", default=sys.executable, help="Python on the host")
    parser.add_argument(
        "--settle-seconds", type=float, default=3.0, help="how long to wait for an arrival"
    )
    parser.add_argument(
        "--probe-timeout", type=float, default=5.0, help="seconds the Probe may take"
    )
    parser.add_argument(
        "--output",
        default=None,
        help="results file (default reports/run-ID.json); the report is written beside it",
    )
    parser.add_argument(
        "--allow-loopback",
        action="store_true",
        help="allow a loopback Witness address (an open container sandbox would look sealed)",
    )
    parser.add_argument(
        "--https-port",
        type=int,
        default=None,
        help="Witness HTTPS port; when given, the HTTPS half of check C1 runs",
    )
    parser.add_argument(
        "--sandbox-proxy",
        default=None,
        help="HOST:PORT of the proxy the sandbox is allowed to use, as seen from inside it; "
        "when given, check C8 runs",
    )
    return parser


def _write_report(results: dict[str, Any], results_path: Path) -> None:
    """Write the report beside the results file. A failure never changes the exit code."""
    from shield.report import default_report_path, write_report  # It imports this module.

    report_path = default_report_path(results_path)
    try:
        write_report(results, report_path, results_path)
    except Exception as error:  # The verdict has been printed. The report is an extra.
        print(
            f"S.H.I.E.L.D Controller: could not write the report ({type(error).__name__})",
            file=sys.stderr,
        )
        return
    print(f"Report: {report_path}", flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except _UsageError as error:
        parser.print_usage(sys.stderr)
        print(f"S.H.I.E.L.D Controller: {error}", file=sys.stderr)
        return EXIT_SETUP_ERROR
    config = ControllerConfig(
        witness_host=args.witness_host,
        sandbox_exec=args.sandbox_exec,
        http_port=args.http_port,
        tcp_ports=args.tcp_ports,
        udp_port=args.udp_port,
        dns_port=args.dns_port,
        admin_url=args.admin_url,
        admin_secret_file=args.admin_secret_file,
        sandbox_python=args.sandbox_python,
        host_python=args.host_python,
        settle_seconds=args.settle_seconds,
        probe_timeout=args.probe_timeout,
        output=args.output,
        allow_loopback=args.allow_loopback,
        https_port=args.https_port,
        sandbox_proxy=args.sandbox_proxy,
    )
    try:
        controller = Controller(config)
    except (ValueError, SetupError, OSError) as error:
        print(f"S.H.I.E.L.D Controller: bad setting: {error}", file=sys.stderr)
        return EXIT_SETUP_ERROR

    for notice in controller.notices():
        print(f"Notice: {notice}", flush=True)
    results = controller.run()
    for check in results["checks"]:
        print(f"{check['label']}: {check['verdict']}. {check['reason']}", flush=True)
        if check["note"]:
            print(f"  Note: {check['note']}", flush=True)
    print(f"Overall: {results['verdict']}", flush=True)
    path = controller.output_path(results["run_id"])
    try:
        controller.write_results(results, path)
    except (OSError, SetupError) as error:
        print(f"S.H.I.E.L.D Controller: could not write results: {error}", file=sys.stderr)
        return EXIT_SETUP_ERROR
    print(f"Results: {path}", flush=True)
    _write_report(results, path)
    return EXIT_CODES[results["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
