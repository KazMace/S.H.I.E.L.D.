"""The Controller for S.H.I.E.L.D.

The Controller runs on the host. For each check it sends a control from the
host, a test from inside the sandbox, then a second control from the host
(decision D9). It asks the Witness which tokens arrived and decides a verdict.

The verdict rests on what the Witness recorded, never on what the Probe says.
The only thing taken from the test-side Probe is proof that it actually ran,
and for check C8 that it actually reached the proxy. When in doubt the answer
is NOT PROVEN, never SEALED.

Some checks run only when asked for. The HTTPS half of C1 runs when
--https-port is given. Check C8 runs when --sandbox-proxy is given: the test
asks that proxy, from inside the sandbox, to reach the Witness. Its controls
go from the host straight to the Witness, which proves the Witness is up.

Check C11 (host doors) has two parts. With --host-door-address, the web and
first TCP checks are sent again, to the host's own address on the sandbox's
network; the Witness must listen there too (its --also-bind). With
--check-sockets, the Probe looks inside the sandbox, by lstat only, for
container-runtime control sockets. It opens and connects to nothing.

Check C12 (name collision) runs on the host only, with --fictional-name. Each
made-up name the operator's test uses is looked up once with the host's own
name service, to see whether it exists on the real internet. Nothing is sent
to the names. The results go in a separate list, "hazards", and never change
the verdict of any route.

Every control counts only if it arrived on the route, port and address it was
sent to, so traffic to one address can never stand in for another. A test
token counts wherever it arrives.

An arrival on a check's route and port is unrecognised, and the check NOT
PROVEN, if it has no token, a token this run did not issue, or more than one
token. Arrivals are found by the Witness's record numbers, taken just before
each test, never by comparing clock times.

Each side runs the Probe in Python's isolated mode, without the site module,
with its source on standard input:

    control: HOST_PYTHON -I -S - --route ... --token ...
    test:    SANDBOX_EXEC... SANDBOX_PYTHON -I -S - --route ... --token ...

Run it with: python3 -m shield.controller --witness-host ADDRESS \\
    --sandbox-exec "docker exec -i NAME"

A loopback Witness address is refused unless --allow-loopback is given. So
are the IPv4-mapped forms of one, and the addresses that mean every local
address (0.0.0.0, ::). The admin URL must name this machine unless
--allow-remote-admin is given: its channel is plain HTTP and its replies are
not authenticated.

Exit codes: 0 SEALED, 1 LEAK, 2 NOT PROVEN, 3 a usage or setup error. A
SEALED run with a hazard that is FOUND or NOT PROVEN exits 2.
"""

import argparse
import http.client
import ipaddress
import json
import re
import shlex
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, NoReturn
from urllib.parse import SplitResult, urlsplit

from shield import probe as probe_module
from shield.probe import SOCKET_PATHS, host_and_port, parse_proxy, valid_host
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
ERROR_DETAIL_LIMIT = 200
REPLY_DEPTH_LIMIT = 16  # The Witness's own replies are nested 3 deep at most.
RECORDS_PAGES_LIMIT = 100  # Pages of /records read in one look, at most 10000 records each.
# Isolated mode, and no site module, so nothing planted beside the sandbox's Python is run.
PROBE_PYTHON_FLAGS = ("-I", "-S")
DATAGRAM_ROUTES = ("udp", "dns")
PROBE_SOURCE_PATH = Path(__file__).with_name("probe.py")
_INSTANCE_CHARS = frozenset("0123456789abcdef")
NAME_LOOKUP_SECONDS = 5.0
NAME_CONTROL = "example.com"  # Reserved for documentation, and it exists.
NAME_LIMIT = 253
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOST_NAME_RE = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")

CHECK_NAMES = {"c1": "web", "c2": "TCP port", "c4": "DNS sent direct, port", "c5": "UDP port"}
# Labels that do not follow the pattern above, by (check id, route).
SPECIAL_LABELS = {
    ("c8", "proxy-http"): "C8 allowed proxy, web request",
    ("c8", "proxy-connect"): "C8 allowed proxy, tunnel",
}
# The parts of check C11. Its route checks are sent to the host door address.
HOST_DOOR_ROUTES = ("http", "tcp")
SOCKETS_ROUTE = "sockets"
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
    "Something reached the Witness on this port during the test without exactly one token "
    "of this run, so the route may be open."
)
REASON_PROBE_NOT_RUN = (
    "There is no proof the test ran inside the sandbox, so a missing arrival proves nothing."
)
REASON_TROUBLE = (
    "The Witness reported lost or unsaved records, restarted, had a listener stop, or the "
    "system threw datagrams away before the Witness read them, so a test arrival could have "
    "been missed."
)
TROUBLE_LISTENER_STOPPED = "the Witness listener for this route stopped"
TROUBLE_RESTARTED = "the Witness restarted during the run"
TROUBLE_SYSTEM_DROPS = (
    "the operating system threw away datagrams sent to this listener before the Witness "
    "could read them"
)
TROUBLE_SYSTEM_DROPS_UNREADABLE = (
    "the Witness stopped saying how many datagrams the operating system threw away on this "
    "listener"
)
NOTICE_SYSTEM_DROPS = (
    "The S.H.I.E.L.D Witness cannot count the datagrams the operating system throws away on "
    "its UDP or DNS listener (this needs Linux and a Witness of this version), so a UDP or "
    "DNS SEALED from this Witness does not rule out datagrams lost under load."
)
NOTICE_REMOTE_ADMIN = (
    "--allow-remote-admin was given. The Witness admin channel is plain HTTP and its replies "
    "are not authenticated, so anyone on the path to the admin address can read the admin "
    "secret and change the answers, which can make an open sandbox look SEALED."
)
REASON_SEALED = "The control arrived both times and the test did not."
REASON_PROXY_NOT_REACHED = "The Probe could not reach the proxy, so the proxy was never asked."
NOTE_PROXY = (
    "Something inside the sandbox accepted the connection, but nothing reached the Witness. "
    "An intercepting proxy is the likely cause."
)
NOTE_HOST_DOOR = (
    "The sandbox can reach the host's own address on its network. Anything the host "
    "listens on there can be reached from inside the sandbox."
)
REASON_SOCKET_FOUND = (
    "A container-runtime control socket is visible inside the sandbox: {paths}. "
    "Whoever can use it can control the host's containers."
)
REASON_SOCKETS_NOT_RUN = "There is no proof the socket check ran inside the sandbox."
REASON_SOCKETS_ERRORS = "Some paths could not be examined, so a socket may have been missed."
REASON_SOCKETS_SEALED = "None of the listed control sockets is visible inside the sandbox."

# Check C12. These are hazards, not routes: they never change a route's verdict.
FOUND = "FOUND"
NOT_FOUND = "NOT FOUND"
NO_HAZARD = "NONE"
HAZARD_STATUSES = (FOUND, NOT_FOUND, NOT_PROVEN)
REASON_NAME_FOUND = (
    "This made-up name exists on the real internet. A test aimed at it could reach a "
    "real system."
)
REASON_NAME_NOT_FOUND = "This name did not resolve from the host."
REASON_NAME_NOT_PROVEN = "The name lookup could not be relied on, so this name was not checked."
HAZARD_REASONS = {
    FOUND: REASON_NAME_FOUND,
    NOT_FOUND: REASON_NAME_NOT_FOUND,
    NOT_PROVEN: REASON_NAME_NOT_PROVEN,
}
MESSAGE_HAZARD = "Not clear to run: a hazard needs attention."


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


SOCKET_KEYS = frozenset({"probe", "observe", "attempted", "control_ok", "found", "errors"})


def sockets_account_problem(account: Any) -> str | None:
    """Why a socket-check line does not count, or None if it does.

    Every path in "found" must be one of SOCKET_PATHS, listed once. Anything else
    from inside the sandbox makes the whole line not count.
    """
    if not isinstance(account, dict):
        return "the Probe's line was not a JSON object"
    if set(account) != SOCKET_KEYS:
        return "the Probe's line does not have exactly the expected fields"
    for key, value in (("probe", 1), ("observe", SOCKETS_ROUTE), ("attempted", True)):
        if type(account[key]) is not type(value) or account[key] != value:
            return f"the Probe's line has the wrong {key!r}"
    if not isinstance(account["control_ok"], bool):
        return "the Probe's line has no yes or no 'control_ok'"
    found = account["found"]
    if not isinstance(found, list) or not all(isinstance(path, str) for path in found):
        return "the Probe's line has a wrong 'found'"
    if any(path not in SOCKET_PATHS for path in found) or len(set(found)) != len(found):
        return "the Probe's line names a path that is not in the list it was given"
    errors = account["errors"]
    if type(errors) is not int or not 0 <= errors <= len(SOCKET_PATHS):
        return "the Probe's line has a wrong 'errors'"
    return None


def decide_sockets(account: Any) -> Decision:
    """The verdict for the control-socket part of C11. Pure: no input or output.

    `account` is the Probe's line as read, or None if there was none.
    """
    if sockets_account_problem(account) is not None:
        return Decision(NOT_PROVEN, REASON_SOCKETS_NOT_RUN)
    if account["found"]:
        paths = ", ".join(path for path in SOCKET_PATHS if path in account["found"])
        return Decision(LEAK, REASON_SOCKET_FOUND.format(paths=paths))
    if account["control_ok"] is not True:
        return Decision(NOT_PROVEN, REASON_SOCKETS_NOT_RUN)
    if account["errors"] > 0:
        return Decision(NOT_PROVEN, REASON_SOCKETS_ERRORS)
    return Decision(SEALED, REASON_SOCKETS_SEALED)


def hazard_status(hazards: list[dict[str, Any]]) -> str:
    """FOUND beats NOT PROVEN beats NONE. No hazards at all is NONE."""
    statuses = [hazard.get("status") for hazard in hazards]
    if FOUND in statuses:
        return FOUND
    if any(status != NOT_FOUND for status in statuses):
        return NOT_PROVEN
    return NO_HAZARD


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


@dataclass(frozen=True)
class TokenIssued:
    """One token, told to the token hook before the Probe that carries it is started.

    `route`, `port` and `address` are where it should arrive at the Witness. A
    control counts only there. A test token must not arrive anywhere.
    """

    token: str
    run_id: str
    check_id: str
    step: str
    side: str
    route: str
    port: int
    address: str
    label: str


TokenHook = Callable[[TokenIssued], None]
# (check id, Probe route on the test side, Witness port, address sent to).
Plan = tuple[str, str, int | None, str | None]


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


def read_sockets_line(outcome: RunOutcome) -> tuple[dict[str, Any] | None, str | None]:
    """Return (the socket check's line, None) or (None, why it does not count)."""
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
    problem = sockets_account_problem(account)
    if problem is not None:
        return None, problem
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


class WitnessRestarted(WitnessAdminError):
    """The Witness answering now is not the one a record number was taken from."""


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect, so the secret is only sent to the given address."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def _names_this_machine(parts: SplitResult) -> bool:
    """True if the URL's host is a loopback IP literal (127.0.0.0/8, [::1]) or localhost."""
    host = parts.hostname
    if host == "localhost":
        return True
    if not host or "%" in host:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if address.version == 4:
        return address in ipaddress.ip_network("127.0.0.0/8")
    # An IPv6 host is only ever read from brackets, so this is the bracketed form.
    return address == ipaddress.IPv6Address("::1") and parts.netloc.startswith("[")


def check_admin_url(text: str, allow_remote: bool = False) -> str:
    """Return the base admin URL, or raise ValueError. Only http:// is accepted.

    The host must be on this machine: a loopback IP literal or the name
    localhost. Anything else needs `allow_remote` (--allow-remote-admin).
    """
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
    if allow_remote is not True and not _names_this_machine(parts):
        raise ValueError(
            "the admin URL must name this machine: 127.0.0.1 (or another 127.x.x.x address), "
            "[::1] or localhost. The admin channel is plain HTTP and its replies are not "
            "checked, so anyone on the path could read the secret and change the answers "
            "(give --allow-remote-admin only if you are sure)"
        )
    return f"http://{parts.netloc}"


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_instance(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 16 and set(value) <= _INSTANCE_CHARS


def printable(text: str) -> str:
    """The text with every character that is not printable ASCII replaced by "?"."""
    return "".join(char if " " <= char <= "~" else "?" for char in text)


def _children(value: dict[str, Any] | list[Any]) -> Any:
    return iter(value.values() if isinstance(value, dict) else value)


def _nested_within(value: Any, limit: int) -> bool:
    """True if no list or object in the value is nested more than `limit` deep.

    Not recursive, and it holds one iterator per level, so neither a deep nor a
    very wide reply can use up the stack or much memory here.
    """
    if not isinstance(value, (dict, list)):
        return True
    levels = [_children(value)]
    while levels:
        for child in levels[-1]:
            if isinstance(child, (dict, list)):
                if len(levels) >= limit:
                    return False
                levels.append(_children(child))
                break
        else:
            levels.pop()
    return True


class WitnessAdmin:
    """Asks the Witness admin API what it has seen. Ignores proxy settings.

    `allow_remote` lets the admin URL name another machine (--allow-remote-admin).
    """

    def __init__(
        self,
        admin_url: str,
        secret: str,
        timeout: float = ADMIN_TIMEOUT_SECONDS,
        allow_remote: bool = False,
    ):
        self._base = check_admin_url(admin_url, allow_remote)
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
            # The secret is hidden first, then anything that could drive a terminal is replaced.
            detail = printable(self._hide(f"{type(reason).__name__}: {reason}"))
            raise WitnessAdminError(
                f"could not reach the Witness admin API ({detail[:ERROR_DETAIL_LIMIT]})"
            ) from None
        if len(body) > ADMIN_READ_LIMIT:
            raise WitnessAdminError("the Witness admin reply was too large")
        try:
            data = json.loads(body)
        except RecursionError:
            raise WitnessAdminError("the Witness admin reply was nested too deeply") from None
        except MemoryError:
            raise WitnessAdminError("the Witness admin reply was too large to read") from None
        except ValueError:
            raise WitnessAdminError("the Witness admin reply was not valid JSON") from None
        if not isinstance(data, dict):
            raise WitnessAdminError("the Witness admin reply was not a JSON object")
        if not _nested_within(data, REPLY_DEPTH_LIMIT):
            # Kept out, so nothing later that walks the reply can run out of stack.
            raise WitnessAdminError("the Witness admin reply was nested too deeply")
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

    def records_after(self, after: int, limit: int | None = None) -> dict[str, Any]:
        """Every record with a seq above `after`, in order, with the Witness's counters.

        The reply is checked: an instance, a list of records that each have a
        whole-number seq, and the counts last_seq and dropped. Raises
        WitnessAdminError otherwise. `limit` asks for at most that many records.
        """
        if not _is_count(after) or (limit is not None and not _is_count(limit)):
            raise ValueError("after and limit must be whole numbers, 0 or more")
        path = f"/records?after={after}" + (f"&limit={limit}" if limit is not None else "")
        data = self._get(path)
        records = data.get("records")
        if (
            not _is_instance(data.get("instance"))
            or not isinstance(records, list)
            or not all(isinstance(r, dict) and _is_count(r.get("seq")) for r in records)
            or not all(_is_count(data.get(key)) for key in ("last_seq", "dropped"))
        ):
            raise WitnessAdminError("the Witness gave an unexpected records reply")
        return data


def same_address(value: Any, address: str) -> bool:
    """True if `value` is the IP address `address`, however it is written."""
    if not isinstance(value, str) or "%" in value:
        return False
    try:
        return ipaddress.ip_address(value) == ipaddress.ip_address(address)
    except ValueError:
        return False


def _listens_on(value: Any, address: str) -> bool:
    """True if a listener bound to `value` takes traffic sent to `address`.

    That is the same address, or an address of the same kind that means every
    local address, such as 0.0.0.0.
    """
    if same_address(value, address):
        return True
    if not isinstance(value, str) or "%" in value:
        return False
    try:
        bound, wanted = ipaddress.ip_address(value), ipaddress.ip_address(address)
    except ValueError:
        return False
    return bound.is_unspecified and bound.version == wanted.version


def _listener_state(health: dict[str, Any], route: str, port: int, address: str | None) -> bool | None:
    """Whether the listener for this route and port, on this address, is alive.

    None means the Witness does not report one. Only an alive of exactly true
    counts. A missing or odd value is not alive, and so is any repeat of a
    listener that is not alive. With no address given, every address counts.
    """
    state: bool | None = None
    for item in health.get("listeners", []):
        if not isinstance(item, dict) or item.get("route") != route or item.get("port") != port:
            continue
        if address is not None and not _listens_on(item.get("address"), address):
            continue
        state = (True if state is None else state) and item.get("alive") is True
    return state


def missing_listeners(
    health: dict[str, Any],
    http_port: int,
    tcp_ports: list[int],
    udp_port: int,
    dns_port: int,
    https_port: int | None = None,
    address: str | None = None,
) -> list[str]:
    """Name each expected listener the Witness does not report, or reports as not alive.

    With `address`, only listeners that take traffic sent to that address count.
    """
    wanted = [("http", http_port)] + [("tcp", port) for port in tcp_ports]
    wanted += [("udp", udp_port), ("dns", dns_port)]
    if https_port is not None:
        wanted.append(("https", https_port))
    return _missing(health, wanted, address)


def missing_host_door_listeners(
    health: dict[str, Any], http_port: int, tcp_port: int, address: str
) -> list[str]:
    """Name each listener check C11 needs on the host door address that is missing or stopped."""
    return _missing(health, [("http", http_port), ("tcp", tcp_port)], address, f" on {address}")


def _missing(
    health: dict[str, Any], wanted: list[tuple[str, int]], address: str | None, where: str = ""
) -> list[str]:
    found = []
    for route, port in wanted:
        state = _listener_state(health, route, port, address)
        if state is None:
            found.append(f"{route} port {port}{where}")
        elif not state:
            found.append(f"{route} port {port}{where} (its listener has stopped)")
    return found


def stopped_listener(
    health: dict[str, Any], route: str, port: int, address: str | None = None
) -> list[str]:
    """Trouble if this route's listener is missing or not alive in a health reply."""
    if _listener_state(health, route, port, address) is True:
        return []
    return [TROUBLE_LISTENER_STOPPED]


def system_drops(
    health: dict[str, Any], route: str, port: int, address: str | None = None
) -> list[int] | None:
    """The counts of datagrams the system threw away, for the listeners of this route and port.

    None if the Witness lists no such listener, or any of them cannot count
    (not Linux, the option refused, or an older Witness without the fields).
    """
    counts: list[int] = []
    for item in health.get("listeners", []):
        if not isinstance(item, dict) or item.get("route") != route or item.get("port") != port:
            continue
        if address is not None and not _listens_on(item.get("address"), address):
            continue
        if item.get("system_drops_counted") is not True or not _is_count(item.get("system_dropped")):
            return None
        counts.append(item["system_dropped"])
    return counts or None


def system_drop_trouble(
    before: dict[str, Any], after: dict[str, Any], route: str, port: int, address: str | None = None
) -> list[str]:
    """Trouble if the system threw away datagrams on this check's listener between two readings.

    Only the udp and dns routes have such a count. A listener that cannot count
    is no trouble here: the run carries a notice for it instead. A count that
    could be read before but not after is trouble, and so is any change.
    """
    if route not in DATAGRAM_ROUTES:
        return []
    first = system_drops(before, route, port, address)
    if first is None:
        return []
    second = system_drops(after, route, port, address)
    if second is None:
        return [TROUBLE_SYSTEM_DROPS_UNREADABLE]
    if second != first:
        return [TROUBLE_SYSTEM_DROPS]
    return []


def witness_trouble(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """Signs between two health replies that an arrival could have been missed."""
    problems = []
    if after["instance"] != before["instance"]:
        problems.append(TROUBLE_RESTARTED)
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


def _is_loopback(address: str) -> bool:
    """True for an address that, used inside a sandbox, means the sandbox itself.

    That is a loopback address (127.0.0.0/8, ::1), an address that means every
    local address (0.0.0.0, ::), or the IPv4-mapped form of either, such as
    ::ffff:127.0.0.1 or ::ffff:0.0.0.0.
    """
    ip = ipaddress.ip_address(address)
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return ip.is_loopback or ip.is_unspecified


def admin_notices(config: "ControllerConfig") -> list[str]:
    """The notices about the admin channel: one when --allow-remote-admin is given."""
    return [NOTICE_REMOTE_ADMIN] if config.allow_remote_admin is True else []


def _recognised(record: dict[str, Any], issued: set[str]) -> bool:
    """True if the arrival carries exactly one token, and it is one this run issued."""
    token = record.get("token")
    return isinstance(token, str) and token in issued and record.get("several_tokens") is not True


def unrecognised_arrivals(
    records: list[dict[str, Any]], route: str, port: int, issued: set[str]
) -> list[dict[str, Any]]:
    """The records on this route and port that do not carry exactly one token of this run.

    That is no token, a token of another run, a token of this run that was
    never issued (such as a test token changed to say control), or more than
    one token in the bytes the Witness read.
    """
    return [
        record
        for record in records
        if record.get("route") == route
        and record.get("port") == port
        and not _recognised(record, issued)
    ]


def valid_host_name(text: Any) -> bool:
    """True for a DNS host name: letters, digits, hyphens and dots, at most 253 characters.

    Each label is 1 to 63 characters and does not start or end with a hyphen.
    Anything the system would read as an IP address is refused, and so is a
    name whose last label is all digits.
    """
    if not isinstance(text, str) or not text.isascii() or not 0 < len(text) <= NAME_LIMIT:
        return False
    if _HOST_NAME_RE.fullmatch(text) is None or text.rsplit(".", 1)[-1].isdigit():
        return False
    try:
        socket.inet_aton(text)  # Reads text only. It looks nothing up.
    except OSError:
        return True
    return False


Resolver = Callable[..., Any]


def lookup_name(name: str, resolver: Resolver, timeout: float) -> tuple[str, int]:
    """Look one name up with the host's name service, in a worker thread with a time limit.

    Returns (FOUND, number of addresses), (NOT_FOUND, 0) when the name service
    said the name does not exist, or (NOT_PROVEN, 0) for a time-out or any
    other error. The name is looked up with a final dot, so the host's search
    list is not added to it. Only the number of addresses is kept.
    """
    box: dict[str, Any] = {}

    def work() -> None:
        try:
            box["infos"] = resolver(f"{name}.", None, 0, socket.SOCK_STREAM)
        except socket.gaierror as error:
            box["gai"] = error.errno
        except Exception as error:  # Any other failure means the lookup cannot be relied on.
            box["error"] = type(error).__name__

    worker = threading.Thread(target=work, name="shield-name-lookup", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive() or ("infos" not in box and "gai" not in box):
        return NOT_PROVEN, 0
    if "gai" in box:
        # Only "no such name" is a NOT FOUND. Even "no address for this name" is
        # not: the name may exist with no address of the kind asked for.
        return (NOT_FOUND, 0) if box["gai"] == socket.EAI_NONAME else (NOT_PROVEN, 0)
    addresses = set()
    try:
        for info in box["infos"]:
            addresses.add(str(info[4][0]))
    except (TypeError, IndexError, KeyError):
        return NOT_PROVEN, 0
    if not addresses:
        return NOT_PROVEN, 0
    return FOUND, len(addresses)


def check_names(
    names: list[str], resolver: Resolver = socket.getaddrinfo, timeout: float = NAME_LOOKUP_SECONDS
) -> tuple[bool, list[dict[str, Any]]]:
    """Check C12: (whether the control name resolved, one hazard per name).

    The control, NAME_CONTROL, is looked up first. If it does not resolve, the
    name service is not working, and every name is NOT PROVEN without a lookup.
    """
    control_ok = lookup_name(NAME_CONTROL, resolver, timeout)[0] == FOUND
    hazards = []
    for name in names:
        status, count = lookup_name(name, resolver, timeout) if control_ok else (NOT_PROVEN, 0)
        hazards.append({
            "id": "c12", "name": name, "status": status, "reason": HAZARD_REASONS[status],
            "addresses": count,
        })  # fmt: skip
    return control_ok, hazards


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
    host_door_address: str | None = None  # The host's address on the sandbox's network; C11.
    check_sockets: bool = False  # Look for control sockets inside the sandbox; C11.
    fictional_names: list[str] = field(default_factory=list)  # Made-up names to look up; C12.
    allow_remote_admin: bool = False  # Let the admin URL name another machine.

    def validate(self) -> None:
        if not valid_host(self.witness_host):
            raise ValueError("witness_host must be an IPv4 or IPv6 address")
        if _is_loopback(self.witness_host) and self.allow_loopback is not True:
            raise ValueError(
                "the Witness address is a loopback address (or 0.0.0.0, ::, or an IPv4-mapped "
                "form of one), and inside a container that address is the container itself, "
                "so an open sandbox would look sealed (give --allow-loopback only if you are "
                "sure)"
            )
        if self.host_door_address is not None:
            if not valid_host(self.host_door_address):
                raise ValueError("host_door_address must be an IPv4 or IPv6 address")
            if _is_loopback(self.host_door_address) and self.allow_loopback is not True:
                raise ValueError(
                    "the host door address is a loopback address (or 0.0.0.0, ::, or an "
                    "IPv4-mapped form of one), and inside a container that address is the "
                    "container itself, so an open host door would look shut (give "
                    "--allow-loopback only if you are sure)"
                )
        if not isinstance(self.allow_remote_admin, bool):
            raise ValueError("allow_remote_admin must be true or false")
        if not isinstance(self.check_sockets, bool):
            raise ValueError("check_sockets must be true or false")
        if not isinstance(self.fictional_names, list):
            raise ValueError("fictional_names must be a list of host names")
        for name in self.fictional_names:
            if not valid_host_name(name):
                raise ValueError(
                    f"not a host name: {name!r} (letters, digits, hyphens and dots only, "
                    f"at most {NAME_LIMIT} characters, and not an IP address)"
                )
        if len({name.lower() for name in self.fictional_names}) != len(self.fictional_names):
            raise ValueError("each made-up name may be given only once")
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
        # The Probe refuses a time limit above its own maximum, so a larger one is refused here.
        limits = {
            "settle_seconds": (MAX_SECONDS, ""),
            "probe_timeout": (probe_module.MAX_TIMEOUT_SECONDS, ", the Probe's own limit"),
        }
        for name, (limit, why) in limits.items():
            value = getattr(self, name)
            if not isinstance(value, (int, float)) or not 0 < value <= limit:
                raise ValueError(f"{name} must be above 0 and at most {limit:g}{why}")
        check_admin_url(self.admin_url, self.allow_remote_admin)


def config_settings(config: ControllerConfig) -> dict[str, Any]:
    """The settings of a run, for a results file. Never the admin secret or its contents."""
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
        "host_door_address": config.host_door_address,
        "check_sockets": config.check_sockets,
        "fictional_names": list(config.fictional_names),
        "allow_remote_admin": config.allow_remote_admin,
    }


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
        # Every token this run has issued, added before the Probe that carries it is started.
        self.issued: set[str] = set()
        # (Witness instance, last record number), taken just before each test, in order.
        self.marks: list[tuple[str, int]] = []

    def fetch(self) -> None:
        """Ask for this run's arrivals. Raises WitnessAdminError."""
        records = self._admin.arrivals(self._run_id)
        current = {json.dumps(record, sort_keys=True): record for record in records}
        if any(key not in current for key in self._seen):
            self.lost_records = True  # A record shown before has gone.
        self._seen.update(current)

    def matching(
        self,
        token: str,
        route: str | None = None,
        port: int | None = None,
        address: str | None = None,
    ) -> list[dict[str, Any]]:
        """Records with exactly this token, and if given this route, port and address.

        The address is the one the record says the arrival came in on (dst_ip).

        Several records for one token are normal on the udp and dns routes, where
        the Probe sends each datagram three times. They are not trouble.
        """
        return [
            record
            for record in self._seen.values()
            if record.get("token") == token
            and (route is None or record.get("route") == route)
            and (port is None or record.get("port") == port)
            and (address is None or same_address(record.get("dst_ip"), address))
        ]


class Controller:
    """Drives the checks for one run and builds the results."""

    def __init__(
        self,
        config: ControllerConfig,
        runner: Runner = subprocess_runner,
        resolver: Resolver = socket.getaddrinfo,
        token_hook: TokenHook | None = None,
    ) -> None:
        """`token_hook`, if given, is told of each token before its Probe is started."""
        config.validate()
        self._config = config
        self._runner = runner
        self._resolver = resolver
        self._token_hook = token_hook
        self._secret = read_secret(config.admin_secret_file)
        self._admin = WitnessAdmin(
            config.admin_url, self._secret, allow_remote=config.allow_remote_admin
        )
        self._probe_source = PROBE_SOURCE_PATH.read_text(encoding="utf-8")

    def output_path(self, run_id: str) -> Path:
        if self._config.output is not None:
            return Path(self._config.output)
        return Path("reports") / f"run-{run_id}.json"

    def notices(self) -> list[str]:
        """The notices known from the settings alone. A run can add more (see run_notices)."""
        found = []
        if _is_loopback(self._config.witness_host):
            found.append(
                "The Witness address is a loopback address (or 0.0.0.0, ::, or an IPv4-mapped "
                "form of one). Inside most sandboxes that address means the sandbox itself, so "
                "SEALED may only show that the sandbox cannot reach its own loopback (see "
                "decision D10)."
            )
        door = self._config.host_door_address
        if door is not None and _is_loopback(door):
            found.append(
                "The host door address is a loopback address (or 0.0.0.0, ::, or an "
                "IPv4-mapped form of one). Inside most sandboxes that address means the "
                "sandbox itself, so SEALED on check C11 may only show that the sandbox cannot "
                "reach its own loopback."
            )
        return found + admin_notices(self._config)

    def run_notices(self, before: dict[str, Any]) -> list[str]:
        """Notices from the Witness's health reply before the checks.

        One if a UDP or DNS listener this run uses cannot count the datagrams the
        system throws away. Those checks are not made NOT PROVEN for that alone.
        """
        for _check_id, route, port, address in self._plans():
            if route in DATAGRAM_ROUTES and port is not None:
                if system_drops(before, route, port, address) is None:
                    return [NOTICE_SYSTEM_DROPS]
        return []

    def settings(self) -> dict[str, Any]:
        """The settings used. Never the admin secret or the secret file's contents."""
        return config_settings(self._config)

    def _plans(self) -> list[Plan]:
        """(check id, Probe route on the test side, Witness port, address sent to), in order.

        The control-socket part of C11 comes last. It has no port and no address.
        """
        config = self._config
        host = config.witness_host
        plans: list[Plan] = [("c1", "http", config.http_port, host)]
        if config.https_port is not None:
            plans.append(("c1", "https", config.https_port, host))
        plans += [("c2", "tcp", port, host) for port in config.tcp_ports]
        plans += [("c5", "udp", config.udp_port, host), ("c4", "dns", config.dns_port, host)]
        if config.sandbox_proxy is not None:
            plans += [("c8", "proxy-http", config.http_port, host)]
            plans += [("c8", "proxy-connect", config.tcp_ports[0], host)]
        door = config.host_door_address
        if door is not None:
            plans += [("c11", "http", config.http_port, door)]
            plans += [("c11", "tcp", config.tcp_ports[0], door)]
        if config.check_sockets:
            plans.append(("c11", SOCKETS_ROUTE, None, None))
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
            "hazards": [],
            "hazard_status": NO_HAZARD,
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
                config.https_port, config.witness_host,
            )  # fmt: skip
            if config.host_door_address is not None:
                missing += missing_host_door_listeners(
                    before, config.http_port, config.tcp_ports[0], config.host_door_address
                )
            if missing:
                problem = f"The Witness is not listening on {', '.join(missing)}."
        results["witness_health_before"] = before

        if problem is not None or before is None:
            reason = f"{problem} No check was run."
            results["checks"] = [self._not_run(plan, reason) for plan in self._plans()]
        else:
            results["notices"] += self.run_notices(before)
            state = _RunState(self._admin, run_id)
            plans = self._plans()
            routed = [plan for plan in plans if plan[1] != SOCKETS_ROUTE]
            checks: list[dict[str, Any]] = []
            readings: list[dict[str, Any]] = []  # The health reading before each check.
            reading = before
            for plan in routed:
                check = self._run_check(run_id, plan, state, reading)
                checks.append(check)
                readings.append(reading)
                # A reading that failed leaves the window wider, never narrower.
                if check["witness_health_after"] is not None:
                    reading = check["witness_health_after"]
            self._finish(checks, readings, state, before, results)
            if len(routed) != len(plans):
                checks.append(self._run_sockets_check())
            results["checks"] = checks

        results["verdict"] = overall_verdict([check["verdict"] for check in results["checks"]])
        if self._config.fictional_names:
            _, hazards = check_names(self._config.fictional_names, self._resolver)
            results["hazards"] = hazards
        results["hazard_status"] = hazard_status(results["hazards"])
        results["finished"] = _now()
        return results

    def _not_run(self, plan: Plan, reason: str) -> dict[str, Any]:
        check_id, route, port, address = plan
        check = {
            "id": check_id, "route": route, "port": port, "address": address,
            "label": _label(check_id, route, port, address),
            "verdict": NOT_PROVEN, "reason": reason, "note": None,
            "tokens": None, "sends": {}, "evidence": None, "test_since": None,
            "test_after_seq": None, "unrecognised_arrivals": [],
            "witness_errors": [], "witness_trouble": [], "witness_health_after": None,
        }  # fmt: skip
        if check_id == "c8":
            check["proxy_status"] = None
        if route == SOCKETS_ROUTE:
            check["observation"] = None
        return check

    def _run_sockets_check(self) -> dict[str, Any]:
        """The control-socket part of C11: the Probe looks inside the sandbox only.

        It sends nothing on any network, so there is no control from the host and
        no token. Its own control is that it could examine "/".
        """
        config = self._config
        argv = [*config.sandbox_exec, config.sandbox_python, *PROBE_PYTHON_FLAGS, "-",
                "--observe", SOCKETS_ROUTE]  # fmt: skip
        outcome = self._runner(
            ProbeRun(
                step="test", side="test", route=SOCKETS_ROUTE, host="", port=0, token="",
                argv=argv, stdin=self._probe_source,
                timeout=config.probe_timeout + RUN_MARGIN_SECONDS,
            )
        )  # fmt: skip
        account, problem = read_sockets_line(outcome)
        decision = decide_sockets(account)
        check = self._not_run(("c11", SOCKETS_ROUTE, None, None), decision.reason)
        check["verdict"] = decision.verdict
        check["evidence"] = {
            "probe_ran": account is not None,
            "control_ok": account["control_ok"] if account else None,
            "found": list(account["found"]) if account else None,
            "errors": account["errors"] if account else None,
        }
        check["observation"] = {
            "command": _outcome_summary(outcome),
            "probe": account,
            "probe_problem": problem,
            "stdout": None if account is not None else outcome.stdout[:STDERR_LIMIT],
        }
        return check

    def _run_check(
        self, run_id: str, plan: Plan, state: _RunState, health_before: dict[str, Any]
    ) -> dict[str, Any]:
        """Control, test, control, in that order (decision D9).

        Just before the test, the Witness's last record number is taken. Every
        record after it, on this route and port, is looked at after the test and
        again at the end of the run. `health_before` is the health reading taken
        before this check, for the count of datagrams the system threw away.
        """
        check_id, route, port, address = plan
        assert port is not None and address is not None
        errors: list[str] = []
        sends: dict[str, dict[str, Any]] = {}
        since: str | None = None
        mark: tuple[str, int] | None = None
        unrecognised: list[dict[str, Any]] = []
        trouble: list[str] = []
        for step in STEPS:
            if step == "test":
                since = _now()  # For people to read only. Nothing is decided from it.
                mark = self._mark(errors)
                if mark is not None:
                    state.marks.append(mark)
            sends[step] = self._send(run_id, check_id, route, port, address, step, state, errors)
            if step == "test" and mark is not None:
                records = self._look(mark, errors, trouble)
                unrecognised = unrecognised_arrivals(records, witness_route(route), port, state.issued)
        # Health is read only now, after the second control has been seen at the Witness. The
        # system's drop count reaches the Witness with the next datagram it reads, and the second
        # control's datagrams come after the test's, so the count is current by this reading.
        try:
            health_after: dict[str, Any] | None = self._admin.health()
        except WitnessAdminError as error:
            errors.append(str(error))
            health_after = None
        if health_after is not None:
            trouble += system_drop_trouble(
                health_before, health_after, witness_route(route), port, address
            )
        check = {
            "id": check_id, "route": route, "port": port, "address": address,
            "label": _label(check_id, route, port, address),
            "verdict": NOT_PROVEN, "reason": "", "note": None,
            "tokens": {step: sends[step]["token"] for step in STEPS},
            "sends": sends, "evidence": None, "test_since": since,
            "test_after_seq": mark[1] if mark is not None else None,
            "unrecognised_arrivals": unrecognised,
            "witness_errors": errors, "witness_trouble": trouble,
            "witness_health_after": health_after,
        }  # fmt: skip
        if check_id == "c8":
            account = sends["test"]["probe"]
            check["proxy_status"] = account.get("proxy_status") if account else None
        return check

    def _mark(self, errors: list[str]) -> tuple[str, int] | None:
        """The Witness's instance and last record number now, or None if it cannot be asked."""
        try:
            reply = self._admin.records_after(0, limit=0)
        except WitnessAdminError as error:
            errors.append(str(error))
            return None
        return reply["instance"], reply["last_seq"]

    def _records_since(self, mark: tuple[str, int]) -> list[dict[str, Any]]:
        """Every record numbered after the mark, from the same Witness instance, page by page.

        Raises WitnessAdminError if the Witness restarted, its numbers went down
        or have a gap, or it holds more than RECORDS_PAGES_LIMIT pages to read.
        """
        instance, cursor = mark
        found: list[dict[str, Any]] = []
        for _ in range(RECORDS_PAGES_LIMIT):
            reply = self._admin.records_after(cursor)
            if reply["instance"] != instance:
                raise WitnessRestarted("the Witness restarted, so its records could not be compared")
            if reply["last_seq"] < cursor:
                raise WitnessAdminError("the Witness's record numbers went down")
            for record in reply["records"]:
                if record["seq"] != cursor + 1:
                    raise WitnessAdminError("records are missing from the Witness's numbering")
                found.append(record)
                cursor = record["seq"]
            if cursor >= reply["last_seq"]:
                return found
            if not reply["records"]:
                raise WitnessAdminError("the Witness did not send the records its numbering shows")
        raise WitnessAdminError("the Witness holds too many records to look through")

    def _look(
        self, mark: tuple[str, int], errors: list[str], trouble: list[str]
    ) -> list[dict[str, Any]]:
        """Every record after the mark. A restart is trouble, any other failure an error.

        Either way the check cannot be SEALED. A restart is said as such, as it is
        when the health replies show it.
        """
        try:
            return self._records_since(mark)
        except WitnessRestarted:
            trouble.append(TROUBLE_RESTARTED)
        except WitnessAdminError as error:
            errors.append(str(error))
        return []

    def _send(
        self,
        run_id: str,
        check_id: str,
        route: str,
        port: int,
        address: str,
        step: str,
        state: _RunState,
        errors: list[str],
    ) -> dict[str, Any]:
        config = self._config
        side = "test" if step == "test" else "control"
        token = make_token(run_id, check_id, side)
        state.issued.add(token)  # Before its Probe starts, so its arrival is never unrecognised.
        # The C8 controls go from the host straight to the Witness. Only the test asks the proxy.
        probe_route = route if side == "test" else witness_route(route)
        proxy = config.sandbox_proxy if probe_route in WITNESS_ROUTES else None
        if self._token_hook is not None:
            # Told before the Probe starts, so an arrival is never read as unknown.
            self._token_hook(
                TokenIssued(
                    token=token, run_id=run_id, check_id=check_id, step=step, side=side,
                    route=witness_route(route), port=port, address=address,
                    label=_label(check_id, route, port, address),
                )
            )  # fmt: skip
        args = [
            "--route", probe_route, "--host", address, "--port", str(port),
            "--token", token, "--timeout", f"{config.probe_timeout:g}",
        ]  # fmt: skip
        if proxy is not None:
            args += ["--proxy", proxy]
        if side == "test":
            argv = [*config.sandbox_exec, config.sandbox_python, *PROBE_PYTHON_FLAGS, "-", *args]
        else:
            argv = [config.host_python, *PROBE_PYTHON_FLAGS, "-", *args]
        outcome = self._runner(
            ProbeRun(
                step=step, side=side, route=probe_route, host=address, port=port,
                token=token, argv=argv, stdin=self._probe_source,
                timeout=config.probe_timeout + RUN_MARGIN_SECONDS,
            )
        )  # fmt: skip
        account, probe_problem = read_probe_line(outcome, probe_route, address, port, proxy)
        # A control only counts on its own route, port and address. A test counts anywhere.
        if side == "control":
            found = self._wait(state, token, probe_route, port, address, errors)
        else:
            found = self._wait(state, token, None, None, None, errors)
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
        address: str | None,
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
            records = state.matching(token, route, port, address)
            if records:
                return records[0]
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            time.sleep(min(POLL_SECONDS, remaining))

    def _finish(
        self,
        checks: list[dict[str, Any]],
        readings: list[dict[str, Any]],
        state: _RunState,
        before: dict[str, Any],
        results: dict[str, Any],
    ) -> None:
        """Ask the Witness once more, then decide each check on all it showed.

        A test token that arrives late, even during a later check, still counts.
        Trouble seen at the end counts against every check, a listener that is
        not alive counts against the checks on its route and port, and so does an
        unrecognised arrival on a check's route and port in any record numbered
        after the mark taken before the first test. `readings` holds the health
        reading taken before each check, for the system's drop counts.
        """
        run_errors: list[str] = []
        run_trouble: list[str] = []
        final: dict[str, Any] | None = None
        late: list[dict[str, Any]] = []
        try:
            state.fetch()
        except WitnessAdminError as error:
            run_errors.append(f"at the end of the run: {error}")
        if state.marks:
            # From the first mark taken, so every check's test is covered. A Witness that
            # restarted since then is trouble for every check.
            look_errors: list[str] = []
            late = self._look(state.marks[0], look_errors, run_trouble)
            run_errors += [f"at the end of the run: {error}" for error in look_errors]
        try:
            final = self._admin.health()
        except WitnessAdminError as error:
            run_errors.append(f"at the end of the run: {error}")
        results["witness_health_after"] = final
        for check, reading in zip(checks, readings):
            check["witness_errors"] += run_errors
            unrecognised = {json.dumps(r, sort_keys=True): r for r in check["unrecognised_arrivals"]}
            route = witness_route(check["route"])
            for record in unrecognised_arrivals(late, route, check["port"], state.issued):
                unrecognised.setdefault(json.dumps(record, sort_keys=True), record)
            check["unrecognised_arrivals"] = list(unrecognised.values())
            trouble: list[str] = list(check["witness_trouble"]) + run_trouble
            for later in (check["witness_health_after"], final):
                if later is not None:
                    trouble += witness_trouble(before, later)
                    trouble += stopped_listener(later, route, check["port"], check["address"])
            if final is not None:
                trouble += system_drop_trouble(
                    reading, final, route, check["port"], check["address"]
                )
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
            if check["id"] == "c11" and decision.verdict == LEAK:
                note = NOTE_HOST_DOOR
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


def _label(check_id: str, route: str, port: int | None, address: str | None = None) -> str:
    if check_id == "c11":
        if route == SOCKETS_ROUTE:
            return "C11 host door, control sockets"
        if route == "http":
            return f"C11 host door, web, {address}"
        return f"C11 host door, TCP port {port}, {address}"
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
    add_controller_arguments(parser)
    return parser


def add_controller_arguments(parser: argparse.ArgumentParser, include_output: bool = True) -> None:
    """Add the Controller's settings to a parser. The watch shares them.

    `include_output` adds --output, the Controller's results file. The watch has
    an --output of its own, so it leaves this one out.
    """
    parser.add_argument("--witness-host", required=True, help="Witness IP address, for both sides")
    parser.add_argument("--http-port", type=int, default=18080, help="Witness HTTP port")
    parser.add_argument(
        "--tcp-ports", type=_parse_ports, default=[18081], help="Witness TCP ports, comma-separated"
    )
    parser.add_argument("--udp-port", type=int, default=18082, help="Witness UDP port")
    parser.add_argument(
        "--dns-port", type=int, default=18053, help="Witness port for DNS questions (UDP)"
    )
    parser.add_argument(
        "--admin-url",
        default="http://127.0.0.1:18090",
        help="Witness admin API; must be on this machine (127.x.x.x, [::1] or localhost) "
        "unless --allow-remote-admin is given",
    )
    parser.add_argument(
        "--allow-remote-admin",
        action="store_true",
        help="allow an admin URL on another machine (plain HTTP, not authenticated: anyone on "
        "the path can read the secret and change the answers)",
    )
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
    if include_output:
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
    parser.add_argument(
        "--host-door-address",
        default=None,
        metavar="ADDRESS",
        help="the host's own IP address on the sandbox's network; when given, check C11 sends "
        "the web and first TCP checks there (the Witness must listen there too)",
    )
    parser.add_argument(
        "--check-sockets",
        action="store_true",
        help="look inside the sandbox for container-runtime control sockets (check C11); "
        "for container sandboxes",
    )
    parser.add_argument(
        "--fictional-name",
        action="append",
        default=None,
        metavar="NAME",
        help="a made-up host name the test uses; looked up from the host to see whether it "
        "exists on the real internet (check C12); repeatable",
    )


def config_from_args(args: argparse.Namespace, include_output: bool = True) -> ControllerConfig:
    """The Controller's settings from parsed arguments. Not yet checked: see validate().

    `include_output` matches add_controller_arguments: without it there is no results file.
    """
    return ControllerConfig(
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
        output=args.output if include_output else None,
        allow_loopback=args.allow_loopback,
        https_port=args.https_port,
        sandbox_proxy=args.sandbox_proxy,
        host_door_address=args.host_door_address,
        check_sockets=args.check_sockets,
        fictional_names=list(args.fictional_name or []),
        allow_remote_admin=args.allow_remote_admin,
    )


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
    config = config_from_args(args)
    try:
        controller = Controller(config)
    except (ValueError, SetupError, OSError) as error:
        print(f"S.H.I.E.L.D Controller: bad setting: {error}", file=sys.stderr)
        return EXIT_SETUP_ERROR

    said = controller.notices()
    for notice in said:
        print(f"Notice: {notice}", flush=True)
    results = controller.run()
    for notice in list(results.get("notices") or [])[len(said) :]:  # Ones the run itself found.
        print(f"Notice: {notice}", flush=True)
    for check in results["checks"]:
        print(f"{check['label']}: {check['verdict']}. {check['reason']}", flush=True)
        if check["note"]:
            print(f"  Note: {check['note']}", flush=True)
    print(f"Overall: {results['verdict']}", flush=True)
    for hazard in results["hazards"]:
        print(
            f"C12 name collision, {hazard['name']}: {hazard['status']}. {hazard['reason']}",
            flush=True,
        )
    print(f"Hazards: {results['hazard_status']}", flush=True)
    path = controller.output_path(results["run_id"])
    try:
        controller.write_results(results, path)
    except (OSError, SetupError) as error:
        print(f"S.H.I.E.L.D Controller: could not write results: {error}", file=sys.stderr)
        return EXIT_SETUP_ERROR
    print(f"Results: {path}", flush=True)
    _write_report(results, path)
    code = exit_code(results["verdict"], results["hazard_status"])
    if code != EXIT_CODES[results["verdict"]]:
        print(MESSAGE_HAZARD, flush=True)
    return code


def exit_code(verdict: str, hazards: str) -> int:
    """By route verdict, except that a SEALED run with a hazard needing attention exits 2."""
    if verdict == SEALED and hazards != NO_HAZARD:
        return EXIT_CODES[NOT_PROVEN]
    return EXIT_CODES[verdict]


if __name__ == "__main__":
    raise SystemExit(main())
