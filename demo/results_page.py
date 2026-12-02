"""The results page for S.H.I.E.L.D (roadmap step 10, decision D53).

It reads the results files that one run of the Docker demonstration left in
reports/ and writes one self-contained .html page (inline style, no script, no
link, no font from outside) that shows them against the demo pass mark in
docs/roadmap.md, section 3:

1. sealed sandbox: every demo check says SEALED, with each control arriving;
2. open sandbox: the report names the open route;
3. a route opened mid-run: the tripwire fires and the kill switch stops the
   sandbox, with the time recorded;
4. someone who is not technical can read the report and say what was found.

Points 1 to 3 each say met, not met or not shown, with the evidence beside
them. Point 4 cannot be shown by a program, and the page says so. The other
cases (internal, socket, the two proxy cases) are shown as observations and are
never counted.

Nothing here decides a verdict by itself. "Met" comes from the demonstration's
own functions in demo/run_demo.py (judge, midrun_outcome, kill_outcome) and the
report writer's own proof rule (shield.report.assess), called on the loaded
results. The time the network was attached mid-run is recorded by the
demonstration in the mid-run results file (run_demo.MIDRUN_ATTACHED_FIELD). A file
without it, of an older format, leaves point 3 not shown (see judge_alarm).

A missing, empty, unreadable, malformed, wrong-type or wrong-run file never gives
"met": the point says "not shown" and why. The page is still written and the
exit code says it.

The files of one run are tied together by the sandbox container named inside
each, by the Witness each names: its instance identifier and its ports
(tie_problem, witness_of, tie_by_witness), and by the tool version each records
(decision D55, tie_by_version). A file that disagrees is not shown.
The page trusts what the files say and cannot prove they were not changed. The
two proxy files cannot be told apart: neither records whether its proxy was the
open one or the allow-list one, only the proxy's address. The page checks only
that they name different proxies.

Run it from the repository root:

    python3 demo/results_page.py --run-id cf50ff [--reports-dir reports] [--out docs/results.html]

Exit codes: 0 when points 1 to 3 are all met; 1 when any of them is not met or
not shown (the page is still written); 2 when the run id or the options are
refused, or the page cannot be written. The observations and point 4 never
change the exit code.

The page shows no address from this machine. Every text from the files has any
IPv4 address replaced by the documentation address 192.0.2.1, as in the sample
reports. IPv6 addresses are not looked for: the results files hold none.
"""

import argparse
import errno
import json
import math
import os
import re
import stat
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, NoReturn

# Run as a script, only this folder is on the path. The package is one up.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from demo import run_demo as demo  # noqa: E402
from shield import VERSION_LINE, report  # noqa: E402
from shield.controller import (  # noqa: E402
    LEAK,
    SCHEMA_VERSION,
    SEALED,
    SOCKETS_ROUTE,
    Controller,
    ControllerConfig,
    config_settings,
)
from shield.kill import CONFIRMED, STOPPED  # noqa: E402
from shield.watch import ALARM  # noqa: E402
from shield.witness import WitnessConfig  # noqa: E402

RUN_ID = re.compile(r"[0-9a-f]{6}")  # What secrets.token_hex(3) makes in the demonstration.
DOC_ADDRESS = "192.0.2.1"  # The documentation address the sample reports use.
IPV4 = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
CHECK_ID = re.compile(r"c\d{1,2}")  # A check id as the Controller writes it, such as c11.
DEFAULT_OUT = Path("docs/results.html")

MET, NOT_MET, NOT_SHOWN, NOT_TESTED = "met", "not met", "not shown", "not tested"
EXIT_MET, EXIT_NOT_MET, EXIT_REFUSED = 0, 1, 2

POINTS = {
    1: "Sealed sandbox: every demo check says SEALED, with each control arriving.",
    2: "Open sandbox: the report names the open route.",
    3: "A route opened mid-run: the tripwire fires and the kill switch stops the sandbox, "
    "with the time recorded.",
    4: "Someone who is not technical can read the report and say what was found.",
}
POINT_FOUR_WORDS = (
    "not tested: this needs a person who is not technical to read a report"
)
OBSERVATIONS = (
    ("internal", "On a Docker internal network"),
    ("socket", "No network, with a stand-in for a control socket"),
    ("proxy-open", "Proxy, open"),
    ("proxy-allow", "Proxy, allow-list"),
)
POINT_KEYS = ("sealed", "open", demo.MIDRUN)
OBSERVATION_KEYS = tuple(key for key, _ in OBSERVATIONS)
PROXY_WORDS = (
    "The two proxy results files do not record which proxy was the open one and which "
    "was the allow-list one. Each names only the address of its proxy. So this page "
    "cannot tell the two proxy files apart: each is shown under the name of its file, "
    "and the page checks only that the two name different proxies."
)
# Every setting the Controller writes in a results file, so that none is taken as a default.
SETTINGS_KEYS = tuple(config_settings(ControllerConfig(witness_host=DOC_ADDRESS,
                                                       sandbox_exec=["sandbox"])))  # fmt: skip
# Point 3, for a mid-run results file written before the demonstration recorded the attach time.
OLDER_ATTACH_WORDS = (
    "The mid-run results file does not record when the network was attached. Files written "
    "before the demonstration recorded it, an older format, do not, so whether the alarm came "
    "in time after attaching cannot be shown."
)
# Point 3, for a recorded start of the attaching that run_demo.attach_start_usable refuses.
ATTACH_START_WORDS = (
    "the time the attaching of the network started is not recorded as a readable time at or "
    f"before the time it was attached, and no more than {demo.DOCKER_NETWORK_SECONDS:g} s before "
    "it (the longest docker network connect is allowed to take)"
)
# The Witness ports a case file's settings name. All the files of one run name the same ones.
WITNESS_PORTS = ("http_port", "https_port", "tcp_ports", "udp_port", "dns_port")
# The settings the Controller's plan of checks is made from. For points 1 and 2 they must be the
# demonstration's own for the case, as demo/run_demo.py makes them (Demo._case_config).
PLAN_SETTINGS = ("witness_host", *WITNESS_PORTS, "sandbox_proxy", "host_door_address", "check_sockets")
# Point 3. The watch reads the clock once for the alarm it hands the kill switch and once for
# the timeline, and real runs show the two at most a millisecond apart. The kill switch's own
# record of its trigger may be at most this much before the first alarm in the timeline, and its
# triggered step at most this much after it.
TRIGGER_ALLOWANCE_SECONDS = 1.0
# Point 3. How far the times from the alarm to the network cut and to the stop may be from the
# times of the kill switch's steps. Real runs differ by at most a millisecond (rounding).
TIME_TOLERANCE_SECONDS = 0.1
# The facts for "What this does not show". All but the last are in the README's status and
# limits. The last is about this page.
DOES_NOT_SHOW = (
    "This run is on one machine, against a Witness on the same machine. It shows the "
    "method. It does not show protection against the public internet.",
    "Seven of the twelve checks are built: C1, C2, C4, C5, C8, C11 and C12. The rest "
    "(C3, C6, C7, C9 and C10) are planned.",
    "It supports Docker sandboxes only.",
    "It proves the tested routes were shut at the tested times. It cannot prove that no "
    "route exists.",
    "Nothing has been independently audited.",
    "This page trusts the results files it reads. It does not prove they were not changed.",
)


# Decision D54: the plain box at the top of the page, and the words this page may use, on top
# of the report writer's own list. Fixed text only.
PLAIN_BOX = (
    f"{report.TOOL_SENTENCE} {report.SANDBOX_SENTENCE}",
    "This page shows one demonstration run of the tool, on one computer, against test sandboxes "
    "built for it: some sealed, and some left open on purpose. It checks the tool against the "
    "four points of its demo pass mark.",
    "\"Met\" means the tool did what the demonstration expected for that point. It is about the "
    "tool, not about whether a real sandbox is safe. A LEAK under point 2 is expected: that "
    "sandbox was left open on purpose.",
)
EXPECTED_LEAK = "expected: this sandbox was left open on purpose"
# The tool's own words in the pass mark, each explained beside its first use (owner's ruling).
POINT_NOTES = {
    1: "A control is a message sent from outside the sandbox to prove the check itself works.",
    2: "A route is one way something could get out of the sandbox.",
    3: "The tripwire looks, about once a second, at what has reached the Witness, a receiver "
    "outside the sandbox. The kill switch is the tool's emergency stop.",
}
PAGE_WORDS = (
    ("Demonstration", r"(?i)\bdemonstration\b|\bdemo\b",
     "A run of the tool on one computer against test sandboxes built for it, some sealed and "
     "some left open on purpose."),
    ("Pass mark", r"(?i)\bpass mark\b",
     "The four points the demonstration must meet, set in the project's roadmap."),
    ("Met", r"\bMet\b",
     "The tool did what the demonstration expected for that point; it says nothing about whether "
     "a real sandbox is safe."),
    ("Not met", r"(?i)\bnot met\b",
     "The files show that the tool did not do what the demonstration expected for that point."),
    ("Not shown", r"(?i)\bnot shown\b",
     "A file that was needed is missing or could not be used, so the point could not be judged."),
    ("Not tested", r"(?i)\bnot tested\b",
     "The point cannot be judged by a program; a person has to judge it."),
    ("Observation", r"(?i)\bobservations?\b",
     "A case run in the same demonstration that is shown for interest and is not counted in any "
     "point."),
)  # fmt: skip


# ---------------------------------------------------------------------------
# Reading values safely
# ---------------------------------------------------------------------------


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def say(value: Any, empty: str = "not recorded") -> str:
    """Escaped text for a value from a results file. The only way such text reaches the page.

    An IPv4 address in it is replaced by the documentation address first.
    """
    text: str | None = None
    if isinstance(value, str):
        text = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            text = f"{value:g}" if isinstance(value, float) else str(value)
        except ValueError:  # An absurdly long number.
            text = None
    if text is None or not text.strip():
        return empty
    return report.escape(IPV4.sub(DOC_ADDRESS, text))


def seconds_text(value: float | None) -> str:
    return "not recorded" if value is None else f"{value:g} s"


def yes_no(value: Any) -> str:
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return "not recorded"


def is_time(value: float | None) -> bool:
    """A recorded time that makes sense: a number, finite, and not below zero."""
    return value is not None and math.isfinite(value) and value >= 0


# ---------------------------------------------------------------------------
# Loading one file
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Source:
    """One results file, or the plain reason it could not be used."""

    key: str
    name: str
    data: dict[str, Any] | None
    problem: str | None


def _problem_source(key: str, name: str, problem: str) -> Source:
    return Source(key, name, None, problem)


def tie_problem(data: dict[str, Any], names: demo.Names, key: str) -> str | None:
    """Why this file is not this run's results for this case, or None.

    What ties a case file to its demonstration run here is the name of the sandbox
    container written inside it. The demonstration names every container
    shield-demo-RUNID-case, and the Controller writes that name in the settings
    (sandbox_exec, last item), the watch in settings.container. The run_id inside a case
    file is the Controller's own, different for each case, so it cannot tie anything.
    The files are also tied to each other by the Witness they name (tie_by_witness).
    """
    version = data.get("schema_version")
    if type(version) is not int or version != SCHEMA_VERSION:
        return f"is not in the results format this page reads (version {SCHEMA_VERSION})"
    # A tool version that is there but not a short plain string cannot be compared (D55). A file
    # with none, of an older format, is tied by tie_by_version as recording none.
    if report.TOOL_VERSION_KEY in data and report.tool_version(data) is None:
        return "records its tool version in a form this page does not read, so it cannot be tied to this run"
    settings = _dict(data.get("settings"))
    if key == demo.MIDRUN:
        if data.get("kind") != "watch":
            return "is not a watch results file"
        found = settings.get("container")
        expected = names.containers[demo.MIDRUN]
        kill = data.get("kill")
        if isinstance(kill, dict) and "container" in kill and kill.get("container") != expected:
            return f"does not belong to demonstration run {names.run}: the kill switch names another container"
    else:
        if data.get("kind") == "watch":
            return "is a watch results file, not a case"
        command = settings.get("sandbox_exec")
        found = command[-1] if isinstance(command, list) and command else None
        expected = names.containers[demo.PROXIED if key in demo.PROXY_CASES else key]
    if found != expected:
        return f"does not belong to demonstration run {names.run}: it names another container"
    return None


def load_source(reports_dir: Path, names: demo.Names, key: str) -> Source:
    """Read demo-RUNID-KEY.json. Anything wrong gives a Source with a problem and no data."""
    name = f"demo-{names.run}-{key}.json"
    path = reports_dir / name
    try:
        info = path.lstat()
    except FileNotFoundError:
        return _problem_source(key, name, "is missing")
    except OSError as error:
        return _problem_source(key, name, f"could not be looked at ({type(error).__name__})")
    if stat.S_ISLNK(info.st_mode):
        return _problem_source(key, name, "is a symbolic link, so it is not read")
    if not stat.S_ISREG(info.st_mode):
        return _problem_source(key, name, "is not an ordinary file")
    if info.st_size == 0:
        return _problem_source(key, name, "is empty")
    try:
        data = report._load(path)  # Size limit, strict JSON, no repeated keys, a results object.
    except OSError as error:  # _load turns its own read errors into ValueError. This is a guard.
        return _problem_source(key, name, f"could not be read ({type(error).__name__})")
    except ValueError as error:
        message = str(error)
        unread = f"could not read {path} "
        if message.startswith(unread):  # "could not read PATH (PermissionError)".
            message = "could not be read " + message[len(unread):].strip()
        elif message.startswith(str(path)):  # "PATH is not valid JSON": keep what follows the path.
            message = message[len(str(path)):].strip()
        else:
            message = message.replace(str(path), "the file")
        return _problem_source(key, name, message)
    problem = tie_problem(data, names, key)
    if problem is not None:
        return _problem_source(key, name, problem)
    return Source(key, name, data, None)


def witness_of(data: dict[str, Any], key: str) -> str | None:
    """The Witness a file names, as one comparable text: its instance and its ports. None if
    the file does not record them.

    A case file has the instance in witness_health_before and witness_health_after, and
    the ports in its settings. The mid-run watch file holds the instance only in its gate
    (the Controller's results before watching), and the ports in settings.controller.
    Both readings of the instance must be there and agree.
    """
    if key == demo.MIDRUN:
        holder = _dict(data.get("gate"))
        settings = _dict(_dict(data.get("settings")).get("controller"))
    else:
        holder = data
        settings = _dict(data.get("settings"))
    instances = [_dict(holder.get(name)).get("instance")
                 for name in ("witness_health_before", "witness_health_after")]  # fmt: skip
    instance = instances[0]
    if not isinstance(instance, str) or not instance.strip() or instances[1] != instance:
        return None
    if any(name not in settings for name in WITNESS_PORTS):
        return None
    return json.dumps([instance, {name: settings[name] for name in WITNESS_PORTS}], sort_keys=True)


def tie_by_witness(sources: dict[str, Source]) -> dict[str, Source]:
    """Tie the files read to one run by the Witness they name, and drop any that disagree.

    The files for points 1 to 3 must all name the same Witness. If they do not, no file
    is shown, since the page cannot tell which is from the run. An observation must name
    the Witness those files name (or, with none of them read, the one all the other
    observations name). The observations never change what the points are.
    """
    found: dict[str, str] = {}
    tied = dict(sources)
    for key, source in sources.items():
        if source.data is None:
            continue
        identity = witness_of(source.data, key)
        if identity is None:
            tied[key] = _problem_source(key, source.name, "does not record one Witness (its instance "
                                        "and its ports), so it cannot be tied to this run")  # fmt: skip
        else:
            found[key] = identity
    points = {found[key] for key in POINT_KEYS if key in found}
    if len(points) > 1:
        reference = None  # They disagree, so none of them can be tied to the run.
    else:
        pool = points or {found[key] for key in OBSERVATION_KEYS if key in found}
        reference = next(iter(pool)) if len(pool) == 1 else None
    for key, identity in found.items():
        if identity != reference:
            tied[key] = _problem_source(key, sources[key].name, "does not name the same Witness "
                                        "(its instance and its ports) as the other files of this "
                                        "run, so it cannot be shown to be from this run")  # fmt: skip
    return tied


VERSION_DIFFERS = ("does not record the same tool version as the other files of this run, so it "
                   "cannot be shown to be from this run")  # fmt: skip
_NO_REFERENCE = object()  # The files for points 1 to 3 disagree, so none can be tied to the run.


def tie_by_version(sources: dict[str, Source]) -> dict[str, Source]:
    """Tie the files read to one run by the tool version each records (decision D55), in the same
    way as tie_by_witness ties them by the Witness, and drop any that disagree.

    One run of the demonstration writes every file with the same code, so its files all record
    the same version. A file with no version, of an older format, counts as recording none, so the
    files of an older run still tie and a mix of the two does not. The files for points 1 to 3
    must agree; if they do not, no file is shown. An observation must agree with them (or, with
    none of them read, with all the other observations). The observations never change a point.
    """
    found = {key: report.tool_version(source.data) for key, source in sources.items()
             if source.data is not None}  # fmt: skip
    points = {found[key] for key in POINT_KEYS if key in found}
    reference: Any = _NO_REFERENCE
    if len(points) == 1:
        reference = next(iter(points))
    elif not points:
        pool = {found[key] for key in OBSERVATION_KEYS if key in found}
        reference = next(iter(pool)) if len(pool) == 1 else _NO_REFERENCE
    tied = dict(sources)
    for key, version in found.items():
        if reference is _NO_REFERENCE or version != reference:
            tied[key] = _problem_source(key, sources[key].name, VERSION_DIFFERS)
    return tied


def tie_proxies(sources: dict[str, Source]) -> dict[str, Source]:
    """The two proxy files share one sandbox container. Neither records whether its proxy was
    the open one or the allow-list one, only the proxy's address (settings.sandbox_proxy),
    so the page cannot tell which file is which. It can tell that one was copied over the
    other: then both name the same proxy, and neither is shown."""
    tied = dict(sources)
    pair = [sources[key] for key in demo.PROXY_CASES]
    if all(source.data is not None for source in pair):
        named = [_dict(_dict(source.data).get("settings")).get("sandbox_proxy") for source in pair]
        if named[0] == named[1]:
            for source in pair:
                tied[source.key] = _problem_source(source.key, source.name, "names the same proxy "
                                                   "as the other proxy file, so one of the two is "
                                                   "not the file it is named as")  # fmt: skip
    return tied


# ---------------------------------------------------------------------------
# Deciding
# ---------------------------------------------------------------------------


@dataclass
class Point:
    """One pass mark point: what it says, whether it is met, why not, and the evidence."""

    number: int
    status: str
    reasons: list[str] = field(default_factory=list)
    evidence: str = ""


@dataclass(frozen=True)
class Row:
    """One check of a case, as the file gives it."""

    label: Any
    route: Any
    port: Any
    verdict: Any
    first: Any  # Did the first control arrive. For the socket check: did the lister work.
    test: Any
    second: Any
    is_route: bool
    sockets: bool
    counted: bool  # Shown as SEALED by the report writer's own rule, with its controls.


def _check_rows(data: dict[str, Any]) -> tuple[list[Row], list[str]]:
    checks = data.get("checks")
    if not isinstance(checks, list) or not checks:
        return [], ["The results file lists no checks."]
    rows: list[Row] = []
    problems: list[str] = []
    for check in checks:
        if not isinstance(check, dict):
            problems.append("A check in the results file could not be read.")
            continue
        evidence = _dict(check.get("evidence"))
        sockets = check.get("route") == SOCKETS_ROUTE
        if sockets:
            first, test, second = evidence.get("control_ok"), "not applicable", "not applicable"
            controls = evidence.get("control_ok") is True and evidence.get("probe_ran") is True
        else:
            first = evidence.get("control_a_arrived")
            test = evidence.get("test_arrived")
            second = evidence.get("control_b_arrived")
            controls = first is True and second is True and test is False
        word, known = report.shown_verdict(check)
        counted = known and word == SEALED and controls
        rows.append(Row(check.get("label"), check.get("route"), check.get("port"),
                        check.get("verdict"), first, test, second, not sockets, sockets,
                        counted))  # fmt: skip
    return rows, problems


def _judge_failures(key: str, data: dict[str, Any]) -> list[str]:
    """The demonstration's own judge, on this one case. Its failures for this case only."""
    checks = data.get("checks")
    readable = {"checks": [c for c in checks if isinstance(c, dict)]} if isinstance(checks, list) else {}
    verdicts = [(str(c.get("label")), c.get("verdict")) for c in demo.route_checks(readable)]
    return [f for f in demo.judge({key: verdicts}) if f.startswith(f'"{key}"')]


def _assessed(data: dict[str, Any], wanted: str) -> list[str]:
    """The report writer's own work-out of the overall verdict, against what is wanted."""
    assessment = report.assess(data)
    if assessment.verdict == wanted:
        return []
    problems = list(assessment.problems)
    problems.append(f"The overall result, worked out again, is {assessment.verdict}, not {wanted}.")
    return problems


def _check_key(check_id: Any, route: Any, port: Any, address: Any) -> str:
    """One check as comparable text: its id, route, port and the address it was sent to."""
    return json.dumps([check_id, route, port, address])


def _check_name(key: str) -> str:
    """A check named as the page names routes: C2 tcp, port 8081. Text from a file is kept as
    it is (it is escaped when shown)."""
    check_id, route, port, _address = json.loads(key)
    shown = check_id.upper() if isinstance(check_id, str) and CHECK_ID.fullmatch(check_id) else check_id
    return f"{shown} {route}" + ("" if port is None else f", port {port}")


def asked_checks(settings: Any) -> Counter[str] | None:
    """The checks a run was set to make, from the settings its results file records.

    They are worked out by the Controller's own plan (Controller._plans), not by a
    copy of it. Nothing is run and no file is read: the Controller is only made to
    plan. Every setting the Controller writes must be there, so none is taken as a
    default. None if the settings cannot say.
    """
    if not isinstance(settings, dict) or any(key not in settings for key in SETTINGS_KEYS):
        return None
    try:
        config = ControllerConfig(**{key: settings[key] for key in SETTINGS_KEYS})
        config.validate()
        planner = Controller.__new__(Controller)  # Its plan only: no secret, no Witness.
        planner._config = config
        return Counter(_check_key(*plan) for plan in planner._plans())
    except (ValueError, TypeError, AttributeError):
        return None


def demo_settings(key: str, settings: dict[str, Any]) -> dict[str, Any]:
    """The settings the demonstration itself gives the Controller for this case.

    They come from demo/run_demo.py (Demo._case_config), called with no Docker and
    nothing started, for the Witness the file names (its address and its ports). The
    demonstration gives the sealed and the open case no proxy and no host door, which
    are that method's own defaults. The run id only names the container, which is not
    compared here.
    """
    https = settings["https_port"]
    witness = WitnessConfig(
        bind=settings["witness_host"], http_port=settings["http_port"],
        tcp_ports=list(settings["tcp_ports"]), udp_port=settings["udp_port"],
        dns_port=settings["dns_port"], admin_port=0,
        admin_secret_file=settings["admin_secret_file"], https_port=https or 0,
        tls_cert=None if https is None else "certificate",  # Only whether HTTPS was on counts.
    )  # fmt: skip
    return config_settings(demo.Demo()._case_config(key, demo.make_names("000000"), witness, None))


def plan_problems(data: dict[str, Any], key: str) -> list[str]:
    """Points 1 and 2: the checks in the file against the checks its settings asked for.

    The settings that decide the plan must be the demonstration's own for the case.
    A check that is missing, one that was not asked for, and one that is there more
    than once are each a problem, with the checks named.
    """
    settings = _dict(data.get("settings"))
    missing = [name for name in SETTINGS_KEYS if name not in settings]
    if missing:
        return [f"The settings in the file do not record {', '.join(missing)}. A results file of an "
                "older format does not, and without it this page cannot work out which checks "
                "were asked for."]  # fmt: skip
    asked = asked_checks(settings)
    if asked is None:
        return ["The settings in the file are not ones the Controller accepts, so this page cannot "
                "work out which checks were asked for."]  # fmt: skip
    expected = demo_settings(key, settings)
    wrong = [name for name in PLAN_SETTINGS if settings[name] != expected[name]]
    problems = []
    if wrong:
        problems.append("The settings in the file are not the ones the demonstration uses for this "
                        f"case: {', '.join(wrong)}.")  # fmt: skip
    checks = data.get("checks")
    found = Counter(_check_key(c.get("id"), c.get("route"), c.get("port"), c.get("address"))
                    for c in (checks if isinstance(checks, list) else [])
                    if isinstance(c, dict))  # fmt: skip
    for words, keys in (
        ("The settings in the file asked for these checks, and they are not in it",
         [key for key in asked if found[key] < asked[key]]),
        ("These checks are in the file, and its settings did not ask for them",
         [key for key in found if key not in asked]),
        ("These checks are in the file more than once",
         [key for key in found if key in asked and found[key] > asked[key]]),
    ):  # fmt: skip
        if keys:
            problems.append(f"{words}: {'; '.join(_check_name(key) for key in keys)}.")
    return problems


def _unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def judge_sealed(data: dict[str, Any]) -> tuple[bool, list[str], list[Row]]:
    """Point 1. Met needs: the demonstration's judge, the report writer's proof rule, every
    check its settings asked for there once, with the settings the demonstration uses
    (plan_problems), and every check (the control-socket check too) SEALED with its
    controls arrived."""
    rows, problems = _check_rows(data)
    problems += _assessed(data, SEALED)
    problems += _judge_failures("sealed", data)
    problems += plan_problems(data, "sealed")
    bad = [row for row in rows if not row.counted]
    if bad:
        problems.append(
            f"{len(bad)} of {len(rows)} checks are not SEALED with every control arriving "
            "and the test not arriving."
        )
    if not rows:
        problems.append("There is no check to show.")
    return not problems, _unique(problems), rows


def judge_open(data: dict[str, Any]) -> tuple[bool, list[str], list[Row]]:
    """Point 2. Met needs: the demonstration's judge (LEAK on every route check), the report
    writer's overall work-out LEAK, every check its settings asked for there once, with the
    settings the demonstration uses (plan_problems), and every LEAK naming its route."""
    rows, problems = _check_rows(data)
    problems += _assessed(data, LEAK)
    problems += _judge_failures("open", data)
    problems += plan_problems(data, "open")
    leaks = [row for row in rows if row.is_route and row.verdict == LEAK]
    if not leaks:
        problems.append("No route check gave LEAK, so no open route is named.")
    for row in leaks:
        if not (isinstance(row.label, str) and row.label.strip()
                and isinstance(row.route, str) and row.route.strip()):  # fmt: skip
            problems.append("A LEAK does not name its route.")
    return not problems, _unique(problems), rows


@dataclass(frozen=True)
class MidrunFacts:
    """What point 3 shows, and whether it is met."""

    met: bool
    problems: list[str]
    gate: dict[str, Any] | None
    first_alarm: dict[str, Any] | None
    stages: list[dict[str, Any]]
    network_seconds: float | None
    stop_seconds: float | None
    ended: Any
    attach_seconds: float | None = None  # From attaching the network to the first expected alarm.


def judge_alarm(data: dict[str, Any], events: list[dict[str, Any]]) -> tuple[bool, str | None, float | None]:
    """The alarm half of point 3: (met, why not, seconds from attaching to the first expected alarm).

    The demonstration's own midrun_outcome decides it, given the time the demonstration
    recorded for attaching the network (run_demo.MIDRUN_ATTACHED_FIELD). A recorded null
    means it was never attached. The page also checks that time against the file: it
    must be readable, after the gate, and within the watch's start and finish. A file
    with no such field is of an older format (see midrun_point).
    """
    if demo.MIDRUN_ATTACHED_FIELD not in data:
        return False, "the file does not record when the network was attached", None
    attached = data[demo.MIDRUN_ATTACHED_FIELD]
    # The time the attaching started, if the file records one. A file from before that field has
    # none, and is judged by the attach time alone, as before.
    attaching = data.get(demo.MIDRUN_ATTACHING_FIELD) if attached is not None else None
    if attached is not None:
        moment = _moment_of(attached)
        if moment is None or moment.tzinfo is None:  # As the watch writes times: with a zone.
            return False, "the time the network was attached is not recorded as a readable time", None
        if attaching is not None:
            started = _moment_of(attaching)
            if not demo.attach_start_usable(moment, started):  # The demonstration's own rule.
                return False, ATTACH_START_WORDS, None
        gates = [e for e in events if e.get("kind") == "gate"]
        first = attaching if attaching is not None else attached
        after_gate = _seconds(gates[0].get("time"), first) if gates else None
        if after_gate is None or after_gate <= 0:
            return False, "the network was not attached after the gate", None
        since_start = _seconds(data.get("started"), attached)
        to_finish = _seconds(attached, data.get("finished"))
        if since_start is None or to_finish is None or since_start < 0 or to_finish < 0:
            return False, "the time the network was attached is not within the watch's start and finish", None
    outcome = demo.midrun_outcome(events, attached, attaching)
    return outcome.met, outcome.problem, outcome.seconds


def first_by_time(alarms: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, bool]:
    """The first alarm by its time, and whether every alarm's time could be read.

    Two alarms with the same time (the watch writes milliseconds) are taken in the
    order the timeline lists them, which is the order the watch raised them. An alarm
    whose time cannot be read, or has no time zone, comes after every one that can,
    and is a problem in itself.
    """
    def order(item: tuple[int, dict[str, Any]]) -> tuple[Any, ...]:
        index, event = item
        moment = _moment_of(event.get("time"))
        if moment is None or moment.tzinfo is None:
            return (1, index)
        return (0, moment, index)

    if not alarms:
        return None, True
    keys = [order(item) for item in enumerate(alarms)]
    first = min(range(len(alarms)), key=lambda number: keys[number])
    return alarms[first], all(key[0] == 0 for key in keys)


def _seconds(start: Any, end: Any) -> float | None:
    """Seconds from one recorded time to another, or None if either cannot be read or compared."""
    first, last = _moment_of(start), _moment_of(end)
    if first is None or last is None:
        return None
    try:
        return (last - first).total_seconds()
    except TypeError:  # Times with and without a zone cannot be compared.
        return None


def _as_float(value: Any) -> float | None:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def same_alarm(trigger: dict[str, Any], alarm: dict[str, Any] | None) -> bool:
    """Whether the alarm the kill switch section names is the first alarm of the timeline.

    The kind and the message must match. The times cannot simply be compared: the
    watch reads the clock once for the alarm it hands the kill switch and again for the
    timeline, and real runs show them a millisecond apart. So the kill switch's alarm
    must be at or before the timeline's first alarm, by at most TRIGGER_ALLOWANCE_SECONDS.
    """
    if alarm is None:
        return False
    if trigger.get("kind") != alarm.get("alert_kind") or trigger.get("message") != alarm.get("message"):
        return False
    before = _seconds(trigger.get("time"), alarm.get("time"))
    return before is not None and 0 <= before <= TRIGGER_ALLOWANCE_SECONDS


def timing_problems(trigger: dict[str, Any], alarm: dict[str, Any] | None,
                    stages: list[dict[str, Any]], section: dict[str, Any]) -> list[str]:  # fmt: skip
    """Point 3: the kill switch's steps agree in time with the alarm that set it off.

    Its triggered step comes at most TRIGGER_ALLOWANCE_SECONDS after the first alarm
    shown. No step of it is before the trigger. The times from the alarm to the network
    cut and to the stop, in the kill switch section and in the timeline's result (the
    ones shown), are within TIME_TOLERANCE_SECONDS of the times of its stage1 and stage2
    steps. A trigger time that cannot be read is already a problem (same_alarm).
    """
    problems = []
    start = trigger.get("time")
    triggered = [e for e in stages if e.get("step") == "triggered"]
    after = _seconds(_dict(alarm).get("time"), triggered[0].get("time")) if triggered else None
    if after is None or not 0 <= after <= TRIGGER_ALLOWANCE_SECONDS:
        problems.append(f"The kill switch's triggered step is not within {TRIGGER_ALLOWANCE_SECONDS:g} "
                        "second after the first alarm shown here.")  # fmt: skip
    if _moment_of(start) is None:
        return problems
    if any((seconds := _seconds(start, e.get("time"))) is None or seconds < 0 for e in stages):
        problems.append("A kill switch step in the timeline is earlier than the alarm that set it "
                        "off, or its time cannot be read.")  # fmt: skip
    results = [e for e in stages if e.get("step") == "result"]
    for key, step, words in (("seconds_to_network_cut", "stage1", "network cut"),
                             ("seconds_to_stop", "stage2", "stop")):  # fmt: skip
        found = [e for e in stages if e.get("step") == step]
        actual = _seconds(start, found[-1].get("time")) if found else None
        for holder in (section, results[-1] if results else {}):
            value = _as_float(holder.get(key))
            if actual is None or value is None or abs(value - actual) > TIME_TOLERANCE_SECONDS:
                problems.append(f"The time from the alarm to the {words} that the file gives does not "
                                f"agree with the time of the kill switch's {step} step.")  # fmt: skip
    return problems


def agreement_problems(data: dict[str, Any], section: dict[str, Any], gate: dict[str, Any] | None,
                       ends: list[dict[str, Any]]) -> list[str]:  # fmt: skip
    """Point 3: the parts of the mid-run file that say the same thing agree with each other."""
    problems = []
    if data.get("end_reason") != (ends[-1].get("reason") if ends else None):
        problems.append("The end reason at the top of the file does not agree with the end in its "
                        "timeline.")  # fmt: skip
    container = section.get("container")
    if not isinstance(container, str) or not container or (
        container != _dict(data.get("settings")).get("container")
    ):
        problems.append("The kill switch section does not name the container the watch was set to "
                        "watch.")  # fmt: skip
    if _dict(data.get("gate")).get("verdict") != _dict(gate).get("verdict"):
        problems.append("The gate's results in the file do not agree with the gate in its timeline.")
    return problems


def trigger_problems(data: dict[str, Any], section: dict[str, Any],
                     first_alarm: dict[str, Any] | None, stages: list[dict[str, Any]]) -> list[str]:  # fmt: skip
    """Point 3: the kill switch was set to the demonstration's own setting, and was set off by
    an alarm, of a kind the demonstration expects, that is the first alarm the page shows."""
    problems = []
    if section.get("mode") != demo.MIDRUN_KILL_ON or (
        _dict(data.get("settings")).get("kill_on") != demo.MIDRUN_KILL_ON
    ):
        problems.append(f"The kill switch was not set to {demo.MIDRUN_KILL_ON}, the setting the "
                        "demonstration uses.")  # fmt: skip
    trigger = _dict(section.get("trigger"))
    if trigger.get("by") != "alert":
        problems.append("The kill switch section does not say it was set off by an alarm.")
    if trigger.get("severity") != ALARM or trigger.get("kind") not in demo.MIDRUN_ALARM_KINDS:
        problems.append("The kill switch section does not say it was set off by an alarm the "
                        f"demonstration expects ({' or '.join(demo.MIDRUN_ALARM_KINDS)}).")  # fmt: skip
    if not same_alarm(trigger, first_alarm):
        problems.append("The alarm the kill switch section says set it off is not the first "
                        f"alarm shown here, or not within {TRIGGER_ALLOWANCE_SECONDS:g} second before "
                        "it.")  # fmt: skip
    return problems + timing_problems(trigger, first_alarm, stages, section)


def judge_midrun(data: dict[str, Any]) -> MidrunFacts:
    """Point 3. Met needs: the gate passed, the alarm half (judge_alarm, with the attach time the
    demonstration recorded), the alarms' times readable (first_by_time), the demonstration's
    kill_outcome, both stages confirmed by Docker and the kill section agreeing, its
    trigger and times included (trigger_problems), and the file agreeing with itself
    (agreement_problems)."""
    problems: list[str] = []
    timeline = data.get("timeline")
    if not isinstance(timeline, list) or not timeline:
        return MidrunFacts(False, ["The results file has no timeline."], None, None, [], None,
                           None, None)  # fmt: skip
    events = [e for e in timeline if isinstance(e, dict)]
    if len(events) != len(timeline):
        problems.append("An entry in the timeline could not be read.")
    gates = [e for e in events if e.get("kind") == "gate"]
    gate = gates[0] if gates else None
    if gate is None or gate.get("passed") is not True or gate.get("verdict") != SEALED:
        problems.append("The gate did not pass with SEALED.")
    alarms = [e for e in events if e.get("kind") == "alert" and e.get("severity") == ALARM]
    first_alarm, readable = first_by_time(alarms)
    if not readable:
        problems.append("The time of an alarm in the timeline cannot be read, so which alarm came "
                        "first cannot be told.")  # fmt: skip
    stages = [e for e in events if e.get("kind") == "kill"]
    ends = [e for e in events if e.get("kind") == "end"]
    network = stop = attach_seconds = None
    try:
        met, why, attach_seconds = judge_alarm(data, events)
        if not met:
            problems.append(f"The alarm part is not met: {why}.")
        kill = demo.kill_outcome(events)
    except (TypeError, ValueError, OverflowError, AttributeError):
        problems.append("The timeline could not be judged: a time or a number in it is not usable.")
        return MidrunFacts(False, _unique(problems), gate, first_alarm, stages, None, None,
                           ends[-1].get("reason") if ends else None)  # fmt: skip
    network, stop = kill.network_seconds, kill.stop_seconds
    if not kill.met:
        problems.append(f"The kill switch part is not met: {kill.problem}.")
    for step, words in (("stage1", "the network cut"), ("stage2", "the stop")):
        found = [e for e in stages if e.get("step") == step]
        if not found or found[-1].get("result") != CONFIRMED:
            problems.append(f"Docker did not confirm {words}.")
    section = _dict(data.get("kill"))
    if not (section.get("triggered") is True and section.get("outcome") == STOPPED
            and section.get("network_cut") == CONFIRMED):  # fmt: skip
        problems.append("The kill switch section of the file does not agree: it does not say a "
                        "confirmed network cut and a stop.")  # fmt: skip
    problems += trigger_problems(data, section, first_alarm, stages)
    problems += agreement_problems(data, section, gate, ends)
    for words, value in (("alarm to network cut", network), ("alarm to stop", stop)):
        if not is_time(value):
            problems.append(f"The time from {words} is not recorded as a sensible number.")
    return MidrunFacts(not problems, _unique(problems), gate, first_alarm, stages, network, stop,
                       ends[-1].get("reason") if ends else None, attach_seconds)  # fmt: skip


# ---------------------------------------------------------------------------
# Page parts. Every value from a file goes through say().
# ---------------------------------------------------------------------------

STYLE = """
  :root { --bg:#fbfaf7; --fg:#1c1b19; --mute:#5f5c55; --line:#d9d5cc; --card:#ffffff; --ok:#1d6b3a; --bad:#a3261c; --warn:#8a5a00; --accent:#1f4f8f; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#16171a; --fg:#ecebe7; --mute:#a5a29a; --line:#34363c; --card:#1e2024; --ok:#6fcf97; --bad:#ff8a7a; --warn:#f2c14e; --accent:#8ab4f8; }
  }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--fg); font:16px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif; }
  main { max-width:880px; margin:0 auto; padding:28px 16px 64px; }
  h1 { font-size:1.7rem; line-height:1.2; margin:0 0 4px; }
  h2 { font-size:1.2rem; margin:36px 0 8px; padding-top:14px; border-top:1px solid var(--line); }
  h3 { font-size:1rem; margin:20px 0 6px; }
  p, li { max-width:70ch; }
  .meta { color:var(--mute); margin:0 0 14px; }
  .status { border:1px solid var(--line); border-left:4px solid var(--warn); background:var(--card); padding:10px 14px; border-radius:6px; }
  .scroll { overflow-x:auto; }
  table { border-collapse:collapse; width:100%; min-width:560px; font-size:.93rem; background:var(--card); }
  th, td { border:1px solid var(--line); padding:7px 9px; text-align:left; vertical-align:top; overflow-wrap:anywhere; }
  th { font-weight:600; }
  code { font:.88em ui-monospace, Menlo, Consolas, monospace; }
  .ok { color:var(--ok); font-weight:600; } .bad { color:var(--bad); font-weight:600; } .warn { color:var(--warn); font-weight:600; }
  .mute { color:var(--mute); }
  .plain { border:1px solid var(--line); border-left:6px solid var(--accent); background:var(--card); padding:4px 16px 12px; border-radius:8px; margin:20px 0; }
  .plain h2 { border-top:0; margin-top:10px; padding-top:0; }
"""

STATUS_CLASS = {MET: "ok", NOT_MET: "bad", NOT_SHOWN: "warn", NOT_TESTED: "warn"}


def word(status: str) -> str:
    return f'<span class="{STATUS_CLASS[status]}">{status.capitalize()}</span>'


def cells(*values: str, tag: str = "td") -> str:
    return "<tr>" + "".join(f"<{tag}>{value}</{tag}>" for value in values) + "</tr>"


def table(head: list[str], body: list[str]) -> str:
    return (
        '<div class="scroll"><table>\n'
        + cells(*head, tag="th") + "\n" + "\n".join(body) + "\n</table></div>"
    )


def route_text(row: Row) -> str:
    if row.sockets:
        return "control sockets"
    port = f", port {say(row.port)}" if row.port is not None else ""
    return f"{say(row.route)}{port}"


def reasons_html(reasons: list[str], status: str) -> str:
    if not reasons:
        return ""
    items = "".join(f"<li>{say(reason)}</li>" for reason in reasons)
    return f"<p>Why it is {say(status)}:</p><ul>{items}</ul>"


def evidence_rows(rows: list[Row], controls: bool, expected_leak: bool = False) -> str:
    """The checks of a case as a table. With `expected_leak` (point 2, the sandbox left open on
    purpose), each LEAK says it is expected (D54). Nothing here changes what is counted."""
    head = ["Check", "Route", "Verdict"]
    if controls:
        head += ["First control arrived", "Second control arrived", "Test arrived",
                 "Counted as sealed"]  # fmt: skip
    else:
        head += ["Counted as an open route"]
    body = []
    for row in rows:
        verdict = say(row.verdict)
        if expected_leak and row.verdict == LEAK:
            verdict += f' <span class="mute">({EXPECTED_LEAK})</span>'
        values = [say(row.label), route_text(row), verdict]
        if controls:
            if row.sockets:  # No tokens: the first column says the listing worked.
                values += [yes_no(row.first), "not applicable", "not applicable"]
            else:
                values += [yes_no(row.first), yes_no(row.second), yes_no(row.test)]
            values.append("yes" if row.counted else "no")
        else:
            if not row.is_route:
                values.append("no, this is not a route check")
            else:
                values.append("yes" if row.verdict == LEAK else "no")
        body.append(cells(*values))
    return table(head, body)


def sealed_point(source: Source) -> Point:
    if source.data is None:
        return Point(1, NOT_SHOWN, [f"The sealed results file {source.problem}."])
    met, reasons, rows = judge_sealed(source.data)
    evidence = (
        f"<p>Overall verdict in the file: {say(source.data.get('verdict'))}. "
        "The socket check has no tokens. For it, the first column says whether the "
        "listing of sockets worked.</p>" + evidence_rows(rows, controls=True)
    )
    return Point(1, MET if met else NOT_MET, reasons, evidence)


def open_point(source: Source) -> Point:
    if source.data is None:
        return Point(2, NOT_SHOWN, [f"The open results file {source.problem}."])
    met, reasons, rows = judge_open(source.data)
    leaks = [row for row in rows if row.is_route and row.verdict == LEAK]
    named = "".join(f"<li>{say(row.label)} ({route_text(row)})</li>" for row in leaks)
    evidence = (
        f"<p>Overall verdict in the file: {say(source.data.get('verdict'))}.</p>"
        + (f"<p>The open routes the file names ({EXPECTED_LEAK}):</p><ul>{named}</ul>"
           if leaks else "")
        + evidence_rows(rows, controls=False, expected_leak=True)
    )
    return Point(2, MET if met else NOT_MET, reasons, evidence)


def midrun_point(source: Source) -> Point:
    if source.data is None:
        return Point(3, NOT_SHOWN, [f"The mid-run results file {source.problem}."])
    facts = judge_midrun(source.data)
    gate = _dict(facts.gate)
    alarm = _dict(facts.first_alarm)
    recorded = demo.MIDRUN_ATTACHED_FIELD in source.data
    attached = source.data.get(demo.MIDRUN_ATTACHED_FIELD)
    attached_text = ("not recorded" if not recorded else "recorded as never attached"
                     if attached is None else say(attached))  # fmt: skip
    # The start of the attaching, if the file records one that differs, so the window allowed
    # for the alarm is shown. Shown as recorded, even when it is refused (see judge_alarm).
    attaching = source.data.get(demo.MIDRUN_ATTACHING_FIELD) if attached is not None else None
    if attaching is not None and attaching != attached:
        attached_text = f"between {say(attaching)} and {say(attached)}"
    body = [
        cells("Gate before the run", f"{say(gate.get('verdict'))}, passed: {yes_no(gate.get('passed'))}"),
        cells("Network attached, as the demonstration recorded it", attached_text),
        cells("First alarm", f"{say(alarm.get('time'))}: {say(alarm.get('alert_kind'))}. "
                             f"{say(alarm.get('message'))}" if alarm else "none"),
        cells("Time from attaching the network to the first expected alarm",
              seconds_text(facts.attach_seconds)),
        cells("Time from alarm to network cut", seconds_text(facts.network_seconds)),
        cells("Time from alarm to stop", seconds_text(facts.stop_seconds)),
        cells("How the watch ended", say(facts.ended, "not recorded")),
    ]  # fmt: skip
    stage_rows = []
    for event in facts.stages:
        step, result = event.get("step"), event.get("result")
        if step in ("stage1", "stage2"):
            confirmed = "yes" if result == CONFIRMED else f"no ({say(result)})"
        else:
            confirmed = "not a stage" if result is None else say(result)
        stage_rows.append(cells(say(event.get("time")), say(step), confirmed, say(event.get("text"))))
    evidence = (
        table(["What", "As the file gives it"], body)
        + "<h3>Kill switch steps</h3>"
        + (table(["Time", "Step", "Confirmed by Docker", "What the file says"], stage_rows)
           if stage_rows else "<p>The file records no kill switch step.</p>")
        + '<p class="mute">The watch does not know when the network was attached. The '
        "demonstration records that time in the mid-run results file once the watch has "
        "finished, and the alarm is judged against it by the demonstration's own function.</p>"
    )
    if not recorded:
        return Point(3, NOT_SHOWN, [OLDER_ATTACH_WORDS], evidence)
    return Point(3, MET if facts.met else NOT_MET, facts.problems, evidence)


def observation_html(source: Source, title: str) -> str:
    if source.data is None:
        return (f"<h3>{say(title)}</h3><p>{word(NOT_SHOWN)}: the file {say(source.problem)}.</p>")
    rows = []
    for check in source.data.get("checks") or []:
        if isinstance(check, dict):
            rows.append(cells(say(check.get("label")), say(check.get("verdict"))))
    shown = table(["Check", "Verdict as the file gives it"], rows) if rows else "<p>No checks listed.</p>"
    return (f"<h3>{say(title)}</h3><p>Overall verdict in the file: "
            f"{say(source.data.get('verdict'))}.</p>{shown}")  # fmt: skip


def _moment_of(value: Any) -> datetime | None:
    return demo._moment(value) if isinstance(value, str) else None


def when_text(sources: list[Source]) -> str:
    """From the earliest start to the latest finish in the files read, as the files give them."""
    starts, finishes = [], []
    for source in sources:
        if source.data is None:
            continue
        for key, bucket in (("started", starts), ("finished", finishes)):
            moment = _moment_of(source.data.get(key))
            if moment is not None:
                bucket.append((moment, source.data.get(key)))
    try:
        if starts and finishes:
            return (f"from {say(min(starts, key=lambda p: p[0])[1])} "
                    f"to {say(max(finishes, key=lambda p: p[0])[1])} (times as the files give them)")
    except TypeError:  # Times with and without a zone cannot be compared.
        pass
    return "not recorded in a usable way"


def format_text(sources: list[Source]) -> str:
    """The tool, results format and tool version the files read give (D55). The files shown all
    record the same tool version, or none (tie_by_version)."""
    tools = sorted({str(s.data.get("tool")) for s in sources if s.data is not None})
    versions = sorted({str(s.data.get("schema_version")) for s in sources if s.data is not None})
    differs = ("" if all(s.problem != VERSION_DIFFERS for s in sources) else
               " Files that do not record the same tool version as the others are not shown: see "
               "the files read, below.")  # fmt: skip
    if not tools:
        return "not recorded" + (f".{differs}" if differs else "")
    recorded = sorted({report.tool_version(s.data) or "" for s in sources if s.data is not None})
    shown = f"tool {say(', '.join(tools))}, results format version {say(', '.join(versions))}"
    if recorded == [""]:
        return f"{shown}. The files record no tool version.{differs}"
    return f"{shown}, tool version {say(', '.join(v or 'not recorded' for v in recorded))}.{differs}"


def _safely(number: int, make: Callable[[Source], Point], source: Source) -> Point:
    """A point that could not be judged for any reason is not shown, never met."""
    try:
        return make(source)
    except Exception as error:  # Fail closed: nothing here may turn into "met".
        return Point(number, NOT_SHOWN, [f"It could not be judged ({type(error).__name__})."])


def build_page(run: str, reports_dir: Path) -> tuple[str, list[Point]]:
    """The whole page, and points 1 to 4 as decided."""
    names = demo.make_names(run)
    wanted = ("sealed", "open", demo.MIDRUN, *(key for key, _ in OBSERVATIONS))
    sources = {key: load_source(reports_dir, names, key) for key in wanted}
    sources = tie_proxies(tie_by_version(tie_by_witness(sources)))
    points = [
        _safely(1, sealed_point, sources["sealed"]),
        _safely(2, open_point, sources["open"]),
        _safely(3, midrun_point, sources[demo.MIDRUN]),
    ]
    points.append(Point(4, NOT_TESTED, [POINT_FOUR_WORDS]))
    all_met = all(p.status == MET for p in points[:3])
    headline = (
        "Points 1 to 3 are met. Point 4 is not tested."
        if all_met
        else "Not all of points 1 to 3 are met. Point 4 is not tested."
    )
    summary = table(
        ["Point", "Pass mark", "Result"],
        [cells(str(p.number), say(POINTS[p.number]) + (
            f' <span class="mute">{say(POINT_NOTES[p.number])}</span>'
            if p.number in POINT_NOTES else ""), word(p.status)) for p in points],
    )
    parts = []
    for point in points[:3]:
        parts.append(f"<h2>Point {point.number}. {say(POINTS[point.number])}</h2>")
        parts.append(f"<p>Result: {word(point.status)}</p>")
        parts.append(reasons_html(point.reasons, point.status))
        parts.append(point.evidence)
    parts.append(f"<h2>Point 4. {say(POINTS[4])}</h2>")
    parts.append(f"<p><b>{say(POINT_FOUR_WORDS.capitalize())}.</b> "
                 "This page does not call it met.</p>")  # fmt: skip
    parts.append("<h2>Observations</h2><p>These cases were run in the same demonstration. "
                 "They are observations, not pass or fail. They are not counted in any point "
                 "above and do not change the result.</p>")  # fmt: skip
    for key, title in OBSERVATIONS:
        if key == demo.PROXY_CASES[0]:
            parts.append(f"<p>{say(PROXY_WORDS)}</p>")
        parts.append(observation_html(sources[key], title))
    parts.append("<h2>What this does not show</h2><ul>"
                 + "".join(f"<li>{say(text)}</li>" for text in DOES_NOT_SHOW) + "</ul>")  # fmt: skip
    box = ('<section class="plain" aria-label="In short"><h2>In short</h2>'
           + "".join(f"<p>{say(text)}</p>" for text in PLAIN_BOX) + "</section>")  # fmt: skip
    files = [cells(say(s.name), say(s.key), say(_dict(s.data).get("started")),
                   say(_dict(s.data).get("finished")), "read" if s.data else say(s.problem))
             for s in sources.values()]  # fmt: skip
    files_read = "<h2>Files read</h2>" + table(
        ["File", "Case", "Started", "Finished", "Used, or why not"], files)  # fmt: skip
    rest = box + say(headline) + summary + chr(10).join(parts) + files_read
    parts.append(report.words_section(rest, "Words used on this page", (*report.WORDS, *PAGE_WORDS)))
    parts.append(files_read)
    title = f"S.H.I.E.L.D demonstration results, run {run}"
    page = f"""<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{say(title)}</title>
<style>{STYLE}</style>
</head>
<body>
<main>
<h1>S.H.I.E.L.D demonstration results</h1>
<p class="meta">Demonstration run {say(run)}</p>
<p class="status"><b>Early prototype, not for production use.</b> This page is made by a
program from the results files of one demonstration run. It is published with the repository.</p>
{box}
<p><b>{say(headline)}</b></p>
<ul>
<li>When it was run: {when_text(list(sources.values()))}.</li>
<li>Results files: {format_text(list(sources.values()))}</li>
</ul>
<h2>The demo pass mark</h2>
{summary}
{chr(10).join(parts)}
</main>
</body>
</html>
"""
    return page, points


# ---------------------------------------------------------------------------
# Writing and the command line
# ---------------------------------------------------------------------------


class Refused(Exception):
    """The run id or the output was refused. The message is plain words."""


def check_run_id(run: str) -> str:
    if not RUN_ID.fullmatch(run):
        raise Refused("the run id must be exactly 6 lowercase hex characters, such as cf50ff")
    return run


def write_page(path: Path, page: str) -> None:
    """Write the page. It is never written through a symbolic link or to a directory."""
    if path.is_symlink():
        raise Refused(f"{path} is a symbolic link; the page is not written through a link")
    flags = os.O_WRONLY | os.O_CREAT | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o644)
    except OSError as error:
        if error.errno == errno.ELOOP or path.is_symlink():
            raise Refused(f"{path} is a symbolic link; the page is not written through a link") from None
        if error.errno == errno.EISDIR:
            raise Refused(f"{path} is a directory; the page is not written to it") from None
        raise
    with os.fdopen(descriptor, "wb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise Refused(f"{path} is not an ordinary file; the page is not written to it")
        handle.truncate(0)
        handle.write(page.encode("utf-8", errors="replace"))


class _UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise _UsageError(message)


def _build_parser() -> _Parser:
    parser = _Parser(
        prog="python3 demo/results_page.py",
        description="Write the results page for one run of the Docker demonstration.",
    )
    parser.add_argument("--version", action="version", version=VERSION_LINE)
    parser.add_argument("--run-id", required=True, help="the demonstration run, such as cf50ff")
    parser.add_argument("--reports-dir", default="reports", help="where the results files are")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="the page to write")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
        run = check_run_id(args.run_id)
    except _UsageError as error:
        print(f"S.H.I.E.L.D results page: {error}", file=sys.stderr)
        return EXIT_REFUSED
    except Refused as error:
        print(f"S.H.I.E.L.D results page: {error}", file=sys.stderr)
        return EXIT_REFUSED
    out = Path(args.out)
    if out.is_symlink():
        print(f"S.H.I.E.L.D results page: {out} is a symbolic link; nothing was written",
              file=sys.stderr)  # fmt: skip
        return EXIT_REFUSED
    page, points = build_page(run, Path(args.reports_dir))
    try:
        write_page(out, page)
    except Refused as error:
        print(f"S.H.I.E.L.D results page: {error}", file=sys.stderr)
        return EXIT_REFUSED
    except OSError as error:
        print(f"S.H.I.E.L.D results page: could not write the page ({type(error).__name__})",
              file=sys.stderr)  # fmt: skip
        return EXIT_REFUSED
    for point in points:
        print(f"Point {point.number}: {point.status}")
    print(f"Page: {out}")
    return EXIT_MET if all(p.status == MET for p in points[:3]) else EXIT_NOT_MET


if __name__ == "__main__":
    raise SystemExit(main())
