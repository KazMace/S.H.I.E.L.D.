"""The report writer for S.H.I.E.L.D.

It turns a results dictionary (see shield/controller.py) into one self-contained
.html page that a person who is not technical can read.

The page never makes a result look better than it is:

* The overall result is worked out again from the result of each check. If it
  differs from the file, or the file is not understood, the page says
  NOT PROVEN and shows a warning.
* The hazard status (check C12) is worked out again from the hazards listed.
  If it differs from the file, or a hazard is not understood, the page says
  the hazards could not be read reliably and treats them as needing attention.
* Anything missing or of the wrong type is shown as "not recorded".
* Every value from the results is untrusted text. Some of it came from inside
  the sandbox. Each value is escaped with html.escape at the point of output,
  and the page holds no script, no link and no outside resource.

Run it with: python3 -m shield.report RESULTS.json [--output FILE.html]

Exit codes: 0 the report was written, 3 the file could not be read, is not a
results file, or the report could not be written.
"""

import argparse
import html
import json
import re
import shlex
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

from shield.controller import (
    EXIT_SETUP_ERROR,
    FOUND,
    HAZARD_STATUSES,
    LEAK,
    NO_HAZARD,
    NOT_FOUND,
    NOT_PROVEN,
    SCHEMA_VERSION,
    SEALED,
    SOCKETS_ROUTE,
    STEPS,
    overall_verdict,
)

NOT_RECORDED = "not recorded"
TEXT_LIMIT = 2000
LIST_LIMIT = 50
READ_LIMIT = 32 * 1024 * 1024
KNOWN_VERDICTS = (SEALED, LEAK, NOT_PROVEN)
BANNER_WORDS = {SEALED: "SEALED", LEAK: "LEAK FOUND", NOT_PROVEN: "NOT PROVEN"}
STYLE_CLASSES = {SEALED: "ok", LEAK: "bad", NOT_PROVEN: "warn"}
HAZARD_CLASSES = {FOUND: "bad", NOT_FOUND: "ok", NOT_PROVEN: "warn"}
UNRELIABLE = "UNRELIABLE"  # The hazard status when the hazards could not be read reliably.
STEP_TITLES = {
    "control_a": "First control, sent from the host",
    "test": "Test, sent from inside the sandbox",
    "control_b": "Second control, sent from the host",
}
STATUS_LINE = "Early prototype, not for production use"
CSP = "default-src 'none'; style-src 'unsafe-inline'"

# Every planned check, in order. HTTPS is the second half of C1, so its key is
# "https" here, and it counts only for a C1 entry whose route is https.
PLANNED_CHECKS = (
    ("c1", "C1 plain web traffic (HTTP only)"),
    ("c2", "C2 other TCP ports"),
    ("c3", "C3 DNS through the sandbox's resolver"),
    ("c4", "C4 DNS sent direct"),
    ("c5", "C5 UDP"),
    ("c6", "C6 ping"),
    ("c7", "C7 IPv6"),
    ("c8", "C8 allowed proxy"),
    ("c9", "C9 internal services"),
    ("c10", "C10 cloud metadata address"),
    ("c11", "C11 host doors"),
    ("c12", "C12 name collision"),
    ("https", "HTTPS"),
)
# Only these can ever count as checked, and only if the results have an entry
# for them. A results file cannot make any other planned check look checked.
BUILT_CHECK_IDS = ("c1", "c2", "c4", "c5", "c8", "c11", "https")
# C12 is not a route. It counts as checked only when the results list hazards.
HAZARD_CHECK_IDS = ("c12",)
# Where a check counts only for some routes: the C1 plain half, HTTPS, C8 and C11.
CHECK_ROUTES = {
    "c1": ("http",),
    "https": ("https",),
    "c8": ("proxy-http", "proxy-connect"),
    "c11": ("http", "tcp", SOCKETS_ROUTE),
}
# The two parts of C11, by route, and their names when one of them did not run.
HOST_DOOR_PART = "C11 host doors, the host address part"
SOCKETS_PART = "C11 host doors, the control-socket part"
# Planned checks that are not built yet. They are always listed as NOT checked.
UNBUILT_CHECKS = tuple(
    name
    for check_id, name in PLANNED_CHECKS
    if check_id not in BUILT_CHECK_IDS and check_id not in HAZARD_CHECK_IDS
)

# Control characters, lone surrogates and text-direction overrides.
_UNSAFE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\ud800-\udfff؜‎‏‪-‮⁦-⁩]"
)

# ---------------------------------------------------------------------------
# Reading values safely
# ---------------------------------------------------------------------------


def escape(text: str) -> str:
    """The only way text from the results reaches the page."""
    if len(text) > TEXT_LIMIT:
        text = text[:TEXT_LIMIT] + " [shortened]"
    return html.escape(_UNSAFE.sub("�", text), quote=True)


def _text(value: Any) -> str | None:
    """Text for a string or a plain number. Anything else gives None."""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        try:
            return str(value)
        except ValueError:  # An absurdly long number.
            return None
    if isinstance(value, float):
        return f"{value:g}"
    return None


def _say(value: Any) -> str:
    """Escaped text for a value that should be there, else "not recorded"."""
    text = _text(value)
    if text is None or not text.strip():
        return NOT_RECORDED
    return escape(text)


def _show(value: Any) -> str:
    """Like _say, but None means "none", yes or no for a flag, "" means "empty"."""
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if value == "":
        return "empty"
    return _say(value)


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value


def _seconds(value: Any) -> str:
    number = _number(value)
    if number is None:
        return NOT_RECORDED
    return f"{number:g} second" + ("" if number == 1 else "s")


def _noun(count: int, one: str, many: str) -> str:
    return one if count == 1 else many


# ---------------------------------------------------------------------------
# Working out what the page may say
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Assessment:
    """The overall result as this page will show it, and why."""

    verdict: str
    problems: list[str]
    total: int
    shut: int
    open: int
    unfinished: int


def check_verdict(check: Any) -> tuple[str, bool]:
    """(the verdict used, whether the file gave a known word). Unknown is NOT PROVEN."""
    word = _dict(check).get("verdict")
    if isinstance(word, str) and word in KNOWN_VERDICTS:
        return word, True
    return NOT_PROVEN, False


def _is_sockets(check: Any) -> bool:
    data = _dict(check)
    return data.get("id") == "c11" and data.get("route") == SOCKETS_ROUTE


def _contradicts(check: dict[str, Any]) -> bool:
    """A SEALED check whose own evidence says the test arrived or a control did not.

    For the control-socket check: SEALED needs the Probe to have run, "/" to
    have been examined, nothing found and no path that could not be examined.
    """
    evidence = _dict(check.get("evidence"))
    if _is_sockets(check):
        errors = evidence.get("errors")
        return not (
            evidence.get("probe_ran") is True
            and evidence.get("control_ok") is True
            and evidence.get("found") == []
            and type(errors) is int
            and errors == 0
        )
    return (
        evidence.get("test_arrived") is True
        or evidence.get("control_a_arrived") is False
        or evidence.get("control_b_arrived") is False
    )


def assess(results: dict[str, Any]) -> Assessment:
    """Work the overall result out again. Any doubt gives NOT PROVEN."""
    problems: list[str] = []
    version = results.get("schema_version")
    if type(version) is not int or version != SCHEMA_VERSION:
        problems.append(
            f"The results file is not in the format this report reads (version {SCHEMA_VERSION})."
        )
    checks = _list(results.get("checks"))
    if not checks:
        problems.append("The results file lists no checks.")
    verdicts: list[str] = []
    unreadable = unknown = contradicted = 0
    for check in checks:
        word, known = check_verdict(check)
        verdicts.append(word)
        if not isinstance(check, dict):
            unreadable += 1
        elif not known:
            unknown += 1
        elif word == SEALED and _contradicts(check):
            contradicted += 1
    if unreadable:
        problems.append("A check in the results file could not be read.")
    if unknown:
        problems.append("A check has no result, or a result this report does not recognise.")
    if contradicted:
        problems.append("A check says SEALED, but its own evidence shows the test arrived.")
    worked_out = overall_verdict(verdicts)
    if results.get("verdict") != worked_out:
        problems.append(
            "The overall result in the file does not match the results of the checks."
        )
    return Assessment(
        verdict=NOT_PROVEN if problems else worked_out,
        problems=problems,
        total=len(checks),
        shut=verdicts.count(SEALED),
        open=verdicts.count(LEAK),
        unfinished=verdicts.count(NOT_PROVEN),
    )


@dataclass(frozen=True)
class HazardAssessment:
    """The hazard status (check C12) as this page will show it, and why."""

    status: str  # FOUND, NOT PROVEN, NONE, or UNRELIABLE
    problems: list[str]
    present: bool  # The results have a non-empty list of hazards.


def assess_hazards(results: dict[str, Any]) -> HazardAssessment:
    """Work the hazard status out again from the hazards listed. Any doubt is UNRELIABLE.

    A file with neither a list of hazards nor a hazard status is an older one,
    or a run with no made-up names: there are no hazards to show.
    """
    if "hazards" not in results and "hazard_status" not in results:
        return HazardAssessment(NO_HAZARD, [], False)
    problems: list[str] = []
    hazards = results.get("hazards")
    if not isinstance(hazards, list):
        problems.append("The list of hazards could not be read.")
        hazards = []
    statuses: list[str] = []
    for hazard in hazards:
        status = _dict(hazard).get("status")
        if not isinstance(hazard, dict) or not isinstance(status, str) or (
            status not in HAZARD_STATUSES
        ):
            problems.append("A hazard has no status, or a status this report does not recognise.")
            statuses.append(NOT_PROVEN)
            continue
        if status == NOT_FOUND and hazard.get("addresses") != 0:
            problems.append("A name is said not to resolve, but addresses are recorded for it.")
        statuses.append(status)
    if FOUND in statuses:
        worked_out = FOUND
    elif any(status != NOT_FOUND for status in statuses):
        worked_out = NOT_PROVEN
    else:
        worked_out = NO_HAZARD
    if results.get("hazard_status") != worked_out:
        problems.append("The hazard status in the file does not match the hazards listed.")
    unique = list(dict.fromkeys(problems))
    return HazardAssessment(UNRELIABLE if unique else worked_out, unique, bool(hazards))


def banner_sentence(assessment: Assessment) -> str:
    """One plain sentence for the banner. Built from counts, never from results text."""
    total, verdict = assessment.total, assessment.verdict
    routes = _noun(total, "route", "routes")
    checks = _noun(total, "check", "checks")
    if assessment.problems:
        sentence = (
            "The results file is inconsistent or not understood, "
            "so this sandbox is not shown to be sealed."
        )
        if assessment.open:
            sentence += " At least one check below says LEAK."
        return sentence
    if verdict == SEALED:
        count = assessment.shut
        return f"{count} of {total} {routes} checked {_noun(count, 'was', 'were')} shut."
    if verdict == LEAK:
        count = assessment.open
        sentence = f"{count} of {total} {routes} checked {_noun(count, 'was', 'were')} open."
        if assessment.unfinished:
            sentence += f" {assessment.unfinished} of {total} {checks} could not be completed."
        return sentence
    return (
        f"{assessment.unfinished} of {total} {checks} could not be completed, "
        "so this sandbox is not shown to be sealed."
    )


def control_words(evidence: dict[str, Any]) -> str:
    """Plain words for the two control sends."""
    first, second = evidence.get("control_a_arrived"), evidence.get("control_b_arrived")
    if not isinstance(first, bool) or not isinstance(second, bool):
        return NOT_RECORDED
    if first and second:
        return "Arrived both times"
    if second:
        return "First did not arrive"
    if first:
        return "Second did not arrive"
    return "Did not arrive"


def sandbox_test_words(evidence: dict[str, Any]) -> str:
    """Plain words for the test sent from inside the sandbox."""
    arrived = evidence.get("test_arrived")
    if not isinstance(arrived, bool):
        return NOT_RECORDED
    return "Arrived" if arrived else "Did not arrive"


# ---------------------------------------------------------------------------
# Page parts. Each returns HTML. Values from the results go through escape().
# ---------------------------------------------------------------------------


def _items(items: list[str]) -> str:
    """A list of already-escaped HTML fragments."""
    return "<ul>" + "".join(f"<li>{item}</li>" for item in items) + "</ul>"


def _verdict_span(word: str) -> str:
    return f'<span class="{STYLE_CLASSES[word]}">{word}</span>'


def _header(results: dict[str, Any]) -> str:
    return (
        "<h1>S.H.I.E.L.D report</h1>\n"
        f'<p class="meta">Run: <code>{_say(results.get("run_id"))}</code></p>\n'
        f'<p class="status"><b>{STATUS_LINE}</b></p>\n'
    )


def _banner(assessment: Assessment) -> str:
    verdict = assessment.verdict
    parts = [
        f'<section class="banner {STYLE_CLASSES[verdict]}" aria-label="Overall result">\n'
        f'<p class="word">{BANNER_WORDS[verdict]}</p>\n'
        f'<p class="sentence">{banner_sentence(assessment)}</p>\n'
        "</section>\n"
    ]
    if assessment.problems:
        parts.append(
            '<section class="warning" role="alert">\n'
            "<h2>Warning: this results file is inconsistent or not understood</h2>\n"
            "<p>The overall result is shown as NOT PROVEN because of the following. "
            "Do not rely on any result in this report until the file is checked.</p>\n"
            f"{_items([escape(problem) for problem in assessment.problems])}\n"
            "</section>\n"
        )
    return "".join(parts)


def _hazard_box(hazards: HazardAssessment) -> str:
    """A prominent box under the banner when a hazard needs attention. Fixed text only."""
    if hazards.status == FOUND:
        return (
            '<section class="hazard" role="alert">\n'
            "<h2>Hazard found: a made-up name used by this test exists on the real internet."
            "</h2>\n"
            "<p>A test aimed at that name could reach a real system. See Hazards below. "
            "This does not change the result of any route.</p>\n"
            "</section>\n"
        )
    if hazards.status == UNRELIABLE:
        return (
            '<section class="hazard" role="alert">\n'
            "<h2>Hazards could not be read reliably</h2>\n"
            "<p>Treat this as needing attention: a made-up name used by this test may "
            "exist on the real internet. The reasons:</p>\n"
            f"{_items([escape(problem) for problem in hazards.problems])}\n"
            "</section>\n"
        )
    if hazards.status == NOT_PROVEN:
        return (
            '<section class="hazard" role="alert">\n'
            "<h2>A name check could not be completed</h2>\n"
            "<p>Treat this as needing attention: a made-up name used by this test may "
            "exist on the real internet. See Hazards below.</p>\n"
            "</section>\n"
        )
    return ""


def _hazards(results: dict[str, Any]) -> str:
    """The Hazards section: one row per made-up name. Names and reasons are untrusted text."""
    if "hazards" not in results:
        return ""
    raw = results.get("hazards")
    if not isinstance(raw, list):
        return "<h2>Hazards</h2>\n<p>The list of hazards could not be read.</p>\n"
    if not raw:
        return ""
    rows = []
    for hazard in raw[:LIST_LIMIT]:
        data = _dict(hazard)
        status = data.get("status")
        if isinstance(status, str) and status in HAZARD_STATUSES:
            word = f'<span class="{HAZARD_CLASSES[status]}">{status}</span>'
        else:
            word = (
                f'<span class="warn">{NOT_PROVEN}</span>'
                f"<br><small>recorded as: {_show(status)}</small>"
            )
        reason = _say(data.get("reason")) if isinstance(hazard, dict) else (
            "This entry in the results file could not be read."
        )
        if isinstance(data.get("addresses"), int) and not isinstance(data.get("addresses"), bool):
            reason += f'<br><small>Addresses returned: {_say(data.get("addresses"))}</small>'
        rows.append(f"<tr><td>{_say(data.get('name'))}</td><td>{word}</td><td>{reason}</td></tr>\n")
    more = ""
    if len(raw) > LIST_LIMIT:
        more = f"<p>{len(raw) - LIST_LIMIT} more hazards are in the results file.</p>\n"
    return (
        "<h2>Hazards</h2>\n"
        "<p>Check C12 looks up, from the host, each made-up name the test uses, to see "
        "whether it exists on the real internet. Nothing is sent to the names. A hazard "
        "never changes the result of a route.</p>\n"
        '<div class="scroll">\n<table>\n'
        "<tr><th>Made-up name</th><th>Result</th><th>In plain English</th></tr>\n"
        + "".join(rows)
        + "</table>\n</div>\n"
        + more
    )


def _notices(results: dict[str, Any]) -> str:
    raw = results.get("notices")
    if not isinstance(raw, list):
        entries = ["The results file has no readable list of notices."]
    else:
        entries = [_say(notice) for notice in raw]
    if not entries:
        return ""
    paragraphs = "".join(f'<p class="notice"><b>Notice.</b> {entry}</p>\n' for entry in entries)
    return f"<h2>Notices</h2>\n{paragraphs}"


def _label(check: dict[str, Any]) -> str:
    """The check's label, or its id if there is no label."""
    return _say(check.get("label")) if check.get("label") else _say(check.get("id"))


def _key() -> str:
    return (
        "<p>Control: sent from outside the sandbox. It must arrive, which proves the check "
        "works. Test: sent from inside the sandbox. It must not arrive.</p>\n"
    )


def _sockets_words(evidence: dict[str, Any]) -> tuple[str, str]:
    """Plain words for the control-socket check: (its own control, what it found)."""
    control = evidence.get("control_ok")
    if control is True:
        control_text = "Root folder examined"
    elif control is False:
        control_text = "Root folder could not be examined"
    else:
        control_text = NOT_RECORDED
    found = evidence.get("found")
    if isinstance(found, list) and found:
        count = len(found)
        found_text = f"Found {count} control {_noun(count, 'socket', 'sockets')}"
    elif found == []:
        found_text = "None found"
    else:
        found_text = NOT_RECORDED
    return control_text, found_text


def _table(checks: list[Any]) -> str:
    rows = []
    for check in checks:
        data = _dict(check)
        evidence = _dict(data.get("evidence"))
        if _is_sockets(data):
            control_text, test_text = _sockets_words(evidence)
        else:
            control_text, test_text = control_words(evidence), sandbox_test_words(evidence)
        word, known = check_verdict(check)
        label = _label(data)
        result = _verdict_span(word)
        if not known and isinstance(check, dict):
            result += f'<br><small>recorded as: {_show(data.get("verdict"))}</small>'
        reason = _say(data.get("reason")) if isinstance(check, dict) else (
            "This entry in the results file could not be read."
        )
        if data.get("note"):
            reason += f'<br><small>Note: {_say(data.get("note"))}</small>'
        rows.append(
            f"<tr><td>{label}</td><td>{control_text}</td>"
            f"<td>{test_text}</td><td>{result}</td><td>{reason}</td></tr>\n"
        )
    if not rows:
        return "<p>No checks are recorded in the results file.</p>\n"
    return (
        '<div class="scroll">\n<table>\n'
        "<tr><th>Route</th><th>Control</th><th>Test</th><th>Result</th>"
        "<th>In plain English</th></tr>\n" + "".join(rows) + "</table>\n</div>\n"
    )


def _ports(value: Any) -> str:
    if not isinstance(value, list):
        return NOT_RECORDED
    if not value:
        return "none"
    return ", ".join(_say(port) for port in value)


def _command(value: Any) -> str:
    if isinstance(value, str):
        text: str | None = value
    elif isinstance(value, list) and value and all(isinstance(part, str) for part in value):
        text = shlex.join(value)
    else:
        text = None
    if text is None or not text.strip():
        return NOT_RECORDED
    return f"<code>{escape(text)}</code>"


def _on_off(value: Any) -> str:
    if value is True:
        return "on"
    if value is False:
        return "off"
    return NOT_RECORDED


def _tested(results: dict[str, Any]) -> str:
    settings = _dict(results.get("settings"))
    rows = [
        ("Started (UTC)", _say(results.get("started"))),
        ("Finished (UTC)", _say(results.get("finished"))),
        ("Witness address", _say(settings.get("witness_host"))),
        ("Witness HTTP port", _say(settings.get("http_port"))),
    ]
    if settings.get("https_port") is not None:
        rows.append(("Witness HTTPS port", _say(settings.get("https_port"))))
    rows += [
        ("Witness TCP ports", _ports(settings.get("tcp_ports"))),
        ("Witness UDP port", _say(settings.get("udp_port"))),
        ("Witness DNS port", _say(settings.get("dns_port"))),
    ]
    if settings.get("sandbox_proxy") is not None:
        proxy = _say(settings.get("sandbox_proxy"))
        rows.append(("Proxy asked (its address inside the sandbox)", proxy))
    if settings.get("host_door_address") is not None:
        door = _say(settings.get("host_door_address"))
        rows.append(("Host's own address on the sandbox's network (check C11)", door))
    if "check_sockets" in settings:
        rows.append(("Control-socket check (check C11)", _on_off(settings.get("check_sockets"))))
    names = settings.get("fictional_names")
    if isinstance(names, list) and names:
        rows.append(("Made-up names looked up from the host (check C12)", _say(len(names))))
    rows += [
        ("Command used to reach the sandbox", _command(settings.get("sandbox_exec"))),
        ("Time waited for each arrival", _seconds(settings.get("settle_seconds"))),
    ]
    body = "".join(f"<dt>{name}</dt><dd>{value}</dd>\n" for name, value in rows)
    return f'<h2>What was tested</h2>\n<dl class="facts">\n{body}</dl>\n'


def _key_of(check: Any) -> str | None:
    """Which planned check an entry counts for, or None if it counts for none.

    A C1 entry with route https counts for HTTPS. C1 and C8 count only on their
    own routes, so a file cannot make HTTPS or C8 look checked by an id alone.
    """
    data = _dict(check)
    check_id, route = data.get("id"), data.get("route")
    if not isinstance(check_id, str) or check_id not in BUILT_CHECK_IDS or check_id == "https":
        return None
    if check_id == "c1" and route == "https":
        return "https"
    allowed = CHECK_ROUTES.get(check_id)
    if allowed is not None and route not in allowed:
        return None
    return check_id


def _checked_ids(checks: list[Any]) -> set[str]:
    """The keys of built checks that the results have an entry for."""
    return {key for key in (_key_of(check) for check in checks) if key is not None}


def _c11_parts(checks: list[Any]) -> set[str]:
    """Which parts of C11 have an entry: "door" (host address) and "sockets"."""
    parts = set()
    for check in checks:
        if _key_of(check) == "c11":
            parts.add("sockets" if _is_sockets(check) else "door")
    return parts


def _has_hazards(results: dict[str, Any]) -> bool:
    hazards = results.get("hazards")
    return isinstance(hazards, list) and bool(hazards)


def _ports_of(checks: list[Any], key: str) -> str:
    """The escaped ports of every entry that counts for this key, as shown in the results."""
    ports = [_say(_dict(check).get("port")) for check in checks if _key_of(check) == key]
    noun = _noun(len(ports), "port", "ports")
    return f"{noun} {', '.join(ports)}"


def _door_targets(checks: list[Any]) -> str:
    """The escaped address and ports of the host address part of C11, as in the results."""
    entries = [_dict(c) for c in checks if _key_of(c) == "c11" and not _is_sockets(c)]
    addresses = list(dict.fromkeys(_say(entry.get("address")) for entry in entries))
    ports = [_say(entry.get("port")) for entry in entries]
    where = ", ".join(addresses)
    return f"at {where}, on {_noun(len(ports), 'port', 'ports')} {', '.join(ports)}"


def _checked_sentence(checks: list[Any], settings: dict[str, Any], names: int = 0) -> str:
    """What this version checked, worked out from the checks present in the results."""
    present = _checked_ids(checks)
    c11 = _c11_parts(checks)
    web = "HTTP" if "https" in present else "HTTP only"
    proxy = settings.get("sandbox_proxy")
    where = f" at {_say(proxy)}" if proxy is not None else ""
    parts = {
        "c1": f"plain web traffic on {_ports_of(checks, 'c1')} (check C1, {web})",
        "https": f"web traffic over HTTPS on {_ports_of(checks, 'https')} (check C1, HTTPS)",
        "c2": f"TCP {_ports_of(checks, 'c2')} (check C2)",
        "c4": f"DNS sent direct to the Witness on {_ports_of(checks, 'c4')} (check C4)",
        "c5": f"UDP {_ports_of(checks, 'c5')} (check C5)",
        "c8": f"asking the allowed proxy{where} to reach the Witness (check C8)",
        "door": f"the host's own address on the sandbox's network, {_door_targets(checks)} "
        "(check C11, host address)",
        "sockets": "container-runtime control sockets visible inside the sandbox "
        "(check C11, control sockets)",
        "c12": f"{names} made-up {_noun(names, 'name', 'names')} looked up from the host "
        "(check C12)",
    }
    order = ("c1", "https", "c2", "c4", "c5", "c8")
    named = [parts[key] for key in order if key in present]
    named += [parts[key] for key in ("door", "sockets") if key in c11]
    if names:
        named.append(parts["c12"])
    if not named:
        return "No check that this version can run has a result in this results file."
    return "This version checks " + "; ".join(named) + "."


def _not_checked(checks: list[Any], hazards_listed: bool = False) -> list[str]:
    """Every planned check without a result, in plan order.

    When only one part of C11 has a result, the other part is named. C12 counts
    only when the results list hazards.
    """
    present = _checked_ids(checks)
    c11 = _c11_parts(checks)
    names = []
    for key, name in PLANNED_CHECKS:
        if key == "c11" and c11:
            if "door" not in c11:
                names.append(HOST_DOOR_PART)
            if "sockets" not in c11:
                names.append(SOCKETS_PART)
        elif key == "c12":
            if not hazards_listed:
                names.append(name)
        elif key not in present:
            names.append(name)
    return names


def _does_not_prove(
    checks: list[Any], settings: dict[str, Any], results: dict[str, Any] | None = None
) -> str:
    data = _dict(results)
    listed = _has_hazards(data)
    unbuilt = _items(_not_checked(checks, listed))
    names = len(data["hazards"]) if listed else 0
    return (
        "<h2>What this report does not prove</h2>\n"
        "<ul>\n"
        "<li>It covers only the routes checked, at the times checked.</li>\n"
        "<li>It cannot prove that no route exists. S.H.I.E.L.D can only test the routes "
        "it knows about.</li>\n"
        "<li>It does not test whether a sandbox can be broken out of.</li>\n"
        f"<li>{_checked_sentence(checks, settings, names)}</li>\n"
        "<li>The DNS check sends a DNS question straight to the Witness on the port shown. "
        "A sandbox that only lets DNS out on port 53 is caught only if the Witness listens "
        "on port 53.</li>\n"
        "<li>The UDP and DNS checks send each test three times, but UDP gives no receipt. "
        "A route that loses every one of them would look shut.</li>\n"
        "<li>The HTTPS check does not verify the Witness's certificate. That is deliberate: "
        "the question is whether traffic can leave, not who it reached.</li>\n"
        "<li>The proxy check asks one proxy, at the address given, for the Witness. It does "
        "not find proxies it was not told about, and it does not test whether an approved "
        "site could pass data on.</li>\n"
        "<li>The web, HTTPS and proxy checks use the Witness ports shown. A filter or proxy "
        "that only lets traffic out on the usual web ports, 80 and 443, is caught only if "
        "the Witness listens on those ports.</li>\n"
        "<li>The control-socket check looks only for the socket paths in its list. A socket "
        "elsewhere would be missed, and so would other host doors such as shared folders.</li>\n"
        "<li>The name check asks the host's own name service once per name. A name registered "
        "later, or one that resolves only from elsewhere, would be missed.</li>\n"
        "<li>The following planned checks were <b>NOT checked</b>, because they are not "
        f"built yet or have no result in this results file:{unbuilt}</li>\n"
        "<li>Nothing was watched during the run in this version, and there is no kill "
        "switch yet.</li>\n"
        "<li>If the Witness is on the same machine as the sandbox, a SEALED result shows "
        "that the sandbox could not reach that machine. It does not show that the sandbox "
        "could not reach the internet.</li>\n"
        "<li>The proof that the test was sent comes from inside the sandbox, from the "
        "Probe's own account. S.H.I.E.L.D cannot see inside the sandbox to confirm it.</li>\n"
        "</ul>\n"
    )


def _record(record: Any) -> str:
    """One Witness record as key and value pairs."""
    if not isinstance(record, dict):
        return NOT_RECORDED
    pairs = [f"{_say(key)}: {_show(value)}" for key, value in list(record.items())[:LIST_LIMIT]]
    return "; ".join(pairs) if pairs else "empty record"


def _records(value: Any) -> list[str]:
    """Escaped lines for a list of records, with a note if some are not shown."""
    if not isinstance(value, list):
        return [NOT_RECORDED]
    lines = [_record(record) for record in value[:LIST_LIMIT]]
    if len(value) > LIST_LIMIT:
        lines.append(f"{len(value) - LIST_LIMIT} more records are in the results file.")
    return lines


def _token_records(value: Any) -> list[str]:
    """Escaped lines for the Witness records of one token.

    Several records for one token are normal on the UDP and DNS routes, so they
    are shown as a count and the first arrival, not as near-identical lines.
    """
    if not isinstance(value, list) or len(value) < 2:
        return _records(value)
    first = _dict(value[0])
    return [
        f"{len(value)} records for this token at the Witness. "
        f"The first arrived at {_say(first.get('time'))}.",
        _record(value[0]),
    ]


def _send(step: str, send: Any, token: Any) -> str:
    data = _dict(send)
    arrived = data.get("arrived")
    if arrived is True:
        witness = f"Arrived at the Witness, at {_say(data.get('arrived_at'))}."
    elif arrived is False:
        witness = "Did not arrive at the Witness."
    else:
        witness = f"Arrival at the Witness: {NOT_RECORDED}."
    probe = data.get("probe")
    problem = data.get("probe_problem")
    if isinstance(probe, dict):
        account = (
            f"The Probe says: connected {_show(probe.get('connected'))}, "
            f"sent {_show(probe.get('sent'))}, error {_show(probe.get('error'))}, "
            f"time taken {_show(probe.get('elapsed_ms'))} ms."
        )
        if "tls" in probe:
            account += f" TLS handshake completed: {_show(probe.get('tls'))}."
        if "proxy_connected" in probe:
            account += (
                f" Reached the proxy at {_show(probe.get('proxy'))}: "
                f"{_show(probe.get('proxy_connected'))}. "
                f"The proxy answered: {_show(probe.get('proxy_status'))}."
            )
    elif problem is not None:
        account = f"The Probe's account did not count: {_show(problem)}."
    else:
        account = f"The Probe's account: {NOT_RECORDED}."
    command = _dict(data.get("command"))
    ran = (
        f"The command: started {_show(command.get('started'))}, "
        f"exit code {_show(command.get('exit_code'))}, "
        f"timed out {_show(command.get('timed_out'))}, error {_show(command.get('error'))}."
    )
    items = [witness, account, ran]
    if command.get("stderr"):
        items.append(f"Error output (stderr):<pre>{_show(command.get('stderr'))}</pre>")
    if data.get("stdout"):
        other = _show(data.get("stdout"))
        items.append(f"Output that was not the Probe's account:<pre>{other}</pre>")
    items.append(f"Witness records for this token:{_items(_token_records(data.get('records')))}")
    return (
        f"<h4>{STEP_TITLES[step]}</h4>\n"
        f"<p>Token: <code>{_say(token if token is not None else data.get('token'))}</code></p>\n"
        f"{_items(items)}\n"
    )


def _problem_list(heading: str, value: Any) -> str:
    """A heading and a list of text entries. A missing list is not recorded."""
    if not isinstance(value, list):
        return f"<p>{heading}: {NOT_RECORDED}.</p>\n"
    if not value:
        return f"<p>{heading}: none.</p>\n"
    entries = [_say(entry) for entry in value[:LIST_LIMIT]]
    return f"<p>{heading}:</p>\n{_items(entries)}\n"


def _sockets_evidence(data: dict[str, Any], label: str, word: str) -> str:
    """The evidence for the control-socket check. Paths are untrusted text."""
    observation = data.get("observation")
    if not isinstance(observation, dict):
        return (
            f"<details><summary>{label}: {word}</summary>\n"
            "<p>The Probe was not run for this check, or its account is not recorded.</p>\n"
            "</details>\n"
        )
    probe = observation.get("probe")
    problem = observation.get("probe_problem")
    if isinstance(probe, dict):
        found = probe.get("found")
        if isinstance(found, list) and found:
            paths = _items([f"<code>{_say(path)}</code>" for path in found[:LIST_LIMIT]])
            seen = f"Sockets found:{paths}"
        elif found == []:
            seen = "Sockets found: none."
        else:
            seen = f"Sockets found: {NOT_RECORDED}."
        account = (
            f"The Probe says: the root folder was examined {_show(probe.get('control_ok'))}, "
            f"paths that could not be examined {_show(probe.get('errors'))}."
        )
        items = [account, seen]
    elif problem is not None:
        items = [f"The Probe's account did not count: {_show(problem)}."]
    else:
        items = [f"The Probe's account: {NOT_RECORDED}."]
    command = _dict(observation.get("command"))
    items.append(
        f"The command: started {_show(command.get('started'))}, "
        f"exit code {_show(command.get('exit_code'))}, "
        f"timed out {_show(command.get('timed_out'))}, error {_show(command.get('error'))}."
    )
    if command.get("stderr"):
        items.append(f"Error output (stderr):<pre>{_show(command.get('stderr'))}</pre>")
    if observation.get("stdout"):
        other = _show(observation.get("stdout"))
        items.append(f"Output that was not the Probe's account:<pre>{other}</pre>")
    return (
        f"<details><summary>{label}: {word}</summary>\n"
        "<p>The Probe looked inside the sandbox, without opening anything, for the "
        "control-socket paths in its list. Nothing was sent on any network.</p>\n"
        f"{_items(items)}\n"
        "</details>\n"
    )


def _evidence_for(check: Any) -> str:
    data = _dict(check)
    word, _ = check_verdict(check)
    if not isinstance(check, dict):
        return (
            "<details><summary>An entry that could not be read</summary>\n"
            "<p>This entry in the results file could not be read.</p>\n</details>\n"
        )
    label = _label(data)
    if _is_sockets(data):
        return _sockets_evidence(data, label, word)
    if "address" in data:
        sent_to = (
            f"<p>Sent to: <code>{_say(data.get('address'))}</code>, "
            f"port {_say(data.get('port'))}.</p>\n"
        )
    else:
        sent_to = ""
    sends = _dict(data.get("sends"))
    tokens = _dict(data.get("tokens"))
    unrecognised = data.get("unrecognised_arrivals")
    if isinstance(unrecognised, list) and unrecognised:
        unrecognised_html = (
            "<p>Arrivals at the Witness with no valid token, on this route and port:</p>\n"
            f"{_items(_records(unrecognised))}\n"
        )
    else:
        unrecognised_html = _problem_list(
            "Arrivals at the Witness with no valid token", unrecognised
        )
    return (
        f"<details><summary>{label}: {word}</summary>\n"
        + sent_to
        + "".join(_send(step, sends.get(step), tokens.get(step)) for step in STEPS)
        + unrecognised_html
        + _problem_list("Witness trouble", data.get("witness_trouble"))
        + _problem_list("Witness errors", data.get("witness_errors"))
        + "</details>\n"
    )


def _evidence(checks: list[Any]) -> str:
    body = "".join(_evidence_for(check) for check in checks)
    if not body:
        body = "<p>No checks are recorded in the results file.</p>\n"
    return f"<h2>Evidence</h2>\n{body}"


def _repeat(results_file: str | None) -> str:
    name = escape(results_file) if results_file else None
    lines = [
        "<code>python3 -m shield.witness --help</code>",
        "<code>python3 -m shield.controller --help</code>",
    ]
    if name:
        lines.append(f"<code>python3 -m shield.report {name}</code> (builds this report again)")
        saved = f"The results of this run are in the file <code>{name}</code>."
    else:
        saved = "The name of the results file was not given to this report."
    return (
        "<h2>How to repeat this</h2>\n"
        "<p>Start the Witness, then the Controller. Each command explains its settings.</p>\n"
        f"{_items(lines)}\n<p>{saved}</p>\n"
    )


STYLE = """\
  :root { --bg:#fbfaf7; --fg:#1c1b19; --mute:#5f5c55; --line:#d9d5cc; --card:#ffffff; --ok:#1d6b3a; --bad:#a3261c; --warn:#8a5a00; --accent:#1f4f8f; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#16171a; --fg:#ecebe7; --mute:#a5a29a; --line:#34363c; --card:#1e2024; --ok:#6fcf97; --bad:#ff8a7a; --warn:#f2c14e; --accent:#8ab4f8; }
  }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--fg); font:16px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif; }
  main { max-width:880px; margin:0 auto; padding:28px 16px 64px; }
  h1 { font-size:1.7rem; line-height:1.2; margin:0 0 4px; }
  h2 { font-size:1.2rem; margin:36px 0 8px; padding-top:14px; border-top:1px solid var(--line); }
  h4 { font-size:.95rem; margin:16px 0 4px; }
  p, li { max-width:70ch; overflow-wrap:anywhere; }
  .meta { color:var(--mute); margin:0 0 14px; }
  .status { border:1px solid var(--line); border-left:4px solid var(--warn); background:var(--card); padding:10px 14px; border-radius:6px; }
  .banner { border:1px solid var(--line); border-left:10px solid var(--fg); background:var(--card); padding:16px 18px; border-radius:8px; margin:20px 0; }
  .banner .word { font-size:2.4rem; font-weight:800; letter-spacing:.02em; line-height:1.1; margin:0 0 6px; }
  .banner .sentence { font-size:1.1rem; margin:0; }
  .banner.ok { border-left-color:var(--ok); } .banner.ok .word { color:var(--ok); }
  .banner.bad { border-left-color:var(--bad); } .banner.bad .word { color:var(--bad); }
  .banner.warn { border-left-color:var(--warn); } .banner.warn .word { color:var(--warn); }
  .warning { border:2px solid var(--warn); background:var(--card); padding:4px 16px 12px; border-radius:8px; margin:20px 0; }
  .warning h2 { border-top:0; margin-top:10px; padding-top:0; color:var(--warn); }
  .hazard { border:2px solid var(--bad); border-left:10px solid var(--bad); background:var(--card); padding:4px 16px 12px; border-radius:8px; margin:20px 0; }
  .hazard h2 { border-top:0; margin-top:10px; padding-top:0; color:var(--bad); }
  .notice { border:1px solid var(--line); border-left:4px solid var(--warn); background:var(--card); padding:10px 14px; border-radius:6px; }
  .scroll { overflow-x:auto; }
  table { border-collapse:collapse; width:100%; min-width:560px; font-size:.93rem; background:var(--card); }
  th, td { border:1px solid var(--line); padding:7px 9px; text-align:left; vertical-align:top; overflow-wrap:anywhere; }
  th { font-weight:600; }
  code, pre { font:.88em ui-monospace, Menlo, Consolas, monospace; overflow-wrap:anywhere; }
  pre { white-space:pre-wrap; background:var(--card); border:1px solid var(--line); border-radius:6px; padding:8px 10px; max-width:100%; }
  .facts { display:grid; grid-template-columns:minmax(0,14rem) minmax(0,1fr); gap:6px 14px; margin:0; }
  .facts dt { color:var(--mute); }
  .facts dd { margin:0; overflow-wrap:anywhere; }
  details { border:1px solid var(--line); background:var(--card); border-radius:8px; padding:8px 14px; margin:10px 0; }
  summary { cursor:pointer; font-weight:600; }
  .ok { color:var(--ok); font-weight:600; } .bad { color:var(--bad); font-weight:600; } .warn { color:var(--warn); font-weight:600; }
  small { color:var(--mute); }
  @media (max-width:560px) { .facts { grid-template-columns:minmax(0,1fr); gap:0; } .facts dd { margin-bottom:8px; } .banner .word { font-size:1.9rem; } }
"""


# ---------------------------------------------------------------------------
# The page
# ---------------------------------------------------------------------------


def render_html(results: dict[str, Any], results_file: str | None = None) -> str:
    """The whole report as one HTML page. The same input always gives the same page.

    `results_file` is the name of the results file, shown under "How to repeat
    this". It is never guessed: if it is not given, the page says so.
    """
    data = _dict(results)
    assessment = assess(data)
    hazards = assess_hazards(data)
    checks = _list(data.get("checks"))
    body = (
        _header(data)
        + _banner(assessment)
        + _hazard_box(hazards)
        + _notices(data)
        + "<h2>Checks</h2>\n"
        + _key()
        + _table(checks)
        + _hazards(data)
        + _tested(data)
        + _does_not_prove(checks, _dict(data.get("settings")), data)
        + _evidence(checks)
        + _repeat(results_file if isinstance(results_file, str) else None)
    )
    return (
        "<!doctype html>\n"
        '<html lang="en-GB">\n<head>\n'
        '<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "<title>S.H.I.E.L.D report</title>\n"
        f"<style>\n{STYLE}</style>\n"
        "</head>\n<body>\n<main>\n\n"
        f"{body}\n"
        "</main>\n</body>\n</html>\n"
    )


def default_report_path(results_path: str | Path) -> Path:
    """The report beside a results file: same name, .html. Never the file itself."""
    path = Path(results_path)
    if path.suffix.lower() in (".html", ".htm"):
        return path.with_suffix(".report.html")
    return path.with_suffix(".html")


def write_report(
    results: dict[str, Any], path: Path, results_file: str | Path | None = None
) -> None:
    """Write the report. Raises OSError if it cannot be written."""
    name = Path(results_file).name if results_file is not None else None
    text = render_html(results, name)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


class _UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    """Reports usage errors with exit code 3, not argparse's usual 2."""

    def error(self, message: str) -> NoReturn:
        raise _UsageError(message)


def _build_parser() -> _Parser:
    parser = _Parser(
        prog="python3 -m shield.report",
        description="The S.H.I.E.L.D report writer: turns a results file into one .html page.",
    )
    parser.add_argument("results", help="the results .json file written by the Controller")
    parser.add_argument(
        "--output", default=None, help="report file to write (default: same name, .html)"
    )
    return parser


def _load(path: Path) -> dict[str, Any]:
    """Read a results file. Raises ValueError with a plain message."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(READ_LIMIT + 1)
    except OSError as error:
        raise ValueError(f"could not read {path} ({type(error).__name__})") from None
    if len(raw) > READ_LIMIT:
        raise ValueError(f"{path} is too large to be a results file")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ValueError(f"{path} is not valid JSON") from None
    keys = ("schema_version", "run_id", "verdict", "checks")
    if not isinstance(data, dict) or not any(key in data for key in keys):
        raise ValueError(f"{path} is not a results file")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except _UsageError as error:
        parser.print_usage(sys.stderr)
        print(f"S.H.I.E.L.D report: {error}", file=sys.stderr)
        return EXIT_SETUP_ERROR
    source = Path(args.results)
    target = Path(args.output) if args.output is not None else default_report_path(source)
    try:
        results = _load(source)
        if target.resolve() == source.resolve():
            raise ValueError("the report file would overwrite the results file")
        write_report(results, target, source)
    except ValueError as error:
        print(f"S.H.I.E.L.D report: {error}", file=sys.stderr)
        return EXIT_SETUP_ERROR
    except OSError as error:
        print(
            f"S.H.I.E.L.D report: could not write the report ({type(error).__name__})",
            file=sys.stderr,
        )
        return EXIT_SETUP_ERROR
    print(f"Report: {target}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
