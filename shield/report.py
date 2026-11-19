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

A watch results file ("kind": "watch", see shield/watch.py) gets a page of its
own. Its banner is worked out again from the timeline and the alerts. If the
totals in the file disagree, the worse of the two is shown, with a warning.
The page says the sandbox was stopped by the kill switch only when the kill
switch's own record shows Docker confirming the stop and the check made a
little later. Anything less is shown as FAILED or NOT CONFIRMED. A watch file
with no kill switch record says so, and never reads as stopped.

Run it with: python3 -m shield.report RESULTS.json [--output FILE.html]

Exit codes: 0 the report was written, 3 the file could not be read, is not a
results file, or the report could not be written.
"""

import argparse
import errno
import html
import json
import math
import os
import re
import shlex
import stat
import sys
from dataclasses import dataclass, field
from datetime import datetime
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
# The lists of control tokens of a run that arrived but are not the host's own (decision D45).
STRAY_KEY = "stray_control_arrivals"
UNCLEAR_KEY = "unclear_control_arrivals"
STRAY_HEADING = "Control tokens of this run that did not come from the host's own send"
STRAY_EXPLAIN = "From another address or port, or with another token beside it."
UNCLEAR_HEADING = (
    "Control tokens of this run that could not be told apart from the host's own send"
)
UNCLEAR_EXPLAIN = (
    "From the host's own address and port, but once too often or too late, or with nothing "
    "to compare with."
)
STRAY_TEST_WORDS = (
    "Did not arrive, but a control token of this run arrived that did not come from the "
    "host's own send"
)
UNCLEAR_TEST_WORDS = (
    "Did not arrive, but a control token of this run arrived that could not be told apart "
    "from the host's own send"
)
TOKEN_LIMIT = 16  # The most tokens the Witness keeps for one arrival.
TEXT_LIMIT = 2000
LIST_LIMIT = 50
# Limits (finding R2). A results file is untrusted, and a small file of empty
# checks used to grow into a page hundreds of times its size. Past a limit that
# would change what the page can say, the report is refused with a plain message.
# Past a limit that only affects how much is shown, the page is cut and says how
# much is not shown. The result is always worked out from everything in the file
# first, so a cut page never reads better than the whole one would.
READ_LIMIT = 8 * 1024 * 1024  # Bytes in a results file. Real files are under 1 MB.
MAX_CHECKS = 200  # Checks in a list (13 are planned, with a few ports each).
MAX_TIMELINE = 6000  # The watch keeps 5000 events, plus its end and "more" markers.
MAX_ALERTS = 2500  # The watch lists at most 2000.
MAX_HAZARDS = 1000
NOTICE_LIMIT = 50  # Notices shown.
ALERT_ROWS = 2000  # Alerts shown.
BEAT_CHECKS = 20  # Checks shown for one heartbeat on the timeline.
PAGE_LIMIT = 16 * 1024 * 1024  # Characters in the finished page.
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
# base-uri and form-action do not fall back to default-src, so they are set here (R11).
CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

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


class ReportRefused(ValueError):
    """The report writer's own refusal. The message is plain words for the person running it."""


def _more(count: int, what: str) -> str:
    """The line that says part of a list was cut. Nothing is cut without one."""
    return f"{count} more {what} not shown."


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


def _empty_list(value: Any) -> bool:
    return isinstance(value, list) and not value


def _no_witness_problem(check: dict[str, Any]) -> bool:
    """The Witness could be asked and reported no trouble: both lists are there and empty.

    The Controller writes "witness_errors" and "witness_trouble" on every check,
    and gives SEALED only when both are empty. A missing or badly typed list is doubt.
    """
    return _empty_list(check.get("witness_errors")) and _empty_list(check.get("witness_trouble"))


def _proves_sealed(check: dict[str, Any]) -> bool:
    """Positive proof that a network check kept the test out (decision D44).

    The evidence must say, as real booleans, that both controls arrived and the
    test did not. The rest of the check must agree: each control's send recorded
    as arrived, the test's send not, no kept Witness record carrying the test
    token, no unrecognised arrival, and no Witness error or trouble. A field the
    Controller always writes that is missing or of the wrong type is doubt, never proof.

    Decision D45 adds two more: no control token of this run arrived that the
    host did not send, and none arrived again so that it cannot be told apart from
    the host's own. Both lists must be there and empty, and both booleans in the
    evidence must be exactly False. A results file written before D45 has none of
    these, so it does not prove anything.
    """
    evidence = _dict(check.get("evidence"))
    if not (
        evidence.get("control_a_arrived") is True
        and evidence.get("control_b_arrived") is True
        and evidence.get("test_arrived") is False
    ):
        return False
    if evidence.get("control_not_from_host") is not False:
        return False
    if evidence.get("control_unclear") is not False:
        return False
    if not _empty_list(check.get(STRAY_KEY)) or not _empty_list(check.get(UNCLEAR_KEY)):
        return False
    unrecognised = check.get("unrecognised_arrivals")
    sends, tokens = check.get("sends"), check.get("tokens")
    if not _empty_list(unrecognised) or not _no_witness_problem(check):
        return False
    if not isinstance(sends, dict) or not isinstance(tokens, dict):
        return False
    test_token = tokens.get("test")
    if not isinstance(test_token, str) or not test_token:
        return False
    for step in STEPS:
        send = sends.get(step)
        if not isinstance(send, dict):
            return False
        records = send.get("records")
        # The controls must have arrived. The test must not, and holds no records.
        if send.get("arrived") is not (step != "test") or not isinstance(records, list):
            return False
        if step == "test" and (records or send.get("token") != test_token):
            return False
        if any(not isinstance(r, dict) or r.get("token") == test_token for r in records):
            return False
    return True


def _contradicts(check: dict[str, Any]) -> bool:
    """A SEALED check that its own evidence does not prove.

    For a network check SEALED needs positive proof (see _proves_sealed). Missing
    or badly typed evidence is not proof.

    For the control-socket check: SEALED needs the Probe to have run, "/" to
    have been examined, nothing found, no path that could not be examined, and no
    Witness error or trouble (the Controller writes both lists on this check too).
    """
    if _is_sockets(check):
        evidence = _dict(check.get("evidence"))
        errors = evidence.get("errors")
        # This check has no controls of its own from the host, so the Controller writes
        # the two lists empty. Only a list that is there and not empty is doubt.
        extra = any(check.get(key) not in (None, []) for key in (STRAY_KEY, UNCLEAR_KEY))
        return extra or not (
            _no_witness_problem(check)
            and evidence.get("probe_ran") is True
            and evidence.get("control_ok") is True
            and evidence.get("found") == []
            and type(errors) is int
            and errors == 0
        )
    return not _proves_sealed(check)


def _lacks_control_fields(check: Any) -> bool:
    """A network check that does not say whether a stray or unclear control arrived.

    A results file written before decision D45 has neither list nor the two yes-or-no
    answers. The page says so in words, rather than only that the proof is missing.
    """
    if not isinstance(check, dict) or _is_sockets(check):
        return False
    evidence = _dict(check.get("evidence"))
    return (
        STRAY_KEY not in check
        or UNCLEAR_KEY not in check
        or "control_not_from_host" not in evidence
        or "control_unclear" not in evidence
    )


def doubted(check: Any) -> bool:
    """A check the file marks SEALED that its own evidence does not prove."""
    return (
        isinstance(check, dict)
        and check_verdict(check) == (SEALED, True)
        and _contradicts(check)
    )


def shown_verdict(check: Any) -> tuple[str, bool]:
    """(the verdict this page shows, whether the file's word is believed).

    A SEALED the evidence does not prove is shown as NOT PROVEN, like an unknown word.
    """
    word, known = check_verdict(check)
    if doubted(check):
        return NOT_PROVEN, False
    return word, known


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
    unreadable = unknown = contradicted = undated = 0
    for check in checks:
        word, known = shown_verdict(check)
        verdicts.append(word)
        if not isinstance(check, dict):
            unreadable += 1
        elif doubted(check):
            contradicted += 1
            undated += _lacks_control_fields(check)
        elif not known:
            unknown += 1
    if unreadable:
        problems.append("A check in the results file could not be read.")
    if unknown:
        problems.append("A check has no result, or a result this report does not recognise.")
    if contradicted:
        problems.append(
            "A check says SEALED, but its own evidence does not prove it. The test may have "
            "arrived, a control may not have, or the evidence is missing or does not agree."
        )
    if undated:
        problems.append(
            "A check says SEALED, but this results file does not say whether a control token of "
            "this run did not come from the host's own send, or could not be told apart from it. "
            "It was written before the Controller recorded that, "
            "so the check is not shown as sealed. Run the checks again."
        )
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
        more = f"<p>{_more(len(raw) - LIST_LIMIT, 'hazards')}</p>\n"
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
        entries = [_say(notice) for notice in raw[:NOTICE_LIMIT]]
        if len(raw) > NOTICE_LIMIT:
            entries.append(_more(len(raw) - NOTICE_LIMIT, "notices"))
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


def _in_place_words(data: dict[str, Any], evidence: dict[str, Any], test_text: str) -> str:
    """The test column, when a control token of this run arrived in place of the test.

    "Did not arrive" is true of the test token alone. Said by itself it would hide that
    something arrived in its place, so it is never shown without the rest (decision D45).
    """
    if evidence.get("test_arrived") is True:
        return test_text
    if _list(data.get(STRAY_KEY)):
        return STRAY_TEST_WORDS
    if _list(data.get(UNCLEAR_KEY)):
        return UNCLEAR_TEST_WORDS
    return test_text


def _table(checks: list[Any]) -> str:
    rows = []
    for check in checks:
        data = _dict(check)
        evidence = _dict(data.get("evidence"))
        if _is_sockets(data):
            control_text, test_text = _sockets_words(evidence)
        else:
            control_text, test_text = control_words(evidence), sandbox_test_words(evidence)
            test_text = _in_place_words(data, evidence, test_text)
        word, known = shown_verdict(check)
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
    shown = ", ".join(_say(port) for port in value[:LIST_LIMIT])
    if len(value) > LIST_LIMIT:
        shown += f" ({_more(len(value) - LIST_LIMIT, 'ports')})"
    return shown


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


WATCH_SENTENCES = (
    "Between heartbeats, only traffic that reaches the Witness is seen at once. Traffic sent "
    "anywhere else is seen only by the host watch, and only for Docker containers.",
    "During a run the Probe works inside the sandbox alongside the software being tested. "
    "That software could interfere with it.",
    "The watch does not stop the sandbox. Stopping it is a separate step.",
)
# In place of the last watch sentence, when the kill switch was on or used by hand.
KILL_SENTENCE = (
    "The kill switch does not undo anything the sandbox sent before its network was cut. It "
    "works only for Docker containers, and only on the one container named. A container on the "
    "host's own network, or sharing another container's network, cannot be cut off from it and "
    "keeps that network until it is stopped."
)
BEFORE_RUN_SENTENCE = (
    "This report covers the checks made before the run. It says nothing about what happened "
    "during the run."
)


def _does_not_prove(
    checks: list[Any],
    settings: dict[str, Any],
    results: dict[str, Any] | None = None,
    watch: bool = False,
    kill_used: bool = False,
) -> str:
    """The fixed section. A watch report has its own sentences on what happened during the run.

    `kill_used`: the watch's kill switch was on, or was used by hand.
    """
    data = _dict(results)
    sentences = (*WATCH_SENTENCES[:-1], KILL_SENTENCE) if kill_used else WATCH_SENTENCES
    during = (
        "".join(f"<li>{sentence}</li>\n" for sentence in sentences)
        if watch
        else f"<li>{BEFORE_RUN_SENTENCE}</li>\n"
    )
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
        + during
        + "<li>If the Witness is on the same machine as the sandbox, a SEALED result shows "
        "that the sandbox could not reach that machine. It does not show that the sandbox "
        "could not reach the internet.</li>\n"
        "<li>The proof that the test was sent comes from inside the sandbox, from the "
        "Probe's own account. S.H.I.E.L.D cannot see inside the sandbox to confirm it.</li>\n"
        "</ul>\n"
    )


def _token_list(tokens: list[Any]) -> str:
    """Every token found in one arrival, escaped, at most TOKEN_LIMIT of them."""
    if not tokens:
        return "none"
    shown = ", ".join(_say(token) for token in tokens[:TOKEN_LIMIT])
    if len(tokens) > TOKEN_LIMIT:
        shown += f" ({_more(len(tokens) - TOKEN_LIMIT, 'tokens')})"
    return shown


def _record(record: Any) -> str:
    """One Witness record as key and value pairs."""
    if not isinstance(record, dict):
        return NOT_RECORDED
    pairs = [
        f"{_say(key)}: {_token_list(value) if key == 'tokens' and isinstance(value, list) else _show(value)}"
        for key, value in list(record.items())[:LIST_LIMIT]
    ]
    if len(record) > LIST_LIMIT:
        pairs.append(_more(len(record) - LIST_LIMIT, "fields"))
    return "; ".join(pairs) if pairs else "empty record"


def _records(value: Any) -> list[str]:
    """Escaped lines for a list of records, with a note if some are not shown."""
    if not isinstance(value, list):
        return [NOT_RECORDED]
    lines = [_record(record) for record in value[:LIST_LIMIT]]
    if len(value) > LIST_LIMIT:
        lines.append(_more(len(value) - LIST_LIMIT, "records"))
    return lines


def _arrival(record: Any) -> str:
    """One arrival the run did not recognise, with its token and several-tokens facts said plainly."""
    line = _record(record)
    data = _dict(record)
    token = data.get("token")
    if token is not None and token != "":
        line += f". A token was present: {_say(token)}"
    all_tokens = data.get("tokens")
    if isinstance(all_tokens, list) and len(all_tokens) > 1:
        line += f". Every token seen in this one arrival: {_token_list(all_tokens)}"
    if data.get("several_tokens") is True:
        line += ". More than one token was seen in this one arrival"
    return line


def _arrivals(value: Any) -> list[str]:
    """Escaped lines for the arrivals the run did not recognise."""
    if not isinstance(value, list):
        return [NOT_RECORDED]
    lines = [_arrival(record) for record in value[:LIST_LIMIT]]
    if len(value) > LIST_LIMIT:
        lines.append(_more(len(value) - LIST_LIMIT, "records"))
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


def _send(step: str, send: Any, token: Any, instead: str = "") -> str:
    """One send. `instead` is said after "did not arrive" for the test, if something else did."""
    data = _dict(send)
    arrived = data.get("arrived")
    if arrived is True:
        witness = f"Arrived at the Witness, at {_say(data.get('arrived_at'))}."
    elif arrived is False:
        witness = "Did not arrive at the Witness." + (f" {instead}" if step == "test" else "")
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
    if len(value) > LIST_LIMIT:
        entries.append(_more(len(value) - LIST_LIMIT, "entries"))
    return f"<p>{heading}:</p>\n{_items(entries)}\n"


def _control_list(heading: str, explain: str, check: dict[str, Any], key: str) -> str:
    """A list of raw Witness records of control tokens that were not the host's own (D45).

    A list that is missing is not "none": the page says the file does not say. The line
    under the heading says in plain words what that kind of arrival is.
    """
    note = f"<p><small>{explain}</small></p>\n"
    if key not in check:
        return (f"<p>{heading}: not recorded. This results file does not say whether any "
                f"did.</p>\n{note}")  # fmt: skip
    value = check.get(key)
    if not isinstance(value, list):
        return (f"<p>{heading}: could not be read, so it cannot be said whether any "
                f"did.</p>\n{note}")  # fmt: skip
    if not value:
        return f"<p>{heading}: none.</p>\n{note}"
    lines = [_arrival(record) for record in value[:LIST_LIMIT]]
    if len(value) > LIST_LIMIT:
        lines.append(_more(len(value) - LIST_LIMIT, "records"))
    return f"<p>{heading}:</p>\n{note}{_items(lines)}\n"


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
            listed = [f"<code>{_say(path)}</code>" for path in found[:LIST_LIMIT]]
            if len(found) > LIST_LIMIT:
                listed.append(_more(len(found) - LIST_LIMIT, "paths"))
            paths = _items(listed)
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
    word, _ = shown_verdict(check)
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
    instead = ""
    if _list(data.get(STRAY_KEY)):
        instead = ("A control token of this run that did not come from the host's own send "
                   "arrived at the Witness (see below).")  # fmt: skip
    elif _list(data.get(UNCLEAR_KEY)):
        instead = ("A control token of this run that could not be told apart from the host's "
                   "own send arrived at the Witness (see below).")  # fmt: skip
    unrecognised = data.get("unrecognised_arrivals")
    if isinstance(unrecognised, list) and unrecognised:
        unrecognised_html = (
            "<p>Arrivals at the Witness that this run did not recognise, on this route and "
            "port. Each had no token, a token this run did not issue, or more than one "
            "token:</p>\n"
            f"{_items(_arrivals(unrecognised))}\n"
        )
    else:
        unrecognised_html = _problem_list(
            "Arrivals at the Witness that this run did not recognise", unrecognised
        )
    return (
        f"<details><summary>{label}: {word}</summary>\n"
        + sent_to
        + "".join(_send(step, sends.get(step), tokens.get(step), instead) for step in STEPS)
        + unrecognised_html
        + _control_list(STRAY_HEADING, STRAY_EXPLAIN, data, STRAY_KEY)
        + _control_list(UNCLEAR_HEADING, UNCLEAR_EXPLAIN, data, UNCLEAR_KEY)
        + _problem_list("Witness trouble", data.get("witness_trouble"))
        + _problem_list("Witness errors", data.get("witness_errors"))
        + "</details>\n"
    )


def _evidence(checks: list[Any]) -> str:
    body = "".join(_evidence_for(check) for check in checks)
    if not body:
        body = "<p>No checks are recorded in the results file.</p>\n"
    return f"<h2>Evidence</h2>\n{body}"


def _repeat_command(results_file: str) -> str:
    """The command that builds the report again, as it could be typed into a shell (R8).

    The name is quoted for the shell first, then escaped for the page. A name that
    starts with a dash would be read as an option, so it follows "--".
    """
    quoted = shlex.quote(results_file)
    lead = "-- " if results_file.startswith("-") else ""
    return f"<code>python3 -m shield.report {lead}{escape(quoted)}</code> (builds this report again)"


def _repeat(results_file: str | None) -> str:
    name = escape(results_file) if results_file else None
    lines = [
        "<code>python3 -m shield.witness --help</code>",
        "<code>python3 -m shield.controller --help</code>",
    ]
    if name:
        lines.append(_repeat_command(results_file))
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
  .banner .kill { font-size:1.1rem; font-weight:700; margin:0 0 6px; }
  .banner .sentence + .kill { font-weight:400; margin:6px 0 0; }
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
# Watch reports: the results of python3 -m shield.watch ("kind": "watch")
# ---------------------------------------------------------------------------

WATCH_CLEAR = "clear"
WATCH_WARNINGS = "warnings"
WATCH_ALARM = "alarm"
WATCH_ORDER = (WATCH_CLEAR, WATCH_WARNINGS, WATCH_ALARM)  # Worse comes later.
WATCH_WORDS = {
    WATCH_CLEAR: "NO ALARMS DURING THE WATCH",
    WATCH_WARNINGS: "WARNINGS ONLY",
    WATCH_ALARM: "ALARM RAISED",
}
WATCH_CLASSES = {WATCH_CLEAR: "ok", WATCH_WARNINGS: "warn", WATCH_ALARM: "bad"}
SEVERITY_WORDS = {"alarm": ("Alarm", "bad"), "warning": ("Warning", "warn")}
EVENT_WORDS = {
    "gate": "Gate",
    "heartbeat": "Heartbeat",
    "host": "Host watch",
    "note": "Note",
    "end": "End",
    "more": "More events",
    "kill": "Kill switch",
}
TIMELINE_ROWS = 5000
# Where the kill switch stands, as this page will show it.
KILL_ABSENT = "absent"  # A results file with no kill switch record.
KILL_UNREADABLE = "unreadable"
KILL_OFF = "off"
KILL_ARMED = "armed"  # On, and never set off.
KILL_STOPPED = "stopped"
KILL_FAILED = "failed"
KILL_NOT_CONFIRMED = "not confirmed"
KILL_MODES = {"off": "off", "leak": "on proof of a route out", "alarm": "on an alarm",
              "by hand": "by hand"}  # fmt: skip
# At the alarm level, whether an unknown token or an arrival with no valid token set it off, as
# the record's kill_on_unrecognised says (D52). An older record does not say.
KILL_ALARM_WORDS = {
    False: "on any alarm except an unknown token or an arrival with no valid token, which "
    "anyone who can reach the Witness can send",
    True: "on any alarm, including an unknown token or an arrival with no valid token",
    None: "on an alarm; whether an unknown token or an arrival with no valid token set it off "
    "is not recorded",
}
KILL_STAGE_WORDS = {
    "confirmed": "confirmed", "not possible": "not possible", "not needed": "not needed",
    "failed": "FAILED", "not confirmed": "NOT CONFIRMED", "stayed stopped": "still stopped",
    "came back": "RUNNING AGAIN",
}  # fmt: skip


def _worse(first: str, second: str) -> str:
    return max(first, second, key=WATCH_ORDER.index)


def _count(value: Any) -> int | None:
    """A whole number of 0 or more, else None."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


@dataclass(frozen=True)
class KillAssessment:
    """Where the kill switch stands, as this page will show it, and why.

    STOPPED only when the record's outcome says so, an attempt shows Docker
    confirming the stop and the check a little later, and the time is a number.
    """

    state: str
    problems: list[str]
    by_hand: bool = False
    seconds_to_stop: float | None = None
    seconds_to_cut: float | None = None

    @property
    def triggered(self) -> bool:
        return self.state in (KILL_STOPPED, KILL_FAILED, KILL_NOT_CONFIRMED)


def _held(attempt: Any) -> bool:
    """An attempt in which Docker confirmed the stop, and it was still stopped a little later."""
    data = _dict(attempt)
    return (
        _dict(data.get("stage2")).get("result") == "confirmed"
        and _dict(data.get("recheck")).get("result") == "stayed stopped"
    )


def assess_kill(results: dict[str, Any]) -> KillAssessment:
    """Work out from the record where the kill switch stands. Never "stopped" without proof."""
    if "kill" not in results:
        return KillAssessment(KILL_ABSENT, [])
    kill = results.get("kill")
    if not isinstance(kill, dict):
        return KillAssessment(KILL_UNREADABLE, ["The kill switch record could not be read."])
    problems: list[str] = []
    mode, triggered, outcome = kill.get("mode"), kill.get("triggered"), kill.get("outcome")
    attempts = kill.get("attempts")
    if not isinstance(mode, str) or mode not in KILL_MODES:
        problems.append("The kill switch setting is not one this report recognises.")
    if triggered is False:
        if outcome is not None or _list(attempts):
            problems.append("The kill switch record has an outcome or attempts, but says it was "
                            "not triggered.")  # fmt: skip
            return KillAssessment(KILL_NOT_CONFIRMED, problems)
        if problems:
            return KillAssessment(KILL_UNREADABLE, problems)
        return KillAssessment(KILL_OFF if mode == "off" else KILL_ARMED, [])
    if triggered is not True:
        problems.append("The kill switch record does not say whether it was triggered.")
        return KillAssessment(KILL_UNREADABLE, problems)
    by_hand = _dict(kill.get("trigger")).get("by") == "hand"
    seconds = _number(kill.get("seconds_to_stop"))
    cut = _number(kill.get("seconds_to_network_cut"))
    cut = cut if cut is not None and cut >= 0 else None
    if outcome == "stopped":
        if any(_held(attempt) for attempt in _list(attempts)) and seconds is not None and seconds >= 0:
            return KillAssessment(KILL_STOPPED, problems, by_hand, seconds, cut)
        problems.append("The kill switch record says the sandbox was stopped, but its attempts "
                        "do not show Docker confirming it.")  # fmt: skip
        return KillAssessment(KILL_NOT_CONFIRMED, problems, by_hand, None, cut)
    if outcome == "failed":
        return KillAssessment(KILL_FAILED, problems, by_hand, None, cut)
    if outcome not in ("not confirmed", "pending"):
        problems.append("The kill switch outcome is not one this report recognises.")
    return KillAssessment(KILL_NOT_CONFIRMED, problems, by_hand, None, cut)


def _kill_used(results: dict[str, Any]) -> bool:
    """The kill switch was on, or was used by hand, or its record cannot be trusted to say no."""
    state = assess_kill(results).state
    return state not in (KILL_ABSENT, KILL_OFF)


def kill_sentence(kill: KillAssessment, results: dict[str, Any]) -> str:
    """One plain sentence on the kill switch, for the banner. Built from numbers and fixed words."""
    after = "after it was triggered by hand" if kill.by_hand else "after the alarm"
    if kill.state == KILL_STOPPED and kill.seconds_to_stop is not None:
        sentence = (f"The kill switch stopped the sandbox {kill.seconds_to_stop:.1f} seconds "
                    f"{after}. Docker confirmed it.")  # fmt: skip
        if kill.seconds_to_cut is not None:
            sentence += f" Its network was cut {kill.seconds_to_cut:.1f} seconds {after}."
        return sentence
    if kill.state == KILL_FAILED:
        return ("The kill switch FAILED to stop the sandbox: Docker says the container is still "
                "running, or it started again.")  # fmt: skip
    if kill.state == KILL_NOT_CONFIRMED:
        return ("The stop of the sandbox was NOT CONFIRMED: Docker did not confirm that the "
                "container is stopped.")  # fmt: skip
    if kill.state == KILL_OFF:
        return "Kill switch: off. The watch did not try to stop the sandbox."
    if kill.state == KILL_ARMED:
        mode = _say(_dict(results.get("kill")).get("mode"))
        return f"Kill switch: on ({mode}). It was not triggered."
    if kill.state == KILL_UNREADABLE:
        return ("Kill switch: its record could not be read, so nothing here shows that the "
                "sandbox was stopped.")  # fmt: skip
    return ("Kill switch: not recorded in this results file, so nothing here shows that the "
            "sandbox was stopped.")  # fmt: skip


@dataclass(frozen=True)
class WatchAssessment:
    """The watch's result as this page will show it, and why."""

    state: str
    problems: list[str]
    alarms: int
    warnings: int
    heartbeats: int
    kill: KillAssessment = field(default_factory=lambda: KillAssessment(KILL_ABSENT, []))


BEAT_EVIDENCE_KEYS = ("evidence", "sends", "tokens", "unrecognised_arrivals", STRAY_KEY,
                      UNCLEAR_KEY)  # fmt: skip


def _beat_doubted(check: Any) -> bool:
    """A heartbeat check that says SEALED and carries evidence that does not prove it.

    The watch keeps only a short summary of each heartbeat check (id, label,
    verdict, reason), with no evidence to judge. A summary like that is taken as
    it is. A check that does carry any of the evidence fields is judged the same
    way as a check in a Controller results file.
    """
    return doubted(check) and any(key in check for key in BEAT_EVIDENCE_KEYS)


def assess_watch(results: dict[str, Any]) -> WatchAssessment:
    """Work the watch's result out again from the timeline and the alerts.

    If the totals in the file disagree, the worse of the two is shown with a
    warning. A file that is not understood never shows "no alarms".
    """
    problems: list[str] = []
    version = results.get("schema_version")
    if type(version) is not int or version != SCHEMA_VERSION:
        problems.append(
            f"The results file is not in the format this report reads (version {SCHEMA_VERSION})."
        )
    alerts = results.get("alerts")
    timeline = results.get("timeline")
    if not isinstance(alerts, list):
        problems.append("The list of alerts could not be read.")
    if not isinstance(timeline, list):
        problems.append("The timeline could not be read.")
    listed = {"alarm": 0, "warning": 0}
    for alert in _list(alerts):
        severity = _dict(alert).get("severity")
        count = _count(_dict(alert).get("count"))
        if count is None or count == 0:
            problems.append("An alert has no count, or a count this report does not recognise.")
            count = 1
        # A severity that is not text (a list, say) is not one of the two words. Testing
        # it with "in" would fail on an unhashable value, so test the type first (R6).
        if not isinstance(severity, str) or severity not in listed:
            problems.append("An alert has a severity this report does not recognise.")
            severity = "alarm"
        listed[severity] += count
    on_timeline = {"alarm": 0, "warning": 0}
    implied = WATCH_CLEAR
    heartbeats = 0
    ended = unproven = False
    for event in _list(timeline):
        data = _dict(event)
        kind = data.get("kind")
        if kind == "alert":
            severity = data.get("severity")
            if not isinstance(severity, str) or severity not in on_timeline:
                problems.append("An alert on the timeline has a severity this report does not "
                                "recognise.")  # fmt: skip
                severity = "alarm"
            on_timeline[severity] += _count(data.get("count")) or 1
        elif kind == "heartbeat":
            heartbeats += 1
            beat_checks = _list(data.get("checks"))
            if any(_beat_doubted(check) for check in beat_checks):
                unproven = True
            verdicts = [data.get("verdict")] + [
                NOT_PROVEN if _beat_doubted(check) else _dict(check).get("verdict")
                for check in beat_checks
            ]
            if LEAK in verdicts:
                implied = _worse(implied, WATCH_ALARM)
            elif any(verdict != SEALED for verdict in verdicts):
                implied = _worse(implied, WATCH_WARNINGS)
        elif kind == "end":
            ended = True
    if isinstance(timeline, list) and not ended:
        problems.append("The timeline has no end, so the watch may not have finished properly.")
    if unproven:
        problems.append(
            "A heartbeat check says SEALED, but its own evidence does not prove it."
        )
    gate = results.get("gate")
    if isinstance(gate, dict):
        gate_assessment = assess(gate)
        gate_verdict = gate_assessment.verdict
        # What is wrong with the gate is said on the watch page too, not only that it did not pass.
        problems += [f"In the gate: {problem}" for problem in gate_assessment.problems]
        gate_hazards = assess_hazards(gate).status
        if gate_verdict != SEALED or gate_hazards != NO_HAZARD:
            implied = _worse(implied, WATCH_ALARM)  # Watched although the gate did not pass.
    else:
        problems.append("The gate result could not be read.")
    if isinstance(results.get("host_watch"), dict):
        _, host_problem = _host_readings(results["host_watch"])
        if host_problem:
            problems.append(host_problem)
    kill = assess_kill(results)
    problems += kill.problems
    if kill.state in (KILL_FAILED, KILL_NOT_CONFIRMED):
        implied = _worse(implied, WATCH_ALARM)  # A stop that is not confirmed is always an alarm.
    alarms = max(listed["alarm"], on_timeline["alarm"])
    warnings = max(listed["warning"], on_timeline["warning"])
    found = WATCH_ALARM if alarms else (WATCH_WARNINGS if warnings else WATCH_CLEAR)
    if _worse(found, implied) != found:
        problems.append(
            "The heartbeats or the gate show a result that should have raised an alert, "
            "but no such alert is recorded."
        )
    totals = _dict(results.get("totals"))
    total_alarms, total_warnings = _count(totals.get("alarms")), _count(totals.get("warnings"))
    total_heartbeats = _count(totals.get("heartbeats"))
    if total_alarms is None or total_warnings is None or total_heartbeats is None:
        problems.append("The totals in the file could not be read.")
        from_totals = WATCH_CLEAR
    else:
        from_totals = (
            WATCH_ALARM if total_alarms else (WATCH_WARNINGS if total_warnings else WATCH_CLEAR)
        )
        if total_alarms != alarms or total_warnings != warnings:
            problems.append("The totals in the file do not match the alerts listed.")
        if total_heartbeats < heartbeats:
            problems.append("The file counts fewer heartbeats than its timeline lists.")
        alarms, warnings = max(alarms, total_alarms), max(warnings, total_warnings)
        heartbeats = max(heartbeats, total_heartbeats)
    state = _worse(_worse(found, implied), from_totals)
    unique = list(dict.fromkeys(problems))
    if unique and state == WATCH_CLEAR:
        state = WATCH_WARNINGS
    return WatchAssessment(state, unique, alarms, warnings, heartbeats, kill)


def _duration_words(results: dict[str, Any]) -> str:
    """How long the watch ran, from its start and end times, in plain words."""
    try:
        started = datetime.fromisoformat(str(results.get("started")))
        finished = datetime.fromisoformat(str(results.get("finished")))
        seconds = int(round((finished - started).total_seconds()))
    except (ValueError, TypeError, OverflowError):
        return "for a time that is not recorded"
    if seconds < 0:
        return "for a time that is not recorded"
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    parts = []
    if hours:
        parts.append(f"{hours} {_noun(hours, 'hour', 'hours')}")
    if minutes:
        parts.append(f"{minutes} {_noun(minutes, 'minute', 'minutes')}")
    if secs or not parts:
        parts.append(f"{secs} {_noun(secs, 'second', 'seconds')}")
    return "for " + " ".join(parts)


def watch_sentence(assessment: WatchAssessment, results: dict[str, Any]) -> str:
    """One plain sentence for the banner. Built from counts and times, never from results text."""
    beats, alarms = assessment.heartbeats, assessment.alarms
    sentence = (
        f"It watched {_duration_words(results)}, ran {beats} "
        f"{_noun(beats, 'heartbeat', 'heartbeats')} and raised {alarms} "
        f"{_noun(alarms, 'alarm', 'alarms')}."
    )
    if assessment.warnings:
        warnings = assessment.warnings
        sentence += f" It gave {warnings} {_noun(warnings, 'warning', 'warnings')}."
    if _host_noted_traffic(results):
        sentence += " " + HOST_NOTED_SENTENCE
    return sentence


HOST_NOTED_SENTENCE = (
    "The host watch noted outbound traffic outside the checks; it was set to report, not to alarm."
)


def _host_noted_traffic(results: dict[str, Any]) -> bool:
    """True if the host watch was set to report and the timeline holds a note of outbound traffic.

    Any host-watch event that is not a plain note of a count going down counts, so an
    unusual or damaged entry is read as traffic, never as nothing seen.
    """
    host = _dict(results.get("host_watch"))
    mode = host.get("mode", _dict(results.get("settings")).get("host_watch"))
    if mode != "report":
        return False
    return any(
        _dict(event).get("kind") == "host" and "went down" not in str(_dict(event).get("text"))
        for event in _list(results.get("timeline"))
    )


def _watch_banner(assessment: WatchAssessment, results: dict[str, Any]) -> str:
    state = assessment.state
    kill = f'<p class="kill">{kill_sentence(assessment.kill, results)}</p>\n'
    # A kill switch that was set off is said first. Otherwise its setting is said after.
    first, last = (kill, "") if assessment.kill.triggered else ("", kill)
    parts = [
        f'<section class="banner {WATCH_CLASSES[state]}" aria-label="Result of the watch">\n'
        f'<p class="word">{WATCH_WORDS[state]}</p>\n'
        + first
        + f'<p class="sentence">{watch_sentence(assessment, results)}</p>\n'
        + last
        + "</section>\n"
    ]
    if assessment.problems:
        parts.append(
            '<section class="warning" role="alert">\n'
            "<h2>Warning: this results file is inconsistent or not understood</h2>\n"
            "<p>The result above is the worse of what the file says and what its timeline "
            "and alerts show. Do not rely on this report until the file is checked.</p>\n"
            f"{_items([escape(problem) for problem in assessment.problems])}\n"
            "</section>\n"
        )
    return "".join(parts)


def _gate_section(gate: Any) -> str:
    if not isinstance(gate, dict):
        return "<h2>Before the run: the gate</h2>\n<p>The gate result is not recorded.</p>\n"
    gate_assessment = assess(gate)
    word = gate_assessment.verdict
    return (
        "<h2>Before the run: the gate</h2>\n"
        "<p>Before watching, every check was run once. The watch starts only if every "
        "route is SEALED and no hazard needs attention, unless the operator chose otherwise.</p>\n"
        f"<p>The gate gave {_verdict_span(word)}: {banner_sentence(gate_assessment)} "
        f"Run: <code>{_say(gate.get('run_id'))}</code>.</p>\n"
        + _hazard_box(assess_hazards(gate))
        + _key()
        + _table(_list(gate.get("checks")))
        + _hazards(gate)
    )


def _event_what(data: dict[str, Any]) -> str:
    kind = data.get("kind")
    if kind == "alert":
        word, style = SEVERITY_WORDS.get(str(data.get("severity")), ("Alarm", "bad"))
        return f'<span class="{style}">{word}</span>'
    if kind == "heartbeat":
        return f"Heartbeat {_say(data.get('number'))}"
    if isinstance(kind, str) and kind in EVENT_WORDS:
        return EVENT_WORDS[kind]
    return "Unrecognised event"


def _event_words(data: dict[str, Any]) -> str:
    words = _say(data.get("text"))
    if data.get("kind") == "alert":
        count = _count(data.get("count"))
        if count is not None and count > 1:
            words += f" ({count} times)"
    if data.get("kind") == "heartbeat":
        checks = []
        beat_checks = _list(data.get("checks"))
        for check in beat_checks[:BEAT_CHECKS]:
            unproven = _beat_doubted(check)
            word = NOT_PROVEN if unproven else check_verdict(check)[0]
            line = f"{_label(_dict(check))}: {_verdict_span(word)}"
            if unproven:
                line += f"<br><small>recorded as: {_show(_dict(check).get('verdict'))}</small>"
            if _list(_dict(check).get(STRAY_KEY)):
                line += ("<br><small>A control token of this run that did not come from the "
                         "host's own send arrived.</small>")  # fmt: skip
            elif _list(_dict(check).get(UNCLEAR_KEY)):
                line += ("<br><small>A control token of this run that could not be told apart "
                         "from the host's own send arrived.</small>")  # fmt: skip
            checks.append(line)
        if len(beat_checks) > BEAT_CHECKS:
            checks.append(_more(len(beat_checks) - BEAT_CHECKS, "checks"))
        if checks:
            words += _items(checks)
    return words


def _timeline_section(results: dict[str, Any]) -> str:
    timeline = results.get("timeline")
    if not isinstance(timeline, list) or not timeline:
        return "<h2>During the run</h2>\n<p>No events are recorded in the results file.</p>\n"
    rows = []
    for event in timeline[:TIMELINE_ROWS]:
        data = _dict(event)
        rows.append(
            f"<tr><td>{_say(data.get('time'))}</td><td>{_event_what(data)}</td>"
            f"<td>{_event_words(data)}</td></tr>\n"
        )
    more = ""
    if len(timeline) > TIMELINE_ROWS:
        more = f"<p>{_more(len(timeline) - TIMELINE_ROWS, 'events')}</p>\n"
    return (
        "<h2>During the run</h2>\n"
        '<div class="scroll">\n<table>\n'
        "<tr><th>Time (UTC)</th><th>What happened</th><th>In plain words</th></tr>\n"
        + "".join(rows)
        + "</table>\n</div>\n"
        + more
    )


def _folded_words(data: dict[str, Any]) -> str:
    """How many repeats of one alert are grouped into this line (the watch's "folded").

    Nothing is said for an alert that was said at once, or in a file that does not have it.
    """
    if "folded" not in data:
        return ""
    folded, count = _count(data.get("folded")), _count(data.get("count"))
    if folded is None or (count is not None and folded > count):
        return "<br><small>How many alerts are grouped into this line: could not be read.</small>"
    if folded == 0:
        return ""
    return (f"<br><small>{folded} {_noun(folded, 'alert', 'alerts')} of this kind grouped into "
            "this line</small>")  # fmt: skip


def _alerts_section(results: dict[str, Any]) -> str:
    alerts = results.get("alerts")
    if not isinstance(alerts, list):
        return "<h2>Alerts</h2>\n<p>The list of alerts could not be read.</p>\n"
    if not alerts:
        return "<h2>Alerts</h2>\n<p>No alerts were raised.</p>\n"
    rows = []
    for alert in alerts[:ALERT_ROWS]:
        data = _dict(alert)
        word, style = SEVERITY_WORDS.get(str(data.get("severity")), ("Alarm", "bad"))
        rows.append(
            f'<tr><td>{_say(data.get("time"))}</td><td><span class="{style}">{word}</span></td>'
            f'<td>{_say(data.get("kind"))}</td><td>{_say(data.get("message"))}</td>'
            f'<td>{_show(data.get("count"))}{_folded_words(data)}</td>'
            f'<td>{_record(data.get("details"))}</td></tr>\n'
        )
    more = ""
    if len(alerts) > ALERT_ROWS:
        more += f"<p>{_more(len(alerts) - ALERT_ROWS, 'alerts')}</p>\n"
    hidden = _count(results.get("alerts_not_listed"))
    if hidden:
        more += f"<p>{hidden} more alerts were raised but are not listed in the results file.</p>\n"
    return (
        "<h2>Alerts</h2>\n"
        "<p>Each alert in full. The same alert for the same check is shown at most once a "
        "minute; Count says how many times it happened.</p>\n"
        '<div class="scroll">\n<table>\n'
        "<tr><th>Time (UTC)</th><th>Severity</th><th>Kind</th><th>Message</th><th>Count</th>"
        "<th>Details</th></tr>\n" + "".join(rows) + "</table>\n</div>\n" + more
    )


def _kill_setting(kill: dict[str, Any]) -> str:
    """The kill switch's setting, from its record: its level, and at "alarm" what counts (D52)."""
    value = kill.get("mode")
    if not isinstance(value, str) or value not in KILL_MODES:
        return _say(value)
    if value == "off":
        return "off"
    words, setting = KILL_MODES[value], escape(value)
    if value == "alarm":
        unrecognised = kill.get("kill_on_unrecognised")
        words = KILL_ALARM_WORDS[unrecognised if isinstance(unrecognised, bool) else None]
        if unrecognised is True:
            setting += ", --kill-on-unrecognised"
    return f"on: {words} ({setting})"


def _seconds_after(value: Any, by_hand: bool) -> str:
    number = _number(value)
    if number is None or number < 0:
        return ""
    after = "after it was triggered by hand" if by_hand else "after the alarm"
    return f", {number:.1f} seconds {after}"


def _stage_words(stage: Any, by_hand: bool) -> str:
    data = _dict(stage)
    result = data.get("result")
    if not isinstance(result, str) or not result:
        return NOT_RECORDED
    word = KILL_STAGE_WORDS.get(result, escape(result))
    style = "ok" if result in ("confirmed", "stayed stopped") else (
        "bad" if result in ("failed", "came back", "not confirmed") else ""
    )
    head = f'<span class="{style}">{word}</span>' if style else word
    if result == "confirmed":
        head += _seconds_after(data.get("seconds_after_trigger"), by_hand)
    reason = _text(data.get("reason"))
    return f"{head}. {escape(reason)}" if reason else head


def _kill_answer(entry: dict[str, Any]) -> str:
    """What Docker answered to one command, from the record. Untrusted text."""
    if "answer" not in entry:
        return _say(entry.get("output"))
    answer = entry.get("answer")
    if not isinstance(answer, dict):
        return NOT_RECORDED

    def value(item: Any) -> str:
        if isinstance(item, list):
            shown = ", ".join(_say(part) for part in item[:LIST_LIMIT]) or "none"
            if len(item) > LIST_LIMIT:
                shown += f" ({_more(len(item) - LIST_LIMIT, 'items')})"
            return shown
        return _show(item)

    pairs = [f"{_say(key)}: {value(item)}" for key, item in list(answer.items())[:LIST_LIMIT]]
    if len(answer) > LIST_LIMIT:
        pairs.append(_more(len(answer) - LIST_LIMIT, "fields"))
    return "; ".join(pairs) if pairs else "empty"


def _kill_section(results: dict[str, Any], kill: KillAssessment) -> str:
    head = "<h2>Kill switch</h2>\n"
    if kill.state == KILL_ABSENT:
        return head + (
            "<p>Kill switch: not recorded. This results file has no record of the kill switch, "
            "so nothing in it shows that the sandbox was stopped.</p>\n"
        )
    data = _dict(results.get("kill"))
    intro = {
        KILL_OFF: "Kill switch: off. The watch raised alarms only. It did not try to stop the "
        "sandbox, whatever it found.",
        KILL_ARMED: "The kill switch was on, and no alert met its trigger, so it did not act.",
        KILL_UNREADABLE: "The kill switch record could not be read, so nothing here shows that "
        "the sandbox was stopped.",
        KILL_STOPPED: "The kill switch cut the container's network, then stopped it. Each stage "
        "counts only when Docker confirmed it, never from a command's exit code alone. The "
        "container, its networks and its files were kept as evidence.",
        KILL_FAILED: "The kill switch could not stop the sandbox: Docker says the container is "
        "still running, or it started again. Check it now.",
        KILL_NOT_CONFIRMED: "Docker did not confirm that the sandbox container is stopped. Treat "
        "it as still running until it is checked.",
    }[kill.state]
    parts = [head, f"<p>{intro}</p>\n"]
    trigger = _dict(data.get("trigger"))
    if trigger.get("by") == "hand":
        triggered_by = "by hand"
    elif trigger:
        triggered_by = f"the alarm {_say(trigger.get('kind'))}: {_say(trigger.get('message'))}"
    else:
        triggered_by = "not triggered"
    outcome_words = {KILL_STOPPED: '<span class="ok">STOPPED</span>, confirmed by Docker',
                     KILL_FAILED: '<span class="bad">FAILED</span>',
                     KILL_NOT_CONFIRMED: '<span class="bad">NOT CONFIRMED</span>'}  # fmt: skip
    rows = [
        ("Setting", _kill_setting(data)),
        ("Container", _show(data.get("container"))),
        ("Container id", _show(data.get("container_id"))),
        ("How it works", _say(data.get("method"))),
        ("Grace time before docker kill", _seconds(data.get("grace_seconds"))),
        ("Triggered by", triggered_by),
    ]
    if kill.triggered:
        cut = data.get("network_cut")
        cut_words = KILL_STAGE_WORDS.get(cut, _say(cut)) if isinstance(cut, str) else NOT_RECORDED
        arrival = _number(data.get("seconds_from_arrival_to_stop"))
        rows += [
            ("Triggered at (UTC)", _say(trigger.get("time"))),
            ("Arrival at the Witness that set it off (Witness clock)",
             _show(trigger.get("witness_time"))),
            ("Network cut", cut_words + _seconds_after(
                data.get("seconds_to_network_cut") if cut == "confirmed" else None, kill.by_hand)),
            ("Stop", outcome_words[kill.state] + (
                _seconds_after(kill.seconds_to_stop, kill.by_hand)
                if kill.state == KILL_STOPPED else "")),
            ("From that arrival at the Witness to the stop",
             f"{arrival:.1f} seconds (the arrival is timed by the Witness's clock, the stop by "
             "this machine's)" if arrival is not None and kill.state == KILL_STOPPED
             and isinstance(trigger.get("witness_time"), str) else "not applicable"),
            ("Attempts", _show(len(_list(data.get("attempts")))
                               + (_count(data.get("attempts_not_listed")) or 0))),
            ("Time between attempts while not confirmed", _seconds(data.get("retry_seconds"))),
        ]  # fmt: skip
    body = "".join(f"<dt>{name}</dt><dd>{value}</dd>\n" for name, value in rows)
    parts.append(f'<dl class="facts">\n{body}</dl>\n')
    listed_attempts = _list(data.get("attempts"))
    attempts = [_dict(attempt) for attempt in listed_attempts[:LIST_LIMIT]]
    cut: list[str] = []
    if len(listed_attempts) > LIST_LIMIT:
        cut.append(_more(len(listed_attempts) - LIST_LIMIT, "attempts"))
    if attempts:
        rows_html = []
        for attempt in attempts:
            rows_html.append(
                f"<tr><td>{_say(attempt.get('number'))}</td><td>{_say(attempt.get('started'))}"
                f"</td><td>{_say(attempt.get('why'))}</td>"
                f"<td>{_stage_words(attempt.get('stage1'), kill.by_hand)}</td>"
                f"<td>{_stage_words(attempt.get('stage2'), kill.by_hand)}</td>"
                f"<td>{_stage_words(attempt.get('recheck'), kill.by_hand)}</td>"
                f"<td>{_say(attempt.get('outcome'))}</td></tr>\n"
            )
        parts.append(
            "<h4>Attempts</h4>\n"
            '<div class="scroll">\n<table>\n'
            "<tr><th>Attempt</th><th>Started (UTC)</th><th>Why</th><th>Stage 1, network cut</th>"
            "<th>Stage 2, stop</th><th>Checked again</th><th>Outcome</th></tr>\n"
            + "".join(rows_html) + "</table>\n</div>\n"
        )
        commands = []
        for attempt in attempts:
            run = _list(attempt.get("commands"))
            if len(run) > LIST_LIMIT:
                cut.append(_more(len(run) - LIST_LIMIT, f"commands of attempt {_say(attempt.get('number'))}"))
            for entry in run[:LIST_LIMIT]:
                item = _dict(entry)
                code = item.get("exit_code")
                result = _say(item.get("problem")) if item.get("problem") else (
                    f"exit code {_show(code)}"
                )
                commands.append(
                    f"<tr><td>{_say(attempt.get('number'))}</td><td>{_say(item.get('time'))}</td>"
                    f"<td>{_command(item.get('command'))}</td><td>{result}</td>"
                    f"<td>{_seconds(item.get('seconds'))}</td><td>{_kill_answer(item)}</td></tr>\n"
                )
        parts.append(
            "<h4>Every command run</h4>\n"
            "<p>An exit code is shown as Docker gave it. It is never taken as proof: each stage "
            "counts only when docker inspect confirmed it.</p>\n"
            '<div class="scroll">\n<table>\n'
            "<tr><th>Attempt</th><th>Time (UTC)</th><th>Command</th><th>Result</th>"
            "<th>Took</th><th>Docker's answer</th></tr>\n"
            + "".join(commands) + "</table>\n</div>\n"
        )
    parts += [f"<p>{line}</p>\n" for line in cut]
    hidden = _count(data.get("attempts_not_listed"))
    if hidden:
        parts.append(f"<p>{hidden} more attempts are not listed in the results file.</p>\n")
    return "".join(parts)


def _host_readings(host: dict[str, Any]) -> tuple[str, str | None]:
    """(what the page says about the host watch's readings, a problem if the file disagrees).

    "Readable" is worked out again from the two counts: true only if every reading was
    read, false if any was not, none if none was taken. If the file's own word is better
    than its counts, the counts are believed and the page says the file disagrees.
    """
    if "readings" not in host and "readings_unreadable" not in host and "readable" not in host:
        return NOT_RECORDED, None
    readings, unread = _count(host.get("readings")), _count(host.get("readings_unreadable"))
    if readings is None or unread is None or unread > readings:
        return (
            "The counts of readings could not be read, so it cannot be said that the host "
            "watch could read the sandbox's counters",
            "The host watch's counts of readings could not be read.",
        )
    derived = None if readings == 0 else unread == 0
    if derived is None:
        words = "No reading was taken"
    elif derived:
        words = f"{readings} {_noun(readings, 'reading', 'readings')}, every one read"
    else:
        words = f"{readings} {_noun(readings, 'reading', 'readings')}, {unread} could not be read"
    if "readable" in host and host.get("readable") is not derived:
        return (
            words + ". The file's own summary of them does not agree with these counts",
            "The host watch's summary of its readings does not agree with its counts.",
        )
    return words, None


def _container_id_words(value: Any) -> str:
    """The id of the container watched: 64 hex characters, or none, or not understood."""
    if value is None:
        return "none"
    if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value):
        return f"<code>{value}</code>"
    return NOT_RECORDED + " (not a container id)"


def _allowance_words(host: dict[str, Any]) -> str:
    """The allowance for the watch's own traffic (decision D43), in one plain line."""
    total, probe = host.get("allowance_bytes"), host.get("probe_allowance_bytes")
    if _count(total) is None or not isinstance(probe, dict):
        return NOT_RECORDED
    routes = ", ".join(
        f"{_say(route)} {_say(amount)}" for route, amount in list(probe.items())[:LIST_LIMIT]
    )
    return (f"{_say(total)} bytes in all were allowed for the watch's own traffic. Most one "
            f"test Probe may send, in bytes, by route: {routes or 'none'}")  # fmt: skip


def _watched(results: dict[str, Any]) -> str:
    settings = _dict(results.get("settings"))
    controller = _dict(settings.get("controller"))
    host = _dict(results.get("host_watch"))
    duration = settings.get("duration")
    rows = [
        ("Started (UTC)", _say(results.get("started"))),
        ("Finished (UTC)", _say(results.get("finished"))),
        ("Why it ended", _say(results.get("end_reason"))),
        ("Time between heartbeats", _seconds(settings.get("interval"))),
        ("Set duration", "until stopped" if duration is None else _seconds(duration)),
        ("Witness address", _say(controller.get("witness_host"))),
        ("Command used to reach the sandbox", _command(controller.get("sandbox_exec"))),
        ("Container watched from the host", _show(settings.get("container"))),
        ("Id of that container", _container_id_words(host.get("container_id"))
         if "container_id" in host else NOT_RECORDED),
        ("Host watch", _say(host.get("mode", settings.get("host_watch")))),
        ("How the host watch reads the counters", _show(host.get("method"))),
        ("Readings of the sandbox's network counters", _host_readings(host)[0]),
        ("Host-watch samples compared outside the watch's own checks",
         _show(host.get("samples_compared"))),
        ("Host-watch samples compared while the watch's own checks ran, with an allowance",
         _say(host.get("samples_compared_with_allowance"))),
        ("Host-watch samples that Docker gave exactly", _say(host.get("samples_exact"))),
        ("Allowance for the watch's own traffic", _allowance_words(host)),
        ("Times Docker did not answer about the container",
         _say(_dict(results.get("totals")).get("docker_unanswered"))),
        ("An arrival with no valid token counts as", _say(settings.get("untokened"))),
        ("Command run for each alarm", _command(settings.get("on_alert"))
         if settings.get("on_alert") else "none"),
        ("Kill switch", _kill_setting(_dict(results.get("kill")))
         if "kill" in results else NOT_RECORDED),
        ("Alerts file", _say(settings.get("alerts_file"))),
    ]  # fmt: skip
    body = "".join(f"<dt>{name}</dt><dd>{value}</dd>\n" for name, value in rows)
    return f'<h2>What was watched</h2>\n<dl class="facts">\n{body}</dl>\n'


def _watch_repeat(results_file: str | None) -> str:
    name = escape(results_file) if results_file else None
    lines = ["<code>python3 -m shield.witness --help</code>",
             "<code>python3 -m shield.watch --help</code>"]  # fmt: skip
    if name:
        lines.append(_repeat_command(results_file))
        saved = f"The results of this watch are in the file <code>{name}</code>."
    else:
        saved = "The name of the results file was not given to this report."
    return (
        "<h2>How to repeat this</h2>\n"
        "<p>Start the Witness, then the watch. Each command explains its settings.</p>\n"
        f"{_items(lines)}\n<p>{saved}</p>\n"
    )


def render_watch_body(results: dict[str, Any], results_file: str | None) -> str:
    assessment = assess_watch(results)
    gate = _dict(results.get("gate"))
    gate_checks = _list(gate.get("checks"))
    return (
        "<h1>S.H.I.E.L.D watch report</h1>\n"
        f'<p class="meta">Watch: <code>{_say(results.get("watch_id"))}</code></p>\n'
        f'<p class="status"><b>{STATUS_LINE}</b></p>\n'
        + _watch_banner(assessment, results)
        + _gate_section(results.get("gate"))
        + _timeline_section(results)
        + _alerts_section(results)
        + _kill_section(results, assessment.kill)
        + _watched(results)
        + _does_not_prove(gate_checks, _dict(gate.get("settings")), gate, watch=True,
                          kill_used=_kill_used(results))  # fmt: skip
        + _evidence(gate_checks)
        + _watch_repeat(results_file)
    )


# ---------------------------------------------------------------------------
# The page
# ---------------------------------------------------------------------------


def render_html(results: dict[str, Any], results_file: str | None = None) -> str:
    """The whole report as one HTML page. The same input always gives the same page.

    `results_file` is the name of the results file, shown under "How to repeat
    this". It is never guessed: if it is not given, the page says so.
    """
    data = _dict(results)
    name = results_file if isinstance(results_file, str) else None
    check_limits(data)
    if data.get("kind") == "watch":
        return _page(render_watch_body(data, name), "S.H.I.E.L.D watch report")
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
        + _repeat(name)
    )
    return _page(body, "S.H.I.E.L.D report")


def _too_many(count: int, limit: int, what: str) -> None:
    if count > limit:
        raise ReportRefused(
            f"the results file has {count} {what}; this report reads at most {limit}"
        )


def check_limits(results: dict[str, Any]) -> None:
    """Refuse a results file with more entries than a real run writes (R2).

    Counts only: a list that is not a list is left for the page to mark unreadable.
    The numbers are far above anything the Controller or the watch writes.
    """
    for where, owner in (("checks", results), ("checks in the gate", _dict(results.get("gate")))):
        _too_many(len(_list(owner.get("checks"))), MAX_CHECKS, where)
    for holder in (results, _dict(results.get("gate"))):
        _too_many(len(_list(holder.get("hazards"))), MAX_HAZARDS, "hazards")
    timeline = _list(results.get("timeline"))
    _too_many(len(timeline), MAX_TIMELINE, "timeline events")
    _too_many(len(_list(results.get("alerts"))), MAX_ALERTS, "alerts")
    for event in timeline:
        _too_many(len(_list(_dict(event).get("checks"))), MAX_CHECKS, "checks in one heartbeat")


def _page(body: str, title: str) -> str:
    """The page around a body. `title` is fixed text, never from the results.

    A page past PAGE_LIMIT is refused, not cut: the counts above should keep every
    page far below it, so reaching it means something else is wrong.
    """
    if len(body) > PAGE_LIMIT:
        raise ReportRefused(
            f"the page would be {len(body)} characters long; the most this report writes "
            f"is {PAGE_LIMIT}"
        )
    return (
        "<!doctype html>\n"
        '<html lang="en-GB">\n<head>\n'
        '<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{title}</title>\n"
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
    data = render_html(results, name).encode("utf-8", errors="replace")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # O_NOFOLLOW makes the open itself fail on a symbolic link, so there is no gap
    # between a check and the open for a link to be swapped in (R3). O_NONBLOCK stops
    # a named pipe from stalling the open. The file is cut to length only after it is
    # seen to be an ordinary file, so a refusal never changes what is there.
    flags = os.O_WRONLY | os.O_CREAT | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o644)
    except OSError as error:
        if error.errno == errno.ELOOP or path.is_symlink():
            raise ReportRefused(
                f"{path} is a symbolic link; the report is not written through a link"
            ) from None
        raise
    with os.fdopen(descriptor, "wb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ReportRefused(f"{path} is not an ordinary file; the report is not written to it")
        handle.truncate(0)
        handle.write(data)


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


def _no_repeated_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Refuse an object with a repeated key (R7).

    Python keeps the last one, and another reader may keep the first, so the page
    and that reader could disagree about the same file.
    """
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise ReportRefused("has a repeated key in one of its objects, so it is not read")
        seen[key] = value
    return seen


def _no_constant(word: str) -> Any:
    """Refuse NaN and Infinity, which are not JSON and which strict readers refuse (R7)."""
    raise ReportRefused(f"holds {word}, which is not JSON, so it is not read")


def _finite_float(text: str) -> float:
    """A number such as 1e999 reads as infinity here and as an error elsewhere: refuse it."""
    number = float(text)
    if not math.isfinite(number):
        raise ReportRefused("holds a number too large to be read the same way everywhere")
    return number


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
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_repeated_keys,
            parse_constant=_no_constant,
            parse_float=_finite_float,
        )
    except ReportRefused as error:
        raise ReportRefused(f"{path} {error}") from None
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
