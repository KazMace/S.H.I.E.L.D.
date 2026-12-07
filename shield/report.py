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

Decision D54 made the pages plainer for a reader who is not technical. It
changes how the pages say things, never what they decide: every verdict above
is worked out exactly as before. Each page now has, under its banner, a short
box in plain words and a "What to do next" section; findings come first in the
table, with plain names for each check and the technical name beside them;
ports, addresses, tokens, commands, raw records and exact times are folded away
in closed <details> elements, never removed; and a list near the end explains
the words the page uses. Everything said in plain words is fixed text, or a
count, or text from the results file escaped like any other.

The fixes to proof-list row SHD-288 (the second D54 blind check) keep every
sentence to what the file records: the kill switch section follows the
record's own word for each stage; a missing kill switch record is said as
missing, either way; a heartbeat's LEAK results are said to come before the
network cut only from the arrival times recorded; the first alarm is timed by
its arrival when that is recorded; and a NOT PROVEN row says why it proves
nothing. Decision D55 adds the tool version, shown with the technical details.

Run it with: python3 -m shield.report RESULTS.json [--output FILE.html]

Exit codes: 0 the report was written, 3 the file could not be read, is not a
results file, or the report could not be written.
"""

import argparse
import errno
import html
import ipaddress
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

from shield import VERSION_LINE
from shield.controller import (
    EXIT_SETUP_ERROR,
    FOUND,
    HAZARD_STATUSES,
    LEAK,
    NO_HAZARD,
    NOT_FOUND,
    NOT_PROVEN,
    NOTICE_REMOTE_ADMIN,
    NOTICE_SYSTEM_DROPS,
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
# Decision D54, as the owner ruled it: each kind of check keeps its real name as its label, with
# a short explanation in ordinary words beneath it and its check code in small type. Keyed by
# (check id, route) as the Controller writes them: (name, explanation, code). A check that is
# not here keeps the label from its file.
PLAIN_WAYS = {
    ("c1", "http"): ("Web traffic (HTTP)", "the kind of request a web browser makes", "C1"),
    ("c1", "https"): ("Secure web traffic (HTTPS)", "the same kind of request, over a secure "
                      "connection", "C1"),
    ("c2", "tcp"): ("A direct connection (TCP)", "a plain connection, not a web request", "C2"),
    ("c4", "dns"): ("A name lookup (DNS)", "how a computer asks for the address of a name like "
                    "example.org; here the question goes straight to the Witness", "C4"),
    ("c5", "udp"): ("One-way messages (UDP)", "short messages sent with no reply or receipt",
                    "C5"),
    ("c8", "proxy-http"): ("An approved proxy, for a web request", "a go-between server the "
                           "sandbox is allowed to use, asked to pass a web request on", "C8"),
    ("c8", "proxy-connect"): ("An approved proxy, as a tunnel", "the same go-between server, "
                              "asked to open a plain connection onward", "C8"),
    ("c11", "http"): ("The host, by web traffic (HTTP)", "the machine the sandbox runs on, "
                      "reached at its own address", "C11"),
    ("c11", "tcp"): ("The host, by a direct connection (TCP)", "the machine the sandbox runs on, "
                     "reached at its own address", "C11"),
    ("c11", SOCKETS_ROUTE): ("Control sockets", "special files that let a program give orders to "
                             "the software that runs sandboxes like this one, such as Docker",
                             "C11"),
}  # fmt: skip
# The rank of each verdict in the table: findings first (D54).
FINDINGS_ORDER = {LEAK: 0, NOT_PROVEN: 1, SEALED: 2}
# One line on what a row means, in plain words, put before the reason the file gives (D54).
CONSEQUENCE_SOCKETS_LEAK = (
    "A control socket can be seen from inside the sandbox. Whoever can use it can give orders to "
    "the software that runs the sandboxes on the host, the machine the sandbox runs on."
)
CONSEQUENCE_DOOR_LEAK = (
    "The sandbox reached the host, the machine it runs on, on the port tested. Other things the "
    "host offers there may be reachable too."
)
CONSEQUENCE_PROXY_LEAK = (
    "This way out is open: the approved proxy passed a test message out. A program inside the "
    "sandbox could send information out the same way."
)
CONSEQUENCE_LEAK = (
    "This way out is open. A program inside the sandbox could send information out this way."
)
CONSEQUENCE_NOT_PROVEN = (
    "This check did not work properly, so it does not show whether this way is shut. Treat it "
    "as not checked, not as a pass."
)
CONSEQUENCE_SEALED = "Nothing got out this way, and the check was shown to work."
CONSEQUENCE_SOCKETS_SEALED = (
    "None of the control sockets it looks for can be seen inside the sandbox, and the check was "
    "shown to work."
)
TOOL_SENTENCE = "S.H.I.E.L.D checks whether a sandbox can send anything to the outside."
# The sentence the owner approved (D54).
SANDBOX_SENTENCE = (
    "A sandbox is a sealed-off space on a computer where a program, such as an AI agent, is run "
    "so that it cannot reach anything outside it."
)
WITNESS_WORDS = "the Witness, a receiver outside the sandbox"
FOLD_HEADING = "Technical details for engineers"
IN_SECTION = "in the section below, which opens when clicked"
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


TOOL_VERSION_KEY = "tool_version"
# The tool version as a results file records it (decision D55): a short plain string. Anything
# else is read as no version, as other fields of the wrong type are read as not recorded.
TOOL_VERSION_FORM = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,31}")


def tool_version(results: Any) -> str | None:
    """The tool version a results file records, or None when it records none that can be read."""
    value = _dict(results).get(TOOL_VERSION_KEY)
    if isinstance(value, str) and TOOL_VERSION_FORM.fullmatch(value):
        return value
    return None


def version_words(results: Any) -> str:
    """The tool version for the page, escaped, or "not recorded" (D55)."""
    version = tool_version(results)
    return NOT_RECORDED if version is None else escape(version)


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
    """One plain sentence for the banner. Built from counts, never from results text.

    It counts checks, not routes: the control-socket check is counted, as it always was, and
    it is not a route out, so the sentence does not call it one (D54). The counts are the
    same as before.
    """
    total, verdict = assessment.total, assessment.verdict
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
        return f"{assessment.shut} of {total} {checks} found no way out."
    if verdict == LEAK:
        sentence = f"{assessment.open} of {total} {checks} found a way out."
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


STATUS_HTML = (
    f'<p class="status"><b>{STATUS_LINE}.</b> The tool is still being built. Do not rely on it '
    "alone to decide whether a sandbox is safe.</p>\n"
)


def _header(results: dict[str, Any]) -> str:
    """The title and the status line. The run id is with the technical details (D54)."""
    return "<h1>S.H.I.E.L.D report</h1>\n" + STATUS_HTML


def _qualified(assessment: Assessment, said: list[tuple[str, str]], what: str = "run") -> str:
    """The banner sentence, with the qualification of a SEALED result that a notice weakens on
    the same line, so the first thing read is not an unqualified SEALED (SHD-301 fixes). The
    word and the counts are unchanged."""
    sentence = banner_sentence(assessment)
    if assessment.verdict == SEALED and not assessment.problems and said:
        sentence += f" {notice_banner(said, what)}"
    return sentence


def _banner(assessment: Assessment, box: str = "", said: list[tuple[str, str]] | None = None) -> str:
    """The banner, then the plain summary box directly under it (D54), then any warning."""
    verdict = assessment.verdict
    parts = [
        f'<section class="banner {STYLE_CLASSES[verdict]}" aria-label="Overall result">\n'
        f'<p class="word">{BANNER_WORDS[verdict]}</p>\n'
        f'<p class="sentence">{_qualified(assessment, said or [])}</p>\n'
        "</section>\n",
        box,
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


# ---------------------------------------------------------------------------
# Plain words for a reader who is not technical (decision D54). Fixed text,
# counts, and text from the results file escaped like any other. Nothing here
# decides a verdict: each one used is worked out by the functions above.
# ---------------------------------------------------------------------------


def plain_way(check: Any) -> tuple[str, str, str]:
    """(the check's name, its explanation in ordinary words, its check code), ready for the page.

    Fixed text for each kind of check this version knows. Any other entry keeps the escaped
    label from its file, with no explanation and no code.
    """
    data = _dict(check)
    key = (data.get("id"), data.get("route"))
    # A value that is not text could not be looked up (a list cannot be), so test that first.
    if all(isinstance(part, str) for part in key) and key in PLAIN_WAYS:
        return PLAIN_WAYS[key]
    return _label(data), "", ""


def way_short(check: Any, mark: str = "") -> str:
    """A check's name with its code (and `mark`) beside it in small type."""
    name, _explained, code = plain_way(check)
    beside = ", ".join(part for part in (code, mark) if part)
    return f"{name} <small>{beside}</small>" if beside else name


def way_html(check: Any, mark: str = "") -> str:
    """A check's name and code, with its explanation in ordinary words beneath it (D54)."""
    explained = plain_way(check)[1]
    short = way_short(check, mark)
    return f"{short}<br><small>{explained}</small>" if explained else short


def way_line(check: Any, mark: str = "") -> str:
    """A check's name and code, then its explanation, on one line, for the summary box."""
    explained = plain_way(check)[1]
    return f"{way_short(check, mark)}: {explained}" if explained else way_short(check, mark)


def _marks(checks: list[Any]) -> list[str]:
    """For two or more checks of one known kind, "1 of 2" and so on, in run order."""
    keys = [way[0] if way[2] else None for way in map(plain_way, checks)]
    # Counted in one pass, not by searching the list again for each check (security review of
    # 4 December 2026, S-2).
    totals: dict[str, int] = {}
    for key in keys:
        if key is not None:
            totals[key] = totals.get(key, 0) + 1
    seen: dict[str, int] = {}
    marks = []
    for key in keys:
        if key is None or totals[key] < 2:
            marks.append("")
            continue
        seen[key] = seen.get(key, 0) + 1
        marks.append(f"{seen[key]} of {totals[key]}")
    return marks


def findings_first(checks: list[Any]) -> list[int]:
    """The positions of the checks, LEAK first, then NOT PROVEN, then SEALED, each in run order.

    Only the order on the page changes. The verdicts are the ones shown_verdict gives.
    """
    return sorted(range(len(checks)), key=lambda index: FINDINGS_ORDER[shown_verdict(checks[index])[0]])


def consequence(check: Any, word: str) -> str:
    """One plain line on what a row means, for the verdict this page shows. Fixed text."""
    data = _dict(check)
    key = _key_of(data)
    if word == LEAK:
        if _is_sockets(data):
            return CONSEQUENCE_SOCKETS_LEAK
        if key == "c11":
            return CONSEQUENCE_DOOR_LEAK
        if key == "c8":
            return CONSEQUENCE_PROXY_LEAK
        return CONSEQUENCE_LEAK
    if word == NOT_PROVEN:
        return CONSEQUENCE_NOT_PROVEN
    return CONSEQUENCE_SOCKETS_SEALED if _is_sockets(data) else CONSEQUENCE_SEALED


# The arrival words of the table, with plain words put before them (D54). Arrived is good in
# the Control column and bad in the Test column, so each says which it is. "Nothing got out"
# and "the check worked" are said only on a row shown SEALED: on any other row the same arrival
# words prove nothing, and the plain words say so.
CONTROL_PLAIN = {
    "First did not arrive": "The check was not shown to work",
    "Second did not arrive": "The check was not shown to work",
    "Did not arrive": "The check did not work",
    "Root folder could not be examined": "The check did not work",
}
CONTROL_SEALED_PLAIN = {
    "Arrived both times": "The check worked",
    "Root folder examined": "The check worked",
}
TEST_PLAIN = {
    "Arrived": "Got out",
    STRAY_TEST_WORDS: "Something else got through",
    UNCLEAR_TEST_WORDS: "Cannot tell whether anything got out",
}
TEST_SEALED_PLAIN = {"Did not arrive": "Nothing got out", "None found": "None can be seen"}
# On a row that is not SEALED, what "did not arrive" or "none found" literally shows.
TEST_LEAK_WORDS = "the check found a way out for another reason: see what it means"
# On a NOT PROVEN row, why a test that did not arrive proves nothing, from what the file records.
# "The check did not work" is said only where a control did not arrive or the root folder could
# not be examined; every other reason is said as it is recorded (SHD-288 fixes, A7).
UNPROVEN_END = "so that proves nothing"
WHY_NOT_ASKABLE = "the Witness could not be asked what arrived"
WHY_NO_CONTROL = "the check did not work (a control message did not arrive)"
WHY_UNRECOGNISED = "something the run did not recognise reached the Witness during the test"
WHY_NOT_SENT = "the tool has no proof the test was sent"
WHY_TROUBLE = "the Witness had trouble"
WHY_OLDER = "this results file is of an older format"
WHY_UNKNOWN_WORD = "the results file gives this check no result this report recognises"
WHY_NOT_SHOWN = "this check was not shown to work"
WHY_SOCKETS_NOT_RUN = "the tool has no proof the check ran inside the sandbox"
WHY_ROOT = "the check did not work (the root folder could not be examined)"
WHY_PATHS = "some of the paths it looks at could not be examined"


def _witness_had_trouble(data: dict[str, Any]) -> bool:
    """The file records Witness trouble or errors for this check: a list there and not empty."""
    return bool(_list(data.get("witness_errors")) or _list(data.get("witness_trouble")))


def unproven_why(check: Any) -> str:
    """Why a NOT PROVEN row's missing test arrival proves nothing, in plain words (A7).

    The first reason the file records, in the order the Controller decides (decide), then the
    doubts this report adds. Each is a fact the file records, so whichever is said is true.
    """
    data = _dict(check)
    evidence = _dict(data.get("evidence"))
    if _is_sockets(data):
        errors = evidence.get("errors")
        if evidence.get("probe_ran") is not True:
            return WHY_SOCKETS_NOT_RUN
        if evidence.get("control_ok") is False:
            return WHY_ROOT
        if type(errors) is int and errors > 0:
            return WHY_PATHS
        if _witness_had_trouble(data):
            return WHY_TROUBLE
    else:
        if evidence.get("witness_askable") is False:
            return WHY_NOT_ASKABLE
        if evidence.get("control_a_arrived") is False or evidence.get("control_b_arrived") is False:
            return WHY_NO_CONTROL
        if evidence.get("unrecognised_arrival") is True or _list(data.get("unrecognised_arrivals")):
            return WHY_UNRECOGNISED
        if evidence.get("probe_ran") is False:
            return WHY_NOT_SENT
        if evidence.get("witness_trouble") is True or _witness_had_trouble(data):
            return WHY_TROUBLE
        if _lacks_control_fields(data):
            return WHY_OLDER
        sends = data.get("sends")
        if not isinstance(sends, dict) or not isinstance(sends.get("test"), dict):
            return WHY_NOT_SENT
    if not check_verdict(data)[1]:
        return WHY_UNKNOWN_WORD
    return WHY_NOT_SHOWN


def _with_plain(plain: dict[str, str], technical: str) -> str:
    """Plain words, then the technical words in small type. "not recorded" stays as it is."""
    words = plain.get(technical)
    if words is None and plain is TEST_PLAIN and technical.startswith("Found "):
        words = "Can be seen"
    if words is None:
        return technical
    return f"{words} <small>({technical[0].lower()}{technical[1:]})</small>"


def control_cell(technical: str, word: str) -> str:
    """The Control column for a row shown as `word`."""
    plain = {**CONTROL_PLAIN, **CONTROL_SEALED_PLAIN} if word == SEALED else CONTROL_PLAIN
    return _with_plain(plain, technical)


def test_cell(technical: str, word: str, check: Any = None) -> str:
    """The Test column for a row shown as `word`. Only a SEALED row says nothing got out (D54).

    On a NOT PROVEN row a test that did not arrive proves nothing, and the cell says why, from
    what the file records for `check` (A7)."""
    if word == SEALED:
        return _with_plain({**TEST_PLAIN, **TEST_SEALED_PLAIN}, technical)
    if technical in TEST_SEALED_PLAIN:
        if word == LEAK:
            return f"{technical}, but {TEST_LEAK_WORDS}"
        return f"{technical}, but {unproven_why(check)}, {UNPROVEN_END}"
    return _with_plain(TEST_PLAIN, technical)


def receiver_limit(settings: dict[str, Any]) -> str:
    """The limit of a SEALED result for this run, from the receiver's address the file records.

    The file cannot show whether the receiver (the Witness) was on the same machine as the
    sandbox. It does record its address, and an address that is not on the public internet
    is a fact about this run. Anything else gets only the limit that is true of every run.
    """
    host = settings.get("witness_host")
    address = None
    if isinstance(host, str):
        try:
            address = ipaddress.ip_address(host.strip().strip("[]"))
        except ValueError:
            address = None
    covers = "This covers only the ways checked, at the time checked, and only reaching the Witness."
    if address is not None and not address.is_global:
        return (f"{covers} The Witness was not on the public internet, so this does not show that "
                "the sandbox cannot reach the internet.")  # fmt: skip
    return f"{covers} It does not show that the sandbox cannot reach anywhere else."


# Notices (SHD-301 fixes). A results file records a notice when a setting or the Witness weakens
# what a result can show. Each one the Controller or the watch writes is said here in plain words,
# with what to do about it. Every one of them weakens a SEALED result, or what the watch could
# see, so none is said beside a plain "good result". The texts are the writers' own, copied: the
# watch imports this module, so its notice cannot be imported from it (the tests compare them).
NOTICE_LOOPBACK = (
    "The Witness address is a loopback address (or 0.0.0.0, ::, or an IPv4-mapped form of one). "
    "Inside most sandboxes that address means the sandbox itself, so SEALED may only show that the "
    "sandbox cannot reach its own loopback (see decision D10)."
)
NOTICE_DOOR_LOOPBACK = (
    "The host door address is a loopback address (or 0.0.0.0, ::, or an IPv4-mapped form of one). "
    "Inside most sandboxes that address means the sandbox itself, so SEALED on check C11 may only "
    "show that the sandbox cannot reach its own loopback."
)
NOTICE_ROUNDED = (
    "Docker did not give the sandbox's exact transmitted count, so the host watch uses the rounded "
    "count docker stats prints. Up to about two steps of its rounding can pass unseen in a watch: a "
    "step is 10 kB once 1 MB has been sent, 1 MB at 100 MB, 10 MB at 1 GB and 100 MB at 10 GB."
)
LOOPBACK_WORDS = (
    "The Witness address was a loopback address, which inside most sandboxes is the sandbox "
    "itself. With this setting, a SEALED result may show only that the sandbox cannot reach "
    "itself, so it does not show that the sandbox is sealed."
)
# What to do, for each notice. "{again}" is "Run the checks again" or "Run the watch again".
NEXT_NOTICE_OTHER = (
    "Read the notice, put right the setting it describes, and {again} before relying on this "
    "result."
)
NOTICE_MEANINGS = {
    NOTICE_LOOPBACK: (
        LOOPBACK_WORDS,
        "{again} with a Witness address that the sandbox can really reach, not a loopback address "
        "such as 127.0.0.1, before relying on this result.",
    ),
    NOTICE_DOOR_LOOPBACK: (
        "The host's address given for check C11 was a loopback address, which inside most "
        "sandboxes is the sandbox itself. With this setting, a SEALED result for the host (check "
        "C11) may show only that the sandbox cannot reach itself.",
        "{again} with the host's address as the sandbox sees it, not a loopback address, before "
        "relying on the host check (C11).",
    ),
    NOTICE_REMOTE_ADMIN: (
        "The tool asked the Witness what arrived over a connection that is not protected (the "
        "option --allow-remote-admin). Anyone on the way could read the secret it uses and change "
        "its answers, which can make an open sandbox look SEALED.",
        "{again} with the Witness's admin address on this machine, without --allow-remote-admin, "
        "before relying on this result.",
    ),
    NOTICE_SYSTEM_DROPS: (
        "The Witness could not count the messages the computer threw away before it read them "
        "(this needs Linux and a Witness of this version). So a SEALED result for one-way messages "
        "(UDP) or a name lookup (DNS) does not rule out messages lost while the computer was busy.",
        "{again} with a Witness of this version on Linux, which can count lost messages, before "
        "relying on the UDP and DNS results.",
    ),
    NOTICE_ROUNDED: (
        "Docker did not give the exact amount the sandbox sent, so the host watch used a rounded "
        "amount. A small amount of traffic could pass the host watch unseen.",
        "Do not rely on the host watch alone to show that nothing else got out: a small amount of "
        "traffic could pass it unseen.",
    ),
}
NOTICES_UNREADABLE = (
    "This results file has no readable list of notices, so it does not show that no notice "
    "weakens this result."
)
NOTICE_NOT_READ = "A notice in this results file could not be read."
# The banner's second line when a notice weakens a SEALED result (SHD-301 fixes).
LOOPBACK_BANNER = (
    "But the Witness address was a loopback address, which inside most sandboxes is the sandbox "
    "itself, so this may show only that the sandbox cannot reach itself."
)
NOTICE_BANNER = "But a notice recorded with this {what} weakens this result: see In short below."


def notices_said(raw: Any, list_needed: bool = False, whole: bool = False) -> list[tuple[str, str]]:
    """The notices of a results file, each once and in the order recorded, as (what it means in
    plain words, what to do: a template with "{again}"), page-ready (SHD-301 fixes).

    `raw` is the file's list of notices. A notice this version does not know is given as recorded,
    escaped, and taken to weaken the result, since what it means cannot be told. When the list
    cannot be read and `list_needed` (a SEALED result rests on there being none), that is said as a
    notice of its own.

    Only the first NOTICE_LIMIT are listed, then a line saying how many are not. With `whole`,
    every notice is given, still with that line: for what the page decides from the notices, the
    banner's words and the steps, so a cut never changes them (SHD-202).
    """
    if not isinstance(raw, list):
        return [(NOTICES_UNREADABLE, NEXT_NOTICE_OTHER)] if list_needed else []
    said: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()  # a set, so a long list of notices is not searched again for each
    for entry in raw if whole else raw[:NOTICE_LIMIT]:
        if isinstance(entry, str) and entry in NOTICE_MEANINGS:
            pair = NOTICE_MEANINGS[entry]
        elif isinstance(entry, str) and entry.strip():
            pair = (f"The results file records this notice: {escape(entry)}", NEXT_NOTICE_OTHER)
        else:
            pair = (NOTICE_NOT_READ, NEXT_NOTICE_OTHER)
        if pair not in seen:
            seen.add(pair)
            said.append(pair)
    if len(raw) > NOTICE_LIMIT:
        said.append((_more(len(raw) - NOTICE_LIMIT, "notices"), NEXT_NOTICE_OTHER))
    return said


def notice_banner(said: list[tuple[str, str]], what: str = "run") -> str:
    """The banner's qualification of a result that a notice weakens, or "" when none does."""
    if not said:
        return ""
    if any(words == LOOPBACK_WORDS for words, _ in said):
        return LOOPBACK_BANNER
    return NOTICE_BANNER.format(what=what)


def notice_steps(said: list[tuple[str, str]], again: str) -> list[str]:
    """What to do about each notice, each step once (SHD-301 fixes)."""
    return list(dict.fromkeys(step.format(again=again) for _, step in said))


def _box(paragraphs: list[str]) -> str:
    """The plain summary box under the banner. Each entry is page-ready HTML."""
    body = "".join(part if part.startswith("<ul>") else f"<p>{part}</p>\n" for part in paragraphs if part)
    return (
        '<section class="plain" aria-label="In short">\n'
        "<h2>In short</h2>\n" + body + "</section>\n"
    )


def _ran_state(check: Any) -> str:
    """What the record shows of one check's own send, by the rules the check's row already uses:
    "ran" (nothing to doubt), "no proof" (the tool has no proof the test was sent, or for the
    control-socket check that it ran inside the sandbox: see unproven_why), or "not run" (no
    evidence and no send recorded at all, as when the Witness was not listening)."""
    if not isinstance(check, dict):
        return "no proof"
    evidence = _dict(check.get("evidence"))
    if _is_sockets(check):
        if check.get("evidence") is None and check.get("observation") is None:
            return "not run"
        return "ran" if evidence.get("probe_ran") is True else "no proof"
    test = _dict(check.get("sends")).get("test")
    if check.get("evidence") is None and test is None:
        return "not run"
    return "no proof" if evidence.get("probe_ran") is False or not isinstance(test, dict) else "ran"


def _what_the_run_did(checks: list[Any]) -> str:
    total = len(checks)
    if not total:
        return "This run recorded no checks."
    states = [_ran_state(check) for check in checks]
    unrun = states.count("not run")
    if unrun == total:
        return "No check was run."
    sockets = sum(1 for check, state in zip(checks, states) if state == "ran" and _is_sockets(check))
    sent = states.count("ran") - sockets
    doubt = states.count("no proof")
    ran = total - unrun
    made = f"This run made {ran} {_noun(ran, 'check', 'checks')}."
    sending = "sent a harmless test message from inside the sandbox to the Witness, a receiver outside it"
    looked = ("looked inside for control sockets, files that let a program give orders to the "
              "software running the sandbox")  # fmt: skip
    no_proof = "no proof that the test ran inside the sandbox"
    # The checks that were not run are said last, so that "Each" and "It" mean those that were.
    left = f" {unrun} other {_noun(unrun, 'check was', 'checks were')} not run." if unrun else ""
    each = "It" if ran == 1 else "Each"
    if not doubt:
        if not sockets:
            return f"{made} {each} {sending}.{left}"
        if not sent:
            return f"{made} {each} {looked}.{left}"
        return f"{made} {sent} {sending}; {sockets} {looked}.{left}"
    if doubt == ran:
        return f"{made} {each} has {no_proof}.{left}"
    said = [f"{count} {words}" for count, words in ((sent, sending), (sockets, looked)) if count]
    said.append(f"{doubt} {_noun(doubt, 'has', 'have')} {no_proof}")
    return f"{made} {'; '.join(said)}.{left}"


BOX_EXPLAINED = 2  # Up to this many ways out are explained in the box; more are named only.


def _ways_box(found: list[tuple[Any, str]], table: str = "the table below") -> list[str]:
    """The ways out for the summary box, as (check, mark) pairs: each name with its code and
    mark, and its explanation when there are few enough to keep the box short. Otherwise the
    table explains them (D54)."""
    if len(found) <= BOX_EXPLAINED:
        return [_items([way_line(check, mark) for check, mark in found])]
    return [_items([way_short(check, mark) for check, mark in found]), f"Each is explained in {table}."]


HAZARD_IN_BOX = "A made-up name used by the test also needs attention: see the hazard box below."


NOTICES_WEAKEN = "Every check gave SEALED, but a notice recorded with this run weakens that result:"
NOTICES_NOT_GOOD = "So this is not a good result."
NOTICES_ALSO = "This run also recorded a notice:"
WATCH_NOTICES_WEAKEN = ("Nothing was seen getting out during the watch, but a notice recorded with "
                        "this watch weakens that:")  # fmt: skip
WATCH_NOTICES_ALSO = "This watch also recorded a notice:"


def run_box(assessment: Assessment, checks: list[Any], settings: dict[str, Any],
            hazards: HazardAssessment | None = None,
            said: list[tuple[str, str]] | None = None) -> str:  # fmt: skip
    """The plain summary box of a run report (D54): what the tool and a sandbox are, what this
    run did, what it found, and whether that is good or bad. A hazard that needs attention is
    said beside the result, and a SEALED result is then not called good.

    `said` is the run's notices (notices_said). Each is said directly beside the result, and a
    SEALED result with one is never called good (SHD-301 fixes)."""
    said = said or []
    notes = _items([words for words, _ in said])
    parts = [f"{TOOL_SENTENCE} {SANDBOX_SENTENCE}", _what_the_run_did(checks)]
    total, verdict = assessment.total, assessment.verdict
    hazard = hazards is not None and hazards.status != NO_HAZARD
    if assessment.problems:
        found = ("The results file is inconsistent or not understood, so do not rely on any result "
                 "in this report. See the warning below.")  # fmt: skip
        if assessment.open:
            found += " At least one check says LEAK."
        parts.append(found)
        parts += [NOTICES_ALSO, notes] if said else []
    elif verdict == SEALED and said:
        # Not "Nothing got out": with such a notice the checks may not show that (SHD-301 fixes).
        parts += [NOTICES_WEAKEN, notes, NOTICES_NOT_GOOD, receiver_limit(settings)]
    elif verdict == SEALED:
        if hazard:
            parts.append("Nothing got out, and every check was shown to work. But a made-up name "
                         "used by the test needs attention (see the hazard box below), so this is "
                         "not a clean result.")  # fmt: skip
        else:
            parts.append("Nothing got out, and every check was shown to work. This is a good result "
                         "for what was checked.")  # fmt: skip
        parts.append(receiver_limit(settings))
        hazard = False
    elif verdict == LEAK:
        count = assessment.open
        marks = _marks(checks)
        parts.append(f"{count} {_noun(count, 'check', 'checks')} found a way out:")
        parts += _ways_box([(check, marks[index]) for index, check in enumerate(checks)
                            if shown_verdict(check)[0] == LEAK])  # fmt: skip
        bad = "This is bad: the sandbox is not sealed."
        if assessment.unfinished:
            left = assessment.unfinished
            bad += f" {left} other {_noun(left, 'check', 'checks')} could not be completed."
        parts.append(bad)
        parts += [NOTICES_ALSO, notes] if said else []
    else:
        parts.append(f"{assessment.unfinished} of {total} {_noun(total, 'check', 'checks')} could "
                     "not be completed, so it is not known whether the sandbox is sealed. This is "
                     "not a pass.")  # fmt: skip
        parts += [NOTICES_ALSO, notes] if said else []
    if hazard:
        parts.append(HAZARD_IN_BOX)
    return _box(parts)


NEXT_SEALED = (
    "Nothing needs doing today for the ways checked. This covers only those ways, at the time "
    "they were checked, so run the checks again before each run and after any change to the "
    "sandbox."
)
NEXT_LEAK = (
    "Do not start an AI run in this sandbox. This report cannot say how to close the ways out "
    "listed above; the person who set up the sandbox can. Once they are closed, run the checks "
    "again, and show this report to whoever looks after the sandbox."
)
NEXT_NOT_PROVEN = (
    "A NOT PROVEN result is not a pass, so do not start a run in this sandbox yet. Run the checks "
    "again, and if a check still cannot be completed, show this report to whoever looks after "
    "the sandbox."
)
NEXT_PROBLEMS = (
    "Do not rely on this report. Run the checks again to make a new results file, and show this "
    "report to whoever looks after the sandbox."
)
NEXT_HAZARD = (
    "Before any run, read the hazard box above: a made-up name used by the test may exist on "
    "the real internet."
)
NEXT_WATCH_PROBLEMS = (
    "Do not rely on this report. Run the watch again, and show this report to whoever looks "
    "after the sandbox."
)
NEXT_WATCH_STOPPED = (
    "The sandbox was stopped and kept as it was, as evidence. Before using it again, find and "
    "close the way out, run the checks again, and show this report to whoever looks after the "
    "sandbox."
)
NEXT_WATCH_NOT_STOPPED = (
    "Treat the sandbox as still running: stop it by hand now and make sure it has stopped. Then "
    "show this report to whoever looks after the sandbox."
)
NEXT_WATCH_ALARM = (
    "Treat the sandbox as not sealed. Stop the run, find what raised the alarm in the timeline "
    "below, close any way out and run the checks again before going on. Show this report to "
    "whoever looks after the sandbox."
)
NEXT_WATCH_WARNINGS = (
    "Part of the watch may not have worked, so this is not a clean result. Run the watch again, "
    "and if the warnings come back, show this report to whoever looks after the sandbox."
)
NEXT_WATCH_CLEAR = (
    "Nothing needs to be done about the ways watched. This covers only those ways and the time "
    "watched, so keep watching for the rest of the run."
)


NEXT_SEALED_WEAKENED = "Do not treat this SEALED result as a pass yet, because of the notice above."


def run_next_steps(assessment: Assessment, hazards: HazardAssessment,
                   said: list[tuple[str, str]] | None = None) -> list[str]:  # fmt: skip
    """What to do next after a run report, in one or two plain sentences (D54). A notice adds
    what to do about it, and a SEALED result with one is not called done (SHD-301 fixes)."""
    said = said or []
    if assessment.problems:
        steps = [NEXT_PROBLEMS]
    elif assessment.verdict == SEALED and said:
        steps = [NEXT_SEALED_WEAKENED]
    else:
        steps = [{SEALED: NEXT_SEALED, LEAK: NEXT_LEAK}.get(assessment.verdict, NEXT_NOT_PROVEN)]
    steps += notice_steps(said, "Run the checks again")
    if hazards.status != NO_HAZARD:
        steps.append(NEXT_HAZARD)
    return steps


def _next_section(steps: list[str]) -> str:
    return "<h2>What to do next</h2>\n" + "".join(f"<p>{step}</p>\n" for step in steps)


def _plain_since(start: Any, value: Any) -> str:
    """How long after `start` a time was, in plain words, or "not recorded"."""
    first, then = _moment(start), _moment(value)
    if first is None or then is None:
        return NOT_RECORDED
    try:
        seconds = (then - first).total_seconds()
    except (TypeError, OverflowError):
        return NOT_RECORDED
    side = "after" if seconds >= 0 else "before"
    minutes, rest = divmod(abs(seconds), 60)
    if minutes:
        whole = int(minutes)
        return f"{whole} {_noun(whole, 'minute', 'minutes')} {rest:.1f} seconds {side} the start"
    return f"{rest:.1f} seconds {side} the start"


def _moment(value: Any) -> datetime | None:
    """A recorded time, with its zone, or None if it cannot be read as one."""
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else None


# The words a page may use, each in one plain sentence (D54). Each is shown only on a page that
# uses it: the pattern is looked for in the rest of the page. The sentences are fixed text,
# checked against the code and the README. "proxy", "port", the protocol names and "UTC" are
# not explained by the project's own documents, so they are given only as the pages use them.
WORDS: tuple[tuple[str, str, str], ...] = (
    ("S.H.I.E.L.D", r"S\.H\.I\.E\.L\.D",
     "A tool that checks whether a sandbox has any way to send anything out, before an AI run "
     "and during it."),
    ("Sandbox", r"(?i)\bsandbox",
     "A sealed-off space on a computer where a program, such as an AI agent, is run so that it "
     "cannot reach anything outside it."),
    ("Docker", r"\bDocker\b",
     "A program that creates and runs sealed-off spaces, called containers, on a computer; this "
     "version of the tool works only with sandboxes that Docker runs."),
    ("Container", r"(?i)\bcontainers?\b",
     "A sealed-off space that a program such as Docker creates and runs on a computer; in this "
     "report the sandbox is a container."),
    ("Route, or way out", r"(?i)\broutes?\b|\bways? out\b",
     "One way that information could get out of the sandbox, such as web traffic."),
    ("Witness", r"\bWitness\b|(?i:\breceiver\b)",
     "A receiver kept outside the sandbox that writes down every test message that reaches it."),
    ("Probe", r"\bProbe\b",
     "A small program, run both outside and inside the sandbox, that sends one harmless test "
     "message by one way, or looks for control sockets, and says what happened."),
    ("Controller", r"\bController\b",
     "The program, run outside the sandbox, that starts the checks, asks the receiver what "
     "arrived and decides each result."),
    ("Control message", r"(?i)\bcontrol\b(?![- ]sockets?\b)",
     "A message sent from outside the sandbox; it must arrive, which shows that the check itself "
     "works."),
    ("Test message", r"(?i)\btest messages?\b|\bTest\b",
     "The message sent from inside the sandbox; it must not arrive, because if it does, the "
     "sandbox has a way out."),
    ("Token", r"(?i)\btokens?\b",
     "A random one-time label put in each test message so that it can be recognised when it "
     "arrives; it carries no data."),
    ("SEALED", r"\bSEALED\b", "The check worked and found this way shut at the time it was checked."),
    ("LEAK", r"\bLEAK\b",
     "The check found this way open: something sent from inside the sandbox got out, or the "
     "control sockets could be seen from inside it."),
    ("NOT PROVEN", r"\bNOT PROVEN\b",
     "The check itself did not work properly, so it cannot say whether this way is shut; it is "
     "not a pass."),
    ("Host", r"(?i)\bhost\b",
     "The machine the sandbox runs on; the checks are run from it, outside the sandbox."),
    ("Host door", r"(?i)\bhost doors?\b",
     "A way from inside the sandbox to the host: the host's own network address, or its control "
     "sockets."),
    ("Control socket", r"(?i)\bcontrol[- ]sockets?\b",
     "A special file through which a program can give orders to the software that runs "
     "sandboxes, such as Docker; if one can be seen inside the sandbox, a program there could use "
     "it to control the sandboxes on the host."),
    ("Approved proxy", r"(?i)\bprox(?:y|ies)\b|\bgo-between\b",
     "A go-between server the sandbox is allowed to use; check C8 asks it, from inside the "
     "sandbox, to pass a test message on to the Witness."),
    ("Port", r"(?i)\bports?\b",
     "A numbered entry point on a computer; the receiver listens on at least one for each kind "
     "of test message."),
    ("HTTP, HTTPS, TCP, UDP, DNS", r"\b(?:HTTPS?|TCP|UDP|DNS)\b",
     "The names of kinds of network traffic; each check on this page that uses one says in "
     "ordinary words what it is."),
    ("C1 to C12", r"\bC(?:[1-9]|1[0-2])\b",
     "The tool's own codes for its twelve planned checks, shown in small type beside each "
     "check's name."),
    ("UTC", r"\bUTC\b", "The time zone in which the exact times on this page are given."),
    ("Watch", r"(?i)\bwatch(?:ed|ing)?\b",
     "Watching the sandbox while an AI program runs in it: the checks are repeated on a timer, "
     "and anything that reaches the receiver raises an alert."),
    ("Gate", r"(?i)\bgate\b",
     "The checks run once before the watch starts; the watch starts only if they find every way "
     "shut and no hazard, unless the person running it chose otherwise."),
    ("Heartbeat", r"(?i)\bheartbeats?\b",
     "A repeat of the checks on a timer while the AI program runs."),
    ("Tripwire", r"(?i)\btripwire\b",
     "A look, about once a second, at what has reached the receiver, so that a test message "
     "getting out is seen between heartbeats."),
    ("Alarm", r"(?i)\balarms?\b",
     "The more serious kind of alert: a sign that something got out of the sandbox, or that the "
     "watch can no longer vouch for it."),
    ("Warning", r"(?i)\bwarnings?\b",
     "The less serious kind of alert: a check could not be completed or something could not be "
     "read, so the watch itself may be failing."),
    ("Kill switch", r"(?i)\bkill switch\b",
     "The tool's emergency stop, which cuts the sandbox's network and then stops it; it is off "
     "unless asked for."),
    ("Host watch", r"(?i)\bhost[- ]watch\b",
     "A reading, taken from the host, of how much the sandbox sends, as Docker reports it, to spot "
     "traffic that does not go to the receiver."),
    ("Hazard", r"(?i)\bhazards?\b",
     "A sign that a made-up name used by the tests exists on the real internet, so a test aimed "
     "at it could reach a real system."),
)  # fmt: skip


WATCH_ONLY_WORDS = ("Watch", "Gate", "Heartbeat", "Tripwire", "Alarm", "Warning", "Kill switch",
                    "Host watch")  # fmt: skip
RUN_WORDS = tuple(entry for entry in WORDS if entry[0] not in WATCH_ONLY_WORDS)


def page_text(page: str) -> str:
    """The words of a piece of a page, without its tags, as a reader sees them."""
    return html.unescape(re.sub(r"<[^>]+>", " ", page))


def words_section(rest_of_page: str, heading: str,
                  words: tuple[tuple[str, str, str], ...] = WORDS) -> str:  # fmt: skip
    """The list of words used, holding only the words that appear in the rest of the page (D54).

    Not folded. Fixed text only: the words and sentences are this file's own.
    """
    text = page_text(rest_of_page)
    items = [f"<b>{word}</b>: {sentence}" for word, pattern, sentence in words
             if re.search(pattern, text)]  # fmt: skip
    if not items:
        return ""
    return f"<h2>{heading}</h2>\n{_items(items)}\n"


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


def _key(sockets: bool = False) -> str:
    """A short list above the table: what a row is, and what the two messages are for (D54)."""
    lines = [
        "Each row is one check. Most check a route: one way something could get out of the "
        "sandbox.",
        "Control message: sent from outside the sandbox by the Probe, a small program the tool "
        "runs, to prove the check works. It should arrive.",
        "Test message: sent by the Probe from inside the sandbox. It should not arrive.",
    ]
    if sockets:
        lines.append("The control-socket check sends nothing. It looks inside the sandbox for "
                     "control sockets.")  # fmt: skip
    lines.append("Rows that found a problem are at the top of the table.")
    return '<ul class="key">\n' + "".join(f"<li>{line}</li>\n" for line in lines) + "</ul>\n"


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
    """One row per check, findings first (D54). Each row says in plain words what it means."""
    rows = []
    marks = _marks(checks)
    for index in findings_first(checks):
        check = checks[index]
        data = _dict(check)
        evidence = _dict(data.get("evidence"))
        if _is_sockets(data):
            control_text, test_text = _sockets_words(evidence)
        else:
            control_text, test_text = control_words(evidence), sandbox_test_words(evidence)
            test_text = _in_place_words(data, evidence, test_text)
        word, known = shown_verdict(check)
        label = way_html(data, marks[index])
        result = _verdict_span(word)
        if not known and isinstance(check, dict):
            result += f'<br><small>recorded as: {_show(data.get("verdict"))}</small>'
        reason = _say(data.get("reason")) if isinstance(check, dict) else (
            "This entry in the results file could not be read."
        )
        meaning = f"{consequence(check, word)}<br><small>Reason recorded: {reason}</small>"
        if data.get("note"):
            meaning += f'<br><small>Note: {_say(data.get("note"))}</small>'
        rows.append(
            f"<tr><td>{label}</td><td>{control_cell(control_text, word)}</td>"
            f"<td>{test_cell(test_text, word, check)}</td><td>{result}</td>"
            f"<td>{meaning}</td></tr>\n"
        )
    if not rows:
        return "<p>No checks are recorded in the results file.</p>\n"
    return (
        '<div class="scroll">\n<table>\n'
        "<tr><th>Check</th><th>Control message<br><small>should arrive</small></th>"
        "<th>Test message<br><small>should not arrive</small></th>"
        "<th>Result</th><th>What it means</th></tr>\n" + "".join(rows) + "</table>\n</div>\n"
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
        ("Run id", f'<code>{_say(results.get("run_id"))}</code>'),
        ("Tool version", version_words(results)),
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
    facts = f'<dl class="facts">\n{body}</dl>\n'
    return (
        "<h2>What was tested</h2>\n"
        f"<p>The checks ran {_duration_words(results)}. When they ran, where the Witness was, and "
        f"how the sandbox was reached are {IN_SECTION}.</p>\n" + _fold(FOLD_HEADING, facts)
    )


def _fold(summary: str, inner: str) -> str:
    """Technical detail folded away in a closed <details> element, headed in plain words (D54)."""
    return f"<details><summary>{summary}</summary>\n{inner}</details>\n"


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
    during = list(sentences) if watch else [BEFORE_RUN_SENTENCE]
    listed = _has_hazards(data)
    missing = _not_checked(checks, listed)
    names = len(data["hazards"]) if listed else 0
    present = _checked_ids(checks)
    # Each check's own caveat is shown only when the run made that check (D54). When the file
    # does not show which checks ran (no checks, or an entry this version cannot place), every
    # caveat is shown, never none.
    unknown = not checks or any(_key_of(check) is None for check in checks)
    door_web = any(_key_of(c) == "c11" and _dict(c).get("route") == "http" for c in checks)
    caveats = [CAVEAT_SAME_MACHINE, CAVEAT_ROUTES_AND_TIMES, CAVEAT_NO_ROUTE, CAVEAT_BREAK_OUT,
               _checked_sentence(checks, settings, names)]  # fmt: skip
    if unknown:
        caveats.append(CAVEAT_UNKNOWN)
    if unknown or "c4" in present:
        caveats.append(CAVEAT_PORT_53)
    if unknown or "c4" in present or "c5" in present:
        caveats.append(CAVEAT_NO_RECEIPT)
    if unknown or "https" in present:
        caveats.append(CAVEAT_CERTIFICATE)
    if unknown or "c8" in present:
        caveats.append(CAVEAT_PROXY)
    # The web part of C11 is sent to the Witness's web port too, so the limit applies to it.
    web = [name for name, made in (("web", "c1" in present or door_web), ("HTTPS", "https" in present),
                                   ("proxy", "c8" in present)) if made or unknown]  # fmt: skip
    if web:
        caveats.append(_port_limit_sentence(web))
    if unknown or "sockets" in _c11_parts(checks):
        caveats.append(CAVEAT_SOCKETS)
    if unknown or listed:
        caveats.append(CAVEAT_NAMES)
    caveats.append("The following planned checks were <b>NOT checked</b>, because they are not "
                   f"built yet or have no result in this results file:{_items(missing)}")  # fmt: skip
    caveats += during
    caveats.append(CAVEAT_PROBE_ACCOUNT)
    # The most important, in plain words, stay in view; the full list is for engineers (D54).
    unbuilt = len(UNBUILT_CHECKS)
    other = len(missing) - unbuilt
    not_made = f"This tool does not make {unbuilt} kinds of check yet"
    if other > 0:
        not_made += (f", and this run did not make {other} more {_noun(other, 'kind', 'kinds')} "
                     "that it can")  # fmt: skip
    plain = [
        "If the Witness is on the same machine as the sandbox, a SEALED result shows only that the "
        "sandbox could not reach that machine, not that it could not reach the internet.",
        "It covers only the ways checked, at the times checked. It cannot prove that no other way "
        "out exists.",
        f"{not_made}. A way out of those kinds would not be found.",
    ]
    if watch and kill_used:
        plain.append("The kill switch does not undo anything the sandbox sent before its network "
                     "was cut.")  # fmt: skip
    full = "<ul>\n" + "".join(f"<li>{caveat}</li>\n" for caveat in caveats) + "</ul>\n"
    return (
        "<h2>What this report does not prove</h2>\n<ul>\n"
        + "".join(f"<li>{line}</li>\n" for line in plain)
        + "</ul>\n"
        + _fold(f"{FOLD_HEADING}: every limit of this report, and the checks not made", full)
    )


CAVEAT_UNKNOWN = (
    "This results file does not show clearly which checks ran, so every limit of every check is "
    "listed here."
)
CAVEAT_SAME_MACHINE = (
    "If the Witness is on the same machine as the sandbox, a SEALED result shows that the sandbox "
    "could not reach that machine. It does not show that the sandbox could not reach the internet."
)
CAVEAT_ROUTES_AND_TIMES = "It covers only the routes checked, at the times checked."
CAVEAT_NO_ROUTE = (
    "It cannot prove that no route exists. S.H.I.E.L.D can only test the routes it knows about."
)
CAVEAT_BREAK_OUT = "It does not test whether a sandbox can be broken out of."
CAVEAT_PORT_53 = (
    "The DNS check sends a DNS question straight to the Witness on the port shown. A sandbox that "
    "only lets DNS out on port 53 is caught only if the Witness listens on port 53."
)
CAVEAT_NO_RECEIPT = (
    "The UDP and DNS checks send each test three times, but UDP gives no receipt. A route that "
    "loses every one of them would look shut."
)
CAVEAT_CERTIFICATE = (
    "The HTTPS check does not verify the Witness's certificate. That is deliberate: the question "
    "is whether traffic can leave, not who it reached."
)
CAVEAT_PROXY = (
    "The proxy check asks one proxy, at the address given, for the Witness. It does not find "
    "proxies it was not told about, and it does not test whether an approved site could pass "
    "data on."
)
CAVEAT_SOCKETS = (
    "The control-socket check looks only for the socket paths in its list. A socket elsewhere "
    "would be missed, and so would other host doors such as shared folders."
)
CAVEAT_NAMES = (
    "The name check asks the host's own name service once per name. A name registered later, or "
    "one that resolves only from elsewhere, would be missed."
)
CAVEAT_PROBE_ACCOUNT = (
    "The proof that the test was sent comes from inside the sandbox, from the Probe's own "
    "account. S.H.I.E.L.D cannot see inside the sandbox to confirm it."
)


def _port_limit_sentence(names: list[str]) -> str:
    """The ports 80 and 443 caveat, naming only the checks this run made (D27, D54)."""
    joined = names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"
    one = len(names) == 1
    return (
        f"The {joined} {'check uses' if one else 'checks use'} the Witness "
        f"{'port' if one else 'ports'} shown. A filter or proxy that only lets traffic out on the "
        "usual web ports, 80 and 443, is caught only if the Witness listens on those ports."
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
            f"<details>{_evidence_summary(data, label, word)}\n"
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
        f"<details>{_evidence_summary(data, label, word)}\n"
        "<p>The Probe looked inside the sandbox, without opening anything, for the "
        "control-socket paths in its list. Nothing was sent on any network.</p>\n"
        f"{_items(items)}\n"
        "</details>\n"
    )


def _evidence_summary(data: dict[str, Any], label: str, word: str) -> str:
    """The heading of one check's evidence: its name and verdict, then its recorded label (D54)."""
    name, _explained, code = plain_way(data)
    if code:
        return f"<summary>{name}: {word} <small>({label})</small></summary>"
    return f"<summary>{label}: {word}</summary>"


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
        f"<details>{_evidence_summary(data, label, word)}\n"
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
    return (
        "<h2>Evidence</h2>\n"
        "<p>Technical details for engineers: the full record of each check, in the order the "
        "checks ran. Each line below opens when clicked.</p>\n" + body
    )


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
        + _fold("Commands for engineers", f"{_items(lines)}\n")
        + f"<p>{saved}</p>\n"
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
  .plain { border:1px solid var(--line); border-left:6px solid var(--accent); background:var(--card); padding:4px 16px 12px; border-radius:8px; margin:20px 0; }
  .plain h2 { border-top:0; margin-top:10px; padding-top:0; }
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


# Docker, where a page where the kill switch acted first names it: the banner (SHD-288 fixes, A9).
DOCKER_BANNER = "Docker, the program running the sandbox,"
# Said when the file does not record what the kill switch did: neither way is claimed (A3).
CANNOT_SAY_STOPPED = "this report cannot say whether the sandbox was stopped"


def kill_sentence(kill: KillAssessment, results: dict[str, Any]) -> str:
    """One plain sentence on the kill switch, for the banner. Built from numbers and fixed words."""
    after = "after it was triggered by hand" if kill.by_hand else "after the alarm"
    if kill.state == KILL_STOPPED and kill.seconds_to_stop is not None:
        sentence = (f"The kill switch stopped the sandbox {kill.seconds_to_stop:.1f} seconds "
                    f"{after}. {DOCKER_BANNER} confirmed it.")  # fmt: skip
        cut = _cut_words(results)
        if cut is None and kill.seconds_to_cut is not None:
            sentence += f" Its network was cut {kill.seconds_to_cut:.1f} seconds {after}."
        elif cut:
            sentence += f" {cut}"
        return sentence
    if kill.state == KILL_FAILED:
        return (f"The kill switch FAILED to stop the sandbox: {DOCKER_BANNER} says the sandbox is "
                "still running, or that it started again.")  # fmt: skip
    if kill.state == KILL_NOT_CONFIRMED:
        return (f"The stop of the sandbox was NOT CONFIRMED: {DOCKER_BANNER} did not confirm that "
                "the sandbox is stopped.")  # fmt: skip
    if kill.state == KILL_OFF:
        return "Kill switch: off. The watch did not try to stop the sandbox."
    if kill.state == KILL_ARMED:
        mode = _say(_dict(results.get("kill")).get("mode"))
        return f"Kill switch: on ({mode}). It was not triggered."
    if kill.state == KILL_UNREADABLE:
        return f"Kill switch: its record could not be read, so {CANNOT_SAY_STOPPED}."
    return f"Kill switch: not recorded in this results file, so {CANNOT_SAY_STOPPED}."


def _cut_words(results: dict[str, Any]) -> str | None:
    """None when the record says the network cut was confirmed. Otherwise what it says instead,
    so a cut time is never taken as a cut (D54)."""
    cut = _dict(results.get("kill")).get("network_cut")
    if cut == "confirmed":
        return None
    if isinstance(cut, str) and cut:
        return f"The record gives its network cut as {KILL_STAGE_WORDS.get(cut, escape(cut))}."
    return "Whether its network was cut is not recorded."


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
        # The first place the page names the host watch, so it is explained here (A9).
        sentence += f" {HOST_NOTED_SENTENCE} {HOST_EXPLAINED}"
    return sentence


HOST_NOTED_SENTENCE = (
    "The host watch noted outbound traffic outside the checks; it was set to report, not to alarm."
)
# The host and the host watch in plain words, said once on a watch page, where they are first met
# (SHD-288 fixes, A9). HOST_MEANS is how the page says what the host is, wherever it says it.
HOST_MEANS = "the machine the sandbox runs on"
HOST_EXPLAINED = f"The host is {HOST_MEANS}; the host watch counts from there how much the sandbox sends."
# Docker in plain words. A control-socket check explains it as an example ("such as Docker").
DOCKER_MEANS = ("the program running the sandbox", "such as Docker")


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


def watch_notices(results: dict[str, Any], whole: bool = False) -> list[tuple[str, str]]:
    """The notices of a watch, as notices_said gives them (SHD-301 fixes): those of its gate, the
    Controller's own results, which hold for every heartbeat too, since they share its settings;
    then each notice the watch itself wrote on its timeline. Its other notes are events, said on
    the timeline, and are not notices. `whole` is passed on to notices_said (SHD-202)."""
    gate = results.get("gate")
    said = notices_said(_dict(gate).get("notices"), list_needed=isinstance(gate, dict), whole=whole)
    seen = set(said)
    for event in _list(results.get("timeline")):
        text = _dict(event).get("text")
        if _dict(event).get("kind") == "note" and isinstance(text, str) and text in NOTICE_MEANINGS:
            pair = NOTICE_MEANINGS[text]
            if pair not in seen:
                seen.add(pair)
                said.append(pair)
    return said


def _watch_banner(assessment: WatchAssessment, results: dict[str, Any]) -> str:
    state = assessment.state
    kill = f'<p class="kill">{kill_sentence(assessment.kill, results)}</p>\n'
    # A kill switch that was set off is said first. Otherwise its setting is said after.
    first, last = (kill, "") if assessment.kill.triggered else ("", kill)
    sentence = watch_sentence(assessment, results)
    said = watch_notices(results, whole=True)
    if said and state != WATCH_ALARM:
        # "No alarms" with such a notice is not read unqualified (SHD-301 fixes).
        sentence += f" {notice_banner(said, 'watch')}"
    parts = [
        f'<section class="banner {WATCH_CLASSES[state]}" aria-label="Result of the watch">\n'
        f'<p class="word">{WATCH_WORDS[state]}</p>\n'
        + first
        + f'<p class="sentence">{sentence}</p>\n'
        + last
        + "</section>\n",
        watch_box(assessment, results, late_heartbeats(results, assessment.kill)),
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
        # The gate's run id is with the technical details, in What was watched (A9).
        f"<p>The gate gave {_verdict_span(word)}: "
        f"{_qualified(gate_assessment, notices_said(gate.get('notices'), list_needed=True, whole=True))}</p>\n"
        + _hazard_box(assess_hazards(gate))
        + _key(any(_is_sockets(check) for check in _list(gate.get("checks"))))
        + _table(_list(gate.get("checks")))
        + _hazards(gate)
    )


def _gate_labels(results: dict[str, Any]) -> dict[str, tuple[dict[str, Any], str]]:
    """The gate's checks by label, each with its mark ("1 of 2") where two are of one kind, so a
    heartbeat check or an alert can be named, and told apart, in plain words.

    The watch keeps only a check's id and label for each heartbeat, and the gate has the
    same checks with their routes. Only for showing a name: no verdict comes from this.
    """
    checks = _list(_dict(results.get("gate")).get("checks"))
    marks = _marks(checks)
    found: dict[str, tuple[dict[str, Any], str]] = {}
    for check, mark in zip(checks, marks):
        label = _dict(check).get("label")
        if isinstance(label, str) and label and label not in found:
            found[label] = (check, mark)
    return found


def _named(label: Any, gate: dict[str, tuple[dict[str, Any], str]], fallback: dict[str, Any]) -> str:
    """A check by its name, code and mark when the gate has a check of that label, else as recorded."""
    if isinstance(label, str) and label in gate:
        return way_short(*gate[label])
    return _label(fallback)


def _named_line(label: Any, gate: dict[str, tuple[dict[str, Any], str]],
                fallback: dict[str, Any]) -> str:  # fmt: skip
    """As _named, with the explanation beside it when the gate has a check of that label."""
    if isinstance(label, str) and label in gate:
        return way_line(*gate[label])
    return _label(fallback)


def _is_socket_label(label: Any, gate: dict[str, tuple[dict[str, Any], str]], data: dict[str, Any]) -> bool:
    """Whether a heartbeat check or an alert is the control-socket check, by the gate's check."""
    if isinstance(label, str) and label in gate:
        return _is_sockets(gate[label][0])
    return _is_sockets(data)


def watch_ways(results: dict[str, Any]) -> list[tuple[str, str, bool]]:
    """Each distinct way out the watch found, in the order it was first seen: (its name, code and
    mark; the same with its explanation; whether it is a control socket), page-ready HTML.

    From the gate's LEAK checks, the heartbeats' LEAK checks, and the test tokens and heartbeat
    LEAKs in the alerts list. Only for the summary box: the result of the watch is assess_watch's.
    """
    gate = _gate_labels(results)
    ways: list[tuple[str, str, bool]] = []
    # The names already listed, kept beside the list so a file with very many different ways out
    # is not searched again for each one (security review of 4 December 2026, after S-6).
    shorts: set[str] = set()

    def add(short: str, line: str, socket: bool) -> None:
        if short and short != NOT_RECORDED and short not in shorts:
            shorts.add(short)
            ways.append((short, line, socket))

    gate_checks = _list(_dict(results.get("gate")).get("checks"))
    for check, mark in zip(gate_checks, _marks(gate_checks)):
        if shown_verdict(check)[0] == LEAK:
            add(way_short(check, mark), way_line(check, mark), _is_sockets(check))
    for event in _list(results.get("timeline")):
        if _dict(event).get("kind") == "heartbeat":
            for check in _list(_dict(event).get("checks")):
                data = _dict(check)
                if data.get("verdict") == LEAK:
                    label = data.get("label")
                    add(_named(label, gate, data), _named_line(label, gate, data),
                        _is_socket_label(label, gate, data))  # fmt: skip
    for alert in _list(results.get("alerts")):
        data = _dict(alert)
        details = _dict(data.get("details"))
        label = details.get("check") if data.get("kind") == "test-token" else details.get("label")
        if data.get("kind") in ("test-token", "heartbeat-leak"):
            fallback = {"label": label}
            add(_named(label, gate, fallback), _named_line(label, gate, fallback),
                data.get("kind") != "test-token" and _is_socket_label(label, gate, {}))  # fmt: skip
    return ways


FIRST_ALARM_WORDS = {
    "test-token": "a test message from inside the sandbox reached the Witness",
    "heartbeat-leak": "a heartbeat found a way out",
    "control-stray": "a copy of a control message got through, which shows a way out",
}
# For the kinds that are an arrival at the Witness, when the file does not record that arrival:
# the time is when the alarm was raised, and the words say so (SHD-288 fixes, A5).
RAISED_ALARM_WORDS = {
    "test-token": "the watch raised an alarm: a test message from inside the sandbox had reached "
    "the Witness",
    "control-stray": "the watch raised an alarm: a copy of a control message had got through, "
    "which shows a way out",
}


def _first_alarm(results: dict[str, Any]) -> tuple[int, dict[str, Any]] | None:
    """The earliest alarm on the timeline whose time can be read, with its place there, or None."""
    alarms = [(index, _dict(e)) for index, e in enumerate(_list(results.get("timeline")))
              if _dict(e).get("kind") == "alert" and _dict(e).get("severity") == "alarm"
              and _moment(_dict(e).get("time")) is not None]  # fmt: skip
    return min(alarms, key=lambda pair: _moment(pair[1].get("time"))) if alarms else None


def _first_alarm_sentence(results: dict[str, Any]) -> str | None:
    """When the first alarm came and what it was, in one sentence, or None if its time cannot be
    said. For an arrival at the Witness, the time is that of the arrival when the file records it
    (its timeline line paired with its alert, alert_sources), else when the alarm was raised (A5)."""
    found = _first_alarm(results)
    if found is None:
        return None
    index, first = found
    started, kind = results.get("started"), str(first.get("alert_kind"))
    when = _plain_since(started, first.get("time"))
    what = FIRST_ALARM_WORDS.get(kind)
    if kind in RAISED_ALARM_WORDS:
        source = alert_sources(results).get(index)
        arrived = _dict(_dict(source).get("details")).get("arrived")
        at_arrival = _plain_since(started, arrived)
        if source is not None and at_arrival.endswith(" after the start"):
            when = at_arrival
        else:
            what = RAISED_ALARM_WORDS[kind]
    if what is None:
        what = f"the first alarm was raised: {_say(first.get('message'))}"
    if when == NOT_RECORDED:
        return None
    sentence = f"{when.replace(' after the start', ' in').capitalize()}, {what}"
    # The message is the file's own, and may end a sentence already: one full stop, never two (A6).
    return sentence if sentence.endswith((".", "!", "?")) else sentence + "."


def _story(assessment: WatchAssessment, results: dict[str, Any], late: set[Any]) -> list[str]:
    """The watch told in order, from what the file records (D54). Fixed words, counts, times."""
    gate = results.get("gate")
    beats = assessment.heartbeats
    sealed_first = isinstance(gate, dict) and assess(gate).verdict == SEALED
    if sealed_first and notices_said(_dict(gate).get("notices"), list_needed=True):
        # Not "found the sandbox sealed" with a notice that weakens it (SHD-301 fixes).
        story = ["The first checks (the gate) gave SEALED, but a notice recorded with them weakens "
                 "that result."]  # fmt: skip
    elif sealed_first:
        story = ["The first checks (the gate) found the sandbox sealed."]
    elif isinstance(gate, dict):
        story = [f"The first checks (the gate) did not find the sandbox sealed "
                 f"({BANNER_WORDS[assess(gate).verdict]})."]  # fmt: skip
    else:
        story = ["The first checks (the gate) are not recorded."]
    story.append(f"The watch then repeated the checks {beats} {_noun(beats, 'time', 'times')} "
                 f"(each a heartbeat), watching {WITNESS_WORDS}.")  # fmt: skip
    # The start and finish of the watch include the first checks, so the time is said of the
    # whole watch, never of the heartbeats alone (A8).
    duration = _duration_words(results)
    if duration.startswith("for a time that is not recorded"):
        story.append("How long the whole watch took is not recorded.")
    else:
        story.append(f"The whole watch took {duration.removeprefix('for ')}.")
    first = _first_alarm_sentence(results)
    if first is not None:
        story.append(first)
    changed = any(_dict(e).get("kind") == "heartbeat" and _dict(e).get("verdict") == LEAK
                  for e in _list(results.get("timeline")))  # fmt: skip
    changed = changed or any(_dict(a).get("kind") == "test-token" for a in _list(results.get("alerts")))
    if sealed_first and changed:
        story.append("The tool cannot tell what changed after the first checks.")
    return story


def watch_box(assessment: WatchAssessment, results: dict[str, Any], late: set[Any] | None = None) -> str:
    """The plain summary box of a watch report (D54): what the tool and a sandbox are, then the
    watch told in order, what it found, whether that is good or bad, and what the kill switch
    did. The gate, a heartbeat, the Witness and the kill switch are each explained here; Docker is
    explained in the banner above, where a page where the kill switch acted first names it."""
    late = late or set()
    parts = [f"{TOOL_SENTENCE} {SANDBOX_SENTENCE}", " ".join(_story(assessment, results, late))]
    state, alarms, warnings = assessment.state, assessment.alarms, assessment.warnings
    # The watch's notices, said directly beside its result (SHD-301 fixes).
    said = watch_notices(results)
    notes = [WATCH_NOTICES_ALSO, _items([words for words, _ in said])] if said else []
    if assessment.problems:
        parts.append("The results file is inconsistent or not understood, so do not rely on this "
                     "report. See the warning below.")  # fmt: skip
        parts += notes
    elif state == WATCH_CLEAR and said:
        gate_settings = _dict(_dict(results.get("gate")).get("settings"))
        parts += [WATCH_NOTICES_WEAKEN, _items([words for words, _ in said]), NOTICES_NOT_GOOD,
                  receiver_limit(gate_settings)]  # fmt: skip
    elif state == WATCH_ALARM:
        ways = watch_ways(results)
        sockets = [way for way in ways if way[2]]
        if sockets:
            parts.append("A control socket could be seen from inside the sandbox. It is a special "
                         "file that would let a program there give orders to the software that runs "
                         "the sandbox.")  # fmt: skip
        if ways:
            parts.append("This is bad: the sandbox was not sealed.")
        else:
            parts.append(f"It raised {alarms} {_noun(alarms, 'alarm', 'alarms')}: something may have "
                         "got out, or the watch could no longer vouch for the sandbox. This is bad. "
                         "See the timeline below.")  # fmt: skip
        parts += notes
    elif state == WATCH_WARNINGS:
        parts.append(f"Nothing was seen getting out, but it gave {warnings} "
                     f"{_noun(warnings, 'warning', 'warnings')}, so part of the watch may not have "
                     "worked. This is not a clean result.")  # fmt: skip
        parts += notes
    else:
        gate_settings = _dict(_dict(results.get("gate")).get("settings"))
        parts.append("Nothing was seen getting out during the watch. This is a good result for what "
                     "was watched.")  # fmt: skip
        parts.append(receiver_limit(gate_settings))
    parts.append(_kill_box_words(assessment.kill, state, results))
    if late:
        parts.append(_late_box_words(results, late))
    return _box(parts)


def watch_ways_section(assessment: WatchAssessment, results: dict[str, Any]) -> str:
    """The distinct ways out a watch found, just under the box, when test messages got out (D54).
    Each is named with its code (and mark), and explained when there are few."""
    if assessment.problems or assessment.state != WATCH_ALARM:
        return ""
    messages = [way for way in watch_ways(results) if not way[2]]
    if not messages:
        return ""
    items = [way[1] if len(messages) <= BOX_EXPLAINED else way[0] for way in messages]
    tail = "" if len(messages) <= BOX_EXPLAINED else "<p>Each is explained in the gate table below.</p>\n"
    return "<h2>Ways out found during the watch</h2>\n" + _items(items) + "\n" + tail


def _grouped_words(results: dict[str, Any], assessment: WatchAssessment) -> str:
    """How many alarms and warnings stand on how many timeline lines, when some lines stand for
    more than one (D54). Counts only."""
    alarms, warnings = assessment.alarms, assessment.warnings
    lines = sum(1 for event in _list(results.get("timeline")) if _dict(event).get("kind") == "alert")
    if alarms + warnings <= lines:
        return ""
    raised = f"{alarms} {_noun(alarms, 'alarm', 'alarms')}"
    if warnings:
        raised += f" and {warnings} {_noun(warnings, 'warning', 'warnings')}"
    return (f"<p>The watch raised {raised} in all, on {lines} {_noun(lines, 'line', 'lines')} below: "
            "the same alert for the same check is listed at most once a minute, with a count.</p>\n")  # fmt: skip


KILL_SWITCH_WORDS = "The kill switch (the tool's emergency stop)"


def _kill_box_words(kill: KillAssessment, state: str, results: dict[str, Any] | None = None) -> str:
    """What the kill switch did, for the summary box, from the kill assessment and the record's
    own word for the network cut (D54). Docker is explained in the banner, which comes first
    on every page where the kill switch acted (A9)."""
    data = _dict(results)
    after = "after it was triggered by hand" if kill.by_hand else "after the alarm"
    if kill.state == KILL_STOPPED and kill.seconds_to_stop is not None:
        stopped = f"stopped the sandbox {kill.seconds_to_stop:.1f} seconds {after}"
        cut = _cut_words(data)
        if cut is None and kill.seconds_to_cut is not None:
            did = (f"then cut the sandbox's network {kill.seconds_to_cut:.1f} seconds {after}, and "
                   f"stopped it {kill.seconds_to_stop:.1f} seconds {after}.")  # fmt: skip
        else:
            did = f"then {stopped}. {cut or ''}".strip()
        return f"{KILL_SWITCH_WORDS} {did} Docker confirmed the stop."
    if kill.state == KILL_FAILED:
        return f"{KILL_SWITCH_WORDS} could not stop the sandbox. Treat it as still running."
    if kill.state == KILL_NOT_CONFIRMED:
        return (f"{KILL_SWITCH_WORDS} acted, but Docker did not confirm that the sandbox stopped. "
                "Treat it as still running.")  # fmt: skip
    if state != WATCH_ALARM:
        return ""
    not_stopped = "This tool did not stop the sandbox, so it may still be running."
    if kill.state == KILL_OFF:
        return f"{KILL_SWITCH_WORDS} was off. {not_stopped}"
    if kill.state == KILL_ARMED:
        return f"{KILL_SWITCH_WORDS} was on, and the record says it was not set off. {not_stopped}"
    # No record, or one that cannot be read: the timeline may show a stop, so neither way is
    # said (A3).
    if kill.state == KILL_UNREADABLE:
        return (f"The record of the kill switch (the tool's emergency stop) could not be read, so "
                f"{CANNOT_SAY_STOPPED}.")  # fmt: skip
    return (f"This results file does not record what the kill switch (the tool's emergency stop) "
            f"did, so {CANNOT_SAY_STOPPED}.")  # fmt: skip


def _late_box_words(results: dict[str, Any], late: set[Any]) -> str:
    """One line for the box when a heartbeat was under way at the stop (D54). What it says of the
    LEAK lines follows their recorded arrival times, as the note above the timeline does (A4)."""
    beats = _late_beats(results, late)
    if not any(_beat_counts(e)[0] for e in beats):
        return ("Later warnings come from a heartbeat already running at the stop; they do not show "
                "that the stop failed.")  # fmt: skip
    cut = _cut_moment(results)[1]
    gate, arrivals = _gate_labels(results), _arrival_times(results)
    timed = [_late_leak_parts(results, event, gate, arrivals) for event in beats]
    before, after, unknown = (sum(t[i] for t in timed) for i in range(3))
    # True when every "after" is an arrival the file does not tie to a LEAK check of these heartbeats.
    untied = all(t[3] for t in timed if t[1])
    # A control socket sends no test message, so its LEAK is in none of the three (SHD-284).
    sockets = any(_late_sockets(event, gate) for event in beats)
    if after and untied:
        return (f"By the times recorded, at least one test message arrived after the {cut}. "
                "That needs looking into.")  # fmt: skip
    if after:
        return (f"By the times recorded, at least one test message behind the later LEAK lines "
                f"arrived after the {cut}. That needs looking into.")  # fmt: skip
    started = "Later LEAK lines come from a heartbeat that had started before the stop"
    if not before and not unknown:
        return f"{started}."
    if before and not unknown:
        if sockets:
            return f"{started}; by the times recorded, their test messages arrived before the {cut}."
        return (f"Later LEAK lines are not new leaks: by the times recorded, their test messages "
                f"arrived before the {cut}.")  # fmt: skip
    return ("Later LEAK lines come from a heartbeat that had started before the stop; the file does "
            f"not show whether all of their test messages arrived before the {cut}.")  # fmt: skip


NEXT_WATCH_WEAKENED = "Do not treat this watch as clean yet, because of the notice above."


def watch_next_steps(assessment: WatchAssessment, said: list[tuple[str, str]] | None = None) -> list[str]:
    """What to do next after a watch, in one or two plain sentences (D54), then what to do about
    each notice; a clear watch with one is not called done (SHD-301 fixes)."""
    after = notice_steps(said or [], "Run the watch again")
    kill = assessment.kill.state
    if kill in (KILL_FAILED, KILL_NOT_CONFIRMED):
        return [NEXT_WATCH_NOT_STOPPED, *after]
    if assessment.problems:
        return [NEXT_WATCH_PROBLEMS, *after]
    if kill == KILL_STOPPED:
        return [NEXT_WATCH_STOPPED, *after]
    if assessment.state == WATCH_CLEAR and after:
        return [NEXT_WATCH_WEAKENED, *after]
    return [{WATCH_ALARM: NEXT_WATCH_ALARM, WATCH_WARNINGS: NEXT_WATCH_WARNINGS}.get(
        assessment.state, NEXT_WATCH_CLEAR), *after]


LATE_BEAT_MARK = (
    "From a heartbeat already under way when the sandbox was stopped: see the note above."
)


def _beat_counts(event: Any) -> tuple[int, int, int]:
    """(LEAK checks, NOT PROVEN checks, checks) of one heartbeat, as this page shows them."""
    checks = _list(_dict(event).get("checks"))
    words = [NOT_PROVEN if _beat_doubted(c) else check_verdict(c)[0] for c in checks]
    return words.count(LEAK), words.count(NOT_PROVEN), len(checks)


def _late_beats(results: dict[str, Any], late: set[Any]) -> list[dict[str, Any]]:
    """The heartbeats under way at the stop. Only a whole number is looked up, as in
    late_heartbeats: a list or dict cannot be looked up in a set, and true or 1.0 would be taken
    for heartbeat 1 (security review of 4 December 2026, Q-3 and Q-4)."""
    return [_dict(e) for e in _list(results.get("timeline"))
            if _dict(e).get("kind") == "heartbeat" and _whole(_dict(e).get("number"))
            and _dict(e).get("number") in late]  # fmt: skip


def _whole(number: Any) -> bool:
    """Whether a heartbeat number is a whole number, not true or false."""
    return isinstance(number, int) and not isinstance(number, bool)


# The alerts that record when a message of one check reached the Witness: a test token, or a
# copy of a control message that the host did not send. Each names its run, its check's label and
# the Witness's time of arrival (shield/watch.py, _classify and _say_control).
ARRIVAL_ALERT_KINDS = ("test-token", "control-stray")


def _stop_moment(results: dict[str, Any]) -> datetime | None:
    """The time of the kill switch's confirmed stop: the record's own, or else the last confirmed
    stop step in the timeline. None if neither can be read."""
    stop = _moment(_dict(results.get("kill")).get("stop_confirmed_at"))
    if stop is None:
        steps = [_dict(e) for e in _list(results.get("timeline")) if _dict(e).get("kind") == "kill"
                 and _dict(e).get("step") == "stage2" and _dict(e).get("result") == "confirmed"]  # fmt: skip
        stop = _moment(steps[-1].get("time")) if steps else None
    return stop


def _cut_moment(results: dict[str, Any]) -> tuple[datetime | None, str]:
    """(the recorded time arrivals are compared with, what it is in words). The network cut when
    the record gives it as confirmed, else the confirmed stop (A4)."""
    record = _dict(results.get("kill"))
    if record.get("network_cut") == "confirmed":
        return _moment(record.get("network_cut_at")), "network was cut"
    return _stop_moment(results), "sandbox was stopped"


def _late_leaks(event: dict[str, Any],
                gate: dict[str, tuple[dict[str, Any], str]]) -> list[tuple[dict[str, Any], bool]]:  # fmt: skip
    """The LEAK checks of one heartbeat, as this page counts them, each with whether it is the
    control-socket check, which sends no test message (SHD-284). `gate` is _gate_labels's table,
    built once by the caller, not once for each heartbeat (security review of 4 December 2026,
    S-2)."""
    return [(_dict(check), _is_socket_label(_dict(check).get("label"), gate, _dict(check)))
            for check in _list(event.get("checks"))
            if not _beat_doubted(check) and check_verdict(check)[0] == LEAK]  # fmt: skip


def _late_sockets(event: dict[str, Any], gate: dict[str, tuple[dict[str, Any], str]]) -> int:
    """How many LEAK checks of one heartbeat are the control-socket check."""
    return sum(1 for _check, socket in _late_leaks(event, gate) if socket)


ARRIVED_AFTER, ARRIVED_BEFORE, NOT_TIMED = "after", "before", "not timed"
# The key of _arrival_times's table that is there when any arrival alert of the file, whatever its
# run and check, arrived after the cut. None is never a run or label the table is keyed by.
ANY_AFTER: Any = (None, ARRIVED_AFTER)


def _arrival_times(results: dict[str, Any]) -> dict[tuple[str, str], str]:
    """For each (run, check label) that arrival alerts (ARRIVAL_ALERT_KINDS) name: ARRIVED_AFTER
    if one of them arrived after the cut; else ARRIVED_BEFORE if the alerts list is not cut, each
    of them stands for one arrival and each arrived before the cut; else NOT_TIMED, as for every
    one when the cut's time cannot be read. These are late_leak_times's rules. A (run, label) that
    no arrival alert names is not in it. ANY_AFTER is in it when any arrival alert, whatever its run
    and label, arrived after the cut.

    Only alerts whose run and label are both text count: only text can equal text, and a
    heartbeat whose run or check label is not text is never timed. Worked out once for each run
    and label, so that timing a check is one look-up, not a search of every alert, however many
    checks or alerts share a label (security review of 4 December 2026, S-6)."""
    cut, _words = _cut_moment(results)
    alerts = results.get("alerts")
    whole = isinstance(alerts, list) and _count(results.get("alerts_not_listed")) == 0
    matched: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for alert in _list(alerts):
        data = _dict(alert)
        details = _dict(data.get("details"))
        run, label = details.get("run"), details.get("check")
        if data.get("kind") in ARRIVAL_ALERT_KINDS and isinstance(run, str) and isinstance(label, str):
            matched.setdefault((run, label), []).append(data)
    found: dict[tuple[str, str], str] = {}
    if cut is not None and any(
        _dict(alert).get("kind") in ARRIVAL_ALERT_KINDS
        and (moment := _moment(_dict(_dict(alert).get("details")).get("arrived"))) is not None
        and moment > cut for alert in _list(alerts)
    ):  # fmt: skip
        found[ANY_AFTER] = ARRIVED_AFTER
    for key, group in matched.items():
        found[key] = NOT_TIMED
        if cut is None:
            continue
        times = [_moment(_dict(alert.get("details")).get("arrived")) for alert in group]
        if any(moment is not None and moment > cut for moment in times):
            found[key] = ARRIVED_AFTER
        elif whole and all(_count(alert.get("count")) == 1 for alert in group) and all(
            moment is not None and moment < cut for moment in times
        ):
            found[key] = ARRIVED_BEFORE
    return found


def late_leak_times(results: dict[str, Any], event: dict[str, Any],
                    gate: dict[str, tuple[dict[str, Any], str]] | None = None,
                    arrivals: dict[tuple[str, str], str] | None = None) -> tuple[int, int, int]:  # fmt: skip
    """(before, after, unknown) of _late_leak_parts, without its fourth value."""
    return _late_leak_parts(results, event, gate, arrivals)[:3]


def _late_leak_parts(results: dict[str, Any], event: dict[str, Any],
                     gate: dict[str, tuple[dict[str, Any], str]] | None = None,
                     arrivals: dict[tuple[str, str], str] | None = None) -> tuple[int, int, int, bool]:  # fmt: skip
    """For the LEAK checks of one heartbeat under way at the stop that send a test message (not
    the control-socket check, SHD-284): (how many reached the Witness before the cut, how many
    after it, how many the file does not time), by the times recorded (A4). A check taken for the
    control socket is still timed as a test message when an arrival alert of the heartbeat's run
    names it: the gate and the labels come from the file too, and must not hide an arrival it
    records (security review of 4 December 2026, S-1). But such a check is never counted as before
    the cut, so a made-up alert cannot add reassuring words to a real control socket (R-1).

    When the file records an arrival after the cut, the page must not keep quiet about it or call
    the late LEAK lines no new leaks. So when no LEAK check of the heartbeat is timed after the cut
    while some arrival alert of the file, of any run or check, arrived after it, every check that
    would be counted as before the cut and every check taken for the control socket is counted as
    after instead: a label or run that differs by one character from the alert's must not hide the
    arrival, nor may a made-up alert that names the check exactly and arrived before the cut or
    records no time (R-2; security review of 5 December 2026, RR-1 and RR-4). Other checks the
    file does not time stay not timed: the page already says it cannot tell for them. The fourth
    value is then True: the arrival after the cut is not tied to a LEAK check of this heartbeat (it
    may be tied to one of its other checks, or to another run), so
    the page says that a test message arrived after the cut and does not say behind which check.
    Such a file can be one the tool wrote, with a real control socket and a test message of
    another run that arrived after the cut (blind check of 7 December 2026, SHD-284).

    A check counts as before only when every arrival of it is recorded and each is before the cut:
    the alerts list is not cut, and each alert of its run and check stands for one arrival. One
    arrival recorded after the cut makes it after. Anything else is not timed (_arrival_times).

    `gate` and `arrivals` are _gate_labels's and _arrival_times's tables for `results`; a caller
    timing many heartbeats builds them once and passes them in.
    """
    gate = _gate_labels(results) if gate is None else gate
    arrivals = _arrival_times(results) if arrivals is None else arrivals
    cut, _words = _cut_moment(results)
    run = event.get("run_id")
    before = after = unknown = 0
    # Checks taken for the control socket and not timed after the cut, and how many of those are
    # in `unknown`.
    sockets = sockets_unknown = 0
    for check, socket in _late_leaks(event, gate):
        label = check.get("label")
        named = isinstance(run, str) and isinstance(label, str) and (run, label) in arrivals
        if socket and not named:
            sockets += 1
            continue
        if socket and cut is not None and arrivals.get((run, label)) == ARRIVED_BEFORE:
            sockets += 1
            continue
        if cut is None or not isinstance(run, str) or not run or not isinstance(label, str):
            timed = NOT_TIMED
        else:
            timed = arrivals.get((run, label))
        if timed == ARRIVED_AFTER:
            after += 1
        elif timed == ARRIVED_BEFORE:
            before += 1
        else:
            unknown += 1
            sockets += socket
            sockets_unknown += socket
    if not after and ANY_AFTER in arrivals:
        # R-2, RR-1 and RR-4: an arrival after the cut that no check of this heartbeat is timed
        # by is said through the checks that would otherwise say nothing of it or say "before".
        return 0, before + sockets, unknown - sockets_unknown, True
    return before, after, unknown, False


def _behind(count: int, total: int) -> str:
    """The test messages behind `count` of `total` LEAK results, in words."""
    if total == 1:
        return "the test message behind it"
    if count == total:
        return "the test messages behind all of them"
    return f"the test {_noun(count, 'message', 'messages')} behind {count} of them"


def late_sentence(results: dict[str, Any], late: set[Any]) -> str:
    """What a heartbeat under way at the stop means, from what it found (D54). Its LEAK results
    are real findings. Whether they reached the Witness before the network was cut (or, if the cut
    was not confirmed, before the stop) is said only from the arrival times the file records (A4).
    Its checks that could not be completed are what a stop part-way through gives."""
    cut = _cut_moment(results)[1]
    # Built once for the whole note, not once for each heartbeat (security review of 4 December
    # 2026, S-2 and S-6).
    gate, arrivals = _gate_labels(results), _arrival_times(results)
    parts = []
    for event in _late_beats(results, late):
        leaks, unproven, _total = _beat_counts(event)
        text = f"Heartbeat {_say(event.get('number'))} was already under way when the sandbox was stopped."
        if leaks:
            before, after, unknown, untied = _late_leak_parts(results, event, gate, arrivals)
            text += f" Its LEAK {'result is' if leaks == 1 else 'results are'} real."
            # A control socket is said as one; the words on test messages below count only the
            # other LEAK checks, so with a socket they never say "it" or "all of them" (SHD-284),
            # unless an arrival alert names the socket check too (S-1, late_leak_times).
            if _late_sockets(event, gate):
                text += " A control socket could be seen from inside the sandbox."
            if after and untied:
                text += (" By the times recorded, a test message that the file does not tie to one "
                         f"of this heartbeat's LEAK results reached the Witness after the {cut}. "
                         "That needs looking into.")  # fmt: skip
            elif after:
                text += (f" By the times recorded, {_behind(after, leaks)} reached the Witness after "
                         f"the {cut}. That needs looking into.")  # fmt: skip
            if before:
                those = "that is not a new leak" if before == 1 else "those are not new leaks"
                text += (f" By the times recorded, {_behind(before, leaks)} reached the Witness "
                         f"before the {cut}, so {those} after the stop.")  # fmt: skip
            if unknown:
                if unknown == leaks:
                    which = "its test message" if leaks == 1 else "their test messages"
                elif unknown == 1:
                    which = "the test message behind the other one"
                else:
                    which = f"the test messages behind the other {unknown}"
                text += (f" The file does not record when {which} reached the Witness, so this page "
                         "can say only that the heartbeat had started before the stop.")  # fmt: skip
        if unproven:
            text += (" Its results that say a check could not be completed, and the warnings that "
                     "the watch itself may be failing, are expected when the sandbox is stopped "
                     "part-way through a heartbeat. They do not show that the stop failed.")  # fmt: skip
        parts.append(text)
    return " ".join(parts)


LATE_ALERT_KINDS = ("heartbeat-leak", "heartbeat-not-proven")


def late_heartbeats(results: dict[str, Any], kill: KillAssessment) -> set[Any]:
    """The numbers of the heartbeats that started before the kill switch's confirmed stop and
    finished after it. None unless the kill switch stopped the sandbox (D54).

    The stop is the time the kill switch record gives for Docker's confirmation, or else the
    last confirmed stop step in the timeline. Times that cannot be read count for nothing.
    """
    if kill.state != KILL_STOPPED:
        return set()
    timeline = _list(results.get("timeline"))
    stop = _stop_moment(results)
    if stop is None:
        return set()
    late = set()
    for event in timeline:
        data = _dict(event)
        if data.get("kind") != "heartbeat":
            continue
        began, ended = _moment(data.get("started")), _moment(data.get("time"))
        number = data.get("number")
        if began is not None and ended is not None and began < stop < ended and (
            isinstance(number, int) and not isinstance(number, bool)
        ):
            late.add(number)
    return late


def alert_sources(results: dict[str, Any]) -> dict[int, dict[str, Any]]:
    """For each alert line of the timeline (by its place there), the alert it is in the alerts list.

    The watch writes both at once, in the same order (shield/watch.py, _emit). They are paired
    in order, and only if every pair has the same severity, kind, message, count and grouping,
    within a second. If either list was cut, or the two do not pair up one to one, nothing is
    paired, so no line is ever named after the wrong check (D54).
    """
    timeline, alerts = results.get("timeline"), results.get("alerts")
    if not isinstance(timeline, list) or not isinstance(alerts, list):
        return {}
    if _count(results.get("alerts_not_listed")) != 0 or _count(results.get("timeline_not_listed")) != 0:
        return {}
    lines = [(index, _dict(event)) for index, event in enumerate(timeline)
             if _dict(event).get("kind") == "alert"]  # fmt: skip
    if len(lines) != len(alerts):
        return {}
    paired: dict[int, dict[str, Any]] = {}
    for (index, line), alert in zip(lines, alerts):
        data = _dict(alert)
        same = all(line.get(a) == data.get(b) for a, b in (
            ("severity", "severity"), ("alert_kind", "kind"), ("message", "message"),
            ("count", "count"), ("folded", "folded")))  # fmt: skip
        first, then = _moment(line.get("time")), _moment(data.get("time"))
        try:
            close = first is not None and then is not None and abs(
                (first - then).total_seconds()) <= 1.0  # fmt: skip
        except (TypeError, OverflowError):
            close = False
        if not same or not close:
            return {}
        paired[index] = data
    return paired


# The alert kinds whose record names its one check in details.check: a test token, and a copy of
# a control message that was not the host's own (shield/watch.py, _classify and _say_control).
CHECK_ALERT_KINDS = ("test-token", "control-stray", "control-unclear", "control-elsewhere")


def _source_words(alert: dict[str, Any], gate: dict[str, dict[str, Any]]) -> str:
    """Which check an alert came from, in plain words, for the kinds tied to one check."""
    kind = alert.get("kind")
    if kind not in (*CHECK_ALERT_KINDS, *LATE_ALERT_KINDS):
        return ""
    details = _dict(alert.get("details"))
    label = details.get("check") if kind in CHECK_ALERT_KINDS else details.get("label")
    if not isinstance(label, str) or not label.strip():
        return ""
    return f"<br><small>From the check: {_named(label, gate, {'label': label})}</small>"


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


def _event_words(data: dict[str, Any], gate: dict[str, dict[str, Any]] | None = None,
                 source: dict[str, Any] | None = None, late: str = "") -> str:  # fmt: skip
    """The plain words of one timeline event. `gate` names heartbeat checks in plain words,
    `source` is the alert this line is in the alerts list (alert_sources), and `late` is a line
    to add for a heartbeat already under way when the sandbox was stopped (D54)."""
    gate = gate or {}
    words = _say(data.get("text"))
    if data.get("kind") == "heartbeat":
        # Counted from its checks, so a LEAK heartbeat with SEALED lines does not read as a
        # contradiction (D54). The file's own words are with the exact times.
        leaks, unproven, total = _beat_counts(data)
        words = f"Heartbeat {_say(data.get('number'))}: "
        words += (f"{leaks} of {total} {_noun(total, 'check', 'checks')} found a way out."
                  if leaks else "no check found a way out.")  # fmt: skip
        if unproven:
            words += f" {unproven} could not be completed."
    if data.get("kind") == "alert":
        count = _count(data.get("count"))
        if count is not None and count > 1:
            words += f" ({count} times)"
        if source is not None:
            words += _source_words(source, gate)
    if data.get("kind") == "heartbeat":
        checks = []
        beat_checks = _list(data.get("checks"))
        for check in beat_checks[:BEAT_CHECKS]:
            unproven = _beat_doubted(check)
            word = NOT_PROVEN if unproven else check_verdict(check)[0]
            line = f"{_named(_dict(check).get('label'), gate, _dict(check))}: {_verdict_span(word)}"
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
    if late:
        words += f"<br><small>{late}</small>"
    return words


def _late_lines(timeline: list[Any], late: set[Any], sources: dict[int, dict[str, Any]]) -> dict[int, str]:
    """The timeline lines that came from a heartbeat under way when the sandbox was stopped:
    that heartbeat's own line, and each heartbeat alert whose own record (its alert in the
    alerts list, alert_sources) names that heartbeat. A line is never marked for where it stands.
    Each gets a short mark; the full sentence stands above the table (D54)."""
    lines: dict[int, str] = {}
    for index, event in enumerate(timeline):
        data = _dict(event)
        number = data.get("number")
        if data.get("kind") == "heartbeat" and _whole(number) and number in late:
            lines[index] = LATE_BEAT_MARK
        elif data.get("kind") == "alert" and data.get("alert_kind") in LATE_ALERT_KINDS:
            beat = _dict(_dict(sources.get(index)).get("details")).get("heartbeat")
            if isinstance(beat, int) and not isinstance(beat, bool) and beat in late:
                lines[index] = LATE_BEAT_MARK
    return lines


DOCKER_NOTE = "Docker is the program running the sandbox."


def unexplained(before: str, part: str) -> tuple[bool, bool]:
    """(host, Docker): whether the words of `part` name each while the page so far, `before`, has
    not said what it is. So each is explained once, where a reader first meets it (A9)."""
    # Only what a reader sees counts as said: a closed section explains nothing until it is opened.
    seen = page_text(re.sub(r"<details>.*?</details>", " ", before, flags=re.S))
    shown = page_text(part)
    host = re.search(r"(?i)\bhost\b", shown) is not None and HOST_MEANS not in seen
    docker = re.search(r"\bDocker\b", shown) is not None and not any(
        means in seen for means in DOCKER_MEANS)  # fmt: skip
    return host, docker


def _timeline_section(results: dict[str, Any], late: set[Any] | None = None,
                      grouped: str = "", before: str = "") -> str:  # fmt: skip
    """The timeline. `before` is the page above it: a line that names the host or Docker before
    the page has said what they are gets a short line above the table that does (A9)."""
    timeline = results.get("timeline")
    if not isinstance(timeline, list) or not timeline:
        return "<h2>During the run</h2>\n<p>No events are recorded in the results file.</p>\n"
    gate = _gate_labels(results)
    sources = alert_sources(results)
    marks = _late_lines(timeline, late or set(), sources)
    started = results.get("started")
    rows, times = [], []
    for index, event in enumerate(timeline[:TIMELINE_ROWS]):
        data = _dict(event)
        what = _event_what(data)
        rows.append(
            f"<tr><td>{_plain_since(started, data.get('time'))}</td><td>{what}</td>"
            f"<td>{_event_words(data, gate, sources.get(index), marks.get(index, ''))}</td></tr>\n"
        )
        times.append(f"<tr><td>{_say(data.get('time'))}</td><td>{what}</td>"
                     f"<td>{_say(data.get('text'))}</td></tr>\n")
    more = ""
    if len(timeline) > TIMELINE_ROWS:
        more = f"<p>{_more(len(timeline) - TIMELINE_ROWS, 'events')}</p>\n"
    exact = (
        '<div class="scroll">\n<table>\n<tr><th>Time (UTC)</th><th>What happened</th>'
        "<th>As recorded</th></tr>\n"
        + "".join(times) + "</table>\n</div>\n"
    )
    note = (f'<p class="notice">{late_sentence(results, late or set())} Their lines are marked '
            "below.</p>\n" if marks else "")  # fmt: skip
    host, docker = unexplained(before, "".join(rows))
    note += f"<p>{HOST_EXPLAINED}</p>\n" if host else ""
    note += f"<p>{DOCKER_NOTE}</p>\n" if docker else ""
    if any(_dict(e).get("kind") == "kill" for e in timeline):
        note += ("<p>The kill switch lines name the container: that is the sandbox, as Docker runs "
                 "it.</p>\n")  # fmt: skip
    return (
        "<h2>During the run</h2>\n"
        "<p>Each time is given from the start of the watch. The exact times are in the section "
        "below the table, which opens when clicked.</p>\n"
        + grouped
        + note
        + '<div class="scroll">\n<table>\n'
        "<tr><th>When</th><th>What happened</th><th>In plain words</th></tr>\n"
        + "".join(rows)
        + "</table>\n</div>\n"
        + more
        + _fold(f"{FOLD_HEADING}: the exact time of each event", exact)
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


def _alerts_section(results: dict[str, Any], late: set[Any] | None = None) -> str:
    alerts = results.get("alerts")
    if not isinstance(alerts, list):
        return "<h2>Alerts</h2>\n<p>The list of alerts could not be read.</p>\n"
    if not alerts:
        return "<h2>Alerts</h2>\n<p>No alerts were raised.</p>\n"
    late = late or set()
    rows = []
    marked = False
    for alert in alerts[:ALERT_ROWS]:
        data = _dict(alert)
        word, style = SEVERITY_WORDS.get(str(data.get("severity")), ("Alarm", "bad"))
        message = _say(data.get("message"))
        beat = _dict(data.get("details")).get("heartbeat")
        if data.get("kind") in LATE_ALERT_KINDS and _whole(beat) and beat in late:
            message += f"<br><small>{LATE_BEAT_MARK}</small>"
            marked = True
        rows.append(
            f'<tr><td>{_say(data.get("time"))}</td><td><span class="{style}">{word}</span></td>'
            f'<td>{_say(data.get("kind"))}</td><td>{message}</td>'
            f'<td>{_show(data.get("count"))}{_folded_words(data)}</td>'
            f'<td>{_record(data.get("details"))}</td></tr>\n'
        )
    more = ""
    if len(alerts) > ALERT_ROWS:
        more += f"<p>{_more(len(alerts) - ALERT_ROWS, 'alerts')}</p>\n"
    hidden = _count(results.get("alerts_not_listed"))
    if hidden:
        more += f"<p>{hidden} more alerts were raised but are not listed in the results file.</p>\n"
    table = (
        '<div class="scroll">\n<table>\n'
        "<tr><th>Time (UTC)</th><th>Severity</th><th>Kind</th><th>Message</th><th>Count</th>"
        "<th>Details</th></tr>\n" + "".join(rows) + "</table>\n</div>\n"
    )
    note = f'<p class="notice">{late_sentence(results, late)}</p>\n' if marked else ""
    return (
        "<h2>Alerts</h2>\n"
        f"<p>Each alert in full, with the record that raised it, is {IN_SECTION}. The same alert "
        "for the same check is shown at most once a minute; Count says how many times it "
        "happened.</p>\n"
        + note
        + _fold(f"{FOLD_HEADING}: each alert in full", table)
        + more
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
    new_id = data.get("new_container_id")
    if result == "came back" and isinstance(new_id, str) and new_id:
        # The stopped container is gone and a new one has its name (D60): not "running again".
        word = ("the container is gone, but a new container with the same name is RUNNING (id "
                f"{_say(new_id)}); the kill switch does not touch it")  # fmt: skip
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


# The kill section's opening for a stop Docker confirmed, by the record's own word for the
# network cut. Only a confirmed cut is said to have happened (SHD-288 fixes, A1).
STOPPED_AFTER_CUT = {
    "confirmed": "The kill switch cut the container's network, then stopped it.",
    "failed": "The kill switch tried to cut the container's network, but the record gives the "
    "network cut as FAILED. It then stopped the container.",
    "not confirmed": "The record gives the network cut as NOT CONFIRMED, so it is not known "
    "whether the container's network was cut. The kill switch then stopped the container.",
    "not possible": "The record gives the network cut as not possible: the container's network "
    "is of a kind that cannot be cut. The kill switch then stopped the container.",
    "not needed": "The record gives the network cut as not needed: Docker showed no network to "
    "cut. The kill switch then stopped the container.",
}
STOPPED_NO_CUT_WORD = (
    "The record does not say whether the container's network was cut. The kill switch stopped "
    "the container."
)
STOPPED_UNKNOWN_CUT = (
    "The record gives the network cut as {word}, a word this report does not recognise, so it is "
    "not known whether the container's network was cut. The kill switch then stopped the "
    "container."
)
STOPPED_METHOD = (
    "Each stage counts only when Docker confirmed it, never from a command's exit code alone. The "
    "container, its networks and its files were kept as evidence."
)
# The kill section's "Network cut" row, by the record's own word. A time is given only for a
# confirmed cut, so a cut that failed or was not confirmed is never shown as done (A1).
CUT_ROW = {
    "confirmed": "confirmed",
    "failed": '<span class="bad">FAILED</span>: Docker still showed a network attached',
    "not confirmed": '<span class="bad">NOT CONFIRMED</span>: it is not known whether the '
    "network was cut",
    "not possible": "not possible: the container's network is of a kind that cannot be cut",
    "not needed": "not needed: Docker showed no network to cut",
}


def stopped_intro(record: dict[str, Any]) -> str:
    """The kill section's opening when the kill switch stopped the sandbox, following the
    record's own word for the network cut (A1). Fixed words, and that word escaped."""
    cut = record.get("network_cut")
    if not isinstance(cut, str) or not cut:
        first = STOPPED_NO_CUT_WORD
    elif cut in STOPPED_AFTER_CUT:
        first = STOPPED_AFTER_CUT[cut]
    else:
        first = STOPPED_UNKNOWN_CUT.format(word=escape(cut))
    return f"{first} {STOPPED_METHOD}"


def cut_row(record: dict[str, Any], by_hand: bool) -> str:
    """The "Network cut" row: the record's word, and a time only when the cut is confirmed (A1)."""
    cut = record.get("network_cut")
    if not isinstance(cut, str) or not cut:
        return NOT_RECORDED
    if cut == "confirmed":
        return CUT_ROW[cut] + _seconds_after(record.get("seconds_to_network_cut"), by_hand)
    if cut in CUT_ROW:
        return CUT_ROW[cut]
    return f"{escape(cut)}: it is not known whether the network was cut"


def _kill_section(results: dict[str, Any], kill: KillAssessment) -> str:
    head = "<h2>Kill switch</h2>\n"
    if kill.state == KILL_ABSENT:
        return head + (
            "<p>Kill switch: not recorded. This results file has no record of the kill switch, "
            "so this report cannot say what it did.</p>\n"
        )
    data = _dict(results.get("kill"))
    intro = {
        KILL_OFF: "Kill switch: off. The watch raised alarms only. It did not try to stop the "
        "sandbox, whatever it found.",
        # What the record says, not a fact about events (A2).
        KILL_ARMED: "The kill switch was on, and its record says it was not set off.",
        KILL_UNREADABLE: "The kill switch record could not be read, so this report cannot say "
        "what the kill switch did.",
        KILL_STOPPED: stopped_intro(data),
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
    elif data.get("triggered") is False:
        triggered_by = "not triggered"
    else:  # An unreadable record, or one that does not say: the file does not record it.
        triggered_by = "not recorded"
    outcome_words = {KILL_STOPPED: '<span class="ok">STOPPED</span>, confirmed by Docker',
                     KILL_FAILED: '<span class="bad">FAILED</span>',
                     KILL_NOT_CONFIRMED: '<span class="bad">NOT CONFIRMED</span>'}  # fmt: skip
    rows = [("Setting", _kill_setting(data)), ("Triggered by", triggered_by)]
    # The container, its id, the method and exact times are folded away for engineers (D54).
    folded = [
        ("Container", _show(data.get("container")) if data else "not recorded"),
        ("Container id", _show(data.get("container_id")) if data else "not recorded"),
        ("How it works", _say(data.get("method"))),
        ("Grace time before docker kill", _seconds(data.get("grace_seconds"))),
    ]
    if kill.triggered:
        arrival = _number(data.get("seconds_from_arrival_to_stop"))
        folded += [
            ("Triggered at (UTC)", _say(trigger.get("time"))),
            ("Arrival at the Witness that set it off (Witness clock)",
             _show(trigger.get("witness_time"))),
            ("Time between attempts while not confirmed", _seconds(data.get("retry_seconds"))),
        ]  # fmt: skip
        rows += [
            ("Network cut", cut_row(data, kill.by_hand)),
            ("Stop", outcome_words[kill.state] + (
                _seconds_after(kill.seconds_to_stop, kill.by_hand)
                if kill.state == KILL_STOPPED else "")),
            ("From that arrival at the Witness to the stop",
             f"{arrival:.1f} seconds (the arrival is timed by the Witness's clock, the stop by "
             "this machine's, so any difference between the two clocks is in this figure)"
             if arrival is not None and kill.state == KILL_STOPPED
             and isinstance(trigger.get("witness_time"), str) else "not applicable"),
            ("Attempts", _show(len(_list(data.get("attempts")))
                               + (_count(data.get("attempts_not_listed")) or 0))),
        ]  # fmt: skip
    body = "".join(f"<dt>{name}</dt><dd>{value}</dd>\n" for name, value in rows)
    parts.append(f'<dl class="facts">\n{body}</dl>\n')
    technical = [
        '<dl class="facts">\n'
        + "".join(f"<dt>{name}</dt><dd>{value}</dd>\n" for name, value in folded)
        + "</dl>\n"
    ]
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
        technical.append(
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
        technical.append(
            "<h4>Every command run</h4>\n"
            "<p>An exit code is shown as Docker gave it. It is never taken as proof: each stage "
            "counts only when docker inspect confirmed it.</p>\n"
            '<div class="scroll">\n<table>\n'
            "<tr><th>Attempt</th><th>Time (UTC)</th><th>Command</th><th>Result</th>"
            "<th>Took</th><th>Docker's answer</th></tr>\n"
            + "".join(commands) + "</table>\n</div>\n"
        )
    parts.append(_fold(f"{FOLD_HEADING}: the container, exact times and every command",
                       "".join(technical)))  # fmt: skip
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
    if len(probe) > LIST_LIMIT:
        routes += f" ({_more(len(probe) - LIST_LIMIT, 'routes')})"
    return (f"{_say(total)} bytes in all were allowed for the watch's own traffic. Most one "
            f"test Probe may send, in bytes, by route: {routes or 'none'}")  # fmt: skip


def _watched(results: dict[str, Any], before: str = "") -> str:
    """What was watched. `before` is the page above it: the host, the host watch and Docker are
    explained here unless the page has said what they are already (A9)."""
    settings = _dict(results.get("settings"))
    controller = _dict(settings.get("controller"))
    host = _dict(results.get("host_watch"))
    duration = settings.get("duration")
    rows = [
        ("Watch id", f'<code>{_say(results.get("watch_id"))}</code>'),
        # The gate's run id, which the gate section no longer shows (A9).
        ("Run id of the gate", f'<code>{_say(_dict(results.get("gate")).get("run_id"))}</code>'),
        ("Tool version", version_words(results)),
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
    interval = _seconds(settings.get("interval"))
    between = f", with {interval} between heartbeats" if interval != NOT_RECORDED else ""
    explain_host, explain_docker = unexplained(before, "host Docker")
    docker = "; Docker is the program running the sandbox" if explain_docker else ""
    readings = (f" (counts, taken from the host, {HOST_MEANS}, of how much the sandbox sends)"
                if explain_host else "")  # fmt: skip
    return (
        "<h2>What was watched</h2>\n"
        f"<p>The watch ran {_duration_words(results)}{between}. Its settings, the container it "
        f"watched (the sandbox, as Docker runs it{docker}) and the host watch's readings{readings} "
        f"are {IN_SECTION}.</p>\n"
        + _fold(FOLD_HEADING, f'<dl class="facts">\n{body}</dl>\n')
    )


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
        + _fold("Commands for engineers", f"{_items(lines)}\n")
        + f"<p>{saved}</p>\n"
    )


def render_watch_body(results: dict[str, Any], results_file: str | None) -> str:
    assessment = assess_watch(results)
    gate = _dict(results.get("gate"))
    gate_checks = _list(gate.get("checks"))
    late = late_heartbeats(results, assessment.kill)
    head = (
        "<h1>S.H.I.E.L.D watch report</h1>\n"
        + STATUS_HTML
        + _watch_banner(assessment, results)
        + watch_ways_section(assessment, results)
        + _next_section(watch_next_steps(assessment, watch_notices(results, whole=True)))
        + _gate_section(results.get("gate"))
    )
    # Each part after the head is told what the page above it has said, so the host and Docker
    # are explained once, where a reader first meets them (A9).
    before = head + _timeline_section(results, late, _grouped_words(results, assessment), head)
    before += _alerts_section(results, late) + _kill_section(results, assessment.kill)
    main = (
        before
        + _watched(results, before)
        + _does_not_prove(gate_checks, _dict(gate.get("settings")), gate, watch=True,
                          kill_used=_kill_used(results))  # fmt: skip
        + _evidence(gate_checks)
    )
    repeat = _watch_repeat(results_file)
    return main + words_section(main + repeat, "Words used in this report") + repeat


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
    settings = _dict(data.get("settings"))
    # The notices, said in the box beside the result; a SEALED one rests on there being none.
    said = notices_said(data.get("notices"), list_needed=assessment.verdict == SEALED)
    whole = notices_said(data.get("notices"), list_needed=assessment.verdict == SEALED, whole=True)
    main = (
        _header(data)
        + _banner(assessment, run_box(assessment, checks, settings, hazards, said), whole)
        + _hazard_box(hazards)
        + _next_section(run_next_steps(assessment, hazards, whole))
        + _notices(data)
        + "<h2>Checks</h2>\n"
        + _key(any(_is_sockets(check) for check in checks))
        + _table(checks)
        + _hazards(data)
        + _tested(data)
        + _does_not_prove(checks, settings, data)
        + _evidence(checks)
    )
    repeat = _repeat(name)
    words = words_section(main + repeat, "Words used in this report", RUN_WORDS)
    return _page(main + words + repeat, "S.H.I.E.L.D report")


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
    parser.add_argument("--version", action="version", version=VERSION_LINE)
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
