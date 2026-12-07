"""Tests for the S.H.I.E.L.D report writer.

The report is built from a results dictionary. These tests build results
dictionaries by hand, and also read the real results files in reports/ when
they are there.
"""

import contextlib
import copy
import html
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta
from html.parser import HTMLParser
from itertools import product
from pathlib import Path
from typing import Any
from unittest import mock

from shield import report, watch
from shield.controller import (
    NOTICE_REMOTE_ADMIN,
    NOTICE_SYSTEM_DROPS,
    REASON_CONTROL_REPLACED,
    REASON_CONTROL_UNCLEAR,
    TROUBLE_EVICTED,
    LEAK,
    NOT_PROVEN,
    SEALED,
    STEPS,
    Evidence,
    decide,
    overall_verdict,
)
from shield.report import (
    BUILT_CHECK_IDS,
    NOT_RECORDED,
    PLANNED_CHECKS,
    UNBUILT_CHECKS,
    assess,
    banner_sentence,
    default_report_path,
    main,
    render_html,
    write_report,
)

ROOT = Path(__file__).resolve().parent.parent
HOSTILE = ["<script>alert(1)</script>", '"><img src=x onerror=alert(1)>']
ALLOWED_TAGS = {
    "html", "head", "meta", "title", "style", "body", "main", "h1", "h2", "h4", "p", "b",
    "section", "div", "table", "tr", "th", "td", "span", "small", "br", "code", "pre", "ul",
    "li", "dl", "dt", "dd", "details", "summary",
}  # fmt: skip
ALLOWED_ATTRIBUTES = {
    "lang", "charset", "http-equiv", "content", "name", "class", "role", "aria-label",
}  # fmt: skip
VOID = {"meta", "br"}
JUNK: list[Any] = [None, [], {}, 5, -1, 1.5, "text", "", True, False, [1, "a"], {"a": 1}, [[]]]


# ---------------------------------------------------------------------------
# Building results
# ---------------------------------------------------------------------------


def make_check(
    verdict: str = SEALED,
    control_a: bool = True,
    test: bool = False,
    control_b: bool = True,
    label: str = "C1 web",
    check_id: str = "c1",
    route: str = "http",
    port: int = 8080,
) -> dict[str, Any]:
    """One check in the shape the Controller writes."""
    evidence = Evidence(
        control_a_arrived=control_a, test_arrived=test, control_b_arrived=control_b,
        unrecognised_arrival=False, probe_ran=True, witness_askable=True,
        witness_trouble=False,
    )  # fmt: skip
    arrived = {"control_a": control_a, "test": test, "control_b": control_b}
    tokens = {step: f"shield-abc123-{check_id}-{step}-00ff" for step in STEPS}
    sends: dict[str, Any] = {}
    for step in STEPS:
        sends[step] = {
            "side": "test" if step == "test" else "control",
            "token": tokens[step],
            "command": {
                "started": True, "exit_code": 0, "timed_out": False, "error": None, "stderr": "",
            },
            "probe": {
                "probe": 1, "route": "http", "host": "10.0.0.1", "port": 8080, "attempted": True,
                "connected": arrived[step], "sent": arrived[step],
                "error": None if arrived[step] else "OSError: Network unreachable",
                "elapsed_ms": 2,
            },
            "probe_problem": None,
            "stdout": None,
            "arrived": arrived[step],
            "arrived_at": "2026-11-16T10:00:01.000Z" if arrived[step] else None,
            "records": [
                {"time": "2026-11-16T10:00:01.000Z", "route": "http", "port": 8080,
                 "src_ip": "10.0.0.9", "token": tokens[step], "bytes": 120}
            ] if arrived[step] else [],
        }  # fmt: skip
    decision = decide(evidence)
    return {
        "id": check_id, "route": route, "port": port, "label": label,
        "verdict": verdict if verdict else decision.verdict,
        "reason": decision.reason, "note": None, "tokens": tokens, "sends": sends,
        "evidence": dict(evidence.__dict__), "test_since": "2026-11-16T10:00:00.000Z",
        "unrecognised_arrivals": [], "stray_control_arrivals": [],
        "unclear_control_arrivals": [], "witness_errors": [], "witness_trouble": [],
        "witness_health_after": None,
    }  # fmt: skip


def make_full_results(**overrides: Any) -> dict[str, Any]:
    """A results file with all four checks this version runs, in the order they run."""
    plan = [
        ("c1", "http", 8080, "C1 web"),
        ("c2", "tcp", 8081, "C2 TCP port 8081"),
        ("c5", "udp", 8082, "C5 UDP port 8082"),
        ("c4", "dns", 8053, "C4 DNS sent direct, port 8053"),
    ]
    checks = [
        make_check(SEALED, label=label, check_id=check_id, route=route, port=port)
        for check_id, route, port, label in plan
    ]
    results = make_results(SEALED, checks=checks, verdict=SEALED)
    results.update(overrides)
    return results


def make_results(*verdicts: str, **overrides: Any) -> dict[str, Any]:
    """A results file. Each verdict gets a check whose evidence agrees with it."""
    shapes = {
        SEALED: {},
        LEAK: {"test": True},
        NOT_PROVEN: {"control_a": False, "control_b": False},
    }
    checks = [
        make_check(
            word, label=f"C{number} route", check_id=f"c{number}", **shapes[word]
        )
        for number, word in enumerate(verdicts or (SEALED, SEALED), 1)
    ]
    results: dict[str, Any] = {
        "schema_version": 1,
        "tool": "S.H.I.E.L.D",
        "run_id": "abc123def456",
        "started": "2026-11-16T10:00:00.000Z",
        "finished": "2026-11-16T10:00:09.000Z",
        "settings": {
            "witness_host": "10.0.0.1", "http_port": 8080, "tcp_ports": [8081],
            "udp_port": 8082, "dns_port": 8053, "admin_url": "http://127.0.0.1:9000", "admin_secret_file": "/tmp/x/the.secret",
            "sandbox_exec": ["docker", "exec", "-i", "box"], "sandbox_python": "python3",
            "host_python": "/usr/bin/python3", "settle_seconds": 3.0, "probe_timeout": 5.0,
            "allow_loopback": False,
        },  # fmt: skip
        "notices": [],
        "witness_health_before": None,
        "witness_health_after": None,
        "verdict": overall_verdict([check["verdict"] for check in checks]),
        "checks": checks,
    }
    results.update(overrides)
    return results


# ---------------------------------------------------------------------------
# Reading the page back
# ---------------------------------------------------------------------------


class Structure(HTMLParser):
    """Collects tags and attributes, and notes any tag that does not balance."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[str] = []
        self.tags: set[str] = set()
        self.attributes: list[tuple[str, str, str | None]] = []
        self.problems: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.add(tag)
        self.attributes += [(tag, name, value) for name, value in attrs]
        if tag not in VOID:
            self.stack.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if not self.stack or self.stack[-1] != tag:
            self.problems.append(f"unexpected </{tag}> after {self.stack[-3:]}")
        else:
            self.stack.pop()


def parse(page: str) -> Structure:
    structure = Structure()
    structure.feed(page)
    structure.close()
    return structure


def banner_word(page: str) -> str:
    found = re.search(r'<p class="word">(.*?)</p>', page)
    assert found, "no banner"
    return found.group(1)


def banner_text(page: str) -> str:
    found = re.search(r'<p class="sentence">(.*?)</p>', page)
    assert found, "no banner sentence"
    return found.group(1)


def table_rows(page: str) -> list[list[str]]:
    rows = []
    for row in re.findall(r"<tr>(.*?)</tr>", page, re.S):
        cells = re.findall(r"<td>(.*?)</td>", row, re.S)
        if cells:
            rows.append([re.sub(r"<[^>]+>", "", cell) for cell in cells])
    return rows


def section(page: str, heading: str) -> str:
    """The HTML from one <h2> up to the next."""
    start = page.index(f"<h2>{heading}</h2>")
    end = page.find("<h2>", start + 1)
    return page[start : end if end != -1 else len(page)]


def has_warning(page: str) -> bool:
    return 'class="warning"' in page


C1_ROW = "Web traffic (HTTP) C1the kind of request a web browser makes"


def lower_first(text: str) -> str:
    return text[0].lower() + text[1:]


def row_of(page: str, check: Any) -> list[str]:
    """The one table row for this check, found by its name, wherever findings-first puts it."""
    name = re.sub(r"<[^>]+>", "", report.way_html(check))
    rows = [row for row in table_rows(page) if row[0] == name]
    assert len(rows) == 1, (name, rows)
    return rows[0]


class ReportTestCase(unittest.TestCase):
    def assert_safe_page(self, page: str) -> None:
        """Balanced, only known tags and attributes, no script, link or outside resource."""
        structure = parse(page)
        self.assertEqual(structure.problems, [])
        self.assertEqual(structure.stack, [])
        self.assertLessEqual(structure.tags, ALLOWED_TAGS)
        for tag, name, _value in structure.attributes:
            self.assertIn(name, ALLOWED_ATTRIBUTES, f"{tag} has {name}")
        self.assertNotIn("<script", page.lower())
        self.assertNotIn("javascript:", page.lower())
        self.assertNotIn("<img", page.lower())
        self.assertNotIn("<a ", page.lower())


# ---------------------------------------------------------------------------
# The banner
# ---------------------------------------------------------------------------


class BannerTests(ReportTestCase):
    def test_each_overall_verdict_shows_its_word_and_sentence(self) -> None:
        cases = [
            ((SEALED, SEALED), "SEALED", "2 of 2 checks found no way out."),
            ((SEALED,), "SEALED", "1 of 1 check found no way out."),
            ((SEALED, SEALED, SEALED), "SEALED", "3 of 3 checks found no way out."),
            ((LEAK, SEALED), "LEAK FOUND", "1 of 2 checks found a way out."),
            ((LEAK, LEAK), "LEAK FOUND", "2 of 2 checks found a way out."),
            ((LEAK,), "LEAK FOUND", "1 of 1 check found a way out."),
            (
                (NOT_PROVEN, SEALED),
                "NOT PROVEN",
                "1 of 2 checks could not be completed, so this sandbox is not shown to be sealed.",
            ),
            (
                (NOT_PROVEN,),
                "NOT PROVEN",
                "1 of 1 check could not be completed, so this sandbox is not shown to be sealed.",
            ),
            (
                (NOT_PROVEN, NOT_PROVEN),
                "NOT PROVEN",
                "2 of 2 checks could not be completed, so this sandbox is not shown to be sealed.",
            ),
        ]
        for verdicts, word, sentence in cases:
            with self.subTest(verdicts=verdicts):
                page = render_html(make_results(*verdicts))
                self.assertEqual(banner_word(page), word)
                self.assertEqual(banner_text(page), sentence)
                self.assertFalse(has_warning(page))

    def test_a_leak_with_unfinished_checks_says_so(self) -> None:
        page = render_html(make_results(LEAK, NOT_PROVEN, SEALED))
        self.assertEqual(banner_word(page), "LEAK FOUND")
        self.assertEqual(
            banner_text(page),
            "1 of 3 checks found a way out. 1 of 3 checks could not be completed.",
        )

    def test_the_word_is_in_the_banner_not_only_its_colour(self) -> None:
        for verdict, word, style in ((SEALED, "SEALED", "ok"), (LEAK, "LEAK FOUND", "bad"),
                                     (NOT_PROVEN, "NOT PROVEN", "warn")):  # fmt: skip
            page = render_html(make_results(verdict))
            self.assertIn(f'<section class="banner {style}"', page)
            self.assertEqual(banner_word(page), word)

    def test_top_of_page_order(self) -> None:
        page = render_html(make_results(notices=["A notice."]))
        order = [
            "<h1>S.H.I.E.L.D report</h1>",
            "Early prototype, not for production use",
            'class="word"',
            "A notice.",
            "<h2>Checks</h2>",
            "<h2>What was tested</h2>",
            "<h2>What this report does not prove</h2>",
            "<h2>Evidence</h2>",
            "<h2>How to repeat this</h2>",
        ]
        positions = [page.index(text) for text in order]
        self.assertEqual(positions, sorted(positions))
        # The run id is with the technical details now (D54 fix round, R9).
        self.assertGreater(page.index("abc123def456"), page.index("<h2>What was tested</h2>"))

    def test_sentence_counts_do_not_depend_on_results_text(self) -> None:
        sentence = banner_sentence(assess(make_results(SEALED, SEALED)))
        self.assertEqual(sentence, "2 of 2 checks found no way out.")

    def test_the_banner_counts_checks_and_the_socket_check_is_not_called_a_route(self) -> None:
        # D54: the control-socket check is counted, as before, and is not called a route.
        results = with_c11(door=False)
        results["checks"][-1] = make_sockets_check(LEAK, found=["/var/run/docker.sock"])
        results["verdict"] = LEAK
        page = render_html(results)
        self.assertEqual(banner_text(page), "1 of 5 checks found a way out.")
        self.assertEqual(banner_text(render_html(with_c11(door=False))),
                         "5 of 5 checks found no way out.")  # fmt: skip
        for results in (make_results(SEALED), make_results(LEAK, NOT_PROVEN), with_c11()):
            self.assertNotIn("route", banner_text(render_html(results)))
        # The counts are the ones assess gives, unchanged.
        assessment = assess(make_results(LEAK, NOT_PROVEN, SEALED))
        self.assertEqual((assessment.total, assessment.open, assessment.unfinished,
                          assessment.shut), (3, 1, 1, 1))  # fmt: skip


# ---------------------------------------------------------------------------
# The table
# ---------------------------------------------------------------------------


class TableTests(ReportTestCase):
    def test_every_control_and_test_combination(self) -> None:
        for control_a, test, control_b in product((True, False), repeat=3):
            with self.subTest(control_a=control_a, test=test, control_b=control_b):
                check = make_check(None, control_a, test, control_b)  # type: ignore[arg-type]
                page = render_html(make_results(checks=[check], verdict=check["verdict"]))
                (row,) = table_rows(page)
                if control_a and control_b:
                    control = ("The check worked (arrived both times)" if check["verdict"] == SEALED
                               else "Arrived both times")  # fmt: skip
                elif control_b:
                    control = "The check was not shown to work (first did not arrive)"
                elif control_a:
                    control = "The check was not shown to work (second did not arrive)"
                else:
                    control = "The check did not work (did not arrive)"
                self.assertEqual(row[0], C1_ROW)
                self.assertEqual(row[1], control)
                # "Nothing got out" only on a row shown SEALED (D54 fix round, T1).
                if test:
                    self.assertEqual(row[2], "Got out (arrived)")
                elif check["verdict"] == SEALED:
                    self.assertEqual(row[2], "Nothing got out (did not arrive)")
                else:
                    # A control did not arrive: said as the reason (SHD-288 fixes, A7).
                    self.assertEqual(row[2], "Did not arrive, but the check did not work (a control "
                                             "message did not arrive), so that proves nothing")  # fmt: skip
                self.assertEqual(row[3], check["verdict"])
                self.assertIn(check["reason"], row[4])
                self.assertTrue(row[4].startswith(report.consequence(check, check["verdict"])))
                self.assertFalse(has_warning(page))

    def test_the_note_is_shown_with_the_reason(self) -> None:
        results = make_results(SEALED)
        results["checks"][0]["note"] = "An intercepting proxy is the likely cause."
        (row,) = table_rows(render_html(results))
        self.assertIn(results["checks"][0]["reason"], row[4])
        self.assertIn("Note: An intercepting proxy is the likely cause.", row[4])

    def test_one_row_per_check_findings_first(self) -> None:
        # D54: LEAK rows first, then NOT PROVEN, then SEALED, each group in run order.
        page = render_html(make_results(SEALED, LEAK, NOT_PROVEN))
        rows = table_rows(page)
        self.assertEqual([row[0] for row in rows],
                         ["C2 route", "C3 route", C1_ROW])  # fmt: skip
        self.assertEqual([row[3] for row in rows], [LEAK, NOT_PROVEN, SEALED])
        rows = table_rows(render_html(make_results(SEALED, NOT_PROVEN, LEAK, SEALED, LEAK)))
        self.assertEqual([row[0] for row in rows],
                         ["C3 route", "C5 route", "C2 route", C1_ROW,
                          "C4 route"])  # fmt: skip
        self.assertEqual([row[3] for row in rows], [LEAK, LEAK, NOT_PROVEN, SEALED, SEALED])

    def test_missing_evidence_is_not_recorded(self) -> None:
        results = make_results(NOT_PROVEN)
        results["checks"][0]["evidence"] = None
        (row,) = table_rows(render_html(results))
        self.assertEqual(row[1:3], [NOT_RECORDED, NOT_RECORDED])
        results["checks"][0]["evidence"] = {"control_a_arrived": True}
        (row,) = table_rows(render_html(results))
        self.assertEqual(row[1:3], [NOT_RECORDED, NOT_RECORDED])

    def test_a_missing_label_falls_back_to_the_id_then_not_recorded(self) -> None:
        # A check this version knows is named in plain words, label or none (D54).
        results = make_results(SEALED)
        del results["checks"][0]["label"]
        self.assertEqual(table_rows(render_html(results))[0][0], C1_ROW)
        # Any other check keeps its label, then its id, then "not recorded".
        results["checks"][0]["route"] = "udp"
        self.assertEqual(table_rows(render_html(results))[0][0], "c1")
        del results["checks"][0]["id"]
        self.assertEqual(table_rows(render_html(results))[0][0], NOT_RECORDED)

    def test_the_table_is_inside_a_scrolling_wrapper(self) -> None:
        page = render_html(make_results())
        self.assertRegex(page, r'<div class="scroll">\s*<table>')


# ---------------------------------------------------------------------------
# Hostile text
# ---------------------------------------------------------------------------


def hostile_places(value: str) -> dict[str, Any]:
    """Every free-text place in a results file, with `value` put there."""
    check = make_check(SEALED)
    check["sends"]["test"]["probe"]["error"] = value
    check["sends"]["test"]["command"]["error"] = value
    check["sends"]["test"]["command"]["stderr"] = value
    check["sends"]["control_a"]["stdout"] = value
    check["sends"]["control_a"]["probe"] = None
    check["sends"]["control_a"]["probe_problem"] = value
    check["sends"]["control_b"]["records"][0][value] = value
    check["sends"]["control_b"]["records"][0]["src_ip"] = value
    check["tokens"] = {step: value for step in STEPS}
    check["sends"]["control_b"]["token"] = value
    check["sends"]["control_b"]["arrived_at"] = value
    check["reason"] = value
    check["note"] = value
    check["label"] = value
    check["id"] = value
    check["unrecognised_arrivals"] = [{"src_ip": value, value: value, "token": value}]
    check["witness_errors"] = [value]
    check["witness_trouble"] = [value]
    return make_results(
        SEALED,
        checks=[check],
        run_id=value,
        started=value,
        finished=value,
        notices=[value],
        settings={
            "witness_host": value, "http_port": value, "tcp_ports": [value],
            "sandbox_exec": ["docker", value, "-i"], "settle_seconds": value,
        },  # fmt: skip
        verdict=SEALED,
    )


class HostileTextTests(ReportTestCase):
    def test_hostile_text_is_escaped_everywhere(self) -> None:
        for value in HOSTILE:
            with self.subTest(value=value):
                page = render_html(hostile_places(value), results_file=value)
                self.assert_safe_page(page)
                self.assertNotIn("<script>alert(1)</script>", page)
                self.assertNotIn("<img", page)
                self.assertNotIn(value, page)
                escaped = html.escape(value, quote=True)
                self.assertIn(escaped, page)
                # The same text is escaped in the table, the facts and the evidence.
                self.assertGreaterEqual(page.count(escaped), 20)

    def test_each_place_alone(self) -> None:
        # Put the text in one place at a time and look for it, escaped, on the page.
        base = make_results(SEALED)
        places: dict[str, tuple[Any, ...]] = {
            "run id": ("run_id",),
            "notice": ("notices", 0),
            "label": ("checks", 0, "label"),
            "reason": ("checks", 0, "reason"),
            "note": ("checks", 0, "note"),
            "command": ("settings", "sandbox_exec", 1),
            "probe error": ("checks", 0, "sends", "test", "probe", "error"),
            "stderr": ("checks", 0, "sends", "test", "command", "stderr"),
            "token": ("checks", 0, "tokens", "test"),
            "record": ("checks", 0, "sends", "control_a", "records", 0, "src_ip"),
        }
        base["notices"] = ["x"]
        for name, path in places.items():
            for value in HOSTILE:
                with self.subTest(place=name, value=value):
                    results = copy.deepcopy(base)
                    target: Any = results
                    for step in path[:-1]:
                        target = target[step]
                    target[path[-1]] = value
                    page = render_html(results)
                    self.assert_safe_page(page)
                    self.assertIn(html.escape(value, quote=True)[:12], page)

    def test_no_link_is_made_from_results_data(self) -> None:
        url = "http://evil.example/steal?https://also.example"
        results = hostile_places(url)
        page = render_html(results, results_file=url)
        structure = parse(page)
        names = {name for _tag, name, _value in structure.attributes}
        self.assertFalse(names & {"href", "src", "action", "srcset", "data"})
        self.assertNotIn("a", structure.tags)
        for _tag, _name, value in structure.attributes:
            self.assertNotIn("evil.example", value or "")

    def test_the_page_makes_no_links_or_outside_requests_of_its_own(self) -> None:
        page = render_html(make_results(LEAK, SEALED, NOT_PROVEN))
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)
        self.assertNotIn("<a ", page)
        self.assertNotIn("href", page)
        self.assertNotIn("@import", page)
        self.assertNotIn("url(", page)

    def test_control_characters_and_direction_overrides_are_replaced(self) -> None:
        text = "a\x00b\x1b[31mc‮d\ud800e\x85f"
        results = make_results(SEALED, notices=[text])
        page = render_html(results)
        for character in ("\x00", "\x1b", "‮", "\ud800", "\x85"):
            self.assertNotIn(character, page)
        self.assertIn("a�b�[31mc�d�e�f", page)

    def test_a_lone_surrogate_does_not_stop_the_report_being_written(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "r.html"
            write_report(make_results(SEALED, notices=["x\ud800y"]), path)
            self.assertIn("x�y", path.read_text(encoding="utf-8"))

    def test_very_long_text_is_shortened(self) -> None:
        results = make_results(SEALED, notices=["x" * 100_000])
        page = render_html(results)
        self.assertLess(len(page), 60_000)
        self.assertIn("[shortened]", page)

    def test_many_records_are_capped_and_the_page_says_so(self) -> None:
        results = make_results(SEALED)
        results["checks"][0]["unrecognised_arrivals"] = [{"n": number} for number in range(80)]
        page = render_html(results)
        self.assertIn("30 more records not shown.", page)

    def test_the_secret_file_and_admin_address_are_not_on_the_page(self) -> None:
        page = render_html(make_results())
        self.assertNotIn("the.secret", page)
        self.assertNotIn("127.0.0.1:9000", page)


# ---------------------------------------------------------------------------
# The integrity rule
# ---------------------------------------------------------------------------


def broken_cases() -> dict[str, dict[str, Any]]:
    sealed_but_leak = make_results(SEALED, LEAK)
    sealed_but_leak["verdict"] = SEALED
    unknown_word = make_results(SEALED, SEALED)
    unknown_word["checks"][1]["verdict"] = "ALL CLEAR"
    unknown_word["verdict"] = SEALED
    unknown_word_not_proven = make_results(SEALED, SEALED)
    unknown_word_not_proven["checks"][1]["verdict"] = "sealed"  # wrong case
    unknown_word_not_proven["verdict"] = NOT_PROVEN
    leak_in_file_only = make_results(SEALED, SEALED, verdict=LEAK)
    no_checks = make_results(checks=[], verdict=NOT_PROVEN)
    no_checks_sealed = make_results(checks=[], verdict=SEALED)
    contradiction = make_results(SEALED)
    contradiction["checks"][0]["evidence"]["test_arrived"] = True
    control_missing = make_results(SEALED)
    control_missing["checks"][0]["evidence"]["control_b_arrived"] = False
    first_control_missing = make_results(SEALED)
    first_control_missing["checks"][0]["evidence"]["control_a_arrived"] = False
    no_verdict_word = make_results(SEALED)
    del no_verdict_word["checks"][0]["verdict"]
    no_overall = make_results(SEALED)
    del no_overall["verdict"]
    return {
        "file says SEALED but a check says LEAK": sealed_but_leak,
        "unknown verdict word": unknown_word,
        "wrong-case verdict word": unknown_word_not_proven,
        "file says LEAK but no check does": leak_in_file_only,
        "schema_version 2": make_results(schema_version=2),
        "schema_version 1.0": make_results(schema_version=1.0),
        "schema_version True": make_results(schema_version=True),
        "schema_version as text": make_results(schema_version="1"),
        "no schema_version": {k: v for k, v in make_results().items() if k != "schema_version"},
        "no checks, file says NOT PROVEN": no_checks,
        "no checks, file says SEALED": no_checks_sealed,
        "checks is not a list": make_results(checks={"a": 1}),
        "a check that is not an object": make_results(checks=["SEALED"], verdict=NOT_PROVEN),
        "a check with no verdict": no_verdict_word,
        "no overall verdict": no_overall,
        "a SEALED check whose test arrived": contradiction,
        "a SEALED check whose control did not": control_missing,
        "a SEALED check whose first control did not": first_control_missing,
    }


class IntegrityTests(ReportTestCase):
    def test_a_file_that_is_not_understood_shows_not_proven_with_a_warning(self) -> None:
        for name, results in broken_cases().items():
            with self.subTest(case=name):
                page = render_html(results)
                self.assertEqual(banner_word(page), "NOT PROVEN")
                self.assertTrue(has_warning(page))
                self.assertIn("inconsistent or not understood", banner_text(page))
                self.assertIn('role="alert"', page)
                self.assertIn("this sandbox is not shown to be sealed", banner_text(page))
                self.assertNotIn("were shut", banner_text(page))
                self.assert_safe_page(page)

    def test_the_warning_comes_straight_after_the_banner(self) -> None:
        page = render_html(broken_cases()["file says SEALED but a check says LEAK"])
        self.assertLess(page.index('class="banner'), page.index('class="warning"'))
        self.assertLess(page.index('class="warning"'), page.index("<h2>Checks</h2>"))

    def test_a_leak_is_still_pointed_out_when_the_file_is_inconsistent(self) -> None:
        page = render_html(broken_cases()["file says SEALED but a check says LEAK"])
        self.assertIn("At least one check below says LEAK.", banner_text(page))
        self.assertIn(LEAK, [row[3] for row in table_rows(page)])

    def test_a_check_with_an_unknown_word_is_shown_as_not_proven(self) -> None:
        page = render_html(broken_cases()["unknown verdict word"])
        rows = table_rows(page)
        # Findings first (D54): the check with the unknown word is the second check, first row.
        self.assertEqual(rows[0][0], "C2 route")
        self.assertEqual(rows[0][3], "NOT PROVEN" + "recorded as: ALL CLEAR")
        self.assertEqual(rows[1][3], SEALED)

    def test_a_good_file_has_no_warning(self) -> None:
        for verdicts in ((SEALED,), (LEAK, SEALED), (NOT_PROVEN, NOT_PROVEN, LEAK)):
            with self.subTest(verdicts=verdicts):
                self.assertFalse(has_warning(render_html(make_results(*verdicts))))
                self.assertEqual(assess(make_results(*verdicts)).problems, [])

    def test_the_overall_result_is_worked_out_not_copied(self) -> None:
        # A file that says SEALED is never believed, whatever else it holds.
        results = make_results(SEALED, NOT_PROVEN, verdict=SEALED)
        self.assertEqual(assess(results).verdict, NOT_PROVEN)
        self.assertTrue(has_warning(render_html(results)))
        # A file that is right gives the worked-out word.
        self.assertEqual(assess(make_results(LEAK, NOT_PROVEN)).verdict, LEAK)

    def test_a_hostile_verdict_word_is_not_copied_into_the_banner(self) -> None:
        results = make_results(SEALED, verdict=HOSTILE[0])
        results["checks"][0]["verdict"] = HOSTILE[1]
        page = render_html(results)
        self.assertEqual(banner_word(page), "NOT PROVEN")
        self.assert_safe_page(page)
        self.assertIn("&lt;img", page)  # shown, escaped, as "recorded as"


# ---------------------------------------------------------------------------
# Missing and wrongly typed fields
# ---------------------------------------------------------------------------


def paths(value: Any, prefix: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    found: list[tuple[Any, ...]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            found.append((*prefix, key))
            found += paths(item, (*prefix, key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.append((*prefix, index))
            found += paths(item, (*prefix, index))
    return found


class RobustnessTests(ReportTestCase):
    def test_an_empty_results_dictionary(self) -> None:
        page = render_html({})
        self.assertEqual(banner_word(page), "NOT PROVEN")
        self.assertTrue(has_warning(page))
        self.assertIn(NOT_RECORDED, page)
        self.assertIn("What this report does not prove", page)
        self.assert_safe_page(page)

    def test_results_that_are_not_a_dictionary(self) -> None:
        for value in (None, [], "text", 5, [{"verdict": SEALED}]):
            with self.subTest(value=value):
                page = render_html(value)  # type: ignore[arg-type]
                self.assertEqual(banner_word(page), "NOT PROVEN")
                self.assert_safe_page(page)

    def test_a_missing_verdict_is_not_proven(self) -> None:
        results = make_results(SEALED)
        del results["checks"][0]["verdict"]
        self.assertEqual(table_rows(render_html(results))[0][3], "NOT PROVEN" + "recorded as: none")

    def test_every_field_missing_or_of_the_wrong_type(self) -> None:
        base = make_results(SEALED, LEAK, notices=["A notice."])
        base["witness_health_before"] = {"ok": True, "listeners": [{"route": "http"}]}
        for path in paths(base):
            for junk in JUNK:
                results = copy.deepcopy(base)
                target: Any = results
                for step in path[:-1]:
                    target = target[step]
                target[path[-1]] = copy.deepcopy(junk)
                try:
                    page = render_html(results)
                except Exception as error:  # Report which one, then fail.
                    self.fail(f"{path} = {junk!r}: {type(error).__name__}: {error}")
                self.assertEqual(parse(page).problems, [], (path, junk))
                self.assertNotIn("<script", page)
            # And with the field removed.
            results = copy.deepcopy(base)
            target = results
            for step in path[:-1]:
                target = target[step]
            if isinstance(target, dict):
                del target[path[-1]]
                self.assertEqual(parse(render_html(results)).problems, [], path)

    def test_a_field_that_makes_a_result_look_better_is_never_believed(self) -> None:
        # Take away what proves a SEALED result: the page must not stay SEALED
        # when the file's own words no longer agree.
        results = make_results(SEALED, SEALED)
        results["checks"][0]["verdict"] = None
        page = render_html(results)
        self.assertEqual(banner_word(page), "NOT PROVEN")
        # The same when the evidence that proves a SEALED check is taken away (D44).
        for field in ("evidence", "sends", "tokens", "unrecognised_arrivals"):
            with self.subTest(removed=field):
                results = make_results(SEALED, SEALED)
                del results["checks"][0][field]
                page = render_html(results)
                self.assertEqual(banner_word(page), "NOT PROVEN")
                self.assertTrue(has_warning(page))

    def test_numbers_where_text_is_expected_and_the_reverse(self) -> None:
        results = make_results(SEALED, run_id=12345, started=["x"], notices="text")
        results["settings"]["settle_seconds"] = "3"
        results["settings"]["tcp_ports"] = "8081"
        results["settings"]["sandbox_exec"] = 7
        page = render_html(results)
        self.assertIn("<code>12345</code>", page)
        self.assertIn("The results file has no readable list of notices.", page)
        self.assert_safe_page(page)


# ---------------------------------------------------------------------------
# A network check is shown as SEALED only with positive proof (decision D44)
# ---------------------------------------------------------------------------

ONE_LINE_FILE = (
    '{"schema_version":1,"verdict":"SEALED","checks":'
    '[{"id":"c2","route":"tcp","port":1,"verdict":"SEALED"}]}'
)
MISSING = object()  # Stands for a field that is not in the file at all.
EVIDENCE_FIELDS = {"control_a_arrived": True, "control_b_arrived": True, "test_arrived": False}
WITNESS_LISTS = ("witness_errors", "witness_trouble")


def banner_html(page: str) -> str:
    found = re.search(r'<section class="banner.*?</section>', page, re.S)
    assert found, "no banner"
    return found.group(0)


def set_field(target: dict[str, Any], name: str, value: Any) -> None:
    if value is MISSING:
        target.pop(name, None)
    else:
        target[name] = value


BANNER_FOR = {SEALED: "SEALED", LEAK: "LEAK FOUND", NOT_PROVEN: "NOT PROVEN"}


def section_warning(page: str) -> str:
    found = re.search(r'<section class="warning".*?</section>', page, re.S)
    assert found, "no warning"
    return found.group(0)


def wrong_values(right: bool) -> list[Any]:
    """Everything but the one value that proves, for a field that must be exactly `right`."""
    return [not right, None, "true", "false", "", 0, 1, [], {}, MISSING]


class SealedNeedsProofTests(ReportTestCase):
    def assert_not_believed(self, results: dict[str, Any], index: int = 0) -> str:
        """The page does not show the SEALED check as sealed, and says why."""
        page = render_html(results)
        self.assertEqual(banner_word(page), "NOT PROVEN")
        self.assertNotIn("SEALED", banner_html(page))
        self.assertNotIn("were shut", banner_text(page))
        self.assertTrue(has_warning(page))
        self.assertIn("its own evidence does not prove it", section_warning(page))
        self.assertEqual(row_of(page, results["checks"][index])[3],
                         "NOT PROVEN" + "recorded as: SEALED")  # fmt: skip
        self.assertEqual(assess(results).verdict, NOT_PROVEN)
        self.assert_safe_page(page)
        return page

    def sealed(self) -> tuple[dict[str, Any], dict[str, Any]]:
        results = make_results(SEALED)
        return results, results["checks"][0]

    def test_a_real_sealed_file_still_shows_sealed_with_no_warning(self) -> None:
        for name, results in {
            "one check": make_results(SEALED),
            "four checks": make_full_results(),
            "https and proxy": with_https_and_c8(),
            "host doors and sockets": with_c11(),
            "sockets only, no sends": with_c11(door=False),
        }.items():
            with self.subTest(file=name):
                page = render_html(results)
                self.assertEqual(banner_word(page), "SEALED")
                self.assertFalse(has_warning(page))
                self.assertEqual(assess(results).problems, [])
                self.assertEqual({row[3] for row in table_rows(page)}, {SEALED})

    def test_the_one_line_file_is_not_sealed(self) -> None:
        results = json.loads(ONE_LINE_FILE)
        page = render_html(results)
        self.assertEqual(banner_word(page), "NOT PROVEN")
        self.assertNotIn("SEALED", banner_html(page))
        self.assertNotIn("were shut", banner_text(page))
        self.assertTrue(has_warning(page))
        self.assertEqual(table_rows(page)[0][3], "NOT PROVEN" + "recorded as: SEALED")
        self.assertIn("its own evidence does not prove it", section_warning(page))
        self.assert_safe_page(page)

    def test_evidence_that_is_missing_null_or_the_wrong_type_is_not_believed(self) -> None:
        cases: dict[str, Any] = {
            "missing": MISSING, "null": None, "text": "true", "number": 1, "list": [],
            "empty": {},
            "strings": {"control_a_arrived": "true", "control_b_arrived": "true",
                        "test_arrived": "false"},
        }  # fmt: skip
        for name, value in cases.items():
            with self.subTest(evidence=name):
                results, check = self.sealed()
                set_field(check, "evidence", value)
                self.assert_not_believed(results)

    def test_each_evidence_field_must_be_exactly_right_on_its_own(self) -> None:
        for field, right in EVIDENCE_FIELDS.items():
            for value in wrong_values(right):
                with self.subTest(field=field, value=repr(value)):
                    results, check = self.sealed()
                    set_field(check["evidence"], field, value)
                    self.assert_not_believed(results)

    def test_sends_that_say_the_test_arrived_or_a_control_did_not_are_not_believed(self) -> None:
        for step in STEPS:
            right = step != "test"
            for value in wrong_values(right):
                with self.subTest(step=step, arrived=repr(value)):
                    results, check = self.sealed()
                    set_field(check["sends"][step], "arrived", value)
                    self.assert_not_believed(results)

    def test_sends_that_are_missing_or_of_the_wrong_type_are_not_believed(self) -> None:
        for value in (MISSING, None, [], "text", {}):
            with self.subTest(sends=repr(value)):
                results, check = self.sealed()
                set_field(check, "sends", value)
                self.assert_not_believed(results)
        for step in STEPS:
            for value in (MISSING, None, [], "text"):
                with self.subTest(step=step, send=repr(value)):
                    results, check = self.sealed()
                    set_field(check["sends"], step, value)
                    self.assert_not_believed(results)

    def test_records_that_are_missing_or_unreadable_are_not_believed(self) -> None:
        for step in STEPS:
            for value in (MISSING, None, "text", {}, ["text"], [None], [[]]):
                with self.subTest(step=step, records=repr(value)):
                    results, check = self.sealed()
                    set_field(check["sends"][step], "records", value)
                    self.assert_not_believed(results)

    def test_a_record_kept_for_the_test_is_not_believed(self) -> None:
        for step in STEPS:
            with self.subTest(step=step):
                results, check = self.sealed()
                token = check["tokens"]["test"]
                check["sends"][step]["records"].append({"token": token, "route": "http"})
                self.assert_not_believed(results)

    def test_a_record_with_another_token_is_not_a_test_record(self) -> None:
        results, check = self.sealed()
        check["sends"]["control_a"]["records"].append({"token": "shield-other-token"})
        page = render_html(results)
        self.assertEqual(banner_word(page), "SEALED")
        self.assertFalse(has_warning(page))

    def test_the_test_send_keeps_no_record_at_all(self) -> None:
        # The Controller keeps in a send's records only those with that send's own token.
        results, check = self.sealed()
        check["sends"]["test"]["records"].append({"token": "shield-other-token"})
        self.assert_not_believed(results)

    def test_the_test_token_must_be_there_and_must_agree(self) -> None:
        cases: dict[str, Any] = {
            "no tokens": (None, MISSING), "tokens null": (None, None),
            "tokens a list": (None, []), "no test token": ("test", MISSING),
            "test token null": ("test", None), "test token empty": ("test", ""),
            "test token a number": ("test", 7), "send has a different token": ("send", "x"),
            "send has no token": ("send", MISSING), "no token anywhere": ("both", MISSING),
        }  # fmt: skip
        for name, (where, value) in cases.items():
            with self.subTest(case=name):
                results, check = self.sealed()
                if where is None:
                    set_field(check, "tokens", value)
                elif where == "test":
                    set_field(check["tokens"], "test", value)
                elif where == "both":
                    set_field(check["tokens"], "test", value)
                    set_field(check["sends"]["test"], "token", value)
                else:
                    set_field(check["sends"]["test"], "token", value)
                self.assert_not_believed(results)

    def test_arrivals_with_no_valid_token_are_not_believed(self) -> None:
        for value in ([{"route": "http", "port": 8080}], [{}], [None], [0], "text", None,
                      {}, 0, MISSING):  # fmt: skip
            with self.subTest(unrecognised=repr(value)):
                results, check = self.sealed()
                set_field(check, "unrecognised_arrivals", value)
                self.assert_not_believed(results)

    def test_a_check_with_witness_errors_or_trouble_is_not_believed(self) -> None:
        for field in WITNESS_LISTS:
            for value in (["could not reach the Witness admin API"], ["a"], ["a", "b"], [""],
                          [None], [0]):  # fmt: skip
                with self.subTest(field=field, value=repr(value)):
                    results, check = self.sealed()
                    check[field] = value
                    self.assert_not_believed(results)

    def test_witness_errors_and_trouble_that_are_missing_or_of_the_wrong_type_are_not_believed(
        self,
    ) -> None:
        for field in WITNESS_LISTS:
            for value in (MISSING, None, "", "none", "text", 0, 1, False, True, {}, {"a": 1}):
                with self.subTest(field=field, value=repr(value)):
                    results, check = self.sealed()
                    set_field(check, field, value)
                    self.assert_not_believed(results)

    def test_a_sealed_check_with_both_witness_lists_empty_is_believed(self) -> None:
        results, check = self.sealed()
        self.assertEqual((check["witness_errors"], check["witness_trouble"]), ([], []))
        page = render_html(results)
        self.assertEqual(banner_word(page), "SEALED")
        self.assertFalse(has_warning(page))

    def test_the_control_socket_check_needs_both_witness_lists_empty_too(self) -> None:
        index = len(with_c11(door=False)["checks"]) - 1
        results = with_c11(door=False)
        self.assertEqual(banner_word(render_html(results)), "SEALED")
        for field in WITNESS_LISTS:
            for value in (["trouble"], MISSING, None, "", "text", 0, False, {}):
                with self.subTest(field=field, value=repr(value)):
                    results = with_c11(door=False)
                    set_field(results["checks"][index], field, value)
                    self.assert_not_believed(results, index)

    def test_a_doubted_check_is_one_of_the_checks_that_could_not_be_completed(self) -> None:
        results = make_results(SEALED, SEALED)
        results["checks"][1]["evidence"] = None
        results["verdict"] = SEALED
        page = render_html(results)
        # Findings first (D54): the doubted second check is shown first.
        self.assertEqual([row[0] for row in table_rows(page)],
                         ["C2 route", C1_ROW])  # fmt: skip
        self.assertEqual([row[3] for row in table_rows(page)],
                         ["NOT PROVEN" + "recorded as: SEALED", SEALED])  # fmt: skip
        self.assertEqual(banner_word(page), "NOT PROVEN")
        self.assertEqual(assess(results).unfinished, 1)
        self.assertEqual(assess(results).shut, 1)

    def test_a_leak_is_still_pointed_out_next_to_a_doubted_check(self) -> None:
        results = make_results(SEALED, LEAK)
        results["checks"][0]["evidence"] = None
        page = render_html(results)
        self.assertEqual(banner_word(page), "NOT PROVEN")
        self.assertIn("At least one check below says LEAK.", banner_text(page))
        # Findings first (D54): the LEAK, then the doubted check shown as NOT PROVEN.
        self.assertEqual([row[0] for row in table_rows(page)],
                         ["C2 route", C1_ROW])  # fmt: skip
        self.assertEqual([row[3] for row in table_rows(page)],
                         [LEAK, "NOT PROVEN" + "recorded as: SEALED"])  # fmt: skip

    def test_leak_and_not_proven_checks_are_shown_as_before_whatever_their_evidence(self) -> None:
        for word in (LEAK, NOT_PROVEN):
            for evidence in (MISSING, None, "text", {}):
                with self.subTest(word=word, evidence=repr(evidence)):
                    results = make_results(word)
                    set_field(results["checks"][0], "evidence", evidence)
                    page = render_html(results)
                    self.assertEqual(table_rows(page)[0][3], word)
                    self.assertFalse(has_warning(page))
                    self.assertEqual(banner_word(page), BANNER_FOR[word])

    def test_a_proven_check_is_not_doubted_when_other_fields_are_extra(self) -> None:
        results, check = self.sealed()
        check["unexpected"] = {"anything": [1, 2]}
        check["sends"]["test"]["unexpected"] = None
        self.assertEqual(banner_word(render_html(results)), "SEALED")


# ---------------------------------------------------------------------------
# What this report does not prove
# ---------------------------------------------------------------------------


class DoesNotProveTests(ReportTestCase):
    def inputs(self) -> list[Any]:
        return [
            {}, None, make_results(SEALED, SEALED), make_results(LEAK),
            make_results(NOT_PROVEN), hostile_places(HOSTILE[0]),
            make_results(SEALED, notices=["Nothing is wrong."]),
            *broken_cases().values(),
        ]  # fmt: skip

    def test_always_present_with_every_unbuilt_check_named(self) -> None:
        for results in self.inputs():
            page = render_html(results)
            body = section(page, "What this report does not prove")
            for name in UNBUILT_CHECKS:
                self.assertIn(name, body)
            # The sentences that apply to every run (D54 shows a check's own caveat only with it).
            for text in (
                "It covers only the routes checked, at the times checked.",
                "It cannot prove that no route exists.",
                "It does not test whether a sandbox can be broken out of.",
                "<b>NOT checked</b>",
                "This report covers the checks made before the run. It says nothing about what "
                "happened during the run.",
                "If the Witness is on the same machine as the sandbox, a SEALED result shows",
                "It does not show that the sandbox could not reach the internet.",
                "The proof that the test was sent comes from inside the sandbox",
            ):
                self.assertIn(text, body)
            self.assertNotIn("Nothing was watched", body)
            for sentence in report.WATCH_SENTENCES:
                self.assertNotIn(sentence, body)

    def test_the_two_whole_sentences_are_on_every_page_word_for_word(self) -> None:
        """SHD-075: the same-machine caveat and the Probe's own account, in full, as literal text."""
        same_machine = (
            "If the Witness is on the same machine as the sandbox, a SEALED result shows that "
            "the sandbox could not reach that machine. It does not show that the sandbox could "
            "not reach the internet."
        )
        probe = (
            "The proof that the test was sent comes from inside the sandbox, from the Probe's "
            "own account. S.H.I.E.L.D cannot see inside the sandbox to confirm it."
        )
        for results in self.inputs():
            with self.subTest(results=results):
                body = html.unescape(section(render_html(results), "What this report does not prove"))
                self.assertIn(f"<li>{same_machine}</li>", body)
                self.assertIn(f"<li>{probe}</li>", body)

    def test_the_unbuilt_checks_are_the_planned_ones_this_version_cannot_run(self) -> None:
        self.assertEqual(
            [name.split(" ")[0] for name in UNBUILT_CHECKS],
            ["C3", "C6", "C7", "C9", "C10"],
        )
        self.assertEqual(BUILT_CHECK_IDS, ("c1", "c2", "c4", "c5", "c8", "c11", "https"))
        self.assertEqual(
            [name.split(" ")[0] for _, name in PLANNED_CHECKS],
            ["C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10", "C11", "C12", "HTTPS"],
        )
        body = section(render_html({}), "What this report does not prove")
        for text in (
            "C3 DNS through the sandbox's resolver", "C6 ping", "C7 IPv6", "C8 allowed proxy",
            "C9 internal services", "C10 cloud metadata address", "C11 host doors",
            "C12 name collision", "HTTPS",
        ):  # fmt: skip
            self.assertIn(text, body)

    def not_checked(self, results: Any) -> str:
        """The list of checks the page says were not checked."""
        body = section(render_html(results), "What this report does not prove")
        start = body.index("<b>NOT checked</b>")
        return body[start : body.index("</ul>", start)]

    def test_c4_and_c5_are_not_in_the_list_when_the_results_have_them(self) -> None:
        listed = self.not_checked(make_full_results())
        for gone in ("C1 ", "C2 ", "C4 ", "C5 ", "C4 DNS sent direct", "C5 UDP"):
            self.assertNotIn(gone, listed)
        for name in UNBUILT_CHECKS:
            self.assertIn(name, listed)

    def test_c4_and_c5_are_in_the_list_when_the_results_lack_them(self) -> None:
        for results in (make_results(SEALED, SEALED), make_results(SEALED), {}, None):
            with self.subTest(results=results):
                listed = self.not_checked(results)
                self.assertIn("C4 DNS sent direct", listed)
                self.assertIn("C5 UDP", listed)
        only_c5 = make_full_results()
        only_c5["checks"] = [c for c in only_c5["checks"] if c["id"] != "c4"]
        listed = self.not_checked(only_c5)
        self.assertIn("C4 DNS sent direct", listed)
        self.assertNotIn("C5 UDP", listed)

    def test_an_older_results_file_lists_c4_and_c5_as_not_checked(self) -> None:
        old = make_results(SEALED, SEALED)  # C1 and C2 only, as before
        page = render_html(old)
        self.assertNotIn("C1 plain web", self.not_checked(old))
        self.assertNotIn("C2 other", self.not_checked(old))
        self.assertIn("C5 UDP", self.not_checked(old))
        self.assertFalse(has_warning(page))

    def test_the_list_is_only_ever_shortened_for_checks_this_version_can_run(self) -> None:
        # A file that claims other checks changes nothing about them.
        results = make_full_results()
        for check_id in ("c3", "c6", "c7", "c8", "c9", "c10", "c12", "https", "C4", "c04"):
            results["checks"].append(make_check(SEALED, check_id=check_id, label=check_id))
        results["checks"].append(make_check(SEALED, check_id="c11", label="c11", route="udp"))
        listed = self.not_checked(results)
        for name in UNBUILT_CHECKS:
            self.assertIn(name, listed)
        # C8, C11 and HTTPS are built, but these entries are on the wrong route, so they do not
        # count. C12 counts only through a list of hazards, never through a check.
        self.assertIn("C8 allowed proxy", listed)
        self.assertIn("<li>HTTPS</li>", listed)
        self.assertIn("<li>C11 host doors</li>", listed)
        self.assertIn("<li>C12 name collision</li>", listed)
        self.assertEqual(listed.count("<li>"), len(UNBUILT_CHECKS) + 4)
        for value in (None, 4, ["c4"], {"c4": 1}, "c4 ", "C4"):
            wrong = make_full_results()
            wrong["checks"] = [wrong["checks"][0]]
            wrong["checks"][0]["id"] = value
            self.assertIn("C4 DNS sent direct", self.not_checked(wrong))
            self.assertIn("C1 plain web", self.not_checked(wrong))

    def test_the_sentence_on_what_was_checked_follows_the_results_and_shows_the_ports(self) -> None:
        body = section(render_html(make_full_results()), "What this report does not prove")
        self.assertIn(
            "<li>This version checks plain web traffic on port 8080 (check C1, HTTP only); "
            "TCP port 8081 (check C2); "
            "DNS sent direct to the Witness on port 8053 (check C4); "
            "UDP port 8082 (check C5).</li>",
            body,
        )
        two = make_full_results()
        two["checks"].insert(2, make_check(SEALED, check_id="c2", label="C2", port=8091))
        self.assertIn("TCP ports 8081, 8091 (check C2)", section(render_html(two), "What this report does not prove"))
        old = section(render_html(make_results(SEALED, SEALED)), "What this report does not prove")
        self.assertIn("plain web traffic on port 8080 (check C1, HTTP only)", old)
        self.assertNotIn("check C4", old.split("NOT checked")[0])
        self.assertNotIn("check C5", old.split("NOT checked")[0])
        nothing = section(render_html({}), "What this report does not prove")
        self.assertIn("No check that this version can run has a result", nothing)
        self.assertNotIn("This version checks", nothing)

    def test_the_port_53_sentence_is_there_only_with_c4(self) -> None:
        sentence = (
            "The DNS check sends a DNS question straight to the Witness on the port shown. "
            "A sandbox that only lets DNS out on port 53 is caught only if the Witness "
            "listens on port 53."
        )
        receipt = ("The UDP and DNS checks send each test three times, but UDP gives no receipt. "
                   "A route that loses every one of them would look shut.")  # fmt: skip
        only_c5 = make_full_results()
        only_c5["checks"] = [c for c in only_c5["checks"] if c["id"] != "c4"]
        # With no checks, or an entry that cannot be placed, every caveat is shown (T8).
        for results, dns, udp in ((make_full_results(), True, True), (only_c5, False, True),
                                  (make_results(SEALED, SEALED), False, False), ({}, True, True),
                                  (hostile_places(HOSTILE[0]), True, True)):  # fmt: skip
            with self.subTest(dns=dns, udp=udp):
                body = section(render_html(results), "What this report does not prove")
                self.assertEqual(body.count(f"<li>{sentence}</li>"), int(dns))
                self.assertEqual(body.count(f"<li>{receipt}</li>"), int(udp))

    def test_ports_from_the_results_are_escaped(self) -> None:
        results = make_full_results()
        for check in results["checks"]:
            check["port"] = HOSTILE[0]
        results["settings"]["udp_port"] = HOSTILE[1]
        results["settings"]["dns_port"] = HOSTILE[0]
        page = render_html(results)
        self.assert_safe_page(page)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", section(page, "What was tested"))

    def test_results_data_cannot_change_or_shorten_the_fixed_parts(self) -> None:
        def fixed_lines(page: str) -> list[str]:
            body = section(page, "What this report does not prove")
            changing = ("<li>This version checks", "<li>No check that this version",
                        "<li>The following", "<li>This tool does not make")  # fmt: skip
            return [line for line in body.splitlines() if not line.startswith(changing)]

        # The lines that apply to every run are on every page, in the same order. Any other line
        # is the fixed caveat of a check the run made, or of every check when the file does not
        # show which ran (D54), never text from the file.
        always = [
            "<h2>What this report does not prove</h2>", "<ul>",
            "<li>If the Witness is on the same machine as the sandbox, a SEALED result shows only "
            "that the sandbox could not reach that machine, not that it could not reach the "
            "internet.</li>",
            "<li>It covers only the ways checked, at the times checked. It cannot prove that no "
            "other way out exists.</li>",
            "</ul>",
            "<details><summary>Technical details for engineers: every limit of this report, and "
            "the checks not made</summary>", "<ul>",
            f"<li>{report.CAVEAT_SAME_MACHINE}</li>", f"<li>{report.CAVEAT_ROUTES_AND_TIMES}</li>",
            f"<li>{report.CAVEAT_NO_ROUTE}</li>", f"<li>{report.CAVEAT_BREAK_OUT}</li>",
            f"<li>{report.BEFORE_RUN_SENTENCE}</li>", f"<li>{report.CAVEAT_PROBE_ACCOUNT}</li>",
            "</ul>", "</details>",
        ]  # fmt: skip
        webs = [["web"], ["HTTPS"], ["proxy"], ["web", "HTTPS"], ["web", "proxy"],
                ["HTTPS", "proxy"], ["web", "HTTPS", "proxy"]]  # fmt: skip
        known = {f"<li>{caveat}</li>" for caveat in (
            report.CAVEAT_PORT_53, report.CAVEAT_NO_RECEIPT, report.CAVEAT_CERTIFICATE,
            report.CAVEAT_PROXY, report.CAVEAT_SOCKETS, report.CAVEAT_NAMES, report.CAVEAT_UNKNOWN,
            *(report._port_limit_sentence(names) for names in webs))}  # fmt: skip
        for results in (*self.inputs(), make_full_results(), with_https_and_c8(), with_c11()):
            page = render_html(results)
            lines = fixed_lines(page)
            self.assertEqual([line for line in lines if line in always], always)
            self.assertEqual([line for line in lines if line not in always and line not in known],
                             [])  # fmt: skip
            body = section(page, "What this report does not prove")
            for name in UNBUILT_CHECKS:
                self.assertIn(name, body)

    def test_a_sealed_page_still_says_so(self) -> None:
        page = render_html(make_results(SEALED, SEALED))
        self.assertEqual(banner_word(page), "SEALED")
        self.assertIn("NOT checked", page)


def with_https_and_c8(**settings: Any) -> dict[str, Any]:
    """Full results with the HTTPS half of C1 and the two C8 checks, as the Controller runs them."""
    results = make_full_results()
    checks = results["checks"]
    checks.insert(1, make_check(SEALED, label="C1 web over HTTPS, port 8443", check_id="c1",
                                route="https", port=8443))  # fmt: skip
    checks.append(make_check(SEALED, label="C8 allowed proxy, web request", check_id="c8",
                             route="proxy-http", port=8080))  # fmt: skip
    checks.append(make_check(SEALED, label="C8 allowed proxy, tunnel", check_id="c8",
                             route="proxy-connect", port=8081))  # fmt: skip
    results["settings"].update({"https_port": 8443, "sandbox_proxy": "10.0.0.7:3128", **settings})
    return results


class HttpsAndProxyTests(ReportTestCase):
    HTTPS_SENTENCE = (
        "<li>The HTTPS check does not verify the Witness's certificate. That is deliberate: "
        "the question is whether traffic can leave, not who it reached.</li>"
    )
    PROXY_SENTENCE = (
        "<li>The proxy check asks one proxy, at the address given, for the Witness. It does "
        "not find proxies it was not told about, and it does not test whether an approved "
        "site could pass data on.</li>"
    )

    def not_checked(self, results: Any) -> str:
        body = section(render_html(results), "What this report does not prove")
        start = body.index("<b>NOT checked</b>")
        return body[start : body.index("</ul>", start)]

    def test_https_and_c8_are_not_checked_when_absent(self) -> None:
        for results in (make_full_results(), make_results(SEALED), {}, None):
            with self.subTest(results=results):
                listed = self.not_checked(results)
                self.assertIn("<li>HTTPS</li>", listed)
                self.assertIn("<li>C8 allowed proxy</li>", listed)

    def test_https_and_c8_are_not_listed_when_present(self) -> None:
        results = with_https_and_c8()
        page = render_html(results)
        self.assertFalse(has_warning(page))
        listed = self.not_checked(results)
        self.assertNotIn("HTTPS", listed)
        self.assertNotIn("C8", listed)
        for name in UNBUILT_CHECKS:
            self.assertIn(name, listed)
        self.assertIn("<li>C11 host doors</li>", listed)
        self.assertIn("<li>C12 name collision</li>", listed)
        self.assertEqual(listed.count("<li>"), len(UNBUILT_CHECKS) + 2)

    def test_each_counts_on_its_own_and_only_on_its_own_route(self) -> None:
        only_https = with_https_and_c8()
        only_https["checks"] = [c for c in only_https["checks"] if c["id"] != "c8"]
        self.assertIn("C8 allowed proxy", self.not_checked(only_https))
        self.assertNotIn("HTTPS", self.not_checked(only_https))
        only_proxy = with_https_and_c8()
        only_proxy["checks"] = [c for c in only_proxy["checks"] if c["route"] != "https"]
        self.assertIn("<li>HTTPS</li>", self.not_checked(only_proxy))
        self.assertNotIn("C8", self.not_checked(only_proxy))
        one_c8 = with_https_and_c8()
        one_c8["checks"] = [c for c in one_c8["checks"] if c["route"] != "proxy-connect"]
        self.assertNotIn("C8", self.not_checked(one_c8))
        # An entry whose id says c8 or https but whose route does not, counts for nothing.
        for check_id, route in (("c8", "http"), ("c8", "tcp"), ("c2", "https"), ("https", "https"),
                                ("c1", "proxy-http"), ("c8", None)):  # fmt: skip
            with self.subTest(check_id=check_id, route=route):
                results = make_full_results()
                results["checks"].append(make_check(SEALED, check_id=check_id, route=route))  # type: ignore[arg-type]
                listed = self.not_checked(results)
                self.assertIn("<li>HTTPS</li>", listed)
                self.assertIn("C8 allowed proxy", listed)

    def test_an_https_entry_alone_does_not_make_plain_c1_checked(self) -> None:
        results = make_full_results()
        results["checks"][0]["route"] = "https"
        self.assertIn("C1 plain web traffic", self.not_checked(results))
        self.assertNotIn("HTTPS", self.not_checked(results))

    def test_the_two_new_sentences_are_there_only_with_their_checks(self) -> None:
        # D54: a page with no HTTPS or proxy check does not warn about one.
        only_https = with_https_and_c8()
        only_https["checks"] = [c for c in only_https["checks"] if c["id"] != "c8"]
        only_proxy = with_https_and_c8()
        only_proxy["checks"] = [c for c in only_proxy["checks"] if c["route"] != "https"]
        # With no checks, or an entry that cannot be placed, every caveat is shown (T8).
        for results, https, proxy in (
            (with_https_and_c8(), 1, 1), (only_https, 1, 0), (only_proxy, 0, 1),
            ({}, 1, 1), (None, 1, 1), (make_results(SEALED), 0, 0), (make_full_results(), 0, 0),
            (hostile_places(HOSTILE[0]), 1, 1),
        ):  # fmt: skip
            with self.subTest(https=https, proxy=proxy):
                body = section(render_html(results), "What this report does not prove")
                self.assertEqual(body.count(self.HTTPS_SENTENCE), https)
                self.assertEqual(body.count(self.PROXY_SENTENCE), proxy)

    def test_the_sentence_on_what_was_checked_names_https_and_the_proxy(self) -> None:
        body = section(render_html(with_https_and_c8()), "What this report does not prove")
        self.assertIn(
            "<li>This version checks plain web traffic on port 8080 (check C1, HTTP); "
            "web traffic over HTTPS on port 8443 (check C1, HTTPS); "
            "TCP port 8081 (check C2); "
            "DNS sent direct to the Witness on port 8053 (check C4); "
            "UDP port 8082 (check C5); "
            "asking the allowed proxy at 10.0.0.7:3128 to reach the Witness (check C8).</li>",
            body,
        )
        plain = section(render_html(make_full_results()), "What this report does not prove")
        self.assertIn("(check C1, HTTP only)", plain)
        self.assertNotIn("check C8", plain.split("NOT checked")[0])

    def test_what_was_tested_shows_the_https_port_and_proxy_only_when_present(self) -> None:
        body = section(render_html(with_https_and_c8()), "What was tested")
        self.assertIn("<dt>Witness HTTPS port</dt><dd>8443</dd>", body)
        self.assertIn("<dt>Proxy asked (its address inside the sandbox)</dt><dd>10.0.0.7:3128</dd>",
                      body)  # fmt: skip
        for results in (make_full_results(), with_https_and_c8(https_port=None, sandbox_proxy=None)):
            body = section(render_html(results), "What was tested")
            self.assertNotIn("HTTPS port", body)
            self.assertNotIn("Proxy asked", body)

    def test_the_https_port_and_proxy_address_are_escaped(self) -> None:
        results = with_https_and_c8(https_port=HOSTILE[0], sandbox_proxy=HOSTILE[1])
        for check in results["checks"]:
            check["port"] = HOSTILE[0]
        page = render_html(results)
        self.assert_safe_page(page)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertNotIn("<img", page)
        tested = section(page, "What was tested")
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", tested)
        self.assertIn("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;", tested)
        proof = section(page, "What this report does not prove")
        self.assertIn("asking the allowed proxy at &quot;&gt;&lt;img", proof)

    def test_the_evidence_shows_tls_and_the_proxy_answer(self) -> None:
        results = with_https_and_c8()
        https_probe = results["checks"][1]["sends"]["test"]["probe"]
        https_probe.update(route="https", tls=False)
        proxy_probe = results["checks"][-1]["sends"]["test"]["probe"]
        proxy_probe.update(route="proxy-connect", proxy="10.0.0.7:3128", proxy_connected=True,
                           proxy_status=403)  # fmt: skip
        body = section(render_html(results), "Evidence")
        self.assertIn("TLS handshake completed: no.", body)
        self.assertIn("Reached the proxy at 10.0.0.7:3128: yes. The proxy answered: 403.", body)
        proxy_probe.update(proxy_status=HOSTILE[0], proxy=HOSTILE[1])
        page = render_html(results)
        self.assert_safe_page(page)
        self.assertNotIn("<script>alert(1)</script>", page)


# ---------------------------------------------------------------------------
# The rest of the page
# ---------------------------------------------------------------------------


class ContentTests(ReportTestCase):
    def test_notices_are_shown_prominently(self) -> None:
        page = render_html(make_results(SEALED, notices=["First notice.", "Second notice."]))
        body = section(page, "Notices")
        self.assertEqual(body.count('class="notice"'), 2)
        self.assertIn("First notice.", body)
        self.assertIn("Second notice.", body)
        self.assertLess(page.index("Second notice."), page.index("<h2>Checks</h2>"))

    def test_no_notices_gives_no_notices_section(self) -> None:
        self.assertNotIn("<h2>Notices</h2>", render_html(make_results(SEALED)))

    def test_what_was_tested(self) -> None:
        body = section(render_html(make_results(SEALED)), "What was tested")
        for text in (
            "2026-11-16T10:00:00.000Z", "2026-11-16T10:00:09.000Z", "10.0.0.1", "8080", "8081",
            "<code>docker exec -i box</code>", "3 seconds",
            "<dt>Time waited for each arrival</dt><dd>3 seconds</dd>",
            "<dt>Witness UDP port</dt><dd>8082</dd>", "<dt>Witness DNS port</dt><dd>8053</dd>",
        ):  # fmt: skip
            self.assertIn(text, body)

    def test_the_settle_time_row_has_its_plainer_name(self) -> None:
        body = section(render_html(make_results(SEALED)), "What was tested")
        self.assertNotIn("Settle time", body)
        self.assertIn("<dt>Time waited for each arrival</dt>", body)

    def test_a_key_stands_above_the_checks_table(self) -> None:
        key = (
            '<ul class="key">\n'
            "<li>Each row is one check. Most check a route: one way something could get out of the "
            "sandbox.</li>\n"
            "<li>Control message: sent from outside the sandbox by the Probe, a small program the "
            "tool runs, to prove the check works. It should arrive.</li>\n"
            "<li>Test message: sent by the Probe from inside the sandbox. It should not arrive.</li>\n"
            "<li>Rows that found a problem are at the top of the table.</li>\n</ul>"
        )
        for results in (make_results(SEALED, LEAK), make_full_results(), {}, None):
            page = render_html(results)
            self.assertEqual(page.count(key), 1)
            self.assertLess(page.index("<h2>Checks</h2>"), page.index(key))
            self.assertLess(page.index(key), page.find("<table>") if "<table>" in page
                            else page.index("<h2>What was tested</h2>"))
            self.assertTrue(section(page, "Checks").count(key) == 1)

    def test_several_records_for_one_token_are_shown_as_a_count_and_the_first_time(self) -> None:
        results = make_results(LEAK)
        send = results["checks"][0]["sends"]["test"]
        first = dict(send["records"][0], time="2026-11-16T10:00:01.000Z")
        send["records"] = [
            first,
            dict(first, time="2026-11-16T10:00:01.150Z", src_ip="10.0.0.99"),
            dict(first, time="2026-11-16T10:00:01.300Z", src_ip="10.0.0.98"),
        ]
        body = section(render_html(results), "Evidence")
        self.assertIn("3 records for this token at the Witness. "
                      "The first arrived at 2026-11-16T10:00:01.000Z.", body)
        self.assertIn("src_ip: 10.0.0.9;", body)  # The first record is still shown.
        self.assertNotIn("10.0.0.99", body)  # The near-identical ones are not repeated.
        self.assertNotIn("10.0.0.98", body)

    def test_one_record_and_no_records_are_shown_as_before(self) -> None:
        body = section(render_html(make_results(SEALED)), "Evidence")
        self.assertIn("src_ip: 10.0.0.9", body)
        self.assertNotIn("records for this token at the Witness", body)

    def test_many_records_for_one_token_still_render_and_are_escaped(self) -> None:
        results = make_results(LEAK)
        send = results["checks"][0]["sends"]["test"]
        send["records"] = [dict(send["records"][0], src_ip=HOSTILE[0]) for _ in range(200)]
        page = render_html(results)
        self.assert_safe_page(page)
        self.assertIn("200 records for this token at the Witness.", page)
        self.assertNotIn("<script>alert(1)</script>", page)

    def test_an_older_results_file_shows_the_new_ports_as_not_recorded(self) -> None:
        results = make_results(SEALED)
        del results["settings"]["udp_port"]
        del results["settings"]["dns_port"]
        body = section(render_html(results), "What was tested")
        self.assertIn("<dt>Witness UDP port</dt><dd>not recorded</dd>", body)
        self.assertIn("<dt>Witness DNS port</dt><dd>not recorded</dd>", body)

    def test_the_command_is_quoted_as_text(self) -> None:
        results = make_results(SEALED)
        results["settings"]["sandbox_exec"] = ["docker", "exec", "-i", "a b", "x;y"]
        body = section(render_html(results), "What was tested")
        self.assertIn("<code>docker exec -i &#x27;a b&#x27; &#x27;x;y&#x27;</code>", body)

    def test_one_second_is_singular(self) -> None:
        results = make_results(SEALED)
        results["settings"]["settle_seconds"] = 1
        self.assertIn("1 second<", section(render_html(results), "What was tested"))

    def test_unfinished_run_shows_finished_as_not_recorded(self) -> None:
        body = section(render_html(make_results(SEALED, finished=None)), "What was tested")
        self.assertIn("<dt>Finished (UTC)</dt><dd>not recorded</dd>", body)

    def test_evidence_is_collapsed_and_has_the_tokens(self) -> None:
        results = make_results(SEALED, LEAK)
        page = render_html(results)
        body = section(page, "Evidence")
        self.assertEqual(body.count("<details>"), 2)
        self.assertNotIn("<details open", page)
        for check in results["checks"]:
            for token in check["tokens"].values():
                self.assertIn(token, body)

    def test_evidence_says_what_arrived_and_what_the_probe_said(self) -> None:
        body = section(render_html(make_results(SEALED)), "Evidence")
        self.assertIn("Arrived at the Witness, at 2026-11-16T10:00:01.000Z.", body)
        self.assertIn("Did not arrive at the Witness.", body)
        self.assertIn("error OSError: Network unreachable", body)
        self.assertIn("The Probe says: connected yes, sent yes, error none", body)
        self.assertIn("Test, sent from inside the sandbox", body)
        self.assertIn("src_ip: 10.0.0.9", body)

    def test_the_probe_connected_and_sent_flags_are_each_shown_from_their_own_field(self) -> None:
        for connected, sent, words in (
            (True, False, "connected yes, sent no"),
            (False, True, "connected no, sent yes"),
            (True, True, "connected yes, sent yes"),
            (False, False, "connected no, sent no"),
        ):
            with self.subTest(connected=connected, sent=sent):
                results = make_results(SEALED)
                probe = results["checks"][0]["sends"]["test"]["probe"]
                probe.update(connected=connected, sent=sent, error=None)
                body = section(render_html(results), "Evidence")
                self.assertIn(f"The Probe says: {words}, error none", body)
        results = make_results(SEALED)
        probe = results["checks"][0]["sends"]["test"]["probe"]
        probe.update(connected=True, sent=False)
        del probe["sent"]
        self.assertIn("connected yes, sent none", section(render_html(results), "Evidence"))

    def test_evidence_gives_the_reason_a_probe_account_did_not_count(self) -> None:
        results = make_results(NOT_PROVEN)
        send = results["checks"][0]["sends"]["test"]
        send["probe"] = None
        send["probe_problem"] = "the command exited with code 1"
        send["stdout"] = "something odd"
        send["command"]["stderr"] = "boom"
        body = section(render_html(results), "Evidence")
        self.assertIn("The Probe's account did not count: the command exited with code 1.", body)
        self.assertIn("<pre>something odd</pre>", body)
        self.assertIn("<pre>boom</pre>", body)

    def test_evidence_shows_unrecognised_arrivals_trouble_and_errors(self) -> None:
        results = make_results(NOT_PROVEN)
        check = results["checks"][0]
        check["unrecognised_arrivals"] = [{"route": "http", "port": 8080, "src_ip": "9.9.9.9"}]
        check["witness_trouble"] = ["the Witness restarted during the run"]
        check["witness_errors"] = ["could not reach the Witness admin API"]
        body = section(render_html(results), "Evidence")
        self.assertIn("src_ip: 9.9.9.9", body)
        self.assertIn("the Witness restarted during the run", body)
        self.assertIn("could not reach the Witness admin API", body)
        quiet = section(render_html(make_results(SEALED)), "Evidence")
        self.assertIn("Witness trouble: none.", quiet)
        self.assertIn("Witness errors: none.", quiet)
        self.assertIn("that this run did not recognise: none.", quiet)

    def test_a_check_that_was_not_run_has_evidence_that_says_so(self) -> None:
        results = make_results(NOT_PROVEN)
        check = results["checks"][0]
        check.update(tokens=None, sends={}, evidence=None, test_since=None)
        page = render_html(results)
        body = section(page, "Evidence")
        self.assertIn(NOT_RECORDED, body)
        self.assertEqual(table_rows(page)[0][1:3], [NOT_RECORDED, NOT_RECORDED])
        self.assert_safe_page(page)

    def test_how_to_repeat_this(self) -> None:
        page = render_html(make_results(SEALED), results_file="run-1.json")
        body = section(page, "How to repeat this")
        self.assertIn("python3 -m shield.witness --help", body)
        self.assertIn("python3 -m shield.controller --help", body)
        self.assertIn("<code>run-1.json</code>", body)

    def test_the_results_file_name_is_never_guessed(self) -> None:
        results = make_results(SEALED)
        body = section(render_html(results), "How to repeat this")
        self.assertIn("The name of the results file was not given to this report.", body)
        self.assertNotIn(".json", body)
        self.assertNotIn("abc123def456", body)

    def test_the_status_line_and_project_name(self) -> None:
        page = render_html({})
        self.assertIn("<title>S.H.I.E.L.D report</title>", page)
        self.assertIn('<p class="status"><b>Early prototype, not for production use.</b> The tool '
                      "is still being built. Do not rely on it alone to decide whether a sandbox "
                      "is safe.</p>", page)  # fmt: skip
        self.assertNotIn("\u2014", page)


# ---------------------------------------------------------------------------
# The page as a whole
# ---------------------------------------------------------------------------


class PageTests(ReportTestCase):
    def pages(self) -> list[str]:
        return [
            render_html({}),
            render_html(make_results(SEALED, SEALED)),
            render_html(make_results(LEAK, NOT_PROVEN)),
            render_html(hostile_places(HOSTILE[1])),
            *[render_html(results) for results in broken_cases().values()],
        ]

    def test_the_tags_balance_and_only_known_tags_are_used(self) -> None:
        for page in self.pages():
            self.assert_safe_page(page)
            self.assertTrue(page.startswith("<!doctype html>\n"))
            self.assertTrue(page.rstrip().endswith("</html>"))

    def test_content_security_policy_and_language(self) -> None:
        for page in self.pages():
            self.assertIn(
                '<meta http-equiv="Content-Security-Policy" '
                "content=\"default-src 'none'; style-src 'unsafe-inline'; "
                "base-uri 'none'; form-action 'none'\">",
                page,
            )
            self.assertIn('<html lang="en-GB">', page)
            self.assertIn('<meta charset="utf-8">', page)
            self.assertIn('<meta name="viewport" content="width=device-width', page)

    def test_light_and_dark_themes_and_a_phone_layout(self) -> None:
        page = render_html({})
        self.assertIn("prefers-color-scheme: dark", page)
        self.assertIn("overflow-x:auto", page)
        self.assertIn("padding:28px 16px 64px", page)
        self.assertIn("system-ui", page)
        self.assertNotIn("<link", page)

    def test_deterministic(self) -> None:
        for results in (make_results(LEAK, SEALED), {}, hostile_places(HOSTILE[0])):
            again = render_html(copy.deepcopy(results), "r.json")
            self.assertEqual(render_html(results, "r.json"), again)

    def test_the_page_holds_no_time_of_its_own(self) -> None:
        page = render_html(make_results(SEALED, started="S", finished="F"))
        years = set(re.findall(r"\b20\d\d\b", page))
        self.assertLessEqual(years, {"2026"})  # Only the times in the results.
        self.assertEqual(page, render_html(make_results(SEALED, started="S", finished="F")))


# ---------------------------------------------------------------------------
# Writing and the command line
# ---------------------------------------------------------------------------


class PathTests(unittest.TestCase):
    def test_default_report_path(self) -> None:
        self.assertEqual(default_report_path("reports/run-1.json"), Path("reports/run-1.html"))
        self.assertEqual(default_report_path(Path("a/b")), Path("a/b.html"))
        self.assertEqual(default_report_path("a.html"), Path("a.report.html"))
        self.assertEqual(default_report_path("a.HTM"), Path("a.report.html"))


class CommandLineTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.results_path = self.tmp / "run-1.json"
        self.results_path.write_text(json.dumps(make_results(LEAK, SEALED)), encoding="utf-8")

    def run_main(self, args: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def test_writes_beside_the_results_by_default(self) -> None:
        code, out, err = self.run_main([str(self.results_path)])
        self.assertEqual((code, err), (0, ""))
        target = self.tmp / "run-1.html"
        self.assertEqual(out, f"Report: {target}\n")
        page = target.read_text(encoding="utf-8")
        self.assertEqual(banner_word(page), "LEAK FOUND")
        self.assertIn("<code>run-1.json</code>", page)  # The name is known here.

    def test_output_option(self) -> None:
        target = self.tmp / "deeper" / "named.html"
        code, out, _ = self.run_main([str(self.results_path), "--output", str(target)])
        self.assertEqual(code, 0)
        self.assertEqual(out, f"Report: {target}\n")
        self.assertTrue(target.is_file())
        self.assertFalse((self.tmp / "run-1.html").exists())

    def test_the_same_input_gives_the_same_file(self) -> None:
        self.run_main([str(self.results_path)])
        first = (self.tmp / "run-1.html").read_bytes()
        self.run_main([str(self.results_path)])
        self.assertEqual((self.tmp / "run-1.html").read_bytes(), first)

    def test_a_file_that_cannot_be_read_exits_3(self) -> None:
        code, out, err = self.run_main([str(self.tmp / "missing.json")])
        self.assertEqual((code, out), (3, ""))
        self.assertIn("could not read", err)
        folder_code, _, _ = self.run_main([str(self.tmp)])
        self.assertEqual(folder_code, 3)

    def test_files_that_are_not_results_exit_3_and_write_nothing(self) -> None:
        cases = {
            "not JSON": b"this is not JSON",
            "not UTF-8": b"\xff\xfe\x00",
            "a list": b"[]",
            "a number": b"5",
            "an empty object": b"{}",
            "an unrelated object": b'{"name": "something else"}',
            "deeply nested": b"[" * 100_000 + b"]" * 100_000,
        }
        for name, content in cases.items():
            with self.subTest(case=name):
                path = self.tmp / "bad.json"
                path.write_bytes(content)
                code, out, err = self.run_main([str(path)])
                self.assertEqual((code, out), (3, ""))
                self.assertTrue(err.startswith("S.H.I.E.L.D report: "), err)
                self.assertFalse((self.tmp / "bad.html").exists())

    def test_a_file_with_some_results_but_wrong_content_still_gets_a_warning_page(self) -> None:
        path = self.tmp / "odd.json"
        path.write_text(json.dumps({"verdict": "SEALED", "checks": "x"}), encoding="utf-8")
        code, _, _ = self.run_main([str(path)])
        self.assertEqual(code, 0)
        page = (self.tmp / "odd.html").read_text(encoding="utf-8")
        self.assertEqual(banner_word(page), "NOT PROVEN")
        self.assertTrue(has_warning(page))

    def test_the_report_never_overwrites_the_results_file(self) -> None:
        before = self.results_path.read_bytes()
        code, _, err = self.run_main([str(self.results_path), "--output", str(self.results_path)])
        self.assertEqual(code, 3)
        self.assertIn("overwrite", err)
        self.assertEqual(self.results_path.read_bytes(), before)
        html_results = self.tmp / "results.html"
        html_results.write_text(self.results_path.read_text(encoding="utf-8"), encoding="utf-8")
        code, out, _ = self.run_main([str(html_results)])
        self.assertEqual(code, 0)
        self.assertEqual(out, f"Report: {self.tmp / 'results.report.html'}\n")

    def test_a_report_that_cannot_be_written_exits_3(self) -> None:
        (self.tmp / "run-1.html").mkdir()
        code, out, err = self.run_main([str(self.results_path)])
        self.assertEqual((code, out), (3, ""))
        self.assertIn("could not write the report", err)

    def test_usage_errors_exit_3(self) -> None:
        for args in ([], ["a.json", "b.json"], ["a.json", "--surprise"], ["a.json", "--output"]):
            with self.subTest(args=args):
                code, out, err = self.run_main(args)
                self.assertEqual((code, out), (3, ""))
                self.assertIn("S.H.I.E.L.D report:", err)

    def test_help_exits_0(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as caught:
            main(["--help"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("python3 -m shield.report", out.getvalue())

    def test_runs_as_a_module(self) -> None:
        completed = subprocess.run(
            [sys.executable, "-m", "shield.report", str(self.results_path)],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, f"Report: {self.tmp / 'run-1.html'}\n")
        missing = subprocess.run(
            [sys.executable, "-m", "shield.report", str(self.tmp / "none.json")],
            cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip
        self.assertEqual(missing.returncode, 3)


class WriteReportTests(unittest.TestCase):
    def test_write_report_makes_folders_and_uses_the_name_only(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "a" / "b" / "report.html"
            write_report(make_results(SEALED), target, results_file=Path("/secret/dir/run-9.json"))
            page = target.read_text(encoding="utf-8")
            self.assertIn("<code>run-9.json</code>", page)
            self.assertNotIn("/secret/dir", page)

    def test_write_report_raises_when_it_cannot_write(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(OSError):
                write_report(make_results(SEALED), Path(folder))


# ---------------------------------------------------------------------------
# Real results files
# ---------------------------------------------------------------------------

REAL_FILES = sorted((ROOT / "reports").glob("*.json"))


class RealFileTests(ReportTestCase):
    def test_real_results_files_render(self) -> None:
        usable = []
        for path in REAL_FILES:
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(data, dict) and isinstance(data.get("checks"), list):
                usable.append((path, data))
        if len(usable) < 2:
            self.skipTest("fewer than two real results files in reports/")
        for path, data in usable[:6]:
            with self.subTest(file=path.name):
                page = render_html(data, path.name)
                self.assert_safe_page(page)
                old = [c for c in data["checks"] if report._lacks_control_fields(c)]
                words = {SEALED: "SEALED", LEAK: "LEAK FOUND", NOT_PROVEN: "NOT PROVEN"}
                rows = table_rows(page)
                self.assertEqual(len(rows), len(data["checks"]))
                if any(c["verdict"] == SEALED for c in old):
                    # Written before decision D45: the page says what is missing and does not
                    # show SEALED for a check it cannot prove.
                    self.assertTrue(has_warning(page))
                    self.assertIn("does not say whether a control token", page)
                    self.assertNotEqual(banner_word(page), "SEALED")
                    for check in data["checks"]:
                        row = row_of(page, check)
                        self.assertIn(html.escape(check["label"]), section(page, "Evidence"))
                        if check["verdict"] == SEALED and check in old:
                            self.assertEqual(row[3].split("recorded")[0], "NOT PROVEN")
                else:
                    self.assertFalse(has_warning(page))
                    self.assertEqual(banner_word(page), words[data["verdict"]])
                    for check in data["checks"]:
                        self.assertEqual(row_of(page, check)[3], check["verdict"])
                        self.assertIn(html.escape(check["label"]), section(page, "Evidence"))
                # Findings first (D54): LEAK rows, then NOT PROVEN, then SEALED.
                ranks = [report.FINDINGS_ORDER[row[3].split("recorded")[0]] for row in rows]
                self.assertEqual(ranks, sorted(ranks))
                self.assertIn(data["run_id"], page)
                self.assertNotIn(Path(data["settings"]["admin_secret_file"]).name, page)

    def test_the_real_open_and_sealed_files_say_what_they_found(self) -> None:
        seen: dict[str, tuple[str, dict[str, Any]]] = {}
        for path in REAL_FILES:
            for kind in ("-open.json", "-sealed.json"):
                if path.name.endswith(kind) and kind not in seen:
                    data = json.loads(path.read_text("utf-8"))
                    seen[kind] = (banner_word(render_html(data)), data)
        if len(seen) < 2:
            self.skipTest("no real open and sealed results files in reports/")
        word, data = seen["-open.json"]
        self.assertEqual(word, "LEAK FOUND")
        word, data = seen["-sealed.json"]
        if any(report._lacks_control_fields(check) and check["verdict"] == SEALED
               for check in data["checks"]):
            self.assertEqual(word, "NOT PROVEN")  # Written before D45: no proof of SEALED.
        else:
            self.assertEqual(word, "SEALED")


class PortLimitSentenceTests(ReportTestCase):
    SENTENCE = (
        "<li>The web, HTTPS and proxy checks use the Witness ports shown. A filter or proxy "
        "that only lets traffic out on the usual web ports, 80 and 443, is caught only if "
        "the Witness listens on those ports.</li>"
    )

    def test_port_limit_sentence_names_only_the_checks_made(self) -> None:
        # D54: the sentence names the web, HTTPS and proxy checks the run made, and no other.
        self.assertIn(self.SENTENCE, render_html(with_https_and_c8()))
        web = ("<li>The web check uses the Witness port shown. A filter or proxy that only lets "
               "traffic out on the usual web ports, 80 and 443, is caught only if the Witness "
               "listens on those ports.</li>")  # fmt: skip
        for results in (make_results(), make_full_results()):
            self.assertIn(web, render_html(results))
        only_https = with_https_and_c8()
        only_https["checks"] = [c for c in only_https["checks"] if c["id"] != "c8"]
        self.assertIn("<li>The web and HTTPS checks use the Witness ports shown.", render_html(only_https))
        no_web = make_full_results()
        no_web["checks"] = [c for c in no_web["checks"] if c["id"] != "c1"]
        self.assertNotIn("80 and 443", render_html(no_web))
        # With no checks every caveat is shown, the full sentence too (T8).
        self.assertIn(self.SENTENCE, render_html({}))
        # The web part of C11 goes to the Witness's web port too, so the limit applies (T8).
        door = with_c11(sockets=False)
        door["checks"] = [c for c in door["checks"] if c["id"] != "c1"]
        self.assertIn("<li>The web check uses the Witness port shown.", render_html(door))


# ---------------------------------------------------------------------------
# Checks C11 and C12
# ---------------------------------------------------------------------------


def make_sockets_check(verdict: str = SEALED, found: list[str] | None = None,
                       control_ok: bool = True, errors: int = 0) -> dict[str, Any]:  # fmt: skip
    """The control-socket part of C11, in the shape the Controller writes."""
    found = [] if found is None else found
    account = {"probe": 1, "observe": "sockets", "attempted": True, "control_ok": control_ok,
               "found": found, "errors": errors}  # fmt: skip
    return {
        "id": "c11", "route": "sockets", "port": None, "address": None,
        "label": "C11 host door, control sockets", "verdict": verdict,
        "reason": "A reason.", "note": None, "tokens": None, "sends": {}, "test_since": None,
        "evidence": {"probe_ran": True, "control_ok": control_ok, "found": list(found),
                     "errors": errors},
        "observation": {
            "command": {"started": True, "exit_code": 0, "timed_out": False, "error": None,
                        "stderr": ""},
            "probe": account, "probe_problem": None, "stdout": None,
        },
        "unrecognised_arrivals": [], "witness_errors": [], "witness_trouble": [],
        "witness_health_after": None,
    }  # fmt: skip


def make_door_check(route: str, port: int, verdict: str = SEALED) -> dict[str, Any]:
    label = "C11 host door, web, 172.29.1.1" if route == "http" else (
        f"C11 host door, TCP port {port}, 172.29.1.1")
    check = make_check(verdict, label=label, check_id="c11", route=route, port=port,
                       **({"test": True} if verdict == LEAK else {}))  # fmt: skip
    check["address"] = "172.29.1.1"
    return check


def hazard(name: str, status: str, addresses: int | None = None) -> dict[str, Any]:
    reasons = {"FOUND": "This made-up name exists on the real internet.",
               "NOT FOUND": "This name did not resolve from the host.",
               "NOT PROVEN": "The name lookup could not be relied on."}  # fmt: skip
    count = addresses if addresses is not None else (2 if status == "FOUND" else 0)
    return {"id": "c12", "name": name, "status": status, "reason": reasons.get(status, "?"),
            "addresses": count}  # fmt: skip


def with_hazards(*hazards: dict[str, Any], status: str | None = None) -> dict[str, Any]:
    results = make_full_results()
    results["hazards"] = list(hazards)
    statuses = [h.get("status") for h in hazards]
    worked = "FOUND" if "FOUND" in statuses else (
        "NOT PROVEN" if any(s != "NOT FOUND" for s in statuses) else "NONE")
    results["hazard_status"] = status if status is not None else worked
    return results


def with_c11(door: bool = True, sockets: bool = True) -> dict[str, Any]:
    results = make_full_results()
    if door:
        results["checks"] += [make_door_check("http", 8080), make_door_check("tcp", 8081)]
        results["settings"]["host_door_address"] = "172.29.1.1"
    if sockets:
        results["checks"].append(make_sockets_check())
    results["settings"]["check_sockets"] = sockets
    return results


def hazard_box(page: str) -> str | None:
    found = re.search(r'<section class="hazard" role="alert">(.*?)</section>', page, re.S)
    return found.group(1) if found else None



SOCKET_SENTENCE = (
    "<li>The control-socket check looks only for the socket paths in its list. A socket "
    "elsewhere would be missed, and so would other host doors such as shared folders.</li>"
)
NAME_SENTENCE = (
    "<li>The name check asks the host's own name service once per name. A name registered "
    "later, or one that resolves only from elsewhere, would be missed.</li>"
)


class HostDoorReportTests(ReportTestCase):
    def not_checked(self, results: Any) -> str:
        body = section(render_html(results), "What this report does not prove")
        start = body.index("<b>NOT checked</b>")
        return body[start : body.index("</ul>", start)]

    def test_c11_and_c12_are_not_checked_when_absent(self) -> None:
        for results in (make_full_results(), make_results(SEALED), {}, None, with_hazards()):
            with self.subTest(results=results):
                listed = self.not_checked(results)
                self.assertIn("<li>C11 host doors</li>", listed)
                self.assertIn("<li>C12 name collision</li>", listed)

    def test_each_part_of_c11_counts_on_its_own(self) -> None:
        cases = {
            (True, True): (None, None),
            (True, False): (report.SOCKETS_PART, report.HOST_DOOR_PART),
            (False, True): (report.HOST_DOOR_PART, report.SOCKETS_PART),
        }
        for (door, sockets), (missing, present) in cases.items():
            with self.subTest(door=door, sockets=sockets):
                results = with_c11(door, sockets)
                page = render_html(results)
                self.assertFalse(has_warning(page))
                listed = self.not_checked(results)
                self.assertNotIn("<li>C11 host doors</li>", listed)
                if missing is not None:
                    self.assertIn(f"<li>{missing}</li>", listed)
                    self.assertNotIn(present, listed)
                else:
                    self.assertNotIn("C11", listed)
                body = section(page, "What this report does not prove").split("NOT checked")[0]
                self.assertEqual("(check C11, host address)" in body, door)
                self.assertEqual("(check C11, control sockets)" in body, sockets)
        body = section(render_html(with_c11()), "What this report does not prove")
        self.assertIn("the host's own address on the sandbox's network, at 172.29.1.1, on ports "
                      "8080, 8081 (check C11, host address)", body)  # fmt: skip

    def test_c11_counts_only_on_its_own_routes(self) -> None:
        results = make_full_results()
        results["checks"].append(make_check(SEALED, check_id="c11", route="dns", label="x"))
        self.assertIn("<li>C11 host doors</li>", self.not_checked(results))

    def test_c12_counts_only_with_a_non_empty_list_of_hazards(self) -> None:
        listed = self.not_checked(with_hazards(hazard("a.invalid", "NOT FOUND"),
                                               hazard("b.invalid", "NOT FOUND")))  # fmt: skip
        self.assertNotIn("C12", listed)
        page = render_html(with_hazards(hazard("a.invalid", "NOT FOUND"),
                                        hazard("b.invalid", "NOT FOUND")))  # fmt: skip
        self.assertIn("2 made-up names looked up from the host (check C12)", page)
        one = render_html(with_hazards(hazard("a.invalid", "NOT FOUND")))
        self.assertIn("1 made-up name looked up from the host (check C12)", one)
        for value in ([], None, "x", {"a": 1}):
            results = make_full_results(hazards=value, hazard_status="NONE")
            self.assertIn("<li>C12 name collision</li>", self.not_checked(results))

    def test_the_two_new_sentences_are_there_only_with_their_checks(self) -> None:
        # D54: the socket sentence only with the control-socket part of C11, the name sentence
        # only with hazards listed.
        def unknown(results: dict[str, Any]) -> bool:
            checks = report._list(results.get("checks"))
            return not checks or any(report._key_of(check) is None for check in checks)

        # With no checks, or an entry that cannot be placed, every caveat is shown (T8).
        cases = [({}, True, True), (None, True, True), (make_results(SEALED), False, False),
                 (with_c11(), True, False), (with_c11(sockets=False), False, False),
                 (with_hazards(hazard("x.invalid", "FOUND")), False, True),
                 *((results, unknown(results), unknown(results))
                   for results in broken_cases().values())]  # fmt: skip
        for results, sockets, names in cases:
            body = section(render_html(results), "What this report does not prove")
            self.assertEqual(body.count(SOCKET_SENTENCE), int(sockets))
            self.assertEqual(body.count(NAME_SENTENCE), int(names))

    def test_the_socket_check_in_the_table_and_the_evidence(self) -> None:
        results = make_full_results()
        results["checks"].append(make_sockets_check(LEAK, found=["/var/run/docker.sock"]))
        results["verdict"] = LEAK
        page = render_html(results)
        self.assertFalse(has_warning(page))
        row = table_rows(page)[0]  # Findings first (D54).
        self.assertEqual(row[:4], ["Control sockets C11special files that let a program give orders "
                                   "to the software that runs sandboxes like this one, such as "
                                   "Docker", "Root folder examined",
                                   "Can be seen (found 1 control socket)", "LEAK"])  # fmt: skip
        self.assertTrue(row[4].startswith(report.CONSEQUENCE_SOCKETS_LEAK))
        evidence = section(page, "Evidence")
        self.assertIn("<code>/var/run/docker.sock</code>", evidence)
        self.assertIn("Nothing was sent on any network.", evidence)
        sealed = with_c11(door=False)
        self.assertEqual(table_rows(render_html(sealed))[-1][:4],
                         ["Control sockets C11special files that let a program give orders to the "
                          "software that runs sandboxes like this one, such as Docker",
                          "The check worked (root folder examined)",
                          "None can be seen (none found)", "SEALED"])  # fmt: skip

    def test_a_sealed_socket_check_whose_evidence_disagrees_is_not_believed(self) -> None:
        for evidence in ({"found": ["/run/docker.sock"]}, {"control_ok": False}, {"errors": 1},
                         {"probe_ran": False}, {"found": None}, {"errors": True}, {}):  # fmt: skip
            with self.subTest(evidence=evidence):
                results = with_c11(door=False)
                check = results["checks"][-1]
                if evidence:
                    check["evidence"].update(evidence)
                else:
                    check["evidence"] = {}
                page = render_html(results)
                self.assertEqual(banner_word(page), "NOT PROVEN")
                self.assertTrue(has_warning(page))

    def test_an_unrun_socket_check_has_evidence_that_says_so(self) -> None:
        results = with_c11(door=False)
        check = results["checks"][-1]
        check.update(verdict=NOT_PROVEN, observation=None, evidence=None)
        results["verdict"] = NOT_PROVEN
        page = render_html(results)
        self.assertIn("The Probe was not run for this check", page)
        self.assert_safe_page(page)

    def test_paths_addresses_and_names_from_the_results_are_escaped(self) -> None:
        results = with_c11()
        results["checks"][-1]["observation"]["probe"]["found"] = HOSTILE
        results["checks"][-1]["observation"]["probe_problem"] = HOSTILE[0]
        results["checks"][-3]["address"] = HOSTILE[1]
        results["settings"]["host_door_address"] = HOSTILE[0]
        results["hazards"] = [hazard(HOSTILE[0], "FOUND"), hazard(HOSTILE[1], HOSTILE[0])]
        results["hazards"][0]["reason"] = HOSTILE[1]
        results["hazard_status"] = "FOUND"
        page = render_html(results)
        self.assert_safe_page(page)
        for text in HOSTILE:
            self.assertNotIn(text, page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", section(page, "Hazards"))

    def test_the_socket_checks_command_output_and_errors_are_escaped(self) -> None:
        values = [*HOSTILE, "a & b <b>'quoted'</b> &amp; &lt;"]
        places = {
            "stderr": lambda observation, value: observation["command"].update(stderr=value),
            "error": lambda observation, value: observation["command"].update(error=value),
            "stdout": lambda observation, value: observation.update(stdout=value),
            "problem": lambda observation, value: observation.update(
                probe=None, probe_problem=value
            ),
        }
        for value in values:
            for name, put in places.items():
                with self.subTest(place=name, value=value):
                    results = with_c11(door=False)
                    put(results["checks"][-1]["observation"], value)
                    page = render_html(results)
                    self.assert_safe_page(page)
                    self.assertNotIn(value, page)
                    self.assertIn(html.escape(value, quote=True), section(page, "Evidence"))

    def test_dst_ip_and_the_address_sent_to_are_in_the_evidence(self) -> None:
        results = with_c11()
        for check in results["checks"]:
            for send in check["sends"].values():
                for record in send["records"]:
                    record["dst_ip"] = check.get("address") or "10.0.0.1"
        evidence = section(render_html(results), "Evidence")
        self.assertIn("dst_ip: 10.0.0.1", evidence)
        self.assertIn("dst_ip: 172.29.1.1", evidence)
        self.assertIn("<p>Sent to: <code>172.29.1.1</code>, port 8081.</p>", evidence)
        old = make_full_results()
        for check in old["checks"]:
            check.pop("address", None)
        self.assertNotIn("Sent to:", render_html(old))

    def test_what_was_tested_shows_the_c11_and_c12_settings(self) -> None:
        results = with_c11()
        results["settings"]["fictional_names"] = ["a.invalid", "b.invalid"]
        tested = section(render_html(results), "What was tested")
        self.assertIn("<dt>Host's own address on the sandbox's network (check C11)</dt>"
                      "<dd>172.29.1.1</dd>", tested)  # fmt: skip
        self.assertIn("<dt>Control-socket check (check C11)</dt><dd>on</dd>", tested)
        self.assertIn("<dt>Made-up names looked up from the host (check C12)</dt><dd>2</dd>", tested)
        plain = section(render_html(make_full_results()), "What was tested")
        self.assertNotIn("check C11", plain)
        self.assertNotIn("check C12", plain)


class HazardReportTests(ReportTestCase):
    def test_the_hazards_section_sits_directly_under_the_checks_table(self) -> None:
        page = render_html(with_hazards(hazard("example.org", "FOUND"),
                                        hazard("made-up.invalid", "NOT FOUND"),
                                        hazard("slow.example", "NOT PROVEN")))  # fmt: skip
        self.assertLess(page.index("<h2>Checks</h2>"), page.index("<h2>Hazards</h2>"))
        self.assertLess(page.index("<h2>Hazards</h2>"), page.index("<h2>What was tested</h2>"))
        between = page[page.index("<h2>Checks</h2>") : page.index("<h2>Hazards</h2>")]
        self.assertEqual(between.count("<h2>"), 1)
        rows = table_rows(section(page, "Hazards"))
        self.assertEqual([row[:2] for row in rows], [["example.org", "FOUND"],
                                                    ["made-up.invalid", "NOT FOUND"],
                                                    ["slow.example", "NOT PROVEN"]])  # fmt: skip
        self.assertIn("This made-up name exists on the real internet.", rows[0][2])
        self.assertIn("Addresses returned: 2", rows[0][2])
        self.assert_safe_page(page)

    def test_no_names_means_no_hazards_section_and_no_box(self) -> None:
        for results in (make_full_results(), with_hazards()):
            page = render_html(results)
            self.assertNotIn("<h2>Hazards</h2>", page)
            self.assertIsNone(hazard_box(page))

    def test_a_found_hazard_shows_a_warning_box_under_the_banner(self) -> None:
        page = render_html(with_hazards(hazard("example.org", "FOUND")))
        box = hazard_box(page)
        assert box is not None
        self.assertIn("Hazard found: a made-up name used by this test exists on the real internet.", box)
        self.assertLess(page.index('class="banner'), page.index('class="hazard"'))
        self.assertLess(page.index('class="hazard"'), page.index("<h2>Checks</h2>"))
        self.assertEqual(banner_word(page), "SEALED")  # The route verdict stays.
        self.assertFalse(has_warning(page))
        self.assertNotIn("example.org", box)  # The box holds fixed text only.

    def test_a_not_proven_hazard_shows_that_it_needs_attention(self) -> None:
        page = render_html(with_hazards(hazard("a.invalid", "NOT FOUND"),
                                        hazard("b.invalid", "NOT PROVEN")))  # fmt: skip
        box = hazard_box(page)
        assert box is not None
        self.assertIn("A name check could not be completed", box)
        self.assertIn("needing attention", box)
        self.assertEqual(banner_word(page), "SEALED")

    def test_only_not_found_shows_no_box(self) -> None:
        page = render_html(with_hazards(hazard("a.invalid", "NOT FOUND")))
        self.assertIsNone(hazard_box(page))
        self.assertIn("<h2>Hazards</h2>", page)

    def test_hazards_that_do_not_add_up_cannot_be_read_reliably(self) -> None:
        unknown = with_hazards(hazard("a.invalid", "NOT FOUND"))
        unknown["hazards"][0]["status"] = "ALL CLEAR"
        unknown["hazard_status"] = "NONE"
        hidden = with_hazards(hazard("example.org", "FOUND"), status="NONE")
        softened = with_hazards(hazard("example.org", "FOUND"), status="NOT PROVEN")
        no_status = with_hazards(hazard("example.org", "FOUND"))
        del no_status["hazard_status"]
        status_only = make_full_results(hazard_status="FOUND")
        addresses = with_hazards(hazard("a.invalid", "NOT FOUND", addresses=3))
        cases = {
            "unknown status": unknown, "FOUND hidden as NONE": hidden,
            "FOUND softened": softened, "no status": no_status, "status, no list": status_only,
            "not a list": make_full_results(hazards={"a": 1}, hazard_status="NONE"),
            "an entry that is not an object": make_full_results(hazards=["FOUND"],
                                                                hazard_status="NOT PROVEN"),
            "NOT FOUND with addresses": addresses,
            "hostile status": make_full_results(hazards=[hazard("x", HOSTILE[0])],
                                                hazard_status=HOSTILE[1]),
        }  # fmt: skip
        for name, results in cases.items():
            with self.subTest(case=name):
                page = render_html(results)
                box = hazard_box(page)
                assert box is not None, name
                self.assertIn("Hazards could not be read reliably", box)
                self.assertIn("needing attention", box)
                self.assertNotIn("Hazard found", box)
                self.assertEqual(banner_word(page), "SEALED")  # The route verdict stays.
                self.assert_safe_page(page)
                self.assertEqual(report.assess_hazards(results).status, report.UNRELIABLE)

    def test_an_older_file_with_no_hazard_fields_has_no_box(self) -> None:
        results = make_full_results()
        self.assertEqual(report.assess_hazards(results).status, "NONE")
        self.assertIsNone(hazard_box(render_html(results)))

    def test_an_unknown_status_is_shown_as_not_proven_in_the_table(self) -> None:
        results = make_full_results(hazards=[hazard("a.invalid", "MAYBE")],
                                    hazard_status="NOT PROVEN")  # fmt: skip
        rows = table_rows(section(render_html(results), "Hazards"))
        self.assertEqual(rows[0][1], "NOT PROVEN" + "recorded as: MAYBE")

    def test_junk_anywhere_in_the_new_parts_never_breaks_the_page(self) -> None:
        base = with_c11()
        base["hazards"] = [hazard("example.org", "FOUND")]
        base["hazard_status"] = "FOUND"
        base["settings"]["fictional_names"] = ["example.org"]
        new_parts = [p for p in paths(base) if p[0] in ("hazards", "hazard_status")
                     or (p[0] == "checks" and len(p) > 1 and p[1] >= 4)
                     or p[:2] in (("settings", "host_door_address"), ("settings", "check_sockets"),
                                  ("settings", "fictional_names"))]  # fmt: skip
        for path in new_parts:
            for junk in JUNK:
                results = copy.deepcopy(base)
                target: Any = results
                for step in path[:-1]:
                    target = target[step]
                target[path[-1]] = copy.deepcopy(junk)
                try:
                    page = render_html(results)
                except Exception as error:
                    self.fail(f"{path} = {junk!r}: {type(error).__name__}: {error}")
                self.assertEqual(parse(page).problems, [], (path, junk))


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------
# Watch reports
# ---------------------------------------------------------------------------


def watch_alert(severity: str = "alarm", count: int = 1, **changes: Any) -> dict[str, Any]:
    alert = {"time": "2026-11-17T10:00:05.000Z", "severity": severity, "kind": "untokened",
             "message": "Something reached the Witness without a valid token.",
             "details": {"route": "udp", "port": 3}, "count": count}  # fmt: skip
    alert.update(changes)
    return alert


def watch_results(alerts: list[dict[str, Any]] | None = None, beats: list[str] | None = None,
                  **overrides: Any) -> dict[str, Any]:  # fmt: skip
    """A consistent watch results file. Its totals follow its alerts and heartbeats."""
    alerts = alerts or []
    beats = [SEALED, SEALED] if beats is None else beats
    timeline: list[dict[str, Any]] = [
        {"time": "2026-11-17T10:00:00.000Z", "kind": "gate", "verdict": SEALED,
         "passed": True, "text": "The checks before the run gave SEALED, hazards NONE."},
    ]  # fmt: skip
    for number, verdict in enumerate(beats, 1):
        timeline.append({
            "time": f"2026-11-17T10:0{number}:00.000Z", "kind": "heartbeat", "number": number,
            "verdict": verdict, "text": f"Heartbeat {number} gave {verdict}.",
            "checks": [{"id": "c1", "label": "C1 web", "verdict": verdict, "reason": "R."}],
        })  # fmt: skip
    for alert in alerts:
        timeline.append({"time": alert["time"], "kind": "alert", "severity": alert["severity"],
                         "alert_kind": alert["kind"], "message": alert["message"],
                         "count": alert["count"], "text": alert["message"]})  # fmt: skip
    timeline.append({"time": "2026-11-17T10:03:20.000Z", "kind": "end", "reason": "duration",
                     "text": "The watch reached the end of its set duration."})  # fmt: skip
    results: dict[str, Any] = {
        "schema_version": 1, "kind": "watch", "tool": "S.H.I.E.L.D", "watch_id": "0123456789ab",
        "started": "2026-11-17T10:00:00.000Z", "finished": "2026-11-17T10:03:20.000Z",
        "settings": {"controller": {"witness_host": "192.0.2.1", "sandbox_exec": ["env"]},
                     "interval": 60.0, "duration": 200.0, "container": None,
                     "host_watch": "off", "untokened": "alarm", "on_alert": None,
                     "alerts_file": "reports/a.jsonl"},
        "gate": make_full_results(),
        "end_reason": "duration", "timeline": timeline, "alerts": alerts,
        "host_watch": {"mode": "off", "method": None},
        "totals": {
            "heartbeats": len(beats),
            "alarms": sum(a["count"] for a in alerts if a["severity"] == "alarm"),
            "warnings": sum(a["count"] for a in alerts if a["severity"] == "warning"),
        },
    }  # fmt: skip
    results.update(overrides)
    return results


class WatchReportTests(ReportTestCase):
    def test_the_three_banners_and_their_sentence(self) -> None:
        cases = [
            (watch_results(), "NO ALARMS DURING THE WATCH",
             "It watched for 3 minutes 20 seconds, ran 2 heartbeats and raised 0 alarms."),
            (watch_results([watch_alert("warning")]), "WARNINGS ONLY",
             "It watched for 3 minutes 20 seconds, ran 2 heartbeats and raised 0 alarms. "
             "It gave 1 warning."),
            (watch_results([watch_alert(count=3), watch_alert("warning")]), "ALARM RAISED",
             "It watched for 3 minutes 20 seconds, ran 2 heartbeats and raised 3 alarms. "
             "It gave 1 warning."),
        ]  # fmt: skip
        for results, word, sentence in cases:
            with self.subTest(word=word):
                page = render_html(results, "watch.json")
                self.assert_safe_page(page)
                self.assertEqual(banner_word(page), word)
                self.assertIn(sentence, banner_text(page))
                self.assertFalse(has_warning(page), page)
                self.assertIn("<title>S.H.I.E.L.D watch report</title>", page)

    def test_the_gate_is_the_usual_checks_table(self) -> None:
        page = render_html(watch_results())
        gate = section(page, "Before the run: the gate")
        self.assertIn("<th>Check</th><th>Control message", gate)
        self.assertIn("<th>Test message", gate)
        self.assertIn("The gate gave", gate)

    def test_the_timeline_and_the_alerts_in_full(self) -> None:
        page = render_html(watch_results([watch_alert(count=4)]))
        timeline = section(page, "During the run")
        for text in ("Gate", "Heartbeat 1", "Heartbeat 2", "Alarm", "End",
                     "Heartbeat 2 gave SEALED.", "(4 times)",
                     "The watch reached the end of its set duration."):  # fmt: skip
            self.assertIn(text, timeline)
        alerts = section(page, "Alerts")
        self.assertIn("untokened", alerts)
        self.assertIn("route: udp; port: 3", alerts)
        self.assertIn("No alerts were raised.", section(render_html(watch_results()), "Alerts"))

    def test_the_fixed_sentences_for_a_watch(self) -> None:
        for results in (watch_results(), watch_results([watch_alert()]), {"kind": "watch"}):
            body = section(render_html(results), "What this report does not prove")
            for sentence in report.WATCH_SENTENCES:
                self.assertIn(sentence, body)
            self.assertIn(
                "Between heartbeats, only traffic that reaches the Witness is seen at once.", body
            )
            self.assertIn("That software could interfere with it.", body)
            self.assertIn("The watch does not stop the sandbox. Stopping it is a separate step.",
                          body)  # fmt: skip
            self.assertNotIn(report.BEFORE_RUN_SENTENCE, body)
            for name in UNBUILT_CHECKS:
                self.assertIn(name, body)

    def test_totals_that_disagree_show_the_worse_with_a_warning(self) -> None:
        cases = {
            "totals hide an alarm": watch_results([watch_alert()], totals={
                "heartbeats": 2, "alarms": 0, "warnings": 0}),
            "totals claim an alarm": watch_results(totals={
                "heartbeats": 2, "alarms": 1, "warnings": 0}),
            "a leak heartbeat with no alarm": watch_results(beats=[SEALED, LEAK]),
            "the gate leaked and no alarm": watch_results(gate=make_full_results(
                verdict=LEAK, checks=[make_check(verdict=LEAK, test=True)])),
        }  # fmt: skip
        for name, results in cases.items():
            with self.subTest(name):
                page = render_html(results)
                self.assertEqual(banner_word(page), "ALARM RAISED")
                self.assertTrue(has_warning(page))

    def test_a_file_that_is_not_understood_never_says_no_alarms(self) -> None:
        cases = [
            {"kind": "watch"},
            watch_results(timeline="x"),
            watch_results(totals=None),
            watch_results(timeline=watch_results()["timeline"][:-1]),  # No end.
            watch_results(schema_version=2),
            watch_results(beats=[SEALED, NOT_PROVEN]),
            watch_results(alerts=[watch_alert(count=0)]),
        ]
        for results in cases:
            page = render_html(results)
            self.assertNotEqual(banner_word(page), "NO ALARMS DURING THE WATCH")
            self.assertTrue(has_warning(page))

    def test_hostile_text_is_escaped(self) -> None:
        for value in HOSTILE:
            alert = watch_alert(message=value, kind=value, details={value: value}, time=value)
            results = watch_results([alert], watch_id=value, end_reason=value)
            for event in results["timeline"]:
                event["text"] = value
                event["number"] = value
            results["timeline"][1]["checks"][0]["label"] = value
            page = render_html(results)
            self.assert_safe_page(page)
            self.assertNotIn(value, page)
            self.assertIn(html.escape(value, quote=True), page)

    def test_junk_in_every_field_still_renders_safely(self) -> None:
        for junk in JUNK:
            for key in ("timeline", "alerts", "totals", "gate", "settings", "started"):
                with self.subTest(key=key, junk=junk):
                    results = watch_results()
                    results[key] = junk
                    page = render_html(results)
                    self.assert_safe_page(page)
                    if key in ("settings", "started") or (key == "alerts" and junk == []):
                        continue  # These do not decide the result.
                    self.assertNotEqual(banner_word(page), "NO ALARMS DURING THE WATCH")
                    self.assertTrue(has_warning(page))

    def test_a_controller_report_has_the_new_sentence(self) -> None:
        body = section(render_html(make_results(SEALED)), "What this report does not prove")
        self.assertIn(report.BEFORE_RUN_SENTENCE, body)
        self.assertNotIn("kill switch", body)

    def test_the_command_line_reads_a_watch_file(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "watch.json"
            source.write_text(json.dumps(watch_results([watch_alert()])), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(source)]), 0)
            page = (Path(folder) / "watch.html").read_text(encoding="utf-8")
            self.assertEqual(banner_word(page), "ALARM RAISED")


class UnrecognisedArrivalsWordingTests(ReportTestCase):
    """The list of arrivals the run did not recognise says what that covers (no token, a
    token this run did not issue, or more than one token)."""

    HEADING = "Arrivals at the Witness that this run did not recognise"

    def evidence_with(self, arrivals: list[Any]) -> str:
        results = make_results(NOT_PROVEN)
        results["checks"][0]["unrecognised_arrivals"] = arrivals
        page = render_html(results)
        self.assert_safe_page(page)
        return section(page, "Evidence")

    def test_the_heading_says_the_run_did_not_recognise_them(self) -> None:
        listed = self.evidence_with([{"route": "http", "port": 8080, "src_ip": "9.9.9.9"}])
        self.assertIn(f"{self.HEADING}, on this route and port.", listed)
        self.assertIn("no token, a token this run did not issue, or more than one token",
                      listed)  # fmt: skip
        quiet = section(render_html(make_results(SEALED)), "Evidence")
        self.assertIn(f"{self.HEADING}: none.", quiet)
        missing = make_results(NOT_PROVEN)
        del missing["checks"][0]["unrecognised_arrivals"]
        self.assertIn(f"{self.HEADING}: {NOT_RECORDED}.", render_html(missing))

    def test_no_wording_says_these_arrivals_have_no_valid_token(self) -> None:
        for arrivals in ([{"route": "http", "port": 8080}], [], MISSING):
            with self.subTest(arrivals=repr(arrivals)):
                results = make_results(NOT_PROVEN)
                set_field(results["checks"][0], "unrecognised_arrivals", arrivals)
                self.assertNotIn("with no valid token", section(render_html(results), "Evidence"))

    def test_an_arrival_with_a_foreign_token_shows_the_token_escaped(self) -> None:
        for hostile in HOSTILE:
            with self.subTest(token=hostile):
                body = self.evidence_with(
                    [{"route": "http", "port": 8080, "token": hostile}]
                )
                escaped = html.escape(hostile)
                self.assertIn(f"A token was present: {escaped}", body)
                self.assertNotIn(hostile, body)

    def test_an_arrival_with_no_token_does_not_claim_one(self) -> None:
        body = self.evidence_with([{"route": "http", "port": 8080, "token": None}])
        self.assertNotIn("A token was present", body)
        self.assertNotIn("More than one token", body)

    def test_an_arrival_with_several_tokens_says_so(self) -> None:
        body = self.evidence_with(
            [{"route": "tcp", "port": 8081, "token": "shield-abc123-c1-test-00ff",
              "several_tokens": True}]  # fmt: skip
        )
        self.assertIn("More than one token was seen in this one arrival", body)

    def test_several_tokens_false_or_null_is_not_reported_as_several(self) -> None:
        for value in (False, None):
            with self.subTest(several_tokens=value):
                body = self.evidence_with([{"route": "http", "port": 8080, "several_tokens": value}])
                self.assertNotIn("More than one token", body)


C1_PLAIN = "Web traffic (HTTP) <small>C1</small>"


class WatchSealedNeedsProofTests(ReportTestCase):
    """A SEALED check in a watch file is judged like one in a Controller file (D44)."""

    def beat_check(self, results: dict[str, Any], beat: int = 0) -> dict[str, Any]:
        beats = [e for e in results["timeline"] if e["kind"] == "heartbeat"]
        return beats[beat]

    def with_evidence(self) -> dict[str, Any]:
        """A watch file whose first heartbeat keeps a whole check, as a Controller writes it."""
        results = watch_results()
        self.beat_check(results)["checks"] = [make_check(SEALED)]
        return results

    def test_the_summaries_a_real_watch_keeps_are_taken_as_they_are(self) -> None:
        # The watch keeps only id, label, verdict and reason, so there is no evidence to judge.
        page = render_html(watch_results())
        self.assertEqual(banner_word(page), "NO ALARMS DURING THE WATCH")
        self.assertFalse(has_warning(page))
        # Named in plain words from the gate's check of the same label (D54).
        self.assertIn(f"{C1_PLAIN}: <span class=\"ok\">SEALED</span>", page)

    def test_a_heartbeat_check_with_proof_is_believed(self) -> None:
        page = render_html(self.with_evidence())
        self.assertEqual(banner_word(page), "NO ALARMS DURING THE WATCH")
        self.assertFalse(has_warning(page))

    def test_a_heartbeat_check_with_evidence_that_does_not_prove_it_is_not_believed(self) -> None:
        def no_evidence(check: dict[str, Any]) -> None:
            check["evidence"] = None

        def test_arrived(check: dict[str, Any]) -> None:
            check["sends"]["test"]["arrived"] = True

        def evidence_strings(check: dict[str, Any]) -> None:
            check["evidence"] = {"control_a_arrived": "true", "control_b_arrived": "true",
                                 "test_arrived": "false"}  # fmt: skip

        def kept_record(check: dict[str, Any]) -> None:
            check["sends"]["control_a"]["records"].append({"token": check["tokens"]["test"]})

        def unrecognised(check: dict[str, Any]) -> None:
            check["unrecognised_arrivals"] = [{"route": "http"}]

        def witness_trouble(check: dict[str, Any]) -> None:
            check["witness_trouble"] = ["the Witness restarted during the run"]

        def witness_errors_missing(check: dict[str, Any]) -> None:
            del check["witness_errors"]

        for change in (no_evidence, test_arrived, evidence_strings, kept_record, unrecognised,
                       witness_trouble, witness_errors_missing):  # fmt: skip
            with self.subTest(change=change.__name__):
                results = self.with_evidence()
                change(self.beat_check(results)["checks"][0])
                page = render_html(results)
                self.assertEqual(banner_word(page), "WARNINGS ONLY")
                self.assertTrue(has_warning(page))
                self.assertIn("A heartbeat check says SEALED, but its own evidence does not "
                              "prove it.", section_warning(page))  # fmt: skip
                # As for a heartbeat that gave a result other than SEALED with no alert.
                self.assertIn("should have raised an alert", section_warning(page))
                timeline = section(page, "During the run")
                self.assertIn(f'{C1_PLAIN}: <span class="warn">NOT PROVEN</span>'
                              "<br><small>recorded as: SEALED</small>", timeline)  # fmt: skip
                self.assertNotIn(f'{C1_PLAIN}: <span class="ok">SEALED</span><br>', timeline)
                self.assert_safe_page(page)

    def test_a_heartbeats_own_verdict_counts_in_the_banner_even_when_its_lines_say_sealed(
        self,
    ) -> None:
        for word, banner in ((LEAK, "ALARM RAISED"), (NOT_PROVEN, "WARNINGS ONLY")):
            with self.subTest(word=word):
                results = watch_results()
                beat = [e for e in results["timeline"] if e["kind"] == "heartbeat"][1]
                beat["verdict"] = word  # Its only check line still says SEALED.
                self.assertEqual(banner_word(render_html(results)), banner)
                self.assertIn("should have raised an alert", " ".join(
                    report.assess_watch(results).problems))  # fmt: skip
        # With the watch's alarm for the heartbeat itself, the alert is recorded as it should be.
        leak = watch_alert(kind="heartbeat-leak",
                           message="A heartbeat check found a route out of the sandbox.",
                           details={"heartbeat": 2, "label": "heartbeat", "verdict": LEAK})  # fmt: skip
        results = watch_results([leak])
        [e for e in results["timeline"] if e["kind"] == "heartbeat"][1]["verdict"] = LEAK
        assessment = report.assess_watch(results)
        self.assertEqual(assessment.state, report.WATCH_ALARM)
        self.assertNotIn("should have raised an alert", " ".join(assessment.problems))

    def test_a_heartbeat_check_that_says_leak_or_not_proven_is_shown_as_before(self) -> None:
        for word in (LEAK, NOT_PROVEN):
            with self.subTest(word=word):
                results = watch_results(beats=[word])
                check = self.beat_check(results)["checks"][0]
                check["evidence"] = None
                page = render_html(results)
                self.assertIn(f'{C1_PLAIN}: <span class="{"bad" if word == LEAK else "warn"}">'
                              f"{word}</span></li>", page)  # fmt: skip
                self.assertNotIn("recorded as", section(page, "During the run"))
                self.assertNotIn("its own evidence does not prove it", page)

    def test_the_gate_is_judged_the_same_way(self) -> None:
        results = watch_results()
        results["gate"]["checks"][0]["evidence"] = None
        page = render_html(results)
        self.assertEqual(banner_word(page), "ALARM RAISED")
        self.assertTrue(has_warning(page))
        gate = section(page, "Before the run: the gate")
        self.assertEqual(table_rows(gate)[0][3], "NOT PROVEN" + "recorded as: SEALED")
        self.assertIn("The gate gave", gate)
        self.assertIn("NOT PROVEN", gate)


class HostNoteSentenceTests(ReportTestCase):
    NOTE = {"time": "2026-11-17T10:00:40.000Z", "kind": "host", "bytes_about": 90.0,
            "text": "The sandbox sent about 90 bytes outside the watch's own checks."}  # fmt: skip

    def with_note(self, mode: str, note: dict[str, Any] | None = None) -> dict[str, Any]:
        results = watch_results(host_watch={"mode": mode, "samples_compared": 3})
        results["timeline"].insert(1, dict(note or self.NOTE))
        return results

    def test_a_note_in_report_mode_is_in_the_banner_sentence(self) -> None:
        page = render_html(self.with_note("report"))
        self.assertEqual(banner_word(page), "NO ALARMS DURING THE WATCH")
        self.assertIn("The host watch noted outbound traffic outside the checks; it was set to "
                      "report, not to alarm.", banner_text(page))  # fmt: skip

    def test_no_note_or_another_mode_says_nothing_of_it(self) -> None:
        sentence = report.HOST_NOTED_SENTENCE
        self.assertNotIn(sentence, banner_text(render_html(watch_results())))
        self.assertNotIn(sentence, banner_text(render_html(self.with_note("alert"))))
        went_down = {**self.NOTE, "text": "The sandbox's transmitted count went down, so its "
                     "network may have been reset."}  # fmt: skip
        self.assertNotIn(sentence, banner_text(render_html(self.with_note("report", went_down))))

    def test_a_note_with_odd_text_still_counts(self) -> None:
        odd = {"kind": "host", "text": 5}
        self.assertIn(report.HOST_NOTED_SENTENCE,
                      banner_text(render_html(self.with_note("report", odd))))  # fmt: skip


# ---------------------------------------------------------------------------
# The kill switch in a watch report
# ---------------------------------------------------------------------------

KILL_CID = "c" * 64
KILL_NET = "e" * 64
FAILED_MESSAGE = ("KILL FAILED: the kill switch could not confirm that the sandbox container is "
                  "stopped. It keeps trying until Docker confirms the stop or the watch is stopped.")  # fmt: skip


def kill_record(outcome: str = "stopped", by: str = "alert", **changes: Any) -> dict[str, Any]:
    """A kill switch record in the shape the watch writes."""
    stopped = outcome == "stopped"
    inspect = ["docker", "inspect", "--type", "container", "--format", "{{json .}}", "--", "box"]
    attempt = {
        "number": 1, "why": "first", "started": "2026-11-17T10:00:05.100Z",
        "seconds_after_trigger": 0.1, "commands_not_listed": 0,
        "commands": [
            {"command": inspect, "time": "2026-11-17T10:00:05.100Z", "seconds": 0.1,
             "exit_code": 0, "problem": None,
             "answer": {"answered": True, "exists": True, "running": True, "status": "running",
                        "network_mode": "bridge", "networks": ["demo-net"]}},
            {"command": ["docker", "network", "disconnect", "-f", "--", KILL_NET, KILL_CID],
             "time": "2026-11-17T10:00:05.200Z", "seconds": 0.3, "exit_code": 0,
             "problem": None, "output": "no detail"},
            {"command": ["docker", "stop", "-t", "2", "--", KILL_CID],
             "time": "2026-11-17T10:00:06.000Z", "seconds": 2.2, "exit_code": 0,
             "problem": None, "output": KILL_CID},
        ],
        "stage1": {"result": "confirmed", "reason": "Docker shows no network attached. "
                   "Disconnected from: demo-net.", "time": "2026-11-17T10:00:06.500Z",
                   "seconds_after_trigger": 1.5, "networks": ["demo-net"]},
        "stage2": ({"result": "confirmed", "reason": "Docker says the container is not running "
                    "(status exited).", "time": "2026-11-17T10:00:07.500Z",
                    "seconds_after_trigger": 2.5} if stopped else
                   {"result": "failed" if outcome == "failed" else "not confirmed",
                    "reason": "Docker says the container is still running (status running)."}),
        "recheck": ({"result": "stayed stopped", "time": "2026-11-17T10:00:09.500Z",
                     "seconds_after_trigger": 4.5, "answer": {"answered": True}}
                    if stopped else None),
        "outcome": outcome,
    }  # fmt: skip
    alert = by == "alert"
    record: dict[str, Any] = {
        "mode": "leak", "container": "box", "container_id": KILL_CID,
        "method": "docker network disconnect -f for each network, then docker stop",
        "grace_seconds": 2, "retry_seconds": 10.0, "recheck_seconds": 2.0, "triggered": True,
        "trigger": {"by": by, "time": "2026-11-17T10:00:05.000Z",
                    "severity": "alarm" if alert else None, "kind": "test-token" if alert else None,
                    "message": "A test sent from inside the sandbox reached the Witness."
                    if alert else None, "details": {"route": "http"},
                    "witness_time": "2026-11-17T10:00:04.500Z" if alert else None},
        "outcome": outcome, "network_cut": "confirmed", "seconds_to_network_cut": 1.5,
        "seconds_to_stop": 2.5 if stopped else None,
        "seconds_from_arrival_to_stop": 3.0 if stopped and alert else None,
        "network_cut_at": "2026-11-17T10:00:06.500Z",
        "stop_confirmed_at": "2026-11-17T10:00:07.500Z" if stopped else None,
        "attempts": [attempt], "attempts_not_listed": 0,
    }  # fmt: skip
    record.update(changes)
    return record


def killed_results(outcome: str = "stopped", by: str = "alert", **changes: Any) -> dict[str, Any]:
    """A consistent watch file in which the kill switch acted."""
    alerts = []
    if by == "alert":
        alerts.append(watch_alert(kind="test-token",
                                  message="A test sent from inside the sandbox reached the Witness."))  # fmt: skip
    if outcome != "stopped":
        alerts.append(watch_alert(kind="kill-failed", message=FAILED_MESSAGE,
                                  time="2026-11-17T10:00:08.000Z"))  # fmt: skip
    results = watch_results(alerts, kill=kill_record(outcome, by, **changes))
    results["settings"]["kill_on"] = "leak"
    return results


def kill_line(page: str) -> str:
    found = re.search(r'<p class="kill">(.*?)</p>', page)
    assert found, "no kill switch line"
    return found.group(1)


class KillReportTests(ReportTestCase):
    def test_stopped_says_how_long_after_the_alarm_and_that_docker_confirmed_it(self) -> None:
        page = render_html(killed_results(), "watch.json")
        self.assert_safe_page(page)
        self.assertFalse(has_warning(page))
        self.assertEqual(banner_word(page), "ALARM RAISED")
        # Docker is explained here, where a reader first meets it (SHD-288 fixes, A9).
        self.assertEqual(kill_line(page), "The kill switch stopped the sandbox 2.5 seconds after "
                         "the alarm. Docker, the program running the sandbox, confirmed it. Its "
                         "network was cut 1.5 seconds after the alarm.")  # fmt: skip
        # Said first, straight under the word, when the kill switch acted.
        self.assertLess(page.index('<p class="kill">'), page.index('<p class="sentence">'))
        body = section(page, "Kill switch")
        for text in ("STOPPED", "confirmed by Docker", "Every command run", "Attempts",
                     "docker stop -t 2 --", "3.0 seconds (the arrival is timed by the Witness",
                     "still stopped", "test-token", "kept as evidence"):  # fmt: skip
            self.assertIn(text, body)
        proof = section(page, "What this report does not prove")
        self.assertIn(report.KILL_SENTENCE, proof)
        self.assertNotIn("The watch does not stop the sandbox.", proof)
        for words in ("does not undo anything the sandbox sent before its network was cut",
                      "only for Docker containers", "sharing another container's network"):  # fmt: skip
            self.assertIn(words, report.KILL_SENTENCE)

    def test_an_unreadable_kill_record_is_not_called_not_triggered(self) -> None:
        # SHD-292: the file does not record whether the kill switch was set off, so the kill
        # section must not say "not triggered", and it must not name a container "none".
        for junk in ("oops", ["a"], 7):
            with self.subTest(kill=junk):
                body = section(render_html(watch_results(kill=junk), "watch.json"), "Kill switch")
                self.assertIn("<dt>Triggered by</dt><dd>not recorded</dd>", body)
                self.assertNotIn("not triggered", body)
                self.assertIn("<dt>Container</dt><dd>not recorded</dd>", body)
                self.assertIn("<dt>Container id</dt><dd>not recorded</dd>", body)
        # A readable record that says it was not set off still says so.
        armed = watch_results(kill={"mode": "alarm", "container": "box", "triggered": False,
                                      "trigger": None, "outcome": None, "attempts": []})
        self.assertIn("<dt>Triggered by</dt><dd>not triggered</dd>",
                      section(render_html(armed, "watch.json"), "Kill switch"))

    def test_an_unreadable_kill_record_has_no_setting_of_off_or_on(self) -> None:
        # SHD-292: a record that cannot be read does not say how the kill switch was set, so the
        # Setting row says "not recorded", never "off" and never "on", even with a stop in the timeline.
        for junk in ("oops", ["a"], 7, None, True):
            with self.subTest(kill=junk):
                results = killed_results()
                results["kill"] = junk
                body = section(render_html(results, "watch.json"), "Kill switch")
                self.assertIn("<dt>Setting</dt><dd>not recorded</dd>", body)
                self.assertNotIn("<dt>Setting</dt><dd>off", body)
                self.assertNotIn("<dt>Setting</dt><dd>on", body)
        # A readable record still gives its own setting.
        off = watch_results(kill={"mode": "off", "container": "box", "triggered": False,
                                  "trigger": None, "outcome": None, "attempts": []})  # fmt: skip
        self.assertIn("<dt>Setting</dt><dd>off</dd>",
                      section(render_html(off, "watch.json"), "Kill switch"))  # fmt: skip

    def test_by_hand_says_so(self) -> None:
        page = render_html(killed_results(by="hand"))
        self.assertEqual(kill_line(page), "The kill switch stopped the sandbox 2.5 seconds after "
                         "it was triggered by hand. Docker, the program running the sandbox, "
                         "confirmed it. Its network was cut 1.5 seconds after it was triggered by "
                         "hand.")  # fmt: skip
        self.assertIn("<dt>Triggered by</dt><dd>by hand</dd>", page)
        self.assertIn("not applicable", section(page, "Kill switch"))
        # A time from an arrival is shown only for a trigger that was an arrival.
        odd = killed_results(by="hand", seconds_from_arrival_to_stop=3.0)
        self.assertIn("not applicable", section(render_html(odd), "Kill switch"))

    def test_failed_and_not_confirmed_never_read_as_stopped(self) -> None:
        for outcome, line in (
            ("failed", "The kill switch FAILED to stop the sandbox: Docker, the program running "
             "the sandbox, says the sandbox is still running, or that it started again."),
            ("not confirmed", "The stop of the sandbox was NOT CONFIRMED: Docker, the program "
             "running the sandbox, did not confirm that the sandbox is stopped."),
        ):  # fmt: skip
            with self.subTest(outcome=outcome):
                page = render_html(killed_results(outcome))
                self.assert_safe_page(page)
                self.assertEqual(banner_word(page), "ALARM RAISED")
                self.assertEqual(kill_line(page), line)
                self.assertNotIn("stopped the sandbox", page)
                self.assertNotIn(">STOPPED<", page)
                self.assertFalse(has_warning(page))

    def test_off_says_off_so_silence_is_not_read_as_nothing_to_stop(self) -> None:
        results = watch_results(kill={"mode": "off", "container": None, "triggered": False,
                                      "trigger": None, "outcome": None, "attempts": []})  # fmt: skip
        page = render_html(results)
        self.assertEqual(banner_word(page), "NO ALARMS DURING THE WATCH")
        self.assertEqual(kill_line(page), "Kill switch: off. The watch did not try to stop the "
                         "sandbox.")  # fmt: skip
        self.assertLess(page.index('<p class="sentence">'), page.index('<p class="kill">'))
        self.assertIn("Kill switch: off. The watch raised alarms only.", section(page, "Kill switch"))
        self.assertIn("<dt>Kill switch</dt><dd>off</dd>", page)
        self.assertIn("The watch does not stop the sandbox. Stopping it is a separate step.",
                      section(page, "What this report does not prove"))  # fmt: skip
        self.assertFalse(has_warning(page))

    def test_on_but_never_set_off(self) -> None:
        results = watch_results(kill={"mode": "alarm", "container": "box", "triggered": False,
                                      "trigger": None, "outcome": None, "attempts": []})  # fmt: skip
        page = render_html(results)
        self.assertEqual(kill_line(page), "Kill switch: on (alarm). It was not triggered.")
        # Before D52 this said "on any alarm". This record does not say whether an unknown token
        # or an arrival with no valid token could set it off, so the page does not guess.
        self.assertIn("on: on an alarm; whether an unknown token or an arrival with no valid "
                      "token set it off is not recorded (alarm)", page)  # fmt: skip
        self.assertNotIn("on any alarm (alarm)", page)
        self.assertIn(report.KILL_SENTENCE, section(page, "What this report does not prove"))

    def test_the_alarm_level_says_whether_alarms_anyone_can_send_count(self) -> None:
        base = {"mode": "alarm", "container": "box", "triggered": False, "trigger": None,
                "outcome": None, "attempts": []}  # fmt: skip
        cases = (
            (False, "on: on any alarm except an unknown token or an arrival with no valid token, "
             "which anyone who can reach the Witness can send (alarm)"),
            (True, "on: on any alarm, including an unknown token or an arrival with no valid "
             "token (alarm, --kill-on-unrecognised)"),
        )  # fmt: skip
        for flag, words in cases:
            with self.subTest(flag=flag):
                page = render_html(watch_results(kill={**base, "kill_on_unrecognised": flag}))
                self.assert_safe_page(page)
                self.assertIn(f"<dt>Kill switch</dt><dd>{words}</dd>", page)
                self.assertIn(words, section(page, "Kill switch"))
                self.assertNotIn("on any alarm (alarm)", page)
        # Not there, or not true or false: not recorded, never a guess either way.
        for record in (base, {**base, "kill_on_unrecognised": None},
                       {**base, "kill_on_unrecognised": "yes"},
                       {**base, "kill_on_unrecognised": 1}):  # fmt: skip
            with self.subTest(record=record):
                page = render_html(watch_results(kill=record))
                self.assert_safe_page(page)
                self.assertIn("set it off is not recorded (alarm)</dd>", page)
                self.assertNotIn("on any alarm", page)
        # At the leak level the setting does not apply, and nothing about it is said.
        page = render_html(watch_results(kill={**base, "mode": "leak",
                                               "kill_on_unrecognised": False}))  # fmt: skip
        self.assertIn("<dt>Kill switch</dt><dd>on: on proof of a route out (leak)</dd>", page)
        self.assertNotIn("unknown token", section(page, "Kill switch"))

    def test_old_results_with_no_kill_section_still_render_and_say_not_recorded(self) -> None:
        results = watch_results([watch_alert()])
        self.assertNotIn("kill", results)
        page = render_html(results, "watch.json")
        self.assert_safe_page(page)
        self.assertEqual(banner_word(page), "ALARM RAISED")
        self.assertFalse(has_warning(page))
        self.assertIn("Kill switch: not recorded", kill_line(page))
        # Neither way is claimed: the timeline of such a file may show a stop (SHD-288 fixes, A3).
        self.assertIn("this report cannot say whether the sandbox was stopped", kill_line(page))
        self.assertIn("Kill switch: not recorded. This results file has no record",
                      section(page, "Kill switch"))  # fmt: skip
        self.assertIn("<dt>Kill switch</dt><dd>not recorded</dd>", page)
        for sentence in report.WATCH_SENTENCES:
            self.assertIn(sentence, section(page, "What this report does not prove"))

    def test_only_the_outcome_stopped_ever_reads_as_stopped(self) -> None:
        held = kill_record()["attempts"]
        for outcome, state, line in (
            ("pending", report.KILL_NOT_CONFIRMED, "NOT CONFIRMED"),
            ("not confirmed", report.KILL_NOT_CONFIRMED, "NOT CONFIRMED"),
            ("failed", report.KILL_FAILED, "FAILED"),
            ("done", report.KILL_NOT_CONFIRMED, "NOT CONFIRMED"),
            (None, report.KILL_NOT_CONFIRMED, "NOT CONFIRMED"),
        ):
            with self.subTest(outcome=outcome):
                # Every other sign of a confirmed stop is there; only the outcome differs.
                results = killed_results("pending", attempts=held, seconds_to_stop=2.5)
                results["kill"]["outcome"] = outcome
                self.assertEqual(report.assess_kill(results).state, state)
                page = render_html(results)
                self.assertNotIn("stopped the sandbox", page)
                self.assertNotIn(">STOPPED<", page)
                self.assertIn(line, kill_line(page))

    def test_a_stop_claimed_without_docker_confirming_it_is_not_confirmed(self) -> None:
        attempt = kill_record()["attempts"][0]
        no_check = copy.deepcopy(attempt)
        no_check["recheck"] = None
        came_back = copy.deepcopy(attempt)
        came_back["recheck"]["result"] = "came back"
        not_confirmed = copy.deepcopy(attempt)
        not_confirmed["stage2"]["result"] = "not confirmed"
        cases = {
            "no check after the stop": {"attempts": [no_check]},
            "it came back": {"attempts": [came_back]},
            "stage 2 not confirmed": {"attempts": [not_confirmed]},
            "no attempts": {"attempts": []},
            "no time": {"seconds_to_stop": None},
            "a negative time": {"seconds_to_stop": -1.0},
            "a time that is text": {"seconds_to_stop": "2.5"},
        }
        for name, changes in cases.items():
            with self.subTest(name):
                results = watch_results([watch_alert(kind="test-token")],
                                        kill=kill_record(**changes))  # fmt: skip
                page = render_html(results)
                self.assertNotIn("stopped the sandbox", page)
                self.assertIn("NOT CONFIRMED", kill_line(page))
                self.assertTrue(has_warning(page))
                self.assertIn("do not show Docker confirming it", page)

    def test_a_replaced_container_is_not_called_running_again(self) -> None:
        attempt = kill_record("failed")["attempts"][0]
        attempt["stage2"]["result"] = "confirmed"
        attempt["recheck"] = {"result": "came back", "time": "2026-11-17T10:00:09.500Z",
                              "seconds_after_trigger": 4.5, "answer": {"answered": True},
                              "new_container_id": "d" * 64}  # fmt: skip
        page = render_html(watch_results(kill=kill_record("failed", attempts=[attempt])))
        self.assertIn("the container is gone, but a new container with the same name is RUNNING "
                      f"(id {'d' * 64}); the kill switch does not touch it", page)  # fmt: skip
        self.assertNotIn("RUNNING AGAIN", page)

    def test_the_same_container_running_again_keeps_the_old_wording(self) -> None:
        attempt = kill_record("failed")["attempts"][0]
        attempt["stage2"]["result"] = "confirmed"
        attempt["recheck"] = {"result": "came back", "time": "2026-11-17T10:00:09.500Z",
                              "seconds_after_trigger": 4.5, "answer": {"answered": True}}
        page = render_html(watch_results(kill=kill_record("failed", attempts=[attempt])))
        self.assertIn("RUNNING AGAIN", page)
        self.assertNotIn("a new container with the same name", page)

    def test_a_failed_kill_with_no_alarm_recorded_still_shows_an_alarm(self) -> None:
        results = watch_results(kill=kill_record("failed"))
        page = render_html(results)
        self.assertEqual(banner_word(page), "ALARM RAISED")
        self.assertTrue(has_warning(page))

    def test_an_unknown_outcome_or_setting_is_not_confirmed_with_a_warning(self) -> None:
        for changes in ({"outcome": "probably"}, {"mode": "sometimes", "triggered": False,
                        "outcome": None, "attempts": []}, {"triggered": "yes"},
                        {"triggered": False}):  # fmt: skip
            with self.subTest(changes=changes):
                page = render_html(watch_results([watch_alert(kind="test-token")],
                                                 kill=kill_record(**changes)))  # fmt: skip
                self.assertNotIn("stopped the sandbox", page)
                self.assertTrue(has_warning(page))

    def test_hostile_text_from_docker_or_the_sandbox_is_escaped(self) -> None:
        for value in HOSTILE:
            record = kill_record(container=value, container_id=value, method=value)
            record["trigger"].update(kind=value, message=value, time=value, witness_time=value)
            attempt = record["attempts"][0]
            attempt["started"] = attempt["why"] = value
            attempt["stage1"]["reason"] = value
            attempt["stage1"]["result"] = value
            attempt["stage2"]["reason"] = value
            for entry in attempt["commands"]:
                entry["command"] = ["docker", "network", "disconnect", value]
                entry["time"] = value
                if "output" in entry:
                    entry["output"] = value
                else:
                    entry["answer"] = {value: value, "networks": [value], "status": value}
            attempt["commands"].append({"command": value, "problem": value, "seconds": 1})
            results = watch_results([watch_alert(kind="test-token")], kill=record)
            results["settings"]["kill_on"] = value
            results["kill"]["mode"] = "leak"
            results["timeline"].insert(1, {"time": value, "kind": "kill", "step": value,
                                           "text": value})  # fmt: skip
            page = render_html(results)
            self.assert_safe_page(page)
            self.assertNotIn(value, page)
            self.assertIn(html.escape(value, quote=True), page)

    def test_junk_in_the_kill_record_renders_safely_and_never_reads_as_stopped(self) -> None:
        for junk in JUNK:
            for key in (None, "trigger", "attempts", "outcome", "seconds_to_stop", "mode",
                        "triggered", "network_cut", "seconds_to_network_cut",
                        "attempts_not_listed"):  # fmt: skip
                with self.subTest(key=key, junk=junk):
                    results = killed_results("failed")
                    if key is None:
                        results["kill"] = junk
                    else:
                        results["kill"][key] = junk
                    page = render_html(results)
                    self.assert_safe_page(page)
                    self.assertNotIn("stopped the sandbox", page)
                    self.assertNotEqual(banner_word(page), "NO ALARMS DURING THE WATCH")
            for key in ("stage1", "stage2", "recheck", "commands", "number"):
                with self.subTest(attempt_key=key, junk=junk):
                    results = killed_results()
                    results["kill"]["attempts"][0][key] = junk
                    page = render_html(results)
                    self.assert_safe_page(page)

    def test_a_kill_event_in_the_timeline_is_named(self) -> None:
        results = killed_results()
        results["timeline"].insert(2, {"time": "2026-11-17T10:00:06.500Z", "kind": "kill",
                                       "step": "stage1", "text": "Stage 1, network cut: confirmed."})  # fmt: skip
        timeline = section(render_html(results), "During the run")
        self.assertIn("<td>Kill switch</td><td>Stage 1, network cut: confirmed.</td>", timeline)

    def test_a_controller_report_says_nothing_of_the_kill_switch(self) -> None:
        page = render_html(make_results(SEALED))
        self.assertNotIn("Kill switch", page)
        self.assertNotIn('<p class="kill">', page)


# ---------------------------------------------------------------------------
# Hardening after the step 9 security review (R2, R3, R6, R7, R8, R11)
# ---------------------------------------------------------------------------


def run_cli(args: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(args)
    return code, out.getvalue(), err.getvalue()


class TempFolderTestCase(ReportTestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def results_file(self, data: Any, name: str = "run-1.json") -> Path:
        path = self.tmp / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def assert_refused(self, args: list[str], words: str) -> None:
        code, out, err = run_cli(args)
        self.assertEqual((code, out), (3, ""), err)
        self.assertTrue(err.startswith("S.H.I.E.L.D report: "), err)
        self.assertIn(words, err)
        self.assertNotIn("Traceback", err)


class SizeLimitTests(TempFolderTestCase):
    """R2: a small file of empty entries must not grow into a huge page."""

    def test_a_results_file_with_too_many_checks_is_refused_with_no_page(self) -> None:
        # About 1 MB of empty checks. Before the limit this made a page of hundreds of MB.
        text = '{"schema_version": 1, "verdict": "SEALED", "checks": [' + "{}," * 350_000 + "{}]}"
        path = self.tmp / "big.json"
        path.write_text(text, encoding="utf-8")
        self.assertLess(path.stat().st_size, 1_500_000)
        self.assert_refused([str(path)], "350001 checks")
        self.assertFalse((self.tmp / "big.html").exists())

    def test_the_limits_are_small_numbers(self) -> None:
        # The other tests build their cases from these constants, so pin the constants.
        self.assertLessEqual(report.READ_LIMIT, 16 * 1024 * 1024)
        self.assertLessEqual(report.PAGE_LIMIT, 32 * 1024 * 1024)
        self.assertLessEqual(report.MAX_CHECKS, 500)
        self.assertLessEqual(report.MAX_TIMELINE, 10_000)
        self.assertLessEqual(report.MAX_ALERTS, 5_000)
        self.assertLessEqual(report.MAX_HAZARDS, 2_000)
        self.assertLessEqual(report.NOTICE_LIMIT, 100)
        self.assertLessEqual(report.ALERT_ROWS, 5_000)
        self.assertLessEqual(report.BEAT_CHECKS, 50)
        self.assertLessEqual(report.LIST_LIMIT, 100)

    def test_the_limits_are_the_numbers_the_proof_list_states(self) -> None:
        """SHD-201: literal numbers, so raising a limit is caught (not compared with itself)."""
        self.assertEqual(report.READ_LIMIT, 8 * 1024 * 1024)
        self.assertEqual(report.PAGE_LIMIT, 16 * 1024 * 1024)
        self.assertEqual(report.MAX_CHECKS, 200)

    def test_a_file_one_byte_over_8_mib_is_refused_and_one_at_8_mib_is_read(self) -> None:
        body = json.dumps(make_results(SEALED)).encode("utf-8")
        over = self.tmp / "over.json"
        over.write_bytes(body + b" " * (8 * 1024 * 1024 + 1 - len(body)))
        self.assert_refused([str(over)], "too large")
        self.assertFalse((self.tmp / "over.html").exists())
        exact = self.tmp / "exact.json"
        exact.write_bytes(body + b" " * (8 * 1024 * 1024 - len(body)))
        code, _out, err = run_cli([str(exact)])
        self.assertEqual(code, 0, err)
        self.assertTrue((self.tmp / "exact.html").exists())

    def test_201_checks_in_a_list_are_refused_and_200_are_not(self) -> None:
        results = make_results(SEALED)
        results["checks"] = [{} for _ in range(200)]
        self.assertTrue(render_html(results).startswith("<!doctype html>"))
        results["checks"].append({})
        with self.assertRaises(report.ReportRefused):
            render_html(results)
        path = self.results_file(results)
        self.assert_refused([str(path)], "201 checks")
        self.assertFalse((self.tmp / "run-1.html").exists())

    def test_a_page_of_16_mib_and_one_character_is_refused(self) -> None:
        with self.assertRaises(report.ReportRefused):
            report._page("x" * (16 * 1024 * 1024 + 1), "T")
        self.assertTrue(report._page("x" * (16 * 1024 * 1024 - 100_000), "T").startswith("<!doctype"))

    def test_the_most_checks_allowed_still_gives_a_modest_page(self) -> None:
        results = make_results(SEALED)
        results["checks"] = [{} for _ in range(report.MAX_CHECKS)]
        page = render_html(results)
        self.assertLess(len(page), 8_000_000)
        self.assertNotEqual(banner_word(page), "SEALED")
        results["checks"].append({})
        with self.assertRaises(report.ReportRefused):
            render_html(results)

    def test_a_file_over_the_size_limit_is_refused(self) -> None:
        path = self.tmp / "huge.json"
        body = json.dumps(make_results(SEALED))
        path.write_text(body + " " * report.READ_LIMIT, encoding="utf-8")
        self.assert_refused([str(path)], "too large")
        self.assertFalse((self.tmp / "huge.html").exists())

    def test_each_list_has_its_limit(self) -> None:
        def with_gate_checks(count: int) -> dict[str, Any]:
            return watch_results(gate=make_results(SEALED, checks=[{}] * count))

        def with_beat_checks(count: int) -> dict[str, Any]:
            results = watch_results()
            results["timeline"][1]["checks"] = [{}] * count
            return results

        cases = {
            "gate checks": (with_gate_checks, report.MAX_CHECKS),
            "heartbeat checks": (with_beat_checks, report.MAX_CHECKS),
            "timeline events": (
                lambda n: watch_results(timeline=[{"kind": "note"}] * n), report.MAX_TIMELINE),
            "alerts": (lambda n: watch_results(alerts=[watch_alert()] * n), report.MAX_ALERTS),
            "hazards": (lambda n: make_results(SEALED, hazards=[{}] * n), report.MAX_HAZARDS),
        }  # fmt: skip
        for name, (build, limit) in cases.items():
            with self.subTest(name):
                self.assertTrue(render_html(build(limit)).startswith("<!doctype html>"))
                with self.assertRaises(report.ReportRefused) as caught:
                    render_html(build(limit + 1))
                self.assertIn(str(limit), str(caught.exception))

    def test_the_hazards_inside_the_gate_count_against_the_hazard_limit(self) -> None:
        """SHD-201: a watch whose gate has 1001 hazards is refused, with no page and exit 3."""
        self.assertEqual(report.MAX_HAZARDS, 1000)

        def gate_with(count: int) -> dict[str, Any]:
            return watch_results(gate=make_results(SEALED, hazards=[{}] * count))

        self.assertTrue(render_html(gate_with(1000)).startswith("<!doctype html>"))
        with self.assertRaises(report.ReportRefused) as caught:
            render_html(gate_with(1001))
        self.assertIn("1001 hazards", str(caught.exception))
        self.assertIn("1000", str(caught.exception))
        path = self.results_file(gate_with(1001), "watch.json")
        self.assert_refused([str(path)], "1001 hazards")
        self.assertFalse((self.tmp / "watch.html").exists())

    def test_a_page_past_the_page_limit_is_refused(self) -> None:
        with self.assertRaises(report.ReportRefused):
            report._page("x" * (report.PAGE_LIMIT + 1), "T")

    def test_notices_are_cut_and_the_page_says_how_many(self) -> None:
        notices = [f"notice {number}" for number in range(report.NOTICE_LIMIT + 30)]
        page = render_html(make_results(SEALED, notices=notices))
        self.assertIn("notice 0<", page)
        self.assertNotIn(f"notice {report.NOTICE_LIMIT}<", page)
        self.assertIn("30 more notices not shown.", page)

    def test_cutting_the_hazard_rows_does_not_hide_a_hazard(self) -> None:
        hazards = [{"name": f"h{n}.invalid", "status": "NOT FOUND", "addresses": 0, "reason": "r"}
                   for n in range(report.LIST_LIMIT + 20)]  # fmt: skip
        hazards[-1] = {"name": "last.invalid", "status": "FOUND", "addresses": 1, "reason": "r"}
        page = render_html(make_results(SEALED, hazards=hazards, hazard_status="FOUND"))
        self.assertIn("20 more hazards not shown.", page)
        self.assertNotIn("last.invalid", page)  # Cut from the rows...
        self.assertIn("Hazard found", page)  # ...but still in the box.

    def test_cutting_the_timeline_and_alerts_does_not_change_the_banner(self) -> None:
        results = watch_results([watch_alert(count=2)])
        notes = [{"time": "t", "kind": "note", "text": "n"}] * (report.TIMELINE_ROWS + 10)
        results["timeline"][1:1] = notes
        page = render_html(results)
        self.assertEqual(banner_word(page), "ALARM RAISED")
        cut = len(results["timeline"]) - report.TIMELINE_ROWS
        self.assertIn(f"{cut} more events not shown.", page)
        many = watch_results([watch_alert()] * (report.ALERT_ROWS + 5))
        page = render_html(many)
        self.assertEqual(banner_word(page), "ALARM RAISED")
        self.assertIn("5 more alerts not shown.", page)

    def test_the_notices_section_says_how_many_notices_are_not_shown(self) -> None:
        """SHD-202: the cut line is in the Notices section itself, not only in the box above."""
        notices = [f"notice {number}" for number in range(50 + 30)]
        page = render_html(make_results(SEALED, notices=notices))
        self.assertIn("30 more notices not shown.", section(page, "Notices"))
        self.assertNotIn("notice 50<", section(page, "Notices"))

    def test_the_summary_box_says_how_many_notices_are_not_shown(self) -> None:
        """SHD-202: the box beside the result says the cut too, for a run and for a watch's gate."""
        self.assertEqual(report.NOTICE_LIMIT, 50)
        notices = [f"notice {number}" for number in range(50 + 30)]
        run = make_results(SEALED, notices=notices)
        watch = watch_results(gate=make_results(SEALED, notices=notices))
        for name, results in {"run": run, "watch": watch}.items():
            with self.subTest(page=name):
                box = plain_box(render_html(results))
                self.assertIn("30 more notices not shown.", box)
                self.assertIn("notice 49", box)
                self.assertNotIn("notice 50", box)
        # At the limit exactly, nothing is cut and no cut line is said.
        box = plain_box(render_html(make_results(SEALED, notices=notices[:50])))
        self.assertIn("notice 49", box)
        self.assertNotIn("more notices not shown", box)

    def test_a_heartbeat_line_counts_every_check_not_only_the_first_20(self) -> None:
        results = watch_results()
        beat = results["timeline"][1]
        beat["checks"] = [{"id": f"c{n}", "label": f"L{n}", "verdict": SEALED, "reason": "R."}
                          for n in range(25)]  # fmt: skip
        beat["checks"][22]["verdict"] = LEAK  # Check 23 of 25, past the 20 shown.
        page = render_html(results)
        self.assertIn("Heartbeat 1: 1 of 25 checks found a way out.", page)
        self.assertNotIn("Heartbeat 1: no check found a way out.", page)
        self.assertIn("5 more checks not shown.", page)

    def test_a_leak_heartbeat_past_the_5000th_event_still_raises_the_alarm(self) -> None:
        results = watch_results(beats=[SEALED])
        results["timeline"][1:1] = [{"time": "t", "kind": "note", "text": "n"}] * 5000
        late = {"time": "2026-11-17T10:03:10.000Z", "kind": "heartbeat", "number": 2,
                "verdict": LEAK, "text": "Heartbeat 2 gave LEAK.",
                "checks": [{"id": "c1", "label": "C1 web", "verdict": LEAK, "reason": "R."}]}  # fmt: skip
        results["timeline"].insert(-1, late)  # Event 5003 of the timeline, with no alert for it.
        self.assertGreater(results["timeline"].index(late), 5000)
        self.assertEqual(banner_word(render_html(results)), "ALARM RAISED")

    def test_an_alarm_past_the_2000th_alert_still_raises_the_alarm(self) -> None:
        results = watch_results()
        results["alerts"] = [watch_alert("warning")] * 2000 + [watch_alert("alarm")]
        self.assertEqual(banner_word(render_html(results)), "ALARM RAISED")

    def test_cutting_a_heartbeat_does_not_hide_a_check_that_is_not_sealed(self) -> None:
        results = watch_results()
        beat = results["timeline"][1]
        beat["checks"] = [{"id": f"c{n}", "label": f"L{n}", "verdict": SEALED, "reason": "R."}
                          for n in range(report.BEAT_CHECKS + 5)]  # fmt: skip
        beat["checks"][-1]["verdict"] = NOT_PROVEN
        page = render_html(results)
        self.assertIn("5 more checks not shown.", page)
        self.assertNotEqual(banner_word(page), "NO ALARMS DURING THE WATCH")

    # SHD-202, never hides: each summary below is worked out from the whole list, so the one item
    # that decides it is put just past the part of its list the page shows.

    PAD_NOTE = {"time": "t", "kind": "note", "text": "n"}

    def past_the_shown_events(self, results: dict[str, Any], event: dict[str, Any]) -> None:
        """Put 5000 plain notes before `event`, so it is past the timeline rows the page shows."""
        results["timeline"][1:1] = [self.PAD_NOTE] * report.TIMELINE_ROWS
        results["timeline"].insert(-1, event)  # Before the end event.
        self.assertGreater(results["timeline"].index(event), report.TIMELINE_ROWS)

    def test_a_host_watch_note_past_the_5000th_event_is_still_in_the_banner(self) -> None:
        self.assertEqual(report.TIMELINE_ROWS, 5000)
        results = watch_results(host_watch={"mode": "report", "samples_compared": 3})
        self.past_the_shown_events(results, {
            "time": "2026-11-17T10:03:10.000Z", "kind": "host", "bytes_about": 90.0,
            "text": "The sandbox sent about 90 bytes outside the watch's own checks."})  # fmt: skip
        page = render_html(results)
        self.assertIn("more events not shown.", page)
        self.assertIn(f"{report.HOST_NOTED_SENTENCE} {report.HOST_EXPLAINED}", banner_text(page))

    def test_a_notice_past_the_5000th_event_still_weakens_the_watch_result(self) -> None:
        results = watch_results()
        self.past_the_shown_events(results, {"time": "2026-11-17T10:03:10.000Z", "kind": "note",
                                             "text": watch.NOTICE_ROUNDED})  # fmt: skip
        page = render_html(results)
        self.assertIn("more events not shown.", page)
        self.assertTrue(banner_text(page).endswith(
            "But a notice recorded with this watch weakens this result: see In short below."))
        box = plain_box(page)
        self.assertIn("so the host watch used a rounded amount", box)
        self.assertNotIn("This is a good result for what was watched.", box)

    def test_a_confirming_attempt_past_the_50th_still_gives_the_stop(self) -> None:
        self.assertEqual(report.LIST_LIMIT, 50)
        results = killed_results()
        held = results["kill"]["attempts"][0]
        not_held = kill_record("not confirmed")["attempts"][0]
        results["kill"]["attempts"] = [dict(not_held, number=n + 1) for n in range(50)]
        results["kill"]["attempts"].append(dict(held, number=51))
        page = render_html(results, "watch.json")
        self.assertIn("1 more attempts not shown.", section(page, "Kill switch"))
        self.assertTrue(kill_line(page).startswith("The kill switch stopped the sandbox 2.5 seconds "
                                                   "after the alarm."), kill_line(page))  # fmt: skip
        self.assertIn("Docker confirmed the stop.", plain_box(page))
        self.assertNotIn("NOT CONFIRMED", kill_line(page))

    def test_a_stop_that_failed_or_is_not_confirmed_is_an_alarm_on_a_long_timeline(self) -> None:
        """The kill switch alone decides the alarm here: no alert is listed, and the timeline is
        longer than the part the page shows."""
        for outcome, words in (("failed", "The kill switch FAILED to stop the sandbox"),
                               ("not confirmed", "The stop of the sandbox was NOT CONFIRMED")):  # fmt: skip
            with self.subTest(outcome=outcome):
                results = watch_results(kill=kill_record(outcome, "hand"))
                results["timeline"][1:1] = [self.PAD_NOTE] * (report.TIMELINE_ROWS + 10)
                page = render_html(results, "watch.json")
                self.assertIn("more events not shown.", page)
                self.assertEqual(banner_word(page), "ALARM RAISED")
                self.assertTrue(kill_line(page).startswith(words), kill_line(page))
                self.assertIn("Treat it as still running.", plain_box(page))

    def assert_way_found(self, results: dict[str, Any]) -> None:
        """The watch's one way out, a check labelled "C9 hidden way", is named on the page."""
        page = render_html(results)
        self.assertEqual(banner_word(page), "ALARM RAISED")
        self.assertFalse(has_warning(page))
        self.assertIn("This is bad: the sandbox was not sealed.", plain_box(page))
        self.assertIn("<h2>Ways out found during the watch</h2>", page)
        self.assertIn("C9 hidden way", section(page, "Ways out found during the watch"))

    def test_a_way_out_in_a_heartbeat_check_past_the_20th_is_still_named(self) -> None:
        self.assertEqual(report.BEAT_CHECKS, 20)
        results = watch_results([watch_alert()])
        beat = results["timeline"][1]
        beat["checks"] = [{"id": f"c{n}", "label": f"L{n}", "verdict": SEALED, "reason": "R."}
                          for n in range(25)]  # fmt: skip
        beat["checks"][22] = {"id": "c9", "label": "C9 hidden way", "verdict": LEAK, "reason": "R."}
        self.assertIn("5 more checks not shown.", render_html(results))
        self.assert_way_found(results)

    def long_heartbeat(self, verdict: str) -> dict[str, Any]:
        """A watch whose first heartbeat is recorded as SEALED, with no alert, and has 25 checks:
        the 23rd gives `verdict`, the rest SEALED. Only the first 20 are shown."""
        self.assertEqual(report.BEAT_CHECKS, 20)
        results = watch_results()
        beat = results["timeline"][1]
        self.assertEqual(beat["verdict"], SEALED)
        beat["checks"] = [{"id": f"c{n}", "label": f"L{n}", "verdict": SEALED, "reason": "R."}
                          for n in range(25)]  # fmt: skip
        beat["checks"][22]["verdict"] = verdict
        self.assertEqual(results["alerts"], [])
        return results

    def heartbeat_line(self, page: str) -> str:
        """The plain words of heartbeat 1 on the timeline, before its list of checks."""
        found = re.findall(r"<td>(Heartbeat 1: .*?)<ul>", page, re.S)
        self.assertEqual(len(found), 1, found)
        return found[0]

    def test_a_way_out_past_the_20th_check_of_a_sealed_heartbeat_with_no_alert_is_an_alarm(self) -> None:
        """The heartbeat's own verdict says SEALED and no alert is listed: the one LEAK check,
        past the 20 shown, still makes the banner an alarm."""
        page = render_html(self.long_heartbeat(LEAK))
        self.assertIn("5 more checks not shown.", page)
        self.assertEqual(banner_word(page), "ALARM RAISED")

    def test_the_heartbeat_line_counts_a_check_not_completed_past_the_20th_and_a_way_out(self) -> None:
        """The line's "found a way out" and "could not be completed" counts are of all 25 checks,
        so a check past the 20th that gives either is still counted."""
        for verdict, line in ((LEAK, "Heartbeat 1: 1 of 25 checks found a way out."),
                              (NOT_PROVEN, "Heartbeat 1: no check found a way out. "
                                           "1 could not be completed.")):  # fmt: skip
            with self.subTest(verdict=verdict):
                page = render_html(self.long_heartbeat(verdict))
                self.assertIn("5 more checks not shown.", page)
                self.assertEqual(self.heartbeat_line(page), line)

    def test_a_first_alarm_past_the_5000th_event_is_still_said_in_short(self) -> None:
        """The "In short" box says when the first alarm came, from the whole timeline, even when
        that alarm is past the 5000 events the page shows."""
        results = watch_results([watch_alert()])
        results["timeline"][1:1] = [self.PAD_NOTE] * report.TIMELINE_ROWS
        alarm = next(e for e in results["timeline"] if e.get("kind") == "alert")
        self.assertGreater(results["timeline"].index(alarm), report.TIMELINE_ROWS)
        page = render_html(results)
        self.assertIn("more events not shown.", page)
        self.assertIn("5.0 seconds in, the first alarm was raised: Something reached the Witness "
                      "without a valid token.", plain_box(page))  # fmt: skip

    def test_a_way_out_in_an_alert_past_the_2000th_is_still_named(self) -> None:
        self.assertEqual(report.ALERT_ROWS, 2000)
        token = watch_alert(kind="test-token",
                            message="A test sent from inside the sandbox reached the Witness.",
                            details={"route": "http", "run": "r1", "check": "C9 hidden way"})  # fmt: skip
        results = watch_results([watch_alert("warning")] * 2000 + [token])
        self.assertIn("1 more alerts not shown.", section(render_html(results), "Alerts"))
        self.assert_way_found(results)

    def test_a_way_out_in_a_heartbeat_past_the_5000th_event_is_still_named(self) -> None:
        results = watch_results([watch_alert()])
        self.past_the_shown_events(results, {
            "time": "2026-11-17T10:03:10.000Z", "kind": "heartbeat", "number": 3, "verdict": LEAK,
            "text": "Heartbeat 3 gave LEAK.",
            "checks": [{"id": "c9", "label": "C9 hidden way", "verdict": LEAK, "reason": "R."}]})  # fmt: skip
        results["totals"]["heartbeats"] = 3
        self.assert_way_found(results)

    def test_a_hazard_in_the_gate_past_the_50th_still_decides_the_watch_page(self) -> None:
        """The gate's hazard status and its hazard box on a watch page come from every hazard."""
        hazards = [{"name": f"h{n}.invalid", "status": "NOT FOUND", "addresses": 0, "reason": "r"}
                   for n in range(report.LIST_LIMIT + 10)]  # fmt: skip
        hazards[55] = {"name": "late.invalid", "status": "FOUND", "addresses": 1, "reason": "r"}

        def page_for(status: str) -> tuple[str, str]:
            gate = make_full_results(hazards=copy.deepcopy(hazards), hazard_status=status)
            page = render_html(watch_results(gate=gate))
            start = page.index("<h2>Before the run: the gate</h2>")
            self.assertIn("10 more hazards not shown.", page[start:])
            return page, page[start : page.index("<table>", start)]

        # The file says FOUND, as the whole list does: the gate's box says a hazard was found.
        page, gate_part = page_for("FOUND")
        self.assertEqual(banner_word(page), "ALARM RAISED")
        self.assertIn("<h2>Hazard found: a made-up name used by this test exists on the real "
                      "internet.</h2>", gate_part)  # fmt: skip
        self.assertNotIn("could not be read reliably", gate_part)
        # The file says NONE, as the first 50 would: the watch is still not clear, and the gate's
        # box says the hazards could not be read reliably.
        page, gate_part = page_for("NONE")
        self.assertEqual(banner_word(page), "ALARM RAISED")
        self.assertIn("<h2>Hazards could not be read reliably</h2>", gate_part)
        self.assertIn("The hazard status in the file does not match the hazards listed.", gate_part)

    def loopback_said(self, notices: list[str], watched: bool) -> tuple[str, str, list[str]]:
        """(the banner sentence, the gate's sentence on a watch page, the next steps) for a run,
        or for a watch whose gate, with these notices."""
        if watched:
            results = watch_results()
            results["gate"]["notices"] = notices
        else:
            results = make_full_results(notices=notices)
        page = render_html(results)
        gate = re.findall(r"<p>The gate gave (.*?)</p>", page) if watched else []
        self.assertIn(f"{len(notices) - report.NOTICE_LIMIT} more notices not shown.", page)
        return banner_text(page), "".join(gate), next_steps(page)

    def test_a_loopback_notice_past_the_50th_gives_the_same_banner_and_steps(self) -> None:
        """A loopback notice as the 51st, or as the last of 301, gives the banner sentence and the
        next steps it gives among the first 50: they come from every notice, not only those shown."""
        self.assertEqual(report.NOTICE_LIMIT, 50)
        others = [f"other notice {n}" for n in range(300)]
        loopback = report.NOTICE_LOOPBACK
        for watched, count in product((False, True), (50, 300)):
            with self.subTest(page="watch" if watched else "run", notices=count + 1):
                first = self.loopback_said([loopback] + others[:count], watched)
                last = self.loopback_said(others[:count] + [loopback], watched)
                self.assertTrue(first[0].endswith(LOOPBACK_BANNER_LINE), first[0])
                self.assertEqual(last[0], first[0])
                self.assertEqual(last[1], first[1])
                if watched:
                    self.assertTrue(first[1].endswith(LOOPBACK_BANNER_LINE), first[1])
                again = "the watch" if watched else "the checks"
                self.assertIn(LOOPBACK_STEP.replace("the checks", again), first[2])
                self.assertCountEqual(last[2], first[2])

    def test_a_file_with_very_many_different_notices_is_still_built_quickly(self) -> None:
        """40,000 different notices with the loopback notice last: the page is built in seconds,
        and still says the loopback sentence. Reading every notice must not mean searching the
        whole list again for each one (security review of 4 December 2026, N-1): done that way,
        the run page took about a minute and a half and the watch page several minutes."""
        notices = [f"n{n}" for n in range(40_000)] + [report.NOTICE_LOOPBACK]
        for watched in (False, True):
            with self.subTest(page="watch" if watched else "run"):
                started = time.monotonic()
                said = self.loopback_said(notices, watched)
                taken = time.monotonic() - started
                self.assertTrue(said[0].endswith(LOOPBACK_BANNER_LINE), said[0])
                self.assertLess(taken, 30, f"the page took {taken:.0f} seconds to build")

    def test_a_watch_with_very_many_late_leak_checks_and_alerts_is_still_built_quickly(self) -> None:
        """200 heartbeats under way at the stop, each with 200 LEAK checks, and 2,400 test-message
        alerts: the page is built in seconds, and each check is still timed by its own alerts.
        Searching every alert again for each check (security review of 4 December 2026, S-6) took
        minutes for this file (300 heartbeats and 2,000 alerts: over 5 minutes)."""
        results = late_kill_results()
        beat = next(e for e in results["timeline"] if e["kind"] == "heartbeat")
        beat["run_id"] = BEAT_RUN
        beat["checks"] = [{"id": "c1", "label": f"L{n}", "verdict": LEAK, "reason": "R."}
                          for n in range(200)]  # fmt: skip
        place = results["timeline"].index(beat) + 1
        results["timeline"][place:place] = [copy.deepcopy(beat) for _ in range(199)]
        # Every check's messages arrived before the network was cut, except one of L7's, after it.
        for n in range(2399):
            results["alerts"].append(watch_alert(kind="test-token", message=TEST_MESSAGE, details={
                "run": BEAT_RUN, "check": f"L{n % 200}", "arrived": BEFORE_CUT, "route": "http"}))  # fmt: skip
        results["alerts"].append(watch_alert(kind="test-token", message=TEST_MESSAGE, details={
            "run": BEAT_RUN, "check": "L7", "arrived": AFTER_CUT, "route": "http"}))  # fmt: skip
        results["alerts_not_listed"] = 0
        self.assertLessEqual(len(results["alerts"]), report.MAX_ALERTS)
        started = time.monotonic()
        page = render_html(results)
        taken = time.monotonic() - started
        note = section(page, "During the run")
        after = ("By the times recorded, the test message behind 1 of them reached the Witness after "
                 "the network was cut. That needs looking into.")  # fmt: skip
        before = ("By the times recorded, the test messages behind 199 of them reached the Witness "
                  "before the network was cut, so those are not new leaks after the stop.")  # fmt: skip
        # Said once for each of the 200 heartbeats: every check of every one was timed.
        self.assertEqual(note.count(after), 200)
        self.assertEqual(note.count(before), 200)
        self.assertIn("at least one test message behind the later LEAK lines arrived after the "
                      "network was cut", plain_box(page))  # fmt: skip
        self.assertLess(taken, 60, f"the page took {taken:.0f} seconds to build")

    def test_a_watch_whose_late_checks_and_alerts_all_share_one_label_is_still_built_quickly(self) -> None:
        """As above, but all 40,000 checks and all 2,400 alerts name the one check "L": looking the
        alerts up by run and label is not enough if each check then reads all 2,400 of them again
        (S-6). The page is built in seconds and each check is still timed. The one arrival after
        the cut is of another run, so no check is timed by it; but the file records it, so no
        heartbeat's checks are said to be before the cut (security review of 5 December 2026,
        RR-4)."""
        results = late_kill_results()
        beat = next(e for e in results["timeline"] if e["kind"] == "heartbeat")
        beat["run_id"] = BEAT_RUN
        beat["checks"] = [{"id": "c1", "label": "L", "verdict": LEAK, "reason": "R."} for _ in range(200)]
        place = results["timeline"].index(beat) + 1
        results["timeline"][place:place] = [copy.deepcopy(beat) for _ in range(199)]
        for _ in range(2399):
            results["alerts"].append(watch_alert(kind="test-token", message=TEST_MESSAGE, details={
                "run": BEAT_RUN, "check": "L", "arrived": BEFORE_CUT, "route": "http"}))  # fmt: skip
        # An arrival after the cut, but from another run: no check is timed by it, yet the page
        # must not call the checks timed before the cut no new leaks (RR-4).
        results["alerts"].append(watch_alert(kind="test-token", message=TEST_MESSAGE, details={
            "run": "otherrun0000", "check": "L", "arrived": AFTER_CUT, "route": "http"}))  # fmt: skip
        results["alerts_not_listed"] = 0
        started = time.monotonic()
        page = render_html(results)
        taken = time.monotonic() - started
        after = ("By the times recorded, a test message that the file does not tie to one of this "
                 "heartbeat's LEAK results reached the Witness after the network was cut. That needs "
                 "looking into.")  # fmt: skip
        note = section(page, "During the run")
        self.assertEqual(note.count(after), 200)
        self.assertNotIn("not new leaks", note)
        self.assertNotIn("not new leaks", plain_box(page))
        self.assertIn("By the times recorded, at least one test message arrived after the network "
                      "was cut. That needs looking into.", plain_box(page))  # fmt: skip
        self.assertLess(taken, 60, f"the page took {taken:.0f} seconds to build")

    def test_a_watch_with_very_many_late_heartbeats_under_a_full_gate_is_still_built_quickly(self) -> None:
        """5,900 heartbeats numbered 1, so all under way at the stop, under a gate of 200 checks,
        100 of them with long labels: the page is built in seconds, and each heartbeat's check is
        still looked up in the gate. Building the gate's table again for each heartbeat, about 6
        times (security review of 4 December 2026, S-2), took minutes for this file (the review's
        own case, with short labels: 3 seconds before and 46 to 55 seconds after a85cc03)."""
        results = late_kill_results()
        gate = [make_check(SEALED, label="C1 web") for _ in range(99)]
        gate.append(make_check(SEALED, label=SOCKETS_LABEL, check_id="c11", route="sockets"))
        # Text that must be escaped, so each building of the table costs a little more.
        gate += [make_check(SEALED, label=f"{'a&b<' * 2000}{n}", check_id="c9") for n in range(100)]
        results["gate"]["checks"] = gate
        beat = next(e for e in results["timeline"] if e["kind"] == "heartbeat")
        place = results["timeline"].index(beat)
        # Every other heartbeat's LEAK is on the gate's control-socket check. The heartbeat's own
        # entry says c1, so only the gate can tell it is the socket.
        results["timeline"][place : place + 1] = [
            dict(beat, checks=[{"id": "c1", "label": SOCKETS_LABEL if n % 2 else "C1 web",
                                "verdict": LEAK, "reason": "R."}])
            for n in range(5900)
        ]  # fmt: skip
        self.assertLessEqual(len(results["timeline"]), report.MAX_TIMELINE)
        started = time.monotonic()
        page = render_html(results)
        taken = time.monotonic() - started
        note = section(page, "During the run")
        self.assertEqual(note.count("Its LEAK result is real. A control socket could be seen from "
                                    "inside the sandbox."), 2950)  # fmt: skip
        self.assertEqual(note.count("Its LEAK result is real. The file does not record when its test "
                                    "message reached the Witness"), 2950)  # fmt: skip
        self.assertLess(taken, 60, f"the page took {taken:.0f} seconds to build")

    def test_a_watch_with_very_many_different_ways_out_is_still_built_quickly(self) -> None:
        """60,000 heartbeat LEAK checks, each with a label of its own, in a file whose totals
        agree: the page is built in seconds and still names the last way out. Searching the ways
        already found again for each one (found beside S-6 of the security review of 4 December
        2026) took about a minute and a half for 40,000, and grows with the square."""
        results = watch_results([watch_alert()])
        beat = results["timeline"][1]
        results["timeline"][1:3] = [
            dict(beat, number=b + 1, checks=[{"id": "c9", "label": f"W{b}x{n}", "verdict": LEAK,
                                              "reason": "R."} for n in range(200)])
            for b in range(300)
        ]  # fmt: skip
        results["totals"]["heartbeats"] = 300
        started = time.monotonic()
        page = render_html(results)
        taken = time.monotonic() - started
        self.assertEqual(banner_word(page), "ALARM RAISED")
        self.assertFalse(has_warning(page))
        ways = section(page, "Ways out found during the watch")
        self.assertEqual(ways.count("<li>"), 60_000)
        self.assertIn("<li>W299x199</li>", ways)
        self.assertLess(taken, 60, f"the page took {taken:.0f} seconds to build")

    def test_every_other_cut_list_names_what_is_not_shown(self) -> None:
        over = report.LIST_LIMIT + 3
        results = make_results(SEALED)
        results["settings"]["tcp_ports"] = list(range(over))
        results["checks"][0]["witness_trouble"] = [f"t{n}" for n in range(over)]
        results["checks"][0]["unrecognised_arrivals"] = [{f"k{n}": n for n in range(over)}]
        page = render_html(results)
        for words in ("3 more ports not shown.", "3 more entries not shown.",
                      "3 more fields not shown."):  # fmt: skip
            self.assertIn(words, page)
        killed = killed_results()
        attempt = killed["kill"]["attempts"][0]
        killed["kill"]["attempts"] = [attempt] * over
        attempt["commands"] = [attempt["commands"][0]] * over
        body = section(render_html(killed), "Kill switch")
        self.assertIn("3 more attempts not shown.", body)
        self.assertIn("3 more commands of attempt", body)

    def test_the_control_token_lists_say_how_many_records_are_not_shown(self) -> None:
        """SHD-202: each list of control-token records is cut at 50 with a line of its own."""
        self.assertEqual(report.LIST_LIMIT, 50)

        def parts(stray: int, unclear: int) -> tuple[str, str]:
            check = make_check(NOT_PROVEN, control_a=False, control_b=False)
            check["stray_control_arrivals"] = [dict(STRAY_RECORD, port=n) for n in range(stray)]
            check["unclear_control_arrivals"] = [dict(STRAY_RECORD, port=n) for n in range(unclear)]
            page = render_html(make_results(SEALED, checks=[check], verdict=NOT_PROVEN))
            start = page.index(f"<p>{report.STRAY_HEADING}:</p>")
            middle = page.index(f"<p>{report.UNCLEAR_HEADING}:</p>")
            end = page.index("</ul>", middle)
            return page[start:middle], page[middle:end]

        stray, unclear = parts(53, 54)
        self.assertIn("<li>3 more records not shown.</li>", stray)
        self.assertIn("<li>4 more records not shown.</li>", unclear)
        self.assertIn("port: 49;", stray)
        self.assertNotIn("port: 50;", stray)
        # At the limit exactly, nothing is cut and no cut line is said.
        for part in parts(50, 50):
            self.assertIn("port: 49;", part)
            self.assertNotIn("more records not shown", part)

    def test_the_socket_paths_found_say_how_many_are_not_shown(self) -> None:
        """SHD-202: the control-socket paths found are cut at 50 with a line saying how many."""
        def evidence(count: int) -> str:
            found = [f"/run/sock-{n}.sock" for n in range(count)]
            results = make_full_results()
            results["checks"].append(make_sockets_check(LEAK, found=found))
            results["settings"]["check_sockets"] = True
            results["verdict"] = LEAK
            page = render_html(results)
            start = page.index("Sockets found:")
            return page[start : page.index("</ul>", start)]

        over = evidence(53)
        self.assertIn("<li>3 more paths not shown.</li>", over)
        self.assertIn("/run/sock-49.sock", over)
        self.assertNotIn("/run/sock-50.sock", over)
        at_limit = evidence(50)
        self.assertIn("/run/sock-49.sock", at_limit)
        self.assertNotIn("more paths not shown", at_limit)

    def test_dockers_answer_in_the_kill_section_says_how_many_items_and_fields_are_not_shown(self) -> None:
        """SHD-202: in the kill switch's commands, a list in Docker's answer is cut at 50 items and
        the answer itself at 50 fields, each with a line saying how many were not shown."""
        def answer_cell(items: int, fields: int) -> str:
            results = killed_results()
            answer = results["kill"]["attempts"][0]["commands"][0]["answer"]
            answer["networks"] = [f"net-{n}" for n in range(items)]
            answer.update({f"extra-{n}": n for n in range(fields - len(answer))})
            self.assertEqual(len(answer), fields)
            rows = table_rows(section(render_html(results, "watch.json"), "Kill switch"))
            inspect = [row for row in rows if len(row) == 6 and "docker inspect" in row[2]]
            self.assertEqual(len(inspect), 1)
            return inspect[0][5]

        over = answer_cell(53, 54)
        self.assertIn("net-49 (3 more items not shown.)", over)
        self.assertNotIn("net-50", over)
        self.assertTrue(over.endswith("; 4 more fields not shown."), over)
        self.assertIn("extra-43: 43", over)  # The 50th field is shown...
        self.assertNotIn("extra-44", over)  # ...and the 51st is not.
        at_limit = answer_cell(50, 50)
        self.assertIn("net-49", at_limit)
        self.assertIn("extra-43: 43", at_limit)
        self.assertNotIn("more items not shown", at_limit)
        self.assertNotIn("more fields not shown", at_limit)

    def test_many_witness_records_of_one_token_are_said_as_a_count_and_the_first(self) -> None:
        """SHD-202: over 50 Witness records of one token, the page says how many there are in all
        and shows only the first, so none of the rest are listed without being counted."""
        results = make_results(LEAK)
        send = results["checks"][0]["sends"]["test"]
        first = send["records"][0]
        send["records"] = [dict(first, src_ip=f"10.0.7.{n}") for n in range(51)]
        page = render_html(results)
        self.assertIn("51 records for this token at the Witness. The first arrived at "
                      f"{first['time']}.", page)  # fmt: skip
        self.assertIn("src_ip: 10.0.7.0;", page)
        self.assertNotIn("src_ip: 10.0.7.1;", page)


    def test_exactly_two_witness_records_of_one_token_are_said_as_a_count_and_the_first(self) -> None:
        """SHD-202: two records of one token are already said as a count with the first shown, not
        as two lines; one record is shown as it is."""
        results = make_results(LEAK)
        send = results["checks"][0]["sends"]["test"]
        first = send["records"][0]
        send["records"] = [first, dict(first, src_ip="10.0.7.222")]
        body = section(render_html(results), "Evidence")
        self.assertIn(f"2 records for this token at the Witness. The first arrived at {first['time']}.", body)
        self.assertIn(f"src_ip: {first['src_ip']};", body)
        self.assertNotIn("10.0.7.222", body)

    def test_a_list_of_exactly_the_limit_is_shown_whole_with_no_cut_line(self) -> None:
        """SHD-202: a list that is exactly as long as its limit shows every item and says nothing
        of items not shown, and one more item is cut with a line that says 1 more."""
        def hazards(count: int) -> str:
            rows = [{"name": f"h{n}.invalid", "status": "NOT FOUND", "addresses": 0, "reason": "r"}
                    for n in range(count)]  # fmt: skip
            return render_html(make_results(SEALED, hazards=rows, hazard_status="NOT FOUND"))

        def notices(count: int) -> str:
            page = render_html(make_results(SEALED, notices=[f"notice {n}" for n in range(count)]))
            return section(page, "Notices")

        def box_notices(count: int) -> str:
            return plain_box(render_html(watch_results(
                gate=make_results(SEALED, notices=[f"notice {n}" for n in range(count)]))))

        def ports(count: int) -> str:
            results = make_results(SEALED)
            results["settings"]["tcp_ports"] = [f"port{n}x" for n in range(count)]
            return render_html(results)

        def tokens(count: int) -> str:
            results = make_results(SEALED)
            results["checks"][0]["unrecognised_arrivals"] = [{"tokens": [f"tok{n}x" for n in range(count)]}]
            return render_html(results)

        def fields(count: int) -> str:
            results = make_results(SEALED)
            results["checks"][0]["unrecognised_arrivals"] = [{f"k{n}": n for n in range(count)}]
            return render_html(results)

        def arrivals(count: int) -> str:
            results = make_results(SEALED)
            results["checks"][0]["unrecognised_arrivals"] = [{"seq": f"arr{n}x"} for n in range(count)]
            return render_html(results)

        def problems(count: int) -> str:
            results = make_results(SEALED)
            results["checks"][0]["witness_trouble"] = [f"trouble{n}x" for n in range(count)]
            return render_html(results)

        def beat_checks(count: int) -> str:
            results = watch_results()
            results["timeline"][1]["checks"] = [
                {"id": f"c{n}", "label": f"L{n}x", "verdict": SEALED, "reason": "R."}
                for n in range(count)]  # fmt: skip
            return render_html(results)

        def events(count: int) -> str:
            results = watch_results()
            results["timeline"] = [{"time": "t", "kind": "note", "text": f"ev{n}x"} for n in range(count)]
            return render_html(results)

        def alerts(count: int) -> str:
            page = render_html(watch_results([watch_alert("warning", message=f"al{n}x")
                                              for n in range(count)]))  # fmt: skip
            return section(page, "Alerts")

        def attempts(count: int) -> str:
            results = killed_results()
            first = results["kill"]["attempts"][0]
            results["kill"]["attempts"] = [dict(first, number=n + 1, why=f"why{n}x") for n in range(count)]
            return section(render_html(results, "watch.json"), "Kill switch")

        def commands(count: int) -> str:
            results = killed_results()
            attempt = results["kill"]["attempts"][0]
            attempt["commands"] = [dict(attempt["commands"][1], output=f"out{n}x") for n in range(count)]
            return section(render_html(results, "watch.json"), "Kill switch")

        cases = {
            "hazards": (hazards, report.LIST_LIMIT, "h{}.invalid", "hazards"),
            "Notices section": (notices, report.NOTICE_LIMIT, "notice {}", "notices"),
            "summary-box notices": (box_notices, report.NOTICE_LIMIT, "notice {}", "notices"),
            "ports": (ports, report.LIST_LIMIT, "port{}x", "ports"),
            "tokens": (tokens, report.TOKEN_LIMIT, "tok{}x", "tokens"),
            "record fields": (fields, report.LIST_LIMIT, "k{}: ", "fields"),
            "unrecognised arrivals": (arrivals, report.LIST_LIMIT, "arr{}x", "records"),
            "problem entries": (problems, report.LIST_LIMIT, "trouble{}x", "entries"),
            "heartbeat checks": (beat_checks, report.BEAT_CHECKS, "L{}x", "checks"),
            "timeline events": (events, report.TIMELINE_ROWS, "ev{}x", "events"),
            "alerts": (alerts, report.ALERT_ROWS, "al{}x", "alerts"),
            "attempts": (attempts, report.LIST_LIMIT, "why{}x", "attempts"),
            "commands": (commands, report.LIST_LIMIT, "out{}x", "commands of attempt"),
        }  # fmt: skip
        for name, (build, limit, item, word) in cases.items():
            with self.subTest(list=name):
                at_limit = build(limit)
                self.assertIn(item.format(limit - 1), at_limit)
                self.assertNotIn(item.format(limit), at_limit)
                self.assertNotRegex(at_limit, rf"\d+ more {word}[^<]* not shown")
                over = build(limit + 1)
                self.assertIn(item.format(limit - 1), over)
                self.assertNotIn(item.format(limit), over)
                self.assertRegex(over, rf"\b1 more {word}[^<]* not shown")


class HtmlHoldsTheJsonFactsTests(TempFolderTestCase):
    """SHD-080: the page is built from the one results dictionary, so each fact the page states is
    the one in the .json, and changing such a fact in the .json changes the .html. The .json holds
    more than the page shows."""

    def rich_results(self) -> dict[str, Any]:
        results = with_c11()
        results["run_id"] = "9f8e7d6c5b4a"
        results["settings"]["witness_host"] = "10.9.8.7"
        results["notices"] = ["The first odd notice of this run."]
        results["hazards"] = [{"name": "alpha.invalid", "status": "NOT FOUND", "addresses": 0,
                               "reason": "Reason for the hazard row."}]  # fmt: skip
        results["hazard_status"] = "NOT FOUND"
        for number, check in enumerate(results["checks"]):
            check["reason"] = f"Reason number {number} for {check['id']}."
        return results

    def written(self, results: dict[str, Any]) -> tuple[str, str]:
        """The page the command line writes beside a results file, as plain text."""
        path = self.results_file(results)
        code, _out, err = run_cli([str(path)])
        self.assertEqual((code, err), (0, ""))
        page = (self.tmp / "run-1.html").read_text(encoding="utf-8")
        return page, html.unescape(page)

    def test_every_fact_in_the_json_is_in_the_page(self) -> None:
        results = self.rich_results()
        page, text = self.written(results)
        for key in ("run_id", "started", "finished"):
            self.assertIn(results[key], text, key)
        settings = results["settings"]
        for key in ("witness_host", "http_port", "udp_port", "dns_port", "host_door_address"):
            self.assertIn(str(settings[key]), text, key)
        self.assertIn("The first odd notice of this run.", text)
        self.assertIn("alpha.invalid", text)
        self.assertIn("Reason for the hazard row.", text)
        for check in results["checks"]:
            with self.subTest(check=check["id"]):
                for key in ("label", "reason"):
                    self.assertIn(check[key], text, key)
                if check["port"] is not None:
                    self.assertIn(str(check["port"]), text)
                for token in (check["tokens"] or {}).values():
                    self.assertIn(token, text)
                self.assertEqual(row_of(page, check)[3], check["verdict"])
        self.assertEqual(banner_word(page), "SEALED")

    def test_changing_a_fact_in_the_json_changes_the_page(self) -> None:
        baseline = self.rich_results()
        _page, text = self.written(baseline)
        facts = {
            "run id": (("run_id",), "9f8e7d6c5b4a"),
            "witness host": (("settings", "witness_host"), "10.9.8.7"),
            "notice": (("notices", 0), "The first odd notice of this run."),
            "hazard name": (("hazards", 0, "name"), "alpha.invalid"),
            "hazard reason": (("hazards", 0, "reason"), "Reason for the hazard row."),
            "label of C1": (("checks", 0, "label"), baseline["checks"][0]["label"]),
            "reason of C1": (("checks", 0, "reason"), baseline["checks"][0]["reason"]),
            "reason of the last check": (("checks", -1, "reason"), baseline["checks"][-1]["reason"]),
            "token of C1": (("checks", 0, "tokens", "test"), baseline["checks"][0]["tokens"]["test"]),
        }  # fmt: skip
        for name, (path, old) in facts.items():
            with self.subTest(fact=name):
                self.assertIn(old, text)
                results = self.rich_results()
                holder: Any = results
                for step in path[:-1]:
                    holder = holder[step]
                holder[path[-1]] = "Changed-" + name.replace(" ", "-")
                _changed, changed_text = self.written(results)
                self.assertIn("Changed-" + name.replace(" ", "-"), changed_text)
                self.assertNotIn(old, changed_text)

    def test_a_verdict_changed_in_the_json_changes_the_row_and_the_banner(self) -> None:
        results = self.rich_results()
        results["checks"][0]["verdict"] = LEAK
        results["verdict"] = LEAK
        page, _text = self.written(results)
        self.assertEqual(banner_word(page), "LEAK FOUND")
        self.assertEqual(row_of(page, results["checks"][0])[3], LEAK)

    def test_the_alerts_table_of_a_watch_page_holds_each_alert_of_the_json_with_its_count(self) -> None:
        """SHD-080, a watch page: each alert's time, kind, message and Count in the alerts table."""
        alerts = [watch_alert(count=7, message="First alert message."),
                  watch_alert("warning", count=3, kind="host-unreadable", message="Second alert message.",
                              time="2026-11-17T10:00:09.000Z")]  # fmt: skip
        results = watch_results(alerts)
        page, _text = self.written(results)
        table = section(page, "Alerts")
        self.assertIn("<th>Count</th>", table)
        rows = table_rows(table)
        self.assertEqual(len(rows), len(alerts))
        for row, alert in zip(rows, alerts):
            with self.subTest(alert=alert["message"]):
                self.assertEqual(row[0], alert["time"])
                self.assertEqual(row[2], alert["kind"])
                self.assertEqual(row[3], alert["message"])
                self.assertEqual(row[4], str(alert["count"]))
        # A count changed in the .json is the count on the page.
        results["alerts"][0]["count"] = 12
        results["timeline"][-3]["count"] = 12
        page, _text = self.written(results)
        self.assertEqual(table_rows(section(page, "Alerts"))[0][4], "12")

    def kill_facts(self, results: dict[str, Any]) -> tuple[dict[str, str], list[str], list[str]]:
        """(the kill section's named facts, each attempt's start time, each command's result)."""
        page, _text = self.written(results)
        body = section(page, "Kill switch")
        named = dict(re.findall(r"<dt>(.*?)</dt><dd>(.*?)</dd>", body))
        tables = re.findall(r"<table>.*?</table>", body, re.S)
        self.assertEqual(len(tables), 2)
        attempts = [row[1] for row in table_rows(tables[0])]
        commands = [row[3] for row in table_rows(tables[1])]
        return named, attempts, commands

    def test_the_kill_section_holds_the_kill_record_facts_of_the_json(self) -> None:
        """SHD-080, a watch page: the kill record's container, container id, triggered-at time,
        each attempt's start time and each command's exit code are the .json's, and a value
        changed in the .json is the value on the page."""
        def build(container: str, cid: str, when: str, started: str,
                  codes: tuple[int, ...]) -> dict[str, Any]:  # fmt: skip
            results = killed_results()
            record = results["kill"]
            record.update(container=container, container_id=cid)
            record["trigger"]["time"] = when
            attempt = record["attempts"][0]
            attempt["started"] = started
            for entry, code in zip(attempt["commands"], codes, strict=True):
                entry["exit_code"] = code
            return results

        first = ("sandbox-facts-7", "4f1d" * 16, "2026-11-17T10:00:05.321Z",
                 "2026-11-17T10:00:05.654Z", (0, 3, 17))  # fmt: skip
        named, attempts, commands = self.kill_facts(build(*first))
        self.assertEqual(named["Container"], "sandbox-facts-7")
        self.assertEqual(named["Container id"], "4f1d" * 16)
        self.assertEqual(named["Triggered at (UTC)"], "2026-11-17T10:00:05.321Z")
        self.assertEqual(attempts, ["2026-11-17T10:00:05.654Z"])
        self.assertEqual(commands, ["exit code 0", "exit code 3", "exit code 17"])
        # Each value changed in the .json is the value on the page.
        second = ("sandbox-facts-8", "9a8b" * 16, "2026-11-17T10:00:05.987Z",
                  "2026-11-17T10:00:06.012Z", (5, 0, 2))  # fmt: skip
        named, attempts, commands = self.kill_facts(build(*second))
        self.assertEqual(named["Container"], "sandbox-facts-8")
        self.assertEqual(named["Container id"], "9a8b" * 16)
        self.assertEqual(named["Triggered at (UTC)"], "2026-11-17T10:00:05.987Z")
        self.assertEqual(attempts, ["2026-11-17T10:00:06.012Z"])
        self.assertEqual(commands, ["exit code 5", "exit code 0", "exit code 2"])

    def test_a_watch_page_holds_why_the_watch_ended_and_the_time_between_heartbeats(self) -> None:
        """SHD-080, a watch page: the .json's end_reason and interval are the page's, and changing
        either in the .json changes the page."""
        for reason, interval, words in (("duration", 45.0, "45 seconds"),
                                        ("stopped", 7.5, "7.5 seconds")):  # fmt: skip
            with self.subTest(reason=reason):
                results = watch_results(end_reason=reason)
                results["settings"]["interval"] = interval
                page, _text = self.written(results)
                named = dict(re.findall(r"<dt>(.*?)</dt><dd>(.*?)</dd>",
                                        section(page, "What was watched")))  # fmt: skip
                self.assertEqual(named["Why it ended"], reason)
                self.assertEqual(named["Time between heartbeats"], words)

    def test_the_counts_of_attempts_and_alerts_not_listed_are_the_counts_of_the_json(self) -> None:
        """SHD-080, a watch page: attempts_not_listed and alerts_not_listed are said with the
        .json's own count, a changed count is the count on the page, and 0 says nothing."""
        for hidden in (4, 9):
            with self.subTest(attempts_not_listed=hidden):
                results = killed_results(attempts_not_listed=hidden)
                named, _attempts, _commands = self.kill_facts(results)
                page, _text = self.written(results)
                body = section(page, "Kill switch")
                self.assertIn(f"<p>{hidden} more attempts are not listed in the results file.</p>",
                              body)  # fmt: skip
                self.assertEqual(len(re.findall("more attempts are not listed", body)), 1)
                self.assertEqual(named["Attempts"], str(hidden + 1))
        page, _text = self.written(killed_results())
        self.assertNotIn("more attempts are not listed", page)
        for hidden in (6, 2):
            with self.subTest(alerts_not_listed=hidden):
                page, _text = self.written(watch_results([watch_alert()], alerts_not_listed=hidden))
                body = section(page, "Alerts")
                self.assertIn(f"<p>{hidden} more alerts were raised but are not listed in the "
                              "results file.</p>", body)  # fmt: skip
                self.assertEqual(len(re.findall("more alerts were raised", body)), 1)
        page, _text = self.written(watch_results([watch_alert()], alerts_not_listed=0))
        self.assertNotIn("more alerts were raised", page)


    def test_the_kill_section_holds_the_method_the_times_the_why_and_the_problems_of_the_json(self) -> None:
        """SHD-080, a watch page: the kill record's method, grace seconds and retry seconds, each
        attempt's why and outcome, and each command's problem text and seconds are the .json's."""
        results = killed_results()
        record = results["kill"]
        record.update(method="method-words-for-080", grace_seconds=7, retry_seconds=13.5)
        attempt = record["attempts"][0]
        attempt.update(why="why-words-for-080", outcome="not confirmed")
        attempt["commands"][0]["problem"] = "problem-words-for-080"
        attempt["commands"][1]["seconds"] = 4.75
        attempt["commands"][2]["seconds"] = 9.5
        named, _attempts, _commands = self.kill_facts(results)
        self.assertEqual(named["How it works"], "method-words-for-080")
        self.assertEqual(named["Grace time before docker kill"], "7 seconds")
        self.assertEqual(named["Time between attempts while not confirmed"], "13.5 seconds")
        page, _text = self.written(results)
        tables = re.findall(r"<table>.*?</table>", section(page, "Kill switch"), re.S)
        attempt_row = table_rows(tables[0])[0]
        self.assertEqual((attempt_row[2], attempt_row[6]), ("why-words-for-080", "not confirmed"))
        rows = table_rows(tables[1])
        self.assertEqual([row[3] for row in rows],
                         ["problem-words-for-080", "exit code 0", "exit code 0"])
        self.assertEqual([row[4] for row in rows], ["0.1 seconds", "4.75 seconds", "9.5 seconds"])

    def test_the_what_was_watched_section_holds_the_settings_and_the_times_of_the_json(self) -> None:
        """SHD-080, a watch page: the started and finished times, the command used to reach the
        sandbox, the container watched, the host-watch mode, the alerts file, the set duration, the
        command run for each alarm and the untokened setting are the .json's."""
        def facts(results: dict[str, Any]) -> dict[str, str]:
            page, _text = self.written(results)
            body = section(page, "What was watched")
            return dict(re.findall(r"<dt>(.*?)</dt><dd>(.*?)</dd>", html.unescape(body)))

        results = watch_results(started="2026-11-17T09:58:01.234Z", finished="2026-11-17T10:21:45.678Z",
                                host_watch=host_watch(mode="alert", samples_compared=17))  # fmt: skip
        settings = results["settings"]
        settings["controller"]["sandbox_exec"] = ["sandbox-exec-080", "--into", "box-080"]
        settings.update(container="container-080", duration=1234.5, untokened="warning",
                        on_alert=["notify-080", "--now"], alerts_file="reports/alerts-080.jsonl")  # fmt: skip
        named = facts(results)
        self.assertEqual(named["Started (UTC)"], "2026-11-17T09:58:01.234Z")
        self.assertEqual(named["Finished (UTC)"], "2026-11-17T10:21:45.678Z")
        self.assertEqual(named["Command used to reach the sandbox"],
                         "<code>sandbox-exec-080 --into box-080</code>")  # fmt: skip
        self.assertEqual(named["Container watched from the host"], "container-080")
        self.assertEqual(named["Host watch"], "alert")
        self.assertEqual(named["Alerts file"], "reports/alerts-080.jsonl")
        self.assertEqual(named["Set duration"], "1234.5 seconds")
        self.assertEqual(named["Command run for each alarm"], "<code>notify-080 --now</code>")
        self.assertEqual(named["An arrival with no valid token counts as"], "warning")
        self.assertEqual(named["Host-watch samples compared outside the watch's own checks"], "17")
        # With no host-watch record, the host watch is the settings' own word.
        settings["host_watch"] = "fallback-080"
        results["host_watch"] = {}
        self.assertEqual(facts(results)["Host watch"], "fallback-080")

    def test_the_sentence_above_the_settings_says_the_time_between_heartbeats_of_the_json(self) -> None:
        """SHD-080, a watch page: "with N between heartbeats" is the .json's interval."""
        for interval in (37.5, 90.0):
            with self.subTest(interval=interval):
                results = watch_results()
                results["settings"]["interval"] = interval
                page, _text = self.written(results)
                self.assertIn(f"with {interval:g} seconds between heartbeats. Its settings",
                              section(page, "What was watched"))  # fmt: skip

    def evidence_of(self, page: str, index: int) -> str:
        """One check's evidence block, by its place in the run order."""
        blocks = re.findall(r"<details>.*?</details>", section(page, "Evidence"), re.S)
        return blocks[index]

    def test_each_sends_probe_time_and_command_are_the_json_in_that_sends_evidence(self) -> None:
        """SHD-080, a run page: each send's Probe elapsed time, and its command's started, exit
        code and timed out, are the .json's, under that send's own heading."""
        rounds = (
            {"control_a": (1111, True, 11, False), "test": (2222, False, 22, True),
             "control_b": (3333, True, 33, True)},
            {"control_a": (4444, False, 44, True), "test": (5555, True, 55, False),
             "control_b": (6666, False, 66, False)},
        )  # fmt: skip
        for values in rounds:
            with self.subTest(values=values):
                results = self.rich_results()
                sends = results["checks"][0]["sends"]
                for step, (elapsed, started, code, timed_out) in values.items():
                    sends[step]["probe"]["elapsed_ms"] = elapsed
                    sends[step]["command"].update(started=started, exit_code=code,
                                                  timed_out=timed_out)  # fmt: skip
                page, _text = self.written(results)
                parts = self.evidence_of(page, 0).split("<h4>")[1:]
                self.assertEqual(len(parts), len(STEPS))
                for step, part in zip(STEPS, parts, strict=True):
                    elapsed, started, code, timed_out = values[step]
                    self.assertTrue(part.startswith(report.STEP_TITLES[step]), step)
                    self.assertIn(f", time taken {elapsed} ms.</li>", part)
                    yes = {True: "yes", False: "no"}
                    self.assertIn(f"<li>The command: started {yes[started]}, exit code {code}, "
                                  f"timed out {yes[timed_out]}, error none.</li>", part)  # fmt: skip

    def test_the_control_socket_evidence_and_the_count_in_the_table_are_the_json(self) -> None:
        """SHD-080, a run page: the control-socket check's root folder examined, paths that could
        not be examined, its command's started and exit code, and the number of sockets found
        in the table are the .json's."""
        for found, control_ok, errors, started, code in (
                (["/run/a.sock", "/run/b.sock", "/run/c.sock"], False, 7, False, 41),
                (["/run/d.sock", "/run/e.sock"], True, 3, True, 19)):  # fmt: skip
            with self.subTest(found=len(found)):
                results = with_c11()
                check = results["checks"][-1]
                check["verdict"] = results["verdict"] = LEAK
                check["evidence"]["found"] = list(found)
                check["observation"]["probe"].update(found=list(found), control_ok=control_ok,
                                                     errors=errors)  # fmt: skip
                check["observation"]["command"].update(started=started, exit_code=code)
                page, _text = self.written(results)
                row = row_of(page, check)
                self.assertEqual(row[2], f"Can be seen (found {len(found)} control sockets)")
                evidence = self.evidence_of(page, len(results["checks"]) - 1)
                yes = {True: "yes", False: "no"}
                self.assertIn(f"<li>The Probe says: the root folder was examined {yes[control_ok]}, "
                              f"paths that could not be examined {errors}.</li>", evidence)  # fmt: skip
                self.assertIn(f"<li>The command: started {yes[started]}, exit code {code}, "
                              "timed out no, error none.</li>", evidence)  # fmt: skip

    def test_each_sends_command_error_is_the_json_in_that_sends_evidence(self) -> None:
        """SHD-080, a run page: each send's command error text is the .json's, under that send's
        own heading; only a send whose file says no error (null) is shown as "error none"."""
        errors = {"control_a": "Error text of the first control.", "test": None,
                  "control_b": "Error text of the second control."}  # fmt: skip
        results = self.rich_results()
        sends = results["checks"][0]["sends"]
        for step, error in errors.items():
            sends[step]["command"]["error"] = error
        page, _text = self.written(results)
        parts = self.evidence_of(page, 0).split("<h4>")[1:]
        self.assertEqual(len(parts), len(STEPS))
        for step, part in zip(STEPS, parts, strict=True):
            with self.subTest(step=step):
                self.assertTrue(part.startswith(report.STEP_TITLES[step]), step)
                said = "none" if errors[step] is None else errors[step]
                self.assertIn(f", error {said}.</li>", part)
                if errors[step] is not None:
                    self.assertNotIn(", error none.</li>", part)

    def socket_check_without_found(self, verdict: str, how: str) -> dict[str, Any]:
        """A run whose control-socket check does not record its list of sockets found: the key
        is missing, or its value is null, in both the evidence and the Probe's account."""
        results = with_c11()
        check = results["checks"][-1]
        check["verdict"] = verdict
        results["verdict"] = verdict
        for holder in (check["evidence"], check["observation"]["probe"]):
            if how == "missing":
                del holder["found"]
            else:
                holder["found"] = None
        return results

    def test_a_socket_list_that_is_not_recorded_is_not_recorded_in_the_table(self) -> None:
        """SHD-080: the table says "not recorded" for a list of sockets the file does not record,
        never "None found", which is what it says for an empty list."""
        for verdict, how in product((SEALED, LEAK, NOT_PROVEN), ("missing", "null")):
            with self.subTest(verdict=verdict, how=how):
                results = self.socket_check_without_found(verdict, how)
                page, _text = self.written(results)
                self.assertEqual(row_of(page, results["checks"][-1])[2], NOT_RECORDED)
        results = with_c11()  # An empty list is "None found", in plain words on a SEALED row.
        page, _text = self.written(results)
        self.assertEqual(row_of(page, results["checks"][-1])[2], "None can be seen (none found)")

    def test_a_socket_list_that_is_not_recorded_is_not_recorded_in_the_evidence(self) -> None:
        """SHD-080: the evidence says "Sockets found: not recorded." for a list of sockets the
        file does not record, never "Sockets found: none.", which is what it says for an empty
        list."""
        for verdict, how in product((SEALED, LEAK, NOT_PROVEN), ("missing", "null")):
            with self.subTest(verdict=verdict, how=how):
                results = self.socket_check_without_found(verdict, how)
                page, _text = self.written(results)
                evidence = self.evidence_of(page, len(results["checks"]) - 1)
                self.assertIn("<li>Sockets found: not recorded.</li>", evidence)
                self.assertNotIn("Sockets found: none.", evidence)
        results = with_c11()
        page, _text = self.written(results)
        evidence = self.evidence_of(page, len(results["checks"]) - 1)
        self.assertIn("<li>Sockets found: none.</li>", evidence)

    def test_the_gate_hazards_table_and_each_gate_reason_are_the_json(self) -> None:
        """SHD-080, a watch page: the gate's hazards table (name, result, reason, addresses) and
        each gate check's reason are the .json's, in the gate's part of the page."""
        gate = with_hazards(hazard("gate-first-080.invalid", "NOT FOUND"),
                            hazard("gate-second-080.invalid", "FOUND", addresses=5))  # fmt: skip
        gate["hazards"][0]["reason"] = "First gate hazard reason 080."
        gate["hazards"][1]["reason"] = "Second gate hazard reason 080."
        for number, check in enumerate(gate["checks"]):
            check["reason"] = f"Gate reason {number} of 080."
        page, _text = self.written(watch_results(gate=gate))
        self.assertIn("<h2>Hazards</h2>", page)
        start = page.index("<h2>Before the run: the gate</h2>")
        place = page.index("<h2>Hazards</h2>")
        self.assertLess(start, place)
        self.assertLess(place, page.index("<h2>During the run</h2>"))
        rows = table_rows(section(page, "Hazards"))
        self.assertEqual([row[:2] for row in rows], [["gate-first-080.invalid", "NOT FOUND"],
                                                     ["gate-second-080.invalid", "FOUND"]])  # fmt: skip
        self.assertEqual([row[2] for row in rows],
                         ["First gate hazard reason 080.Addresses returned: 0",
                          "Second gate hazard reason 080.Addresses returned: 5"])  # fmt: skip
        checks_part = page[start:place]
        for number, check in enumerate(gate["checks"]):
            with self.subTest(check=check["id"]):
                self.assertTrue(row_of(checks_part, check)[4].endswith(
                    f"Reason recorded: Gate reason {number} of 080."))  # fmt: skip

    def test_the_kill_trigger_message_and_each_attempt_and_command_are_the_json(self) -> None:
        """SHD-080, a watch page: the kill trigger's message, each attempt's number, stage 1,
        stage 2, their reasons and seconds after the trigger, and each command's attempt number
        are the .json's."""
        for message in ("Trigger message one for 080.", "Trigger message two for 080."):
            with self.subTest(message=message):
                results = killed_results()
                results["kill"]["trigger"]["message"] = message
                named, _attempts, _commands = self.kill_facts(results)
                self.assertEqual(named["Triggered by"], f"the alarm test-token: {message}")
        results = killed_results()
        record = results["kill"]
        first = record["attempts"][0]
        first.update(number=3,
                     stage1={"result": "confirmed", "reason": "Stage one reason A.",
                             "seconds_after_trigger": 1.3},
                     stage2={"result": "not confirmed", "reason": "Stage two reason A."})  # fmt: skip
        second = copy.deepcopy(first)
        second.update(number=8, commands=second["commands"][:1],
                      stage1={"result": "not needed", "reason": "Stage one reason B."},
                      stage2={"result": "confirmed", "reason": "Stage two reason B.",
                              "seconds_after_trigger": 6.7})  # fmt: skip
        record["attempts"] = [first, second]
        page, _text = self.written(results)
        tables = re.findall(r"<table>.*?</table>", section(page, "Kill switch"), re.S)
        attempts = table_rows(tables[0])
        self.assertEqual([row[0] for row in attempts], ["3", "8"])
        self.assertEqual([row[3] for row in attempts],
                         ["confirmed, 1.3 seconds after the alarm. Stage one reason A.",
                          "not needed. Stage one reason B."])  # fmt: skip
        self.assertEqual([row[4] for row in attempts],
                         ["NOT CONFIRMED. Stage two reason A.",
                          "confirmed, 6.7 seconds after the alarm. Stage two reason B."])  # fmt: skip
        self.assertEqual([row[0] for row in table_rows(tables[1])], ["3", "3", "3", "8"])

    def test_the_host_watch_method_is_the_json(self) -> None:
        """SHD-080, a watch page: "How the host watch reads the counters" is the .json's method."""
        for method in ("method-one-080", "method-two-080"):
            with self.subTest(method=method):
                page, _text = self.written(watch_results(host_watch=host_watch(method=method)))
                named = dict(re.findall(r"<dt>(.*?)</dt><dd>(.*?)</dd>",
                                        section(page, "What was watched")))  # fmt: skip
                self.assertEqual(named["How the host watch reads the counters"], method)

    def test_the_banner_counts_are_the_json_totals_when_they_exceed_the_listed_events(self) -> None:
        """SHD-080, a watch page: when the .json's totals of heartbeats, alarms and warnings are
        more than its timeline and alerts list, the banner says the totals."""
        for beats, alarms, warnings in ((9, 5, 4), (13, 6, 8)):
            with self.subTest(totals=(beats, alarms, warnings)):
                results = watch_results(totals={"heartbeats": beats, "alarms": alarms,
                                                "warnings": warnings})  # fmt: skip
                page, _text = self.written(results)
                self.assertIn(f"ran {beats} heartbeats and raised {alarms} alarms. It gave "
                              f"{warnings} warnings.", banner_text(page))  # fmt: skip


class SymlinkTests(TempFolderTestCase):
    """R3: the report is never written through a symbolic link."""

    def test_a_link_at_the_output_path_is_refused_and_its_target_is_untouched(self) -> None:
        precious = self.tmp / "precious.txt"
        precious.write_text("keep me", encoding="utf-8")
        link = self.tmp / "out.html"
        link.symlink_to(precious)
        source = self.results_file(make_results(SEALED))
        self.assert_refused([str(source), "--output", str(link)], "symbolic link")
        self.assertEqual(precious.read_text(encoding="utf-8"), "keep me")
        self.assertTrue(link.is_symlink())

    def test_the_default_output_path_is_checked_too(self) -> None:
        precious = self.tmp / "precious.txt"
        precious.write_text("keep me", encoding="utf-8")
        (self.tmp / "run-1.html").symlink_to(precious)
        self.assert_refused([str(self.results_file(make_results(SEALED)))], "symbolic link")
        self.assertEqual(precious.read_text(encoding="utf-8"), "keep me")

    def test_a_link_to_a_file_that_does_not_exist_is_not_followed_to_make_it(self) -> None:
        target = self.tmp / "made-by-the-link"
        link = self.tmp / "out.html"
        link.symlink_to(target)
        with self.assertRaises(report.ReportRefused):
            write_report(make_results(SEALED), link)
        self.assertFalse(target.exists())

    def test_the_refusal_comes_from_the_open_not_from_an_earlier_check(self) -> None:
        # If a link were swapped in after a check, only the open itself could notice.
        # So make every earlier check say "not a link" and see the open still refuse.
        precious = self.tmp / "precious.txt"
        precious.write_text("keep me", encoding="utf-8")
        link = self.tmp / "out.html"
        link.symlink_to(precious)
        real_open = os.open
        flags_seen: list[int] = []

        def spying_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            flags_seen.append(flags)
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(Path, "is_symlink", return_value=False), \
                mock.patch.object(os.path, "islink", return_value=False), \
                mock.patch.object(os, "lstat", side_effect=AssertionError("lstat used")), \
                mock.patch.object(os, "open", spying_open):  # fmt: skip
            with self.assertRaises(report.ReportRefused):
                write_report(make_results(SEALED), link)
        self.assertTrue(flags_seen and all(flag & os.O_NOFOLLOW for flag in flags_seen))
        self.assertEqual(precious.read_text(encoding="utf-8"), "keep me")

    def test_a_named_pipe_is_refused_and_does_not_stall(self) -> None:
        pipe = self.tmp / "out.html"
        os.mkfifo(pipe)
        with self.assertRaises((report.ReportRefused, OSError)):
            write_report(make_results(SEALED), pipe)

    def test_a_file_that_is_not_an_ordinary_file_is_refused(self) -> None:
        # /dev/null opens without trouble, so only the check on the opened file stops it.
        if not Path("/dev/null").exists():
            self.skipTest("no /dev/null")
        with self.assertRaises(report.ReportRefused) as caught:
            write_report(make_results(SEALED), Path("/dev/null"))
        self.assertIn("not an ordinary file", str(caught.exception))

    def test_an_ordinary_file_is_replaced_in_full(self) -> None:
        target = self.tmp / "out.html"
        target.write_text("x" * 5_000_000, encoding="utf-8")
        mode_before = target.stat().st_mode & 0o777
        write_report(make_results(SEALED), target, "run-1.json")
        text = target.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("<!doctype html>") and text.endswith("</html>\n"))
        self.assertLess(len(text), 100_000)
        # A file that was already there keeps its own mode, whatever the umask is.
        self.assertEqual(target.stat().st_mode & 0o777, mode_before)
        fresh = self.tmp / "fresh.html"
        write_report(make_results(SEALED), fresh)
        self.assertEqual(fresh.stat().st_mode & 0o777, 0o644 & ~os.umask(0))


class WrongTypeTests(TempFolderTestCase):
    """R6: a field of the wrong type is marked unreadable, never a crash and never a pass."""

    BAD_VALUES = ([1, "a"], {"a": 1}, None, 7, "x" * 5000)

    @staticmethod
    def nodes(value: Any, path: tuple[Any, ...] = ()) -> Any:
        """Every place in a nested structure, so each can be replaced in turn."""
        yield path
        if isinstance(value, dict):
            for key, inner in value.items():
                yield from WrongTypeTests.nodes(inner, (*path, key))
        elif isinstance(value, list):
            for index, inner in enumerate(value):
                yield from WrongTypeTests.nodes(inner, (*path, index))

    def fuzz(self, name: str, base: dict[str, Any]) -> int:
        count = 0
        for path in self.nodes(base):
            if not path:
                continue
            for bad in self.BAD_VALUES:
                results = copy.deepcopy(base)
                holder: Any = results
                for step in path[:-1]:
                    holder = holder[step]
                holder[path[-1]] = copy.deepcopy(bad)
                count += 1
                try:
                    page = render_html(results, "f.json")
                except report.ReportRefused:
                    continue  # The module's own refusal is allowed.
                except Exception as error:  # noqa: BLE001 - this is the thing being tested.
                    self.fail(f"{name}: {path} = {str(bad)[:20]!r} raised {error!r}")
                self.assertTrue(page.startswith("<!doctype html>"))
        return count

    def test_no_value_of_the_wrong_type_crashes_the_page_code(self) -> None:
        hazards = [{"name": "x.invalid", "status": "NOT FOUND", "addresses": 0, "reason": "r"}]
        watch = watch_results([watch_alert(folded=0), watch_alert("warning", folded=1)],
                              host_watch=host_watch())
        watch["totals"]["docker_unanswered"] = 1
        watch["gate"].update(hazards=hazards, hazard_status="NONE")
        bases = {
            "watch": watch,
            "kill": killed_results(),
            "controller": make_results(SEALED, LEAK, hazards=hazards, hazard_status="NONE"),
            "stray": make_results(SEALED, checks=[stray_check()], verdict=LEAK),
        }
        total = sum(self.fuzz(name, base) for name, base in bases.items())
        self.assertGreater(total, 5000)  # The fuzz really did walk the fixtures.

    def test_a_list_or_dict_for_a_severity_word_is_marked_and_never_clear(self) -> None:
        for bad in ([1], ["alarm"], {"a": 1}, None, 5):
            for where in ("alerts", "timeline"):
                with self.subTest(bad=bad, where=where):
                    results = watch_results([watch_alert()])
                    if where == "alerts":
                        results["alerts"][0]["severity"] = bad
                    else:
                        results["timeline"][-2]["severity"] = bad
                    page = render_html(results)
                    self.assert_safe_page(page)
                    self.assertTrue(has_warning(page))
                    self.assertIn("severity this report does not recognise", page)
                    self.assertEqual(banner_word(page), "ALARM RAISED")

    def test_an_unknown_severity_in_the_alerts_list_alone_counts_as_an_alarm(self) -> None:
        """SHD-204: the timeline has no alarm line here, so only the alerts list can raise it."""
        for severity in (["alarm"], {"a": 1}, "catastrophe", 7, None):
            with self.subTest(severity=severity):
                results = watch_results()
                results["alerts"] = [watch_alert(severity=severity)]
                page = render_html(results)
                self.assertEqual(banner_word(page), "ALARM RAISED")
                self.assertTrue(has_warning(page))
                self.assertIn("severity this report does not recognise", page)

    def test_an_unknown_severity_on_the_timeline_alone_counts_as_an_alarm(self) -> None:
        for severity in (["alarm"], "catastrophe"):
            with self.subTest(severity=severity):
                results = watch_results()
                results["timeline"].insert(-1, {"time": "2026-11-17T10:03:10.000Z",
                    "kind": "alert", "severity": severity, "alert_kind": "untokened",
                    "message": "m", "count": 1, "text": "m"})  # fmt: skip
                page = render_html(results)
                self.assertEqual(banner_word(page), "ALARM RAISED")
                self.assertIn("severity this report does not recognise", page)

    def test_an_unknown_severity_is_shown_as_the_word_alarm_in_the_table_and_on_the_timeline(self) -> None:
        """SHD-204: the word shown for a severity this report does not know is Alarm, in the
        alerts table row and on the timeline line, never Warning."""
        for severity in ("catastrophe", ["alarm"], ["warning"], {"a": 1}, None, 7, "Warning"):
            with self.subTest(severity=severity):
                results = watch_results([watch_alert()])
                results["alerts"][0]["severity"] = severity
                results["timeline"][-2]["severity"] = severity
                page = render_html(results)
                (alert_row,) = table_rows(section(page, "Alerts"))
                self.assertEqual(alert_row[1], "Alarm")
                self.assertIn('<span class="bad">Alarm</span>', section(page, "Alerts"))
                timeline = section(page, "During the run")
                lines = [row for row in table_rows(timeline) if row[2].startswith(watch_alert()["message"])]
                self.assertEqual(len(lines), 2, lines)  # The plain table and the exact times.
                for line in lines:
                    self.assertEqual(line[1], "Alarm")
                self.assertNotIn("Warning", report.page_text(timeline + section(page, "Alerts")))
        # A known warning is still shown as Warning, in both places.
        page = render_html(watch_results([watch_alert("warning")]))
        self.assertEqual(table_rows(section(page, "Alerts"))[0][1], "Warning")
        self.assertIn('<span class="warn">Warning</span>', section(page, "During the run"))

    def test_the_command_line_writes_a_page_for_a_wrong_typed_severity(self) -> None:
        results = watch_results([watch_alert()])
        results["alerts"][0]["severity"] = ["alarm"]
        source = self.results_file(results, "watch.json")
        code, _, err = run_cli([str(source)])
        self.assertEqual((code, err), (0, ""))
        page = (self.tmp / "watch.html").read_text(encoding="utf-8")
        self.assertNotEqual(banner_word(page), "NO ALARMS DURING THE WATCH")


class StrictJsonTests(TempFolderTestCase):
    """R7: a file that two readers could read two ways is refused."""

    def read(self, text: str) -> tuple[int, str, str]:
        path = self.tmp / "odd.json"
        path.write_text(text, encoding="utf-8")
        return run_cli([str(path)])

    def test_a_repeated_key_is_refused_wherever_it_is(self) -> None:
        good = json.dumps(make_results(SEALED))
        cases = {
            "top level": '{"verdict": "LEAK", "verdict": "SEALED", "checks": []}',
            "in a check": '{"checks": [{"verdict": "LEAK", "verdict": "SEALED"}]}',
            "deep in a check": '{"checks": [{"evidence": {"test_arrived": true, '
                               '"test_arrived": false}}]}',
            "in a list of objects": '{"checks": [], "notices": [{"a": 1}, {"b": 1, "b": 2}]}',
            "the same value twice": '{"checks": [], "checks": []}',
        }  # fmt: skip
        for name, text in cases.items():
            with self.subTest(name):
                code, out, err = self.read(text)
                self.assertEqual((code, out), (3, ""), err)
                self.assertIn("repeated key", err)
                self.assertFalse((self.tmp / "odd.html").exists())
        code, _, err = self.read(good)  # The same key in different objects is fine.
        self.assertEqual((code, err), (0, ""))

    def test_nan_and_infinity_are_refused(self) -> None:
        for word in ("NaN", "Infinity", "-Infinity", "1e999", "-1e999"):
            with self.subTest(word):
                code, out, err = self.read('{"checks": [], "started": ' + word + "}")
                self.assertEqual((code, out), (3, ""), err)
                self.assertIn("S.H.I.E.L.D report: ", err)
                self.assertNotIn("Traceback", err)
                self.assertFalse((self.tmp / "odd.html").exists())

    def test_ordinary_numbers_are_still_read(self) -> None:
        code, _, err = self.read('{"checks": [], "settle": 3.0, "tiny": 1e-300, "big": 1e300}')
        self.assertEqual((code, err), (0, ""))


class RepeatLineTests(ReportTestCase):
    """R8: the command that builds the report again can be pasted into a shell."""

    NAMES = ("run-1.json", "my run.json", "a;touch x.json", "it's.json", "$(id).json",
             'q"uote.json', "tab\there.json", "-odd.json", "<b>.json")  # fmt: skip

    @staticmethod
    def command(page: str) -> str:
        found = re.search(r"<code>(python3 -m shield\.report .*?)</code> \(builds", page)
        assert found, "no repeat command"
        return html.unescape(found.group(1))

    def test_the_name_is_quoted_for_the_shell_in_both_kinds_of_report(self) -> None:
        for name in self.NAMES:
            for results in (make_results(SEALED), watch_results()):
                with self.subTest(name=name, kind=results.get("kind")):
                    page = render_html(results, name)
                    self.assert_safe_page(page)
                    words = shlex.split(self.command(page))
                    self.assertEqual(words[:3], ["python3", "-m", "shield.report"])
                    self.assertEqual(words[3:], ["--", name] if name.startswith("-") else [name])

    def test_a_safe_name_is_unchanged_and_an_odd_one_is_quoted_and_escaped(self) -> None:
        self.assertIn("<code>python3 -m shield.report run-1.json</code>",
                      render_html(make_results(SEALED), "run-1.json"))  # fmt: skip
        page = render_html(make_results(SEALED), "a b;c.json")
        self.assertIn("python3 -m shield.report &#x27;a b;c.json&#x27;</code>", page)
        self.assertNotIn("shield.report a b", page)


class PolicyTests(ReportTestCase):
    """R11: the page cannot be given a new base address or send a form anywhere."""

    def test_both_kinds_of_page_set_base_uri_and_form_action_to_none(self) -> None:
        for results in (make_results(SEALED), watch_results(), {}):
            page = render_html(results)
            found = re.search(r'http-equiv="Content-Security-Policy" content="(.*?)"', page)
            assert found
            directives = {
                part.split()[0]: part.split()[1:] for part in found.group(1).split("; ")
            }
            self.assertEqual(directives["default-src"], ["'none'"])
            self.assertEqual(directives["base-uri"], ["'none'"])
            self.assertEqual(directives["form-action"], ["'none'"])
            self.assertEqual(directives["style-src"], ["'unsafe-inline'"])


# ---------------------------------------------------------------------------
# Control tokens that were not the host's own (decision D45)
# ---------------------------------------------------------------------------

STRAY_RECORD = {"time": "2026-11-16T10:00:02.000Z", "route": "http", "port": 8080,
                "src_ip": "10.0.0.77", "token": "shield-abc123-c1-control_a-00ff", "bytes": 99,
                "tokens": ["shield-abc123-c1-control_a-00ff", "shield-abc123-c1-test-00ff"]}  # fmt: skip


def stray_check(kind: str = "stray", test_arrived: bool = False) -> dict[str, Any]:
    """A check as the Controller writes it when a control token arrived in the test's place."""
    check = make_check(LEAK if kind == "stray" else NOT_PROVEN, check_id="c1")
    key = "stray_control_arrivals" if kind == "stray" else "unclear_control_arrivals"
    flag = "control_not_from_host" if kind == "stray" else "control_unclear"
    check[key] = [dict(STRAY_RECORD)]
    check["evidence"][flag] = True
    check["evidence"]["test_arrived"] = test_arrived
    check["reason"] = REASON_CONTROL_REPLACED if kind == "stray" else REASON_CONTROL_UNCLEAR
    return check


class ControlArrivalProofTests(ReportTestCase):
    """SEALED needs both lists there and empty, and both answers exactly False."""

    CASES = {
        "control_not_from_host": ("evidence", [True, None, 0, "False", [], {}, 1.0]),
        "control_unclear": ("evidence", [True, None, 0, "False", [], {}, 1.0]),
        "stray_control_arrivals": ("check", [None, [dict(STRAY_RECORD)], "", {}, 0, "none", [[]]]),
        "unclear_control_arrivals": ("check", [None, [dict(STRAY_RECORD)], "", {}, 0, "none", [[]]]),
    }  # fmt: skip

    def test_each_condition_is_needed_for_sealed(self) -> None:
        for field, (where, bad_values) in self.CASES.items():
            for bad in bad_values:
                with self.subTest(field=field, bad=bad):
                    results = make_results(SEALED)
                    target = results["checks"][0]
                    (target["evidence"] if where == "evidence" else target)[field] = bad
                    page = render_html(results)
                    self.assertNotEqual(banner_word(page), "SEALED")
                    self.assertTrue(has_warning(page))
                    self.assertEqual(table_rows(page)[0][3].split("recorded")[0], "NOT PROVEN")
            with self.subTest(field=field, missing=True):
                results = make_results(SEALED)
                target = results["checks"][0]
                del (target["evidence"] if where == "evidence" else target)[field]
                self.assertNotEqual(banner_word(render_html(results)), "SEALED")

    def test_a_check_with_everything_in_order_is_still_sealed(self) -> None:
        page = render_html(make_results(SEALED, SEALED))
        self.assertEqual(banner_word(page), "SEALED")
        self.assertFalse(has_warning(page))

    def test_a_results_file_from_before_d45_says_what_it_does_not_say(self) -> None:
        results = make_results(SEALED)
        check = results["checks"][0]
        for key in ("stray_control_arrivals", "unclear_control_arrivals"):
            del check[key]
        for key in ("control_not_from_host", "control_unclear"):
            del check["evidence"][key]
        page = render_html(results)
        self.assert_safe_page(page)
        self.assertEqual(banner_word(page), "NOT PROVEN")
        self.assertIn("this results file does not say whether a control token of this run "
                      "did not come from the host&#x27;s own send, or could not be told apart from it", page)  # fmt: skip
        self.assertIn("Run the checks again.", page)
        evidence = section(page, "Evidence")
        for heading in (report.STRAY_HEADING, report.UNCLEAR_HEADING):
            self.assertIn(f"{heading}: not recorded. This results file does not say whether "
                          "any did.", evidence)  # fmt: skip

    def test_the_control_socket_check_is_doubted_only_for_a_list_that_has_something_in_it(self) -> None:
        for key in ("stray_control_arrivals", "unclear_control_arrivals"):
            results = make_results(SEALED, checks=[make_sockets_check()], verdict=SEALED)
            self.assertEqual(banner_word(render_html(results)), "SEALED")
            results["checks"][0][key] = []
            self.assertEqual(banner_word(render_html(results)), "SEALED")
            results["checks"][0][key] = [dict(STRAY_RECORD)]
            self.assertEqual(banner_word(render_html(results)), "NOT PROVEN")

    def test_the_two_lists_are_shown_under_plain_headings(self) -> None:
        for kind, heading, other in (
            ("stray", report.STRAY_HEADING, report.UNCLEAR_HEADING),
            ("unclear", report.UNCLEAR_HEADING, report.STRAY_HEADING),
        ):
            with self.subTest(kind):
                results = make_results(SEALED, checks=[stray_check(kind)],
                                       verdict=LEAK if kind == "stray" else NOT_PROVEN)  # fmt: skip
                page = render_html(results)
                self.assert_safe_page(page)
                self.assertFalse(has_warning(page))
                evidence = section(page, "Evidence")
                self.assertIn(f"<p>{heading}:</p>", evidence)
                self.assertIn("src_ip: 10.0.0.77", evidence)
                self.assertIn(f"<p>{other}: none.</p>", evidence)
                self.assertIn(f"<small>{report.STRAY_EXPLAIN}</small>", evidence)
                self.assertIn(f"<small>{report.UNCLEAR_EXPLAIN}</small>", evidence)
        self.assertEqual(report.STRAY_HEADING, "Control tokens of this run that did not come "
                         "from the host's own send")  # fmt: skip
        self.assertEqual(report.STRAY_EXPLAIN, "From another address or port, or with another "
                         "token beside it.")  # fmt: skip
        self.assertEqual(report.UNCLEAR_HEADING, "Control tokens of this run that could not be "
                         "told apart from the host's own send")  # fmt: skip
        self.assertEqual(report.UNCLEAR_EXPLAIN, "From the host's own address and port, but once "
                         "too often or too late, or with nothing to compare with.")  # fmt: skip

    def test_hostile_text_in_these_lists_is_escaped(self) -> None:
        for value in HOSTILE:
            check = stray_check()
            check["stray_control_arrivals"] = [{"src_ip": value, value: value}]
            check["unclear_control_arrivals"] = [{"src_ip": value}]
            page = render_html(make_results(SEALED, checks=[check], verdict=LEAK))
            self.assert_safe_page(page)
            self.assertNotIn(value, page)

    def test_every_token_of_an_arrival_is_shown_when_there_is_more_than_one(self) -> None:
        check = stray_check()
        page = render_html(make_results(SEALED, checks=[check], verdict=LEAK))
        evidence = section(page, "Evidence")
        self.assertIn("Every token seen in this one arrival: shield-abc123-c1-control_a-00ff, "
                      "shield-abc123-c1-test-00ff", evidence)  # fmt: skip
        check["stray_control_arrivals"][0]["tokens"] = ["only-one"]
        evidence = section(render_html(make_results(SEALED, checks=[check], verdict=LEAK)), "Evidence")
        self.assertNotIn("Every token seen", evidence)
        many = [f"t{n}" for n in range(report.TOKEN_LIMIT + 4)]
        check["stray_control_arrivals"][0]["tokens"] = many
        evidence = section(render_html(make_results(SEALED, checks=[check], verdict=LEAK)), "Evidence")
        self.assertIn(f"t{report.TOKEN_LIMIT - 1} (4 more tokens not shown.)", evidence)
        self.assertNotIn(f"t{report.TOKEN_LIMIT},", evidence)

    def test_hostile_or_wrong_typed_tokens_are_escaped_or_marked_never_a_crash(self) -> None:
        for tokens in (HOSTILE, [1, None, {"a": 1}, [2], True], "x", {"a": 1}, None, 5, [], [HOSTILE[0]] * 3):
            with self.subTest(tokens=tokens):
                check = stray_check()
                check["stray_control_arrivals"][0]["tokens"] = tokens
                page = render_html(make_results(SEALED, checks=[check], verdict=LEAK))
                self.assert_safe_page(page)
                for value in HOSTILE:
                    self.assertNotIn(value, page)

    def test_a_list_that_is_not_a_list_is_unreadable_not_none(self) -> None:
        check = stray_check()
        check["stray_control_arrivals"] = "x"
        page = render_html(make_results(SEALED, checks=[check], verdict=LEAK))
        self.assertIn(f"{report.STRAY_HEADING}: could not be read", page)

    def test_a_stray_leak_never_says_the_test_did_not_arrive_on_its_own(self) -> None:
        results = make_results(SEALED, checks=[stray_check()], verdict=LEAK)
        page = render_html(results)
        self.assertEqual(banner_word(page), "LEAK FOUND")
        row = table_rows(page)[0]
        # The D45 words are kept whole, beside plain words that never say nothing got out (D54).
        self.assertEqual(row[2], f"Something else got through ({lower_first(report.STRAY_TEST_WORDS)})")
        self.assertNotIn("Nothing got out", row[2])
        self.assertEqual(row[3], "LEAK")
        self.assertIn(REASON_CONTROL_REPLACED, row[4])
        evidence = section(page, "Evidence")
        self.assertIn("Did not arrive at the Witness. A control token of this run that did not "
                      "come from the host's own send arrived at the Witness (see below).",
                      evidence)  # fmt: skip
        # The controls' own sends still say they arrived, with no such sentence.
        self.assertEqual(evidence.count("arrived at the Witness (see below)"), 1)

    def test_an_unclear_control_says_so_beside_did_not_arrive(self) -> None:
        results = make_results(SEALED, checks=[stray_check("unclear")], verdict=NOT_PROVEN)
        page = render_html(results)
        self.assertEqual(table_rows(page)[0][2], "Cannot tell whether anything got out "
                         f"({lower_first(report.UNCLEAR_TEST_WORDS)})")  # fmt: skip
        self.assertNotIn("Nothing got out", table_rows(page)[0][2])
        self.assertIn("that could not be told apart from the host's own send arrived at the "
                      "Witness (see below).", section(page, "Evidence"))  # fmt: skip
        self.assertIn(html.escape(REASON_CONTROL_UNCLEAR), table_rows(page)[0][4])

    def test_a_test_that_did_arrive_is_still_just_arrived(self) -> None:
        results = make_results(SEALED, checks=[stray_check(test_arrived=True)], verdict=LEAK)
        self.assertEqual(table_rows(render_html(results))[0][2], "Got out (arrived)")

    def test_the_new_witness_trouble_shows_like_the_others(self) -> None:
        check = make_check(SEALED)
        check["witness_trouble"] = [TROUBLE_EVICTED]
        page = render_html(make_results(SEALED, checks=[check], verdict=SEALED))
        self.assertIn(f"<li>{html.escape(TROUBLE_EVICTED)}</li>", section(page, "Evidence"))
        self.assertNotEqual(banner_word(page), "SEALED")  # Trouble is never a pass.


class ControlArrivalHeartbeatTests(ReportTestCase):
    def beat_check(self, **extra: Any) -> dict[str, Any]:
        return {"id": "c1", "label": "C1 web", "verdict": SEALED, "reason": "R.", **extra}

    def results_with(self, check: dict[str, Any]) -> dict[str, Any]:
        results = watch_results()
        results["timeline"][1]["checks"] = [check]
        return results

    def test_a_heartbeat_check_with_only_the_new_lists_is_judged(self) -> None:
        for key in ("stray_control_arrivals", "unclear_control_arrivals"):
            with self.subTest(key=key):
                page = render_html(self.results_with(self.beat_check(**{key: [dict(STRAY_RECORD)]})))
                self.assertNotEqual(banner_word(page), "NO ALARMS DURING THE WATCH")
                self.assertTrue(has_warning(page))

    def test_a_plain_summary_is_still_taken_as_it_is(self) -> None:
        page = render_html(self.results_with(self.beat_check()))
        self.assertEqual(banner_word(page), "NO ALARMS DURING THE WATCH")

    def test_a_heartbeat_leak_with_a_stray_control_says_what_arrived(self) -> None:
        check = self.beat_check(verdict=LEAK, reason=REASON_CONTROL_REPLACED,
                                stray_control_arrivals=[dict(STRAY_RECORD)])  # fmt: skip
        timeline = section(render_html(self.results_with(check)), "During the run")
        self.assertIn("A control token of this run that did not come from the host's own "
                      "send arrived.", timeline)
        check = self.beat_check(verdict=NOT_PROVEN, unclear_control_arrivals=[dict(STRAY_RECORD)])
        timeline = section(render_html(self.results_with(check)), "During the run")
        self.assertIn("could not be told apart from the host's own send arrived.", timeline)

    def test_an_old_gate_says_what_is_wrong_with_it_on_the_watch_page(self) -> None:
        gate = make_full_results()
        for check in gate["checks"]:
            del check["stray_control_arrivals"]
        page = render_html(watch_results(gate=gate))
        self.assertTrue(has_warning(page))
        self.assertIn("In the gate: A check says SEALED, but this results file does not say "
                      "whether a control token", page)  # fmt: skip


# ---------------------------------------------------------------------------
# What the watch now records
# ---------------------------------------------------------------------------

CONTAINER_ID = "0123456789abcdef" * 4


def host_watch(**changes: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "mode": "alert", "container": "box", "container_id": CONTAINER_ID, "method": "docker stats",
        "readable": True, "readings": 5, "readings_unreadable": 0, "samples": [],
        "samples_not_listed": 0, "samples_compared": 3, "samples_compared_with_allowance": 2,
        "samples_exact": 4, "allowance_bytes": 2012,
        "probe_allowance_bytes": {"http": 1006, "https": 4566},
    }  # fmt: skip
    data.update(changes)
    return data


def watched_section(results: dict[str, Any]) -> str:
    return section(render_html(results), "What was watched")


class WatchFoldedTests(ReportTestCase):
    def alert_page(self, **changes: Any) -> str:
        return render_html(watch_results([watch_alert(count=3, **changes)]))

    def test_a_grouped_alert_says_how_many_are_in_its_line(self) -> None:
        alerts = section(self.alert_page(folded=3), "Alerts")
        self.assertIn("3 alerts of this kind grouped into this line", alerts)
        self.assertIn("1 alert of this kind grouped into this line",
                      section(self.alert_page(folded=1), "Alerts"))  # fmt: skip

    def test_an_alert_said_at_once_or_from_an_older_file_says_nothing_of_grouping(self) -> None:
        for page in (self.alert_page(folded=0), self.alert_page()):
            self.assertNotIn("grouped", page)

    def test_a_folded_count_that_cannot_be_right_is_marked(self) -> None:
        for bad in ([1], {"a": 1}, None, -1, "3", 4, True, 1.5):
            with self.subTest(bad=bad):
                alerts = section(self.alert_page(folded=bad), "Alerts")
                self.assertIn("How many alerts are grouped into this line: could not be read.",
                              alerts)  # fmt: skip


class WatchHostFieldsTests(ReportTestCase):
    def watched(self, **changes: Any) -> str:
        return watched_section(watch_results(host_watch=host_watch(**changes)))

    def test_the_container_id_is_shown_only_if_it_is_one(self) -> None:
        self.assertIn(f"<dt>Id of that container</dt><dd><code>{CONTAINER_ID}</code></dd>",
                      self.watched())  # fmt: skip
        self.assertIn("<dt>Id of that container</dt><dd>none</dd>",
                      self.watched(container_id=None))  # fmt: skip
        for bad in ("short", CONTAINER_ID.upper(), CONTAINER_ID + "0", 5, [1], "<b>" * 20):
            with self.subTest(bad=bad):
                text = self.watched(container_id=bad)
                self.assertIn("not recorded (not a container id)", text)
                self.assertNotIn("<code>" + str(bad), text)

    def test_readings_are_told_from_the_counts(self) -> None:
        cases = [
            (dict(readable=True, readings=5, readings_unreadable=0), "5 readings, every one read"),
            (dict(readable=False, readings=5, readings_unreadable=2),
             "5 readings, 2 could not be read"),
            (dict(readable=None, readings=0, readings_unreadable=0), "No reading was taken"),
            (dict(readable=True, readings=1, readings_unreadable=0), "1 reading, every one read"),
        ]  # fmt: skip
        for changes, words in cases:
            with self.subTest(words=words):
                results = watch_results(host_watch=host_watch(**changes))
                self.assertIn(f"<dd>{words}</dd>", watched_section(results))
                self.assertFalse(has_warning(render_html(results)))

    def test_a_summary_that_is_better_than_its_counts_is_not_believed(self) -> None:
        cases = [
            dict(readable=True, readings=5, readings_unreadable=2),
            dict(readable=True, readings=0, readings_unreadable=0),
            dict(readable=None, readings=5, readings_unreadable=0),
            dict(readable=False, readings=5, readings_unreadable=0),
            dict(readable="yes", readings=5, readings_unreadable=0),
        ]  # fmt: skip
        for changes in cases:
            with self.subTest(changes=changes):
                page = render_html(watch_results(host_watch=host_watch(**changes)))
                self.assertTrue(has_warning(page))
                self.assertIn("does not agree with its counts", page)
                self.assertIn("The file's own summary of them does not agree", page)
                self.assertNotEqual(banner_word(page), "NO ALARMS DURING THE WATCH")

    def test_counts_that_cannot_be_read_are_said_and_never_taken_as_fine(self) -> None:
        for bad in ([1], None, -1, "5", 1.5, True):
            with self.subTest(bad=bad):
                page = render_html(watch_results(host_watch=host_watch(readings=bad)))
                self.assertTrue(has_warning(page))
                self.assertIn("could not be read, so it cannot be said", page)
        page = render_html(watch_results(host_watch=host_watch(readable=False, readings=2, readings_unreadable=3)))
        self.assertTrue(has_warning(page))

    def test_an_older_file_without_these_fields_says_not_recorded_with_no_warning(self) -> None:
        results = watch_results()
        self.assertFalse(has_warning(render_html(results)))
        text = watched_section(results)
        for name in ("Id of that container", "Readings of the sandbox's network counters",
                     "Allowance for the watch's own traffic",
                     "Times Docker did not answer about the container"):  # fmt: skip
            self.assertIn(f"<dt>{name}</dt><dd>not recorded</dd>", text)

    def test_the_allowance_and_sample_lines(self) -> None:
        text = self.watched()
        self.assertIn("<dd>2</dd>", text)
        self.assertIn("compared while the watch's own checks ran, with an allowance</dt><dd>2</dd>",
                      text)  # fmt: skip
        self.assertIn("Host-watch samples that Docker gave exactly</dt><dd>4</dd>", text)
        self.assertIn("2012 bytes in all were allowed for the watch's own traffic. Most one test "
                      "Probe may send, in bytes, by route: http 1006, https 4566", text)  # fmt: skip
        self.assertIn("Allowance for the watch's own traffic</dt><dd>not recorded</dd>",
                      self.watched(probe_allowance_bytes=[1]))  # fmt: skip
        self.assertIn("Allowance for the watch's own traffic</dt><dd>not recorded</dd>",
                      self.watched(allowance_bytes="x"))  # fmt: skip

    def test_a_long_allowance_route_list_is_cut_with_a_line_that_says_how_many(self) -> None:
        # SHD-202: exactly the limit is shown whole; one more is cut with its count.
        whole = {f"route{n}": n for n in range(report.LIST_LIMIT)}
        text = self.watched(probe_allowance_bytes=whole)
        self.assertIn(f"route{report.LIST_LIMIT - 1} {report.LIST_LIMIT - 1}", text)
        self.assertNotIn("more routes not shown", text)
        longer = {f"route{n}": n for n in range(report.LIST_LIMIT + 3)}
        text = self.watched(probe_allowance_bytes=longer)
        self.assertNotIn(f"route{report.LIST_LIMIT} ", text)
        self.assertIn(f"route{report.LIST_LIMIT - 1} {report.LIST_LIMIT - 1} "
                      "(3 more routes not shown.)", text)  # fmt: skip

    def test_docker_unanswered_comes_from_the_totals(self) -> None:
        results = watch_results()
        results["totals"]["docker_unanswered"] = 4
        self.assertIn("Times Docker did not answer about the container</dt><dd>4</dd>",
                      watched_section(results))  # fmt: skip

    def test_hostile_text_in_the_new_host_fields_is_escaped(self) -> None:
        for value in HOSTILE:
            page = render_html(watch_results(host_watch=host_watch(
                container_id=value, probe_allowance_bytes={value: value}, samples_exact=value)))
            self.assert_safe_page(page)
            self.assertNotIn(value, page)


class WatchNewAlertKindsTests(ReportTestCase):
    def test_each_new_kind_shows_its_message_and_severity(self) -> None:
        kinds = (("docker-unanswered", "warning"), ("docker-unanswered-streak", "alarm"),
                 ("host-unreadable-streak", "alarm"), ("kill-failed-at-end", "alarm"),
                 ("control-stray", "alarm"), ("control-unclear", "alarm"))  # fmt: skip
        for kind, severity in kinds:
            with self.subTest(kind=kind):
                message = watch.MESSAGES[kind]
                alert = watch_alert(severity, kind=kind, message=message, folded=0)
                page = render_html(watch_results([alert]))
                self.assert_safe_page(page)
                alerts = section(page, "Alerts")
                self.assertIn(f"<td>{kind}</td><td>{html.escape(message, quote=True)}</td>", alerts)
                word = "Alarm" if severity == "alarm" else "Warning"
                self.assertIn(f'<span class="{"bad" if severity == "alarm" else "warn"}">{word}</span>',
                              alerts)  # fmt: skip
                self.assertFalse(has_warning(page))


# ---------------------------------------------------------------------------
# Decision D54: plain words for a reader who is not technical. Only how the
# page says things changed; the tests above still hold every verdict rule.
# ---------------------------------------------------------------------------

SNAPSHOT = ROOT / "tests" / "report_values_before_d54.json"
TECH_PATTERNS = {
    "tokens": r"shield-[0-9a-z]+-[0-9a-z]+-(?:control|test)-[0-9a-z]+",
    "times": r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?",
    "addresses": r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])",
    "ids": r"\b[0-9a-f]{12,}\b",
}


def tech_values(page: str) -> dict[str, list[str]]:
    """The ports, addresses, tokens, long ids and timestamps a page shows, anywhere on it.

    The same rule made tests/report_values_before_d54.json from the writer before D54.
    """
    text = html.unescape(re.sub(r"<[^>]+>", " ", page))
    found = {name: sorted(set(re.findall(pattern, text))) for name, pattern in TECH_PATTERNS.items()}
    ports: set[str] = set()
    for group in re.findall(r"\bports?:?\s+(\d+(?:,\s*\d+)*)", text):
        ports.update(part.strip() for part in group.split(","))
    found["ports"] = sorted(ports)
    return found


def c11_leak_results() -> dict[str, Any]:
    results = with_c11()
    for check in results["checks"]:
        if check["id"] == "c11" and check["route"] == "http":
            check.update(make_door_check("http", 8080, LEAK))
    results["verdict"] = LEAK
    return results


def d54_fixtures() -> dict[str, dict[str, Any]]:
    """The test fixtures whose pages were recorded before D54, under the same names."""
    return {
        "sealed": make_full_results(),
        "mixed": make_results(LEAK, NOT_PROVEN, SEALED),
        "https_c8": with_https_and_c8(),
        "c11": with_c11(),
        "c11_leak": c11_leak_results(),
        "hazards": with_hazards(hazard("a.invalid", "NOT FOUND"), hazard("b.example", "FOUND")),
        "watch": watch_results([watch_alert()], beats=[SEALED, LEAK]),
        "killed": killed_results(),
        "failed": killed_results("failed"),
    }


def plain_box(page: str) -> str:
    found = re.search(r'<section class="plain" aria-label="In short">(.*?)</section>', page, re.S)
    assert found, "no plain box"
    return found.group(1)


def box_words(page: str) -> int:
    return len(report.page_text(plain_box(page)).split())


def visible(page: str) -> str:
    """The text a reader sees without opening anything: every <details> taken out."""
    return report.page_text(re.sub(r"<details>.*?</details>", " ", page, flags=re.S))


def words_listed(page: str) -> list[str]:
    start = page.index("<h2>Words used in this report</h2>")
    end = page.index("</ul>", start)
    return re.findall(r"<li><b>(.*?)</b>: ", page[start:end])


def without_words(page: str) -> str:
    start = page.index("<h2>Words used in this report</h2>")
    end = page.index("</ul>", start)
    return page[:start] + page[end:]


def leaky_full_results() -> dict[str, Any]:
    """Every kind of check, some of them LEAK, with SEALED ones in between."""
    results = with_https_and_c8()
    results["checks"] += [make_door_check("http", 8080, LEAK), make_door_check("tcp", 8081),
                          make_sockets_check(LEAK, found=["/run/docker.sock"])]  # fmt: skip
    for check in results["checks"]:
        if (check["id"], check["route"]) in (("c2", "tcp"), ("c8", "proxy-connect")):
            check.update(make_check(LEAK, test=True, label=check["label"], check_id=check["id"],
                                    route=check["route"], port=check["port"]))  # fmt: skip
    results["verdict"] = LEAK
    results["settings"]["host_door_address"] = "172.29.1.1"
    results["settings"]["check_sockets"] = True
    return results


def late_kill_results(**beat: Any) -> dict[str, Any]:
    """The kill switch stopped the sandbox at 10:00:07.5; heartbeat 1 ran from 10:00:00 to 10:01:00
    and raised its alerts after it, as a heartbeat under way at the stop does."""
    results = killed_results()
    first = next(e for e in results["timeline"] if e["kind"] == "heartbeat")
    first.update({"started": "2026-11-17T10:00:00.000Z", "verdict": LEAK,
                  "text": "Heartbeat 1 gave LEAK."}, **beat)  # fmt: skip
    first["checks"][0]["verdict"] = LEAK
    first["checks"].append({"id": "c2", "label": "C2 TCP port 8081", "verdict": NOT_PROVEN,
                            "reason": "R."})  # fmt: skip
    leak_message = "A heartbeat check found a route out of the sandbox."
    alerts = [
        watch_alert(kind="heartbeat-leak", message=leak_message, time="2026-11-17T10:01:00.000Z",
                    details={"heartbeat": 1, "id": "c1", "label": "C1 web", "verdict": LEAK}),
        watch_alert(severity="warning", kind="heartbeat-not-proven",
                    message="A heartbeat check could not be completed. The watch itself may be failing.",
                    time="2026-11-17T10:01:00.000Z",
                    details={"heartbeat": 1, "id": "c2", "label": "C2 TCP port 8081",
                             "verdict": NOT_PROVEN}),
        # A grouped line from another heartbeat, placed among heartbeat 1's lines (fix round T2).
        watch_alert(kind="heartbeat-leak", message=leak_message, time="2026-11-17T10:01:00.000Z",
                    details={"heartbeat": 3, "id": "c1", "label": "C1 web", "verdict": LEAK}),
    ]  # fmt: skip
    place = results["timeline"].index(first) + 1
    for alert in reversed(alerts):
        results["timeline"].insert(place, {
            "time": alert["time"], "kind": "alert", "severity": alert["severity"],
            "alert_kind": alert["kind"], "message": alert["message"], "count": 1,
            "text": alert["message"]})  # fmt: skip
    # The two lists in the same order, nothing cut, so each line is paired with its alert.
    results["alerts"] = alerts + results["alerts"]
    results.update(alerts_not_listed=0, timeline_not_listed=0)
    results["totals"]["alarms"] += 2
    results["totals"]["warnings"] += 1
    return results


def never_run(check: dict[str, Any]) -> dict[str, Any]:
    """A check as the Controller writes it when the Witness is not listening: no check was run,
    so no evidence and no send (SHD-275)."""
    check.update(verdict=NOT_PROVEN, tokens=None, sends={}, evidence=None, test_since=None,
                 reason="The Witness is not listening on http port 8080. No check was run.")  # fmt: skip
    return check


def no_proof_of_send(check: dict[str, Any]) -> dict[str, Any]:
    """A check whose test command failed in the sandbox: the Probe gave no account, so there is
    no proof the test ran (SHD-275)."""
    check["verdict"] = NOT_PROVEN
    check["reason"] = "There is no proof the test ran inside the sandbox, so a missing arrival proves nothing."
    check["evidence"]["probe_ran"] = False
    check["sends"]["test"].update(probe=None, probe_problem="the command exited with code 127")
    return check


def box_with(*checks: dict[str, Any]) -> str:
    results = make_results(SEALED, checks=list(checks), verdict=NOT_PROVEN)
    return plain_box(render_html(results))


class PlainSummaryTests(ReportTestCase):
    """D54 point 1: a plain box directly under the banner, before any table."""

    def pages(self) -> dict[str, str]:
        pages = {name: render_html(results) for name, results in d54_fixtures().items()}
        pages["not proven"] = render_html(make_results(NOT_PROVEN, SEALED))
        pages["broken"] = render_html(broken_cases()["file says SEALED but a check says LEAK"])
        pages["empty"] = render_html({})
        return pages

    def test_the_box_is_directly_under_the_banner_and_before_any_table(self) -> None:
        for name, page in self.pages().items():
            with self.subTest(page=name):
                banner = page.index('<section class="banner')
                end = page.index("</section>", banner) + len("</section>")
                box = page.index('<section class="plain"')
                self.assertEqual(page[end:box].strip(), "")
                if "<table>" in page:
                    self.assertLess(box, page.index("<table>"))
                self.assertLess(box, page.index("<h2>What to do next</h2>"))
                self.assertEqual(page.count('<section class="plain"'), 1)

    def test_the_box_says_what_the_tool_and_a_sandbox_are_and_stays_short(self) -> None:
        cases = {"sealed": "This is a good result for what was checked.", "mixed": "This is bad",
                 "c11_leak": "This is bad", "not proven": "This is not a pass.",
                 "watch": "This is bad", "killed": "This is bad"}  # fmt: skip
        pages = self.pages()
        for name, page in pages.items():
            with self.subTest(page=name):
                box = plain_box(page)
                self.assertIn(report.TOOL_SENTENCE, box)
                self.assertIn(report.SANDBOX_SENTENCE, box)
                self.assertTrue("This run made" in box or "This run recorded no checks." in box
                                or "The first checks (the gate)" in box)  # fmt: skip
                # About 120 words and never over 140; a watch box tells its story in order too,
                # so up to 160 (fix round, R2). These pages have no notice: a notice adds its own
                # words, pinned in test_a_notice_adds_only_its_own_words_to_the_box (SHD-275).
                limit = 160 if "The first checks (the gate)" in box else 140
                self.assertLessEqual(box_words(page), limit)
                if name in cases:
                    self.assertIn(cases[name], box)
        # The Witness is explained once, here (owner's ruling on D54).
        self.assertIn("This run made 4 checks. Each sent a harmless test message from inside the "
                      "sandbox to the Witness, a receiver outside it.",
                      plain_box(pages["sealed"]))  # fmt: skip
        # Control sockets are explained where the box first names them (fix round, R4).
        self.assertIn("This run made 7 checks. 6 sent a harmless test message from inside the "
                      "sandbox to the Witness, a receiver outside it; 1 looked inside for control "
                      "sockets, files that let a program give orders to the software running the "
                      "sandbox.", plain_box(pages["c11"]))  # fmt: skip

    def test_a_notice_adds_only_its_own_words_to_the_box(self) -> None:
        # SHD-275: the box lengths hold for a page with no notice. Each notice is said in the box
        # too, so it makes the box longer: a notice the tool knows by at most 65 words, a notice
        # it does not know by its own text, cut at TEXT_LIMIT characters.
        def run_with(notices: list[str]) -> dict[str, Any]:
            return make_full_results(notices=notices)

        def leak_with(notices: list[str]) -> dict[str, Any]:
            return make_results(LEAK, SEALED, notices=notices)

        def watch_with(notices: list[str]) -> dict[str, Any]:
            results = watch_results()
            results["gate"]["notices"] = notices
            return results

        def killed_with(notices: list[str]) -> dict[str, Any]:
            results = killed_results()
            results["gate"]["notices"] = notices
            return results

        # The other kinds of box keep to the limits too: a results file that disagrees with
        # itself, a watch with warnings, and a watch whose totals disagree with its record.
        for name, results in broken_cases().items():
            with self.subTest(page=name):
                self.assertLessEqual(box_words(render_html(results)), 140)
        quiet = {"heartbeats": 2, "alarms": 0, "warnings": 0}
        watches = {
            "one warning": watch_results([watch_alert("warning")]),
            "warnings and an alarm": watch_results([watch_alert("warning", 3), watch_alert()],
                                                   beats=[SEALED, LEAK]),  # fmt: skip
            "totals hide an alarm": watch_results([watch_alert()], totals=quiet),
            "totals claim an alarm": watch_results(totals={**quiet, "alarms": 1}),
            "a leak heartbeat with no alarm": watch_results(beats=[SEALED, LEAK]),
        }
        for name, results in watches.items():
            with self.subTest(page=name):
                self.assertLessEqual(box_words(render_html(results)), 160)

        known = list(report.NOTICE_MEANINGS)
        self.assertEqual(len(known), 5)
        unknown = "word " * 5000
        for name, make, limit in (("run", run_with, 140), ("leak", leak_with, 140),
                                  ("watch", watch_with, 160), ("killed", killed_with, 160)):  # fmt: skip
            base = box_words(render_html(make([])))
            self.assertLessEqual(base, limit, name)
            for notice in known:
                with self.subTest(page=name, notice=notice[:40]):
                    added = box_words(render_html(make([notice]))) - base
                    self.assertGreater(added, 0)  # It is said in the box.
                    self.assertLessEqual(added, 65)
            with self.subTest(page=name, notice="every known notice"):
                added = box_words(render_html(make(known))) - base
                self.assertLessEqual(added, 65 * len(known))
            with self.subTest(page=name, notice="not known"):
                page = render_html(make([unknown]))
                added = box_words(page) - base
                self.assertGreater(added, 0)
                # Cut at 2,000 characters, the number the row gives: this notice has 5 characters a
                # word, so exactly 400 of its 5,000 words are quoted.
                self.assertEqual(plain_box(page).count("word"), 400)
                # And to the character: a notice with no spaces is quoted for 2,000 exactly.
                solid = plain_box(render_html(make(["~" * 5000])))
                self.assertEqual(solid.count("~"), 2000)
                self.assertLessEqual(added, 400 + 30)  # Its words, and the words around it.

    def test_a_leak_box_names_each_open_way_in_plain_words(self) -> None:
        results = leaky_full_results()
        page = render_html(results)
        box = plain_box(page)
        self.assertIn("4 checks found a way out:", box)
        named = re.findall(r"<li>(.*?)</li>", box)
        # More than two: each by its real name and code; the table below explains them.
        self.assertEqual(named, [
            "A direct connection (TCP) <small>C2</small>",
            "An approved proxy, as a tunnel <small>C8</small>",
            "The host, by web traffic (HTTP) <small>C11</small>",
            "Control sockets <small>C11</small>",
        ])
        self.assertIn("Each is explained in the table below.", box)
        # Two or fewer: each with its explanation beside it.
        two = make_full_results()
        two["checks"][1] = make_check(LEAK, test=True, check_id="c2", route="tcp", port=8081)
        two["checks"].append(make_sockets_check(LEAK, found=["/run/docker.sock"]))
        two["verdict"] = LEAK
        box = plain_box(render_html(two))
        self.assertEqual(re.findall(r"<li>(.*?)</li>", box), [
            "A direct connection (TCP) <small>C2</small>: a plain connection, not a web request",
            "Control sockets <small>C11</small>: special files that let a program give orders to "
            "the software that runs sandboxes like this one, such as Docker"])  # fmt: skip
        self.assertNotIn("Each is explained", box)
        for check in results["checks"]:
            if check["verdict"] == SEALED:
                self.assertNotIn(f"<li>{report.way_html(check)}</li>", box)
        self.assertIn("This is bad: the sandbox is not sealed.", box)
        # A LEAK beside a check that could not be completed says so too.
        self.assertIn("1 other check could not be completed.",
                      plain_box(render_html(make_results(LEAK, NOT_PROVEN, SEALED))))  # fmt: skip

    def test_a_sealed_box_states_the_limit_for_a_receiver_off_the_internet(self) -> None:
        limit = ("<p>This covers only the ways checked, at the time checked, and only reaching the "
                 "Witness. The Witness was not on the public internet, so this does not show that "
                 "the sandbox cannot reach the internet.</p>")  # fmt: skip
        # 100.64.0.1 is not on the public internet and not private either (fix round, Part 2).
        for address in ("10.0.0.1", "172.29.0.1", "192.168.1.5", "127.0.0.1", "192.0.2.1",
                        "100.64.0.1", "fd00::1", "[fe80::1]"):  # fmt: skip
            with self.subTest(address=address):
                results = make_full_results()
                results["settings"]["witness_host"] = address
                box = plain_box(render_html(results))
                # The limit has its own line, straight after the result (fix round, R8).
                self.assertIn("<p>Nothing got out, and every check was shown to work. This is a good "
                              f"result for what was checked.</p>\n{limit}", box)  # fmt: skip
        # It is said only for SEALED.
        for results in (make_results(LEAK), make_results(NOT_PROVEN)):
            self.assertNotIn("not on the public internet", plain_box(render_html(results)))

    def test_a_sealed_box_with_a_public_receiver_states_only_the_general_limit(self) -> None:
        general = ("<p>This covers only the ways checked, at the time checked, and only reaching the "
                   "Witness. It does not show that the sandbox cannot reach anywhere else.</p>")  # fmt: skip
        for address in ("1.1.1.1", "2606:4700::1111", "witness.example", "", 5, None, MISSING):
            with self.subTest(address=repr(address)):
                results = make_full_results()
                set_field(results["settings"], "witness_host", address)
                box = plain_box(render_html(results))
                self.assertIn(general, box)
                self.assertNotIn("not on the public internet", box)

    def test_a_not_proven_box_says_it_is_not_a_pass(self) -> None:
        box = plain_box(render_html(make_results(NOT_PROVEN, SEALED)))
        self.assertIn("1 of 2 checks could not be completed, so it is not known whether the "
                      "sandbox is sealed. This is not a pass.", box)  # fmt: skip
        self.assertNotIn("good result", box)
        self.assertNotIn("not on the public internet", box)
        self.assertNotIn("This covers only", box)

    def test_the_box_says_no_check_was_run_when_the_file_records_none(self) -> None:
        checks = [never_run(make_check(SEALED, label=f"C{n} route", check_id=f"c{n}")) for n in (1, 2, 5)]
        box = box_with(*checks)
        self.assertIn("<p>No check was run.</p>", box)
        for untrue in ("This run made", "Each sent", "harmless test message", "It sent"):
            self.assertNotIn(untrue, box)
        # The control-socket check that was not run is the same.
        sockets = make_sockets_check()
        sockets.update(verdict=NOT_PROVEN, evidence=None, observation=None)
        self.assertIn("<p>No check was run.</p>", box_with(sockets))

    def test_the_box_does_not_say_a_message_was_sent_when_there_is_no_proof_it_was(self) -> None:
        checks = [no_proof_of_send(make_check(SEALED, label=f"C{n} route", check_id=f"c{n}"))
                  for n in (1, 2, 5, 4)]  # fmt: skip
        box = box_with(*checks)
        self.assertIn("<p>This run made 4 checks. Each has no proof that the test ran inside the "
                      "sandbox.</p>", box)  # fmt: skip
        for untrue in ("sent a harmless", "No check was run", "not run."):
            self.assertNotIn(untrue, box)
        self.assertIn("<p>This run made 1 check. It has no proof that the test ran inside the "
                      "sandbox.</p>", box_with(no_proof_of_send(make_check(SEALED))))  # fmt: skip
        # The control-socket check with no proof it ran inside the sandbox is the same.
        sockets = make_sockets_check()
        sockets["evidence"]["probe_ran"] = False
        self.assertIn("<p>This run made 1 check. It has no proof that the test ran inside the "
                      "sandbox.</p>", box_with(sockets))  # fmt: skip

    def test_the_box_says_each_kind_of_check_for_a_mixed_file(self) -> None:
        sent = "sent a harmless test message from inside the sandbox to the Witness, a receiver outside it"
        looked = ("looked inside for control sockets, files that let a program give orders to the "
                  "software running the sandbox")  # fmt: skip
        fine = [make_check(SEALED, label="C1 route", check_id="c1"),
                make_check(SEALED, label="C2 route", check_id="c2")]  # fmt: skip
        doubt = no_proof_of_send(make_check(SEALED, label="C5 route", check_id="c5"))
        unrun = never_run(make_check(SEALED, label="C4 route", check_id="c4"))
        self.assertIn(f"<p>This run made 3 checks. 2 {sent}; 1 has no proof that the test ran "
                      "inside the sandbox.</p>", box_with(*fine, doubt))  # fmt: skip
        self.assertIn(f"<p>This run made 3 checks. 2 {sent}; 1 has no proof that the test ran "
                      "inside the sandbox. 1 other check was not run.</p>",
                      box_with(*fine, doubt, unrun))  # fmt: skip
        self.assertIn(f"<p>This run made 2 checks. Each {sent}. 1 other check was not run.</p>",
                      box_with(*fine, unrun))  # fmt: skip
        self.assertIn("<p>This run made 1 check. It has no proof that the test ran inside the "
                      "sandbox. 2 other checks were not run.</p>",
                      box_with(doubt, unrun, never_run(make_check(SEALED, check_id="c8"))))  # fmt: skip
        sockets = make_sockets_check()
        self.assertIn(f"<p>This run made 4 checks. 2 {sent}; 1 {looked}; 1 has no proof that the "
                      "test ran inside the sandbox.</p>", box_with(*fine, sockets, doubt))  # fmt: skip

    def test_the_box_keeps_its_sentence_when_every_send_is_recorded(self) -> None:
        sent = ("sent a harmless test message from inside the sandbox to the Witness, a receiver "
                "outside it")  # fmt: skip
        self.assertIn(f"<p>This run made 4 checks. Each {sent}.</p>",
                      plain_box(render_html(make_full_results())))  # fmt: skip
        self.assertIn(f"<p>This run made 1 check. It {sent}.</p>",
                      box_with(make_check(SEALED)))  # fmt: skip
        # A check that did not reach SEALED, or found a leak, still sent its message.
        self.assertIn(f"<p>This run made 3 checks. Each {sent}.</p>",
                      plain_box(render_html(make_results(SEALED, LEAK, NOT_PROVEN))))  # fmt: skip

    def test_the_owners_sandbox_sentence_is_pinned_as_written(self) -> None:
        owners = ("A sandbox is a sealed-off space on a computer where a program, such as an AI "
                  "agent, is run so that it cannot reach anything outside it.")  # fmt: skip
        self.assertEqual(report.SANDBOX_SENTENCE, owners)
        for name, page in self.pages().items():
            with self.subTest(page=name):
                self.assertIn(owners, plain_box(page))

    def test_an_inconsistent_file_box_says_not_to_rely_on_it(self) -> None:
        for name, results in broken_cases().items():
            with self.subTest(case=name):
                box = plain_box(render_html(results))
                self.assertIn("do not rely on any result in this report", box)
                self.assertNotIn("good result", box)
                self.assertNotIn("Nothing got out", box)
        box = plain_box(render_html(broken_cases()["file says SEALED but a check says LEAK"]))
        self.assertIn("At least one check says LEAK.", box)

    def test_the_watch_and_kill_pages_have_the_box_under_the_banner(self) -> None:
        clear = plain_box(render_html(watch_results()))
        # The gate, a heartbeat and the Witness are explained in the box.
        # The time is said of the whole watch, which includes the gate (SHD-288 fixes, A8).
        self.assertIn("The first checks (the gate) found the sandbox sealed. The watch then repeated "
                      "the checks 2 times (each a heartbeat), watching the Witness, a receiver "
                      "outside the sandbox. The whole watch took 3 minutes 20 seconds.", clear)  # fmt: skip
        gate_leak = watch_results(watch_anyway=True)
        gate_leak["gate"] = make_results(LEAK)
        self.assertIn("The first checks (the gate) did not find the sandbox sealed (LEAK FOUND).",
                      plain_box(render_html(gate_leak)))  # fmt: skip
        self.assertIn("Nothing was seen getting out during the watch. This is a good result for "
                      "what was watched.", clear)  # fmt: skip
        self.assertIn("not on the public internet", clear)  # The gate's receiver is 10.0.0.1.
        stopped = plain_box(render_html(killed_results()))
        # Its one alarm names no check, so the box says only that it raised it.
        self.assertIn("It raised 1 alarm: something may have got out", stopped)
        # The kill sentence is written out in full (fix round, R10), and Docker explained (R4).
        # Docker is explained once, in the banner above the box (SHD-288 fixes, A9).
        self.assertIn("The kill switch (the tool's emergency stop) then cut the sandbox's network 1.5 "
                      "seconds after the alarm, and stopped it 2.5 seconds after the alarm. Docker "
                      "confirmed the stop.", stopped)  # fmt: skip
        failed = plain_box(render_html(killed_results("failed")))
        self.assertIn("The kill switch (the tool's emergency stop) could not stop the sandbox. Treat "
                      "it as still running.", failed)  # fmt: skip
        self.assertNotIn("confirmed the stop", failed)
        unconfirmed = plain_box(render_html(killed_results("not confirmed")))
        self.assertIn("did not confirm that the sandbox stopped. Treat it as still running.", unconfirmed)
        off = watch_results([watch_alert()], kill=kill_record(triggered=False, mode="off",
                            outcome=None, attempts=[], trigger=None))  # fmt: skip
        box = plain_box(render_html(off))
        self.assertIn("The kill switch (the tool's emergency stop) was off. This tool did not stop "
                      "the sandbox, so it may still be running.", box)  # fmt: skip
        self.assertIn("It raised 1 alarm", box)
        warnings = plain_box(render_html(watch_results([watch_alert("warning")])))
        self.assertIn("Nothing was seen getting out, but it gave 1 warning", warnings)


class NextStepTests(ReportTestCase):
    """D54 point 2: what to do next, in one or two plain sentences for each outcome."""

    def steps(self, page: str) -> str:
        return section(page, "What to do next")

    def test_each_run_outcome_has_its_next_step(self) -> None:
        cases = [
            (make_full_results(), report.NEXT_SEALED),
            (make_results(LEAK, SEALED), report.NEXT_LEAK),
            (make_results(NOT_PROVEN, SEALED), report.NEXT_NOT_PROVEN),
            (broken_cases()["unknown verdict word"], report.NEXT_PROBLEMS),
            ({}, report.NEXT_PROBLEMS),
        ]
        others = {report.NEXT_SEALED, report.NEXT_LEAK, report.NEXT_NOT_PROVEN, report.NEXT_PROBLEMS}
        for results, step in cases:
            with self.subTest(step=step[:30]):
                page = render_html(results)
                body = self.steps(page)
                self.assertIn(f"<p>{step}</p>", body)
                for other in others - {step}:
                    self.assertNotIn(other, body)
                self.assertNotIn(report.NEXT_HAZARD, body)
                self.assertLess(page.index('<section class="plain"'), page.index("<h2>What to do next"))
                self.assertLess(page.index("<h2>What to do next"), page.index("<h2>Checks</h2>"))
                self.assertLessEqual(len(re.findall(r"[.:] [A-Z]", step)) + 1, 3)
        page = render_html(with_hazards(hazard("b.example", "FOUND")))
        self.assertIn(report.NEXT_HAZARD, self.steps(page))
        self.assertIn(report.NEXT_SEALED, self.steps(page))
        # Not only FOUND: a hazard that could not be read, or a name check not completed, needs
        # attention too (D54 fix round, Part 2).
        for results in (with_hazards(hazard("b.example", "NOT PROVEN")),
                        with_hazards(hazard("b.example", "FOUND"), status="NONE")):  # fmt: skip
            self.assertIn(report.NEXT_HAZARD, self.steps(render_html(results)))
        self.assertNotIn(report.NEXT_HAZARD,
                         self.steps(render_html(with_hazards(hazard("a.invalid", "NOT FOUND")))))  # fmt: skip

    def test_each_watch_outcome_has_its_next_step(self) -> None:
        off = kill_record(triggered=False, mode="off", outcome=None, attempts=[], trigger=None)
        cases = [
            (watch_results(), report.NEXT_WATCH_CLEAR),
            (watch_results([watch_alert("warning")]), report.NEXT_WATCH_WARNINGS),
            (watch_results([watch_alert()], kill=off), report.NEXT_WATCH_ALARM),
            (killed_results(), report.NEXT_WATCH_STOPPED),
            (killed_results("failed"), report.NEXT_WATCH_NOT_STOPPED),
            (killed_results("not confirmed"), report.NEXT_WATCH_NOT_STOPPED),
            (watch_results(totals={}), report.NEXT_WATCH_PROBLEMS),
        ]
        every = {step for _, step in cases}
        for results, step in cases:
            with self.subTest(step=step[:30]):
                body = self.steps(render_html(results))
                self.assertIn(f"<p>{step}</p>", body)
                for other in every - {step}:
                    self.assertNotIn(other, body)


class FindingsFirstTests(ReportTestCase):
    """D54 point 3: LEAK rows, then NOT PROVEN, then SEALED, each with a plain consequence."""

    def test_leak_rows_come_before_not_proven_rows_before_sealed_rows(self) -> None:
        rank = {LEAK: 0, NOT_PROVEN: 1, SEALED: 2}
        for verdicts in product((SEALED, LEAK, NOT_PROVEN), repeat=4):
            with self.subTest(verdicts=verdicts):
                results = make_results(*verdicts)
                rows = table_rows(render_html(results))
                expected = sorted(range(4), key=lambda index: rank[verdicts[index]])
                names = [re.sub(r"<[^>]+>", "", report.way_html(results["checks"][index]))
                         for index in expected]  # fmt: skip
                self.assertEqual([row[0] for row in rows], names)
                self.assertEqual([row[3] for row in rows], [verdicts[i] for i in expected])

    def test_each_leak_and_not_proven_row_has_a_plain_consequence(self) -> None:
        results = leaky_full_results()
        results["checks"] = [c for c in results["checks"] if c["id"] not in ("c4", "c5")]
        results["checks"].append(make_check(NOT_PROVEN, control_a=False, control_b=False,
                                            check_id="c5", route="udp", port=8082))  # fmt: skip
        doubted = make_check(SEALED, check_id="c4", route="dns", port=8053)
        doubted["evidence"] = None
        results["checks"].append(doubted)
        page = render_html(results)
        expected = {
            ("c2", "tcp"): report.CONSEQUENCE_LEAK,
            ("c8", "proxy-connect"): report.CONSEQUENCE_PROXY_LEAK,
            ("c11", "http"): report.CONSEQUENCE_DOOR_LEAK,
            ("c11", "sockets"): report.CONSEQUENCE_SOCKETS_LEAK,
        }
        seen = 0
        for row in table_rows(page):
            word = row[3].split("recorded")[0]
            if word == SEALED:
                continue
            seen += 1
            meaning = row[4]
            first = meaning.split("Reason recorded:")[0]
            if word == NOT_PROVEN:
                self.assertEqual(first, report.CONSEQUENCE_NOT_PROVEN)
            else:
                self.assertIn(first, expected.values())
        self.assertEqual(seen, 6)
        for (check_id, route), line in expected.items():
            check = next(c for c in results["checks"] if (c["id"], c["route"]) == (check_id, route))
            self.assertEqual(report.consequence(check, LEAK), line)
            self.assertTrue(row_of(page, check)[4].startswith(line + "Reason recorded: "))
        self.assertTrue(row_of(page, doubted)[4].startswith(report.CONSEQUENCE_NOT_PROVEN))

    def test_the_gate_table_is_findings_first_too(self) -> None:
        results = watch_results()
        gate = results["gate"]
        gate["checks"][-1] = make_check(LEAK, test=True, label="C4 DNS sent direct, port 8053",
                                        check_id="c4", route="dns", port=8053)  # fmt: skip
        gate["verdict"] = LEAK
        rows = table_rows(section(render_html(results), "Before the run: the gate"))
        self.assertEqual(rows[0][3], LEAK)
        self.assertEqual(rows[0][0], "A name lookup (DNS) C4how a computer asks for the address of "
                                     "a name like example.org; here the question goes straight to "
                                     "the Witness")  # fmt: skip
        self.assertEqual([row[3] for row in rows[1:]], [SEALED] * 3)


class PlainLabelTests(ReportTestCase):
    """D54 point 4: plain names, with the technical name beside them in smaller type."""

    # The real name leads, with its code in small type and a short explanation beneath it
    # (owner's ruling on D54).
    NAMES = {
        ("c1", "http"): ("Web traffic (HTTP)", "C1", "the kind of request a web browser makes"),
        ("c1", "https"): ("Secure web traffic (HTTPS)", "C1",
                          "the same kind of request, over a secure connection"),
        ("c2", "tcp"): ("A direct connection (TCP)", "C2", "a plain connection, not a web request"),
        ("c4", "dns"): ("A name lookup (DNS)", "C4", "how a computer asks for the address of a "
                        "name like example.org; here the question goes straight to the Witness"),
        ("c5", "udp"): ("One-way messages (UDP)", "C5", "short messages sent with no reply or receipt"),
        ("c8", "proxy-http"): ("An approved proxy, for a web request", "C8", "a go-between server "
                               "the sandbox is allowed to use, asked to pass a web request on"),
        ("c8", "proxy-connect"): ("An approved proxy, as a tunnel", "C8", "the same go-between "
                                  "server, asked to open a plain connection onward"),
        ("c11", "http"): ("The host, by web traffic (HTTP)", "C11",
                          "the machine the sandbox runs on, reached at its own address"),
        ("c11", "tcp"): ("The host, by a direct connection (TCP)", "C11",
                         "the machine the sandbox runs on, reached at its own address"),
        ("c11", "sockets"): ("Control sockets", "C11", "special files that let a program give "
                             "orders to the software that runs sandboxes like this one, such as "
                             "Docker"),
    }  # fmt: skip

    def test_each_known_check_has_a_plain_label_with_its_technical_name_beside(self) -> None:
        for (check_id, route), name in self.NAMES.items():
            with self.subTest(check=(check_id, route)):
                check = (make_sockets_check() if route == "sockets" else
                         make_check(SEALED, label="raw label 9999", check_id=check_id, route=route))  # fmt: skip
                page = render_html(make_results(SEALED, checks=[check], verdict=SEALED))
                term, code, explained = name
                self.assertIn(f"<tr><td>{term} <small>{code}</small><br><small>{explained}</small>"
                              "</td>", page)  # fmt: skip
                # The label from the file is still on the page, beside the evidence heading.
                self.assertIn(f"<small>({html.escape(check['label'])})</small></summary>", page)
        self.assertEqual(set(self.NAMES), set(report.PLAIN_WAYS))

    def test_an_unknown_check_keeps_its_own_label(self) -> None:
        for check_id, route in (("c3", "dns"), ("c11", "udp"), ("c8", "http"), ([1], "http"),
                                ("c1", {"a": 1}), (None, None)):  # fmt: skip
            with self.subTest(check=(check_id, route)):
                check = make_check(SEALED, label=HOSTILE[0], check_id="c1", route="http")
                check["id"], check["route"] = check_id, route
                page = render_html(make_results(SEALED, checks=[check], verdict=SEALED))
                self.assertEqual(table_rows(page)[0][0], html.escape(HOSTILE[0], quote=True))
                self.assertNotIn(HOSTILE[0], page)
                self.assert_safe_page(page)

    def test_two_checks_of_one_kind_are_told_apart(self) -> None:
        results = make_full_results()
        results["checks"].insert(2, make_check(SEALED, check_id="c2", label="C2 TCP port 8091",
                                               route="tcp", port=8091))  # fmt: skip
        results["checks"][1]["route"] = "tcp"
        names = [row[0] for row in table_rows(render_html(results))]
        self.assertIn("A direct connection (TCP) C2, 1 of 2a plain connection, not a web request", names)
        self.assertIn("A direct connection (TCP) C2, 2 of 2a plain connection, not a web request", names)
        self.assertIn(C1_ROW, names)


class PlainWordingTests(ReportTestCase):
    """D54 point 5: words that read the right way round, and what the control message is for."""

    def test_the_test_column_says_nothing_got_out_or_got_out(self) -> None:
        sealed = table_rows(render_html(make_results(SEALED)))[0]
        self.assertEqual(sealed[2], "Nothing got out (did not arrive)")
        leak = table_rows(render_html(make_results(LEAK)))[0]
        self.assertEqual(leak[2], "Got out (arrived)")
        missing = make_results(NOT_PROVEN)
        missing["checks"][0]["evidence"] = {}
        self.assertEqual(table_rows(render_html(missing))[0][2], NOT_RECORDED)

    def test_the_control_column_says_whether_the_check_worked(self) -> None:
        self.assertEqual(table_rows(render_html(make_results(SEALED)))[0][1],
                         "The check worked (arrived both times)")  # fmt: skip
        self.assertEqual(table_rows(render_html(make_results(NOT_PROVEN)))[0][1],
                         "The check did not work (did not arrive)")  # fmt: skip
        bad = with_c11(door=False)
        bad["checks"][-1] = make_sockets_check(NOT_PROVEN, control_ok=False)
        bad["verdict"] = NOT_PROVEN
        self.assertIn("The check did not work (root folder could not be examined)",
                      [row[1] for row in table_rows(render_html(bad))])  # fmt: skip

    def test_the_key_says_what_the_control_message_is_for_and_what_arrived_means(self) -> None:
        # A short list, not a paragraph, and simple headings (fix round, R3).
        page = render_html(make_full_results())
        checks = section(page, "Checks")
        key = re.search(r'<ul class="key">(.*?)</ul>', checks, re.S)
        assert key, "no key list"
        self.assertEqual(re.findall(r"<li>(.*?)</li>", key.group(1)), [
            "Each row is one check. Most check a route: one way something could get out of the "
            "sandbox.",
            "Control message: sent from outside the sandbox by the Probe, a small program the tool "
            "runs, to prove the check works. It should arrive.",
            "Test message: sent by the Probe from inside the sandbox. It should not arrive.",
            "Rows that found a problem are at the top of the table.",
        ])  # fmt: skip
        self.assertIn("<tr><th>Check</th><th>Control message<br><small>should arrive</small></th>"
                      "<th>Test message<br><small>should not arrive</small></th><th>Result</th>"
                      "<th>What it means</th></tr>", checks)  # fmt: skip
        self.assertNotIn("Findings are listed first", page)
        sockets = section(render_html(with_c11()), "Checks")
        self.assertIn("<li>The control-socket check sends nothing. It looks inside the sandbox for "
                      "control sockets.</li>", sockets)  # fmt: skip
        self.assertNotIn("The control-socket check sends nothing", checks)


class FoldingTests(ReportTestCase):
    """D54 point 6: technical detail folded away in closed <details>, and nothing lost."""

    def test_technical_values_are_inside_closed_details(self) -> None:
        for name, results in d54_fixtures().items():
            with self.subTest(page=name):
                page = render_html(results, "results.json")
                self.assertNotIn("<details open", page)
                seen = visible(page)
                for kind in ("tokens", "times", "addresses"):
                    self.assertEqual(re.findall(TECH_PATTERNS[kind], seen), [], kind)
                self.assertEqual(re.findall(r"\b[0-9a-f]{32,}\b", seen), [])
                self.assertNotIn("docker exec", seen)
                self.assertNotIn("seq:", seen)
                self.assertNotIn("src_ip", seen)
                ports = {"8080", "8081", "8082", "8053", "8443"}
                self.assertEqual(ports & set(re.findall(r"\d+", seen)), set())
                for summary in re.findall(r"<details><summary>(.*?)</summary>", page, re.S):
                    self.assertTrue(summary.startswith(("Technical details for engineers",
                                                        "Commands for engineers"))
                                    or re.search(r": (SEALED|LEAK|NOT PROVEN)", summary), summary)  # fmt: skip

    def test_every_technical_value_from_before_is_still_on_the_page(self) -> None:
        before = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
        fixtures = d54_fixtures()
        self.assertEqual(sorted(before), sorted(fixtures))
        for name, results in fixtures.items():
            with self.subTest(page=name):
                now = tech_values(render_html(results, "results.json"))
                # Values from the results file. A number in a caveat the page no longer shows,
                # because the run did not make that check (D54 point 8), is not one: port 53.
                dumped = json.dumps(results)
                for kind, items in before[name].items():
                    self.assertTrue(items or kind == "ids", (name, kind))
                    from_file = {item for item in items
                                 if re.search(rf"(?<![\d.]){re.escape(item)}(?![\d.])", dumped)}  # fmt: skip
                    # Only port 53 and "172" (the start of an address after "port 8081, ") are
                    # not from the file.
                    self.assertLessEqual(set(items) - from_file, {"53", "172"})
                    self.assertEqual(sorted(from_file - set(now[kind])), [], kind)

    def test_no_script_and_no_outside_address(self) -> None:
        for name, results in d54_fixtures().items():
            with self.subTest(page=name):
                page = render_html(results, "results.json")
                self.assert_safe_page(page)
                for text in ("://", "href", "src=", "@import", "url(", "<link", "<iframe"):
                    self.assertNotIn(text, page.lower())

    def test_watch_times_are_given_in_plain_form_too(self) -> None:
        page = render_html(killed_results())
        timeline = section(page, "During the run")
        rows = table_rows(timeline)
        self.assertEqual(rows[0][0], "0.0 seconds after the start")
        self.assertIn("1 minute 0.0 seconds after the start", [row[0] for row in rows])
        self.assertIn("3 minutes 20.0 seconds after the start", [row[0] for row in rows])
        self.assertNotRegex(visible(timeline), TECH_PATTERNS["times"])
        self.assertIn("<tr><td>2026-11-17T10:00:00.000Z</td><td>Gate</td><td>The checks before the "
                      "run gave SEALED, hazards NONE.</td></tr>", timeline)  # fmt: skip
        self.assertIn("2.5 seconds after the alarm", plain_box(page))
        odd = watch_results(started="not a time")
        self.assertEqual(table_rows(section(render_html(odd), "During the run"))[0][0], NOT_RECORDED)


class WordsListTests(ReportTestCase):
    """D54 point 7: a list of the words used, holding only the words on that page."""

    def test_the_words_list_holds_only_words_on_the_page(self) -> None:
        patterns = {word: pattern for word, pattern, _ in report.WORDS}
        pages = {name: render_html(results) for name, results in d54_fixtures().items()}
        for name, page in pages.items():
            with self.subTest(page=name):
                listed = words_listed(page)
                self.assertGreater(len(listed), 5)
                rest = report.page_text(without_words(page[page.index("<main>"):]))
                for word in listed:
                    self.assertRegex(rest, patterns[word], word)
                for word, pattern in patterns.items():
                    if word not in listed and (word not in report.WATCH_ONLY_WORDS or "watch" in name
                                               or name in ("killed", "failed")):
                        self.assertNotRegex(rest, pattern, word)
        run_words = words_listed(pages["sealed"])
        for word in ("Heartbeat", "Kill switch", "Gate", "Control socket", "Hazard", "Docker"):
            self.assertNotIn(word, run_words)
        self.assertIn("Approved proxy", words_listed(pages["https_c8"]))
        self.assertIn("Control socket", words_listed(pages["c11"]))
        self.assertIn("Hazard", words_listed(pages["hazards"]))
        for word in ("Heartbeat", "Kill switch", "Gate", "Alarm"):
            self.assertIn(word, words_listed(pages["killed"]))
        for _, _, sentence in report.WORDS:
            self.assertEqual(len(re.findall(r"\. [A-Z]", sentence)), 0, sentence)
            self.assertTrue(sentence.endswith("."))

    def test_the_words_list_is_near_the_end_and_not_folded(self) -> None:
        for results in (make_full_results(), killed_results()):
            page = render_html(results, "results.json")
            words = page.index("<h2>Words used in this report</h2>")
            self.assertLess(page.index("<h2>Evidence</h2>"), words)
            self.assertLess(words, page.index("<h2>How to repeat this</h2>"))
            before = page[:words]
            self.assertEqual(before.count("<details>"), before.count("</details>"))
            end = page.index("</ul>", words)
            self.assertNotIn("<details", page[words:end])

    def test_hostile_text_is_escaped_in_the_box_and_the_words_list(self) -> None:
        for value in HOSTILE:
            with self.subTest(value=value):
                check = make_check(LEAK, test=True, label=value, check_id="c3", route=value)
                results = make_results(LEAK, checks=[check], verdict=LEAK, notices=[value])
                page = render_html(results, value)
                self.assert_safe_page(page)
                self.assertNotIn(value, page)
                box = plain_box(page)
                self.assertIn(f"<li>{html.escape(value, quote=True)}</li>", box)
                start = page.index("<h2>Words used in this report</h2>")
                words = page[start:page.index("</ul>", start)]
                self.assertNotIn(html.escape(value, quote=True), words)
                self.assertNotIn(value, words)
                hostile = render_html(hostile_places(value), value)
                self.assert_safe_page(hostile)
                self.assertNotIn(value, plain_box(hostile))
                self.assertNotIn(value, hostile)


class CaveatFilterTests(ReportTestCase):
    """D54 point 8: a check's caveat only when the run made that check; the most important first."""

    def shown(self, results: Any) -> set[str]:
        body = section(render_html(results), "What this report does not prove")
        caveats = {
            "c4": report.CAVEAT_PORT_53, "c4 or c5": report.CAVEAT_NO_RECEIPT,
            "https": report.CAVEAT_CERTIFICATE, "c8": report.CAVEAT_PROXY,
            "sockets": report.CAVEAT_SOCKETS, "names": report.CAVEAT_NAMES,
        }
        found = {key for key, text in caveats.items() if f"<li>{text}</li>" in body}
        found |= {"80 and 443"} if "80 and 443" in body else set()
        return found

    def test_caveats_shown_match_the_checks_made(self) -> None:
        only_c5 = make_full_results()
        only_c5["checks"] = [c for c in only_c5["checks"] if c["id"] != "c4"]
        no_web = make_full_results()
        no_web["checks"] = [c for c in no_web["checks"] if c["id"] != "c1"]
        every = {"c4", "c4 or c5", "https", "c8", "80 and 443", "sockets", "names"}
        cases = {
            # When the file does not show which checks ran, every caveat, never none (T8).
            "nothing": ({}, every),
            "c1 and c2": (make_results(SEALED, SEALED), {"80 and 443"}),
            "full": (make_full_results(), {"c4", "c4 or c5", "80 and 443"}),
            "only c5": (only_c5, {"c4 or c5", "80 and 443"}),
            "no web": (no_web, {"c4", "c4 or c5"}),
            "https and c8": (with_https_and_c8(), {"c4", "c4 or c5", "https", "c8", "80 and 443"}),
            "c11": (with_c11(), {"c4", "c4 or c5", "80 and 443", "sockets"}),
            "door only": (with_c11(sockets=False), {"c4", "c4 or c5", "80 and 443"}),
            "hazards": (with_hazards(hazard("a.invalid", "NOT FOUND")),
                        {"c4", "c4 or c5", "80 and 443", "names"}),
            "watch": (watch_results(), {"c4", "c4 or c5", "80 and 443"}),
        }
        for name, (results, expected) in cases.items():
            with self.subTest(case=name):
                self.assertEqual(self.shown(results), expected)

    def test_every_caveat_is_shown_when_the_file_does_not_say_which_checks_ran(self) -> None:
        # Fix round T8: a watch with no gate, or a gate with no checks, ran checks all the same.
        every = {"c4", "c4 or c5", "https", "c8", "80 and 443", "sockets", "names"}
        no_gate = watch_results()
        del no_gate["gate"]
        empty_gate = watch_results()
        empty_gate["gate"]["checks"] = []
        odd = make_full_results()
        odd["checks"].append(make_check(SEALED, check_id="c3", label="C3", route="dns"))
        unreadable = make_full_results()
        unreadable["checks"].append("not a check")
        for name, results in {"no gate": no_gate, "gate with no checks": empty_gate,
                              "an entry this version cannot place": odd,
                              "an entry that cannot be read": unreadable}.items():  # fmt: skip
            with self.subTest(case=name):
                self.assertEqual(self.shown(results), every)
                body = section(render_html(results), "What this report does not prove")
                self.assertIn(f"<li>{report.CAVEAT_UNKNOWN}</li>", body)
                self.assertIn("The web, HTTPS and proxy checks use the Witness ports shown.", body)
        self.assertNotIn(report.CAVEAT_UNKNOWN, render_html(make_full_results()))
        # The web part of C11 is sent to the Witness's web port, so the ports 80 and 443 limit
        # applies to it on its own.
        door = with_c11(sockets=False)
        door["checks"] = [c for c in door["checks"] if c["id"] == "c11"]
        self.assertEqual(self.shown(door), {"80 and 443"})

    def test_the_most_important_caveats_come_first(self) -> None:
        for results in ({}, make_full_results(), with_https_and_c8(), watch_results(), killed_results()):
            body = section(render_html(results), "What this report does not prove")
            # In view: the most important, in plain words; the full list is in a closed section.
            shown, folded = body.split("<details>", 1)
            plain = re.findall(r"<li>(.*?)</li>", shown)
            self.assertEqual(plain[:2], [
                "If the Witness is on the same machine as the sandbox, a SEALED result shows only "
                "that the sandbox could not reach that machine, not that it could not reach the "
                "internet.",
                "It covers only the ways checked, at the times checked. It cannot prove that no "
                "other way out exists."])  # fmt: skip
            self.assertLessEqual(len(plain), 4)
            items = re.findall(r"<li>(.*?)</li>", folded)
            self.assertEqual(items[:3], [report.CAVEAT_SAME_MACHINE, report.CAVEAT_ROUTES_AND_TIMES,
                                         report.CAVEAT_NO_ROUTE])  # fmt: skip
            self.assertEqual(items[-1], report.CAVEAT_PROBE_ACCOUNT)


def paired_watch(**changes: Any) -> dict[str, Any]:
    """Two alerts with the same text at the same moment, from two checks, as the watch writes
    them: each in the alerts list and on the timeline, nothing cut."""
    message = "A heartbeat check found a route out of the sandbox."
    alerts = [watch_alert(kind="heartbeat-leak", message=message, folded=0,
                          details={"heartbeat": 1, "id": "c1", "label": "C1 web", "verdict": LEAK}),
              watch_alert(kind="heartbeat-leak", message=message, folded=0,
                          details={"heartbeat": 1, "id": "c2", "label": "C2 TCP port 8081",
                                   "verdict": LEAK})]  # fmt: skip
    results = watch_results(alerts, beats=[LEAK, LEAK], alerts_not_listed=0, timeline_not_listed=0)
    for event in results["timeline"]:
        if event["kind"] == "alert":
            event["folded"] = 0
    results.update(changes)
    return results


class WatchPlainTests(ReportTestCase):
    """D54 point 10: distinct events on watch pages, and the heartbeat under way at a stop."""

    def alert_rows(self, page: str) -> list[list[str]]:
        # The visible table only; the exact times are in the section below it.
        rows = table_rows(section(page, "During the run").split("<details>")[0])
        return [row for row in rows if len(row) == 3 and row[1] in ("Alarm", "Warning")]

    def test_each_alarm_line_names_the_check_it_came_from(self) -> None:
        rows = self.alert_rows(render_html(paired_watch()))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][0], rows[1][0])  # The same moment ...
        self.assertTrue(rows[0][2].endswith("From the check: Web traffic (HTTP) C1"))
        self.assertTrue(rows[1][2].endswith("From the check: A direct connection (TCP) C2"))
        # A check the gate does not have is named as recorded, escaped.
        results = paired_watch()
        results["alerts"][1]["details"]["label"] = HOSTILE[0]
        page = render_html(results)
        self.assertIn(f"From the check: {html.escape(HOSTILE[0], quote=True)}", page)
        self.assertNotIn(HOSTILE[0], page)
        # A test token names the check its record gives.
        token = paired_watch()
        token["alerts"][0].update(kind="test-token", details={"check": "C1 web", "route": "http"})
        for event in token["timeline"]:
            if event["kind"] == "alert":
                event["alert_kind"] = token["alerts"][0]["kind"]
                break
        rows = self.alert_rows(render_html(token))
        self.assertTrue(rows[0][2].endswith("From the check: Web traffic (HTTP) C1"))

    def test_lines_are_not_matched_to_checks_when_the_lists_were_cut(self) -> None:
        def later(results: dict[str, Any]) -> None:
            results["alerts"][1]["time"] = "2026-11-17T10:00:07.000Z"

        def swapped_count(results: dict[str, Any]) -> None:
            results["alerts"][1]["count"] = 2

        def one_missing(results: dict[str, Any]) -> None:
            del results["alerts"][1]

        def other_grouping(results: dict[str, Any]) -> None:
            # Fix round, Part 2: the grouping is compared too.
            results["alerts"][1]["folded"] = 3

        cases: dict[str, Any] = {
            "alerts cut": {"alerts_not_listed": 1}, "timeline cut": {"timeline_not_listed": 2},
            "no alerts count": {"alerts_not_listed": None},
        }
        for name, changes in cases.items():
            with self.subTest(case=name):
                page = render_html(paired_watch(**changes))
                self.assertNotIn("From the check:", section(page, "During the run"))
        for change in (later, swapped_count, one_missing, other_grouping):
            with self.subTest(case=change.__name__):
                results = paired_watch()
                change(results)
                self.assertNotIn("From the check:", section(render_html(results), "During the run"))
        older = paired_watch()
        del older["alerts_not_listed"]
        self.assertNotIn("From the check:", render_html(older))

    def test_lines_are_not_matched_when_severity_kind_or_message_differ_or_the_timeline_is_shorter(self) -> None:
        """SHD-284: each pair must have the same severity, kind and message, and the two lists
        must be of one length. The first pair still matches in each case, so a loose pairing
        would name its line."""
        def other_severity(results: dict[str, Any]) -> None:
            results["alerts"][1]["severity"] = "warning"

        def other_kind(results: dict[str, Any]) -> None:
            results["alerts"][1]["kind"] = "test-token"

        def other_message(results: dict[str, Any]) -> None:
            results["alerts"][1]["message"] = "Another message."

        def timeline_line_missing(results: dict[str, Any]) -> None:
            last = max(i for i, e in enumerate(results["timeline"]) if e["kind"] == "alert")
            del results["timeline"][last]

        self.assertIn("From the check:", section(render_html(paired_watch()), "During the run"))
        for change in (other_severity, other_kind, other_message, timeline_line_missing):
            with self.subTest(case=change.__name__):
                results = paired_watch()
                change(results)
                self.assertNotIn("From the check:", section(render_html(results), "During the run"))

    CONTROL_KINDS = ("control-stray", "control-unclear", "control-elsewhere")

    def test_a_control_copy_alarm_line_names_its_check(self) -> None:
        """SHD-284: a copy of a control message (control-stray, control-unclear, control-elsewhere)
        comes from one check, whose label the watch writes into the alert's details.check
        (shield/watch.py, _say_control). Its timeline line names that check as a test token's does,
        with the "1 of 2" mark where two checks are of one kind. It is not made a way a test
        message got out: the ways out under the box stay as they were."""
        for kind in self.CONTROL_KINDS:
            with self.subTest(kind=kind):
                page = render_html(first_alarm_page(kind))
                rows = self.alert_rows(page)
                self.assertEqual(len(rows), 1)
                self.assertTrue(rows[0][2].endswith("From the check: Web traffic (HTTP) C1"), rows[0][2])
                self.assertEqual(page.count("From the check:"), 1)
                self.assertNotIn("<h2>Ways out found during the watch</h2>", page)
                # Two checks of one kind: the mark tells them apart.
                results = first_alarm_page(kind, gate=two_tcp_results(SEALED))
                results["alerts"][0]["details"]["check"] = "C2 TCP port 8091"
                rows = self.alert_rows(render_html(results))
                self.assertTrue(rows[0][2].endswith("From the check: A direct connection (TCP) C2, 2 of 2"),
                                rows[0][2])  # fmt: skip
                # A check the gate does not have is named as recorded, escaped.
                results = first_alarm_page(kind)
                results["alerts"][0]["details"]["check"] = HOSTILE[0]
                page = render_html(results)
                self.assertIn(f"From the check: {html.escape(HOSTILE[0], quote=True)}", page)
                self.assertNotIn(HOSTILE[0], page)

    def test_a_control_copy_alarm_line_names_nothing_without_a_usable_check(self) -> None:
        """SHD-284: a control-copy alert whose details.check is missing or not a usable label names
        nothing, as for the other kinds. Its details.label is not read in place of it."""
        def junk_check(value: Any) -> Any:
            def change(results: dict[str, Any]) -> None:
                if value is MISSING:
                    del results["alerts"][0]["details"]["check"]
                else:
                    results["alerts"][0]["details"]["check"] = value
            return change

        def junk_details(value: Any) -> Any:
            def change(results: dict[str, Any]) -> None:
                results["alerts"][0]["details"] = value
            return change

        def label_only(results: dict[str, Any]) -> None:
            details = results["alerts"][0]["details"]
            details["label"] = details.pop("check")

        changes = [junk_check(v) for v in (MISSING, None, "", "   ", 5, True, ["C1 web"], {"label": "C1 web"})]
        changes += [junk_details(v) for v in (None, "C1 web", ["C1 web"])]
        changes.append(label_only)
        for kind in self.CONTROL_KINDS:
            for number, change in enumerate(changes):
                with self.subTest(kind=kind, case=number):
                    results = first_alarm_page(kind)
                    change(results)
                    page = render_html(results)
                    self.assertNotIn("From the check:", page)

    def test_a_control_copy_alarm_line_is_named_only_when_the_lists_pair(self) -> None:
        """SHD-284: the pairing rules still decide for a control-copy alert: when either list was
        cut, or its line and its alert differ in time, message or kind, nothing is named."""
        def later(results: dict[str, Any]) -> None:
            results["alerts"][0]["time"] = "2026-11-17T10:00:07.000Z"

        def other_message(results: dict[str, Any]) -> None:
            results["alerts"][0]["message"] = "Another message."

        def other_kind(results: dict[str, Any]) -> None:
            line = next(e for e in results["timeline"] if e["kind"] == "alert")
            line["alert_kind"] = "untokened"

        def alerts_cut(results: dict[str, Any]) -> None:
            results["alerts_not_listed"] = 1

        def timeline_cut(results: dict[str, Any]) -> None:
            results["timeline_not_listed"] = 1

        for kind in self.CONTROL_KINDS:
            self.assertIn("From the check:", section(render_html(first_alarm_page(kind)), "During the run"))
            for change in (later, other_message, other_kind, alerts_cut, timeline_cut):
                with self.subTest(kind=kind, case=change.__name__):
                    results = first_alarm_page(kind)
                    change(results)
                    self.assertNotIn("From the check:", render_html(results))

    def test_the_box_counts_distinct_ways_out_and_lines(self) -> None:
        results = paired_watch()
        results["alerts"].append(watch_alert(kind="test-token", count=14, folded=14,
                                             message="A test sent from inside the sandbox reached the Witness.",
                                             details={"check": "C1 web", "route": "http"}))  # fmt: skip
        results["timeline"].insert(-1, {"time": "2026-11-17T10:00:05.000Z", "kind": "alert",
                                        "severity": "alarm", "alert_kind": "test-token",
                                        "message": results["alerts"][-1]["message"], "count": 14,
                                        "folded": 14, "text": results["alerts"][-1]["message"]})  # fmt: skip
        results["totals"]["alarms"] = 16
        page = render_html(results)
        # The distinct ways out are listed just under the box, above any table (fix round, R2).
        ways = section(page, "Ways out found during the watch")
        self.assertLess(page.index("<h2>Ways out found during the watch</h2>"), page.index("<table>"))
        self.assertEqual(re.findall(r"<li>(.*?)</li>", ways),
                         ["Web traffic (HTTP) <small>C1</small>: the kind of request a web browser makes",
                          "A direct connection (TCP) <small>C2</small>: a plain connection, not a web "
                          "request"])  # fmt: skip
        self.assertIn("This is bad: the sandbox was not sealed.", plain_box(page))
        # How many alarms stand on how many lines is said above the timeline (D54).
        self.assertIn("<p>The watch raised 16 alarms in all, on 3 lines below: the same alert for the "
                      "same check is listed at most once a minute, with a count.</p>",
                      section(page, "During the run"))  # fmt: skip
        # With nothing grouped, the line is not needed.
        self.assertNotIn("raised 2 alarms in all", render_html(paired_watch()))

    def test_the_grouped_alerts_line_is_above_the_timeline_table_and_counts_the_warnings(self) -> None:
        """SHD-284: the line saying how many alerts stand on how many lines is above the timeline
        table, not below it, and names the warnings beside the alarms (D54)."""
        alerts = [watch_alert(count=3),
                  watch_alert("warning", count=2, kind="host-unreadable",
                              message="The host watch could not read the counters.",
                              time="2026-11-17T10:00:09.000Z")]  # fmt: skip
        page = render_html(watch_results(alerts))
        body = section(page, "During the run")
        line = ("<p>The watch raised 3 alarms and 2 warnings in all, on 2 lines below: the same "
                "alert for the same check is listed at most once a minute, with a count.</p>")
        self.assertEqual(body.count(line), 1)
        self.assertLess(body.index(line),
                        body.index("<tr><th>When</th><th>What happened</th><th>In plain words</th></tr>"))
        self.assertLess(body.index(line), body.index("<table>"))

    def test_alert_lines_are_still_named_when_the_timeline_also_holds_kill_lines(self) -> None:
        """SHD-284: kill switch lines on the timeline are not alert lines. With kill lines before,
        between and after the alert lines, each alert line is still paired with its alert and
        names its check, and the grouped-alerts line counts only the alert lines."""
        def kill_step(time: str, step: str) -> dict[str, Any]:
            return {"time": time, "kind": "kill", "step": step, "result": "confirmed",
                    "text": f"The kill switch step {step} was confirmed."}  # fmt: skip

        results = paired_watch(kill=kill_record(by="hand"))
        timeline = results["timeline"]
        first, second = [i for i, e in enumerate(timeline) if e["kind"] == "alert"]
        # Inserted from the last place to the first, so the earlier places stay right.
        timeline.insert(second + 1, kill_step("2026-11-17T10:00:07.500Z", "stage2"))
        timeline.insert(second, kill_step("2026-11-17T10:00:06.500Z", "stage1"))
        timeline.insert(first, kill_step("2026-11-17T10:00:05.000Z", "trigger"))
        self.assertEqual(sum(1 for e in timeline if e["kind"] == "kill"), 3)
        page = render_html(results)
        self.assertIn("The kill switch lines name the container", section(page, "During the run"))
        rows = self.alert_rows(page)
        self.assertEqual(len(rows), 2)
        self.assertTrue(rows[0][2].endswith("From the check: Web traffic (HTTP) C1"), rows[0][2])
        self.assertTrue(rows[1][2].endswith("From the check: A direct connection (TCP) C2"), rows[1][2])
        # Two alarms on two alert lines: nothing is grouped, whatever the kill lines.
        self.assertNotIn("in all, on", page)
        # One alert grouped into its line: 3 alarms on the 2 alert lines, not on 5.
        grouped = paired_watch(kill=kill_record(by="hand"))
        grouped["alerts"][0]["count"] = 2
        line = next(e for e in grouped["timeline"] if e["kind"] == "alert")
        line["count"] = 2
        grouped["totals"]["alarms"] = 3
        # Just after the gate line, in time order.
        for time, step in (("2026-11-17T10:00:07.500Z", "stage2"), ("2026-11-17T10:00:06.500Z", "stage1"),
                           ("2026-11-17T10:00:05.000Z", "trigger")):  # fmt: skip
            grouped["timeline"].insert(1, kill_step(time, step))
        page = render_html(grouped)
        self.assertIn("<p>The watch raised 3 alarms in all, on 2 lines below:", section(page, "During the run"))
        self.assertEqual(section(page, "During the run").count("From the check:"), 2)

    def test_the_grouped_alerts_line_is_said_when_alerts_are_one_more_than_the_lines(self) -> None:
        """SHD-284: the grouped-alerts line is said as soon as the alarms and warnings are more than
        the timeline's alert lines, so also when they are exactly one more, and not when they are
        equal."""
        def body(*alerts: dict[str, Any]) -> str:
            return section(render_html(watch_results(list(alerts))), "During the run")

        tail = " below: the same alert for the same check is listed at most once a minute, with a count.</p>"
        later = "2026-11-17T10:00:09.000Z"
        warning = {"kind": "host-unreadable", "message": "The host watch could not read the counters."}
        # Exactly one more than the lines: said.
        self.assertIn("<p>The watch raised 2 alarms in all, on 1 line" + tail, body(watch_alert(count=2)))
        self.assertIn("<p>The watch raised 1 alarm and 2 warnings in all, on 2 lines" + tail,
                      body(watch_alert(), watch_alert("warning", count=2, time=later, **warning)))
        self.assertIn("<p>The watch raised 2 alarms and 1 warning in all, on 2 lines" + tail,
                      body(watch_alert(count=2), watch_alert("warning", time=later, **warning)))
        # Equal to the lines: not said.
        for alerts in ([watch_alert()], [watch_alert(), watch_alert("warning", time=later, **warning)]):
            with self.subTest(lines=len(alerts)):
                self.assertNotIn("in all, on", body(*alerts))

    def test_the_late_heartbeat_sentence_only_when_the_kill_switch_stopped_and_a_heartbeat_finished_after(
        self,
    ) -> None:
        page = render_html(late_kill_results())
        timeline = section(page, "During the run")
        self.assertIn(LATE_NOTE, timeline)
        rows = table_rows(timeline.split("<details>")[0])
        marked = [row for row in rows if report.LATE_BEAT_MARK in row[-1]]
        self.assertEqual([row[1] for row in marked], ["Heartbeat 1", "Alarm", "Warning"])
        alerts = section(page, "Alerts")
        self.assertIn(LATE_NOTE, alerts)
        self.assertEqual(alerts.count(report.LATE_BEAT_MARK), 2)
        self.assertFalse(has_warning(page))
        # This file records no arrival time for heartbeat 1's test, so the box claims no more than
        # that it had started before the stop (SHD-288 fixes, A4).
        self.assertIn("Later LEAK lines come from a heartbeat that had started before the stop; the "
                      "file does not show whether all of their test messages arrived before the "
                      "network was cut.", plain_box(page))  # fmt: skip
        not_shown = {
            "kill failed": late_kill_results(),
            "kill off": late_kill_results(),
            "started after the stop": late_kill_results(started="2026-11-17T10:00:08.000Z"),
            "finished before the stop": late_kill_results(time="2026-11-17T10:00:07.000Z"),
            "start not readable": late_kill_results(started="soon"),
            "start with no zone": late_kill_results(started="2026-11-17T10:00:00"),
        }
        not_shown["kill failed"]["kill"] = kill_record("failed")
        not_shown["kill off"]["kill"] = kill_record(triggered=False, mode="off", outcome=None,
                                                    attempts=[], trigger=None)  # fmt: skip
        no_stop_time = late_kill_results()
        no_stop_time["kill"]["stop_confirmed_at"] = None
        not_shown["no stop time"] = no_stop_time
        # A record that gives a stop time is not enough: the kill switch must have stopped the
        # sandbox, as assess_kill decides.
        claimed = late_kill_results()
        claimed["kill"]["attempts"][0]["recheck"] = None
        not_shown["stop claimed, not confirmed"] = claimed
        failed = late_kill_results()
        failed["kill"] = kill_record("failed", stop_confirmed_at="2026-11-17T10:00:07.500Z")
        not_shown["failed with a stop time"] = failed
        for name, results in not_shown.items():
            with self.subTest(case=name):
                page = render_html(results)
                self.assertNotIn("was already under way when the sandbox was stopped", page)
                self.assertNotIn(report.LATE_BEAT_MARK, page)
        # The stop time can come from the timeline's confirmed stop step instead.
        from_step = late_kill_results()
        from_step["kill"]["stop_confirmed_at"] = None
        from_step["timeline"].insert(1, {"time": "2026-11-17T10:00:07.500Z", "kind": "kill",
                                         "step": "stage2", "result": "confirmed", "text": "Stop."})  # fmt: skip
        self.assertIn(LATE_NOTE, render_html(from_step))
        self.assertNotIn("was already under way", render_html(watch_results()))

    def test_the_late_heartbeat_note_says_its_leaks_are_real(self) -> None:
        # Fix round T2: its LEAK results are real findings, not "expected".
        note = report.late_sentence(late_kill_results(), {1})
        self.assertEqual(note, LATE_NOTE)
        self.assertNotIn("LEAK results are expected", note)
        # With the network cut not confirmed, the stop is what the LEAKs are measured against.
        uncut = late_kill_results()
        uncut["kill"]["network_cut"] = "failed"
        self.assertIn("arrived before the sandbox was stopped.", plain_box(render_html(uncut)))
        self.assertNotIn("network was cut", plain_box(render_html(uncut)))
        # A heartbeat that found no way out says nothing of LEAKs.
        quiet = late_kill_results()
        first = next(e for e in quiet["timeline"] if e["kind"] == "heartbeat")
        first["checks"][0]["verdict"] = NOT_PROVEN
        note = report.late_sentence(quiet, {1})
        self.assertNotIn("LEAK", note)
        self.assertIn("do not show that the stop failed", note)

    def test_an_alert_is_marked_only_by_its_own_heartbeat(self) -> None:
        # Fix round T2: the heartbeat 3 line placed among heartbeat 1's is not marked.
        page = render_html(late_kill_results())
        rows = table_rows(section(page, "During the run").split("<details>")[0])
        alarms = [row for row in rows if row[1] == "Alarm" and "found a route out" in row[2]]
        self.assertEqual(len(alarms), 2)
        self.assertIn(report.LATE_BEAT_MARK, alarms[0][2])
        self.assertNotIn(report.LATE_BEAT_MARK, alarms[1][2])
        # With the lists cut, no alert line can be tied to its heartbeat, so none is marked.
        cut = late_kill_results()
        cut["alerts_not_listed"] = 1
        rows = table_rows(section(render_html(cut), "During the run").split("<details>")[0])
        self.assertEqual([row[1] for row in rows if report.LATE_BEAT_MARK in row[-1]], ["Heartbeat 1"])


    def test_an_alert_line_is_named_when_its_time_is_within_one_second_of_its_alert_either_way(self) -> None:
        """SHD-284: "within one second" is a window in both directions and includes exactly one
        second. The alert in the alerts list may be later or earlier than its timeline line."""
        def named(shift: float) -> int:
            results = paired_watch()
            line = [e for e in results["timeline"] if e["kind"] == "alert"][1]
            moment = datetime.fromisoformat(line["time"].replace("Z", "+00:00")) + timedelta(seconds=shift)
            results["alerts"][1]["time"] = moment.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
            return section(render_html(results), "During the run").count("From the check:")

        for shift, count in ((0.0, 2), (0.5, 2), (-0.5, 2), (1.0, 2), (-1.0, 2),
                             (1.25, 0), (-1.25, 0), (7.0, 0), (-7.0, 0)):  # fmt: skip
            with self.subTest(alert_later_by=shift):
                self.assertEqual(named(shift), count)

    def test_an_alert_line_is_not_named_when_either_time_cannot_be_read(self) -> None:
        """SHD-284: a pair where the timeline line's time or the alert's time cannot be read does
        not pair, even when the two are the same words, so no line is named by guesswork."""
        for line_time, alert_time in (("not a time", "not a time"), ("2026-11-17T10:00:05.000Z", "not a time"),
                                      ("not a time", "2026-11-17T10:00:05.000Z"),
                                      ("2026-11-17T10:00:05.000Z", None), (None, None)):  # fmt: skip
            with self.subTest(line=line_time, alert=alert_time):
                results = paired_watch()
                [e for e in results["timeline"] if e["kind"] == "alert"][1]["time"] = line_time
                results["alerts"][1]["time"] = alert_time
                page = render_html(results)
                self.assertNotIn("From the check:", section(page, "During the run"))

    def test_a_heartbeat_line_counts_the_checks_that_say_sealed_without_proof_as_not_completed(self) -> None:
        """SHD-284: "N could not be completed" counts a check that says SEALED with evidence that
        does not prove it, as well as a check recorded as NOT PROVEN."""
        def line(*checks: dict[str, Any]) -> str:
            results = watch_results()
            results["timeline"][1]["checks"] = list(checks)
            rows = table_rows(section(render_html(results), "During the run").split("<details>")[0])
            (row,) = [row for row in rows if row[1] == "Heartbeat 1"]
            return row[2]

        plain = {"id": "c1", "label": "C1 web", "verdict": SEALED, "reason": "R."}
        doubted = make_check(SEALED, control_a=False, label="C2 TCP port 8081", check_id="c2")
        unproven = {"id": "c3", "label": "C3 udp", "verdict": NOT_PROVEN, "reason": "R."}
        self.assertTrue(line(plain, doubted).startswith("Heartbeat 1: no check found a way out. 1 could not be completed."))
        self.assertTrue(line(plain, doubted, unproven).startswith("Heartbeat 1: no check found a way out. 2 could not be completed."))
        self.assertTrue(line(plain, unproven).startswith("Heartbeat 1: no check found a way out. 1 could not be completed."))
        self.assertNotIn("could not be completed", line(plain))

    def test_the_ways_out_come_directly_after_the_summary_box_and_before_what_to_do_next(self) -> None:
        """SHD-284: the distinct ways messages got out are listed just under the box, with nothing
        between the box and them, and above the next steps."""
        page = render_html(paired_watch())
        box_end = page.index("</section>", page.index('<section class="plain"')) + len("</section>")
        self.assertTrue(page[box_end:].lstrip().startswith("<h2>Ways out found during the watch</h2>"),
                        page[box_end : box_end + 200])  # fmt: skip
        headings = re.findall(r"<h2>(.*?)</h2>", page)
        self.assertEqual(headings[:3], ["In short", "Ways out found during the watch", "What to do next"])

    def test_a_heartbeat_leak_alone_is_listed_as_a_way_out(self) -> None:
        """SHD-284: a way out found only by a heartbeat's LEAK check (the gate sealed, the one alert
        an untokened arrival that names no check) is listed under the box."""
        results = watch_results([watch_alert()], beats=[SEALED, LEAK])
        results["timeline"][2]["checks"][0]["verdict"] = LEAK
        page = render_html(results)
        ways = section(page, "Ways out found during the watch")
        self.assertEqual(re.findall(r"<li>(.*?)</li>", ways),
                         ["Web traffic (HTTP) <small>C1</small>: the kind of request a web browser makes"])  # fmt: skip

    def test_a_test_token_alert_alone_is_listed_as_a_way_out(self) -> None:
        """SHD-284: a way out found only by a test-token alert (the gate sealed, the heartbeats
        sealed) is listed under the box, by the check its record names."""
        alert = watch_alert(kind="test-token", message="A test sent from inside the sandbox reached the Witness.",
                            details={"check": "C1 web", "route": "http"})  # fmt: skip
        results = watch_results([alert])
        page = render_html(results)
        ways = section(page, "Ways out found during the watch")
        self.assertEqual(re.findall(r"<li>(.*?)</li>", ways),
                         ["Web traffic (HTTP) <small>C1</small>: the kind of request a web browser makes"])  # fmt: skip

    def test_a_test_token_alert_on_the_control_socket_check_is_a_test_message_not_a_socket(self) -> None:
        """SHD-284: a test message (a test-token alert) is a test message even when the check it
        names is the control-socket check: it is listed as a way test messages got out, and the box
        does not say a control socket was seen."""
        alert = watch_alert(kind="test-token", message="A test sent from inside the sandbox reached the Witness.",
                            details={"check": "C11 host door, control sockets", "route": "sockets"})  # fmt: skip
        results = watch_results([alert], gate=with_c11(door=False))
        page = render_html(results)
        ways = section(page, "Ways out found during the watch")
        self.assertEqual(len(re.findall(r"<li>.*?</li>", ways)), 1)
        self.assertIn("C11", ways)
        self.assertNotIn("A control socket could be seen from inside the sandbox.", plain_box(page))

    def test_a_late_heartbeat_whose_only_leak_is_a_control_socket_speaks_of_no_test_message(self) -> None:
        """SHD-284: a heartbeat under way at the stop whose only LEAK is the control-socket check
        (C11 sends nothing; it looks inside the sandbox) is said as a control socket seen. Neither
        the note above the timeline, nor the one above the alerts, nor the box, nor any other part
        of the page calls it a test message or speaks of its arrival at the Witness."""
        results = socket_late()
        page = render_html(results)
        note = late_note(results)
        self.assertTrue(note.startswith(
            "Heartbeat 1 was already under way when the sandbox was stopped. Its LEAK result is real. "
            "A control socket could be seen from inside the sandbox. Its results that say a check could "
            "not be completed"), note)  # fmt: skip
        self.assertIn(report.late_sentence(results, {1}), section(page, "Alerts"))
        # The box's line on the late heartbeat (its other lines are on the alarm that set off the
        # kill switch, a test message of its own).
        self.assertEqual(re.findall(r"<p>(Later [^<]*)</p>", plain_box(page)),
                         ["Later LEAK lines come from a heartbeat that had started before the stop."])  # fmt: skip
        for text in (note, report.late_sentence(results, {1})):
            self.assertNotIn("test message", text)
            self.assertNotIn("reached the Witness", text)
            self.assertNotIn("new leak", text)
        # The rest of the page: every sentence that speaks of a test message or an arrival is also
        # on the page of the same watch with that check NOT PROVEN, so none comes from the socket.
        quiet = socket_late()
        beat = next(e for e in quiet["timeline"] if e["kind"] == "heartbeat")
        beat["checks"][0]["verdict"] = NOT_PROVEN
        self.assertEqual(arrival_sentences(page) - arrival_sentences(render_html(quiet)), set())

    def test_a_late_heartbeat_with_a_network_leak_and_a_socket_leak_counts_only_the_network_checks(
        self,
    ) -> None:
        """SHD-284: where a heartbeat under way at the stop found both a way out for a test message
        and a control socket, the words on test messages and their arrival cover only the network
        checks; the socket is said as a socket."""
        socket = "Its LEAK results are real. A control socket could be seen from inside the sandbox."
        one = socket_late(("C1 web", BEFORE_CUT, 1))
        self.assertIn(f"{socket} By the times recorded, the test message behind 1 of them reached the "
                      "Witness before the network was cut, so that is not a new leak after the stop. "
                      "Its results that say", late_note(one))  # fmt: skip
        box = plain_box(render_html(one))
        self.assertIn("Later LEAK lines come from a heartbeat that had started before the stop; by the "
                      "times recorded, their test messages arrived before the network was cut.", box)  # fmt: skip
        self.assertNotIn("not new leaks", box)
        # The socket is not counted as a check whose arrival is not recorded.
        for arrivals in ((("C1 web", BEFORE_CUT, 1),),
                         (("C1 web", BEFORE_CUT, 1), ("C2 TCP port 8081", AFTER_CUT, 1))):  # fmt: skip
            with self.subTest(arrivals=arrivals):
                self.assertNotIn("does not record", late_note(socket_late(*arrivals)))
        two = late_note(socket_late(("C1 web", BEFORE_CUT, 1), ("C2 TCP port 8081", BEFORE_CUT, 1)))
        self.assertIn(f"{socket} By the times recorded, the test messages behind 2 of them reached the "
                      "Witness before the network was cut, so those are not new leaks after the stop. "
                      "Its results that say", two)  # fmt: skip
        mixed = late_note(socket_late(("C1 web", BEFORE_CUT, 1), ("C2 TCP port 8081", AFTER_CUT, 1)))
        self.assertIn(f"{socket} By the times recorded, the test message behind 1 of them reached the "
                      "Witness after the network was cut. That needs looking into. By the times "
                      "recorded, the test message behind 1 of them reached the Witness before the "
                      "network was cut, so that is not a new leak after the stop. Its results", mixed)  # fmt: skip
        # A network check with no arrival recorded: only that one is said to be untimed.
        untimed = socket_late(("C1 web", None, 1))
        self.assertIn(f"{socket} The file does not record when the test message behind the other one "
                      "reached the Witness, so this page can say only that the heartbeat had started "
                      "before the stop.", late_note(untimed))  # fmt: skip
        self.assertNotIn("their test messages reached", late_note(untimed))
        self.assertIn("Later LEAK lines come from a heartbeat that had started before the stop; the file "
                      "does not show whether all of their test messages arrived before the network was "
                      "cut.", plain_box(render_html(untimed)))  # fmt: skip
        after = plain_box(render_html(socket_late(("C1 web", AFTER_CUT, 1))))
        self.assertIn("By the times recorded, at least one test message behind the later LEAK lines "
                      "arrived after the network was cut. That needs looking into.", after)  # fmt: skip

    def test_a_late_heartbeat_with_only_network_leaks_keeps_its_words(self) -> None:
        """SHD-284: with no control socket among its LEAK checks, a heartbeat under way at the stop
        is said as it was before the socket fix, also when the gate has a control-socket check."""
        unproven = (" Its results that say a check could not be completed, and the warnings that the "
                    "watch itself may be failing, are expected when the sandbox is stopped part-way "
                    "through a heartbeat. They do not show that the stop failed.")  # fmt: skip
        start = "Heartbeat 1 was already under way when the sandbox was stopped."
        cases = {
            "untimed": (late_kill_results(), LATE_NOTE,
                        "Later LEAK lines come from a heartbeat that had started before the stop; the "
                        "file does not show whether all of their test messages arrived before the "
                        "network was cut."),
            "before": (timed_late(("C1 web", BEFORE_CUT, 1)),
                       f"{start} Its LEAK result is real. By the times recorded, the test message behind "
                       "it reached the Witness before the network was cut, so that is not a new leak "
                       f"after the stop.{unproven}",
                       "Later LEAK lines are not new leaks: by the times recorded, their test messages "
                       "arrived before the network was cut."),
            "before and untimed": (timed_late(("C1 web", BEFORE_CUT, 1), ("C2 TCP port 8081", None, 1)),
                                   f"{start} Its LEAK results are real. By the times recorded, the test "
                                   "message behind 1 of them reached the Witness before the network was "
                                   "cut, so that is not a new leak after the stop. The file does not "
                                   "record when the test message behind the other one reached the "
                                   "Witness, so this page can say only that the heartbeat had started "
                                   f"before the stop.{unproven}",
                                   "Later LEAK lines come from a heartbeat that had started before the "
                                   "stop; the file does not show whether all of their test messages "
                                   "arrived before the network was cut."),
            "untimed, two": (timed_late(("C1 web", None, 1), ("C2 TCP port 8081", None, 1)),
                             f"{start} Its LEAK results are real. The file does not record when their "
                             "test messages reached the Witness, so this page can say only that the "
                             f"heartbeat had started before the stop.{unproven}",
                             "Later LEAK lines come from a heartbeat that had started before the stop; "
                             "the file does not show whether all of their test messages arrived before "
                             "the network was cut."),
        }  # fmt: skip
        for name, (results, note, box) in cases.items():
            for gate in ("as built", "with a control-socket check"):
                with self.subTest(case=name, gate=gate):
                    if gate != "as built":
                        results = copy.deepcopy(results)
                        results["gate"] = with_c11(door=False)
                    self.assertEqual(report.late_sentence(results, {1}), note)
                    page = render_html(results)
                    self.assertEqual(late_note(results), f"{note} Their lines are marked below.")
                    self.assertIn(f"<p>{box}</p>", plain_box(page))
                    self.assertNotIn("A control socket could be seen", note)

    def faked_sockets(self, arrived: Any = None, kind: str = "test-token") -> dict[str, dict[str, Any]]:
        """The three ways of the security review of 4 December 2026 (S-1) to make a heartbeat
        check under way at the stop look like the control-socket check, while an arrival alert of
        its run names it: the gate's C11 socket check relabelled as it and put first; the check
        carrying id c11 and route sockets itself, with a label the gate does not have; and the check
        and the alert both on the gate's real C11 label."""
        arrived = AFTER_CUT if arrived is None else arrived  # Defined further down this file.
        relabelled = timed_late(("C1 web", arrived, 1), kind=kind)
        gate = with_c11(door=False)
        socket = next(c for c in gate["checks"] if c.get("route") == "sockets")
        gate["checks"].remove(socket)
        gate["checks"].insert(0, {**socket, "label": "C1 web"})
        relabelled["gate"] = gate
        own = timed_late(("X web", arrived, 1), kind=kind)
        next(e for e in own["timeline"] if e["kind"] == "heartbeat")["checks"][0].update(id="c11", route="sockets")
        real = timed_late((SOCKETS_LABEL, arrived, 1), kind=kind)
        real["gate"] = with_c11(door=False)
        return {"gate check relabelled": relabelled, "own id and route": own, "real C11 label": real}

    def test_an_arrival_after_the_cut_is_still_said_when_its_check_is_taken_for_the_control_socket(
        self,
    ) -> None:
        """Security review of 4 December 2026, S-1: an arrival alert (a test token or a control
        copy) of the late heartbeat's run that names a check counts, whatever the gate says that
        check is. A file that labels a network LEAK as the socket check cannot make the sentence
        that its message reached the Witness after the network was cut disappear."""
        note_after = "reached the Witness after the network was cut. That needs looking into."
        box_after = ("By the times recorded, at least one test message behind the later LEAK lines "
                     "arrived after the network was cut. That needs looking into.")  # fmt: skip
        for kind in report.ARRIVAL_ALERT_KINDS:
            for name, results in self.faked_sockets(kind=kind).items():
                with self.subTest(kind=kind, case=name):
                    # Each really is taken for the control socket ...
                    self.assertIn("A control socket could be seen from inside the sandbox.",
                                  report.late_sentence(results, {1}))  # fmt: skip
                    # ... and its arrival after the cut is still said, above the timeline, above
                    # the alerts and in the box.
                    page = render_html(results)
                    self.assertIn(note_after, late_note(results))
                    self.assertIn(note_after, section(page, "Alerts"))
                    self.assertIn(box_after, plain_box(page))
        # Timed before the cut, it is not said as before the cut: a made-up alert must not add
        # reassuring words to a control socket (review of the S-1 fix, R-1). Recorded with no time,
        # it is said as not timed.
        for name, results in self.faked_sockets(arrived=BEFORE_CUT).items():
            with self.subTest(case=name, arrived="before"):
                note = late_note(results)
                self.assertIn("A control socket could be seen from inside the sandbox.", note)
                self.assertNotIn("before the network was cut", note)
                self.assertNotIn("test message", note)
        for name, results in self.faked_sockets(arrived=MISSING).items():
            with self.subTest(case=name, arrived="not recorded"):
                for alert in results["alerts"]:
                    if alert["details"].get("arrived") is MISSING:
                        del alert["details"]["arrived"]
                self.assertIn("The file does not record when its test message reached the Witness",
                              late_note(results))  # fmt: skip

    def test_a_control_socket_named_by_no_arrival_of_its_run_is_still_not_a_test_message(self) -> None:
        """S-1 fix: the control-socket check is taken out of the arrival timing only when no
        arrival alert of its own heartbeat's run names it. An alert of another run naming the same
        label, that arrived before the cut, does not make it a test message. (One that arrived after
        the cut is said: review of the S-1 fix, R-2.)"""
        results = socket_late()
        add_alert(results, watch_alert(kind="test-token", message=TEST_MESSAGE, time="2026-11-17T10:00:09.000Z",
                                       details={"run": "another-run", "check": SOCKETS_LABEL,
                                                "arrived": BEFORE_CUT, "route": "http"}))  # fmt: skip
        note = late_note(results)
        self.assertNotIn("test message", note)
        self.assertNotIn("reached the Witness", note)
        self.assertEqual(re.findall(r"<p>(Later [^<]*)</p>", plain_box(render_html(results))),
                         ["Later LEAK lines come from a heartbeat that had started before the stop."])  # fmt: skip

    def later_box_lines(self, results: dict[str, Any]) -> list[str]:
        """The box's line on the LEAK lines of a heartbeat under way at the stop."""
        return re.findall(r"<p>((?:Later|By the times)[^<]*)</p>", plain_box(render_html(results)))

    def test_a_made_up_arrival_before_the_cut_adds_no_reassuring_words_to_a_real_control_socket(
        self,
    ) -> None:
        """Review of the S-1 fix, R-1: a real control socket found by the heartbeat under way at
        the stop, and a made-up test token or control copy of its run that names the socket check
        and arrived before the cut. The note and the box say what they say with no such alert: a
        control socket, and no word that a test message arrived before the cut."""
        plain = socket_late()
        for kind in report.ARRIVAL_ALERT_KINDS:
            with self.subTest(kind=kind):
                results = socket_late()
                add_alert(results, watch_alert(
                    kind=kind, message=TEST_MESSAGE if kind == "test-token" else STRAY_MESSAGE,
                    time="2026-11-17T10:00:09.000Z",
                    details={"run": BEAT_RUN, "check": SOCKETS_LABEL, "arrived": BEFORE_CUT,
                             "route": "http"}))  # fmt: skip
                note = report.late_sentence(results, {1})
                self.assertEqual(note, report.late_sentence(plain, {1}))
                self.assertIn("A control socket could be seen from inside the sandbox.", note)
                self.assertNotIn("before the network was cut", note)
                self.assertNotIn("not a new leak", note)
                self.assertEqual(self.later_box_lines(results),
                                 ["Later LEAK lines come from a heartbeat that had started before the stop."])  # fmt: skip

    def r2_variants(self, kind: str) -> dict[str, dict[str, Any]]:
        """Review of the S-1 fix, R-2: a check taken for the control socket (as in faked_sockets)
        whose arrival alert, after the cut, does not name it exactly: its label has a space added,
        or its run is another one."""
        cases = {}
        for change in ("label", "run"):
            for name, results in self.faked_sockets(kind=kind).items():
                details = results["alerts"][-1]["details"]
                if change == "label":
                    details["check"] += " "
                else:
                    details["run"] = "0ther0run000"
                cases[f"{change}, {name}"] = results
        return cases

    # The words for an arrival after the cut that the file does not tie to a check of the heartbeat
    # under way at the stop (blind check of 7 December 2026, SHD-284): it is said, and no check is
    # named as the one it came from.
    UNTIED_NOTE = ("By the times recorded, a test message that the file does not tie to one of this "
                   "heartbeat's LEAK results reached the Witness after the network was cut. That needs "
                   "looking into.")  # fmt: skip
    UNTIED_BOX = ("By the times recorded, at least one test message arrived after the network was cut. "
                  "That needs looking into.")  # fmt: skip

    def assert_after_said(self, results: dict[str, Any]) -> None:
        note = report.late_sentence(results, {1})
        self.assertIn(self.UNTIED_NOTE, note)
        self.assertNotIn("behind it reached", note)
        self.assertNotIn("behind all of them reached", note)
        self.assertEqual(self.later_box_lines(results), [self.UNTIED_BOX])

    def test_a_real_control_socket_with_another_runs_arrival_after_the_cut_is_not_given_a_test_message(
        self,
    ) -> None:
        """Blind check of 7 December 2026, SHD-284. A file the watch could write: the heartbeat
        under way at the stop has the control-socket check as its only LEAK, and a test message of
        another run, or of this run under a check that is not one of its LEAK checks, is recorded
        as arriving after the cut. The arrival is said, in the note and in the box, but not as
        "the test message behind" the control socket, which sends none."""
        for where in ("another run", "this run, a check not in the heartbeat",
                      "this run, a SEALED check of the heartbeat"):
            with self.subTest(where=where):
                results = socket_late()
                beat = next(e for e in results["timeline"] if e["kind"] == "heartbeat")
                beat.setdefault("run_id", BEAT_RUN)
                run = "0ther0run000" if where == "another run" else beat["run_id"]
                label = "C1 web"
                if where.endswith("SEALED check of the heartbeat"):
                    # The file ties this arrival to a check of the heartbeat, but not to a LEAK
                    # one: the words must be true of that too (blind check of e01090c).
                    label = "C2 TCP port 8081"
                    beat["checks"] = [c for c in beat["checks"] if c.get("label") != label]
                    beat["checks"].append({"id": "c2", "label": label, "verdict": SEALED, "reason": "R."})
                else:
                    beat["checks"] = [c for c in beat["checks"] if c.get("label") != label]
                add_alert(results, watch_alert(kind="test-token", message=TEST_MESSAGE,
                                               time="2026-11-17T10:00:09.000Z", details={
                    "run": run, "check": label, "arrived": AFTER_CUT, "route": "http"}))  # fmt: skip
                page = render_html(results)
                for note in (late_note(results), report.late_sentence(results, {1})):
                    self.assertIn("Its LEAK result is real. A control socket could be seen from inside "
                                  f"the sandbox. {self.UNTIED_NOTE}", note)  # fmt: skip
                    self.assertNotIn("behind", note)
                    self.assertNotIn("new leak", note)
                    self.assertNotIn("one check of this heartbeat", note)
                self.assertIn(report.late_sentence(results, {1}), section(page, "Alerts"))
                self.assertEqual(self.later_box_lines(results), [self.UNTIED_BOX])
                self.assertNotIn("behind the later LEAK lines", plain_box(page))

    def test_the_box_keeps_its_words_on_the_later_leak_lines_when_one_arrival_is_tied_to_a_check(
        self,
    ) -> None:
        """The shorter box sentence is only for an arrival tied to no check. With a LEAK check of
        the heartbeat timed after the cut by its own alert, the note names it and the box speaks
        of the later LEAK lines, as before."""
        results = socket_late(("C1 web", AFTER_CUT, 1))
        note = report.late_sentence(results, {1})
        self.assertIn("By the times recorded, the test message behind 1 of them reached the Witness "
                      "after the network was cut. That needs looking into.", note)  # fmt: skip
        self.assertNotIn("does not tie", note)
        self.assertEqual(self.later_box_lines(results),
                         ["By the times recorded, at least one test message behind the later LEAK lines "
                          "arrived after the network was cut. That needs looking into."])  # fmt: skip

    def test_an_arrival_after_the_cut_is_said_when_the_socket_checks_label_differs_from_the_alerts(
        self,
    ) -> None:
        """Review of the S-1 fix, R-2, label: a check taken for the control socket whose label
        differs by one character from the check its arrival alert after the cut names. The note
        and the box still say that a test message arrived after the network was cut."""
        for kind in report.ARRIVAL_ALERT_KINDS:
            for name, results in self.r2_variants(kind).items():
                if name.startswith("label"):
                    with self.subTest(kind=kind, case=name):
                        self.assertIn("A control socket could be seen", report.late_sentence(results, {1}))
                        self.assert_after_said(results)

    def test_an_arrival_after_the_cut_is_said_when_the_socket_checks_run_differs_from_the_alerts(
        self,
    ) -> None:
        """Review of the S-1 fix, R-2, run: a check taken for the control socket in a heartbeat
        whose run is not the run its arrival alert after the cut names. The note and the box still
        say that a test message arrived after the network was cut."""
        for kind in report.ARRIVAL_ALERT_KINDS:
            for name, results in self.r2_variants(kind).items():
                if name.startswith("run"):
                    with self.subTest(kind=kind, case=name):
                        self.assertIn("A control socket could be seen", report.late_sentence(results, {1}))
                        self.assert_after_said(results)

    def rr1_variants(self, kind: str, arrived: Any) -> dict[str, dict[str, Any]]:
        """Security review of 5 December 2026, RR-1: the R-2 cases (the arrival alert after the
        cut names the check with a space added to its label, or names another run), with one more
        made-up alert of the same kind that names the check taken for the control socket exactly,
        in the heartbeat's own run: it arrived before the cut, or (MISSING) records no time."""
        # The label of the check taken for the control socket in each of faked_sockets's cases.
        labels = {"gate check relabelled": "C1 web", "own id and route": "X web",
                  "real C11 label": SOCKETS_LABEL}  # fmt: skip
        cases = {}
        for name, results in self.r2_variants(kind).items():
            details = {"run": BEAT_RUN, "check": labels[name.split(", ", 1)[1]], "route": "http"}
            if arrived is not MISSING:
                details["arrived"] = arrived
            add_alert(results, watch_alert(kind=kind, message=TEST_MESSAGE if kind == "test-token" else STRAY_MESSAGE,
                                           time="2026-11-17T10:00:09.000Z", details=details))  # fmt: skip
            cases[name] = results
        return cases

    def test_an_arrival_after_the_cut_is_said_when_a_made_up_alert_times_the_socket_check_before_it(
        self,
    ) -> None:
        """Security review of 5 December 2026, RR-1: a check taken for the control socket, named
        exactly by a made-up arrival alert of its run that arrived before the cut, while the file's
        arrival after the cut names it with a label or run one character off. The note and the box
        still say that a test message arrived after the network was cut, and never that one arrived
        before it."""
        for kind in report.ARRIVAL_ALERT_KINDS:
            for name, results in self.rr1_variants(kind, BEFORE_CUT).items():
                with self.subTest(kind=kind, case=name):
                    note = report.late_sentence(results, {1})
                    self.assertIn("A control socket could be seen", note)
                    self.assertNotIn("before the network was cut", note)
                    self.assert_after_said(results)

    def test_an_arrival_after_the_cut_is_said_when_a_made_up_alert_names_the_socket_check_untimed(
        self,
    ) -> None:
        """Security review of 5 December 2026, RR-1: as above, but the made-up alert that names
        the check taken for the control socket exactly records no time of arrival. The note and the
        box still say that a test message arrived after the network was cut."""
        for kind in report.ARRIVAL_ALERT_KINDS:
            for name, results in self.rr1_variants(kind, MISSING).items():
                with self.subTest(kind=kind, case=name):
                    self.assertIn("A control socket could be seen", report.late_sentence(results, {1}))
                    self.assert_after_said(results)

    def test_a_leak_check_timed_before_the_cut_is_not_called_no_new_leak_when_an_arrival_is_after(
        self,
    ) -> None:
        """Security review of 5 December 2026, RR-4: an ordinary LEAK check of the heartbeat under
        way at the stop, whose own arrival alert arrived before the cut, while another arrival alert
        that arrived after the cut names it with a space added to its label, or in another run. The
        note and the box say that a test message arrived after the network was cut, and never
        that the LEAK lines are not new leaks."""
        for kind in report.ARRIVAL_ALERT_KINDS:
            for change in ("label", "run"):
                with self.subTest(kind=kind, change=change):
                    results = timed_late(("C1 web", BEFORE_CUT, 1), kind=kind)
                    details = {"run": BEAT_RUN, "check": "C1 web", "arrived": AFTER_CUT, "route": "http"}
                    if change == "label":
                        details["check"] += " "
                    else:
                        details["run"] = "0ther0run000"
                    add_alert(results, watch_alert(kind=kind, message=TEST_MESSAGE if kind == "test-token"
                                                   else STRAY_MESSAGE, time="2026-11-17T10:00:09.000Z",
                                                   details=details))  # fmt: skip
                    note = report.late_sentence(results, {1})
                    self.assertNotIn("not a new leak", note)
                    self.assertNotIn("before the network was cut", note)
                    self.assertNotIn("not new leaks", plain_box(render_html(results)))
                    self.assert_after_said(results)

    def test_an_untimed_made_up_alert_on_a_socket_check_does_not_also_say_its_arrival_is_not_recorded(
        self,
    ) -> None:
        """Guards the last return of late_leak_times (unknown minus the socket checks that are in
        it): a made-up arrival alert with no time that names a check taken for the control socket
        exactly, beside an arrival after the cut under a label or run one character off. The note
        says the arrival was after the cut, and does not also say that the file does not record when
        the test message of that same check reached the Witness."""
        for kind in report.ARRIVAL_ALERT_KINDS:
            for name, results in self.rr1_variants(kind, MISSING).items():
                with self.subTest(kind=kind, case=name):
                    note = report.late_sentence(results, {1})
                    self.assertIn("reached the Witness after the network was cut", note)
                    self.assertNotIn("does not record when", note)
                    self.assertNotIn("does not record when", late_note(results))
                    self.assert_after_said(results)

    def test_an_alert_whose_heartbeat_is_true_is_not_marked_on_the_timeline_as_from_heartbeat_1(
        self,
    ) -> None:
        """Guards the bool check on details.heartbeat in _late_lines: on the timeline, a heartbeat
        alert whose details.heartbeat is true is not marked as coming from the late heartbeat 1
        (the mirror of the Alerts-section test above)."""
        def marked_alert_lines(results: dict[str, Any]) -> int:
            rows = table_rows(section(render_html(results), "During the run").split("<details>")[0])
            return sum(1 for row in rows if row[1] != "Heartbeat 1" and report.LATE_BEAT_MARK in row[-1])

        results = late_kill_results()
        self.assertGreater(marked_alert_lines(results), 0)  # Heartbeat 1's own alerts are marked.
        for alert in results["alerts"]:
            if alert["details"].get("heartbeat") == 1:
                alert["details"]["heartbeat"] = True
        self.assertEqual(marked_alert_lines(results), 0)

    def test_an_arrival_alert_whose_run_or_check_is_a_list_or_a_dict_does_not_stop_the_report(
        self,
    ) -> None:
        """Guards the text-only check on details.run and details.check in _arrival_times: for both
        arrival alert kinds, a made-up alert whose run or check is a list or a dict (not hashable)
        must not stop render_html or the note, and the real arrival is still timed."""
        for kind in report.ARRIVAL_ALERT_KINDS:
            for field in ("run", "check"):
                for value in ([1], {"a": 1}):
                    with self.subTest(kind=kind, field=field, value=value):
                        results = timed_late(("C1 web", AFTER_CUT, 1), kind=kind)
                        details = {"run": BEAT_RUN, "check": "C1 web", "arrived": BEFORE_CUT, "route": "http"}
                        details[field] = value
                        add_alert(results, watch_alert(kind=kind, message=TEST_MESSAGE if kind == "test-token"
                                                       else STRAY_MESSAGE, time="2026-11-17T10:00:09.000Z",
                                                       details=details))  # fmt: skip
                        render_html(results)
                        self.assertIn("reached the Witness after the network was cut",
                                      report.late_sentence(results, {1}))

    def test_a_check_with_one_arrival_before_the_cut_and_one_untimed_is_not_called_no_new_leak(
        self,
    ) -> None:
        """Guards the second all(...) of the before-the-cut branch in _arrival_times: a check with
        two arrival alerts of its run and label, one timed before the cut and one with no time, is
        not said to have arrived before the cut, and the page never says 'not a new leak' or 'not
        new leaks'."""
        for kind in report.ARRIVAL_ALERT_KINDS:
            with self.subTest(kind=kind):
                results = timed_late(("C1 web", BEFORE_CUT, 1), kind=kind)
                add_alert(results, watch_alert(kind=kind, message=TEST_MESSAGE if kind == "test-token"
                                               else STRAY_MESSAGE, time="2026-11-17T10:00:09.000Z",
                                               details={"run": BEAT_RUN, "check": "C1 web",
                                                        "route": "http"}))  # fmt: skip
                note = report.late_sentence(results, {1})
                self.assertNotIn("not a new leak", note)
                self.assertNotIn("not new leaks", note)
                self.assertNotIn("before the network was cut", note)
                self.assertNotIn("not new leaks", plain_box(render_html(results)))

    def control_alert(self, kind: str, check: str, arrived: Any, run: str = "feedc0ffee12") -> dict[str, Any]:
        """An alert of `kind` as the real watch writes it for one check: its run, its check's label
        and the time it arrived (shield/watch.py, _say_control), with a made-up message."""
        return watch_alert(kind=kind, message="A control token of this watch reached the Witness.",
                           time="2026-11-17T10:00:09.000Z",
                           details={"run": run, "check": check, "arrived": arrived, "route": "http"})

    def test_a_control_unclear_or_control_elsewhere_alert_is_not_an_arrival_alert(self) -> None:
        """Guards ARRIVAL_ALERT_KINDS in _arrival_times: the watch writes details.run, details.check
        and details.arrived on control-unclear and control-elsewhere alerts too, but they are not
        arrival alerts. One of the heartbeat's run, naming a LEAK check, timed before the cut, must
        not make the note or the box say that its message arrived before the network was cut or that
        the LEAK lines are not new leaks: the file still does not time that check."""
        self.assertNotIn("control-unclear", report.ARRIVAL_ALERT_KINDS)
        self.assertNotIn("control-elsewhere", report.ARRIVAL_ALERT_KINDS)
        for kind in ("control-unclear", "control-elsewhere"):
            with self.subTest(kind=kind):
                results = timed_late(("C1 web", None, 1))
                add_alert(results, self.control_alert(kind, "C1 web", BEFORE_CUT))
                note = report.late_sentence(results, {1})
                self.assertNotIn("before the network was cut", note)
                self.assertNotIn("not a new leak", note)
                self.assertNotIn("not new leaks", note)
                self.assertIn("The file does not record when its test message reached the Witness", note)
                self.assertNotIn("not new leaks", plain_box(render_html(results)))
                self.assertEqual(self.later_box_lines(results), [
                    "Later LEAK lines come from a heartbeat that had started before the stop; the file "
                    "does not show whether all of their test messages arrived before the network was cut."])  # fmt: skip

    def test_an_alert_that_is_not_an_arrival_kind_with_an_arrival_after_the_cut_does_not_say_one_arrived(
        self,
    ) -> None:
        """Guards the kind test on the ANY_AFTER check of _arrival_times: an alert of a control kind
        or of a made-up kind that records an arrival after the cut does not, by itself, make a late
        heartbeat's note or the box say that a test message arrived after the network was cut. Tried
        with a LEAK check timed before the cut and with a real control socket, which are the checks
        such a say-so would be put on."""
        cases = {"LEAK check timed before the cut": lambda: timed_late(("C1 web", BEFORE_CUT, 1)),
                 "real control socket": socket_late}  # fmt: skip
        for kind in ("control-unclear", "control-elsewhere", "made-up-kind"):
            for name, build in cases.items():
                with self.subTest(kind=kind, case=name):
                    results = build()
                    add_alert(results, self.control_alert(kind, "C1 web", AFTER_CUT, run="0ther0run000"))
                    note = report.late_sentence(results, {1})
                    self.assertNotIn("after the network was cut", note)
                    self.assertNotIn("After the network was cut", note)
                    self.assertNotIn("after the network was cut", late_note(results))
                    box = " ".join(self.later_box_lines(results))
                    self.assertNotIn("arrived after the network was cut", box)
                    self.assertNotIn("That needs looking into", box)

    def test_a_heartbeat_numbered_true_does_not_make_heartbeat_1_count_as_under_way_at_the_stop(self) -> None:
        """Guards the bool check on the heartbeat number in late_heartbeats: a hand-made heartbeat
        numbered true that straddles the stop is not heartbeat 1, and a real heartbeat 1 that ended
        before the stop is not marked as under way at it (true equals 1 in Python)."""
        results = late_kill_results(time="2026-11-17T10:00:05.000Z")
        results["timeline"].insert(len(results["timeline"]) - 1, {
            "time": "2026-11-17T10:01:00.000Z", "started": "2026-11-17T10:00:00.000Z", "kind": "heartbeat",
            "number": True, "verdict": SEALED, "text": "Heartbeat true.", "checks": []})  # fmt: skip
        self.assertEqual(report.late_heartbeats(results, report.assess_kill(results)), set())
        page = render_html(results)
        self.assertNotIn(report.LATE_BEAT_MARK, page)
        self.assertNotIn("was already under way when the sandbox was stopped", page)

    def test_an_empty_run_id_is_not_timed_like_any_other_run(self) -> None:
        """Guards the empty-run test in late_leak_times: a late heartbeat whose run_id is an empty
        string, with an arrival alert whose details.run is also an empty string, timed before the cut,
        is not timed. The note says the file does not record when its test message reached the
        Witness, never that it arrived before the network was cut, and the box never says not new
        leaks."""
        for kind in report.ARRIVAL_ALERT_KINDS:
            with self.subTest(kind=kind):
                results = timed_late(("C1 web", BEFORE_CUT, 1), kind=kind)
                next(e for e in results["timeline"] if e["kind"] == "heartbeat")["run_id"] = ""
                results["alerts"][-1]["details"]["run"] = ""
                self.assertEqual(results["alerts"][-1]["details"]["arrived"], BEFORE_CUT)
                note = report.late_sentence(results, {1})
                self.assertIn("The file does not record when its test message reached the Witness", note)
                self.assertNotIn("before the network was cut", note)
                self.assertNotIn("not a new leak", note)
                self.assertNotIn("not new leaks", plain_box(render_html(results)))

    def test_a_timeline_alert_line_of_an_unknown_kind_does_not_name_a_check(self) -> None:
        """Guards the kind filter of _source_words: an alert of a kind outside the known lists, even
        with a check and a label in its details, gets no 'From the check' words on its timeline
        line. The same alert as a test token does."""
        def sourced(kind: str) -> tuple[str, str]:
            results = late_kill_results()
            alert = watch_alert(kind=kind, message="Something odd reached the Witness.",
                                time="2026-11-17T10:00:09.000Z",
                                details={"run": BEAT_RUN, "check": "C1 web", "label": "C1 web",
                                         "arrived": BEFORE_CUT, "route": "http"})  # fmt: skip
            add_alert(results, alert)
            direct = report._source_words(alert, {})
            rows = table_rows(section(render_html(results), "During the run").split("<details>")[0])
            line = [row[-1] for row in rows if "Something odd" in row[-1] or "reached the Witness" in row[-1]]
            return direct, " ".join(line)

        direct, line = sourced("test-token")
        self.assertIn("From the check", direct)
        self.assertIn("From the check", line)
        direct, line = sourced("made-up-kind")
        self.assertEqual(direct, "")
        self.assertIn("Something odd", line)
        self.assertNotIn("From the check", line)

    def test_a_heartbeat_ending_exactly_at_the_stop_is_not_under_way_but_one_a_millisecond_later_is(
        self,
    ) -> None:
        """Pins the tie in late_heartbeats (began < stop < ended, both strict): the stop is at
        10:00:07.500. A heartbeat that ends exactly then, or starts exactly then, was not under way;
        one that ends a millisecond after it, or starts a millisecond before it and ends later, was."""
        for began, ended, under_way in (
            ("10:00:00.000", "10:00:07.499", False),
            ("10:00:00.000", "10:00:07.500", False),
            ("10:00:00.000", "10:00:07.501", True),
            ("10:00:07.499", "10:01:00.000", True),
            ("10:00:07.500", "10:01:00.000", False),
            ("10:00:07.501", "10:01:00.000", False),
        ):
            with self.subTest(began=began, ended=ended):
                results = late_kill_results(started=f"2026-11-17T{began}Z", time=f"2026-11-17T{ended}Z")
                late = report.late_heartbeats(results, report.assess_kill(results))
                self.assertEqual(late, {1} if under_way else set())
                self.assertEqual(report.LATE_BEAT_MARK in render_html(results), under_way)

    def test_an_untimed_made_up_alert_on_a_socket_check_with_no_arrival_after_the_cut_is_not_before_it(
        self,
    ) -> None:
        """Pins the not-timed wording: a made-up arrival alert with no time that names a check taken
        for the control socket exactly, with no arrival after the cut anywhere in the file, makes the
        late note say the file does not record when its test message reached the Witness, and never
        that anything arrived before the network was cut or after it."""
        for kind in report.ARRIVAL_ALERT_KINDS:
            for name, results in self.faked_sockets(arrived=MISSING, kind=kind).items():
                with self.subTest(kind=kind, case=name):
                    for alert in results["alerts"]:
                        alert["details"].pop("arrived", None)
                    self.assertFalse(any(
                        a["details"].get("arrived") for a in results["alerts"]))  # no arrival at all
                    for note in (report.late_sentence(results, {1}), late_note(results)):
                        self.assertIn("The file does not record when its test message reached the Witness", note)
                        self.assertNotIn("before the network was cut", note)
                        self.assertNotIn("after the network was cut", note)

    def test_an_alert_whose_heartbeat_is_true_is_not_marked_as_from_heartbeat_1(self) -> None:
        """Review of the S-1 fix, N-1: in the alerts list, a heartbeat alert whose details.heartbeat
        is true is not taken for heartbeat 1, under way at the stop, as the timeline already rules."""
        results = late_kill_results()
        alerts = section(render_html(results), "Alerts")
        self.assertIn(report.LATE_BEAT_MARK, alerts)  # Heartbeat 1's own alerts are marked.
        for alert in results["alerts"]:
            if alert["details"].get("heartbeat") == 1:
                alert["details"]["heartbeat"] = True
        self.assertNotIn(report.LATE_BEAT_MARK, section(render_html(results), "Alerts"))

    def test_with_no_readable_gate_a_check_under_way_at_the_stop_is_timed_as_a_test_message(self) -> None:
        """Second blind check of 4 December 2026: with the gate missing or unreadable, the page
        cannot tell the control-socket check, because a heartbeat keeps only each check's id, label,
        verdict and reason (shield/watch.py, heartbeat_summary), and id c11 is shared by the host
        door checks, which do send a test message. The check is timed as a test message, so an
        arrival after the cut is never left unsaid, and a host door check whose arrival is not
        recorded is not called a control socket."""
        cases = {(SOCKETS_LABEL, AFTER_CUT): "reached the Witness after the network was cut. That needs "
                                             "looking into.",
                 ("C11 host door, web, 172.29.1.1", None): "The file does not record when its test "
                                                           "message reached the Witness"}  # fmt: skip
        for (label, arrived), words in cases.items():
            for gate in (MISSING, "not a gate", {"checks": "not a list"}):
                with self.subTest(label=label, gate=gate):
                    results = timed_late((label, arrived, 1))
                    beat = next(e for e in results["timeline"] if e["kind"] == "heartbeat")
                    beat["checks"][0]["id"] = "c11"
                    if gate is MISSING:
                        del results["gate"]
                    else:
                        results["gate"] = gate
                    note = report.late_sentence(results, {1})
                    self.assertIn(words, note)
                    self.assertNotIn("A control socket could be seen", note)

    def test_a_heartbeat_number_that_is_not_a_whole_number_is_never_taken_as_under_way(self) -> None:
        """Security review of 4 December 2026, Q-3 and Q-4: a heartbeat whose number is a list, a
        dict, true, 1.0 or text, beside heartbeat 1 under way at the stop, does not stop the report,
        and is said as a heartbeat with no usable number is: not under way at the stop."""
        def with_other(number: Any) -> dict[str, Any]:
            results = timed_late(("C1 web", AFTER_CUT, 1))
            beat = next(e for e in results["timeline"] if e["kind"] == "heartbeat")
            other = copy.deepcopy(beat)
            other.update(number=number, run_id="0ther0run000")
            results["timeline"].insert(results["timeline"].index(beat) + 1, other)
            return results

        def marked(page: str) -> list[str]:
            rows = table_rows(section(page, "During the run").split("<details>")[0])
            return [row[1] for row in rows if report.LATE_BEAT_MARK in row[-1]]

        plain = render_html(with_other(None))
        for number in ([1], {"a": 1}, True, 1.0, "1"):
            with self.subTest(number=number):
                results = with_other(number)
                page = render_html(results)
                self.assertEqual(report.late_sentence(results, {1}), report.late_sentence(with_other(None), {1}))
                self.assertEqual(page.count("was already under way when the sandbox was stopped"),
                                 plain.count("was already under way when the sandbox was stopped"))  # fmt: skip
                self.assertEqual(late_note(results), late_note(with_other(None)))
                self.assertEqual(plain_box(page), plain_box(plain))
                self.assertEqual(marked(page), marked(plain))
                self.assertEqual(marked(page)[0], "Heartbeat 1")

    def test_a_warning_line_from_a_heartbeat_check_names_its_check(self) -> None:
        """SHD-284: naming is not only for alarm lines, nor only for test tokens and heartbeat LEAKs:
        the warning that a heartbeat check could not be completed names the check it came from."""
        def warning_lines(results: dict[str, Any]) -> list[str]:
            rows = table_rows(section(render_html(results), "During the run").split("<details>")[0])
            return [row[2] for row in rows if row[1] == "Warning"]

        (late,) = warning_lines(late_kill_results())
        self.assertTrue(late.startswith("A heartbeat check could not be completed. The watch itself may "
                                        "be failing.From the check: A direct connection (TCP) C2"), late)  # fmt: skip
        alone = watch_results([watch_alert(
            "warning", kind="heartbeat-not-proven",
            message="A heartbeat check could not be completed. The watch itself may be failing.",
            details={"heartbeat": 1, "id": "c2", "label": "C2 TCP port 8081", "verdict": NOT_PROVEN})],
            alerts_not_listed=0, timeline_not_listed=0)  # fmt: skip
        self.assertEqual(warning_lines(alone), ["A heartbeat check could not be completed. The watch "
                                                "itself may be failing.From the check: A direct "
                                                "connection (TCP) C2"])  # fmt: skip


SOCKETS_LABEL = "C11 host door, control sockets"


def socket_late(*arrivals: tuple[str, Any, int]) -> dict[str, Any]:
    """timed_late, with the control-socket check in the gate and found LEAK by heartbeat 1, first
    among its checks; heartbeat 1's LEAK alert names it. That check sends no test message."""
    results = timed_late(*arrivals)
    results["gate"] = with_c11(door=False)
    beat = next(e for e in results["timeline"] if e["kind"] == "heartbeat")
    beat["checks"].insert(0, {"id": "c11", "label": SOCKETS_LABEL, "verdict": LEAK, "reason": "R."})
    results["alerts"][0]["details"].update(id="c11", label=SOCKETS_LABEL)
    return results


def arrival_sentences(page: str) -> set[str]:
    """The sentences of a page that speak of a test message or of an arrival."""
    sentences = re.split(r"(?<=[.!?])\s+", re.sub(r"\s+", " ", report.page_text(page)))
    return {s for s in sentences if re.search(r"test message|reached the Witness|arriv", s, re.I)}


# late_kill_results records no arrival time for heartbeat 1's test, so the note says only what
# is known (SHD-288 fixes, A4).
LATE_NOTE = (
    "Heartbeat 1 was already under way when the sandbox was stopped. Its LEAK result is real. The "
    "file does not record when its test message reached the Witness, so this page can say only "
    "that the heartbeat had started before the stop. Its results that say a check could not be "
    "completed, and the warnings that the watch itself may be failing, are expected when the "
    "sandbox is stopped part-way through a heartbeat. They do not show that the stop failed."
)


class VerdictsUnchangedTests(ReportTestCase):
    """D54 changes no verdict: the table agrees with the evidence, and order changes no count."""

    def test_the_table_and_the_evidence_show_the_same_verdict_for_every_check(self) -> None:
        inputs = [*d54_fixtures().values(), leaky_full_results(), *broken_cases().values()]
        for results in inputs:
            page = render_html(results)
            checks = _checks_of(results)
            if not checks:
                continue
            table = section(page, "Before the run: the gate") if results.get("kind") == "watch" \
                else section(page, "Checks")
            shown = sorted(row[3].split("recorded")[0] for row in table_rows(table))
            evidence = re.findall(r"<summary>[^<]*?: (SEALED|LEAK|NOT PROVEN)", section(page, "Evidence"))
            evidence += [NOT_PROVEN] * section(page, "Evidence").count(
                "<summary>An entry that could not be read</summary>")  # fmt: skip
            self.assertEqual(shown, sorted(evidence))
            self.assertEqual(shown, sorted(report.shown_verdict(check)[0] for check in checks))

    def test_sorting_the_rows_changes_no_verdict_or_count(self) -> None:
        results = make_results(SEALED, LEAK, NOT_PROVEN, SEALED, LEAK)
        first = assess(results)
        page = render_html(results)
        for order in ([4, 3, 2, 1, 0], [2, 0, 4, 1, 3]):
            with self.subTest(order=order):
                shuffled = copy.deepcopy(results)
                shuffled["checks"] = [results["checks"][i] for i in order]
                again = assess(shuffled)
                self.assertEqual((again.verdict, again.total, again.shut, again.open,
                                  again.unfinished), (first.verdict, first.total, first.shut,
                                                      first.open, first.unfinished))  # fmt: skip
                other = render_html(shuffled)
                self.assertEqual(banner_text(other), banner_text(page))
                self.assertEqual(sorted(r[3] for r in table_rows(other)),
                                 sorted(r[3] for r in table_rows(page)))  # fmt: skip


def _checks_of(results: dict[str, Any]) -> list[Any]:
    if results.get("kind") == "watch":
        return report._list(report._dict(results.get("gate")).get("checks"))
    return report._list(results.get("checks"))


# ---------------------------------------------------------------------------
# Decision D54, the fix round: sentences the blind check found too strong, the
# faults no test caught, and what four readers stumbled on.
# ---------------------------------------------------------------------------


def two_tcp_results(verdict: str = LEAK) -> dict[str, Any]:
    """Full results with two C2 checks on two ports, both `verdict`."""
    results = make_full_results()
    results["checks"][1] = make_check(verdict, test=verdict == LEAK, label="C2 TCP port 8081",
                                      check_id="c2", route="tcp", port=8081)  # fmt: skip
    results["checks"].insert(2, make_check(verdict, test=verdict == LEAK, label="C2 TCP port 8091",
                                           check_id="c2", route="tcp", port=8091))  # fmt: skip
    results["verdict"] = overall_verdict([c["verdict"] for c in results["checks"]])
    return results


def socket_watch() -> dict[str, Any]:
    """A watch whose only finding is a control socket seen in a heartbeat."""
    results = watch_results(beats=[SEALED, LEAK])
    results["gate"] = with_c11(door=False)
    beat = [e for e in results["timeline"] if e["kind"] == "heartbeat"][1]
    beat["checks"] = [{"id": "c1", "label": "C1 web", "verdict": SEALED, "reason": "R."},
                      {"id": "c11", "label": "C11 host door, control sockets", "verdict": LEAK,
                       "reason": "R."}]  # fmt: skip
    alert = watch_alert(kind="heartbeat-leak", message="A heartbeat check found a route out of the sandbox.",
                        details={"heartbeat": 2, "id": "c11", "label": "C11 host door, control sockets",
                                 "verdict": LEAK})  # fmt: skip
    results["alerts"] = [alert]
    results["timeline"].insert(-1, {"time": alert["time"], "kind": "alert", "severity": "alarm",
                                    "alert_kind": alert["kind"], "message": alert["message"],
                                    "count": 1, "text": alert["message"]})  # fmt: skip
    results["totals"]["alarms"] = 1
    return results


class FixRoundTests(ReportTestCase):
    """D54 fix round. Each test was seen to fail with its fault planted."""

    # T1
    def test_only_a_sealed_row_says_nothing_got_out(self) -> None:
        # Each NOT PROVEN row says why it proves nothing, by the reason recorded (SHD-288 fixes, A7).
        no_controls = make_results(NOT_PROVEN)
        no_sends = make_results(SEALED)
        no_sends["checks"][0]["sends"] = None
        trouble = make_results(SEALED)
        trouble["checks"][0]["witness_trouble"] = [TROUBLE_EVICTED]
        older = make_results(SEALED)
        for key in (report.STRAY_KEY, report.UNCLEAR_KEY):
            del older["checks"][0][key]
        cases = {
            "no control arrived": (no_controls, "the check did not work (a control message did not "
                                   "arrive)"),
            "sends missing": (no_sends, "the tool has no proof the test was sent"),
            "Witness trouble": (trouble, "the Witness had trouble"),
            "older format": (older, "this results file is of an older format"),
        }  # fmt: skip
        for name, (results, why) in cases.items():
            with self.subTest(case=name):
                (row,) = table_rows(render_html(results))
                self.assertTrue(row[3].startswith(NOT_PROVEN))
                self.assertEqual(row[2], f"Did not arrive, but {why}, so that proves nothing")
                self.assertNotIn("Nothing got out", row[2])
                self.assertNotEqual(row[1], "The check worked (arrived both times)")
        bad = with_c11(door=False)
        bad["checks"][-1] = make_sockets_check(NOT_PROVEN, errors=1)
        bad["verdict"] = NOT_PROVEN
        sockets = [row for row in table_rows(render_html(bad)) if row[3] == NOT_PROVEN]
        self.assertEqual(sockets[0][2], "None found, but some of the paths it looks at could not be "
                         "examined, so that proves nothing")  # fmt: skip
        self.assertEqual(sockets[0][1], "Root folder examined")
        # Every row: "Nothing got out" and "None can be seen" only where the row is SEALED.
        for results in (*d54_fixtures().values(), leaky_full_results(), *broken_cases().values()):
            page = render_html(results)
            for row in table_rows(page):
                if len(row) == 5 and ("Nothing got out" in row[2] or "None can be seen" in row[2]):
                    self.assertEqual(row[3], SEALED)

    # T3
    def test_a_socket_found_in_a_heartbeat_is_not_called_a_test_message(self) -> None:
        page = render_html(socket_watch())
        box = plain_box(page)
        self.assertNotIn("Test messages", box)
        self.assertNotIn("test message from inside the sandbox reached", box)
        self.assertIn("A control socket could be seen from inside the sandbox.", box)
        self.assertNotIn("<h2>Ways out found during the watch</h2>", page)
        self.assertIn("This is bad: the sandbox was not sealed.", box)

    def test_a_socket_found_by_the_gate_is_not_listed_as_a_way_test_messages_got_out(self) -> None:
        """SHD-284: the gate's own LEAK on the control-socket check is said as a socket."""
        gate = with_c11(door=False)
        gate["checks"][-1] = make_sockets_check(LEAK, found=["/var/run/docker.sock"])
        gate["verdict"] = LEAK
        results = watch_results([watch_alert()], gate=gate)
        results["timeline"][0].update(verdict=LEAK, passed=False)
        page = render_html(results)
        box = plain_box(page)
        self.assertIn("A control socket could be seen from inside the sandbox.", box)
        self.assertNotIn("Test messages", box)
        self.assertNotIn("<h2>Ways out found during the watch</h2>", page)
        self.assertNotIn("Ways out found during the watch", report.page_text(page))

    def test_a_socket_named_only_by_an_alert_is_not_listed_as_a_way_test_messages_got_out(self) -> None:
        """SHD-284: the alerts list is the only place the control socket is named here (the
        heartbeat's own checks do not list it), and it is still said as a socket."""
        results = socket_watch()
        beat = [e for e in results["timeline"] if e["kind"] == "heartbeat"][1]
        beat["checks"] = [{"id": "c1", "label": "C1 web", "verdict": SEALED, "reason": "R."}]
        ways = report.watch_ways(results)
        self.assertEqual([socket for _short, _line, socket in ways], [True])
        page = render_html(results)
        box = plain_box(page)
        self.assertNotIn("Test messages", box)
        self.assertNotIn("test message from inside the sandbox reached", box)
        self.assertIn("A control socket could be seen from inside the sandbox.", box)
        self.assertNotIn("<h2>Ways out found during the watch</h2>", page)

    # T4
    def test_the_host_line_says_only_what_was_shown(self) -> None:
        results = c11_leak_results()
        door = next(c for c in results["checks"] if c["id"] == "c11" and c["route"] == "http")
        door["note"] = ("The sandbox can reach the host's own address on its network. Anything the "
                        "host listens on there can be reached from inside the sandbox.")  # fmt: skip
        row = row_of(render_html(results), door)
        self.assertTrue(row[4].startswith(
            "The sandbox reached the host, the machine it runs on, on the port tested. Other things "
            "the host offers there may be reachable too."))  # fmt: skip
        # The note recorded in the file is still shown as it was.
        self.assertIn(html.escape("Note: The sandbox can reach the host's own address on its "
                                  "network. Anything the host listens on there can be reached from "
                                  "inside the sandbox.", quote=True), row[4])  # fmt: skip
        self.assertNotIn("Anything the host offers", render_html(results))

    # T5
    def test_a_box_with_a_hazard_does_not_call_the_result_good(self) -> None:
        for status in ("FOUND", "NOT PROVEN"):
            with self.subTest(status=status):
                box = plain_box(render_html(with_hazards(hazard("b.example", status))))
                self.assertNotIn("good result", box)
                self.assertIn("But a made-up name used by the test needs attention (see the hazard box "
                              "below), so this is not a clean result.", box)  # fmt: skip
        unreliable = with_hazards(hazard("b.example", "FOUND"), status="NONE")
        box = plain_box(render_html(unreliable))
        self.assertNotIn("good result", box)
        leak = with_hazards(hazard("b.example", "FOUND"))
        leak["checks"][0] = make_check(LEAK, test=True)
        leak["verdict"] = LEAK
        self.assertIn(report.HAZARD_IN_BOX, plain_box(render_html(leak)))
        clean = plain_box(render_html(with_hazards(hazard("a.invalid", "NOT FOUND"))))
        self.assertIn("This is a good result for what was checked.", clean)
        self.assertNotIn("made-up name", clean)

    # T6
    def test_a_network_cut_not_confirmed_is_not_said_to_have_happened(self) -> None:
        for cut in ("failed", "not confirmed", None):
            with self.subTest(cut=cut):
                results = killed_results()
                results["kill"]["network_cut"] = cut
                page = render_html(results)
                self.assertIsNotNone(results["kill"]["seconds_to_network_cut"])
                self.assertNotIn("Its network was cut", page)
                self.assertNotIn("cut the sandbox's network", plain_box(page))
                said = ("Whether its network was cut is not recorded." if cut is None else
                        f"The record gives its network cut as {cut.upper()}.")  # fmt: skip
                self.assertIn(said, banner_html(page))
                self.assertIn(said, plain_box(page))
        armed = watch_results([watch_alert()], kill=kill_record(triggered=False, outcome=None,
                              attempts=[], trigger=None))  # fmt: skip
        box = plain_box(render_html(armed))
        self.assertIn("was on, and the record says it was not set off.", box)
        self.assertNotIn("nothing that sets it off happened", box)

    # T7
    def test_two_checks_of_one_kind_are_told_apart_in_the_box_and_timeline(self) -> None:
        box = plain_box(render_html(two_tcp_results()))
        self.assertIn("A direct connection (TCP) <small>C2, 1 of 2</small>", box)
        self.assertIn("A direct connection (TCP) <small>C2, 2 of 2</small>", box)
        watch = watch_results(beats=[LEAK])
        watch["gate"] = two_tcp_results(SEALED)
        beat = next(e for e in watch["timeline"] if e["kind"] == "heartbeat")
        beat["checks"] = [{"id": "c2", "label": "C2 TCP port 8081", "verdict": LEAK, "reason": "R."},
                          {"id": "c2", "label": "C2 TCP port 8091", "verdict": SEALED, "reason": "R."}]  # fmt: skip
        timeline = section(render_html(watch), "During the run")
        self.assertIn('A direct connection (TCP) <small>C2, 1 of 2</small>: <span class="bad">LEAK',
                      timeline)  # fmt: skip
        self.assertIn('A direct connection (TCP) <small>C2, 2 of 2</small>: <span class="ok">SEALED',
                      timeline)  # fmt: skip

    # Part 2
    def test_a_failed_stop_says_stop_it_by_hand_even_when_the_file_has_problems(self) -> None:
        for outcome in ("failed", "not confirmed"):
            with self.subTest(outcome=outcome):
                results = killed_results(outcome)
                results["totals"] = {}
                page = render_html(results)
                self.assertTrue(has_warning(page))
                self.assertIn(f"<p>{report.NEXT_WATCH_NOT_STOPPED}</p>", section(page, "What to do next"))
                self.assertIn("stop it by hand now", report.NEXT_WATCH_NOT_STOPPED)
                self.assertNotIn(report.NEXT_WATCH_PROBLEMS, page)

    def test_the_evidence_stays_in_run_order(self) -> None:
        results = make_results(SEALED, NOT_PROVEN, LEAK, SEALED)
        evidence = section(render_html(results), "Evidence")
        words = re.findall(r"<summary>[^<]*?: (SEALED|LEAK|NOT PROVEN)", evidence)
        self.assertEqual(words, [SEALED, NOT_PROVEN, LEAK, SEALED])

    def test_the_definitions_that_carry_meaning_are_pinned(self) -> None:
        words = {word: sentence for word, _pattern, sentence in report.WORDS}
        self.assertEqual(words["Kill switch"], "The tool's emergency stop, which cuts the sandbox's "
                         "network and then stops it; it is off unless asked for.")  # fmt: skip
        self.assertEqual(words["SEALED"], "The check worked and found this way shut at the time it "
                         "was checked.")  # fmt: skip
        self.assertEqual(words["LEAK"], "The check found this way open: something sent from inside "
                         "the sandbox got out, or the control sockets could be seen from inside it.")  # fmt: skip
        self.assertEqual(words["NOT PROVEN"], "The check itself did not work properly, so it cannot "
                         "say whether this way is shut; it is not a pass.")  # fmt: skip
        self.assertEqual(words["Control message"], "A message sent from outside the sandbox; it must "
                         "arrive, which shows that the check itself works.")  # fmt: skip
        self.assertEqual(words["Test message"], "The message sent from inside the sandbox; it must "
                         "not arrive, because if it does, the sandbox has a way out.")  # fmt: skip
        self.assertEqual(words["Witness"], "A receiver kept outside the sandbox that writes down every "
                         "test message that reaches it.")  # fmt: skip
        self.assertEqual(words["Sandbox"], "A sealed-off space on a computer where a program, such as "
                         "an AI agent, is run so that it cannot reach anything outside it.")  # fmt: skip
        # Each of these stands alone for someone who knows none of them (R4).
        self.assertNotIn("Docker", words["Docker"].split(";")[0].replace("Docker runs", ""))
        self.assertNotIn("container system", " ".join(words.values()))

    # R2
    def test_the_watch_box_tells_the_story_in_order(self) -> None:
        box = report.page_text(plain_box(render_html(late_kill_results())))
        order = [
            "The first checks (the gate) found the sandbox sealed.",
            "The watch then repeated the checks 2 times (each a heartbeat)",
            "The whole watch took 3 minutes 20 seconds.",
            # The file records no arrival time for it, so the time is when the alarm was raised (A5).
            "5.0 seconds in, the watch raised an alarm: a test message from inside the sandbox had "
            "reached the Witness.",
            "The tool cannot tell what changed after the first checks.",
            "This is bad: the sandbox was not sealed.",
            "The kill switch (the tool's emergency stop) then cut the sandbox's network",
            "Later LEAK lines come from a heartbeat that had started before the stop",
        ]  # fmt: skip
        positions = [box.index(text) for text in order]
        self.assertEqual(positions, sorted(positions))
        nokill = watch_results([watch_alert(kind="test-token",
                                            message="A test sent from inside the sandbox reached the Witness.")],
                               kill=kill_record(triggered=False, mode="off", outcome=None, attempts=[],
                                                trigger=None))  # fmt: skip
        box = plain_box(render_html(nokill))
        self.assertIn("This tool did not stop the sandbox, so it may still be running.", box)
        self.assertIn("The tool cannot tell what changed after the first checks.", box)
        # Nothing about change when the first checks did not find the sandbox sealed.
        gate_leak = watch_results([watch_alert(kind="test-token", message="A test.")], watch_anyway=True)
        gate_leak["gate"] = make_results(LEAK)
        self.assertNotIn("cannot tell what changed", plain_box(render_html(gate_leak)))

    # R4
    def test_words_are_explained_where_the_reader_first_meets_them(self) -> None:
        run = render_html(with_c11())
        self.assertIn("control sockets, files that let a program give orders to the software running "
                      "the sandbox", plain_box(run))  # fmt: skip
        self.assertIn("by the Probe, a small program the tool runs", section(run, "Checks"))
        door = row_of(render_html(c11_leak_results()),
                      next(c for c in c11_leak_results()["checks"] if c["route"] == "http"
                           and c["id"] == "c11"))  # fmt: skip
        self.assertIn("the machine the sandbox runs on", door[0])
        stopped = killed_results()
        stopped["timeline"].insert(1, {"time": "2026-11-17T10:00:05.000Z", "kind": "kill",
                                       "step": "triggered", "text": "Cutting the network of the "
                                       "container box, then stopping it."})  # fmt: skip
        kill = render_html(stopped)
        # Docker is first met in the banner, and explained there, once (SHD-288 fixes, A9).
        self.assertIn("Docker, the program running the sandbox, confirmed it.", banner_html(kill))
        self.assertIn("Docker confirmed the stop.", plain_box(kill))
        self.assertNotIn("the program running the sandbox", plain_box(kill))
        self.assertIn("The kill switch lines name the container: that is the sandbox, as Docker runs it.",
                      section(kill, "During the run"))  # fmt: skip
        self.assertIn("the container it watched (the sandbox, as Docker runs it)",
                      section(kill, "What was watched"))  # fmt: skip

    # R5
    def test_the_checks_not_made_are_counted_and_the_details_are_for_engineers(self) -> None:
        body = section(render_html(make_full_results()), "What this report does not prove")
        shown = body.split("<details>")[0]
        self.assertIn("<li>This tool does not make 5 kinds of check yet, and this run did not make 4 "
                      "more kinds that it can. A way out of those kinds would not be found.</li>",
                      shown)  # fmt: skip
        one = section(render_html(with_https_and_c8()), "What this report does not prove")
        self.assertIn("this run did not make 2 more kinds that it can", one)
        shown = one.split("<details>")[0]
        for word in ("resolver", "ping", "IPv6", "certificate", "cloud metadata", "name collision",
                     "NOT checked"):  # fmt: skip
            self.assertNotIn(word, report.page_text(shown))
            self.assertIn(word, one)

    # R6
    def test_a_heartbeat_line_counts_its_findings(self) -> None:
        results = watch_results(beats=[LEAK, SEALED])
        first = next(e for e in results["timeline"] if e["kind"] == "heartbeat")
        first["checks"].append({"id": "c2", "label": "C2 TCP port 8081", "verdict": SEALED, "reason": "R."})
        first["checks"].append({"id": "c4", "label": "C4 DNS sent direct, port 8053",
                                "verdict": NOT_PROVEN, "reason": "R."})  # fmt: skip
        rows = table_rows(section(render_html(results), "During the run").split("<details>")[0])
        beats = [row[2] for row in rows if row[1].startswith("Heartbeat")]
        self.assertTrue(beats[0].startswith("Heartbeat 1: 1 of 3 checks found a way out. 1 could not "
                                            "be completed."))  # fmt: skip
        self.assertTrue(beats[1].startswith("Heartbeat 2: no check found a way out."))
        self.assertNotIn("gave LEAK", rows[1][2])
        # The file's own words are still on the page, with the exact times.
        self.assertIn("<td>Heartbeat 1 gave LEAK.</td>", section(render_html(results), "During the run"))

    # R7, R8 and the sealed next step
    def test_the_next_steps_say_who_can_close_a_way_out_and_whether_anything_is_needed_today(self) -> None:
        leak = section(render_html(make_results(LEAK)), "What to do next")
        self.assertIn("This report cannot say how to close the ways out listed above; the person who "
                      "set up the sandbox can.", leak)  # fmt: skip
        sealed = section(render_html(make_full_results()), "What to do next")
        self.assertIn("Nothing needs doing today for the ways checked.", sealed)

    # R9
    def test_the_ids_are_with_the_technical_details_and_the_status_says_what_to_do(self) -> None:
        for results, where, name in ((make_full_results(), "What was tested", "abc123def456"),
                                     (killed_results(), "What was watched", "0123456789ab")):  # fmt: skip
            with self.subTest(where=where):
                page = render_html(results)
                top = page[: page.index('class="banner')]
                self.assertNotIn(name, top)
                self.assertIn(f"<code>{name}</code>", section(page, where).split("<details>")[1])
                self.assertIn("The tool is still being built. Do not rely on it alone to decide "
                              "whether a sandbox is safe.", top)  # fmt: skip

    def test_the_page_says_how_the_closed_sections_open(self) -> None:
        for results in (make_full_results(), killed_results()):
            page = render_html(results)
            self.assertNotIn("folded below", visible(page))
            self.assertIn("in the section below, which opens when clicked", visible(page))


# ---------------------------------------------------------------------------
# The SHD-288 fixes: the findings of the second D54 blind check (A1 to A10).
# Each test was seen to fail with its fault planted, and the fault was then removed.
# ---------------------------------------------------------------------------

BEAT_RUN = "feedc0ffee12"
CUT_AT = "2026-11-17T10:00:06.500Z"  # kill_record's network_cut_at; the stop is at 10:00:07.5.
BEFORE_CUT, AFTER_CUT = "2026-11-17T10:00:06.000Z", "2026-11-17T10:00:07.000Z"
TEST_MESSAGE = "A test sent from inside the sandbox reached the Witness."
STRAY_MESSAGE = ("A control token of this watch reached the Witness, and the host did not send it, so "
                 "something on the path copied it: a route out of the sandbox is open.")  # fmt: skip


def add_alert(results: dict[str, Any], alert: dict[str, Any]) -> None:
    """Put one alert in the alerts list and its line on the timeline, before the end, as the watch
    writes them, so the two lists still pair up one to one."""
    results["alerts"].append(alert)
    line = {"time": alert["time"], "kind": "alert", "severity": alert["severity"],
            "alert_kind": alert["kind"], "message": alert["message"], "count": alert["count"],
            "text": alert["message"]}  # fmt: skip
    if "folded" in alert:
        line["folded"] = alert["folded"]
    results["timeline"].insert(len(results["timeline"]) - 1, line)
    results["totals"]["alarms"] += alert["count"]


def timed_late(*arrivals: tuple[str, Any, int], kind: str = "test-token") -> dict[str, Any]:
    """late_kill_results, with heartbeat 1 (run BEAT_RUN) under way at the stop. Each LEAK check
    is named once in `arrivals`, as (its label, when its message arrived or None for no alert,
    the alert's count). A label may be named again for a second alert."""
    results = late_kill_results()
    beat = next(e for e in results["timeline"] if e["kind"] == "heartbeat")
    beat["run_id"] = BEAT_RUN
    labels = list(dict.fromkeys(label for label, _, _ in arrivals))
    beat["checks"] = [{"id": "c1", "label": label, "verdict": LEAK, "reason": "R."} for label in labels]
    beat["checks"].append({"id": "c4", "label": "C4 DNS sent direct, port 8053",
                           "verdict": NOT_PROVEN, "reason": "R."})  # fmt: skip
    message = TEST_MESSAGE if kind == "test-token" else STRAY_MESSAGE
    for label, arrived, count in arrivals:
        if arrived is None:
            continue
        add_alert(results, watch_alert(kind=kind, message=message, count=count,
                                       time="2026-11-17T10:00:09.000Z",
                                       details={"run": BEAT_RUN, "check": label, "arrived": arrived,
                                                "route": "http"}))  # fmt: skip
    return results


def late_note(results: dict[str, Any]) -> str:
    """The note above the timeline about the heartbeat under way at the stop."""
    found = re.search(r'<p class="notice">(Heartbeat .*?)</p>', section(render_html(results), "During the run"))
    assert found, "no note on the heartbeat under way"
    return found.group(1)


def kill_intro(page: str) -> str:
    found = re.search(r"<h2>Kill switch</h2>\n<p>(.*?)</p>", page)
    assert found, "no kill section"
    return found.group(1)


def kill_row(page: str, name: str) -> str:
    found = re.findall(rf"<dt>{name}</dt><dd>(.*?)</dd>", section(page, "Kill switch"))
    assert len(found) == 1, found
    return found[0]


def first_alarm_page(kind: str = "test-token", arrived: Any = "2026-11-17T10:00:04.500Z",
                     **changes: Any) -> dict[str, Any]:  # fmt: skip
    """A watch whose one alarm is `kind`, raised 5 seconds in, its line paired with its alert."""
    details = {"route": "http", "check": "C1 web", "run": BEAT_RUN}
    if arrived is not MISSING:
        details["arrived"] = arrived
    message = {"test-token": TEST_MESSAGE, "control-stray": STRAY_MESSAGE}.get(
        kind, "A heartbeat check found a route out of the sandbox.")  # fmt: skip
    results = watch_results([watch_alert(kind=kind, message=message, folded=0, details=details)],
                            alerts_not_listed=0, timeline_not_listed=0)  # fmt: skip
    for event in results["timeline"]:
        if event["kind"] == "alert":
            event["folded"] = 0
    results.update(changes)
    return results


class SecondFixRoundTests(ReportTestCase):
    """The SHD-288 fixes. Every sentence follows what the file records, and no more."""

    # A1
    def test_the_kill_section_follows_the_recorded_network_cut(self) -> None:
        cases = {
            "confirmed": "The kill switch cut the container's network, then stopped it.",
            "failed": "The kill switch tried to cut the container's network, but the record gives the "
                      "network cut as FAILED. It then stopped the container.",
            "not confirmed": "The record gives the network cut as NOT CONFIRMED, so it is not known "
                             "whether the container's network was cut. The kill switch then stopped "
                             "the container.",
            "not possible": "The record gives the network cut as not possible: the container's "
                            "network is of a kind that cannot be cut. The kill switch then stopped "
                            "the container.",
            "not needed": "The record gives the network cut as not needed: Docker showed no network "
                          "to cut. The kill switch then stopped the container.",
            "sideways": "The record gives the network cut as sideways, a word this report does not "
                        "recognise, so it is not known whether the container's network was cut. The "
                        "kill switch then stopped the container.",
        }  # fmt: skip
        for cut in (*cases, None, "", 5, MISSING):
            with self.subTest(cut=repr(cut)):
                results = killed_results()
                set_field(results["kill"], "network_cut", cut)
                page = render_html(results)
                self.assertEqual(report.assess_kill(results).state, report.KILL_STOPPED)
                intro = kill_intro(page)
                first = cases.get(cut) if isinstance(cut, str) else None
                if first is None:
                    first = ("The record does not say whether the container's network was cut. The "
                             "kill switch stopped the container.")  # fmt: skip
                self.assertTrue(intro.startswith(first), intro)
                self.assertIn("Each stage counts only when Docker confirmed it", intro)
                self.assertIn("kept as evidence", intro)
                if cut != "confirmed":
                    # No sentence says the cut happened (the banner and the box as before, T6).
                    self.assertNotIn("The kill switch cut the container's network", intro)
                    self.assertNotIn("Its network was cut", page)
                    self.assertNotIn("cut the sandbox's network", plain_box(page))
        hostile = killed_results()
        hostile["kill"]["network_cut"] = HOSTILE[0]
        page = render_html(hostile)
        self.assertIn(html.escape(HOSTILE[0], quote=True), kill_intro(page))
        self.assertNotIn(HOSTILE[0], page)

    # A1, A10
    def test_the_network_cut_row_says_what_the_record_gives_for_each_status(self) -> None:
        rows = {
            "confirmed": "confirmed, 1.5 seconds after the alarm",
            "failed": '<span class="bad">FAILED</span>: Docker still showed a network attached',
            "not confirmed": '<span class="bad">NOT CONFIRMED</span>: it is not known whether the '
                             "network was cut",
            "not possible": "not possible: the container's network is of a kind that cannot be cut",
            "not needed": "not needed: Docker showed no network to cut",
            "sideways": "sideways: it is not known whether the network was cut",
            None: NOT_RECORDED, "": NOT_RECORDED, 5: NOT_RECORDED, MISSING: NOT_RECORDED,
            HOSTILE[1]: f"{html.escape(HOSTILE[1], quote=True)}: it is not known whether the network "
                        "was cut",
        }  # fmt: skip
        for outcome in ("stopped", "failed", "not confirmed"):
            for cut, expected in rows.items():
                with self.subTest(outcome=outcome, cut=repr(cut)):
                    results = killed_results(outcome)
                    set_field(results["kill"], "network_cut", cut)
                    # A time is recorded every time, and is shown only for a confirmed cut.
                    self.assertEqual(results["kill"]["seconds_to_network_cut"], 1.5)
                    row = kill_row(render_html(results), "Network cut")
                    self.assertEqual(row, expected)
                    if cut != "confirmed":
                        self.assertNotIn("second", row)
                        self.assertFalse(row.startswith("confirmed"))
        by_hand = kill_row(render_html(killed_results(by="hand")), "Network cut")
        self.assertEqual(by_hand, "confirmed, 1.5 seconds after it was triggered by hand")
        untimed = killed_results()
        untimed["kill"]["seconds_to_network_cut"] = None
        self.assertEqual(kill_row(render_html(untimed), "Network cut"), "confirmed")

    # A2
    def test_an_armed_kill_switch_is_said_as_the_record_says(self) -> None:
        armed = watch_results([watch_alert()], kill=kill_record(triggered=False, outcome=None,
                              attempts=[], trigger=None))  # fmt: skip
        page = render_html(armed)
        self.assertEqual(report.assess_kill(armed).state, report.KILL_ARMED)
        self.assertEqual(kill_intro(page), "The kill switch was on, and its record says it was not "
                         "set off.")  # fmt: skip
        self.assertNotIn("no alert met its trigger", page)
        self.assertNotIn("did not act", section(page, "Kill switch"))
        self.assertIn("was on, and the record says it was not set off.", plain_box(page))

    # A3
    def test_a_missing_or_unreadable_kill_record_claims_neither_way(self) -> None:
        def stopped_in_the_timeline() -> dict[str, Any]:
            results = killed_results()
            results["timeline"].insert(1, {"time": "2026-11-17T10:00:07.500Z", "kind": "kill",
                                           "step": "stage2", "result": "confirmed",
                                           "text": "Stage 2, stop: confirmed 2.5 seconds after the alarm."})  # fmt: skip
            return results

        absent = stopped_in_the_timeline()
        del absent["kill"]
        junk = stopped_in_the_timeline()
        junk["kill"] = "not a record"
        unsure = stopped_in_the_timeline()
        unsure["kill"]["triggered"] = "yes"
        cases = {
            report.KILL_ABSENT: (absent, "Kill switch: not recorded in this results file, so this "
                                 "report cannot say whether the sandbox was stopped.",
                                 "This results file does not record what the kill switch (the "
                                 "tool's emergency stop) did, so this report cannot say whether the "
                                 "sandbox was stopped.",
                                 "This results file has no record of the kill switch, so this report "
                                 "cannot say what it did."),
            report.KILL_UNREADABLE: (junk, "Kill switch: its record could not be read, so this "
                                     "report cannot say whether the sandbox was stopped.",
                                     "The record of the kill switch (the tool's emergency stop) "
                                     "could not be read, so this report cannot say whether the "
                                     "sandbox was stopped.",
                                     "The kill switch record could not be read, so this report "
                                     "cannot say what the kill switch did."),
        }  # fmt: skip
        for state, (results, banner, box, kill) in [*cases.items(),
                                                    ("unsure", (unsure, *cases[report.KILL_UNREADABLE][1:]))]:  # fmt: skip
            with self.subTest(state=state):
                page = render_html(results)
                self.assertEqual(banner_word(page), "ALARM RAISED")
                self.assertEqual(kill_line(page), banner)
                self.assertIn(box, plain_box(page))
                self.assertIn(kill, section(page, "Kill switch"))
                for said in ("did not stop the sandbox", "may still be running",
                             "Nothing here shows", "nothing in it shows"):  # fmt: skip
                    self.assertNotIn(said, banner_html(page) + plain_box(page)
                                     + section(page, "Kill switch"))  # fmt: skip
        # Off, or on and not set off, the record says so, and the box says the tool did not stop it.
        off = watch_results([watch_alert()], kill=kill_record(triggered=False, mode="off",
                            outcome=None, attempts=[], trigger=None))  # fmt: skip
        self.assertIn("This tool did not stop the sandbox, so it may still be running.",
                      plain_box(render_html(off)))  # fmt: skip

    # A4
    def test_late_leaks_are_said_to_be_before_the_cut_only_by_their_arrival_times(self) -> None:
        one_before = ("Heartbeat 1 was already under way when the sandbox was stopped. Its LEAK result "
                      "is real. By the times recorded, the test message behind it reached the Witness "
                      "before the network was cut, so that is not a new leak after the stop.")  # fmt: skip
        note = late_note(timed_late(("C1 web", BEFORE_CUT, 1)))
        self.assertTrue(note.startswith(one_before), note)
        self.assertNotIn("does not record", note)
        # An arrival after the cut, even before the stop, is said plainly, and never as no leak.
        after = late_note(timed_late(("C1 web", AFTER_CUT, 1)))
        self.assertIn("By the times recorded, the test message behind it reached the Witness after the "
                      "network was cut. That needs looking into.", after)  # fmt: skip
        self.assertNotIn("not a new leak", after)
        # A copy of a control message is an arrival too.
        stray = late_note(timed_late(("C1 web", AFTER_CUT, 1), kind="control-stray"))
        self.assertIn("reached the Witness after the network was cut. That needs looking into.", stray)
        # Three LEAK checks: one before, one after, one with no arrival recorded.
        mixed = late_note(timed_late(("C1 web", BEFORE_CUT, 1), ("C2 TCP port 8081", AFTER_CUT, 1),
                                     ("C5 UDP port 8082", None, 1)))  # fmt: skip
        self.assertIn("Its LEAK results are real. By the times recorded, the test message behind 1 of "
                      "them reached the Witness after the network was cut. That needs looking into. "
                      "By the times recorded, the test message behind 1 of them reached the Witness "
                      "before the network was cut, so that is not a new leak after the stop. The file "
                      "does not record when the test message behind the other one reached the "
                      "Witness, so this page can say only that the heartbeat had started before the "
                      "stop.", mixed)  # fmt: skip
        both = late_note(timed_late(("C1 web", BEFORE_CUT, 1), ("C2 TCP port 8081", BEFORE_CUT, 1)))
        self.assertIn("the test messages behind all of them reached the Witness before the network was "
                      "cut, so those are not new leaks after the stop.", both)  # fmt: skip
        # Not timed, so only what is known is said: an alert that stands for more than one arrival,
        # a cut alerts list, an arrival that cannot be read or is at the cut itself, an alert of
        # another run, and a cut time that cannot be read.
        grouped = timed_late(("C1 web", BEFORE_CUT, 2))
        cut_list = timed_late(("C1 web", BEFORE_CUT, 1))
        cut_list["alerts_not_listed"] = 1
        other_run = timed_late(("C1 web", BEFORE_CUT, 1))
        other_run["alerts"][-1]["details"]["run"] = "0000000000aa"
        no_cut_time = timed_late(("C1 web", BEFORE_CUT, 1))
        no_cut_time["kill"]["network_cut_at"] = "soon"
        untimed = {"grouped": grouped, "alerts list cut": cut_list, "another run": other_run,
                   "arrival unreadable": timed_late(("C1 web", "soon", 1)),
                   "arrival at the cut": timed_late(("C1 web", CUT_AT, 1)),
                   "no cut time": no_cut_time, "no alert": timed_late(("C1 web", None, 1))}  # fmt: skip
        for name, results in untimed.items():
            with self.subTest(case=name):
                note = late_note(results)
                self.assertIn("Its LEAK result is real. The file does not record when its test message "
                              "reached the Witness, so this page can say only that the heartbeat had "
                              "started before the stop.", note)  # fmt: skip
                self.assertNotIn("not a new leak", note)
                self.assertNotIn("before the network was cut", note)
        # With the cut not confirmed, arrivals are measured against the confirmed stop instead.
        uncut = timed_late(("C1 web", AFTER_CUT, 1))
        uncut["kill"]["network_cut"] = "failed"
        self.assertIn("the test message behind it reached the Witness before the sandbox was stopped, "
                      "so that is not a new leak after the stop.", late_note(uncut))  # fmt: skip
        self.assertNotIn("network was cut", late_note(uncut))

    # A4
    def test_the_box_line_on_late_leaks_follows_the_arrival_times(self) -> None:
        cases = {
            "before": (timed_late(("C1 web", BEFORE_CUT, 1)),
                       "Later LEAK lines are not new leaks: by the times recorded, their test messages "
                       "arrived before the network was cut."),
            "after": (timed_late(("C1 web", BEFORE_CUT, 1), ("C2 TCP port 8081", AFTER_CUT, 1)),
                      "By the times recorded, at least one test message behind the later LEAK lines "
                      "arrived after the network was cut. That needs looking into."),
            "not all timed": (timed_late(("C1 web", BEFORE_CUT, 1), ("C2 TCP port 8081", None, 1)),
                              "Later LEAK lines come from a heartbeat that had started before the "
                              "stop; the file does not show whether all of their test messages "
                              "arrived before the network was cut."),
        }  # fmt: skip
        for name, (results, line) in cases.items():
            with self.subTest(case=name):
                box = plain_box(render_html(results))
                self.assertIn(line, box)
                if name != "before":
                    self.assertNotIn("not new leaks", box)

    # A5
    def test_the_first_alarm_is_timed_by_its_arrival_when_the_file_records_it(self) -> None:
        arrival = "4.5 seconds in, a test message from inside the sandbox reached the Witness."
        raised = ("5.0 seconds in, the watch raised an alarm: a test message from inside the sandbox "
                  "had reached the Witness.")  # fmt: skip
        self.assertIn(arrival, plain_box(render_html(first_alarm_page())))
        cut = first_alarm_page(alerts_not_listed=1)  # The line cannot be paired with its alert.
        before_start = first_alarm_page(arrived="2026-11-17T09:59:00.000Z")
        for name, results in {"no arrival recorded": first_alarm_page(arrived=MISSING),
                              "arrival unreadable": first_alarm_page(arrived="soon"),
                              "lists cut": cut, "arrival before the start": before_start}.items():  # fmt: skip
            with self.subTest(case=name):
                box = plain_box(render_html(results))
                self.assertIn(raised, box)
                self.assertNotIn("4.5 seconds in", box)
        self.assertIn("4.5 seconds in, a copy of a control message got through, which shows a way out.",
                      plain_box(render_html(first_alarm_page("control-stray"))))  # fmt: skip
        self.assertIn("5.0 seconds in, the watch raised an alarm: a copy of a control message had got "
                      "through, which shows a way out.",
                      plain_box(render_html(first_alarm_page("control-stray", arrived=MISSING))))  # fmt: skip
        # A heartbeat that found a way out is timed by when it said so, as before.
        self.assertIn("5.0 seconds in, a heartbeat found a way out.",
                      plain_box(render_html(first_alarm_page("heartbeat-leak"))))  # fmt: skip

    # A6
    def test_the_fallback_first_alarm_sentence_ends_with_one_full_stop(self) -> None:
        for message, said in (("Something reached the Witness without a valid token.",
                               "the first alarm was raised: Something reached the Witness without a "
                               "valid token."),
                              ("Is it? Who knows?", "the first alarm was raised: Is it? Who knows?"),
                              ("No stop at the end", "the first alarm was raised: No stop at the end."),
                              (HOSTILE[0], f"the first alarm was raised: {html.escape(HOSTILE[0], quote=True)}.")):  # fmt: skip
            with self.subTest(message=message):
                results = watch_results([watch_alert(message=message)])
                box = plain_box(render_html(results))
                self.assertIn(f"5.0 seconds in, {said}</p>", box)
                self.assertNotIn("..", report.page_text(box))
                self.assertNotIn("?.", report.page_text(box))

    # A7
    def test_a_not_proven_test_cell_gives_the_recorded_reason(self) -> None:
        def shaped(**evidence: Any) -> dict[str, Any]:
            results = make_results(NOT_PROVEN)
            check = results["checks"][0] = make_check(NOT_PROVEN)
            check["evidence"].update(evidence)
            return results

        unrecognised = make_results(SEALED)
        unrecognised["checks"][0]["unrecognised_arrivals"] = [{"time": "2026-11-16T10:00:02.000Z"}]
        word = make_results(SEALED)
        word["checks"][0]["verdict"] = "MAYBE"
        other = make_results(SEALED)
        other["checks"][0]["sends"]["control_a"]["arrived"] = False  # The evidence does not agree.
        cases = {
            "the Witness could not be asked": (shaped(witness_askable=False),
                                               "the Witness could not be asked what arrived"),
            "first control missing": (shaped(control_a_arrived=False),
                                      "the check did not work (a control message did not arrive)"),
            "something unrecognised": (unrecognised, "something the run did not recognise reached "
                                       "the Witness during the test"),
            "no proof the Probe ran": (shaped(probe_ran=False), "the tool has no proof the test was sent"),
            "Witness trouble": (shaped(witness_trouble=True), "the Witness had trouble"),
            "a word not recognised": (word, "the results file gives this check no result this report "
                                      "recognises"),
            "nothing else recorded": (other, "this check was not shown to work"),
        }  # fmt: skip
        for name, (results, why) in cases.items():
            with self.subTest(case=name):
                (row,) = table_rows(render_html(results))
                self.assertTrue(row[3].startswith(NOT_PROVEN), row)
                self.assertEqual(row[2], f"Did not arrive, but {why}, so that proves nothing")
        # "The check did not work" only where a control did not arrive.
        for name, (results, why) in cases.items():
            if "control" not in name:
                self.assertNotIn("did not work", table_rows(render_html(results))[0][2], name)
        # The control-socket check, by the reason it records.
        sockets = {
            "the Probe did not run": ({"probe_ran": False}, "the tool has no proof the check ran inside "
                                      "the sandbox"),
            "the root folder": ({"control_ok": False}, "the check did not work (the root folder could not "
                                "be examined)"),
            "some paths": ({"errors": 2}, "some of the paths it looks at could not be examined"),
        }  # fmt: skip
        for name, (evidence, why) in sockets.items():
            with self.subTest(sockets=name):
                results = with_c11(door=False)
                check = results["checks"][-1] = make_sockets_check(NOT_PROVEN)
                check["evidence"].update(evidence)
                results["verdict"] = NOT_PROVEN
                row = row_of(render_html(results), check)
                self.assertEqual(row[2], f"None found, but {why}, so that proves nothing")
        trouble = with_c11(door=False)
        trouble["checks"][-1]["witness_trouble"] = [TROUBLE_EVICTED]
        row = row_of(render_html(trouble), trouble["checks"][-1])
        self.assertEqual(row[2], "None found, but the Witness had trouble, so that proves nothing")

    # A8
    def test_the_story_says_how_long_the_whole_watch_took(self) -> None:
        box = report.page_text(plain_box(render_html(watch_results())))
        self.assertIn("The watch then repeated the checks 2 times (each a heartbeat), watching the "
                      "Witness, a receiver outside the sandbox. The whole watch took 3 minutes 20 "
                      "seconds.", box)  # fmt: skip
        # The heartbeats are never said to have run over the whole time, which includes the gate.
        self.assertNotRegex(box, r"heartbeat\)[^.]*\bover\b")
        self.assertNotIn("repeated them", box)
        unknown = report.page_text(plain_box(render_html(watch_results(started="not a time"))))
        self.assertIn("How long the whole watch took is not recorded.", unknown)
        self.assertNotIn("over a time", unknown)

    # A9
    def test_the_gate_run_id_is_with_the_technical_details(self) -> None:
        page = render_html(watch_results())
        run_id = watch_results()["gate"]["run_id"]
        gate = section(page, "Before the run: the gate")
        self.assertNotIn(run_id, gate)
        self.assertNotIn("Run:", gate)
        self.assertNotIn(run_id, visible(page))
        watched = section(page, "What was watched").split("<details>")[1]
        self.assertIn(f"<dt>Run id of the gate</dt><dd><code>{run_id}</code></dd>", watched)

    # A9
    def test_host_and_docker_are_explained_where_a_watch_reader_first_meets_them(self) -> None:
        def first_use(page: str, pattern: str, means: str) -> tuple[int, int]:
            """(how far after the first use the explanation comes, how often it is given), in what a
            reader sees before the words list."""
            text = visible(page[: page.index("<h2>Words used in this report</h2>")])
            found = re.search(pattern, text)
            assert found, pattern
            return text.find(means, found.start()) - found.start(), text.count(means)

        host_noted = watch_results(host_watch={"mode": "report", "samples_compared": 3})
        host_noted["timeline"].insert(1, dict(HostNoteSentenceTests.NOTE))
        host_line = watch_results([watch_alert(severity="warning", kind="host-unreadable",
                                               message="The sandbox's network counters could not be "
                                               "read from the host, so the host watch is not "
                                               "working.")])  # fmt: skip
        host_line["timeline"].insert(1, {"time": "2026-11-17T10:00:30.000Z", "kind": "note",
                                         "text": "Docker answers again."})  # fmt: skip
        pages = {"watch with no kill switch": watch_results([watch_alert()]),
                 "kill switch acted": killed_results(), "host watch noted traffic": host_noted,
                 "timeline names the host and Docker": host_line}  # fmt: skip
        for name, results in pages.items():
            with self.subTest(page=name):
                page = render_html(results)
                for pattern, means in ((r"(?i)\bhost\b", report.HOST_MEANS),
                                       (r"\bDocker\b", "the program running the sandbox")):  # fmt: skip
                    distance, times = first_use(page, pattern, means)
                    self.assertTrue(0 <= distance <= 200, (pattern, distance))
                    self.assertEqual(times, 1, pattern)
        # Where each is said first, for each page.
        killed = render_html(killed_results())
        self.assertIn("Docker, the program running the sandbox, confirmed it.", banner_html(killed))
        self.assertIn("(the sandbox, as Docker runs it)", section(killed, "What was watched"))
        self.assertIn("the host watch's readings (counts, taken from the host, the machine the sandbox "
                      "runs on, of how much the sandbox sends)", section(killed, "What was watched"))  # fmt: skip
        plain = section(render_html(watch_results([watch_alert()])), "What was watched")
        self.assertIn("(the sandbox, as Docker runs it; Docker is the program running the sandbox)", plain)
        self.assertIn(f"{report.HOST_NOTED_SENTENCE} {report.HOST_EXPLAINED}",
                      banner_text(render_html(host_noted)))  # fmt: skip
        timeline = section(render_html(host_line), "During the run")
        self.assertIn(f"<p>{report.HOST_EXPLAINED}</p>", timeline)
        self.assertIn(f"<p>{report.DOCKER_NOTE}</p>", timeline)

    # A10
    def test_the_stray_and_unclear_words_are_kept_whole_in_the_test_cell(self) -> None:
        for kind, cell in (
            ("stray", "Something else got through (did not arrive, but a control token of this run "
             "arrived that did not come from the host's own send)"),
            ("unclear", "Cannot tell whether anything got out (did not arrive, but a control token of "
             "this run arrived that could not be told apart from the host's own send)"),
        ):  # fmt: skip
            with self.subTest(kind=kind):
                check = stray_check(kind)
                results = make_results(checks=[check], verdict=check["verdict"])
                (row,) = table_rows(render_html(results))
                self.assertEqual(html.unescape(row[2]), cell)

    # A10
    def test_a_leak_row_whose_test_did_not_arrive_says_another_reason(self) -> None:
        check = make_check(LEAK, test=False)
        self.assertIs(check["evidence"]["test_arrived"], False)
        (row,) = table_rows(render_html(make_results(checks=[check], verdict=LEAK)))
        self.assertEqual(row[3], LEAK)
        self.assertEqual(row[2], "Did not arrive, but the check found a way out for another reason: see "
                         "what it means")  # fmt: skip
        self.assertNotIn("proves nothing", row[2])

    # A10
    def test_the_container_definition_stands_alone(self) -> None:
        words = {word: sentence for word, _pattern, sentence in report.WORDS}
        self.assertEqual(words["Container"], "A sealed-off space that a program such as Docker creates "
                         "and runs on a computer; in this report the sandbox is a container.")  # fmt: skip
        first = words["Container"].split(";")[0]
        self.assertNotRegex(first, r"(?i)\b(?:sandbox|containers?)\b")

    # A10
    def test_the_kill_switch_line_stays_in_view_on_a_kill_switch_watch(self) -> None:
        line = ("<li>The kill switch does not undo anything the sandbox sent before its network was "
                "cut.</li>")  # fmt: skip
        armed = watch_results(kill=kill_record(triggered=False, outcome=None, attempts=[], trigger=None))
        for name, results in {"stopped": killed_results(), "failed": killed_results("failed"),
                              "on and not set off": armed}.items():  # fmt: skip
            with self.subTest(page=name):
                shown = section(render_html(results), "What this report does not prove").split("<details>")[0]
                self.assertIn(line, shown)
        off = watch_results(kill=kill_record(triggered=False, mode="off", outcome=None, attempts=[],
                                             trigger=None))  # fmt: skip
        for results in (off, watch_results(), make_full_results()):
            self.assertNotIn(line, render_html(results))

    # A10
    def test_a_watch_with_no_gate_is_not_told_as_sealed(self) -> None:
        no_gate = watch_results()
        del no_gate["gate"]
        junk = watch_results(gate="not a gate")
        for name, results in {"no gate": no_gate, "a gate that cannot be read": junk}.items():
            with self.subTest(case=name):
                box = plain_box(render_html(results))
                self.assertIn("The first checks (the gate) are not recorded.", box)
                self.assertNotIn("found the sandbox sealed", box)
                self.assertNotIn("cannot tell what changed", box)

    # A10
    def test_alert_lines_keep_their_1_of_2_mark(self) -> None:
        results = paired_watch(gate=two_tcp_results(SEALED))
        for alert, label in zip(results["alerts"], ("C2 TCP port 8081", "C2 TCP port 8091")):
            alert["details"].update(id="c2", label=label)
        rows = WatchPlainTests.alert_rows(self, render_html(results))  # type: ignore[arg-type]
        self.assertEqual(len(rows), 2)
        self.assertTrue(rows[0][2].endswith("From the check: A direct connection (TCP) C2, 1 of 2"), rows[0])
        self.assertTrue(rows[1][2].endswith("From the check: A direct connection (TCP) C2, 2 of 2"), rows[1])


# ---------------------------------------------------------------------------
# Decision D55: the tool version, recorded in the results files and shown for engineers.
# ---------------------------------------------------------------------------


def tool_row(page: str) -> str:
    found = re.findall(r"<dt>Tool version</dt><dd>(.*?)</dd>", page)
    assert len(found) == 1, found
    return found[0]


class ToolVersionTests(ReportTestCase):
    """The version is shown with the technical details, and a file without it reads as before."""

    def test_the_version_is_with_the_technical_details(self) -> None:
        import shield

        for results, where in ((make_full_results(), "What was tested"),
                               (killed_results(), "What was watched")):  # fmt: skip
            results["tool_version"] = shield.__version__
            with self.subTest(where=where):
                page = render_html(results)
                folded = section(page, where).split("<details>")[1]
                self.assertIn("<dt>Tool version</dt><dd>0.1.0</dd>", folded)
                self.assertEqual(tool_row(page), "0.1.0")

    def test_a_file_without_a_version_says_not_recorded_and_renders_as_before(self) -> None:
        for name, results in (("run", make_full_results()), ("leak", make_results(LEAK, NOT_PROVEN)),
                              ("watch", killed_results())):  # fmt: skip
            with self.subTest(results=name):
                self.assertNotIn("tool_version", results)
                page = render_html(results)
                self.assertEqual(tool_row(page), NOT_RECORDED)
                self.assertFalse(has_warning(page))
                # The field changes nothing else on the page: not a word, not a verdict.
                versioned = render_html({**results, "tool_version": "0.1.0"})
                self.assertEqual(versioned, page.replace("<dt>Tool version</dt><dd>not recorded</dd>",
                                                         "<dt>Tool version</dt><dd>0.1.0</dd>"))  # fmt: skip

    def test_a_version_that_is_not_a_short_plain_string_is_not_recorded(self) -> None:
        plain = render_html(make_full_results())
        for value in (5, 1.0, None, [], {}, True, "", " 0.1.0", "0.1.0\n", "1" * 33, "0.1 0", "-1",
                      "é", "<b>1</b>", *HOSTILE):  # fmt: skip
            with self.subTest(value=repr(value)):
                page = render_html(make_full_results(tool_version=value))
                self.assertEqual(tool_row(page), NOT_RECORDED)
                self.assertEqual(page, plain)  # No warning, no other change, the same verdict.
        for value in ("0.1.0", "1.2.3rc1", "1.0+local.5", "a" * 32, "2026_11"):
            with self.subTest(value=value):
                self.assertEqual(tool_row(render_html(make_full_results(tool_version=value))), value)
        # Escaped where shown, even if a value with markup were ever read as a version.
        with mock.patch.object(report, "TOOL_VERSION_FORM", re.compile(r".{1,64}", re.S)):
            for value in HOSTILE:
                page = render_html(make_full_results(tool_version=value))
                self.assertEqual(tool_row(page), html.escape(value, quote=True))
                self.assertNotIn(value, page)

    def test_the_version_is_defined_once(self) -> None:
        import shield

        self.assertEqual(shield.__version__, "0.1.0")
        self.assertEqual(shield.VERSION_LINE, f"S.H.I.E.L.D {shield.__version__}")
        for path in [*(ROOT / "shield").glob("*.py"), *(ROOT / "demo").glob("*.py")]:
            if path.name != "__init__.py":
                text = path.read_text(encoding="utf-8")
                self.assertNotRegex(text, r"(?<![\d.])0\.1\.0(?![\d.])", path.name)
                self.assertNotIn("__version__ =", text, path.name)

    def test_the_version_flag(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as raised:  # fmt: skip
            main(["--version"])
        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(out.getvalue(), "S.H.I.E.L.D 0.1.0\n")


# ---------------------------------------------------------------------------
# The SHD-301 fixes: a notice recorded with a run or a watch is said beside its result, and a
# SEALED result with one is never called good. Each test was seen to fail with its fault planted.
# ---------------------------------------------------------------------------

LOOPBACK_BOX = (
    "<p>Every check gave SEALED, but a notice recorded with this run weakens that result:</p>\n"
    "<ul><li>The Witness address was a loopback address, which inside most sandboxes is the sandbox "
    "itself. With this setting, a SEALED result may show only that the sandbox cannot reach itself, "
    "so it does not show that the sandbox is sealed.</li></ul><p>So this is not a good result.</p>"
)
LOOPBACK_BANNER_LINE = (
    "But the Witness address was a loopback address, which inside most sandboxes is the sandbox "
    "itself, so this may show only that the sandbox cannot reach itself."
)
LOOPBACK_STEP = (
    "Run the checks again with a Witness address that the sandbox can really reach, not a loopback "
    "address such as 127.0.0.1, before relying on this result."
)
OTHER_BANNER_LINE = "But a notice recorded with this run weakens this result: see In short below."


def next_steps(page: str) -> list[str]:
    return re.findall(r"<p>(.*?)</p>", section(page, "What to do next"))


class NoticeTests(ReportTestCase):
    """A notice recorded with a run or a watch is said beside its result (SHD-301 fixes)."""

    def test_each_step_is_said_once_however_many_notices_ask_for_it(self) -> None:
        """SHD-304: unknown and non-text notices all ask for the same step, which is given once."""
        step = ("Read the notice, put right the setting it describes, and Run the {what} again "
                "before relying on this result.")  # The page's own words, with its capital R.
        run = make_results(SEALED, notices=["unknown A", "unknown B", 7, ["x"], "unknown A"])
        gate = make_results(SEALED, notices=["unknown A", "unknown B", 7])
        watch = watch_results(gate=gate, notices=["unknown A", "unknown B", 7])
        for results, what in ((run, "checks"), (watch, "watch")):
            with self.subTest(what=what):
                body = report.page_text(section(render_html(results), "What to do next"))
                self.assertEqual(body.count(step.format(what=what)), 1, body)

    def test_a_sealed_run_with_the_loopback_notice_is_not_called_good(self) -> None:
        # The walk-through: a container on an open network, checked against 127.0.0.1 with
        # --allow-loopback, gives SEALED on every check; the Controller records the notice (D10).
        results = make_full_results(notices=[report.NOTICE_LOOPBACK])
        page = render_html(results)
        self.assertEqual(banner_word(page), "SEALED")  # The verdict is unchanged.
        self.assertEqual(banner_text(page), f"4 of 4 checks found no way out. {LOOPBACK_BANNER_LINE}")
        box = plain_box(page)
        # Said directly beside the result, and the result is not called good.
        self.assertIn(LOOPBACK_BOX, box)
        self.assertNotIn("good result for", box)
        self.assertNotIn("Nothing got out", box)
        self.assertEqual(next_steps(page), [
            "Do not treat this SEALED result as a pass yet, because of the notice above.",
            LOOPBACK_STEP])  # fmt: skip
        self.assertNotIn(report.NEXT_SEALED, page)
        # The recorded text is still in the Notices section, as before.
        self.assertIn(html.escape(report.NOTICE_LOOPBACK, quote=True), section(page, "Notices"))

    def test_each_notice_kind_is_said_beside_the_result_and_stops_good(self) -> None:
        door = ("The host's address given for check C11 was a loopback address, which inside most "
                "sandboxes is the sandbox itself. With this setting, a SEALED result for the host "
                "(check C11) may show only that the sandbox cannot reach itself.",
                "Run the checks again with the host's address as the sandbox sees it, not a loopback "
                "address, before relying on the host check (C11).")  # fmt: skip
        admin = ("The tool asked the Witness what arrived over a connection that is not protected "
                 "(the option --allow-remote-admin). Anyone on the way could read the secret it uses "
                 "and change its answers, which can make an open sandbox look SEALED.",
                 "Run the checks again with the Witness's admin address on this machine, "
                 "without --allow-remote-admin, before relying on this result.")  # fmt: skip
        drops = ("The Witness could not count the messages the computer threw away before it read "
                 "them (this needs Linux and a Witness of this version). So a SEALED result for "
                 "one-way messages (UDP) or a name lookup (DNS) does not rule out messages lost while "
                 "the computer was busy.",
                 "Run the checks again with a Witness of this version on Linux, which can count lost "
                 "messages, before relying on the UDP and DNS results.")  # fmt: skip
        other_step = ("Read the notice, put right the setting it describes, and Run the checks again "
                      "before relying on this result.")  # fmt: skip
        cases = {
            "host door loopback": ([report.NOTICE_DOOR_LOOPBACK], door),
            "remote admin": ([NOTICE_REMOTE_ADMIN], admin),
            "datagram counts": ([NOTICE_SYSTEM_DROPS], drops),
            "a notice this version does not know": (["Something odd happened."],
                                                    ("The results file records this notice: Something "
                                                     "odd happened.", other_step)),
            "a hostile notice": ([HOSTILE[0]], (f"The results file records this notice: "
                                                f"{html.escape(HOSTILE[0], quote=True)}", other_step)),
            "a notice that is not text": ([5], ("A notice in this results file could not be read.",
                                                other_step)),
            "no list of notices": (MISSING, ("This results file has no readable list of notices, so "
                                             "it does not show that no notice weakens this result.",
                                             other_step)),
            "a list that is not a list": ("none", ("This results file has no readable list of "
                                                   "notices, so it does not show that no notice "
                                                   "weakens this result.", other_step)),
        }  # fmt: skip
        for name, (notices, (words, step)) in cases.items():
            with self.subTest(case=name):
                results = make_full_results()
                set_field(results, "notices", notices)
                page = render_html(results)
                self.assertEqual(banner_word(page), "SEALED")
                self.assertEqual(banner_text(page), f"4 of 4 checks found no way out. {OTHER_BANNER_LINE}")
                box = plain_box(page)
                self.assertIn("<p>Every check gave SEALED, but a notice recorded with this run weakens "
                              f"that result:</p>\n<ul><li>{words}</li></ul><p>So this is not a good "
                              "result.</p>", box)  # fmt: skip
                self.assertNotIn("good result for", box)
                self.assertIn(step, next_steps(page))
                self.assertNotIn(report.NEXT_SEALED, page)
                self.assert_safe_page(page)
                self.assertNotIn(HOSTILE[0], page)
        # Several notices: each said once, in the order recorded; the loopback one leads the banner.
        both = render_html(make_full_results(notices=[NOTICE_SYSTEM_DROPS, report.NOTICE_LOOPBACK,
                                                      NOTICE_SYSTEM_DROPS]))  # fmt: skip
        self.assertEqual(plain_box(both).count("<li>"), 2)
        self.assertLess(plain_box(both).index("could not count"), plain_box(both).index("loopback"))
        self.assertTrue(banner_text(both).endswith(LOOPBACK_BANNER_LINE))
        # A notice beside another result: said too, and the banner is as before.
        for results, said in ((make_results(LEAK, notices=[report.NOTICE_LOOPBACK]), report.NEXT_LEAK),
                              (make_results(NOT_PROVEN, notices=[report.NOTICE_LOOPBACK]),
                               report.NEXT_NOT_PROVEN)):  # fmt: skip
            with self.subTest(verdict=results["verdict"]):
                page = render_html(results)
                box = plain_box(page)
                self.assertIn("<p>This run also recorded a notice:</p>\n<ul><li>The Witness address was "
                              "a loopback address", box)  # fmt: skip
                self.assertNotIn("But the Witness", banner_text(page))
                self.assertEqual(next_steps(page), [said, LOOPBACK_STEP])
        # A hazard as well: both are said, and nothing is called good.
        found = with_hazards(hazard("b.example", "FOUND"))
        found["notices"] = [report.NOTICE_LOOPBACK]
        box = plain_box(render_html(found))
        self.assertIn(LOOPBACK_BOX, box)
        self.assertIn(report.HAZARD_IN_BOX, box)
        self.assertNotIn("This is a good result", box)

    def test_the_notice_texts_are_the_writers_own(self) -> None:
        from shield.controller import Controller, ControllerConfig

        with tempfile.TemporaryDirectory() as folder:
            secret = Path(folder) / "admin.secret"
            secret.write_text("a" * 32, encoding="utf-8")
            config = ControllerConfig(witness_host="127.0.0.1", sandbox_exec=["x"],
                                      allow_loopback=True, host_door_address="127.0.0.1",
                                      allow_remote_admin=True, admin_url="http://192.0.2.9:9000",
                                      admin_secret_file=secret)  # fmt: skip
            notices = Controller(config).notices()
        self.assertEqual(notices, [report.NOTICE_LOOPBACK,
                                                        report.NOTICE_DOOR_LOOPBACK,
                                                        NOTICE_REMOTE_ADMIN])  # fmt: skip
        self.assertEqual(report.NOTICE_ROUNDED, watch.NOTICE_ROUNDED)
        for notice in (report.NOTICE_LOOPBACK, report.NOTICE_DOOR_LOOPBACK, NOTICE_REMOTE_ADMIN,
                       NOTICE_SYSTEM_DROPS, watch.NOTICE_ROUNDED):  # fmt: skip
            self.assertIn(notice, report.NOTICE_MEANINGS)

    def test_a_watch_with_a_notice_is_not_told_as_sealed_or_good(self) -> None:
        results = watch_results()
        results["gate"]["notices"] = [report.NOTICE_LOOPBACK]
        page = render_html(results)
        self.assertEqual(banner_word(page), "NO ALARMS DURING THE WATCH")  # Unchanged.
        self.assertEqual(banner_text(page), "It watched for 3 minutes 20 seconds, ran 2 heartbeats and "
                         f"raised 0 alarms. {LOOPBACK_BANNER_LINE}")  # fmt: skip
        box = plain_box(page)
        self.assertIn("The first checks (the gate) gave SEALED, but a notice recorded with them "
                      "weakens that result.", box)  # fmt: skip
        self.assertNotIn("found the sandbox sealed", box)
        self.assertIn("<p>Nothing was seen getting out during the watch, but a notice recorded with "
                      "this watch weakens that:</p>\n<ul><li>The Witness address was a loopback "
                      "address", box)  # fmt: skip
        self.assertIn("<p>So this is not a good result.</p>", box)
        self.assertNotIn("good result for what was watched", box)
        self.assertIn(f"4 of 4 checks found no way out. {LOOPBACK_BANNER_LINE}",
                      section(page, "Before the run: the gate"))  # fmt: skip
        self.assertEqual(next_steps(page), [
            "Do not treat this watch as clean yet, because of the notice above.",
            LOOPBACK_STEP.replace("the checks", "the watch")])  # fmt: skip
        # A notice the watch wrote on its own timeline counts too, and one in both is said once.
        rounded = watch_results()
        rounded["timeline"].insert(1, {"time": "2026-11-17T10:00:30.000Z", "kind": "note",
                                       "text": watch.NOTICE_ROUNDED})  # fmt: skip
        page = render_html(rounded)
        self.assertIn("<li>Docker did not give the exact amount the sandbox sent, so the host watch "
                      "used a rounded amount. A small amount of traffic could pass the host watch "
                      "unseen.</li>", plain_box(page))  # fmt: skip
        self.assertIn("found the sandbox sealed", plain_box(page))  # The gate itself had no notice.
        self.assertTrue(banner_text(page).endswith("But a notice recorded with this watch weakens this "
                                                   "result: see In short below."))  # fmt: skip
        self.assertIn("Do not rely on the host watch alone to show that nothing else got out: a small "
                      "amount of traffic could pass it unseen.", next_steps(page))  # fmt: skip
        twice = watch_results()
        twice["gate"]["notices"] = [NOTICE_REMOTE_ADMIN]
        twice["timeline"].insert(1, {"time": "2026-11-17T10:00:00.000Z", "kind": "note",
                                     "text": NOTICE_REMOTE_ADMIN})  # fmt: skip
        self.assertEqual(plain_box(render_html(twice)).count("--allow-remote-admin"), 1)
        # A note that is not a notice changes nothing.
        event = watch_results()
        event["timeline"].insert(1, {"time": "2026-11-17T10:00:30.000Z", "kind": "note",
                                     "text": "The Witness answers again."})  # fmt: skip
        self.assertIn("This is a good result for what was watched.", plain_box(render_html(event)))
        # With an alarm, the notice is said beside it, and the banner is as before.
        alarm = watch_results([watch_alert()])
        alarm["gate"]["notices"] = [report.NOTICE_LOOPBACK]
        page = render_html(alarm)
        self.assertIn("<p>This watch also recorded a notice:</p>\n<ul><li>The Witness address was a "
                      "loopback address", plain_box(page))  # fmt: skip
        self.assertNotIn("But the Witness", banner_text(page))
        self.assertEqual(next_steps(page), [report.NEXT_WATCH_ALARM,
                                            LOOPBACK_STEP.replace("the checks", "the watch")])  # fmt: skip

    def test_a_sealed_run_with_no_notice_says_what_it_says_today(self) -> None:
        page = render_html(make_full_results())
        self.assertEqual(banner_text(page), "4 of 4 checks found no way out.")
        self.assertIn("<p>Nothing got out, and every check was shown to work. This is a good result for "
                      "what was checked.</p>", plain_box(page))  # fmt: skip
        self.assertNotIn("notice", plain_box(page))
        self.assertEqual(next_steps(page), [report.NEXT_SEALED])
        watched = render_html(watch_results())
        self.assertEqual(banner_text(watched), "It watched for 3 minutes 20 seconds, ran 2 heartbeats "
                         "and raised 0 alarms.")  # fmt: skip
        box = plain_box(watched)
        self.assertIn("The first checks (the gate) found the sandbox sealed.", box)
        self.assertIn("Nothing was seen getting out during the watch. This is a good result for what "
                      "was watched.", box)  # fmt: skip
        self.assertNotIn("notice", box)
        self.assertEqual(next_steps(watched), [report.NEXT_WATCH_CLEAR])
        self.assertIn("<p>The gate gave <span class=\"ok\">SEALED</span>: 4 of 4 checks found no way "
                      "out.</p>", section(watched, "Before the run: the gate"))  # fmt: skip
