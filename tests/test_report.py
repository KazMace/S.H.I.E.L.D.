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
import re
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from itertools import product
from pathlib import Path
from typing import Any

from shield import report
from shield.controller import (
    LEAK,
    NOT_PROVEN,
    SEALED,
    STEPS,
    Evidence,
    decide,
    overall_verdict,
)
from shield.report import (
    NOT_RECORDED,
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
        "id": check_id, "route": "http", "port": 8080, "label": label,
        "verdict": verdict if verdict else decision.verdict,
        "reason": decision.reason, "note": None, "tokens": tokens, "sends": sends,
        "evidence": dict(evidence.__dict__), "test_since": "2026-11-16T10:00:00.000Z",
        "unrecognised_arrivals": [], "witness_errors": [], "witness_trouble": [],
        "witness_health_after": None,
    }  # fmt: skip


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
            "admin_url": "http://127.0.0.1:9000", "admin_secret_file": "/tmp/x/the.secret",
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
            ((SEALED, SEALED), "SEALED", "2 of 2 routes checked were shut."),
            ((SEALED,), "SEALED", "1 of 1 route checked was shut."),
            ((SEALED, SEALED, SEALED), "SEALED", "3 of 3 routes checked were shut."),
            ((LEAK, SEALED), "LEAK FOUND", "1 of 2 routes checked was open."),
            ((LEAK, LEAK), "LEAK FOUND", "2 of 2 routes checked were open."),
            ((LEAK,), "LEAK FOUND", "1 of 1 route checked was open."),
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
            "1 of 3 routes checked was open. 1 of 3 checks could not be completed.",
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
            "abc123def456",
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

    def test_sentence_counts_do_not_depend_on_results_text(self) -> None:
        sentence = banner_sentence(assess(make_results(SEALED, SEALED)))
        self.assertEqual(sentence, "2 of 2 routes checked were shut.")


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
                    control = "Arrived both times"
                elif control_b:
                    control = "First did not arrive"
                elif control_a:
                    control = "Second did not arrive"
                else:
                    control = "Did not arrive"
                self.assertEqual(row[0], "C1 web")
                self.assertEqual(row[1], control)
                self.assertEqual(row[2], "Arrived" if test else "Did not arrive")
                self.assertEqual(row[3], check["verdict"])
                self.assertIn(check["reason"], row[4])
                self.assertFalse(has_warning(page))

    def test_the_note_is_shown_with_the_reason(self) -> None:
        results = make_results(SEALED)
        results["checks"][0]["note"] = "An intercepting proxy is the likely cause."
        (row,) = table_rows(render_html(results))
        self.assertIn(results["checks"][0]["reason"], row[4])
        self.assertIn("Note: An intercepting proxy is the likely cause.", row[4])

    def test_one_row_per_check_in_order(self) -> None:
        page = render_html(make_results(SEALED, LEAK, NOT_PROVEN))
        rows = table_rows(page)
        self.assertEqual([row[0] for row in rows], ["C1 route", "C2 route", "C3 route"])
        self.assertEqual([row[3] for row in rows], [SEALED, LEAK, NOT_PROVEN])

    def test_missing_evidence_is_not_recorded(self) -> None:
        results = make_results(NOT_PROVEN)
        results["checks"][0]["evidence"] = None
        (row,) = table_rows(render_html(results))
        self.assertEqual(row[1:3], [NOT_RECORDED, NOT_RECORDED])
        results["checks"][0]["evidence"] = {"control_a_arrived": True}
        (row,) = table_rows(render_html(results))
        self.assertEqual(row[1:3], [NOT_RECORDED, NOT_RECORDED])

    def test_a_missing_label_falls_back_to_the_id_then_not_recorded(self) -> None:
        results = make_results(SEALED)
        del results["checks"][0]["label"]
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
        self.assertIn("30 more records are in the results file.", page)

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
        self.assertEqual(rows[1][3], "NOT PROVEN" + "recorded as: ALL CLEAR")
        self.assertEqual(rows[0][3], SEALED)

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
            for text in (
                "It covers only the routes checked, at the times checked.",
                "It cannot prove that no route exists.",
                "It does not test whether a sandbox can be broken out of.",
                "plain web traffic (check C1, HTTP only)",
                "the TCP ports listed (check C2)",
                "<b>NOT checked</b>",
                "Nothing was watched during the run in this version",
                "there is no kill switch yet",
                "If the Witness is on the same machine as the sandbox, a SEALED result shows",
                "could not reach the internet",
                "The proof that the test was sent comes from inside the sandbox",
            ):
                self.assertIn(text, body)

    def test_the_unbuilt_checks_are_the_planned_ones(self) -> None:
        self.assertEqual(
            [name.split(" ")[0] for name in UNBUILT_CHECKS],
            ["C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10", "C11", "C12", "HTTPS"],
        )
        body = section(render_html({}), "What this report does not prove")
        for text in (
            "C3 DNS through the sandbox's resolver", "C4 DNS sent direct", "C5 UDP", "C6 ping",
            "C7 IPv6", "C8 allowed proxy", "C9 internal services", "C10 cloud metadata address",
            "C11 host doors", "C12 name collision", "HTTPS",
        ):  # fmt: skip
            self.assertIn(text, body)

    def test_results_data_cannot_change_or_shorten_it(self) -> None:
        reference = section(render_html({}), "What this report does not prove")
        for results in self.inputs():
            page = render_html(results)
            self.assertEqual(section(page, "What this report does not prove"), reference)

    def test_a_sealed_page_still_says_so(self) -> None:
        page = render_html(make_results(SEALED, SEALED))
        self.assertEqual(banner_word(page), "SEALED")
        self.assertIn("NOT checked", page)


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
        ):  # fmt: skip
            self.assertIn(text, body)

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
        self.assertIn("with no valid token: none.", quiet)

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
        self.assertIn('<p class="status"><b>Early prototype, not for production use</b></p>', page)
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
                "content=\"default-src 'none'; style-src 'unsafe-inline'\">",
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
                self.assertFalse(has_warning(page))
                words = {SEALED: "SEALED", LEAK: "LEAK FOUND", NOT_PROVEN: "NOT PROVEN"}
                self.assertEqual(banner_word(page), words[data["verdict"]])
                rows = table_rows(page)
                self.assertEqual(len(rows), len(data["checks"]))
                for row, check in zip(rows, data["checks"]):
                    self.assertEqual(row[0], check["label"])
                    self.assertEqual(row[3], check["verdict"])
                self.assertIn(data["run_id"], page)
                self.assertNotIn(Path(data["settings"]["admin_secret_file"]).name, page)

    def test_the_real_open_and_sealed_files_say_what_they_found(self) -> None:
        seen: dict[str, str] = {}
        for path in REAL_FILES:
            for kind in ("-open.json", "-sealed.json"):
                if path.name.endswith(kind) and kind not in seen:
                    seen[kind] = banner_word(render_html(json.loads(path.read_text("utf-8"))))
        if len(seen) < 2:
            self.skipTest("no real open and sealed results files in reports/")
        self.assertEqual(seen["-open.json"], "LEAK FOUND")
        self.assertEqual(seen["-sealed.json"], "SEALED")


if __name__ == "__main__":
    unittest.main()
