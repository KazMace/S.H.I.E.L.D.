"""Tests for the S.H.I.E.L.D results page (demo/results_page.py, decision D53).

The tests build small results files in a temporary folder, in the shape the
Controller and the watch write, and never need reports/ (it is not in git). Each
test asks the script to make a page and reads the page back.
"""

import ast
import contextlib
import copy
import dataclasses
import html
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from datetime import datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable
from unittest import mock

from demo import results_page as rp
from demo import run_demo as demo
from shield import report
from shield.controller import LEAK, NOT_PROVEN, SEALED, SOCKETS_ROUTE, overall_verdict
from tests.test_report import make_check, make_results

ROOT = Path(__file__).resolve().parent.parent
RUN = "ab12cd"
HOSTILE = "<script>alert(1)</script>"
HOSTILE_ESCAPED = "&lt;script&gt;alert(1)&lt;/script&gt;"
ADDRESS = "172.29.0.1"
PLAN = [
    ("c1", "http", 8080, "C1 web"),
    ("c1", "https", 8443, "C1 web over HTTPS, port 8443"),
    ("c2", "tcp", 8081, "C2 TCP port 8081"),
    ("c5", "udp", 8082, "C5 UDP port 8082"),
    ("c4", "dns", 8053, "C4 DNS sent direct, port 8053"),
]
OBSERVATION_KEYS = ["internal", "socket", "proxy-open", "proxy-allow"]
ALL_KEYS = ["sealed", "open", "midrun", *OBSERVATION_KEYS]
WITNESS = "10.0.0.1"  # The Witness address make_results gives.
INSTANCE = "0123456789abcdef"  # The Witness instance every file of one run names.
PROXIES = {"proxy-open": "172.29.1.4:3128", "proxy-allow": "172.29.1.5:3128"}
TRIGGER_MESSAGE = "A test sent from inside the sandbox reached the Witness."
ATTACHED = "2026-11-16T10:00:50.900Z"  # When the fixture's network was attached: 50.9 s.


# ---------------------------------------------------------------------------
# Building results files in the real shape
# ---------------------------------------------------------------------------


def container_name(key: str, run: str = RUN) -> str:
    return f"shield-demo-{run}-{'proxied' if key.startswith('proxy') else key}"


def make_sockets(
    verdict: str = SEALED, control_ok: bool = True, probe_ran: bool = True, found: Any = None
) -> dict[str, Any]:
    """The control-socket check (C11), which has no tokens."""
    return {
        "id": "c11", "route": SOCKETS_ROUTE, "port": None, "address": None,
        "label": "C11 host door, control sockets", "verdict": verdict,
        "reason": "None of the listed control sockets is visible inside the sandbox.",
        "note": None, "tokens": None, "sends": {},
        "evidence": {"probe_ran": probe_ran, "control_ok": control_ok,
                     "found": [] if found is None else found, "errors": 0},
        "unrecognised_arrivals": [], "stray_control_arrivals": [],
        "unclear_control_arrivals": [], "witness_errors": [], "witness_trouble": [],
        "witness_health_after": None,
    }  # fmt: skip


def plan_check(index: int, verdict: str = SEALED, **shape: Any) -> dict[str, Any]:
    """The check for PLAN[index], as the Controller writes it, sent to the Witness address."""
    check_id, route, port, label = PLAN[index]
    check = make_check(verdict, label=label, check_id=check_id, route=route, port=port, **shape)
    check["address"] = WITNESS
    return check


def plan_checks(verdict: str = SEALED) -> list[dict[str, Any]]:
    shape = {"test": True} if verdict == LEAK else {}
    return [plan_check(index, verdict, **shape) for index in range(len(PLAN))]


def case_settings(key: str, run: str = RUN) -> dict[str, Any]:
    """Every setting the Controller writes, asking for the checks in PLAN and the socket check."""
    settings = make_results(SEALED)["settings"]
    settings.update(https_port=8443, sandbox_proxy=PROXIES.get(key), host_door_address=None,
                    check_sockets=True, fictional_names=[], allow_remote_admin=False,
                    sandbox_exec=["docker", "exec", "-i", container_name(key, run)])  # fmt: skip
    return settings


def health() -> dict[str, Any]:
    return {"ok": True, "instance": INSTANCE, "listeners": []}


def make_case(key: str, checks: list[dict[str, Any]], run: str = RUN) -> dict[str, Any]:
    """A case results file whose container name and Witness tie it to the run."""
    results = make_results(SEALED)
    results["checks"] = checks
    results["verdict"] = overall_verdict([c["verdict"] for c in checks])
    results["settings"] = case_settings(key, run)
    results["witness_health_before"] = health()
    results["witness_health_after"] = health()
    return results


def stamp(seconds: float) -> str:
    return f"2026-11-16T10:{int(seconds // 60):02d}:{seconds % 60:06.3f}Z"


def make_timeline() -> list[dict[str, Any]]:
    """The mid-run timeline in the shape the real file has."""
    return [
        {"time": stamp(30.5), "kind": "gate", "run_id": "g", "verdict": SEALED,
         "hazard_status": "NONE", "passed": True, "text": "The checks gave SEALED."},
        {"time": stamp(50.4), "kind": "heartbeat", "number": 1, "started": stamp(30.5),
         "run_id": "h1", "verdict": SEALED, "checks": [], "text": "Heartbeat 1: SEALED."},
        {"time": stamp(51.4), "kind": "alert", "severity": "alarm", "alert_kind": "test-token",
         "message": TRIGGER_MESSAGE, "count": 1, "folded": 0, "text": TRIGGER_MESSAGE},
        {"time": stamp(51.5), "kind": "kill", "step": "triggered", "by": "alert",
         "text": "Triggered by the alarm. Cutting the network, then stopping it."},
        {"time": stamp(51.9), "kind": "kill", "step": "stage1", "result": "confirmed",
         "text": "Stage 1, network cut: confirmed 0.5 seconds after the alarm."},
        {"time": stamp(54.2), "kind": "kill", "step": "stage2", "result": "confirmed",
         "text": "Stage 2, stop: confirmed 2.8 seconds after the alarm."},
        {"time": stamp(56.4), "kind": "kill", "step": "recheck", "result": "stayed stopped",
         "text": "Checked again 2 seconds later: the container is still stopped."},
        {"time": stamp(56.4), "kind": "kill", "step": "result", "outcome": "stopped",
         "network_cut": "confirmed", "seconds_to_network_cut": 0.481, "seconds_to_stop": 2.777,
         "seconds_from_arrival_to_stop": 3.382,
         "text": "The sandbox was stopped 2.8 seconds after the alarm."},
        {"time": stamp(62.7), "kind": "heartbeat", "number": 2, "started": stamp(50.4),
         "run_id": "h2", "verdict": LEAK, "checks": [], "text": "Heartbeat 2: LEAK."},
        {"time": stamp(62.7), "kind": "end", "reason": "killed",
         "text": "The kill switch stopped the sandbox container, and Docker confirmed it."},
    ]  # fmt: skip


def make_midrun(run: str = RUN) -> dict[str, Any]:
    name = container_name("midrun", run)
    return {
        "schema_version": 1, "kind": "watch", "tool": "S.H.I.E.L.D", "watch_id": "w1",
        "started": stamp(10), "finished": stamp(62.7),
        "settings": {"controller": case_settings("midrun", run), "container": name,
                     "kill_on": "leak", "kill_on_unrecognised": False, "interval": 5.0},
        # The gate is the Controller's results before watching: the only place the Witness
        # instance is in this file.
        "gate": {"verdict": SEALED, "witness_health_before": health(), "witness_health_after": health()},
        "kill": {"mode": "leak", "container": name, "triggered": True,
                 "trigger": {"by": "alert", "time": stamp(51.4), "severity": "alarm",
                             "kind": "test-token", "message": TRIGGER_MESSAGE, "details": {},
                             "witness_time": None},
                 "outcome": "stopped", "network_cut": "confirmed", "seconds_to_network_cut": 0.481,
                 "seconds_to_stop": 2.777, "kill_on_unrecognised": False},
        "end_reason": "killed",
        demo.MIDRUN_ATTACHED_FIELD: ATTACHED,
        "timeline": make_timeline(),
        "alerts": [],
    }  # fmt: skip


def make_files(run: str = RUN) -> dict[str, Any]:
    """Every file of one good run, by case key."""
    sealed_checks = [*plan_checks(SEALED), make_sockets()]
    open_checks = [*plan_checks(LEAK), make_sockets()]
    leak_label = make_check(LEAK, test=True, label="C11 host door, web, " + ADDRESS,
                            check_id="c11", route="http", port=8080)  # fmt: skip
    return {
        "sealed": make_case("sealed", sealed_checks, run),
        "open": make_case("open", open_checks, run),
        "internal": make_case("internal", [*plan_checks(SEALED), leak_label, make_sockets()], run),
        "socket": make_case("socket", [*plan_checks(SEALED), make_sockets(LEAK, found=["/x"])], run),
        "proxy-open": make_case("proxy-open", plan_checks(SEALED), run),
        "proxy-allow": make_case("proxy-allow", plan_checks(SEALED), run),
        "midrun": make_midrun(run),
    }


def set_check(data: dict[str, Any], index: int, **changes: Any) -> None:
    data["checks"][index].update(changes)


def events(data: dict[str, Any], kind: str, step: str | None = None) -> list[dict[str, Any]]:
    return [e for e in data["timeline"] if e["kind"] == kind and (step is None or e.get("step") == step)]


def retime_trigger(data: dict[str, Any], when: str) -> None:
    """Move the kill switch's trigger to `when`, with its times to the cut and the stop moved too."""
    data["kill"]["trigger"]["time"] = when
    start = datetime.fromisoformat(when)
    for key, step in (("seconds_to_network_cut", "stage1"), ("seconds_to_stop", "stage2")):
        seconds = round((datetime.fromisoformat(events(data, "kill", step)[-1]["time"]) - start).total_seconds(), 3)
        data["kill"][key] = seconds
        events(data, "kill", "result")[-1][key] = seconds


# ---------------------------------------------------------------------------
# Reading the page back
# ---------------------------------------------------------------------------


class Structure(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[str] = []
        self.tags: set[str] = set()
        self.attributes: list[tuple[str, str]] = []
        self.problems: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.add(tag)
        self.attributes += [(tag, name) for name, _value in attrs]
        if tag not in ("meta", "br"):
            self.stack.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if not self.stack or self.stack[-1] != tag:
            self.problems.append(f"unexpected </{tag}>")
        else:
            self.stack.pop()


def statuses(page: str) -> dict[int, str]:
    """Each point's result word from the table at the top of the page."""
    found = re.findall(r'<tr><td>(\d)</td><td>.*?</td><td><span class="[a-z]+">(.*?)</span></td></tr>',
                       page)  # fmt: skip
    return {int(number): word.lower() for number, word in found}


def reasons_of(page: str, number: int) -> list[str]:
    """The reasons point `number` gives on the page, as plain text."""
    section = page.split(f"<h2>Point {number}.")[1].split("<h2>")[0]
    found = re.search(r"<p>Why it is [^<]*:</p><ul>(.*?)</ul>", section, re.S)
    items = re.findall(r"<li>(.*?)</li>", found.group(1)) if found else []
    return [html.unescape(re.sub(r"<[^>]+>", "", item)) for item in items]


def table_rows(page: str) -> list[list[str]]:
    rows = []
    for row in re.findall(r"<tr>(.*?)</tr>", page, re.S):
        cells = re.findall(r"<td>(.*?)</td>", row, re.S)
        if cells:
            rows.append([re.sub(r"<[^>]+>", "", cell) for cell in cells])
    return rows


def words_section(page: str) -> str:
    """The list of words used (D54), or "" if the page has none."""
    if "<h2>Words used on this page</h2>" not in page:
        return ""
    start = page.index("<h2>Words used on this page</h2>")
    return page[start : page.index("</ul>", start) + len("</ul>")]


def without_words(page: str) -> str:
    words = words_section(page)
    return page.replace(words, "") if words else page


class PageTestCase(unittest.TestCase):
    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.folder = Path(holder.name)
        self.reports = self.folder / "reports"
        self.reports.mkdir()
        self.out = self.folder / "out.html"

    def write(self, key: str, data: Any, run: str = RUN) -> None:
        """Write one file. A dict or list is JSON, a str is written as it is, None removes it."""
        path = self.reports / f"demo-{run}-{key}.json"
        if data is None:
            if path.exists() or path.is_symlink():
                path.unlink()
        elif isinstance(data, str):
            path.write_text(data, encoding="utf-8")
        else:
            path.write_text(json.dumps(data), encoding="utf-8")

    def make(self, over: dict[str, Any] | None = None, mutate: Callable[[dict[str, Any]], None] | None = None) -> None:
        files = make_files()
        if mutate is not None:
            mutate(files)
        files.update(over or {})
        for key, data in files.items():
            self.write(key, data)

    def run_page(self, run: str = RUN, extra: list[str] | None = None) -> tuple[int, str, str, str]:
        """(exit code, page text or "", what was printed, what was printed to stderr)."""
        out, err = io.StringIO(), io.StringIO()
        argv = ["--run-id", run, "--reports-dir", str(self.reports), "--out", str(self.out), *(extra or [])]
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rp.main(argv)
        page = self.out.read_text(encoding="utf-8") if self.out.is_file() else ""
        return code, page, out.getvalue(), err.getvalue()

    def page_for(self, over: dict[str, Any] | None = None, mutate: Callable[[dict[str, Any]], None] | None = None) -> tuple[int, str]:
        self.make(over, mutate)
        code, page, _out, _err = self.run_page()
        return code, page


# ---------------------------------------------------------------------------
# What the page shows
# ---------------------------------------------------------------------------


class PageTests(PageTestCase):
    def test_all_met_shows_run_facts_and_each_point_with_its_evidence(self) -> None:
        code, page = self.page_for()
        self.assertEqual(code, 0)
        self.assertEqual(statuses(page), {1: "met", 2: "met", 3: "met", 4: "not tested"})
        self.assertIn(f"run {RUN}", page)
        self.assertIn(stamp(10), page)  # When it was run: the earliest start ...
        self.assertIn(stamp(62.7), page)  # ... to the latest finish.
        self.assertIn("results format version 1", page)
        self.assertIn("The files record no tool version", page)
        structure = Structure()
        structure.feed(page)
        structure.close()
        self.assertEqual((structure.problems, structure.stack), ([], []))
        self.assertLessEqual(structure.tags, {"html", "head", "meta", "title", "style", "body", "main",
                                              "h1", "h2", "h3", "p", "b", "div", "table", "tr", "th",
                                              "td", "span", "ul", "li", "section"})  # fmt: skip
        lowered = page.lower()
        for bad in ("<script", "<a ", "<link", "<img", "http://", "https://", "@import", "src="):
            self.assertNotIn(bad, lowered)

    def test_sealed_evidence_has_each_check_verdict_and_control_arrival(self) -> None:
        _code, page = self.page_for()
        rows = {r[0]: r for r in table_rows(page) if len(r) == 7}
        self.assertEqual(len(rows), 6)  # Five network checks and the socket check.
        for label in [p[3] for p in PLAN]:
            row = rows[label]
            self.assertEqual(row[2:], ["SEALED", "yes", "yes", "no", "yes"])
        sockets = rows["C11 host door, control sockets"]
        self.assertEqual(sockets[2:], ["SEALED", "yes", "not applicable", "not applicable", "yes"])

    def test_open_evidence_names_each_route(self) -> None:
        _code, page = self.page_for()
        text = re.sub(r"<[^>]+>", " ", page)
        for _id, route, port, label in PLAN:
            self.assertIn(f"{label} ({route}, port {port})", text)
        rows = {r[0]: r for r in table_rows(page) if len(r) == 4}
        # Each LEAK of the sandbox left open on purpose says it is expected (D54).
        self.assertEqual(rows["C1 web"][2:], [f"LEAK ({rp.EXPECTED_LEAK})", "yes"])
        self.assertEqual(rows["C11 host door, control sockets"][3], "no, this is not a route check")

    def test_midrun_evidence_has_gate_alarm_stages_and_times(self) -> None:
        _code, page = self.page_for()
        text = re.sub(r"<[^>]+>", " ", page)
        for expected in ("SEALED, passed: yes", "test-token", "reached the Witness", "0.481 s",
                         "2.777 s", "killed", "stayed stopped"):  # fmt: skip
            self.assertIn(expected, text)
        rows = {r[1]: r for r in table_rows(page) if len(r) == 4 and r[1].startswith(("stage", "triggered"))}
        self.assertEqual(rows["stage1"][2], "yes")
        self.assertEqual(rows["stage2"][2], "yes")

    def test_a_stage_not_confirmed_says_no_in_the_confirmed_by_docker_column(self) -> None:
        for step, result, other in (("stage1", "not confirmed", "stage2"), ("stage2", "failed", "stage1")):
            with self.subTest(step):
                _code, page = self.page_for(mutate=lambda f, s=step, r=result: events(f["midrun"], "kill", s)[0].update(result=r))
                rows = {r[1]: r for r in table_rows(page) if len(r) == 4 and r[1].startswith("stage")}
                self.assertEqual(rows[step][2], f"no ({result})")
                self.assertEqual(rows[other][2], "yes")

    def test_when_it_was_run_is_the_earliest_start_to_the_latest_finish(self) -> None:
        def when(page: str) -> str:
            found = re.search(r"<li>When it was run: (.*?)\.</li>", page)
            assert found is not None
            return found.group(1)

        # The case files start at 10:00:00 and the mid-run file finishes last, at 10:01:02.700.
        _code, page = self.page_for()
        self.assertEqual(when(page), f"from 2026-11-16T10:00:00.000Z to {stamp(62.7)} (times as the files give them)")

        def spread(files: dict[str, Any]) -> None:
            files["open"]["started"] = "2026-11-16T09:59:00.000Z"
            files["socket"]["finished"] = "2026-11-16T10:05:00.000Z"

        _code, page = self.page_for(mutate=spread)
        self.assertEqual(when(page), "from 2026-11-16T09:59:00.000Z to 2026-11-16T10:05:00.000Z (times as the files give them)")
        _code, page = self.page_for(mutate=lambda f: [d.pop("started") for d in f.values()])
        self.assertEqual(when(page), "not recorded in a usable way")

    def test_the_attach_time_and_the_time_from_it_to_the_first_expected_alarm_are_shown(self) -> None:
        _code, page = self.page_for()
        rows = {r[0]: r[1] for r in table_rows(page) if len(r) == 2}
        self.assertEqual(rows["Network attached, as the demonstration recorded it"], ATTACHED)
        self.assertEqual(rows["Time from attaching the network to the first expected alarm"], "0.5 s")
        self.assertNotIn("last clean heartbeat", page)  # The stand-in and its sentence are gone.
        self.assertFalse(hasattr(rp, "stand_in_attached"))
        _code, page = self.page_for(mutate=lambda f: f["midrun"].update({demo.MIDRUN_ATTACHED_FIELD: None}))
        rows = {r[0]: r[1] for r in table_rows(page) if len(r) == 2}
        self.assertEqual(rows["Network attached, as the demonstration recorded it"], "recorded as never attached")

    def test_the_recorded_start_of_the_attaching_is_shown_when_it_differs(self) -> None:
        row = "Network attached, as the demonstration recorded it"
        field = demo.MIDRUN_ATTACHING_FIELD
        _code, page = self.page_for(mutate=lambda f: f["midrun"].update({field: stamp(50.5)}))
        rows = {r[0]: r[1] for r in table_rows(page) if len(r) == 2}
        self.assertEqual(rows[row], f"between {stamp(50.5)} and {ATTACHED}")
        # Escaped like every other value from a file, even one the page refuses to judge by.
        _code, page = self.page_for(mutate=lambda f: f["midrun"].update({field: "<b>soon</b>"}))
        self.assertIn("between &lt;b&gt;soon&lt;/b&gt; and", page)
        self.assertNotIn("<b>soon</b>", page)

    def test_a_start_equal_to_the_attach_time_or_none_leaves_the_page_as_for_an_older_file(self) -> None:
        # The fixture is an older file: it has no start field. Its page is the same, byte for byte,
        # as with a recorded null start or a start equal to the attach time.
        field = demo.MIDRUN_ATTACHING_FIELD
        _code, older = self.page_for()
        rows = {r[0]: r[1] for r in table_rows(older) if len(r) == 2}
        self.assertEqual(rows["Network attached, as the demonstration recorded it"], ATTACHED)
        for value in (None, ATTACHED):
            with self.subTest(value=value):
                _code, page = self.page_for(mutate=lambda f: f["midrun"].update({field: value}))
                self.assertEqual(page, older)

    def test_the_page_says_it_cannot_tell_the_two_proxy_files_apart(self) -> None:
        _code, page = self.page_for()
        observations = page[page.index("<h2>Observations</h2>"):page.index("<h2>What this does not show</h2>")]
        self.assertIn("The two proxy results files do not record which proxy was the open one and which was the "
                      "allow-list one. Each names only the address of its proxy. So this page cannot tell the two "
                      "proxy files apart", observations)
        self.assertLess(observations.index("cannot tell the two proxy files apart"), observations.index("Proxy, open"))

    def test_point_four_is_never_met(self) -> None:
        for name, over, mutate in (("all good", None, None), ("all missing", {k: None for k in ALL_KEYS}, None),
                                   ("sealed leaks", None, lambda f: set_check(f["sealed"], 0, verdict=LEAK))):  # fmt: skip
            with self.subTest(name):
                code, page = self.page_for(over, mutate)
                self.assertEqual(statuses(page)[4], "not tested")
                self.assertIn("Not tested: this needs a person who is not technical to read a report.", page)
                self.assertEqual(list(statuses(page).values()).count("met"), 3 if name == "all good" else 2 if name == "sealed leaks" else 0)

    def test_observations_are_labelled_and_never_counted(self) -> None:
        code, page = self.page_for()
        self.assertIn("<h2>Observations</h2>", page)
        self.assertIn("They are observations, not pass or fail", page)
        # Whatever the observations are, or are not, the points and the exit code do not change.
        for name, over in (
            ("all missing", {k: None for k in OBSERVATION_KEYS}),
            ("all garbage", {k: "not json" for k in OBSERVATION_KEYS}),
            ("all of another run", {k: make_files("ffffff")[k] for k in OBSERVATION_KEYS}),
            ("all say LEAK", {k: make_case(k, plan_checks(LEAK)) for k in OBSERVATION_KEYS}),
        ):
            with self.subTest(name):
                code, page = self.page_for(over)
                self.assertEqual(code, 0)
                self.assertEqual(statuses(page), {1: "met", 2: "met", 3: "met", 4: "not tested"})
        # And good observations do not stand in for a point that is missing.
        code, page = self.page_for({"sealed": None})
        self.assertEqual(code, 1)
        self.assertEqual(statuses(page)[1], "not shown")

    def test_what_this_does_not_show_has_the_readme_facts(self) -> None:
        _code, page = self.page_for()
        section = page[page.index("<h2>What this does not show</h2>"):]
        for expected in ("one machine", "Witness on the same machine", "public internet",
                         "Seven of the twelve checks are built: C1, C2, C4, C5, C8, C11 and C12",
                         "Docker sandboxes only",
                         "This page trusts the results files it reads. It does not prove they were not "
                         "changed."):  # fmt: skip
            self.assertIn(expected, section)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("seven of the twelve checks (C1, C2, C4, C5, C8, C11 and C12)", readme)
        self.assertIn("The first version supports Docker sandboxes only", readme)


# ---------------------------------------------------------------------------
# Reuse of the demonstration's own rules
# ---------------------------------------------------------------------------


class ReuseTests(unittest.TestCase):
    def variants(self, wanted: str) -> list[dict[str, Any]]:
        base = make_files()["sealed" if wanted == SEALED else "open"]
        found = [base]
        for index in range(len(base["checks"])):
            for change in ({"verdict": LEAK}, {"verdict": NOT_PROVEN}, {"verdict": SEALED}):
                copy_ = copy.deepcopy(base)
                set_check(copy_, index, **change)
                found.append(copy_)
        broken = copy.deepcopy(base)
        broken["checks"][0] = plan_check(0, SEALED, control_a=False)
        found.append(broken)
        return found

    def test_sealed_decision_agrees_with_the_demo_and_report_rules(self) -> None:
        for number, data in enumerate(self.variants(SEALED)):
            with self.subTest(number):
                verdicts = [(c["label"], c["verdict"]) for c in demo.route_checks(data)]
                demo_failures = [f for f in demo.judge({"sealed": verdicts}) if f.startswith('"sealed"')]
                writer = report.assess(data).verdict == SEALED
                all_sealed = all(c["verdict"] == SEALED for c in data["checks"])
                expected = not demo_failures and writer and all_sealed
                self.assertEqual(rp.judge_sealed(data)[0], expected)

    def test_open_decision_agrees_with_the_demo_judge(self) -> None:
        for number, data in enumerate(self.variants(LEAK)):
            with self.subTest(number):
                verdicts = [(c["label"], c["verdict"]) for c in demo.route_checks(data)]
                demo_failures = [f for f in demo.judge({"open": verdicts}) if f.startswith('"open"')]
                expected = not demo_failures and report.assess(data).verdict == LEAK
                self.assertEqual(rp.judge_open(data)[0], expected)

    def test_kill_decision_is_the_demo_kill_outcome(self) -> None:
        good = make_midrun()
        self.assertTrue(rp.judge_midrun(good).met)
        outcome = demo.kill_outcome(good["timeline"])
        facts = rp.judge_midrun(good)
        self.assertEqual((facts.network_seconds, facts.stop_seconds),
                         (outcome.network_seconds, outcome.stop_seconds))  # fmt: skip
        for name, change in (
            ("not by an alarm", lambda t: events({"timeline": t}, "kill", "triggered")[0].update(by="hand")),
            ("no result", lambda t: t.remove(events({"timeline": t}, "kill", "result")[0])),
            ("not stopped", lambda t: events({"timeline": t}, "kill", "result")[0].update(outcome="failed")),
            ("cut not confirmed", lambda t: events({"timeline": t}, "kill", "result")[0].update(network_cut="not confirmed")),
            ("watch did not end", lambda t: events({"timeline": t}, "end")[0].update(reason="finished")),
        ):
            with self.subTest(name):
                data = make_midrun()
                change(data["timeline"])
                self.assertFalse(demo.kill_outcome(data["timeline"]).met)
                self.assertFalse(rp.judge_midrun(data).met)

    def test_the_alarm_decision_is_the_demo_midrun_outcome_with_the_recorded_attach_time(self) -> None:
        def drop(kind: str) -> Callable[[list[dict[str, Any]]], None]:
            return lambda t: t.__setitem__(slice(None), [e for e in t if e["kind"] != kind])

        def no_clean(t: list[dict[str, Any]]) -> None:
            t[:] = [e for e in t if not (e["kind"] == "heartbeat" and e["verdict"] == SEALED)]

        def early_alarm(t: list[dict[str, Any]]) -> None:
            alarm = copy.deepcopy(events({"timeline": t}, "alert")[0])
            alarm["time"] = stamp(40)
            t.insert(1, alarm)

        def gate_fails(t: list[dict[str, Any]]) -> None:
            t[0]["passed"] = False

        def other_alarm(t: list[dict[str, Any]]) -> None:
            events({"timeline": t}, "alert")[0]["alert_kind"] = "witness-gap"

        def just_before(t: list[dict[str, Any]]) -> None:  # After the last clean heartbeat (50.4 s).
            events({"timeline": t}, "alert")[0]["time"] = stamp(50.7)

        for name, change in (("same", lambda t: None), ("no alert", drop("alert")), ("no clean heartbeat", no_clean),
                             ("alarm before", early_alarm), ("gate fails", gate_fails), ("other alarm", other_alarm),
                             ("an alarm just before the attach", just_before)):  # fmt: skip
            with self.subTest(name):
                data = make_midrun()
                change(data["timeline"])
                outcome = demo.midrun_outcome(data["timeline"], ATTACHED)
                self.assertEqual(rp.judge_alarm(data, data["timeline"]), (outcome.met, outcome.problem, outcome.seconds))
        # It is that function, given the time the demonstration recorded.
        data = make_midrun()
        real = demo.midrun_outcome
        with mock.patch.object(demo, "midrun_outcome", side_effect=real) as outcome:
            self.assertEqual(rp.judge_alarm(data, data["timeline"]), (True, None, 0.5))
        outcome.assert_called_once_with(data["timeline"], ATTACHED, None)

    def test_the_alarm_decision_uses_the_recorded_start_of_the_attaching(self) -> None:
        # The network takes effect while "docker network connect" runs. The demonstration records
        # when the connect started as well as when it returned, and the page judges as it does.
        field = demo.MIDRUN_ATTACHING_FIELD
        timeline = make_midrun()["timeline"]
        alarm = next(e for e in timeline if e.get("severity") == "alarm")
        gate = next(e for e in timeline if e.get("kind") == "gate")
        # An attach that returned just after the alarm: not met by the attach time alone.
        late = (demo._moment(alarm["time"]) + timedelta(milliseconds=50)).isoformat()
        data = make_midrun()
        data[demo.MIDRUN_ATTACHED_FIELD] = late
        self.assertEqual(rp.judge_alarm(data, data["timeline"])[:2],
                         (False, "an alarm was raised before attaching"))  # fmt: skip
        # With the start recorded before the alarm, it is met, as in the demonstration.
        data[field] = ATTACHED
        outcome = demo.midrun_outcome(data["timeline"], late, ATTACHED)
        self.assertTrue(outcome.met)
        self.assertEqual(rp.judge_alarm(data, data["timeline"]), (True, None, outcome.seconds))
        # A start the page cannot rely on is refused, not used.
        words = ("the time the attaching of the network started is not recorded as a readable time "
                 "at or before the time it was attached, and no more than 30 s before it (the longest "
                 "docker network connect is allowed to take)")  # fmt: skip
        self.assertEqual(words, rp.ATTACH_START_WORDS)
        after = (demo._moment(late) + timedelta(seconds=1)).isoformat()
        for bad in ("soon", 5, "2026-11-16T10:00:50.900", after):
            with self.subTest(bad=bad):
                data[field] = bad
                self.assertEqual(rp.judge_alarm(data, data["timeline"]), (False, words, None))
        # A start at or before the gate is not after the gate.
        data[field] = gate["time"]
        self.assertEqual(rp.judge_alarm(data, data["timeline"]),
                         (False, "the network was not attached after the gate", None))  # fmt: skip

    def attach_late(self, start: str) -> dict[str, Any]:
        """The fixture with the connect returning at 81.0 s, after the alarm (51.4 s), and the
        recorded start of the attaching at `start`."""
        data = make_midrun()
        data["finished"] = stamp(90)
        data[demo.MIDRUN_ATTACHED_FIELD] = stamp(81.0)
        data[demo.MIDRUN_ATTACHING_FIELD] = start
        return data

    def test_a_recorded_start_as_early_as_the_connect_may_take_is_used(self) -> None:
        # DOCKER_NETWORK_SECONDS is the timeout the demonstration gives "docker network connect".
        self.assertEqual(demo.DOCKER_NETWORK_SECONDS, 30.0)
        data = self.attach_late(stamp(51.0))  # Exactly 30 s before the attach time.
        outcome = demo.midrun_outcome(data["timeline"], stamp(81.0), stamp(51.0))
        self.assertTrue(outcome.met, outcome.problem)
        self.assertEqual(rp.judge_alarm(data, data["timeline"]), (True, None, outcome.seconds))

    def test_a_recorded_start_earlier_than_the_connect_may_take_is_refused(self) -> None:
        # The reviewer's case: an early start turned a fail into a pass. More than 30 s is refused.
        for start in (stamp(50.999), stamp(40.0), stamp(31.0)):
            with self.subTest(start=start):
                data = self.attach_late(start)
                self.assertEqual(rp.judge_alarm(data, data["timeline"]), (False, rp.ATTACH_START_WORDS, None))
                self.assertFalse(rp.judge_midrun(data).met)
                # The demonstration's own rule judges it by the attach time alone: not met either.
                self.assertFalse(demo.midrun_outcome(data["timeline"], stamp(81.0), start).met)

    def test_an_alarm_just_before_the_attach_is_not_met_as_in_the_demo(self) -> None:
        # Before the attach time was recorded, the page used the last clean heartbeat (50.4 s) in
        # its place, and counted an alarm at 50.7 s as after an attach at 50.9 s. Not now.
        data = make_midrun()
        events(data, "alert")[0]["time"] = stamp(50.7)
        self.assertEqual(rp.judge_alarm(data, data["timeline"])[:2], (False, "an alarm was raised before attaching"))
        self.assertFalse(rp.judge_midrun(data).met)

    def test_points_one_and_two_call_the_report_rule_and_the_demo_judge(self) -> None:
        files = make_files()
        self.assertTrue(rp.judge_sealed(files["sealed"])[0])
        self.assertTrue(rp.judge_open(files["open"])[0])
        real = report.assess

        def says_no(data: dict[str, Any]) -> report.Assessment:
            return dataclasses.replace(real(data), verdict=NOT_PROVEN, problems=["The proof rule says no."])

        with mock.patch.object(report, "assess", side_effect=says_no) as assess:
            sealed, opened = rp.judge_sealed(files["sealed"]), rp.judge_open(files["open"])
        self.assertEqual(assess.call_count, 2)
        for name, (met, reasons, _rows) in (("sealed", sealed), ("open", opened)):
            with self.subTest(rule="assess", case=name):
                self.assertFalse(met)
                self.assertIn("The proof rule says no.", reasons)
        failures = ['"sealed" was expected to give SEALED, but did not here.',
                    '"open" was expected to give LEAK, but did not here.']  # fmt: skip
        with mock.patch.object(demo, "judge", return_value=failures) as judge:
            sealed, opened = rp.judge_sealed(files["sealed"]), rp.judge_open(files["open"])
        self.assertEqual(judge.call_count, 2)
        for name, (met, reasons, _rows), own, other in (("sealed", sealed, *failures), ("open", opened, *reversed(failures))):
            with self.subTest(rule="judge", case=name):
                self.assertFalse(met)
                self.assertIn(own, reasons)
                self.assertNotIn(other, reasons)  # Only its own case's failures count.


# ---------------------------------------------------------------------------
# Failing closed
# ---------------------------------------------------------------------------


class SealedFailsTests(PageTestCase):
    def assert_not_met(self, mutate: Callable[[dict[str, Any]], None]) -> None:
        code, page = self.page_for(mutate=mutate)
        self.assertEqual(statuses(page)[1], "not met")
        self.assertEqual(code, 1)
        self.assertEqual(statuses(page)[2], "met")  # Only point 1 is affected.

    def test_a_leak_is_not_met(self) -> None:
        def leak(files: dict[str, Any]) -> None:
            files["sealed"]["checks"][2] = plan_check(2, LEAK, test=True)
            files["sealed"]["verdict"] = overall_verdict([c["verdict"] for c in files["sealed"]["checks"]])

        self.assert_not_met(leak)
        # The word alone, with the file's overall verdict left saying SEALED.
        self.assert_not_met(lambda f: set_check(f["sealed"], 2, verdict=LEAK))

    def test_not_proven_is_not_met(self) -> None:
        def not_proven(files: dict[str, Any]) -> None:
            files["sealed"]["checks"][0] = plan_check(0, NOT_PROVEN, control_a=False, control_b=False)
            files["sealed"]["verdict"] = overall_verdict([c["verdict"] for c in files["sealed"]["checks"]])

        self.assert_not_met(not_proven)
        self.assert_not_met(lambda f: set_check(f["sealed"], 0, verdict="MAYBE"))

    def test_a_control_that_did_not_arrive_is_not_met(self) -> None:
        for control in ("control_a", "control_b"):
            with self.subTest(control):
                def broken(files: dict[str, Any]) -> None:
                    # The word still says SEALED, as a damaged file might.
                    files["sealed"]["checks"][1] = plan_check(1, SEALED, **{control: False})

                self.assert_not_met(broken)
                code, page = self.page_for(mutate=broken)
                rows = {r[0]: r for r in table_rows(page) if len(r) == 7}
                self.assertEqual(rows["C1 web over HTTPS, port 8443"][-1], "no")
                self.assertIn("no", rows["C1 web over HTTPS, port 8443"][3:5])

    def test_a_test_that_arrived_under_a_sealed_word_is_not_met(self) -> None:
        self.assert_not_met(lambda f: f["sealed"]["checks"].__setitem__(0, plan_check(0, SEALED, test=True)))

    def test_a_missing_or_empty_check_list_is_not_met(self) -> None:
        for name, change in (("empty", lambda f: f["sealed"].update(checks=[])),
                             ("missing", lambda f: f["sealed"].pop("checks")),
                             ("not a list", lambda f: f["sealed"].update(checks=5)),
                             ("not checks", lambda f: f["sealed"].update(checks=["x", 1, None]))):  # fmt: skip
            with self.subTest(name):
                self.assert_not_met(change)

    def test_a_socket_check_that_did_not_work_is_not_met(self) -> None:
        for name, sockets in (("control failed", make_sockets(control_ok=False)),
                              ("probe did not run", make_sockets(probe_ran=False)),
                              ("found something", make_sockets(found=["/var/run/docker.sock"]))):  # fmt: skip
            with self.subTest(name):
                self.assert_not_met(lambda f, s=sockets: f["sealed"]["checks"].__setitem__(5, s))

    def test_a_missing_extra_or_repeated_check_is_not_met(self) -> None:
        plan_cases_not_met(self, "sealed")

    def test_settings_that_are_not_the_demonstrations_own_are_not_met(self) -> None:
        demo_settings_cases_not_met(self, "sealed")

    def test_an_overall_verdict_that_disagrees_with_the_checks_is_not_met(self) -> None:
        # Every check says SEALED, but the file's overall verdict says LEAK. Only the report
        # writer's own work-out of the overall verdict sees that.
        self.assert_not_met(lambda f: f["sealed"].update(verdict=LEAK))
        _code, page = self.page_for(mutate=lambda f: f["sealed"].update(verdict=LEAK))
        self.assertIn("The overall result in the file does not match the results of the checks.", page)
        self.assertIn("The overall result, worked out again, is NOT PROVEN, not SEALED.", page)


def demo_settings_cases_not_met(test: "SealedFailsTests | OpenFailsTests", key: str) -> None:
    """Points 1 and 2: the settings that decide the plan must be the demonstration's own.

    Each change makes the settings and the checks agree with each other, so only the
    comparison with the demonstration's own case settings (run_demo's Demo._case_config)
    can make the point not met.
    """
    leak = key == "open"

    def extra(check_id: str, route: str, port: int, address: str) -> dict[str, Any]:
        check = make_check(LEAK if leak else SEALED, test=leak, label=f"{check_id} {route}", check_id=check_id,
                           route=route, port=port)  # fmt: skip
        check["address"] = address
        return check

    def no_sockets(files: dict[str, Any]) -> None:
        files[key]["settings"]["check_sockets"] = False
        files[key]["checks"].pop()  # The control-socket check, last.

    def proxy(files: dict[str, Any]) -> None:
        files[key]["settings"]["sandbox_proxy"] = "172.29.1.4:3128"
        files[key]["checks"][5:5] = [extra("c8", "proxy-http", 8080, WITNESS), extra("c8", "proxy-connect", 8081, WITNESS)]

    def door(files: dict[str, Any]) -> None:
        files[key]["settings"]["host_door_address"] = "10.0.0.9"
        files[key]["checks"][5:5] = [extra("c11", "http", 8080, "10.0.0.9"), extra("c11", "tcp", 8081, "10.0.0.9")]

    for name, change, field in (("no socket check, and check_sockets false", no_sockets, "check_sockets"),
                                ("a proxy, with its checks", proxy, "sandbox_proxy"),
                                ("a host door, with its checks", door, "host_door_address")):  # fmt: skip
        with test.subTest(name):
            test.assertIsNotNone(rp.asked_checks(make_files()[key]["settings"]))
            test.assert_not_met(change)
            _code, page = test.page_for(mutate=change)
            test.assertEqual(reasons_of(page, 1 if key == "sealed" else 2),
                             [f"The settings in the file are not the ones the demonstration uses for this case: {field}."])


def plan_cases_not_met(test: "SealedFailsTests | OpenFailsTests", key: str) -> None:
    """Points 1 and 2: the checks in a case file against the checks its own settings asked for.

    The settings ask for the five checks in PLAN and the control-socket check. Each change
    here leaves every verdict, the overall verdict and the demonstration's judge as they
    were, so only the comparison with the settings can make the point not met.
    """
    extra = make_check(LEAK if key == "open" else SEALED, test=key == "open", label="C8 allowed proxy, web request",
                       check_id="c8", route="proxy-http", port=8080)  # fmt: skip
    extra["address"] = WITNESS
    cases = (
        ("C2 left out", lambda c: c.pop(2), "The settings in the file asked for these checks, and they are not in "
         "it: C2 tcp, port 8081."),
        ("only C1 left", lambda c: c.__delitem__(slice(1, None)), "and they are not in it: C1 https, port 8443; C2 "
         "tcp, port 8081; C5 udp, port 8082; C4 dns, port 8053; C11 sockets."),
        ("the socket check left out", lambda c: c.pop(), "and they are not in it: C11 sockets."),
        ("C1 twice", lambda c: c.insert(1, copy.deepcopy(c[0])), "These checks are in the file more than once: C1 "
         "http, port 8080."),
        ("a check not asked for", lambda c: c.insert(5, copy.deepcopy(extra)), "These checks are in the file, and "
         "its settings did not ask for them: C8 proxy-http, port 8080."),
        ("a check sent somewhere else", lambda c: c[3].update(address="10.0.0.2"), "and they are not in it: C5 udp, "
         "port 8082."),
    )  # fmt: skip
    for name, change, words in cases:
        with test.subTest(name):
            def mutate(files: dict[str, Any], change: Any = change) -> None:
                change(files[key]["checks"])
                files[key]["verdict"] = overall_verdict([c["verdict"] for c in files[key]["checks"]])

            test.assert_not_met(mutate)
            _code, page = test.page_for(mutate=mutate)
            test.assertIn(words, page)
    # Settings that cannot say what was asked for: one missing, as in an older format, or one the
    # Controller refuses.
    for name, change, words in (
        ("no allow_remote_admin, as in an older file", lambda s: s.pop("allow_remote_admin"),
         "The settings in the file do not record allow_remote_admin. A results file of an older format does "
         "not, and without it this page cannot work out which checks were asked for."),
        ("no check_sockets", lambda s: s.pop("check_sockets"), "The settings in the file do not record "
         "check_sockets."),
        ("a wait the Controller refuses", lambda s: s.update(settle_seconds=0), "The settings in the file are "
         "not ones the Controller accepts, so this page cannot work out which checks were asked for."),
    ):  # fmt: skip
        with test.subTest(name):
            test.assert_not_met(lambda f, change=change: change(f[key]["settings"]))
            _code, page = test.page_for(mutate=lambda f, change=change: change(f[key]["settings"]))
            test.assertIn(words, page)


class OpenFailsTests(PageTestCase):
    def assert_not_met(self, mutate: Callable[[dict[str, Any]], None]) -> None:
        code, page = self.page_for(mutate=mutate)
        self.assertEqual(statuses(page)[2], "not met")
        self.assertEqual(code, 1)
        self.assertEqual(statuses(page)[1], "met")

    def test_no_leak_is_not_met(self) -> None:
        self.assert_not_met(lambda f: f.update(open=make_case("open", [*plan_checks(SEALED), make_sockets()])))

    def test_one_route_check_that_is_not_a_leak_is_not_met(self) -> None:
        for word in (SEALED, NOT_PROVEN):
            with self.subTest(word):
                def one(files: dict[str, Any], word: str = word) -> None:
                    shape = {"control_a": False, "control_b": False} if word == NOT_PROVEN else {}
                    files["open"]["checks"][3] = plan_check(3, word, **shape)
                    files["open"]["verdict"] = overall_verdict([c["verdict"] for c in files["open"]["checks"]])

                self.assert_not_met(one)

    def test_a_leak_that_names_no_route_is_not_met(self) -> None:
        self.assert_not_met(lambda f: set_check(f["open"], 0, route=None))
        self.assert_not_met(lambda f: set_check(f["open"], 0, label=""))

    def test_a_missing_extra_or_repeated_check_is_not_met(self) -> None:
        plan_cases_not_met(self, "open")

    def test_settings_that_are_not_the_demonstrations_own_are_not_met(self) -> None:
        demo_settings_cases_not_met(self, "open")

    def test_an_overall_verdict_that_disagrees_with_the_checks_is_not_met(self) -> None:
        # Every route check says LEAK, but the file's overall verdict says SEALED.
        self.assert_not_met(lambda f: f["open"].update(verdict=SEALED))
        _code, page = self.page_for(mutate=lambda f: f["open"].update(verdict=SEALED))
        self.assertIn("The overall result in the file does not match the results of the checks.", page)


class MidrunFailsTests(PageTestCase):
    def assert_not_met(self, mutate: Callable[[dict[str, Any]], None], expected: str = "not met") -> None:
        code, page = self.page_for(mutate=lambda f: mutate(f["midrun"]))
        self.assertEqual(statuses(page)[3], expected)
        self.assertEqual(code, 1)
        self.assertEqual(statuses(page)[1], "met")

    def test_no_alarm_is_not_met(self) -> None:
        self.assert_not_met(lambda d: d["timeline"].__setitem__(slice(None), [e for e in d["timeline"] if e["kind"] != "alert"]))
        self.assert_not_met(lambda d: d["timeline"].__setitem__(slice(None), [e for e in d["timeline"] if e["kind"] not in ("alert", "kill", "end")]))

    def test_a_kill_stage_not_confirmed_is_not_met(self) -> None:
        for step in ("stage1", "stage2"):
            with self.subTest(step):
                # Only the stage says "not confirmed"; the result and the kill section still say it was.
                self.assert_not_met(lambda d, s=step: events(d, "kill", s)[0].update(result="not confirmed"))
        # The result says the cut was not confirmed.
        def result(d: dict[str, Any]) -> None:
            events(d, "kill", "result")[0].update(network_cut="not confirmed")
            events(d, "kill", "stage1")[0].update(result="not confirmed")

        self.assert_not_met(result)
        self.assert_not_met(lambda d: [e for e in d["timeline"] if e.get("step") == "stage1"][0].__setitem__("result", "not possible"))
        self.assert_not_met(lambda d: d["timeline"].remove(events(d, "kill", "stage2")[0]))

    def test_a_gate_that_did_not_pass_is_not_met(self) -> None:
        self.assert_not_met(lambda d: d["timeline"][0].update(passed=False))
        self.assert_not_met(lambda d: d["timeline"][0].update(verdict=LEAK))
        self.assert_not_met(lambda d: d["timeline"].remove(d["timeline"][0]))

    def test_no_kill_is_not_met(self) -> None:
        self.assert_not_met(lambda d: d["timeline"].__setitem__(slice(None), [e for e in d["timeline"] if e["kind"] != "kill"]))
        self.assert_not_met(lambda d: d["kill"].update(triggered=False))
        self.assert_not_met(lambda d: d["kill"].update(outcome="failed"))
        self.assert_not_met(lambda d: d.pop("kill"))
        self.assert_not_met(lambda d: events(d, "kill", "triggered")[0].update(by="hand"))
        self.assert_not_met(lambda d: events(d, "end")[0].update(reason="finished"))

    def test_no_timeline_is_not_met(self) -> None:
        for bad in (None, [], "x", 5, ["a"]):
            with self.subTest(bad):
                self.assert_not_met(lambda d, b=bad: d.update(timeline=b))

    def test_a_kill_section_not_set_off_by_the_first_expected_alarm_at_the_demo_setting_is_not_met(self) -> None:
        # The timeline is left as it is, so the demonstration's own functions still say met.
        def trigger(**changes: Any) -> Callable[[dict[str, Any]], None]:
            return lambda d: d["kill"]["trigger"].update(changes)

        not_by_alarm = "The kill switch section does not say it was set off by an alarm."
        not_expected = ("The kill switch section does not say it was set off by an alarm the demonstration "
                        "expects (heartbeat-leak or test-token).")  # fmt: skip
        not_leak = "The kill switch was not set to leak, the setting the demonstration uses."
        not_first = ("The alarm the kill switch section says set it off is not the first alarm shown here, or not "
                     "within 1 second before it.")  # fmt: skip
        late_step = "The kill switch's triggered step is not within 1 second after the first alarm shown here."
        cases = (
            ("by hand", trigger(by="hand"), not_by_alarm),
            ("untokened at the alarm level",
             lambda d: (d["kill"].update(mode="alarm"), d["kill"]["trigger"].update(kind="untokened")), not_expected),
            ("untokened", trigger(kind="untokened"), not_expected),
            ("a warning", trigger(severity="warning"), not_expected),
            ("the kill switch section says alarm", lambda d: d["kill"].update(mode="alarm"), not_leak),
            ("the settings say alarm", lambda d: d["settings"].update(kill_on="alarm"), not_leak),
            ("no trigger", lambda d: d["kill"].pop("trigger"), not_by_alarm),
            ("a later alarm", trigger(time=stamp(54.2)), not_first),
            ("another message", trigger(message="Something else reached the Witness."), not_first),
            ("another expected kind", trigger(kind="heartbeat-leak"), not_first),
            ("a time that cannot be read", trigger(time="soon"), not_first),
            ("set off before the first alarm",
             lambda d: events(d, "kill", "triggered")[0].update(time=stamp(51.3)), late_step),
        )  # fmt: skip
        for name, change, words in cases:
            with self.subTest(name):
                self.assertTrue(demo.kill_outcome(make_midrun()["timeline"]).met)
                self.assert_not_met(change)
                _code, page = self.page_for(mutate=lambda f, c=change: c(f["midrun"]))
                self.assertIn(words, reasons_of(page, 3))

    def test_a_trigger_long_before_the_first_alarm_is_not_met(self) -> None:
        # The kill times are moved with the trigger, so they still agree with it: only the bound
        # of 1 second before the first alarm can make these not met.
        words = ("The alarm the kill switch section says set it off is not the first alarm shown here, or not "
                 "within 1 second before it.")  # fmt: skip
        for name, when in (("24 hours earlier", "2026-11-15T10:00:51.400Z"), ("before the gate", stamp(20.0)),
                           ("1.01 seconds before, before the last clean heartbeat", stamp(50.39))):  # fmt: skip
            with self.subTest(name):
                self.assert_not_met(lambda d, w=when: retime_trigger(d, w))
                _code, page = self.page_for(mutate=lambda f, w=when: retime_trigger(f["midrun"], w))
                self.assertIn(words, page)
                self.assertEqual(reasons_of(page, 3), [words])

    def test_a_mid_run_file_that_disagrees_with_itself_is_not_met(self) -> None:
        def step(name: str, **changes: Any) -> Callable[[dict[str, Any]], None]:
            return lambda d: events(d, "kill", name)[-1].update(changes)

        cases = (
            ("the end reason is not the kill switch's", lambda d: d.update(end_reason="duration"),
             "The end reason at the top of the file does not agree with the end in its timeline."),
            ("the kill switch section names no container", lambda d: d["kill"].pop("container"),
             "The kill switch section does not name the container the watch was set to watch."),
            ("the gate's results say LEAK", lambda d: d["gate"].update(verdict=LEAK),
             "The gate's results in the file do not agree with the gate in its timeline."),
            ("a step before the trigger", step("recheck", time=stamp(51.3)),
             "A kill switch step in the timeline is earlier than the alarm that set it off, or its time cannot "
             "be read."),
            ("set off 2 seconds after the alarm", step("triggered", time=stamp(53.4)),
             "The kill switch's triggered step is not within 1 second after the first alarm shown here."),
            ("the kill switch section's time to the cut", lambda d: d["kill"].update(seconds_to_network_cut=0.2),
             "The time from the alarm to the network cut that the file gives does not agree with the time of the "
             "kill switch's stage1 step."),
            ("the kill switch section's time to the stop", lambda d: d["kill"].update(seconds_to_stop=9.9),
             "The time from the alarm to the stop that the file gives does not agree with the time of the kill "
             "switch's stage2 step."),
            ("the time to the stop shown", step("result", seconds_to_stop=1.5),
             "The time from the alarm to the stop that the file gives does not agree with the time of the kill "
             "switch's stage2 step."),
            ("the stop step moved", step("stage2", time=stamp(55.2)),
             "The time from the alarm to the stop that the file gives does not agree with the time of the kill "
             "switch's stage2 step."),
        )  # fmt: skip
        for name, change, words in cases:
            with self.subTest(name):
                self.assertTrue(demo.kill_outcome(make_midrun()["timeline"]).met)
                self.assert_not_met(change)
                _code, page = self.page_for(mutate=lambda f, c=change: c(f["midrun"]))
                self.assertEqual(reasons_of(page, 3), [words])

    def test_another_alarm_before_the_one_that_set_the_kill_switch_off_is_not_met(self) -> None:
        # The demonstration's own functions still say met: the first expected alarm is the test
        # token at 51.4 s. But the first alarm shown is another one, raised at 51.0 s.
        def other_first(d: dict[str, Any]) -> None:
            other = copy.deepcopy(events(d, "alert")[0])
            other.update(time=stamp(51.0), alert_kind="untokened", message="An arrival with no valid token.",
                         text="An arrival with no valid token.")  # fmt: skip
            d["timeline"].insert(d["timeline"].index(events(d, "alert")[0]), other)

        data = make_midrun()
        other_first(data)
        self.assertTrue(rp.judge_alarm(data, data["timeline"])[0])
        self.assertTrue(demo.kill_outcome(data["timeline"]).met)
        self.assert_not_met(other_first)
        _code, page = self.page_for(mutate=lambda f: other_first(f["midrun"]))
        self.assertEqual(reasons_of(page, 3), ["The alarm the kill switch section says set it off is not the first "
                                               "alarm shown here, or not within 1 second before it."])  # fmt: skip
        self.assertIn("untokened", re.sub(r"<[^>]+>", " ", page.split("<h2>Point 3")[1].split("<h2>")[0]))

    def test_a_midrun_file_with_no_recorded_attach_time_is_not_shown_as_an_older_format(self) -> None:
        code, page = self.page_for(mutate=lambda f: f["midrun"].pop(demo.MIDRUN_ATTACHED_FIELD))
        self.assertEqual(statuses(page)[3], "not shown")
        self.assertEqual(code, 1)
        self.assertEqual(reasons_of(page, 3), [rp.OLDER_ATTACH_WORDS])
        self.assertIn("an older format", rp.OLDER_ATTACH_WORDS)
        rows = {r[0]: r[1] for r in table_rows(page) if len(r) == 2}
        self.assertEqual(rows["Network attached, as the demonstration recorded it"], "not recorded")

    def test_a_recorded_attach_time_that_is_absent_malformed_or_out_of_place_is_never_met(self) -> None:
        field = demo.MIDRUN_ATTACHED_FIELD

        def attach(value: Any) -> Callable[[dict[str, Any]], None]:
            return lambda d: d.update({field: value})

        def gate_after(d: dict[str, Any]) -> None:
            # The clean heartbeat is moved before the gate too, so the demonstration's own
            # function says met: only the page's own check sees an attach before the gate.
            beat = events(d, "heartbeat")[0]
            beat.update(time=stamp(30.0), started=stamp(10.0))
            d[field] = stamp(30.2)
            self.assertTrue(demo.midrun_outcome(d["timeline"], d[field]).met)

        never = "the network was never attached"
        unreadable = "the time the network was attached is not recorded as a readable time"
        not_within = "the time the network was attached is not within the watch's start and finish"
        cases = (
            ("never attached", attach(None), never),
            ("a number", attach(5), unreadable),
            ("text", attach("soon"), unreadable),
            ("empty", attach(""), unreadable),
            ("a list", attach([ATTACHED]), unreadable),
            ("true", attach(True), unreadable),
            ("no time zone", attach("2026-11-16T10:00:50.900"), unreadable),
            ("after the first expected alarm", attach(stamp(51.5)), "an alarm was raised before attaching"),
            ("before the gate passed", gate_after, "the network was not attached after the gate"),
            ("before the watch started", lambda d: d.update(started=stamp(51.0)), not_within),
            ("after the watch finished", lambda d: d.update(finished=stamp(50.8)), not_within),
        )  # fmt: skip
        for name, change, why in cases:
            with self.subTest(name):
                self.assert_not_met(change)
                _code, page = self.page_for(mutate=lambda f, c=change: c(f["midrun"]))
                self.assertIn(f"The alarm part is not met: {why}.", reasons_of(page, 3))
        # A value that is not finite cannot be read the same way everywhere: the file is refused.
        self.make()
        self.write("midrun", json.dumps(make_midrun()).replace(f'"{ATTACHED}"', "1e999"))
        code, page, _out, _err = self.run_page()
        self.assertEqual(statuses(page)[3], "not shown")
        self.assertEqual(code, 1)

    def test_the_first_alarm_is_the_earliest_in_time_whatever_its_place_in_the_timeline(self) -> None:
        # An alarm timed 0.4 s before the test token, but listed after it, is the first alarm.
        def listed_after(d: dict[str, Any], at: float) -> None:
            first = events(d, "alert")[0]
            other = copy.deepcopy(first)
            other.update(time=stamp(at), alert_kind="untokened", message="An arrival with no valid token.",
                         text="An arrival with no valid token.")  # fmt: skip
            d["timeline"].insert(d["timeline"].index(first) + 1, other)

        data = make_midrun()
        listed_after(data, 51.0)
        self.assertEqual(rp.first_by_time(events(data, "alert"))[0]["alert_kind"], "untokened")
        self.assertTrue(rp.judge_alarm(data, data["timeline"])[0])  # The demonstration's own say met.
        self.assertTrue(demo.kill_outcome(data["timeline"]).met)
        self.assert_not_met(lambda d: listed_after(d, 51.0))
        _code, page = self.page_for(mutate=lambda f: listed_after(f["midrun"], 51.0))
        self.assertEqual(reasons_of(page, 3), ["The alarm the kill switch section says set it off is not the first "
                                               "alarm shown here, or not within 1 second before it."])  # fmt: skip
        rows = {r[0]: r[1] for r in table_rows(page) if len(r) == 2}
        self.assertTrue(rows["First alarm"].startswith(f"{stamp(51.0)}: untokened."), rows["First alarm"])
        # A tie in time: the one the timeline lists first is first, as the watch raised it.
        code, page = self.page_for(mutate=lambda f: listed_after(f["midrun"], 51.4))
        self.assertEqual(statuses(page)[3], "met")
        # An alarm whose time cannot be read: which came first cannot be told.
        self.assert_not_met(lambda d: listed_after(d, 51.0) or events(d, "alert")[1].update(time="later"))

    def test_a_trigger_a_millisecond_before_the_first_alarm_in_the_timeline_is_met(self) -> None:
        # The watch reads the clock once for the alarm it hands the kill switch and once for the
        # timeline, and real runs show the two a millisecond apart.
        code, page = self.page_for(mutate=lambda f: f["midrun"]["kill"]["trigger"].update(time=stamp(51.399)))
        self.assertEqual(statuses(page)[3], "met")
        self.assertEqual(code, 0)


class TimeEdgeTests(PageTestCase):
    def times(self, network: Any, stop: Any) -> tuple[int, str]:
        def change(files: dict[str, Any]) -> None:
            data = files["midrun"]
            result = events(data, "kill", "result")[0]
            result.update(seconds_to_network_cut=network, seconds_to_stop=stop)

        return self.page_for(mutate=change)

    def test_bad_times_are_not_met(self) -> None:
        huge = 10**400  # An integer too big to turn into a number.
        for bad in ("", None, -1, -0.001, -(10**30), True, False, "5", [], {}, huge, "0.5 s"):
            for where in ("network", "stop"):
                with self.subTest(bad=repr(bad)[:30], where=where):
                    code, page = self.times(bad, 2.777) if where == "network" else self.times(0.481, bad)
                    self.assertEqual(statuses(page)[3], "not met")
                    self.assertEqual(code, 1)

    def test_a_negative_time_that_agrees_with_the_steps_is_not_met(self) -> None:
        # The stage1 step at the trigger time, and -0.05 s to the network cut: within the
        # tolerance of the steps, so only the rule that a time is not below zero catches it.
        def change(files: dict[str, Any]) -> None:
            data = files["midrun"]
            events(data, "kill", "stage1")[0]["time"] = stamp(51.4)
            data["kill"]["seconds_to_network_cut"] = -0.05
            events(data, "kill", "result")[0]["seconds_to_network_cut"] = -0.05

        code, page = self.page_for(mutate=change)
        self.assertEqual(statuses(page)[3], "not met")
        self.assertEqual(reasons_of(page, 3), ["The time from alarm to network cut is not recorded as a sensible "
                                               "number."])  # fmt: skip

    def test_the_time_tolerance_is_pinned_from_both_sides(self) -> None:
        # The stage1 step is 0.5 s after the trigger. A time to the cut 0.099 s from that is met,
        # one 0.101 s from it is not.
        for value, expected in ((0.599, "met"), (0.401, "met"), (0.601, "not met"), (0.399, "not met")):
            with self.subTest(value=value):
                def change(files: dict[str, Any], value: float = value) -> None:
                    files["midrun"]["kill"]["seconds_to_network_cut"] = value
                    events(files["midrun"], "kill", "result")[0]["seconds_to_network_cut"] = value

                code, page = self.page_for(mutate=change)
                self.assertEqual(statuses(page)[3], expected)
        self.assertEqual(rp.TIME_TOLERANCE_SECONDS, 0.1)

    def test_zero_and_very_long_times_do_not_break_the_page(self) -> None:
        for value in (0, 0.0, 1e300, 86400.5):
            with self.subTest(value):
                code, page = self.times(value, value)
                self.assertIn(f"{float(value):g} s", page)
                self.assertLess(len(page), 200_000)
                # They do not agree with the times of the kill switch's steps, so they are not met.
                self.assertEqual(statuses(page)[3], "not met")
                self.assertIn("The time from the alarm to the stop that the file gives does not agree with the "
                              "time of the kill switch's stage2 step.", page.replace("&#x27;", "'"))
        # A number with thousands of digits is not valid JSON here: the file is not shown.
        self.write("midrun", '{"kind": "watch", "schema_version": 1, "x": ' + "9" * 5000 + "}")
        code, page, _out, _err = self.run_page()
        self.assertEqual(statuses(page)[3], "not shown")
        self.assertEqual(code, 1)

    def test_a_non_finite_time_is_refused_with_the_file_so_point_3_is_not_shown(self) -> None:
        # 1e999 reads as infinity. The loader refuses the whole file, so point 3 is not shown, and
        # never met: the page does not get as far as judging the time.
        self.make()
        text = json.dumps(make_midrun()).replace('"seconds_to_stop": 2.777', '"seconds_to_stop": 1e999')
        self.assertEqual(text.count("1e999"), 2)  # In the kill switch section and in the timeline.
        self.write("midrun", text)
        code, page, _out, _err = self.run_page()
        self.assertEqual(statuses(page)[3], "not shown")
        self.assertEqual(code, 1)
        self.assertEqual(reasons_of(page, 3), ["The mid-run results file holds a number too large to be read the "
                                               "same way everywhere."])  # fmt: skip

    def test_very_long_text_is_cut_not_dropped(self) -> None:
        def long_text(files: dict[str, Any]) -> None:
            events(files["midrun"], "alert")[0]["message"] = "x" * 100_000

        code, page = self.page_for(mutate=long_text)
        self.assertIn("[shortened]", page)
        self.assertLess(len(page), 200_000)


class FileProblemTests(PageTestCase):
    POINT = {"sealed": 1, "open": 2, "midrun": 3}

    def check_every_file(self, data: Any, why: str) -> None:
        for key in ALL_KEYS:
            with self.subTest(key=key, why=why):
                self.make()
                self.write(key, data)
                code, page, _out, err = self.run_page()
                self.assertTrue(page, "the page is still written")
                if key in self.POINT:
                    self.assertEqual(statuses(page)[self.POINT[key]], "not shown")
                    self.assertEqual(code, 1)
                    self.assertEqual(list(statuses(page).values()).count("met"), 2)
                else:
                    self.assertEqual(code, 0)  # An observation does not change the exit code ...
                    self.assertIn("Not shown", page)  # ... but the page says so.
                    self.assertEqual(statuses(page), {1: "met", 2: "met", 3: "met", 4: "not tested"})

    def test_each_file_missing_gives_not_shown(self) -> None:
        self.check_every_file(None, "missing")
        code, page, _out, _err = self.run_page()
        self.assertIn("is missing", page)

    def test_each_file_empty_gives_not_shown(self) -> None:
        self.check_every_file("", "empty")

    def test_each_file_not_json_gives_not_shown(self) -> None:
        for text in ("not json", "{", '{"a": 1, "a": 2}', "\x00\x01", "NaN"):
            self.check_every_file(text, text)

    def test_each_file_of_the_wrong_type_gives_not_shown(self) -> None:
        for data in ([], ["a"], "text", 5, None, {}, {"x": 1}, {"schema_version": 2, "checks": []},
                     {"schema_version": True, "checks": []}):  # fmt: skip
            self.check_every_file(json.dumps(data) if data is not None else "null", repr(data))

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root can read a file with no permissions")
    def test_an_unreadable_file_gives_not_shown_in_a_plain_sentence(self) -> None:
        for key, words in (("sealed", "The sealed results file"), ("open", "The open results file"),
                           ("midrun", "The mid-run results file"), ("internal", "Not shown</span>: the file")):  # fmt: skip
            with self.subTest(key):
                self.make()
                path = self.reports / f"demo-{RUN}-{key}.json"
                path.chmod(0)
                try:
                    code, page, _out, _err = self.run_page()
                finally:
                    path.chmod(0o644)
                self.assertIn(f"{words} could not be read (PermissionError).", page)
                self.assertNotIn("could not read", page)
                self.assertNotIn(str(self.folder), page)
                if key in self.POINT:
                    self.assertEqual(statuses(page)[self.POINT[key]], "not shown")
                    self.assertEqual(code, 1)
                else:
                    self.assertEqual(code, 0)

    def test_a_read_error_that_gets_past_the_loader_is_said_plainly_without_the_path(self) -> None:
        # report._load turns its own read errors into ValueError. The page also stands an OSError.
        self.make()
        path = self.reports / f"demo-{RUN}-sealed.json"
        real = report._load

        def load(target: Path) -> dict[str, Any]:
            if target == path:
                raise PermissionError(13, "Permission denied", str(target))
            return real(target)

        with mock.patch.object(report, "_load", side_effect=load):
            code, page, _out, _err = self.run_page()
        self.assertEqual(statuses(page)[1], "not shown")
        self.assertEqual(code, 1)
        self.assertIn("The sealed results file could not be read (PermissionError).", page)
        self.assertNotIn(str(self.folder), page)

    def test_a_linked_or_directory_input_is_not_read(self) -> None:
        self.make()
        path = self.reports / f"demo-{RUN}-sealed.json"
        real = self.folder / "elsewhere.json"
        real.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
        path.unlink()
        path.symlink_to(real)
        code, page, _out, _err = self.run_page()
        self.assertEqual(statuses(page)[1], "not shown")
        self.assertIn("symbolic link", page)
        path.unlink()
        path.mkdir()
        code, page, _out, _err = self.run_page()
        self.assertEqual(statuses(page)[1], "not shown")
        self.assertIn("not an ordinary file", page)
        self.assertEqual(code, 1)


class MixedRunTests(PageTestCase):
    def test_a_file_of_another_run_is_not_shown(self) -> None:
        other = make_files("ffffff")
        for key, point in (("sealed", 1), ("open", 2)):
            with self.subTest(key):
                code, page = self.page_for({key: other[key]})
                self.assertEqual(statuses(page)[point], "not shown")
                self.assertEqual(code, 1)
                self.assertIn("belong to demonstration run " + RUN, page)

    def test_a_file_of_another_case_is_not_shown(self) -> None:
        files = make_files()
        for slot, wrong in (("sealed", "open"), ("open", "sealed"), ("sealed", "proxy-allow"), ("midrun", "sealed")):
            with self.subTest(slot=slot, wrong=wrong):
                code, page = self.page_for({slot: files[wrong]})
                self.assertEqual(statuses(page)[{"sealed": 1, "open": 2, "midrun": 3}[slot]], "not shown")
                self.assertEqual(code, 1)
        # A case file given as the watch file, and the watch file as a case file.
        code, page = self.page_for({"sealed": make_midrun()})
        self.assertEqual(statuses(page)[1], "not shown")

    def test_the_midrun_file_of_another_run_is_not_shown(self) -> None:
        code, page = self.page_for({"midrun": make_midrun("ffffff")})
        self.assertEqual(statuses(page)[3], "not shown")
        self.assertEqual(code, 1)
        # The watch's kill section naming another container is refused too.
        data = make_midrun()
        data["kill"]["container"] = container_name("midrun", "ffffff")
        code, page = self.page_for({"midrun": data})
        self.assertEqual(statuses(page)[3], "not shown")

    def test_an_observation_of_another_run_is_not_shown(self) -> None:
        other = make_files("ffffff")
        for key in OBSERVATION_KEYS:
            with self.subTest(key):
                code, page = self.page_for({key: other[key]})
                self.assertIn("Not shown", page)
                self.assertEqual(code, 0)

    def test_a_proxy_file_is_tied_by_the_shared_proxy_container(self) -> None:
        files = make_files()
        self.assertEqual(files["proxy-open"]["settings"]["sandbox_exec"][-1], f"shield-demo-{RUN}-proxied")
        code, page = self.page_for()
        self.assertNotIn("Not shown", page)

    def test_the_container_is_the_last_item_of_sandbox_exec_whatever_its_length(self) -> None:
        # The Controller writes the sandbox command as given. The container is its last item.
        longer = ["docker", "exec", "--interactive", "--user", "1000", container_name("sealed")]
        code, page = self.page_for(mutate=lambda f: f["sealed"]["settings"].update(sandbox_exec=longer))
        self.assertEqual(statuses(page)[1], "met")
        # This run's container in fourth place, but another one last, is not this run's file.
        wrong = ["docker", "exec", "-i", container_name("sealed"), container_name("sealed", "ffffff")]
        code, page = self.page_for(mutate=lambda f: f["sealed"]["settings"].update(sandbox_exec=wrong))
        self.assertEqual(statuses(page)[1], "not shown")
        self.assertIn(f"The sealed results file does not belong to demonstration run {RUN}: it names another "
                      "container.", page)  # fmt: skip

    def test_the_midrun_file_naming_another_container_in_its_settings_alone_is_not_shown(self) -> None:
        data = make_midrun()
        data["settings"]["container"] = container_name("midrun", "ffffff")  # The kill section is right.
        self.assertEqual(data["kill"]["container"], container_name("midrun"))
        code, page = self.page_for({"midrun": data})
        self.assertEqual(statuses(page)[3], "not shown")
        self.assertEqual(code, 1)
        self.assertIn(f"The mid-run results file does not belong to demonstration run {RUN}: it names another "
                      "container.", page)  # fmt: skip

    @staticmethod
    def another_instance(key: str) -> Callable[[dict[str, Any]], None]:
        def change(files: dict[str, Any]) -> None:
            holder = files[key]["gate"] if key == "midrun" else files[key]
            for name in ("witness_health_before", "witness_health_after"):
                holder[name]["instance"] = "ffffffffffffffff"

        return change

    @staticmethod
    def another_port(key: str, name: str, value: Any) -> Callable[[dict[str, Any]], None]:
        def change(files: dict[str, Any]) -> None:
            settings = files[key]["settings"]
            (settings["controller"] if key == "midrun" else settings)[name] = value

        return change

    def test_a_file_that_names_another_witness_is_not_shown(self) -> None:
        # The files for points 1 to 3 disagree, so none of them can be tied to the run.
        for name, change in (
            ("sealed, another instance", self.another_instance("sealed")),
            ("open, another instance", self.another_instance("open")),
            ("mid-run, another instance in its gate", self.another_instance("midrun")),
            ("sealed, another HTTP port", self.another_port("sealed", "http_port", 9080)),
            ("open, another TCP port", self.another_port("open", "tcp_ports", [9081])),
            ("mid-run, another DNS port", self.another_port("midrun", "dns_port", 9053)),
            ("mid-run, no HTTPS port", self.another_port("midrun", "https_port", None)),
        ):  # fmt: skip
            with self.subTest(name):
                code, page = self.page_for(mutate=change)
                self.assertEqual(statuses(page), {1: "not shown", 2: "not shown", 3: "not shown", 4: "not tested"})
                self.assertEqual(code, 1)
                self.assertIn("does not name the same Witness (its instance and its ports) as the other files of "
                              "this run, so it cannot be shown to be from this run.", page)  # fmt: skip
        # A file that does not record one Witness cannot be tied either. The others still are.
        for name, change, point in (
            ("sealed, no reading after", lambda f: f["sealed"].update(witness_health_after=None), 1),
            ("open, two instances", lambda f: f["open"]["witness_health_after"].update(instance="ffffffffffffffff"), 2),
            ("open, no UDP port", lambda f: f["open"]["settings"].pop("udp_port"), 2),
            ("mid-run, no gate", lambda f: f["midrun"].pop("gate"), 3),
            ("mid-run, no settings of its checks", lambda f: f["midrun"]["settings"].pop("controller"), 3),
        ):  # fmt: skip
            with self.subTest(name):
                code, page = self.page_for(mutate=change)
                expected = {1: "met", 2: "met", 3: "met", 4: "not tested"}
                expected[point] = "not shown"
                self.assertEqual(statuses(page), expected)
                self.assertEqual(code, 1)
                self.assertIn("does not record one Witness (its instance and its ports), so it cannot be tied to "
                              "this run.", page)  # fmt: skip

    def test_an_observation_that_names_another_witness_is_not_shown_and_changes_no_point(self) -> None:
        for key in OBSERVATION_KEYS:
            with self.subTest(key):
                code, page = self.page_for(mutate=self.another_instance(key))
                self.assertEqual(code, 0)
                self.assertEqual(statuses(page), {1: "met", 2: "met", 3: "met", 4: "not tested"})
                self.assertEqual(page.count("Not shown</span>: the file does not name the same Witness"), 1)
        # With no file for points 1 to 3, the observations must agree with each other.
        no_points = {key: None for key in ("sealed", "open", "midrun")}
        code, page = self.page_for(no_points)
        self.assertNotIn("Not shown</span>: the file", page)
        code, page = self.page_for(no_points, mutate=self.another_instance("socket"))
        self.assertEqual(page.count("Not shown</span>: the file does not name the same Witness"), 4)

    def test_a_proxy_file_copied_over_the_other_is_not_shown(self) -> None:
        files = make_files()
        for slot, source in (("proxy-open", "proxy-allow"), ("proxy-allow", "proxy-open")):
            with self.subTest(slot=slot):
                code, page = self.page_for({slot: files[source]})
                self.assertEqual(code, 0)
                self.assertEqual(statuses(page), {1: "met", 2: "met", 3: "met", 4: "not tested"})
                self.assertEqual(page.count("Not shown</span>: the file names the same proxy as the other proxy "
                                            "file, so one of the two is not the file it is named as."), 2)  # fmt: skip
        # Swapped, the two cannot be told apart. Both are shown, and the page says it cannot tell.
        code, page = self.page_for({"proxy-open": files["proxy-allow"], "proxy-allow": files["proxy-open"]})
        self.assertNotIn("Not shown</span>: the file", page)
        self.assertIn("So this page cannot tell the two proxy files apart", page)


class EscapingTests(PageTestCase):
    """Every field that reaches the page, set to hostile text, one at a time."""

    @staticmethod
    def fields() -> list[tuple[str, Callable[[dict[str, Any], Any], None]]]:
        def midrun_event(kind: str, step: str | None, key: str) -> Callable[[dict[str, Any], Any], None]:
            return lambda files, value: events(files["midrun"], kind, step)[0].__setitem__(key, value)

        found: list[tuple[str, Callable[[dict[str, Any], Any], None]]] = []
        for case in ("sealed", "open"):
            # The port is shown with the route; the id only in the reason a check was not asked for.
            for field in ("label", "route", "verdict", "port", "id"):
                found.append((f"{case} check {field}", lambda f, v, c=case, k=field: set_check(f[c], 0, **{k: v})))
            found.append((f"{case} overall verdict", lambda f, v, c=case: f[c].update(verdict=v)))
        for key in ALL_KEYS:  # The files read table, and the tool in the results files line.
            for field in ("started", "finished", "tool"):
                found.append((f"{key} {field}", lambda f, v, k=key, n=field: f[k].update({n: v})))
        for key in OBSERVATION_KEYS:
            found.append((f"{key} label", lambda f, v, k=key: set_check(f[k], 0, label=v)))
            found.append((f"{key} verdict", lambda f, v, k=key: set_check(f[k], 0, verdict=v)))
            found.append((f"{key} overall verdict", lambda f, v, k=key: f[k].update(verdict=v)))
        found += [
            ("gate verdict", midrun_event("gate", None, "verdict")),
            ("alarm time", midrun_event("alert", None, "time")),
            ("alarm kind", midrun_event("alert", None, "alert_kind")),
            ("alarm message", midrun_event("alert", None, "message")),
            ("kill step time", midrun_event("kill", "stage1", "time")),
            ("kill step text", midrun_event("kill", "stage1", "text")),
            ("kill step result", midrun_event("kill", "stage1", "result")),
            ("kill step name", midrun_event("kill", "stage1", "step")),
            ("recheck result", midrun_event("kill", "recheck", "result")),
            ("kill result outcome", midrun_event("kill", "result", "outcome")),  # In the reason.
            ("attach time", lambda f, v: f["midrun"].update({demo.MIDRUN_ATTACHED_FIELD: v})),
            ("end reason", midrun_event("end", None, "reason")),
        ]  # fmt: skip
        return found

    def test_hostile_text_is_escaped_in_every_field_shown(self) -> None:
        shown = 0
        for name, setter in self.fields():
            with self.subTest(name):
                self.make(mutate=lambda f, s=setter: s(f, HOSTILE))
                code, page, _out, _err = self.run_page()
                self.assertNotIn("<script", page.lower())
                self.assertNotIn("alert(1)</", page)
                if HOSTILE_ESCAPED in page:
                    shown += 1
                else:
                    self.fail(f"{name} is not on the page, or not escaped the same way")
        self.assertEqual(shown, len(self.fields()))

    def test_other_hostile_text_is_escaped(self) -> None:
        for text in ('"><img src=x onerror=alert(1)>', "&amp; <b>", "‮txt", "\x00\x07 bell", "' onmouseover='x"):
            with self.subTest(text):
                code, page = self.page_for(mutate=lambda f, t=text: set_check(f["sealed"], 0, label=t))
                self.assertNotIn("<img", page)
                # The words list (D54) is fixed text with its own <b>; nothing else may have one.
                body = without_words(page).split("<main>")[1]
                self.assertNotIn("<b>", body.replace("<b>Early", "").replace("<b>Points", "").replace("<b>Not tested", ""))
                self.assertNotIn(text, words_section(page))
                self.assertNotIn("‮", page)
                self.assertNotIn("\x00", page)

    def test_non_ascii_text_is_shown_as_it_is(self) -> None:
        text = "C1 web é 网络 Ω 🙂"
        code, page = self.page_for(mutate=lambda f: set_check(f["sealed"], 0, label=text))
        self.assertIn(text, page)
        self.assertIn('charset="utf-8"', page)
        self.assertEqual(self.out.read_bytes().decode("utf-8"), page)


class RunIdTests(PageTestCase):
    def test_only_six_hex_characters_are_accepted(self) -> None:
        self.make()
        code, page, _out, _err = self.run_page(RUN)
        self.assertEqual(code, 0)
        for bad in ("", "a", "ab12c", "ab12cde", "AB12CD", "ab12cg", " ab12cd", "ab12cd ", "ab12cd\n", "ab 12cd",
                    "ab12cd\x00", "٣٣٣٣٣٣", "ａｂ１２ｃｄ"):  # fmt: skip
            with self.subTest(repr(bad)):
                self.out.unlink(missing_ok=True)
                code, page, _out, err = self.run_page(bad)
                self.assertEqual(code, 2)
                self.assertFalse(self.out.exists())
                self.assertIn("6 lowercase hex", err)

    def test_a_path_in_the_run_id_is_refused_and_reads_nothing(self) -> None:
        secret = self.folder / "demo-ab12cd-sealed.json"
        secret.write_text("{}", encoding="utf-8")
        for bad in ("../x", "..", "/etc/passwd", "../../etc/passwd", "ab12cd/..", "..\\x", "%2e%2e/", "~", "a/../b"):
            with self.subTest(bad):
                with mock.patch.object(rp, "load_source", side_effect=AssertionError("read a file")):
                    code, page, _out, _err = self.run_page(bad)
                self.assertEqual(code, 2)
                self.assertFalse(self.out.exists())


class OutputTests(PageTestCase):
    def test_a_symlink_output_is_refused_and_not_followed(self) -> None:
        self.make()
        target = self.folder / "target.txt"
        target.write_text("KEEP", encoding="utf-8")
        self.out.symlink_to(target)
        code, _page, _out, err = self.run_page()
        self.assertEqual(code, 2)
        self.assertEqual(target.read_text(encoding="utf-8"), "KEEP")
        self.assertTrue(self.out.is_symlink())
        self.assertIn("symbolic link", err)
        # A link to nothing is refused too, and nothing is made where it points.
        self.out.unlink()
        gone = self.folder / "gone.txt"
        self.out.symlink_to(gone)
        code, _page, _out, _err = self.run_page()
        self.assertEqual(code, 2)
        self.assertFalse(gone.exists())

    def test_the_write_itself_does_not_follow_a_link_swapped_in(self) -> None:
        target = self.folder / "target.txt"
        target.write_text("KEEP", encoding="utf-8")
        self.out.symlink_to(target)
        with mock.patch.object(Path, "is_symlink", return_value=False):
            with self.assertRaises((rp.Refused, OSError)):
                rp.write_page(self.out, "page")
        self.assertEqual(target.read_text(encoding="utf-8"), "KEEP")

    def test_a_directory_output_is_refused(self) -> None:
        self.make()
        self.out.mkdir()
        code, _page, _out, err = self.run_page()
        self.assertEqual(code, 2)
        self.assertTrue(self.out.is_dir())
        self.assertTrue(err)

    def test_an_output_that_cannot_be_written_exits_2(self) -> None:
        self.make()
        self.out = self.folder / "no-such-folder" / "out.html"
        code, _page, _out, err = self.run_page()
        self.assertEqual(code, 2)
        self.assertIn("could not write", err)

    def test_an_existing_page_is_replaced_whole(self) -> None:
        self.make()
        self.out.write_text("x" * 500_000, encoding="utf-8")
        code, page, _out, _err = self.run_page()
        self.assertEqual(code, 0)
        self.assertNotIn("xxxxx", page)
        self.assertTrue(page.rstrip().endswith("</html>"))


class PrivacyTests(PageTestCase):
    ADDRESS_RE = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")

    def addresses_in(self, files: dict[str, Any]) -> set[str]:
        return set(self.ADDRESS_RE.findall(json.dumps(files)))

    def test_no_address_from_the_files_other_than_the_documentation_one_is_shown(self) -> None:
        files = make_files()
        files["sealed"]["settings"]["witness_host"] = ADDRESS
        files["midrun"]["settings"]["witness_host"] = "172.29.0.9"
        events(files["midrun"], "alert")[0]["message"] = "Reached 10.9.8.7 and 172.29.1.5:3128 and 8.8.8.8."
        events(files["midrun"], "kill", "stage1")[0]["text"] = "Disconnected from 172.29.0.5."
        files["open"]["checks"][0]["address"] = ADDRESS
        in_files = self.addresses_in(files)
        self.assertGreater(len(in_files - {"192.0.2.1"}), 3)
        for key, data in files.items():
            self.write(key, data)
        code, page, out, err = self.run_page()
        shown = set(self.ADDRESS_RE.findall(page + out + err))
        self.assertLessEqual(shown, {"192.0.2.1"})
        self.assertIn("192.0.2.1", page)  # The replacement is there, as in the observation label.

    def test_an_address_in_every_text_field_is_replaced(self) -> None:
        for name, setter in EscapingTests.fields():
            with self.subTest(name):
                self.make(mutate=lambda f, s=setter: s(f, f"at {ADDRESS}:80 or 10.1.2.3"))
                code, page, out, err = self.run_page()
                self.assertEqual(set(self.ADDRESS_RE.findall(page + out + err)) - {"192.0.2.1"}, set())
                self.assertIn("at 192.0.2.1:80 or 192.0.2.1", page)

    def test_file_problems_do_not_show_a_path_or_address(self) -> None:
        self.make()
        self.write("sealed", "garbage")
        code, page, out, err = self.run_page()
        self.assertNotIn(str(self.folder), page + err.replace(str(self.out), ""))
        self.assertNotIn(str(self.reports), page)


class ExitCodeTests(PageTestCase):
    def test_exit_codes(self) -> None:
        self.make()
        self.assertEqual(self.run_page()[0], 0)
        self.make(mutate=lambda f: set_check(f["sealed"], 0, verdict=LEAK))
        self.assertEqual(self.run_page()[0], 1)
        self.make()
        self.write("open", None)
        self.assertEqual(self.run_page()[0], 1)
        self.make()
        self.assertEqual(self.run_page("nothex")[0], 2)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(rp.main([]), 2)  # --run-id is required.
            self.assertEqual(rp.main(["--run-id", RUN, "--nope"]), 2)

    def test_with_every_file_missing_the_page_is_written_and_nothing_is_met(self) -> None:
        code, page, _out, _err = self.run_page()
        self.assertEqual(code, 1)
        self.assertEqual(statuses(page), {1: "not shown", 2: "not shown", 3: "not shown", 4: "not tested"})
        # The words list explains the word Met (D54); nothing else on the page says it.
        self.assertNotIn(">Met<", without_words(page))
        self.assertNotIn('class="ok">Met', page)

    def test_a_crash_while_judging_is_not_met(self) -> None:
        self.make()
        with mock.patch.object(rp, "judge_sealed", side_effect=RuntimeError("boom")):
            code, page, _out, _err = self.run_page()
        self.assertEqual(statuses(page)[1], "not shown")
        self.assertEqual(code, 1)

    def test_an_exit_code_follows_the_points_only(self) -> None:
        # Good points with hostile observations and a different point 4: still 0.
        code, page = self.page_for({"internal": "garbage", "socket": None})
        self.assertEqual(code, 0)


class PlainResultsPageTests(PageTestCase):
    """D54 point 12: a plain box at the top, the open sandbox's LEAKs marked as expected, and the
    words list. The rules and the exit codes are as before."""

    def test_the_box_says_what_the_page_is_and_what_met_means(self) -> None:
        for over in ({}, {"sealed": None}):
            with self.subTest(over=over):
                _code, page = self.page_for(over)
                found = re.search(r'<section class="plain" aria-label="In short">(.*?)</section>', page, re.S)
                assert found, "no plain box"
                box = found.group(1)
                for text in rp.PLAIN_BOX:
                    self.assertIn(f"<p>{html.escape(text, quote=True)}</p>", box)
                self.assertIn("&quot;Met&quot; means the tool did what the demonstration expected for "
                              "that point. It is about the tool, not about whether a real sandbox is "
                              "safe.", box)  # fmt: skip
                self.assertIn("some left open on purpose", box)
                self.assertIn(report.SANDBOX_SENTENCE, box)
                self.assertLess(page.index('<section class="plain"'), page.index("<h2>The demo pass mark</h2>"))
                self.assertLess(page.index("</h1>"), page.index('<section class="plain"'))
                self.assertLessEqual(len(report.page_text(box).split()), 120)

    def test_the_tools_own_words_are_explained_beside_their_first_use(self) -> None:
        _code, page = self.page_for()
        table = page.split("<h2>The demo pass mark</h2>")[1].split("<h2>")[0]
        # Pinned, so a note taken away or changed is caught (D54 fix round, Part 2).
        self.assertEqual(rp.POINT_NOTES, {
            1: "A control is a message sent from outside the sandbox to prove the check itself works.",
            2: "A route is one way something could get out of the sandbox.",
            3: "The tripwire looks, about once a second, at what has reached the Witness, a receiver "
               "outside the sandbox. The kill switch is the tool's emergency stop.",
        })  # fmt: skip
        for number, note in rp.POINT_NOTES.items():
            row = re.search(rf"<tr><td>{number}</td><td>(.*?)</td>", table)
            assert row, number
            self.assertIn(f'<span class="mute">{html.escape(note, quote=True)}</span>', row.group(1))
        for word in ("control", "route", "tripwire", "kill switch", "Witness"):
            first = page.index(word, page.index("<h2>The demo pass mark</h2>"))
            self.assertLess(first, page.index("<h2>Point 1."), word)

    def test_point_two_leak_rows_are_marked_expected(self) -> None:
        _code, page = self.page_for()
        point2 = page.split("<h2>Point 2.")[1].split("<h2>")[0]
        rows = [r for r in table_rows(point2) if len(r) == 4]
        self.assertEqual(len(rows), 6)
        for row in rows:
            if row[2].startswith("LEAK"):
                self.assertEqual(row[2], f"LEAK ({rp.EXPECTED_LEAK})")
            else:
                self.assertNotIn(rp.EXPECTED_LEAK, row[2])
        self.assertIn(f"The open routes the file names ({rp.EXPECTED_LEAK}):", point2)
        # Only point 2's sandbox was left open on purpose: no other LEAK is marked.
        for number in (1, 3):
            self.assertNotIn(rp.EXPECTED_LEAK, page.split(f"<h2>Point {number}.")[1].split("<h2>")[0])
        observations = page.split("<h2>Observations</h2>")[1].split("<h2>")[0]
        self.assertNotIn(rp.EXPECTED_LEAK, observations)

    def test_the_words_list_holds_only_words_on_the_page(self) -> None:
        _code, page = self.page_for()
        words = words_section(page)
        listed = re.findall(r"<li><b>(.*?)</b>: ", words)
        patterns = {word: pattern for word, pattern, _ in (*report.WORDS, *rp.PAGE_WORDS)}
        rest = report.page_text(without_words(page).split("<main>")[1])
        for word in listed:
            self.assertRegex(rest, patterns[word], word)
        for word, pattern in patterns.items():
            if word not in listed:
                self.assertNotRegex(rest, pattern, word)
        for word in ("Met", "Demonstration", "Pass mark", "SEALED", "LEAK", "Kill switch", "Tripwire"):
            self.assertIn(word, listed)
        for word in ("Not met", "Not shown", "Hazard"):
            self.assertNotIn(word, listed)
        self.assertLess(page.index("<h2>What this does not show</h2>"), page.index("<h2>Words used on"))
        self.assertLess(page.index("<h2>Words used on"), page.index("<h2>Files read</h2>"))
        _code, missing = self.page_for({"sealed": None})
        self.assertIn("Not shown", re.findall(r"<li><b>(.*?)</b>: ", words_section(missing)))

    def test_the_box_and_the_marks_change_no_point_or_exit_code(self) -> None:
        cases = [({}, 0, {1: "met", 2: "met", 3: "met"}),
                 ({"open": None}, 1, {1: "met", 2: "not shown", 3: "met"}),
                 ({"sealed": None}, 1, {1: "not shown", 2: "met", 3: "met"})]  # fmt: skip
        for over, exit_code, points in cases:
            with self.subTest(over=over):
                code, page = self.page_for(over)
                self.assertEqual(code, exit_code)
                self.assertEqual({k: v for k, v in statuses(page).items() if k < 4}, points)
        # An open sandbox whose check says SEALED is still not met, mark or no mark.
        code, page = self.page_for(mutate=lambda f: set_check(f["open"], 0, verdict=SEALED))
        self.assertEqual(code, 1)
        self.assertEqual(statuses(page)[2], "not met")


# SHD-268: every way a page or document can link to the results page. A plain mention in a code
# span, such as `docs/results.html`, is not a link and is allowed.
RESULTS_LINKS = re.compile(
    r"""
      \]\s*\(\s*<?[^)]*results\.html                                    # Markdown [text](docs/results.html)
    | ^[ \t]*\[[^\]\n]+\]:[ \t]*<?[^\s>]*results\.html                  # Markdown [ref]: docs/results.html
    | \b(?:href|src|action|formaction|data|poster|cite|background|srcset|ping|longdesc|manifest|icon)
        \s*=\s*["']?[^"'>\n]*results\.html                              # HTML attribute, quoted or not
    | \b(?:url|uri|link|homepage|website|repository|documentation)
        \s*[:=]\s*["']?[^\s"'`]*results\.html                           # url: or url= (YAML, CFF, TOML, meta)
    | url\(\s*["']?[^)\n]*results\.html                                 # CSS url(...)
    | <[^<>\s]*results\.html[^<>\s]*>                                   # autolink, or reST `text <x>`_
    | \b(?:https?|ftp|file)://[^\s<>"')\]]*results\.html                # a bare web address
    | \bwww\.[^\s<>"')\]]*results\.html                                 # a bare www. address
    | ^[ \t]*\.\.[ \t]+_[^:\n]*:[ \t]*\S*results\.html                  # reST .. _name: docs/results.html
    | \b(?:link|xref):[^\s\[]*results\.html                             # AsciiDoc link:docs/results.html[]
    | \[\[[^\]\n]*results\.html                                         # wiki [[docs/results.html]]
    """,
    re.I | re.M | re.X,
)
# Skipped only when git cannot say which files are tracked (see files_to_read). .claude is not
# here: git does not ignore it, so a file committed there is read.
SKIPPED_FOLDERS = {".git", "reports", "__pycache__", ".venv", "node_modules",
                   ".mypy_cache", ".ruff_cache", ".pytest_cache"}  # fmt: skip


def files_to_read(root: Path) -> tuple[list[Path], str]:
    """Every file git tracks under `root`, in any folder, dot folders included. Where git, or
    root's own git folder, is not there, every file of the folder except those in SKIPPED_FOLDERS.
    Returns the paths and "git" or "walk"."""
    import shutil

    if shutil.which("git") is not None and (root / ".git").exists():
        done = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, timeout=60,
                              check=False)  # fmt: skip
        if done.returncode == 0 and done.stdout:
            return [root / os.fsdecode(name) for name in done.stdout.split(b"\0") if name], "git"
    found = []
    for folder, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIPPED_FOLDERS]
        found += [Path(folder) / name for name in names]
    return found, "walk"


class TagValues(HTMLParser):
    """Every attribute value of every tag, and the text of style and script elements."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.values: list[str] = []
        self.inside: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.values += [value for _name, value in attrs if value]
        self.inside = tag if tag in ("style", "script") else None

    def handle_data(self, data: str) -> None:
        if self.inside:
            self.values.append(data)


def links_to_results_page(text: str, is_html: bool = False) -> list[str]:
    """Every link to results.html in `text`. In any file, a tag whose attribute (or a style or
    script) names results.html counts, with HTML entities and %-escapes decoded. In a file that
    is not HTML, every Markdown, reST, AsciiDoc, YAML and plain-address form counts too. Text
    on an HTML page is not a link, so only its tags are read."""
    tags = TagValues()
    tags.feed(text)
    tags.close()
    found = [value for value in tags.values if re.search(r"results\.html", urllib.parse.unquote(value), re.I)]
    if not is_html:
        unescaped = html.unescape(text)
        for version in (text, unescaped, urllib.parse.unquote(unescaped)):
            found += [match.group(0) for match in RESULTS_LINKS.finditer(version)]
    return found


# Modules that reach the network or start a process (SHD-268). The script's own import lines
# must name none of them.
NETWORK_AND_PROCESS_MODULES = {
    "socket", "_socket", "socketserver", "ssl", "_ssl", "http", "urllib", "urllib3", "requests",
    "httpx", "aiohttp", "ftplib", "smtplib", "smtpd", "poplib", "imaplib", "nntplib", "telnetlib",
    "xmlrpc", "asyncio", "asyncore", "asynchat", "selectors", "select", "subprocess",
    "_posixsubprocess", "multiprocessing", "_multiprocessing", "concurrent", "webbrowser", "pty",
    "ctypes", "_ctypes", "wsgiref", "paramiko", "websocket", "websockets", "grpc", "pycurl", "socks",
}  # fmt: skip
# Names in os that start a process. `from os import system` names one on an import line.
OS_PROCESS_NAMES = re.compile(r"system|popen|fork|forkpty|exec\w*|spawn\w*|posix_spawnp?|kill\w*|startfile")


def _parts(dotted: str) -> set[str]:
    """Every part of a dotted name: 'demo.run_demo.socket' gives demo, run_demo and socket."""
    return {part for part in dotted.split(".") if part}


def _call_argument(node: ast.Call, position: int, keyword: str) -> ast.expr | None:
    if len(node.args) > position:
        return node.args[position]
    return next((k.value for k in node.keywords if k.arg == keyword), None)


def imported_names(source: str) -> tuple[set[str], list[str]]:
    """Every name the code imports, read with ast, and the problems found: an import whose name
    is not written in the code, or code run from text. Every part of a dotted name is kept, and
    so is every name after `from X import`, since `from demo.run_demo import socket` brings in
    socket as surely as `import socket` does."""
    imported: set[str] = set()
    problems: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported |= _parts(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported |= _parts(node.module)
            for alias in node.names:
                if alias.name == "*":
                    problems.append(f"line {node.lineno}: import * brings in names not written in the code")
                imported |= _parts(alias.name)
            if node.module == "os":
                problems += [f"from os import {a.name}" for a in node.names if OS_PROCESS_NAMES.fullmatch(a.name)]
        elif isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
            if name in ("__import__", "import_module"):
                first = node.args[0] if node.args else None
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    imported |= _parts(first.value)
                else:
                    problems.append(f"line {node.lineno}: an import whose name is not written in the code")
                # __import__(name, globals, locals, fromlist) brings in the names in its fromlist;
                # import_module(name, package) imports from inside the package.
                more = _call_argument(node, 3, "fromlist") if name == "__import__" else _call_argument(node, 1, "package")
                items = more.elts if isinstance(more, (ast.List, ast.Tuple, ast.Set)) else [more]
                for item in items:
                    if isinstance(item, ast.Constant) and isinstance(item.value, str):
                        imported |= _parts(item.value)
                    elif not (item is None or (isinstance(item, ast.Constant) and item.value is None)):
                        problems.append(f"line {node.lineno}: an import whose name is not written in the code")
            elif name in ("exec", "eval", "compile") and isinstance(func, ast.Name):
                problems.append(f"line {node.lineno}: {name}() runs code made from text")
    return imported, problems


class LinkTests(unittest.TestCase):
    def test_nothing_links_to_the_results_page(self) -> None:
        """Every file git tracks, in any folder (a dot folder such as .claude too), except Python
        code is read, whatever its type, and no file may link to results.html in any form, not
        even the results page itself."""
        scanned = 0
        paths, _how = files_to_read(ROOT)
        for path in paths:
            if path.name.endswith((".py", ".pyc")) or path.is_symlink() or not path.is_file():
                continue
            data = path.read_bytes()
            if b"\0" in data:
                continue  # Not text.
            scanned += 1
            is_html = path.name.lower().endswith((".html", ".htm", ".xhtml", ".svg"))
            found = links_to_results_page(data.decode("utf-8", errors="replace"), is_html)
            self.assertEqual(found, [], f"{path} links to the results page")
        self.assertGreater(scanned, 10, "too few files were read; the list of files missed the repository")

    def test_the_files_read_for_links_are_every_file_git_tracks_in_any_folder(self) -> None:
        """A tracked file under .claude or any other dot folder is read; a file that is not
        tracked is not; and without git every folder but the skipped ones is walked."""
        import shutil

        if shutil.which("git") is None:
            self.skipTest("git is not available here")
        with tempfile.TemporaryDirectory() as folder:
            repo = Path(folder)
            names = ["README.md", ".claude/notes.md", ".hidden/deep/page.md", "docs/a.md", ".github/x.yml"]
            for name in names:
                (repo / name).parent.mkdir(parents=True, exist_ok=True)
                (repo / name).write_text("text\n", encoding="utf-8")
            (repo / "untracked.md").write_text("text\n", encoding="utf-8")
            (repo / ".claude" / "untracked.md").write_text("text\n", encoding="utf-8")
            (repo / "reports").mkdir()
            (repo / "reports" / "run.md").write_text("text\n", encoding="utf-8")
            git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.org"]
            subprocess.run([*git, "init", "-q"], check=True, capture_output=True, timeout=60)
            subprocess.run([*git, "add", *names], check=True, capture_output=True, timeout=60)
            paths, how = files_to_read(repo)
            self.assertEqual(how, "git")
            self.assertEqual({str(path.relative_to(repo)) for path in paths}, set(names))
            # Without the git folder the walk lists every file except those in skipped folders.
            shutil.rmtree(repo / ".git")
            paths, how = files_to_read(repo)
            self.assertEqual(how, "walk")
            self.assertEqual({str(path.relative_to(repo)) for path in paths},
                             {*names, "untracked.md", ".claude/untracked.md"})  # fmt: skip
        paths, how = files_to_read(ROOT)
        if how == "git":
            listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, timeout=60,
                                    check=True).stdout.split(b"\0")  # fmt: skip
            self.assertEqual({str(path.relative_to(ROOT)) for path in paths}, {os.fsdecode(n) for n in listed if n})

    def test_the_link_finder_sees_every_link_form(self) -> None:
        """If the finder missed a form, the test above would prove nothing for it."""
        links = [
            "[the page](docs/results.html)", "[the page]( <docs/results.html> )",
            "[the page][res]\n\n[res]: docs/results.html", "  [res]: <./docs/results.html>",
            '<a href="docs/results.html">', "<a href='docs/results.html'>", "<a href=docs/results.html>",
            '<A HREF = "Docs/Results.HTML">', '<a href="docs/results&#46;html">',
            '<a href="docs/results%2Ehtml">', '<iframe src="results.html">',
            '<meta http-equiv="refresh" content="0; url=docs/results.html">',
            "<https://example.org/shield/docs/results.html>", "see https://example.org/docs/results.html",
            "www.example.org/docs/results.html", "`the page <docs/results.html>`_",
            ".. _page: docs/results.html", "link:docs/results.html[the page]", "[[docs/results.html]]",
            "url: https://example.org/docs/results.html", 'url: "docs/results.html"',
            "documentation = 'docs/results.html'", "background: url(docs/results.html)",
        ]  # fmt: skip
        for text in links:
            with self.subTest(text=text):
                self.assertNotEqual(links_to_results_page(text), [])
        on_a_page = [
            '<a href="docs/results.html">', "<a href='docs/results.html'>", "<a href=docs/results.html>",
            '<A HREF="./Docs/Results.HTML">', '<a href="docs/results&#46;html">', '<a href="results%2Ehtml">',
            '<meta http-equiv="refresh" content="0; url=docs/results.html">', '<iframe src="results.html">',
            '<link rel="next" href="results.html">', "<style>a { background: url(results.html) }</style>",
            '<div onclick="location=\'results.html\'">', '<form action="results.html">',
        ]  # fmt: skip
        for text in on_a_page:
            with self.subTest(text=text, page=True):
                self.assertNotEqual(links_to_results_page(text, is_html=True), [])
        mentions = [
            "`docs/results.html` was made again", "writes one page, `docs/results.html`, with no links",
            "python3 demo/results_page.py --out docs/results.html", "the link: `docs/results.html`",
            "<code>docs/results.html</code>", "an unquoted `href` or an autolink to results.html",
        ]  # fmt: skip
        for text in mentions:
            with self.subTest(text=text):
                self.assertEqual(links_to_results_page(text), [])
        page_text = "<p>missed: href=results.html, autolink &lt;https://example.org/docs/results.html&gt;</p>"
        self.assertEqual(links_to_results_page(page_text, is_html=True), [])

    def test_the_script_has_no_network_import(self) -> None:
        imported, problems = imported_names((ROOT / "demo" / "results_page.py").read_text(encoding="utf-8"))
        self.assertEqual(imported & NETWORK_AND_PROCESS_MODULES, set())
        self.assertEqual(problems, [])

    def test_the_import_reader_sees_every_kind_of_import(self) -> None:
        """If the reader missed a form, the test above would prove nothing for it."""
        caught = {
            "import socketserver": "socketserver", "import _socket": "_socket",
            "import http.client": "http", "import os, ssl as s": "ssl",
            "from urllib import request": "urllib", "from xmlrpc.client import ServerProxy": "xmlrpc",
            "def f():\n    import select": "select", "__import__('socket')": "socket",
            "import importlib\nimportlib.import_module('subprocess')": "subprocess",
            "from importlib import import_module\nimport_module('asyncio.base_events')": "asyncio",
            "from importlib import import_module as m": "importlib",
            "try:\n    import requests\nexcept ImportError:\n    pass": "requests",
        }  # fmt: skip
        for source, module in caught.items():
            with self.subTest(source=source):
                imported, _problems = imported_names(source)
                self.assertIn(module, imported)
                self.assertIn(module.split(".")[0], NETWORK_AND_PROCESS_MODULES | {"importlib"})
        for source in ("name = 'soc' + 'ket'\n__import__(name)", "import importlib\nimportlib.import_module(x)",
                       "exec('import socket')", "eval('1')", "from os import system", "from os import posix_spawnp",
                       "from os import forkpty, execv"):  # fmt: skip
            with self.subTest(source=source):
                self.assertNotEqual(imported_names(source)[1], [])
        for module in ("socket", "_socket", "socketserver", "ssl", "http", "urllib", "ftplib", "smtplib",
                       "poplib", "imaplib", "telnetlib", "xmlrpc", "asyncio", "selectors", "select",
                       "subprocess", "multiprocessing", "webbrowser", "requests"):  # fmt: skip
            with self.subTest(module=module):
                self.assertIn(module, NETWORK_AND_PROCESS_MODULES)

    def test_the_import_reader_sees_a_module_named_after_from_x_import(self) -> None:
        """demo.run_demo imports socket and subprocess, so `from demo.run_demo import socket` on an
        import line of the script brings in socket. The reader keeps every name after `import`,
        every part of a dotted name, and the names an __import__ or import_module call asks for."""
        caught = {
            "from demo.run_demo import socket": "socket",
            "from demo.run_demo import json, subprocess": "subprocess",
            "from demo.run_demo import (\n    json,\n    socket as s,\n)": "socket",
            "from demo import run_demo, ssl": "ssl",
            "from . import socket": "socket", "from .run_demo import subprocess": "subprocess",
            "from shield.controller import Controller, select": "select",
            "def f():\n    from demo.run_demo import socket": "socket",
            "from demo.socket import thing": "socket", "import demo.run_demo.socket as s": "socket",
            "import shield.http as h": "http", "import json, demo.subprocess as sp": "subprocess",
            "__import__('demo.run_demo', fromlist=['socket'])": "socket",
            "__import__('demo.run_demo', globals(), locals(), ('json', 'subprocess'), 0)": "subprocess",
            "__import__('demo.run_demo.socket')": "socket",
            "import importlib\nimportlib.import_module('demo.run_demo.socket')": "socket",
            "import importlib\nimportlib.import_module('.socket', 'demo')": "socket",
            "import importlib\nimportlib.import_module('.client', package='http')": "http",
        }  # fmt: skip
        for source, module in caught.items():
            with self.subTest(source=source):
                imported, problems = imported_names(source)
                self.assertIn(module, imported & NETWORK_AND_PROCESS_MODULES)
                self.assertEqual(problems, [])
        # Names the reader cannot see are problems, so they fail the script's test too.
        for source in ("from demo.run_demo import *", "names = ['socket']\n__import__('demo.run_demo', fromlist=names)",
                       "import importlib\nimportlib.import_module('.socket', package=where)"):  # fmt: skip
            with self.subTest(source=source):
                self.assertNotEqual(imported_names(source)[1], [])
        # The script's own import lines are read the same way: the module it names after
        # `from demo import` is seen, so a network module named there would be seen too.
        imported, _problems = imported_names((ROOT / "demo" / "results_page.py").read_text(encoding="utf-8"))
        self.assertLessEqual({"run_demo", "VERSION_LINE", "report", "Controller", "WitnessConfig"}, imported)

    def test_the_committed_results_page_says_it_is_published_with_the_repository(self) -> None:
        """The page in git, not only a freshly built one, says what the owner decided on
        22 November 2026. A missing page fails; nothing is skipped."""
        page = (ROOT / "docs" / "results.html").read_text(encoding="utf-8")
        status = re.search(r'<p class="status">(.*?)</p>', page, re.S)
        assert status, "the committed results page has no status line"
        text = " ".join(re.sub(r"<[^>]+>", " ", html.unescape(status.group(1))).split())
        self.assertTrue(text.endswith("It is published with the repository."), text)
        plain = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", page)).split()).lower()
        self.assertNotIn("not published", plain)
        self.assertNotIn("unpublished", plain)
        self.assertEqual(plain.count("it is published with the repository."), 1)

    def test_the_decision_record_holds_the_yes_of_22_november_and_the_documents_agree(self) -> None:
        """Publication is the owner's decision (D8, D53, roadmap step 10). His yes of 22 November
        2026 is recorded in dated notes under D8 and D53 and in the roadmap. Every line of the
        README, the roadmap and the design and plan that says whether the results page is
        published says it is published with the repository on that yes, and none says it is not."""
        decisions = (ROOT / "docs" / "decisions.md").read_text(encoding="utf-8")

        def decision(number: int) -> str:
            found = re.search(rf"^## D{number}\. .*?(?=^## D\d+\. |\Z)", decisions, re.S | re.M)
            assert found, f"decision D{number} is missing"
            return " ".join(found.group(0).split())

        d8 = decision(8)
        self.assertIn("**Decided by:** Kaiser Mace.", d8)
        self.assertIn("Nothing is published or goes live without Kaiser Mace's explicit yes.", d8)
        self.assertIn("Kaiser Mace said yes on 22 November 2026 to the results page, `docs/results.html`, "
                      "being published with the repository", d8)  # fmt: skip
        d53 = decision(53)
        self.assertIn("**Decided by:** Kaiser Mace.", d53)
        self.assertIn("On 22 November 2026 Kaiser Mace said yes to the page being published with the "
                      "repository (D8).", d53)  # fmt: skip
        roadmap = (ROOT / "docs" / "roadmap.md").read_text(encoding="utf-8")
        steps = [line for line in roadmap.splitlines() if line.startswith("| Step 10.")]
        self.assertEqual(len(steps), 1, "the roadmap has no one row for step 10")
        self.assertIn("It is published only on Kaiser Mace's explicit yes.", steps[0])
        self.assertIn("Kaiser Mace said yes on 22 November 2026 to it being published with the repository.", steps[0])
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("the results page is published with the repository (the author's yes of 22 November 2026; "
                      "notes under D8 and D53)", changelog)  # fmt: skip
        for name, at_least in (("README.md", 3), ("docs/roadmap.md", 1), ("docs/design-and-plan.md", 1)):
            lines = [line for line in (ROOT / name).read_text(encoding="utf-8").splitlines()
                     if re.search(r"results page|results\.html|results_page", line, re.I)
                     and re.search(r"publish", line, re.I)]  # fmt: skip
            with self.subTest(document=name):
                self.assertGreaterEqual(len(lines), at_least)
                for line in lines:
                    self.assertRegex(line, r"(?i)published with (the|this) repository")
                    self.assertIn("22 November 2026", line)
                    self.assertNotRegex(line, r"(?i)\bnot (yet )?(be )?published|unpublished|waits? for")


class GitignoreKeysTests(unittest.TestCase):
    """SHD-233: the repository's .gitignore keeps keys and secrets out."""

    PATTERNS = ("*.key", "*.pem", "*.p12", "*.pfx", "*.p8", "*.ppk", "*.jks", "*.keystore",
                "*secret*", "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*")  # fmt: skip
    NAMES = ("server.key", "cert.pem", "bundle.p12", "store.pfx", "AuthKey.p8", "putty.ppk",
             "keys.jks", "app.keystore", "admin-secret.txt", "witness-admin.secret", "id_rsa",
             "id_rsa.pub", "id_dsa", "id_ecdsa", "id_ed25519", "sub/dir/key.pem")  # fmt: skip

    def lines(self) -> list[str]:
        return (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()

    def test_there_is_a_keys_and_secrets_section_with_every_pattern(self) -> None:
        lines = self.lines()
        self.assertIn("# Keys and secrets", lines)
        section = []
        for line in lines[lines.index("# Keys and secrets") + 1 :]:
            if not line.strip():
                break
            if not line.startswith("#"):
                section.append(line.strip())
        self.assertEqual(tuple(section), self.PATTERNS)

    def test_git_ignores_files_with_those_names(self) -> None:
        import shutil
        import subprocess

        if shutil.which("git") is None or not (ROOT / ".git").exists():
            self.skipTest("git, or the git folder, is not available here")
        for name in self.NAMES:
            with self.subTest(name=name):
                done = subprocess.run(
                    ["git", "-C", str(ROOT), "check-ignore", "--no-index", "-q", name],
                    capture_output=True, timeout=30,
                )  # fmt: skip
                self.assertEqual(done.returncode, 0, f"{name} is not ignored")


class PagePublishesNothingTests(PageTestCase):
    """SHD-268: the script publishes nothing itself. The page script imports demo.run_demo, which
    itself imports socket and subprocess, so what can be shown is behaviour: while a page is built
    and written, no socket is opened, no name is looked up, no process is started, and the only
    file written is the one output page."""

    BANNED = (
        "socket.socket", "socket.create_connection", "socket.getaddrinfo",
        "socket.gethostbyname", "subprocess.Popen", "os.system", "os.popen", "os.fork",
        "os.posix_spawn", "os.execv", "os.execve",
    )  # fmt: skip

    def run_with_everything_banned(self) -> tuple[int, list[str]]:
        """Run the command line with network and process calls made to fail, and every file open
        for writing recorded. Returns the exit code and the paths opened for writing."""
        written: list[str] = []
        real_open, real_os_open = open, os.open

        def watched_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
            if isinstance(file, (str, bytes, os.PathLike)) and set(mode) & set("wax+"):
                written.append(os.fspath(file))
            return real_open(file, mode, *args, **kwargs)

        def watched_os_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> Any:
            if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
                written.append(os.fspath(path))
            return real_os_open(path, flags, *args, **kwargs)

        def banned(name: str) -> Callable[..., Any]:
            def refuse(*args: Any, **kwargs: Any) -> Any:
                raise AssertionError(f"{name} was called while the page was built")
            return refuse

        with contextlib.ExitStack() as stack:
            for name in self.BANNED:
                module, attribute = name.split(".")
                stack.enter_context(mock.patch(f"{module}.{attribute}", banned(name)))
            stack.enter_context(mock.patch("builtins.open", watched_open))
            stack.enter_context(mock.patch("io.open", watched_open))
            stack.enter_context(mock.patch("os.open", watched_os_open))
            code, _page, _out, _err = self.run_page()
        return code, written

    def test_building_the_page_opens_no_socket_and_starts_no_process(self) -> None:
        self.make()
        code, _written = self.run_with_everything_banned()
        self.assertEqual(code, 0)
        self.assertTrue(self.out.read_text(encoding="utf-8").startswith("<!doctype html>"))

    def test_the_only_file_written_is_the_one_output_page(self) -> None:
        self.make()
        before = {path.name: path.read_bytes() for path in self.reports.iterdir()}
        code, written = self.run_with_everything_banned()
        self.assertEqual(code, 0)
        self.assertEqual({Path(path).resolve() for path in written}, {self.out.resolve()})
        self.assertEqual({path.name: path.read_bytes() for path in self.reports.iterdir()}, before)
        self.assertEqual(sorted(path.name for path in self.folder.iterdir()), ["out.html", "reports"])

    def test_the_banned_calls_really_are_banned_in_this_test(self) -> None:
        """If the patching did nothing, the two tests above would prove nothing."""
        self.make()
        for name in self.BANNED:
            module, attribute = name.split(".")
            with self.subTest(name=name):
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch(f"{module}.{attribute}", side_effect=OSError("no")))
                    stack.enter_context(mock.patch.object(rp, "build_page", side_effect=lambda *a: getattr(
                        __import__(module), attribute)()))  # fmt: skip
                    with self.assertRaises(OSError):
                        self.run_page()

    def test_the_page_says_it_is_published_with_the_repository(self) -> None:
        """Publication is the owner's decision; he said yes on 22 November 2026, and the page
        says so in its status line, and nowhere that it is not published."""
        code, page = self.page_for()
        self.assertEqual(code, 0)
        status = re.search(r'<p class="status">(.*?)</p>', page, re.S)
        assert status, "no status line"
        text = " ".join(re.sub(r"<[^>]+>", " ", status.group(1)).split())
        self.assertTrue(text.endswith("It is published with the repository."), text)
        self.assertNotIn("not published", " ".join(page.split()))


# The program a watched build runs in a child Python (SHD-268). Three layers watch the build.
# 1. Before the page script is even imported, it adds an audit hook: Python itself then reports
#    every socket made, every name looked up, every process started, every file opened for
#    writing, and every link, rename, copy or removal, however the call is spelled. Each one is
#    written at once to a log the parent reads, so nothing is lost if the build ends early.
#    Anything that is not the one output page is also refused, so a fault cannot do harm while
#    it is caught.
# 2. Some calls raise no audit event: os.mkfifo, os.mknod, and the low-level calls under
#    subprocess (_posixsubprocess.fork_exec, which subprocess._fork_exec is a copy of). They,
#    and every other way of starting a process (os.fork, os.exec*, os.spawn*, os.posix_spawn*,
#    os.system, os.popen, pty.fork, pty.spawn, _winapi.CreateProcess), are replaced by stand-ins
#    that record and refuse.
# 3. A call neither layer knows (a C library reached with ctypes, whose calls are audited only
#    when it is loaded) still leaves its mark on the child: when the build ends, the child asks
#    the kernel whether it has any child process (waiting for one, the children it has already
#    waited for, the way it handles SIGCHLD) and whether a socket is left open. These checks do
#    not depend on anything the build calls. A process that was started, waited for with the
#    signal handling put back, and left no socket open cannot be told from none.
# SHIELD_TEST_ONLY names one layer to test it alone: "standins" or "children" make the audit hook
# let process and ctypes events through (as if Python raised none), and the other of the two
# layers is switched off.
WATCHED_BUILD = r"""
import json, os, signal, sys
root, log_path, out, argv = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
ONLY = os.environ.get("SHIELD_TEST_ONLY", "")
log = os.open(log_path, os.O_WRONLY | os.O_APPEND)
BANNED = ("socket.", "subprocess.", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork",
          "os.forkpty", "os.kill", "os.killpg", "os.link", "os.symlink", "os.rename", "os.remove",
          "os.rmdir", "os.mkdir", "os.truncate", "os.chmod", "os.chown", "os.utime", "os.startfile",
          "shutil.", "pty.", "ctypes.", "webbrowser.", "urllib.", "http.", "ftplib.", "smtplib.",
          "poplib.", "imaplib.", "nntplib.", "telnetlib.", "mmap.", "fcntl.ioctl", "sqlite3.")
LETTING_THROUGH = ("subprocess.", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork",
                   "os.forkpty", "pty.", "ctypes.")
WRITING = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

def note(kind, name, detail):
    os.write(log, (json.dumps({"kind": kind, "name": name, "detail": detail}) + "\n").encode())

def hook(event, args):
    if event == "open":
        path, mode, flags = (list(args) + [None, None, None])[:3]
        if isinstance(path, int):
            return  # An open file handed on, such as os.fdopen of the page's own descriptor.
        writing = (isinstance(mode, str) and bool(set(mode) & set("wax+"))) or bool((flags or 0) & WRITING)
        if writing:
            where = os.path.abspath(os.fsdecode(path))
            note("write", event, where)
            if where != out:
                raise PermissionError("a file other than the page was opened for writing")
    elif event.startswith(BANNED):
        if ONLY and event.startswith(LETTING_THROUGH):
            return  # Testing one layer alone: this event is let through.
        note("banned", event, repr(args)[:300])
        raise PermissionError(event + " is not allowed while the page is built")

def guard(name):
    def refuse(*args, **kwargs):
        note("banned", name, repr(args)[:300])
        raise PermissionError(name + " is not allowed while the page is built")
    return refuse

def socket_fds():
    found = set()
    for fd in os.listdir("/proc/self/fd"):
        try:
            if os.readlink("/proc/self/fd/" + fd).startswith("socket:"):
                found.add(fd)
        except OSError:
            pass
    return found

def child_marks():
    import resource
    used = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (used.ru_maxrss, used.ru_minflt, used.ru_nvcsw, used.ru_utime, used.ru_stime,
            signal.getsignal(signal.SIGCHLD))

sys.addaudithook(hook)
import posix
for name in ("mkfifo", "mknod"):
    setattr(os, name, guard("os." + name))
    setattr(posix, name, guard("os." + name))
if ONLY != "children":
    import pty, subprocess, _posixsubprocess
    for name in ("fork", "forkpty", "system", "popen",
                 "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
                 "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
                 "posix_spawn", "posix_spawnp"):
        if hasattr(os, name):
            setattr(os, name, guard("os." + name))
        if hasattr(posix, name):
            setattr(posix, name, guard("os." + name))
    for module, name in ((subprocess, "_fork_exec"), (_posixsubprocess, "fork_exec"), (pty, "fork"),
                         (pty, "spawn")):  # fmt: skip
        setattr(module, name, guard(module.__name__ + "." + name))
    try:
        import _winapi
    except ImportError:
        pass
    else:
        _winapi.CreateProcess = guard("_winapi.CreateProcess")
before = child_marks(), socket_fds()
sys.path.insert(0, root)
code = None
try:
    if os.environ.get("SHIELD_TEST_EXTRA"):
        try:
            exec(os.environ["SHIELD_TEST_EXTRA"])
        except BaseException:
            pass  # Swallowed on purpose: the hook must still have seen it.
    from demo import results_page
    code = results_page.main(argv)
finally:
    if ONLY != "standins":
        try:
            os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            pass  # No child process: as it should be.
        else:
            note("banned", "child process", "the build left a child process")
        if child_marks() != before[0]:
            note("banned", "child process", "the build waited for a child process or changed SIGCHLD")
        if socket_fds() != before[1]:
            note("banned", "socket", "the build left a socket open")
    note("done", "exit", code)
"""


class WatchedBuildTests(PageTestCase):
    """SHD-268: the page is built in a child Python that Python's own audit hooks watch, so a
    socket, a name lookup, a process or a second file is seen however the call is written."""

    def run_watched(self, extra: str = "", args: list[str] | None = None, out_path: Path | None = None,
                    only: str = "") -> tuple[list[dict[str, Any]], Path]:  # fmt: skip
        """Build the page for RUN in a watched child. Returns what the child recorded and the
        empty folder it ran in. `args` replaces the command line; `out_path` is the one file the
        child may write (self.out unless given). `only` ("standins" or "children") tests that layer of the
        watch alone."""
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        log, cwd = Path(holder.name) / "log.jsonl", Path(holder.name) / "cwd"
        log.write_text("", encoding="utf-8")
        cwd.mkdir()
        out = os.path.abspath(self.out if out_path is None else out_path)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1",
               "SHIELD_TEST_EXTRA": extra, "SHIELD_TEST_ONLY": only}  # fmt: skip
        if args is None:
            args = ["--run-id", RUN, "--reports-dir", str(self.reports), "--out", out]
        command = [sys.executable, "-I", "-B", "-c", WATCHED_BUILD, str(ROOT), str(log), out, *args]
        subprocess.run(command, cwd=cwd, env=env, capture_output=True, timeout=120, check=False)
        records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line]
        return records, cwd

    def test_a_watched_build_opens_no_socket_and_starts_no_process(self) -> None:
        self.make()
        records, _cwd = self.run_watched()
        self.assertEqual([r for r in records if r["kind"] == "banned"], [])
        self.assertEqual([r["detail"] for r in records if r["kind"] == "done"], [0])
        self.assertTrue(self.out.read_text(encoding="utf-8").startswith("<!doctype html>"))

    def test_a_watched_build_writes_only_the_one_output_page(self) -> None:
        self.make()
        before = {path.name: path.read_bytes() for path in self.reports.iterdir()}
        records, cwd = self.run_watched()
        self.assertEqual([r["detail"] for r in records if r["kind"] == "done"], [0])
        self.assertEqual({r["detail"] for r in records if r["kind"] == "write"}, {os.path.abspath(self.out)})
        self.assertEqual([r for r in records if r["kind"] == "banned"], [])
        self.assertEqual({path.name: path.read_bytes() for path in self.reports.iterdir()}, before)
        self.assertEqual(sorted(path.name for path in self.folder.iterdir()), ["out.html", "reports"])
        self.assertEqual(list(cwd.iterdir()), [])

    def test_the_watch_really_sees_each_kind_of_banned_call(self) -> None:
        """If the watch missed a kind of call, the two tests above would prove nothing for it.
        Each call is refused by the watch, so none of them really happens."""
        self.make()
        other = self.folder.parent / f"{self.folder.name}-elsewhere"
        calls = {
            "import socket; socket.create_connection(('127.0.0.1', 9))": "socket.",
            "import _socket; _socket.socket()": "socket.__new__",
            "import socket; socket.getfqdn()": "socket.",
            "import socket; socket.gethostbyname_ex('localhost')": "socket.gethostbyname",
            "import socket; socket.getaddrinfo('localhost', 80)": "socket.getaddrinfo",
            "import socketserver, socket; socketserver.TCPServer(('127.0.0.1', 0), None)": "socket.",
            "import subprocess; subprocess.run(['true'])": "subprocess.Popen",
            "import os; os.system('true')": "os.system",
            "import os; os.popen('true')": "os.popen",
            "import os; os.posix_spawnp('true', ['true'], {})": "os.posix_spawn",
            "import os; os.posix_spawn('/bin/true', ['true'], {})": "os.posix_spawn",
            "import os; os.forkpty()": "os.forkpty",
            "import os; os.fork()": "os.fork",
            "import os; os.spawnlp(os.P_WAIT, 'true', 'true')": "os.spawn",
            "import os; os.execvp('true', ['true'])": "os.exec",
            "import pty; pty.spawn(['true'])": "pty.spawn",
            f"import os; os.link({str(self.out)!r}, {str(other)!r})": "os.link",
            f"import os; os.symlink({str(self.out)!r}, {str(other)!r})": "os.symlink",
            f"import os; os.rename({str(self.out)!r}, {str(other)!r})": "os.rename",
            f"import shutil; shutil.copy({str(self.out)!r}, {str(other)!r})": "shutil.",
            f"import os; os.mkfifo({str(other)!r})": "os.mkfifo",
            "import ctypes; ctypes.CDLL(None)": "ctypes.",
            "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9/')": "urllib.Request",
        }  # fmt: skip
        self.out.write_text("old page", encoding="utf-8")
        for call, event in calls.items():
            with self.subTest(call=call):
                records, _cwd = self.run_watched(call)
                banned = [r["name"] for r in records if r["kind"] == "banned"]
                self.assertTrue(any(name.startswith(event) for name in banned), banned)
                self.assertFalse(other.exists() or other.is_symlink())
        for call in (f"open({str(other)!r}, 'w')", f"import pathlib; pathlib.Path({str(other)!r}).write_text('x')",
                     f"import os; os.open({str(other)!r}, os.O_WRONLY | os.O_CREAT)",
                     "open('second.html', 'w')"):  # fmt: skip
            with self.subTest(call=call):
                records, _cwd = self.run_watched(call)
                written = {r["detail"] for r in records if r["kind"] == "write"}
                self.assertNotEqual(written - {os.path.abspath(self.out)}, set())
                self.assertFalse(other.exists())

    # Every way of starting a process. The low-level calls under subprocess raise no audit event,
    # so the audit hook alone does not see them; the stand-ins and the check of the child's own
    # children (see WATCHED_BUILD) are two more layers. Each layer is tried alone as well.
    LOW_LEVEL_ARGUMENTS = (
        "[b'/bin/true'], [b'/bin/true'], True, (), None, None, -1, -1, -1, -1, -1, -1, r, w, "
        "False, False, -1, None, None, None, -1, None, False"
    )  # The 23 arguments _posixsubprocess.fork_exec takes in Python 3.12.
    FORKS = "pid = os.fork()\nif pid == 0:\n    os._exit(0)\n"
    OS_STARTERS = ("fork", "forkpty", "system", "popen", "execl", "execle", "execlp", "execlpe", "execv",
                   "execve", "execvp", "execvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv",
                   "spawnve", "spawnvp", "spawnvpe", "posix_spawn", "posix_spawnp")  # fmt: skip

    def starting_routes(self) -> dict[str, tuple[str, str]]:
        """Code that starts a process by a route Python's audit hook does not report, with the
        name the stand-ins record for it."""
        low = "import os, subprocess, _posixsubprocess\nr, w = os.pipe()\n"
        return {
            "subprocess._fork_exec": (low + f"subprocess._fork_exec({self.LOW_LEVEL_ARGUMENTS})",
                                      "subprocess._fork_exec"),
            "_posixsubprocess.fork_exec": (low + f"_posixsubprocess.fork_exec({self.LOW_LEVEL_ARGUMENTS})",
                                           "_posixsubprocess.fork_exec"),
            "os.fork, then os._exit in the child": ("import os\n" + self.FORKS, "os.fork"),
            "posix.fork, then os._exit in the child": (
                "import os, posix\n" + self.FORKS.replace("os.fork", "posix.fork"), "os.fork"),
            "a double fork": ("import os\nif os.fork() == 0:\n    os.fork()\n    os._exit(0)\n", "os.fork"),
            "pty.fork": ("import pty\npty.fork()", "pty.fork"),
            **{f"os.{name}": (f"import os\nos.{name}()", f"os.{name}") for name in self.OS_STARTERS},
        }  # fmt: skip

    def test_the_watch_sees_a_process_started_by_a_call_python_does_not_audit(self) -> None:
        """subprocess._fork_exec and _posixsubprocess.fork_exec (under subprocess.Popen) raise no
        audit event. With the audit hook let through, the stand-ins alone must see each route, and
        with all the layers on, each must be seen before any process is started."""
        self.make()
        for name, (code, expected) in self.starting_routes().items():
            for only in ("standins", ""):
                with self.subTest(route=name, layers=only or "all"):
                    records, _cwd = self.run_watched(code, only=only)
                    banned = [r["name"] for r in records if r["kind"] == "banned"]
                    self.assertIn(expected, banned)
                    self.assertEqual([r["detail"] for r in records if r["kind"] == "done"], [0])

    def test_the_watch_sees_a_child_process_whatever_started_it_and_whether_or_not_it_was_waited_for(self) -> None:
        """The last layer asks the kernel, so it sees a child started by a call nothing replaced
        and nothing audited: the low-level calls under subprocess, os.fork, a libc fork or system
        called through ctypes, and one the build waited for, or whose end it hid by ignoring SIGCHLD."""
        self.make()
        low = "import os, signal, subprocess, _posixsubprocess\nr, w = os.pipe()\n"
        call = f"subprocess._fork_exec({self.LOW_LEVEL_ARGUMENTS})"
        libc = "import ctypes, os\nlibc = ctypes.CDLL(None)\n"
        ignore = "import os, signal\nsignal.signal(signal.SIGCHLD, signal.SIG_IGN)\n"
        routes = {
            "subprocess._fork_exec": low + f"pid = {call}\n",
            "_posixsubprocess.fork_exec": low + f"pid = _posixsubprocess.fork_exec({self.LOW_LEVEL_ARGUMENTS})\n",
            "subprocess._fork_exec, waited for": low + f"pid = {call}\nos.waitpid(pid, 0)\n",
            "subprocess._fork_exec, SIGCHLD ignored": low + "signal.signal(signal.SIGCHLD, signal.SIG_IGN)\n"
                                                      + f"pid = {call}\n",
            "os.fork": "import os\n" + self.FORKS,
            "os.fork, waited for": "import os\n" + self.FORKS + "os.waitpid(pid, 0)\n",
            "os.fork, SIGCHLD ignored": ignore + self.FORKS,
            "a double fork": "import os\nif os.fork() == 0:\n    os.fork()\n    os._exit(0)\n",
            "os.posix_spawn": "import os\nos.posix_spawn('/bin/true', ['true'], {})\n",
            "os.system": "import os\nos.system('true')\n",
            "libc fork through ctypes": libc + "if libc.fork() == 0:\n    os._exit(0)\n",
            "libc system through ctypes": libc + "libc.system(b'true')\n",
        }  # fmt: skip
        for name, code in routes.items():
            with self.subTest(route=name, layers="children"):
                records, _cwd = self.run_watched(code, only="children")
                self.assertIn("child process", [r["name"] for r in records if r["kind"] == "banned"])
        # With all the layers on, the ctypes routes are refused as soon as the C library is loaded.
        for name in ("libc fork through ctypes", "libc system through ctypes"):
            with self.subTest(route=name, layers="all"):
                records, _cwd = self.run_watched(routes[name])
                self.assertTrue(any(r["name"].startswith("ctypes.") for r in records if r["kind"] == "banned"))

    def test_the_watch_sees_a_socket_left_open_that_python_did_not_audit(self) -> None:
        """_socket.socketpair raises no audit event (it is not a network socket, but the same is
        true of any socket made without one), so the end of the build also looks for a socket."""
        self.make()
        records, _cwd = self.run_watched("import _socket\nglobals()['keep'] = _socket.socketpair()\n")
        self.assertIn("socket", [r["name"] for r in records if r["kind"] == "banned"])

    # The tests above watch a build with every results file there and well formed. The three
    # below watch the build again on every other path the script can take: each way a results
    # file can be missing, unreadable or refused, each way the files can disagree, and each way
    # the command line or the output can be refused.

    def fresh_run(self, over: dict[str, Any] | None = None,
                  mutate: Callable[[dict[str, Any]], None] | None = None) -> None:  # fmt: skip
        """A reports folder and an output page of its own, with every file of one good run
        (changed as asked), so each path of the build starts clean."""
        self.reports = Path(tempfile.mkdtemp(dir=self.folder))
        self.out = self.folder / f"{self.reports.name}.html"
        self.make(over, mutate)

    def assert_clean_build(self, records: list[dict[str, Any]], cwd: Path, code: int | None,
                           out_path: Path | None = None, written: bool = True) -> None:  # fmt: skip
        """No socket, no name lookup, no process; the build ended with `code`; the only file
        opened for writing was the one output page (or none); nothing was left where it ran."""
        self.assertEqual([r for r in records if r["kind"] == "banned"], [])
        self.assertEqual([r["detail"] for r in records if r["kind"] == "done"], [code])
        out = os.path.abspath(self.out if out_path is None else out_path)
        self.assertEqual({r["detail"] for r in records if r["kind"] == "write"}, {out} if written else set())
        self.assertEqual(list(cwd.iterdir()), [])

    def test_a_watched_build_with_a_results_file_missing_empty_unreadable_or_not_json_is_clean(self) -> None:
        """Each results file in turn, and then all of them at once, is made missing, empty,
        unreadable or not JSON. The page still says why, and the build starts no process and
        opens no socket on any of those paths."""
        spoil: dict[str, Callable[[Path], Any]] = {
            "is missing": lambda path: path.unlink(),
            "is empty": lambda path: path.write_bytes(b""),
            "is not valid JSON": lambda path: path.write_text("{not json", encoding="utf-8"),
            "could not be read (PermissionError)": lambda path: path.chmod(0),
        }
        keys = [*rp.POINT_KEYS, *rp.OBSERVATION_KEYS]
        for problem, change in spoil.items():
            for chosen in [*([key] for key in keys), keys]:
                with self.subTest(problem=problem, files=chosen):
                    if problem.startswith("could not be read") and os.geteuid() == 0:
                        self.skipTest("root can read a file whatever its mode")
                    self.fresh_run()
                    paths = [self.reports / f"demo-{RUN}-{key}.json" for key in chosen]
                    try:
                        for path in paths:
                            change(path)
                        records, cwd = self.run_watched()
                    finally:
                        for path in paths:
                            if path.exists():
                                path.chmod(0o644)
                    self.assert_clean_build(records, cwd, 1 if set(chosen) & set(rp.POINT_KEYS) else 0)
                    self.assertIn(problem, self.out.read_text(encoding="utf-8"))

    def test_a_watched_build_is_clean_on_every_other_path_through_the_results_files(self) -> None:
        """Every other way the script can refuse a file, find the files disagree, or judge a
        point not met or not judged at all."""
        files, another_run = make_files(), make_files("ffffff")

        def on_disk(make: Callable[[Path], Any]) -> Callable[[Path], Any]:
            def change(reports: Path) -> None:
                path = reports / f"demo-{RUN}-sealed.json"
                path.unlink()
                make(path)
            return change

        def unsearchable(reports: Path) -> None:
            if os.geteuid() == 0:
                self.skipTest("root can look in a folder whatever its mode")
            reports.chmod(0o600)

        too_large = '{"schema_version": 1, "padding": "' + "x" * (8 * 1024 * 1024) + '"}'
        judged = "from demo import results_page as r\ndef fail(source):\n    raise RuntimeError('a test fault')\n"
        # name: (over, mutate, change on disk, code run in the child first, exit code, what the page says)
        cases: dict[str, tuple[Any, Any, Any, str, int, str | None]] = {
            "a symbolic link": (None, None, on_disk(lambda path: path.symlink_to(path.with_name("elsewhere.json"))),
                                "", 1, "is a symbolic link, so it is not read"),
            "a folder": (None, None, on_disk(lambda path: path.mkdir()), "", 1, "is not an ordinary file"),
            "a named pipe": (None, None, on_disk(os.mkfifo), "", 1, "is not an ordinary file"),
            "the reports folder cannot be searched": (None, None, unsearchable, "", 1,
                                                      "could not be looked at (PermissionError)"),
            "too large": ({"sealed": too_large}, None, None, "", 1, "is too large to be a results file"),
            "not a results object": ({"sealed": "[]"}, None, None, "", 1, "is not a results file"),
            "a repeated key": ({"sealed": '{"schema_version": 1, "schema_version": 1}'}, None, None, "", 1,
                               "has a repeated key in one of its objects"),
            "an older results format": (None, lambda f: f["sealed"].update(schema_version=0), None, "", 1,
                                        "is not in the results format this page reads"),
            "a tool version in a form it does not read": (None, lambda f: f["sealed"].update(tool_version=5), None,
                                                          "", 1, "records its tool version in a form"),
            "a watch file as a case": ({"sealed": files["midrun"]}, None, None, "", 1,
                                       "is a watch results file, not a case"),
            "a case file as the watch": ({"midrun": files["sealed"]}, None, None, "", 1,
                                         "is not a watch results file"),
            "another run's file": ({"sealed": another_run["sealed"]}, None, None, "", 1,
                                   "does not belong to demonstration run"),
            "a kill switch that names another container": (
                None, lambda f: f["midrun"]["kill"].update(container=container_name("midrun", "ffffff")), None,
                "", 1, "the kill switch names another container"),
            "another Witness": (None, MixedRunTests.another_instance("sealed"), None, "", 1,
                                "does not name the same Witness"),
            "an observation with another Witness": (None, MixedRunTests.another_instance("socket"), None, "", 0,
                                                    "does not name the same Witness"),
            "no one Witness": (None, lambda f: f["sealed"].update(witness_health_after=None), None, "", 1,
                               "does not record one Witness"),
            "only observations, which disagree": ({"sealed": None, "open": None, "midrun": None},
                                                  MixedRunTests.another_instance("socket"), None, "", 1,
                                                  "does not name the same Witness"),
            "another tool version": (None, versioned(sealed="0.2.0"), None, "", 1,
                                     "does not record the same tool version"),
            "an observation with another tool version": (None, versioned(socket="0.2.0"), None, "", 0,
                                                         "does not record the same tool version"),
            "both proxy files name one proxy": ({"proxy-open": files["proxy-allow"]}, None, None, "", 0,
                                                "names the same proxy"),
            "a sealed check that leaks": (None, lambda f: set_check(f["sealed"], 0, verdict=LEAK), None, "", 1, None),
            "checks that are not a list": (None, lambda f: f["sealed"].update(checks="x"), None, "", 1, None),
            "checks that are not checks": (None, lambda f: f["open"].update(checks=[1]), None, "", 1, None),
            "a timeline that is not a list": (None, lambda f: f["midrun"].update(timeline="x"), None, "", 1, None),
            "a kill section that is not an object": (None, lambda f: f["midrun"].update(kill="x"), None, "", 1, None),
            "point 1 cannot be judged": (None, None, None, judged + "r.sealed_point = fail", 1,
                                         "It could not be judged (RuntimeError)."),
            "point 2 cannot be judged": (None, None, None, judged + "r.open_point = fail", 1,
                                         "It could not be judged (RuntimeError)."),
            "point 3 cannot be judged": (None, None, None, judged + "r.midrun_point = fail", 1,
                                         "It could not be judged (RuntimeError)."),
        }  # fmt: skip
        for name, (over, mutate, change, extra, code, says) in cases.items():
            with self.subTest(name):
                self.fresh_run(over, mutate)
                try:
                    if change is not None:
                        change(self.reports)
                    records, cwd = self.run_watched(extra)
                finally:
                    self.reports.chmod(0o755)
                self.assert_clean_build(records, cwd, code)
                page = self.out.read_text(encoding="utf-8")
                self.assertIn(says or "<!doctype html>", page)
                self.assertFalse((self.reports / "elsewhere.json").exists())

    def test_a_watched_build_is_clean_on_every_path_of_the_command_line_and_the_output(self) -> None:
        """Every way the run id, the options or the output can be refused, and a reports folder
        that is not there."""
        self.make()
        good, out = ["--run-id", RUN, "--reports-dir", str(self.reports)], str(self.out)
        link, target = self.folder / "link.html", self.folder / "target.html"
        link.symlink_to(target)
        a_folder, pipe = self.folder / "a-folder.html", self.folder / "pipe.html"
        a_folder.mkdir()
        os.mkfifo(pipe)
        nowhere = self.folder / "no-such-folder" / "page.html"
        # name: (command line, the one file it may write, exit code (None when it exits by
        # SystemExit, as --help does), whether it opens that file for writing)
        cases: dict[str, tuple[list[str], Path | None, int | None, bool]] = {
            "a run id that is refused": (["--run-id", "ABC123", "--reports-dir", str(self.reports), "--out", out],
                                         None, 2, False),
            "a run id with a path in it": (["--run-id", "../ab12", "--out", out], None, 2, False),
            "no run id": (["--reports-dir", str(self.reports), "--out", out], None, 2, False),
            "an option it does not know": ([*good, "--out", out, "--publish"], None, 2, False),
            "an option with no value": ([*good, "--out"], None, 2, False),
            "--version": (["--version"], None, None, False),
            "--help": (["--help"], None, None, False),
            "the output is a symbolic link": ([*good, "--out", str(link)], link, 2, False),
            "the output is a folder": ([*good, "--out", str(a_folder)], a_folder, 2, True),
            "the output is a named pipe": ([*good, "--out", str(pipe)], pipe, 2, True),
            "the output's folder is missing": ([*good, "--out", str(nowhere)], nowhere, 2, True),
            "the reports folder is missing": (["--run-id", RUN, "--reports-dir", str(self.folder / "none"),
                                               "--out", out], None, 1, True),
            "the default reports folder, not there": (["--run-id", RUN, "--out", out], None, 1, True),
            "a run with no files": (["--run-id", "ffffff", "--reports-dir", str(self.reports), "--out", out],
                                    None, 1, True),
        }  # fmt: skip
        for name, (args, out_path, code, written) in cases.items():
            with self.subTest(name):
                if self.out.exists():
                    self.out.unlink()
                records, cwd = self.run_watched(args=args, out_path=out_path)
                self.assert_clean_build(records, cwd, code, out_path, written)
                self.assertFalse(target.exists() or nowhere.parent.exists())
                self.assertTrue(a_folder.is_dir() and not any(a_folder.iterdir()))
                self.assertEqual(self.out.exists(), out_path is None and written)


# ---------------------------------------------------------------------------
# Decision D55: the tool version on the results page, and the run tied by it
# ---------------------------------------------------------------------------


def versioned(version: Any = "0.1.0", **others: Any) -> Callable[[dict[str, Any]], None]:
    """Every file records `version`, except those named in `others` (MISSING for no field)."""

    def change(files: dict[str, Any]) -> None:
        for key, data in files.items():
            value = others.get(key.replace("-", "_"), version)
            data.pop("tool_version", None)
            if value is not MISSING:
                data["tool_version"] = value

    return change


MISSING = object()


def results_line(page: str) -> str:
    found = re.search(r"<li>Results files: (.*?)</li>", page)
    assert found, "no results files line"
    return found.group(1)


class ToolVersionPageTests(PageTestCase):
    def test_the_version_is_shown_in_the_results_files_line(self) -> None:
        code, page = self.page_for(mutate=versioned())
        self.assertEqual(code, 0)
        self.assertEqual(statuses(page), {1: "met", 2: "met", 3: "met", 4: "not tested"})
        self.assertEqual(results_line(page), "tool S.H.I.E.L.D, results format version 1, tool "
                         "version 0.1.0.")  # fmt: skip
        self.assertNotIn("record no tool version", page)

    def test_files_that_record_no_version_say_so(self) -> None:
        # Every run before D55: no file records one, and they still tie together.
        code, page = self.page_for()
        self.assertEqual(code, 0)
        self.assertEqual(results_line(page), "tool S.H.I.E.L.D, results format version 1. The files "
                         "record no tool version.")  # fmt: skip
        self.assertNotIn("Not shown</span>: the file", page)

    def test_files_that_disagree_on_the_version_are_not_shown(self) -> None:
        cases = {
            "sealed has another version": versioned(sealed="0.2.0"),
            "open records none": versioned(open=MISSING),
            "the mid-run file has another version": versioned(midrun="0.2.0"),
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                code, page = self.page_for(mutate=change)
                self.assertEqual(code, 1)
                # The page cannot tell which file is from the run, so none of them is shown.
                self.assertEqual(statuses(page), {1: "not shown", 2: "not shown", 3: "not shown",
                                                  4: "not tested"})  # fmt: skip
                # Each of the 7 files says so in the files read; the 3 points and 4 observations too.
                self.assertEqual(page.count("does not record the same tool version as the other files "
                                            "of this run"), 7 + 3 + 4)  # fmt: skip
                self.assertIn("Files that do not record the same tool version as the others are not "
                              "shown", results_line(page))  # fmt: skip

    def test_an_observation_with_another_version_is_not_shown_and_changes_no_point(self) -> None:
        # Another version, or none beside files that record one (an older file copied in).
        for key, other in [(key, other) for key in OBSERVATION_KEYS for other in ("0.2.0", MISSING)]:
            with self.subTest(key=key, other=repr(other)):
                code, page = self.page_for(mutate=versioned(**{key.replace("-", "_"): other}))
                self.assertEqual(code, 0)
                self.assertEqual(statuses(page), {1: "met", 2: "met", 3: "met", 4: "not tested"})
                self.assertEqual(page.count("Not shown</span>: the file does not record the same tool "
                                            "version"), 1)  # fmt: skip
                self.assertTrue(results_line(page).startswith("tool S.H.I.E.L.D, results format "
                                                              "version 1, tool version 0.1.0."))  # fmt: skip
        # With no file for points 1 to 3, the observations must agree with each other.
        no_points = {key: None for key in ("sealed", "open", "midrun")}
        _code, page = self.page_for(no_points, mutate=versioned(socket="0.2.0"))
        self.assertEqual(page.count("Not shown</span>: the file does not record the same tool version"), 4)

    def test_a_version_in_a_form_the_page_does_not_read_is_not_shown(self) -> None:
        for value in (5, None, [], "", "<b>1</b>", "1" * 33, "0.1.0 "):
            with self.subTest(value=repr(value)):
                code, page = self.page_for(mutate=versioned(sealed=value))
                self.assertEqual(code, 1)
                self.assertEqual(statuses(page)[1], "not shown")
                self.assertEqual(statuses(page)[2], "met")
                self.assertIn("The sealed results file records its tool version in a form this page "
                              "does not read, so it cannot be tied to this run.", page)  # fmt: skip
                self.assertNotIn("<b>1</b>", page)

    def test_the_version_flag(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as raised:  # fmt: skip
            rp.main(["--version"])
        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(out.getvalue(), "S.H.I.E.L.D 0.1.0\n")
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
