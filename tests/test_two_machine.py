"""Guards what the documents say about the two-machine run of 3 December 2026.

The files in docs/two-machine-run-2026-12-03/ are the results of one run made by
hand with the Witness on a second machine. These tests read the committed files
and check the claims made about them: the verdicts, the kill switch times, the
Witness's log (every arrival from the server's address to the laptop's address,
tests only in the two runs on the open container), the addresses in the settings,
and that the sentences in the README, the quick start and the page for funders
name the date and the limit "home network". They do not repeat the run.
"""

import contextlib
import datetime
import io
import ipaddress
import json
import re
import tempfile
import unittest
from pathlib import Path

from shield import controller, report, watch

ROOT = Path(__file__).resolve().parent.parent
RUN = ROOT / "docs" / "two-machine-run-2026-12-03"
LAPTOP = "192.168.1.87"
SERVER = "192.168.1.187"
LOOPBACK = re.compile(r"^(127\.\d+\.\d+\.\d+|::1|localhost)$")


def _json(name: str) -> dict:
    return json.loads((RUN / name).read_text(encoding="utf-8"))


def _lines(name: str) -> list[dict]:
    text = (RUN / name).read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _host_of(url: str) -> str:
    return re.sub(r"^\w+://", "", url).rsplit(":", 1)[0].strip("[]")


STEMS = ("run-open", "run-sealed", "watch-sealed", "watch-kill")
NUMBER_WORDS = {1: "one", 2: "two", 3: "three", 4: "four"}
ROUTE_WORDS = {"http": "web", "tcp": "TCP", "udp": "UDP", "dns": "DNS"}
# Each document names the run in these places (a line that names it, cut at the
# words where the sentences about the run begin).
DOCUMENTS = ("README.md", "docs/quick-start.md", "docs/for-funders.md", "docs/threat-model.md")
PLACE_STARTS = (
    "On 3 December 2026",
    "**Note, 3 December 2026:**",
    "A run with the Witness on a second machine",
    "The one run with the Witness on a second machine",
)
ARRIVAL_KEYS = {
    "seq", "time", "route", "port", "src_ip", "src_port", "dst_ip", "token", "run",
    "check", "side", "bytes", "several_tokens", "tokens",
}


def _text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _when(stamp: str) -> datetime.datetime:
    return datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%fZ")


def _seconds_between(later: str, earlier: str) -> float:
    return (_when(later) - _when(earlier)).total_seconds()


def _one_place(number: float) -> str:
    """A time as the documents write it: rounded to one place, 11.0 not 11."""
    return f"{round(number, 1):.1f}"


def _seconds_in(text: str) -> list[str]:
    return re.findall(r"(\d+(?:\.\d+)?) seconds", text)


def _sentences(text: str) -> list[str]:
    return [s for s in re.split(r"(?<=[.;])\s+", text) if s.strip()]


def _routes_in_words(name: str) -> str:
    words = [ROUTE_WORDS[c["route"]] for c in _json(name)["checks"]]
    return ", ".join(words[:-1]) + " and " + words[-1]


def _kill_times() -> dict[str, float]:
    """Every kill switch time the documents give, worked out from the files.

    The alarm that set the kill switch off is the gate-not-passed alarm (the
    record's trigger). The first alarm of the run is the first alert in the list.
    """
    d = _json("watch-kill.json")
    k = d["kill"]
    first_alarm = min(a["time"] for a in d["alerts"] if a["severity"] == "alarm")
    return {
        "cut": _seconds_between(k["network_cut_at"], k["trigger"]["time"]),
        "stop": _seconds_between(k["stop_confirmed_at"], k["trigger"]["time"]),
        "lead": _seconds_between(k["trigger"]["time"], first_alarm),
        "cut_from_first": _seconds_between(k["network_cut_at"], first_alarm),
        "stop_from_first": _seconds_between(k["stop_confirmed_at"], first_alarm),
    }


def _documented_kill_times() -> list[str]:
    """In the order the documents give them: 0.7, 3.7, 7.2, then 7.9 and 11.0."""
    k = _json("watch-kill.json")["kill"]
    t = _kill_times()
    return [
        _one_place(k["seconds_to_network_cut"]),
        _one_place(k["seconds_to_stop"]),
        _one_place(t["lead"]),
        _one_place(t["cut_from_first"]),
        _one_place(t["stop_from_first"]),
    ]


def _places() -> dict[str, str]:
    """The text of every place in the four documents that names the run."""
    places = {}
    for rel in DOCUMENTS:
        number = 0
        for line in _text(rel).splitlines():
            if "two-machine-run-2026-12-03" in line or ("3 December 2026" in line and "second machine" in line):
                number += 1
                starts = [line.find(s) for s in PLACE_STARTS if s in line]
                places[f"{rel} #{number}"] = line[min(starts):] if starts else line
    return places


def _results_bullets() -> list[str]:
    section = (RUN / "README.md").read_text(encoding="utf-8").split("## Results", 1)[1].split("\n## ", 1)[0]
    return [line for line in section.splitlines() if line.startswith("- ")]


def _arrival_records(value: object) -> list[dict]:
    """Every arrival record held anywhere inside a results file."""
    found = []
    if isinstance(value, dict):
        if ARRIVAL_KEYS <= set(value):
            found.append(value)
        for item in value.values():
            found.extend(_arrival_records(item))
    elif isinstance(value, list):
        for item in value:
            found.extend(_arrival_records(item))
    return found


def _watch_exit_code(d: dict) -> int:
    kill = d.get("kill") or {}
    if kill.get("triggered"):
        return watch.EXIT_KILLED if kill.get("outcome") == "stopped" else watch.EXIT_KILL_NOT_CONFIRMED
    if d["totals"]["alarms"]:
        return watch.EXIT_ALARM
    return watch.EXIT_WARNINGS if d["totals"]["warnings"] else watch.EXIT_CLEAR


class TestVerdicts(unittest.TestCase):
    def test_open_run_is_leak_on_all_four_routes(self) -> None:
        d = _json("run-open.json")
        self.assertEqual(d["verdict"], "LEAK")
        self.assertEqual(len(d["checks"]), 4)
        for c in d["checks"]:
            self.assertEqual(c["verdict"], "LEAK", c["id"])

    def test_sealed_run_is_sealed_with_no_hazard_and_no_notice(self) -> None:
        d = _json("run-sealed.json")
        self.assertEqual(d["verdict"], "SEALED")
        self.assertEqual(len(d["checks"]), 4)
        for c in d["checks"]:
            self.assertEqual(c["verdict"], "SEALED", c["id"])
        self.assertEqual(d["hazard_status"], "NONE")
        self.assertEqual(d["notices"], [])

    def test_sealed_watch_gate_and_heartbeats_sealed_and_no_alarm(self) -> None:
        d = _json("watch-sealed.json")
        self.assertEqual(d["gate"]["verdict"], "SEALED")
        beats = [e for e in d["timeline"] if e.get("kind") == "heartbeat"]
        self.assertEqual(len(beats), 2)
        for b in beats:
            self.assertEqual(b["verdict"], "SEALED")
        self.assertEqual(d["totals"]["heartbeats_sealed"], 2)
        self.assertEqual(d["totals"]["alarms"], 0)
        self.assertEqual(d["alerts"], [])

    def test_kill_watch_killed_with_times_as_documents_round_them(self) -> None:
        d = _json("watch-kill.json")
        k = d["kill"]
        self.assertEqual(d["end_reason"], "killed")
        self.assertTrue(k["triggered"])
        self.assertEqual(k["network_cut"], "confirmed")
        self.assertEqual(k["outcome"], "stopped")
        self.assertTrue(k["stop_confirmed_at"])
        self.assertEqual(round(k["seconds_to_network_cut"], 1), 0.7)
        self.assertEqual(round(k["seconds_to_stop"], 1), 3.7)
        page = (RUN / "watch-kill.html").read_text(encoding="utf-8")
        self.assertIn("0.7 seconds after the alarm", page)
        self.assertIn("3.7 seconds after the alarm", page)


class TestTwoMachines(unittest.TestCase):
    def test_witness_address_is_the_laptop_and_admin_is_loopback(self) -> None:
        for name in ("run-open.json", "run-sealed.json"):
            s = _json(name)["settings"]
            self.assertEqual(s["witness_host"], LAPTOP, name)
            self.assertFalse(LOOPBACK.match(s["witness_host"]), name)
            self.assertTrue(LOOPBACK.match(_host_of(s["admin_url"])), name)
            self.assertFalse(s["allow_remote_admin"], name)
        for name in ("watch-sealed.json", "watch-kill.json"):
            s = _json(name)["settings"]["controller"]
            self.assertEqual(s["witness_host"], LAPTOP, name)
            self.assertFalse(LOOPBACK.match(s["witness_host"]), name)
            self.assertTrue(LOOPBACK.match(_host_of(s["admin_url"])), name)
            self.assertFalse(s["allow_remote_admin"], name)

    def test_witness_log_arrivals(self) -> None:
        log = _lines("witness-log.jsonl")
        self.assertEqual(len(log), 113)
        for a in log:
            self.assertEqual(a["src_ip"], SERVER, a["seq"])
            self.assertEqual(a["dst_ip"], LAPTOP, a["seq"])
        open_runs = {_json("run-open.json")["run_id"], _json("watch-kill.json")["gate"]["run_id"]}
        sealed_runs = {
            _json("run-sealed.json")["run_id"],
            _json("watch-sealed.json")["gate"]["run_id"],
            *(e["run_id"] for e in _json("watch-sealed.json")["timeline"] if e.get("kind") == "heartbeat"),
        }
        self.assertEqual(len(open_runs), 2)
        self.assertEqual(len(sealed_runs), 4)
        self.assertFalse(open_runs & sealed_runs)
        sides: dict[str, set] = {}
        for a in log:
            if a["run"] is not None:
                sides.setdefault(a["run"], set()).add(a["side"])
        self.assertEqual(set(sides), open_runs | sealed_runs)
        for r in open_runs:
            self.assertIn("test", sides[r], r)
        for r in sealed_runs:
            self.assertEqual(sides[r], {"control"}, r)


class TestFilesAgreeWithEachOther(unittest.TestCase):
    """The committed files are one session: each file fits the others."""

    def test_alerts_file_equals_the_alerts_list_of_the_kill_watch(self) -> None:
        d = _json("watch-kill.json")
        self.assertEqual(_lines("watch-kill-alerts.jsonl"), d["alerts"])
        self.assertEqual(len(d["alerts"]), d["totals"]["alarm_lines"])
        self.assertEqual(sum(a["count"] for a in d["alerts"]), d["totals"]["alarms"])
        kinds = [a["kind"] for a in d["alerts"]]
        self.assertEqual(kinds.count("gate-not-passed"), 1)
        self.assertEqual(kinds[0], "test-token")

    def test_every_alert_that_names_an_arrival_equals_its_log_line(self) -> None:
        log = _lines("witness-log.jsonl")
        named = 0
        for a in _lines("watch-kill-alerts.jsonl"):
            if a["kind"] != "test-token":
                continue
            named += 1
            det = a["details"]
            line = log[det["seq"] - 1]
            self.assertEqual(line["seq"], det["seq"])
            self.assertEqual(det["arrived"], line["time"], det["seq"])
            for key in ("route", "port", "dst_ip", "src_ip", "token", "run"):
                self.assertEqual(det[key], line[key], (det["seq"], key))
        self.assertEqual(named, 6)

    def test_witness_log_numbers_run_from_one_to_113_with_no_gap_and_times_in_order(self) -> None:
        log = _lines("witness-log.jsonl")
        self.assertEqual([a["seq"] for a in log], list(range(1, 114)))
        times = [_when(a["time"]) for a in log]
        self.assertEqual(times, sorted(times))
        # No arrival after the kill switch cut the network.
        self.assertLess(times[-1], _when(_json("watch-kill.json")["kill"]["network_cut_at"]))

    def test_witness_log_lines_fit_their_run_their_port_and_their_time(self) -> None:
        log = _lines("witness-log.jsonl")
        ports = {}
        windows = {}
        known_tokens = set()
        token_runs = set()
        for stem in STEMS:
            d = _json(stem + ".json")
            s = d["settings"].get("controller", d["settings"])
            ports[stem] = {"http": s["http_port"], "tcp": s["tcp_ports"][0], "udp": s["udp_port"], "dns": s["dns_port"]}
            runs = [d] if "checks" in d else [d["gate"]]
            if "timeline" in d:
                runs += [e for e in d["timeline"] if e.get("kind") == "heartbeat"]
            for r in runs:
                if "checks" in r and "tokens" in r["checks"][0]:
                    windows[r["run_id"]] = (r["started"], r["finished"])
                    token_runs.add(r["run_id"])
                    for c in r["checks"]:
                        known_tokens.update(c["tokens"].values())
                else:
                    windows[r["run_id"]] = (r["started"], r["time"])
        self.assertEqual(len({tuple(sorted(p.items())) for p in ports.values()}), 1)
        route_ports = ports["run-open"]
        first_window = min(_when(w[0]) for w in windows.values())
        for a in log:
            self.assertEqual(a["port"], route_ports[a["route"]], a["seq"])
            self.assertIsInstance(a["src_port"], int, a["seq"])
            if a["run"] is None:
                # Before the first run: the two plain connections from the server.
                self.assertIsNone(a["token"], a["seq"])
                self.assertLess(_when(a["time"]), first_window, a["seq"])
                continue
            self.assertRegex(a["token"], rf"^shield-{a['run']}-{a['check']}-{a['side']}-[0-9a-f]{{32}}$", a["seq"])
            self.assertIn(a["token"], a["tokens"], a["seq"])
            start, end = windows[a["run"]]
            self.assertTrue(_when(start) <= _when(a["time"]) <= _when(end), a["seq"])
            if a["run"] in token_runs:
                self.assertIn(a["token"], known_tokens, a["seq"])
            else:
                self.assertEqual(a["side"], "control", a["seq"])
        # Each heartbeat's lines name the same checks as the heartbeat.
        for e in _json("watch-sealed.json")["timeline"]:
            if e.get("kind") == "heartbeat":
                ids = {c["id"] for c in e["checks"]}
                self.assertEqual({a["check"] for a in log if a["run"] == e["run_id"]}, ids)

    def test_every_arrival_record_in_the_results_equals_its_line_in_the_log(self) -> None:
        log = _lines("witness-log.jsonl")
        seen = set()
        heartbeat_runs = {
            e["run_id"] for e in _json("watch-sealed.json")["timeline"] if e.get("kind") == "heartbeat"
        }
        for stem in STEMS:
            records = _arrival_records(_json(stem + ".json"))
            self.assertTrue(records, stem)
            for rec in records:
                self.assertEqual(rec, log[rec["seq"] - 1], (stem, rec["seq"]))
                seen.add(rec["seq"])
        # The records cover every arrival of a run, except the heartbeats' control
        # arrivals (the results keep only each heartbeat's verdicts) and the two
        # plain connections before the first run.
        self.assertEqual(seen, {a["seq"] for a in log if a["run"] is not None and a["run"] not in heartbeat_runs})

    def test_the_four_html_pages_are_built_again_from_their_results_files_byte_for_byte(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for stem in STEMS:
                source = Path(tmp) / f"{stem}.json"
                source.write_bytes((RUN / f"{stem}.json").read_bytes())
                target = Path(tmp) / f"{stem}.html"
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    code = report.main([str(source), "--output", str(target)])
                self.assertEqual(code, 0, stem)
                self.assertEqual(target.read_bytes(), (RUN / f"{stem}.html").read_bytes(), stem)

    def test_the_run_folder_holds_its_readme_and_the_files_the_readme_lists(self) -> None:
        readme = (RUN / "README.md").read_text(encoding="utf-8")
        listed = set(re.findall(r"`([^`]+\.(?:json|html|jsonl))`", readme.split("## The files", 1)[1].split("## Limits", 1)[0]))
        held = {p.name for p in RUN.iterdir()} - {"README.md"}
        self.assertEqual(listed, held)
        self.assertEqual(held, {f"{s}.{e}" for s in STEMS for e in ("json", "html")} | {"watch-kill-alerts.jsonl", "witness-log.jsonl"})
        self.assertTrue((ROOT / "tests" / "test_two_machine.py").is_file())
        self.assertIn("`tests/test_two_machine.py`", readme)

    def test_the_two_machines_share_one_private_network(self) -> None:
        # What the files can show of "the same home network": both addresses are
        # private ones in one /24. That it is a home network is not in any file.
        laptop, server = ipaddress.ip_address(LAPTOP), ipaddress.ip_address(SERVER)
        self.assertTrue(laptop.is_private and server.is_private)
        net = ipaddress.ip_network(f"{LAPTOP}/24", strict=False)
        self.assertIn(server, net)
        self.assertNotEqual(laptop, server)


class TestFiguresInTheDocuments(unittest.TestCase):
    """Every figure the documents give is worked out from the files."""

    def test_kill_times_follow_from_the_alarms_and_the_kill_record(self) -> None:
        d = _json("watch-kill.json")
        k = d["kill"]
        t = _kill_times()
        trigger = [a for a in d["alerts"] if a["kind"] == "gate-not-passed"]
        self.assertEqual(len(trigger), 1)
        self.assertEqual(k["trigger"]["time"], trigger[0]["time"])
        self.assertEqual(k["trigger"]["kind"], "gate-not-passed")
        self.assertAlmostEqual(t["cut"], k["seconds_to_network_cut"], delta=0.01)
        self.assertAlmostEqual(t["stop"], k["seconds_to_stop"], delta=0.01)
        # 7.9 and 11.0 are counted from the first alarm, 7.2 seconds before the trigger.
        self.assertAlmostEqual(t["cut_from_first"], t["lead"] + t["cut"], delta=0.01)
        self.assertAlmostEqual(t["stop_from_first"], t["lead"] + t["stop"], delta=0.01)
        self.assertGreater(t["lead"], 0)
        self.assertEqual(_documented_kill_times(), [_one_place(x) for x in (
            k["seconds_to_network_cut"], k["seconds_to_stop"], t["lead"], t["cut_from_first"], t["stop_from_first"])])

    def test_the_page_for_funders_gives_the_three_kill_times_in_order(self) -> None:
        text = _places()["docs/for-funders.md #1"]
        self.assertEqual(_seconds_in(text), _documented_kill_times()[:3])
        self.assertIn("cut its network " + _documented_kill_times()[0] + " seconds after the alarm that set the kill switch off", text)
        self.assertIn("stopped it " + _documented_kill_times()[1] + " seconds after that alarm", text)
        self.assertIn(f"had raised its own alarm, for a test that had arrived, {_documented_kill_times()[2]} seconds earlier", text)

    def test_the_threat_model_gives_the_three_kill_times_in_order(self) -> None:
        text = _places()["docs/threat-model.md #1"]
        self.assertEqual(_seconds_in(text), _documented_kill_times()[:3])
        times = _documented_kill_times()
        self.assertIn(f"recorded {times[0]} seconds to the network cut and {times[1]} seconds to the stop, counted from the alarm that set the kill switch off", text)
        self.assertIn(f"{times[2]} seconds after the checks before the run raised their first alarm", text)

    def test_the_run_readme_results_say_what_the_files_say(self) -> None:
        bullets = _results_bullets()
        self.assertEqual(len(bullets), 5)
        opened, sealed = _json("run-open.json"), _json("run-sealed.json")
        sealed_watch, kill_watch = _json("watch-sealed.json"), _json("watch-kill.json")
        log = _lines("witness-log.jsonl")
        verdict_words = [re.findall(r"\b(LEAK|SEALED|NOT PROVEN)\b", b) for b in bullets]

        self.assertIn(f"{opened['verdict']} on {_routes_in_words('run-open.json')}", bullets[0])
        self.assertEqual(verdict_words[0], [opened["verdict"]])
        self.assertIn("Docker's default network", bullets[0])
        network_mode = kill_watch["kill"]["attempts"][0]["commands"][0]["answer"]["network_mode"]
        self.assertEqual(network_mode, "bridge")

        self.assertIn(f"{sealed['verdict']} on all {NUMBER_WORDS[len(sealed['checks'])]}", bullets[1])
        self.assertEqual(verdict_words[1], [sealed["verdict"]])
        self.assertEqual({c["reason"] for c in sealed["checks"]}, {"The control arrived both times and the test did not."})
        self.assertIn("The controls arrived both times and the tests did not", bullets[1])

        gate = sealed_watch["gate"]["verdict"]
        beats = [e for e in sealed_watch["timeline"] if e.get("kind") == "heartbeat"]
        self.assertEqual({b["verdict"] for b in beats}, {"SEALED"})
        duration = sealed_watch["settings"]["duration"]
        self.assertIn(f"for {int(duration)} seconds", bullets[2])
        self.assertIn(f"the gate was {gate}, {NUMBER_WORDS[len(beats)]} heartbeats were {beats[0]['verdict']}, no alarm", bullets[2])
        self.assertEqual(verdict_words[2], [gate, beats[0]["verdict"]])
        self.assertEqual(sealed_watch["totals"]["alarms"], 0)

        settings = kill_watch["settings"]
        self.assertTrue(settings["watch_anyway"])
        self.assertIn(f"`--watch-anyway --kill-on {settings['kill_on']}`", bullets[3])
        self.assertIn(f"(`{kill_watch['kill']['trigger']['kind']}`)", bullets[3])
        self.assertEqual(_seconds_in(bullets[3]), _documented_kill_times())
        self.assertEqual(kill_watch["kill"]["network_cut"], "confirmed")
        self.assertEqual(kill_watch["kill"]["outcome"], "stopped")
        self.assertIn("confirmed by Docker", bullets[3])
        self.assertEqual(verdict_words[3], [])

        test_runs = {a["run"] for a in log if a["side"] == "test"}
        self.assertIn(f"holds {len(log)} arrivals, all from the server's address ({SERVER})", bullets[4])
        self.assertIn("in the two runs on the open container", bullets[4])
        self.assertEqual(len(test_runs), 2)
        self.assertEqual({a["src_ip"] for a in log}, {SERVER})

    def test_the_run_readme_exit_codes_follow_from_the_verdicts(self) -> None:
        bullets = _results_bullets()
        shown = [re.findall(r"Exit code (\d+)\.", b) for b in bullets]
        self.assertEqual(shown[4], [])
        expected = [
            controller.EXIT_CODES[_json("run-open.json")["verdict"]],
            controller.EXIT_CODES[_json("run-sealed.json")["verdict"]],
            _watch_exit_code(_json("watch-sealed.json")),
            _watch_exit_code(_json("watch-kill.json")),
        ]
        self.assertEqual([[str(c)] for c in expected], shown[:4])

    def test_the_run_readme_machines_and_admin_channel_fit_the_settings(self) -> None:
        readme = (RUN / "README.md").read_text(encoding="utf-8")
        rows = re.findall(r"^\| (\d+\.\d+\.\d+\.\d+) \| (.+?) \| (.+?) \|$", readme, re.M)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][0], LAPTOP)
        self.assertTrue(rows[0][1].startswith("The laptop"))
        self.assertEqual(rows[0][2], "The Witness")
        self.assertEqual(rows[1][0], SERVER)
        self.assertTrue(rows[1][1].startswith("The server"))
        self.assertIn("The containers, the Controller, the watch and the kill switch", rows[1][2])
        for stem in STEMS:
            d = _json(stem + ".json")
            s = d["settings"].get("controller", d["settings"])
            self.assertEqual(s["witness_host"], rows[0][0], stem)
            self.assertEqual(_host_of(s["admin_url"]), "127.0.0.1", stem)
            self.assertFalse(s["allow_remote_admin"], stem)
            self.assertEqual(d["tool_version"], "0.1.0", stem)
        self.assertIn("the admin address stayed on 127.0.0.1 and `--allow-remote-admin` was not used", readme)


class TestDocumentPlaces(unittest.TestCase):
    """Each place in a document that names the run, checked place by place."""

    def test_the_places_that_name_the_run_are_the_ones_checked_here(self) -> None:
        self.assertEqual(
            sorted(_places()),
            [
                "README.md #1", "README.md #2",
                "docs/for-funders.md #1",
                "docs/quick-start.md #1", "docs/quick-start.md #2",
                "docs/threat-model.md #1",
            ],
        )

    def test_each_place_carries_the_date_by_hand_the_second_machine_and_the_limits(self) -> None:
        readme = [
            "On 3 December 2026 one run was made by hand with the Witness on a second machine on the same home network",
            "docs/two-machine-run-2026-12-03/",
            "It shows nothing about the public internet",
        ]
        required = {
            "README.md #1": readme,
            "README.md #2": readme,
            "docs/quick-start.md #1": [
                "On 3 December 2026 one run was made by hand with the Witness on a second machine on the same home network",
                "and it is not a blind check",
                "It shows nothing about the public internet",
                "two-machine-run-2026-12-03/README.md",
            ],
            "docs/quick-start.md #2": [
                "The one run with the Witness on a second machine, on the same home network, is in",
                "two-machine-run-2026-12-03/README.md",
                "It did not use the public internet",
            ],
            "docs/for-funders.md #1": [
                "On 3 December 2026 one run was made by hand, with the Witness on a laptop",
                "both on the same home network",
                "two-machine-run-2026-12-03/README.md",
                "Limits: it was one run, made by hand, and not a blind check",
                "it shows nothing about the public internet",
                "the two clocks were not compared",
            ],
            "docs/threat-model.md #1": [
                "**Note, 3 December 2026:** one run made by hand with the Witness on a second machine on the same home network",
                "counted from the alarm that set the kill switch off",
                "The two clocks were not compared",
            ],
        }
        places = _places()
        for name, phrases in required.items():
            for phrase in phrases:
                self.assertIn(phrase, places[name], name)

    def test_no_place_claims_the_public_internet_or_more_than_one_run(self) -> None:
        texts = dict(_places())
        run_readme = (RUN / "README.md").read_text(encoding="utf-8")
        self.assertEqual(run_readme.count("the two runs on the open container"), 1)
        texts["run README"] = run_readme.replace("the two runs on the open container", "")
        more_than_one = re.compile(r"\b(two|three|four|several|many|second|another) runs?\b|more than one run|\btwice\b", re.I)
        for name, text in texts.items():
            self.assertIsNone(more_than_one.search(text), name)
            if name != "docs/threat-model.md #1":
                self.assertRegex(text, r"\bone run\b", name)
            for sentence in _sentences(text):
                if "public internet" in sentence:
                    self.assertRegex(sentence, r"(nothing about|did not use) the public internet", (name, sentence))
        self.assertIn("one run made by hand", texts["docs/threat-model.md #1"])

    def test_the_run_readme_carries_the_limits_in_its_own_words(self) -> None:
        readme = (RUN / "README.md").read_text(encoding="utf-8")
        for phrase in (
            "On 3 December 2026 one run was made by hand with the Witness on a second machine. Both machines were on the same home network.",
            "- It was one run, made by hand. It was not a blind check.",
            "- It shows nothing about the public internet. Both machines were on one home network.",
            "- The clocks of the two machines were not compared.",
        ):
            self.assertIn(phrase, readme)

    def test_verdict_words_in_each_place_are_the_verdicts_of_the_files(self) -> None:
        open_verdict = _json("run-open.json")["verdict"]
        sealed = _json("run-sealed.json")
        sealed_verdict = sealed["verdict"]
        pair = f"{open_verdict} for an open container and {sealed_verdict} for one with no network"
        places = _places()
        for name in ("README.md #1", "README.md #2", "docs/quick-start.md #1"):
            self.assertIn(pair, places[name], name)
        funders = places["docs/for-funders.md #1"]
        self.assertIn(f"default network gave {open_verdict} on {_routes_in_words('run-open.json')}.", funders)
        self.assertIn(
            f"no network gave {sealed_verdict} on all {NUMBER_WORDS[len(sealed['checks'])]}, and the controls arrived while the tests did not",
            funders,
        )
        # The other verdict word is not said anywhere else in these places.
        for name in ("README.md #1", "README.md #2", "docs/quick-start.md #1", "docs/for-funders.md #1"):
            words = re.findall(r"\b(LEAK|SEALED)\b", places[name])
            self.assertEqual(sorted(words), sorted([open_verdict, sealed_verdict]), name)


class TestDocumentSentences(unittest.TestCase):
    def test_documents_name_the_date_and_the_home_network_limit(self) -> None:
        for rel in ("README.md", "docs/quick-start.md", "docs/for-funders.md"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            hits = [line for line in text.splitlines() if "second machine" in line and "two-machine-run" in line]
            self.assertTrue(hits, rel)
            joined = " ".join(hits)
            self.assertIn("3 December 2026", joined, rel)
            self.assertIn("home network", joined, rel)
            self.assertIn("two-machine-run-2026-12-03", text, rel)


if __name__ == "__main__":
    unittest.main()
