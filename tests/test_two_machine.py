"""Guards what the documents say about the two-machine run of 3 December 2026.

The files in docs/two-machine-run-2026-12-03/ are the results of one run made by
hand with the Witness on a second machine. These tests read the committed files
and check the claims made about them: the verdicts, the kill switch times, the
Witness's log (every arrival from the server's address to the laptop's address,
tests only in the two runs on the open container), the addresses in the settings,
and that the sentences in the README, the quick start and the page for funders
name the date and the limit "home network". They do not repeat the run.
"""

import json
import re
import unittest
from pathlib import Path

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
