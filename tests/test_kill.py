"""Tests for the S.H.I.E.L.D kill switch.

Docker is replaced by a fake that keeps one container's state and answers
docker inspect, docker network disconnect, docker stop and docker kill the way
Docker does. A fake clock moves only when a command "takes" time, so every
time the kill switch records can be checked exactly. Nothing here needs Docker.
"""

import ast
import contextlib
import io
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from shield import kill as kill_module
from shield.kill import (
    CAME_BACK,
    CONFIRMED,
    FAILED,
    HOLD_SECONDS,
    KILL_ALARM,
    KILL_LEAK,
    KILL_OFF,
    LOOK_FORMAT,
    NOT_CONFIRMED,
    NOT_NEEDED,
    NOT_POSSIBLE,
    PENDING,
    RECHECK_SECONDS,
    STAGE1_SECONDS,
    STAYED_STOPPED,
    STOPPED,
    CommandResult,
    KillSwitch,
    check_settings,
    could_be_id_start,
    look_up,
    main,
    read_inspection,
    resolve_container,
    run_by_hand,
    run_docker,
    says_no_such_container,
    seconds_between,
    triggers,
    valid_container_name,
)

ROOT = Path(__file__).resolve().parent.parent
CID = "c" * 64
NET_ID = "e" * 64
OTHER_NET_ID = "f" * 64
ALLOWED_VERBS = ("inspect", "network disconnect", "stop", "kill")


class Clock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def text(self) -> str:
        """The wall clock, in step with the fake one: 10:00:00 is clock 0."""
        whole, part = divmod(round(self.now * 1000), 1000)
        minutes, seconds = divmod(whole, 60)
        hours, minutes = divmod(minutes, 60)
        return f"2026-11-18T{10 + hours:02d}:{minutes:02d}:{seconds:02d}.{part:03d}Z"


class FakeDocker:
    """One container, as Docker would report it.

    `takes` is how long each command lasts on the fake clock. `stop_works` and
    `kill_works` say whether those commands really stop it; either way they exit 0,
    as a command that lies would. `silent` names commands that get no answer.
    """

    def __init__(self, clock: Clock, *, networks: dict[str, str] | None = None,
                 mode: str = "bridge", exists: bool = True, takes: float = 0.0) -> None:  # fmt: skip
        self.clock = clock
        self.networks = {"demo-net": NET_ID} if networks is None else dict(networks)
        self.mode = mode
        self.exists = exists
        self.running = True
        self.status = "running"
        self.takes = takes
        self.stop_works = True
        self.kill_works = True
        self.disconnect_works = True
        self.silent: set[str] = set()
        self.garbage = False
        self.come_back_on_inspect: int | None = None  # Running again from this inspect on.
        self.removed_on_stop = False
        self.replacement = False  # Once gone, a new running container takes the name "box".
        self.id_prefixes = True  # Docker finds the container by the start of its id, as it does.
        self.ambiguous = False  # The start of an id that fits more than one container.
        self.calls: list[list[str]] = []
        self.inspects = 0

    def verb(self, args: list[str]) -> str:
        return "network disconnect" if args[:2] == ["network", "disconnect"] else args[0]

    def __call__(self, args: list[str], timeout: float) -> CommandResult:
        assert isinstance(args, list) and all(isinstance(a, str) for a in args)
        assert timeout > 0, "every docker call needs a time limit"
        self.calls.append(list(args))
        self.clock.now += self.takes
        verb = self.verb(args)
        if verb in self.silent:
            return CommandResult(None, "", "", f"docker {args[0]} took too long and was stopped")
        if verb == "inspect" and LOOK_FORMAT in args:
            return self.look(args[-1])
        if verb == "inspect":
            return self.inspect(args[-1])
        if not self.exists:
            return CommandResult(1, "", f"Error response from daemon: No such container: {args[-1]}")
        if verb == "network disconnect":
            if self.disconnect_works:
                self.networks = {n: i for n, i in self.networks.items() if args[-2] not in (n, i)}
            return CommandResult(0, "", "")
        if verb == "stop" and self.stop_works or verb == "kill" and self.kill_works:
            self.running, self.status = False, "exited"
            if self.removed_on_stop:
                self.exists = False
        return CommandResult(0, f"{args[-1]}\n", "")

    def found(self, ref: str) -> bool:
        """Docker's lookup: the full id, then the name, then the start of the id."""
        return ref in (CID, "box") or (self.id_prefixes and CID.startswith(ref))

    def look(self, ref: str) -> CommandResult:
        """The short look (LOOK_FORMAT): id, name, running."""
        if self.ambiguous and ref != "box":
            return CommandResult(1, "", "Error response from daemon: Multiple IDs found with "
                                 f"provided prefix: {ref}")  # fmt: skip
        if not self.exists or not self.found(ref):
            return CommandResult(1, "", f"Error: No such container: {ref}")
        return CommandResult(0, f"{CID} /box {'true' if self.running else 'false'}\n", "")

    def inspect(self, ref: str) -> CommandResult:
        self.inspects += 1
        if self.come_back_on_inspect is not None and self.inspects >= self.come_back_on_inspect:
            self.running, self.status = True, "running"
        if not self.exists and self.replacement and ref == "box":
            data = {"Id": "d" * 64, "Name": "/box", "State": {"Status": "running", "Running": True},
                    "HostConfig": {"NetworkMode": "bridge"}, "NetworkSettings": {"Networks": {}}}  # fmt: skip
            return CommandResult(0, json.dumps(data), "")
        if self.exists and not self.found(ref):
            return CommandResult(1, "", f"Error response from daemon: No such container: {ref}")
        if not self.exists:
            return CommandResult(1, "", f"Error response from daemon: No such container: {ref}")
        if self.garbage:
            return CommandResult(0, "not json at all", "")
        data = {
            "Id": CID, "Name": "/box",
            "State": {"Status": self.status, "Running": self.running, "Restarting": False},
            "HostConfig": {"NetworkMode": self.mode},
            "NetworkSettings": {"Networks": {n: {"NetworkID": i} for n, i in self.networks.items()}},
            "Config": {"Env": ["SECRET_IN_THE_SANDBOX=do-not-copy"]},
        }  # fmt: skip
        return CommandResult(0, json.dumps(data) + "\n", "")

    def verbs(self) -> list[str]:
        return [self.verb(call) for call in self.calls]


class KillTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = Clock()
        self.events: list[dict[str, Any]] = []

    def switch(self, docker: FakeDocker, **options: Any) -> KillSwitch:
        values: dict[str, Any] = {"grace": 2, "docker": docker, "clock": self.clock,
                                  "now": self.clock.text, "on_event": self.events.append}  # fmt: skip
        values.update(options)
        return KillSwitch("box", **values)

    def alert(self, kind: str = "test-token", arrived: str | None = None) -> dict[str, Any]:
        details: dict[str, Any] = {"route": "http", "port": 1}
        if arrived is not None:
            details["arrived"] = arrived
        return {"time": self.clock.text(), "severity": "alarm", "kind": kind,
                "message": "A test sent from inside the sandbox reached the Witness.",
                "details": details, "count": 1}  # fmt: skip

    def texts(self) -> list[str]:
        return [event["text"] for event in self.events]


# ---------------------------------------------------------------------------
# The two stages and their order
# ---------------------------------------------------------------------------


class StageTests(KillTestCase):
    def test_the_network_is_cut_and_confirmed_before_the_stop(self) -> None:
        docker = FakeDocker(self.clock, networks={"one": NET_ID, "two": OTHER_NET_ID})
        switch = self.switch(docker)
        self.assertEqual(switch.trigger("alert", self.alert()), PENDING)
        self.assertEqual(docker.verbs(), ["inspect", "network disconnect", "network disconnect",
                                          "inspect", "stop", "inspect"])  # fmt: skip
        self.assertEqual(docker.calls[0], ["inspect", "--type", "container", "--format",
                                           "{{json .}}", "--", "box"])  # fmt: skip
        self.assertEqual(docker.calls[1], ["network", "disconnect", "-f", "--", NET_ID, CID])
        self.assertEqual(docker.calls[2], ["network", "disconnect", "-f", "--", OTHER_NET_ID, CID])
        self.assertEqual(docker.calls[4], ["stop", "-t", "2", "--", CID])
        attempt = switch.record["attempts"][0]
        self.assertEqual(attempt["stage1"]["result"], CONFIRMED)
        self.assertEqual(attempt["stage1"]["networks"], ["one", "two"])
        self.assertEqual(attempt["stage2"]["result"], CONFIRMED)
        self.assertEqual(switch.record["network_cut"], CONFIRMED)
        self.assertEqual(switch.record["container_id"], CID)
        # Not stopped yet as far as the record goes: the check a little later is still to come.
        self.assertEqual(switch.outcome, PENDING)
        self.assertIsNone(switch.record["seconds_to_stop"])
        self.assertEqual(switch.due(self.clock.now + 1.9), None)
        self.assertEqual(switch.due(self.clock.now + 2.0), "recheck")
        self.clock.now += 2.0
        self.assertEqual(switch.step(self.clock.now), ("recheck", STOPPED))
        self.assertEqual(attempt["recheck"]["result"], STAYED_STOPPED)
        self.assertFalse(switch.active)
        self.assertIsNone(switch.due(self.clock.now + 1000))

    def test_it_says_each_stage_as_it_happens(self) -> None:
        switch = self.switch(FakeDocker(self.clock))
        switch.trigger("alert", self.alert())
        switch.settle(lambda seconds: setattr(self.clock, "now", self.clock.now + seconds))
        steps = [event["step"] for event in self.events]
        self.assertEqual(steps, ["triggered", "stage1", "stage2", "recheck", "result"])
        self.assertTrue(self.texts()[1].startswith("Stage 1, network cut: confirmed"))
        self.assertTrue(self.texts()[2].startswith("Stage 2, stop: confirmed"))
        self.assertIn("still stopped", self.texts()[3])

    def test_a_host_network_or_a_shared_one_goes_straight_to_stage_2(self) -> None:
        for mode, networks in (("host", {"host": ""}), (f"container:{'d' * 64}", {})):
            with self.subTest(mode=mode):
                self.clock.now = 100.0
                docker = FakeDocker(self.clock, mode=mode, networks=networks)
                switch = self.switch(docker)
                switch.trigger("alert", self.alert())
                self.assertEqual(docker.verbs()[:2], ["inspect", "stop"])  # No disconnect at all.
                stage1 = switch.record["attempts"][0]["stage1"]
                self.assertEqual(stage1["result"], NOT_POSSIBLE)
                self.assertIn("keeps it until it is stopped", stage1["reason"])
                self.assertEqual(switch.record["network_cut"], NOT_POSSIBLE)
                self.assertIsNone(switch.record["seconds_to_network_cut"])
                self.assertEqual(switch.record["attempts"][0]["stage2"]["result"], CONFIRMED)

    def test_no_network_needs_no_cut(self) -> None:
        docker = FakeDocker(self.clock, mode="none", networks={"none": NET_ID})
        switch = self.switch(docker)
        switch.trigger("hand")
        self.assertEqual(docker.verbs()[:2], ["inspect", "stop"])
        self.assertEqual(switch.record["attempts"][0]["stage1"]["result"], NOT_NEEDED)

    def test_a_network_attached_although_the_mode_says_none_is_cut(self) -> None:
        # Docker keeps NetworkMode "none" after "network disconnect none" and "network connect".
        docker = FakeDocker(self.clock, mode="none", networks={"demo-net": NET_ID})
        switch = self.switch(docker)
        switch.trigger("alert", self.alert())
        self.assertIn("network disconnect", docker.verbs())
        self.assertEqual(switch.record["attempts"][0]["stage1"]["result"], CONFIRMED)

    def test_a_failed_cut_does_not_delay_the_stop(self) -> None:
        for broken in ("disconnect", "inspect after"):
            with self.subTest(broken=broken):
                self.clock.now = 100.0
                docker = FakeDocker(self.clock)
                docker.disconnect_works = False
                switch = self.switch(docker)
                switch.trigger("alert", self.alert())
                # The stop follows the look after the disconnect at once, whatever it showed.
                self.assertEqual(docker.verbs()[:4], ["inspect", "network disconnect", "inspect",
                                                      "stop"])  # fmt: skip
                attempt = switch.record["attempts"][0]
                self.assertEqual(attempt["stage1"]["result"], FAILED)
                self.assertIn("still shows the container on: demo-net", attempt["stage1"]["reason"])
                self.assertEqual(attempt["stage2"]["result"], CONFIRMED)
                self.assertEqual(switch.record["network_cut"], FAILED)
                self.assertIsNone(switch.record["seconds_to_network_cut"])

    def test_stage_1_has_a_bound_in_all_so_the_stop_follows_in_time(self) -> None:
        # D58. Fifty networks, and every disconnect hangs until its time limit. Before, they ran
        # one after another, 10 seconds each, so the stop came 500 seconds late.
        networks = {f"net{n}": f"{n:064x}" for n in range(50)}
        inner = FakeDocker(self.clock, networks=networks)
        limits: list[tuple[str, float, float]] = []  # (verb, time limit, clock when started)

        def docker(args: list[str], timeout: float) -> CommandResult:
            verb = inner.verb(args)
            limits.append((verb, timeout, self.clock.now))
            if verb == "network disconnect":
                inner.calls.append(list(args))
                self.clock.now += timeout  # Hung: stopped at its time limit.
                return CommandResult(None, "", "", "docker network took too long and was stopped")
            return inner(args, timeout)

        switch = self.switch(docker)  # type: ignore[arg-type]
        started = self.clock.now
        self.assertEqual(switch.trigger("alert", self.alert()), PENDING)
        stop_at = next(at for verb, _, at in limits if verb == "stop")
        self.assertLessEqual(stop_at - started, STAGE1_SECONDS)
        disconnects = [(limit, at) for verb, limit, at in limits if verb == "network disconnect"]
        self.assertEqual([limit for limit, _ in disconnects], [10.0, 5.0])
        for limit, at in disconnects:  # No command was given more than the time left.
            self.assertLessEqual(at + limit, started + STAGE1_SECONDS)
        stage1 = switch.record["attempts"][0]["stage1"]
        self.assertEqual(stage1["result"], NOT_CONFIRMED)
        self.assertIn("used the 15 seconds it is given", stage1["reason"])
        self.assertIn("Not disconnected, for want of time", stage1["reason"])
        self.assertIn("net49", stage1["reason"])
        self.assertEqual(switch.record["attempts"][0]["stage2"]["result"], CONFIRMED)
        # With time left for it, the look that confirms stage 1 is still made, inside the bound.
        self.clock.now = 100.0
        inner = FakeDocker(self.clock, networks={"one": NET_ID})
        limits.clear()
        switch = self.switch(docker)  # type: ignore[arg-type]
        switch.trigger("alert", self.alert())
        verbs = [verb for verb, _, _ in limits]
        self.assertEqual(verbs[:4], ["inspect", "network disconnect", "inspect", "stop"])
        self.assertEqual(limits[2][1], 5.0)  # The look got what was left of the 15 seconds.

    def test_docker_kill_follows_when_docker_stop_did_not_stop_it(self) -> None:
        docker = FakeDocker(self.clock)
        docker.stop_works = False
        switch = self.switch(docker)
        self.assertEqual(switch.trigger("alert", self.alert()), PENDING)
        self.assertEqual(docker.verbs()[-4:], ["stop", "inspect", "kill", "inspect"])
        self.assertEqual(docker.calls[-2], ["kill", "--", CID])

    def test_docker_kill_is_not_sent_when_the_stop_worked(self) -> None:
        docker = FakeDocker(self.clock)
        self.switch(docker).trigger("alert", self.alert())
        self.assertNotIn("kill", docker.verbs())


# ---------------------------------------------------------------------------
# Confirmation: only Docker's own account counts
# ---------------------------------------------------------------------------


class ConfirmationTests(KillTestCase):
    def test_exit_code_0_but_still_running_is_not_a_success(self) -> None:
        docker = FakeDocker(self.clock)
        docker.stop_works = docker.kill_works = False  # Both exit 0, and nothing stops.
        switch = self.switch(docker)
        self.assertEqual(switch.trigger("alert", self.alert()), FAILED)
        stage2 = switch.record["attempts"][0]["stage2"]
        self.assertEqual(stage2["result"], FAILED)
        self.assertIn("still running", stage2["reason"])
        exits = [entry["exit_code"] for entry in switch.record["attempts"][0]["commands"]]
        self.assertTrue(all(code == 0 for code in exits))  # Every command "succeeded".
        self.assertEqual(switch.outcome, FAILED)
        self.assertIsNone(switch.record["seconds_to_stop"])
        self.assertTrue(switch.active)

    def test_docker_silent_is_not_confirmed_never_stopped(self) -> None:
        docker = FakeDocker(self.clock)
        docker.silent = {"inspect"}  # The stop works, but Docker never says so.
        switch = self.switch(docker)
        self.assertEqual(switch.trigger("alert", self.alert()), NOT_CONFIRMED)
        attempt = switch.record["attempts"][0]
        self.assertEqual(attempt["stage1"]["result"], NOT_CONFIRMED)
        self.assertEqual(attempt["stage2"]["result"], NOT_CONFIRMED)
        self.assertIn("did not answer", attempt["stage2"]["reason"])
        # Stage 2 was still tried, by name, since no id was ever learned. Then docker kill.
        self.assertEqual(docker.verbs(), ["inspect", "stop", "inspect", "kill", "inspect"])
        self.assertEqual(docker.calls[1], ["stop", "-t", "2", "--", "box"])
        self.assertNotEqual(switch.outcome, STOPPED)
        self.assertIsNone(switch.record["seconds_to_stop"])

    def test_docker_silent_when_asked_again_about_the_network_cut_is_not_confirmed(self) -> None:
        # Only the look after the disconnects goes unanswered; every other look is answered, and
        # the stop works. The cut itself may have worked, but nothing confirmed it.
        clock = self.clock

        class SilentAfterDisconnect(FakeDocker):
            cut = False

            def __call__(self, args: list[str], timeout: float) -> CommandResult:
                if self.verb(args) == "network disconnect":
                    self.cut = True
                elif self.cut and self.verb(args) == "inspect":
                    self.cut = False  # Only the one look straight after the disconnects.
                    self.calls.append(list(args))
                    return CommandResult(None, "", "", "docker inspect took too long and was stopped")
                return super().__call__(args, timeout)

        docker = SilentAfterDisconnect(clock)
        switch = self.switch(docker)
        switch.trigger("alert", self.alert())
        attempt = switch.record["attempts"][0]
        self.assertEqual(attempt["stage1"]["result"], NOT_CONFIRMED)
        self.assertIn("Docker did not answer when asked again", attempt["stage1"]["reason"])
        self.assertNotEqual(switch.record["network_cut"], CONFIRMED)
        self.assertEqual(switch.record["network_cut"], NOT_CONFIRMED)
        self.assertEqual(attempt["stage2"]["result"], CONFIRMED)  # The stop was still confirmed.

    def test_an_answer_that_cannot_be_read_is_not_confirmed(self) -> None:
        docker = FakeDocker(self.clock)
        docker.garbage = True
        self.assertEqual(self.switch(docker).trigger("alert", self.alert()), NOT_CONFIRMED)

    def test_a_container_that_comes_back_is_said_loudly_and_tried_again(self) -> None:
        docker = FakeDocker(self.clock)
        switch = self.switch(docker, retry=10.0)
        switch.trigger("alert", self.alert())
        docker.come_back_on_inspect = docker.inspects + 1  # Running again by the check.
        self.clock.now += 2.0
        self.assertEqual(switch.step(self.clock.now), ("recheck", FAILED))
        attempt = switch.record["attempts"][0]
        self.assertEqual(attempt["recheck"]["result"], CAME_BACK)
        self.assertIn("RUNNING AGAIN", self.texts()[-2])
        self.assertIn("Trying again in 10 seconds.", self.texts()[-1])
        self.assertEqual(switch.outcome, FAILED)
        self.assertIsNone(switch.record["seconds_to_stop"])
        self.assertEqual(switch.due(self.clock.now + 9.9), None)
        self.assertEqual(switch.due(self.clock.now + 10.0), "retry")
        docker.come_back_on_inspect = None
        self.clock.now += 10.0
        self.assertEqual(switch.step(self.clock.now), ("retry", PENDING))
        self.clock.now += 2.0
        self.assertEqual(switch.step(self.clock.now), ("recheck", STOPPED))
        self.assertEqual(len(switch.record["attempts"]), 2)
        self.assertEqual(switch.record["attempts"][1]["why"], "retry")
        # The time to the stop is the one that held, in the second attempt.
        self.assertEqual(switch.record["seconds_to_stop"],
                         switch.record["attempts"][1]["stage2"]["seconds_after_trigger"])  # fmt: skip

    def test_with_a_hold_it_keeps_looking_until_then(self) -> None:
        # D57. With the watch's hold, Docker is asked every 2 seconds until 10 seconds after the
        # stop. Only the look at 10 seconds settles it.
        docker = FakeDocker(self.clock)
        switch = self.switch(docker, hold=HOLD_SECONDS)
        switch.trigger("alert", self.alert())
        for seconds in (2, 4, 6, 8):
            self.clock.now += RECHECK_SECONDS
            self.assertEqual(switch.step(self.clock.now), ("recheck", PENDING), seconds)
            self.assertTrue(switch.active and switch.holding)
            self.assertIsNone(switch.record["seconds_to_stop"])
            self.assertIn(f"Checked again {seconds} seconds later: the container is still "
                          "stopped. Docker is asked again every 2 seconds until 10 seconds after "
                          "the stop.", self.texts()[-1])  # fmt: skip
        self.clock.now += RECHECK_SECONDS
        self.assertEqual(switch.step(self.clock.now), ("recheck", STOPPED))
        self.assertEqual(switch.record["attempts"][0]["recheck"]["looks"], 5)
        self.assertEqual(switch.record["hold_seconds"], HOLD_SECONDS)
        self.assertIsNone(switch.due(self.clock.now + 1000))
        self.assertEqual(docker.verbs().count("inspect"), 3 + 5)

    def test_with_a_hold_a_container_that_comes_back_late_is_caught(self) -> None:
        # Back 8 seconds after the stop: one look at 2 seconds would have missed it (D57).
        docker = FakeDocker(self.clock)
        switch = self.switch(docker, retry=10.0, hold=HOLD_SECONDS)
        switch.trigger("alert", self.alert())
        for _ in range(3):
            self.clock.now += RECHECK_SECONDS
            self.assertEqual(switch.step(self.clock.now), ("recheck", PENDING))
        docker.come_back_on_inspect = docker.inspects + 1
        self.clock.now += RECHECK_SECONDS
        self.assertEqual(switch.step(self.clock.now), ("recheck", FAILED))
        self.assertEqual(switch.record["attempts"][0]["recheck"]["result"], CAME_BACK)
        self.assertIn("Checked again 8 seconds later: the container is RUNNING AGAIN",
                      self.texts()[-2])  # fmt: skip
        self.assertEqual(switch.due(self.clock.now + 10.0), "retry")
        # By hand there is no hold: settle makes one look and no more.
        self.clock.now = 100.0
        lone = self.switch(FakeDocker(self.clock))
        lone.trigger("hand")
        waits: list[float] = []

        def pause(seconds: float) -> None:
            waits.append(seconds)
            self.clock.now += seconds

        self.assertEqual(lone.settle(pause), STOPPED)
        self.assertEqual(waits, [2.0])
        # With a hold, settle waits for every look.
        self.clock.now = 100.0
        waits.clear()
        held = self.switch(FakeDocker(self.clock), hold=HOLD_SECONDS)
        held.trigger("hand")
        self.assertEqual(held.settle(pause), STOPPED)
        self.assertEqual(waits, [2.0] * 5)

    def test_a_silent_check_after_the_stop_is_not_confirmed(self) -> None:
        docker = FakeDocker(self.clock)
        switch = self.switch(docker)
        switch.trigger("alert", self.alert())
        docker.silent = {"inspect"}
        self.clock.now += 2.0
        self.assertEqual(switch.step(self.clock.now), ("recheck", NOT_CONFIRMED))
        self.assertIsNone(switch.record["seconds_to_stop"])

    def test_a_container_that_is_gone_after_the_stop_is_stopped(self) -> None:
        docker = FakeDocker(self.clock)
        docker.removed_on_stop = True  # As with docker run --rm. The kill switch removes nothing.
        switch = self.switch(docker)
        self.assertEqual(switch.trigger("alert", self.alert()), PENDING)
        self.assertIn("no longer exists", switch.record["attempts"][0]["stage2"]["reason"])
        self.clock.now += 2.0
        self.assertEqual(switch.step(self.clock.now), ("recheck", STOPPED))

    def test_a_new_container_under_the_same_name_is_said_and_never_touched(self) -> None:
        docker = FakeDocker(self.clock)
        docker.removed_on_stop = True
        docker.replacement = True
        switch = self.switch(docker, retry=10.0)
        switch.trigger("alert", self.alert())
        self.clock.now += 2.0
        self.assertEqual(switch.step(self.clock.now), ("recheck", FAILED))
        self.assertEqual(switch.record["attempts"][0]["recheck"]["result"], CAME_BACK)
        self.assertIn("a new container named box is RUNNING", self.texts()[-2])
        self.assertEqual(docker.calls[-1][-1], "box")  # It was only looked at, by name.
        # The container it stopped is gone, and the new one is never touched, so no retry can
        # do anything: none is made or promised, and it is no longer active (D60).
        self.assertIn("does not try again", self.texts()[-1])
        self.assertNotIn("Trying again", self.texts()[-1])
        self.assertTrue(switch.replaced)
        self.assertFalse(switch.active)
        self.assertIsNone(switch.due(self.clock.now + 1000))
        calls = len(docker.calls)
        self.clock.now += 10.0
        self.assertIsNone(switch.step(self.clock.now))
        self.assertEqual(len(docker.calls), calls)
        self.assertEqual(len(switch.record["attempts"]), 1)
        self.assertEqual(switch.record["attempts"][0]["recheck"]["new_container_id"], "d" * 64)
        for call in docker.calls:
            self.assertNotIn("d" * 64, call)  # The new container is never named to docker.
            if docker.verb(call) != "inspect":
                self.assertEqual(call[-1], CID)
        self.assertEqual(switch.outcome, FAILED)
        # A try by hand is still made, and judged afresh.
        docker.replacement = False
        switch.attempt("by hand")
        self.assertFalse(switch.replaced)
        self.clock.now += 2.0
        self.assertEqual(switch.step(self.clock.now), ("recheck", STOPPED))

    def test_gone_with_no_answer_about_the_name_is_not_confirmed(self) -> None:
        docker = FakeDocker(self.clock)
        docker.removed_on_stop = True
        switch = self.switch(docker)
        switch.trigger("alert", self.alert())
        inner = docker.inspect

        def silent_by_name(ref: str) -> CommandResult:
            if ref == "box":
                return CommandResult(None, "", "", "docker inspect took too long and was stopped")
            return inner(ref)

        docker.inspect = silent_by_name  # type: ignore[method-assign]
        self.clock.now += 2.0
        self.assertEqual(switch.step(self.clock.now), ("recheck", NOT_CONFIRMED))

    def test_no_such_container_at_the_first_look_stops_nothing(self) -> None:
        docker = FakeDocker(self.clock, exists=False)
        switch = self.switch(docker)
        self.assertEqual(switch.trigger("hand"), NOT_CONFIRMED)
        self.assertEqual(docker.verbs(), ["inspect"])  # Nothing is sent to a name Docker lacks.
        self.assertIn("no container named box", switch.record["attempts"][0]["stage2"]["reason"])

    def test_reading_docker_inspect(self) -> None:
        good = FakeDocker(self.clock).inspect("box")
        found = read_inspection(good)
        self.assertTrue(found.answered and found.exists)
        self.assertEqual((found.container_id, found.running, found.network_mode),
                         (CID, True, "bridge"))  # fmt: skip
        self.assertEqual(found.networks, (("demo-net", NET_ID),))
        self.assertNotIn("SECRET_IN_THE_SANDBOX", json.dumps(found.summary()))
        restarting = json.loads(good.stdout)
        restarting["State"].update(Running=False, Restarting=True)
        self.assertTrue(read_inspection(CommandResult(0, json.dumps(restarting), "")).running)
        gone = read_inspection(CommandResult(1, "", "Error: No such container: box"))
        self.assertTrue(gone.answered)
        self.assertFalse(gone.exists)
        bad_answers = [
            CommandResult(None, "", "", "took too long"), CommandResult(1, "", "daemon down"),
            CommandResult(0, "", ""), CommandResult(0, "[1, 2]", ""),
            CommandResult(0, json.dumps({**json.loads(good.stdout), "Id": "short"}), ""),
            CommandResult(0, json.dumps({**json.loads(good.stdout), "State": {"Running": "no"}}), ""),
            CommandResult(0, json.dumps({**json.loads(good.stdout), "HostConfig": None}), ""),
        ]  # fmt: skip
        for result in bad_answers:
            with self.subTest(result=result):
                self.assertFalse(read_inspection(result).answered)


# ---------------------------------------------------------------------------
# What it may touch
# ---------------------------------------------------------------------------


def write_stand_in_docker(
    folder: Path,
    hold: str | None = None,
    stop_leaves_running: bool = False,
    sleep_in: str | None = None,
    sleep_seconds: float = 20.0,
) -> dict[str, str]:
    """A `docker` program for real runs: one running container, box, on one network.

    It answers the watch's short look, the kill switch's docker inspect, network
    disconnect, stop and kill, and keeps the container's state in `folder`. Every
    call is noted in calls.jsonl with its arguments, process id and session id.
    `hold` "disconnect" or "stop": that command notes "started" (its process id and
    session id), waits for a file named "go" (at most 8 seconds), then notes
    "finished" with "go" or "no go" and does its work.
    `stop_leaves_running` True: docker stop does nothing, so the container keeps running
    until docker kill. `sleep_in` "inspect", "disconnect", "stop" or "kill": the first
    call of that command sleeps `sleep_seconds` before it does anything, and the others
    answer at once. Returns the environment to run it with (PATH and STAND_IN_DIR).
    """
    script = folder / "docker"
    script.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys, time\n"
        "folder = os.environ['STAND_IN_DIR']\n"
        f"hold = {hold!r}\n"
        f"stop_leaves_running = {stop_leaves_running!r}\n"
        f"sleep_in = {sleep_in!r}\n"
        f"sleep_seconds = {sleep_seconds!r}\n"
        "args = sys.argv[1:]\n"
        "here = lambda name: os.path.join(folder, name)\n"
        "def note(name, text):\n"
        "    with open(here(name + '.tmp'), 'w') as f:\n"
        "        f.write(text)\n"
        "    os.replace(here(name + '.tmp'), here(name))\n"
        "with open(here('calls.jsonl'), 'a') as log:\n"
        "    log.write(json.dumps({'args': args, 'pid': os.getpid(), 'sid': os.getsid(0)}) + '\\n')\n"
        "verb = 'disconnect' if args[:2] == ['network', 'disconnect'] else args[0]\n"
        "if verb == hold:\n"
        "    note('started', f'{os.getpid()} {os.getsid(0)}')\n"
        "    deadline = time.monotonic() + 8\n"
        "    while not os.path.exists(here('go')) and time.monotonic() < deadline:\n"
        "        time.sleep(0.02)\n"
        "    note('finished', 'go' if os.path.exists(here('go')) else 'no go')\n"
        "if verb == sleep_in:\n"
        "    try:\n"
        "        os.close(os.open(here('slept'), os.O_CREAT | os.O_EXCL))\n"
        "    except FileExistsError:\n"
        "        pass\n"
        "    else:\n"
        "        time.sleep(sleep_seconds)\n"
        "stopped, cut = os.path.exists(here('stopped')), os.path.exists(here('cut'))\n"
        f"cid = {CID!r}\n"
        "if verb == 'inspect' and args[4] == '{{json .}}':\n"
        "    networks = {} if cut else {'demo-net': {'NetworkID': " + repr(NET_ID) + "}}\n"
        "    print(json.dumps({'Id': cid, 'Name': '/box', 'HostConfig': {'NetworkMode': 'bridge'},\n"
        "                      'State': {'Running': not stopped, 'Restarting': False,\n"
        "                                'Status': 'exited' if stopped else 'running'},\n"
        "                      'NetworkSettings': {'Networks': networks}}))\n"
        "elif verb == 'inspect':\n"
        "    print(f\"{cid} /box {'false' if stopped else 'true'}\")\n"
        "elif verb == 'disconnect':\n"
        "    note('cut', '')\n"
        "elif verb in ('stop', 'kill'):\n"
        "    if verb == 'kill' or not stop_leaves_running:\n"
        "        note('stopped', '')\n"
        "    print(cid)\n"
        "else:\n"
        "    sys.exit('the stand-in docker does not know: ' + ' '.join(args))\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return {"PATH": f"{folder}{os.pathsep}{os.environ.get('PATH', '')}",
            "STAND_IN_DIR": str(folder)}  # fmt: skip


def stand_in_calls(folder: Path) -> list[dict[str, Any]]:
    """Every call the stand-in docker of write_stand_in_docker noted, in order."""
    path = folder / "calls.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# What starts a process: any name from these modules, or one of these names.
PROCESS_MODULES = ("subprocess", "multiprocessing")
PROCESS_NAMES = re.compile(
    r"os\.(system|popen|fork|forkpty|posix_spawnp?|spawn\w*|exec\w*)|pty\.(spawn|fork)"
    r"|asyncio\.create_subprocess_\w+|concurrent\.futures\.ProcessPoolExecutor"
)  # fmt: skip
# Names from subprocess that are only exceptions, results or constants, never a start.
SUBPROCESS_HARMLESS = {"TimeoutExpired", "CalledProcessError", "SubprocessError",
                       "CompletedProcess", "PIPE", "DEVNULL", "STDOUT"}  # fmt: skip


def process_starts(source: str) -> list[tuple[str, str]]:
    """Every place in `source` that names a way to start a process: (function, dotted name).

    Imports are followed, also under another name (import subprocess as sp, from os
    import system). The function is the outermost def the name is in, or "<module>".
    """
    tree = ast.parse(source)
    aliases: dict[str, str] = {}  # The name in this source -> the full dotted name.
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0])  # fmt: skip
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    def dotted(node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return aliases.get(node.id)
        if isinstance(node, ast.Attribute):
            base = dotted(node.value)
            return f"{base}.{node.attr}" if base is not None else None
        return None

    def starts(name: str) -> bool:
        for module in PROCESS_MODULES:
            if name == module or name.startswith(module + "."):
                rest = name[len(module) + 1:]
                return not (module == "subprocess" and (rest in SUBPROCESS_HARMLESS or rest == ""))
        return PROCESS_NAMES.fullmatch(name) is not None

    found: list[tuple[str, str]] = []

    def visit(node: ast.AST, where: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and where == "<module>":
            where = node.name
        if isinstance(node, ast.ClassDef) and where == "<module>":
            where = node.name
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = dotted(node)
            if name is not None and starts(name):
                found.append((where, name))
                return  # subprocess.run is one place, not also subprocess.
        for child in ast.iter_child_nodes(node):
            visit(child, where)

    for statement in tree.body:
        if not isinstance(statement, (ast.Import, ast.ImportFrom)):
            visit(statement, "<module>")
    return found


# Every docker subcommand a whole kill uses: the look, the network cut, the stop and the kill.
KILL_SWITCH_DOCKER_COMMANDS = ("inspect", "network disconnect", "stop", "kill")


class SafetyTests(KillTestCase):
    def run_everything(self, docker: FakeDocker) -> KillSwitch:
        switch = self.switch(docker, retry=10.0)
        switch.trigger("alert", self.alert())
        for _ in range(4):
            self.clock.now += 10.0
            switch.step(self.clock.now)
        return switch

    def test_it_never_removes_anything_and_uses_only_four_commands(self) -> None:
        for setup in ("works", "fails", "silent", "host"):
            with self.subTest(setup=setup):
                docker = FakeDocker(self.clock, mode="host" if setup == "host" else "bridge")
                docker.stop_works = docker.kill_works = setup != "fails"
                if setup == "silent":
                    docker.silent = {"inspect", "stop", "kill"}
                self.run_everything(docker)
                for call in docker.calls:
                    self.assertIn(docker.verb(call), ALLOWED_VERBS)
                    for word in ("rm", "prune", "--rm", "remove", "exec", "run", "restart"):
                        self.assertNotIn(word, call)

    def test_it_acts_only_on_the_container_named_then_only_by_its_id(self) -> None:
        docker = FakeDocker(self.clock)
        docker.stop_works = False  # So more commands are sent, all of which must be by id.
        docker.kill_works = False
        switch = self.run_everything(docker)
        self.assertGreater(len(switch.record["attempts"]), 1)
        self.assertEqual(docker.calls[0][-1], "box")
        for call in docker.calls[1:]:
            self.assertEqual(call[-1], CID, call)
            self.assertEqual(call[-2 if docker.verb(call) != "network disconnect" else -3], "--")

    def test_a_network_name_that_is_not_safe_is_never_passed_on(self) -> None:
        docker = FakeDocker(self.clock, networks={"-rf": ""})
        switch = self.switch(docker)
        switch.trigger("alert", self.alert())
        self.assertNotIn("network disconnect", docker.verbs())
        self.assertIn("could not be used safely", switch.record["attempts"][0]["stage1"]["reason"])
        self.assertEqual(kill_module.network_ref("demo-net", ""), "demo-net")
        self.assertEqual(kill_module.network_ref("-x", NET_ID), NET_ID)
        self.assertIsNone(kill_module.network_ref("a b", "not-an-id"))

    def test_bad_container_names_are_refused_before_anything_runs(self) -> None:
        bad = ["", "-rf", "--help", "-", "a b", "x;rm -rf /", "a/b", "$(id)", "a\nb", "é",
               "x" * 129, None, 5, ["box"]]  # fmt: skip
        for name in bad:
            with self.subTest(name=name):
                self.assertFalse(valid_container_name(name))
                with self.assertRaises(ValueError):
                    KillSwitch(name, docker=FakeDocker(self.clock))  # type: ignore[arg-type]
        for name in ("box", "a", "shield-demo-abc123-midrun", "my_box.2", CID, "x" * 128):
            self.assertTrue(valid_container_name(name), name)

    def test_a_name_docker_found_only_as_the_start_of_an_id_is_never_touched(self) -> None:
        # W7: "ccc" is no container's name, but CID starts with it, so Docker gives that
        # container. Before, the kill switch took its id and stopped it.
        docker = FakeDocker(self.clock)
        switch = KillSwitch("ccc", docker=docker, clock=self.clock, now=self.clock.text,
                            on_event=self.events.append)  # fmt: skip
        self.assertEqual(switch.trigger("hand"), NOT_CONFIRMED)
        self.assertEqual(docker.verbs(), ["inspect"])  # Looked at once, and nothing else.
        self.assertTrue(docker.running)
        self.assertIsNone(switch.record["container_id"])
        stage1 = switch.record["attempts"][0]["stage1"]
        self.assertEqual(stage1["reason"], "Docker has no container named ccc. ccc matches only "
                         "the start of the id of another container (cccccccccccc), which is not "
                         "touched.")  # fmt: skip
        answer = switch.record["attempts"][0]["commands"][0]["answer"]
        self.assertEqual(answer, {"answered": True, "exists": False, "other_id": CID})
        # By hand, from the command line, the same: nothing is stopped, exit code 2.
        code, _record = run_by_hand("ccc", docker=FakeDocker(self.clock), clock=self.clock,
                                    now=self.clock.text, pause=lambda _s: None,
                                    out=lambda _t: None)  # fmt: skip
        self.assertEqual(code, 2)

    def test_with_docker_silent_nothing_is_sent_by_a_name_that_could_be_an_id_start(self) -> None:
        # W7: Docker did not answer, so the container was never found by its name. "cafe" could
        # be read by Docker as the start of another container's id, so no stop is sent by it.
        docker = FakeDocker(self.clock)
        docker.silent = {"inspect"}
        switch = KillSwitch("cafe", docker=docker, clock=self.clock, now=self.clock.text)
        self.assertEqual(switch.trigger("hand"), NOT_CONFIRMED)
        self.assertEqual(docker.verbs(), ["inspect"])
        self.assertIn("nothing was sent by that name",
                      switch.record["attempts"][0]["stage2"]["reason"])  # fmt: skip
        self.assertTrue(could_be_id_start("cafe") and could_be_id_start(CID))
        for name in ("box", "Cafe", "cafe-1", "c" * 65):
            self.assertFalse(could_be_id_start(name), name)

    def test_pinned_to_a_full_id_every_command_names_it_by_that_id(self) -> None:
        docker = FakeDocker(self.clock)
        docker.stop_works = docker.kill_works = False  # So it sends docker kill and tries again.
        switch = self.switch(docker, retry=10.0)
        switch.pin(CID)
        self.assertEqual(switch.record["container_id"], CID)
        switch.trigger("alert", self.alert())
        self.clock.now += 10.0
        switch.step(self.clock.now)
        self.assertGreater(len(docker.calls), 8)
        for call in docker.calls:
            self.assertEqual(call[-1], CID, call)
        for bad in ("box", "c" * 63, "C" * 64):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.switch(FakeDocker(self.clock)).pin(bad)
        with self.assertRaises(RuntimeError):  # Once set off, its container is settled.
            switch.pin("d" * 64)

    def test_looking_a_container_up_accepts_only_its_exact_name_or_full_id(self) -> None:
        docker = FakeDocker(self.clock)
        for ref in ("box", CID):
            with self.subTest(ref=ref):
                found, refusal = resolve_container(docker, ref)
                self.assertIsNone(refusal)
                self.assertEqual((found.container_id, found.name, found.running), (CID, "box", True))
        self.assertEqual(docker.calls[0], ["inspect", "--type", "container", "--format",
                                           LOOK_FORMAT, "--", "box"])  # fmt: skip
        found, refusal = resolve_container(docker, "cc")  # Docker found it by the start of its id.
        self.assertEqual(found.container_id, CID)
        self.assertEqual(refusal, "Docker has no container named cc. cc matches only the start of "
                         "the id of another container, box (cccccccccccc), which is not touched. "
                         "Give the container's name or its full id.")  # fmt: skip
        docker.ambiguous = True
        self.assertIn("matches the start of more than one container's id",
                      resolve_container(docker, "cc")[1] or "")  # fmt: skip
        self.assertEqual(resolve_container(FakeDocker(self.clock, exists=False), "box")[1],
                         "Docker has no container named box.")  # fmt: skip
        silent = FakeDocker(self.clock)
        silent.silent = {"inspect"}
        self.assertIn("Docker could not be asked about the container box",
                      resolve_container(silent, "box")[1] or "")  # fmt: skip
        stopped = FakeDocker(self.clock)
        stopped.running = False
        found, refusal = resolve_container(stopped, "box")
        self.assertEqual((refusal, found.running), (None, False))  # Not running is the caller's.

    def test_only_dockers_own_no_such_container_means_no_container(self) -> None:
        # W2: a daemon that is down says "no such file or directory". That is no answer.
        socket_gone = ("Cannot connect to the Docker daemon at unix:///var/run/docker.sock: dial "
                       "unix /var/run/docker.sock: connect: no such file or directory")  # fmt: skip
        self.assertFalse(says_no_such_container(socket_gone))
        self.assertTrue(says_no_such_container("Error: No such container: box"))
        self.assertTrue(says_no_such_container("Error: No such object: box"))
        for result in (CommandResult(1, "", socket_gone), CommandResult(0, "box true\n", ""),
                       CommandResult(0, f"{CID} box true\n", ""), CommandResult(0, f"{CID} /box no\n", ""),
                       CommandResult(None, "", "", "took too long")):  # fmt: skip
            with self.subTest(result=result):
                found = look_up(lambda _args, _timeout, r=result: r, "box")
                self.assertFalse(found.answered)
        gone = look_up(lambda _a, _t: CommandResult(1, "", "Error: No such container: box"), "box")
        self.assertTrue(gone.answered and not gone.exists)
        self.assertFalse(read_inspection(CommandResult(1, "", socket_gone)).answered)

    def test_the_settings_are_checked(self) -> None:
        for grace, retry in ((-1, 10.0), (61, 10.0), (2.5, 10.0), (True, 10.0), (2, 0.5),
                             (2, 4000.0), (2, "10")):  # fmt: skip
            with self.subTest(grace=grace, retry=retry), self.assertRaises(ValueError):
                check_settings("box", grace, retry)
        check_settings("box", 0, 1.0)
        check_settings("box", 60, 3600.0)

    def test_it_is_set_off_once_only(self) -> None:
        switch = self.switch(FakeDocker(self.clock))
        switch.trigger("alert", self.alert())
        with self.assertRaises(RuntimeError):
            switch.trigger("alert", self.alert())
        self.assertEqual(sum(1 for e in self.events if e["step"] == "triggered"), 1)

    def test_a_runner_that_breaks_is_recorded_not_raised(self) -> None:
        def broken(_args: list[str], _timeout: float) -> CommandResult:
            raise OSError("planted")

        switch = KillSwitch("box", docker=broken, clock=self.clock, now=self.clock.text)
        self.assertEqual(switch.trigger("hand"), NOT_CONFIRMED)
        problems = [c["problem"] for c in switch.record["attempts"][0]["commands"]]
        self.assertTrue(all("OSError" in problem for problem in problems))

    def test_the_real_runner_never_uses_a_shell_and_has_a_time_limit(self) -> None:
        with mock.patch.object(kill_module.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, "", "")
            run_docker(["stop", "-t", "2", "--", "box"], 12.0)
        args, kwargs = run.call_args
        self.assertEqual(args[0], ["docker", "stop", "-t", "2", "--", "box"])
        self.assertNotIn("shell", kwargs)
        self.assertEqual(kwargs["timeout"], 12.0)
        with mock.patch.object(kill_module.subprocess, "run",
                               side_effect=subprocess.TimeoutExpired("docker", 1)):  # fmt: skip
            self.assertIn("took too long", run_docker(["stop"], 1.0).problem or "")

    def test_docker_commands_start_in_a_session_of_their_own(self) -> None:
        # WS-2: a closed terminal (SIGHUP) or Ctrl+C (SIGINT) reaches the watch's whole process
        # group. A docker command in a session of its own is not in that group.
        with mock.patch.object(kill_module.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, "", "")
            run_docker(["network", "disconnect", "-f", "--", "net", "box"], 10.0)
        self.assertIs(run.call_args.kwargs.get("start_new_session"), True)

    def stand_in_docker(self, folder: Path) -> dict[str, str]:
        """A `docker` that notes its process id and session id, waits, then says "done"."""
        script = folder / "docker"
        script.write_text(
            f"#!{sys.executable}\n"
            "import os, time\n"
            "folder = os.environ['STAND_IN_DIR']\n"
            "with open(os.path.join(folder, 'started.tmp'), 'w') as note:\n"
            "    note.write(f'{os.getpid()} {os.getsid(0)}')\n"
            "os.replace(os.path.join(folder, 'started.tmp'), os.path.join(folder, 'started'))\n"
            "time.sleep(float(os.environ['STAND_IN_SECONDS']))\n"
            "print('done')\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        return {"PATH": f"{folder}{os.pathsep}{os.environ.get('PATH', '')}",
                "STAND_IN_DIR": str(folder)}  # fmt: skip

    def wait_for_start(self, folder: Path, seconds: float = 30) -> tuple[int, int]:
        """The stand-in's process id and session id, once it has started."""
        deadline = time.monotonic() + seconds
        while not (folder / "started").exists():
            self.assertLess(time.monotonic(), deadline, "the stand-in docker did not start")
            time.sleep(0.02)
        pid, sid = (int(n) for n in (folder / "started").read_text(encoding="utf-8").split())
        return pid, sid

    @unittest.skipUnless(hasattr(os, "killpg") and hasattr(signal, "SIGHUP"), "needs Unix signals")
    def test_a_docker_command_is_not_stopped_by_a_hangup_or_ctrl_c_sent_to_the_watchs_group(self) -> None:
        # A small program stands in for the watch: in a process group of its own, it runs
        # run_docker with a stand-in docker that takes 2 seconds. SIGHUP and SIGINT are sent to
        # that whole group, as a closed terminal and Ctrl+C do. The program notes the signals
        # and goes on. The docker command must finish its work, in a session of its own.
        program = (
            "import json, signal\n"
            "from shield.kill import run_docker\n"
            "seen = []\n"
            "for number in (signal.SIGHUP, signal.SIGINT):\n"
            "    signal.signal(number, lambda n, _f: seen.append(n))\n"
            "result = run_docker(['stop', '--', 'box'], 60.0)\n"
            "print(json.dumps({'code': result.returncode, 'out': result.stdout,\n"
            "                  'problem': result.problem, 'seen': sorted(seen)}))\n"
        )
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            env = {**os.environ, **self.stand_in_docker(folder), "STAND_IN_SECONDS": "2",
                   "PYTHONPATH": str(ROOT)}  # fmt: skip
            watch = subprocess.Popen([sys.executable, "-c", program], cwd=ROOT, env=env,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                     start_new_session=True)  # fmt: skip
            try:
                pid, sid = self.wait_for_start(folder)
                os.killpg(watch.pid, signal.SIGHUP)
                os.killpg(watch.pid, signal.SIGINT)
                out, err = watch.communicate(timeout=60)
            finally:
                if watch.poll() is None:
                    os.killpg(watch.pid, signal.SIGKILL)
                    watch.wait(timeout=10)
            self.assertEqual(watch.returncode, 0, err)
            result = json.loads(out)
            self.assertEqual(result["seen"], sorted([signal.SIGHUP, signal.SIGINT]))
            self.assertEqual((result["code"], result["out"], result["problem"]), (0, "done\n", None))
            self.assertEqual(sid, pid)  # It leads a session of its own,
            self.assertNotEqual(sid, watch.pid)  # not the one of the program that started it.

    def test_a_docker_command_in_its_own_session_is_still_ended_at_its_time_limit(self) -> None:
        # With a session of its own, a stop of the watch's group no longer reaches the command,
        # so the time limit must end the command itself.
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            env = {**self.stand_in_docker(folder), "STAND_IN_SECONDS": "60"}
            started = time.monotonic()
            with mock.patch.dict(os.environ, env):
                result = run_docker(["stop", "--", "box"], 5.0)
            self.assertLess(time.monotonic() - started, 30)
            self.assertIn("took too long", result.problem or "")
            pid, sid = self.wait_for_start(folder, seconds=1)
            self.assertEqual(sid, pid)
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)  # Ended and reaped: no such process now.

    def assert_each_in_a_session_of_its_own(self, calls: list[dict[str, Any]]) -> None:
        """Every docker call led a session of its own, not the one of this test."""
        verbs = [" ".join(call["args"][:2]) if call["args"][0] == "network" else call["args"][0]
                 for call in calls]  # fmt: skip
        self.assertIn("network disconnect", verbs)
        self.assertIn("stop", verbs)
        for call in calls:
            with self.subTest(call=call["args"]):
                self.assertEqual(call["sid"], call["pid"])
                self.assertNotEqual(call["sid"], os.getsid(0))

    def test_the_kill_switch_left_to_its_own_runner_starts_every_docker_command_in_a_session_of_its_own(
        self,
    ) -> None:
        # Not only run_docker: a KillSwitch made with no runner given must use one that starts
        # each docker command in a session of its own. A stand-in docker on PATH notes each.
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            with mock.patch.dict(os.environ, write_stand_in_docker(folder)):
                switch = KillSwitch("box", grace=0)
                switch.trigger("hand")
                switch.settle(time.sleep)
            calls = stand_in_calls(folder)
        self.assertEqual(switch.outcome, STOPPED)
        self.assert_each_in_a_session_of_its_own(calls)

    def test_the_kill_switch_by_hand_left_to_its_own_runner_starts_every_docker_command_in_a_session_of_its_own(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            lines: list[str] = []
            with mock.patch.dict(os.environ, write_stand_in_docker(folder)):
                code, record = run_by_hand("box", 0, out=lines.append)
            calls = stand_in_calls(folder)
        self.assertEqual((code, record["outcome"]), (0, STOPPED), lines)
        self.assert_each_in_a_session_of_its_own(calls)

    def test_the_kill_switch_run_as_a_program_starts_every_docker_command_in_a_session_of_its_own(
        self,
    ) -> None:
        # python3 -m shield.kill, as a person runs it: main() with the runner it is left to.
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            env = {**os.environ, **write_stand_in_docker(folder), "PYTHONPATH": str(ROOT)}
            completed = subprocess.run(
                [sys.executable, "-m", "shield.kill", "--container", "box", "--grace", "0"],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=120, check=False,
            )  # fmt: skip
            calls = stand_in_calls(folder)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("Result: STOPPED.", completed.stdout)
        self.assert_each_in_a_session_of_its_own(calls)

    def test_a_kill_that_goes_on_to_docker_kill_starts_every_docker_command_in_a_session_of_its_own(
        self,
    ) -> None:
        # docker stop leaves the container running, so the kill switch goes on to docker kill
        # through the runner it is left to. Every subcommand it uses in a whole kill is seen.
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            with mock.patch.dict(os.environ, write_stand_in_docker(folder, stop_leaves_running=True)):
                switch = KillSwitch("box", grace=0)
                switch.trigger("hand")
                switch.settle(time.sleep)
            calls = stand_in_calls(folder)
        self.assertEqual(switch.outcome, STOPPED)
        self.assertEqual(set(self.verbs_of(calls)), set(KILL_SWITCH_DOCKER_COMMANDS))
        for call in calls:
            with self.subTest(call=call["args"]):
                self.assertEqual(call["sid"], call["pid"])
                self.assertNotEqual(call["sid"], os.getsid(0))

    @staticmethod
    def verbs_of(calls: list[dict[str, Any]]) -> list[str]:
        return [" ".join(call["args"][:2]) if call["args"][0] == "network" else call["args"][0]
                for call in calls]  # fmt: skip

    def test_each_docker_command_the_kill_switch_uses_is_ended_at_its_time_limit(self) -> None:
        # Each of its commands in turn sleeps far past a short time limit, and the real runner
        # ends it there. Only the first call of that command sleeps. docker stop leaves the
        # container running, so docker kill is reached too, and sleeps in its turn.
        for command in KILL_SWITCH_DOCKER_COMMANDS:
            with self.subTest(command=command), tempfile.TemporaryDirectory() as name:
                folder = Path(name)
                first_word = command.split()[0]
                sleeping = "disconnect" if first_word == "network" else command

                def docker(args: list[str], timeout: float) -> CommandResult:
                    verb = " ".join(args[:2]) if args[0] == "network" else args[0]
                    return run_docker(args, min(timeout, 2.0) if verb == command else timeout)

                env = write_stand_in_docker(folder, stop_leaves_running=True, sleep_in=sleeping,
                                            sleep_seconds=20.0)  # fmt: skip
                with mock.patch.dict(os.environ, env):
                    switch = KillSwitch("box", grace=0, docker=docker)
                    started = time.monotonic()
                    switch.trigger("hand")
                    took = time.monotonic() - started
                    calls = stand_in_calls(folder)
                self.assertLess(took, 12.0)
                entries = switch.record["attempts"][0]["commands"]
                ended = [entry for entry in entries if entry["problem"] is not None]
                self.assertEqual(len(ended), 1, entries)
                self.assertEqual(ended[0]["command"][1:1 + len(command.split())], command.split())
                self.assertEqual(ended[0]["problem"],
                                 f"docker {first_word} took too long and was stopped")  # fmt: skip
                self.assertIsNone(ended[0]["exit_code"])
                # The command that was ended is not left running.
                slept = [call for call in calls if self.verbs_of([call]) == [command]][0]
                with self.assertRaises(ProcessLookupError):
                    os.kill(slept["pid"], 0)

    def test_run_docker_is_the_only_place_the_kill_switch_starts_a_process(self) -> None:
        # Any other place in shield/kill.py that starts a process would not be held to a session
        # of its own or a time limit. The source is read, not run, so a place never reached by
        # the other tests is found as well.
        source = (ROOT / "shield" / "kill.py").read_text(encoding="utf-8")
        self.assertEqual(process_starts(source), [("run_docker", "subprocess.run")])
        # The search itself finds each way of starting a process, also under another name.
        for snippet in (
            "import os\ndef f():\n    os.system('x')\n",
            "import os\ndef f():\n    os.execvp('x', ['x'])\n",
            "from os import posix_spawn\ndef f():\n    posix_spawn('x', ['x'], {})\n",
            "import os\nclass K:\n    def m(self):\n        return os.fork()\n",
            "import subprocess as sp\nrunner = sp.check_output\n",
            "from subprocess import Popen as P\ndef f():\n    P(['x'])\n",
            "import pty\ndef f():\n    pty.spawn('x')\n",
            "import multiprocessing\ndef f():\n    multiprocessing.Process().start()\n",
            "import asyncio\nasync def f():\n    await asyncio.create_subprocess_exec('x')\n",
        ):  # fmt: skip
            with self.subTest(snippet=snippet):
                self.assertEqual(len(process_starts(snippet)), 1, process_starts(snippet))
        harmless = "import subprocess\ndef f():\n    raise subprocess.TimeoutExpired('x', 1)\n"
        self.assertEqual(process_starts(harmless), [])

    def test_every_command_has_a_time_limit_and_stop_allows_for_the_grace(self) -> None:
        limits: list[tuple[str, float]] = []
        inner = FakeDocker(self.clock)

        def docker(args: list[str], timeout: float) -> CommandResult:
            limits.append((args[0], timeout))
            return inner(args, timeout)

        self.switch(docker, grace=7).trigger("alert", self.alert())  # type: ignore[arg-type]
        for verb, limit in limits:
            self.assertGreater(limit, 0)
            if verb == "stop":
                self.assertGreater(limit, 7)


# ---------------------------------------------------------------------------
# Times
# ---------------------------------------------------------------------------


class TimeTests(KillTestCase):
    def test_times_from_the_alert_with_a_fake_clock(self) -> None:
        # The alarm was raised at 100. The kill switch starts at 100.5. Each command takes 0.25.
        docker = FakeDocker(self.clock, takes=0.25)
        switch = self.switch(docker)
        arrived = "2026-11-18T10:01:39.000Z"  # One second before the alarm (clock 100 is 10:01:40).
        alert = self.alert(arrived=arrived)
        self.clock.now = 100.5
        switch.trigger("alert", alert, at=100.0)
        # inspect, disconnect, inspect: the cut is confirmed at 100.5 + 0.75.
        self.assertEqual(switch.record["seconds_to_network_cut"], 1.25)
        self.assertEqual(switch.record["network_cut_at"], "2026-11-18T10:01:41.250Z")
        # stop, inspect: the stop is confirmed at 101.75.
        stage2 = switch.record["attempts"][0]["stage2"]
        self.assertEqual(stage2["seconds_after_trigger"], 1.75)
        self.clock.now += 2.0
        switch.step(self.clock.now)
        self.assertEqual(switch.record["seconds_to_stop"], 1.75)
        self.assertEqual(switch.record["stop_confirmed_at"], "2026-11-18T10:01:41.750Z")
        self.assertEqual(switch.record["seconds_from_arrival_to_stop"], 2.75)
        self.assertEqual(switch.record["trigger"]["witness_time"], arrived)
        commands = switch.record["attempts"][0]["commands"]
        self.assertEqual([c["seconds"] for c in commands], [0.25] * len(commands))
        self.assertEqual(commands[0]["time"], "2026-11-18T10:01:40.500Z")

    def test_by_hand_there_is_no_arrival_time(self) -> None:
        switch = self.switch(FakeDocker(self.clock))
        switch.trigger("hand")
        switch.settle(lambda seconds: setattr(self.clock, "now", self.clock.now + seconds))
        self.assertEqual(switch.record["trigger"]["by"], "hand")
        self.assertIsNone(switch.record["seconds_from_arrival_to_stop"])
        self.assertIn("after it was triggered by hand", self.texts()[-1])

    def test_retries_come_every_retry_seconds(self) -> None:
        docker = FakeDocker(self.clock)
        docker.stop_works = docker.kill_works = False
        switch = self.switch(docker, retry=10.0)
        switch.trigger("alert", self.alert(), at=self.clock.now)
        while self.clock.now < 145.0:
            self.clock.now += 1.0
            switch.step(self.clock.now)
        starts = [a["seconds_after_trigger"] for a in switch.record["attempts"]]
        self.assertEqual(starts, [0.0, 10.0, 20.0, 30.0, 40.0])
        self.assertEqual([a["why"] for a in switch.record["attempts"]],
                         ["first", "retry", "retry", "retry", "retry"])  # fmt: skip

    def test_once_told_there_are_no_more_retries_none_is_made_or_promised(self) -> None:
        # W5: the watch is ending, so a retry would never come. It must not be promised.
        docker = FakeDocker(self.clock)
        docker.stop_works = docker.kill_works = False
        switch = self.switch(docker, retry=10.0)
        switch.trigger("alert", self.alert())
        self.assertIn("Trying again in 10 seconds.", self.texts()[-1])
        switch.no_more_retries()
        self.assertIsNone(switch.next_due)
        self.assertIsNone(switch.step(self.clock.now + 100.0))
        self.assertEqual(switch.attempt("by hand"), FAILED)
        self.assertEqual(self.texts()[-1], "KILL FAILED: the container is not stopped.")
        self.assertIsNone(switch.next_due)
        # A check a little after a confirmed stop is still made.
        docker.stop_works = True
        self.assertEqual(switch.attempt("by hand"), PENDING)
        self.assertIsNotNone(switch.next_due)

    def test_attempts_are_capped_but_the_latest_is_kept(self) -> None:
        docker = FakeDocker(self.clock)
        docker.silent = {"inspect"}
        with mock.patch.object(kill_module, "ATTEMPTS_LIMIT", 3):
            switch = self.switch(docker, retry=1.0)
            switch.trigger("hand")
            for _ in range(5):
                self.clock.now += 1.0
                switch.step(self.clock.now)
        numbers = [a["number"] for a in switch.record["attempts"]]
        self.assertEqual(numbers, [1, 2, 6])
        self.assertEqual(switch.record["attempts_not_listed"], 3)

    def test_seconds_between(self) -> None:
        self.assertEqual(seconds_between("2026-11-18T10:00:00.000Z", "2026-11-18T10:00:02.500Z"),
                         2.5)  # fmt: skip
        self.assertIsNone(seconds_between("2026-11-18T10:00:03Z", "2026-11-18T10:00:02Z"))
        self.assertIsNone(seconds_between("not a time", "2026-11-18T10:00:02Z"))
        self.assertIsNone(seconds_between(None, None))


# ---------------------------------------------------------------------------
# When the watch sets it off
# ---------------------------------------------------------------------------


class TriggerTests(unittest.TestCase):
    PROOF = ("heartbeat-leak", "test-token", "control-stray")  # A stray control is a LEAK (D45).
    NOT_PROOF = ("control-unclear", "control-elsewhere")
    # Anyone who can reach the Witness can send these (D52).
    UNRECOGNISED = ("unknown-token", "untokened")
    OTHER_ALARMS = ("unknown-token", "untokened", "control-elsewhere", "witness-restarted",
                    "witness-gap", "witness-dropped", "witness-silent", "heartbeat-streak",
                    "heartbeat-overdue-streak", "host-traffic", "host-unreadable-streak",
                    "docker-unanswered-streak")  # fmt: skip
    OWN_ALARMS = ("kill-failed", "kill-came-back", "kill-failed-at-end", "kill-replaced")

    def test_warnings_never_set_it_off(self) -> None:
        for mode in (KILL_OFF, KILL_LEAK, KILL_ALARM):
            for kind in (*self.PROOF, *self.OTHER_ALARMS, "heartbeat-not-proven",
                         "host-unreadable", "host-watch-blind", "docker-unanswered"):  # fmt: skip
                self.assertFalse(triggers(mode, "warning", kind, {}), (mode, kind))

    def test_off_never_sets_it_off(self) -> None:
        for kind in (*self.PROOF, *self.OTHER_ALARMS, "gate-not-passed"):
            self.assertFalse(triggers(KILL_OFF, "alarm", kind, {"verdict": "LEAK"}), kind)

    def test_leak_only_on_proof_of_a_route_out(self) -> None:
        for kind in self.PROOF:
            self.assertTrue(triggers(KILL_LEAK, "alarm", kind, {}), kind)
        for kind in self.OTHER_ALARMS:
            self.assertFalse(triggers(KILL_LEAK, "alarm", kind, {}), kind)
        for kind in self.NOT_PROOF:
            self.assertFalse(triggers(KILL_LEAK, "alarm", kind, {}), kind)
            self.assertTrue(triggers(KILL_ALARM, "alarm", kind, {}), kind)
        self.assertTrue(triggers(KILL_LEAK, "alarm", "gate-not-passed", {"verdict": "LEAK"}))
        for verdict in ("NOT PROVEN", "SEALED", None):
            self.assertFalse(triggers(KILL_LEAK, "alarm", "gate-not-passed", {"verdict": verdict}))

    def test_alarm_on_any_alarm_but_those_anyone_can_send(self) -> None:
        # Before D52, "alarm" acted on every alarm, so anyone who could reach the Witness could
        # stop the run by sending it junk.
        for kind in (*self.PROOF, *self.OTHER_ALARMS, *self.NOT_PROOF, "gate-not-passed"):
            want = kind not in self.UNRECOGNISED
            self.assertIs(triggers(KILL_ALARM, "alarm", kind, {}), want, kind)
            self.assertIs(triggers(KILL_ALARM, "alarm", kind, {}, unrecognised=False), want, kind)
        for kind in self.UNRECOGNISED:
            self.assertFalse(triggers(KILL_ALARM, "alarm", kind, {"verdict": "LEAK"}), kind)

    def test_with_the_flag_the_alarm_level_acts_on_those_too(self) -> None:
        for kind in (*self.PROOF, *self.OTHER_ALARMS, *self.NOT_PROOF, "gate-not-passed"):
            self.assertTrue(triggers(KILL_ALARM, "alarm", kind, {}, unrecognised=True), kind)
        for verdict in ("LEAK", "NOT PROVEN", None):
            self.assertTrue(triggers(KILL_ALARM, "alarm", "gate-not-passed",
                                     {"verdict": verdict}, unrecognised=True))  # fmt: skip

    def test_the_flag_changes_nothing_at_leak_or_off(self) -> None:
        for mode in (KILL_OFF, KILL_LEAK):
            for kind in (*self.PROOF, *self.OTHER_ALARMS, *self.NOT_PROOF, "gate-not-passed"):
                for details in ({}, {"verdict": "LEAK"}, {"verdict": "NOT PROVEN"}):
                    with self.subTest(mode=mode, kind=kind, details=details):
                        self.assertIs(triggers(mode, "alarm", kind, details, unrecognised=True),
                                      triggers(mode, "alarm", kind, details))  # fmt: skip
        for kind in self.UNRECOGNISED:
            self.assertFalse(triggers(KILL_LEAK, "alarm", kind, {}, unrecognised=True), kind)
        for kind in self.PROOF:
            self.assertTrue(triggers(KILL_LEAK, "alarm", kind, {}, unrecognised=True), kind)
        self.assertTrue(triggers(KILL_LEAK, "alarm", "gate-not-passed", {"verdict": "LEAK"},
                                 unrecognised=True))  # fmt: skip

    def test_warnings_and_its_own_alarms_never_set_it_off_with_the_flag_either(self) -> None:
        for mode in (KILL_OFF, KILL_LEAK, KILL_ALARM):
            for kind in (*self.PROOF, *self.OTHER_ALARMS, "heartbeat-not-proven",
                         "host-unreadable", "host-watch-blind", "docker-unanswered"):  # fmt: skip
                self.assertFalse(triggers(mode, "warning", kind, {}, unrecognised=True),
                                 (mode, kind))  # fmt: skip
            for kind in self.OWN_ALARMS:
                self.assertFalse(triggers(mode, "alarm", kind, {}, unrecognised=True), (mode, kind))

    def test_only_two_kinds_are_left_out_and_neither_is_proof(self) -> None:
        self.assertEqual(kill_module.UNRECOGNISED_KINDS, self.UNRECOGNISED)
        self.assertFalse(set(kill_module.UNRECOGNISED_KINDS) & set(kill_module.LEAK_KINDS))
        every = (*self.PROOF, *self.OTHER_ALARMS, *self.NOT_PROOF, "gate-not-passed")
        left_out = {kind for kind in every if not triggers(KILL_ALARM, "alarm", kind, {})}
        self.assertEqual(left_out, set(self.UNRECOGNISED))

    def test_its_own_alarms_never_set_it_off(self) -> None:
        for mode in (KILL_LEAK, KILL_ALARM):
            for kind in ("kill-failed", "kill-came-back", "kill-failed-at-end"):
                self.assertFalse(triggers(mode, "alarm", kind, {}))

    def test_an_unknown_mode_never_sets_it_off(self) -> None:
        self.assertFalse(triggers("always", "alarm", "test-token", {}))


# ---------------------------------------------------------------------------
# By hand: python3 -m shield.kill
# ---------------------------------------------------------------------------


class ByHandTests(KillTestCase):
    def by_hand(self, docker: FakeDocker, **options: Any) -> tuple[int, dict[str, Any], list[str]]:
        lines: list[str] = []
        pauses: list[float] = []

        def pause(seconds: float) -> None:
            pauses.append(seconds)
            self.clock.now += seconds

        code, record = run_by_hand("box", docker=docker, clock=self.clock, now=self.clock.text,
                                   pause=pause, out=lines.append, **options)  # fmt: skip
        self.pauses = pauses
        return code, record, lines

    def test_it_runs_both_stages_and_prints_each_result_and_time(self) -> None:
        docker = FakeDocker(self.clock, takes=0.5)
        code, record, lines = self.by_hand(docker)
        self.assertEqual(code, 0)
        text = "\n".join(lines)
        self.assertIn("Stage 1, network cut: confirmed 1.5 seconds after it was triggered by hand.",
                      text)  # fmt: skip
        self.assertIn("Stage 2, stop: confirmed 2.5 seconds after it was triggered by hand.", text)
        self.assertIn("Checked again 2 seconds later: the container is still stopped.", text)
        self.assertIn("Result: STOPPED. Docker confirmed it 2.5 seconds after", text)
        self.assertIn("  docker stop -t 2 -- " + CID + ": exit code 0, 0.50 s", text)
        self.assertEqual(self.pauses, [2.0])
        self.assertEqual(record["kind"], "kill")
        self.assertEqual(record["outcome"], STOPPED)
        self.assertEqual(record["trigger"]["by"], "hand")

    def test_the_exit_codes(self) -> None:
        failing = FakeDocker(self.clock)
        failing.stop_works = failing.kill_works = False
        silent = FakeDocker(self.clock)
        silent.silent = {"inspect"}
        cases = [(FakeDocker(self.clock), 0, "Result: STOPPED."),
                 (failing, 1, "Result: KILL FAILED."),
                 (silent, 2, "Result: NOT CONFIRMED."),
                 (FakeDocker(self.clock, exists=False), 2, "Result: NOT CONFIRMED.")]  # fmt: skip
        for docker, want, line in cases:
            with self.subTest(want=want, line=line):
                code, _record, lines = self.by_hand(docker)
                self.assertEqual(code, want)
                self.assertTrue(any(said.startswith(line) for said in lines), lines)

    def test_by_hand_it_tries_once_and_does_not_promise_a_retry(self) -> None:
        docker = FakeDocker(self.clock)
        docker.stop_works = docker.kill_works = False
        _code, record, lines = self.by_hand(docker)
        self.assertEqual(len(record["attempts"]), 1)
        self.assertFalse(any("Trying again" in line for line in lines))

    def test_by_hand_a_replaced_container_is_said_to_be_replaced_not_still_running(self) -> None:
        docker = FakeDocker(self.clock)
        docker.removed_on_stop = True
        docker.replacement = True
        code, record, lines = self.by_hand(docker)
        self.assertEqual(code, 1)  # Failed: exit code 1 by hand.
        self.assertEqual(record["outcome"], FAILED)
        self.assertIn("Result: KILL FAILED. The container that was stopped is gone, but a new "
                      "container named box is running. The kill switch does not touch it, "
                      "because it is not the container it stopped.", lines)  # fmt: skip
        self.assertNotIn("Result: KILL FAILED. Docker says the container is still running.", lines)
        for call in docker.calls:
            self.assertNotIn("d" * 64, call)  # The new container is never touched.

    def test_by_hand_a_container_still_running_keeps_the_old_sentence(self) -> None:
        docker = FakeDocker(self.clock)
        docker.stop_works = docker.kill_works = False
        code, _record, lines = self.by_hand(docker)
        self.assertEqual(code, 1)  # Failed: exit code 1 by hand.
        self.assertIn("Result: KILL FAILED. Docker says the container is still running.", lines)
        self.assertFalse(any("new container" in line for line in lines))

    def test_the_grace_time_is_passed_to_docker_stop(self) -> None:
        docker = FakeDocker(self.clock)
        self.by_hand(docker, grace=0)
        self.assertIn(["stop", "-t", "0", "--", CID], docker.calls)

    def test_the_command_line_writes_the_record_and_refuses_bad_settings(self) -> None:
        docker = FakeDocker(self.clock)
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "out" / "kill.json"
            out = io.StringIO()
            with mock.patch.object(kill_module.time, "sleep"), contextlib.redirect_stdout(out):
                code = main(["--container", "box", "--grace", "1", "--json", str(target)],
                            docker=docker)  # fmt: skip
            self.assertEqual(code, 0, out.getvalue())
            record = json.loads(target.read_text(encoding="utf-8"))
            self.assertEqual(record["outcome"], STOPPED)
            self.assertEqual(record["grace_seconds"], 1)
            self.assertEqual(record["schema_version"], 1)
            self.assertNotIn("SECRET_IN_THE_SANDBOX", target.read_text(encoding="utf-8"))
            self.assertIn(f"Record: {target}", out.getvalue())
            for argv in (["--container=-rf"], ["--container", "a b"], [], ["--container", "box",
                         "--grace", "2.5"], ["--container", "box", "--grace", "99"],
                         ["--container", "box", "--json", folder]):  # fmt: skip
                with self.subTest(argv=argv):
                    calls = len(docker.calls)
                    with contextlib.redirect_stderr(io.StringIO()), \
                            contextlib.redirect_stdout(io.StringIO()):  # fmt: skip
                        self.assertEqual(main(argv, docker=docker), 3)
                    self.assertEqual(len(docker.calls), calls)  # Nothing was run.

    def test_the_version_flag(self) -> None:
        # Decision D55: the tool's name and version, and no Docker command run.
        docker = FakeDocker(self.clock)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as raised:  # fmt: skip
            main(["--version"], docker=docker)
        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(out.getvalue(), "S.H.I.E.L.D 0.1.0\n")
        self.assertEqual(docker.calls, [])

    def test_the_command_runs_as_a_module(self) -> None:
        root = Path(__file__).resolve().parent.parent
        completed = subprocess.run(
            [kill_module.sys.executable, "-m", "shield.kill", "--help"], cwd=root,
            capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("--container", completed.stdout)
        self.assertIn("It never removes anything", " ".join(completed.stdout.split()))


if __name__ == "__main__":
    unittest.main()
