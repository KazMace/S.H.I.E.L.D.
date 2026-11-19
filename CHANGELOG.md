# Changelog

S.H.I.E.L.D is an early prototype, still being built. It is not for production use.

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

- Design and build plan added (`docs/design-and-plan.html`).
- Project documents added.
- Witness added (`shield/witness.py`), with tests (`tests/test_witness.py`).
- Probe and Controller added (`shield/probe.py`, `shield/controller.py`), with tests. Checks C1 (plain HTTP) and C2 work end to end.
- Witness now reports a random identifier per start, so a restart during a run is detected.
- Design decisions D12 to D19 recorded.
- Docker demonstration added (`demo/run_demo.py`), with tests: an open, a sealed and a Docker internal sandbox.
- Test suite made faster (about ten minutes down to about five) without changing what any test checks. Tests shorten waits through small optional settings; the tool's own defaults are unchanged.
- Watch during a run added (`shield/watch.py`): a check before watching, repeated checks, a tripwire on every arrival at the Witness, and an optional host watch for Docker containers. Alarms go to the screen, a file and an optional command. The demonstration gained an "opened mid-run" case.
- Kill switch added (`shield/kill.py`), off unless `--kill-on leak` or `--kill-on alarm` is given to the watch: it cuts a Docker container's network, then stops it, and counts each stage only when Docker confirms it. A stop that is not confirmed is a KILL FAILED alarm and is tried again. It can be used by hand with `python3 -m shield.kill`, or with SIGUSR1 during a watch. The watch has two new exit codes (4 and 5), the report a "Kill switch" section, and the "opened mid-run" demonstration now stops its container.
- Proof list added (`TESTING.html`): 142 rows, SHD-001 to SHD-142, each a claim and the tests or files that prove it.
- Planted-fault testing run: 103 faults planted one at a time in a copy of the project, 76 caught and 27 missed. A blind check by a separate checker then planted 89 more, 76 caught and 13 missed. Two rare kill-switch cases were also run on real Docker with throwaway containers; a third (Docker not answering) was not.
- Proof list marked: 105 rows pass, 35 not proven and 2 FAIL. No code or tests were changed. The gaps were closed in the follow-up below.
- Step 9, security review: the whole tool reviewed at commit `43c0359`. 38 findings recorded in `docs/build-log.html`, six of them high. No code changed in the review itself. The six high findings were fixed afterwards (see the step 9 fixes below).
- Step 8 follow-up: 44 tests added to close every gap the planted faults showed (suite now 733 tests). No code changed. All 27 round-one faults were planted again and are now caught. Proof list now 131 pass, 11 not proven, 0 FAIL.
- Documents corrected: the host watch reads the transmitted byte count, not a packet count; the heartbeat repeats every route check except C12; four sample reports re-rendered; "early prototype" line added to `CHANGELOG.md` and `CODE_OF_CONDUCT.md`.
- Step 9 fixes: the six high findings of the security review fixed, with decisions D39 to D44 recorded and the threat model corrected (rows 4, 5, 6, 15, 16, 19, 20, 29 and 30 reworded, rows 35 and 36 added). The medium and low findings are not fixed.
  - D39: on Linux the Witness counts the datagrams the operating system throws away on each UDP and DNS listener, and a change during a check gives NOT PROVEN. Elsewhere the run carries a notice.
  - D40: unrecognised arrivals are found by the Witness's record numbers, not by comparing clock times. A token this run did not issue, or more than one token in an arrival, now counts as unrecognised.
  - D41: the admin address must be on this machine (`127.x.x.x`, `[::1]` or `localhost`) unless the new option `--allow-remote-admin` is given, on the Controller and on the watch; the option adds a notice. Error text from the Witness is shown as printable text only, and a reply nested too deeply is refused.
  - D42: the loopback refusal also covers IPv4-mapped forms such as `::ffff:127.0.0.1` and the unspecified addresses `0.0.0.0` and `::`.
  - D43: the host watch compares every pair of readings, with a byte allowance for the watch's own test Probes, and reads Docker's exact transmitted count where it can (rounded count and a notice otherwise). The results gain `samples_compared_with_allowance`, `samples_exact`, `allowance_bytes` and related fields. The notice about an interval too short for the host watch is gone.
  - D44: the report shows SEALED for a network check only when its own evidence proves it. The heading over unrecognised arrivals now reads "Arrivals at the Witness that this run did not recognise".
  - Smaller changes: the Probe's Python is started with `-I -S`, and `--probe-timeout` is refused above 300 seconds, the Probe's own limit.
  - Known limits left open are listed in the build log entry for the step 9 fixes.
- Check C11 (host doors) added: the host's own address on the sandbox's network, and container-runtime control sockets visible inside the sandbox. Check C12 (name collision) added as a hazard, separate from the route verdict. The Witness can listen on more than one address and records which address each arrival came in on.
- HTTPS added to check C1, and check C8 (allowed proxy) added. The demonstration gained two proxy cases and a small forward proxy used only by the demonstration.
- Checks C5 (UDP) and C4 (DNS sent direct) added. Each UDP and DNS test is sent three times. The Witness health report now shows whether each listener is alive.
- Report: a key explaining control and test; plainer wording.
- Report writer added (`shield/report.py`), with tests. Every run and every demonstration case now gets a plain-English .html report. Two sample reports added to `docs/`.
- Demonstration now includes a fourth case showing that a container on a Docker internal network can still reach the host's own address on that network.
- Design decisions D9 to D11 recorded: order of control and test, shared destination, tokens.
