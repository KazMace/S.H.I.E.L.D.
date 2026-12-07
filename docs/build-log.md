[README](../README.md) · [Design and build plan](design-and-plan.md)

# S.H.I.E.L.D build log

S.H.I.E.L.D · 16 Nov 2026 · Kaiser Mace

> **Status: early prototype, not for production use.** The first build plan (steps 0 to 10) is built. Five of the twelve planned checks are not built yet. The latest entry below shows how far it has got.

**Note, 24 November 2026: who did the work.** S.H.I.E.L.D was designed, directed and checked by Kaiser Mace and built with AI coding tools. Its security review and blind checks were also done by AI tools he directed. No person or firm outside the project has reviewed it.

**Note, 24 November 2026: private notes.** Some entries name the author's private working notes. They are kept outside this repository and are not published.

**Note, 24 November 2026: words used in the entries.** Some entries use words from the AI tools the project was built with.

- "The main session" is the AI session Kaiser Mace worked in, which directed the helpers.
- In the entries for steps 1 to 7, "the builder" was an AI helper and "the reviewer" was the main session. Kaiser Mace directed both and agreed each step.
- A "usage limit" is the AI service's limit on how much it can be used in a period. Work stopped by one was picked up again from where it stopped.
- The "safety check" in the step 7 entry was an automatic content filter in the AI service. It declined one design request for the kill switch, a part of the tool that deals with security. The design was then written in the main session and built the next day, as the step 7 entry records. The filter changed nothing in the tool.
- The "marking tool" is a small script, kept outside this repository, that copies a checker's marks into the proof list (`TESTING.html`).

Every build step gets an entry here: what was done, how it was checked, and what was found, including failures. Entries are listed newest last. Step numbers follow the build order in the [roadmap](roadmap.md).

## 16 November 2026

**Date:** 16 November 2026

**Step:** Before step 0, and step 0 (documents)

**What was done:**

- The existing tools were reviewed. See [prior work](prior-work.md).
- The Cloud Security Alliance research note summarising the summer 2026 incidents was read.
- The [design and build plan](design-and-plan.md) was written and agreed by Kaiser Mace.
- The repository was created locally with its documents (step 0 of the build order).

**How it was checked:** Each document was read against the research notes and the design. The .html pages were checked by script for balanced tags. No code exists yet, so nothing was run.

**Result:** Design agreed. Documents created locally. Nothing has been published.

**Open issues:** The [threat model](threat-model.md) lists open points for the design to settle before the steps they affect: the order and timing of control and test, how the Witness accepts traffic from the sandbox side, what happens if the kill switch fails, and what the host watch treats as unusual. The author's background and contact details are still to be added to the funder page. *Note, 24 November 2026: the author's background and contact details are now on the funder page.*

## 16 November 2026: step 1, the Witness

**Date:** 16 November 2026

**Step:** Step 1. Witness: web, TCP and UDP listener that logs tokens

**What was done:**

- Two open points from the threat model were settled first and recorded as decisions D9 and D10, with the token rule as D11. See the [decision record](decisions.md).
- The Witness was written in `shield/witness.py`, using the Python standard library only. It listens for HTTP, raw TCP and UDP, records every arrival, and keeps nothing that was sent except a valid token.
- An admin interface, protected by a secret and reachable only from the same machine by default, lets the Controller ask what arrived.
- 37 tests were written in `tests/test_witness.py`.

**How it was checked:**

- The tests were run again by the reviewer: 37 tests, all passed.
- The code was read in full by the reviewer.
- Seven faults were planted in copies of the code, one at a time, to see whether the tests notice: storing what was sent, skipping the secret check, accepting a token outside the web path, ignoring the record limit, ignoring the connection limit, and two that loosen the token pattern.
- The Witness was started from the command line, sent one token, asked what had arrived, and stopped.

**Result:** All 37 tests pass. Six of the seven planted faults were caught. The seventh allowed one extra word in the token pattern that no test happened to use; a broader version of the same fault was caught. The command-line run recorded the token and stopped cleanly.

**Open issues:**

- Check C1 covers HTTP and HTTPS, and the Witness has HTTP only so far. HTTPS needs a certificate; to be settled in step 2.
- A flood of arrivals could fill the record limit, after which later tokens are only counted. The Controller (step 2) must treat any dropped arrivals as NOT PROVEN. The second control in decision D9 also catches this.
- If the UDP listener stops after an unexpected error, the health report does not show it. The second control would fail, giving NOT PROVEN, but the health report should say so.
- The admin interface uses plain HTTP, so it must stay on the same machine until a public Witness is designed.
- Planted-fault testing here was a first pass. The full version, and the blind checker, are step 8.

## 16 November 2026: step 2, the Probe and the Controller

**Date:** 16 November 2026

**Step:** Step 2. Probe C1 and C2, Controller, control-and-test verdict logic

**What was done:**

- The Probe was written in `shield/probe.py`. It sends one token over one route, once, and only to the Witness address it is given.
- The Controller was written in `shield/controller.py`. For each check it sends control, test, control, asks the Witness what arrived, and decides SEALED, LEAK or NOT PROVEN.
- The verdict rules are one small function, tested against every combination of its seven inputs (128 cases, of which exactly one gives SEALED).
- The first review found four ways the tool could still wrongly say SEALED. Each was fixed and recorded: decisions D15 to D18 in the [decision record](decisions.md). D19 stops check C2 being skipped silently.
- The Witness now reports a random identifier per start, so a restart during a run is detected.

**How it was checked:**

- The full test suite was run again by the reviewer: 102 tests, all passed.
- All of the Probe and Controller code was read by the reviewer.
- Twelve faults were planted in copies of the Controller, one at a time: for example ignoring a test arrival, ignoring a missing control, ignoring an unrecognised arrival, and losing a LEAK in the overall verdict.
- The reviewer ran the whole tool from the command line three times: with a sandbox that is open, with one that has no network, and with the default loopback address not allowed.

**Result:**

- All 102 tests pass.
- Ten of the twelve planted faults were caught at first. The two that were missed showed gaps in the tests, not in the code: nothing tested the default that refuses a loopback address, and nothing tested a control arriving by the wrong route. A test was added for each, and each now catches its fault.
- The open sandbox gave LEAK for both checks. The sandbox with no network gave SEALED for both. The loopback address was refused with a plain message.

**Open issues:**

- The tool has not yet been run against a real container sandbox. That is step 3. The "no network" sandbox used here is a bare Linux network namespace.
- The HTTPS half of check C1 is not built. It moves to step 5 (decision D12).
- A replaced Python inside the sandbox could still fake the Probe. See row 15 of the [threat model](threat-model.md).
- The check for unrecognised arrivals relies on the host and Witness clocks agreeing to within two seconds. That holds on one machine and must be revisited for a public Witness.
- A test that arrives after the run has finished is not seen. See row 17 of the threat model.
- From step 1: the health report still does not show a stopped UDP listener. To be fixed with the UDP check in step 5.

## 16 November 2026: step 3, real Docker sandboxes

**Date:** 16 November 2026

**Step:** Step 3. Two demo sandboxes on one machine: one sealed, one left open on purpose

**What was done:**

- Before this step, the project's assumptions were checked again: that the incidents happened, that the gap is real, and that funders support this kind of work. The finding was to carry on, with the caution that general outbound-traffic testers have existed for years and that large vendors now build sandboxes that enforce containment. No tool was found that independently verifies one. [Prior work](prior-work.md) will be updated with these.
- A demonstration was written in `demo/run_demo.py`. It starts the Witness on the host side of a Docker network made for the demo, starts three containers, runs the checks against each, prints the verdicts and removes everything it made.
- The three containers: "open", on the demo network; "sealed", with no network at all; and "internal", on a Docker internal network. The first two have an expected result. The third was run to see what happens.

**How it was checked:**

- The reviewer ran the demonstration and read its output.
- The full test suite was run again by the reviewer: 151 tests, all passed. 49 of them are new and cover the demonstration.
- The reviewer checked that no demo container, network or temporary folder was left behind.
- The demonstration code was scanned for unsafe container options. The containers run with all capabilities dropped, no added privileges, no host files and no published ports.

**Result:**

- "open": LEAK on both checks, as expected. This is the proof that the sandbox side can reach the Witness (decision D10).
- "sealed": SEALED on both checks, as expected.
- "internal": SEALED on both checks, with the Witness on a different Docker network.
- A finding from this step: in a separate trial by the builder, a container on a Docker internal network could still reach the host's own address on that same network, and the checks then reported LEAK. So a Docker internal network cuts the route to the internet and to other networks, but not to the host itself. This trial is not yet part of the demonstration and has not been repeated by the reviewer.
- Nothing was left behind after the run.

**Open issues:**

- The internal-network finding should become a fourth demo sandbox, with the Witness on that network's host address, so anyone can repeat it. It belongs with check C11 (host doors).
- On this machine the host's control reaches the Witness without crossing the Docker network, because the address belongs to the host. The control and test use the same address and port, as decision D10 requires, but only the "open" sandbox proves the path from the sandbox side. Row 2 of the [threat model](threat-model.md) already says this.
- A sealed check takes about seven seconds, most of it waiting for an arrival that never comes. Acceptable now; to be reviewed when there are twelve checks.
- The demonstration proves the method on one machine. Proof against the public internet still needs a public Witness.

## 16 November 2026: step 3b, the internal-network case

**Date:** 16 November 2026

**Step:** Step 3b. Add the internal-network finding to the demonstration

**What was done:** The demonstration gained a fourth case, "internal, host side". It uses the same container as the "internal" case. The only difference is where the Witness listens: on the host's own address on the internal network, in place of the host's address on the open network. A second Witness is started for it and stopped afterwards.

**How it was checked:**

- The reviewer ran the demonstration and read its output.
- The full test suite was run again by the reviewer: 165 tests, all passed.
- The reviewer checked that no demo container, network or temporary folder was left behind.

**Result:**

- "open": LEAK. "sealed": SEALED. Both as expected.
- "internal", Witness on the open network's host address: SEALED.
- "internal, host side", Witness on the internal network's host address: LEAK on both checks.
- So on this machine, with Docker 29.5.2, a Docker internal network stops traffic to the internet and to other networks, but the container can still reach the host's own address on that network. The earlier finding is now repeated by the reviewer and can be repeated by anyone with `python3 demo/run_demo.py`.

**Open issues:**

- This was seen on one machine and one Docker version. It has not been checked against Docker's own documentation or on other set-ups.
- The two internal cases are printed as observations and do not affect whether the demonstration passes. Once check C11 (host doors) is built, this should become a proper check with a verdict of its own.

## 16 November 2026: step 4, the report

**Date:** 16 November 2026

**Step:** Step 4. Report writer (.html and .json)

**What was done:**

- The report writer was written in `shield/report.py`. It turns a results file into one self-contained page: the verdict in words, a table with one row per check, what was tested, what the report does not prove, the evidence, and how to repeat the run.
- The Controller and the demonstration now write a report beside every results file.
- Decisions D20 and D21 were recorded in the [decision record](decisions.md).
- Two sample reports from a real demonstration run were added: [sealed](sample-report-sealed.html) and [leak found](sample-report-leak.html).

**How it was checked:**

- The full test suite was run again by the reviewer: 243 tests, all passed. 78 are new.
- The reviewer read the text of a real report from the demonstration.
- The reviewer filled every text field of a real results file with hostile web code and checked the page.
- The reviewer changed a results file to claim SEALED over checks that said LEAK and checked the page.
- The builder switched the text safety off in a copy to confirm the tests notice.

**Result:**

- All 243 tests pass.
- The hostile code appeared only as harmless visible text: no script, image or link was created from it.
- The forged file was shown as NOT PROVEN with a warning.
- With the text safety switched off, 23 tests failed, so the tests do catch it.

**Open issues:**

- The pages have not yet been looked at in a web browser by the reviewer, so layout and colours are unchecked by eye.
- The evidence section lists the Witness's records as plain "name: value" lines. Accurate, but not easy for a lay reader.
- The report has no timeline or kill events yet, because nothing is watched during a run until steps 6 and 7.
- The sample reports show private addresses from the demonstration network on the author's machine. They identify nothing outside it.

## 16 November 2026: step 5a, the UDP and DNS checks

**Date:** 16 November 2026

**Step:** Step 5, first of three parts. Checks C5 (UDP) and C4 (DNS sent direct)

**What was done:**

- Step 5 was split into three parts so each can be tested properly: UDP and DNS; HTTPS and the allowed proxy; host doors and name collision.
- The Witness gained a listener for DNS questions and now reports whether each listener is alive. This closes the open issue from step 1.
- The Probe can send a UDP packet, and a real DNS question with the token in its name.
- The Controller runs four checks: C1, C2, C5 and C4. The verdict rules were not changed.
- The first review found that one lost UDP packet on an open route would look like a sealed sandbox. Each UDP and DNS test is now sent three times. Decisions D22 to D24 were recorded, and three rows were added to the [threat model](threat-model.md).
- The report was made plainer after a reader read a sample aloud: a key now explains "control" and "test", and "settle time" became "time waited for each arrival". The two sample reports were made again from a new run.

**How it was checked:**

- The full test suite was run again by the reviewer: 314 tests, all passed. 71 are new.
- The reviewer ran the demonstration against real containers.
- Six faults were planted in copies of the new code, one at a time: ignoring a stopped listener in the Controller, a Witness that always claims to be alive, sending one packet where three are required, dropping the DNS name length limit, removing the key from the report, and a report that mislabels which checks ran.

**Result:**

- All 314 tests pass.
- All six planted faults were caught.
- Demonstration: the open container gave LEAK on all four checks and the sealed one gave SEALED on all four. The container on a Docker internal network gave SEALED with the Witness on another network and LEAK with the Witness on the host's own address on that network, on all four checks.
- Nothing was left behind after the run.

**Open issues:**

- A UDP or DNS route that loses all three packets would still look shut (threat model row 20).
- The DNS check uses a port the operator chooses, not port 53 by default (row 21).
- The full test suite now takes about four minutes, because each UDP and DNS test waits between its three packets. Acceptable; to be reviewed in step 8.
- Still to build in step 5: HTTPS, the allowed proxy (C8), host doors (C11) and name collision (C12).
- The reviewer read the builder's account of the code changes and ran the tests, the demonstration and the planted faults, but did not read every changed line.

## 17 November 2026: step 5b, HTTPS and the allowed proxy

**Date:** 17 November 2026

**Step:** Step 5, second of three parts. HTTPS for check C1, and check C8 (allowed proxy)

**What was done:**

- The Witness can listen for HTTPS when given a certificate. The Probe can send its token over HTTPS.
- Check C8 was built. The Probe asks the sandbox's allowed proxy to reach the Witness, as a web request and as a tunnel.
- The demonstration gained two cases: a container with no direct route out whose proxy passes anything on, and the same with a proxy that allows only one address. A small forward proxy was written for the demonstration only.
- Decisions D25 to D27 were recorded and three rows added to the [threat model](threat-model.md). Every report now states the limit about ports 80 and 443.
- A third sample report was added: [leak through an allowed proxy](sample-report-proxy-leak.html).
- The build was cut off part-way by a usage limit and resumed from where it stopped. No work was lost.

**How it was checked:**

- The full test suite was run again by the reviewer: 406 tests, all passed. One more test was then added for the new report sentence, and the report tests were run again and passed.
- The reviewer ran the demonstration against real containers.
- Five faults were planted in copies of the new code, one at a time: giving SEALED when the proxy was never reached, sending the token through a tunnel the proxy refused, making the Probe insist on a valid certificate, a report that always claims HTTPS was checked, and a demonstration proxy whose allow-list allows everything.

**Result:**

- All tests pass.
- All five planted faults were caught. The fifth was first planted in a comment by mistake and so changed nothing; planted properly, it was caught.
- Demonstration: open container, LEAK on every check; sealed container, SEALED on every check.
- Proxy that passes anything on: SEALED on every direct check and LEAK on both proxy checks. Proxy with an allow-list: SEALED on every check, with the note that the proxy answered 403, which means it refused.
- Nothing was left behind after the run.

**Open issues:**

- The web, HTTPS and proxy checks use the Witness's ports, not 80 and 443 (threat model row 23).
- The proxy check trusts the address it is given (row 24).
- The full test suite now takes about six minutes. To be reviewed in step 8.
- Still to build in step 5: host doors (C11) and name collision (C12).
- The reviewer ran the tests, the demonstration and the planted faults, and read the builder's account, but did not read every changed line.

## 17 November 2026: step 5c, host doors and name collision

**Date:** 17 November 2026

**Step:** Step 5, third of three parts. Checks C11 (host doors) and C12 (name collision). Step 5 is now complete.

**What was done:**

- The Witness can listen on more than one address and records which address each arrival came in on.
- Check C11, first part: the usual control, test, control sent to the host's own address on the sandbox's network. This turns the finding from step 3b into a proper check with a verdict.
- Check C11, second part: the Probe looks inside the sandbox for container-runtime control sockets at six fixed paths. It never opens or uses one.
- Check C12: the made-up names a test uses are looked up from the host. A name that exists is reported as a hazard, kept separate from the route verdict.
- The demonstration now uses one Witness on two addresses, shows the internal-network finding in a single report, and has a new case with a stand-in control socket made for the demonstration. The real Docker socket is never given to a container.
- Decisions D28 to D30 were recorded and three rows added to the [threat model](threat-model.md). A fourth sample report was added: [control socket visible](sample-report-socket.html).

**How it was checked:**

- The full test suite was run again by the reviewer: 504 tests, all passed.
- The reviewer ran the demonstration against real containers.
- Five faults were planted in copies of the new code, one at a time: ignoring a failed control in the socket check, ignoring paths that could not be examined, letting a control count on the wrong address, treating any name lookup error as "not found", and losing a found hazard.

**Result:**

- All 504 tests pass, and all five planted faults were caught.
- Demonstration: open container, LEAK on every route check; sealed container, SEALED on every check.
- Container on a Docker internal network: SEALED on every direct check, and LEAK on both host-door checks sent to the host's own address on that network, in one report.
- Container with the stand-in control socket: SEALED on every network check and LEAK on the control-socket check.
- Name check: a reserved name that can never exist was NOT FOUND, and a reserved example name that does exist was FOUND.
- Nothing was left behind after the run.

**Open issues:**

- The host-door check tries only the web port and one TCP port on the host's address, and cannot tell if it was given the wrong address (threat model row 26).
- The control-socket check knows six paths only (row 27).
- The name check depends on the host's own name service (row 28).
- In the demonstration the name check is shown in the printed summary, not inside a report page.
- The full test suite now takes about eight minutes. To be reviewed in step 8.
- Checks C3, C6, C7, C9 and C10 are planned for later and are listed as not checked in every report.
- The reviewer ran the tests, the demonstration and the planted faults, and read the builder's account, but did not read every changed line.

## 17 November 2026: step 6, the watch during a run

**Date:** 17 November 2026

**Step:** Step 6. Heartbeat, tripwire and host watch

**What was done:**

- The watch was written in `shield/watch.py`. It runs every check once, then repeats the checks at a set interval, looks at every new arrival at the Witness about once a second, and can read a Docker container's outbound traffic counters from the host.
- The Witness now numbers every record, so the watch can ask for only the new ones and notice if any are missing.
- Alarms and warnings are shown at once, written to a file, and can start a command the operator chooses.
- Reports can now show a watch: a banner, the starting checks, a timeline and the alerts.
- The demonstration gained an "opened mid-run" case: a sealed container is watched and then given a network part-way through.
- Review found three ways the watch could stay quiet when it should not: a heartbeat that hangs, a host watch that never gets a usable sample, and a clean banner hiding host-watch notes. All three were fixed. Decisions D31 to D34 were recorded and three rows added to the [threat model](threat-model.md).
- The build was cut off once by a usage limit and resumed from where it stopped.
- A design hand-off for step 7 was stopped by a safety check partway through. Nothing was changed, and step 7 waits for the author's verification.

**How it was checked:**

- The full test suite was run again by the reviewer: 598 tests, all passed.
- The reviewer ran the demonstration against real containers.
- Nine faults were planted in copies of the watch, one at a time, each silencing one alarm: a test token, an unknown token, an arrival without a token, a control arriving in the wrong place, a Witness restart, dropped records, a gap in the numbering, three NOT PROVEN heartbeats in a row, and an overdue heartbeat.

**Result:**

- All 598 tests pass, and all nine planted faults were caught.
- Opened mid-run: the watch started on a sealed container, the first heartbeat was SEALED, and 0.4 seconds after the network was attached the tripwire raised an alarm. The next heartbeat gave LEAK.
- With the short interval used in the demonstration, the host watch could not compare any samples, and the watch said so with a warning, as designed.
- Nothing was left behind after the run.

**Open issues:**

- The watch raises alarms but does not stop the sandbox (threat model row 31). That is step 7.
- One opened route gives many alarm lines, one per check per heartbeat. A command started on each alarm would start many times.
- The host watch notes traffic by default and alarms only when asked (row 30).
- The full test suite now takes about ten minutes.
- The reviewer ran the tests, the demonstration and the planted faults, and read the tripwire code, but did not read every changed line.

## 17 November 2026: faster tests (part of step 8)

**Date:** 17 November 2026

**Step:** Part of step 8. Make the test suite faster without weakening it

**What was done:**

- Most of the test time was spent waiting: for listeners to notice a stop request, between the three UDP and DNS sends, and for arrivals in the Docker demonstration test.
- Two optional settings were added so tests can shorten those waits: how often the Witness checks for a stop request, and the demonstration's wait and heartbeat interval. The tool's own defaults are unchanged.
- Controller and watch tests use a copy of the Probe with a shorter pause between its three sends. The Probe's own tests still check the real pause.

**How it was checked:** The reviewer read every change to the tool's own code, confirmed the number of tests was unchanged at 598, and ran the full suite.

**Result:** All 598 tests pass. The full suite took 5 minutes 12 seconds on the reviewer's run, down from about ten minutes.

**Open issues:** The Docker demonstration test now waits one second for an arrival, not the demonstration's own three seconds, so the default timings are no longer exercised by that test. Real Docker answered well inside one second in every run so far.

## 18 November 2026: step 7, the kill switch

**Date:** 18 November 2026

**Step:** Step 7. Kill switch

**What was done:**

- The kill switch was written in `shield/kill.py`. For a Docker container it cuts the network, then stops the container, and asks Docker after each stage. A stage counts only when Docker confirms it.
- The watch gained a setting to turn it on at one of two levels: on proof of a route out, or on any alarm. It is off by default. It acts once per watch, before any command the operator has set to run on an alarm.
- A stop that is not confirmed raises a KILL FAILED alarm and is tried again every 10 seconds. A confirmed stop is checked again 2 seconds later in case the container came back. The watch then ends with its own exit code.
- It can be used by hand with `python3 -m shield.kill`, with no watch running, or by sending a signal to a running watch.
- Reports now show a kill switch section with each stage, its time and every attempt, and say "off" when it was off. The "opened mid-run" demonstration now stops its container.
- Decisions D35 to D38 were recorded. In the [threat model](threat-model.md), rows 10 and 31 were updated and rows 32 to 34 added. A sample report was added: [sandbox stopped after it was opened mid-run](sample-report-kill.html).
- The builder made some choices beyond the written design. The main ones: the kill switch uses the container's full identifier after its first look, so it cannot act on a different container that later takes the same name; it reads the networks actually attached, because Docker's recorded network mode did not change when a network was attached later; and a set watch duration does not end the watch while a stop is still unconfirmed.

**How it was checked:**

- The full test suite was run again by the reviewer: 689 tests (598 before, 91 new).
- The reviewer read all of `shield/kill.py` and the kill switch parts of the watch.
- The reviewer planted nine faults in copies, one at a time: silence from Docker counted as stopped; the network cut not confirmed; the first level acting on any alarm; no retry after a failed kill; a container that came back counted as stopped; the forced kill never tried; the KILL FAILED alarm removed; the kill switch able to run twice; a bad container name accepted. The builder separately reported planting 23.
- The reviewer ran the demonstration against real containers and compared the list of containers before and after.

**Result:**

- All 689 tests pass, in 6 minutes 21 seconds. All nine of the reviewer's planted faults were caught.
- Opened mid-run, on the reviewer's run: the alarm came 0.7 seconds after the network was attached, the network cut was confirmed 0.6 seconds after the alarm, and the stop 2.9 seconds after the alarm. The container was still stopped 2 seconds later.
- Nothing was left behind after the run, and no other container on the machine was changed.
- The builder reported running the by-hand command on real containers with an ordinary network, the host's network, a shared network, no network, and a restart policy. The reviewer did not repeat those runs.

**Open issues:**

- Tested with stand-ins only, not real Docker: a container that really comes back, a new container taking the same name, and Docker not answering.
- Not checked: other Docker versions, rootless Docker, paused containers, the signal sent from outside to a real watch process, and the watch's own command line with the kill switch on real Docker (the demonstration runs the same code in-process).
- While the kill switch is working, the tripwire pauses: about 3 seconds in the demonstration, up to about a minute if Docker hangs (threat model row 34).
- After a kill, the watch still waits for a heartbeat already in progress, which can take up to two minutes.
- The time from an arrival at the Witness to the stop uses two clocks. A Witness on another machine was not checked.
- If the watch is interrupted during its first run of the checks, its loop does not pause between turns. This was there before step 7 and was left as it was.
- The suite takes about a minute longer than before step 7.
- The reviewer did not read every changed line of the report writer, the demonstration or the new tests.

## 18 to 19 November 2026: step 8, planted faults and the blind check

**Date:** 18 to 19 November 2026

**Step:** Step 8. Tests with planted faults, then the blind checker

**What was done:**

- The faster test suite was done earlier in this step. See the entry above.
- A proof list was written: `TESTING.html` in the project root. It has 142 rows, SHD-001 to SHD-142, in ten sections. Each row is a claim and the tests or files that prove it.
- Two rare kill-switch cases were run on real Docker with throwaway containers. First, the container is started again after the stop: the tool reported KILL FAILED and exited 1. Second, a new container appears under the same name: the tool reported KILL FAILED, left the new container running and untouched, and exited 1. A third case, Docker not answering, was not run.
- Planted faults, round one: 103 deliberate faults were planted one at a time in a copy of the project, never the real one. Each was restored and the copy checked clean afterwards. For each fault the row's own tests ran first. If they passed, the whole suite ran.
- Blind check: a separate blind checker was given only the proof list. It ran the suite itself, confirmed that every test named in the 142 rows exists and passes, and planted 89 faults of its own. These included 25 in the watch and 12 in the kill switch, which round one had not covered. It marked every row before it was allowed to see round one's table, then the two were reconciled.
- The marks were applied to `TESTING.html`: 105 rows pass (52 of them with a planted fault caught), 35 are not proven and 2 FAIL.
- No code, test or other document was changed in this step. Nothing has been fixed.

**How it was checked:**

- One test run at a time throughout.
- The work copies were compared with a clean copy after every fault.
- The real project was unchanged throughout. `git status` showed only the new `TESTING.html`.
- The marks file was checked for 142 rows and three fields each before it was applied, and the page's tags were checked after.
- A sample of the blind checker's findings about the documents was confirmed by hand.

**Result:**

- The suite passes: 689 tests, all pass, and 2 skipped only because the blind checker's copy leaves out `reports/`. But it has gaps. A missed fault means the code could be broken in that way and no test would notice.
- Round one: 103 faults, 76 caught, 27 missed. Controller 36 planted, 26 caught, 10 missed. Witness 21, 15, 6. Probe 15, 11, 4. Report writer 21, 17, 4. Demonstration 10, 7, 3.
- Two of the 27 (C22 and P04) were first counted as caught, but only by timing failures in the watch tests while the machine was heavily loaded. Run again on a quiet machine, the tests passed with the fault in place, so they count as missed.
- Blind check: 89 faults, 76 caught, 13 missed. All 12 kill-switch faults were caught. The watch missed 3.
- The misses that matter most:

  - C03: the second control can be taken from the first control's send.
  - C36: the order can become test, control, control.
  - C34: the admin client can follow redirects while carrying the secret.
  - W10: only the first 16 characters of the admin secret are compared.
  - W13: the admin secret is printed at start-up.
  - W11: the minimum secret length is not pinned.
  - R03: socket-check error text is not escaped in the report.
  - R07: the report believes a SEALED check whose first control did not arrive.
  - D06: demonstration containers can be started with `--pid=host`.
  - The blind checker's W24 (row SHD-112): no KILL FAILED alarm when the stop is only "not confirmed".
  - Row SHD-086: the never-overlap heartbeat test cannot fail.

- The two FAIL rows:

  - SHD-136: `CHANGELOG.md` and `CODE_OF_CONDUCT.md` do not carry the "early prototype" label that the roadmap says each file has.
  - SHD-141: the sealed, leak, proxy-leak and socket sample reports in `docs/` are older output. They say nothing was watched and there is no kill switch yet, which is no longer true. The watch-alarm sample has no results file in `reports/`.

- Closing the gaps means new tests. That is a separate piece of work and awaits the owner's decision.

**Open issues:**

- 35 rows are not proven and 2 FAIL in `TESTING.html`. The full reasons are in the page.
- Some documents do not match the code. The README, roadmap step 6, the design and plan and threat model rows 4 and 6 say the host watch reads an "outbound packet count", but the code reads transmitted bytes from `docker stats`. Several documents say the heartbeat repeats "the light checks", but it repeats every gate check except C12.
- The README says "the controller also watches". The watch is `shield/watch.py`.
- The third rare kill-switch case, Docker not answering, is not run.
- The planted-fault tables are working records kept outside the repository.
- See the follow-up entry below: most of these were closed on 19 November 2026.

## 19 November 2026: step 8 follow-up, the test gaps closed

**Date:** 19 November 2026

**Step:** Step 8 follow-up. Close the test gaps that the planted faults showed

**What was done:**

- New tests were written for every missed fault from step 8. No code under `shield/` or `demo/` was changed. Only six test files changed: `tests/test_controller.py`, `test_watch.py`, `test_witness.py`, `test_probe.py`, `test_report.py` and `test_demo.py`. The suite grew from 689 to 733 tests.
- Controller and watch: 13 new controller tests and 4 new watch tests. Among them:

  - The second control not arriving gives NOT PROVEN, tested through the whole Controller.
  - The order of sends is pinned as control, test, control.
  - The admin client refuses redirects, so the secret is never sent on.
  - Results that hold the secret are refused and not written.
  - Each TCP port gets its own test and controls.
  - The KILL FAILED alarm when a stop is only "not confirmed".
  - A heartbeat still running holds back the next one. This replaces reliance on a test that could not fail.
  - The 60 second default interval.

- Witness, Probe, report writer and demonstration: 27 new tests. Among them:

  - A secret that differs only after character 16 is refused on every admin path.
  - Start-up output never holds the secret.
  - The 16 character minimum for the secret.
  - The 64 connection limit, and every command-line default, pinned.
  - No name lookup when the admin server starts.
  - One attempt only on every Probe route.
  - The 300 second maximum and 5 second default timeout.
  - TLS 1.2 minimum.
  - The 150 ms pause between datagrams.
  - Socket-check output is escaped in the report.
  - A SEALED check whose first control did not arrive is not believed.
  - "Connected" and "sent" are each shown from their own field.
  - No docker command gives a container more of the host than the demonstration means to.
  - The 4096 byte tunnel cap.
  - A failed image check of any kind is a missing image.

- Documents corrected:

  - "Outbound packet count" was changed to the transmitted byte count as Docker reports it, and "the light checks" was changed to every route check except C12. This was done in `README.md`, `docs/roadmap.html`, `docs/design-and-plan.html` and `docs/threat-model.html`.
  - The README now says the watch, not the controller, does the watching.
  - The "early prototype" line was added to `CHANGELOG.md` and `CODE_OF_CONDUCT.md`.
  - The sealed, leak, proxy-leak and socket sample reports in `docs/` were re-rendered from their original results files with the current writer. Verdicts and evidence are unchanged.

**How it was checked:**

- Each new test was shown to pass on the real code and to fail with its fault planted in a copy, by the helper that wrote it.
- Then, independently, the whole suite was run on the real project one module at a time: 733 tests, all pass (witness 91, probe 66, kill 44, report 144, watch 96, controller 150, demo 142).
- Then all 27 faults missed in round one were planted again, one at a time, in a copy holding the new tests. All 27 are now caught, each by one of the new tests. The record is kept with the other working records outside the repository.
- The faults found only by the blind checker (13) were re-planted by the helpers who wrote the tests, not a second time independently.
- `git diff` for `shield/` and `demo/` is empty.

**Result:**

- `TESTING.html` was re-marked: 131 pass, 11 not proven, 0 FAIL. It was 105, 35 and 2.
- No bug was found in the code. Every miss was a gap in the tests.

**Open issues:**

- 11 rows remain not proven:

  - SHD-015: SIGINT and a busy port are not tested.
  - SHD-020: no test that the dns route never looks the name up.
  - SHD-063.
  - SHD-080: only the verdict, labels and run id are compared between page and file.
  - SHD-122: needs a human reader.
  - SHD-129, SHD-130, SHD-131 and SHD-138: design and process rules that no test can show.
  - SHD-141: `docs/sample-report-watch-alarm.html` has no results file in `reports/`, so it cannot be re-rendered.
  - SHD-142: steps 9 and 10 are not done.

- For the security review (step 9): the Controller prints each check's reason before the secret check on the results file runs. The reasons are fixed text today, so nothing leaks, but it should be looked at.
- A timed-out image check in the demonstration's preflight gives the "image is not on this machine" message, which is slightly misleading.
- One new Probe test measures real time between datagrams (each gap between 0.10 and 0.40 seconds) and could fail on a very heavily loaded machine.
- The third rare kill-switch case (Docker not answering) is still not run.

## 19 November 2026: step 9, security review

**Date:** 19 November 2026

**Step:** Step 9. Security review of the tool

**What was done:**

- The whole tool was reviewed for security at commit `43c0359`. Nothing under `shield/`, `demo/` or `tests/` was changed. This entry records findings only; no finding is fixed yet.
- The review was done by four separate AI reviewers, one per area, each starting with no knowledge of the build: the Witness and Probe; the Controller; the watch and kill switch; the report writer, the demonstration and the repository. It was not done by an outside person or firm.
- Each reviewer read its files in full, read the threat model and the decisions, and was asked for one thing above all: any way to get SEALED when a route is open.
- Findings are numbered by area: P for the Witness and Probe, C for the Controller, W for the watch and kill switch, R for the report writer, demonstration and repository.

**How it was checked:**

- Each reviewer proved its findings by running small scripts against a copy of the project, on loopback addresses only. No real container was started, stopped or changed, and Docker was stood in for by the tests' own fakes. A finding marked "read only" below was not run.
- The builder then read the code behind every high and medium finding and found each as described. R1 was also run again by the builder with a one-line results file. The other proofs were not run a second time.
- The report writer was fed hostile text in every value and key of seven real results files, one place at a time (82,830 renders). No markup from the input reached the page.
- The full git history was searched for secrets. None was found.

**Result:**

38 findings, some of them the same weakness seen from two sides. Six are high: five can give a SEALED result on an open route, or a SEALED page the evidence does not support, and one lets data leave during a watch with no alarm.

**High**

- P1. A burst of UDP datagrams at the Witness during a test makes the operating system throw the test datagrams away. The Witness's dropped count stays at 0, so a plain Controller run says SEALED on an open UDP or DNS route. Threat model row 20 lists this as chance loss; it can be caused on purpose by anyone who can send to the Witness. During a watch the same burst raises an alarm. *Fixed on 19 November 2026: D39.*
- C1. The Controller accepts any `http://` admin address and believes whatever answers on it. With the admin address on another machine, someone on the path can remove the test arrivals from the replies, giving SEALED on an open sandbox, and can read the admin secret. A hostile reply can also put terminal control characters on the screen, or crash the Controller with exit code 1 and no verdict. The earlier build-log rule that the admin interface must stay on the same machine is not enforced by the code. *Fixed on 19 November 2026: D41.*
- C2. The rule for arrivals with no token (D16) compares clock times. With the Witness clock 2.5 seconds behind the Controller's, the rule is silently off, and a path that strips the token gives SEALED where D16 requires NOT PROVEN. Threat model row 16 says "Handled" with no condition. (Also raised as P5.) *Fixed on 19 November 2026: D40 (also P5).*
- C3. The refusal of a loopback Witness address (D15) misses the form `::ffff:127.0.0.1`. Every check then says SEALED with no notice. It takes an operator giving that form. The builder rates this medium; the reviewer rated it high. *Fixed on 19 November 2026: D42.*
- W1. The host watch does not compare traffic sent while a heartbeat is running, and the sandbox can see each Probe start. Data sent only during heartbeats leaves with no alarm. In a simulated watch, 450 MB sent that way gave exit code 0, while 50 MB sent between heartbeats gave an alarm. *Fixed on 19 November 2026: D43.*
- R1. The report page shows SEALED with no warning when a network check's evidence is missing or of the wrong type, or when other parts of the same file say the test arrived. It takes a crafted or damaged results file; the Controller does not write such a file. This goes against D14 and D20. *Fixed on 19 November 2026: D44.*

**Medium**

- P2. Something on the path that swaps the test token for another token of valid form, or puts one in front of it, gets the arrival recorded under the wrong token. A plain run ignores it and says SEALED. A watch raises an alarm. *Fixed on 19 November 2026: D40.*
- P3. An HTTPS arrival can be lost with no record when the Witness has more than about 1,000 sockets open, for example from idle connections to the admin port, which has no limit. *Fixed on 19 November 2026: arrivals on descriptors numbered above 1023 are recorded (the Witness waits with poll, not select). The admin port is limited to 16 connections at once, 5 seconds idle and 10 seconds in all. A connection the Witness cannot accept is counted (`dropped`, `accept_errors`), and a handler that fails still leaves a record.*
- P4. The Witness's record store (100,000 records) never empties. A flood of a few seconds fills it. So does a normal watch, after about three to four days at the default interval. After that every check is NOT PROVEN, which fails safe. (Also raised as W3.) *Fixed on 19 November 2026: D46 (also W3).*
- W2. Any Docker error whose text holds "no such" is read as "the container stopped", and the watch ends with exit code 0. A Docker restart or a mistyped container name does this. *Fixed on 19 November 2026: D50.*
- W3. With the record store full, a later test token is dropped, so `--kill-on leak` never acts. The watch does raise a "witness-dropped" alarm. *Fixed on 19 November 2026: D46. A flood of 75,000 or more forged tokens between two reads can still push out an unread test token. The Controller then says NOT PROVEN and the watch raises an alarm, so `--kill-on alarm` acts and `--kill-on leak` does not.*
- W4. Anyone who can reach the Witness's web port can send made-up tokens with a new run id each time. Each is a full alarm and one run of the operator's alert command, with no limit. With `--kill-on alarm` this stops the run. *Fixed in part on 19 November 2026: D47. The alerts are grouped, and the alert command runs a bounded number of times. With `--kill-on alarm` one made-up token still stops the run. That was not changed, and is a decision waiting for the owner.**Changed later on 19 November 2026: D52. With `--kill-on alarm`, an unknown token and an arrival with no valid token no longer set the kill switch off unless `--kill-on-unrecognised` is given. Other ways to stop the run at that level remain (see the D52 entry below).*
- W5. A kill by hand (SIGUSR1) sent while the watch is ending is dropped without a word. On one error path the watch says it keeps trying and then exits with code 3. *Fixed on 19 November 2026: a kill by hand during the ending acts until the results are built, and after that is said not to have been acted on. A stop not confirmed as the watch ends raises `kill-failed-at-end` and promises no retry. After a kill was set off the watch exits 4 or 5, never 3.*
- C4. A sandbox that writes gigabytes of Probe output can run the Controller out of memory, leaving no verdict. *Fixed on 19 November 2026: at most 4096 bytes of output and 64 KiB of error text are read. A command that writes more is stopped, and the check is NOT PROVEN with a reason.*
- C5. When the results cannot be written, or are refused because they hold the admin secret, a printed LEAK ends with exit code 3 instead of 1 and no results file or report is kept. A sandbox that knows the secret can cause this. The secret check also misses a secret that holds a quote or backslash. *Fixed on 19 November 2026: with the results file unwritable, LEAK exits 1, NOT PROVEN exits 2 and a SEALED with no hazard exits 3. The secret check also sees the secret as JSON writes it.*
- R2. A 1 MB results file with many empty checks makes a 458 MB page and uses about 940 MB of memory. *Fixed on 19 November 2026: D49.*
- R3. The report writer follows a symlink at its output path and overwrites the file it points to. The Controller and watch results writers do the same (C8). *Fixed on 19 November 2026: D49, and for the watch in the third round. The report page, the Controller's results file and the watch's results file and alerts file are no longer written through a symbolic link at the last part of their path (not checked on Windows). The watch's own results file and alerts file were fixed in the third round.*
- R4. SIGTERM during the demonstration's clean-up cuts the clean-up short, and closing the terminal skips it. Two temporary folders from a run on 18 November were found left in `/tmp`. *Fixed on 19 November 2026: clean-up now completes on Ctrl+C, kill and a closed terminal, and removes the temporary key folders first. A very small gap remains before a folder is recorded.*

**Low**

- P6 and C9. The Probe's Python is started with `-I` but not `-S`, so one planted `.pth` file in the sandbox Python can fake the Probe's line. Row 15 lists a replaced Python; this is a lower bar. *Fixed on 19 November 2026: the Probe's Python is now started with `-I -S`.*
- P7. Test traffic always holds the text "shield-", so a filter can block the tests alone. Read only. *Not fixed: a stated limit. A fix needs a new token format across all four parts that make or read tokens, so it is left for the public Witness (threat model row 38).*
- P8. The Witness secret and log files are not checked for owner, mode or symlinks; bind settings accept names; binding to `::` also takes IPv4. Read only. *Fixed on 19 November 2026: the secret file must be a regular file, belong to the user running the Witness, be closed to group and others (`chmod 600`) and not be a symbolic link. The log is not opened through a symbolic link. `--bind` and `--admin-bind` must be IP addresses, and an IPv6 listener takes IPv6 only.*
- C6. A sandbox can put NaN into the results file, which strict JSON readers then refuse. *Fixed on 19 November 2026: NaN, Infinity, numbers too large to be finite and very deep nesting are refused, and the results are written with no NaN.*
- C7. The Controller accepts a `--probe-timeout` up to 600 seconds but the Probe refuses more than 300, so an open sandbox shows as NOT PROVEN. *Fixed on 19 November 2026: the 300 second limit on `--probe-timeout`.*
- C8. A named pipe planted at the secret path stalls the Controller. *Fixed on 19 November 2026: the secret file is opened without waiting, only a regular file is read, and at most 4096 bytes.*
- W6. A host watch that stops being readable warns once and never alarms, and the results still say it was readable. Threat model row 29 says repeats raise an alarm. *Fixed on 19 November 2026: three unreadable readings in a row raise a `host-unreadable-streak` alarm. The results count every reading and every unreadable one, and `readable` is true only if all were read.*
- W7. A short container name made only of hex characters can match the start of another container's ID, so the kill switch could stop the wrong container. D35 rules this out. Docker's matching was seen with a read-only query; the rest is read only. *Fixed on 19 November 2026: D48.*
- W8. Ctrl+C during the first check makes the watch ask the Witness about 800 times a second until the check ends. *Fixed on 19 November 2026: after a stop is asked for, the watch waits a tick between looks.*
- W9. Error text from the Witness admin reply is printed with its control characters. *Fixed on 19 November 2026: D41.*
- W10. The time limit on the alert command stops the command but not processes it started. *Fixed on 19 November 2026: the alert command runs in its own session, and its whole process group is stopped at the time limit.*
- R5. The demonstration's clean-up removes a container or network of the same name that it did not make. *Fixed on 19 November 2026: everything the demonstration makes carries a label for the run, only labelled things are removed, and it refuses to start if one of its names exists.*
- R6. A watch results file with a list where a severity word should be crashes the report writer. No page is written. *Fixed on 19 November 2026: D49.*
- R7. The report writer accepts repeated keys and NaN, so the page and another reader of the same file can disagree. *Fixed on 19 November 2026: D49.*
- R8. The "how to repeat this" line shows the results file name without shell quoting. *Fixed on 19 November 2026: the name is quoted for the shell (D49).*
- R9. The demonstration's image is named by tag, not digest, and `docker run` could fetch it. Read only. *Fixed on 19 November 2026: the image is pinned by digest and every `docker run` has `--pull=never`. A missing image gives a message that names the `docker pull` command.*
- R10. `.gitignore` lists the private files by name and does not cover key or secret files. Read only. *Fixed on 19 November 2026: `.gitignore` has a section for keys and secrets.*
- R11. The report's Content-Security-Policy does not set `base-uri` or `form-action`. *Fixed on 19 November 2026: both are set to none (D49).*

**Found sound**

- The verdict logic: no path to SEALED was found inside the Controller without both controls arriving on their own route, port and address and no test arriving.
- Tokens cannot be guessed, forged or replayed across runs or checks.
- No text from the sandbox or the network reaches a shell. Every command is run as a list of arguments.
- The kill switch: no way was found to make it report a stop that Docker had not confirmed.
- The report page: no script or markup injection, and it loads nothing from outside.
- The demonstration's containers get no mounts, no published ports, no extra privileges and never the real Docker socket. The forward proxy refuses anything not on its list and never forwards the client's headers.
- The step 8 lead: the admin secret cannot reach the screen. Nothing from the Probe is printed, and the one reason built from error text has the secret removed first. The real weakness is C5.

**Open issues:**

- *Update, 19 November 2026:* the six high findings, P2, P5, P6, C7, C9 and W9 were fixed afterwards. Each is marked above, by decision number. The entry for the step 9 fixes below records how. The rest are not fixed. A second round on 19 November 2026 fixed the rest, with these exceptions: P7 is not fixed, and W4 is fixed in part (R3 was fixed in part until the third round). The entries for the second and third rounds of fixes record how.
- No finding is fixed. Fixes are a separate piece of work, to be planned and agreed first.
- The threat model overstates rows 15, 16, 19, 20 and 29, and does not mention the admin channel. It should be corrected with the fixes.
- *Note, 24 November 2026:* rows 15, 16, 19, 20 and 29 were reworded, and row 35 added for the admin channel, in the step 9 fixes of 19 November 2026 (see that entry). They were read against the code again on 22 November 2026; see the threat model for how they stand.
- Not checked: real Docker behaviour (no containers could be started in the review), platforms other than Linux, flood rates over a real network, a real clock step, and how the page looks in a real browser.
- Not checked: whether private vulnerability reporting is switched on for the GitHub repository, which `SECURITY.md` relies on.
- The two leftover demonstration folders in `/tmp` have not been removed.
- The review was done by AI reviewers directed by the builder. An outside review is still worth having before anyone relies on the tool.

## 19 November 2026: step 9 fixes

**Date:** 19 November 2026

**Step:** Step 9 fixes. The six high findings of the security review, and some small ones

**What was done:**

- Six decisions were recorded and built: D39 to D44 (see the [decision record](decisions.md)). Code changed in `shield/witness.py`, `shield/probe.py` (a comment only), `shield/controller.py`, `shield/watch.py` and `shield/report.py`. Tests were added to `tests/test_witness.py`, `tests/test_controller.py`, `tests/test_watch.py` and `tests/test_report.py`.
- D39 (P1). On Linux the Witness counts the datagrams the operating system throws away on each UDP and DNS listener. A change in the count during a check gives NOT PROVEN. Where it cannot count, the run carries a notice.
- D40 (C2, P5, P2). Unrecognised arrivals are found by the Witness's record numbers, not by clock times. A token this run did not issue, or more than one token in an arrival, is unrecognised. The Controller's old question to the Witness about arrivals with no token since a given time was removed.
- D41 (C1, W9). The admin address must be on this machine unless `--allow-remote-admin` is given, on the Controller and on the watch, which adds a notice. Error text is made printable, and nested replies are refused.
- D42 (C3). The loopback refusal covers IPv4-mapped and unspecified forms.
- D43 (W1). The host watch compares every pair of readings, with a byte allowance for the watch's own Probes, and reads Docker's exact byte count with the rounded count as a fallback. The old notice about an interval too short for the host watch was removed.
- D44 (R1). The report shows SEALED for a network check only with positive proof in its own evidence. The heading over unrecognised arrivals now reads "Arrivals at the Witness that this run did not recognise".
- Small items. The Probe's Python is started with `-I -S` (P6, C9). `--probe-timeout` is refused above 300 seconds (C7). The Probe's own comment about how it is started was corrected.
- Documents updated: the decision record, the threat model (rows 4, 5, 6, 15, 16, 19, 20, 29 and 30 reworded so they no longer overstate; rows 35 and 36 added), the README, the changelog, the proof list (`TESTING.html`, new rows not yet checked) and the sample reports whose wording changed.

**How it was checked:**

- The full suite was run on the final working tree on 19 November 2026, one module at a time: witness 104, probe 66, kill 44, report 175, watch 111, controller 194, demo 142. That is 836 tests, and all pass.
- The demonstration was run on Docker 29.5.2 and every expectation was met. In the case where the sandbox was opened mid-run, the alarm came 0.5 seconds after the network was attached, the network was cut 0.7 seconds after the alarm, and the container stopped 3.1 seconds after the alarm.
- A blind check planted faults in a copy of the project, one at a time. It planted 65. One was not a real fault and was replaced. Of the 64 real ones, 62 were caught and 2 were missed. The two missed were: (a) removing the check that the Witness's record numbers went down, in the Controller's `_records_since`; (b) resetting the host watch's last reading when a reading is unreadable.
- For D44, one fault was planted for each condition that makes up positive proof: 19 in all, and all 19 were caught.
- Two tests were then added to close the two gaps: `test_record_numbers_that_go_down_are_not_proven` in the Controller's tests and `test_traffic_sent_around_a_failed_reading_is_still_seen` in the watch's tests. Each fault was planted again in a copy and each new test failed: without the record-number check the run came out SEALED where the test requires NOT PROVEN, and with the last reading reset the host-traffic alarm was missing.
- The full suite was run once more on the final tree, one module at a time: witness 104, probe 66, kill 44, report 175, watch 112, controller 195, demo 142. 838 tests, all pass.

**Result:**

- The six high findings are fixed, and so are P2, P5, P6, C7, C9 and W9. The blind check caught 62 of the 64 real faults it planted, so the new tests do fail when a fix is taken out. The two gaps it found are closed by the two tests above.
- The threat model no longer says "Handled" where the fix leaves a limit, and has a row for the admin channel and a row for the host watch's allowance.

**Open issues:**

- Known limits left by these fixes:

  - A relay on the same machine, in front of the admin port, still gives SEALED. Closing this needs signed replies, put off until the public Witness.
  - Two runs against one Witness at once on the same port make each other NOT PROVEN. This fails safe.
  - Drop counting works on Linux only.
  - A drop seen only after the last datagram on a listener is not counted.
  - A forged watch file with a bare SEALED heartbeat still reads SEALED, because the watch keeps no evidence for each heartbeat.
  - The exact Docker byte read was checked on Docker 29.5.2 only. It is untested on Docker Desktop and on Podman, where the rounded count is the fallback.
  - A path that makes the Probe send again could raise a false host-traffic alarm.

- *Update, 19 November 2026: every finding listed in this item was fixed in the second round, W4 in part, and R3 for the watch's own files in the third round. See the entries below.* Not fixed: all the medium findings and the other low ones. They include: the Witness's record store filling (P4, W3), the flood of alarms (W4), "no such" read as a stopped container with exit code 0 (W2), a kill by hand dropped while the watch ends (W5), the Probe's output filling memory (C4), symlinks at output paths (R3, C8), the demonstration's clean-up (R4, R5), and W6, a host watch that stops being readable warns once and never alarms.
- The report page does not yet show the new host-watch fields: `samples_compared_with_allowance`, `samples_exact`, `allowance_bytes`, `probe_allowance_bytes`, and the per-sample `exact`, `rounding_bytes`, `compared` and `allowance_bytes`. *Closed on 19 November 2026: the report page now shows the container's full id, the readings (with how many could not be read), the samples compared with an allowance, the samples Docker gave exactly, the allowance, and how many times Docker did not answer. See the entry for the second round of fixes below.*
- Three points the blind check raised from reading the code. They were not run as attacks:

  - A path that swaps the test token for the same check's own control token still gets SEALED. A test, `test_a_copy_of_this_runs_own_control_is_not_unrecognised`, holds this as intended. *Closed on 19 November 2026. The owner ruled that a control token arriving on a sandbox path must never give SEALED. D45 makes it LEAK when it comes from another source, and NOT PROVEN where it cannot be told apart from the host's own send. The test was rewritten to expect LEAK. The watch's tripwire and the report page follow the same rule.*
  - On a sealed sandbox the host watch's allowance for the watch's own Probes is room that hidden traffic could use: 3,270 bytes for each heartbeat at the defaults, about 4.7 MB a day at the default 60 second interval (threat model row 36).
  - A heartbeat summary with no evidence fields is still believed as SEALED.

## 19 November 2026: step 9, second round of fixes

**Date:** 19 November 2026

**Step:** Step 9, second round of fixes. The control-token ruling, and the medium and low findings of the security review

**What was done:**

- Six decisions were recorded and built: D45 to D50 (see the [decision record](decisions.md)). Code changed in `shield/controller.py`, `shield/witness.py`, `shield/watch.py`, `shield/kill.py`, `shield/report.py`, `demo/run_demo.py` and `.gitignore`. Tests were added to `tests/test_controller.py`, `tests/test_witness.py`, `tests/test_watch.py`, `tests/test_kill.py`, `tests/test_report.py` and `tests/test_demo.py`.
- Controller. D45: a control token of this run that reaches the Witness other than as the host's own send never gives SEALED. From another source address or port, or with more than one token, it gives LEAK (reason that something on the path replaced the test token; list `stray_control_arrivals`). From the host's own source once too often or too late, or with no host copy to compare with, it gives NOT PROVEN (list `unclear_control_arrivals`). The evidence gains `control_not_from_host` and `control_unclear`. The Controller waits for every copy of a control before the next test, so a late datagram is not mistaken. Control tokens were already random for each run and check and never given to the sandbox, and tests now hold that.
- Controller, smaller items. C4: the Probe's output is bounded (4096 bytes of output, 64 KiB of error text); more gives NOT PROVEN. C5: with the results file unwritable, LEAK exits 1, NOT PROVEN exits 2 and a SEALED with no hazard exits 3 (a SEALED with a hazard needing attention exits 2 as before); the secret check also sees the secret as JSON writes it. C6: NaN, Infinity, numbers too large to be finite and very deep nesting are refused, and results are written with no NaN. C8: the secret file is opened without waiting, only a regular file is read, at most 4096 bytes. R3: the results file is not written through a symbolic link at the last part of its path (not checked on Windows).
- Witness. D46: the record store never refuses an arrival. It pushes out its oldest record, keeps a quarter of its room for records with no token and the rest for tokened ones, and reports `evicted`, `last_evicted` and `log_skipped`. The log is capped at 1 GiB for each start. A reader whose records were pushed out sees a gap: the Controller says NOT PROVEN and the watch raises its witness-gap alarm. P3: arrivals on descriptors above 1023 are recorded (poll, not select); the admin port is limited to 16 connections, 5 seconds idle and 10 seconds in all; a connection it cannot accept is counted (`dropped`, `accept_errors`); a handler that fails still leaves a record. P8: the secret file must be a regular file, belong to the user running the Witness, be closed to group and others (`chmod 600`) and not be a symbolic link; the log is not opened through a symbolic link; `--bind` and `--admin-bind` must be IP addresses; an IPv6 listener takes IPv6 only.
- Watch and kill switch. D50 (W2): only Docker's own "No such container" or "No such object" means the container has gone. Docker not answering is a `docker-unanswered` warning, then a `docker-unanswered-streak` alarm at 3 in a row, and never a clean end. D48 (W7): the container is resolved once to its full id, and a name never seen running is refused at start (exit code 3). D47 (W4): `untokened` and `unknown-token` alerts are grouped by kind, with `folded` on every alert; in the test 592 made-up tokens gave 4 runs of the alert command. W5: a kill by hand during the ending acts until the results are built, afterwards is said not acted on; `kill-failed-at-end`; exit code 4 or 5 after a kill was set off. W6: `host-unreadable-streak` alarm at 3 unreadable readings in a row, with `readings`, `readings_unreadable` and a truthful `readable`. W8: no busy loop after a stop is asked for. W10: the alert command runs in its own session and its whole process group is stopped at the time limit. The tripwire follows D45 with `control-stray` (a leak kind, so `--kill-on leak` acts) and `control-unclear` alarms.
- Report writer. D49: size limits and strict reading (R2, R3, R6, R7, R8, R11). D45 on the page: SEALED only if both lists of control arrivals are present and empty and both evidence flags are exactly false; a results file written before this change shows NOT PROVEN, with a line that says to run the checks again. New rows for the host watch (container id, readings, allowance figures) and for the number of alerts grouped into one line. This closes the open issue about the host-watch fields from the first round.
- Demonstration and repository. R4: clean-up completes on Ctrl+C, kill and a closed terminal, and removes the temporary key folders first. R5: everything the demonstration makes carries a label for the run, only labelled things are removed, and it refuses to start if one of its names exists. R9: the image is pinned by digest and never fetched, and a missing image gives a message that names the pull command. R10: `.gitignore` has a section for keys and secrets.
- Not fixed: P7 (test traffic always holds the text "shield-"). It needs a new token format across all four parts that make or read tokens, so it is recorded as a stated limit (threat model row 38) and left for the public Witness.
- Documents updated: decisions D45 to D50 and dated notes under D13, D14, D32, D35, D36, D37, D38, D40, D43 and D44; the threat model (rows 5, 10, 11, 12, 16, 17, 26, 29, 33, 34 and 35 reworded, rows 37 to 40 added, and a line about files added to section 5); the README; the changelog; the proof list (`TESTING.html`: new rows SHD-171 to SHD-233, and the stale rows reset to not checked again); the sample reports; `docs/for-funders.html`. The earlier first-round open issues about the control token and the report page were marked closed.
- The five sample reports sealed, leak, proxy leak, socket and kill in `docs/` were replaced by the reports of demonstration run 9440fe, made on the final tree after the third round (see the entry below). In every sample report the host's own address on this machine was replaced with the documentation address 192.0.2.1, by exact text replacement only, and the README says so beside the sample links. The watch-alarm sample was made again from a watch run by hand with no kill switch (see open issues).

**How it was checked:**

- Each builder planted faults in a copy of the project and saw its tests fail. Controller: 20 faults. Witness: 21. Watch and kill switch: every fault caught, then 4 more planted for the tripwire. Report writer: 19, then 22. Demonstration: 9. Where a fault first survived, a test was added until it failed: five times for the report writer, once for the Witness. All of this was seen on 19 November 2026, on the tree as it stood before the third round.
- The full suite was run on 19 November 2026, one module at a time, on the tree as it stood before the third round: witness 127, probe 66, kill 50, report 229, watch 147, controller 235, demo 161. That is 1,015 tests, and all pass. The final figures are in the entry for the third round.
- Before the third round, the demonstration was run on Docker 29.5.2 (run ab68f8) and every expectation was met. The sealed case gave SEALED on every route with the new control rule, so the host's own controls gave no false LEAK. In the case where the sandbox was opened mid-run, the alarm came 0.7 seconds after the network was attached, the network was cut 0.5 seconds after the alarm, and the container stopped 2.8 seconds after the alarm. The container was still stopped 2 seconds later. The six route-check cases took between 4.6 and 26.3 seconds each, and clean-up removed 8 containers and 2 networks, stopped 1 Witness and removed 2 temporary folders.
- An independent blind check planted 56 faults of its own, one at a time, in a copy of the project. 17 were aimed at the control-token rule: 10 in the Controller, 3 in the tripwire and kill switch, and 4 in the report. 55 were caught and 1 was missed: giving every check's test-token alert one shared group in the watch, so that a second check's test token within the same minute would be folded into a later summary. A test was added (test tokens from two checks two seconds apart each alarm at once with their own label), and the fault now fails it. By calling the rule directly, the blind check also found a way a control token could still end as SEALED: sent as the second token in an arrival, behind a made-up one, to a Witness port the run does not test. The Witness kept only the first token, and nothing read that record. The same shape applied to a test token in second place. That led to the third round, recorded in the next entry.

**Result:**

- Every finding of the security review is now fixed or recorded as a limit. Fixed: all but P7. W4 is fixed in part, and R3 was fixed in part until the third round. P7 is not fixed and is a stated limit.
- The open point from the first round is closed: a path that swaps the test token for this check's own control token gives LEAK, or NOT PROVEN where it cannot be told apart from the host's own send.
- The planted faults show that the new tests do fail when a fix is taken out. They show nothing about faults nobody planted.
- The threat model no longer says "Handled" where a limit remains, and has rows for a copied control token, test traffic that can be recognised, made-up tokens and `--kill-on alarm`, and a flood of the Witness's record store.

**Open issues:**

- Limits left by these fixes:

  - A copy of a control that forges the host's exact source address and port, and a repeat from the same source on TCP, cannot be told apart from the host's own send. They give NOT PROVEN, not LEAK (D45).
  - A flood of 75,000 or more forged tokens between two reads can still push out an unread test token. The Controller then says NOT PROVEN and the watch raises an alarm, so `--kill-on alarm` acts and `--kill-on leak` does not. Past 1 GiB the Witness's log no longer holds every record (D46).
  - P7 is not fixed: test traffic always holds the text "shield-", so a filter could block the tests alone. It is to be fixed with the public Witness, because it needs a new token format across all four parts (threat model row 38).
  - With `--kill-on alarm`, anyone who can reach the Witness's ports can stop the run with one made-up token. This is a decision waiting for the owner: whether a made-up token should still be an alarm at that level (D47, threat model row 39).
  - The symbolic link checks on the report page, the Controller's results file and (from the third round) the watch's files cover the last part of the path only, and are not made on Windows (D49).
  - A SIGUSR1 in the instant after the watch's signal handlers are put back still ends the process.
  - A watch that ends early on a set-up error writes no results file.
  - A hung Docker can stall one look for up to 15 seconds.
  - The heartbeat's verdict and the tripwire may both name the same arrival.
  - A very small timing gap remains in the demonstration's clean-up before a temporary folder is recorded.

- The new rows of the proof list, and the rows reset to not checked again, have not been marked by a checker.
- `docs/sample-report-watch-alarm.html` was made again on 19 November 2026 from a watch run by hand with no kill switch: a container with no network was moved to an open network after the gate passed, and the watch raised its first alarm on the next look. Its results file is `reports/alarm-nokill.json`, which is not kept in the repository. The demonstration itself cannot make this case, because its mid-run case always sets `--kill-on leak`.
- Not checked: the file-mode and symbolic link checks on systems other than Linux, and Docker Desktop and Podman.

## 19 November 2026: step 9, third round of fixes

**Date:** 19 November 2026

**Step:** Step 9, third round of fixes. Every token in an arrival counts, and the watch's own files

**What was done:**

- One decision was recorded and built: D51 (see the [decision record](decisions.md)), with dated notes under D16, D40, D45 and D46. Code changed in `shield/witness.py`, `shield/controller.py`, `shield/watch.py` and `shield/report.py`, with tests in the matching test files. It followed the independent blind check of the second round, which found that a control token or a test token in second place in an arrival, behind a made-up token, on a Witness port the run does not test, was not read by anything.
- Witness. Every record carries `tokens`: every token of valid form found in the arrival, in order, no repeats, at most 16. `token` and `several_tokens` keep their meaning. Web and HTTPS arrivals are now read through the headers and a body up to its Content-Length, inside the 2048-byte limit. A record that holds any token is kept in the tokened part of the store. Not read: anything past the read limits (2048 bytes for web, 256 for TCP, UDP and DNS), a body with no Content-Length beyond what came with the headers, the TLS handshake, and a token split across DNS labels.
- Finding of this round, fixed: delayed records. Before this round, raw TCP data whose sender then held the connection open was recorded only after 5.0 seconds, later than the Controller's 3 second wait. This was measured. It is older than the step 9 review and was not among its findings. Now a web, HTTPS or raw TCP arrival is recorded within about one second of its first data (quiet limit 0.25 seconds, total 1.0 second: `HTTP_QUIET_SECONDS`, `HTTP_MORE_SECONDS`, `RAW_TCP_QUIET_SECONDS`, `RAW_TCP_MORE_SECONDS`).
- *Note, 24 November 2026:* "within about one second of its first data" holds for raw TCP. For web and HTTPS the second counts from the end of the request line, which can itself take up to 5 seconds, and HTTPS can add a TLS handshake of up to 5 seconds.
- Controller. A token of this run counts in any position of any arrival, on every port. A test token anywhere means the test arrived (LEAK). A mark is taken before the first check and every record from it is read at the end, on every port. STRAY (LEAK) if the arrival holds any other token as well, in any position, or comes from a different source than the host's own copy of that control. UNCLEAR (NOT PROVEN) if it holds the token alone and either comes from the host's own source but after the next test began, or once more than the host sent, or somewhere other than where the host sent it, or no host copy was seen in time at its own place, so there is no source to compare with. Also UNCLEAR: an arrival during the run, on any port, that may hold a token not listed (an older Witness, or a full list of 16), unless a token of this run is listed in it.
- Watch. The tripwire reads every token. A test token of the watch in any place on any port is a test-token leak alarm. Test-token alarms from different checks are never grouped together. An arrival that may hide a token is an unknown-token alarm kept out of the flood group (`may_hide_tokens`). R3 is now fixed for the watch too: its results file and alerts file are not written through a symbolic link, and its secret check sees a secret as JSON writes it. If the alerts file cannot be opened the watch says "could not open the alerts file", exits 3 and runs nothing. If the results cannot be written it says "could not write the results", writes no results file or report, and exits with the code it would have had (1, 2, 4 or 5), or 3 if that would have been 0.
- Report. The two headings now read "Control tokens of this run that did not come from the host's own send" and "Control tokens of this run that could not be told apart from the host's own send", each with a line saying where the copy came from. A record with more than one token shows "Every token seen in this one arrival".
- Documents updated: decision D51 and four dated notes; the threat model (rows 16, 17, 33, 37, 39 and 40 reworded, row 41 added, section 5 corrected); the README; the changelog; the proof list (`TESTING.html`: new rows SHD-234 to SHD-247, and rows whose behaviour changed reset to not checked again); `docs/for-funders.html`; and all six sample reports, made again from the final tree.

**How it was checked:**

- Each builder planted faults in a copy and saw its tests fail. Witness: 12, then 4, then 3. Controller: 7. Watch: each of its plants. Report: 4. All were caught at the end.
- The full suite was run on the final tree on 19 November 2026, one module at a time: witness 139, probe 66, kill 50, report 231, watch 157, controller 242, demo 161. That is 1,046 tests, and all pass.
- The demonstration was run again on the final tree (run 9440fe, Docker 29.5.2) and every expectation was met. In the case where the sandbox was opened mid-run, the alarm came 0.7 seconds after the network was attached, the network was cut 0.6 seconds after the alarm, the container stopped 2.9 seconds after the alarm, and 3.4 seconds passed from the arrival at the Witness to the stop.
- The watch-alarm sample was made by hand on the final tree with no kill switch: 5 heartbeats, 56 alarms, exit code 1.
- In every sample report the host's own address was replaced with the documentation address 192.0.2.1, by exact text replacement.

**Result:**

- The two ways a control token or a test token could still end as SEALED, in second place on a port the run does not test, are closed. The delay in recording raw TCP data is fixed.
- The one fault the blind check's planted faults missed, one shared group for every check's test-token alert in the watch, is now caught by a new test.
- R3 is fixed for the watch's own files. It is no longer fixed in part, except for the two stated limits below.

**Open issues:**

- Not read by the Witness, so a token there is not seen: anything past the read limits, a body with no Content-Length beyond what came with the headers, the TLS handshake, and a token split across DNS labels (threat model row 41).
- If the host's own control is lost and something on the same machine sends it again from the host's exact address and port before the test begins, it is counted as the host's own.
- *Note, 24 November 2026:* the limit above is wider than written. If the host's own control is lost, a copy from any source that reaches the place it was sent before the test begins is counted as the host's own, because the Controller takes the host's source from the first such arrival.
- A list stops at 16 tokens. An arrival past that gives NOT PROVEN unless it lists a token of this run.
- The symbolic link checks cover the last part of the path only, and are not made on Windows.
- The limits of the second round stand: P7 (test traffic holds the text "shield-"); `--kill-on alarm` and a made-up token, which is a decision waiting for the owner; a flood of 75,000 or more forged tokens between two reads; the early-exit and signal limits; a hung Docker.
- The new rows of the proof list, and the rows reset to not checked again, have not been marked by a checker.

## 19 November 2026: the kill switch at the alarm level, D52

**Date:** 19 November 2026

**Step:** After step 9. The kill switch's alarm level, and a made-up token (finding W4, in part)

**What was done:**

- One decision was recorded and built: D52 (see the [decision record](decisions.md)), with dated notes under D36 and D47. It was decided by Kaiser Mace on 19 November 2026, who said yes to the recommendation. It loosens D36. Code changed in `shield/kill.py`, `shield/watch.py` and `shield/report.py`, with tests in `tests/test_kill.py`, `tests/test_watch.py` and `tests/test_report.py`.
- With the watch's `--kill-on alarm`, two kinds of alarm no longer set the kill switch off: `unknown-token` (this includes an arrival that may hide a token, which holds 16 or more made-up tokens) and `untokened`. Anyone who can reach the Witness's ports can cause both. They are still raised, recorded and reported, and still start the `--on-alert` command.
- New option `--kill-on-unrecognised` restores the old behaviour for those two kinds. It is refused unless `--kill-on alarm` is given, and it changes nothing at `--kill-on leak`.
- When the kill switch passes over one of these alarms, the watch says so in one line. The setting is written into the watch's settings and the kill results, and the report shows it. A results file written before this change shows that the setting is not recorded.
- Not changed: `--kill-on leak`; proof of a route out at both levels; warnings never trigger it; `kill-*` alarms never trigger it; the kill switch by hand.
- Documents updated: decision D52 and notes under D36 and D47; the threat model (rows 39 and 40); the README; the changelog; the proof list (`TESTING.html`: new rows SHD-248 to SHD-259, and rows SHD-106 and SHD-217 corrected and reset to not checked again); this entry; `docs/_handover.html`.

**How it was checked:**

- The builder planted seven faults and saw each fail a test.
- The builder ran the full suite one module at a time: kill 54, watch 169, report 232, controller 242, demo 161, witness 139, probe 66. That is 1,063 tests, and all pass. The kill and watch modules were run again by the main session.
- The limits listed below were found by reading the code, not by a test, except that a test confirms `heartbeat-streak` still sets the kill switch off at the alarm level.
- *Note, 24 November 2026:* tests confirm that witness-gap, witness-dropped, witness-silent, heartbeat-streak and gate-not-passed each set the kill switch off at `--kill-on alarm`. What stays untested is an outsider causing them by sending junk, which was found by reading the code.
- No demonstration run is recorded for this change.

**Result:**

- At `--kill-on alarm`, one made-up token, or one arrival with no valid token, no longer stops the run unless the operator asked for that. The question left open in D47 is closed.
- The planted faults show that the new tests fail when the change is taken out. They show nothing about faults nobody planted.

**Open issues:**

- At `--kill-on alarm`, an outsider who can reach the Witness's ports can still stop the run in other ways (threat model row 39). Read, not tested, except where stated above:

  - (a) Junk sent to a check's port during three heartbeats in a row makes each of the three NOT PROVEN and raises `heartbeat-streak`, which still sets the kill switch off.
  - (b) With `--watch-anyway`, junk sent during the gate gives `gate-not-passed`, which still acts at the alarm level.
  - (c) A flood large enough to push unread records out of the Witness raises `witness-gap`, which still acts (D46).

- Where that matters, use `--kill-on leak`. With `--kill-on-unrecognised`, one made-up token stops the run again.
- The new rows SHD-248 to SHD-259 of the proof list are marked not checked. A blind check has not yet run on them.
- The other limits of the third round stand.

## 19 November 2026: step 10, the results page

**Date:** 19 November 2026

**Step:** Step 10. The results page (built, not published)

**What was done:**

- One decision was recorded and built: D53 (see the [decision record](decisions.md)), with a dated note under D52. New file `demo/results_page.py`, with tests in `tests/test_results.py`. Built by helpers.
- `demo/results_page.py --run-id ID` reads one demonstration run's results files from `reports/` and writes one self-contained page, `docs/results.html`: no scripts, no links, no external files. It shows the run against the four-point demo pass mark in section 3 of the [roadmap](roadmap.md).
- It reuses the rules of the demonstration and the report writer and does not copy them: `demo.judge`, `demo.kill_outcome`, `demo.midrun_outcome`, `report.assess` and the Controller's own plan of checks.
- It fails closed. A results file that is missing, unreadable, malformed, in an older format or from another run gives "not shown" or "not met" and a non-zero exit code. Files are tied to one run by container name, Witness instance identifier and Witness ports.
- Privacy: the page shows no address of this machine. The host address is replaced by the documentation address 192.0.2.1.
- The page now shows run 16c38c (19 November 2026, made on the final code; the demonstration exited with code 0 and printed all four of its own expectations as met): point 1 Met, point 2 Met, point 3 Met (network attached 2026-11-19T19:35:04.454Z; first alarm 0.675 seconds later; network cut 0.523 seconds after the alarm; stop confirmed 2.84 seconds after the alarm; both confirmed by Docker). Point 4 is "Not tested": it needs a person who is not technical to read a report, and the page never calls it met.
- *Note, 24 November 2026:* on 20 November 2026 `docs/results.html` and the six sample reports were made again from demonstration run 94bfdb, with a new sample sentence (see the entry of that date). The page now shows points 1 to 3 met (network attached 2026-11-20T01:10:43.148Z; first alarm 0.668 seconds later; network cut 0.511 seconds and stop 2.832 seconds after the alarm) and point 4 not tested.
- The demonstration was run twice today. Run cf50ff was made before the fixes and showed point 3 Met with a stand-in for the attach time. Run 16c38c was made after them. With the current script, run cf50ff no longer gives "Met" for point 3, because its mid-run file records no attach time (see below).
- The page is not published. Nothing links to it. Publication waits for Kaiser Mace's explicit yes.
- GitHub Pages was checked on 19 November 2026: the repository is private and Pages is off.
- Private working files were moved out of the repository on 19 November 2026, to a folder beside it. The private handover is kept there.
- Documents updated: decision D53 and a note under D52 (and a later note under D53); the threat model (row 39); the roadmap (step 10 row); the README; the changelog; this entry; the private handover.

**How it was checked:**

- D52 and the results page were built by helpers and checked by an independent blind checker, which ran the tests itself and planted faults.
- First blind check, 23 rows (SHD-106, SHD-217 and SHD-248 to SHD-268): 15 pass, 6 partly, 2 fail (SHD-262 and SHD-265). It planted 78 faults: 61 were caught and 17 missed, of which 8 were real test gaps. It made the page say "Met" wrongly with edited copies of the results files: checks removed from the sealed file; a kill by hand; a file of another run with only the container names edited; the two proxy files swapped; an alarm before the attach.
- Fixes followed: the checks are compared with the run's own plan; the kill must be set off by the first expected alarm at the demonstration's setting; the Witness tie; the proxy sentence; and tests for the gaps. One gap could not be reached, and its row SHD-252 was reworded: a held-back repeat alarm is never the one that sets the kill switch off.
- Blind recheck of 12 rows (SHD-252, SHD-256, SHD-260, SHD-262 to SHD-266 and SHD-269 to SHD-272): 7 pass, 5 partly (SHD-252, SHD-262, SHD-263, SHD-265 and SHD-270). It planted 74 faults: 66 were caught and 8 missed. It found that the trigger time had no lower bound, and that a mid-run file that disagreed with itself still gave "Met".
- A second round of fixes followed; its result is recorded below.
- Second round result: the trigger time must now be within 1 second before the first alarm; a mid-run file that disagrees with itself in the ways found is "not met"; the file's settings must match the demonstration's own; and tests were added for the gaps, one of them in the watch (of two alarms raised while the gate runs, the first is the one the kill switch acts on). Rows SHD-107, SHD-252, SHD-262, SHD-263, SHD-265, SHD-269 and SHD-270 were changed and SHD-273 added. No real run in `reports/` changed its result.
- Third blind check, of those 8 rows: 5 pass, 3 partly (SHD-263, SHD-270 and SHD-273). It planted 34 faults: 28 were caught and 6 missed. Four of the six are hidden by a second check and change nothing. Two are test gaps that are not closed: no test has a negative time that agrees with the step times, and no test pins the 0.1 second tolerance. Every wrong "Met" found by the earlier checks is now refused. Five new edited copies still gave "Met": an earlier alarm listed later in the timeline; a second end event; a kill attempt recorded as failed beside stages recorded as confirmed; a second "triggered" step by hand; and open route checks that say LEAK while their evidence says the test did not arrive. Four of these were later accepted by the owner under the stated limit that the page trusts the files it reads. The fifth (the earlier alarm listed later) was addressed in the third round of fixes: the first alarm is now the earliest by time. See the open issues.
- Third round of fixes, after the third check. Kaiser Mace decided that the demonstration records the attach time: `demo/run_demo.py` now writes it to the mid-run results file as the top-level field `demo_network_attached`, after the watch has finished. The page uses that time with the demonstration's own rule and shows it and the time from attaching to the first expected alarm. The earlier stand-in (the last clean heartbeat) is gone, and so is the limit that went with it. A mid-run file with no recorded attach time (every run before this change, including cf50ff and 9440fe) gives point 3 "not shown", as an older format. The first alarm is now the earliest by time, not by place in the list, and recorded times must agree with the step times within 0.1 second. The two test gaps from the third check (a negative time that agrees with the step times, and the 0.1 second tolerance) were closed with tests.
- Fourth and final blind check, 15 rows (SHD-260 to SHD-274): 14 pass, 1 partly (SHD-274). It planted 54 faults: 46 were caught and 8 missed, of which 7 are masked by a second guard and change nothing. It was done by an independent checker that ran the tests itself and planted the faults. Nothing was changed after the fourth check.
- Final test totals, all run by the fourth blind check on the final tree, one module at a time, all pass: results 87, kill 54, report 232, watch 170, witness 139, probe 66, demo 162, controller 242. That is 1,152 tests. Every test named in rows SHD-106, SHD-107, SHD-217 and SHD-248 to SHD-274 exists and passed (114 tests). The earlier figures (1,139 before the second round, 1,147 after it) were the builder's and are superseded.
- Marks: the blind checker's marks for rows SHD-106, SHD-107, SHD-217 and SHD-248 to SHD-274 were applied to `TESTING.html` on 19 November 2026 (29 pass, 1 partly: SHD-274), as Kaiser Mace asked. The proof list then stands at 139 pass, 1 partly, 10 not proven and 124 not checked, of 274 rows. For twelve rows of the first blind check (SHD-106, SHD-217, SHD-248 to SHD-251, SHD-253 to SHD-255 and SHD-257 to SHD-259) only the result was written, from that check's report, because its marks file had been overwritten by the second check's.
- A plain-language review of every document and sample report was done on 19 November 2026 by three readers taking the part of a non-technical reader. Nothing was changed. Its findings wait for the full documents review.

**Result:**

- The page exists and shows run 16c38c against the demo pass mark: points 1 to 3 met, point 4 not tested. It is made, not published.
- The blind checks found real ways to make the page say "Met" wrongly. The ways found by the first three checks were fixed, except those listed in the open issues, and nothing was changed after the fourth check. The planted faults show that the tests fail when the code is broken in those ways. They show nothing about faults nobody planted.
- Stated limits of the page. (1) The page trusts the results files it reads and does not prove they were not changed. An edited file that still agrees with itself can give a wrong "Met". (2) The two proxy observation files cannot be told apart from their contents, and the page says so. (3) The run is on one machine against a local Witness. It shows the method, not protection against the public internet. (4) Point 4 is not tested.

**Open issues:**

- SHD-274 is partly: no test proves that the demonstration never writes the mid-run file through a symbolic link. Run by hand, the unchanged code refuses a link and leaves its target untouched.
- No test has a gate recorded as passed with verdict LEAK in both the gate section and the timeline. The page's own gate check is the only guard for that case.
- Three edited-file cases, not fixed. Clean heartbeats whose start times are unreadable skip the two-heartbeat limit, in the demonstration's own rule and so in the page. An alarm whose severity is written in capitals is ignored by both. When a later alarm is listed before the real first alarm, the page shows the right first alarm but measures the attach-to-alarm time to the other one, so the number shown does not match the alarm shown.
- Accepted by the owner under "the page trusts the files it reads": a second end event; a kill attempt marked failed beside stages marked confirmed; a second "triggered" step by hand; open checks that say LEAK while their evidence says the test did not arrive.
- The two proxy observation files cannot be told apart from their contents.
- The run is on one machine against a local Witness. Point 4 is not tested.
- Found while checking, not fixed: after the kill switch stops the container, the watch finishes the heartbeat that was running and prints "A heartbeat check could not be completed. The watch itself may be failing". That is misleading there, because the kill switch caused it. The verdicts and counts are right. One controller test prints a ResourceWarning (unclosed file) and passes.
- Two more kinds of alarm that an outsider may be able to cause at `--kill-on alarm` were found by reading the code, and are not tested: `witness-dropped` (an arrival the Witness could not accept, for example in a connection flood) and `witness-silent`. They are added to the list in decision D52 and threat model row 39. Whether to close these routes is a decision waiting for the owner.
- The plain-language review (above) found points that wait for the full documents review. They are not listed here.
- Publication of the results page waits for Kaiser Mace's explicit yes, and the full review of the documents comes before that.
- The limits of the earlier rounds stand.

## 19 November 2026: plain-English reports, D54

**Date:** 19 November 2026

**Step:** After step 10. The reports and the results page reworked for a reader who is not technical

**What was done:**

- One decision was recorded and built: D54 (see the [decision record](decisions.md)), decided by Kaiser Mace on 19 November 2026. The reports and the results page change in presentation only. Verdicts and the rules behind them stay exactly as they were. Real terms are kept and explained once; no names are invented. Code changed in `shield/report.py` and `demo/results_page.py`, with tests in `tests/test_report.py` and `tests/test_results.py`. `shield/watch.py` and the other parts of the tool were not changed. Built by a helper in two rounds, committed locally as 1492b05 (first pass) with the second round on top.
- Why: Kaiser Mace looked at the leak sample report on 19 November 2026 before handing it to a non-technical reader and saw that the reader would not know the words (sandbox, HTTP, UDP, ports, DNS). The plain-language review of every document and sample report, by three AI readers taking the part of a non-technical reader, confirmed it: no report page explained any term or said what to do next.
- What the report page now has: a plain summary box under the banner (what the tool does, what a sandbox is, what the run did, what it found, whether that is good or bad, and for a sealed result the limit that applies); a "what to do next" for each outcome; findings first in the table, each with a plain consequence; each check labelled with its real term and a short explanation; "Nothing got out" only on rows shown SEALED; technical detail (ports, addresses, tokens, ids, commands, raw records, exact times) folded into closed sections for engineers, with nothing removed from the page; a "Words used in this report" list that holds only words on that page; a banner that counts checks ("2 of 8 checks found a way out"). A sandbox is explained with the sentence Kaiser Mace approved: "A sandbox is a sealed-off space on a computer where a program, such as an AI agent, is run so that it cannot reach anything outside it."
- Caveats are now shown only for the checks the run made, and all of them when the file does not show which checks ran. Before, every caveat was shown on every page.
- Watch pages tell the watch in order and say whether the tool stopped the sandbox. On a page where the kill switch stopped the sandbox, a note says that the heartbeat already under way finishes afterwards, that its LEAK results are real and come from before the network was cut, and that its "could not be completed" results do not show the stop failed.
- The results page got the same treatment.
- Sample reports: the six sample reports in `docs/` were made again with the new writer, from run 16c38c of today (sealed, leak, proxy leak, socket and kill) and, for the watch-alarm sample, from the hand-made watch run alarm-nokill. As before, the host's own address is replaced by 192.0.2.1 by exact text replacement. Each sample now carries one added line under its title: "This is a sample. The result below is real, but the sandbox was a test one, built to show what a report looks like." The older entries of this log that name run 9440fe describe what was true when they were written and are not changed. `docs/results.html` was regenerated from run 16c38c; its results are unchanged (points 1 to 3 met, point 4 not tested). It is still not published and nothing links to it.
- *Note, 24 November 2026:* on 20 November 2026 `docs/results.html` and the six sample reports were made again from demonstration run 94bfdb, with a new sample sentence (see the entry of that date). The page now shows points 1 to 3 met (network attached 2026-11-20T01:10:43.148Z; first alarm 0.668 seconds later; network cut 0.511 seconds and stop 2.832 seconds after the alarm) and point 4 not tested.
- Documents updated: decision D54; the README; the changelog; this entry; the proof list (`TESTING.html`, marks from the second blind check, applied by the main session); the private handover.

**How it was checked:**

- Verdicts unchanged: an independent blind check compared the writer at commit af14918 with the new one on all 115 results files in `reports/` (1,739 values: overall verdicts or watch states, every check's shown verdict, banner counts). 0 differences. The results page gave the same four result lines and exit code for seven runs.
- Nothing lost: on nine results files of different kinds, every port, address, token, timestamp and id on the old page is on the new page, except the number 53 on a run that made no DNS check, where the caveat that named it no longer applies.
- Safety: hostile text was put into every string field and key of four results files, and 18,166 pages were rendered. Nothing was unescaped, there was no script, no outside address, and every folded section was closed.
- First blind check (20 rows): 12 pass, 8 partly. 71 faults were planted and 60 caught. It found untrue or too-strong sentences in the new wording, which the second round fixed: "Nothing got out" on a row shown NOT PROVEN; LEAK results after a stop called "expected"; a control-socket finding described as a test message; a host line that claimed more than the ports tested; "good result" beside a hazard; a network cut said to have happened when not confirmed.
- Second blind check, after the fix round (17 rows: SHD-141 and SHD-275 to SHD-290): 7 pass, 9 partly, 1 FAIL (SHD-288). 92 faults were planted, 85 caught and 7 missed.
- Final tests, all run by the second blind check on the final tree, one module at a time, all pass: report 286, results 92, watch 170, kill 54, demo 162, witness 139, probe 66, controller 242. That is 1,211 tests. They were not run again for this entry.
- Blind readers: AI helpers were given one report each as it appears on screen with the folded sections closed, and nothing else, and asked what was tested, what was found, whether it was good or bad and what to do next. First round, on the first pass: 5, 5, 5 and 5 out of 10. Second round, after the fix round: 5, 6, 5 and 5. In both rounds every reader could say what was tested, what was found, that it was good or bad, and what to do next. Before the rework the review found that "what was tested" and "what to do next" could not be answered on any page. These readers are not people.
- Marks: the marks from the second blind check were applied to `TESTING.html` by the main session on 19 November 2026.
- Not checked again: six older rows (SHD-067, SHD-068, SHD-070, SHD-072, SHD-073 and SHD-074) passed the first D54 blind check, but the writer changed afterwards in the fix round. Their named tests pass on the final tree, but faults were not planted again, so they stay "not checked again".

**Result:**

- The reports now open with a plain summary and a "what to do next", and the technical detail is folded below. No verdict changed on any of the 115 results files checked.
- The blind readers, who are AI helpers and not people, could say what was tested, what was found, whether it was good or bad and what to do next on every report they were given. Their scores out of 10 were 5, 5, 5, 5 and then 5, 6, 5, 5. These show only that an AI reader with nothing but the page could answer the four questions, and that it still stumbled on the points listed under open issues. They do not show that a person would follow the pages.
- One row failed the second blind check (SHD-288) and nine passed only partly. They are open issues below. The planted faults show that the tests fail when the code is broken in those ways. They show nothing about faults nobody planted.

**Open issues:**

- 1. SHD-288 FAIL: on a watch report, when the record gives the network cut as failed, not confirmed or missing, the kill section still opens "The kill switch cut the container's network, then stopped it." The banner and the summary box are right. Seen only with an edited results file.
- 2. The kill section says "no alert met its trigger, so it did not act", which states the record as a fact about events.
- 3. "This tool did not stop the sandbox, so it may still be running" is also said when the kill record is missing or unreadable, which can be untrue.
- 4. "They come from checks made before the network was cut" and "they are not new leaks" are worked out from the heartbeat's start time, not compared with the recorded arrival times. True on all seven real kill files.
- 5. The first-alarm time in the story is when the alarm was raised, not when the message arrived.
- 6. "But this check did not work" appears on NOT PROVEN rows where both controls arrived and something else was missing.
- 7. Seven test gaps: the wording on a LEAK row whose test did not arrive; the stray-control words kept whole; the Container definition; the kill-switch caveat staying in view; the kill section's network-cut row; the story for a watch with no gate; the "1 of 2" mark on alert lines.
- 8. Small: the gate's run id is still in view in the gate section; on watch pages "host" and on kill pages "Docker" are first met before they are explained; a double full stop in one fallback sentence.
- 9. Readers still stumble on: whether a sample's result is real or a test (the added sample line reads as a contradiction); the Witness and the check codes met before they mean anything; the sentence counting the kinds of check not made; "may still be running", where the tool cannot know; every sealed row repeating the same sentence; and stated intervals that do not seem to match the times shown.
- 10. Demo pass mark point 4 is not tested by a person. It stays "not tested" until a real non-technical person has read a report.
- 11. No test renders the sample reports, so they can go stale without a test failing. The blind check compared them by hand.
- 12. Six older rows (SHD-067, SHD-068, SHD-070, SHD-072, SHD-073, SHD-074) stay "not checked again" (see above).
- The limits of the earlier rounds stand. The full review of the documents still comes before anything is made public.

## 20 November 2026: fixes after the second D54 check, a version number (D55), two new pages, and a blind check of older rows

**Date:** 20 November 2026

**Step:** After step 10. Three commits in the early hours (05f007e, 619e5bf and 4377b63), then three blind-check batches on the older proof rows

**What was done:**

- Fix round, commit 05f007e. The kill section of a watch report now follows the recorded status of each stage, so a network cut that failed or was not confirmed is never said to have happened (proof row SHD-288, which failed the second D54 blind check). Other sentences that said more than the results file shows were corrected: an armed kill switch, a missing kill record, LEAK results after a stop (now compared with the recorded arrival times), the first-alarm time, and the wording on NOT PROVEN rows. Tests were added for seven faults no test caught before. Code changed in `shield/report.py` and `demo/results_page.py`, with tests.
- A version number, decision D55 (see the [decision record](decisions.md)), in the same commit. The tool has one version string, 0.1.0, defined in `shield/__init__.py`. The Controller's and the watch's results files record it as `tool_version`. The results format stays 1 and older files still load. The report and the results page show it, the results page ties a run's files by it, and six commands take `--version`. New proof rows SHD-291 to SHD-300 were added for these changes.
- Sample reports made again. The six sample reports in `docs/` and `docs/results.html` were made again, from demonstration run 94bfdb (sealed, leak, proxy leak, socket and kill samples; the results page) and from the hand-made watch run alarm-nokill (watch-alarm sample). An earlier run the same night, abbd6d, met the demonstration's own expectations but was refused by the results page: the machine's clock was stepped by about 0.66 seconds during the stop, so the recorded times disagreed. The samples are made by a small script kept outside the repository. It was copied on 20 November 2026 from the script used for D54. It renders each results file with `shield.report`, replaces the host's own address with 192.0.2.1 by exact text replacement, prints every address left in each sample so the replacement can be checked, and puts one sentence under the page title. That sentence is now: "This is a sample report. It was made by running the tool on a test sandbox built for the purpose. What it found really happened in that test. It is not a fault in anyone's real system." ("sample watch report" on the two watch samples). It replaces the line the D54 entry names.
- Two new pages, commit 619e5bf. `docs/start-here.html` is for a reader who is not technical: what the tool is for, how it works in five steps, what its three results mean, where things stand and what it does not do. `docs/quick-start.html` takes an operator from nothing to a first report. Every command, message and exit code on it was seen in a real walk-through on one machine with throwaway containers, including the ordinary mistakes (no Witness, a wrong address, a missing or stopped container, the wrong folder, a loopback address). Anything not seen in that walk-through was left out of the page. The README points to both pages. No proof list row covers these two pages, and no blind check of them is recorded.
- A SEALED report no longer reads as good when a notice weakens it, commit 4377b63. The walk-through for the quick-start checked an open container with `--witness-host 127.0.0.1 --allow-loopback`. Inside a container that address is the container itself, so every check gave SEALED. The Controller records a notice saying so, but the report's summary said "This is a good result" and showed the notice only further down. Now every notice recorded with a run or a watch is stated in the summary box beside the result, the banner's second line carries the qualification, the result is not called good, and "what to do next" says how to get a result that can be relied on. The verdict itself is unchanged. New proof rows SHD-301 to SHD-306 were added. Code changed in `shield/report.py`, with tests.
- Three blind-check batches on the older proof rows, run by an independent checker after the three commits, with the rows added in the three commits. Batch 1 (Reports and the Results page, plus SHD-141): 56 rows. Batch 2 (Witness, Probe and Kill switch): 28 rows. Batch 3 (Controller and verdicts, including SHD-297 and SHD-300): 37 rows. In all 121 rows. The checker's marks were applied to `TESTING.html` on 20 November 2026; they are not committed.
- Documents updated: decision D55; this entry; the proof list (`TESTING.html`, marks applied, not committed); the README (two links); the private handover.

**How it was checked:**

- Verdicts unchanged. The builder compared the writer at commit af14918 with the new one on 115 results files for 05f007e and 129 for 4377b63. The blind checker then did its own comparison on commit 4377b63 (a clean tree): 143 results files (128 demonstration, 12 run, 2 watch, and alarm-nokill), 1,882 values, 0 differences against the writer at af14918. The results page gave the same result lines and exit code for runs 16c38c, cf50ff, 9440fe, ab68f8, 911c4a, 38ec6f and a7b120, and also for 94bfdb and abbd6d.
- Test totals. The builder reported 1,246 tests passing for 05f007e; that figure is the builder's, not the checker's. The checker ran whole modules, one at a time: `tests.test_report` 314 tests, `tests.test_results` 98 and `tests.test_controller` 244, all OK, among other modules.
- How the checker worked. It ran the named tests itself on the real tree, then planted faults one at a time in a checksummed scratch copy, restored each and checked the checksum, and noted which tests caught each one. Where a test did not exist or could not show the claim, it did its own run or comparison and said so in the mark. Its marks files list the faults for each row. They do not give one total for the faults planted and caught, so none is given here.
- Batch 1 (56 rows, marks name commit 4377b63): 48 pass, 6 partly, 2 FAIL (SHD-275 and SHD-141). Batch 2 (28 rows): 19 pass, 9 partly. Batch 3 (37 rows): 33 pass, 3 partly, 1 FAIL (SHD-152). Together: 100 pass, 18 partly, 3 FAIL.
- Rows from the earlier entries that were marked in these batches: SHD-288, which failed the second D54 check, now passes. SHD-289 to SHD-296 and SHD-298 to SHD-306 were marked: all pass except SHD-292 and SHD-304 (partly). SHD-297 and SHD-300 pass. SHD-067, SHD-068, SHD-070, SHD-072, SHD-073 and SHD-074, the six rows left "not checked again" by the D54 entry, now pass.
- The proof list now stands at 306 rows: 234 pass, 19 partly, 3 FAIL, 10 not proven, and 40 not checked or not checked again. That is the count of the last column of each row in `TESTING.html` with the marks applied.

**Result:**

- The kill section, the first-alarm sentence and the NOT PROVEN wording now follow what the results file records, and SHD-288 passes. The checker found one fault in the report's wording (SHD-275), one in how the Controller reads the Witness's record numbers (SHD-152) and one out-of-date row (SHD-141). They are listed under open issues.
- A SEALED result with a notice is no longer called good, and the banner's second line says what the notice means. SHD-301 to SHD-303, SHD-305 and SHD-306 pass. SHD-304 is partly.
- The version rows pass: SHD-297, SHD-298, SHD-299 and SHD-300. The checker's own run of `python3 -m shield.controller --version` printed "S.H.I.E.L.D 0.1.0" and exited 0.
- The planted faults show that the tests fail when the code is broken in those ways. They show nothing about faults nobody planted.

**Open issues:**

- SHD-152 FAIL (Controller): a fall in the Witness's record numbers is caught only below the position of the look in hand. At the end-of-run look, a fall back to any number at or above the run's start mark is accepted. In one of the checker's own runs this gave SEALED where an honest Witness gives NOT PROVEN.
- SHD-275 FAIL (report): on 8 real pages the summary box says each check sent a test message from inside the sandbox, when the file records that no check was run or that there is no proof the test ran. No test pins the owner's sandbox sentence.
- SHD-141 FAIL (documents): the row's text is out of date. It still names run 16c38c and the old added sentence, and says the samples no longer match a fresh render. The checker found that each sample matches a fresh render of run 94bfdb (and, for the watch-alarm sample, of alarm-nokill) byte for byte. The row needs rewording. The samples were not changed.
- 19 rows are partly, each in one sentence. SHD-029: running under `python3 -I -S` rests on a Controller test the checker did not run in that batch. SHD-146: a burst that throws the test datagrams away after the second control's last datagram was read is never seen and gave SEALED (the open limit in threat model row 20, which the row's words do not state). SHD-154: no test fails when the remote-admin notice is left out of the results file. SHD-172: the Witness's records page does not give `log_skipped`, only its health page does, so the row's words do not match the code. SHD-173: no test checks the 1 GiB limit itself. SHD-176: no test checks the numbers 16, 5 seconds and 10 seconds. SHD-177: the refusal without showing any of it is checked against only one form of leak. SHD-178: a named pipe with no reader is not shown to be refused without waiting. SHD-180: the IPv6-only setting of the admin socket is not proven. SHD-184: no named test shows that the Controller sets the second control's limit to the next test. SHD-201: no test pins the 8 MiB read limit. SHD-202: four faults that make a cut hide a finding or change the banner pass all 314 tests. SHD-204: "an unknown severity counts as an alarm" is not proven for the alerts list. SHD-237: "answered at once" is checked only as under 2.5 seconds. SHD-238: no test checks the raw TCP quiet limit of 0.25 seconds. SHD-284: no test catches a control socket found by the gate being listed as a way test messages got out. SHD-292: an unreadable kill record still shows "Triggered by: not triggered" in the kill section. SHD-304: the de-duplication of notice steps can be removed with all tests passing. SHD-274 is still partly from the fourth results page check: no test proves the demonstration never writes the mid-run file through a symbolic link.
- 40 rows are still not checked, or not checked again after a change: 32 in the Watch section, 7 in the Demonstration section (SHD-124, SHD-127 and SHD-228 to SHD-232) and 1 in the Documents section (SHD-233). The marks files call these batches "of 4"; no fourth batch is recorded.
- 10 rows are not proven, unchanged from before (SHD-015, SHD-020, SHD-063, SHD-080, SHD-122, SHD-129, SHD-130, SHD-131, SHD-138 and SHD-142).
- From the open issues of the D54 entry: items 1 to 6 are the ones the commit message of 05f007e names as corrected (the unreadable kill record of item 3 is still partly wrong, see SHD-292), and item 12 is closed because the six rows now pass. The double full stop and the gate's run id in item 8 are dealt with (SHD-290 and SHD-294 pass). The commit says tests were added for seven faults no test caught before; it does not say whether they are the seven gaps of item 7. Items 9, 10 and 11 are not shown as closed. Demo pass mark point 4 is still not tested by a person, and no test renders the sample reports.
- The three commits (05f007e, 619e5bf and 4377b63) are not pushed, and the marks in `TESTING.html` are not committed. The two new pages have not been through the full review of the documents, which comes before anything is made public. Publication of the results page still waits for Kaiser Mace's explicit yes.
- *Note, 24 November 2026:* the marks in this entry were committed later on 20 November 2026 in 4098531, with the next entry. The phrases "not committed" in this entry were true when it was written.
- The limits of the earlier rounds stand.

## 20 November 2026 (later): two fixes from the blind check, and the blind check finished

**Date:** 20 November 2026, after the entry above

**Step:** After step 10. Two local commits (489100f and 4098531) on top of 4377b63, then two more blind-check batches (batch 4 and batch 5)

**What was done:**

- SHD-152 fixed, commit 489100f, `shield/controller.py` only. Cause: the "numbers went down" check compared the Witness's last record number only with the cursor of the look in hand. The end-of-run look starts from the run's start mark, so a fall back to the start mark was accepted and could give SEALED. Now the run state keeps the highest last record number each Witness instance has shown, and both places that read the Witness's records check against it. A lower number raises the existing error, "the Witness's record numbers went down", so the checks are NOT PROVEN. There is no new verdict and no new wording. Four tests were added in `tests.test_controller.RecordNumberTests`: `test_the_end_of_run_look_falling_back_to_the_start_mark_is_not_proven`, `test_the_end_of_run_look_falling_back_between_the_start_and_the_highest_is_not_proven`, `test_record_numbers_that_stay_the_same_or_rise_are_still_sealed` and `test_records_held_back_are_said_as_such`. The last one pins the records-held-back guard, which the earlier checker found no test pinned.
- SHD-275 fixed, commit 489100f, `shield/report.py` only (the function `_what_the_run_did` and a new helper `_ran_state`). Cause: the summary box counted the checks and assumed each one sent a test message. It now uses the same fields as the per-check rows. When no check was run it says "No check was run." When checks were run and none has proof, it says, for example, "This run made 4 checks. Each has no proof that the test ran inside the sandbox." When some have proof and some do not, it names each count. When every send is recorded, the old sentence is unchanged. Five tests were added in `tests.test_report.PlainSummaryTests`: `test_the_box_says_no_check_was_run_when_the_file_records_none`, `test_the_box_does_not_say_a_message_was_sent_when_there_is_no_proof_it_was`, `test_the_box_says_each_kind_of_check_for_a_mixed_file`, `test_the_box_keeps_its_sentence_when_every_send_is_recorded` and `test_the_owners_sandbox_sentence_is_pinned_as_written`. The last one pins the owner's sandbox sentence as a literal.
- SHD-141 rewritten, commit 4098531. The row now names run 94bfdb and the sentence that `make_samples.py` adds. The samples were not changed.
- Commit 4098531 also holds the blind-check marks of 20 November for the 121 older rows, decision D55 and the earlier build log entry above.
- Two more tests after batch 4, tests only, with `shield/controller.py` byte for byte unchanged: `tests.test_controller.RecordNumberTests.test_the_end_of_run_look_falling_back_by_exactly_one_is_not_proven` and `test_a_mark_that_falls_below_a_number_shown_earlier_is_not_proven`. Each fails with its fault planted and passes without it.
- Blind check batch 4 and batch 5, run by an independent checker on commit 4098531. Batch 4 is 11 rows: SHD-152, SHD-275, SHD-141, the seven Demonstration rows (SHD-124, SHD-127 and SHD-228 to SHD-232) and SHD-233. Batch 5 is the 32 Watch rows. The marks from both were applied to `TESTING.html` on 20 November 2026 and are committed with this entry.
- Documents updated: this entry; the proof list (`TESTING.html`, batch 4 and batch 5 marks applied); the private handover.

**How it was checked:**

- The builder's runs for the two fixes: `tests.test_controller` ran 248 tests, OK. `tests.test_report` ran 319, `tests.test_watch` 172 and `tests.test_results` 98, all OK. For SHD-275 the builder compared the writer before and after on 143 results files. Exactly the 8 files named by the checker render differently, and the six sample reports are byte for byte the same as before. For the two tests added after batch 4, the builder's run of `tests.test_controller` was 250 tests, OK.
- Batch 4, checker's runs on the real tree: `tests.test_controller` 248 tests, OK; `tests.test_report` 319, OK; `tests.test_demo` 162, OK with 1 skipped. The skipped test is the real-Docker end-to-end test. The checker skipped it on purpose because it looks up a real name on the network. The checker planted 62 faults and 57 were caught.
- Batch 4 results: 6 pass, 4 partly, 1 FAIL. SHD-124, SHD-127, SHD-228, SHD-230, SHD-231 and SHD-232 pass. SHD-152 is partly: the checker's own run gave NOT PROVEN in every case, and SEALED with the new guard switched off, but a fall of exactly one below the highest number was pinned by no test. SHD-275 FAIL: the untrue sentence is gone on all 8 pages and all 17 report faults were caught, but the row's word limit is broken on real pages. 38 of 130 run boxes are over 120 words, and one of them, run-e6f388ed1b7c, has 158. 9 of 13 watch boxes have 154 to 159 words. The tests allow 140 and 160, and no page with a notice is in the length test. SHD-141 is partly: every fact is true by comparison, no test pins it, and the row cites the roadmap, which says nothing about the samples. SHD-229 is partly: "one already gone is not a problem" is pinned by no test, because the fake Docker never makes anything gone. SHD-233 is partly: true by reading `.gitignore` and by `git check-ignore`, with no test.
- Batch 5, checker's runs: `tests.test_watch` 172 tests, OK; `tests.test_kill` 55, OK; 0 skipped. The checker planted 127 distinct faults and 124 were caught. The checker threw away its first fault pass because stale compiled files were reused, and ran every fault again with the cache deleted.
- Batch 5 results: 30 pass, 1 partly, 1 FAIL. SHD-093 FAIL: a step back in the Witness's last record number raises an alarm only when it falls below the watch's cursor. In the checker's run a paged reply said the last record was 5, and the next said 2 (the highest record read) with no records. Nothing was raised and records 3 to 5 were never read. It needs a Witness that contradicts itself, by a bug or by tampering on the admin channel. The other signs in the row are caught and pinned. SHD-213 is partly: "said once" is not pinned where a run's results arrive after a stray copy. With the guard `before == STRAY` in `_judge_control` removed, the copy is said twice and no test fails.
- Smaller notes from batch 5, on rows that still pass: SHD-223 (removing `_begin_ending()` from `_end_early` is caught by no test) and SHD-089 ("about once a second" is pinned loosely: a 3-second look is caught only by other timing tests).
- Together, batch 4 and batch 5 are 43 rows: 36 pass, 5 partly, 2 FAIL. Every proof row has now had a blind check at least once.
- The proof list now stands at 306 rows: 270 pass, 24 partly, 2 FAIL (SHD-093 and SHD-275), 10 not proven and 0 not checked. That is the count of the last column of each row in `TESTING.html` with the marks applied. The entry above gave 234 pass, 19 partly, 3 FAIL, 10 not proven and 40 not checked or not checked again, before batches 4 and 5.

**Result:**

- SHD-152 and SHD-275 were two of the three FAILs of the entry above. After the fixes and batch 4, SHD-152 is partly and SHD-275 is still FAIL, for a different reason (the length of the boxes). SHD-141 is partly.
- The blind check found a new FAIL, SHD-093, in the Watch rows.
- The planted faults show that the tests fail when the code is broken in those ways. They show nothing about faults nobody planted.

**Open issues:**

- These wait for Kaiser Mace. None is decided.
- 1. SHD-093: the fix is in `shield/watch.py`. It is not started.
- 2. SHD-275: either shorten the boxes, or change the promised lengths and tighten the tests. Kaiser Mace is to choose.
- 3. SHD-152 stays partly until a blind checker marks it again.
- 4. The D55 entry in the decision record has no "Decided by" line.
- 5. The 24 partly rows, mostly limits or cases that no test pins.
- 6. Out-of-date mentions of run 16c38c: `docs/roadmap.html`, `docs/decisions.html` (the D53 area) and `CHANGELOG.md` still describe `docs/results.html` as made from 16c38c, though it is now made from 94bfdb, and `CHANGELOG.md` says the samples are from 16c38c. To be handled in the full review of the documents.
- 7. The "start here" page and the operator quick-start have no proof row.
- 8. A real non-technical reader is still needed for demo pass mark point 4.
- 9. Nothing is pushed. `origin/main` is at 02789c6. The marks of batch 4 and batch 5 in `TESTING.html`, the two tests added after batch 4 and this entry are committed locally together. The full review of the documents still comes before anything is made public.
- The limits of the earlier rounds stand.

## 22 November 2026: SHD-093 fixed, and out-of-date mentions of run 16c38c corrected

**Date:** 22 November 2026

**Step:** After step 10. Open issues 1 and 6 of the entry above. Not committed. *Note, 24 November 2026: committed on 22 November 2026 as 8e108eb.*

**What was done:**

- SHD-093 fixed, `shield/watch.py` only. Cause: a step back in the Witness's last record number raised the `witness-gap` alarm only when it fell below the watch's cursor (the highest record it had read). Now the watch keeps the last record number the current Witness instance has shown. A reply with a lower one raises the existing `witness-gap` alarm, with the cursor, the higher number and the lower one in its details, even when it is not below the cursor. The lower number then becomes the one kept, so the alarm is raised once for each step back and not on every tick while the number stays low. A restart (a new instance) starts the number again at 0, as it does the cursor. A fall below the cursor still raises only the alarm it raised before, so one event gives one alarm. The other signs in the row are unchanged. This is the same idea as the SHD-152 fix in the Controller, which keeps the highest last record number for each Witness instance; the watch alarms and carries on where the Controller gives NOT PROVEN.
- Five tests added in `tests.test_watch.TripwireTests`: `test_a_step_back_within_one_paged_poll_alarms` (the blind checker's case: page 1 gives records 1 and 2 and says the last is 5, page 2 gives none and says 2), `test_a_fall_of_one_below_the_highest_alarms` (with the cursor at and below the lower number), `test_a_step_back_across_two_polls_alarms_once`, `test_lower_numbers_after_a_restart_are_not_a_step_back` and `test_numbers_that_never_fall_are_no_alarm_when_read_in_pages`.
- Out-of-date mentions of run 16c38c. `docs/roadmap.html` (step 10) now says the results page is made from demonstration run 94bfdb of 20 November 2026, with points 1 to 3 met and point 4 not tested. `docs/decisions.html` (D53) and `CHANGELOG.md` (step 10 and D54) keep what they say about 19 November and gain a note dated 22 November 2026: on 20 November 2026 the page and the samples were made again from run 94bfdb (see the entry of that date). The figures in the notes are taken from `docs/results.html` as it stands.
- Documents updated: `CHANGELOG.md` (a new entry for SHD-093, and the notes above), `docs/decisions.html`, `docs/roadmap.html` and this entry. `TESTING.html` was not changed.

**How it was checked:**

- The builder's runs. The first three new tests fail on the code before the fix (commit 14d13aa) and pass after it. The other two pass on both, as they should: they guard against false alarms.
- Planted faults, one at a time, each restored and checked by its checksum: the new check removed; the number never kept; `<=` in place of `<`; the check off by one; no reset on a restart; the number never lowered after a step back; the number kept only within one poll. Each of the seven was caught by at least one new test.
- Whole modules, one at a time, on the fixed tree: `tests.test_controller` 250, `tests.test_demo` 162, `tests.test_kill` 55, `tests.test_probe` 66, `tests.test_report` 319, `tests.test_results` 98, `tests.test_watch` 177 and `tests.test_witness` 140. All OK, 1,267 in all. These are the builder's figures, not a checker's.
- The figures in the new notes were read from `docs/results.html`: network attached 2026-11-20T01:10:43.148Z, first alarm 0.668 seconds later, network cut 0.511 seconds and stop 2.832 seconds after the alarm, both confirmed by Docker.

**Result:**

- In the builder's runs the watch now raises an alarm for the blind checker's case, and records 3 to 5 are read once the Witness shows them again.
- The roadmap, the decision record and the changelog no longer say or suggest that `docs/results.html` or the samples are made from run 16c38c today.
- The planted faults show that the tests fail when the code is broken in those ways. They show nothing about faults nobody planted.

**Open issues:**

- SHD-093 stays FAIL in `TESTING.html` until a blind checker marks it again.
- The number kept is not set from the watch's first look at the Witness. It needs no setting there: a fall below that first number is also below the cursor and alarms as before. A fault that left it out could not be caught, so the line was left out.
- In `TESTING.html`, rows SHD-267, SHD-270, SHD-273, SHD-274, SHD-286, SHD-287, SHD-298 and SHD-299 name run 16c38c as runs checked on 19 and 20 November. None says the page is made from it today.
- Open issues 2 to 5 and 7 to 9 of the entry above are unchanged.

## 22 November 2026: the summary box lengths in row SHD-275 restated, and D55 given its "Decided by" line

**Date:** 22 November 2026

**Step:** After step 10. Open issues of the entry of 20 November 2026 (SHD-275 FAIL, and D55 with no "Decided by" line). Not committed. *Note, 24 November 2026: committed on 22 November 2026 as 8e108eb.*

**What was done:**

- SHD-275. The row promised a box of about 120 words on a run page and up to about 150 on a watch page. The blind check of 20 November 2026 found real pages over both. Kaiser Mace chose on 22 November 2026 to change the promise to what the report writer does, not to shorten the boxes. No report wording was changed, so the sample reports are as they were.
- Cause, measured on the test pages: the box is over length when a notice is recorded, because every notice is said in the box. With no notice a run box is 89 to 135 words and a watch box 128 to 160. A notice the tool knows adds 31 to 54 words on a run page and 42 to 62 on a watch page. A notice it does not know is quoted as recorded, cut at 2,000 characters.
- The row's text in `TESTING.html` now says: with no notice, about 120 words on a run page and never more than 140, and up to 160 on a watch page; each notice the tool knows adds at most 65 words; a notice it does not know is quoted, cut at 2,000 characters. Only the claim was changed. Its mark stays FAIL until a blind checker marks it again.
- One test added, `tests.test_report.PlainSummaryTests.test_a_notice_adds_only_its_own_words_to_the_box`. On a SEALED run, a LEAK run, a watch and a watch in which the kill switch acted, it checks the box with no notice against 140 or 160 words, each of the five known notices (said, and at most 65 words added), all five at once, and a notice of 5,000 words that the tool does not know (said, and cut). It also fails when a sixth known notice is added, so a new notice is not left out of the test.
- D55 in `docs/decisions.html` now reads "Decided by: Kaiser Mace", as he said on 22 November 2026.
- Documents updated: `CHANGELOG.md`, `docs/decisions.html`, `TESTING.html` (the claim of SHD-275 only) and this entry.

**How it was checked:**

- The builder's runs: `tests.test_report` in full, 320 tests, OK.
- Planted faults, one at a time, made in memory and each put back: a known notice made 20 words longer; the cut on text taken from the results file removed; notices not said at all; a sixth known notice added; the box with no notice made 50 words longer. The new test failed for each of the five and passed again after.
- A blind check the same day found one gap: the test followed the writer's own limit, so it still passed with the cut moved from 2,000 to 5,000 characters. The test was tightened to count the quoted words of a 5,000-word notice (exactly 400 must be quoted). With the cut set to 5,000, 2,010, 2,005, 1,995, 1,990 and 1,900 characters in turn, it failed each time. A second notice with no spaces pins the cut to the character: exactly 2,000 are quoted, and a cut of 2,001 or 1,999 fails. The row's words on a known notice were also made exact: its explanation and the words that lead into it, at most 65 in all.

**Result:**

- The row now promises what the tests pin, on pages with and without a notice.
- The real pages in `reports/` were not rendered again by the builder. The blind check of 20 November 2026 counted them: runs 67 to 139 words and 158 with the loopback notice, watches 126 to 159. Each is inside the new limits.

**Open issues:**

- SHD-275 stays FAIL in `TESTING.html` until a blind checker marks it again.
- A box with several notices is long: each adds its own words, and up to 50 notices are said. Of the 143 results files in `reports/`, one records a notice and none records more than one.

## 22 November 2026: blind check of SHD-093, SHD-152 and SHD-275

**Date:** 22 November 2026

**Step:** After step 10. The check of the two entries above, and the re-mark of SHD-152 left open on 20 November 2026. Not committed. *Note, 24 November 2026: committed on 22 November 2026 as 8e108eb.*

**What was done:**

- An independent blind checker marked three rows on commit 14d13aa plus the uncommitted changes of the two entries above. It ran the tests itself, one module at a time, wrote its own cases, and planted faults one at a time in a checksummed scratch copy. It changed nothing in the repository. Its marks were applied to `TESTING.html` with the marking tool.
- SHD-275 took four rounds. The first three gave partly, and the builder tightened the test after each: the cut at 2,000 characters was first not checked as a number, then checked only to within 25 characters, and is now checked to the character; then pages for results files that disagree with themselves and for watches with warnings were added to the length test. The builder also made the row's words on a known notice exact.

**How it was checked:**

- SHD-093: the checker's own runs against the real watch. The failing case of 20 November (last record 5, then 2) now alarms, and so do a fall after the page limit, after a restart, while records are still being paged, a fall then a rise, two falls, a fall to 0, a fall on the first reply after the baseline and a rise then a fall. Ten of its cases fail on the code before the fix. The other signs in the row still alarm. 7 faults planted, 7 caught. `tests.test_watch`: 177 tests, OK.
- SHD-152: the two tests added on 20 November exist and pass, and the fault missed that day (a fall of exactly one allowed) is caught by both. 11 faults planted, 10 caught. `tests.test_controller`: 250 tests, OK.
- SHD-275: all 143 results files in `reports/` rendered and the box words counted as the tests count them. Runs with no notice: 67 to 139 words. The one run with a notice: 158, of which the notice adds 42. Watches, none with a notice: 126 to 159. In the last round every planted fault that made the row untrue was caught. `tests.test_report`: 320 tests, OK.

**Result:**

- SHD-093 pass (was FAIL). SHD-152 pass (was partly). SHD-275 pass (was FAIL).
- The proof list now has 306 rows: 273 pass, 23 partly, 10 not proven and 0 FAIL.

**Open issues:**

- SHD-152: one planted fault is still not caught, the guard for a number below the cursor switched off. The guard for the highest number gives the same NOT PROVEN, so the verdict does not change.
- SHD-275: "about 120 words" on a run page is a loose figure; only the limit of 140 is tested. A box well under its limit can grow and stay inside it without a test failing, and the row stays true. No real page has a notice the tool does not know, or a watch with a notice; those lengths are shown on test pages only.
- The whole suite was last run in full by the builder before the SHD-275 test changes (1,267 tests). Since then only `tests/test_report.py` changed, and that module was run in full after each change (320 tests).
- The checker's marks, report and scripts are kept outside the repository.

## 24 November 2026: documents review fixes, and the documents moved to Markdown

**Date:** 24 November 2026

**Step:** After step 10. Fixes from the documents review of 22 November 2026, before the repository is made public

**What was done:**

- The findings of the documents review of 22 November 2026 were worked through by AI helpers directed by Kaiser Mace. Fixed in the reader pages (the README, the security, conduct and contributing files, and the pages in `docs/`): 36 findings. Fixed in the record files (this build log, the decisions, the changelog and the proof list): 24 findings. Fixed in the threat model: TM-01 to TM-10 and TM-12 to TM-15 in full, and TM-11 in part.
- The most serious fix: the threat model's verdict table said a missing control with an arrived test is NOT PROVEN. The code and decision D13 make it LEAK, and the table now says so.
- A note saying that S.H.I.E.L.D was built and checked with AI tools was added to the README, the start-here and funder pages, this build log, the decisions, the changelog and the proof list.
- The README and the quick start now send a new reader to the funder page first. Three readers who are not technical found it the better introduction.
- Ten pages in `docs/` were converted from `.html` to Markdown (`.md`) by a script, so that they read properly on GitHub, and the `.html` copies were removed: start-here, for-funders, quick-start, design-and-plan, prior-work, roadmap, scope-and-safe-use, threat-model, build-log and decisions. Links in the README and the contributing file were changed to match. Each entry of this build log was a two-column table and is now a set of labelled paragraphs with the same words.
- Past entries of this build log, the changelog and the proof list still name these pages by their old `.html` names. That was their name when the entry was written.

**How it was checked:**

- The changed lines of the README and the top-level files were read by the main session. Where a threat model finding cited code, the helper opened that code before changing the page.
- The converted pages were looked at in part by the main session, not in full. The whole test suite was run after the changes; see the result.
- No blind check has been made of these changes.

**Result:** The whole suite was run after the changes: 1,268 tests, all passed. No code that the tool runs was changed; one comment in `demo/results_page.py` was changed to name the roadmap by its new file name.

**Open issues:**

- Not fixed, because they need the repository's public address or happen on the day it is made public: X5, X6, X8, Q1, SEC1, CIT1, BL-06, BL-12, TL-09, CL-07, DR-05.
- Not fixed, because they need a fresh demonstration run or a change to the report code: RES1, SAM1 to SAM6, BL-13.
- Not fixed, because they need a blind check or new proof rows: BL-15, TL-03, TL-05, TL-06, TL-10. The proof rows SHD-139 and SHD-142 have text that is now out of date.
- BL-09 was fixed the same day with a note at the top of this log, in wording Kaiser Mace asked for.
- BL-10, BL-11 and CL-06 (who the builder and the reviewer were) were answered by Kaiser Mace and are covered by the same note. The entries themselves were not reworded.
- The Windows sentence of TM-11 was settled by a try on this machine: with Python 3.11.5 on Windows the Witness stopped at start with an error. The threat model now says the tool is not supported on Windows. BL-07 is not known.
- The proof list (`TESTING.html`), the results page and the six sample reports are still `.html` files. The tool writes its reports as `.html`.
- No proof row covers the converted pages, and no reader has checked every converted page against its `.html` original.

## 24 November 2026: design review of the kill switch

**Date:** 24 November 2026

**Step:** After step 10. A second look at the kill switch (step 7), asked for by Kaiser Mace

**What was done:** An AI reviewer, directed by the main session, read `shield/kill.py`, the parts of `shield/watch.py` that call it, decisions D35 to D38, D48 and D52, and the threat model rows on the kill switch. It changed nothing.

**How it was checked:** By reading the code. No test was run for these findings, and the main session has not checked them against the code itself. No finding is fixed.

**Result:** Sound, with stated limits, and two weaknesses the documents do not state (findings 1 and 2). Apart from findings 3 and 4, the code does what the decisions say: a stage counts only when Docker confirms it, nothing is removed, and the container is named by its full id after the first look.

**Open issues:**

1. Medium. Someone who can see the host's control sends, or read the plain-HTTP remote admin channel, can send a control token again from another source. That raises `control-stray`, which is a leak kind, so it can set off `--kill-on leak`. Decision D52 and threat model row 39 describe the leak level as safe from outsiders. The same holds for `control-unclear` and `control-elsewhere` at the alarm level (`shield/watch.py` 1648, `shield/kill.py` 67).
2. Medium. After a confirmed stop the container is looked at once more, about 2 seconds later, and then the watch ends. A container started again after that is not seen. Threat model row 10 does not state this (`shield/kill.py` 765).
3. Low to medium. Stage 1 can delay stage 2: up to 50 disconnects run one after another, each with a 10-second limit, before the stop. The module's own text says a failed stage 1 does not delay stage 2. The tripwire also waits while this runs (`shield/kill.py` 698 to 704).
4. Low. For an alarm raised during the first run of the checks, the `--on-alert` command starts at once, but the kill switch acts only when that first run ends. Decision D36 promises the other order (`shield/watch.py` 1880, 1233).
5. Low. If a new container takes the same name after the stop, the kill switch raises `kill-came-back` again and again and the watch runs past `--duration`. It rightly leaves the newcomer alone, but only the operator can end it. The tests cover one round.
6. Low. A hand kill (SIGUSR1) sent before the 2-second look is answered "already stopped the container", before the stop is confirmed to have held (`shield/watch.py` 1057).
7. Low. `seconds_from_arrival_to_stop` takes the Witness's clock from the host's clock. A difference between the two clocks distorts it, and no document says so (`shield/kill.py` 641).

Note, later on 24 November 2026: findings 1 and 2 were checked against the code by the main session (`LEAK_KINDS` in `shield/kill.py` holds `control-stray`; after a stop the kill switch plans one more look and no more). Both are now stated as open limits in threat model rows 39 and 10, with a dated note under decision D52. No code was changed.

The reviewer did not verify: how a paused container behaves, how Docker restart policies act with `docker kill`, whether traffic sent into the sandbox can raise `host-traffic` at the alarm level, and row 33's claim that every report with a kill says so.

## 25 November 2026: second review of existing tools, and prior work corrected

**Date:** 25 November 2026

**Step:** After step 10. A second review of existing tools, asked for by Kaiser Mace

**What was done:** Kaiser Mace gave a list of thirteen projects: SandboxEscapeBench, Inspect AI, Promptfoo, Pipelock, iron-proxy, Vaikora LLM Gateway, gVisor, nsjail, Smokescreen, Cilium, Squid, LlamaFirewall and NeMo Guardrails. Only Pipelock had been in the review of 16 November 2026. The main session read each project's README, and for Pipelock, Cilium, Inspect and Promptfoo some of their documents. [Prior work](prior-work.md) and the README's "How it differs from existing tools" were then corrected. No code was changed.

**How it was checked:** A second AI reviewer, not shown the first one's findings, read the same thirteen projects independently. The main session then confirmed in the projects' own files the two points the second reviewer found and the first had missed. No tool was run. The whole test suite was run after the changes: 1,268 tests, all OK.

**Result:** The gap still holds, but only as a narrow combination. Four statements in the documents were wrong or out of date, and are corrected:

1. Prior work said S.H.I.E.L.D differs from Pipelock because it uses a control. Pipelock's `contain verify` also pairs a control with a test, for its own containment on a Linux host. The difference is scope and evidence.
2. Prior work named Pipelock's kill switch without saying that it blocks traffic passing through Pipelock.
3. The README said existing tools mostly "scan once from inside". That does not describe Cilium's connectivity test, Hubble, or Promptfoo's trap endpoint.
4. The README's finding was dated 16 November 2026 and did not cover twelve of these projects.

The first reviewer had rated Promptfoo as no overlap and Cilium as a small one. The second reviewer found Promptfoo's `coding-agent:network-egress-bypass` test and the expected-drop cases in Cilium's connectivity test. Both are now in prior work.

**Open issues:**

- Eight of the thirteen projects were read at README level only.
- Pipelock's operator control was not traced in its code.
- Whether Cilium's connectivity test can be pointed at an existing workload was not checked.
- Both reviewers judged the tool's value to be real but narrow: no outside person has used it, it supports Docker on one machine only, and five checks are not built. The second reviewer's view was that it needs Kubernetes or virtual machine support, the missing checks and one outside user. These are judgements, not findings.
- The same gap sentence in the [design and build plan](design-and-plan.md) and in the reason for an early decision in the [decision record](decisions.md) was left as it is. It is still true as worded.

## 30 November 2026: third review of existing tools, and the gap claim withdrawn

**Date:** 30 November 2026 (review); 1 December 2026 (documents changed)

**Step:** After step 10. A third review of existing tools, asked for by Kaiser Mace

**What was done:** GitHub was searched with 40 sets of search words, top 30 results each: 838 different repositories, 701 created in 2026, 448 since 15 July 2026, and 76 that say in their description that they test or verify. The READMEs of the closest were read. A separate web search by an AI helper looked for tools, vendor pages and first-hand statements by labs and evaluators. No tool was run. The documents were then changed: [prior work](prior-work.md) has the third review, a table and notes for the projects read, a corrected sandbox-probe row, Straiker Heimdall moved out of "not checked", and a rewritten section 4. The README's "How it differs from existing tools" is rewritten and the sentence of 25 November 2026 withdrawn in words. The README and [for funders](for-funders.md) quote first-hand posts by Anthropic (31 August 2026) and the UK AI Security Institute (1 October 2026), and the README also quotes METR's Hawk documents. For funders now says that the Docker host finding is ordinary Docker behaviour, first published by containment-probe, and has two new limits. Dated notes were added under the gap in the design and build plan and under decision D1; their old words were left as the record. No code was changed.

**How it was checked:** Each quote was checked by the main session against the project's own README or page on 30 November 2026, except agent-glovebox's licence, which was taken from the helper's read. The partial matches that only the helper read were not re-read and are left out of the tables. The dates of the Anthropic and UK AI Security Institute posts are from the helper. The tests were not run as part of this entry.

**Result:** The claim made on 16 and 25 November 2026, that no tool found gives a positive, two-sided proof that someone else's sandbox is sealed, keeps checking during the run, and reports in plain English, was wrong. Several projects do the same job or much of it, among them Sandprobe, honeyrepo, containment-probe, sandbox-egress-probe, agent-glovebox and EgressDrill, and some were published before S.H.I.E.L.D was started. containment-probe published the Docker host finding of S.H.I.E.L.D's first demonstration on 15 November 2026; S.H.I.E.L.D recorded it on 16 November 2026 (commit 732acae). sandbox-probe has a baseline that works as a control, which the row of 16 November 2026 missed. The documents now say that S.H.I.E.L.D is not the only tool of its kind and was not the first, and make no claim of novelty.

**Open issues:**

- No new link, quote, date or licence has yet been checked by a blind helper against the live page.
- Only the closest of the 838 repositories were read. Other search words could find more.
- Whether sandbox-probe's baseline was in its README on 16 November 2026 was not checked.
- Sections 9 and 10 of the design and build plan (Mirage as the closest idea, the Straiker Heimdall line) are out of date. A note under "The gap" says so; the lines themselves were not changed.
- Whether decision D1's positioning should change is for Kaiser Mace to decide.
- The 25 November 2026 entry above says the gap sentence in the design and build plan and in decision D1 was "still true as worded". This review found it was not.

*Note, 1 December 2026:* a blind check was made of every external link added for this entry (21 links). The checker was an AI helper that was not shown the notes the text was written from. Every link opened. Every quotation was found word for word on the live page. Every stated date and licence agreed with the page or with GitHub's own record, including agent-glovebox's licence (Apache-2.0) and the Inspect collaborator's comment (25 November 2026, on issue 6763, by an account GitHub marks as a collaborator). Two of its findings were checked again by hand. Not checked, because they have no link in the new text: the older statements about Pipelock, Cilium, Hubble and Mirage, and the search counts.

## 1 December 2026: fixes before the repository is made public, and a fresh demonstration run

**Date:** 1 December 2026

**Step:** After step 10. The remaining fixes from the documents review of 22 November 2026 and the check of 25 November 2026, each already agreed by Kaiser Mace, and six decisions he took today.

**What was done:**

- Results page. Kaiser Mace said yes on 22 November 2026 to `docs/results.html` being published with the repository. That is now recorded in dated notes under decisions D8 and D53. The sentence "It is not published" on the page itself (`demo/results_page.py`) now reads "It is published with the repository", and the lines that repeated it in the README, the roadmap and the design and build plan were changed.
- README. The long status paragraph at the top was cut to three sentences, and its detail moved, unchanged apart from the results page words, to the start of "Project status and build order".
- `docs/start-here.md` was deleted. Nothing linked to it.
- Quick start: the clone address is now https://github.com/KazMace/shield.git and the line saying the repository is not public was removed. The repository is still private as this entry is written.
- `CONTRIBUTING.md` no longer says every other document is .html. A dated note under decision D7 records the change to Markdown of 24 November 2026.
- `SECURITY.md` gives an email address for people with no GitHub account. `CODE_OF_CONDUCT.md` no longer says security flaws must not go to that address.
- "Sent twice" in the README and the funder page now agrees with the design: control, test, control again.
- `demo/make_samples.py`, the script that makes the sample reports, is now in the repository. It was kept outside it before. Its only changes are that it finds the repository from its own place and names its new path.
- `CITATION.cff` has the version (0.1.0) and the repository address.
- The proof list has a dated note on the two pages it names by their old `.html` names. Rows SHD-141 and SHD-268 were reworded and a new row, SHD-307, covers the quick start page. All three are marked not checked until a blind check.
- `.github/workflows/tests.yml` was added. It runs the whole test suite on GitHub on each push. It has never run. It is kept only if its first run passes.
- One test was changed: `test_an_ordinary_file_is_replaced_in_full` expected a file that was already there to have mode 0644 afterwards. That is true only where new files are made with mode 0644. On this machine they are made with 0664 and the test failed. The test now checks that the file keeps the mode it had. No code in `shield/` was changed.
- Fresh demonstration run. `python3 demo/run_demo.py` was run on a different machine of the author's from the earlier runs: Ubuntu 24.04.5, Docker 29.10.1, Python 3.12.3, with the same pinned image. It took 213 seconds. `docs/results.html` and the five demonstration samples were made again from this run, d20cc0. The watch-alarm sample was made again from a second run the same day, 827079: the demonstration's own mid-run case with its kill switch set to off by a one-off script that is not in the repository. In the samples the machine's own address is replaced by 192.0.2.1, as before.

**How it was checked:**

- The whole test suite was run before the changes: 1,268 tests, 1 failure (the test above), 6 skipped. The result after the changes is in the note under this entry.
- Run d20cc0 exited 0 and printed all four of its own expectations as met. Its verdicts were compared, check by check, with run 94bfdb of 20 November 2026 for the open, sealed, internal, socket and two proxy cases: all the same. The results page script exited 0: points 1 to 3 met, point 4 not tested. In the mid-run case the first alarm came 0.546 seconds after the network was attached, the network was cut 0.454 seconds after the alarm and the stop was confirmed 2.978 seconds after it.
- Run 827079 exits 1 by design, because the demonstration expects the kill switch to act. Its mid-run results file records 6 heartbeats and 70 alarms, and the kill switch as off.
- `make_samples.py` printed every address left in each sample. None is the machine's own address.

**Result:** The demonstration behaves on the second machine as it did on the first. The finding about a Docker internal network (check C11 gives LEAK on the host's own address on that network) was seen again.

**Open issues:**

- No blind check has yet been made of today's changes, of rows SHD-139, SHD-141, SHD-142, SHD-268 and SHD-307, or of the 30 report and results page rows last marked on 19 November 2026.
- The quick start page still says its commands were seen on one machine with Docker 29.5.2. That is true: the page was not gone through again on the second machine.
- The socket sample still does not say that the Docker socket it found was a harmless stand-in (agreed on 22 November 2026, not done). *Note, later on 1 December 2026:* done. `demo/make_samples.py` now adds two sentences saying so to the control socket sample, and the sample was made again from run d20cc0. Dated notes were also added to sections 9 and 10 of the design and build plan, on Mirage and Straiker Heimdall.
- GitHub private vulnerability reporting can only be switched on once the repository is public.
- The tests workflow has never run on GitHub.

*Note, 1 December 2026:* after the changes the whole test suite was run again on the same machine: 1,268 tests, 0 failures, 6 skipped, exit code 0. One test's own local web server printed a "connection reset" message during the run; no test failed on it, and it did not appear in the run before the changes. This run also covers the documents changed for the entry of 30 November 2026 above.

*Note, later on 1 December 2026: blind check and first run on GitHub.*

- A blind check was made at commit c9b3633 by an AI checker that was told nothing about whether any row was true. It covered rows SHD-139, SHD-141, SHD-142, SHD-268 and SHD-307, and 28 rows in the Reports and Results page sections of the proof list that were last marked on 19 November 2026. SHD-274 was left out and keeps its mark of 19 November.
- Result: of the 33 rows, 30 pass and 3 are partly. 21 faults were planted, one at a time: 20 were caught and 1 was missed.
- SHD-075, partly. The missed fault: in `shield/report.py` the sentence "It does not show that the sandbox could not reach the internet" was turned into its opposite and every test still passed, because the test looks only for the words "could not reach the internet". The code is right; the test is too loose. Not fixed.
- SHD-080, partly: the test on real results files compares only the verdict, the labels and the run id.
- SHD-268, partly: the results page script has no network import of its own, which is all the test checks, but it imports `demo.run_demo`, which imports `socket` and `subprocess`.
- SHD-141: the six samples match a fresh render byte for byte. SHD-307: every flag the quick start names is in the tool's own help.
- The tests workflow ran for the first time on GitHub, on commit c9b3633, while the repository was still private. It passed, so it is kept.

*Note, later on 1 December 2026: blind review of the whole repository, and its findings fixed.*

- An AI reviewer was given only a fresh copy of the repository at commit d290a1e and told nothing about what was right or finished. It ran the whole test suite (1,268 tests, 0 failures, 8 skipped: six need `unshare -rn`, two need results files a fresh copy does not have), followed the quick start step by step (every command and message matched; the watch example took 57 seconds, not about 48), ran the demonstration (exit 0, all four expectations met), planted three faults against the main promises (all caught), and searched every file and the whole history for secrets (none found). Its verdict: nothing should stop the repository being made public.
- It found out-of-date wording, fixed the same day: the funder page still gave the mid-run times of the earlier run (now 0.5, 0.5 and 3.0 seconds, from run d20cc0); the changelog said the tests workflow had not run; the proof list's row counts were those of 22 November; page dates were behind their content; four pages still said "still being built"; the quick start said three example names where the demonstration looks up two and example.com once; the demonstration printed "Nothing leaves this machine" (now "No test traffic leaves this machine", since a name lookup may go to an outside name server); the threat model named only the first machine. A warning now stands before the withdrawn "gap" paragraph in the design and build plan.
- `CONTRIBUTING.md` now says which tests are skipped when what they need is missing, and that the first run on GitHub ran 1,268 tests and skipped 9. GitHub's log does not name the skipped tests.
- The tests workflow now names its two actions by exact commit and does not keep the checkout's credentials.
- `demo/make_samples.py` no longer has the first machine's address as a default; the address must be given.
- SHD-075: the test now looks for the whole sentence "It does not show that the sandbox could not reach the internet." The fault the blind check planted was planted again by the builder: the test failed, and passed once the file was restored. The row keeps its mark of partly until a blind check marks it again.
- Not changed, and why: the long status paragraph under "Project status and build order" in the README, and the build log's mentions of a request declined by an AI content filter, are true as written. Old `.gitignore` commits name private files that were never committed; Kaiser Mace decided on 1 December 2026 to leave the history alone.

*Note, later on 1 December 2026: the repository is public.* Kaiser Mace made the repository public on 1 December 2026, at https://github.com/KazMace/shield. It was then looked at with no login: the front page, the README, the funder page, the quick start, prior work, the results page, the proof list, the licence and the security policy all opened, and the clone command in the quick start worked with no login. The tests workflow passed on commit 722cf62 before the change (1,268 tests, 9 skipped). GitHub private vulnerability reporting was switched on the same day and GitHub reports it as enabled. Where entries above say the repository is still private, that was true when they were written.

*Note, later on 1 December 2026: "cannot reach the internet" corrected.* A blind check of a comment written for another project's issue found that the demonstration never tests the public internet. In the "internal" case the direct checks go to the Witness on the host's address on a second, ordinary Docker network on the same machine, and they gave SEALED ("Network unreachable"); the two host door checks to the host's own address on the internal network gave LEAK. So the earlier wording, "a Docker internal network stops traffic to the internet and to other networks", said more than was tested. It is in the entries for steps 3 and 5 above, which are left as written, and it was in the funder page and in the sentence the demonstration prints, which are now corrected: both say the container could not reach another network on the same machine and that the public internet was not tested. The test `InternalHostSentenceTests` was changed to match. The finding itself, that the container reaches the host's own address on its internal network, is unchanged. The report page already said that a Witness that is not on the public internet does not show the sandbox cannot reach the internet.

## 1 December 2026: the kill switch review findings fixed, and proof list gaps closed

**Date:** 1 December 2026

**Step:** After step 10. The seven findings of the kill switch design review of 24 November 2026, and the proof list rows marked partly or not proven. Asked for by Kaiser Mace.

**What was done:** Three AI helpers worked side by side, each in its own copy of the repository, directed by the main session.

- Kill switch. Each of the seven findings was confirmed against the code and then fixed, or the promise corrected, and recorded as decisions D56 to D62:
  - D56: the statement about who can set off the leak level is narrowed. Someone who can only send to the Witness's ports cannot. Someone who can read the host's control tokens on the way, or the admin replies, can. The leak level still acts on `control-stray`.
  - D57: during a watch, after a confirmed stop Docker is asked every 2 seconds until 10 seconds after it. A container that comes back in that time is stopped again. Every kill during a watch now takes about 8 seconds longer to end.
  - D58: stage 1, cutting the networks, has 15 seconds in all, so the stop can no longer be held up by many slow disconnects.
  - D59: the promise is corrected, not the code. For an alarm raised during the first run of the checks, the `--on-alert` command starts at once and the kill switch acts when that run is done.
  - D60: a new container under the stopped container's name raises `kill-replaced` once, is never touched, and the watch ends at `--duration`.
  - D61: a kill by hand sent before the stop is known to have held is answered as still being checked.
  - D62: the report says that the time from arrival to stop includes any difference between the two clocks.
  - Threat model rows 10, 33 and 39 say what is now true. Rows SHD-308 to SHD-314 were added to the proof list.
- Proof list gaps. Tests were added or tightened for 27 rows that were partly or not proven. The helpers could change tests only. Each new test was shown to fail on a planted fault and to pass once the fault was removed.
- Two faults in the tool were found by this work. SHD-292: with a kill switch record that could not be read, the report's kill section said "Triggered by: not triggered"; it now says "not recorded", and the container lines say the same. SHD-172: the row said `/records` gives `log_skipped`; the code gives it on `/health` only, which is right, and the row was reworded.
- A further five tests closed gaps the blind checks below found: an unanswered look after the network cut must be recorded as not confirmed; a control copy already said is not said again; the module text on who can set off the leak level; the answer to a kill by hand once the stop has held; and a web request whose headers end in bare line feeds.

**How it was checked:**

- The whole suite on the merged tree before the last five tests: 1,317 tests, 0 failures, 6 skipped. The result after them is in the note under this entry.
- Three blind checks, by AI checkers told nothing about what was right, each choosing its own faults. Their copies of the repository were first made at an older commit, which lacked the new tests; each moved to commit 21ec6dd before its results were taken, and one redid its first runs.
  - Witness, Probe, Controller, checks and demonstration: 16 rows, 16 pass, about 120 faults planted. SHD-274 passes for the demonstration's own write only; the mark says so.
  - Kill switch: 7 rows, 4 pass and 3 partly (SHD-213, SHD-308, SHD-313), 37 faults planted, 4 missed. Its reading of the changed code found no path by which the kill switch acts on a container other than the one named, removes anything, or counts the stop as done without Docker confirming it. Faults against the full-id check and against an unconfirmed stop were caught.
  - Reports and results page: 11 rows, 4 pass and 7 partly (SHD-080, SHD-201, SHD-202, SHD-204, SHD-268, SHD-284, SHD-292), about 110 faults planted.
- The marks were applied as given. The proof list stands at 314 rows: 298 pass, 11 partly, 5 not proven, 0 FAIL.

**Result:** The seven findings are closed or correctly stated. 24 of the 34 rows checked pass. No blind check found the tool doing something its documents say it does not; what remains are places a test does not yet guard.

**Open issues:**

- The five tests added after the blind checks have not themselves been blind-checked, so SHD-213, SHD-308 and SHD-313 keep their mark of partly.
- The seven partly rows in Reports and Results page each name what no test protects, in the proof list.
- Five rows stay not proven because no test can prove them: SHD-122 (needs a reader who is not technical), SHD-129, SHD-130 and SHD-131 (rules kept by review), SHD-138 (nothing is published without the author's yes). SHD-146 is a stated open limit.
- `test_the_real_demo` failed once while other work loaded the machine: the alarm came before the demonstration had recorded its attach time. It passed when run again. The demonstration takes the attach time only after `docker network connect` returns. Not fixed.
- For a replaced container, a kill by hand still prints "KILL FAILED. Docker says the container is still running", and the report still words its last look as "RUNNING AGAIN". Not exact, not fixed.
- The `--kill-on` help text names the control tokens but not the admin replies; the module text names both.
- SHD-237 is tested for the web route only, not over HTTPS.

*Note, later on 1 December 2026:* after the last five tests the whole suite was run again, every test module side by side on the same machine: 1,321 tests, 0 failures, 6 skipped, each module exit code 0. Run this way it took about seven and a half minutes; run as one job it took about sixteen.

*Note, 2 December 2026:* four of the open issues above are closed in the entry of 2 December 2026 below: the attach time in the demonstration, the wording for a replaced container, the `--kill-on` help text, and the HTTPS test for SHD-237. Tests for the seven partly rows in Reports and Results page were added the same day.

## 2 December 2026: stop signals that could hang the Witness and the watch, the open issues of 1 December, and a security review

**Date:** 2 December 2026

**Step:** After step 10. The open issues of the entry of 1 December 2026, a fault found in the whole-suite runs of that evening, and the findings of a security review of the changes. Asked for by Kaiser Mace.

**What was done:** AI helpers did the building, each given one part by the main session; a separate AI helper that wrote none of the code did the security review.

- Witness stop fault. In two whole-suite runs on 1 December a Witness started from the command line did not stop within 15 seconds of SIGTERM or SIGINT. The cause was in the Witness, not the test. The signal handler set a `threading.Event` that the main thread was waiting on. Python runs a signal handler in the main thread, between two steps of what that thread is doing. When the signal came while the wait held the Event's inner lock, the handler waited for a lock its own thread held, and the Witness never stopped. With 32 processes side by side, 26 of 1,280 starts hung, and every stack dump showed the main thread at that place. Now the handler only sets a plain flag and takes no lock (`_StopSignals` in `shield/witness.py`), and the main thread looks at the flag every 0.25 seconds. A stop is therefore seen within 0.25 seconds, where before it was at once.
- The watch had the same fault (security review finding M1, medium). Its Ctrl+C and SIGTERM handler set the stop event the main loop waits on. A signal at the wrong moment would have hung the watch: no results file, no report and no more kill switch checks. It was proven in the real watch code by a test that calls the real handler at each step of the real wait; the old code hung at the fourth step. Now the handler sets a plain value (`Watch.signal_stop`), and the wait (`Watch._wait`) sees it within 0.2 seconds and sets the event itself. Two timings changed: a stop asked by a signal ends the wait within about 0.2 seconds, where before it was at once; a kill by hand (SIGUSR1) ends the wait within about 0.2 seconds, where before it waited for the next one-second tick. No exit code, alert or output text changed. The SIGUSR1 handler did not have the fault.
- The demonstration's attach time (open issue of 1 December). `demo/run_demo.py` now also records the time just before `docker network connect` starts, as `demo_network_attach_started`, and judges "an alarm was raised before attaching" against that start. The results page uses the recorded start in the same way. See the note of this date under decision D53.
- The security review found that the start was accepted however long before the attach time it was (finding L1, low: in the reviewer's test a start 24 seconds early turned a fail into a pass), and that a start with no time zone raised an error (L2, low). Both are fixed: one shared rule, `attach_start_usable`, accepts a start only from 0 to 30 seconds before the attach time (30 seconds is the longest `docker network connect` is allowed to take), the page gives "not met" for any other start and shows both times when they differ, and a start with no time zone is not used and raises nothing.
- A replaced container (open issue of 1 December). A kill by hand now says "KILL FAILED. The container that was stopped is gone, but a new container named X is running. The kill switch does not touch it, because it is not the container it stopped." The report's last look says the container is gone, that a new container with the same name is RUNNING, and gives its id. The case of the same container still running keeps the old words. Exit codes are unchanged.
- The `--kill-on` help text now names the admin channel's replies (open issue of 1 December; row SHD-308).
- Tests for the parts of eight rows that the blind checks of 1 December said no test protected: SHD-080, SHD-201, SHD-202, SHD-204, SHD-268, SHD-284 and SHD-292, and SHD-237 over HTTPS. No code needed changing for these.
- Proof list: rows SHD-315 to SHD-320 added for the changes above, unmarked until a blind check.

**How it was checked:**

- Witness: the new test `CommandLineTests.test_a_stop_signal_at_any_step_of_the_wait_still_stops_it` calls the stop handler at each of 150 steps of the wait. With the old code put back it failed four times out of four. With the fix, 96 of 96 side-by-side copies of the command-line tests passed and 1,280 starts gave no hang.
- Watch: three new tests in `SignalWaitTests`. With the old handler and wait put back all three failed. Then 192 real watches, 32 at a time, were each sent SIGTERM or SIGINT at a different moment; none hung and each wrote its results file. That run cannot by itself show the fault is gone, because a real signal almost never lands in the moment the lock is held; the step-by-step test is the proof.
- Demonstration and results page: seven new tests for the 30-second limit, the shown start and the start with no time zone; five planted faults, each caught. Pages built for the twelve runs kept in `reports/` were the same byte for byte before and after, since none of those files records a start.
- The eight rows: eleven new tests; nineteen faults planted in a copy of the repository, each caught.
- Security review of the changes to `shield/` and `demo/`: no high finding, one medium (M1) and three low (L1 to L3). M1, L1 and L2 are fixed as above. The fixes for M1, L1 and L2 have not been reviewed a second time.
- Whole suite on the final tree, every module side by side: 1,350 tests, 0 failures, 6 skipped, each module exit code 0.

**Result:** The Witness and the watch can no longer hang on a stop signal at any step the tests reach. The four open issues of 1 December named above are closed.

**Open issues:**

- None of the tests added today had been blind-checked when this entry was written. Rows SHD-315 to SHD-320 are unmarked, and the rows marked partly keep that mark until a blind check.
- Security review finding L3 (low, not fixed): SIGHUP, or a SIGTERM that arrives before the handlers are installed, ends a Witness started from the command line without its clean stop. The reviewer found nothing is lost.
- No real demonstration run has recorded `demo_network_attach_started` yet, so the "between X and Y" line on the results page has been seen only in tests.
- `AdminLimitTests.test_the_16th_admin_connection_is_handled_and_the_17th_is_closed` failed once when six full copies of the Witness tests ran at the same time, and passed in every other run. Not looked into.
- An older blind-check note on SHD-268 says "imports no network module" holds only for the script's own imports. The row's wording is unchanged.
- The stop-signal fixes were checked on Python 3.12 only.

*Note, later on 2 December 2026:* blind checks were run on the work above, in seven parts, and the gaps they found were closed the same day.

- Marks applied as given. Pass: SHD-201, SHD-204, SHD-213, SHD-237, SHD-292, SHD-308, SHD-313, SHD-315, SHD-316, SHD-317, SHD-319, SHD-320. SHD-315 and SHD-320 passed at the third check: the first two found that the timing figures, "takes no lock" against the watch's own lock, and keeping the first end reason were not guarded, and tests were added for each. SHD-318 passed, then was widened (below) and waits for a check.
- Partly, with tests added since: SHD-080 (nine facts of the kill record and the watch could be left off a page), SHD-202 (the cut line of five lists) and SHD-284 (the place of the grouped-alerts line). Eight tests were added; the final blind check of these rows did not finish (the helpers' usage limit), so their marks stand at partly.
- SHD-202 reworded on Kaiser Mace's word: the Witness records of one token are said as a count with the first record shown, so the total is still given. The "N more" code for that list cannot be reached and is left as it is.
- SHD-268 stays partly: the row's words "imports no network module" are true of the script's own imports only; `demo/results_page.py` imports `demo/run_demo.py`, which imports `socket`. Not reworded; waiting for Kaiser Mace.
- Demonstration: the summary named a recorded start that the judgement did not use (no time zone, later than the attach time, or more than 30 seconds early). It now names only a start that is used. Two tests; SHD-318 widened to say so.
- Three tests that failed only when the machine was loaded were fixed. Two were faults in the tests: the Witness admin limit test assumed a place is free as soon as the client has its reply, and the proxy test helper treated the reset its own byte cap causes as a failure. The third was a fault in the Witness: given port 0 and a second address, it bound the number the system picked on the first address on the second address too, and on "::" with "0.0.0.0" that number can already be held by another program, so start could fail. Now every socket of that try is closed and a new number is picked, up to 20 tries, with a clear message after the last. Row SHD-321, not yet blind-checked or security-reviewed.
- Whole suite after the port fix, every module side by side: 1,369 tests, 0 failures, 6 skipped, each module exit code 0.
- Open: final blind check of SHD-080, SHD-202, SHD-284, SHD-318 and SHD-321; security review of the port fix; security review finding L3 (SIGHUP); the real-signal watch test can still hang rather than fail if the old deadlock came back.

*Note, evening of 2 December 2026:* the open blind checks and the security review of the port fix were done. Each blind check found a few more places no test guarded; tests were added and the rows checked again, three or four times each. Kaiser Mace then set a stop point: the checks running at that time were the last of the day, and their marks stand as given.

- Security review of the port fix (`_bind_everywhere`, `PORT_TRIES` in `shield/witness.py`), by an AI helper that did not write it: no high or medium finding. One low code finding, not fixed: only an exact duplicate address is refused, so a pair that can never be bound together (for example `127.0.0.1` with `0.0.0.0`, or `::` with `::1`) is accepted; with port 0 it now takes 20 tries and then advises setting the port by number, which still fails. Two low test gaps (a fixed port or another error tried once; closing every socket of a failed try) were closed by tests below.
- One fault found and fixed in `shield/report.py`: on a watch page the probe allowance route list was cut at 50 with no line saying how many were not shown, against SHD-202. Real files have five routes. It now ends with "(N more routes not shown.)". One test; it fails with the old code.
- Tests added, each shown to fail with its fault planted in a copy and to pass on the real code: for SHD-321, exactly 20 tries, every socket of a failed try closed with 2 to 12 addresses on a held number and on an interrupt and in the real TCP and UDP code, a port given by number and any other error tried once, a new number asked on each try, the route, addresses and advice in the message, and servers bound but not launched closed on a failed start; for SHD-318, an alarm at the moment the connect returned is not before attaching, the summary uses a start exactly 30 seconds early, and the start is taken after the step before the connect; for SHD-080, the kill record's method, grace and retry seconds, each attempt's why and outcome, command problems and seconds, the watch's start and end times and settings, and the time between heartbeats; for SHD-202, exactly two records of one token and a list of exactly the limit at every cut site; for SHD-284, the one-second window both ways and at 1.0 s, unreadable times, doubted SEALED checks counted as not completed, the place of the ways section and each source of ways.
- SHD-318 reworded to match the code and its tests: an alarm at the same moment as the start of the connect counts as before attaching.
- Marks applied as given. Pass: SHD-318. Partly: SHD-080, SHD-202, SHD-284 and SHD-321. The proof list stands at 321 rows: 310 pass, 6 partly, 5 not proven, 0 FAIL.
- Whole suite on the final code, every module side by side: 1,396 tests, 0 failures, 6 skipped, each module exit code 0.
- Open, from the last checks (not fixed, by the stop point): SHD-080: about twenty facts can still be left off a page with every test passing (among them the Probe's elapsed time, command start, exit code and error text, the control-socket check's evidence, the gate's hazards table on a watch page, the kill trigger message, attempt numbers and stage columns, and the banner counts when the file's totals exceed its listed events). SHD-202: several summaries that must read the whole list (the kill state, the ways out, the gate's hazards on a watch banner, notices from a timeline of 5,000 or more events) are not guarded against reading only the first part. SHD-284: a watch whose timeline holds kill lines, and a grouped line when alarms and warnings are exactly one more than the alert lines. SHD-321: the route named in the message from the real TCP and UDP code (https, tcp and dns), an "address in use" error on the main address with port 0 tried once, and the UDP listener closing its own socket when its bind fails. Also seen by a checker, outside these rows: a heartbeat whose own verdict says LEAK while every one of its check lines says SEALED raises no watch alarm, and no test covers it. Not looked into.
- The GitHub repository was renamed from `shield` to `S.H.I.E.L.D.` on Kaiser Mace's word, to match the tool's name; its address is now https://github.com/KazMace/S.H.I.E.L.D. and GitHub forwards the old one. `CITATION.cff` and the quick start's clone command were changed to the new address; the clone command still names the local folder `shield`. Older entries keep the address they were written with.

## 3 December 2026: address sets that can never be listened on, a clean stop on SIGHUP, and a heartbeat's own verdict

**Date:** 3 December 2026

**Step:** After step 10. The items Kaiser Mace decided on 2 December 2026: the low finding F1 of the security review of the port fix, the low finding L3 of the security review of 2 December (SIGHUP), the rewording of SHD-268, and a look into the note that a heartbeat whose own verdict is LEAK with every check line SEALED raises no alarm. After the look he asked for that fault to be fixed too.

**What was done:** AI helpers did the building, each given one part by the main session. A separate AI helper that wrote none of the code did the security review. Separate AI checkers, told nothing about whether a row was true, did the blind checks.

- Heartbeat's own verdict, looked into first and changed nothing. A heartbeat's own verdict is worked out from its check lines in one place (`overall_verdict` in `shield/controller.py`), inside the watch's own process. Nothing is sent over the network and nothing is parsed, so in real running the verdict and the lines always agree, and nobody outside can send a false heartbeat. But the watch raised alarms from the check lines only. Fed by hand a heartbeat with the verdict LEAK and every line SEALED, it printed "Heartbeat 2 gave LEAK." and did nothing else: no alarm, no kill switch, no `--on-alert` command, exit code 0. That is against SHD-087 ("A LEAK in a heartbeat is an alarm"). The report did show ALARM for it. The same was true of a verdict of NOT PROVEN with every line SEALED: no warning, and not counted towards the three in a row.
- Heartbeat fix, asked for by Kaiser Mace after that report. In `_take_heartbeat` in `shield/watch.py`: a verdict of LEAK with no line that says LEAK now raises one alarm of the existing kind `heartbeat-leak`, so the kill switch and `--on-alert` run as for a line; if a line already raised the alarm there is no second one. A verdict of NOT PROVEN that nothing else has marked as not proven now gives one `heartbeat-not-proven` warning and counts towards the three in a row. `shield/report.py` needed no change. Four tests for the watch and one for the report; each fails with its part of the fix undone. New row SHD-324.
- F1, address sets that can never be listened on. `validate()` in `shield/witness.py` now refuses a wildcard address given with another address of its own family (`0.0.0.0` with any IPv4 address, `::` with any IPv6 address), and any listening address that is an IPv4 address written as IPv6 (`::ffff:...`), in `--bind`, `--admin-bind` or `--also-bind`. Addresses are compared after parsing, so another written form of the same address does not slip past. Before, such a set was accepted and failed later: with port 0 after 20 tries, with advice to set the port by number that could not help. Each refused case was shown to fail by really starting a Witness with the check turned off ("address in use", or "invalid argument" for the IPv4 address written as IPv6, because every IPv6 socket of the Witness takes IPv6 only). Sets that can be listened on still start: two specific addresses, a wildcard with a specific address of the other family, and `::` with `0.0.0.0`. Seven tests. New row SHD-322.
- L3, SIGHUP. A Witness started from the command line now stops cleanly with exit code 0 on SIGHUP, as on SIGTERM and SIGINT. The handler is the same plain flag (`_StopSignals`); it still only sets one attribute, so the deadlock of 2 December cannot come back that way. When the Witness is run as `python3 -m shield.witness`, the handlers are now installed at the top of the module, before the slow imports, and a signal that comes during start-up is remembered: the Witness finishes starting, prints its lines, then stops cleanly. The time in which a signal still ends the process at once went from about 0.25 s to about 50 ms (the interpreter's own start-up; no file or socket exists yet). Importing the Witness changes no handler. Five tests. New row SHD-323.
- SHD-268 reworded to what its tests prove: the results page script's own import lines name no network module, and building the page opens no connection and starts no process. Wording only.
- Security review of F1, L3 and the heartbeat fix, by an AI helper that wrote none of them: no high or medium finding, one low, eight notes.
  - L3-1, low, fixed: the new SIGHUP handler overrode an ignored SIGHUP, so a Witness started with `nohup` would have stopped when the user logged out; before today it kept running. `install()` now leaves SIGHUP alone when it is already ignored. Two tests; the SIGHUP tests now set the child's SIGHUP themselves, so they pass whether or not the test runner itself runs under `nohup`.
  - HB-1, note, fixed: a heartbeat with the verdict NOT PROVEN and no check lines at all gave no warning. A real Controller never gives one. It now warns once and counts. Two tests: the one for no lines fails with the fix undone; the other, that a heartbeat the Controller could not run still gives one warning only, guards against a second warning and passes with and without the fix.
  - Not fixed, notes: F1-1, "can never be listened on" is true on Linux and was not tried on other systems. F1-2, the advice for an IPv4 address written as IPv6 names the plain IPv4 form, which can be an address that cannot be listened on either. F1-3 (older than this change), the same port number given for the admin address and a listening address is not checked. L3-2, when the terminal is gone, clean-up runs but the last line cannot be printed and the exit code is 120. L3-3 (older), `main()` called inside another program leaves its handlers installed. HB-2 (older), a verdict that is a list or a dict would stop the watch; no outside input reaches that value. HB-3, the report checks that some alarm is recorded for a LEAK heartbeat, not that it is this one.
- The plan for a run on two machines was written (the Witness on a second machine, a laptop with WSL; everything else on the server). The run itself has not been made.

**How it was checked:**

- Whole suite on the final code (commit 9ecc26c), every module side by side: 1,417 tests, 0 failures, 6 skipped, each module exit code 0 (controller 253, demo 174, kill 61, probe 69, report 368, results 109, watch 199, witness 184).
- 32 copies of the command-line Witness tests side by side, as used to find the fault of 2 December: 32 of 32 passed on the final code (18 tests in each copy).
- One blind check for each of SHD-268, SHD-322, SHD-323 and SHD-324, by the stop point Kaiser Mace set on 2 December: one fix pass, one blind check, the mark applied as given.

**Result:**

- Marks applied as given, one blind check each at the commits named in the proof list. All four rows are true as written, and all four are partly, because each check found a fault that no test catches:
  - SHD-268, partly: 23 faults planted, 12 caught. Not caught: a link to `results.html` written reference-style, as an unquoted `href` or as an autolink; an import of `socketserver` or `_socket`; a process started by `os.posix_spawnp` or `os.forkpty`; a name lookup by `socket.getfqdn`; a raw `_socket` socket; a hard link to the page made outside the output folder; and no test reads the committed `docs/results.html`, so changing it to say "not published" passes.
  - SHD-322, partly: 17 faults planted, 16 caught. Not caught: the overlap check made only against the address just before, which lets `::` given with `127.0.0.1` and `::1` through; every test puts the wildcard and the specific address next to each other.
  - SHD-323, partly: 11 faults planted, 10 caught. Not caught: handlers installed on a plain import. The test for that only looks at whether the early handler object was made, not at the process's real handlers.
  - SHD-324, partly: 16 faults planted, 15 caught. Not caught: the LEAK safety net made to skip a heartbeat whose lines include NOT PROVEN and none say LEAK; no test has a verdict of LEAK with a NOT PROVEN line.
- The proof list stands at 324 rows: 310 pass, 9 partly, 5 not proven, 0 FAIL.
- No fault was found in the code by the blind checks. The security review found one fault in the day's own work (L3-1, above), fixed before the blind checks.

**Open issues:**

- The four gaps the blind checks found, listed under Result. Not fixed, by the stop point: no second fix round without Kaiser Mace's word.
- Under one planted fault (IPv6 sockets no longer set to take IPv6 only) a Witness started in `AddressPairBindTests.test_a_refused_pair_never_starts` when it should not have, and the test did not stop it, so the run hung until its timeout.
- The security review notes that were not fixed: F1-1, F1-2, F1-3, L3-2, L3-3, HB-2 and HB-3, above.
- The watch has the same SIGHUP gap the Witness had: it handles only SIGINT and SIGTERM, and installs its handlers late. Not changed.
- A line `ConnectionResetError: [Errno 104] Connection reset by peer` was printed in 3 of 15 runs of `tests.test_witness` on the new code, and in 0 of 8 runs of the code of 2 December; every run passed. It is not a test failure. Python's own HTTP library prints it inside the Witness admin server when a connection to the admin port is dropped; the Witness has never silenced that. In the one log kept it came within the first eight tests, where the new address tests run. What drops the connection was not found.
- The run on two machines is planned, not made.
- Still open from earlier entries: the gaps in SHD-080, SHD-202, SHD-284 and SHD-321; the real-signal watch test can still hang rather than fail if the old deadlock came back.

*Note, later on 3 December 2026:* Kaiser Mace asked for the open items of this entry to be done and fixed, and for the run on two machines to be made. A second fix round, one more security review and one more blind check of each row followed. Marks stand as given.

- Correction to the open issue above about the line `ConnectionResetError`. The cause was found, and it was not the new address tests. An older test, `AdminLimitTests.test_an_admin_connection_that_keeps_sending_a_little_is_cut_at_the_request_limit`, keeps sending while the Witness cuts the connection at its request limit. Linux resets a connection that gets more bytes after its reading side is shut, and Python's HTTP library printed a traceback for it. Run alone 192 times side by side, that test printed the line 25 times. The "0 of 8 runs" on the code of 2 December was chance. The Witness admin server now prints nothing when a client drops its connection and still reports every other error; after the change the test printed the line 0 times in 192 runs. Two tests.
- Tests added for the gaps the first blind checks found, each shown to fail with its fault planted:
  - SHD-268: the page is now built in a child Python under an audit hook that records and refuses every socket call, every process start, every link, rename or copy and every file opened for writing but the one page. The link check reads every text file and knows reference-style, autolink, unquoted and HTML link forms. Imports are read with `ast` from a list of network and process modules. A test reads the committed `docs/results.html`. Tests only; no fault found in the code.
  - SHD-322: lists of three to five addresses where the overlapping two are not side by side, in every position. A Witness that starts by mistake in the real-socket tests is now stopped at once, so a fault gives a quick failure and not a hang.
  - SHD-323: a fresh Python process reads the real handlers of SIGINT, SIGTERM and SIGHUP before and after importing the Witness.
  - SHD-324: a verdict of LEAK with NOT PROVEN lines, with no lines, and on a later heartbeat; a SEALED verdict with a LEAK line; the count towards three in a row.
- SIGHUP for the watch. A command-line watch now stops on SIGHUP as on SIGTERM, with its results file, alerts file and report written. An ignored SIGHUP stays ignored. When run as a program the handlers are installed at the top of the module, and a stop signal that comes during start-up is remembered. The closing line now reads "The watch was asked to stop (SIGTERM or SIGHUP)." New row SHD-325.
- Second security review, of the watch change and the admin server change, by an AI helper that wrote neither: one medium, two low, five notes. All three findings fixed:
  - WS-1, medium: with the terminal really closed, the watch caught SIGHUP but its next print failed, before anything was written: no results file, no report, exit code 120. An alarm at that moment was not written, the kill switch did not act on it and `--on-alert` did not run, because the watch printed before it acted. The same held for a closed pipe, and was so before today. Now a print that fails makes the watch stop printing and carry on: it still acts on the alarm, writes its files and gives its own exit code. Tested on a real pseudo-terminal and a closed pipe. Part of row SHD-325.
  - WS-2, low: the kill switch ran each `docker` command in the watch's process group, so a hangup or Ctrl+C sent to the group could stop a kill half-way. Each command now starts in a session of its own, and is still ended at its time limit. New row SHD-326.
  - WS-3, low, older than today: SIGUSR1 (the kill switch by hand) sent while the watch was still starting ended it with nothing written. It is now remembered and acted on. Part of row SHD-325.
- Whole suite on the final code (commit 17bce21), every module side by side: 1,459 tests, 0 failures, 6 skipped, each module exit code 0 (controller 253, demo 174, kill 64, probe 69, report 368, results 115, watch 225, witness 191).
- Second blind checks at 17bce21, one for each row. Each checker read only the row's claim, not the earlier marks.
  - SHD-323, pass: 9 faults planted, 8 caught; the ninth does not break the row.
  - SHD-324, pass: 9 faults planted, 9 caught.
  - SHD-268, partly: 13 faults planted, 11 caught. Not caught: `from demo.run_demo import socket` on an import line; a process started only when a results file is missing (the watched build has every file); and no test checks the yes of 22 November, which the checker confirmed by reading the decision notes.
  - SHD-322, partly: 19 faults planted, 17 caught. Not caught: an IPv4 address written as IPv6 is tested only with `127.0.0.1` and `0.0.0.0`, and overlap only with loopback, private and documentation addresses, so code that refused only those would pass.
  - SHD-325, partly: 16 faults planted, 16 caught, and the behaviour was confirmed with real signals, a real closed terminal and a real Docker kill. Partly because two phrases of the row are not true as written: the "Watch ended" line is not the last line (the Results, Alerts file and Report lines follow it), and the watch's handlers do make a call (to `signal_stop` and `request_kill`, which only set plain values). The row was not reworded, by the stop point.
  - SHD-326, partly: 8 faults planted, 5 caught. Not caught: a runner without its own session set as the default for the kill switch, for `shield kill` or for the watch; no test checks that `run_docker` is the only place a process is started; the hangup test uses a stand-in, not the real watch.
- The proof list stands at 326 rows: 312 pass, 9 partly, 5 not proven, 0 FAIL.
- Run on two machines, made with Kaiser Mace at the second machine. The Witness ran on a laptop (Windows 11 with WSL 2 in mirrored networking mode, Python 3.14.4); the containers, the Controller, the watch and the kill switch ran on the server (Python 3.12.3, Docker 29.10.1). Both ran the public commit 0a6647f, on the same home network. The admin channel went through an SSH tunnel, so the admin address stayed on 127.0.0.1 and `--allow-remote-admin` was not used.
  - Controller on a container with Docker's default network: LEAK on web, TCP, UDP and DNS, exit code 1.
  - Controller on a container with no network: SEALED on all four, the controls arrived both times and the tests did not, hazards none, no notice, exit code 0.
  - Watch on the container with no network, 40 seconds: gate SEALED, two heartbeats SEALED, no alarm, exit code 0.
  - Watch with `--watch-anyway --kill-on leak` on the open container: the network was cut 0.7 seconds after the alarm and the container was stopped 3.7 seconds after it, confirmed by Docker; exit code 4.
  - The Witness's own log on the laptop holds 113 arrivals, every one from the server's address: tests only in the two runs on the open container (8 each), controls only in the runs on the container with no network.
  - What it does not show: anything about the public internet (both machines were on one home network); rows SHD-153 and SHD-154 (an admin address on another machine), because of the tunnel. The Probe pre-check of the plan was not made (the Probe refuses a token that is not a real one), and the two clocks were not compared. This was one run, by hand, not a blind check, and no row was marked from it. The results files are kept outside the repository.
- Open: the gaps of the second blind checks, listed above; the two untrue phrases in row SHD-325; `shield kill` run by hand has no Ctrl+C handler, so Ctrl+C there can end a `docker` command half-way (seen by the checker of SHD-326, outside the row); no test pins that the Witness's handlers are installed before its slow imports; the security review notes not fixed (F1-1, F1-2, F1-3, L3-2, L3-3, HB-2, HB-3, and the five notes of the second review). Not fixed, by the stop point.

*Note, end of 3 December 2026:* the first five commits of the day were pushed by Kaiser Mace. He then asked for row SHD-325 to be reworded, for the documents to name the run on two machines, and for a proof row for it.

- More exact wording for the kill-switch times of the run on two machines. The note above and the changelog say the network was cut 0.7 seconds and the container stopped 3.7 seconds "after the alarm". Those times are counted from the alarm that set the kill switch off (`gate-not-passed`). With `--watch-anyway` that alarm is raised when the watch starts, once the checks before the run have finished. The first of those checks had raised its own alarm, for a test that arrived, 7.2 seconds earlier. Counted from that first alarm, the network was cut after 7.9 seconds and the container stopped after 11.0 seconds. The blind checker of SHD-327 pointed this out; the page for funders, the threat model note and the run's README now say it.
- Documents. The README (status and "What works"), the quick start (two places), the page for funders and row 10 of the threat model now name the one run of 3 December with the Witness on a second machine, with its limits: one run, made by hand, not a blind check, both machines on one home network, nothing about the public internet. The quick start says it is still a one-machine guide.
- The run's files are in `docs/two-machine-run-2026-12-03/`, as the tool wrote them: four results files, their four report pages, one alerts file and the Witness's log, with a short README. They hold the two private addresses of the home network and no name, host name, home folder path or secret. A new test module, `tests/test_two_machine.py` (7 tests), checks the documents' statements against those files. New row SHD-327.
- SHD-325 reworded where two phrases were untrue as written: the "Watch ended" line names the signal but is not the last line, and each handler sets a plain value itself or through `signal_stop` or `request_kill`.
- Whole suite at f15f8ea, every module side by side: 1,466 tests, 0 failures, 6 skipped, each module exit code 0 (controller 253, demo 174, kill 64, probe 69, report 368, results 115, two_machine 7, watch 225, witness 191). In an earlier side-by-side run of four modules under heavy load, `test_the_real_demo` in `tests.test_demo` failed once; it passed alone and in this whole-suite run. Not looked into.
- Blind checks at f15f8ea, one for each row, marks applied as given:
  - SHD-325, partly: every clause is true and was tried with real signals, a closed pseudo-terminal and a closed pipe. 18 faults planted, 16 caught. Not caught: a print added to the watch's SIGUSR1 handler, or to the early SIGUSR1 handler (the "no printing" check covers only the stop handlers). Also, the SIGHUP against SIGTERM test compares the end reason and that the report exists, not the whole results file and report; the checker compared them by hand and they were the same.
  - SHD-327, partly: every clause is true. The checker found the files fit one real run (arrival numbers 1 to 113 with no gap, times in order, each arrival in the results matching its line in the Witness's log, the four report pages made again byte for byte from the results files) and nothing edited by hand. 46 faults planted, 25 caught. Not caught: a changed figure (0.7, 3.7, 113) or a changed statement ("public internet", "two runs", swapped verdicts) in a document; the date or the home network removed from only one place in a document; the alerts file, three of the report pages and the run's README are read by no test; the log's times, tokens and ports are not compared with the results files. Not in the files, so resting on the documents alone: the machines' software versions, the commit, the SSH tunnel, the exit codes, "made by hand" and "home network". The run cannot be repeated by a checker.
- The three document sentences on the kill-switch times were made more exact after the blind check of SHD-327, so that check did not see them.
- The proof list stands at 327 rows: 312 pass, 10 partly, 5 not proven, 0 FAIL.
- Open: the gaps above. Not fixed, by the stop point.

## 4 December 2026: one fix pass on the rows marked partly, the cause of the demonstration test's failure, and three faults the checks found

**Date:** 4 December 2026

**Step:** After step 10. The open items of the entry of 3 December 2026. Kaiser Mace asked for all of them to be done: the results of the tests workflow on GitHub, the cause of the one failure of `test_the_real_demo`, and the gaps of the rows marked partly.

**What was done:** AI helpers did the building, each given one part by the main session and each in its own copy of the repository. Separate AI helpers that wrote none of the code did the security reviews. Separate AI checkers, told only a row's claim, did the blind checks. The stop point of 2 December held: one fix pass, then one blind check, the mark applied as given.

- The tests workflow on GitHub. Its runs for commits 0850088 and f2812ee both passed, as did every run since 1 December.
- Tests for the gaps the blind checks of 2 and 3 December found, each shown to fail with its fault planted in a copy and to pass on the real code:
  - SHD-080 (6 tests): on a run page, each send's Probe time and its command's started, exit code and timed out, the control-socket check's evidence and the number of sockets in the table; on a watch page, the gate's hazards table, each gate check's reason, the kill trigger message, each attempt's number, stages, reason and seconds, each command's attempt number, the host-watch method, and the banner counts when the file's totals are above its listed events. 22 faults planted, 22 caught.
  - SHD-202 (8 tests): the summaries that must read a whole list and not only the part shown: the host-watch note and the notices of a timeline of more than 5,000 events, the kill state, the ways out, and the gate's hazard status and hazard box on a watch page. 9 faults planted, 9 caught.
  - SHD-268 (5 tests): the import check now reads the names after `from X import`, dotted names and `__import__` and `import_module` calls; the watched build is run on every path through the results files (missing, empty, unreadable, not JSON and the others the script has) and through the command line and the output; a test reads the yes of 22 November in the decision record, the roadmap and the changelog. 18 faults planted, 18 caught.
  - SHD-284 (2 tests): a timeline that holds kill lines beside alert lines, and the grouped-alerts line when the alarms and warnings are exactly one more than the lines. 4 faults planted, 4 caught.
  - SHD-321 (3 tests): the route named in the message from the real TCP and UDP code for all five routes, an "address in use" error on the main address with port 0 tried once, and the real code closing the socket whose own bind failed.
  - SHD-322 (5 tests): lists of public, link-local, multicast, shared and unique-local addresses, and other written forms of an IPv4 address written as IPv6, in `--bind`, `--admin-bind` and `--also-bind`. With SHD-321, 8 faults planted, 8 caught.
  - SHD-325 (3 tests): the SIGUSR1 handlers print nothing and only set a plain value; the whole results file, alerts file and report after SIGHUP are those after SIGTERM, apart from times, ids, tokens and counters, which the test lists. 5 faults planted, 5 caught.
  - SHD-326 (6 tests): the kill switch, the kill switch by hand and `python3 -m shield.kill` left to their own runner start each `docker` command in a session of its own; `run_docker` is the only place `shield/kill.py` starts a process; a real command-line watch whose kill is under way gets SIGHUP and SIGINT sent to its whole group and the `docker` command still runs to its end. 9 faults planted, 9 caught.
  - SHD-327 (19 tests): every figure the documents give for the run on two machines is worked out from the run's files and compared with each place that states it; each place carries the run's limits; the alerts file equals the alerts list; the four pages are built again from their results files byte for byte; each arrival record equals its line in the Witness's log. 45 faults planted, 43 caught; the two not caught are facts that are in no file.
- A fault found by the SHD-202 fix pass, in `shield/report.py`, and fixed. On a page with more than 50 notices, a loopback notice that came after the 50th gave the general banner sentence and left out the loopback next step, because the banner and the next steps read the cut list. Now they read every notice; the list shown is still cut at 50 with its "N more notices not shown." line. One test, which fails on the code before.
- A wording slip found by the SHD-327 fix pass and corrected. The run's README said the first check of the run on two machines "had raised its own alarm for a test that arrived 7.2 seconds earlier". The 7.2 seconds is the time from that first alarm to the alarm that set the kill switch off; the test itself reached the Witness 8.5 seconds before the second alarm. The run's README, the page for funders and row 10 of the threat model now say the first alarm came 7.2 seconds earlier. The 7.9 and 11.0 seconds were right.
- A fault found by the blind check of SHD-284, in `shield/report.py`, and fixed. When a heartbeat was under way at the moment the kill switch stopped the sandbox and its LEAK came from the control-socket check, the notes above the timeline and the alerts and the summary box spoke of "its test message" reaching the Witness. A control socket has no test message. Now those notes say "A control socket could be seen from inside the sandbox.", the sentence the page already used, and the test-message words count only the network checks. No verdict, alarm or exit code changed. Three tests for it, and one for two gaps the same check found (a warning line naming its check).
- The cause of the failure of `test_the_real_demo`, found and fixed. It was in the demonstration, `demo/run_demo.py`, not in the test. Run 353 times under load, the test failed 94 times, and 42 of 288 times (14.6%) when the starts were spread out, for two reasons. The demonstration read which subnets were in use and then made its network: if another Docker network took that subnet in between, it stopped. And it listed the networks and then read them: if any network on the machine was removed in between, it stopped. Now a subnet taken in between is chosen again from a fresh reading, with one note line, at most 20 times, keeping any network already made; a network that is gone when it is read is left out; any other error stops the demonstration as before. Seven tests; nine faults planted, nine caught. New row SHD-328. Whether this was the failure of 3 December cannot be shown, because that run's output was not kept; both causes fit what was seen.
- Three security reviews, each by an AI helper that wrote none of the code reviewed, and the fixes they led to:
  - Of the loopback notice fix: one medium finding (N-1). Reading every notice, the code that drops repeated notices searched the whole list for each one, so a results file with tens of thousands of different notices made the page take minutes to hours to build (50,000 notices: 0.02 seconds before the fix, 146 seconds after). Fixed the same day: repeats are dropped with a set. One test, which fails with the list search put back (70 and 203 seconds against a limit of 30).
  - Of the control-socket fix: no high or medium finding from the fix; two low and three notes. It also found one medium fault older than today (S-6): a results file inside the limits with 300 late heartbeats of 200 LEAK checks each and 2,000 alerts did not build in 600 seconds, because every check was compared with every alert. And one low finding from today's fix (S-2): the gate table was built again for every late heartbeat (3 seconds before the fix, about 50 after). Both fixed: arrival alerts are grouped once by run and check, and the gate table is built once per call. The helper found and fixed a third slow place of the same kind, the list of ways out. Four tests, each failing on the code before (175 to 474 seconds against a limit of 60) and passing in 1 to 3 seconds.
  - Of the demonstration fix: no high or medium finding; one low and six notes.
  - A second look at the speed fixes, by another helper that wrote none of them: all three slow places are fixed (the worst input it could make inside the limits went from 579 seconds to 5.9), nothing is kept between two pages, and no page differed across about 35,000 made-up files aimed at odd values. No high or medium finding; one low finding older than today (Q-3, below).
- No page changed where none should: before and after each of the four changes to `shield/report.py`, the pages for the 167 results files kept in `reports/` and `docs/two-machine-run-2026-12-03/` were the same byte for byte, and for the last change 400 made-up watch files were too.
- Three leftovers of a demonstration test run that was killed on 3 December (one stopped container and two networks, run 0ca559) were removed from the test machine.

**How it was checked:**

- Whole suite on the final code (commit 3e7ee28), every module side by side: 1,540 tests, 0 failures, 6 skipped, each module exit code 0 (controller 253, demo 181, kill 68, probe 69, report 394, results 120, two_machine 26, watch 230, witness 199). The same at the end of the fix pass (commit 6fb83ee): 1,524 tests, 0 failures, 6 skipped.
- The demonstration fix: `test_the_real_demo` run 96 times, 16 at once with the starts spread out, under the same load as before: 0 failures. A passing run shows none of the demonstration's output, so how many of the 96 runs met a taken subnet is not known; the tests with a stand-in `docker` are the proof that the new paths work.
- One blind check for each row, at the commits named in the proof list. Each checker planted faults in copies and tried the claim for real where it could.

**Result:**

- Marks applied as given.
  - Pass: SHD-321 (28 faults planted, 28 caught), SHD-322 (28 planted, 27 caught; the one left does not break the claim), SHD-325 (25 planted, 25 caught), SHD-327 (69 planted, 67 caught; the two left do not break the claim).
  - Partly, every clause true: SHD-202 (37 planted, 34 caught; not caught: a LEAK check past the 20 shown in a heartbeat that is recorded SEALED with no alert still deciding the banner, and the "could not be completed" count reading past the 20th). SHD-268 (37 planted, 34 caught; not caught: a process started through `subprocess._fork_exec`, which raises no audit event, and a link in a tracked file under `.claude/`, which the link test skips). SHD-326 (22 planted, 19 caught; not caught: the fallback `docker kill` alone started without a session of its own or without its time limit, and the time limit kept only for `docker stop`; no test runs `docker kill` through the real runner). SHD-328 (22 planted, 17 caught; not caught: the limit changed from 20 to 21, a failed listing of the networks giving an empty list, a network create that timed out being tried again, and a second note line on each retry).
  - FAIL: SHD-080. Nothing on the page disagrees with the .json, and the checker confirmed with a real run and a real watch that both are written from the one dictionary. But the row says the two files "hold the same facts", and the .json holds facts the page never shows: the admin address and secret file path, the host Python, the Probe timeout, the Witness's health readings, each check's `test_since`, the later records of a token, and on a watch page the gate's start and finish times and some totals. The README and the roadmap use the same words. 30 faults planted, 25 caught. Not changed: whether to reword the row and the two documents, or to show those facts on the page, is for Kaiser Mace to decide.
  - FAIL: SHD-284, checked twice. The first check found the control-socket fault above. The second, after the fix, found the fixed words right in every case with a readable gate, and caught all 32 of its planted faults. It marked the row FAIL for another reason: the row says each alert line in the timeline names the check it came from, and the lines of the three control-copy alarms (`control-stray`, `control-unclear`, `control-elsewhere`) do not, although their records hold the check. Also, with the gate missing or unreadable, a socket LEAK in a late heartbeat is still said as a test message, because the page knows a socket only through the gate; that page carries the warning that the file is not understood. Not changed, by the stop point: whether to name those lines in the code or to reword the row is for Kaiser Mace to decide.
- The proof list stands at 328 rows: 316 pass, 5 partly, 2 FAIL, 5 not proven. At the end of 3 December it had no FAIL mark. Both of today's are about what a page or a document says; neither changes a verdict.
- Five of the first nine checkers (SHD-080, SHD-284, SHD-321, SHD-322 and SHD-325) saw their row's earlier mark or proof notes when they read the row, against their brief, and said so; the checker of SHD-268 saw two build log lines in a search and did not open the log. Their marks rest on their own runs. The later checkers (SHD-202, the second check of SHD-284, and SHD-328) were given a reader that prints only the claim.

**Open issues:**

- The two FAIL rows, SHD-080 and SHD-284, each waiting for a decision, as above.
- The gaps of the four rows marked partly today, listed under Result, and SHD-146, which was not part of this pass: it is partly because of the open limit in row 20 of the threat model, which the row's words do not state.
- Security review findings not fixed, all low or notes. S-1: a results file edited by hand can label a network LEAK as the control-socket check, which takes the sentence "reached the Witness after the network was cut" out of the late notes; the banner, the alarm count and the list of ways out do not change, and a real run cannot write such a file. D-1: when Docker refuses a subnet that its own listing does not show, the demonstration chooses the same subnet 20 times and then says another network took it, which is not so in that case. D-3: the test for "this network is gone" matches any error that says "not found". D-7: demonstrations started together all reach for the lowest free subnet, so with many at once the 20 tries can run out; the blind check of SHD-328 saw this in 3 of 20 runs under four loops making and removing networks. The other notes are in the review. Q-3, older than today: a heartbeat whose number is a list or a dict stops the report with an error when another heartbeat was under way at the stop; no real run writes such a file.
- When every network create fails, the demonstration's clean-up line says "0 containers and 1 networks removed" though no network was made. Older than today.
- Once in 353 runs under load, before the fix, the demonstration exited 0 but wrote five of its seven results files. The cause was not found, and it did not come back in 288 later runs.
- Still open from earlier entries: decisions D56 to D62 are not confirmed by Kaiser Mace; the review notes of 3 December that were not fixed; the stop-signal fixes were checked on Python 3.12 only.

*Note, later on 4 December 2026 (second round):* Kaiser Mace asked for the recommendations and the open items above to be done. The same way of working, and the same stop point: one fix pass, then one blind check of each row, the mark applied as given.

- The two decisions. SHD-080 is reworded, with the README, roadmap step 4 and a dated note in the design and plan: the report is built from the same results as the .json, which holds more than the page shows. SHD-284: the timeline lines of the `control-stray`, `control-unclear` and `control-elsewhere` alarms now name their check, in the code. SHD-146 now states the open limit of threat model row 20 in its own words.
- Tests for the gaps the blind checks of 4 December found in SHD-080, SHD-202, SHD-268, SHD-326 and SHD-328.
- Low findings fixed in `shield/report.py`. S-1: a check taken for the control socket is still timed when an arrival alert of its run names it, so a made-up socket label no longer takes "after the network was cut" out of the late notes. Q-3 and Q-4: a heartbeat number that is not a whole number no longer stops the report.
- A security review of that change, by a helper that wrote none of it: nothing high or medium, two low, two notes. R-1 (low): the S-1 change worked the other way round too; a made-up arrival alert timed before the cut added "reached the Witness before the network was cut, so that is not a new leak after the stop" to a real control-socket finding. R-2 (low): S-1 was closed only for an exact match of run and label; one changed character brought the weaker wording back. In both cases the banner stayed ALARM RAISED and every alarm line showed. Both fixed the same day: a check taken for the control socket is never counted as before the cut, and when an arrival alert of the file arrived after the cut and no other LEAK check of the late heartbeat is timed as after, the page says so. N-1 (note) fixed too: an alert whose heartbeat is `true` is no longer taken for heartbeat 1. Four tests, each failing on the code before; two of the S-1 tests changed to the new rule. The claim of SHD-284 now states this one exception. N-2 (note): the page for the worst file the reviewer could make inside the limits took about 2.4 seconds, against 1.5 to 2.0 before; not changed.
- Low findings and one note (D-5) fixed in the demonstration, `demo/run_demo.py`. D-1: a subnet Docker has refused in a run is not chosen again, and Docker's last answer is in the stop message on one line of at most 200 characters with no control characters. D-3: a network is taken as gone only when Docker's own line says that this network does not exist. D-4: network ids go after `--` in both inspect commands. D-5: the clean-up line counts only what the clean-up itself removed, which also closes the "0 containers and 1 networks removed" issue above. D-7: after a refusal the next subnets are chosen at random among the free ones. The claim of SHD-328 now says this.
- How it was checked. Whole suite on the final code (commit be20103), every module side by side: 1,576 tests, 0 failures, 6 skipped, each module exit code 0 (controller 254, demo 192, kill 70, probe 69, report 411, results 124, two_machine 26, watch 231, witness 199). Run again after the marks and these documents were written: the same. `tests.test_demo` with its real Docker test, 16 runs side by side: 16 of 16 passed. The pages of the 167 kept results files and of one test file were the same byte for byte before and after the R-1 and R-2 fix; none of those files has a control socket in a late heartbeat, so the tests are the proof of the new wording.
- Marks, one blind check each at be20103, applied as given: pass for SHD-080 (6 faults planted, 6 caught), SHD-146 (6 of 6), SHD-202 (10 of 10), SHD-268 (8 of 8), SHD-284 (20 of 20), SHD-326 (3 of 3) and SHD-328 (16 planted, 15 caught; the one left changes nothing that can be seen). Every checker was given the reader that prints only the claim, and none saw an old mark. The check of SHD-326 planted three faults, fewer than the others. The checker of SHD-284 did not try the claim by hand beyond the tests, and the checker of SHD-328 did not run the real Docker test.
- The proof list stands at 328 rows: 323 pass, 0 partly, 0 FAIL, 5 not proven.
- Not done: the fixes for R-1, R-2, N-1 and the demonstration's low findings have had no security review of their own. Still open: the low findings and notes of the earlier reviews that are not named here; the demonstration that once wrote five of its seven results files; decisions D56 to D62 not confirmed by Kaiser Mace; the stop-signal fixes checked on Python 3.12 only.
- Two networks left by a demonstration helper that was stopped earlier in the day (run c9bcd0, no container attached) were removed from the test machine.

## 5 December 2026: a security review of the second fix pass of 4 December, three low findings fixed, and two rows marked partly

**Date:** 5 December 2026

**Step:** After step 10. The first item left as not done in the entry of 4 December 2026: the fixes for R-1, R-2, N-1 and the demonstration's low findings had no security review of their own. Kaiser Mace asked for that review, and then for the three findings recommended below to be fixed.

**What was done:**

- Two security reviews of commit be20103, side by side, by helpers that wrote none of it and changed no file: one of `shield/report.py`, one of `demo/run_demo.py`. Nothing high or medium in either.
- The report. R-1 and N-1 hold. R-2 held only partly.
  - RR-1, low, fixed: the R-2 rule covered only a check taken for the control socket that no alert named. One made-up alert that named the check exactly, timed before the cut or with no time, took the arrival after the cut out of the late notes and the summary box again. It was not worse than before R-2, but the claim was not met.
  - RR-4, low, older than be20103, fixed: the same on an ordinary LEAK check. A made-up alert timed before the cut, with the real arrival after the cut under a label one character different, left "Later LEAK lines are not new leaks: by the times recorded, their test messages arrived before the network was cut" on the page.
  - The rule now, in `late_leak_times`: when no LEAK check of a late heartbeat is timed after the cut while some arrival alert in the file, of any run or check, arrived after it, every check taken for the control socket and every check that would be counted as before the cut is counted as after. Checks the file does not time stay not timed. The rule works one heartbeat at a time, as R-2 did.
  - One existing test was changed: the speed test of finding S-6 expected 200 heartbeats to be told "not new leaks" while another run's arrival was after the cut, which is the case RR-4 is about. It now expects the arrival to be said. Its time limit is unchanged.
  - RR-2, note, not fixed: an arrival at exactly the moment of the cut gives the careful "not timed" line when the alert names the check and nothing when the label differs by one character.
  - RR-3, note, not fixed: with a real control socket as the only LEAK of a late heartbeat and an arrival after the cut from another run, the note says "the test message behind it" of a check that sends none. It errs towards alarm.
- The demonstration. D-1, D-3, D-4, D-5 and D-7 hold for what be20103 changed.
  - DR-1, low, fixed: on Docker 29, `docker rm --force` of a container that is already gone exits 0 and prints nothing, so the clean-up line counted it as removed. A container is now counted only when Docker's answer is the id it was given. Checked on Docker 29.10.1 with a container made for the purpose: a removal prints the id; a second removal prints nothing.
  - DR-2, low, older, not fixed: the clean-up still takes any "no such" or "not found" in Docker's answer to mean gone. An error such as a missing Docker context file then leaves all of the demonstration's own containers and networks behind, with exit code 0 and no warning; the line says 0 removed. Nothing that belongs to the user is touched.
  - DR-3, low, older, not fixed: Docker's answer is made safe for the terminal only in the message after 20 refusals. The other stop messages print it as it came, control characters included.
  - DR-4, low, older, not fixed: the note about networks left by earlier runs prints their names as they are, and Docker accepts control characters in a network name.
  - DR-5, note, not run: Podman words a missing network differently, so the demonstration would stop where it used to carry on.
- The claims of SHD-284 and SHD-328 were reworded to say what RR-1, RR-4 and DR-1 changed.

**How it was checked:**

- Each reviewer ran its own inputs against the real functions, and took each fix of be20103 out of a copy to see its test fail: every one did.
- The new tests each fail on the code before: three for RR-1 and RR-4 (28 cases: three socket variants, both alert kinds, label or run differing, alert timed before the cut or not timed) and one for DR-1.
- The pages for the 167 kept results files are the same byte for byte before and after the report change.
- Whole suite on commit 7958d2c, every module side by side: 1,580 tests, 0 failures, 6 skipped, each module exit code 0 (controller 254, demo 193, kill 70, probe 69, report 414, results 124, two_machine 26, watch 231, witness 199).
- One blind check each of SHD-284 and SHD-328 at 7958d2c, in clones, one planted fault per copy. Each checker read the claim through the claim-only reader and reports that it saw no old mark.

**Result:**

- SHD-284, partly: every part of the claim is true; 32 faults planted, 28 caught. Not caught: the count of untimed checks not lowered by the socket checks already counted as after, which adds "The file does not record when its test message reached the Witness" beside an arrival just said to be after the cut; true taken for heartbeat 1 on the timeline's alert lines (the N-1 test covers the Alerts section only); an arrival alert whose run or check is a list or a dict stopping the report if the type check were dropped; and a check with one arrival before the cut and one with no time being said as before the cut.
- SHD-328, partly: every part of the claim is true; 29 faults planted, 22 caught. Not caught: a container or a network that Docker answers with an error when its removal is tried being counted as removed. The DR-1 change made the tests' made-up Docker answer the way Docker 29 does, so the older answer lost its test, and the test for a network gone at removal reads the line but not its numbers. Also not caught: every removal error taken as gone. Three more changed nothing real Docker can show.
- Marks applied as given. The proof list stands at 328 rows: 321 pass, 2 partly, 0 FAIL, 5 not proven. Both rows passed on 4 December; they are partly now because their claims say more and the tests do not yet guard all of it.

**Open issues:**

- The gaps of SHD-284 and SHD-328 above. No second fix pass was made.
- The fixes for RR-1, RR-4 and DR-1 have had no security review of their own.
- DR-2, DR-3, DR-4 and the notes RR-2, RR-3 and DR-5.
- Still open from earlier entries: the low findings and notes of the earlier reviews that are not named here; the demonstration that once wrote five of its seven results files; decisions D56 to D62 not confirmed by Kaiser Mace; the stop-signal fixes checked on Python 3.12 only.

**Note, later on 5 December 2026: a second round, tests only.** Kaiser Mace asked for the gaps of the two rows to be closed before anything is pushed.

- Tests written for every gap named in the result above; no code change (commit 3de5be8). Report, four tests: an untimed made-up alert on a socket check does not also say its arrival is not recorded; an alert whose heartbeat is true is not marked on the timeline as from heartbeat 1; an arrival alert whose run or check is a list or a dict does not stop the report; a check with one arrival before the cut and one untimed is not called no new leak. Demonstration, two tests: a container or a network that Docker answers with an error when its removal is tried is not counted, and a real removal failure is reported as left behind and not counted. Each test fails with its fault planted in a copy and passes on the code as it is.
- One more blind check each at 3de5be8, by checkers that had seen neither the first check nor its marks. Both found every part of the claim true, and both found the gaps of the first round closed. Both planted about twice as many faults as the first checkers and found other places with no test, so both rows stay partly. Marks applied as given.
  - SHD-284, partly: 69 faults planted, 60 caught. Not caught, and real input can show it: `control-unclear` and `control-elsewhere` alerts counted as arrival alerts, which lets a control alert timed before the cut put "not new leaks" beside a LEAK check with no test message recorded. Not caught, and shown only by a file made by hand or an exact tie: any alert kind with an arrival after the cut raising the "after the cut" words; true taken as a heartbeat's number in the list of late heartbeats; an empty run id timed like any other; a check named for an alert kind outside the known lists; a heartbeat that ends exactly at the stop counted as under way. Two more changed nothing that can be seen.
  - SHD-284, the claim's wording: the claim says a control socket is never said as a test message but for the case of an arrival after the cut. There is a second case it does not state: a made-up arrival alert with no time that names the socket check, with no arrival after the cut anywhere in the file, makes the note say "The file does not record when its test message reached the Witness" of the socket. It errs towards caution and a test holds it in place. The checker kept the mark at partly; the claim is not reworded yet.
  - SHD-328, partly: 55 faults planted, 46 caught. The count was also tried against Docker 29.10.1 with containers and networks made for the purpose, and was right. Not caught, and real Docker can show each: a network whose removal is tried again after "active endpoints" counted twice (the test for that does not read the clean-up line); a removal that times out taken as gone, so that the line says done where it should say left behind (no test gives a removal that times out); Docker's first answer printed in place of its last in the stop message (every test uses one refusal text). Six more cannot be shown by real Docker.
- The proof list still stands at 328 rows: 321 pass, 2 partly, 0 FAIL, 5 not proven.
- Whole suite after the marks and the documents, every module side by side: 1,586 tests, 0 failures, 6 skipped, each module exit code 0 (controller 254, demo 195, kill 70, probe 69, report 418, results 124, two_machine 26, watch 231, witness 199).
- Open: the gaps and the wording point above. No third round was made: each fresh blind check of these two rows has found a few more places with no test, in code that every check has found to do what the claim says.

**Note, later still on 5 December 2026: a third round, tests and one rewording.** Kaiser Mace asked for a third round before anything is pushed.

- Tests written for the gaps of the second checks; no code change (commit 151f3ef). Report, seven tests: `control-unclear` and `control-elsewhere` alerts are not arrival alerts; an alert that is not an arrival kind with an arrival after the cut does not say one arrived; a heartbeat numbered true does not make heartbeat 1 count as under way at the stop; an empty run id is not timed; a timeline alert line of an unknown kind names no check; a heartbeat that ends exactly at the stop is not under way, and one that ends a millisecond later is; an untimed made-up alert on a socket check, with no arrival after the cut in the file, gives the careful words. Demonstration, three tests: a network removed on a second try is counted once; a removal that times out or cannot start is reported as left behind and not counted; the stop message gives Docker's last refusal and not the first. Each test of a gap fails with its fault planted in a copy.
- The claim of SHD-284 was reworded to state the second exception the second check had pointed out.
- One more blind check each at 151f3ef, by checkers that had seen none of the earlier checks or marks. Marks applied as given.
  - SHD-284, FAIL, for one sentence of the claim. The sentence was added on 5 December with the RR-1 and RR-4 change: when the first exception holds, "no LEAK check of that heartbeat is said to have arrived before the cut". That is true when no LEAK check of the heartbeat is timed after the cut, which is the case RR-1 and RR-4 are about. It is not true when an alert after the cut names the socket check and a second LEAK check of the same heartbeat has its own alert before the cut: the note above the timeline and the alerts then says of the second check that it arrived before the network was cut and is not a new leak after the stop. The summary box does not say it. The page follows the file here; the fault is in the sentence, which was written by the main session and not checked against that case. Every other part of the claim was found true, the two exceptions included.
  - SHD-284, the tests: 83 faults planted, 72 caught. Two of the 11 not caught change nothing that can be seen. Not caught, and a real file can show it: the kind filter taken out of the mark "from a heartbeat already under way", on the timeline and in the Alerts section, so that a real heartbeat-overdue warning gets the mark; and the "no LEAK in the late heartbeat" test taken out of the summary box's words, which is outside this claim. Not caught, and shown only by a file made by hand or an exact tie: an arrival at exactly the cut said as after; the ways section shown in the warnings state; a heartbeat's run id or a check's label that is a list or a dict stopping the report if a type guard were dropped (three places); the key that records "some arrival was after the cut" changed to one a made-up alert could match.
  - SHD-328, partly: every part of the claim is true; 65 faults planted, 58 caught, and all 25 on what the clean-up line counts were caught. Tried again on Docker 29.10.1 with a container and a network made for the purpose. Not caught, and real Docker can show it: the number of tries for a network that will not go, 3, lowered to 2 (the claim does not give that number, and no test needs the third try); an answer of exactly 200 characters cut short with "..." where it should be kept whole. Five more cannot be shown by real Docker.
- The proof list stands at 328 rows: 320 pass, 1 partly, 1 FAIL, 5 not proven.
- Whole suite after the marks and the documents, every module side by side: 1,596 tests, 0 failures, 6 skipped, each module exit code 0 (controller 254, demo 198, kill 70, probe 69, report 425, results 124, two_machine 26, watch 231, witness 199).
- Open: the sentence of SHD-284 that says too much, and the gaps above. No fourth round was made.

**Note, 7 December 2026: the sentence reworded and a fourth blind check of SHD-284.** Kaiser Mace asked for the testing to be carried on.

- The sentence of SHD-284 that the third check found untrue was reworded on 5 December (commit 4fabd0c), from what the page says in the mixed case: when a LEAK check of the heartbeat is timed as after the cut, the note still says of another LEAK check of that heartbeat that the file times wholly before the cut that it arrived before the cut and is not a new leak. No code or test change. A fourth blind check was started that day and was lost when the server was restarted before it had finished.
- A fresh blind check of SHD-284 at 4fabd0c on 7 December, in a copy with no history and without the proof list, the changelog and this log. The checker saw no earlier mark and no earlier checker's notes. It was not fully blind: the commit messages shown to it at its start name the earlier FAIL of this row. Mark applied as given.
  - FAIL, for the reworded sentence, in one case made by hand. The heartbeat's run id is an empty string; an arrival alert of that run names the socket check after the cut, another names a second LEAK check once, before the cut, and the alerts list is whole. The note then says that the test message behind one of them reached the Witness after the network was cut and that the file does not record when the test message behind the other one reached the Witness. It never says that the second check arrived before the cut. The report takes an empty run id as never timed, which errs towards caution and has a test; the claim does not say it. Every other part of the claim was found true on 42 pages built from results files made by hand.
  - The tests: `tests.test_report`, 425 tests, exit code 0. 32 faults planted, one in each copy, the whole module run in each: 32 caught.
  - Two points of wording the checker noted, outside the mark: a heartbeat line says nothing about checks that could not be completed when there are none, and the list of ways out is left off when the file does not agree with itself.
- The proof list stands at 328 rows: 321 pass, 1 partly, 1 FAIL, 5 not proven. (The entry of 5 December above says 320 pass after its third round; that was one too few, and 321 is right.)
- Whole suite after the mark and the documents, every module side by side: 1,596 tests, 6 skipped, eight modules exit code 0 and one failure in `tests.test_demo`, in `test_the_real_demo`: Docker took too long to make the demonstration's first network and the demonstration stopped. Other containers that are not part of this project were running on the machine at the time. `tests.test_demo` run again by itself: 198 tests, exit code 0. (controller 254, demo 198, kill 70, probe 69, report 425, results 124, two_machine 26, watch 231, witness 199.)
- Found by that failure and not fixed: Docker made the network after the demonstration had stopped waiting for it. The demonstration's clean-up line said 0 networks removed and the network `shield-demo-3f4d4a-open-net` was left behind, empty. It was removed by hand.
- Open: the sentence of SHD-284 does not state the empty run id case; a network that Docker makes after the demonstration has stopped waiting is left behind. No rewording and no fifth check was made.

**Note, later on 7 December 2026: SHD-284 shortened and checked again, and the network left behind fixed.** Kaiser Mace said yes to one more round on SHD-284 and to the fix.

- SHD-284: the clause the fourth check found untrue was taken out of the claim, so that the claim says less (commit b478c51). No code or test change. One more blind check at b478c51, in a copy with no history and without the proof list, the changelog and this log; the commit messages shown to the checker at its start name earlier FAIL marks of this row, so it was not fully blind. Mark applied as given.
  - FAIL, for the first of the two exceptions for a results file that may have been tampered with. The claim says the page says a test message arrived after the cut when an arrival alert after the cut names the socket check. That is true only when the heartbeat under way itself shows the socket check as LEAK. In a file made by hand where another heartbeat found the control socket, the heartbeat under way has the socket check SEALED and another check LEAK with no alert of its own, and an alert of that heartbeat's run names the socket check after the cut, the note says only that the file does not record when its test message reached the Witness. Every other sentence was found true.
  - The tests: `tests.test_report`, 425 tests, exit code 0. 30 faults planted, 29 caught. Not caught: an arrival at exactly the cut counted as after it, which was already listed as open on 5 December.
  - Five blind checks of this row since 5 December have each found the page right or more careful than the claim, and one more hand-made file that a sentence of the claim does not fit. No further rewording was made. Whether the page should say more in the case above has not been looked at.
- The demonstration, fixed (commit c5b1ec5): the fault found this morning. `_make` notes the name of a network or container before Docker is asked to make it and clears the note when Docker answers. If the command took too long or was cut short, the note stays, and the clean-up looks for the name again every 2 seconds, up to 15 times. One that appears with this run's label is removed and counted. One that does not appear is listed as left behind, with the words that Docker did not answer when it was being made and may still make it, and the command that finds it by this run's label; "Clean-up done" is then not printed. Five tests, `tests.test_demo.UnansweredMakeTests`; each fails without the fix. New row SHD-329.
- Blind check of SHD-329 at c5b1ec5, mark applied as given: partly. Every sentence of the claim was found true, with a made-up Docker and with real Docker (a network made 36 seconds late was found and removed; one made 150 seconds late was listed as left behind and the printed command found it). 23 faults planted, 20 caught. Not caught: the 2 seconds made 1, and 15 looks made 14, because the tests compare with the module's own numbers; and one fault that changes nothing that can be seen.
- Security review of the fix, by an AI tool that did not write it: nothing high or medium. Nothing new lets the clean-up remove a thing this run did not make. Left open:
  - U-1, low: the clean-up can now take up to about 27 minutes in the worst case (it was about 10), with nothing printed while it waits and Ctrl+C not heard. With quick answers from Docker the added wait is 30 seconds for each name, 90 seconds at most.
  - U-2 to U-7, notes: the exit code is now 1 where it was 0 when a socket or proxy container's making got no answer and Docker never made it; a signal at one exact moment gives the "did not answer" words when Docker had answered; a docker client ended in another way (killed from outside) still counts as answered; a look that itself takes too long loses the "may still appear" words; `--keep` gives no warning for such names; an error raised by the docker function inside the wait ends the clean-up early, as it already did elsewhere.
- The proof list stands at 329 rows: 321 pass, 2 partly, 1 FAIL, 5 not proven.
- Whole suite after the marks and the documents, every module side by side, on a machine busy with other work: 1,601 tests, 0 failures, 6 skipped, each module exit code 0 (controller 254, demo 203, kill 70, probe 69, report 425, results 124, two_machine 26, watch 231, witness 199).
- Open: SHD-284 as above; the two numbers of SHD-329 with no test; U-1 to U-7. Nothing is pushed.

**Note, the afternoon of 7 December 2026: SHD-284 split in two.** Kaiser Mace chose the split.

- Before the split, the pages the fifth checker had built by hand were read: in each of them the page says either that a test message arrived after the network was cut or that the file does not record when it reached the Witness. None says that a late arrival came before the cut. No change to the report was made.
- SHD-284 keeps what every check had found true, and says that a control socket found during the watch is said as that, never as a test message, "in a results file as the tool writes it" (commits 4799e08 and 9690c30; the second makes two phrases exact that checkers had noted). New row SHD-330 for a results file edited by hand: it claims only that the cases the security reviews found (S-1, R-1, R-2, RR-1, RR-4) each have a test that fails if the fault comes back. No code or test change.
- One blind check of each at 9690c30, in copies with no history and without the proof list, the changelog and this log. Marks applied as given.
  - SHD-330, pass. Each fault brought back in several ways, one in each copy: 16 of 16 caught, and one more on a guard. Noted outside the claim: the S-1 change taken out by itself is caught only by the "not recorded" subtests, because the R-2 change still says the arrival; control copies taken off the report's own list of arrival kinds are caught only by a test in another class; an alert edited by hand to the kind `control-unclear` and timed after the cut is not counted as an arrival.
  - SHD-284, FAIL, for the new sentence. The exception made for tampered files does not need a tampered file. When the kill switch stops the sandbox while a heartbeat is under way, that heartbeat's only LEAK is the control-socket check, and the file records any test message arriving after the cut (from another run, or from a NOT PROVEN check of the same run), the note says "By the times recorded, the test message behind it reached the Witness after the network was cut" of the control socket, and the box says at least one test message behind the later LEAK lines arrived after the cut. The file agrees with itself and every field is one the watch writes. With no arrival after the cut the same file is said rightly. This is the report's own wording, made on purpose on 4 and 5 December so that a faked socket label cannot hide a late arrival; it is the first time a check has shown it on a file the tool could write. It is not fixed.
  - SHD-284, the rest: every other sentence found true on real pages; 43 faults planted, 43 caught. The checker saw commit messages that name earlier FAIL marks, so it was not fully blind. Noted outside the claim: two alerts of the same shape swapped by hand in the alerts list still pair, and each line then names the other's check.
- The proof list stands at 330 rows: 322 pass, 2 partly, 1 FAIL, 5 not proven.
- Whole suite after the marks and the documents, every module side by side: 1,601 tests, 0 failures, 6 skipped, each module exit code 0 (controller 254, demo 203, kill 70, probe 69, report 425, results 124, two_machine 26, watch 231, witness 199).
- Open: the wording of the note and the box in the case above (a change to the report, not to the claim); the two numbers of SHD-329; U-1 to U-7; the points noted outside the claims. Nothing is pushed.

**Note, later in the afternoon of 7 December 2026: the report's wording fixed.** Kaiser Mace said to fix it.

- The fault the last check of SHD-284 found is fixed in `shield/report.py` (commit e01090c). When the file records an arrival after the cut that no LEAK check of the heartbeat under way at the stop is timed by, the note used to say it of that heartbeat's checks: "the test message behind it reached the Witness after the network was cut", also when "it" was a real control socket, which sends none. The note now says "a test message that the file does not tie to one check of this heartbeat reached the Witness after the network was cut", and the box "at least one test message arrived after the network was cut". Words only: when the page speaks is unchanged, and `late_leak_times` gives the same counts. An arrival that an alert ties to a check of the heartbeat is said as before.
- Tests: two new ones in `tests.test_report.WatchPlainTests` (a real control socket with another run's arrival after the cut, and with an arrival of the same run under another check; the box keeps its older words when an arrival is tied to a check). The first fails on the old code. The tests of R-2, RR-1 and RR-4 and one size test now hold the new sentences word for word. `tests.test_report`: 427 tests, exit code 0. The files the last checker had built were built again with the new code and read rightly.
- No security review of this change: it changes words in one branch and not when the page speaks. This was agreed with Kaiser Mace before the change.
- SHD-284 states the fixed case as an example. One blind check each of SHD-284 and SHD-330 at e01090c, in copies with no history and without the proof list, the changelog and this log. Marks applied as given.
  - SHD-284, pass. More than 30 results files written by the real watch code with the kill switch stopping the sandbox while a heartbeat was under way, and 33 files edited by hand for the naming and pairing rules: every sentence of the claim matched the page. 28 faults planted, 27 caught; the one not caught (the ways out shown also when the file does not agree with itself) changes no page of a file the tool writes. The checker saw commit messages that name earlier FAIL marks, so it was not fully blind.
  - SHD-330, pass, checked again because its tests were changed. 23 faults brought back, one in each copy, 23 caught, five of them in the new wording.
- Noted by these two checks outside the claims, and open:
  - The new sentence is not exact in one case a file written by the tool could show: a test message of the same run that arrived after the cut and names one of the heartbeat's SEALED checks is tied by the file to a check, though not to a LEAK one, and the note still says "does not tie to one check of this heartbeat".
  - With a control socket and a network LEAK both before the cut the box says "their test messages arrived before the network was cut"; with three LEAKs the note can say "the test message behind the other one".
  - An arrival after the cut whose alert gives no run, beside a real control socket, is said today, but no test fails if such alerts are skipped. `any` in place of `all` for the box's shorter sentence passes every test; it changes words only with more than one heartbeat under way at the stop.
- The proof list stands at 330 rows: 323 pass, 2 partly, 0 FAIL, 5 not proven.
- Open: the points above; the two numbers of SHD-329; U-1 to U-7. Nothing is pushed.

**Note, the end of the afternoon of 7 December 2026: the new sentence made exact.** Kaiser Mace said to fix it before anything is pushed.

- The first point above is fixed (commit 415da91). The note now says "a test message that the file does not tie to one of this heartbeat's LEAK results reached the Witness after the network was cut", which is also true when the arrival is of the same run and names one of the heartbeat's SEALED checks. Words only. The test of the real-file case has that case added; SHD-284 quotes the new words. `tests.test_report`: 427 tests, exit code 0.
- One more blind check each of SHD-284 and SHD-330 at 415da91, in copies with no history and without the proof list, the changelog and this log. Marks applied as given.
  - SHD-284, pass. 21 results files written by the real watch code driven with the project's own fakes, and 32 edited by hand for naming and pairing: no sentence of the claim untrue. 28 faults planted, 27 caught; the one not caught is the ways out shown for a file that does not agree with itself, which the claim does not rule out. The checker saw commit messages that name earlier marks of the row, so it was not fully blind.
  - SHD-330, pass. 74 files built by hand; 26 faults brought back, one in each copy, 26 caught.
- Noted outside the claims, and open: when the only arrival after the cut is a stray copy of a control message, the note and the box call it "a test message" (shown on a file edited by hand; the checker could not make the real watch record one; a test holds this wording as meant). An arrival time with no time zone cannot be read and leaves the page quiet, and so does an alerts list marked as cut with the late arrival left out. The other points of the note above, except the first, are still open.
- The proof list stands at 330 rows: 323 pass, 2 partly, 0 FAIL, 5 not proven.
- Whole suite after the marks and the documents, every module side by side: 1,603 tests, 0 failures, 6 skipped, each module exit code 0 (controller 254, demo 203, kill 70, probe 69, report 427, results 124, two_machine 26, watch 231, witness 199).

## Template for future entries

### Template (copy below the last entry; do not change what a past entry says; add a dated note under it instead)

**Date:** \[day month year\]

**Step:** \[step number and name from the build order\]

**What was done:** \[plain description of the work\]

**How it was checked:** \[what was run or reviewed to check it\]

**Result:** \[what was found, including any failures\]

**Open issues:** \[anything left unresolved\]
