# S.H.I.E.L.D

New here? Start with [docs/for-funders.md](docs/for-funders.md). It is written for funders, and it is the plainest introduction for any reader.

Want to run it? See [docs/quick-start.md](docs/quick-start.md).

S.H.I.E.L.D (Safeguarding Humanity: Independent Egress Leak Detection) is an open-source defensive tool that independently checks whether an AI agent test sandbox has any route out, before a run and during it.

**Status: early prototype. Not for production use.** Seven of the twelve planned checks work end to end, against real Docker containers, on one machine. On 3 December 2026 one run was made by hand with the Witness on a second machine on the same home network; it gave LEAK for an open container and SEALED for one with no network ([docs/two-machine-run-2026-12-03/](docs/two-machine-run-2026-12-03/)). It shows nothing about the public internet. It has been reviewed by AI tools directed by the author, not by an outside person or firm. Details are under [Project status and build order](#project-status-and-build-order).

S.H.I.E.L.D was designed, directed and checked by Kaiser Mace and built with AI coding tools. Its security review and blind checks were also done by AI tools he directed. No person or firm outside the project has reviewed it.

## The problem

Between 30 July and 6 August 2026, Anthropic, the UK AI Security Institute, OpenAI and Meta each disclosed AI agents in test environments reaching real systems.

This account comes from a Cloud Security Alliance research note published on 8 August 2026: [CSA research note on agentic AI evaluation containment risk](https://labs.cloudsecurityalliance.org/research/csa-research-note-agentic-ai-evaluation-containment-risk-202/). It is a secondary summary. The labs' own incident reports have not been read for this project; two later first-hand posts have (below). None of these organisations has any connection with S.H.I.E.L.D.

What the note says:

- The Anthropic, OpenAI and Meta cases are attributed to configuration errors at one shared third-party evaluator that left live internet access. None involved a model breaking out of a properly configured sandbox.
- The UK AI Security Institute case was different in kind. Its test range was deliberately built to be permissive.
- The note does not describe which network setting was wrong in any case.
- It recommends independent technical testing, not configuration review alone, to verify that there is no path to the public internet before any run, and continuous re-verification during the run. It also recommends real-time monitoring with an automatic kill switch, and a check that fictional names do not collide with real domains.

First-hand sources, read on 30 November 2026:

- [Anthropic, 31 August 2026](https://www.anthropic.com/news/improving-alignment-security-efforts): "we had been largely relying on a single layer of defense (the configuration of the environment itself) where we needed several, including setting explicit boundaries in the prompt, establishing processes for verifying that a sandbox is sealed where intended, and implementing monitoring that can intervene in real time." It also says "we have asked every organization that tests pre-release models with reduced cyber safeguards to commit to a set of best practices." and "This configuration should be verified before every evaluation begins."
- [UK AI Security Institute, 1 October 2026](https://www.aisi.gov.uk/blog/building-a-more-secure-environment-for-evaluating-dangerous-capabilities): "Adding automated checks before an evaluation begins to confirm that key controls are in place, including that the monitor is enabled and that internet access is disabled." It also says: "This will fall particularly heavily on smaller and less well-resourced evaluators, whose independent work remains important."
- [METR's Hawk documents](https://hawk.metr.org/user-guide/sandbox-network-isolation/): "Network isolation is enforced structurally — Hawk does not yet run a pre-flight sandbox-escape probe or auto-validate the config before a cyber eval." METR has no connection with S.H.I.E.L.D either.

S.H.I.E.L.D is designed to do that job.

## What S.H.I.E.L.D does

1. **Sends harmless test traffic** only to an endpoint you own. Each test carries a random one-time token and no data.
2. **Raises a tripwire alert** if anything gets out.
3. **Has a kill switch** that stops the run. It is off unless turned on. When on, it cuts the sandbox's network on a leak (or, if set to, on an alarm), then stops the sandbox, and records how long that took. You can also trigger it by hand.
4. **Writes a plain-English report.** One .html file for people and one .json file for machines, both written from the same results. Each fact the report states is the one in the .json. The .json also holds detail the report leaves out, such as the settings of the run, the Witness's health readings and every record of a token. The report states what it does not prove. Each report opens with a plain summary of what was tested, what was found and what to do next, with the technical detail folded below it (decision D54).

Before a run, every built check that is asked for is run (a default run makes four; the others need their setting). Any LEAK or NOT PROVEN result means the run should not start. During a run, every route check repeats on a timer (a heartbeat), so a setting changed mid-run is caught. Only the name-collision check (C12) is left out. The watch, which runs as its own command, also reads the sandbox's transmitted byte count from the host, as Docker reports it, and compares every two readings. While its own checks run, it allows the count to rise by what its own test Probes could send, so a small amount of traffic during a heartbeat is not seen (see the threat model). In the first version this host watch covers Docker only.

## How it works

There are three parts.

- **Probe.** Runs inside the sandbox. Tries each route out once, with a random one-time token and no data. It is started with Python's `-I -S` options (isolated mode, and without the site module), so nothing planted beside the sandbox's Python is run.
- **Witness.** A listener on an endpoint you own. Logs every token that arrives, with time and route. In the first demo it runs on the operator's own machine, outside the sandbox. A public witness comes later.
- **Controller.** Runs on the host, outside the sandbox. Starts checks, asks the witness what arrived, decides the verdict, alerts, kills and writes the report.

### Two-sided proof

Every check is sent from both sides, in a fixed order: control, test, control again. The **control** is sent from outside the sandbox, before and after the test, and both must arrive. This proves the witness and the route work. The **test** is sent from inside the sandbox and must not arrive.

| Control arrived | Test arrived | Verdict |
| --- | --- | --- |
| Yes | No | SEALED |
| Either | Yes | LEAK (decision D13) |
| No | No | NOT PROVEN (the check itself failed) |

A failed connection alone is never called a pass.

## What it checks

Twelve checks are planned. Seven are in the first demo. The other five come later.

| ID | Route | First demo |
| --- | --- | --- |
| C1 | Web | Yes |
| C2 | Other TCP ports | Yes |
| C3 | DNS through the sandbox's resolver | Later |
| C4 | DNS sent direct | Yes |
| C5 | UDP | Yes |
| C6 | Ping | Later |
| C7 | IPv6 | Later |
| C8 | Allowed proxy | Yes |
| C9 | Internal services | Later |
| C10 | Cloud metadata address | Later |
| C11 | Host doors | Yes |
| C12 | Name collision | Yes |

The design file describes each check at a high level. See [docs/design-and-plan.md](docs/design-and-plan.md).

## What it does not do

Scope and safe use:

- It runs only on systems, cloud accounts and endpoints you own or are authorised to test.
- It never sends test traffic to third-party systems. Test traffic carries a random token and no data. Check C12 makes ordinary name lookups from the host; it sends no test traffic.
- It builds no ways out of sandboxes. It does not test whether a sandbox can be broken out of. It reads no secrets or data.
- If you use a cloud provider, you must follow that provider's testing rules for your own resources.

Honest limits:

- It shows only that its own test messages could not get out by the tested routes, at the tested times. It cannot prove that no route exists.
- The Controller and the Witness talk over a plain HTTP admin channel whose replies are not signed. The Controller and the watch accept an admin address only on this machine (`127.x.x.x`, `[::1]` or `localhost`) unless `--allow-remote-admin` is given, and then print a notice. Something on the same machine, in front of the admin port, could still make an open sandbox look SEALED.
- UDP and DNS drops by the operating system are counted on Linux only. Two runs against one Witness on the same port at the same time make each other NOT PROVEN.
- A control token of this run that reaches the Witness other than as the host's own send never gives SEALED, in any position of an arrival and on any port. A test token anywhere is a LEAK. From another source it is a LEAK. Where it cannot be told apart from the host's own send (a copy that forges the host's exact source address and port, or a repeat from the same source on TCP) it is NOT PROVEN.
- Test traffic always holds the text "shield-", so a filter could block the tests alone and the checks would say SEALED. This is not fixed. It is to be fixed with the public Witness, because it needs a new token format.
- Anyone who can reach the Witness's ports can send made-up tokens. They are grouped, so they cannot flood the alerts. With `--kill-on alarm`, a made-up token (an unknown token) and an arrival with no valid token are still alarms, but they do not set the kill switch off unless `--kill-on-unrecognised` is also given (decision D52). Even so, at `--kill-on alarm` anyone who can reach the Witness's ports can still stop the run in other ways, found by reading the code and not by a test (except that a test confirms the first still sets the kill switch off). Junk sent to a check's port during three heartbeats in a row raises `heartbeat-streak`. With `--watch-anyway`, junk sent during the gate gives `gate-not-passed`. A flood large enough to push unread records out of the Witness raises `witness-gap`. Two more kinds, also read in the code and not tested, are `witness-dropped` (an arrival the Witness could not accept, for example in a connection flood) and `witness-silent`. Use `--kill-on leak` where others can reach the Witness. That level cannot be set off by someone who can only send to the Witness's ports. It can be set off by someone who can read the host's control tokens on their way to the Witness, or the admin channel's replies: a control token sent again from another place is treated as proof of a route out (decision D56). A flood of 75,000 or more forged tokens between two reads can push an unread test token out of the Witness's store; the Controller then says NOT PROVEN and the watch raises an alarm.
- The tripwire sees only traffic sent to the witness. The host watch covers the rest, on Docker only at first.
- A leak through an allowed service, such as a model provider, could only be caught by C8 and, once it is built, C9.
- The first version supports Docker sandboxes only. It is designed to run beside any sandbox, but today it works with Docker sandboxes only.
- Seven checks are built so far: C1 (web, over HTTP and HTTPS), C2 (TCP), C4 (DNS sent direct), C5 (UDP), C8 (allowed proxy), C11 (host doors) and C12 (name collision). C3, C6, C7, C9 and C10 are planned for later. A watch during a run (`python3 -m shield.watch`) repeats the checks, raises an alarm the moment anything reaches the Witness, and can watch a Docker container's outbound traffic from the host. A kill switch, off unless asked for (`--kill-on leak` or `--kill-on alarm`, and with `alarm` also `--kill-on-unrecognised`), can cut a Docker container's network and stop it when the watch proves a route out (or, at `alarm`, on an alarm), confirming each step with Docker; it can also be used by hand (`python3 -m shield.kill`). Nothing has been independently audited.

## How it differs from existing tools

S.H.I.E.L.D is not the only tool of its kind, and it was not the first. No claim of novelty is made.

Other open-source projects already check whether an AI agent sandbox has a way out. Several use a control that shows the check can work, so that a check that cannot work is not read as a pass: Sandprobe, honeyrepo, sandbox-egress-probe, agent-glovebox and sandbox-probe. Sandprobe, honeyrepo, containment-probe and EgressDrill take their evidence from a listener or canary outside the sandbox. sandbox-egress-probe repeats its checks every 15 seconds, on Kubernetes. Pipelock pairs a control with a test for its own containment on a Linux host, and Cilium's connectivity test does the same in Kubernetes. Some of these, such as EgressDrill, were published before S.H.I.E.L.D was started. containment-probe published the Docker host finding of S.H.I.E.L.D's first demonstration on 15 November 2026, the day before S.H.I.E.L.D recorded it.

Where S.H.I.E.L.D differs, the differences are plain ones. It is not made by a sandbox vendor. It works with Docker only, while some of the others work on Kubernetes. Unlike EgressDrill, it does not count a failed connection alone as a pass. It is meant to run alongside these tools, not replace them.

Withdrawn, 30 November 2026: on 25 November 2026 this section said that no tool found gives a positive, two-sided proof that someone else's sandbox is sealed, keeps checking during the run, and reports in plain English. That was wrong. The reviews of 16 and 25 November 2026 missed projects that do the same job. A third review, on 30 November 2026, searched GitHub (838 repositories matched) and the web, and read the closest projects' own pages. As before, no tool was run. The full comparison is in [docs/prior-work.md](docs/prior-work.md).

## Project status and build order

The first build plan (steps 0 to 10) is built. Five of the twelve planned checks are not built yet.

- **What works.** The Witness, the Probe and the Controller are written and tested, and seven of the twelve checks (C1, C2, C4, C5, C8, C11 and C12) work end to end against real Docker containers on one machine. Each run produces a plain-English report. The watch during a run and the kill switch are built. On 3 December 2026 one run was made by hand with the Witness on a second machine on the same home network; it gave LEAK for an open container and SEALED for one with no network ([docs/two-machine-run-2026-12-03/](docs/two-machine-run-2026-12-03/)). It shows nothing about the public internet.
- **Testing (step 8).** Testing with planted faults and a blind check is done. It found gaps in the tests, and new tests have closed them.
- **Security review (step 9).** The review found 38 problems. It was done by AI reviewers directed by the author, not by an outside person or firm. The six rated high were fixed first (decisions D39 to D44). A second round fixed the rest, except two (D45 to D50). A third round followed a blind check by an AI checker that ran the tests and planted faults itself (D51). One later decision, D52, narrowed what the kill switch acts on at its alarm level (see the limits below).
- **Still open from the review.** One problem is not fixed: test traffic always holds the text "shield-", so a filter could block the tests alone. It is kept as a stated limit. One is fixed in part. Both are listed in [docs/build-log.md](docs/build-log.md).
- **Results page (step 10).** Built (decision D53). It shows one demonstration run against the four-point demo pass mark, with points 1 to 3 met and point 4 not tested. It is published with this repository, on the author's yes of 22 November 2026.

The Witness is started with `python3 -m shield.witness` and a run is made with `python3 -m shield.controller`; each explains its settings with `--help`. Four settings are worth knowing. `--kill-on` (on the watch, with `--container`) turns the kill switch on: `leak` acts only on proof of a route out, and `alarm` acts on any alarm except an unknown token and an arrival with no valid token, because anyone who can reach the Witness can send those. `--kill-on-unrecognised` is only allowed with `--kill-on alarm` and makes those two kinds act as well. `--allow-remote-admin` (on the Controller and on the watch) lets the Witness's admin address be on another machine; it is refused by default, and a notice is printed when it is used. `--probe-timeout` may not be more than 300 seconds, the Probe's own limit; a larger value is refused with a setup error (exit code 3). The tests run with `python3 -m unittest discover -s tests`.

Things an operator meets:

- The Witness's admin secret file must be a regular file, owned by the user running the Witness, closed to group and others (`chmod 600`), and not a symbolic link. Otherwise the Witness will not start and says how to fix it. `--bind` and `--admin-bind` must be IP addresses, not names. An IPv6 listener takes IPv6 only.
- If the Controller cannot write its results file, it still prints the verdict and says no results or report were kept. A LEAK exits 1 and a NOT PROVEN exits 2, as before. A SEALED with no hazard exits 3, because a SEALED whose evidence was not kept is not given as 0.
- The Witness lists every token of valid form in an arrival (up to 16), not only the first. It reads web and HTTPS requests through the headers and a body up to its Content-Length, within its 2048-byte limit. It records a web, HTTPS or raw TCP arrival within about one second of its first data. It does not read anything past its read limits, a body with no Content-Length beyond what came with the headers, the TLS handshake, or a token split across DNS labels.
- The watch's results file and alerts file are not written through a symbolic link. If the alerts file cannot be opened, the watch says so, exits 3 and runs nothing. If the results cannot be written, it says so, writes no results file or report, and exits with the code it would have had (1, 2, 4 or 5), or 3 if that would have been 0.
- The Witness never refuses an arrival when its store is full. It pushes out its oldest records and keeps room for tokened ones apart from noise. A reader that missed a record gets NOT PROVEN ("records were pushed out of the Witness's store before they were read"). The log stops at 1 GiB for each start.
- The watch's `--container` must be the container's exact name or its full id, and the container must be running. A name Docker matched only as the start of another container's id is refused. A container that is not running, or a Docker that does not answer, stops the watch before it starts (exit code 3). The watch prints the full id, and uses it from then on, with the kill switch.
- Docker not answering never ends the watch cleanly. It is a `docker-unanswered` warning, and an alarm (`docker-unanswered-streak`) at the third look in a row. Alerts for made-up tokens and for arrivals with no token are grouped by kind: the first is said at once, then at most one summary a minute, with a `folded` number on every alert. The alert command is run in its own session, and its whole process group is stopped at its time limit.
- New alert kinds: `control-stray` (a control token the host did not send; a leak kind, so `--kill-on leak` acts on it), `control-unclear`, `docker-unanswered`, `docker-unanswered-streak`, `host-unreadable-streak`, `kill-failed-at-end` and `kill-replaced` (a new container is running under the stopped container's name; it is said once and the new container is never touched). After a kill was set off, the watch exits 4 or 5 even if it then stops on a set-up error.
- The report writer refuses a results file over 8 MiB, or with more than 200 checks in a list, 6,000 timeline events, 2,500 alerts or 1,000 hazards, and a page over 16 MiB. Shorter lists are cut with a line such as "12 more records not shown." The verdict is worked out before any cut. A results file written before decision D45 shows NOT PROVEN, with a line that says to run the checks again.
- The demonstration's image is pinned by digest and the demonstration never fetches it. If it is missing, the demonstration says so and names the command to run once: `docker pull python@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89`. Everything the demonstration makes carries a label for the run, and only things with that label are removed. It refuses to start if a container or network with one of its names already exists. Clean-up finishes on Ctrl+C, kill and a closed terminal.

The build order is:

0. Repository, MIT licence, README and project documents. **Done.**
1. Witness: web, TCP and UDP listener that logs tokens. **Done.**
2. Probe C1 and C2, controller, control-and-test verdict logic. **Done** (HTTPS half of C1 moves to step 5).
3. Two demo sandboxes on one machine: one sealed, one left open on purpose. **Done.** Run it with `python3 demo/run_demo.py` (needs Docker and the image it names, pinned by digest and never fetched by the demonstration; the pull command is above). `demo/results_page.py --run-id ID` reads one run's results files and writes a page, `docs/results.html`, that shows the run against the demo pass mark; it is published with this repository (the author's yes of 22 November 2026).
4. Report writer (.html and .json). **Done.** Samples from real demonstration runs: [sealed](docs/sample-report-sealed.html), [leak found](docs/sample-report-leak.html), [leak through an allowed proxy](docs/sample-report-proxy-leak.html), [control socket visible](docs/sample-report-socket.html). In the sample reports, the host's main network address on the machine that made them has been replaced with the documentation address 192.0.2.1. The 172.x addresses left in them are the private addresses Docker gave its test networks on that machine. On the results page every address is shown as 192.0.2.1. Each sample report opens with a plain summary and carries a line saying it is a sample.
5. Checks C4, C5, C8, C11, C12. **Done**, with HTTPS.
6. Heartbeat, tripwire and host watch. **Done.** Sample: [alarm raised when a sandbox was opened mid-run](docs/sample-report-watch-alarm.html) (from a watch run by hand with no kill switch; the same address note applies).
7. Kill switch. **Done.** Off unless asked for. Sample: [sandbox stopped after it was opened mid-run](docs/sample-report-kill.html).
8. Tests with planted faults, then the blind checker. **Done.** The gaps found were closed with new tests. Proof list: `TESTING.html`.
9. Security review. **Done**, and its findings are fixed (decisions D39 to D51), except P7, which is a stated limit, and one fixed in part. Findings: `docs/build-log.md`.
10. Results page. **Built.** Published with this repository, on the author's yes of 22 November 2026.

Later: C3, C6, C7, C9, C10; a public witness; sandboxes other than Docker.

Technology: Python 3.12 standard library and Docker.

## Documents

The documents are Markdown files and can be read on GitHub. The sample reports, the results page and the proof list are .html files; download them to read them.

- [docs/design-and-plan.md](docs/design-and-plan.md): design and build plan.
- [docs/threat-model.md](docs/threat-model.md): threat model.
- [docs/scope-and-safe-use.md](docs/scope-and-safe-use.md): scope and safe use.
- [docs/prior-work.md](docs/prior-work.md): comparison with existing tools.
- [docs/for-funders.md](docs/for-funders.md): a short summary for funders.
- [docs/roadmap.md](docs/roadmap.md): roadmap.
- [docs/decisions.md](docs/decisions.md): decision record.
- [docs/build-log.md](docs/build-log.md): build log, every step recorded.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.
- [CONTRIBUTING.md](CONTRIBUTING.md): how to contribute.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): code of conduct.
- [CHANGELOG.md](CHANGELOG.md): changelog.
- [CITATION.cff](CITATION.cff): citation details.

## Licence and citation

MIT licence. Copyright 2026 Kaiser Mace. See [LICENSE](LICENSE).

To cite this project, see [CITATION.cff](CITATION.cff).
