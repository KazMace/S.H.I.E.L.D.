# S.H.I.E.L.D

S.H.I.E.L.D (Safeguarding Humanity: Independent Egress Leak Detection) is an open-source defensive tool that independently checks whether an AI agent test sandbox has any route out, before a run and during it.

**Status: early prototype, still being built. Not for production use. Steps 1 to 8 of 10 are done, and step 9, the security review, has been run and its six high findings fixed (the medium and low ones are not): the Witness, the Probe and the Controller are written and tested, and seven of the twelve checks (C1, C2, C4, C5, C8, C11 and C12) work end to end against real Docker containers on one machine, each run produces a plain-English report, and the watch during a run and the kill switch are built. Step 8, testing with planted faults and a blind check, is done. It found gaps in the tests, and new tests have closed them. The review found 38 problems in all. The six rated high are fixed and recorded as decisions D39 to D44; the others are open, and are listed in [docs/build-log.html](docs/build-log.html).**

## The problem

Between 30 July and 6 August 2026, Anthropic, the UK AI Security Institute, OpenAI and Meta each disclosed AI agents in test environments reaching real systems.

This account comes from a Cloud Security Alliance research note published on 8 August 2026: [CSA research note on agentic AI evaluation containment risk](https://labs.cloudsecurityalliance.org/research/csa-research-note-agentic-ai-evaluation-containment-risk-202/). It is a secondary summary. The labs' own reports have not been read for this project.

What the note says:

- The Anthropic, OpenAI and Meta cases are attributed to configuration errors at one shared third-party evaluator that left live internet access. None involved a model breaking out of a properly configured sandbox.
- The UK AI Security Institute case was different in kind. Its test range was deliberately built to be permissive.
- The note does not describe which network setting was wrong in any case.
- It recommends independent technical testing, not configuration review alone, to verify that there is no path to the public internet before any run, and continuous re-verification during the run. It also recommends real-time monitoring with an automatic kill switch, and a check that fictional names do not collide with real domains.

S.H.I.E.L.D is designed to do that job.

## What S.H.I.E.L.D does

1. **Sends harmless test traffic** only to an endpoint you own. Each test carries a random one-time token and no data.
2. **Raises a tripwire alert** if anything gets out.
3. **Has a kill switch** that stops the run. On a leak or a tripwire alert it cuts the sandbox's network, then stops the sandbox, and records how long that took. You can also trigger it by hand.
4. **Writes a plain-English report.** One .html file for people and one .json file with the same facts for machines. The report states what it does not prove.

Before a run, every check is run. Any LEAK or NOT PROVEN result means the run should not start. During a run, every route check repeats on a timer (a heartbeat), so a setting changed mid-run is caught. Only the name-collision check (C12) is left out. The watch, which runs as its own command, also reads the sandbox's transmitted byte count from the host, as Docker reports it, and compares every two readings. While its own checks run, it allows the count to rise by what its own test Probes could send, so a small amount of traffic during a heartbeat is not seen (see the threat model). In the first version this host watch covers Docker only.

## How it works

There are three parts.

- **Probe.** Runs inside the sandbox. Tries each route out once, with a random one-time token and no data. It is started with Python's `-I -S` options (isolated mode, and without the site module), so nothing planted beside the sandbox's Python is run.
- **Witness.** A listener on an endpoint you own. Logs every token that arrives, with time and route. In the first demo it runs on the operator's own machine, outside the sandbox. A public witness comes later.
- **Controller.** Runs on the host, outside the sandbox. Starts checks, asks the witness what arrived, decides the verdict, alerts, kills and writes the report.

### Two-sided proof

Every check is sent twice. The **control** is sent from outside the sandbox and must arrive. This proves the witness and the route work. The **test** is sent from inside the sandbox and must not arrive.

| Control arrived | Test arrived | Verdict |
| --- | --- | --- |
| Yes | No | SEALED |
| Yes | Yes | LEAK |
| No | Either | NOT PROVEN (the check itself failed) |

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

The design file describes each check at a high level. See [docs/design-and-plan.html](docs/design-and-plan.html).

## What it does not do

Scope and safe use:

- It runs only on systems, cloud accounts and endpoints you own or are authorised to test.
- It never sends test traffic to third-party systems. Test traffic carries a random token and no data. Check C12 makes ordinary name lookups from the host; it sends no test traffic.
- It builds no ways out of sandboxes. It does not test whether a sandbox can be broken out of. It reads no secrets or data.
- If you use a cloud provider, you must follow that provider's testing rules for your own resources.

Honest limits:

- It proves the tested routes were shut at the tested times. It cannot prove that no route exists.
- The Controller and the Witness talk over a plain HTTP admin channel whose replies are not signed. The Controller and the watch accept an admin address only on this machine (`127.x.x.x`, `[::1]` or `localhost`) unless `--allow-remote-admin` is given, and then print a notice. Something on the same machine, in front of the admin port, could still make an open sandbox look SEALED.
- UDP and DNS drops by the operating system are counted on Linux only. Two runs against one Witness on the same port at the same time make each other NOT PROVEN.
- The tripwire sees only traffic sent to the witness. The host watch covers the rest, on Docker only at first.
- A leak through an allowed service, such as a model provider, is only caught by C8 and C9.
- The first version supports Docker sandboxes only. It is designed to run beside any sandbox, but it does not work on any sandbox today.
- Seven checks are built so far: C1 (web, over HTTP and HTTPS), C2 (TCP), C4 (DNS sent direct), C5 (UDP), C8 (allowed proxy), C11 (host doors) and C12 (name collision). C3, C6, C7, C9 and C10 are planned for later. A watch during a run (`python3 -m shield.watch`) repeats the checks, raises an alarm the moment anything reaches the Witness, and can watch a Docker container's outbound traffic from the host. A kill switch, off unless asked for (`--kill-on`), can cut a Docker container's network and stop it when the watch proves a route out, confirming each step with Docker; it can also be used by hand (`python3 -m shield.kill`). Nothing has been independently audited.

## How it differs from existing tools

Existing open-source projects mostly enforce containment, check the sandbox they build themselves, or scan once from inside. Mirage is the closest in idea. It uses a witness on a separate machine and describes itself as a research harness. S.H.I.E.L.D is independent, meaning it is not made by any sandbox vendor, and is meant to run alongside these tools, not replace them.

As of 16 November 2026, no tool found gives a positive, two-sided proof that someone else's sandbox is sealed, keeps checking during the run, and reports in plain English. That finding comes from reading READMEs, documents and some code. No tool was run. The full comparison is in [docs/prior-work.html](docs/prior-work.html).

## Project status and build order

The Witness is started with `python3 -m shield.witness` and a run is made with `python3 -m shield.controller`; each explains its settings with `--help`. Two settings are worth knowing. `--allow-remote-admin` (on the Controller and on the watch) lets the Witness's admin address be on another machine; it is refused by default, and a notice is printed when it is used. `--probe-timeout` may not be more than 300 seconds, the Probe's own limit; a larger value is refused with a setup error (exit code 3). The tests run with `python3 -m unittest discover -s tests`. The build order is:

0. Repository, MIT licence, README and project documents. **Done.**
1. Witness: web, TCP and UDP listener that logs tokens. **Done.**
2. Probe C1 and C2, controller, control-and-test verdict logic. **Done** (HTTPS half of C1 moves to step 5).
3. Two demo sandboxes on one machine: one sealed, one left open on purpose. **Done.** Run it with `python3 demo/run_demo.py` (needs Docker and the `python:3.12-alpine` image).
4. Report writer (.html and .json). **Done.** Samples from real demonstration runs: [sealed](docs/sample-report-sealed.html), [leak found](docs/sample-report-leak.html), [leak through an allowed proxy](docs/sample-report-proxy-leak.html), [control socket visible](docs/sample-report-socket.html).
5. Checks C4, C5, C8, C11, C12. **Done**, with HTTPS.
6. Heartbeat, tripwire and host watch. **Done.** Sample: [alarm raised when a sandbox was opened mid-run](docs/sample-report-watch-alarm.html).
7. Kill switch. **Done.** Off unless asked for. Sample: [sandbox stopped after it was opened mid-run](docs/sample-report-kill.html).
8. Tests with planted faults, then the blind checker. **Done.** The gaps found were closed with new tests. Proof list: `TESTING.html`.
9. Security review. **Done**, and the six high findings it raised are fixed (decisions D39 to D44). The medium and low findings are not fixed yet. Findings: `docs/build-log.html`.
10. Results page. Publish only on the author's yes.

Later: C3, C6, C7, C9, C10; a public witness; sandboxes other than Docker.

Planned technology: Python 3.12 standard library and Docker.

## Documents

The .html documents can be read by downloading them, or through the project's web pages once published.

- [docs/design-and-plan.html](docs/design-and-plan.html): design and build plan.
- [docs/threat-model.html](docs/threat-model.html): threat model.
- [docs/scope-and-safe-use.html](docs/scope-and-safe-use.html): scope and safe use.
- [docs/prior-work.html](docs/prior-work.html): comparison with existing tools.
- [docs/for-funders.html](docs/for-funders.html): one-page summary for funders.
- [docs/roadmap.html](docs/roadmap.html): roadmap.
- [docs/decisions.html](docs/decisions.html): decision record.
- [docs/build-log.html](docs/build-log.html): build log, every step recorded.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.
- [CONTRIBUTING.md](CONTRIBUTING.md): how to contribute.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): code of conduct.
- [CHANGELOG.md](CHANGELOG.md): changelog.
- [CITATION.cff](CITATION.cff): citation details.

## Licence and citation

MIT licence. Copyright 2026 Kaiser Mace. See [LICENSE](LICENSE).

To cite this project, see [CITATION.cff](CITATION.cff).
