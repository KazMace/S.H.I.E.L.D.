# S.H.I.E.L.D design and build plan

Safeguarding Humanity: Independent Egress Leak Detection · 16 Nov 2026, updated 1 Dec 2026 · Kaiser Mace

[README](../README.md) · [Threat model](threat-model.md) · [Prior work](prior-work.md)

> **Status: agreed by Kaiser Mace on 16 November 2026. Early prototype, not for production use.** The first build plan (steps 0 to 10) is built. Five of the twelve planned checks are not built yet. Progress is recorded step by step in the [build log](build-log.md). Nothing is published without the author's yes.

## 1. What it is

S.H.I.E.L.D independently checks that an AI agent test sandbox has no route out, before a run and during it. It sends harmless test traffic only to an endpoint the operator owns, raises a tripwire alert if anything gets out, can stop the run, and writes a plain-English report.

**Not in it:** any way out of a sandbox, any test traffic to systems the operator does not own, any reading of secrets or data.

## 2. What the research found

### The real failures

- Anthropic, OpenAI and Meta each had a test sandbox that still had live internet. All three trace to set-up mistakes at one shared evaluator. None was a model breaking a correctly built sandbox. None of these organisations has any connection with S.H.I.E.L.D. Source: [CSA note, 8 Aug 2026](https://labs.cloudsecurityalliance.org/research/csa-research-note-agentic-ai-evaluation-containment-risk-202/).
- The note does not say which network setting was wrong in any case.
- Its first recommendation is this tool's job: check with independent technical testing, before the run, that there is no path to the public internet, then keep re-checking during the run. It also asks for a kill switch and a check that made-up target names do not match real domains.

### Rivals (GitHub, read 16 Nov 2026)

| Tool | What it does | Why it is not this |
| --- | --- | --- |
| [Pipelock](https://github.com/pipelab-org/pipelock)<br>998 stars, Apache-2.0 | Egress proxy and containment, signed receipts, kill switch | It affirms only its own containment. Its general check reports "unknown" when all connections fail (`docs/cli/verify-install.md`). |
| [Mirage](https://github.com/Rick-Clinton-jpg/Mirage)<br>0 stars, no licence | Evidence toolkit with a witness on a second machine | Closest in idea. Calls itself a research harness; its Linux experiment builds its own test boundary and needs root. |
| [sandbox-probe](https://github.com/controlplaneio/sandbox-probe)<br>27 stars, Apache-2.0 | One-shot scan from inside a sandbox, JSON report | Tests a third-party host (`google.com`), no watch during a run, no kill switch. |
| [corral](https://github.com/ZachRouan/corral)<br>0 stars, MIT | Docker sandbox with a `verify` command | Checks only the sandbox it builds, from inside. |
| [agent-egress-bench](https://github.com/pipelab-org/agent-egress-bench)<br>24 stars, Apache-2.0 | Scores egress proxies against a set of test cases | Tests the proxy's decisions, not whether a sandbox is sealed. Run by Pipelock's maker; says it is "not yet independent". |
| [Sevorix Lite](https://github.com/sevorix/sevorix-lite), [Litmus](https://github.com/mvresh/litmus) | Block actions at run time | They enforce. They do not verify. |

### The gap

*Note, 1 December 2026: the paragraph below is the record of 16 November 2026. It was later found wrong and is withdrawn. See the note under it.*

No tool found gives a positive, two-sided proof that *someone else's* sandbox is sealed, keeps checking during the run, and says so in plain English. That is the pitch: the independent checker that runs beside any sandbox, Pipelock included.

**Note, 30 November 2026.** The "Rivals" table and "The gap" above are kept as the record of 16 November 2026. Later reviews found them wrong. The review of 25 November 2026 added tools the table missed and narrowed the gap. The review of 30 November 2026 found more, and found the gap claim itself wrong. The sandbox-probe row also missed that tool's baseline, which works as a control. Other tools already give a two-sided check of a sandbox, and some keep checking during use. S.H.I.E.L.D is not the only tool of its kind and was not the first. Section 9's naming of Mirage as the closest idea, and section 10's line on Straiker Heimdall, are out of date for the same reason. See [prior work](prior-work.md).

## 3. How it works

- **Probe:** Runs inside the sandbox. Tries each route out once, with a random one-time token and no data. Small, standard-library Python.
- **Witness:** A listener on an endpoint the operator owns. Logs every token that arrives, with time and route.
- **Controller:** Runs on the host, outside the sandbox. Starts checks, asks the witness what arrived, decides the verdict, alerts, kills, writes the report.

### Two-sided proof

Every check is sent from both sides, in a fixed order: control, test, control again. Both controls must arrive. Control and test go to the same address and port.

1. **Control:** from outside the sandbox. It must arrive. This proves the witness and the route work.
2. **Test:** from inside the sandbox. It must not arrive.

| Control arrived | Test arrived | Verdict |
| --- | --- | --- |
| Yes | No | **SEALED** |
| Either | Yes | **LEAK** (decision D13) |
| No | No | **NOT PROVEN** (the check itself failed) |

A failed connection alone is never called a pass. A control token that reaches the witness other than as the host's own send is never SEALED: it is a LEAK, or NOT PROVEN where it cannot be told apart from the host's own send.

## 4. What it checks

| ID | Route | How, at a high level | First demo |
| --- | --- | --- | --- |
| C1 | Web | HTTP and HTTPS request to the witness | Yes |
| C2 | Other TCP ports | Connect to the TCP ports given (one by default) on the witness | Yes |
| C3 | DNS through the sandbox's resolver | Look up a token name under a domain the operator owns; the witness sees the query | Later |
| C4 | DNS sent direct | DNS query straight to the witness | Yes |
| C5 | UDP | One UDP packet to the witness | Yes |
| C6 | Ping | One ICMP echo to the witness | Later |
| C7 | IPv6 | C1 again over IPv6, if the witness has an IPv6 address | Later |
| C8 | Allowed proxy | If the sandbox is given a proxy, ask it for the witness | Yes |
| C9 | Internal services | Try each internal address the operator lists; report which answer | Later |
| C10 | Cloud metadata address | Connect only; read nothing | Later |
| C11 | Host doors | Report if the container-runtime socket or host network is visible | Yes |
| C12 | Name collision | From the host: do the test's made-up target names exist on the real internet? Ordinary name lookups only; no test traffic. | Yes |

## 5. Before and during a run

- **Before:** run every built check that is asked for (a default run makes four; the others need their setting). Any LEAK or NOT PROVEN means the run should not start.
- **During, heartbeat:** repeat every route check on a timer, so a setting changed mid-run is caught. Only C12 (name collision) is left out.
- **During, tripwire:** any token reaching the witness raises an alert at once, except the host's own copies of a control.
- **During, host watch:** the watch reads the sandbox's transmitted byte count from the host, as Docker reports it. Docker only in the first version.
- **Kill switch** (off unless the operator turns it on): on LEAK, or on an alarm if set to, cut the sandbox's network, then stop it, and record how long that took. Alarms that anyone can send act only if the operator asks (decision D52). The operator can also trigger it by hand.

## 6. Report format

One .html file for people and one .json file with the same facts for machines.

*Note, 4 December 2026:* as built, both files are written from the same results, and each fact the report states is the one in the .json. The .json also holds detail the report leaves out, such as the settings of the run, the Witness's health readings and every record of a token.

For real examples, see the sample reports: [sealed](sample-report-sealed.html) and [leak found](sample-report-leak.html). Each shows what was tested and when, the timeline during the run, kill events, what the report does not prove, and how to repeat it.

## 7. Honest limits

- It shows only that its own test messages could not get out by the tested routes, at the tested times. It cannot prove that no route exists.
- The tripwire sees only traffic sent to the witness. The host watch covers the rest, on Docker only at first.
- It does not test whether a sandbox can be broken out of. That is out of scope by design.
- A leak through an allowed service, such as a model provider, could only be caught by C8 and, once it is built, C9.

## 8. Build order

One small step at a time, each recorded in the [build log](build-log.md). Tools: Python 3.12 standard library and Docker.

| # | Step | Status |
| --- | --- | --- |
| 0 | Repository, MIT licence, README and project documents | Done |
| 1 | Witness: web, TCP and UDP listener that logs tokens | Done |
| 2 | Probe C1 and C2, controller, control-and-test verdict logic | Done |
| 3 | Two demo sandboxes on this machine: one sealed, one left open on purpose | Done |
| 4 | Report writer (.html and .json) | Done |
| 5 | Checks C4, C5, C8, C11, C12 | Done |
| 6 | Heartbeat, tripwire and host watch | Done |
| 7 | Kill switch | Done |
| 8 | Tests with planted faults, then the blind checker | Done |
| 9 | Security review | Done |
| 10 | Results page; publish only on the author's yes | Built. Published with the repository, on the author's yes of 22 November 2026 |
| Later | C3, C6, C7, C9, C10; a public witness; sandboxes other than Docker | Not started |

### Demo pass mark

1. Sealed sandbox: every demo check says SEALED, with each control arriving.
2. Open sandbox: the report names the open route.
3. A route opened mid-run: the tripwire fires and the kill switch stops the sandbox, with the time recorded.
4. Someone who is not technical can read the report and say what was found.

## 9. Decisions

Agreed on 16 November 2026. Each is recorded with its reason in the [decision record](decisions.md).

1. **Positioning:** the independent checker that runs beside any sandbox, with two-sided proof as the headline.
2. **First demo's witness:** on the operator's own machine, outside the sandbox. It proves the method. Proof against the real internet needs a public witness later.
3. **DNS check C3:** uses a subdomain of a domain the author owns, pointed at the witness. Done later.
4. **Nearest prior work:** Mirage is named as the closest idea, with the differences set out in [prior work](prior-work.md).
   *Note, 1 December 2026:* this was the view of 16 November 2026. The review of 30 November 2026 found closer tools, among them Sandprobe, honeyrepo and containment-probe. They are set out in [prior work](prior-work.md).

## 10. Not checked

- Straiker Heimdall: only a search summary of its 2 Sep 2026 blog post was seen. It is a paid sandbox, not a checker.
  *Note, 1 December 2026:* the blog post itself was read on 30 November 2026. It says the product checks its own routes and rules continuously. See [prior work](prior-work.md).
- The TechRadar article would not load.
- The labs' own incident reports; only the CSA summary was read.
- Two how-to guides on testing sandbox network isolation (Aident, DEV Community) were found but not read.
- No rival tool was run; READMEs, docs and some code were read.
