[README](../README.md) · [Design and build plan](design-and-plan.md)

# S.H.I.E.L.D prior work

S.H.I.E.L.D · 16 Nov 2026 · Kaiser Mace

> **Status: early prototype, not for production use.** The first build plan (steps 0 to 10) is built. Five of the twelve planned checks are not built yet. Progress is recorded step by step in the [build log](build-log.md).

## 1. How this review was done

On 16 November 2026 the GitHub READMEs, documentation and some code of the projects below were read. No tool was run. Each description reflects what those projects said about themselves on that date. Their capabilities may change, and readers should check each project's own pages for the current position.

These projects do useful work. S.H.I.E.L.D is meant to run alongside them, not replace them.

## 2. Comparison

| Project | What it does (as described by the project) | How S.H.I.E.L.D differs |
| --- | --- | --- |
| [Pipelock](https://github.com/pipelab-org/pipelock)<br>Apache-2.0 | Egress proxy and containment for AI agents, with signed receipts and a kill switch. | Pipelock's checks cover its own containment. S.H.I.E.L.D checks someone else's sandbox from outside, and uses a control to show each check worked. |
| [Mirage](https://github.com/Rick-Clinton-jpg/Mirage)<br>No licence file detected | Evidence toolkit with a witness on a separate machine. | Closest in idea. Mirage describes itself as a research harness; S.H.I.E.L.D is designed to check an existing sandbox rather than build its own boundary. |
| [sandbox-probe](https://github.com/controlplaneio/sandbox-probe)<br>Apache-2.0 | A single binary run inside a sandbox that writes one JSON report. | S.H.I.E.L.D sends test traffic only to an endpoint the operator owns, keeps checking during a run, and has a kill switch. |
| [corral](https://github.com/ZachRouan/corral)<br>MIT | Docker sandboxes for coding agents, with a verify command. | corral checks its own policy from inside the container. S.H.I.E.L.D checks from outside as well as inside, and is not tied to one sandbox. |
| [agent-egress-bench](https://github.com/pipelab-org/agent-egress-bench)<br>Apache-2.0 | A test corpus that scores products that mediate agent outbound traffic (proxies, firewalls, gateways). | It tests the decisions of a mediating product. S.H.I.E.L.D tests whether a sandbox is sealed. |
| [Sevorix Lite](https://github.com/sevorix/sevorix-lite)<br>AGPL-3.0 | Blocks actions at run time. | It enforces. S.H.I.E.L.D verifies. The two can be used together. |
| [Litmus](https://github.com/mvresh/litmus)<br>No licence detected | Blocks actions at run time. | It enforces. S.H.I.E.L.D verifies. The two can be used together. |

## 3. Notes on each project

### Pipelock

Pipelock provides egress control and containment, with signed receipts and a kill switch. Its `pipelock contain verify` command checks its own Linux host containment. Its `pipelock verify-install` direct-egress checks, per its own document `docs/cli/verify-install.md`, "cannot affirm containment": when all direct connections fail, the result is `unknown`. Its README says its evidence does not prove "whether anything happened outside the boundary Pipelock mediates". That candour is helpful. S.H.I.E.L.D's two-sided check is aimed at the case where every connection fails: the control shows whether the check itself worked, so a failure can be read as SEALED or NOT PROVEN rather than unknown. S.H.I.E.L.D is designed to run beside Pipelock.

### Mirage

Mirage is the closest project in idea: it is an evidence toolkit and uses a witness on a separate machine. It describes itself as "a research harness rather than a deployable sandbox". Its Linux adapter uses namespaces and requires root for boundary construction. S.H.I.E.L.D differs in aim: it is designed to check a sandbox someone else has built, before and during a run, and report in plain English.

### sandbox-probe

sandbox-probe is a single binary run inside a sandbox that writes one JSON report. Its network task resolves `google.com`, a third-party host. Its README describes no monitoring during a run and no kill switch. S.H.I.E.L.D sends test traffic only to an endpoint the operator owns, uses a control to show each check works, and keeps checking during the run.

### corral

corral provides Docker sandboxes for coding agents. Its `corral verify` command checks its own policy from inside the container. S.H.I.E.L.D adds an outside view: a Witness the operator owns records what actually arrived.

### agent-egress-bench

agent-egress-bench is a test corpus that scores products that mediate agent outbound traffic. It is maintained by PipeLab, the company behind Pipelock, and its README says "Open, not yet independent." It measures how well a mediating product makes its decisions, which is a different question from whether a given sandbox is sealed.

### Sevorix Lite and Litmus

Both block actions at run time. They enforce rather than verify. Enforcement and verification are complementary layers of defence in depth.

### Older network testing tools

Tools that test which outbound connections a network allows have existed for many years, for example [EgressBuster](https://trustedsec.com/resources/tools/egressbuster) (2012) and [Egresser](https://github.com/Cyberisltd/Egresser). The basic method S.H.I.E.L.D uses, sending traffic to a listener you own and seeing what arrives, is not new. What S.H.I.E.L.D adds is the discipline around it for AI agent testing: a control before and after every test, a NOT PROVEN verdict when the check itself cannot be trusted, checks that repeat during a run, a kill switch and a plain-English report. Only search results and project pages were read for these tools on 16 November 2026.

### Sandboxes from large vendors

[NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell) (Apache-2.0) is an open-source runtime that places each agent in a sandbox and enforces which networks it may reach. It builds and enforces a sandbox. S.H.I.E.L.D is designed to check, from outside, that a sandbox such as this is sealed as set up. Only its repository description and press coverage were read.

## 4. The gap

No tool found gives a positive, two-sided proof that someone else's sandbox is sealed, keeps checking during the run, and reports in plain English.

"No tool found" means no tool was found in this review. It does not mean none exists.

## 5. What was not checked

- **Straiker Heimdall.** A paid sandbox product. Only a search summary of a 2 September 2026 vendor blog post was seen.
- No project above was run. Only READMEs, docs and some code were read.
- A TechRadar article would not load.
- Two how-to guides on testing sandbox network isolation (Aident, DEV Community) were found but not read.
- The labs' own incident reports were not read; only the Cloud Security Alliance summary was.
