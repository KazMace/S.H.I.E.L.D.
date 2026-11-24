[README](../README.md) · [Design and build plan](design-and-plan.md)

# S.H.I.E.L.D for funders

S.H.I.E.L.D · 16 Nov 2026, updated 24 Nov 2026 · Kaiser Mace

> **Status: early prototype, not for production use.** The first build plan (steps 0 to 10) is built. Five of the twelve planned checks are not built yet. Progress is recorded step by step in the [build log](build-log.md).

## The problem

AI agents are tested inside sandboxes: closed spaces that should have no route to the real internet. Between 30 July and 6 August 2026, Anthropic, the UK AI Security Institute, OpenAI and Meta each disclosed AI agents in test environments reaching real systems. Three of those cases are put down to set-up mistakes at one shared third-party evaluator that left live internet access. None involved a model breaking out of a properly built sandbox.

The lesson is that a sandbox can be believed sealed and still have a way out. The source, a [Cloud Security Alliance research note of 8 August 2026](https://labs.cloudsecurityalliance.org/research/csa-research-note-agentic-ai-evaluation-containment-risk-202/), recommends independent technical testing, before and during every run, that there is no path to the public internet, plus real-time monitoring with an automatic kill switch. The note is a second-hand summary; the labs' own reports have not been read for this project. None of these organisations has any connection with S.H.I.E.L.D.

## What S.H.I.E.L.D is

S.H.I.E.L.D (Safeguarding Humanity: Independent Egress Leak Detection) is an open-source defensive tool that independently checks whether an AI agent test sandbox has any route out, before a run and during it. It sends harmless test traffic only to an endpoint the operator owns, raises a tripwire alert if anything gets out, has a kill switch that stops the run, and writes a plain-English report.

Its key idea is a two-sided check. Each test is sent twice: once from outside the sandbox, which must arrive and so proves the check works, and once from inside, which must not arrive. A failed connection alone is never counted as a pass.

## Why independent checking matters

A check made by whoever built or set up a sandbox is not an independent check. Several of the tools reviewed for this project check only their own containment or their own policy. S.H.I.E.L.D is not made by any sandbox vendor and is designed to run beside any sandbox, giving a second, separate view. See [prior work](prior-work.md).

## What exists today

- A [design and build plan](design-and-plan.md), set by Kaiser Mace on 16 November 2026.
- These supporting documents, including a [threat model](threat-model.md) and [scope and safe use](scope-and-safe-use.md) rules.
- All three parts written and tested: a receiver outside the sandbox (the Witness), a small program that sends test messages from inside it (the Probe), and the program that compares what arrived (the Controller). Seven of the twelve checks work end to end against real Docker containers on one machine: an open container is reported as LEAK and a sealed one as SEALED.
- A first finding from the demonstration: a container on a Docker "internal" network cannot reach the internet, but can still reach the host's own address on that network. S.H.I.E.L.D reports this as a LEAK. It was seen on one machine with Docker 29.5.2, and the demonstration repeats the test.
- A watch during the run. In the demonstration, a sealed container was given a network part-way through, and the watch raised an alarm 0.7 seconds later. Sample, from a separate watch run by hand with the kill switch off: [alarm raised during a run](sample-report-watch-alarm.html).
- A kill switch, off unless the operator turns it on. In the same demonstration it cut the container's network 0.5 seconds after the alarm and stopped the container 2.8 seconds after it, each confirmed by Docker. Sample: [sandbox stopped after it was opened mid-run](sample-report-kill.html).
- A plain-English report for every run. Samples from real demonstration runs: [sealed](sample-report-sealed.html), [leak found](sample-report-leak.html) and [leak through an allowed proxy](sample-report-proxy-leak.html). In the sample reports, the host's main network address on the machine that made them has been replaced with the documentation address 192.0.2.1 (an address reserved for examples). The 172.x addresses left in them are the private addresses Docker gave its test networks on that machine. On the results page every address is shown as 192.0.2.1.
- A second finding from the demonstration: a container with no direct route out, but allowed to use a proxy that passes anything on, is reported as SEALED on every direct check and LEAK on the proxy check. This is the "approved path" kind of leak.

## What the first demo showed

The first demo was judged against this pass mark. In demonstration run 94bfdb of 20 November 2026, points 1 to 3 were met. Point 4 has not been tested by a person; only AI readers have tried it.

1. Sealed sandbox: every demo check says SEALED, with each control arriving.
2. Open sandbox: the report names the open route.
3. A route opened mid-run: the tripwire fires and the kill switch stops the sandbox, with the time recorded.
4. Someone who is not technical can read the report and say what was found.

## Honest limits

- It shows only that its own test messages could not get out by the tested routes, at the tested times. It cannot prove that no route exists.
- The first version covers Docker sandboxes only.
- In the first demo the Witness (the listener) runs on the operator's own machine. That proves the method, not protection against the public internet. A public Witness comes later.
- It does not test whether a sandbox can be broken out of.
- It has not been independently tested, audited or used by anyone yet.

## Who is behind it

Kaiser Mace, working independently, with over 30 years in IT.

S.H.I.E.L.D was designed, directed and checked by Kaiser Mace and built with AI coding tools. Its security review and blind checks were also done by AI tools he directed. No person or firm outside the project has reviewed it.

- **Networks:** Technical Director and solutions architect at Connx Ltd (2017 to 2023), where he designed the company's SD-WAN solution. Cisco CCNP, CCNA and Oracle SD-WAN certified.
- **Data leaving where it should not:** at Teign Housing (2023 to 2026) he led the Microsoft 365 Copilot rollout and ran its Purview controls, including data loss prevention and insider risk, and monitored exfiltration events.
- **AI agent behaviour:** founder and principal consultant at Harrowtech.ai (April 2026 to present), building AI agents and testing how they behave, including canary token traps that detect unauthorised reads of secret files.

Contact: [kaisermace@hotmail.com](mailto:kaisermace@hotmail.com), or open an issue on this repository.

## A public good

S.H.I.E.L.D is open source under the MIT licence, so any lab, evaluator or researcher can use, inspect and improve it.
