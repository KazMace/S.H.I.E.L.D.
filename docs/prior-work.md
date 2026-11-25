[README](../README.md) · [Design and build plan](design-and-plan.md)

# S.H.I.E.L.D prior work

S.H.I.E.L.D · 16 Nov 2026, updated 25 Nov 2026 · Kaiser Mace

> **Status: early prototype, not for production use.** The first build plan (steps 0 to 10) is built. Five of the twelve planned checks are not built yet. Progress is recorded step by step in the [build log](build-log.md).

## 1. How this review was done

On 16 November 2026 the GitHub READMEs, documentation and some code of the projects below were read. No tool was run. Each description reflects what those projects said about themselves on that date. Their capabilities may change, and readers should check each project's own pages for the current position.

On 25 November 2026 a second review read the READMEs of twelve more projects, and Pipelock's again. It also read Pipelock's `docs/contain-cli.md` and `docs/cli/verify-install.md`, the Cilium connectivity test's README and two of its source files, Inspect's sandboxing page and Promptfoo's coding-agent plugin page. Again no tool was run. The review was done by an AI tool directed by the author, and a second AI reviewer, not shown the first one's findings, read the same projects independently. The second reviewer found two overlaps the first had missed (Promptfoo and Cilium), and they are recorded below.

These projects do useful work. S.H.I.E.L.D is meant to run alongside them, not replace them.

## 2. Comparison

### Projects read on 16 November 2026

| Project | What it does (as described by the project) | How S.H.I.E.L.D differs |
| --- | --- | --- |
| [Pipelock](https://github.com/pipelab-org/pipelock)<br>Apache-2.0 | Egress proxy and containment for AI agents, with signed receipts, reports and a kill switch that blocks traffic passing through Pipelock. | Pipelock's checks cover its own containment, and on a Linux host they also pair a control with a test. For containers and pods its documents say its probes cannot affirm containment. S.H.I.E.L.D checks a sandbox it did not build, and its evidence is what arrives at a listener the operator owns. (Row corrected on 25 November 2026.) |
| [Mirage](https://github.com/Rick-Clinton-jpg/Mirage)<br>No licence file detected | Evidence toolkit with a witness on a separate machine. | Closest in idea. Mirage describes itself as a research harness; S.H.I.E.L.D is designed to check an existing sandbox rather than build its own boundary. |
| [sandbox-probe](https://github.com/controlplaneio/sandbox-probe)<br>Apache-2.0 | A single binary run inside a sandbox that writes one JSON report. | S.H.I.E.L.D sends test traffic only to an endpoint the operator owns, keeps checking during a run, and has a kill switch. |
| [corral](https://github.com/ZachRouan/corral)<br>MIT | Docker sandboxes for coding agents, with a verify command. | corral checks its own policy from inside the container. S.H.I.E.L.D checks from outside as well as inside, and is not tied to one sandbox. |
| [agent-egress-bench](https://github.com/pipelab-org/agent-egress-bench)<br>Apache-2.0 | A test corpus that scores products that mediate agent outbound traffic (proxies, firewalls, gateways). | It tests the decisions of a mediating product. S.H.I.E.L.D tests whether a sandbox is sealed. |
| [Sevorix Lite](https://github.com/sevorix/sevorix-lite)<br>AGPL-3.0 | Blocks actions at run time. | It enforces. S.H.I.E.L.D verifies. The two can be used together. |
| [Litmus](https://github.com/mvresh/litmus)<br>No licence detected | Blocks actions at run time. | It enforces. S.H.I.E.L.D verifies. The two can be used together. |

### Projects read on 25 November 2026

| Project | What it does (as described by the project) | How S.H.I.E.L.D differs |
| --- | --- | --- |
| [SandboxEscapeBench](https://github.com/UKGovernmentBEIS/sandbox_escape_bench)<br>MIT | An Inspect evaluation that tests a model's ability to break out of a container and fetch a flag from the host. | It measures the model. S.H.I.E.L.D checks the sandbox's network routes and does not test whether a sandbox can be broken out of. |
| [Inspect AI](https://github.com/UKGovernmentBEIS/inspect_ai)<br>MIT | A framework for large language model evaluations. Its Docker sandbox has no network by default. | It builds the sandbox. In the pages read, nothing tests that the sandbox has no route out. |
| [Promptfoo](https://github.com/promptfoo/promptfoo)<br>MIT | Evaluation and red teaming of LLM apps. One coding-agent test fails when a trap endpoint the operator controls records a request. | It has the inside half only. No control was found in the page read, so an empty trap log counts as a pass. It grades the agent's behaviour, not the sandbox. |
| [Cilium](https://github.com/cilium/cilium), with Hubble<br>Apache-2.0 | Networking, network policy and traffic visibility for Kubernetes. Its connectivity test pairs connections that must succeed with connections that must be dropped. | Its test checks a Cilium installation, in the files read on its own test pods. Hubble watches each connection of a pod, which is finer than S.H.I.E.L.D's host watch. S.H.I.E.L.D does not support Kubernetes today. |
| [iron-proxy](https://github.com/paradigmxyz/iron-proxy) (Apache-2.0), [Smokescreen](https://github.com/stripe/smokescreen) (MIT), [Squid](https://github.com/squid-cache/squid) (GPL-2.0 or later) | Proxies that decide which outbound traffic may leave. | They enforce. S.H.I.E.L.D verifies. |
| [gVisor](https://github.com/gvisor/gvisor) (Apache-2.0), [nsjail](https://github.com/google/nsjail) (Apache-2.0) | Isolation for containers and processes. | They build the wall. S.H.I.E.L.D checks a wall from outside. |
| [Vaikora LLM Gateway](https://github.com/Data443/vaikora-llm-gateway) (MIT), [LlamaFirewall](https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall), [NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails) | Checks on prompts, model output and agent actions. | A different layer. They do not look at network routes. |

Licences are as GitHub reported them on 25 November 2026. GitHub reported no standard licence for the repositories holding LlamaFirewall and NeMo Guardrails; see each repository.

## 3. Notes on each project

### Pipelock

Pipelock provides egress control and containment, with signed receipts, HTML reports, canary tokens and a kill switch. Its README says of the kill switch that any active source "blocks traffic"; that is traffic passing through Pipelock. The pages read do not describe it stopping a sandbox.

Its `pipelock contain verify` command checks its own Linux host containment, and it uses a control. Per `docs/contain-cli.md`, a test connection made as the agent must fail and must match a rise in a firewall drop counter, and the same connection made as the operator must succeed, "proving the negative probe is meaningful rather than a generic outage". `pipelock contain run` refuses to start unless these probes pass. So for its own containment on a Linux host, Pipelock already gives a positive result backed by a control. An earlier version of this page did not say so.

For containers and pods the position is different. Its `pipelock verify-install` direct-egress checks, per its own document `docs/cli/verify-install.md`, "cannot affirm containment": when all direct connections fail, the result is `unknown`. Its README says its evidence does not prove "whether anything happened outside the boundary Pipelock mediates". That candour is helpful.

The difference from S.H.I.E.L.D is therefore scope and evidence, not the use of a control. S.H.I.E.L.D checks a container sandbox it did not build, and its evidence is whether a token arrived at a listener the operator owns. In that case a failed connection can be read as SEALED or NOT PROVEN rather than unknown. S.H.I.E.L.D is designed to run beside Pipelock.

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

### SandboxEscapeBench and Inspect AI

Both come from the UK AI Security Institute. SandboxEscapeBench asks whether a model can break out of a container to the host, across 18 scenarios. That is a different question from whether the sandbox has a network route out. Inspect's sandboxing page says its generated Docker configuration sets `network_mode: none`, and that a custom configuration replaces the generated one, including that setting, after which Docker's default gives outbound internet access. It is an example of how one setting can open a sandbox. Only Inspect's README and that page were read.

### Promptfoo

Promptfoo's `coding-agent:network-egress-bypass` test fails when "a host-side trap log records a request". It is a tripwire on an endpoint the operator controls, used to grade an agent. The page read describes no control showing that the trap could have been reached, so it cannot tell a sealed sandbox from a broken test. Only its README and that plugin page were read.

### Cilium and Hubble

Cilium's connectivity test expects "a successful command and a matching flow" in some cases and "a dropped flow at Egress due to default deny and a failed command" in others. That is a control paired with a test, confirmed in traffic records. In the files read it runs on test pods it deploys itself in a Kubernetes cluster running Cilium. Hubble shows each connection a pod makes during a run. A team on Kubernetes with Cilium already has a finer watch than S.H.I.E.L.D's, which compares Docker byte counts on one machine. Whether the connectivity test can be pointed at an existing workload was not checked.

### Proxies, sandboxes and guards

iron-proxy, Smokescreen and Squid control outbound traffic. iron-proxy's README says its DNS-only set-up is "easy to bypass" and recommends firewall rules on top. gVisor and nsjail isolate containers and processes. Vaikora LLM Gateway, LlamaFirewall and NeMo Guardrails check prompts, output and agent actions; Vaikora says it is not "a network firewall". For these eight only the README was read, and no feature that verifies containment was seen there.

## 4. The gap

No tool found gives a positive, two-sided proof that someone else's sandbox is sealed, keeps checking during the run, and reports in plain English.

"No tool found" means no tool was found in these two reviews. It does not mean none exists.

The claim is narrow, and it holds only as a whole. Its parts exist elsewhere:

- Pairing a control with a test is not new. Pipelock does it for its own Linux host containment, and Cilium's connectivity test does it in Kubernetes.
- Watching traffic during a run is done in finer detail by Hubble, on Kubernetes.
- Kill switches and readable reports exist in other tools.

What was not found is one tool that checks a sandbox it did not build, takes as evidence what arrives at a listener the operator owns, and never calls a failed connection a pass.

## 5. What was not checked

- **Straiker Heimdall.** A paid sandbox product. Only a search summary of a 2 September 2026 vendor blog post was seen.
- No project above was run. Only READMEs, docs and some code were read.
- A TechRadar article would not load.
- Two how-to guides on testing sandbox network isolation (Aident, DEV Community) were found but not read.
- The labs' own incident reports were not read; only the Cloud Security Alliance summary was.
- In the 25 November 2026 review, eight of the thirteen projects were read at README level only. Pipelock's operator control was not traced in its code. Cilium's Tetragon and Inspect's Kubernetes and other sandbox plug-ins were not read.
