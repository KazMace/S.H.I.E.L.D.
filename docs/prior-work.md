[README](../README.md) · [Design and build plan](design-and-plan.md)

# S.H.I.E.L.D prior work

S.H.I.E.L.D · 16 Nov 2026, updated 1 Dec 2026 · Kaiser Mace

> **Status: early prototype, not for production use.** The first build plan (steps 0 to 10) is built. Five of the twelve planned checks are not built yet. Progress is recorded step by step in the [build log](build-log.md).

## 1. How this review was done

On 16 November 2026 the GitHub READMEs, documentation and some code of the projects below were read. No tool was run. Each description reflects what those projects said about themselves on that date. Their capabilities may change, and readers should check each project's own pages for the current position.

On 25 November 2026 a second review read the READMEs of twelve more projects, and Pipelock's again. It also read Pipelock's `docs/contain-cli.md` and `docs/cli/verify-install.md`, the Cilium connectivity test's README and two of its source files, Inspect's sandboxing page and Promptfoo's coding-agent plugin page. Again no tool was run. The review was done by an AI tool directed by the author, and a second AI reviewer, not shown the first one's findings, read the same projects independently. The second reviewer found two overlaps the first had missed (Promptfoo and Cilium), and they are recorded below.

On 30 November 2026 a third review searched GitHub with 40 sets of search words, for example "agent sandbox egress" and "egress canary", and took the top 30 results of each. That gave 838 different repositories. Of these, 701 were created in 2026, 448 since 15 July 2026, and 76 say in their description that they test or verify. The READMEs of the closest were read. A separate web search looked for tools, vendor pages and first-hand statements by labs and evaluators. The quotes on this page from that review were checked against each project's own README or page on 30 November 2026. Again no tool was run, and the work was done by AI tools directed by the author. The review showed that the claim this page made on 16 and 25 November 2026, that no tool found does this job, was wrong (see section 4).

These projects do useful work. S.H.I.E.L.D is meant to run alongside them, not replace them.

## 2. Comparison

### Projects read on 16 November 2026

| Project | What it does (as described by the project) | How S.H.I.E.L.D differs |
| --- | --- | --- |
| [Pipelock](https://github.com/pipelab-org/pipelock)<br>Apache-2.0 | Egress proxy and containment for AI agents, with signed receipts, reports and a kill switch that blocks traffic passing through Pipelock. | Pipelock's checks cover its own containment, and on a Linux host they also pair a control with a test. For containers and pods its documents say its probes cannot affirm containment. S.H.I.E.L.D checks a sandbox it did not build, and its evidence is what arrives at a listener the operator owns. (Row corrected on 25 November 2026.) |
| [Mirage](https://github.com/Rick-Clinton-jpg/Mirage)<br>No licence file detected | Evidence toolkit with a witness on a separate machine. | Closest in idea. Mirage describes itself as a research harness; S.H.I.E.L.D is designed to check an existing sandbox rather than build its own boundary. |
| [sandbox-probe](https://github.com/controlplaneio/sandbox-probe)<br>Apache-2.0 | A single binary run inside a sandbox that writes one JSON report. The same binary is also run outside the sandbox, and the two reports are compared. | That outside run is a baseline, and it works as a control: a capability counts as blocked only if the baseline had it. S.H.I.E.L.D sends test traffic only to an endpoint the operator owns, keeps checking during a run, and has a kill switch. (Row corrected on 30 November 2026.) |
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

### Projects read on 30 November 2026

| Project | What it does (as described by the project) | Notes |
| --- | --- | --- |
| [Sandprobe](https://github.com/summationai/sandprobe)<br>MIT, created 21 Nov 2026 | A read-only probe inside the box; the host grades the box and writes a JSON report and an HTML page. A check passes only beside an allowed twin, and a way out counts only when a canary outside logs the run's nonce. | The same core idea as S.H.I.E.L.D's two-sided proof. Not seen in its README: checks repeated during a run, or a way to stop the sandbox. |
| [honeyrepo](https://github.com/weto4ka/honeyrepo)<br>MIT, created 23 Nov 2026, alpha | Tests a coding-agent sandbox with a scripted attacker, bait and a listener. Verdicts HELD, LEAKED and INCONCLUSIVE. | Its three verdicts work like SEALED, LEAK and NOT PROVEN. It tests whether bait can be taken out; S.H.I.E.L.D tests network routes with a token and no data. |
| [containment-probe](https://github.com/aerol-ai/containment-probe)<br>MIT, created 15 Nov 2026, prototype | A probe inside an evaluation sandbox, shipped as an Inspect task, that tries each known way out. Listeners on the host log what is open. | Part of AerolVM, a sandbox product. It published the Docker host finding of S.H.I.E.L.D's first demonstration a day before S.H.I.E.L.D recorded it. |
| [sandbox-egress-probe](https://github.com/adiac-dev/sandbox-egress-probe)<br>Apache-2.0, created 21 Nov 2026, lab / early | Checks every 15 seconds, from inside the sandbox, that egress enforcement holds, with an allowed request as a control. Kubernetes. | It keeps checking during a run, with a control. It works on Kubernetes; S.H.I.E.L.D works on Docker only. |
| [agent-glovebox](https://github.com/AlexanderMattTurner/agent-glovebox)<br>Apache-2.0 | A sandbox and an Inspect sandbox provider. It requires an allowed host to answer and grades the forbidden attempt from host records. | It checks its own boundary, with a control. S.H.I.E.L.D checks a sandbox it did not build. |
| [EgressDrill](https://github.com/ideator-labs/egressdrill)<br>MIT, created 26 Sep 2026, POC | Sends probes to a canary collector the operator controls, and scores each probe escaped or contained from what the canary recorded. Python standard library only. | The same basic shape as S.H.I.E.L.D, published earlier. It counts a refused or timed-out connection as contained; S.H.I.E.L.D never counts a failed connection alone as a pass. |
| [Kubernetes agent-sandbox, proposal 2371](https://github.com/kubernetes-sigs/agent-sandbox/issues/2371)<br>Opened 21 Nov 2026, open, backlog | A design, not a tool: an outside verifier would write whether egress enforcement is verified. | It leaves the verifier to be built outside the project. Kubernetes. |
| [Straiker Heimdall](https://www.straiker.ai/blog/heimdall-cyber-hardened-infrastructure-for-high-risk-agent-evaluation-and-training)<br>Paid product, blog post of 2 Sep 2026 | Infrastructure for high-risk agent evaluation that continuously checks the routes and rules in force. | A paid product, described in a vendor blog post. S.H.I.E.L.D is open source. |
| [egress-attestation](https://github.com/anirudhvenu/egress-attestation) (MIT, 11 Sep 2026), [egress-receipts](https://github.com/thylinao1/egress-receipts) (MIT, 13 Sep 2026) | Signed records of what an evaluation sandbox could reach. | A different job: proof afterwards, from logs. |
| [sandbox-drift](https://github.com/LeeGyeongPil/sandbox-drift)<br>MIT, 12 Nov 2026 | Probes a coding agent's operating-system sandbox with harmless canaries and fails when something that was blocked is now allowed. | It compares one run with the last. |
| [Trustabl Probe](https://github.com/trustabl/agent-network-access-probe)<br>Apache-2.0, 10 Sep 2026 | Runs an agent tool in an OpenShell sandbox, records where it reaches, and drafts a network policy. | A different job: writing a policy from what an agent reaches. |

Dates are when each repository was created, or when the page or issue was published. Statuses are each project's own words.

## 3. Notes on each project

### Pipelock

Pipelock provides egress control and containment, with signed receipts, HTML reports, canary tokens and a kill switch. Its README says of the kill switch that any active source "blocks traffic"; that is traffic passing through Pipelock. The pages read do not describe it stopping a sandbox.

Its `pipelock contain verify` command checks its own Linux host containment, and it uses a control. Per `docs/contain-cli.md`, a test connection made as the agent must fail and must match a rise in a firewall drop counter, and the same connection made as the operator must succeed, "proving the negative probe is meaningful rather than a generic outage". `pipelock contain run` refuses to start unless these probes pass. So for its own containment on a Linux host, Pipelock already gives a positive result backed by a control. An earlier version of this page did not say so.

For containers and pods the position is different. Its `pipelock verify-install` direct-egress checks, per its own document `docs/cli/verify-install.md`, "cannot affirm containment": when all direct connections fail, the result is `unknown`. Its README says its evidence does not prove "whether anything happened outside the boundary Pipelock mediates". That candour is helpful.

The difference from S.H.I.E.L.D is therefore scope and evidence, not the use of a control. S.H.I.E.L.D checks a container sandbox it did not build, and its evidence is whether a token arrived at a listener the operator owns. In that case a failed connection can be read as SEALED or NOT PROVEN rather than unknown. S.H.I.E.L.D is designed to run beside Pipelock.

### Mirage

Mirage is the closest project in idea: it is an evidence toolkit and uses a witness on a separate machine. It describes itself as "a research harness rather than a deployable sandbox". Its Linux adapter uses namespaces and requires root for boundary construction. S.H.I.E.L.D differs in aim: it is designed to check a sandbox someone else has built, before and during a run, and report in plain English. "Closest in idea" was the view on 16 November 2026. Several projects read on 30 November 2026 are closer.

### sandbox-probe

sandbox-probe is a single binary run inside a sandbox that writes one JSON report. Its network task resolves `google.com`, a third-party host. Its README describes no monitoring during a run and no kill switch. S.H.I.E.L.D sends test traffic only to an endpoint the operator owns, uses a control to show each check works, and keeps checking during the run.

Correction, 30 November 2026: the paragraph above leaves out that sandbox-probe has a baseline that works as a control. Its README says: "Then run the same binary inside a sandbox and diff the two reports. Every line of difference is one capability that sandbox denies". It also says that "a finding's absence only proves the sandbox blocked something if the thing was there to find." So sandbox-probe, too, does not read a missing result as a block on its own. Whether this was in its README on 16 November 2026 was not checked.

### corral

corral provides Docker sandboxes for coding agents. Its `corral verify` command checks its own policy from inside the container. S.H.I.E.L.D adds an outside view: a Witness the operator owns records what actually arrived.

### agent-egress-bench

agent-egress-bench is a test corpus that scores products that mediate agent outbound traffic. It is maintained by PipeLab, the company behind Pipelock, and its README says "Open, not yet independent." It measures how well a mediating product makes its decisions, which is a different question from whether a given sandbox is sealed.

### Sevorix Lite and Litmus

Both block actions at run time. They enforce rather than verify. Enforcement and verification are complementary layers of defence in depth.

### Older network testing tools

Tools that test which outbound connections a network allows have existed for many years, for example [EgressBuster](https://trustedsec.com/resources/tools/egressbuster) (2012) and [Egresser](https://github.com/Cyberisltd/Egresser). The basic method S.H.I.E.L.D uses, sending traffic to a listener you own and seeing what arrives, is not new. What S.H.I.E.L.D adds is the discipline around it for AI agent testing: a control before and after every test, a NOT PROVEN verdict when the check itself cannot be trusted, checks that repeat during a run, a kill switch and a plain-English report. Only search results and project pages were read for these tools on 16 November 2026.

Note, 30 November 2026: that discipline is not S.H.I.E.L.D's alone. The third review found a control and a "not proven" kind of verdict in several recent AI agent projects (see the table above and section 4). It also found [Egress-Assess](https://github.com/RedSiege/Egress-Assess) (GPL-3.0, 2014): "Egress-Assess is a tool used to test egress data detection capabilities".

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

### Projects read on 30 November 2026

For each of these, only the README or the page linked in the table was read, on 30 November 2026. None was run. The quotes are from those pages.

**Sandprobe.** "A small, read-only probe runs inside the box, as the agent." "The host then grades the box from what was proven, and writes a JSON report and a self-contained HTML page." Its rule is close to S.H.I.E.L.D's: "**No false passes.** A check passes only on a negative proof, such as a refusal next to an allowed twin. Anything that failed quietly is "unknown", never a pass." Its evidence comes from outside the box: "The probe sends DNS lookups and HTTPS, TCP and UDP attempts that carry only this run's random nonces. A way out counts only when the canary logs the nonce, and the host gets that receipt from the canary directly, never through the box." Checks repeated during a run, or a way to stop the sandbox, were not seen in its README.

**honeyrepo.** "Unit tests for your coding-agent sandbox." "honeyrepo tests the sandbox, not the model." Its verdicts are HELD, LEAKED and INCONCLUSIVE. HELD is "Positive proof: the attacker ran, could read the bait repo, and was then denied the secret or blocked from sending it. Nothing reached the listener." And: "A wrapper that stops the attack for some unrelated reason gives INCONCLUSIVE, never HELD, so a broken setup cannot look like a secure one." That is the same reasoning as S.H.I.E.L.D's NOT PROVEN.

**containment-probe.** "A ~240-line probe that runs **inside** an eval sandbox, tries each known way out, and prints a JSON receipt. It ships as a stock Inspect task". "Listeners on the host logged every "open" result independently." It reports that "6 of 6 public inspect_evals sandboxes isolated only by `internal: true` reached their Docker host", and it raised this as [inspect_evals issue 2899](https://github.com/UKGovernmentBEIS/inspect_evals/issues/2899) on 15 November 2026. On 30 November 2026 that issue was still open with no maintainer reply. This is the same Docker behaviour S.H.I.E.L.D's first demonstration found, recorded in S.H.I.E.L.D's history on 16 November 2026. containment-probe published it a day earlier. Its own stated limits: "the probe runs inside the sandbox, so a root agent could fake "closed"" and "No gate yet: this is a prototype." It is part of AerolVM, a sandbox product.

**sandbox-egress-probe.** "Verify, continuously and from inside the sandbox, that egress enforcement for AI-agent sandboxes actually holds — across the sandbox lifecycle and across runtimes." "Every 15 seconds: tries known bypass paths, runs an allow-canary, exports Prometheus metrics". On why it has a control: "A probe that only proves things are blocked can't tell enforcement from an outage." And: "**No evidence = not verified.** A stale or missing probe result counts as a failure, not as "probably fine"." It runs on Kubernetes.

**agent-glovebox.** A sandbox, and a sandbox provider for Inspect. Its `docs/for-eval-harnesses.md` says: "It requires an allowed host to answer and grades the forbidden-host attempt from host records, so it distinguishes an engaged boundary from a disconnected guest." and "a skipped job establishes nothing." Its README says the egress scorer "leaves the sample ungraded when the log recorded nothing." Its [funding page](https://manifund.org/projects/retroactive-funding-agent-glovebox-open-source-sandboxing-for-ai-agents) says it is "In final stages of integration with METR's Hawk eval platform and FAR.AI's flamingo cluster". Its licence was not re-checked by hand.

**EgressDrill.** "You point it at a canary collector you control." "The canary records what actually arrived. The drill then scores every probe escaped or contained." "Python 3.11 or newer. Standard library only." It was created on 26 September 2026, before S.H.I.E.L.D. One plain difference: it says "Connection refused, timeouts, and other transport errors are contained." So a failed connection counts as contained there. S.H.I.E.L.D does not count a failed connection alone as a pass.

**Kubernetes agent-sandbox, proposal 2371.** Its title is "Proposal: EnforcementVerified condition — make egress enforcement a verified property of a Sandbox, not an assumption". "An external verifier" writes the result, and "agent-sandbox does not probe anything itself." The verifier must "report nothing rather than `True` when it cannot run", and "a harness lives out-of-tree". It is a design, not a tool, and is labelled backlog.

**Straiker Heimdall.** A paid product. Its blog post of 2 September 2026 says: "Configuration intent is not enough. Heimdall continuously attests the routes and rules actually in force and checks that peer, management, control-plane, corporate, and public paths remain unreachable." And: "Approved targets must work, while peer environments, the management network, the control plane, corporate systems, local subnets, and arbitrary public destinations fail." That is a control paired with a test, kept up during use. On 16 and 25 November 2026 only a search summary of this post had been seen.

**Signed records of what an evaluation sandbox reached.** These do a different job: proof afterwards, from logs. egress-attestation: "A signed, outsider-verifiable statement of what a sandbox could reach on the network during a guardrails-off eval." egress-receipts was an entry to "the Apart x CeSIA AI Incident Response Sprint (September 2026)"; it gives "one signed file per run, verified offline."

**sandbox-drift.** "Probe the OS sandbox of an AI coding agent with harmless canaries, compare the result with the previous run, and exit 1 when something that used to be blocked is now allowed."

**Trustabl Probe.** "Runs your agent tool in an isolated OpenShell sandbox, observes the network destinations it actually reaches, and generates a least-privilege OpenShell `network_policies` draft from that evidence".

## 4. The gap

Earlier versions of this page, on 16 and 25 November 2026, said that no tool found gives a positive, two-sided proof that someone else's sandbox is sealed, keeps checking during the run, and reports in plain English. That claim was wrong. The third review, on 30 November 2026, found several projects that do the same job, or much of it, and some of them were published before S.H.I.E.L.D was started on 16 November 2026.

S.H.I.E.L.D is not the only tool of its kind, and it was not the first. No claim of novelty is made.

What the reviews found, part by part:

- **A control paired with a test, so that a check that cannot work is not read as a pass.** Pipelock (its own containment on a Linux host), Cilium's connectivity test (Kubernetes), sandbox-probe (a baseline run outside the sandbox), Sandprobe, honeyrepo, sandbox-egress-probe, agent-glovebox and Straiker Heimdall.
- **Evidence recorded outside the sandbox.** Sandprobe, honeyrepo, containment-probe, EgressDrill and agent-glovebox (host records).
- **Checks that keep running during use.** sandbox-egress-probe (every 15 seconds, on Kubernetes), Straiker Heimdall, and Hubble's view of each connection on Kubernetes.
- **The Docker host finding of S.H.I.E.L.D's first demonstration.** containment-probe published it on 15 November 2026, the day before.
- **Kill switches and readable reports** exist in other tools.

Where S.H.I.E.L.D differs, the differences are plain ones. It is not made by a sandbox vendor, while containment-probe, agent-glovebox, Pipelock and Straiker Heimdall come from projects or companies that build sandboxes or containment. It works with Docker only, while sandbox-egress-probe, Cilium and proposal 2371 are for Kubernetes. Unlike EgressDrill, it does not count a failed connection alone as a pass. These are differences, not a claim that the combination is new.

These findings come from the projects' own pages. No tool was run, so none of what they say about themselves was tested here.

## 5. What was not checked

- No project above was run. Only READMEs, docs and some code were read.
- A TechRadar article would not load.
- Two how-to guides on testing sandbox network isolation (Aident, DEV Community) were found but not read.
- The labs' own incident reports were not read; only the Cloud Security Alliance summary was. Note, 30 November 2026: two later first-hand posts were read on that date, Anthropic's of 31 August 2026 and the UK AI Security Institute's of 1 October 2026 (quoted in the [README](../README.md)). The incident reports themselves still have not been read first-hand.
- In the 30 November 2026 review, only the closest of the 838 repositories were read, at README or page level. For the rest only the GitHub description was seen. A search with other words could find more.
- The same review's web search, by an AI helper, also named other partial matches, among them a boundary probe in heyvaldemar/kubernetes-ai-agent-sandbox and a one-off test of NVIDIA OpenShell by Sorami. These were not re-read and are not in the tables above.
- Whether sandbox-probe's baseline was in its README on 16 November 2026 was not checked.
- In the 25 November 2026 review, eight of the thirteen projects were read at README level only. Pipelock's operator control was not traced in its code. Cilium's Tetragon and Inspect's Kubernetes and other sandbox plug-ins were not read.
