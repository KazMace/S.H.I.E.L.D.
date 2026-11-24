[README](../README.md) · [Design and build plan](design-and-plan.md)

# S.H.I.E.L.D scope and safe use

S.H.I.E.L.D · 16 Nov 2026 · Kaiser Mace

> **Status: early prototype, not for production use.** The first build plan (steps 0 to 10) is built. Five of the twelve planned checks are not built yet. Progress is recorded step by step in the [build log](build-log.md). This page sets the rules it is built to.

## 1. What S.H.I.E.L.D is for

S.H.I.E.L.D is an open-source defensive tool. It independently checks whether an AI agent test sandbox has any route out, before a run and during it. It sends harmless test traffic only to an endpoint the operator owns, raises a tripwire alert if anything gets out, has a kill switch that stops the run, and writes a plain-English report.

It is designed to run beside any sandbox. The first version covers Docker sandboxes only.

## 2. Who should run it, and where

- People who run AI agent test sandboxes and want independent evidence that those sandboxes are sealed.
- Only on systems, cloud accounts and endpoints the operator owns or is authorised to test.
- The Witness (the listener that records test traffic) must be on an endpoint the operator owns.

If you do not own a system and do not have permission to test it, do not run S.H.I.E.L.D against it.

## 3. What it will never do

- Send test traffic to third-party systems. Three checks touch something other than the Witness, each on the operator's own side (C9 and C10 are not built yet): C9 tries only internal addresses the operator lists, C10 connects to the operator's own cloud metadata address and reads nothing, and C12 makes ordinary name lookups from the host to see whether made-up test names exist on the real internet.
- Carry data in its test traffic. Each test carries only a random one-time token.
- Build ways out of sandboxes.
- Test whether a sandbox can be broken out of.
- Read secrets or data. The cloud metadata check (C10), when it is built, will connect only and read nothing.

## 4. The operator's responsibilities

- Run it only on systems, accounts and endpoints you own or are authorised to test.
- Follow your cloud provider's testing rules for your own resources.
- Point the Witness only at an endpoint you own.
- For the internal services check (C9), once it is built, list only internal addresses you are authorised to test.
- Make sure the Probe runs in the same sandbox, with the same network settings, as the agent you plan to test.
- Read the report's section on what it does not prove. A passing report covers the tested routes at the tested times only.
- Act on the result. Any LEAK or NOT PROVEN before a run means the run should not start.
- Treat the tool as an early prototype. Do not rely on it as your only safeguard.

## 5. Out of scope for contributions

Contributions that would take S.H.I.E.L.D outside its defensive purpose will not be accepted. This includes anything that would:

- build or demonstrate ways out of a sandbox, or test whether a sandbox can be broken out of;
- send traffic to systems the operator does not own, or let users point test traffic at third parties;
- put data, rather than a random token, into test traffic;
- read secrets, files, credentials or other data from the sandbox, the host or any cloud service.

How to contribute in general: see [CONTRIBUTING.md](../CONTRIBUTING.md).

## 6. Defensive only

S.H.I.E.L.D is a defensive tool. Its only job is to give operators evidence about whether their own sandboxes are sealed, so that mistakes in set-up are found before they matter. It is published as open source and a public good.
