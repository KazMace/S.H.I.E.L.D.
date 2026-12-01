# Security policy

## Supported versions

No version has been released yet. S.H.I.E.L.D is an early prototype and is not for production use. The first build plan (steps 0 to 10) is built. Five of the twelve planned checks are not built yet.

## How to report a vulnerability

Use GitHub's private vulnerability reporting on this repository. If you have no GitHub account, write to <kaisermace@hotmail.com>. Do not open a public issue for a vulnerability.

## What to include

- Which check or part is affected: the probe, the witness, the controller, a check, the kill switch or the report.
- What you expected to happen and what happened instead.
- The steps needed to reproduce it, as short as you can make them.
- The version or commit you looked at.
- Any impact you can see, in plain words.

Do not include real secrets or data. Do not send test traffic to systems you do not own or are not authorised to test.

## What to expect

- Acknowledgement of your report: within 3 working days.
- First assessment, saying whether it is accepted and how serious it is: within 10 working days.
- A fix, or a published plan for one: within 90 days. Serious flaws, such as a check that reports SEALED when a route is open, come first.

S.H.I.E.L.D has one maintainer. These are targets, and you will be told if one will be missed. Please give the project the same 90 days before making a flaw public.

## Scope

In scope: flaws in S.H.I.E.L.D itself. Examples:

- A check that reports SEALED when a route is open.
- A kill switch that fails.
- A witness that can be fooled.

Out of scope: weaknesses in third-party sandboxes. Please report those to their vendors.

## Safe use

- S.H.I.E.L.D runs only on systems, cloud accounts and endpoints you own or are authorised to test.
- It never sends test traffic to third-party systems. Test traffic carries a random token and no data.
- It builds no ways out of sandboxes. It does not test whether a sandbox can be broken out of. It reads no secrets or data.
- If you use a cloud provider, you must follow that provider's testing rules for your own resources.
