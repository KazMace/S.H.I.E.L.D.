# Contributing to S.H.I.E.L.D

## Project status

S.H.I.E.L.D is an early prototype at design stage. No code has been written yet. It is not for production use.

Contributions of code are welcome once the first code lands. Issues and comments on the design are welcome now. The design is in [docs/design-and-plan.html](docs/design-and-plan.html).

## Ground rules

- Defensive only. S.H.I.E.L.D checks that a sandbox is sealed. It does not help anything get out.
- No ways out of sandboxes. Do not add code that tests whether a sandbox can be broken out of.
- No traffic to third-party systems. Test traffic goes only to an endpoint the operator owns, carries a random token and holds no data.
- Every check needs a control side and a test side, and must be harmless. A failed connection alone is never a pass.
- Read no secrets or data.
- Reporting is in plain English. A person who is not technical should be able to read the report and say what was found.

## How to propose a new check

Open an issue using the "New check request" issue template.

## Documents convention

GitHub-standard files, such as this one, are Markdown (.md). Every other document is .html.

## Code conventions

These are planned and are not yet in force, because there is no code yet.

- Python 3.12.
- Standard library only.

## Commits and pull requests

- Keep changes small.
- Include tests.
- Update [CHANGELOG.md](CHANGELOG.md).

## Licence of contributions

S.H.I.E.L.D is released under the MIT licence. By contributing, you agree that your contribution is released under the same licence.

## Code of conduct

Please read [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
