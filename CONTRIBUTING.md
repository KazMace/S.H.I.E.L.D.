# Contributing to S.H.I.E.L.D

## Project status

S.H.I.E.L.D is an early prototype. It is not for production use. The first build plan (steps 0 to 10) is built. Five of the twelve planned checks are not built yet. Progress is recorded in [docs/build-log.md](docs/build-log.md).

Issues and comments on the design and the code are welcome now. For code changes, please open an issue first. The design is in [docs/design-and-plan.md](docs/design-and-plan.md).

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

Documents are Markdown (.md). The only .html files are pages the tool itself writes (the results page and the sample reports in `docs/`) and the proof list, `TESTING.html`.

## Code conventions

These apply to all code in this repository.

- Python 3.12.
- Standard library only.
- Run the tests with `python3 -m unittest discover -s tests` before you send a change.
- Some tests are skipped when what they need is missing, and a skipped test proves nothing. The tests that use real Docker containers need Docker and the pinned image named in `demo/run_demo.py`. Six tests need `unshare -rn` to work. Two tests need results files in `reports/`, which a fresh copy does not have until a run or the demonstration has been made. The same suite runs on GitHub on each push. Its first run, on 1 December 2026, ran 1,268 tests and skipped 9; its log does not name them. A pass there is not a pass of the skipped tests.

## Commits and pull requests

- Keep changes small.
- Include tests.
- Update [CHANGELOG.md](CHANGELOG.md).

## Licence of contributions

S.H.I.E.L.D is released under the MIT licence. By contributing, you agree that your contribution is released under the same licence.

## Code of conduct

Please read [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
