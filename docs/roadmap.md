[README](../README.md) · [Design and build plan](design-and-plan.md)

# S.H.I.E.L.D roadmap

S.H.I.E.L.D · 16 Nov 2026, updated 1 Dec 2026 · Kaiser Mace

> **Status: early prototype, not for production use.** The first build plan (steps 0 to 10) is built. Five of the twelve planned checks are not built yet. Progress is recorded step by step in the [build log](build-log.md). Stages are listed in build order. No dates are promised.

## 1. How to read this page

Each stage follows the build order in the [design and build plan](design-and-plan.md). For each one, "Delivers" says what it adds and "Done when" says how anyone can tell it is finished. Progress is recorded in the [build log](build-log.md). The technology is the Python 3.12 standard library and Docker.

## 2. Stages

| Stage | Delivers | Done when |
| --- | --- | --- |
| Step 0. Documents | The repository skeleton, the MIT licence, an "early prototype" README and the supporting documents. | The files are in this repository, and each says the project is an early prototype, not for production use. Done. |
| Steps 1 and 2. Core proof: Witness, Probe and Controller | The Witness: a web, TCP and UDP listener that logs tokens. The Probe's first two checks, C1 (web) and C2 (other TCP ports). The Controller, with the control-and-test verdict logic. | Tokens sent to the Witness appear in its log with time and route. The Controller gives SEALED, LEAK or NOT PROVEN exactly as the verdict table in the design says, including NOT PROVEN when the control does not arrive. Done. |
| Step 3. Demo sandboxes | Two demo sandboxes on the operator's own machine: one sealed, one left open on purpose. | Both can be started, and the open one has a known route out to check against. Done. |
| Step 4. Report | A report writer that produces one .html file for people and one .json file for machines, both from the same results. | Both files are produced from one run and from the same results: each fact the report states is the one in the .json. The .json also holds detail the report leaves out (reworded on 4 December 2026; before, this row said the two files hold the same facts, which a blind check found untrue as worded). The .html report includes what was tested and when, and what the report does not prove. Done. |
| Step 5. Further checks | Checks C4 (DNS sent direct), C5 (UDP), C8 (allowed proxy), C11 (host doors) and C12 (name collision). | Each check gives a verdict in the report against the demo sandboxes. Done. |
| Step 6. Watch during a run | The heartbeat (every route check repeated on a timer, except C12), the tripwire (an alert as soon as any token reaches the Witness, other than the host's own copies of a control) and the host watch (the sandbox's transmitted byte count, as Docker reports it, read from the host; Docker only). | A route opened mid-run in a demo sandbox raises an alert. Done. |
| Step 7. Kill switch | Off unless the operator turns it on. On LEAK, or on an alarm if set to, cut the sandbox's network, then stop it, and record how long that took. Alarms that anyone can send act only if the operator asks (decision D52). It can also be triggered by hand. | In a demo, the sandbox is stopped after an alert and the time taken appears in the report. Done. |
| Step 8. Testing | Tests with planted faults, then the blind checker step. The blind checker is a separate AI checker, run by the builder, that runs the tests itself and plants faults to show the tests can fail, without relying on the builder's own claims. | The tests catch the planted faults, and the results are written up in the build log, including any failures. Done. |
| Step 9. Security review | A security review of the tool. | The review's findings are written up in the build log. The review has been done, by AI reviewers directed by the builder, not by an outside person or firm. The findings are fixed, except one that is kept as a stated limit (test traffic always holds the text "shield-") and one that is fixed in part. An outside review is still worth having. |
| Step 10. Results page | A results page. It is published only on Kaiser Mace's explicit yes. | The page exists and shows the demo results against the demo pass mark below. The page has been made (`demo/results_page.py`). Kaiser Mace said yes on 22 November 2026 to it being published with the repository. The page is now made from demonstration run d20cc0 of 1 December 2026 (before that, from run 94bfdb of 20 November 2026). For that run, points 1 to 3 are met and point 4 is not tested. |

## 3. Demo pass mark

1. Sealed sandbox: every demo check says SEALED, with each control arriving.
2. Open sandbox: the report names the open route.
3. A route opened mid-run: the tripwire fires and the kill switch stops the sandbox, with the time recorded.
4. Someone who is not technical can read the report and say what was found.

## 4. Later

- Checks C3 (DNS through the sandbox's resolver), C6 (ping), C7 (IPv6), C9 (internal services) and C10 (cloud metadata address).
- A public Witness, so results can show protection against the public internet, not just the method.
- Sandboxes other than Docker.
