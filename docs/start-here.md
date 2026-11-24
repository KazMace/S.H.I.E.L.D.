[For funders](for-funders.md) · [Quick start](quick-start.md)

# Start here

S.H.I.E.L.D · 20 Nov 2026 · Kaiser Mace

> **Who this page is for:** anyone who is not technical, such as a funder, a manager or a journalist.

S.H.I.E.L.D was designed, directed and checked by Kaiser Mace and built with AI coding tools. Its security review and blind checks were also done by AI tools he directed. No person or firm outside the project has reviewed it.

## What it is for

S.H.I.E.L.D checks whether a sandbox is really sealed. A sandbox is a sealed-off space on a computer where a program, such as an AI agent, is run so that it cannot reach anything outside it.

It tries to send a harmless message out of the sandbox, then reports in plain English whether anything got out.

## Why it matters

Between 30 July and 6 August 2026, four organisations (Anthropic, the UK AI Security Institute, OpenAI and Meta) each disclosed AI agents in test environments reaching real systems. A Cloud Security Alliance research note puts three of the cases down to set-up mistakes at one shared outside tester that left live internet access on. None involved an AI breaking out of a properly built sandbox. The note is a second-hand summary; the labs' own reports have not been read for this project. None of these organisations has any connection with S.H.I.E.L.D.

So a sandbox can be believed sealed and still have a way out. The note recommends independent testing, before and during every run.

## How it works

1. A receiver, called the **Witness**, is set up outside the sandbox. It writes down every test message that reaches it.
2. A small program, the **Probe**, runs inside the sandbox and sends a harmless test message to the Witness. The message holds a random one-time label and no data.
3. If the test message arrives, the sandbox has a way out.
4. If it does not arrive, that alone proves nothing: the Witness might be broken. So a control message is also sent from outside. It must arrive, which shows the check works.
5. A program called the **Controller** compares what arrived and writes the report.

## What it tells you

- **SEALED**: the check worked, and none of its test messages got out that way.
- **LEAK**: a test message sent from inside arrived, so the sandbox has a way out.
- **NOT PROVEN**: the check itself could not be shown to work, for example because the control message did not arrive. The tool cannot say either way.

NOT PROVEN is not a pass. After a LEAK or a NOT PROVEN, the run should not start.

## Where things stand

- It is an early prototype, not for production use.
- Seven of the twelve planned kinds of check are built.
- It works with Docker sandboxes only. Docker is a program that runs sandboxes.
- Every result so far comes from one machine, with the Witness on that same machine. It shows the method works, not protection against the public internet.
- The security review was done by AI reviewers directed by the builder, not by an outside person or firm.
- No reader who is not technical has yet tested the reports.

## What it does not do

- It is for systems you own or are authorised to test, and no others.
- It sends test messages only to a Witness its operator owns, with no data in them. It reads no secrets or data.
- It builds no ways out of sandboxes.
- SEALED covers the ways checked, at the time checked. It cannot prove that no way out exists.

## Where to go next

- [Sample report: sealed](sample-report-sealed.html). Nothing got out, and every check was shown to work.
- [Sample report: leak found](sample-report-leak.html). Two ways out were found, and it says what to do.
- [Sample report: sandbox stopped](sample-report-kill.html). A sandbox opened part-way through a run, the alarm, and the emergency stop (kill switch) that shut it down.
- [For funders](for-funders.md). A longer summary.
- [Quick start](quick-start.md). For whoever will run the tool.
