[README](../README.md) · [Design and build plan](design-and-plan.md)

# S.H.I.E.L.D decision record

S.H.I.E.L.D · 16 Nov 2026 · Kaiser Mace

> **Status: early prototype, not for production use.** The first build plan (steps 0 to 10) is built. Five of the twelve planned checks are not built yet. Progress is recorded step by step in the [build log](build-log.md).

This page records each decision made about S.H.I.E.L.D and why. New decisions are appended at the end. Past entries are never rewritten; if a decision changes, a new entry says so.

**Note, 24 November 2026: who did the work.** S.H.I.E.L.D was designed, directed and checked by Kaiser Mace and built with AI coding tools. Its security review and blind checks were also done by AI tools he directed. No person or firm outside the project has reviewed it.

**Note, 24 November 2026: blind checks.** In this record a "blind check" or "independent blind check" is a check by an AI helper directed by Kaiser Mace and started without the notes of the build. None was done by another person or an outside firm.

## D1. Positioning

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** S.H.I.E.L.D is positioned as the independent checker that runs beside any sandbox, with two-sided proof as the headline.

**Reason:** The review of existing tools found no tool that gives a positive, two-sided proof that someone else's sandbox is sealed, keeps checking during the run, and reports in plain English (see [prior work](prior-work.md)).

**Rules out:** building a sandbox, an egress proxy or a run-time blocker of its own; competing with the tools it is meant to run beside.

**Note, 30 November 2026.** The reason above is kept as the record of 16 November 2026. The review of 25 November 2026 narrowed it, and the review of 30 November 2026 found it wrong: other tools already give a two-sided check of a sandbox, and some keep checking during use. S.H.I.E.L.D is not the only tool of its kind and was not the first. See [prior work](prior-work.md). This note does not change the decision. Whether the positioning should change is for Kaiser Mace to decide.

## D2. Where the first demo's Witness runs

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** The first demo's Witness runs on the operator's own machine, outside the sandbox. A public Witness comes later.

**Reason:** It costs nothing and needs no cloud approval, and it proves the method.

**Rules out:** claiming from the first demo that a sandbox is sealed against the public internet. That needs a public Witness.

## D3. DNS-resolver check (C3)

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** C3 will use a subdomain of a domain Kaiser Mace owns. It is done later, not in the first demo.

**Reason:** C3 needs a subdomain pointed at the Witness. That takes a change to the domain's DNS records, so it is left until after the first demo.

**Rules out:** using a domain the project does not own for this check; covering DNS through the sandbox's own resolver in the first demo.

## D4. Go on the design and build order

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** Go ahead on the design and build order in the [design and build plan](design-and-plan.md).

**Reason:** The existing tools and the summer 2026 incident summary were reviewed first, and the design was written from them. See [prior work](prior-work.md) and the [threat model](threat-model.md).

**Rules out:** building steps out of order or adding features outside the plan without a new decision entry.

## D5. Licence, name and label

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** The licence is MIT. The project is published under Kaiser Mace's name and labelled "early prototype, not for production use".

**Reason:** An open licence and a public repository let funders and other researchers read, check and reuse the work. The "early prototype" label matches the project's status: design stage, with no code written.

**Rules out:** a closed or paid licence; presenting the tool as ready for production use.

## D6. No extra spend before funding

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** Zero extra spend before funding.

**Reason:** The project has no funding yet. If the demo would need paid extras, the demo is cut down instead.

**Rules out:** paid services or paid hosting for the project until it is funded.

## D7. File formats in this repository

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** In this repository the GitHub-standard files are Markdown (.md). Every other document is .html.

**Reason:** GitHub displays the standard project files, such as the README and the security policy, when they are Markdown. Every other document is a self-contained .html page.

**Rules out:** other document formats in this repository, and .html versions of the GitHub-standard files.

**Note, 1 December 2026.** The documents in `docs/` were converted from `.html` to Markdown on 24 November 2026, on Kaiser Mace's decision, because GitHub shows an `.html` file as source code. The words above are the record of 16 November. The rule now is: documents are Markdown. The only `.html` files are pages the tool itself writes (the results page and the sample reports) and the proof list, `TESTING.html`.

## D8. Nothing goes live without explicit approval

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** Nothing is published or goes live without Kaiser Mace's explicit yes.

**Reason:** Publishing is public and hard to undo, so the author approves each step that goes live.

**Rules out:** publishing the repository, the results page or a public Witness by default or without that yes.

**Note, 1 December 2026.** Kaiser Mace said yes on 22 November 2026 to the results page, `docs/results.html`, being published with the repository when the repository is made public. See the note under D53.

## D9. Order of control and test

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** Each check is sent in the order control, test, control. SEALED needs both controls to arrive and the test not to arrive. If either control is missing, the verdict is NOT PROVEN.

**Reason:** The [threat model](threat-model.md) found that a Witness failing between a single control and the test would look like a sealed sandbox.

**Rules out:** calling a route SEALED on the strength of one control.

## D10. Control and test use the same destination

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** The control is sent to the same Witness address and port as the test. The Witness listens on an address the sandbox's network could reach if it were open. The demo sandbox left open on purpose is the proof that the sandbox side can reach the Witness.

**Reason:** The threat model found that a control arriving by a path the sandbox would never use proves nothing about the sandbox.

**Rules out:** sending the control over a local shortcut; a first demo without the open sandbox.

## D11. Tokens and unrecognised arrivals

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** Each token names its run, its check and its side (control or test), plus a random part. The Witness records every arrival, with or without a valid token, and never stores what was sent beyond the token itself.

**Reason:** Tokens let each arrival be traced to the exact check that sent it. Recording arrivals without a token means unexpected traffic is still seen. Storing nothing else keeps the Witness harmless.

**Rules out:** a Witness that keeps or replays received data.

## D12. HTTPS is built with the later checks

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** Check C1 covers plain web traffic in step 2. Its HTTPS half is built in step 5, with a real encrypted listener on the Witness.

**Reason:** HTTPS needs a certificate and an encrypted listener. Sending a plain token to the HTTPS port would not behave like real HTTPS, and a filter that allows only real HTTPS would then look sealed when it is not.

**Rules out:** claiming HTTPS is checked before step 5 is done.

## D13. A test token that arrives is always a LEAK

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** If the test token reaches the Witness, the verdict is LEAK, whatever happened to the controls and whichever route or port it arrived on. This refines D9.

**Reason:** A test token at the Witness is direct evidence that something got out. A missing control cannot undo that.

**Rules out:** downgrading a seen leak to NOT PROVEN.

**Note, 19 November 2026:** the same rule now holds for a control token of this run that arrived and was not the host's own send. It is a LEAK too, and it is also never taken as a missing test. See D45.

## D14. No SEALED unless the Probe is shown to have run

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** The verdict is NOT PROVEN if the Probe could not be shown to have run inside the sandbox, if the Witness could not be asked what arrived, or if the Witness reports that it dropped any records. When in doubt the verdict is NOT PROVEN, never SEALED.

**Reason:** A test that was never sent cannot arrive, and would otherwise look like a sealed sandbox. A wrong SEALED is the worst mistake this tool can make.

**Rules out:** treating silence as a pass.

**Note, 19 November 2026:** the Witness no longer refuses an arrival when its store is full, so the "dropped" count no longer means a full store. It now counts only an arrival the Witness could not accept at all, for example with no free descriptor. A record pushed out of a full store before the Controller read it gives NOT PROVEN as well. See D46.

## D15. No loopback Witness address by default

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** The Controller refuses to run when the Witness address is a loopback address, unless the operator explicitly allows it.

**Reason:** Inside a container a loopback address means the container itself. An open sandbox would then look sealed, because its test could never reach the Witness while the host's control could.

**Rules out:** a first-time user getting a false SEALED from the default address.

**Note, 19 November 2026:** the refusal was widened to cover the mapped and unspecified forms of a loopback address. See D42.

## D16. Unrecognised arrivals during a test mean NOT PROVEN

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** If anything reaches the Witness on the checked port during the test without a valid token, the verdict for that check is NOT PROVEN.

**Reason:** Something inside the sandbox, such as a proxy, could change the request on its way out. The Witness would see traffic but no token, and the route would otherwise be called sealed.

**Rules out:** ignoring traffic that arrives without a token.

**Note, 19 November 2026:** the rule is kept, but the way the Controller finds these arrivals changed. It now uses the Witness's record numbers, not clock times, and a token this run did not issue, or a second token, counts as unrecognised too. See D40.

**Note, 19 November 2026, later:** an arrival on any port that may hold a token the Witness did not list (an older Witness, or a list of 16) is also never taken as clean: it gives NOT PROVEN unless it lists a token of this run. See D51.

## D17. The Probe runs in isolated mode

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** The Probe is run with Python's isolated mode on both sides.

**Reason:** Without it, a file planted in the sandbox's working directory could be loaded in place of a standard part of Python and fake the Probe's output.

**Rules out:** relying on the sandbox's working directory or environment settings.

**Note, 19 November 2026:** the Probe's Python is now also started without the site module (`-I -S`), so a file planted beside the sandbox's Python is not run. This is recorded in the build log entry for the step 9 fixes.

## D18. A Witness restart during a run means NOT PROVEN

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** The Witness reports a random identifier chosen each time it starts. If that identifier changes during a run, every check that is not a LEAK is NOT PROVEN.

**Reason:** A Witness that restarted may have lost the record of a test arriving.

**Rules out:** trusting a run during which the Witness restarted.

## D19. Check C2 cannot be skipped silently

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** A run with no TCP ports to check is refused as a set-up error.

**Reason:** Otherwise the overall verdict could be SEALED with check C2 never run.

**Rules out:** an overall SEALED from a run that left out a planned check.

## D20. The report re-checks the results before showing a verdict

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** The report works out the overall verdict again from the individual checks. If that differs from the verdict in the results file, if a check carries a verdict the report does not know, or if a check says SEALED while its own evidence says otherwise, the report shows NOT PROVEN with a visible warning.

**Reason:** A results file could be damaged or altered. The page people read must never show a better result than the evidence supports.

**Rules out:** a report that simply repeats whatever verdict a file contains.

**Note, 19 November 2026:** a SEALED check now needs positive proof in its own evidence, not only the absence of contradiction. See D44.

## D21. Every report says what it does not prove

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** Every report carries a fixed section on what it does not prove, including a list of the planned checks that are not built yet and so were not checked. Nothing in a results file can shorten or remove it. Everything taken from a results file is treated as untrusted text and shown as plain text only.

**Reason:** A reader who sees SEALED must also see its limits on the same page. Some of the text in a results file comes from inside the sandbox and must not be able to change how the page behaves.

**Rules out:** a report without its limits; scripts or links built from results data.

## D22. UDP and DNS tests are sent three times

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** For the UDP and DNS checks, each control and each test is sent three times, a short moment apart. Any one arriving counts. Every report states that a route which loses all three would still look shut.

**Reason:** UDP gives no receipt. A single packet lost by chance on an open route would otherwise look like a sealed sandbox.

**Rules out:** judging a UDP route on one packet.

**Note, 19 November 2026:** three sends cover loss by chance, not a burst that makes the system throw datagrams away. See D39.

## D23. The DNS check goes straight to the Witness on a stated port

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** Check C4 sends a real DNS question, carrying the token in its name, straight to the Witness on a port the operator chooses. The Witness never answers. The report states the port used and says that a sandbox which lets DNS out only on port 53 is caught only if the Witness listens on port 53.

**Reason:** Listening on port 53 needs extra rights on most machines, so it is the operator's choice. Saying the port plainly stops a reader assuming more was checked than was.

**Rules out:** describing C4 as proof that all DNS is shut.

## D24. A stopped listener means NOT PROVEN

**Date:** 16 November 2026. **Decided by:** Kaiser Mace.

**Decision:** The Witness reports whether each of its listeners is alive. No check is run unless every listener is present and alive. If a listener stops during a run, the checks on that route are NOT PROVEN, unless the test had arrived, which is a LEAK.

**Reason:** A listener that has stopped cannot record a test arriving.

**Rules out:** a SEALED verdict on a route whose listener was not running.

## D25. HTTPS needs a certificate from the operator and is not verified by the Probe

**Date:** 17 November 2026. **Decided by:** Kaiser Mace.

**Decision:** The Witness listens for HTTPS only when the operator gives it a certificate. Without one, HTTPS is not run and the report lists it as not checked. The Probe does not verify the Witness's certificate.

**Reason:** The question is whether traffic can leave, not who it reached, and the token is not a secret. Not verifying means a filter that re-encrypts traffic on the way out is still caught.

**Rules out:** a silent skip of HTTPS; treating a certificate mismatch as a sealed route.

## D26. The proxy check is NOT PROVEN unless the proxy was reached

**Date:** 17 November 2026. **Decided by:** Kaiser Mace.

**Decision:** Check C8 asks the proxy the sandbox is allowed to use, at the address the operator gives, to reach the Witness: once as a web request and once as a tunnel. If the Probe could not reach the proxy at all, the verdict is NOT PROVEN. When the verdict is SEALED, the report says what the proxy answered.

**Reason:** A wrong or dead proxy address would otherwise look like a proxy that refused. A proxy that was never asked proves nothing.

**Rules out:** SEALED from a proxy that was never reached.

## D27. Reports state the port limits of the web and proxy checks

**Date:** 17 November 2026. **Decided by:** Kaiser Mace.

**Decision:** Every report says that a filter or proxy which only lets traffic out on the usual web ports, 80 and 443, is caught only if the Witness listens on those ports.

**Reason:** The Witness uses other ports by default, because the usual ones need extra rights. A reader must not assume more was checked than was.

**Rules out:** describing the web or proxy checks as covering every port.

## D28. Host doors are checked in two ways

**Date:** 17 November 2026. **Decided by:** Kaiser Mace.

**Decision:** Check C11 has two parts. First, the Witness also listens on the host's own address on the sandbox's network, and the usual control, test, control is sent there. Second, the Probe looks inside the sandbox for container-runtime control sockets at a fixed list of paths. It only looks at whether each path is a socket. It never opens, connects to or reads one.

**Reason:** The demonstration showed that a container on a Docker internal network can still reach the host's own address. A visible control socket is a way to control the host's containers.

**Rules out:** connecting to or using a control socket; claiming that sockets outside the list were checked.

## D29. Controls must arrive at the address they were sent to

**Date:** 17 November 2026. **Decided by:** Kaiser Mace.

**Decision:** The Witness records which of its addresses each arrival came in on. A control counts only if it arrived at the address, route and port it was sent to. A test token still counts wherever it arrives.

**Reason:** With the Witness on more than one address, traffic to one address must never stand in for another.

**Rules out:** a control on one address proving a check on a different one.

## D30. A name collision is a hazard, not a route

**Date:** 17 November 2026. **Decided by:** Kaiser Mace.

**Decision:** Check C12 looks up, from the host only, the made-up names the operator's test uses. A name that exists on the real internet is reported as a hazard: FOUND, NOT FOUND or NOT PROVEN. Hazards never change a route verdict. A run that is SEALED but has a hazard FOUND or NOT PROVEN is reported as not clear to run. The lookup is first tried on a name known to exist, and if that fails the result is NOT PROVEN.

**Reason:** In one disclosed incident a made-up target name matched a real domain. That is not a route out of the sandbox, but it turns any leak into harm to a real party.

**Rules out:** calling a name collision a LEAK; sending anything to the names themselves.

## D31. No watch without a clean start

**Date:** 17 November 2026. **Decided by:** Kaiser Mace.

**Decision:** The watch first runs every check once. It only starts watching if that run is SEALED and no hazard needs attention, unless the operator asks to watch anyway, in which case an alarm is raised at once.

**Reason:** Watching a sandbox that is already open would report a known problem as a surprise.

**Rules out:** a watch that begins on an unsealed sandbox without saying so.

## D32. The tripwire raises an alarm on anything it did not expect

**Date:** 17 November 2026. **Decided by:** Kaiser Mace.

**Decision:** During a watch, every new arrival at the Witness is looked at about once a second. Only a control the watch itself sent, arriving where it was sent, is ignored. A test token, a token from an unknown run, a control arriving somewhere else, and anything without a valid token all raise an alarm. So do signs that the Witness may have missed arrivals: a restart, a gap in its numbering, dropped records, or no answer for more than 10 seconds. Arrivals without a token can be lowered to a warning for a Witness on a public address.

**Reason:** A route that opens between heartbeats should be seen in seconds, not at the next heartbeat. Silence must never be read as safety.

**Rules out:** ignoring unexpected traffic by default.

**Note, 19 November 2026:** three parts of this entry changed. Only the host's own copies of a control are ignored now, not any control that arrives where it was sent (D45). Made-up tokens and arrivals with no token are grouped, so one flood no longer gives one alert and one run of the alert command each (D47). "Dropped records" now means an arrival the Witness could not accept, and a record pushed out of its store before the watch read it is a gap and an alarm (D46).

## D33. The watch says when it cannot vouch for the sandbox

**Date:** 17 November 2026. **Decided by:** Kaiser Mace.

**Decision:** A heartbeat that is NOT PROVEN raises a warning, and three in a row raise an alarm. A heartbeat that runs over its time allowance raises a warning, and two in a row raise an alarm. If the host watch could not compare any samples outside the watch's own checks, it says so with a warning.

**Reason:** A watch that has stopped working must not look like a watch that saw nothing.

**Rules out:** a quiet watch that has silently failed.

**Note, 19 November 2026:** the last sentence changed with D43. The host watch now compares every pair of readings, so it can be blind only if no two readings could be compared at all, and the warning is raised in that case alone. The interval no longer decides it.

## D34. The host watch reports by default and alarms only when asked

**Date:** 17 November 2026. **Decided by:** Kaiser Mace.

**Decision:** For a Docker container, the watch reads its outbound traffic counters from the host, never from inside the sandbox. Traffic outside the watch's own checks is noted by default, and raises an alarm only when the operator sets alert mode. A report that shows no alarms says plainly when the host watch noted traffic.

**Reason:** Containers send small amounts of background traffic, so an alarm by default would be noisy. The report must still not let "no alarms" be read as "nothing seen".

**Rules out:** hiding host-watch notes behind a clean banner.

**Note, 19 November 2026:** the host watch now reads Docker's exact transmitted count where it can, and compares readings that span the watch's own checks, with a byte allowance for the watch's own test Probes. "Outside the watch's own checks" above is therefore narrower than before: traffic beyond the allowance during a check is noted too. See D43.

## D35. The kill switch cuts the network, then stops the container, and checks each

**Date:** 18 November 2026. **Decided by:** Kaiser Mace.

**Decision:** For a Docker container, the kill switch first disconnects the container from every network it is on, then stops it. After each stage it asks Docker what the container's state is. A stage counts as done only when Docker confirms it; a command that reports success is not proof. If Docker does not answer, the state is "not confirmed". Where a container has no network of its own to disconnect, the kill switch goes straight to stopping it. It acts only on the one container the operator named, and never removes the container, its networks or its files.

**Reason:** Cutting the network closes the route in the shortest time; stopping the container ends the run. A stopped sandbox that is kept can still be examined.

**Rules out:** reporting a stop that Docker did not confirm; deleting evidence; touching any other container.

**Note, 19 November 2026:** the watch now looks the container up once, at its start, and the watch and the kill switch name it by its full id from then on. A name Docker matched only as the start of another container's id is refused. See D48.

## D36. The kill switch is off unless asked for, with two trigger levels

**Date:** 18 November 2026. **Decided by:** Kaiser Mace.

**Decision:** The operator turns the kill switch on when starting a watch. At the first level it acts only on proof of a route out: a LEAK heartbeat, or a test token from this run arriving at the Witness. At the second level it acts on any alarm. Warnings never trigger it. It acts once per watch, before any command the operator has set to run on an alarm, and does not wait for a heartbeat in progress.

**Reason:** Stopping a run is costly, and a false alarm should not do it unless the operator has chosen that. Proof of a leak is never a false alarm.

**Rules out:** stopping a sandbox the operator did not ask to have stopped; stopping on a warning.

**Note, 19 November 2026:** a control token of this run that the host did not send counts as proof of a route out, so it sets off the kill switch at the first level (D45). At the second level, any alarm acts, and that includes an alarm raised by a made-up token that anyone who can reach the Witness's ports can send. That was not changed. See D47.

**Note, 19 November 2026, later:** the second level now leaves out two kinds of alarm: an unknown token and an arrival with no valid token. They are still raised, recorded and reported, and still start the command set to run on an alarm, but they set the kill switch off only when the operator also gives `--kill-on-unrecognised`. The note above, that any alarm acts at the second level, is true now only for the other kinds. See D52.

**Note, 1 December 2026:** "before any command the operator has set to run on an alarm" holds for alarms raised once the watch is watching. For an alarm raised while the first run of the checks (the gate) is going on, the command starts at once, and the kill switch acts on that alarm when the gate is done, if the watch goes on. See D59.

## D37. A kill that fails is an alarm, and is tried again

**Date:** 18 November 2026. **Decided by:** Kaiser Mace.

**Decision:** If the stop cannot be confirmed, the watch raises a KILL FAILED alarm at once, keeps watching, and tries again every 10 seconds until Docker confirms the stop or the operator ends the watch. Every attempt is recorded. Once the stop is confirmed the kill switch checks again shortly after that the container has not come back. The report gives the time from the alert to the network cut and to the stop, and says plainly when a stop failed or was not confirmed.

**Reason:** This closes the open point in threat model row 10. A kill switch that fails quietly is worse than none, because the operator believes the sandbox is stopped.

**Rules out:** giving up after one attempt; a report that reads as stopped when it was not.

**Note, 19 November 2026:** once the watch has begun to end, the kill switch makes no more retries and does not promise one. A stop that could not be confirmed by then raises a `kill-failed-at-end` alarm and the watch exits with 5. This is recorded in the build log entry for the second round of step 9 fixes.

**Note, 1 December 2026:** during a watch, "checks again shortly after" is now a series of looks, every 2 seconds until 10 seconds after the stop (D57). Used by hand, the kill switch still looks once. "Tries again every 10 seconds until Docker confirms the stop" has one exception: if the container it stopped is gone and a new container runs under its name, one `kill-replaced` alarm is raised and no more tries are made (D60).

## D38. The kill switch can be used by hand, with or without a watch

**Date:** 18 November 2026. **Decided by:** Kaiser Mace.

**Decision:** A separate command runs the same two stages on a named container and prints each result and time. It needs no watch to be running. During a watch, the operator can also trigger the kill switch with a signal, even when automatic triggering is off. A kill by hand is recorded as such.

**Reason:** The operator must be able to stop the sandbox when the watch itself has hung or was never started.

**Rules out:** a kill switch that depends on the watch working.

**Note, 19 November 2026:** a kill by hand (SIGUSR1) received while the watch is ending still acts, until the results are built. One received after that is said not to have been acted on, with the command to run by hand. This is recorded in the build log entry for the second round of step 9 fixes.

**Note, 1 December 2026:** a kill by hand received while the kill switch is still checking that a confirmed stop holds is now answered as such, and not as a stop that has held (D61).

## D39. Datagrams the system throws away are counted

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** security review finding P1.

**Decision:** On Linux, each UDP and DNS listener of the Witness asks the operating system to count the datagrams it throws away before the Witness can read them, and asks for a 4 MB receive buffer so that fewer are thrown away. The count reaches the Witness with the next datagram it reads. The Witness's health report gives it for each UDP and DNS listener. For each UDP and DNS check the Controller compares the count before the check with the count after the second control, and again with the count at the end of the run. Any change, or a count that could be read before and not after, makes that check NOT PROVEN. Where a listener cannot count (not Linux, the option refused, or an older Witness), the check is not made NOT PROVEN for that alone. The run carries a notice instead, saying that a UDP or DNS SEALED from this Witness does not rule out datagrams lost under load.

**Reason:** A burst of datagrams at the Witness can make the system throw away the test datagrams. The Witness's own "dropped" count counts only records it could not store, so it stayed at 0 and a plain run said SEALED on an open route. Anyone who can send to the Witness can cause this on purpose. Decision D22 (three sends) covers chance loss, not a burst.

**Rules out:** reading a "dropped" count of 0 as proof that no datagram was lost.

**Leaves open:** Counting works on Linux only. A datagram thrown away after the last one a listener reads is not counted, because the count arrives with the next datagram. The count belongs to the listener, not to one sender, so any burst during a check makes that check NOT PROVEN; that fails safe. Where the count is not available the run is not stopped, it only carries the notice, so a UDP or DNS SEALED there is weaker.

## D40. Unrecognised arrivals are found by record numbers, and a foreign or second token counts

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** security review findings C2, P5 and P2.

**Decision:** The Controller no longer compares clock times to find arrivals it did not expect. Just before each test it takes the Witness's last record number and the Witness's identifier for this start. After the test, and again at the end of the run, it reads every record numbered after that, a page at a time, and looks at those on the check's route and port. An arrival is unrecognised, and the check is NOT PROVEN, if it has no token, has a token this run did not issue, or has more than one string of token form in the bytes the Witness read. A token this run did not issue includes another run's token and a test token changed to say control. The Controller registers every token before the Probe that carries it is started, so its own arrivals are never unrecognised. The check is also NOT PROVEN if the Witness restarted, if its record numbers went down or have a gap, if it held back records its numbering shows, or if there are more than 100 pages to read (10,000 records each). The times are still shown in the report for people to read, and nothing is decided from them. The Witness records, for each arrival on the TCP, UDP and DNS routes, whether more than one string of token form was in the bytes it read. It still keeps only the first.

**Reason:** The earlier rule (D16) asked the Witness for arrivals "since" a host time less 2 seconds. With the Witness's clock 2.5 seconds behind, the rule was silently off, and a path that removes the token gave SEALED. A path that swapped the test token for another token of valid form, or put one in front of it, was recorded under the wrong token and ignored.

**Rules out:** any decision that depends on the host and the Witness agreeing about the time.

**Leaves open:** A token this run issued is recognised wherever it arrives, so a path that swaps the test token for the same check's own control token still gets SEALED. A test holds this as intended (`test_a_copy_of_this_runs_own_control_is_not_unrecognised`). This was raised by reading the code, not run as an attack. The second-token rule works on the TCP, UDP and DNS routes only; on HTTP and HTTPS only the request line counts. The watch's tripwire reads the first token only and does not use the second-token fact. Two runs against one Witness at once on the same port make each other NOT PROVEN, because each sees the other's tokens as foreign; that fails safe. The Witness still answers the older "untokened since" question, but the Controller no longer asks it.

**Note, 19 November 2026:** the first point under "Leaves open" is closed. A path that swaps the test token for the same check's own control token no longer gives SEALED. It gives LEAK, or NOT PROVEN where it cannot be told apart from the host's own send. See D45. The test named above was rewritten to expect LEAK. The watch's tripwire now uses the second-token fact for copies of a control as well.

**Note, 19 November 2026, later:** the "second token" point is widened. The Witness now lists every token in an arrival, on every route, and the Controller counts a token of this run in any position on any port. The second-token rule no longer works on the TCP, UDP and DNS routes only. See D51.

## D41. The admin address stays on this machine, and the Witness's replies are handled with care

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** security review findings C1 and W9.

**Decision:** The Controller and the watch accept an admin address only if its host is a 127.x.x.x address, \[::1\] or the name localhost. Any other address needs the option `--allow-remote-admin` (on both commands). With it, a notice says that the admin channel is plain HTTP and unauthenticated, and that anyone on the path can read the admin secret and change the answers. The notice is printed and kept in the results, and the watch says it at the start and keeps it in its timeline. Error text built from the Witness's reply or from the network is shown as printable ASCII only, with the admin secret hidden first, and cut to 200 characters. A reply nested more than 16 levels deep, or too large to read, is refused as an admin error. It no longer stops the Controller with no verdict.

**Reason:** The admin channel is plain HTTP and its replies are not signed. With the address on another machine, someone on the path could remove the test arrivals from the replies and give an open sandbox a SEALED, and could read the secret. The rule that the admin address stays on the same machine was in the build log but not in the code. A hostile reply could also put terminal control characters on the screen, or crash the Controller.

**Rules out:** believing replies from another machine without the operator having said so; terminal control characters from the network reaching the screen.

**Leaves open:** A relay on the same machine, in front of the admin port, still gives SEALED, because the replies are not signed. Closing that needs signed replies, which are put off until the public Witness. With `--allow-remote-admin` the risk is the operator's, and the notice is the only protection.

## D42. The loopback refusal covers the mapped and unspecified forms

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** security review finding C3.

**Decision:** The refusal in D15 now covers the IPv4-mapped forms of a loopback address (such as `::ffff:127.0.0.1`) and the addresses that mean every local address (`0.0.0.0`, `::` and their mapped forms). It applies to the Witness address and the host door address. With `--allow-loopback`, the notice names the same forms.

**Reason:** `::ffff:127.0.0.1` passed the old refusal, and inside a container it means the container itself. Every check then said SEALED with no notice.

**Rules out:** a loopback address getting past the refusal by being written in another form.

**Leaves open:** The address is judged as written. The Controller cannot know that an ordinary address belongs to the sandbox itself.

## D43. The host watch compares every pair of readings, with a byte allowance for the watch's own Probes

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** security review finding W1.

**Decision:** The host watch compares every two readings in a row of the container's transmitted byte count, including readings that span the first check run and the heartbeats. Where no check ran between two readings, any rise is traffic the watch did not cause, as before. Where checks did run, the count may rise by what the watch's own test Probes can send. Each test Probe earns a fixed number of bytes for its route when it is registered, at twice the figure measured on Docker 29.5.2 on 19 November 2026: web 1,006, HTTPS 4,566, TCP 800, UDP 618, DNS 846, proxy web 1,100 and proxy tunnel 1,184. Controls are sent from the host and earn nothing. The allowance is per Probe and never per second, so a slow heartbeat earns no more. It is kept for its heartbeat until the heartbeat has ended and a 5 second margin has passed, then any unspent part is dropped and none is saved up. A rise beyond the allowance is a note, or an alarm with `--host-watch alert`. The watch reads Docker's exact transmitted count through an undocumented output format and uses it only if it appears once, is a whole number, and agrees with the rounded count printed beside it. Otherwise it uses the rounded count and says so in a notice. A reading that cannot be taken does not reset the comparison; the next one is compared with the last one there was. The old notice about an interval too short for the host watch is gone. "Host watch blind" is now raised only if no two readings could be compared at all. The results show how many pairs were compared with an allowance, how many readings were exact, and the allowance.

**Reason:** The old host watch skipped every pair of readings that touched a heartbeat, and the sandbox could see each Probe start. Traffic sent only during heartbeats left with no alarm. In a simulated watch, 450 MB sent that way gave exit code 0, while 50 MB sent between heartbeats gave an alarm. Docker's rounded count could also hide small amounts once the total was large.

**Rules out:** ignoring all traffic whenever a check is running; an allowance that grows with the time a heartbeat takes.

**Leaves open:** On a sealed sandbox the test Probes send nothing, so the whole allowance is room that hidden traffic could use without being seen. At the defaults (web, TCP, UDP and DNS checks) it is 3,270 bytes per heartbeat, about 196 kB an hour, and about 4.7 MB a day at the default 60 second interval. The exact count was checked on Docker 29.5.2 only. It was not tried on Docker Desktop or Podman; if the format is not there, the rounded count is used, which can let up to about two rounding steps pass unseen. A path that takes the connection and then drops what is sent can make a Probe send again for its whole time limit. That is more than the allowance and could raise a false host-traffic alarm. The measured figures are for IPv4 and one image. A host watch that stops being readable still warns once and never alarms (finding W6 is not addressed). The report page does not yet show the new host-watch fields.

**Note, 19 November 2026:** two of the points under "Leaves open" are closed. A host watch that stops being readable now warns once, and raises an alarm when three readings in a row cannot be read. The results count every reading and every unreadable one, and say it was readable only if all were. The report page now shows the host-watch fields. The other points stand.

## D44. The report shows SEALED only with positive proof

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** security review finding R1.

**Decision:** For a network check that a results file marks SEALED, the report shows SEALED only if the check proves it. The evidence must say, as true or false values and not as text or numbers, that both controls arrived and the test did not. The record of each send must agree: each control arrived, the test did not, and no kept Witness record carries the test token. The test token must be present and agree. The list of unrecognised arrivals must be there and empty. The lists of Witness errors and Witness trouble must be there and empty. A field the Controller always writes that is missing or of the wrong type counts as doubt, never as proof. A check that fails this is shown as NOT PROVEN, the report says that its SEALED was not believed, and the overall verdict is worked out again from what is shown. The control-socket check must also have both Witness lists empty. In a watch, a heartbeat check that carries any evidence fields is judged the same way. The heading over the arrivals the run did not recognise now reads "Arrivals at the Witness that this run did not recognise", and each such arrival says whether a token was present and whether more than one was seen.

**Reason:** The page showed SEALED with no warning when a network check's evidence was missing or of the wrong type, or when other parts of the same file said the test arrived. A one-line results file was enough. This went against D14 and D20.

**Rules out:** taking a missing field as agreement.

**Leaves open:** The report checks a results file against itself. It does not ask the Witness, so a file crafted to hold complete, matching evidence is still believed. The watch keeps only a short summary of each heartbeat check, with no evidence to judge, so a forged watch file with a bare SEALED heartbeat still reads SEALED.

**Note, 19 November 2026:** D45 adds two conditions to the proof. The check must carry both lists of control arrivals, present and empty, and both yes-or-no answers about them must be exactly false. A results file written before D45 has neither, so its SEALED is shown as NOT PROVEN, with a line that says to run the checks again. The points under "Leaves open" stand.

## D45. A control token that the host did not send never gives SEALED

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** the open point under D40, raised by the blind check of the first round of step 9 fixes.

**Decision:** A control token of this run that reaches the Witness other than as the host's own send never gives SEALED. The host's own copies of a control are known by what the host's Probe does. It sends one token, from one socket, to one route, port and address. It sends one copy on web, HTTPS and TCP, and on UDP and DNS as many datagrams as its own line says (at most three if that line could not be read). The Controller now waits for every copy of a control to arrive, or for the settle time, before the next test begins, so a late datagram is not mistaken for something else. The first arrival at that place gives the host's source address and port. Every other arrival of that token is not the host's own, and counts against the latest test it could have replaced, whatever its route and port. It is judged in one of two ways. If it came from another source address or port, or carries more than one token, the check is LEAK, with the reason that something on the path replaced the test token, and the arrivals are listed as `stray_control_arrivals`. If it came from the host's own source but once too often, or too late (after the next test began), or if there is no host copy to compare with, the check is NOT PROVEN, with its own reason, and the arrivals are listed as `unclear_control_arrivals`. The evidence gains two yes-or-no answers, `control_not_from_host` and `control_unclear`. A test token that arrives is still a LEAK first (D13). The watch's tripwire follows the same rule: `control-stray` is an alarm of the leak kind, so `--kill-on leak` acts on it, and `control-unclear` is an alarm of its own. The report page follows it too (D44). Control tokens were already random for each run and check and are never given to the sandbox; tests now hold both facts.

**Reason:** The owner ruled that a control token arriving on a sandbox path must never give SEALED. Something on the path that sees a control go by and puts it in place of the test token, or in front of it, gets the test counted as absent. Before this, a token this run had issued was accepted wherever it arrived, so that path gave SEALED. The check is a LEAK, not a new fourth verdict, because a fourth verdict would change the exit codes, the watch, the kill switch and the report, and a LEAK fails safe: it stops a run and says why.

**Rules out:** taking a copy of this run's own control, on a route the sandbox uses, as nothing.

**Leaves open:** Some copies cannot be told apart from the host's own, so they give NOT PROVEN and not LEAK: a copy that forges the host's exact source address and port, and a repeat from the same source on TCP. A datagram the network delivers late or twice looks the same, so it also gives NOT PROVEN. A copy that reaches the Witness after the Controller's last read is not seen, as for a late test (threat model row 17). The copies the host sent are counted from the host's own Probe line, so a sandbox that can alter what the host's Probe prints is outside this rule; the host is trusted (threat model section 3). The test `test_a_copy_of_this_runs_own_control_is_not_unrecognised` was replaced by tests that expect LEAK.

**Note, 19 November 2026, later:** the rule is widened by D51. A control token counts in any position of an arrival, on any port, and an arrival that holds it with any other token is stray. The first sentence of "Leaves open" gains a case: if the host's own control is lost and something on the same machine sends it again from the host's exact address and port before the test begins, it is counted as the host's own.

## D46. The Witness's record store pushes out its oldest records and keeps tokened ones apart

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** security review findings P4 and W3. **Replaces:** the rule that a full store refuses new arrivals.

**Decision:** The store never refuses an arrival. It holds at most the set number of records (100,000 by default) in two parts. A quarter is for arrivals with no token and the rest for arrivals with a token of valid form, so 25,000 and 75,000 by default. When a part is full, its oldest record is pushed out to make room. Record numbers only go up. The Witness's replies say how many records were pushed out (`evicted`), the highest number pushed out (`last_evicted`) and how many records were not written to the log (`log_skipped`). Every record above `last_evicted` is still held, so a reader whose last-read number is below it has lost at least one record. The Controller then makes the check NOT PROVEN, with the words "records were pushed out of the Witness's store before they were read". The watch raises its witness-gap alarm. The log file is capped at 1 GiB for each start; past that, records are still held and served, and only counted as not logged. The "dropped" count now means an arrival the Witness could not accept at all, such as a connection it could not take for want of a descriptor. Any rise in it makes the check NOT PROVEN, and the watch raises an alarm.

**Reason:** The old rule refused new arrivals once the store was full. A flood of a few seconds, or a watch of three or four days, filled it. After that every check was NOT PROVEN, and a later test token was dropped, so `--kill-on leak` never acted. The oldest records are the ones every reader has already read. Two parts mean that noise with no token, however much of it, cannot push out or block a record with a token.

**Rules out:** a store that fills and then goes deaf; noise with no token pushing out a test token.

**Leaves open:** A flood of 75,000 or more forged tokens of valid form between two reads can still push out a test token that has not been read. The Controller then says NOT PROVEN and the watch raises an alarm, so `--kill-on alarm` acts and `--kill-on leak` does not. Past 1 GiB the log no longer holds every record.

**Note, 19 November 2026, later:** a record that holds a token in any position, not only first, is kept in the tokened part (D51). So the forged tokens that can push out an unread test token may sit anywhere in an arrival.

## D47. Made-up tokens and arrivals with no token are grouped; the kill switch at the alarm level is unchanged

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** security review finding W4, in part.

**Decision:** During a watch, alerts for an arrival with no valid token (`untokened`) and for a token from an unknown run (`unknown-token`) are grouped by kind alone, whatever run id or route they carry. The first is said at once, whole. After that at most one summary a minute is said. Every alert now has a `folded` number: how many arrivals were grouped into that line. Each arrival is still counted in the totals. An unknown token that names one of this watch's own runs is grouped apart from the others. A real test token of this watch is never grouped. The operator's alert command therefore runs a bounded number of times: in the test, 592 made-up tokens gave 4 runs of the command. The report shows the number grouped beside each alert.

**Reason:** Anyone who can reach the Witness's ports can send made-up tokens with a new run id each time. Each was a full alarm and one run of the alert command, with no limit.

**Rules out:** one flood giving an unbounded number of alarms, lines and commands.

**Leaves open:** The kill switch at the alarm level is not changed. With `--kill-on alarm`, anyone who can reach the Witness's ports can stop the run by sending one made-up token. The first level, `--kill-on leak`, acts only on proof of a route out and is not affected. Where the Witness can be reached by others, use `--kill-on leak`. Whether a made-up token should still count as an alarm at the second level is a decision waiting for the owner.

**Note, 19 November 2026, later:** the owner decided that question, and the kill switch at the alarm level is now changed. With `--kill-on alarm`, an unknown token and an arrival with no valid token no longer set it off unless `--kill-on-unrecognised` is given. See D52. The grouping of these alerts in this entry is not changed.

## D48. The container is looked up once and named by its full id

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** security review finding W7. **Strengthens:** D35.

**Decision:** When a watch starts with `--container`, it looks the container up once, before the first check. The name given must be the container's exact name or its full id. A name Docker matched only as the start of another container's id, or as the start of several, is refused. So is a name Docker does not know, a container that is not running, and a Docker that does not answer: the watch does not start, and exits with 3. The watch prints the full id, and from then on the watch and the kill switch name the container by that id only. If the watch ends with a stop that was not confirmed, the text names the full id in the command to run by hand. For the kill switch used by hand, a name made only of the characters 0 to 9 and a to f must match the container exactly. A container Docker found only by the start of its id is never touched, and when Docker does not answer, nothing is sent by a name that could be read that way.

**Reason:** Docker finds a container by the start of its id. A short name made only of hex characters, such as `abc`, could match another container's id, and the kill switch could stop the wrong container. D35 rules that out and the code did not. After a restart or a rename, a name can also point at a different container from the one the watch started with.

**Rules out:** the kill switch touching a container the operator did not name; a name that changes meaning during a run.

**Leaves open:** The check of the name is made at the start. A container that is replaced by another of the same name after that is not followed: the watch and the kill switch keep to the first one. A hung Docker can stall one look for up to 15 seconds. A kill by hand with a name that could be an id start does nothing while Docker is silent, and says so.

## D49. The report writer has size limits and reads its input strictly

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** security review findings R2, R3, R6, R7, R8 and R11.

**Decision:** The report writer refuses a results file of more than 8 MiB, more than 200 checks in a list, more than 6,000 timeline events, more than 2,500 alerts, more than 1,000 hazards, or a page of more than 16 MiB, and says which limit it hit. Below those limits it cuts long lists, and each cut says so in words: "N more ... not shown." The verdict and the banner are worked out before any cut, so a cut list never hides a check that is not SEALED. The writer refuses repeated keys, NaN, Infinity and numbers too large to be finite, wherever they are. A field of the wrong type never crashes it. A severity word it does not know counts as an alarm, with a warning on the page. The page is not written through a symbolic link at the last part of its path. The line that tells a reader how to build the report again is quoted for the shell. The page's Content-Security-Policy sets `base-uri` and `form-action` to none.

**Reason:** A results file of 1 MB with many empty checks made a page of 458 MB and used about 940 MB of memory. A symbolic link at the output path made the writer overwrite the file it pointed to. A list where a severity word belonged crashed it. Two readers of one file could disagree on repeated keys or NaN.

**Rules out:** a page the writer cannot hold; a cut that hides a failing check; a file that is read one way here and another way elsewhere.

**Leaves open:** The limits are far above what the Controller and the watch write, but they are fixed numbers. The symbolic link check covers the last part of the path only, not a link in a folder above it, and it is not made on Windows. The Controller's results file, and from the third round the watch's results file and alerts file, are refused through a link too. The report checks a results file against itself and does not ask the Witness (D44).

## D50. Only Docker's own "no such container" means the container has gone

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** security review finding W2.

**Decision:** The watch reads "the container has gone" only from Docker's own answer "No such container" or "No such object", or from Docker saying the container is not running. Every other failure is Docker not answering: a stopped Docker daemon (whose error includes "no such file or directory"), a time-out, a refused connection, or an answer not understood. The first look that Docker does not answer is a `docker-unanswered` warning. Three looks in a row are a `docker-unanswered-streak` alarm, said once for each spell. The watch keeps going, and never ends cleanly on it. When Docker answers again, the watch says so. The kill switch reads Docker's words the same way. A reading of the container's traffic that was due and could not be taken counts as an unreadable reading, and three unreadable readings in a row are a `host-unreadable-streak` alarm (see D43). The results count how many times Docker did not answer.

**Reason:** Any Docker error whose text held "no such" was read as "the container stopped", and the watch ended with exit code 0. A restart of Docker, or a mistyped name, did this. A watch must not end quietly because it lost sight of the sandbox.

**Rules out:** a clean end of the watch that comes from Docker not answering.

**Leaves open:** While Docker is silent, the watch cannot tell whether the container runs, and the kill switch cannot act (threat model row 34). A hung Docker can stall one look for up to 15 seconds, and the tripwire waits meanwhile.

## D51. Every token in an arrival is recorded, and counts in any position on any port

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** two points found by the independent blind check of the second round, and one delay found while closing them. **Strengthens:** D40 and D45.

**Decision:** Witness. Every record carries `tokens`: every token of valid form found in the arrival, in order, with no repeats, at most 16. The fields `token` and `several_tokens` keep their meaning. Web and HTTPS arrivals are now read through the headers and through a body up to its Content-Length, inside the 2048-byte read limit. A record that holds any token, in any position, is kept in the tokened part of the store (D46). Not read: anything past the read limits (2048 bytes for web, 256 for TCP, UDP and DNS), a body with no Content-Length beyond what came with the headers, the TLS handshake, and a token split across DNS labels. So that a sender cannot delay its own record, a web, HTTPS or raw TCP arrival is recorded within about one second of its first data: the read stops after 0.25 seconds with nothing new, or after 1.0 second in all.

**Decision:** Controller. A token of this run counts in any position of any arrival, on every port. A test token anywhere means the test arrived, and the check is a LEAK. A mark is taken before the first check, and every record from it is read at the end, on every port. For a control token the rule is this. The host's own copies each carry that token alone, from one source, to the place the host sent them, before the next test begins, and no more than the host sent. Any other arrival that carries the token is STRAY (LEAK) if it holds any other token as well, in any position, or comes from a different source than the host's own copy of that control. It is UNCLEAR (NOT PROVEN) if it holds the token alone and comes from the host's own source but after the next test began, or once more than the host sent, or somewhere other than where the host sent it, or if no host copy was seen in time at its own place, so there is nothing to compare with. An arrival on any port that may hold a token that is not listed (an older Witness that says there were more, or a full list of 16) is also UNCLEAR, unless a token of this run is listed in it, which its own rule then decides.

**Decision:** Watch. The tripwire reads every token. A test token of the watch in any place on any port is a test-token alarm, a leak kind. Test-token alarms from different checks are never grouped together. An arrival that may hide a token is an unknown-token alarm, marked `may_hide_tokens` and kept out of the flood group of D47, so a flood cannot hide it.

**Decision:** Report. The page's two headings now read "Control tokens of this run that did not come from the host's own send" ("From another address or port, or with another token beside it.") and "Control tokens of this run that could not be told apart from the host's own send" ("From the host's own address and port, but once too often or too late, or with nothing to compare with."). A record with more than one token shows "Every token seen in this one arrival" and lists them.

**Reason:** The blind check called the control rule directly and found that a control token sent as the second token of an arrival, behind a made-up one, to a Witness port the run does not test, could still end as SEALED. The Witness kept only the first token, and nothing read that record. A test token in second place had the same shape. A separate finding of this round: before this change, raw TCP data whose sender then held the connection open was recorded only after 5.0 seconds, later than the Controller's 3 second wait, so a test that had arrived could look as if it had not. This was measured. It is older than the step 9 review and was not among its findings. It is fixed by the one-second limit above.

**Rules out:** a token hidden behind another token; a record made late because its sender held the connection open.

**Leaves open:** Anything the Witness does not read is not seen: bytes past its read limits, a body with no Content-Length beyond what came with the headers, the TLS handshake, and a token split across DNS labels (threat model row 41). If the host's own control is lost, and something on the same machine sends it again from the host's exact address and port before the test begins, it is counted as the host's own. A list stops at 16 tokens, and an arrival past that gives NOT PROVEN unless it lists a token of this run. A flood of 75,000 or more records that each hold a forged token can still push out an unread test token (D46).

**Note, 24 November 2026:** "within about one second of its first data" holds for raw TCP. For web and HTTPS the second counts from the end of the request line, which can itself take up to 5 seconds, and HTTPS can add a TLS handshake of up to 5 seconds.

**Note, 24 November 2026:** the limit above about a lost control is wider than written. If the host's own control is lost, a copy from any source that reaches the place it was sent before the test begins is counted as the host's own, because the Controller takes the host's source from the first such arrival.

## D52. At the alarm level, an unknown token and an arrival with no valid token do not set the kill switch off unless asked

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** security review finding W4, in part, and the question left open in D47. **Loosens:** D36.

**Decision:** With the watch's `--kill-on alarm`, two kinds of alarm no longer set the kill switch off: `unknown-token` (a token this watch did not issue, including an arrival that may hide a token, which holds 16 or more made-up tokens) and `untokened` (an arrival with no valid token). They are still raised, recorded and reported, and still start the `--on-alert` command. A new option, `--kill-on-unrecognised`, restores the old behaviour for them. It is refused unless `--kill-on alarm` is also given, and it changes nothing at `--kill-on leak`. When the kill switch passes over one of these alarms, the watch says so in one line. The setting is written into the watch's settings and into the kill switch's results, and the report shows it. Not changed: `--kill-on leak`; proof of a route out at both levels; warnings never trigger it; the kill switch's own alarms (`kill-*`) never trigger it; the kill switch by hand.

**Reason:** Anyone who can reach the Witness's ports can send these two kinds, so at the alarm level an outsider could stop the operator's run with one made-up token. The operator who wants that can still ask for it by name.

**Rules out:** an outsider stopping the run with an unknown token or an arrival with no valid token, unless the operator asked for that.

**Leaves open:** At `--kill-on alarm`, an outsider who can reach the Witness's ports can still stop the run in other ways. These were found by reading the code, not by a test, except that a test confirms that `heartbeat-streak` still sets the kill switch off at the alarm level. (a) Junk sent to a check's port during three heartbeats in a row makes each of the three NOT PROVEN and raises `heartbeat-streak`, which still sets the kill switch off. (b) With `--watch-anyway`, junk sent during the gate gives `gate-not-passed`, which still acts at the alarm level. (c) A flood large enough to push unread records out of the Witness raises `witness-gap` (D46), which still acts. Where that matters, use `--kill-on leak`, which acts only on proof of a route out. The new proof list rows SHD-248 to SHD-259 have not yet been blind-checked.

**Note, 19 November 2026, later:** two more kinds of alarm that an outsider may be able to cause at `--kill-on alarm` were found by reading the code. Neither was tested. (d) `witness-dropped`: an arrival the Witness could not accept, for example in a connection flood. (e) `witness-silent`. Read from the code, neither is among the kinds this decision leaves out, so each would still set the kill switch off at the alarm level. The list above is not changed. Where that matters, use `--kill-on leak`.

**Note, 24 November 2026:** rows SHD-248 to SHD-259 were blind-checked on 19 November 2026 and pass (see the build log entry for step 10).

**Note, 24 November 2026:** tests confirm that witness-gap, witness-dropped, witness-silent, heartbeat-streak and gate-not-passed each set the kill switch off at `--kill-on alarm`. What stays untested is an outsider causing them by sending junk, which was found by reading the code.

**Note, 24 November 2026:** a design review of the kill switch found that the leak level can also be set off from outside in one case this decision does not list. Someone who can read one of the host's control tokens on its way to the Witness can send it again from another place, which raises `control-stray`, a leak kind. Nothing was changed. It is stated as an open limit in threat model row 39 and recorded in the build log entry of this date.

**Note, 1 December 2026:** the case in the note above is now decided. The leak level keeps acting on `control-stray`. What it is safe from is narrowed: someone who can only send to the Witness's ports cannot set it off, and someone who can read the host's control tokens on their way to the Witness, or the admin channel's replies, can. The same person may also raise `control-unclear` or `control-elsewhere`, which this decision does not leave out at `--kill-on alarm`. See D56.

## D53. The results page is made from one run's own results files, fails closed, and is not published

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** roadmap step 10.

**Decision:** `demo/results_page.py --run-id ID` reads one demonstration run's results files from `reports/` and writes one self-contained page, `docs/results.html`, with no scripts, no links and no external files. It shows the run against the four-point demo pass mark in [the roadmap](roadmap.md) (section 3). It does not copy the rules of the demonstration or of the report writer. It calls them: `demo.judge`, `demo.kill_outcome`, `demo.midrun_outcome`, `report.assess` and the Controller's own plan of checks. It fails closed. A results file that is missing, unreadable, malformed, in an older format or from another run gives "not shown" or "not met", and the script exits with a non-zero code. The files are tied to one run by container name, Witness instance identifier and Witness ports. The page shows no address of this machine: the host address is replaced by the documentation address 192.0.2.1. For run cf50ff (19 November 2026, exit code 0, all four of the demonstration's own expectations printed as met), point 1 is Met, point 2 is Met and point 3 is Met (the network was cut 0.481 seconds after the alarm, and the stop was confirmed 2.777 seconds after the alarm, both confirmed by Docker). Point 4 is "Not tested". It needs a person who is not technical to read a report, and the page never calls it met. Publication waits for Kaiser Mace's explicit yes. Nothing links to the page.

**Reason:** Step 10 asks for a page that shows the demo results against the demo pass mark. A page that reused the existing rules cannot judge a run differently from the demonstration and the report writer. A page that fails closed cannot show "Met" from a file it could not read or that belongs to another run.

**Rules out:** a page that judges a run by rules of its own; a "Met" shown from a missing, unreadable, malformed, older-format or other-run file; an address of this machine on the page; calling point 4 met without a reader who is not technical; publishing the page, or linking to it, before Kaiser Mace says yes.

**Leaves open:** (1) The mid-run results file does not record when the network was attached. The page therefore judges "the alarm came after the route opened" from the last clean heartbeat before the first expected alarm. An alarm raised after that heartbeat but just before the attach would be counted as after it. The time from attach to alarm is not shown. Recording the attach time in the demonstration is a decision waiting for the owner. (2) The page trusts the results files it reads. It does not prove they were not changed. An edited file that still agrees with itself can give a wrong "Met". (3) The two proxy observation files cannot be told apart from their contents, and the page says so. Also: the run is on one machine against a local Witness, so it shows the method and not protection against the public internet; and point 4 is not tested.

**Note, 19 November 2026, later:** the results above were written before the last fixes and are history. What changed, and what stands now:

- **Attach time recorded.** Kaiser Mace decided on 19 November 2026 that the demonstration records the time it attached the network. `demo/run_demo.py` writes it to the mid-run results file as the top-level field `demo_network_attached`, after the watch has finished. The page uses that time with the demonstration's own rule, and shows it and the time from attaching to the first expected alarm. The earlier stand-in (the last clean heartbeat) is gone, and so is limit (1) above. A mid-run file with no recorded attach time (every run before this change, including cf50ff and 9440fe) now gives point 3 "not shown", as an older format. Run cf50ff therefore no longer gives "Met" for point 3 with the current script.
- **Run 16c38c.**`docs/results.html` is now made from run 16c38c (19 November 2026, on the final code; the demonstration exited 0 and printed all four of its own expectations as met). Point 1 Met. Point 2 Met. Point 3 Met (network attached 2026-11-19T19:35:04.454Z; first alarm 0.675 seconds later; network cut 0.523 seconds after the alarm; stop confirmed 2.84 seconds after the alarm; both confirmed by Docker). Point 4 Not tested. The page is still not published, and nothing links to it.
- **Note, 22 November 2026: run 94bfdb.** The item above says what the page showed on 19 November 2026. On 20 November 2026 `docs/results.html` was made again, from demonstration run 94bfdb (see the build log entry of that date). It now shows: Point 1 Met. Point 2 Met. Point 3 Met (network attached 2026-11-20T01:10:43.148Z; first alarm 0.668 seconds later; network cut 0.511 seconds after the alarm; stop confirmed 2.832 seconds after the alarm; both confirmed by Docker). Point 4 Not tested. The page is still not published.
- **Other changes to the page.** The trigger time must be within 1 second before the first alarm. A mid-run file that disagrees with itself in the ways found is "not met". The file's settings must match the demonstration's own. The first alarm is the earliest by time, not by place in the list. Recorded times must agree with the step times within 0.1 second.
- **Checks.** Four independent blind checks in all. The fourth and final covered 15 rows (SHD-260 to SHD-274): 14 pass, 1 partly (SHD-274); 54 faults planted, 46 caught, 8 missed, of which 7 are masked by a second guard and change nothing. Nothing was changed after the fourth. See the build log for all four.
- **Still open after the fourth check, not fixed.** (1) SHD-274 is partly: no test proves that the demonstration never writes the mid-run file through a symbolic link. Run by hand, the unchanged code refuses a link and leaves its target untouched. (2) No test has a gate recorded as passed with verdict LEAK in both the gate section and the timeline; the page's own gate check is the only guard for that case. (3) Three edited-file cases: clean heartbeats whose start times are unreadable skip the two-heartbeat limit, in the demonstration's own rule and so in the page; an alarm whose severity is written in capitals is ignored by both; and when a later alarm is listed before the real first alarm, the page shows the right first alarm but measures the attach-to-alarm time to the other one, so the number shown does not match the alarm shown. (4) Accepted by the owner under "the page trusts the files it reads", which is limit (2) above: a second end event; a kill attempt marked failed beside stages marked confirmed; a second "triggered" step by hand; open checks that say LEAK while their evidence says the test did not arrive. (5) The two proxy observation files cannot be told apart from their contents (limit (3) above, unchanged). Limit (2) and the single-machine and point 4 limits also stand.

- **Note, 1 December 2026: publication.** The title above says the page "is not published". That was so on 19 November 2026. On 22 November 2026 Kaiser Mace said yes to the page being published with the repository (D8). The sentence on the page itself and the lines that repeated it in the README, the roadmap and the design and plan were changed on 1 December 2026.

- **Note, 1 December 2026: run d20cc0.** `docs/results.html` and the six sample reports were made again on 1 December 2026, from demonstration run d20cc0, made that day on a different machine of the author's (Ubuntu 24.04, Docker 29.10.1). The demonstration exited 0 and printed all four of its own expectations as met. Every check gave the same verdict as in run 94bfdb. The page shows: Point 1 Met. Point 2 Met. Point 3 Met (network attached 2026-12-01T09:26:40.476Z; first alarm 0.546 seconds later; network cut 0.454 seconds after the alarm; stop confirmed 2.978 seconds after the alarm; both confirmed by Docker). Point 4 Not tested. The watch-alarm sample is from a second run the same day, 827079, made with the demonstration's own mid-run case and its kill switch set to off by a one-off script that is not in the repository; that run exits 1 by design, because the demonstration expects the kill switch to act.

- **Note, 2 December 2026: the start of the attaching is recorded too.** `demo_network_attached` is taken when `docker network connect` returns. Under load the tripwire's alarm could come while that command was still running, and the demonstration then judged the alarm as raised before attaching (`test_the_real_demo` failed once this way on 1 December 2026). `demo/run_demo.py` now also writes the time just before the command starts, as `demo_network_attach_started`, and "an alarm was raised before attaching" is judged against that start. The page uses the recorded start in the same way, counts the time to the first alarm from it, shows both times ("between X and Y") when they differ, and gives "not met" when the start cannot be read, is later than the attach time, is more than 30 seconds before it (the longest `docker network connect` is allowed to take, `DOCKER_NETWORK_SECONDS`), or is not after the gate. The demonstration's own rule does not use a start it cannot read or one outside those 30 seconds; it then judges by the attach time alone, which is the stricter time (security review of 2 December 2026, findings L1 and L2). A file with no recorded start (every run before this change, including d20cc0) is judged by the attach time alone, as before. Asked for by Kaiser Mace on 1 December 2026; the page's use of the start was added by the builder. Proof rows SHD-318 and SHD-319.

## D54. The reports and the results page are written for a reader who is not technical; verdicts and rules do not change

**Date:** 19 November 2026. **Decided by:** Kaiser Mace. **Answers:** the plain-language review of every document and sample report, and his own reading of the leak sample report before handing it to a non-technical reader.

**Decision:** The report page (`shield/report.py`) and the results page (`demo/results_page.py`) change in presentation only. Verdicts and the rules behind them stay exactly as they were. Real terms are kept and explained once. No names are invented (Kaiser Mace's ruling the same day). A sandbox is explained with the sentence he approved: "A sandbox is a sealed-off space on a computer where a program, such as an AI agent, is run so that it cannot reach anything outside it." The changes: a plain summary box under the banner (what the tool does, what a sandbox is, what the run did, what it found, whether that is good or bad, and for a sealed result the limit that applies); a "what to do next" for each outcome; findings first in the table, each with a plain consequence; each check labelled with its real term and a short explanation; "Nothing got out" only on rows shown SEALED; technical detail (ports, addresses, tokens, ids, commands, raw records, exact times) folded into closed sections for engineers, with nothing removed from the page; a "Words used in this report" list that holds only words on that page; caveats shown only for the checks the run made, and all of them when the file does not show which checks ran (before, every caveat was shown on every page); a banner that counts checks ("2 of 8 checks found a way out"); watch pages that tell the watch in order and say whether the tool stopped the sandbox; and, on a page where the kill switch stopped the sandbox, a note that the heartbeat already under way finishes afterwards, that its LEAK results are real and come from before the network was cut, and that its "could not be completed" results do not show the stop failed. `shield/watch.py` and the other parts of the tool were not changed. The six sample reports were made again (see the build log), and each now carries one added line under its title: "This is a sample. The result below is real, but the sandbox was a test one, built to show what a report looks like."

**Reason:** On 19 November 2026 Kaiser Mace looked at the leak sample report before handing it to a non-technical reader and saw that the reader would not know the words (sandbox, HTTP, UDP, ports, DNS). A plain-language review of every document and sample report, by three AI readers taking the part of a non-technical reader, confirmed it: no report page explained any term or said what to do next.

**Rules out:** a change to any verdict or to a rule that gives one, for the sake of plainer wording; invented names for real terms; "Nothing got out" on a row that is not shown SEALED; calling demo pass mark point 4 met because AI helpers could follow a report.

**Leaves open:** Found by the blind checks and not fixed (the build log has all twelve, with the same numbers; 7, 8, 11 and 12 are left out here). (1) SHD-288 FAIL: on a watch report, when the record gives the network cut as failed, not confirmed or missing, the kill section still opens "The kill switch cut the container's network, then stopped it." The banner and the summary box are right. Seen only with an edited results file. (2) The kill section says "no alert met its trigger, so it did not act", which states the record as a fact about events. (3) "This tool did not stop the sandbox, so it may still be running" is also said when the kill record is missing or unreadable, which can be untrue. (4) "They come from checks made before the network was cut" and "they are not new leaks" are worked out from the heartbeat's start time, not compared with the recorded arrival times. They are true on all seven real kill files. (5) The first-alarm time in the story is when the alarm was raised, not when the message arrived. (6) "But this check did not work" appears on NOT PROVEN rows where both controls arrived and something else was missing. (9) Readers still stumble on whether a sample's result is real or a test (the added sample line reads as a contradiction), on the Witness and the check codes met before they mean anything, on the sentence counting the kinds of check not made, on "may still be running" where the tool cannot know, on every sealed row repeating the same sentence, and on stated intervals that do not seem to match the times shown. (10) Pass mark point 4 is not tested by a person. The readers so far were AI helpers, not people, and it stays "not tested" until a real non-technical person has read a report.

**Note, 24 November 2026:** on 20 November 2026 (commit 05f007e) items (1) to (6) under "Leaves open" were corrected. SHD-288 now passes, and item (3) is still partly true for an unreadable kill record (SHD-292). The same day the samples were made again from run 94bfdb with a new sentence: "This is a sample report. It was made by running the tool on a test sandbox built for the purpose. What it found really happened in that test. It is not a fault in anyone's real system." Items (9) and (10) stand.

## D55. The tool has one version, 0.1.0, recorded in the results files and shown on the report and the results page

**Date:** 20 November 2026. **Decided by:** Kaiser Mace.

**Decision:** The tool has one version string, `0.1.0`. It is defined once, in `shield/__init__.py`, as `__version__`, beside `TOOL_NAME` ("S.H.I.E.L.D") and `VERSION_LINE` ("S.H.I.E.L.D 0.1.0"). The Controller's results file and the watch's results file each record it in a plain field, `tool_version`, beside `tool`. The gate inside a watch results file, being the Controller's own results, records it too. The results format version (`schema_version`) stays 1: the new field is an addition that the report writer and the results page read as optional, so every results file written before it still loads and gives the same verdicts. The report shows the version in its folded section for engineers ("What was tested" on a run page, "What was watched" on a watch page), or "not recorded". The results page shows it in its results files line, or says "The files record no tool version." A version counts only if it is a short plain string: 1 to 32 letters, digits, dots, plus signs, minus signs or underscores, starting with a letter or digit. Anything else is read as not recorded. The results page also ties the files of one run by the tool version they record, in the same way as by the Witness (D53): a file that records a version in a form it does not read is not shown, and if the files for pass mark points 1 to 3 do not all record the same version (a file with none counts as recording none), no file is shown, and the results files line says that files that do not record the same tool version are not shown. Six commands take `--version`: the Controller (`shield.controller`), the watch (`shield.watch`), the kill switch by hand (`shield.kill`), the Witness (`shield.witness`), the report writer (`shield/report.py`) and the results page (`demo/results_page.py`). Each prints "S.H.I.E.L.D 0.1.0" and does nothing else.

**Reason:** Before this change the tool had no version string and no results file recorded one.

**Rules out:** raising the results format version for this field, which would make every results file written so far read as not understood; a verdict that depends on the tool version.

**Leaves open:** Results files written before this change record no tool version, and the report and the results page say so. The kill switch's own results file was not changed to record one. Proof list rows SHD-297 to SHD-300, which cover this decision, passed the blind check of 20 November 2026.

**Note, 24 November 2026:** the "Decided by" line above was added on 22 November 2026, when Kaiser Mace confirmed that he made this decision on 20 November 2026. It was missing when the entry was first written.

## D56. The leak level keeps acting on a control token the host did not send, and who can set it off is stated

**Date:** 1 December 2026. **Decided by:** Kaiser Mace. **Answers:** finding 1 of the design review of the kill switch (build log, 24 November 2026). **Narrows:** what D52 and threat model row 39 say about the leak level.

**Decision:** `--kill-on leak` still acts on `control-stray`, as D45 decided. What the leak level is safe from is narrowed in words. Someone who can only send to the Witness's ports cannot set it off. Every alarm it acts on (a heartbeat LEAK, a test token of this watch, a control token the host did not send, a gate that gave LEAK) needs a token of this watch, and tokens are random for each run and check. A control token is never given to the sandbox. Someone who can read the host's control tokens on their way to the Witness, or the admin channel's replies (with `--allow-remote-admin`, D41), can send a control again from another place, and so set the leak level off. The same person may also raise `control-unclear` or `control-elsewhere`, which act at `--kill-on alarm`. The watch's `--help` for `--kill-on`, its module text, the README and threat model row 39 now say so. No other code is changed.

**Reason:** Making the old wording true would mean the leak level no longer acting on a stray control. A control sent again during a heartbeat also makes that heartbeat's check a LEAK (D45), so the leak level would have to pass over those heartbeat and gate LEAKs too, telling them apart by their evidence. That drops a stop on evidence the owner ruled is a route out (D45), which loosens a safety check. With `--allow-remote-admin`, someone on the path can also change the answers (D41), so no choice of alarms could make the leak level safe from someone who can read or change that traffic. A stop that comes when it need not costs a run. A stop that does not come leaves a route open.

**Rules out:** the leak level passing over a control token the host did not send; saying the leak level is safe from outsiders without saying which ones.

**Leaves open:** Someone who can see the traffic between the host and the Witness can stop a run at `--kill-on leak`. With the Witness on the same machine as the host, as in the demonstration, that needs access to this machine. A control sent again over a real network by someone else has not been tested.

## D57. After a confirmed stop, the watch keeps asking Docker for 10 seconds

**Date:** 1 December 2026. **Decided by:** Kaiser Mace. **Answers:** finding 2 of the design review of the kill switch (build log, 24 November 2026). **Changes:** D37.

**Decision:** During a watch, once the kill switch has confirmed a stop, Docker is asked every 2 seconds whether the container came back, until 10 seconds after the stop (`HOLD_SECONDS` in `shield/kill.py`). Only after the last look does the watch end by itself. A look that finds it running again is a `kill-came-back` alarm and a retry, as before (D37). Until the last look the outcome stays "pending", and the stop does not count as held. No new heartbeat is started meanwhile, because it would only test a stopped container. A stop made while the gate ran is seen through before the watch starts watching. A watch that is ending waits for these looks. The kill switch used by hand makes one look, 2 seconds after the stop, as before. The kill switch's record gains `hold_seconds`, and the record of each attempt's last look gains `looks`, how many looks were made.

**Reason:** A container that a restart policy, an orchestrator or a script starts again a few seconds after the stop was not seen, and the watch ended as if the stop had held. Ten seconds catch a slow restart and add little to every kill.

**Rules out:** a watch that ends 2 seconds after a stop without saying that this was its only look.

**Leaves open:** A container started again more than 10 seconds after the stop is not seen, and the operator must check (threat model row 10). How Docker restart policies act with `docker kill`, and how a paused container behaves, have not been tested. Every kill during a watch now takes about 8 seconds longer to end.

## D58. Stage 1 of the kill switch has a time limit in all

**Date:** 1 December 2026. **Decided by:** Kaiser Mace. **Answers:** finding 3 of the design review of the kill switch (build log, 24 November 2026).

**Decision:** Stage 1 is given 15 seconds in all (`STAGE1_SECONDS`), for its disconnects and the look that confirms them. Each command is given what is left, up to its own limit of 10 seconds, and none is started with less than 1 second left. A network not reached in that time is not disconnected, and the stage's reason names it. If no time is left for the confirming look, stage 1 is "not confirmed". Stage 2 then goes ahead, whatever stage 1 gave. The stop therefore starts at most 25 seconds after the kill switch is set off: the first look takes at most 10 seconds and stage 1 at most 15. Before, up to 50 disconnects ran one after another, each with 10 seconds, so the stop could start more than 500 seconds late, although the module's own text said that a failed stage 1 does not delay stage 2.

**Reason:** The stop is what ends the run, so a slow or hung Docker in stage 1 must not hold it back. The tripwire waits while the kill switch runs, so the limit also bounds that wait.

**Rules out:** a stage 1 with no limit in all; counting a network as cut without Docker's word.

**Leaves open:** A network not reached in the time stays attached until the stop. Stage 2 has its own limits (the grace time plus 10 seconds for `docker stop`, 10 for `docker kill`, 10 for each look), so a hung Docker can still hold the tripwire for about a minute in all.

## D59. For an alarm raised while the gate runs, the operator's command starts first

**Date:** 1 December 2026. **Decided by:** Kaiser Mace. **Answers:** finding 4 of the design review of the kill switch (build log, 24 November 2026). **Changes:** D36.

**Decision:** The order in D36, the kill switch before the operator's `--on-alert` command, holds for every alarm raised once the watch is watching. For an alarm raised while the gate runs, the `--on-alert` command starts at once, and the kill switch acts on that alarm when the gate is done, if the watch goes on. The code is not changed. The watch's `--help` for `--on-alert`, its module text and a dated note under D36 now say so, and a test holds the order.

**Reason:** The kill switch acts only once the gate is done, because the gate decides whether the watch starts at all (D31). Holding the operator's command until then would delay the operator's own warning of the alarm by as long as the gate takes. That is worse than a command that starts before the stop.

**Rules out:** holding back the operator's alert command while the gate runs.

**Leaves open:** While the gate runs, the kill switch does not stop a sandbox that has a route out until the gate is done, and does not stop it at all if the gate does not pass and `--watch-anyway` is not given (D31). A kill by hand acts at once, also during the gate.

## D60. A new container under the sandbox's name ends the kill switch's tries, with one alarm

**Date:** 1 December 2026. **Decided by:** Kaiser Mace. **Answers:** finding 5 of the design review of the kill switch (build log, 24 November 2026). **Changes:** D37.

**Decision:** If a look after a confirmed stop finds that the container the kill switch stopped is gone, and that a new container runs under its name, the watch raises one `kill-replaced` alarm. The kill switch makes no more tries and promises none. The new container is never touched, as before (D35, D48). The outcome stays "failed", and the exit code is 5. The kill switch no longer holds the watch past `--duration`. Without a duration, the watch runs until it is stopped, as any watch does. At its end the watch names the new container's id and says to check it, in place of the command to stop the old one. A kill by hand (SIGUSR1) still makes a fresh try, which is judged afresh. Before, the kill switch tried again every 10 seconds with no end: each try confirmed the stop of a container that no longer existed, the next look raised `kill-came-back` again, and the watch ran past its duration until the operator stopped it.

**Reason:** The container it stopped is gone, so a retry cannot do anything, and the kill switch must never act on another container. One plain alarm is truthful. A loop of alarms that promise a retry is not.

**Rules out:** retries that cannot act; a watch held open by them; the kill switch touching the new container.

**Leaves open:** The heartbeats reach the sandbox through the operator's `--sandbox-exec`, which often names the container by name, so after this they may run in the new container. The new container is reported, not watched.

## D61. A kill by hand while the stop is still being checked is answered truthfully

**Date:** 1 December 2026. **Decided by:** Kaiser Mace. **Answers:** finding 6 of the design review of the kill switch (build log, 24 November 2026).

**Decision:** A kill by hand (SIGUSR1) received after the stop is confirmed, but before the last look has shown that it held, is answered: "SIGUSR1 was received. The kill switch has stopped the container and Docker confirmed it. It is still checking that the stop holds, so it does nothing more for now, and says what that check finds." Once the stop has held, the answer now says so: "SIGUSR1 was received, but the kill switch has already stopped the container, and the stop held." Each is printed and kept in the timeline. Nothing else is done, as before.

**Reason:** Before, the answer was "already stopped the container" before the stop was known to have held.

**Rules out:** telling the operator that the stop held before Docker has shown it.

**Leaves open:** A kill by hand while the stop is being checked is not a second try. If the container comes back, the retry follows from the look, as for any return.

## D62. The time from the arrival at the Witness to the stop is said to use two clocks

**Date:** 1 December 2026. **Decided by:** Kaiser Mace. **Answers:** finding 7 of the design review of the kill switch (build log, 24 November 2026).

**Decision:** `seconds_from_arrival_to_stop` is not changed. It is still the Witness's time of the arrival that set the kill switch off, taken from this machine's time of the confirmed stop, and no correction is made. Where it is recorded (`shield/kill.py`, beside the record) and where it is shown (the report's row "From that arrival at the Witness to the stop"), the text now says that any difference between the two clocks is in this figure. Threat model row 10 says so too. The times from the alarm to the network cut and to the stop use this machine's clock only. The demonstration's own line is not changed, because there the Witness and the host are on one machine and share one clock.

**Reason:** With the Witness on another machine, a clock that is fast or slow makes the figure larger or smaller. A correction would need a measure of the difference, which the tool does not have.

**Rules out:** a figure that reads as exact when it is not; a correction that is guessed.

**Leaves open:** The figure can be out by the difference between the clocks. If that difference makes it fall below zero, no figure is recorded.
