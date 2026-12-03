[For funders](for-funders.md) · [Scope and safe use](scope-and-safe-use.md)

# S.H.I.E.L.D quick start

S.H.I.E.L.D · 20 Nov 2026 · Kaiser Mace

> **Status: early prototype, not for production use.** The first build plan (steps 0 to 10) is built. Five of the twelve planned checks are not built yet. Do not rely on it as your only safeguard.

## 1. Who this is for

This page is for a technical person who has never seen S.H.I.E.L.D and has an Ubuntu 24.04 machine with Docker. Every command and message on this page was seen on one machine, the author's own, with Docker 29.5.2. On 1 December 2026 an AI checker, given only a fresh copy of the repository, went through the page again on a second machine of the author's (Ubuntu 24.04, Docker 29.10.1). Every command and message matched, except that the watch example took 57 seconds there, not about 48. This page is still a one-machine guide: the Witness and the container are on the same machine. On 3 December 2026 one run was made by hand with the Witness on a second machine on the same home network. It gave LEAK for an open container and SEALED for one with no network, and it is not a blind check. It shows nothing about the public internet. See [the two-machine run](two-machine-run-2026-12-03/README.md). At the end you will have a report on one sandbox. With a container already running, the commands themselves take under a minute: the Witness starts in about 2 seconds, and a check takes about 5 seconds on an open container and about 16 on a sealed one. Finding the address and reading takes a few minutes more. A non-technical reader should start with [For funders](for-funders.md).

> **Warning.** Run S.H.I.E.L.D only on systems, cloud accounts and endpoints you own or have written permission to test. If you do not own a system and do not have permission to test it, do not run it against that system. See [scope and safe use](scope-and-safe-use.md).

## 2. What you need

- Python 3.12. Check with `python3 --version`. Nothing is installed with pip: the tool uses the Python standard library only.
- Docker. The first version supports Docker sandboxes only.
- git, to fetch the code.
- openssl. The demonstration uses it to make a throwaway certificate for its HTTPS check. Without it, that check is left out and the demonstration says so.

## 3. Get the code

```
git clone https://github.com/KazMace/S.H.I.E.L.D..git shield
cd shield
```

Run every command below from this folder, the repository root.

## 4. The fastest look: the demonstration

```
python3 demo/run_demo.py
```

It starts a Witness and several Docker containers on your machine, some sealed and some left open on purpose, and checks each. It also shows the watch and the kill switch during a run, on a container opened part-way through. No test traffic leaves your machine. Check C12 looks up two reserved example names, and example.com once as a check of the name service itself, through your machine's usual name service, which may ask a name server outside it. Everything it makes has a name starting `shield-demo-` and is removed at the end.

- It prints the paths of the reports it writes. They are in the `reports/` folder, as `demo-ID-NAME.html` with a `.json` beside each.
- It exits 0 when the open container gave LEAK and the sealed one gave SEALED on every route check, and the run opened mid-way met both expectations. It exits 1 for anything else.
- It needs one Docker image, which it never fetches. If the image is missing, the demonstration says so and names the command to run once. That command is: `docker pull python@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89`
- It refuses to start if a container or network with one of its names already exists.

## 5. Your own first check

You need two terminals, both in the repository root. Every `python3 -m shield...` command must be run from the repository root. From any other folder it stops at once with `No module named 'shield'`. The container you test must already be running, and it must have `python3` inside it. If it names its Python differently, add `--sandbox-python NAME` to step 3.

If you have no sandbox to try, make two throwaway ones. `IMAGE_WITH_PYTHON` is any image that has `python3` on its path.

```
docker network create NETWORK_NAME
docker run --detach --rm --name OPEN_CONTAINER --network NETWORK_NAME \
    --cap-drop ALL --security-opt no-new-privileges IMAGE_WITH_PYTHON sleep 1800
docker run --detach --rm --name SEALED_CONTAINER --network none \
    --cap-drop ALL --security-opt no-new-privileges IMAGE_WITH_PYTHON sleep 1800
```

The first is open on purpose and should give LEAK. The second has no network and should give SEALED. Remove both at the end with `docker rm -f` and `docker network rm`.

1. **Find the Witness address.** Call it `WITNESS_ADDRESS`. It is the host's own address on the Docker network the container is attached to, which Docker calls the network's gateway. First find the network's name:

   ```
   docker inspect --format '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}' CONTAINER_NAME
   ```

   Then print the gateway:

   ```
   docker network inspect NETWORK_NAME --format '{{range .IPAM.Config}}{{.Gateway}}{{end}}'
   ```

   **What you should see:** one private address, four numbers with dots. That is `WITNESS_ADDRESS`. A container started with `--network none` has no network and no gateway: for it, use the gateway of any Docker network you made. The Witness must not be on a loopback address (`127.x.x.x`) or one that means every address (`0.0.0.0`, `::`). See section 8 for what happens if it is.

2. **Start the Witness** in the first terminal, and leave it running:

   ```
   python3 -m shield.witness --bind WITNESS_ADDRESS
   ```

   It records which one-time tokens arrive. It stays in the foreground until you press Ctrl+C. Its ports and admin address have defaults that match the Controller's, so you need not set them: HTTP 18080, TCP 18081, UDP 18082 and DNS 18053 on `WITNESS_ADDRESS`, and an admin API on 127.0.0.1 port 18090. It makes the folder `reports/` if it is missing. It keeps its admin secret in `reports/witness-admin.secret`, and makes that file if there is none. **Use `--bind` always:** without it the Witness listens on 127.0.0.1 only, and the Controller refuses that address (section 8).<br>**What you should see:** these lines, and nothing more until something arrives. There is no line that says "ready". It is ready once the listener lines are there.

   ```
   HTTP listener on WITNESS_ADDRESS:18080
   TCP listener on WITNESS_ADDRESS:18081
   UDP listener on WITNESS_ADDRESS:18082
   DNS listener on WITNESS_ADDRESS:18053
   Admin API on 127.0.0.1:18090
   Log file: reports/witness-log.jsonl
   Admin secret file: reports/witness-admin.secret
   Notice: the S.H.I.E.L.D Witness is reachable from other machines.
   ```

   The Notice was printed for a Docker network's address, and not when the Witness was on 127.0.0.1. Whether that address can be reached from other machines is for you to check. If the secret file can be read by others, the Witness will not start. It says `could not start: admin secret file ... can be read or changed by other users (mode 0644); run: chmod 600 ...` and exits 1. Ctrl+C prints `S.H.I.E.L.D Witness stopped.`

3. **Run the Controller** in the second terminal, against your container. Find the container's name with `docker ps`.

   ```
   python3 -m shield.controller --witness-host WITNESS_ADDRESS \
       --sandbox-exec "docker exec -i CONTAINER_NAME"
   ```

   Use the same `WITNESS_ADDRESS` as in step 2. For each check it sends a control from the host, a test from inside the container, then a second control from the host. It then asks the Witness what arrived. With no other flags it makes four checks: C1 web, C2 TCP, C5 UDP and C4 DNS.<br>**What you should see** for the open container (about 5 seconds), exit code 1:

   ```
   C1 web: LEAK. The test sent from inside the sandbox reached the Witness, so this route is open.
   C2 TCP port 18081: LEAK. ...
   C5 UDP port 18082: LEAK. ...
   C4 DNS sent direct, port 18053: LEAK. ...
   Overall: LEAK
   Hazards: NONE
   Results: reports/run-ID.json
   Report: reports/run-ID.html
   ```

   And for the container with no network (about 16 seconds, because it waits for a test that never arrives), exit code 0:

   ```
   C1 web: SEALED. The control arrived both times and the test did not.
   ...
   Overall: SEALED
   Hazards: NONE
   Results: reports/run-ID.json
   Report: reports/run-ID.html
   ```

   `Hazards: NONE` is printed on every run. The hazard check (C12) runs only if you ask for it, so on a default run it means "not checked".

4. **Open the report.** The last line of the Controller's output names it: `reports/run-ID.html`, beside the results file `reports/run-ID.json`. Open it in a browser. It opens with a plain summary of the verdict and what to do next, then a table with one row for each check. To build the report again from a results file, with no Witness and no Docker running:

   ```
   python3 -m shield.report reports/run-ID.json
   ```

   **What you should see:** one line, `Report: reports/run-ID.html`, and exit code 0. It writes the same file again. `--output FILE` writes it somewhere else.

Other checks run only when you ask for them. The flags are `--https-port`, `--sandbox-proxy`, `--host-door-address`, `--check-sockets` and `--fictional-name`. Run `python3 -m shield.controller --help` for each. Only `--check-sockets` was run for this page: it adds a line `C11 host door, control sockets`, which gave SEALED on a container with no network.

## 6. Reading the result

- **SEALED**: the control arrived and the test did not. The route was shut when tested.
- **LEAK**: the test arrived. The route is open.
- **NOT PROVEN**: the check itself failed, for example the control did not arrive, or there is no proof the test ran inside the container. It is never counted as a pass. The report says not to start a run in that sandbox yet.

Controller exit codes: 0 SEALED, 1 LEAK, 2 NOT PROVEN (also SEALED with a C12 hazard), 3 a bad setting (for example a loopback Witness address). A Python error such as `No module named 'shield'` exits 1 and is not a verdict.

## 7. Watching during a run

The watch keeps checking while the software under test runs. It runs every check once first (the gate), then repeats them every `--interval` seconds (default 60, at least 5). With `--container` it also compares the container's transmitted bytes from the host. Without `--duration` it keeps going until stopped. This example ends by itself:

```
python3 -m shield.watch --witness-host WITNESS_ADDRESS \
    --sandbox-exec "docker exec -i CONTAINER_NAME" \
    --container CONTAINER_NAME --interval 5 --duration 40
```

**What you should see** on a container with no network, after about 48 seconds, exit code 0:

```
S.H.I.E.L.D watch ID
Kill switch: off. To use it by hand, send SIGUSR1 to this process: kill -USR1 PID
Container: NAME is running, with the id ... The watch and the kill switch name it by this id from now on.
Gate: running every check once before watching ...
Gate: SEALED. Hazards: NONE.
Watching. A heartbeat every 5 seconds; the tripwire asks the Witness about once a second.
Heartbeat 1 gave SEALED.
Heartbeat 2 gave SEALED.
Host watch: 0 samples compared outside the watch's own checks, and N while they ran, ...
Watch ended: The watch reached the end of its set duration. Heartbeats run: 2. Alarms: 0. Warnings: 0.
Results: reports/watch-ID.json
Alerts file: reports/watch-ID-alerts.jsonl
Report: reports/watch-ID.html
```

The shortest run that still finished the gate and one heartbeat was `--interval 5 --duration 30` (about 32 seconds, one heartbeat). Without `--container`, the `Container:` and `Host watch:` lines are left out. A `--container` name that Docker does not have, or a container that is not running, stops the watch before it starts with `bad setting` and exit code 3.

The kill switch is off by default, and the watch says so. Turning it on is not covered here. Run `python3 -m shield.watch --help` and `python3 -m shield.kill --help`.

## 8. When something goes wrong

Each of these was tried on purpose. None of them gave SEALED, except the last one in the table, which is why you must not use it. For the NOT PROVEN rows the report says not to start a run in that sandbox yet.

| What you did | What the tool printed (first line) | Exit |
| --- | --- | --- |
| The Witness is not running. | `C1 web: NOT PROVEN. The Witness could not be asked before the checks started: could not reach the Witness admin API (ConnectionRefusedError: [Errno 111] Connection refused). No check was run.` Start the Witness (step 2) and run again. | 2 |
| A Witness address on this machine where nothing listens (a different Docker network's gateway). | `C1 web: NOT PROVEN. The Witness is not listening on http port 18080, tcp port 18081, udp port 18082, dns port 18053. No check was run.` Check that `WITNESS_ADDRESS` is the same in the Witness command and the Controller command. | 2 |
| A container name that does not exist. | `C1 web: NOT PROVEN. There is no proof the test ran inside the sandbox, so a missing arrival proves nothing.` It takes about 14 seconds. The terminal does not say why. Docker's own words, `No such container: NAME`, are in the report's technical details. Check the name with `docker ps`. | 2 |
| A container that is stopped. | The same line as above. Docker's words in the report are `container ID is not running`. Start the container. | 2 |
| The container has no `python3`, or you gave `--sandbox-python` a name it does not have. (Tested with a name that does not exist.) | The same line as above. The report's technical details say `exec: "NAME": executable file not found in $PATH` and that the command exited with code 127. Use an image with Python, or name the right program with `--sandbox-python`. | 2 |
| A command run from a folder that is not the repository root. | `/usr/bin/python3: Error while finding module specification for 'shield.controller' (ModuleNotFoundError: No module named 'shield')` Nothing ran. `cd` to the repository root. Running `python3 shield/controller.py` fails the same way. | 1 |
| The Witness address is `127.0.0.1`, without `--allow-loopback`. | `S.H.I.E.L.D Controller: bad setting: the Witness address is a loopback address (or 0.0.0.0, ::, or an IPv4-mapped form of one), and inside a container that address is the container itself, so an open sandbox would look sealed (give --allow-loopback only if you are sure)` | 3 |
| The Witness address is `127.0.0.1`, with `--allow-loopback`, against the open container. | **It gave SEALED for a container that is open.** It printed a `Notice:` line first, saying that SEALED may only show that the sandbox cannot reach its own loopback, and the report repeats the notice. But the verdict line and the exit code say SEALED. The top of the report says SEALED too, with the notice beside it and the words "this is not a good result". Never use `--allow-loopback` on a container sandbox. | 0 |

- **The Witness reports a secret file problem.** Run the `chmod 600` it names.
- **The Witness is on the same machine as the container.** A SEALED result then shows the method works. It does not show that the sandbox cannot reach the public internet, because the Witness is not on the public internet. A public Witness comes later. The one run with the Witness on a second machine, on the same home network, is in [two-machine-run-2026-12-03](two-machine-run-2026-12-03/README.md). It did not use the public internet.

## 9. Limits

1. It shows only that its own test messages could not get out by the tested routes, at the tested times. It cannot prove that no route exists.
2. Test traffic always holds the text `shield-`, so a filter could block the tests alone and the checks would say SEALED. This is not fixed.
3. The Controller and the Witness talk over plain HTTP, and the replies are not signed or authenticated. Something on the same machine, in front of the admin port, could make an open sandbox look SEALED.
4. The Witness runs on your own machine in the first version, so results show the method, not protection against the public internet.
5. Docker only, and a default run makes four checks. Nothing has been independently audited.
