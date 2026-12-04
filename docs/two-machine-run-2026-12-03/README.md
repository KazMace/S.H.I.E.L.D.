# Two-machine run, 3 December 2026

On 3 December 2026 one run was made by hand with the Witness on a second machine. Both machines were on the same home network.

## The machines

| Address | Machine | What ran there |
|---|---|---|
| 192.168.1.87 | The laptop (Windows 11 with WSL 2 in mirrored networking mode, Python 3.14.4) | The Witness |
| 192.168.1.187 | The server (Python 3.12.3, Docker 29.10.1) | The containers, the Controller, the watch and the kill switch |

Both machines ran commit 0a6647f. The admin channel went through an SSH tunnel, so the admin address stayed on 127.0.0.1 and `--allow-remote-admin` was not used.

## Results

- Controller on a container with Docker's default network: LEAK on web, TCP, UDP and DNS. Exit code 1.
- Controller on a container with no network: SEALED on all four. The controls arrived both times and the tests did not. Exit code 0.
- Watch on the container with no network for 40 seconds: the gate was SEALED, two heartbeats were SEALED, no alarm. Exit code 0.
- Watch with `--watch-anyway --kill-on leak` on the open container: the network was cut 0.7 seconds after the alarm that set the kill switch off and the container was stopped 3.7 seconds after it, confirmed by Docker. That alarm (`gate-not-passed`) is raised when the watch starts, once the checks before the run have finished. The first of those checks had raised its own alarm, for a test that had arrived, 7.2 seconds before that alarm, so the network was cut 7.9 seconds, and the container stopped 11.0 seconds, after the first alarm of the run. Exit code 4.
- The Witness's own log holds 113 arrivals, all from the server's address (192.168.1.187). Tests arrived only in the two runs on the open container.

## The files

| File | What it is |
|---|---|
| `run-open.json`, `run-open.html` | The Controller's results and report for the container with Docker's default network |
| `run-sealed.json`, `run-sealed.html` | The same for the container with no network |
| `watch-sealed.json`, `watch-sealed.html` | The watch on the container with no network |
| `watch-kill.json`, `watch-kill.html` | The watch with the kill switch on the open container |
| `watch-kill-alerts.jsonl` | The alerts file of that watch |
| `witness-log.jsonl` | The Witness's log from the laptop |

The files are as the tool wrote them. Nothing was edited.

## Limits

- It was one run, made by hand. It was not a blind check.
- It shows nothing about the public internet. Both machines were on one home network.
- It does not cover an admin address on another machine (proof list rows SHD-153 and SHD-154), because the admin channel used a tunnel.
- The clocks of the two machines were not compared.

A test, `tests/test_two_machine.py`, checks that these files say what this page says.
