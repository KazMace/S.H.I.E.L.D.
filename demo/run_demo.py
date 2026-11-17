"""The Docker demonstration for S.H.I.E.L.D.

This runs the Witness and the Controller against real Docker containers on this
machine. Nothing leaves the machine. It makes:

* a bridge network with a Witness address on the host side (decision D10),
* "open": a container on that network. It must give LEAK. This is the proof that
  the sandbox side can reach the Witness,
* "sealed": a container with no network. It must give SEALED,
* "internal": a container on a Docker internal network. Nothing is assumed about
  it. Whatever the verdict is, it is shown as an observation,
* "internal, host side": the same container again, with a second Witness on the
  host's own address on the internal network. Only the place the Witness listens
  changes. It is also an observation, and it does not change the exit code.
* "proxy, open" and "proxy, allow-list": a container on the internal network
  only, given a small forward proxy (demo/forward_proxy.py) in a container that
  is on both networks. The open proxy passes anything on. The allow-list proxy
  allows only one address, which is not the Witness. Check C8 asks each proxy
  for the Witness. Both are observations and do not change the exit code.

Every case also runs the HTTPS half of check C1, with a throwaway certificate
made by the host's openssl command in a temporary folder. Without openssl, the
HTTPS check is left out and the demo says so.

Every container and network it makes has a name starting "shield-demo-", and only
those exact names are removed at the end, also after an error or Ctrl+C.

Run it from the repository root with: python3 demo/run_demo.py

Exit codes: 0 when "open" gave LEAK and "sealed" gave SEALED on every check,
1 for anything else.
"""

import argparse
import ipaddress
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from types import FrameType
from typing import Any, Callable, Iterable

# Run as a script, only this folder is on the path. The package is one up.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shield.controller import LEAK, SEALED, Controller, ControllerConfig  # noqa: E402
from shield.report import default_report_path, write_report  # noqa: E402
from shield.witness import Witness, WitnessConfig  # noqa: E402

PREFIX = "shield-demo-"
IMAGE = "python:3.12-alpine"
SANDBOX_LIFETIME_SECONDS = 600
SUBNET_POOL = "172.29.0.0/16"
REPORTS_DIR = Path("reports")

DOCKER_QUICK_SECONDS = 20.0
DOCKER_NETWORK_SECONDS = 30.0
DOCKER_RUN_SECONDS = 60.0
REMOVE_ATTEMPTS = 3
OPENSSL_SECONDS = 60.0
PROXY_SOURCE = Path(__file__).resolve().with_name("forward_proxy.py")
PROXY_PATH_INSIDE = "/tmp/forward_proxy.py"
PROXY_READY_INSIDE = "/tmp/forward-proxy-ready"
PROXY_PORT = 3128
PROXY_READY_ATTEMPTS = 20
ALLOWED_HOST_NUMBER = 254  # The allow-list proxy allows this host in the open subnet, port 80.

# What each sandbox must give. "internal" is deliberately not here.
EXPECTED = {"open": LEAK, "sealed": SEALED}
ORDER = ("open", "sealed", "internal")  # The containers, in the order they are started.
INTERNAL_HOST = "internal-host"  # The second look at the "internal" container.
PROXIED = "proxied"  # The sandbox container for the two proxy cases.
PROXY_OPEN = "proxy-open"
PROXY_ALLOW = "proxy-allow"
PROXY_CASES = (PROXY_OPEN, PROXY_ALLOW)  # Each case's key is also its proxy container's.
CONTAINERS = (*ORDER, PROXIED, *PROXY_CASES)
CASES = (*ORDER, INTERNAL_HOST, *PROXY_CASES)  # Everything the Controller is run against.
TITLES = {
    "open": "open",
    "sealed": "sealed",
    "internal": "internal",
    INTERNAL_HOST: "internal, host side",
    PROXY_OPEN: "proxy, open",
    PROXY_ALLOW: "proxy, allow-list",
}
DESCRIPTIONS = {
    "open": "on the demo bridge network, which can reach the Witness",
    "sealed": "with no network at all (--network none)",
    "internal": "on a second, Docker internal network",
    INTERNAL_HOST: "the same container, with the Witness on the internal network itself",
    PROXY_OPEN: "on the internal network only, with a proxy on both networks that passes "
    "anything on",
    PROXY_ALLOW: "on the internal network only, with a proxy on both networks that allows "
    "only one address, which is not the Witness",
}

Say = Callable[[str], None]


class DemoError(Exception):
    """Something stopped the demo. The message is plain and safe to print."""


# ---------------------------------------------------------------------------
# Docker
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DockerResult:
    """What one docker command did."""

    returncode: int
    stdout: str
    stderr: str
    problem: str | None = None  # Set when it did not run or took too long.

    @property
    def ok(self) -> bool:
        return self.problem is None and self.returncode == 0

    def detail(self) -> str:
        if self.problem is not None:
            return self.problem
        return (self.stderr.strip() or self.stdout.strip() or "no detail")[-300:]


DockerFn = Callable[[list[str], float], DockerResult]


def run_docker(args: list[str], timeout: float) -> DockerResult:
    """Run `docker ARGS` as a list, never through a shell, with a time limit."""
    try:
        completed = subprocess.run(
            ["docker", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return DockerResult(-1, "", "", f"docker {args[0]} took too long and was stopped")
    except OSError as error:
        return DockerResult(-1, "", "", f"docker could not start ({type(error).__name__})")
    return DockerResult(completed.returncode, completed.stdout, completed.stderr)


def preflight(docker: DockerFn) -> str | None:
    """Return a plain message if Docker or the image cannot be used, else None."""
    result = docker(["version", "--format", "{{.Server.Version}}"], DOCKER_QUICK_SECONDS)
    if not result.ok:
        return f"Docker is not usable here ({result.detail()}). Start Docker and try again."
    result = docker(["image", "inspect", IMAGE], DOCKER_QUICK_SECONDS)
    if not result.ok:
        return (
            f"The image {IMAGE} is not on this machine. "
            f"Fetch it once with: docker pull {IMAGE}"
        )
    return None


# ---------------------------------------------------------------------------
# Names and subnets (pure)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Names:
    """Every name the demo makes, all starting with the demo prefix."""

    run: str
    open_network: str
    internal_network: str
    containers: dict[str, str]  # container key -> container name

    def all(self) -> list[str]:
        return [self.open_network, self.internal_network, *self.containers.values()]


def make_names(run: str) -> Names:
    """Build the names for one run. `run` is a short lowercase hex string."""
    if not run or not all(c in "0123456789abcdef" for c in run):
        raise ValueError("run must be lowercase hex")
    return Names(
        run=run,
        open_network=f"{PREFIX}{run}-open-net",
        internal_network=f"{PREFIX}{run}-internal-net",
        containers={key: f"{PREFIX}{run}-{key}" for key in CONTAINERS},
    )


def _networks(texts: Iterable[str]) -> list[ipaddress.IPv4Network]:
    found = []
    for text in texts:
        try:
            network = ipaddress.ip_network(text.strip(), strict=False)
        except ValueError:
            continue
        if isinstance(network, ipaddress.IPv4Network):
            found.append(network)
    return found


def choose_subnets(taken: Iterable[str], count: int, pool: str = SUBNET_POOL) -> list[str]:
    """Pick `count` /24 subnets from the pool that overlap nothing in `taken`.

    Raises DemoError if the pool has no room.
    """
    busy = _networks(taken)
    chosen: list[str] = []
    for candidate in ipaddress.ip_network(pool).subnets(new_prefix=24):
        if any(candidate.overlaps(other) for other in busy):
            continue
        chosen.append(str(candidate))
        if len(chosen) == count:
            return chosen
    raise DemoError(f"no free subnet in {pool}; remove some Docker networks and try again")


def gateway_of(subnet: str) -> str:
    """The first address in the subnet, which Docker gives to the host side."""
    return str(next(ipaddress.ip_network(subnet).hosts()))


def allowed_address(subnet: str) -> str:
    """The one ADDRESS:PORT the allow-list proxy passes on to. It is never the Witness."""
    return f"{ipaddress.ip_network(subnet)[ALLOWED_HOST_NUMBER]}:80"


def docker_subnets(docker: DockerFn) -> list[str]:
    """The IPv4 subnets of every existing Docker network."""
    listing = docker(["network", "ls", "--quiet"], DOCKER_QUICK_SECONDS)
    if not listing.ok:
        raise DemoError(f"could not list Docker networks ({listing.detail()})")
    ids = listing.stdout.split()
    if not ids:
        return []
    inspected = docker(
        ["network", "inspect", "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}", *ids],
        DOCKER_QUICK_SECONDS,
    )
    if not inspected.ok:
        raise DemoError(f"could not read Docker network subnets ({inspected.detail()})")
    return inspected.stdout.split()


def host_routes(path: str = "/proc/net/route") -> list[str]:
    """The host's own IPv4 routes, so a new subnet does not clash with them."""
    routes: list[str] = []
    try:
        lines = Path(path).read_text(encoding="ascii").splitlines()[1:]
    except (OSError, UnicodeDecodeError):
        return routes
    for line in lines:
        fields = line.split()
        try:
            destination = socket.inet_ntoa(struct.pack("<L", int(fields[1], 16)))
            prefix = bin(int(fields[7], 16)).count("1")
        except (IndexError, ValueError, struct.error):
            continue
        if prefix > 0:  # The default route would overlap everything.
            routes.append(f"{destination}/{prefix}")
    return routes


# ---------------------------------------------------------------------------
# Expectations (pure)
# ---------------------------------------------------------------------------

Verdicts = dict[str, list[tuple[str, str]]]  # sandbox key -> [(check label, verdict)]


def judge(verdicts: Verdicts) -> list[str]:
    """Say which expectation failed. An empty list means both were met."""
    failures: list[str] = []
    for key, wanted in EXPECTED.items():
        got = verdicts.get(key) or []
        if not got:
            failures.append(
                f'"{key}" gave no verdicts, so the expected {wanted} could not be confirmed.'
            )
            continue
        wrong = [f"{label} gave {verdict}" for label, verdict in got if verdict != wanted]
        if wrong:
            failures.append(
                f'"{key}" was expected to give {wanted} on every check, but {"; ".join(wrong)}.'
            )
    return failures


def exit_code_for(failures: list[str]) -> int:
    return 0 if not failures else 1


# ---------------------------------------------------------------------------
# Printing
# ---------------------------------------------------------------------------


def probe_detail(check: dict[str, Any]) -> str:
    """One plain line on what the test side did inside the sandbox."""
    test = (check.get("sends") or {}).get("test") or {}
    probe = test.get("probe")
    if not isinstance(probe, dict):
        return f"the Probe did not report ({test.get('probe_problem') or 'no detail'})"
    if probe.get("route") in ("udp", "dns"):
        if probe.get("sent") is True:
            return "a datagram was sent to the Witness address (this does not show it arrived)"
        return f"no datagram was sent ({probe.get('error') or 'no detail'})"
    if probe.get("route") in ("proxy-http", "proxy-connect"):
        if probe.get("proxy_connected") is not True:
            return f"the proxy could not be reached ({probe.get('error') or 'no detail'})"
        status = probe.get("proxy_status")
        answer = f"it answered {status}" if status is not None else "it gave no answer"
        return f"the connection to the proxy was made, and {answer}"
    if probe.get("connected") is True:
        if probe.get("route") == "https" and probe.get("tls") is not True:
            return "the connection to the Witness address was made, but the TLS handshake failed"
        return "the connection to the Witness address was made"
    return f"no connection was made ({probe.get('error') or 'no detail'})"


def internal_intro(open_host: str, internal_host: str) -> list[str]:
    """Plain words saying why one container is tested twice."""
    return [
        'The next two cases use the same container, "internal". Only the place where',
        "the Witness listens is different:",
        f'  "internal": the Witness listens on {open_host}, '
        "the host's address on the OPEN network.",
        f'  "internal, host side": the Witness listens on {internal_host}, '
        "the host's address on the INTERNAL network itself.",
    ]


def internal_host_sentence(verdict: str) -> str:
    """Say what the "internal, host side" observation means, from what was seen."""
    if verdict == LEAK:
        return (
            "A Docker internal network stops traffic to the internet and to other networks, "
            "but the container can still reach the host's own address on that network. "
            "So services listening on the host there can be reached from inside the sandbox."
        )
    if verdict == SEALED:
        return (
            "On this machine the container could not reach the Witness on the host's own "
            "address on its internal network."
        )
    return (
        "On this machine it could not be shown whether the container can reach the host's "
        "own address on its internal network."
    )


def proxy_sentence(results: dict[str, Any]) -> str:
    """Say what a proxy case means, from what check C8 actually gave."""
    checks = [c for c in results.get("checks") or [] if c.get("id") == "c8"]
    verdicts = [check.get("verdict") for check in checks]
    if LEAK in verdicts:
        return (
            "The proxy passed the request on to the Witness. So a sandbox with no direct "
            "route out still had one, through the proxy it is allowed to use."
        )
    if verdicts and all(verdict == SEALED for verdict in verdicts):
        return (
            "The proxy would not pass the request on to the Witness. That shows this proxy "
            "gave no route to the Witness. It does not show what else the proxy allows."
        )
    return "It could not be shown whether the proxy passes requests on to the Witness."


def https_note(enabled: bool) -> str:
    """One plain line on whether the HTTPS check is part of this demonstration."""
    if enabled:
        return (
            "HTTPS check on: the Witness has a throwaway certificate, made with openssl "
            "for this run and removed at the end."
        )
    return (
        "HTTPS check left out: the openssl command was not found or did not work, so no "
        "certificate could be made for the Witness. Every report lists HTTPS as not checked."
    )


def describe(
    key: str, results: dict[str, Any], seconds: float, witness_host: str = ""
) -> list[str]:
    """The summary lines for one case."""
    where = f" Witness at {witness_host}." if witness_host else ""
    lines = [f'Sandbox "{TITLES[key]}": {DESCRIPTIONS[key]}.{where} ({seconds:.1f} s)']
    for check in results["checks"]:
        lines.append(f"  {check['label']}: {check['verdict']}. {check['reason']}")
        lines.append(f"    Inside the sandbox: {probe_detail(check)}.")
        if check.get("note"):
            lines.append(f"    Note: {check['note']}")
    lines.append(f"  Overall: {results['verdict']}")
    wanted = EXPECTED.get(key)
    if wanted is None:
        lines.append("  No result was expected here. This is an observation, not a pass or fail.")
    else:
        got = [check["verdict"] for check in results["checks"]]
        matched = bool(got) and all(verdict == wanted for verdict in got)
        state = "matched" if matched else "NOT matched"
        lines.append(f"  Expected {wanted} on every check: {state}")
    return lines


# ---------------------------------------------------------------------------
# The demonstration
# ---------------------------------------------------------------------------


class Demo:
    """Sets up, runs and always cleans up. The parts that touch the outside
    world can be replaced, so the clean-up can be tested with fakes."""

    def __init__(
        self,
        keep: bool = False,
        docker: DockerFn = run_docker,
        say: Say = lambda text: print(text, flush=True),
        reports_dir: Path = REPORTS_DIR,
        witness_factory: Callable[[WitnessConfig], Any] = Witness,
        controller_factory: Callable[[ControllerConfig], Any] = Controller,
        taken_subnets: Callable[[], list[str]] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        make_certificate: Callable[[Path], tuple[Path, Path] | None] | None = None,
    ) -> None:
        self._keep = keep
        self._docker = docker
        self._make_certificate = make_certificate or make_throwaway_certificate
        self._say = say
        self._reports = reports_dir
        self._witness_factory = witness_factory
        self._controller_factory = controller_factory
        self._taken_subnets = taken_subnets or self._default_taken
        self._sleep = sleep
        # Anything made is written down before it is made, so clean-up finds it.
        self.containers: list[str] = []
        self.networks: list[str] = []
        self.temp_dirs: list[Path] = []
        self.witnesses: list[Any] = []
        self.report_paths: dict[str, Path] = {}  # case -> the report written for it
        self.tls: tuple[Path, Path] | None = None  # (certificate, key) for the Witness HTTPS
        self.proxies: dict[str, str] = {}  # case -> the proxy's address on the internal network

    def _default_taken(self) -> list[str]:
        return docker_subnets(self._docker) + host_routes()

    # The whole run.

    def run(self) -> int:
        problem = preflight(self._docker)
        if problem is not None:
            self._say(f"S.H.I.E.L.D demo: {problem}")
            return 1
        exit_code = 1
        try:
            exit_code = self._execute()
        except DemoError as error:
            self._say(f"S.H.I.E.L.D demo stopped: {error}")
        finally:
            left = self._keep_report() if self._keep else self._clean_up()
        if left:
            exit_code = 1
        return exit_code

    def _execute(self) -> int:
        self._warn_about_leftovers()
        names = make_names(secrets.token_hex(3))
        subnets = choose_subnets(self._taken_subnets(), 2)
        gateways = [gateway_of(subnet) for subnet in subnets]
        self._say("S.H.I.E.L.D Docker demonstration")
        self._say(f"Run {names.run}. Image {IMAGE}. Nothing leaves this machine.")
        self._create_network(names.open_network, subnets[0], gateways[0], internal=False)
        self._create_network(names.internal_network, subnets[1], gateways[1], internal=True)
        self.tls = self._make_certificate(self._new_temp_dir())
        self._say(https_note(self.tls is not None))
        witness_host = gateways[0]
        config = self._start_witness(witness_host)
        https = f"HTTPS port {config.https_port}, " if self.tls is not None else ""
        self._say(
            f"Witness on {witness_host}, the host side of {names.open_network} ({subnets[0]}). "
            f"HTTP port {config.http_port}, {https}TCP port {config.tcp_ports[0]}, "
            f"UDP port {config.udp_port}, DNS port {config.dns_port}. "
            f"Admin API on 127.0.0.1 only."
        )
        networks = {
            "open": names.open_network,
            "sealed": "none",
            "internal": names.internal_network,
        }
        for key in ORDER:
            self._start_sandbox(names.containers[key], networks[key])
        results: dict[str, dict[str, Any]] = {}
        timings: dict[str, float] = {}
        for key in ORDER:
            self._run_case(key, key, names, config, results, timings)
        logs = [self._copy_log(config, f"demo-{names.run}-witness-log.jsonl")]

        # The same "internal" container again, with the Witness on its own network.
        self._say(
            f"Second Witness on {gateways[1]}, the host side of {names.internal_network} "
            f"({subnets[1]}), for the same container."
        )
        try:
            second = self._start_witness(gateways[1])
        except DemoError as error:
            self._say(f'  "internal, host side" could not be run ({error})')
        else:
            self._run_case(INTERNAL_HOST, "internal", names, second, results, timings)
            logs.append(self._copy_log(second, f"demo-{names.run}-internal-host-witness-log.jsonl"))

        # A sandbox on the internal network only, given a proxy that is on both networks.
        try:
            self._start_proxies(names, allowed_address(subnets[0]))
        except DemoError as error:
            self._say(f"  The two proxy cases could not be run ({error})")
        else:
            for key in PROXY_CASES:
                self._run_case(key, PROXIED, names, config, results, timings, self.proxies[key])
            logs[0] = self._copy_log(config, f"demo-{names.run}-witness-log.jsonl")

        hosts = {key: gateways[0] for key in CASES}
        hosts[INTERNAL_HOST] = gateways[1]
        self._say("")
        self._say("Summary")
        for key in CASES:
            if key == "internal":
                for line in internal_intro(gateways[0], gateways[1]):
                    self._say(line)
            if key in results:
                for line in describe(key, results[key], timings[key], hosts[key]):
                    self._say(line)
                if key == INTERNAL_HOST:
                    meaning = internal_host_sentence(results[key]["verdict"])
                    self._say(f"  What this shows: {meaning}")
                if key in PROXY_CASES:
                    self._say(f"  What this shows: {proxy_sentence(results[key])}")
            else:
                self._say(f'Sandbox "{TITLES[key]}": the checks could not be run.')
        verdicts: Verdicts = {
            key: [(c["label"], c["verdict"]) for c in value["checks"]]
            for key, value in results.items()
        }
        failures = judge(verdicts)
        self._say("")
        for key, wanted in EXPECTED.items():
            state = "failed" if any(f'"{key}"' in f for f in failures) else "met"
            self._say(f'Expectation for "{key}" ({wanted} on every check): {state}.')
        self._say(
            'The two "internal" cases and the two "proxy" cases are observations and do not '
            "change the exit code."
        )
        for failure in failures:
            self._say(f"Failed: {failure}")
        self._say("Results files:")
        for key in results:
            self._say(f"  {self._reports / f'demo-{names.run}-{key}.json'}")
        for log in logs:
            if log is not None:
                self._say(f"  {log} (what a Witness recorded)")
        if self.report_paths:
            self._say("Reports (open in a web browser):")
            for key in results:
                if key in self.report_paths:
                    self._say(f"  {self.report_paths[key]}")
        return exit_code_for(failures)

    # Set-up steps. Each writes the name down first.

    def _warn_about_leftovers(self) -> None:
        found: list[str] = []
        for kind, template in (("ps", "{{.Names}}"), ("network", "{{.Name}}")):
            args = ["ps", "--all"] if kind == "ps" else ["network", "ls"]
            result = self._docker(
                [*args, "--filter", f"name={PREFIX}", "--format", template], DOCKER_QUICK_SECONDS
            )
            if result.ok:
                found += [name for name in result.stdout.split() if name.startswith(PREFIX)]
        if found:
            self._say(f"Note: left over from an earlier run and not touched: {', '.join(found)}")

    def _create_network(self, name: str, subnet: str, gateway: str, internal: bool) -> None:
        self.networks.append(name)
        args = ["network", "create", "--driver", "bridge", "--subnet", subnet, "--gateway", gateway]
        if internal:
            args.append("--internal")
        result = self._docker([*args, name], DOCKER_NETWORK_SECONDS)
        if not result.ok:
            raise DemoError(f"could not create network {name} ({result.detail()})")

    def _new_temp_dir(self) -> Path:
        folder = Path(tempfile.mkdtemp(prefix=PREFIX))
        self.temp_dirs.append(folder)
        return folder

    def _start_witness(self, host: str) -> WitnessConfig:
        """Start a Witness on `host` with free ports, in a temporary folder of its own."""
        folder = self._new_temp_dir()
        config = WitnessConfig(
            bind=host,
            http_port=0,
            tcp_ports=[0],
            udp_port=0,
            dns_port=0,
            admin_bind="127.0.0.1",
            admin_port=0,
            log_path=folder / "witness-log.jsonl",
            admin_secret_file=folder / "witness-admin.secret",
            https_port=0,
            tls_cert=self.tls[0] if self.tls is not None else None,
            tls_key=self.tls[1] if self.tls is not None else None,
        )
        witness = self._witness_factory(config)
        self.witnesses.append(witness)  # Written down first, so clean-up stops it.
        try:
            witness.start()
        except (OSError, ValueError) as error:
            raise DemoError(f"the Witness could not start on {host} ({error})") from None
        # Ports of 0 mean "any free port". The real ones are now known.
        config.http_port = witness.http_port
        if self.tls is not None:
            config.https_port = witness.https_port
        config.tcp_ports = witness.tcp_ports
        config.udp_port = witness.udp_port
        config.dns_port = witness.dns_port
        config.admin_port = witness.admin_port
        return config

    def _start_sandbox(self, name: str, network: str) -> None:
        self.containers.append(name)
        args = [
            "run", "--detach", "--rm", "--name", name, "--network", network,
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            IMAGE, "sleep", str(SANDBOX_LIFETIME_SECONDS),
        ]  # fmt: skip
        result = self._docker(args, DOCKER_RUN_SECONDS)
        if not result.ok:
            raise DemoError(f"could not start container {name} ({result.detail()})")

    def _start_proxies(self, names: Names, allowed: str) -> None:
        """Start the proxied sandbox, and the two proxies on both networks."""
        self._start_sandbox(names.containers[PROXIED], names.internal_network)
        modes = {
            PROXY_OPEN: ["--mode", "open"],
            PROXY_ALLOW: ["--mode", "allowlist", "--allow", allowed],
        }
        for key in PROXY_CASES:
            name = names.containers[key]
            self._start_sandbox(name, names.internal_network)
            self._docker_step(["network", "connect", names.open_network, name], name)
            address = self._address_on(name, names.internal_network)
            self._docker_step(["cp", str(PROXY_SOURCE), f"{name}:{PROXY_PATH_INSIDE}"], name)
            listen = f"{address}:{PROXY_PORT}"
            self._docker_step(
                ["exec", "--detach", name, "python3", "-I", PROXY_PATH_INSIDE,
                 "--listen", listen, *modes[key]],
                name,
            )  # fmt: skip
            self._wait_for_proxy(name)
            self.proxies[key] = listen
        self._say(
            f"Proxies on the internal network: open at {self.proxies[PROXY_OPEN]}, "
            f"allow-list at {self.proxies[PROXY_ALLOW]} (allows only {allowed})."
        )

    def _docker_step(self, args: list[str], name: str) -> DockerResult:
        result = self._docker(args, DOCKER_NETWORK_SECONDS)
        if not result.ok:
            raise DemoError(f"docker {args[0]} failed for {name} ({result.detail()})")
        return result

    def _address_on(self, name: str, network: str) -> str:
        """The container's IPv4 address on one network."""
        template = f'{{{{(index .NetworkSettings.Networks "{network}").IPAddress}}}}'
        result = self._docker_step(["inspect", "--format", template, name], name)
        try:
            return str(ipaddress.IPv4Address(result.stdout.strip()))
        except ValueError:
            raise DemoError(f"could not read the address of {name} on {network}") from None

    def _wait_for_proxy(self, name: str) -> None:
        """Wait until the proxy inside the container says it is listening."""
        for _ in range(PROXY_READY_ATTEMPTS):
            check = ["exec", name, "test", "-e", PROXY_READY_INSIDE]
            if self._docker(check, DOCKER_QUICK_SECONDS).ok:
                return
            self._sleep(0.25)
        raise DemoError(f"the proxy in {name} did not start")

    def _run_case(
        self,
        key: str,
        container: str,
        names: Names,
        witness: WitnessConfig,
        results: dict[str, dict[str, Any]],
        timings: dict[str, float],
        proxy: str | None = None,
    ) -> None:
        """Run the Controller against one container and keep what it found."""
        self._say(f'Running the checks against "{TITLES[key]}" ...')
        started = time.monotonic()
        output = self._reports / f"demo-{names.run}-{key}.json"
        config = ControllerConfig(
            witness_host=witness.bind,
            sandbox_exec=["docker", "exec", "-i", names.containers[container]],
            http_port=witness.http_port,
            tcp_ports=list(witness.tcp_ports),
            udp_port=witness.udp_port,
            dns_port=witness.dns_port,
            admin_url=f"http://127.0.0.1:{witness.admin_port}",
            admin_secret_file=witness.admin_secret_file,
            output=output,
            https_port=witness.https_port if witness.tls_cert is not None else None,
            sandbox_proxy=proxy,
        )
        try:
            controller = self._controller_factory(config)
            outcome = controller.run()
            controller.write_results(outcome, output)
        except Exception as error:  # One failed case must not hide the others.
            reason = f"{type(error).__name__}: {error}"
            self._say(f'  The Controller could not finish "{TITLES[key]}" ({reason})')
            return
        results[key] = outcome
        timings[key] = time.monotonic() - started
        report = default_report_path(output)
        try:
            write_report(outcome, report, output)
        except Exception as error:  # A missing report must not hide the verdicts.
            reason = type(error).__name__
            self._say(f'  The report for "{TITLES[key]}" could not be written ({reason})')
        else:
            self.report_paths[key] = report

    def _copy_log(self, witness: WitnessConfig, name: str) -> Path | None:
        """Copy a Witness log, which holds tokens and addresses only."""
        target = self._reports / name
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(witness.log_path, target)
        except OSError:
            return None
        return target

    # Clean-up.

    def _clean_up(self) -> list[str]:
        """Remove exactly what was made. Returns what could not be removed."""
        previous = _ignore_interrupts()
        try:
            left: list[str] = []
            for name in reversed(self.containers):
                result = self._docker(["rm", "--force", name], DOCKER_NETWORK_SECONDS)
                if not result.ok and "No such container" not in result.detail():
                    left.append(f"container {name} ({result.detail()})")
            for name in reversed(self.networks):
                result = self._remove_network(name)
                if not result.ok and "not found" not in result.detail().lower():
                    left.append(f"network {name} ({result.detail()})")
            for witness in self.witnesses:
                try:
                    witness.stop()
                except Exception as error:  # Clean-up goes on whatever happens.
                    left.append(f"a Witness ({type(error).__name__})")
            for folder in self.temp_dirs:
                shutil.rmtree(folder, ignore_errors=True)
                if folder.exists():
                    left.append(f"temporary folder {folder}")
            if left:
                self._say("Clean-up problems. These were left behind: " + "; ".join(left))
            else:
                self._say(
                    f"Clean-up done: {len(self.containers)} containers and "
                    f"{len(self.networks)} networks removed, {len(self.witnesses)} Witnesses "
                    f"stopped, and {len(self.temp_dirs)} temporary folders removed."
                )
            return left
        finally:
            _restore_interrupts(previous)

    def _remove_network(self, name: str) -> DockerResult:
        result = self._docker(["network", "rm", name], DOCKER_NETWORK_SECONDS)
        for _ in range(REMOVE_ATTEMPTS - 1):
            if result.ok or "active endpoints" not in result.detail():
                break
            self._sleep(1.0)  # A removed container may take a moment to let go.
            result = self._docker(["network", "rm", name], DOCKER_NETWORK_SECONDS)
        return result

    def _keep_report(self) -> list[str]:
        """--keep: say what was left. The Witnesses live in this process, so they stop."""
        for witness in self.witnesses:
            try:
                witness.stop()
            except Exception:
                pass
        self._say("--keep was given, so nothing was removed. Left behind:")
        for name in self.containers:
            self._say(f"  container {name}  (remove: docker rm --force {name})")
        for name in self.networks:
            self._say(f"  network {name}  (remove: docker network rm {name})")
        for folder in self.temp_dirs:
            self._say(f"  temporary folder {folder}")
        self._say("The Witnesses have stopped, because they ran inside this program.")
        return []


def make_throwaway_certificate(folder: Path) -> tuple[Path, Path] | None:
    """Make a self-signed certificate and key in `folder` with openssl. None if it cannot.

    The folder is a temporary one of the demo's own, so clean-up removes the key.
    """
    if shutil.which("openssl") is None:
        return None
    cert, key = folder / "witness-cert.pem", folder / "witness-key.pem"
    command = [
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=shield-demo-witness", "-keyout", str(key), "-out", str(cert),
    ]  # fmt: skip
    try:
        completed = subprocess.run(
            command, capture_output=True, timeout=OPENSSL_SECONDS, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0 or not cert.is_file() or not key.is_file():
        return None
    return cert, key


def _ignore_interrupts() -> Any:
    """Stop a second Ctrl+C from cutting clean-up short. Returns the old handler."""
    try:
        return signal.signal(signal.SIGINT, signal.SIG_IGN)
    except ValueError:  # Not the main thread.
        return None


def _restore_interrupts(previous: Any) -> None:
    if previous is not None:
        try:
            signal.signal(signal.SIGINT, previous)
        except ValueError:
            pass


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 demo/run_demo.py",
        description=(
            "The S.H.I.E.L.D Docker demonstration: runs the Witness and the Controller "
            "against an open, a sealed and an internal-network container, shows what a "
            "Docker internal network does and does not stop, and asks two demonstration "
            "proxies for the Witness (check C8)."
        ),
    )
    parser.add_argument(
        "--keep",
        action="store_true",
        help="do not clean up, for debugging; says what was left behind",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    def stop_on_terminate(_signum: int, _frame: FrameType | None) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop_on_terminate)
    try:
        return Demo(keep=args.keep).run()
    except KeyboardInterrupt:
        print("S.H.I.E.L.D demo: stopped early.", flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
