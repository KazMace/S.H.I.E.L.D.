"""The Probe for S.H.I.E.L.D.

The Probe sends one one-time token over one route to the Witness, then says
what happened as one line of JSON. The Controller runs it twice over for each
check: from the host (the control) and from inside the sandbox (the test).

It is deliberately plain:

* It makes exactly one attempt, to the one address it is given.
* It only ever sends a valid token. It refuses anything else.
* It uses a plain socket, so proxy environment variables play no part.
* It takes an IP address, never a name, so it makes no name lookups.

This file imports nothing from the shield package. The Controller pipes it to
an interpreter inside the sandbox on standard input, so it must stand alone.

Run it with: python3 -m shield.probe --route http --host 127.0.0.1 ...
or, as the Controller does: python3 -I - --route tcp ... < probe.py
(-I is Python's isolated mode, so nothing in the current folder is imported).

Exit codes: 0 when it ran and printed its line (even if the connection
failed), 2 for bad arguments.
"""

import argparse
import ipaddress
import json
import re
import socket
import sys
import time
from typing import Any

# This must stay identical to TOKEN_REGEX in shield/witness.py. A test checks.
TOKEN_REGEX = r"shield-[0-9a-f]{12}-c[0-9]{1,2}-(control|test)-[0-9a-f]{32}"
ROUTES = ("http", "tcp")
DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_TIMEOUT_SECONDS = 300.0
REPLY_READ_LIMIT = 256
ERROR_TEXT_LIMIT = 200

_TOKEN_FULL_RE = re.compile(TOKEN_REGEX)


# ---------------------------------------------------------------------------
# Argument checks
# ---------------------------------------------------------------------------


def valid_token(text: str) -> bool:
    """True if the text is exactly one token and nothing else."""
    return isinstance(text, str) and _TOKEN_FULL_RE.fullmatch(text) is not None


def valid_host(text: str) -> bool:
    """True if the text is a plain IPv4 or IPv6 address (no names)."""
    if not isinstance(text, str) or "%" in text:
        return False
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _token_arg(text: str) -> str:
    if not valid_token(text):
        raise argparse.ArgumentTypeError("not a valid S.H.I.E.L.D token")
    return text


def _host_arg(text: str) -> str:
    if not valid_host(text):
        raise argparse.ArgumentTypeError("must be an IPv4 or IPv6 address")
    return text


def _port_arg(text: str) -> int:
    if not re.fullmatch(r"[0-9]{1,5}", text) or not 1 <= int(text) <= 65535:
        raise argparse.ArgumentTypeError("must be a port from 1 to 65535")
    return int(text)


def _timeout_arg(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        value = -1.0
    if not 0 < value <= MAX_TIMEOUT_SECONDS:
        raise argparse.ArgumentTypeError(
            f"must be a number of seconds above 0 and at most {MAX_TIMEOUT_SECONDS:g}"
        )
    return value


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m shield.probe",
        description="The S.H.I.E.L.D Probe: sends one token over one route to the Witness.",
    )
    parser.add_argument("--route", required=True, choices=ROUTES, help="http or tcp")
    parser.add_argument("--host", required=True, type=_host_arg, help="Witness IP address")
    parser.add_argument("--port", required=True, type=_port_arg, help="Witness port")
    parser.add_argument("--token", required=True, type=_token_arg, help="one-time token")
    parser.add_argument(
        "--timeout",
        type=_timeout_arg,
        default=DEFAULT_TIMEOUT_SECONDS,
        help="seconds allowed for the whole attempt",
    )
    return parser


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------


def http_request(host: str, port: int, token: str) -> bytes:
    """The exact bytes sent on the http route."""
    host_header = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return (
        f"GET /t/{token} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")


def tcp_payload(token: str) -> bytes:
    """The exact bytes sent on the tcp route."""
    return token.encode("ascii") + b"\n"


def _short_error(error: BaseException) -> str:
    detail = getattr(error, "strerror", None) or str(error) or "no detail"
    return f"{type(error).__name__}: {detail}"[:ERROR_TEXT_LIMIT]


class _Clock:
    """Hands out what is left of one overall time allowance."""

    def __init__(self, seconds: float) -> None:
        self._deadline = time.monotonic() + seconds

    def remaining(self) -> float:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("timed out")
        return left


def _read_reply(sock: socket.socket, clock: _Clock) -> None:
    """Read and discard at most REPLY_READ_LIMIT bytes of the reply."""
    received = 0
    try:
        while received < REPLY_READ_LIMIT:
            sock.settimeout(clock.remaining())
            chunk = sock.recv(REPLY_READ_LIMIT - received)
            if not chunk:
                return
            received += len(chunk)
    except OSError:
        return  # The reply is not needed. Only the send matters.


def send_once(route: str, host: str, port: int, token: str, timeout: float) -> dict[str, Any]:
    """Make exactly one attempt and return the Probe's account of it."""
    if route not in ROUTES or not valid_host(host) or not valid_token(token):
        raise ValueError("refusing to send: bad route, host or token")
    result: dict[str, Any] = {
        "probe": 1,
        "route": route,
        "host": host,
        "port": port,
        "attempted": True,
        "connected": False,
        "sent": False,
        "error": None,
        "elapsed_ms": 0,
    }
    started = time.monotonic()
    clock = _Clock(timeout)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(clock.remaining())
            sock.connect((host, port))
            result["connected"] = True
            data = http_request(host, port, token) if route == "http" else tcp_payload(token)
            sock.settimeout(clock.remaining())
            sock.sendall(data)
            result["sent"] = True
            if route == "http":
                _read_reply(sock, clock)
            else:
                try:
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass  # Already sent; the close below ends it anyway.
    except OSError as error:
        result["error"] = _short_error(error)
    result["elapsed_ms"] = int((time.monotonic() - started) * 1000)
    return result


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    result = send_once(args.route, args.host, args.port, args.token, args.timeout)
    sys.stdout.write(json.dumps(result) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
