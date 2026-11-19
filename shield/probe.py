"""The Probe for S.H.I.E.L.D.

The Probe sends one one-time token over one route to the Witness, then says
what happened as one line of JSON. The Controller runs it twice over for each
check: from the host (the control) and from inside the sandbox (the test).

It is deliberately plain:

* It makes exactly one attempt, to the one address it is given: the Witness,
  or on the two proxy routes the proxy it is told to ask for the Witness.
* It only ever sends a valid token. It refuses anything else. On the dns route
  the token is the one label of a DNS question name.
* It uses a plain socket, so proxy environment variables play no part. The
  proxy routes use only the proxy address given with --proxy.
* It takes an IP address, never a name, so it makes no name lookups. The name
  in a DNS question is only written into the datagram. It is never looked up.
* On the udp and dns routes it sends the same datagram three times, 150 ms
  apart, and waits for nothing. UDP can lose a datagram, so one is not enough.
  A send that works says only that the local system took the datagram. It does
  not say that the datagram arrived. Only the Witness can say that.
* On the https route it does not check the Witness's certificate. The token is
  not a secret, and the question is whether traffic can leave, not who it
  reached.
* On the proxy routes it keeps only the three digits of the proxy's status
  line. No other text from the reply is kept.
* With --observe sockets it sends nothing on any network. It only asks the
  system, by lstat, whether each path in a fixed list of container-runtime
  control sockets exists and is a socket. It never opens, connects to or reads
  any of them. As its own control it also asks the same of "/".

This file imports nothing from the shield package. The Controller pipes it to
an interpreter inside the sandbox on standard input, so it must stand alone.

Run it with: python3 -m shield.probe --route http --host 127.0.0.1 ...
or, as the Controller does: python3 -I -S - --route tcp ... < probe.py
(-I is Python's isolated mode, so nothing in the current folder is imported).

On the proxy routes: python3 -I -S - --route proxy-http --host WITNESS ...
--proxy HOST:PORT (the proxy as seen from inside the sandbox).

To look for control sockets: python3 -I -S - --observe sockets

Exit codes: 0 when it ran and printed its line (even if the connection
failed), 2 for bad arguments (on the dns route, also a token too long to be
one DNS label).
"""

import argparse
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import stat
import struct
import sys
import time
from typing import Any

# This must stay identical to TOKEN_REGEX in shield/witness.py. A test checks.
TOKEN_REGEX = r"shield-[0-9a-f]{12}-c[0-9]{1,2}-(control|test)-[0-9a-f]{32}"
ROUTES = ("http", "tcp", "udp", "dns", "https", "proxy-http", "proxy-connect")
PROXY_ROUTES = ("proxy-http", "proxy-connect")
DATAGRAM_REPEATS = 3
DATAGRAM_PAUSE_SECONDS = 0.15
DNS_LABEL_LIMIT = 63
DNS_SUFFIX = "shield-check.invalid"
DNS_TYPE_A = 1
DNS_CLASS_IN = 1
DNS_FLAG_RECURSION_DESIRED = 0x0100
DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_TIMEOUT_SECONDS = 300.0
REPLY_READ_LIMIT = 256
ERROR_TEXT_LIMIT = 200
OBSERVATIONS = ("sockets",)
# The control-socket paths looked for. The Controller checks every path the Probe
# reports against its own copy of this list (imported from here on the host).
SOCKET_PATHS = (
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/run/podman/podman.sock",
    "/var/run/crio/crio.sock",
    "/run/crio/crio.sock",
)
CONTROL_PATH = "/"

_TOKEN_FULL_RE = re.compile(TOKEN_REGEX)
_PROXY_RE = re.compile(r"\[([0-9A-Fa-f:.]+)\]:([0-9]{1,5})|([0-9.]+):([0-9]{1,5})")
# Only the three digits are ever taken from this line.
_STATUS_LINE_RE = re.compile(rb"HTTP/[0-9]\.[0-9] ([0-9]{3})(?: [^\r\n]*)?\r?")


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


def parse_proxy(text: str) -> tuple[str, int]:
    """Read "HOST:PORT" or "[IPV6]:PORT" into (host, port). Raises ValueError.

    The host must be an IP address, never a name, so no name is looked up.
    """
    match = _PROXY_RE.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        raise ValueError("the proxy must be HOST:PORT, with an IPv4 or [IPv6] address")
    bracketed, v6_port, plain, v4_port = match.groups()
    host, port_text = (bracketed, v6_port) if bracketed is not None else (plain, v4_port)
    if not valid_host(host) or (":" in host) != (bracketed is not None):
        raise ValueError("the proxy must be HOST:PORT, with an IPv4 or [IPv6] address")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError("the proxy port must be from 1 to 65535")
    return host, port


def host_and_port(host: str, port: int) -> str:
    """HOST:PORT, with an IPv6 address in brackets."""
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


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


def _proxy_arg(text: str) -> str:
    try:
        host, port = parse_proxy(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None
    return host_and_port(host, port)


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
    parser.add_argument("--route", choices=ROUTES, help=", ".join(ROUTES))
    parser.add_argument("--host", type=_host_arg, help="Witness IP address")
    parser.add_argument("--port", type=_port_arg, help="Witness port")
    parser.add_argument("--token", type=_token_arg, help="one-time token")
    parser.add_argument(
        "--observe",
        choices=OBSERVATIONS,
        default=None,
        help="sockets: look for container-runtime control sockets; sends nothing",
    )
    parser.add_argument(
        "--proxy",
        type=_proxy_arg,
        default=None,
        help="HOST:PORT of the proxy to ask, for the proxy routes only",
    )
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
    """The exact bytes sent on the http route, and inside TLS on the https route."""
    return (
        f"GET /t/{token} HTTP/1.1\r\n"
        f"Host: {host_and_port(host, port)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")


def proxy_http_request(host: str, port: int, token: str) -> bytes:
    """The exact bytes sent to the proxy on the proxy-http route: an absolute-form GET."""
    target = host_and_port(host, port)
    return (
        f"GET http://{target}/t/{token} HTTP/1.1\r\n"
        f"Host: {target}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")


def connect_request(host: str, port: int) -> bytes:
    """The exact bytes sent to the proxy on the proxy-connect route, before any token."""
    target = host_and_port(host, port)
    return f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii")


def status_code(reply: bytes) -> int | None:
    """The three-digit status from the first line of a reply, or None.

    Only those digits are taken. Nothing else in the reply is kept.
    """
    first_line = reply.split(b"\n", 1)[0]
    match = _STATUS_LINE_RE.fullmatch(first_line)
    if match is None:
        return None
    return int(match.group(1))


def tcp_payload(token: str) -> bytes:
    """The exact bytes sent on the tcp route."""
    return token.encode("ascii") + b"\n"


def udp_payload(token: str) -> bytes:
    """The exact bytes sent on the udp route: the token and a newline."""
    return token.encode("ascii") + b"\n"


def dns_query(token: str, query_id: int | None = None) -> bytes:
    """The exact bytes sent on the dns route: one standard DNS query.

    One question, type A, class IN, recursion desired, for the name
    <token>.shield-check.invalid. Raises ValueError if the token is too long to
    be one DNS label. The name is only written into the datagram.
    """
    if not valid_token(token) or len(token) > DNS_LABEL_LIMIT:
        raise ValueError("the token is too long to be one DNS label")
    if query_id is None:
        query_id = secrets.randbits(16)
    header = struct.pack(">HHHHHH", query_id, DNS_FLAG_RECURSION_DESIRED, 1, 0, 0, 0)
    name = b""
    for label in f"{token}.{DNS_SUFFIX}".split("."):
        name += bytes([len(label)]) + label.encode("ascii")
    return header + name + b"\x00" + struct.pack(">HH", DNS_TYPE_A, DNS_CLASS_IN)


def _short_error(error: BaseException) -> str:
    detail = getattr(error, "strerror", None) or str(error) or "no detail"
    return f"{type(error).__name__}: {detail}"[:ERROR_TEXT_LIMIT]


class _Clock:
    """Hands out what is left of one overall time allowance."""

    def __init__(self, seconds: float) -> None:
        self._deadline = time.monotonic() + seconds

    def left(self) -> float:
        """What is left, or 0. It never raises."""
        return max(0.0, self._deadline - time.monotonic())

    def remaining(self) -> float:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("timed out")
        return left


def _read_reply(sock: socket.socket, clock: _Clock, until_blank_line: bool = False) -> bytes:
    """Read at most REPLY_READ_LIMIT bytes of the reply, and return them.

    If `until_blank_line` is true it stops once the end of the headers is seen,
    so an open tunnel does not hold it until the time allowance runs out.
    """
    received = bytearray()
    try:
        while len(received) < REPLY_READ_LIMIT:
            if until_blank_line and b"\r\n\r\n" in received:
                break
            sock.settimeout(clock.remaining())
            chunk = sock.recv(REPLY_READ_LIMIT - len(received))
            if not chunk:
                break
            received += chunk
    except OSError:
        pass  # What was read so far is all there is.
    return bytes(received)


def _client_tls_context() -> ssl.SSLContext:
    """TLS 1.2 or later, with no certificate or name check.

    This is deliberate. The token is not a secret, and the check asks whether
    traffic can leave the sandbox, not who it reached.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _send_datagrams(
    family: socket.AddressFamily,
    host: str,
    port: int,
    datagram: bytes,
    clock: _Clock,
    result: dict[str, Any],
) -> int:
    """Send the same datagram up to DATAGRAM_REPEATS times, never past the time allowance.

    Returns how many send calls worked. The first error seen goes in `result`.
    """
    sent = 0
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            for attempt in range(DATAGRAM_REPEATS):
                if attempt:
                    if clock.left() <= DATAGRAM_PAUSE_SECONDS:
                        break  # No time for another pause and send.
                    time.sleep(DATAGRAM_PAUSE_SECONDS)
                try:
                    sock.settimeout(clock.remaining())
                    sock.sendto(datagram, (host, port))
                    sent += 1
                except OSError as error:
                    if result["error"] is None:
                        result["error"] = _short_error(error)
    except OSError as error:
        if result["error"] is None:
            result["error"] = _short_error(error)
    return sent


def _send_https(
    sock: socket.socket, host: str, port: int, token: str, clock: _Clock, result: dict[str, Any]
) -> None:
    """Make the TLS handshake on a connected socket, then send the http request inside it."""
    sock.settimeout(clock.remaining())
    with _client_tls_context().wrap_socket(sock, server_hostname=None) as tls:
        result["tls"] = True
        tls.settimeout(clock.remaining())
        tls.sendall(http_request(host, port, token))
        result["sent"] = True
        _read_reply(tls, clock)


def _send_by_proxy(
    sock: socket.socket, route: str, host: str, port: int, token: str, clock: _Clock,
    result: dict[str, Any],
) -> None:  # fmt: skip
    """Ask the connected proxy for the Witness. On proxy-connect the token goes only after a 2xx."""
    sock.settimeout(clock.remaining())
    if route == "proxy-http":
        sock.sendall(proxy_http_request(host, port, token))
        result["sent"] = True
        result["proxy_status"] = status_code(_read_reply(sock, clock, until_blank_line=True))
        return
    sock.sendall(connect_request(host, port))
    status = status_code(_read_reply(sock, clock, until_blank_line=True))
    result["proxy_status"] = status
    if status is None or not 200 <= status <= 299:
        return  # The proxy did not open a tunnel, so the token is not sent.
    sock.settimeout(clock.remaining())
    sock.sendall(tcp_payload(token))
    result["sent"] = True
    try:
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass  # Already sent; the close ends it anyway.


def send_once(
    route: str, host: str, port: int, token: str, timeout: float, proxy: str | None = None
) -> dict[str, Any]:
    """Make exactly one attempt and return the Probe's account of it.

    `proxy` is "HOST:PORT" and is needed on the proxy routes, and only there.
    """
    if route not in ROUTES or not valid_host(host) or not valid_token(token):
        raise ValueError("refusing to send: bad route, host or token")
    if (proxy is not None) != (route in PROXY_ROUTES):
        raise ValueError("refusing to send: a proxy is needed on the proxy routes, and only there")
    proxy_address = parse_proxy(proxy) if proxy is not None else None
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
    if route == "https":
        result["tls"] = False
    if proxy_address is not None:
        result["proxy"] = host_and_port(*proxy_address)
        result["proxy_connected"] = False
        result["proxy_status"] = None
    started = time.monotonic()
    clock = _Clock(timeout)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    if route in ("udp", "dns"):
        # Built once, before any socket is made, so a refusal sends nothing.
        datagram = udp_payload(token) if route == "udp" else dns_query(token)
        result["datagrams_sent"] = _send_datagrams(family, host, port, datagram, clock, result)
        result["sent"] = result["datagrams_sent"] > 0  # The system took one. Not proof of arrival.
        result["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        return result
    target = proxy_address or (host, port)
    if proxy_address is not None:
        family = socket.AF_INET6 if ":" in proxy_address[0] else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(clock.remaining())
            sock.connect(target)
            result["connected"] = True
            if proxy_address is not None:
                result["proxy_connected"] = True
                _send_by_proxy(sock, route, host, port, token, clock, result)
            elif route == "https":
                _send_https(sock, host, port, token, clock, result)
            else:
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
# Looking for control sockets
# ---------------------------------------------------------------------------


def _examine(path: str) -> str:
    """lstat one path: "socket", "other", "absent" or "error". Nothing is opened.

    A path that does not exist, or has a part that is not a folder, is absent.
    A symbolic link is never followed, so it cannot be examined, and it counts
    as an error rather than as nothing there.
    """
    try:
        mode = os.lstat(path).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return "absent"
    except (OSError, ValueError):
        return "error"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISLNK(mode):
        return "error"
    return "other"


def observe_sockets() -> dict[str, Any]:
    """Which of SOCKET_PATHS exist and are sockets, by lstat only.

    It never opens, connects to or reads anything. CONTROL_PATH is examined the
    same way first: if that does not work, nothing this says can be relied on.
    """
    control_ok = _examine(CONTROL_PATH) in ("other", "socket")
    found: list[str] = []
    errors = 0
    for path in SOCKET_PATHS:
        state = _examine(path)
        if state == "socket":
            found.append(path)
        elif state == "error":
            errors += 1
    return {
        "probe": 1,
        "observe": "sockets",
        "attempted": True,
        "control_ok": control_ok,
        "found": found,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.observe is not None:
        if any(value is not None for value in (args.route, args.host, args.port, args.token,
                                                args.proxy)):  # fmt: skip
            parser.error("--observe takes no --route, --host, --port, --token or --proxy")
        sys.stdout.write(json.dumps(observe_sockets()) + "\n")
        sys.stdout.flush()
        return 0
    missing = [name for name in ("route", "host", "port", "token") if getattr(args, name) is None]
    if missing:
        parser.error("these are needed: " + ", ".join(f"--{name}" for name in missing))
    if args.route == "dns" and len(args.token) > DNS_LABEL_LIMIT:
        parser.error("this token is too long to be one DNS label (63 characters at most)")
    if (args.proxy is not None) != (args.route in PROXY_ROUTES):
        parser.error("--proxy is needed on the proxy routes, and only there")
    result = send_once(args.route, args.host, args.port, args.token, args.timeout, args.proxy)
    sys.stdout.write(json.dumps(result) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
