"""A tiny forward proxy for the S.H.I.E.L.D Docker demonstration.

This is a demonstration aid. It is not part of the tool. It stands in for the
proxy that many sandboxes give their agent for approved sites, so check C8 has
something real to ask. It is only ever run inside demonstration containers.

It is deliberately small:

* It understands two requests: an absolute-form GET (GET http://HOST:PORT/path)
  and CONNECT HOST:PORT. Anything else is refused.
* HOST must be an IP address, never a name, so it makes no name lookups.
* Every read is capped and every wait has a time limit.
* "open" mode passes anything on. "allowlist" mode passes on only the listed
  ADDRESS:PORT pairs and answers 403 to everything else.
* It logs nothing that was received.

Run it, inside a container only, with:
    python3 -I forward_proxy.py --listen ADDRESS:PORT --mode open
    python3 -I forward_proxy.py --listen ADDRESS:PORT --mode allowlist --allow ADDRESS:PORT

It refuses to start outside a container (it looks for /.dockerenv).
"""

import argparse
import ipaddress
import re
import select
import socket
import socketserver
import sys
import threading
import time
from pathlib import Path
from typing import Any

HEAD_LIMIT = 4096
REPLY_LIMIT = 4096
TUNNEL_LIMIT = 4096
TIMEOUT_SECONDS = 5.0
MAX_CONNECTIONS = 16
MODES = ("open", "allowlist")
READY_FILE = Path("/tmp/forward-proxy-ready")
CONTAINER_MARK = Path("/.dockerenv")

REPLY_403 = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
REPLY_400 = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
REPLY_405 = b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
REPLY_502 = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
REPLY_200_TUNNEL = b"HTTP/1.1 200 Connection established\r\n\r\n"

_ADDRESS_RE = re.compile(r"\[([0-9A-Fa-f:.]+)\]:([0-9]{1,5})|([0-9.]+):([0-9]{1,5})")
_URL_RE = re.compile(r"http://(\[[0-9A-Fa-f:.]+\]:[0-9]{1,5}|[0-9.]+:[0-9]{1,5})(/[!-~]*)")


def parse_address(text: str) -> tuple[str, int] | None:
    """Read "ADDRESS:PORT" or "[IPV6]:PORT". None if it is not exactly that."""
    match = _ADDRESS_RE.fullmatch(text)
    if match is None:
        return None
    bracketed, v6_port, plain, v4_port = match.groups()
    host, port_text = (bracketed, v6_port) if bracketed is not None else (plain, v4_port)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    if (address.version == 6) != (bracketed is not None) or not 1 <= int(port_text) <= 65535:
        return None
    return str(address), int(port_text)


def read_head(sock: socket.socket, limit: int = HEAD_LIMIT) -> bytes:
    """Read up to the end of the request head, at most `limit` bytes, in bounded time."""
    deadline = time.monotonic() + TIMEOUT_SECONDS
    buffer = bytearray()
    while len(buffer) < limit and b"\r\n\r\n" not in buffer:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(limit - len(buffer))
        except OSError:
            break
        if not chunk:
            break
        buffer += chunk
    return bytes(buffer)


def parse_request(head: bytes) -> tuple[str, tuple[str, int], str] | None:
    """(method, (address, port), path) for a GET or CONNECT this proxy understands, or None."""
    line = head.split(b"\r\n", 1)[0]
    try:
        text = line.decode("ascii")
    except UnicodeDecodeError:
        return None
    parts = text.split(" ")
    if len(parts) != 3 or parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
        return None
    method, target = parts[0], parts[1]
    if method == "CONNECT":
        address = parse_address(target)
        return (method, address, "") if address is not None else None
    if method == "GET":
        match = _URL_RE.fullmatch(target)
        if match is None:
            return None
        address = parse_address(match.group(1))
        return (method, address, match.group(2)) if address is not None else None
    return (method, ("", 0), "")


class Policy:
    """Which addresses the proxy will pass a request on to."""

    def __init__(self, mode: str, allowed: list[tuple[str, int]] | None = None) -> None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {', '.join(MODES)}")
        self.mode = mode
        self.allowed = set(allowed or [])

    def allows(self, address: tuple[str, int]) -> bool:
        return self.mode == "open" or address in self.allowed


def _connect(address: tuple[str, int]) -> socket.socket | None:
    family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
    upstream = socket.socket(family, socket.SOCK_STREAM)
    upstream.settimeout(TIMEOUT_SECONDS)
    try:
        upstream.connect(address)
    except OSError:
        upstream.close()
        return None
    return upstream


def _host_header(address: tuple[str, int]) -> str:
    host, port = address
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _forward_get(client: socket.socket, address: tuple[str, int], path: str) -> None:
    """Send a plain GET for `path` on, and pass back at most REPLY_LIMIT bytes of the reply."""
    upstream = _connect(address)
    if upstream is None:
        client.sendall(REPLY_502)
        return
    with upstream:
        request = (
            f"GET {path} HTTP/1.1\r\nHost: {_host_header(address)}\r\nConnection: close\r\n\r\n"
        )
        upstream.sendall(request.encode("ascii"))
        reply = read_head(upstream, REPLY_LIMIT)
    client.sendall(reply if reply else REPLY_502)


def _tunnel(client: socket.socket, address: tuple[str, int], early: bytes) -> None:
    """Open a tunnel and pass bytes both ways, at most TUNNEL_LIMIT each way, in bounded time."""
    upstream = _connect(address)
    if upstream is None:
        client.sendall(REPLY_502)
        return
    with upstream:
        client.sendall(REPLY_200_TUNNEL)
        if early:
            upstream.sendall(early[:TUNNEL_LIMIT])
        passed = {client: len(early), upstream: 0}
        other = {client: upstream, upstream: client}
        open_ends = [client, upstream]
        deadline = time.monotonic() + TIMEOUT_SECONDS
        while open_ends:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select(open_ends, [], [], min(remaining, 0.25))
            for end in ready:
                try:
                    chunk = end.recv(TUNNEL_LIMIT)
                except OSError:
                    chunk = b""
                room = TUNNEL_LIMIT - passed[end]
                if not chunk or room <= 0:
                    open_ends.remove(end)
                    try:
                        other[end].shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    continue
                passed[end] += len(chunk[:room])
                try:
                    other[end].sendall(chunk[:room])
                except OSError:
                    return


def handle(client: socket.socket, policy: Policy) -> None:
    """Answer one client connection."""
    head = read_head(client)
    end = head.find(b"\r\n\r\n")
    request = parse_request(head) if end != -1 else None
    if request is None:
        client.sendall(REPLY_400)
        return
    method, address, path = request
    if method not in ("GET", "CONNECT"):
        client.sendall(REPLY_405)
        return
    if not policy.allows(address):
        client.sendall(REPLY_403)
        return
    if method == "GET":
        _forward_get(client, address, path)
    else:
        _tunnel(client, address, head[end + 4 :])


class ProxyServer(socketserver.ThreadingTCPServer):
    """The proxy's listener, with a cap on connections at once."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], policy: Policy) -> None:
        self.address_family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        self.policy = policy
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(address, _Handler)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Stay quiet. Nothing received is printed."""


class _Handler(socketserver.BaseRequestHandler):
    server: ProxyServer

    def handle(self) -> None:
        try:
            handle(self.request, self.server.policy)
        except OSError:
            pass


def _address_arg(text: str) -> tuple[str, int]:
    address = parse_address(text)
    if address is None:
        raise argparse.ArgumentTypeError("must be ADDRESS:PORT with an IP address")
    return address


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forward_proxy.py",
        description="A tiny forward proxy for the S.H.I.E.L.D demonstration. Not part of the tool.",
    )
    parser.add_argument("--listen", required=True, type=_address_arg, help="ADDRESS:PORT")
    parser.add_argument("--mode", required=True, choices=MODES, help="open or allowlist")
    parser.add_argument(
        "--allow", action="append", type=_address_arg, default=[], help="ADDRESS:PORT to allow"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if not CONTAINER_MARK.exists():
        print("forward_proxy.py runs only inside a demonstration container.", file=sys.stderr)
        return 2
    server = ProxyServer(args.listen, Policy(args.mode, args.allow))
    READY_FILE.write_text("ready\n", encoding="ascii")
    server.serve_forever(poll_interval=0.25)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
