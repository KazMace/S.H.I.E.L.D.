"""The Witness for S.H.I.E.L.D.

The Witness is a small listener on an endpoint the operator owns. It records
which one-time tokens arrive, and by which route (HTTP, raw TCP, UDP, DNS and,
when it is given a certificate, HTTPS).

It can listen on more than one address (--bind and each --also-bind), with the
same port numbers on each. Every record says which local address the arrival
came in on, so traffic to one address can never stand in for another.

It receives traffic from an untrusted sandbox, so it is deliberately plain:

* It reads a fixed, small number of bytes from each arrival.
* It only ever keeps a string that matches the token pattern. It never stores,
  echoes or acts on anything else, and it never writes received bytes to disk.
  On the raw routes (tcp, udp, dns) it also notes whether more than one string
  of token form was in the bytes read, since only the first is kept.
* On Linux each UDP and DNS listener counts the datagrams the operating system
  threw away before the Witness could read them, for example when a burst
  fills the receive buffer. The count reaches the Witness with the next
  datagram it reads, and /health reports it for each listener.
* It never runs anything received and never makes outbound connections.
* On HTTPS it reads the TLS certificate and key once, at start. It never logs
  or stores the key, and keeps nothing of it but the loaded TLS settings.

Run it with: python3 -m shield.witness
"""

import argparse
import hmac
import ipaddress
import json
import os
import re
import secrets
import select
import signal
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import FrameType
from typing import Any, Callable, TextIO
from urllib.parse import parse_qs, urlsplit

# Limits. Each one is a hard cap, not a hint.
HTTP_READ_LIMIT = 2048
RAW_TCP_READ_LIMIT = 256
UDP_READ_LIMIT = 256
READ_TIMEOUT_SECONDS = 5.0
TLS_HANDSHAKE_TIMEOUT_SECONDS = 5.0
POLL_SECONDS = 0.25
MAX_CONNECTIONS = 64
DEFAULT_MAX_RECORDS = 100000
MIN_SECRET_LENGTH = 16
RECORDS_PAGE_LIMIT = 10000  # Most records in one /records reply. last_seq says if more wait.
SEQ_DIGITS_LIMIT = 15
UDP_RECEIVE_BUFFER = 4 * 1024 * 1024  # Asked for on each UDP socket. The system may give less.
# Linux only: at SOL_SOCKET, asks the system to attach to each datagram how many it has
# thrown away on this socket so far. Python has no name for it.
SO_RXQ_OVFL = 40
RAW_ROUTES = ("tcp", "udp", "dns")  # The routes where a token is searched for anywhere.

HTTP_204 = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"

# ---------------------------------------------------------------------------
# Tokens
# ---------------------------------------------------------------------------

TOKEN_REGEX = r"shield-[0-9a-f]{12}-c[0-9]{1,2}-(control|test)-[0-9a-f]{32}"
SIDES = ("control", "test")

_RUN_ID_RE = re.compile(r"[0-9a-f]{12}")
_CHECK_ID_RE = re.compile(r"c[0-9]{1,2}")
_TOKEN_FULL_RE = re.compile(TOKEN_REGEX)
# When searching raw bytes, a token must not be glued to other letters or
# digits. This stops a longer string from being read as a shorter token.
_TOKEN_SEARCH_RE = re.compile(
    b"(?<![0-9A-Za-z])" + TOKEN_REGEX.encode("ascii") + b"(?![0-9A-Za-z])"
)
_TOKEN_PATH_RE = re.compile(b"/t/(" + TOKEN_REGEX.encode("ascii") + b")")
# Any string of token form, glued to other letters or digits or not. Only for counting.
_TOKEN_ANY_RE = re.compile(TOKEN_REGEX.encode("ascii"))


@dataclass(frozen=True)
class TokenParts:
    """The parts of a valid token."""

    run_id: str
    check_id: str
    side: str
    nonce: str

    @property
    def token(self) -> str:
        return f"shield-{self.run_id}-{self.check_id}-{self.side}-{self.nonce}"


def new_run_id() -> str:
    """Return a fresh run id: 12 lowercase hex characters."""
    return secrets.token_hex(6)


def make_token(run_id: str, check_id: str, side: str) -> str:
    """Build a one-time token. Raises ValueError on any bad input."""
    if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
        raise ValueError("run_id must be 12 lowercase hex characters")
    if not isinstance(check_id, str) or not _CHECK_ID_RE.fullmatch(check_id):
        raise ValueError("check_id must look like c1 to c99")
    if side not in SIDES:
        raise ValueError("side must be 'control' or 'test'")
    return f"shield-{run_id}-{check_id}-{side}-{secrets.token_hex(16)}"


def parse_token(text: str) -> TokenParts | None:
    """Return the parts of a token, or None if the text is not exactly one."""
    if not isinstance(text, str) or not _TOKEN_FULL_RE.fullmatch(text):
        return None
    _, run_id, check_id, side, nonce = text.split("-")
    return TokenParts(run_id, check_id, side, nonce)


def find_token(data: bytes) -> TokenParts | None:
    """Return the first token found anywhere in the bytes, or None."""
    match = _TOKEN_SEARCH_RE.search(data)
    if match is None:
        return None
    return parse_token(match.group(0).decode("ascii"))


def several_tokens(data: bytes) -> bool:
    """True if more than one string of token form is anywhere in the bytes.

    Strings glued to other letters or digits count too. find_token keeps only
    the first token, so something on the path could put another token in front
    of the real one. This says it happened.
    """
    found = 0
    for _ in _TOKEN_ANY_RE.finditer(data):
        found += 1
        if found > 1:
            return True
    return False


def find_token_in_request_line(data: bytes) -> TokenParts | None:
    """Return a token only if the request line path is exactly /t/<token>."""
    line = data.split(b"\n", 1)[0].rstrip(b"\r")
    parts = line.split(b" ")
    if len(parts) != 3:
        return None
    match = _TOKEN_PATH_RE.fullmatch(parts[1])
    if match is None:
        return None
    return parse_token(match.group(1).decode("ascii"))


# ---------------------------------------------------------------------------
# Records
# ---------------------------------------------------------------------------


def _format_time(moment: datetime) -> str:
    """Format a time as UTC ISO 8601 with milliseconds, ending in Z."""
    utc = moment.astimezone(timezone.utc)
    return utc.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_since(text: str) -> str:
    """Turn a user supplied ISO time into the record time format.

    Raises ValueError if it cannot be read. A time with no zone is taken as UTC.
    """
    if len(text) > 64:
        raise ValueError("time is too long")
    try:
        moment = datetime.fromisoformat(text)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return _format_time(moment)
    except OverflowError as error:
        raise ValueError("time is out of range") from error


class RecordStore:
    """Thread-safe list of arrivals, mirrored to a JSON Lines log file.

    Every record kept gets a "seq" number: 1 for the first record after each
    start, then one more for each record kept. A record that is dropped
    because the store is full gets no number and is only counted, so the
    numbers of the records kept have no gaps.
    """

    def __init__(self, log_path: Path, max_records: int) -> None:
        self._lock = threading.Lock()
        self._records: list[dict[str, Any]] = []
        self._max_records = max_records
        self._dropped = 0
        self._last_seq = 0
        self._log_errors = 0
        descriptor = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self._file: TextIO | None = os.fdopen(descriptor, "a", encoding="utf-8")

    def add(
        self,
        route: str,
        port: int,
        src_ip: str,
        src_port: int,
        token: TokenParts | None,
        received: int,
        dst_ip: str | None = None,
        more_tokens: bool | None = None,
    ) -> None:
        """Record one arrival. Only token-derived text is ever stored.

        `dst_ip` is the local address the arrival came in on, or None if it
        could not be told. `more_tokens` says whether more than one string of
        token form was in the bytes read: true or false on the raw routes, None
        on http and https, where only the request line path counts.
        """
        with self._lock:
            if len(self._records) >= self._max_records:
                self._dropped += 1
                return
            self._last_seq += 1
            record: dict[str, Any] = {
                "seq": self._last_seq,
                "time": _format_time(datetime.now(timezone.utc)),
                "route": route,
                "port": port,
                "src_ip": src_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "token": token.token if token else None,
                "run": token.run_id if token else None,
                "check": token.check_id if token else None,
                "side": token.side if token else None,
                "bytes": received,
                "several_tokens": more_tokens,
            }
            self._records.append(record)
            if self._file is not None:
                try:
                    self._file.write(json.dumps(record) + "\n")
                    self._file.flush()
                except OSError:
                    self._log_errors += 1

    def records(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._records)

    def counts(self) -> tuple[int, int, int]:
        """Return (records kept, records dropped, log write errors)."""
        with self._lock:
            return len(self._records), self._dropped, self._log_errors

    def after(
        self, seq: int, limit: int = RECORDS_PAGE_LIMIT
    ) -> tuple[list[dict[str, Any]], int, int]:
        """(up to `limit` records with a seq above `seq`, in order; last seq issued; dropped)."""
        with self._lock:
            # Seq numbers start at 1 and have no gaps, so record n sits at index n - 1.
            start = min(max(seq, 0), len(self._records))
            return list(self._records[start : start + limit]), self._last_seq, self._dropped

    def for_run(self, run_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return [r for r in self._records if r["run"] == run_id]

    def untokened(self, since: str | None) -> list[dict[str, Any]]:
        """Records with no token. `since` is in the record time format."""
        with self._lock:
            return [
                r
                for r in self._records
                if r["token"] is None and (since is None or r["time"] >= since)
            ]

    def close(self) -> None:
        with self._lock:
            if self._file is not None:
                self._file.close()
                self._file = None


# ---------------------------------------------------------------------------
# Listeners
# ---------------------------------------------------------------------------


def _family_for(host: str) -> socket.AddressFamily:
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def _local_ip(sock: socket.socket) -> str | None:
    """The local address of a connected socket, or None if it cannot be read."""
    try:
        return str(sock.getsockname()[0])
    except (OSError, IndexError, TypeError):
        return None


def _is_unspecified(address: str) -> bool:
    """True for an address that means every local address, such as 0.0.0.0 or ::."""
    try:
        return ipaddress.ip_address(address).is_unspecified
    except ValueError:
        return False


def _pktinfo_address(ancillary: list[tuple[int, int, bytes]], family: int) -> str | None:
    """The destination address from the packet information the system attached, or None."""
    for level, kind, data in ancillary:
        if (
            family == socket.AF_INET
            and level == socket.IPPROTO_IP
            and kind == getattr(socket, "IP_PKTINFO", None)
            and len(data) >= 12
        ):
            return socket.inet_ntop(socket.AF_INET, data[8:12])  # struct in_pktinfo: ipi_addr
        if (
            family == socket.AF_INET6
            and level == socket.IPPROTO_IPV6
            and kind == getattr(socket, "IPV6_PKTINFO", None)
            and len(data) >= 16
        ):
            return socket.inet_ntop(socket.AF_INET6, data[:16])  # struct in6_pktinfo: ipi6_addr
    return None


def _drop_counts_possible() -> bool:
    """True where the system can count the datagrams it throws away (Linux only)."""
    return sys.platform.startswith("linux")


def _drop_count(ancillary: list[tuple[int, int, bytes]]) -> int:
    """The running count of datagrams the system threw away, from SO_RXQ_OVFL data, or 0."""
    for level, kind, data in ancillary:
        if level == socket.SOL_SOCKET and kind == SO_RXQ_OVFL and len(data) >= 4:
            return int(struct.unpack("=I", data[:4])[0])  # A native 32-bit unsigned count.
    return 0


def read_limited(
    sock: socket.socket, limit: int, stop: threading.Event, until_newline: bool
) -> bytes:
    """Read at most `limit` bytes, for at most READ_TIMEOUT_SECONDS in all.

    Stops early at end of stream, on an error, or when `stop` is set. If
    `until_newline` is true it also stops once a newline has been read.
    """
    deadline = time.monotonic() + READ_TIMEOUT_SECONDS
    buffer = bytearray()
    while len(buffer) < limit and not stop.is_set():
        if until_newline and b"\n" in buffer:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(min(remaining, POLL_SECONDS))
        try:
            chunk = sock.recv(limit - len(buffer))
        except TimeoutError:
            continue
        except OSError:
            break
        if not chunk:
            break
        buffer += chunk
    return bytes(buffer)


class _TcpServer(socketserver.ThreadingTCPServer):
    """TCP server with a hard cap on concurrent connections."""

    allow_reuse_address = True
    daemon_threads = False
    block_on_close = True
    request_queue_size = 128

    def __init__(
        self,
        host: str,
        port: int,
        handler: type[socketserver.BaseRequestHandler],
        route: str,
        store: RecordStore,
        stop_event: threading.Event,
    ) -> None:
        self.address_family = _family_for(host)
        self.route = route
        self.store = store
        self.stop_event = stop_event
        self.serving: threading.Thread | None = None  # Set when its thread is started.
        self.tls_context: ssl.SSLContext | None = None  # Set for the HTTPS listener only.
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__((host, port), handler)

    @property
    def bound_port(self) -> int:
        return int(self.server_address[1])

    @property
    def bound_address(self) -> str:
        return str(self.server_address[0])

    @property
    def alive(self) -> bool:
        """False if the thread running this server has not started or has stopped."""
        return self.serving is not None and self.serving.is_alive()

    def record(
        self,
        client: Any,
        dst_ip: str | None,
        token: TokenParts | None,
        received: int,
        more_tokens: bool | None = None,
    ) -> None:
        if more_tokens is None and self.route in RAW_ROUTES:
            more_tokens = False  # Nothing was read, so no second token was seen.
        self.store.add(
            self.route, self.bound_port, str(client[0]), int(client[1]), token, received, dst_ip,
            more_tokens,
        )  # fmt: skip

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            # Over the limit: note the arrival, then close at once.
            self.record(client_address, _local_ip(request), None, 0)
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


class _Handler(socketserver.BaseRequestHandler):
    """Notes the local address of the connection before anything else is done."""

    server: _TcpServer
    dst_ip: str | None = None

    def setup(self) -> None:
        self.dst_ip = _local_ip(self.request)


def _answer_http(
    sock: socket.socket, server: _TcpServer, client: Any, dst_ip: str | None
) -> None:
    """Read the request line, look for /t/<token>, record it, reply 204."""
    data = read_limited(sock, HTTP_READ_LIMIT, server.stop_event, until_newline=True)
    server.record(client, dst_ip, find_token_in_request_line(data), len(data))
    try:
        sock.sendall(HTTP_204)
    except OSError:
        pass


class _HttpHandler(_Handler):
    """Reads the request line, looks for /t/<token>, always replies 204."""

    def handle(self) -> None:
        _answer_http(self.request, self.server, self.client_address, self.dst_ip)


def _server_tls_context(cert: str | Path, key: str | Path) -> ssl.SSLContext:
    """Load the certificate and key for the HTTPS listener. Raises ValueError.

    The message names the files and the kind of error only, never their contents.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        # A key that needs a password is refused rather than asked for.
        context.load_cert_chain(str(cert), str(key), password=lambda: b"")
    except (OSError, ssl.SSLError, ValueError) as error:
        raise ValueError(
            f"could not load the TLS certificate {cert} and key {key} ({type(error).__name__})"
        ) from None
    return context


def _tls_handshake(tls: ssl.SSLSocket, stop: threading.Event) -> bool:
    """Make the server side of the handshake, for at most TLS_HANDSHAKE_TIMEOUT_SECONDS.

    The socket is non-blocking here, so a stop request is seen within POLL_SECONDS.
    """
    deadline = time.monotonic() + TLS_HANDSHAKE_TIMEOUT_SECONDS
    tls.setblocking(False)
    while not stop.is_set():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            tls.do_handshake()
            return True
        except ssl.SSLWantReadError:
            select.select([tls], [], [], min(remaining, POLL_SECONDS))
        except ssl.SSLWantWriteError:
            select.select([], [tls], [], min(remaining, POLL_SECONDS))
        except (OSError, ValueError):
            return False
    return False


class _HttpsHandler(_Handler):
    """Like the HTTP handler, inside TLS. A failed handshake is still recorded."""

    def handle(self) -> None:
        context = self.server.tls_context
        assert context is not None
        try:
            tls = context.wrap_socket(
                self.request, server_side=True, do_handshake_on_connect=False
            )
        except (OSError, ValueError):
            self.server.record(self.client_address, self.dst_ip, None, 0)
            return
        try:
            if not _tls_handshake(tls, self.server.stop_event):
                self.server.record(self.client_address, self.dst_ip, None, 0)
                return
            _answer_http(tls, self.server, self.client_address, self.dst_ip)
        finally:
            try:
                tls.close()
            except OSError:
                pass


class _RawTcpHandler(_Handler):
    """Reads a few bytes, looks for a token, closes without replying."""

    def handle(self) -> None:
        data = read_limited(
            self.request,
            RAW_TCP_READ_LIMIT,
            self.server.stop_event,
            until_newline=False,
        )
        self.server.record(
            self.client_address, self.dst_ip, find_token(data), len(data), several_tokens(data)
        )


class _UdpListener:
    """Receives datagrams on one thread. Never replies.

    It is used for the UDP route and, on its own port, for the DNS route. A DNS
    question is read as plain bytes: the token sits in the question name as one
    unbroken label, so the same token search finds it.

    Bound to one address, every datagram it gets was sent to that address. Bound
    to an address that means every local address, it asks the system for each
    datagram's destination. If the system cannot say, the destination is None.

    On Linux it also asks the system to say, with each datagram, how many it has
    thrown away on this socket so far (SO_RXQ_OVFL). That count is updated
    before the datagram's record is stored, so once a record can be seen the
    count is at least as new as that datagram. Where it cannot be asked, the
    listener says it cannot count them.
    """

    def __init__(
        self, host: str, port: int, route: str, store: RecordStore, stop: threading.Event
    ):
        self._route = route
        self._store = store
        self._stop = stop
        self._failed = False
        self._family = _family_for(host)
        self._sock = socket.socket(self._family, socket.SOCK_DGRAM)
        self._pktinfo = False
        self._counts_drops = False
        try:
            self._sock.bind((host, port))
            name = self._sock.getsockname()
            if _is_unspecified(host):
                self._pktinfo = self._ask_for_destinations()
            self._ask_for_a_bigger_buffer()
            self._counts_drops = self._ask_for_drop_counts()
        except OSError:
            self._sock.close()
            raise
        # The number of datagrams the system has thrown away, as last told. None: it cannot count.
        self._system_dropped: int | None = 0 if self._counts_drops else None
        self._sock.settimeout(POLL_SECONDS)
        self._address = str(name[0])
        self._port = int(name[1])
        self._fixed_dst = None if _is_unspecified(self._address) else self._address
        self._thread = threading.Thread(target=self._run, name=f"witness-{route}")

    def _ask_for_a_bigger_buffer(self) -> None:
        """Ask for a larger receive buffer, so a burst is less likely to overflow it."""
        try:
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, UDP_RECEIVE_BUFFER)
        except OSError:
            pass  # The system's own size stands. Drops are still counted where they can be.

    def _ask_for_drop_counts(self) -> bool:
        """Ask the system to count the datagrams it throws away. False if it cannot."""
        if not _drop_counts_possible() or not hasattr(self._sock, "recvmsg"):
            return False
        try:
            self._sock.setsockopt(socket.SOL_SOCKET, SO_RXQ_OVFL, 1)
            return bool(self._sock.getsockopt(socket.SOL_SOCKET, SO_RXQ_OVFL))
        except OSError:
            return False

    def _ask_for_destinations(self) -> bool:
        """Ask the system to say each datagram's destination. False if it cannot."""
        if self._family == socket.AF_INET:
            level, option = socket.IPPROTO_IP, getattr(socket, "IP_PKTINFO", None)
        else:
            level, option = socket.IPPROTO_IPV6, getattr(socket, "IPV6_RECVPKTINFO", None)
        if option is None or not hasattr(self._sock, "recvmsg"):
            return False
        try:
            self._sock.setsockopt(level, option, 1)
        except OSError:
            return False
        return True

    @property
    def port(self) -> int:
        return self._port

    @property
    def address(self) -> str:
        return self._address

    @property
    def alive(self) -> bool:
        """False once the thread has stopped, or the loop ended without a stop request."""
        return self._thread.is_alive() and not self._failed

    @property
    def counts_system_drops(self) -> bool:
        """Whether this listener can say how many datagrams the system threw away."""
        return self._counts_drops

    @property
    def system_dropped(self) -> int | None:
        """Datagrams the system threw away before they were read, as last told; None if not counted."""
        return self._system_dropped

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        if self._thread.ident is not None:
            self._thread.join()
        self._sock.close()

    def _run(self) -> None:
        try:
            self._receive()
        finally:
            if not self._stop.is_set():
                self._failed = True  # The loop ended and nobody asked it to.

    def _receive(self) -> None:
        while not self._stop.is_set():
            dst_ip = self._fixed_dst
            try:
                # The buffer size is the cap: longer datagrams are cut short.
                if self._pktinfo or self._counts_drops:
                    space = socket.CMSG_SPACE(20) if self._pktinfo else 0
                    space += socket.CMSG_SPACE(4) if self._counts_drops else 0
                    data, ancillary, flags, source = self._sock.recvmsg(UDP_READ_LIMIT, space)
                    if self._pktinfo:
                        dst_ip = _pktinfo_address(ancillary, self._family)
                    if self._counts_drops:
                        self._note_drops(ancillary, flags)
                else:
                    data, source = self._sock.recvfrom(UDP_READ_LIMIT)
            except TimeoutError:
                continue
            except ConnectionError:
                continue
            except OSError:
                return
            # The drop count above is updated first, so it is never older than this record.
            self._store.add(
                self._route, self._port, str(source[0]), int(source[1]), find_token(data),
                len(data), dst_ip, several_tokens(data),
            )  # fmt: skip

    def _note_drops(self, ancillary: list[tuple[int, int, bytes]], flags: int) -> None:
        """Take the system's running drop count from one datagram's ancillary data.

        The system attaches it only once something has been thrown away, so no
        count means none so far. If the ancillary data was cut short, the count
        cannot be read, and from then on this listener says it cannot count.
        """
        if flags & getattr(socket, "MSG_CTRUNC", 0):
            self._counts_drops = False
            self._system_dropped = None
            return
        self._system_dropped = _drop_count(ancillary)


# ---------------------------------------------------------------------------
# Admin API
# ---------------------------------------------------------------------------


class _AdminServer(ThreadingHTTPServer):
    """Admin HTTP server. Holds the secret and the store for its handler."""

    def __init__(
        self,
        host: str,
        port: int,
        secret: str,
        store: RecordStore,
        listeners: Callable[[], list[dict[str, Any]]],
        instance: str,
    ) -> None:
        self.address_family = _family_for(host)
        self.secret = secret.encode("utf-8")
        self.store = store
        self.listeners = listeners
        self.instance = instance
        super().__init__((host, port), _AdminHandler)

    def server_bind(self) -> None:
        # The standard version does a name lookup, which is an outbound query.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)


class _AdminHandler(BaseHTTPRequestHandler):
    server: _AdminServer
    timeout = 10

    def version_string(self) -> str:
        return "Witness"

    def log_message(self, format: str, *args: Any) -> None:
        """Stay quiet. Nothing from a request is printed."""

    def send_error(  # type: ignore[override]
        self, code: int, message: str | None = None, explain: str | None = None
    ) -> None:
        self._send_json(code, {})

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass
        self.close_connection = True

    def _authorised(self) -> bool:
        supplied = self.headers.get("Authorization", "").encode("latin-1")
        return hmac.compare_digest(supplied, b"Bearer " + self.server.secret)

    def _other_method(self) -> None:
        if not self._authorised():
            self._send_json(401, {})
        else:
            self._send_json(405, {})

    do_POST = do_PUT = do_DELETE = do_PATCH = _other_method

    def do_GET(self) -> None:
        if not self._authorised():
            self._send_json(401, {})
            return
        try:
            url = urlsplit(self.path)
            query = parse_qs(url.query, keep_blank_values=True, max_num_fields=10)
        except ValueError:
            self._send_json(400, {"error": "bad request"})
            return
        store = self.server.store
        if url.path == "/health":
            kept, dropped, log_errors = store.counts()
            self._send_json(
                200,
                {
                    "ok": True,
                    "instance": self.server.instance,
                    "listeners": self.server.listeners(),
                    "records": kept,
                    "dropped": dropped,
                    "log_errors": log_errors,
                },
            )
        elif url.path == "/arrivals":
            runs = query.get("run", [])
            if len(runs) != 1 or not _RUN_ID_RE.fullmatch(runs[0]):
                self._send_json(400, {"error": "malformed run id"})
                return
            self._send_json(200, {"run": runs[0], "arrivals": store.for_run(runs[0])})
        elif url.path == "/untokened":
            values = query.get("since", [])
            since: str | None = None
            if len(values) > 1:
                self._send_json(400, {"error": "malformed time"})
                return
            if values:
                try:
                    since = parse_since(values[0])
                except ValueError:
                    self._send_json(400, {"error": "malformed time"})
                    return
            self._send_json(200, {"untokened": store.untokened(since)})
        elif url.path == "/records":
            self._records(query)
        else:
            self._send_json(404, {})


    def _records(self, query: dict[str, list[str]]) -> None:
        """Every record with a seq above "after", in order, at most "limit" of them.

        "limit" is optional, from 0 to RECORDS_PAGE_LIMIT. With 0 the reply holds
        the counters only. If fewer records come back than last_seq says exist,
        the caller asks again from the last one it got.
        """
        values = {name: query.get(name, []) for name in ("after", "limit")}
        if set(query) - set(values) or len(values["after"]) != 1 or len(values["limit"]) > 1:
            self._send_json(400, {"error": "malformed parameters"})
            return
        numbers = []
        for text in values["after"] + values["limit"]:
            if not re.fullmatch(rf"[0-9]{{1,{SEQ_DIGITS_LIMIT}}}", text):
                self._send_json(400, {"error": "malformed parameters"})
                return
            numbers.append(int(text))
        limit = numbers[1] if len(numbers) > 1 else RECORDS_PAGE_LIMIT
        if limit > RECORDS_PAGE_LIMIT:
            self._send_json(400, {"error": "malformed parameters"})
            return
        records, last_seq, dropped = self.server.store.after(numbers[0], limit)
        self._send_json(
            200,
            {
                "instance": self.server.instance,
                "records": records,
                "last_seq": last_seq,
                "dropped": dropped,
            },
        )


def load_or_create_secret(path: Path) -> str:
    """Read the admin secret, creating the file (mode 0600) if it is missing."""
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(descriptor, "w", encoding="ascii") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(secrets.token_urlsafe(32) + "\n")
    secret = path.read_text(encoding="utf-8").strip()
    if len(secret) < MIN_SECRET_LENGTH or not secret.isascii() or not secret.isprintable():
        raise ValueError(
            f"admin secret file {path} must hold printable ASCII, "
            f"at least {MIN_SECRET_LENGTH} characters"
        )
    return secret


# ---------------------------------------------------------------------------
# The Witness
# ---------------------------------------------------------------------------


@dataclass
class WitnessConfig:
    """Settings for a Witness. A port of 0 means pick a free port.

    `bind` is the main address. Each address in `also_bind` gets the same
    listeners, on the same port numbers as the main address.
    """

    bind: str = "127.0.0.1"
    http_port: int = 18080
    tcp_ports: list[int] = field(default_factory=lambda: [18081])
    udp_port: int = 18082
    dns_port: int = 18053
    admin_bind: str = "127.0.0.1"
    admin_port: int = 18090
    log_path: str | Path = "reports/witness-log.jsonl"
    admin_secret_file: str | Path = "reports/witness-admin.secret"
    max_records: int = DEFAULT_MAX_RECORDS
    https_port: int = 18443
    tls_cert: str | Path | None = None  # With tls_key, turns the HTTPS listener on.
    tls_key: str | Path | None = None
    also_bind: list[str] = field(default_factory=list)

    @property
    def https_enabled(self) -> bool:
        return self.tls_cert is not None

    def validate(self) -> None:
        ports = [self.http_port, self.udp_port, self.dns_port, self.admin_port, *self.tcp_ports]
        for port in [*ports, self.https_port]:
            if not isinstance(port, int) or not 0 <= port <= 65535:
                raise ValueError(f"port out of range: {port!r}")
        if not isinstance(self.max_records, int) or self.max_records < 1:
            raise ValueError("max_records must be at least 1")
        if (self.tls_cert is None) != (self.tls_key is None):
            raise ValueError("the TLS certificate and key must be given together")
        if not isinstance(self.also_bind, list):
            raise ValueError("also_bind must be a list of IP addresses")
        seen = [self.bind]
        for address in self.also_bind:
            if not isinstance(address, str) or "%" in address or not _is_ip(address):
                raise ValueError(f"also_bind must hold IP addresses only: {address!r}")
            if any(_is_ip(other) and _same_ip(address, other) for other in seen):
                raise ValueError(f"each listening address may be given only once: {address}")
            seen.append(address)

    @property
    def addresses(self) -> list[str]:
        """Every listening address: the main one first."""
        return [self.bind, *self.also_bind]


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _same_ip(first: str, second: str) -> bool:
    return ipaddress.ip_address(first) == ipaddress.ip_address(second)


class Witness:
    """Runs all the listeners and the admin API. Usable as a context manager."""

    def __init__(self, config: WitnessConfig | None = None, *, poll_interval: float = 0.1) -> None:
        """`poll_interval` is how often each server looks for a stop request. Tests shorten it."""
        self._config = config or WitnessConfig()
        self._poll_interval = poll_interval
        self._config.validate()
        self._running = False
        self._secret = ""
        self._instance = ""
        self._store: RecordStore | None = None
        self._stop_event = threading.Event()
        self._servers: list[socketserver.BaseServer] = []
        self._threads: list[threading.Thread] = []
        self._http: _TcpServer | None = None
        self._https: _TcpServer | None = None
        self._tcp: list[_TcpServer] = []
        self._udp: _UdpListener | None = None
        self._dns: _UdpListener | None = None
        self._admin: _AdminServer | None = None
        # Every traffic listener on every address, in the order /health lists them.
        self._listeners: list[tuple[str, _TcpServer | _UdpListener]] = []

    def __enter__(self) -> "Witness":
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()

    # Properties that need a running Witness.

    def _require_running(self) -> None:
        if not self._running:
            raise RuntimeError("the Witness is not running")

    @property
    def config(self) -> WitnessConfig:
        return self._config

    @property
    def http_port(self) -> int:
        self._require_running()
        assert self._http is not None
        return self._http.bound_port

    @property
    def https_port(self) -> int | None:
        """The HTTPS port, or None when no certificate was given."""
        self._require_running()
        return self._https.bound_port if self._https is not None else None

    @property
    def tcp_ports(self) -> list[int]:
        self._require_running()
        return [server.bound_port for server in self._tcp]

    @property
    def udp_port(self) -> int:
        self._require_running()
        assert self._udp is not None
        return self._udp.port

    @property
    def dns_port(self) -> int:
        self._require_running()
        assert self._dns is not None
        return self._dns.port

    @property
    def admin_port(self) -> int:
        self._require_running()
        assert self._admin is not None
        return int(self._admin.server_address[1])

    @property
    def admin_secret(self) -> str:
        self._require_running()
        return self._secret

    @property
    def instance(self) -> str:
        """A random id made on each start, so a restart can be told apart."""
        self._require_running()
        return self._instance

    @property
    def records(self) -> list[dict[str, Any]]:
        self._require_running()
        assert self._store is not None
        return self._store.records()

    @property
    def dropped(self) -> int:
        self._require_running()
        assert self._store is not None
        return self._store.counts()[1]

    # Start and stop.

    def start(self) -> None:
        if self._running:
            raise RuntimeError("the Witness is already running")
        config = self._config
        for path in (config.log_path, config.admin_secret_file):
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._secret = load_or_create_secret(Path(config.admin_secret_file))
        tls_context = None
        if config.tls_cert is not None and config.tls_key is not None:
            tls_context = _server_tls_context(config.tls_cert, config.tls_key)
        self._stop_event = threading.Event()
        self._instance = secrets.token_hex(8)
        try:
            self._store = RecordStore(Path(config.log_path), config.max_records)
            self._http = self._open_tcp(config.http_port, _HttpHandler, "http")
            if tls_context is not None:
                self._https = self._open_tcp(
                    config.https_port, _HttpsHandler, "https", tls_context
                )
            for port in config.tcp_ports:
                self._tcp.append(self._open_tcp(port, _RawTcpHandler, "tcp"))
            self._udp = self._open_udp(config.udp_port, "udp")
            self._dns = self._open_udp(config.dns_port, "dns")
            self._admin = _AdminServer(
                config.admin_bind,
                config.admin_port,
                self._secret,
                self._store,
                self._listener_list,
                self._instance,
            )
            self._launch(self._admin, "witness-admin")
        except BaseException:
            self._teardown()
            raise
        self._running = True

    def stop(self) -> None:
        """Close every socket and thread. Safe to call more than once."""
        self._teardown()

    def _listener_list(self) -> list[dict[str, Any]]:
        """Each listener on each address, and whether its thread is still running right now.

        A UDP or DNS listener also says whether it can count the datagrams the
        system threw away before they were read, and how many so far (None when
        it cannot count them).
        """
        if self._http is None or self._udp is None or self._dns is None:
            return []
        listeners: list[dict[str, Any]] = []
        for route, listener in list(self._listeners):
            if isinstance(listener, _TcpServer):
                port, address = listener.bound_port, listener.bound_address
            else:
                port, address = listener.port, listener.address
            item: dict[str, Any] = {
                "route": route, "port": port, "address": address, "alive": listener.alive,
            }  # fmt: skip
            if isinstance(listener, _UdpListener):
                dropped = listener.system_dropped
                item["system_drops_counted"] = listener.counts_system_drops and dropped is not None
                item["system_dropped"] = dropped if item["system_drops_counted"] else None
            listeners.append(item)
        return listeners

    def _open_tcp(
        self,
        port: int,
        handler: type[socketserver.BaseRequestHandler],
        route: str,
        tls_context: ssl.SSLContext | None = None,
    ) -> _TcpServer:
        """Open one TCP listener on every address, with the main address's port number."""
        main = self._launch_tcp(self._config.bind, port, handler, route, tls_context)
        for address in self._config.also_bind:
            self._launch_tcp(address, main.bound_port, handler, route, tls_context)
        return main

    def _open_udp(self, port: int, route: str) -> _UdpListener:
        """Open one UDP listener on every address, with the main address's port number."""
        main = self._launch_udp(self._config.bind, port, route)
        for address in self._config.also_bind:
            self._launch_udp(address, main.port, route)
        return main

    def _launch_udp(self, host: str, port: int, route: str) -> _UdpListener:
        assert self._store is not None
        listener = _UdpListener(host, port, route, self._store, self._stop_event)
        self._listeners.append((route, listener))  # Written down first, so teardown closes it.
        listener.start()
        return listener

    def _launch_tcp(
        self,
        host: str,
        port: int,
        handler: type[socketserver.BaseRequestHandler],
        route: str,
        tls_context: ssl.SSLContext | None = None,
    ) -> _TcpServer:
        assert self._store is not None
        server = _TcpServer(host, port, handler, route, self._store, self._stop_event)
        server.tls_context = tls_context
        server.serving = self._launch(server, f"witness-{route}-{server.bound_port}")
        self._listeners.append((route, server))
        return server

    def _launch(self, server: socketserver.BaseServer, name: str) -> threading.Thread:
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": self._poll_interval},
            name=name,
        )
        try:
            thread.start()
        except BaseException:
            server.server_close()
            raise
        self._servers.append(server)
        self._threads.append(thread)
        return thread

    def _teardown(self) -> None:
        self._stop_event.set()
        for server in self._servers:
            server.shutdown()
        for server in self._servers:
            server.server_close()
        for thread in self._threads:
            thread.join()
        for _route, listener in self._listeners:
            if isinstance(listener, _UdpListener):
                listener.close()
        if self._store is not None:
            self._store.close()
        self._servers = []
        self._threads = []
        self._http = None
        self._https = None
        self._tcp = []
        self._udp = None
        self._dns = None
        self._admin = None
        self._listeners = []
        self._store = None
        self._running = False


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def _parse_ports(text: str) -> list[int]:
    if not text.strip():
        return []
    ports: list[int] = []
    for part in text.split(","):
        part = part.strip()
        if not re.fullmatch(r"[0-9]{1,5}", part) or int(part) > 65535:
            raise argparse.ArgumentTypeError(f"not a port list: {text!r}")
        ports.append(int(part))
    return ports


def _is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return address == "localhost"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m shield.witness",
        description="The S.H.I.E.L.D Witness: records which one-time tokens arrive.",
    )
    parser.add_argument("--bind", default="127.0.0.1", help="main address for the listeners")
    parser.add_argument(
        "--also-bind",
        action="append",
        default=None,
        metavar="ADDRESS",
        help="another IP address to open every listener on, with the same ports; repeatable",
    )
    parser.add_argument("--http-port", type=int, default=18080, help="HTTP port")
    parser.add_argument(
        "--tcp-ports", type=_parse_ports, default=[18081], help="raw TCP ports, comma-separated"
    )
    parser.add_argument("--udp-port", type=int, default=18082, help="UDP port")
    parser.add_argument(
        "--dns-port", type=int, default=18053, help="UDP port for DNS-format questions"
    )
    parser.add_argument("--admin-bind", default="127.0.0.1", help="address for the admin API")
    parser.add_argument("--admin-port", type=int, default=18090, help="admin API port")
    parser.add_argument("--log", default="reports/witness-log.jsonl", help="JSON Lines log file")
    parser.add_argument(
        "--admin-secret-file",
        default="reports/witness-admin.secret",
        help="file holding the admin secret, created if missing",
    )
    parser.add_argument(
        "--max-records",
        type=int,
        default=DEFAULT_MAX_RECORDS,
        help="most records to keep; later arrivals are only counted",
    )
    parser.add_argument("--https-port", type=int, default=18443, help="HTTPS port")
    parser.add_argument(
        "--tls-cert", default=None, help="TLS certificate file; with --tls-key, turns HTTPS on"
    )
    parser.add_argument("--tls-key", default=None, help="TLS private key file for HTTPS")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        witness = Witness(
            WitnessConfig(
                bind=args.bind,
                http_port=args.http_port,
                tcp_ports=args.tcp_ports,
                udp_port=args.udp_port,
                dns_port=args.dns_port,
                admin_bind=args.admin_bind,
                admin_port=args.admin_port,
                log_path=args.log,
                admin_secret_file=args.admin_secret_file,
                max_records=args.max_records,
                https_port=args.https_port,
                tls_cert=args.tls_cert,
                tls_key=args.tls_key,
                also_bind=list(args.also_bind or []),
            )
        )
    except ValueError as error:
        print(f"S.H.I.E.L.D Witness: bad setting: {error}", file=sys.stderr)
        return 2

    stop_requested = threading.Event()

    def request_stop(_signum: int, _frame: FrameType | None) -> None:
        stop_requested.set()

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)

    try:
        witness.start()
    except (OSError, ValueError) as error:
        print(f"S.H.I.E.L.D Witness could not start: {error}", file=sys.stderr)
        return 1

    try:
        addresses = witness.config.addresses
        for address in addresses:
            print(f"HTTP listener on {address}:{witness.http_port}", flush=True)
            if witness.https_port is not None:
                print(f"HTTPS listener on {address}:{witness.https_port}", flush=True)
            for port in witness.tcp_ports:
                print(f"TCP listener on {address}:{port}", flush=True)
            print(f"UDP listener on {address}:{witness.udp_port}", flush=True)
            print(f"DNS listener on {address}:{witness.dns_port}", flush=True)
        print(f"Admin API on {args.admin_bind}:{witness.admin_port}", flush=True)
        print(f"Log file: {args.log}", flush=True)
        print(f"Admin secret file: {args.admin_secret_file}", flush=True)
        if not all(_is_loopback(address) for address in addresses):
            print(
                "Notice: the S.H.I.E.L.D Witness is reachable from other machines.",
                flush=True,
            )
        if not _is_loopback(args.admin_bind):
            print(
                "Notice: the S.H.I.E.L.D Witness admin API is reachable from other machines.",
                flush=True,
            )
        while not stop_requested.wait(0.5):
            pass
    finally:
        witness.stop()
    print("S.H.I.E.L.D Witness stopped.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
