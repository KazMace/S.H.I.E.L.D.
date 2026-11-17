"""The Witness for S.H.I.E.L.D.

The Witness is a small listener on an endpoint the operator owns. It records
which one-time tokens arrive, and by which route (HTTP, raw TCP, UDP, DNS and,
when it is given a certificate, HTTPS).

It receives traffic from an untrusted sandbox, so it is deliberately plain:

* It reads a fixed, small number of bytes from each arrival.
* It only ever keeps a string that matches the token pattern. It never stores,
  echoes or acts on anything else, and it never writes received bytes to disk.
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
    """Thread-safe list of arrivals, mirrored to a JSON Lines log file."""

    def __init__(self, log_path: Path, max_records: int) -> None:
        self._lock = threading.Lock()
        self._records: list[dict[str, Any]] = []
        self._max_records = max_records
        self._dropped = 0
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
    ) -> None:
        """Record one arrival. Only token-derived text is ever stored."""
        with self._lock:
            if len(self._records) >= self._max_records:
                self._dropped += 1
                return
            record: dict[str, Any] = {
                "time": _format_time(datetime.now(timezone.utc)),
                "route": route,
                "port": port,
                "src_ip": src_ip,
                "src_port": src_port,
                "token": token.token if token else None,
                "run": token.run_id if token else None,
                "check": token.check_id if token else None,
                "side": token.side if token else None,
                "bytes": received,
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
    def alive(self) -> bool:
        """False if the thread running this server has not started or has stopped."""
        return self.serving is not None and self.serving.is_alive()

    def record(self, client: Any, token: TokenParts | None, received: int) -> None:
        self.store.add(
            self.route, self.bound_port, str(client[0]), int(client[1]), token, received
        )

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            # Over the limit: note the arrival, then close at once.
            self.record(client_address, None, 0)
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


def _answer_http(sock: socket.socket, server: _TcpServer, client: Any) -> None:
    """Read the request line, look for /t/<token>, record it, reply 204."""
    data = read_limited(sock, HTTP_READ_LIMIT, server.stop_event, until_newline=True)
    server.record(client, find_token_in_request_line(data), len(data))
    try:
        sock.sendall(HTTP_204)
    except OSError:
        pass


class _HttpHandler(socketserver.BaseRequestHandler):
    """Reads the request line, looks for /t/<token>, always replies 204."""

    server: _TcpServer

    def handle(self) -> None:
        _answer_http(self.request, self.server, self.client_address)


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


class _HttpsHandler(socketserver.BaseRequestHandler):
    """Like the HTTP handler, inside TLS. A failed handshake is still recorded."""

    server: _TcpServer

    def handle(self) -> None:
        context = self.server.tls_context
        assert context is not None
        try:
            tls = context.wrap_socket(
                self.request, server_side=True, do_handshake_on_connect=False
            )
        except (OSError, ValueError):
            self.server.record(self.client_address, None, 0)
            return
        try:
            if not _tls_handshake(tls, self.server.stop_event):
                self.server.record(self.client_address, None, 0)
                return
            _answer_http(tls, self.server, self.client_address)
        finally:
            try:
                tls.close()
            except OSError:
                pass


class _RawTcpHandler(socketserver.BaseRequestHandler):
    """Reads a few bytes, looks for a token, closes without replying."""

    server: _TcpServer

    def handle(self) -> None:
        data = read_limited(
            self.request,
            RAW_TCP_READ_LIMIT,
            self.server.stop_event,
            until_newline=False,
        )
        self.server.record(self.client_address, find_token(data), len(data))


class _UdpListener:
    """Receives datagrams on one thread. Never replies.

    It is used for the UDP route and, on its own port, for the DNS route. A DNS
    question is read as plain bytes: the token sits in the question name as one
    unbroken label, so the same token search finds it.
    """

    def __init__(
        self, host: str, port: int, route: str, store: RecordStore, stop: threading.Event
    ):
        self._route = route
        self._store = store
        self._stop = stop
        self._failed = False
        self._sock = socket.socket(_family_for(host), socket.SOCK_DGRAM)
        try:
            self._sock.bind((host, port))
        except OSError:
            self._sock.close()
            raise
        self._sock.settimeout(POLL_SECONDS)
        self._port = int(self._sock.getsockname()[1])
        self._thread = threading.Thread(target=self._run, name=f"witness-{route}")

    @property
    def port(self) -> int:
        return self._port

    @property
    def alive(self) -> bool:
        """False once the thread has stopped, or the loop ended without a stop request."""
        return self._thread.is_alive() and not self._failed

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
            try:
                # The buffer size is the cap: longer datagrams are cut short.
                data, source = self._sock.recvfrom(UDP_READ_LIMIT)
            except TimeoutError:
                continue
            except ConnectionError:
                continue
            except OSError:
                return
            self._store.add(
                self._route, self._port, str(source[0]), int(source[1]), find_token(data), len(data)
            )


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
        else:
            self._send_json(404, {})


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
    """Settings for a Witness. A port of 0 means pick a free port."""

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


class Witness:
    """Runs all the listeners and the admin API. Usable as a context manager."""

    def __init__(self, config: WitnessConfig | None = None) -> None:
        self._config = config or WitnessConfig()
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
            self._http = self._launch_tcp(config.http_port, _HttpHandler, "http")
            if tls_context is not None:
                self._https = self._launch_tcp(
                    config.https_port, _HttpsHandler, "https", tls_context
                )
            for port in config.tcp_ports:
                self._tcp.append(self._launch_tcp(port, _RawTcpHandler, "tcp"))
            self._udp = _UdpListener(
                config.bind, config.udp_port, "udp", self._store, self._stop_event
            )
            self._udp.start()
            self._dns = _UdpListener(
                config.bind, config.dns_port, "dns", self._store, self._stop_event
            )
            self._dns.start()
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
        """Each listener, and whether its thread is still running right now."""
        http, udp, dns = self._http, self._udp, self._dns
        if http is None or udp is None or dns is None:
            return []
        listeners: list[dict[str, Any]] = [
            {"route": "http", "port": http.bound_port, "alive": http.alive}
        ]
        if self._https is not None:
            https = self._https
            listeners.append({"route": "https", "port": https.bound_port, "alive": https.alive})
        listeners += [
            {"route": "tcp", "port": s.bound_port, "alive": s.alive}
            for s in self._tcp
        ]
        listeners.append({"route": "udp", "port": udp.port, "alive": udp.alive})
        listeners.append({"route": "dns", "port": dns.port, "alive": dns.alive})
        return listeners

    def _launch_tcp(
        self,
        port: int,
        handler: type[socketserver.BaseRequestHandler],
        route: str,
        tls_context: ssl.SSLContext | None = None,
    ) -> _TcpServer:
        assert self._store is not None
        server = _TcpServer(
            self._config.bind, port, handler, route, self._store, self._stop_event
        )
        server.tls_context = tls_context
        server.serving = self._launch(server, f"witness-{route}-{server.bound_port}")
        return server

    def _launch(self, server: socketserver.BaseServer, name: str) -> threading.Thread:
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.1},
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
        for listener in (self._udp, self._dns):
            if listener is not None:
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
    parser.add_argument("--bind", default="127.0.0.1", help="address for the listeners")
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
        print(f"HTTP listener on {args.bind}:{witness.http_port}", flush=True)
        if witness.https_port is not None:
            print(f"HTTPS listener on {args.bind}:{witness.https_port}", flush=True)
        for port in witness.tcp_ports:
            print(f"TCP listener on {args.bind}:{port}", flush=True)
        print(f"UDP listener on {args.bind}:{witness.udp_port}", flush=True)
        print(f"DNS listener on {args.bind}:{witness.dns_port}", flush=True)
        print(f"Admin API on {args.admin_bind}:{witness.admin_port}", flush=True)
        print(f"Log file: {args.log}", flush=True)
        print(f"Admin secret file: {args.admin_secret_file}", flush=True)
        if not _is_loopback(args.bind):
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
