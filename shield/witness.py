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
  of token form was in the bytes read. On every route each record lists every
  token of valid form in the bytes read ("tokens"), not only the first, so a
  real token behind a made-up one is still seen. On http and https the read
  covers the request line, then the headers and a body of stated length for
  as long as they keep coming, at most about a second more.
* On Linux each UDP and DNS listener counts the datagrams the operating system
  threw away before the Witness could read them, for example when a burst
  fills the receive buffer. The count reaches the Witness with the next
  datagram it reads, and /health reports it for each listener.
* It holds at most a set number of records. When full it pushes out the
  oldest, never a new arrival, and arrivals with no token have their own
  room, so noise cannot push out a token. /records says the highest number
  pushed out, so a reader knows if it missed one.
* Every connection it accepts leaves a record, even if handling it fails. A
  connection it cannot accept, for example when out of descriptors, is
  counted as dropped, so the Controller sees it as trouble.
* It never runs anything received and never makes outbound connections.
* On HTTPS it reads the TLS certificate and key once, at start. It never logs
  or stores the key, and keeps nothing of it but the loaded TLS settings.

Run it with: python3 -m shield.witness
"""

# The stop signals come before every other import. Run as a program, the Witness installs
# its handlers here, so a stop sent while the slow imports below are still loading is
# remembered and acted on once start-up reaches the wait. The interpreter has already
# loaded these three modules, so this adds no time.
import signal
import time
from types import FrameType


class _StopSignals:
    """SIGINT, SIGTERM and SIGHUP ask a Witness started from the command line to stop.

    SIGHUP comes when the terminal the Witness runs in is closed. It gets the
    same clean stop as the other two. If SIGHUP is already ignored (as under nohup), it stays
    ignored, so the Witness keeps running after the user logs out.

    The handler only sets a plain flag and takes no lock. Python runs a signal
    handler in the main thread between two steps of whatever that thread is
    doing. An earlier version set a threading.Event here while the main thread
    waited on the same Event. When the signal came while that wait held the
    Event's inner lock, set() waited for the lock in the very thread that held
    it, and the Witness never stopped. A stop sent just after start-up hit
    this now and then, under load.
    """

    SIGNALS = tuple(
        getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, name)
    )

    def __init__(self) -> None:
        self.requested = False

    def install(self) -> None:
        for signum in self.SIGNALS:
            if signum == getattr(signal, "SIGHUP", None) and signal.getsignal(signum) is signal.SIG_IGN:
                continue
            signal.signal(signum, self.request)

    def request(self, _signum: int, _frame: FrameType | None) -> None:
        self.requested = True

    def wait(self, poll_seconds: float | None = None) -> None:
        """Return once a stop is asked for: at most `poll_seconds` (POLL_SECONDS) after it."""
        if poll_seconds is None:
            poll_seconds = POLL_SECONDS
        while not self.requested:
            time.sleep(poll_seconds)  # A signal runs the handler, then the sleep goes on.


# Only when run as a program (python3 -m shield.witness); an import changes no handler.
_EARLY_STOP_SIGNALS: _StopSignals | None = None
if __name__ == "__main__":
    _EARLY_STOP_SIGNALS = _StopSignals()
    _EARLY_STOP_SIGNALS.install()

import argparse
import bisect
import errno
import heapq
import hmac
import ipaddress
import itertools
import json
import math
import os
import re
import secrets
import select
import socket
import socketserver
import ssl
import stat
import struct
import sys
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator, TextIO
from urllib.parse import parse_qs, urlsplit

from shield import VERSION_LINE

# Limits. Each one is a hard cap, not a hint.
HTTP_READ_LIMIT = 2048
RAW_TCP_READ_LIMIT = 256
UDP_READ_LIMIT = 256
READ_TIMEOUT_SECONDS = 5.0
# Once an HTTP request line is in, the rest (headers, body) is read only while it keeps coming:
# stop after HTTP_QUIET_SECONDS with nothing new, or HTTP_MORE_SECONDS in all. The record must be
# made soon after the request line whatever the sender does next. Something on the path that
# passed only the request line and held the connection open would otherwise delay the record
# past the Controller's settle time (3 s by default) and its last look, and a test that arrived
# would not be seen: a false SEALED.
HTTP_QUIET_SECONDS = 0.25
HTTP_MORE_SECONDS = 1.0
# The same on raw TCP, for the same reason, once the first data is in. A connection that sends
# nothing at all keeps READ_TIMEOUT_SECONDS. Before this, data followed by a held connection was
# recorded only after READ_TIMEOUT_SECONDS (5 s), later than the Controller's settle time.
RAW_TCP_QUIET_SECONDS = 0.25
RAW_TCP_MORE_SECONDS = 1.0
TLS_HANDSHAKE_TIMEOUT_SECONDS = 5.0
POLL_SECONDS = 0.25
MAX_CONNECTIONS = 64
ADMIN_MAX_CONNECTIONS = 16  # Admin connections handled at once. Any more are closed at once.
ADMIN_IDLE_SECONDS = 5.0  # An admin connection that sends nothing for this long is closed.
ADMIN_REQUEST_SECONDS = 10.0  # And one still open this long after it was accepted.
ACCEPT_RETRY_SECONDS = 0.05  # The pause after a failed accept, so a lasting shortage cannot spin.
PORT_TRIES = 20  # Port numbers tried for one route when port 0 must be free on every address.
DEFAULT_MAX_RECORDS = 100000  # Records held. When full, the oldest of the same kind is pushed out.
UNTOKENED_SHARE = 4  # 1/4 of the room is for arrivals with no token, the rest for tokens.
LOG_LIMIT_BYTES = 1024**3  # Most bytes one start writes to the log, so a flood cannot fill the disk.
MIN_SECRET_LENGTH = 16
RECORDS_PAGE_LIMIT = 10000  # Most records in one /records reply. last_seq says if more wait.
SEQ_DIGITS_LIMIT = 15
UDP_RECEIVE_BUFFER = 4 * 1024 * 1024  # Asked for on each UDP socket. The system may give less.
# Linux only: at SOL_SOCKET, asks the system to attach to each datagram how many it has
# thrown away on this socket so far. Python has no name for it.
SO_RXQ_OVFL = 40
RAW_ROUTES = ("tcp", "udp", "dns")  # The routes where a token is searched for anywhere.
TOKENS_LIMIT = 16  # Most tokens listed on one record ("tokens"). several_tokens says if there were more.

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


def all_tokens(data: bytes) -> list[str]:
    """Every string of token form anywhere in the bytes, in the order found, each once.

    Strings glued to other letters or digits count, as in several_tokens. At
    most TOKENS_LIMIT are listed; several_tokens says when there were more.
    The first token kept on a record can be a made-up one, so this list is how
    a reader sees a real token that came after it.
    """
    found: list[str] = []
    for match in _TOKEN_ANY_RE.finditer(data):
        text = match.group(0).decode("ascii")
        if text not in found:
            found.append(text)
            if len(found) == TOKENS_LIMIT:
                break
    return found


def _header_end(data: bytes) -> int | None:
    """Where the header block of an HTTP request ends (after its blank line), or None yet."""
    ends = [index + len(mark) for mark in (b"\r\n\r\n", b"\n\n") if (index := data.find(mark)) >= 0]
    return min(ends) if ends else None


_CONTENT_LENGTH_RE = re.compile(rb"(?im)^content-length[ \t]*:[ \t]*([0-9]{1,9})[ \t]*\r?$")


def http_request_complete(data: bytes) -> bool:
    """True once the request line, the headers and any body of stated length have all arrived.

    Every token in them is listed on the record, so the read goes on past the
    request line. A body is read only as far as its Content-Length says; a
    body with no stated length is read only as far as it came with the
    headers. HTTP_READ_LIMIT, HTTP_QUIET_SECONDS and HTTP_MORE_SECONDS still
    cap the read (read_http_request).
    """
    end = _header_end(data)
    if end is None:
        return False
    stated = _CONTENT_LENGTH_RE.search(data, 0, end)
    return len(data) >= end + (int(stated.group(1)) if stated else 0)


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


def _seq_of(record: dict[str, Any]) -> int:
    return int(record["seq"])


def _run_of(token_text: str) -> str:
    """The run id of a string of token form: the 12 characters after "shield-"."""
    return token_text[7:19]


class _Kept:
    """Records of one kind, in the order they were numbered, oldest first.

    Taking the oldest off only moves a start index. The list is cut down now
    and then, so a full store costs the same for each arrival however long it runs.
    """

    def __init__(self) -> None:
        self._items: list[dict[str, Any]] = []
        self._start = 0

    def __len__(self) -> int:
        return len(self._items) - self._start

    def append(self, record: dict[str, Any]) -> None:
        self._items.append(record)

    def pop_oldest(self) -> dict[str, Any]:
        record = self._items[self._start]
        self._start += 1
        if self._start >= 4096 or self._start * 2 >= len(self._items):
            del self._items[: self._start]
            self._start = 0
        return record

    def since(self, seq: int) -> Iterator[dict[str, Any]]:
        """The records numbered above `seq`, in order. Only while the store's lock is held."""
        first = bisect.bisect_right(self._items, seq, lo=self._start, key=_seq_of)
        return (self._items[index] for index in range(first, len(self._items)))


def _open_log(path: Path) -> TextIO:
    """Open the log to append to, refusing a symbolic link and anything but a regular file.

    O_NOFOLLOW makes the refusal part of the open itself, so a link put in
    place at the last moment is refused too. O_NONBLOCK stops a named pipe at
    the path from holding up the start.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.EMLINK):  # What O_NOFOLLOW gives for a link.
            raise ValueError(f"log file {path} is a symbolic link; give the path of a real file") from None
        raise
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError(f"log file {path} is not a regular file")
        os.set_blocking(descriptor, True)
    except BaseException:
        os.close(descriptor)
        raise
    return os.fdopen(descriptor, "a", encoding="utf-8")


class RecordStore:
    """Thread-safe store of arrivals, mirrored to a JSON Lines log file.

    Every arrival gets a "seq" number: 1 for the first after each start, then
    one more for each arrival. The numbers only ever go up.

    The store never refuses an arrival. It holds at most `max_records`, in two
    parts, each with its own room: a quarter for arrivals with no token, the
    rest for arrivals with a token of valid form. When a part is full, its
    oldest record is pushed out to make room. Each choice has a reason:

    * The oldest goes, not the newest, because the newest are the ones no
      reader has read yet. The old rule refused new arrivals once full, so a
      watch of three or four days, or a flood of a few seconds, made every
      later check NOT PROVEN and dropped a later test token (P4, W3).
    * Two parts, so noise with no token, however much of it, can never push
      out or block a record with a token. A test token that arrives during a
      flood stays held for the Controller or the watch to read. A flood of
      tokens of valid form can push out older records with a token, but only
      by being recorded itself, and what it pushed out shows as a gap.
    * A reader is told what it may have missed: `last_evicted` is the highest
      number pushed out so far, and every record numbered above it is still
      held. So a reader whose mark is below it has lost at least one record
      after its mark. A reader that checks the numbers it is given have no
      gap (D40) sees the same loss as a gap, and the check is NOT PROVEN.

    `dropped` counts arrivals that got no record and no number at all: a
    connection a listener could not accept, for example with the Witness out
    of descriptors. Each failed try counts, so one waiting connection can
    count more than once. Any rise means an arrival may have been missed.

    The log keeps every record, up to LOG_LIMIT_BYTES written in one start, so
    a flood cannot fill the disk. Past that, records are still held and
    served, but only counted as not logged.
    """

    def __init__(self, log_path: Path, max_records: int) -> None:
        self._lock = threading.Lock()
        self._untokened_room = max_records // UNTOKENED_SHARE
        self._tokened_room = max_records - self._untokened_room
        self._untokened = _Kept()
        self._tokened = _Kept()
        self._dropped = 0
        self._evicted = 0
        self._last_evicted = 0
        self._last_seq = 0
        self._log_errors = 0
        self._log_bytes = 0
        self._log_skipped = 0
        self._file: TextIO | None = _open_log(log_path)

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
        tokens: list[str] | None = None,
    ) -> None:
        """Record one arrival. Only token-derived text is ever stored.

        `dst_ip` is the local address the arrival came in on, or None if it
        could not be told. `more_tokens` says whether more than one string of
        token form was in the bytes read: true or false on the raw routes, None
        on http and https, where only the request line path counts. `tokens`
        is every token found (all_tokens). The first token is always among
        them, so a caller that gives none still gets a true list.
        """
        listed = list(tokens or [])[:TOKENS_LIMIT]
        if token is not None and token.token not in listed:
            listed = [token.token, *listed][:TOKENS_LIMIT]
        with self._lock:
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
                "tokens": listed,
            }
            # Any token at all puts the record in the tokened part, even behind junk, so
            # noise can never push out an arrival that carried a real token second.
            kept, room = (
                (self._untokened, self._untokened_room)
                if not listed
                else (self._tokened, self._tokened_room)
            )
            kept.append(record)
            if len(kept) > room:
                gone = kept.pop_oldest()
                self._evicted += 1
                self._last_evicted = max(self._last_evicted, gone["seq"])
            self._log(record)

    def _log(self, record: dict[str, Any]) -> None:
        """Write one record to the log, unless this start has written its limit. Lock held."""
        if self._file is None:
            return
        line = json.dumps(record) + "\n"  # ASCII only, so its length is its size in bytes.
        if self._log_skipped or self._log_bytes + len(line) > LOG_LIMIT_BYTES:
            self._log_skipped += 1
            return
        try:
            self._file.write(line)
            self._file.flush()
            self._log_bytes += len(line)
        except OSError:
            self._log_errors += 1

    def note_unrecorded(self) -> None:
        """Count an arrival that could get no record at all, such as a connection not accepted."""
        with self._lock:
            self._dropped += 1

    def _held(self) -> list[dict[str, Any]]:
        """Every record held, in number order. Lock held."""
        return list(heapq.merge(self._tokened.since(0), self._untokened.since(0), key=_seq_of))

    def records(self) -> list[dict[str, Any]]:
        with self._lock:
            return self._held()

    def counts(self) -> tuple[int, int, int]:
        """Return (records held, arrivals dropped with no record, log write errors)."""
        with self._lock:
            return len(self._tokened) + len(self._untokened), self._dropped, self._log_errors

    def eviction(self) -> tuple[int, int, int]:
        """Return (records pushed out, the highest number pushed out or 0, records not logged)."""
        with self._lock:
            return self._evicted, self._last_evicted, self._log_skipped

    def after(self, seq: int, limit: int = RECORDS_PAGE_LIMIT) -> dict[str, Any]:
        """Up to `limit` held records numbered above `seq`, in order, with the counters.

        Records pushed out are simply not there, so a reader whose `seq` is
        below `last_evicted` gets a list that starts after a gap, or is empty
        while `last_seq` is higher.
        """
        with self._lock:
            later = heapq.merge(self._tokened.since(seq), self._untokened.since(seq), key=_seq_of)
            return {
                "records": list(itertools.islice(later, limit)),
                "last_seq": self._last_seq,
                "dropped": self._dropped,
                "evicted": self._evicted,
                "last_evicted": self._last_evicted,
            }

    def for_run(self, run_id: str) -> list[dict[str, Any]]:
        """Records with a token of this run: the first token, or any other in "tokens"."""
        with self._lock:
            return [
                r
                for r in self._tokened.since(0)
                if r["run"] == run_id or any(_run_of(text) == run_id for text in r["tokens"])
            ]

    def untokened(self, since: str | None) -> list[dict[str, Any]]:
        """Records whose "token" is null. `since` is in the record time format.

        Both parts are looked in: a record with no first token can still list
        a token found later in it, and so be held in the tokened part.
        """
        with self._lock:
            return [
                r
                for r in self._held()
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


def _only_ipv6(sock: socket.socket) -> None:
    """Make an IPv6 socket take IPv6 only. Call before bind.

    Left alone, many systems let an IPv6 socket bound to :: take IPv4 as well,
    so the Witness would listen on addresses it was not given. To take IPv4
    too, give 0.0.0.0 with --also-bind.
    """
    if sock.family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)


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
    sock: socket.socket,
    limit: int,
    stop: threading.Event,
    complete: Callable[[bytes], bool] | None = None,
    seconds: float = READ_TIMEOUT_SECONDS,
    quiet: float | None = None,
) -> bytes:
    """Read at most `limit` bytes, for at most `seconds` in all.

    Stops early at end of stream, on an error, or when `stop` is set. If
    `complete` is given it also stops once that says what was read is whole.
    With `quiet`, it also stops once that long has passed with nothing new.
    """
    deadline = time.monotonic() + seconds
    last_new = time.monotonic()
    buffer = bytearray()
    while len(buffer) < limit and not stop.is_set():
        if complete is not None and complete(bytes(buffer)):
            break
        now = time.monotonic()
        remaining = deadline - now
        if quiet is not None:
            remaining = min(remaining, last_new + quiet - now)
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
        last_new = time.monotonic()
    return bytes(buffer)


def read_raw_tcp(sock: socket.socket, stop: threading.Event) -> bytes:
    """Read raw TCP: wait the usual READ_TIMEOUT_SECONDS for the first data, then go on only
    while more keeps coming (RAW_TCP_QUIET_SECONDS of silence, RAW_TCP_MORE_SECONDS in all)."""
    first = read_limited(sock, RAW_TCP_READ_LIMIT, stop, lambda data: len(data) > 0)
    if not first:
        return first  # Nothing came: the end of stream or the time.
    rest = read_limited(
        sock, RAW_TCP_READ_LIMIT - len(first), stop,
        seconds=RAW_TCP_MORE_SECONDS, quiet=RAW_TCP_QUIET_SECONDS,
    )  # fmt: skip
    return first + rest


def read_http_request(sock: socket.socket, stop: threading.Event) -> bytes:
    """Read an HTTP request: the request line as before, then the rest only while it keeps coming.

    The request line has the usual READ_TIMEOUT_SECONDS. After it, headers and
    a body of stated length are read only within HTTP_QUIET_SECONDS of
    silence and HTTP_MORE_SECONDS in all, so the record is made promptly.
    """
    line = read_limited(sock, HTTP_READ_LIMIT, stop, lambda data: b"\n" in data)
    if b"\n" not in line:
        return line  # No whole request line came: the end of stream, the limit or the time.
    rest = read_limited(
        sock, HTTP_READ_LIMIT - len(line), stop, lambda more: http_request_complete(line + more),
        seconds=HTTP_MORE_SECONDS, quiet=HTTP_QUIET_SECONDS,
    )  # fmt: skip
    return line + rest


class _Capped:
    """Mixed into a threading server: a hard cap on connections at once, and no quiet accept failure.

    The standard server returns without a word when accept fails, and the
    connection waits unseen or is lost. Running out of descriptors (EMFILE,
    ENFILE) is the usual cause. Here each failure calls accept_failed first.
    """

    _slots: threading.BoundedSemaphore

    def over_limit(self, request: Any, client_address: Any) -> None:
        """Called for a connection over the cap, just before it is closed."""

    def accept_failed(self) -> None:
        """Called when a waiting connection could not be accepted."""
        time.sleep(ACCEPT_RETRY_SECONDS)

    def get_request(self) -> Any:
        try:
            return super().get_request()  # type: ignore[misc]
        except (BlockingIOError, InterruptedError):
            raise  # Nothing was waiting after all, so nothing was lost.
        except OSError:
            self.accept_failed()
            raise

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            self.over_limit(request, client_address)
            self.shutdown_request(request)  # type: ignore[attr-defined]
            return
        try:
            super().process_request(request, client_address)  # type: ignore[misc]
        except BaseException:
            # Its thread could not be started, so it will not be handled: note it as one over the cap.
            self._slots.release()
            self.over_limit(request, client_address)
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)  # type: ignore[misc]
        finally:
            self._slots.release()


class _TcpServer(_Capped, socketserver.ThreadingTCPServer):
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
        self.accept_errors = 0  # Waiting connections that could not be accepted. One thread writes it.
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__((host, port), handler)

    def server_bind(self) -> None:
        _only_ipv6(self.socket)
        super().server_bind()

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
        tokens: list[str] | None = None,
    ) -> None:
        if more_tokens is None and self.route in RAW_ROUTES:
            more_tokens = False  # Nothing was read, so no second token was seen.
        self.store.add(
            self.route, self.bound_port, str(client[0]), int(client[1]), token, received, dst_ip,
            more_tokens, tokens,
        )  # fmt: skip

    def over_limit(self, request: Any, client_address: Any) -> None:
        # Over the limit: note the arrival. It is closed at once.
        self.record(client_address, _local_ip(request), None, 0)

    def accept_failed(self) -> None:
        # The connection may carry a token, so it counts as dropped: the Controller treats
        # any rise in that count as trouble, and the watch raises an alarm.
        self.accept_errors += 1
        self.store.note_unrecorded()
        self.stop_event.wait(ACCEPT_RETRY_SECONDS)


class _Handler(socketserver.BaseRequestHandler):
    """Notes the local address first, and makes sure every connection leaves a record.

    If handling fails before the arrival is recorded, finish() records it with
    no token and 0 bytes. So an error is never a silent loss; it is an arrival
    with no token, which makes the check NOT PROVEN.
    """

    server: _TcpServer
    dst_ip: str | None = None
    recorded = False

    def setup(self) -> None:
        self.dst_ip = _local_ip(self.request)

    def record(
        self,
        token: TokenParts | None,
        received: int,
        more_tokens: bool | None = None,
        tokens: list[str] | None = None,
    ) -> None:
        self.recorded = True  # Set first, so a failure inside is not recorded twice.
        self.server.record(self.client_address, self.dst_ip, token, received, more_tokens, tokens)

    def finish(self) -> None:
        if not self.recorded:
            self.record(None, 0)


def _answer_http(sock: socket.socket, handler: _Handler) -> None:
    """Read the request, look for /t/<token> in its request line, record it, reply 204.

    The kept token comes from the request line path only. Every token in all
    that was read, headers and body too, is listed on the record as well.
    """
    data = read_http_request(sock, handler.server.stop_event)
    handler.record(find_token_in_request_line(data), len(data), tokens=all_tokens(data))
    try:
        sock.sendall(HTTP_204)
    except OSError:
        pass


class _HttpHandler(_Handler):
    """Reads the request line, looks for /t/<token>, always replies 204."""

    def handle(self) -> None:
        _answer_http(self.request, self)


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


def _wait_for(sock: socket.socket, writing: bool, seconds: float) -> None:
    """Wait until the socket can be read, or written, for at most `seconds`.

    poll has no limit on the descriptor's number. select.select refuses any
    number from 1024 up (FD_SETSIZE), which a Witness with many sockets open
    reaches, and the TLS handshake then failed with no record (P3).
    """
    if not hasattr(select, "poll"):  # Not on every system. Where it is missing, so is that limit.
        select.select([] if writing else [sock], [sock] if writing else [], [], seconds)
        return
    poller = select.poll()
    poller.register(sock, select.POLLOUT if writing else select.POLLIN)
    poller.poll(math.ceil(seconds * 1000))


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
            writing = False
        except ssl.SSLWantWriteError:
            writing = True
        except (OSError, ValueError):
            return False
        try:
            _wait_for(tls, writing, min(remaining, POLL_SECONDS))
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
            self.record(None, 0)
            return
        try:
            if not _tls_handshake(tls, self.server.stop_event):
                self.record(None, 0)
                return
            _answer_http(tls, self)
        finally:
            try:
                tls.close()
            except OSError:
                pass


class _RawTcpHandler(_Handler):
    """Reads a few bytes, looks for a token, closes without replying."""

    def handle(self) -> None:
        data = read_raw_tcp(self.request, self.server.stop_event)
        self.record(find_token(data), len(data), several_tokens(data), all_tokens(data))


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
            _only_ipv6(self._sock)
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
                len(data), dst_ip, several_tokens(data), all_tokens(data),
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


class _AdminServer(_Capped, ThreadingHTTPServer):
    """Admin HTTP server. Holds the secret and the store for its handler.

    It handles at most ADMIN_MAX_CONNECTIONS at once and closes any more at
    once. Before this cap, idle admin connections had no limit, and enough of
    them used up the descriptors the listeners need, so an arrival could be
    lost with no record (P3).
    """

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
        self._slots = threading.BoundedSemaphore(ADMIN_MAX_CONNECTIONS)
        super().__init__((host, port), _AdminHandler)

    def server_bind(self) -> None:
        # The standard version does a name lookup, which is an outbound query.
        _only_ipv6(self.socket)
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Say nothing when a client drops its connection; report every other error as before.

        A client may reset its connection at any time, and the Witness's own cut at
        ADMIN_REQUEST_SECONDS causes one when the client is still sending: Linux resets a
        connection that gets more bytes after its reading side was shut. That is not an
        error of the Witness, and the standard server would print a traceback for it.
        """
        if isinstance(sys.exc_info()[1], ConnectionError):
            return
        super().handle_error(request, client_address)


class _AdminHandler(BaseHTTPRequestHandler):
    server: _AdminServer
    _cutoff: threading.Timer | None = None

    def setup(self) -> None:
        super().setup()
        # Each read waits at most ADMIN_IDLE_SECONDS, and the connection is cut at
        # ADMIN_REQUEST_SECONDS whatever it sends, so a client that sends a byte now and
        # then cannot hold one of the few places for ever.
        self.connection.settimeout(ADMIN_IDLE_SECONDS)
        self._cutoff = threading.Timer(ADMIN_REQUEST_SECONDS, self._cut)
        self._cutoff.daemon = True
        self._cutoff.start()

    def _cut(self) -> None:
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass  # Already closed.

    def finish(self) -> None:
        if self._cutoff is not None:
            self._cutoff.cancel()
        super().finish()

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
            evicted, last_evicted, log_skipped = store.eviction()
            self._send_json(
                200,
                {
                    "ok": True,
                    "instance": self.server.instance,
                    "listeners": self.server.listeners(),
                    "records": kept,
                    "dropped": dropped,
                    "log_errors": log_errors,
                    "evicted": evicted,
                    "last_evicted": last_evicted,
                    "log_skipped": log_skipped,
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
        """Every held record with a seq above "after", in order, at most "limit" of them.

        "limit" is optional, from 0 to RECORDS_PAGE_LIMIT. With 0 the reply holds
        the counters only. If fewer records come back than last_seq says exist,
        the caller asks again from the last one it got. If "after" is below
        "last_evicted", at least one record after it was pushed out, so the
        caller has missed something and should say so.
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
        self._send_json(
            200, {"instance": self.server.instance, **self.server.store.after(numbers[0], limit)}
        )


def _read_private_file(path: Path, what: str) -> bytes:
    """Read a file only its owner may use. Raises ValueError, naming the fix.

    It must not be a symbolic link, must be a regular file, must belong to the
    user running the Witness, and must be closed to group and others. Anyone
    else who can read the secret can ask the Witness anything; anyone who can
    change it, or point a link at another file, chooses the secret. The checks
    are made on the file as opened (O_NOFOLLOW, then fstat), so nothing can be
    swapped in between. O_NONBLOCK stops a named pipe from holding the start.
    """
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.EMLINK):  # What O_NOFOLLOW gives for a link.
            raise ValueError(f"{what} {path} is a symbolic link; give the path of the real file") from None
        raise
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{what} {path} is not a regular file")
        if info.st_uid != os.geteuid():
            raise ValueError(
                f"{what} {path} belongs to another user; it must belong to the user running "
                f"the Witness (chown it, then run: chmod 600 {path})"
            )
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o077:
            raise ValueError(
                f"{what} {path} can be read or changed by other users (mode {mode:04o}); "
                f"run: chmod 600 {path}"
            )
        handle = os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise
    with handle:
        return handle.read()


def load_or_create_secret(path: Path) -> str:
    """Read the admin secret, creating the file (mode 0600) if it is missing.

    An existing file is used only if it passes _read_private_file's checks.
    """
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(descriptor, "w", encoding="ascii") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(secrets.token_urlsafe(32) + "\n")
    rule = (
        f"admin secret file {path} must hold printable ASCII, "
        f"at least {MIN_SECRET_LENGTH} characters"
    )
    try:
        secret = _read_private_file(path, "admin secret file").decode("ascii").strip()
    except UnicodeDecodeError:
        raise ValueError(rule) from None  # The error's own text would show a byte of the file.
    if len(secret) < MIN_SECRET_LENGTH or not secret.isprintable():
        raise ValueError(rule)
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
        # A name would be looked up, which is an outbound query, and could stand for another
        # address than the one meant. So every listening address is an IP address as written.
        for setting, address in (("bind", self.bind), ("admin_bind", self.admin_bind)):
            if not isinstance(address, str) or "%" in address or not _is_ip(address):
                raise ValueError(f"{setting} must be an IP address, not a name: {address!r}")
            _refuse_mapped(setting, address)
        if not isinstance(self.also_bind, list):
            raise ValueError("also_bind must be a list of IP addresses")
        seen = [self.bind]
        for address in self.also_bind:
            if not isinstance(address, str) or "%" in address or not _is_ip(address):
                raise ValueError(f"also_bind must hold IP addresses only: {address!r}")
            _refuse_mapped("also_bind", address)
            if any(_is_ip(other) and _same_ip(address, other) for other in seen):
                raise ValueError(f"each listening address may be given only once: {address}")
            for other in seen:
                _refuse_overlap(other, address)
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


def _refuse_mapped(setting: str, address: str) -> None:
    """Refuse an IPv4 address written as IPv6, such as ::ffff:127.0.0.1.

    Every IPv6 socket here takes IPv6 only (see _only_ipv6), and then the system refuses to
    bind such an address at all (EINVAL), on every port.
    """
    parsed = ipaddress.ip_address(address)
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        raise ValueError(
            f"{setting} must not be an IPv4 address written as IPv6: {address}; "
            f"it can never be listened on, so give {parsed.ipv4_mapped} instead"
        )


def _refuse_overlap(first: str, second: str) -> None:
    """Refuse a wildcard address (0.0.0.0 or ::) given together with another of its own family.

    The wildcard already takes every address of that family on its port, so the system
    refuses the second bind as "address in use", on every port. 0.0.0.0 and :: do not
    overlap, as every IPv6 socket here takes IPv6 only.
    """
    one, two = ipaddress.ip_address(first), ipaddress.ip_address(second)
    if one.version != two.version or not (one.is_unspecified or two.is_unspecified):
        return
    wildcard, specific = (first, second) if one.is_unspecified else (second, first)
    raise ValueError(
        f"{first} and {second} cannot both be listening addresses: {wildcard} already takes "
        f"every IPv{one.version} address of this machine, {specific} included; "
        f"give {wildcard} alone, or leave it out and give each address you want"
    )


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
        it cannot count them). A TCP listener (http, https, tcp) says how many
        times a waiting connection could not be accepted; each also counts in
        "dropped".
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
            if isinstance(listener, _TcpServer):
                item["accept_errors"] = listener.accept_errors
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
        store, stop = self._store, self._stop_event
        assert store is not None

        def bind(host: str, number: int) -> _TcpServer:
            return _TcpServer(host, number, handler, route, store, stop)

        servers = self._bind_everywhere(
            port, route, bind, lambda server: server.bound_port, lambda server: server.server_close()
        )
        for index, server in enumerate(servers):
            try:
                server.tls_context = tls_context
                server.serving = self._launch(server, f"witness-{route}-{server.bound_port}")
            except BaseException:
                for rest in servers[index + 1 :]:
                    rest.server_close()  # Not started yet, so teardown does not know of them.
                raise
            self._listeners.append((route, server))
        return servers[0]

    def _open_udp(self, port: int, route: str) -> _UdpListener:
        """Open one UDP listener on every address, with the main address's port number."""
        store, stop = self._store, self._stop_event
        assert store is not None

        def bind(host: str, number: int) -> _UdpListener:
            return _UdpListener(host, number, route, store, stop)

        listeners = self._bind_everywhere(
            port, route, bind, lambda listener: listener.port, lambda listener: listener.close()
        )
        for listener in listeners:
            self._listeners.append((route, listener))  # Written down first, so teardown closes it.
        for listener in listeners:
            listener.start()
        return listeners[0]

    def _bind_everywhere(
        self,
        port: int,
        route: str,
        bind: Callable[[str, int], Any],
        number_of: Callable[[Any], int],
        close: Callable[[Any], None],
    ) -> list[Any]:
        """Bind one socket on every address, all with the main address's port number.

        With port 0 the system picks a number that is free on the main address only. On another
        address something else may hold it already (for "::" and "0.0.0.0" the two are counted
        apart). Then every socket of this try is closed and a new number is picked, up to
        PORT_TRIES times. A port that was asked for by number is tried once, as before.
        """
        for _try in range(PORT_TRIES):
            bound = [bind(self._config.bind, port)]
            try:
                for address in self._config.also_bind:
                    bound.append(bind(address, number_of(bound[0])))
            except OSError as error:
                for item in bound:
                    close(item)
                if port != 0 or error.errno != errno.EADDRINUSE:
                    raise
                continue
            except BaseException:
                for item in bound:
                    close(item)
                raise
            return bound
        addresses = ", ".join([self._config.bind, *self._config.also_bind])
        raise OSError(
            errno.EADDRINUSE,
            f"no {route} port number was free on every address ({addresses}) "
            f"in {PORT_TRIES} tries; set the port by number instead of 0",
        )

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
    parser.add_argument("--version", action="version", version=VERSION_LINE)
    parser.add_argument("--bind", default="127.0.0.1", help="main IP address for the listeners")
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
    parser.add_argument("--admin-bind", default="127.0.0.1", help="IP address for the admin API")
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
        help="most records to hold; when full the oldest of the same kind is pushed out "
        "(a quarter of the room is for arrivals with no token)",
    )
    parser.add_argument("--https-port", type=int, default=18443, help="HTTPS port")
    parser.add_argument(
        "--tls-cert", default=None, help="TLS certificate file; with --tls-key, turns HTTPS on"
    )
    parser.add_argument("--tls-key", default=None, help="TLS private key file for HTTPS")
    return parser


def main(argv: list[str] | None = None, stop_signals: _StopSignals | None = None) -> int:
    """Run a Witness until a stop signal comes. Returns the exit code.

    `stop_signals` are handlers already installed: run as a program, they are installed
    before the imports, so a stop sent during start-up is not lost. Without them, main
    installs its own just before the Witness starts.
    """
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

    if stop_signals is None:
        stop_signals = _StopSignals()
        stop_signals.install()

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
        stop_signals.wait()
    finally:
        witness.stop()
    print("S.H.I.E.L.D Witness stopped.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(stop_signals=_EARLY_STOP_SIGNALS))
