"""Shorter waits for tests that only need "some" wait, never a particular one.

Nothing here changes what a test checks. Each helper shortens a pause that
the code under test does not depend on for its answer:

- A Witness looks for a stop request at a fixed interval, and a stop waits for
  that interval to pass. A short interval makes starting and stopping fast.
- The Probe pauses between its three datagrams. The Controller tests ask what
  the Controller does with the Probe's account, not how long the pause was.
  The Probe's own tests (tests/test_probe.py) keep the real pause and check it.
"""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from shield import controller as controller_module
from shield import witness as witness_module

# How often a test Witness looks for a stop request, in seconds.
WITNESS_POLL_SECONDS = 0.02
# The pause between the Probe's datagrams in the Controller's tests, in seconds.
PROBE_PAUSE_SECONDS = 0.01

_REAL_PAUSE = "DATAGRAM_PAUSE_SECONDS = 0.15"


def quick_witness_listeners(case: unittest.TestCase) -> None:
    """Make the Witness's datagram listeners and readers look up more often, for this test."""
    patcher = mock.patch.object(witness_module, "POLL_SECONDS", WITNESS_POLL_SECONDS)
    patcher.start()
    case.addCleanup(patcher.stop)


def quick_probe_pause(case: unittest.TestCase) -> None:
    """Give the Controller a copy of the Probe whose datagram pause is short, for this test.

    The copy is the real Probe with one line changed. If that line is not found
    exactly once, the test fails at once, so a change to the Probe is never missed.
    """
    source = controller_module.PROBE_SOURCE_PATH.read_text(encoding="utf-8")
    if source.count(_REAL_PAUSE) != 1:
        raise AssertionError(f"expected exactly one line {_REAL_PAUSE!r} in the Probe")
    folder = tempfile.TemporaryDirectory()
    case.addCleanup(folder.cleanup)
    copy = Path(folder.name) / "probe.py"
    copy.write_text(
        source.replace(_REAL_PAUSE, f"DATAGRAM_PAUSE_SECONDS = {PROBE_PAUSE_SECONDS}"),
        encoding="utf-8",
    )
    patcher = mock.patch.object(controller_module, "PROBE_SOURCE_PATH", copy)
    patcher.start()
    case.addCleanup(patcher.stop)
