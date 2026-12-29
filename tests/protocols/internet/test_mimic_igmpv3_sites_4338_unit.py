# -*- coding: utf-8 -*-
"""IGMPv3 reads each engine's layout through its ``mimic`` module. C.f. #4338.

The IGMPv3 readers and makers name no engine: each asks a site of
:data:`~pcapkit.protocols.internet.igmpv3.mimic.MIMIC_RULES` through
:func:`~pcapkit.utilities.conformance.engine_verdict`, which gives every engine's
verdict here, and ``_scapy_last_record`` decides which Report Scapy 2.8.0 reads a
last group record of as a ``Raw``.

"""
import types
import unittest
from typing import TYPE_CHECKING

from tests._support import VALUES, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a process variable's switch at each site, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'


def record(sources: int, count: int, octets: int) -> 'Any':
    """A group record schema holding ``sources`` of the ``count`` it counts, read from ``octets``."""
    return types.SimpleNamespace(sources=[None] * sources, num_sources=count, __buffer__={'record': bytes(octets)})


#: Each site's calls, as ``(args, {engine: verdict})``, read inside a frame.
EXPECTED = {
    'past': [((True,), {'wireshark': 'refuse', 'scapy': 'accept'}), ((False,), {'scapy': 'accept'})],
    'additional_data': [((), {'wireshark': 'accept', 'scapy': 'accept'})],
    'aux_data': [((), {'wireshark': 'filled', 'scapy': 'absent'})],
    'last_record': [(([record(1, 2, 8)], bytes(12)), {'scapy': 'payload'}), (([record(2, 2, 8)], bytes(12)), {})],
}


class TestTable(unittest.TestCase):
    """Each site gives each engine's verdict, and none with no engine."""

    def test_sites(self) -> 'None':
        from pcapkit.protocols.internet.igmpv3.mimic import MIMIC_RULES

        self.assertEqual(sorted({rule.site for rule in MIMIC_RULES}), sorted(EXPECTED))

    def test_verdicts(self) -> 'None':
        from pcapkit.protocols.internet.igmpv3.mimic import MIMIC_RULES
        from pcapkit.utilities.conformance import engine_verdict
        from pcapkit.utilities.contextvars import frame_depth

        token = frame_depth.set(1)
        try:
            for site, calls in EXPECTED.items():
                for args, verdicts in calls:
                    for value in VALUES:
                        with self.subTest(site=site, args=args, value=value), mimic(value):
                            self.assertEqual(engine_verdict(MIMIC_RULES[site], *args),
                                             None if value is None else verdicts.get(value))
        finally:
            frame_depth.reset(token)


class TestLastRecord(unittest.TestCase):
    """Scapy 2.8.0 reads a last record as a ``Raw`` only inside a frame, short of its sources,
    with octets left past the records."""

    def test_decider(self) -> 'None':
        from pcapkit.protocols.internet.igmpv3.mimic import _scapy_last_record
        from pcapkit.utilities.contextvars import frame_depth

        cases = (
            ([record(1, 2, 8)], 12, 1, True),
            ([record(2, 2, 8), record(1, 2, 8)], 20, 1, True),
            ([record(1, 2, 8)], 12, 0, False),
            ([record(2, 2, 8)], 12, 1, False),
            ([record(1, 2, 8)], 8, 1, False),
            ([], 12, 1, False),
        )
        for records, raw, depth, held in cases:
            token = frame_depth.set(depth)
            try:
                with self.subTest(records=len(records), raw=raw, depth=depth):
                    self.assertIs(_scapy_last_record(records, bytes(raw)), held)
            finally:
                frame_depth.reset(token)
