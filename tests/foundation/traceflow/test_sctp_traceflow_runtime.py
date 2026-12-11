# -*- coding: utf-8 -*-
"""The SCTP associations of :file:`sctp.pcap` trace as Wireshark indexes them (#3198).

:file:`examples/generators/pcap.py` writes three associations between the same two ports:
one set up, carrying a whole message and one in two fragments, the second to the server's
other address, and shut down; a second, with a new Verification Tag, refused by an ABORT;
and a stale association's DATA, answered by an ABORT reflecting its tag. Wireshark's
``sctp.assoc_index``, with the ``sctp.association_index`` preference on, puts frames 1 to
12, 13 and 14, and 15 and 16 in its three associations, and every engine with an SCTP flow
tracing adapter installed here traces the same flows. The module reads the generated
capture, so it belongs to the fixture-dependent tier;
:mod:`tests.foundation.traceflow.test_sctp_traceflow_3198_unit` covers the tracer on
packets built by hand.

"""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import close_extractor, reimport_once_per_class, sample_path

if TYPE_CHECKING:
    from typing import Any

HAS_RUNTIME = all(importlib.util.find_spec(name) is not None
                  for name in ('tbtrim', 'aenum', 'chardet', 'dictdumper'))
ENGINES = ('default', *(name for name in ('dpkt', 'scapy') if importlib.util.find_spec(name) is not None))

#: ``(label, index, forward, reverse)`` of each bidirectional flow.
FLOWS = [
    ('192.0.2.10_49152-198.51.100.20_7777-1500000000.000613', (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12),
     (1, 3, 5, 7, 8, 10, 12), (2, 4, 6, 9, 11)),
    ('192.0.2.10_49152-198.51.100.20_7777-1500000000.010855', (13, 14), (13,), (14,)),
    ('192.0.2.10_49152-198.51.100.20_7777-1500000000.01308', (15, 16), (15,), (16,)),
]
#: ``(label, index)`` of each flow traced one direction apiece, in the order they end.
UNIDIRECTIONAL = [
    ('192.0.2.10_49152-198.51.100.20_7777-1500000000.000613', (1, 3, 5, 7, 8, 10, 12)),
    ('198.51.100.20_7777-192.0.2.10_49152-1500000000.001263', (2, 4, 6, 9, 11)),
    ('198.51.100.20_7777-192.0.2.10_49152-1500000000.011949', (14,)),
    ('192.0.2.10_49152-198.51.100.20_7777-1500000000.010855', (13,)),
    ('198.51.100.20_7777-192.0.2.10_49152-1500000000.014248', (16,)),
    ('192.0.2.10_49152-198.51.100.20_7777-1500000000.01308', (15,)),
]
#: ``(index, payload)`` of each flow's user messages.
MESSAGES = [[((5,), b'association up'), ((7, 8), b'first half, second half')], [], [((15,), b'stale')]]


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class SampleTests(unittest.TestCase):
    """Each engine traces :file:`sctp.pcap` as :data:`FLOWS` pins."""

    def setUp(self) -> None:
        # Extracting resolves the descriptors in Extractor.__traceflow__ in place; a private
        # import, put back on restore, keeps the shared ones lazy.
        reimport_once_per_class(self, restore=True)
        tmp = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name

    def flows(self, engine: str, **options: 'Any') -> 'Any':
        from pcapkit.foundation.extraction import Extractor
        from pcapkit.foundation.options import TraceFlowOptions

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            extractor = Extractor(sample_path('sctp.pcap'), engine=engine, store=False,  # type: ignore[arg-type]
                                  traceflow=TraceFlowOptions(protocols=['sctp'], fout=tempfile.mkdtemp(dir=self.root),
                                                             format='json', **options))
        self.addCleanup(close_extractor, extractor)
        return extractor.traceflow.sctp

    def test_the_associations(self) -> None:
        for engine in ENGINES:
            with self.subTest(engine=engine):
                self.assertEqual([(flow.label, flow.index, flow.forward, flow.reverse)
                                  for flow in self.flows(engine)], FLOWS)

    def test_each_direction_apart(self) -> None:
        for engine in ENGINES:
            with self.subTest(engine=engine):
                self.assertEqual([(flow.label, flow.index) for flow in self.flows(engine, bidirectional=False)],
                                 UNIDIRECTIONAL)

    def test_the_user_messages(self) -> None:
        for engine in ENGINES:
            with self.subTest(engine=engine):
                self.assertEqual([[(message.index, message.payload) for message in flow.packet]
                                  for flow in self.flows(engine, analyze=True)], MESSAGES)


if __name__ == '__main__':
    unittest.main()
