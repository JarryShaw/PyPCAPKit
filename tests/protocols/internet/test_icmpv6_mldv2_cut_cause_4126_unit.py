# -*- coding: utf-8 -*-
"""GitHub issue #4126: an MLDv2 Report's cut keeps its cause when ``post_process`` moves it into ``data``.

Under the Scapy mimic, a two-record Report behind an IPv6 header declaring the whole message,
cut inside its records, has the cut its records end in moved into its Additional Data, as
``IGMPv3Report.post_process`` moves one, and it keeps the cause the parse recorded. The info
keeps only the ``(field, count)`` pair.

"""

import io
import unittest

from tests._support import mimic
from tests.protocols.internet.test_icmpv6_mld_2812_unit import SOURCE_1, SOURCE_2
from tests.protocols.internet.test_icmpv6_mld_2812_unit import ipv6 as mld_ipv6
from tests.protocols.internet.test_icmpv6_scapy_report_sources_3414_unit import (LEADING_OCTETS,
                                                                                 record, report)

#: Test tier (#1958): one process variable's switch, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The two-record Report, its Aux Data Len counting octets as Scapy 2.8.0 does (#3435).
WHOLE = report(LEADING_OCTETS, record(2, SOURCE_1 + SOURCE_2))


class MovedCutKeepsItsCauseTests(unittest.TestCase):
    """A cut ``MLDv2Report.post_process`` moves into ``data`` keeps the cause it was recorded with."""

    def test_a_moved_cut_keeps_its_cause(self) -> None:
        from pcapkit.corekit.schema.short_read import cut_at
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        moved = 0
        for cut in range(9, len(WHOLE)):
            frame = mld_ipv6(WHOLE[:cut], len(WHOLE))
            with self.subTest(cut=cut), mimic('scapy'):
                layer = IPv6(io.BytesIO(frame), len(frame)).payload
                record = cut_at(layer.__header__.data)
                self.assertIsNotNone(record)
                if record.field == 'data':  # type: ignore[union-attr]
                    moved += 1
                    self.assertEqual(record.cause, 'declared')  # type: ignore[union-attr]
                self.assertEqual(layer.info.get('__short_read__'), ('data', cut - 4))
        self.assertGreater(moved, 0)


if __name__ == '__main__':
    unittest.main()
