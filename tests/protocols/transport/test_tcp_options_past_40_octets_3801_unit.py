# -*- coding: utf-8 -*-
"""GitHub issue #3801: TCP options past the 40 octets a Data Offset leaves them.

The Data Offset counts the header in 32-bit words in four bits, and the options take
``(DOffset - 5) * 32`` bits of it, their trailing padding included (RFC 9293 section 3.1),
so at most 40 octets. ``TCP.make`` refuses options that pad past 40 with a
``ProtocolError`` naming TCP, the padded options length and the 40-octet limit, before the
field packs, under every ``PCAPKIT_MIMIC`` value: no engine builds a Data Offset past 15.
Up to 40 octets build at the Data Offset the RFC gives and rebuild byte-exactly. Every
octet string is built here.

"""
# Deferring these is the design: each test builds on the pcapkit import live when it runs.
# pylint: disable=import-outside-toplevel
from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from tests._support import VALUES, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: A No-Operation option, one octet (RFC 9293 section 3.2).
NOP = b'\x01'
#: An End of Option List option, one octet (RFC 9293 section 3.2).
EOOL = b'\x00'


def padded(size: int) -> int:
    """``size`` octets of options, padded to a 32-bit boundary."""
    return -(-size // 4) * 4


def sack(blocks: int) -> 'list[Any]':
    """A SACK option of ``blocks`` blocks, ``2 + 8 * blocks`` octets (RFC 2018 section 3)."""
    return [(5, {'sack': [(i * 10 + 1, i * 10 + 5) for i in range(blocks)]})]


class TestUpTo40Octets(unittest.TestCase):
    """Options of up to 40 octets build at the Data Offset RFC 9293 gives, and rebuild."""

    def assertBuilds(self, size: int, **fields: 'Any') -> bytes:
        """Build ``fields``, check the header against ``size`` octets of options, and rebuild it."""
        from pcapkit.protocols.transport.tcp.protocol import TCP

        data = TCP.from_fields(srcport=1, dstport=2, **fields).data
        self.assertEqual(len(data), 20 + size)
        self.assertEqual(data[12] >> 4, 5 + size // 4)
        self.assertEqual(TCP.from_data(TCP(data).info).data, data)
        return data

    def test_each_size_builds(self) -> None:
        for value in VALUES:
            for size in range(41):
                with self.subTest(mimic=value, size=size), mimic(value):
                    data = self.assertBuilds(padded(size), options=[NOP] * size)
                    self.assertEqual(data[20:20 + size], NOP * size)

    def test_four_sack_blocks_build(self) -> None:
        # The issue's: 34 octets, padded to 36.
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                self.assertBuilds(36, options=sack(4))

    def test_padding_after_eool_counts_to_40(self) -> None:
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                data = self.assertBuilds(40, options=[EOOL], padding=b'\xff' * 39)
                self.assertEqual(data[20:], EOOL + b'\xff' * 39)


class TestPast40Octets(unittest.TestCase):
    """Options that pad past 40 octets are refused with a ``ProtocolError`` naming the padded size."""

    def assertRefused(self, size: int, **fields: 'Any') -> None:
        """Check that ``fields`` are refused for ``size`` octets of options, padded."""
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaises(ProtocolError) as context:
            TCP.from_fields(srcport=1, dstport=2, **fields)
        self.assertEqual(str(context.exception), f'TCP: options length {size} exceeds 40 octets')
        self.assertIsInstance(context.exception, ValueError)

    def test_each_size_is_refused(self) -> None:
        for value in VALUES:
            for size in range(41, 65):
                with self.subTest(mimic=value, size=size), mimic(value):
                    self.assertRefused(padded(size), options=[NOP] * size)

    def test_five_sack_blocks_are_refused(self) -> None:
        # The issue's: 42 octets, padded to 44.
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                self.assertRefused(44, options=sack(5))

    def test_padding_after_eool_counts_past_40(self) -> None:
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                self.assertRefused(44, options=[EOOL], padding=bytes(40))

    def test_a_container_of_options_is_refused(self) -> None:
        # A parsed header's 40 octets of options, as the container ``make`` takes, and one NOP.
        from pcapkit.const.tcp.option import Option
        from pcapkit.corekit.multidict import OrderedMultiDict
        from pcapkit.protocols.transport.tcp.data import NoOperation
        from pcapkit.protocols.transport.tcp.protocol import TCP

        parsed = TCP(TCP.from_fields(options=[(Option.Maximum_Segment_Size, {'mss': 1460})] * 10).data)
        self.assertEqual(parsed.info.hdr_len, 60)
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                options = OrderedMultiDict()
                for kind, option in parsed.info.options.items(multi=True):
                    options.add(kind, option)
                options.add(Option.No_Operation, NoOperation(kind=Option.No_Operation, length=1))
                self.assertRefused(44, options=options)


if __name__ == '__main__':
    unittest.main()
