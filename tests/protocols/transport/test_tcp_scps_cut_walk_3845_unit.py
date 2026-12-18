# -*- coding: utf-8 -*-
"""GitHub issue #3845: a TCP header cut inside an SCPS Capabilities option reads short.

Parsed on its own, the extended-capability walk read the zeros the cut leaves as
capabilities: ``1405`` and ``14050000`` were refused as running past the option, and
``1405ff`` read binding 256 from a cut zero. The walk stops where the data ends, the
captured octets' own warnings stand, and a whole option reads as before. Every octet
string is built here.

"""
from __future__ import annotations

import re
import struct
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a per-protocol field-by-field table.
__tier__ = 'LATEST'

#: The warning of an escape at octet 0 setting its reserved bits.
RESERVED = 'TCP: [OptNo 20] invalid extended capability at octet 0: escaped, with reserved bits 0x3'

#: Option octets the data ends inside, by their hex: the Data Offset of the ACK header they
#: lead, then the capabilities read, as (binding, nibble, data), and the warnings. A Length
#: of 9 needs a Data Offset of 8 to fit.
CUTS = {
    '1405': (7, [], []),
    '14050000': (7, [(0, 0, b'')], []),
    '1405ff': (7, [], []),
    '1405ff00': (7, [], []),
    '1409ff13': (8, [], [RESERVED]),
    '1409ff13aabbcc': (8, [(426, 3, b'\xbb\xcc')], [RESERVED]),
}

#: Contents of whole extended options, each cut after every octet inside it.
WHOLE = ('051aabcdff102c0102ff00ff580600', 'ff10ffffaabb', 'ff0305', '0500ff00', 'ff00ff', 'ff102cabcd0500')


def header(offset: int, options: bytes) -> bytes:
    """An ACK header of Data Offset ``offset``, holding ``options``."""
    return struct.pack('!HHIIBBHHH', 40000, 9, 1, 2, offset << 4, 0x10, 0xffff, 0, 0) + options


def read(raw: bytes) -> 'tuple[Any, list[str], list[Any], list[str]]':
    """Parse ``raw``: its info and warnings, then its rebuilds from that info and its ``to_dict()``, and theirs."""
    from pcapkit.protocols.transport.tcp.protocol import TCP

    with collect_protocol_warnings() as parsed:
        info = TCP(raw, len(raw)).info
    with collect_protocol_warnings() as rebuilt:
        rebuilds = [TCP.from_data(each) for each in (info, info.to_dict())]
    return info, parsed, rebuilds, rebuilt


def caps(info: 'Any') -> 'list[tuple[int, int, bytes]]':
    """The binding, nibble and data of each extended capability of the first option of ``info``."""
    option = next(option for _, option in info.options.items(multi=True))
    return [(item.binding, item.nibble, item.data) for item in option.capabilities]


def size(capabilities: 'list[tuple[int, int, bytes]]') -> int:
    """Octets ``capabilities`` take, escaped identifiers included (CCSDS 714.0-B-2 section 3.2.5.2.5)."""
    return sum(2 + (binding > 255) + (binding > 511) + len(data) for binding, _, data in capabilities)


class SCPSCutWalkTests(unittest.TestCase):
    """The extended-capability walk of an option the data ends inside, parsed on its own."""

    def test_a_cut_reads_short(self) -> None:
        for octets, (offset, capabilities, warnings) in CUTS.items():
            raw = header(offset, bytes.fromhex(octets))
            with self.subTest(octets=octets):
                info, parsed, rebuilds, rebuilt = read(raw)
                self.assertEqual((caps(info), info.get('__short_read__')),
                                 (capabilities, ('options', len(octets) // 2)))
                self.assertEqual((parsed, rebuilt), (warnings, warnings * 2))
                self.assertEqual([(each.data, each.info) for each in rebuilds], [(raw, info)] * 2)

    def test_every_cut_reads_the_capabilities_captured(self) -> None:
        for contents in WHOLE:
            option = bytes([20, 2 + len(contents) // 2]) + bytes.fromhex(contents)
            offset = 5 + -(-len(option) // 4)
            whole, warned, _, _ = read(header(offset, option + bytes(-len(option) % 4)))
            for cut in range(1, len(option)):
                raw = header(offset, option[:cut])
                with self.subTest(contents=contents, cut=cut):
                    info, parsed, rebuilds, _ = read(raw)
                    # The whole option's leading capabilities, as many as the captured octets hold whole.
                    kept, held = caps(info), max(cut - 2, 0)
                    self.assertEqual(kept, caps(whole)[:len(kept)])
                    self.assertLessEqual(size(kept), held)
                    if kept != caps(whole):
                        self.assertGreater(size(caps(whole)[:len(kept) + 1]), held)
                    self.assertEqual(info.get('__short_read__'), ('options', cut))
                    self.assertTrue(set(parsed) <= {each for each in warned if 'its identifier' not in each})
                    self.assertEqual([(each.data, each.info) for each in rebuilds], [(raw, info)] * 2)

    def test_a_whole_option_reads_as_before(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        # The issue's whole option, then the data ending after it, which is the header's cut, not the option's.
        for octets, cut in (('1405ff0007000000', None), ('1405ff0007', ('options', 5))):
            raw = header(7, bytes.fromhex(octets))
            with self.subTest(octets=octets):
                info, parsed, rebuilds, rebuilt = read(raw)
                self.assertEqual((caps(info), info.get('__short_read__'), parsed, rebuilt),
                                 ([(263, 0, b'')], cut, [], []))
                self.assertEqual([(each.data, each.info) for each in rebuilds], [(raw, info)] * 2)
        # A lone octet after a capability, and data running past the option, with and without what follows it.
        for octets, at in (('1405050007000000', 2), ('1405050007', 2), ('14060520abcd0000', 0), ('14060520abcd', 0)):
            raw = header(7, bytes.fromhex(octets))
            error = f'TCP: [OptNo 20] invalid extended capability at octet {at}: running past the option'
            with self.subTest(octets=octets), self.assertRaisesRegex(ProtocolError, re.escape(error)):
                TCP(raw, len(raw))


if __name__ == '__main__':
    unittest.main()
