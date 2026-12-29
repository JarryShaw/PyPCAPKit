# -*- coding: utf-8 -*-
"""An FMIPv4 message of ICMPv4 type 41 the data ends inside an option of. C.f. #3958.

On its own the end of the data is a cut (#2880), so a message whose data ends inside an
option of RFC 4988 section 6 records the cut as the message's, as behind IPv4 declaring
the whole message: no body is read, as the rebuild reads none (#3880), so an option ahead
of the cut that breaks a rule warns nothing. Behind IPv4 declaring the message ending
there, with nothing or more of it captured after, the option overruns the message, which
is ``Raw``, and the octets captured past it warn as a trailer (#4323); a construction
refuses it. Every octet string is built here.

"""
from __future__ import annotations

import io
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import VALUES, mimic
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An option of each type the reader decodes (RFC 4988 sections 6.1 to 6.3), then of one it
#: does not, each of one 8-octet unit; the Prefix-Length of 33 breaks section 6.3.
OPTIONS = bytes.fromhex('1401' '01' '0a0b0c0d0e' '1501' '01' '00' '0a000001' '1601' '00' '21' '00000000'
                        '1701' '000000000000')


def ipv4(payload: bytes, length: int) -> bytes:
    """An IPv4 header carrying ICMP and declaring ``length`` payload octets, then ``payload``."""
    return (bytes.fromhex('4500') + (20 + length).to_bytes(2, 'big')
            + bytes.fromhex('0000' '4000' '40' '01' '0000' '0a000001' '0a000002') + payload)


def trailer(count: int) -> str:
    """What IPv4 warns of ``count`` octets past its Total Length (#4323)."""
    noun, verb, pronoun = ('octet', 'is', 'it') if count == 1 else ('octets', 'are', 'them')
    return f'IPv4: {count} {noun} past the Total Length {verb} kept as a trailer, though no specification places {pronoun} there'


class CutTests(unittest.TestCase):
    """Each subtype, its data ending at every octet inside each option."""

    def rebuilds(self, layer: 'Any', octets: bytes, expected: 'list[str] | None' = None) -> None:
        """``layer`` rebuilds as ``octets`` from its data and from ``dict``, reporting ``expected`` or nothing."""
        for data in (layer.info, layer.info.to_dict()):
            with reported() as messages:
                again = type(layer).from_data(data)
            self.assertEqual((bytes(again).hex(), messages), (octets.hex(), expected or []))
            self.assertEqual(again.info, layer.info)

    def test_each_cut_inside_an_option(self) -> None:
        from pcapkit.corekit.schema.short_read import cut_at
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for subtype in range(6, 10):
            whole = bytes([41, 0, 0, 0, subtype, 0, 0x12, 0x34]) + OPTIONS
            with reported() as messages:
                ICMPv4(io.BytesIO(whole), len(whole))
            self.assertTrue(any('invalid Prefix-Length: 33' in text for text in messages), messages)
            # At an option's end the data holds a whole message, which on its own is not cut.
            for cut, value in ((cut, value) for cut in range(9, len(whole)) if cut % 8 for value in VALUES):
                part = whole[:cut]
                with self.subTest(subtype=subtype, cut=cut, mimic=value), mimic(value):
                    with reported() as messages:
                        alone = ICMPv4(io.BytesIO(part), cut)
                        packet = IPv4(io.BytesIO(ipv4(part, len(whole))), 20 + cut)
                    self.assertEqual((messages, alone.info.data.hex()), ([], part[8:].hex()))
                    for layer in (alone, packet.payload):
                        self.assertEqual((cut_at(layer.info), layer.info.body), (('data', cut - 4), None))
                        self.rebuilds(layer, part)
                    self.rebuilds(packet, ipv4(part, len(whole)))
                    # NOTE: The octets captured past the Total Length are a trailer no specification places (#4323).
                    for frame, past in ((ipv4(part, cut), 0), (ipv4(whole, cut), len(whole) - cut)):
                        with reported() as messages:
                            packet = IPv4(io.BytesIO(frame), len(frame))
                        expected = [f'{form}: {trailer(past)}' for form in ('logged', 'warned') if past]
                        self.assertEqual((type(packet.payload).__name__, bytes(packet.payload).hex(), messages),
                                         ('Raw', part.hex(), expected))
                        self.rebuilds(packet, frame, expected)

    def test_a_construction_refuses_it(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        prefix = 'ICMPv4: [TypeNo 41] invalid format: FMIPv4 option of'
        for octets, text in ((OPTIONS[:1], f'{prefix} 0 octet(s), none or past the 1 octet(s) left'),
                             (OPTIONS[:2], f'{prefix} 8 octet(s), none or past the 2 octet(s) left')):
            with self.subTest(octets=octets.hex()), self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                ICMPv4.from_fields(type=41, body={'subtype': 6, 'reserved': b'\x00\x12\x34', 'data': octets})


if __name__ == '__main__':
    unittest.main()
