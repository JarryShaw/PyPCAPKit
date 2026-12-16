# -*- coding: utf-8 -*-
"""GitHub issue #3761: PPP's control-packet Length check under each ``PCAPKIT_MIMIC`` value.

A control packet's Length below its fixed fields (#3235) follows the engine named, as
the Mimic Mode rows of the PPP page have it. Where that engine reads such a Length
silently, a parse reads on and a rebuild gives the octets back, neither warning, and a
construction builds it. Anywhere else it is as unset: a parse and a rebuild warn, and a
construction is refused. Every octet string is built here.

"""
from __future__ import annotations

import struct
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The control protocols each engine reads silently with a Length below 4, as the PPP
#: page's Mimic Mode rows have them: those Wireshark 5.0.0's ``dissect_cp``,
#: ``dissect_bap`` and ``dissect_pap`` read, and the five Scapy 2.8.0 binds to ``PPP``.
SILENT = {
    'wireshark': {0x8021, 0x8023, 0x8057, 0x80FD, 0x8281, 0xC021, 0xC023, 0xC02B, 0xC02D},
    'scapy': {0x8021, 0x8053, 0xC021, 0xC023, 0xC223},
}

#: A Code 1 packet, or BAP's Call-Request, of Length 2: neither has a field past the Length.
PACKET = bytes.fromhex('01070002')
#: Octets after the control packet, which the frame keeps as ``Raw``.
TAIL = b'\xaa\xbb\xcc\xdd'
#: What a parse, a rebuild or a construction of :data:`PACKET` reports, as unset.
MESSAGE = 'PPP: invalid control packet length: 2'


def _protocols() -> 'list[int]':
    """The protocol numbers whose control packet layout has a Length field."""
    from pcapkit.protocols.link.ppp.schema import ControlPacket

    return sorted(int(number) for number, layout in ControlPacket.registry.items() if layout.__fixed__ is None)


class TestPPPControlLengthMimic(unittest.TestCase):
    """A Length of 2 on each control protocol with a Length field, under each value."""

    def test_every_silent_protocol_has_a_length(self) -> None:
        protocols = set(_protocols())
        for engine, silent in SILENT.items():
            with self.subTest(engine=engine):
                self.assertLessEqual(silent, protocols)

    def test_each_value(self) -> None:
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        for protocol in _protocols():
            frame = b'\xff\x03' + struct.pack('!H', protocol) + PACKET
            fields = {'protocol': protocol,
                      'control_packet': {'type' if protocol == 0xC02D else 'code': 1, 'identifier': 7, 'length': 2}}
            for value in VALUES:
                silent = protocol in SILENT.get(value or '', set())
                expected = [] if silent else [MESSAGE]
                with self.subTest(protocol=hex(protocol), mimic=value), mimic(value):
                    with collect_protocol_warnings() as parsed:
                        ppp = PPP(frame + TAIL, len(frame) + len(TAIL))
                    self.assertEqual(parsed, expected)
                    self.assertEqual((ppp.info.control_packet.length, ppp.payload.data), (2, TAIL))

                    with collect_protocol_warnings() as rebuilt:
                        self.assertEqual(PPP.from_data(ppp.info).data, ppp.data)
                    self.assertEqual(rebuilt, expected)

                    if silent:
                        with collect_protocol_warnings() as made:
                            self.assertEqual(PPP.from_fields(**fields).data, frame)
                        self.assertEqual(made, [])
                    else:
                        with self.assertRaisesRegex(ProtocolError, f'^{MESSAGE}$'):
                            PPP.from_fields(**fields)


if __name__ == '__main__':
    unittest.main()
