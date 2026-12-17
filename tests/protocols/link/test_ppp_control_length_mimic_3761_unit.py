# -*- coding: utf-8 -*-
"""GitHub issue #3761: PPP's control-packet Length check under each ``PCAPKIT_MIMIC`` value.

A control packet's Length below its fixed fields (#3235) follows the engine named, as
the Mimic Mode rows of the PPP page have it. Where that engine reads such a Length
silently, a parse reads on and a rebuild gives the octets back, neither warning, and a
construction builds it. Anywhere else it is as unset: a parse and a rebuild warn, and a
construction is refused. A BAP Response short of its Response Code, and a VSNCP
packet short of its OUI, are refused under every value. Under ``wireshark``, no field
Wireshark reads from the octets past the Length is read, as those octets are padding
(RFC 1661 section 5), kept as ``Raw``.
Every octet string is built here.

"""
from __future__ import annotations

import struct
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The control protocols each engine reads silently with a Length below 4, as the PPP
#: page's Mimic Mode rows have them: those Wireshark 5.0.0's ``dissect_cp``,
#: ``dissect_bap``, ``dissect_pap`` and ``dissect_vsncp`` read, and those Scapy 2.8.0
#: binds to ``PPP``.
SILENT = {
    'wireshark': {0x8021, 0x8023, 0x8031, 0x8057, 0x8059, 0x805B, 0x80FD, 0x8281, 0xC021, 0xC023, 0xC02B,
                  0xC02D},
    'scapy': {0x8021, 0x8053, 0xC021, 0xC023, 0xC223},
}

#: A Code 1 packet, or BAP's Call-Request, which has no Response Code, of Length 2.
PACKET = bytes.fromhex('01070002')
#: Octets after the control packet, which the frame keeps as ``Raw``.
TAIL = b'\xaa\xbb\xcc\xdd'
#: What a parse, a rebuild or a construction of :data:`PACKET` reports, as unset.
MESSAGE = 'PPP: invalid control packet length: 2'

#: BAP's Response datagrams by Type, each opening its data with a Response Code
#: (RFC 2125 section 5.5), which ``dissect_bap`` reads past a Length that leaves it out.
RESPONSES = {2: 'Call_Response', 4: 'Callback_Response', 6: 'Link_Drop_Query_Response', 8: 'Call_Status_Response'}

#: The Codes whose fields ``dissect_cp`` reads past a Length that leaves them out:
#: Vendor-Specific's Magic-Number, OUI and Kind, Protocol-Reject's Rejected-Protocol, the
#: Magic-Number of Echo-Request, Echo-Reply, Discard-Request, Identification and
#: Time-Remaining, and the last one's Seconds-Remaining.
CP_CODES = (0, 8, 9, 10, 11, 12, 13)
#: PAP's Authenticate-Request, -Ack and -Nak, whose fields ``dissect_pap`` reads after
#: the Length field, whatever the Length.
PAP_CODES = (1, 2, 3)
#: Octets past the Length, where Wireshark reads those fields.
PADDING = bytes.fromhex('1122334455667788')
#: VSNCP, whose packet opens its data with an OUI (RFC 3772 section 2.1), which
#: ``dissect_vsncp`` reads past a Length that leaves it out.
VSNCP = 0x805B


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

        for protocol in sorted(set(_protocols()) - {VSNCP}):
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

    def test_bap_response_short_of_its_response_code(self) -> None:
        """A BAP Response of Length 2 to 4 is refused under every value, on a parse and a construction.

        The parse first warns of a Length below 4, as for any packet, but not under
        ``wireshark``. The octet past the Length, which ``dissect_bap`` reads as the
        Response Code, is not read.

        """
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        for type_, name in RESPONSES.items():
            for length in (2, 3, 4):
                frame = b'\xff\x03\xc0\x2d' + struct.pack('!BBH', type_, 7, length) + b'\x00'
                fields = {'protocol': 0xC02D, 'control_packet': {'type': type_, 'identifier': 7, 'length': length}}
                for value in VALUES:
                    warned = length < 4 and 0xC02D not in SILENT.get(value or '', set())
                    with self.subTest(type=name, length=length, mimic=value), mimic(value):
                        with collect_protocol_warnings() as parsed:
                            with self.assertRaisesRegex(
                                    ProtocolError, rf'^PPP: BAP {name} of {length} octet\(s\) has no Response Code$'):
                                PPP(frame, len(frame))
                        self.assertEqual(parsed, [f'PPP: invalid control packet length: {length}'] if warned else [])

                        with collect_protocol_warnings() as made:
                            with self.assertRaisesRegex(
                                    ProtocolError, rf'^PPP: control packet length {length} is not the 5 octet\(s\) '
                                    'of its fields$'):
                                PPP.from_fields(**fields)
                        self.assertEqual(made, [])

    def test_vsncp_short_of_its_oui(self) -> None:
        """A VSNCP packet of Length 2 to 6 is refused under every value, on a parse and a construction.

        The parse first warns of a Length below 4, as for any packet, but not under
        ``wireshark``. The octets past the Length, which ``dissect_vsncp`` reads as the
        OUI, are not read.

        """
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        for code in (1, 5):
            for length in range(2, 7):
                frame = b'\xff\x03\x80\x5b' + struct.pack('!BBH', code, 7, length) + PADDING
                fields = {'protocol': VSNCP,
                          'control_packet': {'code': code, 'identifier': 7, 'length': length, 'oui': 0x112233}}
                for value in VALUES:
                    warned = length < 4 and VSNCP not in SILENT.get(value or '', set())
                    with self.subTest(code=code, length=length, mimic=value), mimic(value):
                        with collect_protocol_warnings() as parsed:
                            with self.assertRaisesRegex(
                                    ProtocolError, rf'^PPP: VSNCP packet of {length} octet\(s\) has no OUI$'):
                                PPP(frame, len(frame))
                        self.assertEqual(parsed, [f'PPP: invalid control packet length: {length}'] if warned else [])

                        with collect_protocol_warnings() as made:
                            with self.assertRaisesRegex(
                                    ProtocolError, rf'^PPP: control packet length {length} is not the 7 octet\(s\) '
                                    'of its fields$'):
                                PPP.from_fields(**fields)
                        self.assertEqual(made, [])

    def test_wireshark_reads_no_field_past_the_length(self) -> None:
        """Under ``wireshark``, a packet of Length 2 or 4 reads none of the fields Wireshark reads past it.

        It has empty data and no other field, the octets past it stay ``Raw``, and it
        rebuilds byte-exactly, with no warning. That covers each protocol ``dissect_cp``
        reads, those Wireshark reads silently but PAP, BAP and VSNCP, at
        :data:`CP_CODES`, and PAP at :data:`PAP_CODES`. A BAP Response and a VSNCP
        packet are refused instead, as above.

        """
        from pcapkit.protocols.link.ppp.protocol import PPP

        cases = [(protocol, code) for protocol in sorted(SILENT['wireshark'] - {0xC023, 0xC02D, VSNCP})
                 for code in CP_CODES] + [(0xC023, code) for code in PAP_CODES]
        for protocol, code in cases:
            for length in (2, 4):
                frame = b'\xff\x03' + struct.pack('!HBBH', protocol, code, 7, length) + PADDING
                with self.subTest(protocol=hex(protocol), code=code, length=length), mimic('wireshark'):
                    with collect_protocol_warnings() as caught:
                        ppp = PPP(frame, len(frame))
                        rebuilt = PPP.from_data(ppp.info).data
                    self.assertEqual(caught, [])
                    packet = ppp.info.control_packet
                    self.assertLessEqual(set(packet), {'code', 'identifier', 'length', 'options', 'data'})
                    self.assertEqual((packet.length, packet.data, getattr(packet, 'options', None)),
                                     (length, b'', None))
                    self.assertEqual((ppp.payload.data, rebuilt), (PADDING, frame))


if __name__ == '__main__':
    unittest.main()
