# -*- coding: utf-8 -*-
"""ICMPv6 decodes the SEND Timestamp option. C.f. #3545.

RFC 3971 section 5.3.1 lays out the Timestamp option (Type 13). It parses against
the RFC's fields, rebuilds and constructs byte for byte, cut at every octet too, and
its Reserved set warns unset, refused on a construction (#3234), and reads silently
under ``wireshark`` alone, as tshark 5.0.1 shows it with no expert info; Scapy 2.8.0
reads the option as ``ICMPv6NDOptUnknown`` and dpkt 1.9.8 reads no ND option, so
neither reads its fields.

"""
from __future__ import annotations

import io
import re
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: A Timestamp option of 0x123456789a seconds and 0xbcde/64K (RFC 3971 section 5.3.1).
TIMESTAMP = bytes([13, 2]) + bytes(6) + bytes.fromhex('00123456789abcde')
#: An MTU option of 1500 (RFC 4861 section 4.6.4), after it.
MTU = bytes.fromhex('05010000000005dc')
#: A Router Solicitation holding the two, after its Reserved (RFC 4861 section 4.1).
MESSAGE = bytes.fromhex('8500abcd' '00000000') + TIMESTAMP + MTU


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6(io.BytesIO(packet), len(packet))


def construct(layer: 'Any') -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6.from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                              body=layer.info)


def ipv6(payload: bytes, length: int) -> bytes:
    """An IPv6 header carrying ICMPv6 and declaring ``length`` payload octets, then ``payload``."""
    return (bytes.fromhex('60000000') + length.to_bytes(2, 'big') + bytes([58, 255])
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + payload)


class TimestampOptionTests(unittest.TestCase):
    """The option against its RFC, and back."""

    def test_fields_against_the_rfc(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.protocols.internet.icmpv6.data import TimestampOption
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        self.assertEqual(ICMPv6.__option__.get(NDOption.Timestamp_option), 'timestamp')
        with collect_protocol_warnings() as messages:
            layer = parse(MESSAGE)
        self.assertEqual(messages, [])
        options = list(layer.info.options.items(multi=True))
        self.assertEqual([code for code, _ in options], [NDOption.Timestamp_option, NDOption.MTU])
        timestamp = options[0][1]
        self.assertIsInstance(timestamp, TimestampOption)
        self.assertEqual((timestamp.length, timestamp.reserved, timestamp.seconds, timestamp.fraction),
                         (16, bytes(6), 0x123456789a, 0xbcde))

    def test_rebuilds_and_constructs(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        layer = parse(MESSAGE)
        with collect_protocol_warnings() as messages:
            rebuilt = ICMPv6.from_data(layer.info)
            redict = ICMPv6.from_data(layer.info.to_dict())
            made = construct(layer)
        self.assertEqual(messages, [])
        self.assertEqual((rebuilt.data.hex(), redict.data.hex(), made.data.hex()), (MESSAGE.hex(),) * 3)
        self.assertEqual(rebuilt.info, layer.info)

    def test_builds_from_member_or_int(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for code in (NDOption.Timestamp_option, 13):
            with self.subTest(code=code):
                made = ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd', body={
                    'options': [(code, {'seconds': 0x123456789a, 'fraction': 0xbcde}), (NDOption.MTU, {'mtu': 1500})],
                })
                self.assertEqual(made.data.hex(), MESSAGE.hex())

    def test_maker_refuses_what_does_not_fit(self) -> None:
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            'reserved': ({'reserved': bytes(5)}, 'reserved'),
            'seconds': ({'seconds': 1 << 48}, 'seconds'),
            'fraction': ({'fraction': 1 << 16}, 'fraction'),
        }
        for case, (kwargs, text) in cases.items():
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, text):
                ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, body={'options': [(13, kwargs)]})

    def test_cuts_rebuild_as_captured(self) -> None:
        """Cut at every octet, on its own and behind an IPv6 header declaring the whole message."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for cut in range(4, len(MESSAGE) + 1):
            part = MESSAGE[:cut]
            with self.subTest(cut=cut), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                alone = parse(part)
                frame = ipv6(part, len(MESSAGE))
                behind = IPv6(io.BytesIO(frame), len(frame))
                for parsed, captured, protocol in ((alone, part, ICMPv6), (behind.payload, part, ICMPv6),
                                                   (behind, frame, IPv6)):
                    self.assertEqual(type(parsed.info).__name__,
                                     'IPv6' if protocol is IPv6 else 'RouterSolicitation')
                    rebuilt = protocol.from_data(parsed.info)
                    self.assertEqual(rebuilt.data.hex(), captured.hex())
                    self.assertEqual(rebuilt.info, parsed.info)
                    self.assertEqual(protocol.from_data(parsed.info.to_dict()).data.hex(), captured.hex())


class TimestampReservedTests(unittest.TestCase):
    """The Reserved set, under each value of ``PCAPKIT_MIMIC``: silent under ``wireshark`` alone."""

    def test_reserved_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        packet = bytes.fromhex('8500abcd' '00000000') + bytes([13, 2]) + bytes(5) + b'\x01' + bytes(8)
        text = 'ICMPv6: [OptNo 13] invalid reserved: reserved bits 0x1, not 0'
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            expected = [] if value == 'wireshark' else [text]
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                self.assertEqual(messages, expected)
                with collect_protocol_warnings() as messages:
                    rebuilt = ICMPv6.from_data(layer.info)
                self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), expected))
                if expected:
                    with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                        construct(layer)
                else:
                    self.assertEqual(construct(layer).data.hex(), packet.hex())


if __name__ == '__main__':
    unittest.main()
