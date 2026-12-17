# -*- coding: utf-8 -*-
"""The FMIPv4 messages of ICMPv4 type 41, by subtype. C.f. #3787.

RFC 4988 section 5 lays out subtypes 6 to 9, RtSolPr, PrRtAdv, HI and HAck, after the
subtype in the three octets RFC 4065 section 8 reserves, and assigns them to type 41
alone (section 8). Each defines the codes it is sent with. No engine reads their bodies,
so the HI's S flag rule is as unset under every ``PCAPKIT_MIMIC`` value, while all three
read the code silently.

"""
from __future__ import annotations

import io
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: A New Access Point Link-layer Address option of a 5-octet address, left as captured
#: (RFC 4988 section 6.1).
OPTIONS = bytes.fromhex('1401' '01' '0a0b0c0d0e')


def message(subtype: int, fields: str, code: int = 0, options: bytes = b'', kind: int = 41) -> bytes:
    """A message of ICMP type ``kind``, ``code`` and a zero checksum, with the octets after ``subtype``."""
    return bytes([kind, code, 0, 0, subtype]) + bytes.fromhex(fields) + options


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own, as ICMPv4 or ICMPv6 by its type."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return (ICMPv4 if packet[0] == 41 else ICMPv6)(io.BytesIO(packet), len(packet))


def construct(layer: 'Any') -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    return type(layer).from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                                   body=layer.info)


def make(subtype: int, body: 'Any', code: int = 0, **fields: 'Any') -> bytes:
    """The octets a type 41 message of ``code``, ``subtype`` and ``body`` is made into."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

    return ICMPv4.from_fields(type=41, code=code, checksum=b'\x00\x00',
                              body={'subtype': subtype, 'body': body, **fields}).data


class FMIPv4Tests(unittest.TestCase):
    """The four messages of RFC 4988 section 5."""

    def test_each_message_reads_and_rebuilds(self) -> None:
        from pcapkit.protocols.internet.icmp import data
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        for case, packet, body in (
                ('RtSolPr', message(6, '00' '1234', options=OPTIONS), data.RtSolPrMessage(reserved=0, id=0x1234)),
                # The Reserved field is ignored by the receiver (RFC 4988 section 5.3).
                ('RtSolPr, its Reserved field set', message(6, 'ff' '1234'),
                 data.RtSolPrMessage(reserved=0xff, id=0x1234)),
                ('PrRtAdv', message(7, '00' '0000', code=4, options=OPTIONS), data.PrRtAdvMessage(reserved=0, id=0)),
                ('HI', message(8, 'c1' '0007', options=OPTIONS),
                 data.HIMessage(s=True, u=True, reserved=1, id=7)),
                # The U flag SHOULD be clear on code 1, which is not warned of.
                ('HI of code 1', message(8, '40' '0007', code=1), data.HIMessage(s=False, u=True, reserved=0, id=7)),
                ('HAck', message(9, '00' '0007', code=130), data.HAckMessage(reserved=0, id=7)),
        ):
            with self.subTest(case=case):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    rebuilt = ICMPv4.from_data(layer.info)
                    made = construct(layer)
                self.assertEqual((layer.info.body, layer.info.reserved, layer.info.data, messages),
                                 (body, packet[5:8], packet[8:], []))
                self.assertEqual((rebuilt.data.hex(), made.data.hex()), (packet.hex(), packet.hex()))

    def test_each_code_rule_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for subtype, code, codes in ((6, 1, '0'), (7, 5, '0 to 4'), (8, 2, '0 or 1'),
                                     (9, 5, '0 to 4 or 128 to 130'), (9, 131, '0 to 4 or 128 to 130')):
            packet = message(subtype, '00' '0001', code=code)
            text = f'ICMPv4: [TypeNo 41] [Subtype {subtype}] invalid code: {code}, not {codes}'
            for value in VALUES:
                with self.subTest(subtype=subtype, code=code, mimic=value), mimic(value):
                    # Wireshark, dpkt and Scapy 2.8.0 read it silently.
                    expected = [text] if value is None else []
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual((layer.info.body is None, messages), (False, expected))
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv4.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), expected))
                    if value is None:
                        with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError,
                                                                                 f'^{re.escape(text)}$'):
                            construct(layer)
                    else:
                        self.assertEqual(construct(layer).data.hex(), packet.hex())

    def test_the_s_flag_on_code_1_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        packet = message(8, '80' '0007', code=1)
        text = 'ICMPv4: [TypeNo 41] [Subtype 8] invalid flags: S set on code 1'
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                self.assertEqual((layer.info.body.s, messages), (True, [text]))
                with collect_protocol_warnings() as messages:
                    rebuilt = ICMPv4.from_data(layer.info)
                self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), [text]))
                with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                    make(8, {'s': True, 'id': 7}, code=1)

    def test_a_message_cut_short_is_kept_as_captured(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        packet = message(6, '00')
        with collect_protocol_warnings() as messages:
            layer = parse(packet)
            rebuilt = ICMPv4.from_data(layer.info)
        self.assertEqual((layer.info.body, layer.info.reserved, layer.info.data, messages), (None, b'\x00', b'', []))
        self.assertEqual(rebuilt.data.hex(), packet.hex())

    def test_icmpv6_does_not_carry_them(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for subtype in (6, 7, 8, 9):
            # A code none of them defines, which ICMPv6 does not check.
            packet = message(subtype, '80' '0007', code=200, options=OPTIONS, kind=150)
            with self.subTest(subtype=subtype):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    rebuilt = ICMPv6.from_data(layer.info)
                self.assertEqual((layer.info.body, layer.info.reserved, layer.info.data, messages),
                                 (None, packet[5:8], packet[8:], []))
                self.assertEqual(rebuilt.data.hex(), packet.hex())
                text = (f'ICMPv6: [TypeNo 150] [Subtype {subtype}] Experimental Mobility body not carried by this '
                        'message type by its specification')
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                    ICMPv6.from_fields(type=150, code=0, body={'subtype': subtype, 'body': {}})

    def test_a_construction_from_mappings(self) -> None:
        for case, subtype, body, fields, expected in (
                ('RtSolPr', 6, {'id': 0x1234}, {'data': OPTIONS}, message(6, '00' '1234', options=OPTIONS)),
                ('PrRtAdv', 7, {'reserved': 1, 'id': 2}, {}, message(7, '01' '0002')),
                ('HI', 8, {'s': True, 'reserved': 63, 'id': 3}, {}, message(8, 'bf' '0003')),
                ('HAck', 9, {}, {}, message(9, '00' '0000')),
                # Reserved octets that agree with the body's.
                ('HAck, its reserved octets given', 9, {'id': 4}, {'reserved': b'\x00\x00\x04'},
                 message(9, '00' '0004')),
        ):
            with self.subTest(case=case):
                self.assertEqual(make(subtype, body, **fields).hex(), expected.hex())

    def test_a_construction_refuses_what_it_cannot_make(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for case, subtype, body, fields, text in (
                ('reserved octets other than the body lays out', 6, {'id': 2}, {'reserved': b'\x00\x00\x01'},
                 '[TypeNo 41] [Subtype 6] invalid reserved octets: 000001, not the 000002 the body lays out'),
                ('reserved octets not three', 6, {}, {'reserved': b'\x00'},
                 "invalid reserved octets: must be 3 octets, not b'\\x00'"),
                ('an identifier past its field', 7, {'id': 0x10000}, {}, 'invalid identifier: 65536'),
                ('reserved bits past their field', 9, {'reserved': 0x100}, {}, 'invalid reserved bits: 256'),
                ('HI reserved bits past their field', 8, {'reserved': 64}, {}, 'invalid reserved bits: 64'),
        ):
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, f'^{re.escape(f"ICMPv4: {text}")}$'):
                make(subtype, body, **fields)

    def test_a_registered_pair_reads_and_makes_the_reserved_octets(self) -> None:
        """A pair registered for an FMIPv4 subtype reads the octets after the subtype, and makes them."""
        from pcapkit.const.icmp.mobility_subtype import MobilitySubtype
        from pcapkit.foundation.registry import register_icmp_mobility
        from pcapkit.protocols.internet.icmp.data import MobilityMessage
        from pcapkit.protocols.internet.icmp.protocol import ICMP
        from pcapkit.utilities.warnings import RegistryWarning

        class Body(MobilityMessage):
            octets: bytes

        def reader(data, *, message):  # pylint: disable=unused-argument
            return Body(octets=data), b''

        def maker(code, message=None, /, **kwargs):  # pylint: disable=unused-argument
            return message.octets if message is not None else bytes(kwargs.get('octets', b''))

        before = dict(ICMP.__mobility__)
        try:
            with self.assertWarns(RegistryWarning):
                register_icmp_mobility(MobilitySubtype.RtSolPr_for_IPv4, (reader, maker))
            packet = message(6, '01' '0203', options=b'body')
            with collect_protocol_warnings() as messages:
                layer = parse(packet)
            self.assertEqual((layer.info.body.octets, layer.info.data, messages), (packet[5:], b'', []))
            self.assertEqual(construct(layer).data.hex(), packet.hex())
            made = make(6, {'octets': b'\x01\x02\x03made'})
            self.assertEqual(made.hex(), message(6, '01' '0203', options=b'made').hex())
        finally:
            ICMP.__mobility__.clear()
            ICMP.__mobility__.update(before)


if __name__ == '__main__':
    unittest.main()
