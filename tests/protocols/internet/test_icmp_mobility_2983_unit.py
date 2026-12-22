# -*- coding: utf-8 -*-
"""The Experimental Mobility bodies on the ICMP base, read and made through ICMPv4. C.f. #2983.

RFC 4065 section 8 gives experimental mobility protocols an ICMP message, by subtype:
CARD's options and sub-options (RFC 4066 sections 5.1.2 and 5.1.3), and CXTP's CTAR
and CTAA messages and their context data blocks (RFC 4067 sections 2.4 and 2.5). No
engine reads these bodies, so the flag rules of RFC 4066 sections 5.1.2.1 and 5.1.2.2
are as unset under every ``PCAPKIT_MIMIC`` value.

"""
from __future__ import annotations

import io
import ipaddress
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


def mobility(subtype: int, body: bytes) -> bytes:
    """An Experimental Mobility message of ``subtype``, code 0 and a zero checksum (RFC 4065 section 8)."""
    return bytes([41, 0, 0, 0, subtype, 0, 0, 0]) + body


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

    return ICMPv4(io.BytesIO(packet), len(packet))


def construct(layer: 'Any') -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

    return ICMPv4.from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                              body=layer.info)


def make(subtype: int, body: 'Any') -> bytes:
    """The octets an Experimental Mobility message of ``subtype`` and ``body`` is made into."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

    return ICMPv4.from_fields(type=41, code=0, checksum=b'\x00\x00', body={'subtype': subtype, 'body': body}).data


#: A CARD Request asking for capabilities, sequence number 1, with a sub-option of
#: type 1 and six octets of data (RFC 4066 sections 5.1.2.1 and 5.1.3).
REQUEST = bytes.fromhex('8a02' '2800' '00000001' '0101') + b'abcdef'
#: A CARD MN-AR signature option of zeros, which signs a CARD Reply (RFC 4066 section
#: 6.3, #3810): Type 137, Length 3, then Reserved, a Key Hash and four octets.
SIGNATURE = bytes([137, 3]) + bytes(22)
#: A CTAR from 10.0.0.1 to 10.0.0.2, its V flag set, sequence number 5 and token
#: ``abcd``, requesting three blocks: a bare FPT, one with a presence vector, and one
#: of 12 octets of data (RFC 4067 sections 2.4 and 2.5.1).
CTAR = bytes.fromhex('2180' '0030' '0a000001' '0a000002' '00000005' '61626364'
                     '0001' '00' '00' '0002' '01' '80' '0000000f' '0003' '02' '00') + bytes(12)
#: The same CTAR's addresses as IPv6, ::1 and ::2, its A flag set.
CTAR6 = (bytes.fromhex('2140' '0030') + bytes(15) + b'\x01' + bytes(15) + b'\x02'
         + bytes.fromhex('00000005' '61626364' '0001' '00' '00'))
#: A CTAA for 10.0.0.1 not transferring FPTs 1 and 2 (RFC 4067 section 2.5.2).
CTAA = bytes.fromhex('2280' '0010' '0a000001' '0001' '05' '00' '0002' '06' '00')


class ICMPMobilityTests(unittest.TestCase):
    """The CARD and CXTP bodies of an Experimental Mobility message."""

    def test_each_body_reads_and_rebuilds(self) -> None:
        from pcapkit.protocols.internet.icmp import data
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        block = data.ContextDataBlock
        for case, packet, body in (
                ('CARD Request', mobility(0, REQUEST), data.CARDMessage(options=(data.CARDRequestOption(
                    type=138, length=2, version=1, p=False, c=True, a=False, t=False, reserved=0, sequence=1,
                    sub_options=(data.CARDSubOption(type=1, length=1, data=b'abcdef'),)),))),
                # The L flag of the last message of a reply.
                ('CARD Reply', mobility(0, bytes.fromhex('8b01' '2400' '00000002') + SIGNATURE), data.CARDMessage(
                    options=(data.CARDReplyOption(type=139, length=1, version=1, p=False, u=False, l=True, reserved=0,
                                                  sequence=2, sub_options=()),
                             data.CARDSignatureOption(type=137, length=3, reserved=0, key_hash=bytes(16),
                                                      signature=bytes(4))))),
                ('an option not decoded', mobility(0, bytes.fromhex('8001' '010203040506')), data.CARDMessage(
                    options=(data.UnknownCARDOption(type=128, length=1, data=bytes.fromhex('010203040506')),))),
                # A length of zero is the four octets a request typically holds alone.
                ('CTAR', mobility(1, CTAR), data.CTARMessage(
                    version=1, type=1, v=True, length=48, a=False, reserved=0,
                    previous_address=ipaddress.ip_address('10.0.0.1'), ar_address=ipaddress.ip_address('10.0.0.2'),
                    sequence=5, token=b'abcd', blocks=(
                        block(fpt=1, length=0, p=False, reserved=0, presence_vector=None, data=b''),
                        block(fpt=2, length=1, p=True, reserved=0, presence_vector=15, data=b''),
                        block(fpt=3, length=2, p=False, reserved=0, presence_vector=None, data=bytes(12)),
                    ))),
                ('CTAR over IPv6', mobility(1, CTAR6), data.CTARMessage(
                    version=1, type=1, v=False, length=48, a=True, reserved=0,
                    previous_address=ipaddress.ip_address('::1'), ar_address=ipaddress.ip_address('::2'),
                    sequence=5, token=b'abcd',
                    blocks=(block(fpt=1, length=0, p=False, reserved=0, presence_vector=None, data=b''),))),
                ('CTAA', mobility(1, CTAA), data.CTAAMessage(
                    version=1, type=2, v=True, length=16, reserved=0, previous_address=ipaddress.ip_address('10.0.0.1'),
                    statuses=(data.ContextStatus(fpt=1, status=5, reserved=0),
                              data.ContextStatus(fpt=2, status=6, reserved=0)))),
                ('a message type not decoded', mobility(1, bytes.fromhex('2380' '0008' '01020304')),
                 data.UnknownCXTPMessage(version=1, type=3, v=True, length=8, flags=0, data=bytes.fromhex('01020304'))),
        ):
            with self.subTest(case=case):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    rebuilt = ICMPv4.from_data(layer.info)
                    made = construct(layer)
                self.assertEqual((layer.info.body, layer.info.data, messages), (body, b'', []))
                self.assertEqual((rebuilt.data.hex(), made.data.hex()), (packet.hex(), packet.hex()))

    def test_each_flag_rule_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        prefix = 'ICMPv4: [TypeNo 41]'
        for case, option, message in (
                ('T set', '8a01' '2200', f'{prefix} [CARD 138] invalid flags: T set on the MN-AR interface'),
                ('A without C', '8a01' '2400', f'{prefix} [CARD 138] invalid flags: A set without C'),
                ('U set', '8b01' '2800', f'{prefix} [CARD 139] invalid flags: U set on a reply to a mobile node'),
        ):
            packet = mobility(0, bytes.fromhex(option + '00000001') + SIGNATURE)
            for value in VALUES:
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual(messages, [message])
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv4.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), [message]))
                    with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                        construct(layer)

    def test_a_malformed_body_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        prefix = 'ICMPv4: [TypeNo 41] invalid format:'
        # The fields of a CTAR of 24 octets, four of them left for a block.
        head = CTAR[:2] + b'\x00\x18' + CTAR[4:20]
        for case, packet, message in (
                ('option of no length', mobility(0, bytes.fromhex('8a00' '2800' '00000001')),
                 f'{prefix} CARD option of 0 octet(s), none or past the 8 octet(s) left'),
                ('option past the body', mobility(0, bytes.fromhex('8a02' '2800' '00000001')),
                 f'{prefix} CARD option of 16 octet(s), none or past the 8 octet(s) left'),
                ('sub-option of no length', mobility(0, bytes.fromhex('8a02' '2800' '00000001' '0100') + bytes(6)),
                 'ICMPv4: [TypeNo 41] [CARD 138] invalid format: sub-option of 0 octet(s), none or past the 8 '
                 'octet(s) left'),
                ('no message header', mobility(1, bytes.fromhex('2180')),
                 f'{prefix} 2 octet(s) hold no CXTP message header'),
                ('message length short of its header', mobility(1, bytes.fromhex('2180' '0002')),
                 f'{prefix} CXTP message length 2, short of its header or past the 4 octet(s) of the body'),
                ('message length past the body', mobility(1, bytes.fromhex('2180' '0010' '0a000001')),
                 f'{prefix} CXTP message length 16, short of its header or past the 8 octet(s) of the body'),
                ('message short of its fields', mobility(1, bytes.fromhex('2180' '0008' '0a000001')),
                 f'{prefix} CXTP message length 8, short of the fields of its type 1'),
                ('block past the message', mobility(1, head + bytes.fromhex('0001' '02' '00')),
                 f'{prefix} context data block of 16 octet(s), past the 4 octet(s) left or short of its presence '
                 'vector'),
                ('block short of its presence vector', mobility(1, head + bytes.fromhex('0001' '00' '80')),
                 f'{prefix} context data block of 4 octet(s), past the 4 octet(s) left or short of its presence '
                 'vector'),
                ('FPT entries not whole', mobility(1, bytes.fromhex('2280' '000a' '0a000001' '0001')),
                 'ICMPv4: [TypeNo 41] [CXTP 2] invalid format: 2 octet(s) of FPT entries, not a multiple of 4'),
        ):
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                parse(packet)

    def test_a_construction_from_mappings(self) -> None:
        from pcapkit.protocols.internet.icmp.data import ContextStatus

        for case, subtype, body, expected in (
                # A sub-option's data is padded to a whole number of 8-octet units (RFC 4066 section 5.1.2).
                ('CARD', 0, {'options': [
                    {'type': 138, 'p': True, 'sequence': 1, 'sub_options': [{'type': 1, 'data': b'abc'}]},
                    {'type': 139, 'l': True, 'sequence': 2},
                    {'type': 128, 'data': bytes(6)},
                    {'type': 137},
                ]}, bytes.fromhex('8a02' '3000' '00000001' '0101' '616263000000' '8b01' '2400' '00000002' '8001')
                 + bytes(6) + SIGNATURE),
                # A block's data is padded likewise, unless a length of zero is given for none.
                ('CTAR', 1, {'type': 1, 'previous_address': '10.0.0.1', 'ar_address': '10.0.0.2', 'sequence': 5,
                             'token': b'abcd', 'blocks': [{'fpt': 1, 'length': 0}, {'fpt': 2, 'presence_vector': 15},
                                                          {'fpt': 3, 'data': b'\x01'}]},
                 bytes.fromhex('2180' '0028' '0a000001' '0a000002' '00000005' '61626364' '0001' '00' '00'
                               '0002' '01' '80' '0000000f' '0003' '01' '00' '01000000')),
                ('CTAA over IPv6', 1, {'type': 2, 'previous_address': '2001:db8::1', 'statuses': [
                    {'fpt': 1, 'status': 5}, ContextStatus(fpt=2, status=6, reserved=0),
                ]}, bytes.fromhex('2200' '001c') + ipaddress.ip_address('2001:db8::1').packed
                 + bytes.fromhex('0001' '05' '00' '0002' '06' '00')),
                ('a message type not decoded', 1, {'type': 3, 'v': True, 'data': b'\x01\x02\x03\x04'},
                 bytes.fromhex('2380' '0008' '01020304')),
        ):
            with self.subTest(case=case):
                self.assertEqual(make(subtype, body).hex(), mobility(subtype, expected).hex())

    def test_a_construction_refuses_what_it_cannot_make(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        ctar = {'type': 1, 'previous_address': '10.0.0.1', 'ar_address': '10.0.0.2'}
        for case, subtype, body, message in (
                ('no address', 1, {'type': 1, 'previous_address': '10.0.0.1'}, '[CXTP 1] no address given'),
                ('two families', 1, dict(ctar, ar_address='2001:db8::1'),
                 '[CXTP 1] invalid addresses: of two families, which one V flag cannot give'),
                ('an FPT entry', 1, {'type': 2, 'previous_address': '10.0.0.1', 'statuses': [5]},
                 '[CXTP 2] invalid FPT entry: 5'),
                ('a block', 1, dict(ctar, blocks=[5]), '[CXTP 1] invalid context data block: 5'),
                ('a block length', 1, dict(ctar, blocks=[{'fpt': 1, 'length': 2}]),
                 '[CXTP 1] invalid context data block length: 2, for 4 octet(s)'),
                ('a sub-option', 0, {'options': [{'type': 138, 'sub_options': [5]}]},
                 '[CARD 138] invalid sub-option: 5'),
                ('a sub-option length', 0, {'options': [{'type': 138, 'sub_options': [
                    {'type': 1, 'length': 2, 'data': b'abcdef'}]}]},
                 '[CARD 138] invalid sub-option length: 2, for 8 octet(s)'),
                ('an option with no type', 0, {'options': [{'sequence': 1}]}, 'CARD option has no type'),
                ('an option', 0, {'options': [5]}, 'invalid CARD option: 5'),
                ('option data not whole units', 0, {'options': [{'type': 128, 'data': b'\x01'}]},
                 '[CARD 128] invalid option data: 1 octet(s), not a whole number of 8-octet units with the type and '
                 'the length'),
                # IANA's registry leaves subtype 10 unassigned.
                ('a subtype not decoded', 10, {}, '[Subtype 10] no layout to make a body by; give its octets as data'),
                ('a body', 0, 5, '[TypeNo 41] invalid Experimental Mobility body: 5'),
        ):
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, f'^{re.escape(f"ICMPv4: {message}")}$'):
                make(subtype, body)


if __name__ == '__main__':
    unittest.main()
