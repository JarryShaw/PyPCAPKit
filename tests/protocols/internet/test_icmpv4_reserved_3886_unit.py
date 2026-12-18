# -*- coding: utf-8 -*-
"""ICMPv4 checks the unused and Reserved fields of its messages. C.f. #3886.

A bit set in a field its specification has the sender zero warns on a parse and a
rebuild, read on as receivers ignore it, and is refused on a construction (#3234), as
ICMPv6's reserved bits are (#3808). Under ``PCAPKIT_MIMIC`` a value reads and builds
silently where its engine reads the field, as the Mimic Mode table of the ICMPv4 page
has it.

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

#: The values reading a field silently: every engine an error's, Wireshark and Scapy
#: those of a Parameter Problem and an Extended Echo, dpkt and Scapy a Source Quench's,
#: and Scapy alone the rest, as it reads the second word of any type.
ALL, WIRESHARK, DPKT, SCAPY = ('wireshark', 'dpkt', 'scapy'), ('wireshark', 'scapy'), ('dpkt', 'scapy'), ('scapy',)

#: An IPv4 header (protocol UDP) and the first eight octets of its payload.
QUOTED = bytes.fromhex('4500001c00010000401100000a0000010a000002' '3039003500080000')
#: A CARD Request (RFC 4066 section 5.1.2.1) and a CXTP message of a type not decoded
#: (RFC 4067 section 2.5).
CARD, CXTP = bytes.fromhex('8a' '01' '2800' '00000001'), bytes.fromhex('2380' '0008' '01020304')
#: A Mobile Registration's Identification, then a Request's Home Agent and Care-of
#: Address (draft-simpson-ipv6-discov-formats-01 sections 1.3 and 1.4).
IDENTIFICATION = bytes.fromhex('0000000000000001')
ADDRESSES = ipaddress.IPv6Address('2001:db8::1').packed + ipaddress.IPv6Address('2001:db8::2').packed
#: An Extension Structure of an Interface Identification Object by its index (RFC 8335
#: section 2).
INTERFACE = bytes.fromhex('2000dcf4' '00080302' '00000001')
#: The options an RtSolPr, a PrRtAdv and an HI must carry at code 0, by subtype (RFC 4988
#: sections 5.3 to 5.5).
FMIPV4 = {
    6: bytes.fromhex('1401' '01' '0a0b0c0d0e'),
    7: bytes.fromhex('1401' '01' '0a0b0c0d0e' '1401' '03' '0a0b0c0d0f' '1501' '03' '00' '0a0000fe'),
    8: bytes.fromhex('1401' '02' '0a0b0c0d0e' '1501' '01' '00' '0a000001'),
}


def message(kind: int, second: str, rest: bytes = b'', code: int = 0) -> bytes:
    """A message of type ``kind`` and ``code``, zero checksum, its second word ``second`` then ``rest``."""
    return bytes([kind, code, 0, 0]) + bytes.fromhex(second) + rest


def ipv4(payload: bytes, length: int) -> bytes:
    """An IPv4 header carrying ICMP and declaring ``length`` payload octets, then ``payload``."""
    return (bytes.fromhex('4500') + (20 + length).to_bytes(2, 'big') + bytes.fromhex('000100004001') + bytes(2)
            + bytes([10, 0, 0, 1, 10, 0, 0, 2]) + payload)


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

    return ICMPv4(io.BytesIO(packet), len(packet))


def construct(layer: 'Any') -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

    return ICMPv4.from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                              body=layer.info)


#: Case -> a message setting bits of a field its sender zeroes, what a parse warns of
#: unset, and the values of ``PCAPKIT_MIMIC`` that read it silently, as their engines do.
CASES = {
    # RFC 792 (Message Formats) and RFC 4884 sections 4.1 to 4.3, the Next-Hop MTU of RFC 1191
    # section 4 aside.
    'destination unreachable': (message(3, 'a1000000', QUOTED, code=3),
                                ['[TypeNo 3] invalid unused: reserved bits 0xa1, not 0'], ALL),
    'destination unreachable, last octets': (message(3, '0000a3a4', QUOTED, code=3),
                                             ['[TypeNo 3] invalid unused_2: reserved bits 0xa3a4, not 0'], ALL),
    'fragmentation needed': (message(3, 'a10005dc', QUOTED, code=4),
                             ['[TypeNo 3] invalid unused: reserved bits 0xa1, not 0'], ALL),
    'source quench': (message(4, 'a1a2a3a4', QUOTED), ['[TypeNo 4] invalid unused: reserved bits 0xa1a2a3a4, not 0'],
                      DPKT),
    'time exceeded': (message(11, 'a100a3a4', QUOTED), ['[TypeNo 11] invalid unused: reserved bits 0xa1, not 0',
                                                        '[TypeNo 11] invalid unused_2: reserved bits 0xa3a4, not 0'],
                      ALL),
    'parameter problem': (message(12, '0500a3a4', QUOTED),
                          ['[TypeNo 12] invalid unused: reserved bits 0xa3a4, not 0'], WIRESHARK),
    # RFC 1256 section 3.
    'router solicitation': (message(10, 'a1a2a3a4'), ['[TypeNo 10] invalid reserved: reserved bits 0xa1a2a3a4, not 0'],
                            SCAPY),
    # RFC 1393 section 2.3, and draft-simpson-ipv6-discov-formats-01 sections 1.3 and 1.4, each
    # labelling the field unused, which RFC 792 has a sender zero.
    'traceroute': (message(30, '0001a1a2', bytes(12)), ['[TypeNo 30] invalid unused: reserved bits 0xa1a2, not 0'],
                   SCAPY),
    'mobile registration request': (message(35, 'a1a2003c', IDENTIFICATION + ADDRESSES),
                                    ['[TypeNo 35] invalid unused: reserved bits 0xa1a2, not 0'], SCAPY),
    'mobile registration reply': (message(36, 'a1a2003c', IDENTIFICATION),
                                  ['[TypeNo 36] invalid unused: reserved bits 0xa1a2, not 0'], SCAPY),
    # draft-simpson-ipv6-discov-formats-02 section 1.1.
    'where-are-you': (message(33, 'a1a2a3a4'), ['[TypeNo 33] invalid reserved: reserved bits 0xa1a2a3a4, not 0'],
                      SCAPY),
    # draft-ietf-ipsec-skip-adp-00 section 1, of a version 1 message.
    'skip': (message(39, '1f060016', bytes([1, 1, 1, 1, 1, 1, 0, 0])),
             ['[TypeNo 39] invalid reserved: reserved bits 0xf, not 0'], SCAPY),
    # RFC 2521 section 2.
    'photuris': (message(40, 'a1a20000', QUOTED), ['[TypeNo 40] invalid reserved: reserved bits 0xa1a2, not 0'],
                 SCAPY),
    # RFC 4065 section 8, RFC 4066 section 5.1.1 and RFC 4067 section 3.2.
    'card': (message(41, '00a1a2a3', CARD), ['[TypeNo 41] invalid reserved: reserved bits 0xa1a2a3, not 0'], SCAPY),
    'cxtp': (message(41, '01a1a2a3', CXTP), ['[TypeNo 41] invalid reserved: reserved bits 0xa1a2a3, not 0'], SCAPY),
    # RFC 4988 sections 5.3 to 5.6, an HI's bits after its S and U flags.
    'rtsolpr': (message(41, '06ff1234', FMIPV4[6]),
                ['[TypeNo 41] invalid RtSolPrMessage reserved: reserved bits 0xff, not 0'], SCAPY),
    'prrtadv': (message(41, '07010002', FMIPV4[7]),
                ['[TypeNo 41] invalid PrRtAdvMessage reserved: reserved bits 0x1, not 0'], SCAPY),
    'hi': (message(41, '08ff0007', FMIPV4[8]), ['[TypeNo 41] invalid HIMessage reserved: reserved bits 0x3f, not 0'],
           SCAPY),
    'hack': (message(41, '09a10007', code=130),
             ['[TypeNo 41] invalid HAckMessage reserved: reserved bits 0xa1, not 0'], SCAPY),
    # RFC 8335 sections 2 and 3: the bits ahead of a Request's L flag, and a Reply's Res bits.
    'extended echo request': (message(42, '000101a3', INTERFACE),
                              ['[TypeNo 42] invalid reserved: reserved bits 0x51, not 0'], WIRESHARK),
    'extended echo reply': (message(43, '00010118'), ['[TypeNo 43] invalid reserved: reserved bits 0x3, not 0'],
                            WIRESHARK),
}


class ReservedBitsTests(unittest.TestCase):
    """Each field under each value of ``PCAPKIT_MIMIC``."""

    def test_each_field_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for case, (packet, texts, silent) in CASES.items():
            for value in VALUES:
                expected = [] if value in silent else [f'ICMPv4: {text}' for text in texts]
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual(messages, expected)
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv4.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), expected))
                    if expected:
                        with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError,
                                                                                 f'^{re.escape(expected[0])}$'):
                            construct(layer)
                    else:
                        with collect_protocol_warnings() as messages:
                            made = construct(layer)
                        self.assertEqual((made.data.hex(), messages), (packet.hex(), []))

    def test_reserved_bits_a_mapping_gives(self) -> None:
        # The bits a construction is given are made where the body lays them out, so a value that
        # reads them silently builds them.
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for case, body, packet in (
                ('PrRtAdv', {'subtype': 7, 'body': {'reserved': 1, 'id': 2}, 'data': FMIPV4[7]},
                 message(41, '07010002', FMIPV4[7])),
                ('HI', {'subtype': 8, 'body': {'s': True, 'reserved': 63, 'id': 3}, 'data': FMIPV4[8]},
                 message(41, '08bf0003', FMIPV4[8])),
                ('router solicitation', {'reserved': b'\xa1\xa2\xa3\xa4'}, message(10, 'a1a2a3a4')),
        ):
            for value in ('scapy', None):
                with self.subTest(case=case, mimic=value), mimic(value):
                    if value is None:
                        with self.assertRaisesRegex(ProtocolError, r'^ICMPv4: \[TypeNo (41|10)\] invalid '):
                            ICMPv4.from_fields(type=packet[0], code=0, body=body)
                    else:
                        made = ICMPv4.from_fields(type=packet[0], code=0, checksum=b'\x00\x00', body=body)
                        self.assertEqual(made.data.hex(), packet.hex())


class WhereTests(unittest.TestCase):
    """A field reserved only where another field of its data model allows."""

    def check(self, packets: 'dict[Any, bytes]', texts: 'dict[Any, list[str]]') -> None:
        """Parse each of ``packets`` unset, expecting the warnings ``texts`` gives it."""
        for key, packet in packets.items():
            with self.subTest(key=key), mimic(None):
                with collect_protocol_warnings() as messages:
                    parse(packet)
                self.assertEqual(messages, [f'ICMPv4: {text}' for text in texts.get(key, [])])

    def test_another_mobility_protocol_keeps_its_reserved(self) -> None:
        # RFC 4065 section 8 leaves the octets past the Subtype to each protocol, which an FMIPv4
        # body lays out as its own (RFC 4988 section 5).
        self.check({subtype: message(41, f'{subtype:02x}a1a2a3', body)
                    for subtype, body in ((0, CARD), (1, CXTP), (2, b''), (6, FMIPV4[6]))},
                   {subtype: ['[TypeNo 41] invalid reserved: reserved bits 0xa1a2a3, not 0'] for subtype in (0, 1)}
                   | {6: ['[TypeNo 41] invalid RtSolPrMessage reserved: reserved bits 0xa1, not 0']})

    def test_another_skip_version_keeps_its_reserved(self) -> None:
        # draft-ietf-ipsec-skip-adp-00 section 1 lays out version 1 alone.
        self.check({version: message(39, f'{version:x}f060016', bytes([1, 1, 1, 1, 1, 1, 0, 0])) for version in (1, 2)},
                   {1: ['[TypeNo 39] invalid reserved: reserved bits 0xf, not 0']})


class CutTests(unittest.TestCase):
    """A message the capture cuts, behind IPv4 declaring the whole of it."""

    def test_a_cut_is_checked_for_the_bits_captured(self) -> None:
        # A field the cut leaves is checked for the octets it keeps, as captured, and one it takes is not (#2880).
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        for whole, cut, texts in (
                (CASES['router solicitation'][0], 4, []),
                (CASES['router solicitation'][0], 5, ['[TypeNo 10] invalid reserved: reserved bits 0xa1, not 0']),
                (CASES['router solicitation'][0], 7, ['[TypeNo 10] invalid reserved: reserved bits 0xa1a2a3, not 0']),
                (CASES['time exceeded'][0], 5, ['[TypeNo 11] invalid unused: reserved bits 0xa1, not 0']),
                (CASES['time exceeded'][0], 7, ['[TypeNo 11] invalid unused: reserved bits 0xa1, not 0',
                                                '[TypeNo 11] invalid unused_2: reserved bits 0xa3, not 0']),
        ):
            frame = ipv4(whole[:cut], len(whole))
            with self.subTest(type=whole[0], cut=cut), mimic(None):
                with collect_protocol_warnings() as messages:
                    IPv4(io.BytesIO(frame), len(frame))
                self.assertEqual([each for each in messages if 'TypeNo' in each],
                                 [f'ICMPv4: {text}' for text in texts])


if __name__ == '__main__':
    unittest.main()
