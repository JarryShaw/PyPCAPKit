# -*- coding: utf-8 -*-
"""ICMPv6 checks the reserved bits of its messages, options and entries. C.f. #3808.

A reserved bit set warns on a parse and a rebuild, read on as receivers ignore it,
and is refused on a construction (#3234); one no RFC has a sender zero is an anomaly
instead, warned of on a construction too. The warning calls the bits of a Flags
field, which a registry assigns, unassigned. Under ``PCAPKIT_MIMIC`` either reads and
builds silently where its engine reads the field, as the Mimic Mode table of the
ICMPv6 page has it.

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
#: those of a message Scapy reads, and Wireshark alone the rest.
ALL, READ, WIRESHARK = ('wireshark', 'dpkt', 'scapy'), ('wireshark', 'scapy'), ('wireshark',)

ADDRESS = ipaddress.IPv6Address('2001:db8::1').packed
SLLA, TLLA = bytes.fromhex('0101' '020000000001'), bytes.fromhex('0201' '020000000002')
#: A Router Advertisement ahead of its options (RFC 4861 section 4.2).
RA = bytes.fromhex('8600abcd' '40' '00' '0708' '00007530' '000003e8')
#: A CARD Request (RFC 4066 section 5.1.2.1) and a CXTP message of a type not decoded
#: (RFC 4067 section 2.5).
CARD, CXTP = bytes.fromhex('8a' '01' '2800' '00000001'), bytes.fromhex('2380' '0008' '01020304')
#: A Prefix of Prefix Length 32, and one setting a bit past it (RFC 9926 section 7.3).
PREFIX, PADDED = bytes.fromhex('20010db8') + bytes(11) + b'\x20', bytes.fromhex('20010db80001') + bytes(9) + b'\x20'


def da(type_: int, code: int, first: int, last: bytes, tid: int = 5) -> bytes:
    """A Duplicate Address message of an EUI-64 ROVR, ``first`` its Status octet and ``last``
    its Registered Address or Prefix (RFC 6775 section 4.4, RFC 8505 section 4.2)."""
    return bytes([type_, code, 0xab, 0xcd, first, tid]) + bytes.fromhex('000a') + bytes(range(1, 9)) + last


def rr(code: int, *parts: bytes, flags: int = 0x40, reserved: bytes = bytes(4)) -> bytes:
    """A Router Renumbering message of SequenceNumber 7, SegmentNumber 1 and MaxDelay 1000
    (RFC 2894 section 3.1)."""
    return (bytes([138, code, 0xab, 0xcd]) + bytes.fromhex('00000007' '01') + bytes([flags]) + bytes.fromhex('03e8')
            + reserved + b''.join(parts))


def operation(reserved: bytes = bytes(2), flags: int = 0x80000000) -> bytes:
    """A Prefix Control Operation: a Match-Prefix Part and a Use-Prefix Part of ``flags``
    (RFC 2894 sections 3.2.1.1 and 3.2.1.2)."""
    return (bytes.fromhex('02' '07' '01' '20' '20' '40') + reserved + ipaddress.IPv6Address('2001:db8::').packed
            + bytes.fromhex('30' '10' 'c0' 'c0' '00015180' '00003840') + flags.to_bytes(4, 'big')
            + ipaddress.IPv6Address('2001:db8:1::').packed)


def ipv6(payload: bytes, length: int) -> bytes:
    """An IPv6 header carrying ICMPv6 and declaring ``length`` payload octets, then ``payload``."""
    return (bytes.fromhex('60000000') + length.to_bytes(2, 'big') + bytes([58, 255])
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + payload)


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6(io.BytesIO(packet), len(packet))


def construct(layer: 'Any') -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6.from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                              body=layer.info)


#: Case -> a message setting reserved or unassigned bits, and every assigned bit of a
#: flags field holding them, what a parse warns of unset, and the values of
#: ``PCAPKIT_MIMIC`` that read it silently, as their engines do.
CASES = {
    # RFC 4443 sections 3.1 and 3.3.
    'destination unreachable': (bytes.fromhex('0100abcd' '00a1a2a3') + b'invoking packet',
                                ['[TypeNo 1] invalid unused: reserved bits 0xa1a2a3, not 0'], ALL),
    'time exceeded': (bytes.fromhex('0300abcd' '00a1a2a3') + b'invoking packet',
                      ['[TypeNo 3] invalid unused: reserved bits 0xa1a2a3, not 0'], ALL),
    # RFC 2710 section 3.5, RFC 9777 sections 5.1 and 5.2 and the E flag of RFC 9279 section 3.
    'mldv1': (bytes.fromhex('8300abcd' '0000' 'a1a2') + ipaddress.IPv6Address('ff02::1').packed,
              ['[TypeNo 131] invalid reserved: reserved bits 0xa1a2, not 0'], READ),
    'mldv2 query': (bytes.fromhex('8200abcd' '03e8' 'a1a2') + bytes(16) + bytes.fromhex('027d' '0000'),
                    ['[TypeNo 130] invalid reserved: reserved bits 0xa1a2, not 0'], READ),
    'mldv2 query flags': (bytes.fromhex('8200abcd' '03e8' '0000') + bytes(16) + bytes.fromhex('d27d' '0000'),
                          ['[TypeNo 130] invalid flags: unassigned bits 0x5, not 0'], READ),
    'mldv2 report': (bytes.fromhex('8f5aabcd' '0000' '0000'), ['[TypeNo 143] invalid code: reserved bits 0x5a, not 0'],
                     READ),
    'mldv2 report flags': (bytes.fromhex('8f00abcd' '8003' '0000'),
                           ['[TypeNo 143] invalid flags: unassigned bits 0x3, not 0'], READ),
    # RFC 4861 sections 4.1 to 4.5, and the RA flags of RFC 5175 section 5.
    'rs': (bytes.fromhex('8500abcd' 'a1a2a3a4'), ['[TypeNo 133] invalid reserved: reserved bits 0xa1a2a3a4, not 0'],
           READ),
    'ra': (bytes.fromhex('8600abcd' '40' 'ef' '0708' '00007530' '000003e8'),
           ['[TypeNo 134] invalid reserved: reserved bits 0x1, not 0'], READ),
    'ns': (bytes.fromhex('8700abcd' 'a1a2a3a4') + ADDRESS,
           ['[TypeNo 135] invalid reserved: reserved bits 0xa1a2a3a4, not 0'], READ),
    'na': (bytes.fromhex('8800abcd' 'e0000005') + ADDRESS, ['[TypeNo 136] invalid reserved: reserved bits 0x5, not 0'],
           READ),
    'redirect': (bytes.fromhex('8900abcd' 'a1a2a3a4') + ADDRESS + ADDRESS,
                 ['[TypeNo 137] invalid reserved: reserved bits 0xa1a2a3a4, not 0'], READ),
    # RFC 2894 sections 3.1 to 3.3.
    'rr': (rr(0, flags=0xff, reserved=bytes.fromhex('01020304')),
           ['[TypeNo 138] invalid res: reserved bits 0x7, not 0',
            '[TypeNo 138] invalid reserved: reserved bits 0x1020304, not 0'], WIRESHARK),
    'rr match-prefix': (rr(0, operation(reserved=bytes.fromhex('abcd'))),
                        ['[TypeNo 138] invalid PrefixControlOperation reserved: reserved bits 0xabcd, not 0'],
                        WIRESHARK),
    'rr use-prefix': (rr(0, operation(flags=0xc0000001)),
                      ['[TypeNo 138] invalid UsePrefixPart reserved: reserved bits 0x1, not 0'], WIRESHARK),
    'rr match report': (rr(1, bytes.fromhex('0007' '01' '20' '00000002') + ipaddress.IPv6Address('2001:db8::').packed),
                        ['[TypeNo 138] invalid MatchReport reserved: reserved bits 0x1, not 0'], WIRESHARK),
    # RFC 4620 section 4, of a Node Addresses Query and Reply (section 6.3).
    'ni': (bytes([139, 0, 0xab, 0xcd, 0, 3, 0x80, 0x3e]) + bytes(range(1, 9)) + ADDRESS,
           ['[TypeNo 139] invalid unused: reserved bits 0x8000, not 0'], READ),
    'ni reply': (bytes([140, 0, 0xab, 0xcd, 0, 3, 0x80, 0x3f]) + bytes(range(1, 9)) + bytes(4) + ADDRESS,
                 ['[TypeNo 140] invalid unused: reserved bits 0x8000, not 0'], READ),
    # RFC 3122 section 2.1.
    'ind': (bytes.fromhex('8d00abcd' 'a1a2a3a4') + SLLA + TLLA,
            ['[TypeNo 141] invalid reserved: reserved bits 0xa1a2a3a4, not 0'], READ),
    # RFC 6275 sections 6.5 and 6.6, the R flag of RFC 3963 sections 7.1 and 7.2 aside.
    'haad request': (bytes.fromhex('9000abcd' '1234' '8005'),
                     ['[TypeNo 144] invalid reserved: reserved bits 0x5, not 0'], READ),
    'haad reply': (bytes.fromhex('9100abcd' '1234' '8003') + ADDRESS,
                   ['[TypeNo 145] invalid reserved: reserved bits 0x3, not 0'], READ),
    # RFC 6275 sections 6.7 and 6.8, and RFC 3971 section 6.4.2.
    'mobile prefix solicitation': (bytes.fromhex('9200abcd' '1234' 'a1a2'),
                                   ['[TypeNo 146] invalid reserved: reserved bits 0xa1a2, not 0'], READ),
    'mobile prefix advertisement': (bytes.fromhex('9300abcd' '1234' 'c003'),
                                    ['[TypeNo 147] invalid reserved: reserved bits 0x3, not 0'], READ),
    'certification path advertisement': (bytes.fromhex('9500abcd' '1234' '0001' '0000' 'a1a2'),
                                         ['[TypeNo 149] invalid reserved: reserved bits 0xa1a2, not 0'], WIRESHARK),
    # RFC 4066 section 5.1.1 and RFC 4067 section 3.2.
    'card': (bytes.fromhex('9600abcd' '00' 'a1a2a3') + CARD,
             ['[TypeNo 150] invalid reserved: reserved bits 0xa1a2a3, not 0'], WIRESHARK),
    'cxtp': (bytes.fromhex('9600abcd' '01' 'a1a2a3') + CXTP,
             ['[TypeNo 150] invalid reserved: reserved bits 0xa1a2a3, not 0'], WIRESHARK),
    # RFC 4286 sections 4.1.2 and 5.1.2.
    'mrd solicitation': (bytes.fromhex('9807abcd'), ['[TypeNo 152] invalid code: reserved bits 0x7, not 0'], READ),
    'mrd termination': (bytes.fromhex('9909abcd'), ['[TypeNo 153] invalid code: reserved bits 0x9, not 0'], READ),
    # RFC 5568 sections 6.1.1 and 6.1.2, and the deprecated HI and HAck of RFC 5268 sections 6.2.1 and 6.2.2.
    'rtsolpr': (bytes.fromhex('9a00abcd' '02' 'a1' '1234'),
                ['[TypeNo 154] invalid reserved: reserved bits 0xa1, not 0'], WIRESHARK),
    'prrtadv': (bytes.fromhex('9a00abcd' '03' 'a1' '1234'),
                ['[TypeNo 154] invalid reserved: reserved bits 0xa1, not 0'], WIRESHARK),
    'hi': (bytes.fromhex('9a00abcd' '04' 'e5' '1234'),
           ['[TypeNo 154] deprecated subtype: 4', '[TypeNo 154] invalid reserved: reserved bits 0x25, not 0'],
           WIRESHARK),
    'hack': (bytes.fromhex('9a00abcd' '05' 'a1' '1234'),
             ['[TypeNo 154] deprecated subtype: 5', '[TypeNo 154] invalid reserved: reserved bits 0xa1, not 0'],
             WIRESHARK),
    # RFC 6743 section 2.
    'ilnp': (bytes.fromhex('9c00abcd' '01' '01' 'abcd' '0000000000000001' '000a' '0e10'),
             ['[TypeNo 156] invalid reserved: reserved bits 0xabcd, not 0'], WIRESHARK),
    # RFC 8505 section 4.2, RFC 9010 section 8, RFC 9685 section 7.2 and RFC 9926 section 7.3.
    'dar code': (da(157, 0x10, 0, ADDRESS, tid=0), ['[TypeNo 157] invalid code: reserved bits 0x10, not 0'],
                 WIRESHARK),
    'dar status': (da(157, 0, 0x80, ADDRESS, tid=0), ['[TypeNo 157] invalid reserved: reserved bits 0x2, not 0'],
                   WIRESHARK),
    'dar tid': (da(157, 0, 0, ADDRESS, tid=9), ['[TypeNo 157] invalid tid: reserved bits 0x9, not 0'], WIRESHARK),
    'edar status': (da(157, 1, 0xc5, PREFIX), ['[TypeNo 157] invalid reserved: reserved bits 0x5, not 0'],
                    WIRESHARK),
    'edar r': (da(157, 1, 0xc0, PREFIX[:15] + b'\xa0'),
               ['[TypeNo 157] invalid prefix_reserved: reserved bits 0x1, not 0'], WIRESHARK),
    'edar prefix': (da(157, 1, 0xc0, PADDED), [f'[TypeNo 157] invalid prefix: reserved bits {1 << 80:#x}, not 0'],
                    WIRESHARK),
    'dac code': (da(158, 0x20, 1, ADDRESS, tid=0), ['[TypeNo 158] invalid code: reserved bits 0x20, not 0'],
                 WIRESHARK),
    'dac status': (da(158, 0, 0x41, ADDRESS, tid=0), ['[TypeNo 158] invalid reserved: reserved bits 0x1, not 0'],
                   WIRESHARK),
    'dac tid': (da(158, 0, 1, ADDRESS, tid=3), ['[TypeNo 158] invalid tid: reserved bits 0x3, not 0'], WIRESHARK),
    # RFC 8335 sections 2 and 3, an Interface Identification Object identifying by name.
    'extended echo request': (bytes.fromhex('a000abcd' '1234' '01' 'a1' '20000000' '00080301') + b'eth0',
                              ['[TypeNo 160] invalid reserved: reserved bits 0x50, not 0'], WIRESHARK),
    'extended echo reply': (bytes.fromhex('a100abcd' '1234' '01' '3f'),
                            ['[TypeNo 161] invalid reserved: reserved bits 0x3, not 0'], WIRESHARK),
    # RFC 4861 sections 4.6.2 to 4.6.4, the PIO flags of RFC 8425 section 4.
    'pio flags': (RA + bytes.fromhex('0304' '40' 'f3' '00278d00' '00093a80' '00000000') + PREFIX[:4] + bytes(12),
                  ['[OptNo 3] invalid reserved1: reserved bits 0x3, not 0'], READ),
    'pio flags upper': (RA + bytes.fromhex('0304' '40' 'fc' '00278d00' '00093a80' '00000000') + PREFIX[:4] + bytes(12),
                        ['[OptNo 3] invalid reserved1: reserved bits 0xc, not 0'], READ),
    'pio reserved2': (RA + bytes.fromhex('0304' '40' 'c0' '00278d00' '00093a80' 'a1a2a3a4') + PREFIX[:4] + bytes(12),
                      ['[OptNo 3] invalid reserved2: reserved bits 0xa1a2a3a4, not 0'], READ),
    'pio prefix': (RA + bytes.fromhex('0304' '20' 'c0' '00278d00' '00093a80' '00000000') + PADDED[:6] + bytes(10),
                   [f'[OptNo 3] invalid prefix: reserved bits {1 << 80:#x}, not 0'], READ),
    'redirected header': (bytes.fromhex('8900abcd' '00000000') + ADDRESS * 2 + bytes.fromhex('0401' 'a1a2a3a4a5a6'),
                          ['[OptNo 4] invalid reserved: reserved bits 0xa1a2a3a4a5a6, not 0'], READ),
    'mtu': (RA + bytes.fromhex('0501' 'a1a2' '000005dc'), ['[OptNo 5] invalid reserved: reserved bits 0xa1a2, not 0'],
            READ),
    # RFC 6275 sections 7.3 and 7.4, the R flag of RFC 3963 section 7.3 aside.
    'advertisement interval': (RA + bytes.fromhex('0701' 'a1a2' '000927c0'),
                               ['[OptNo 7] invalid reserved: reserved bits 0xa1a2, not 0'], READ),
    'home agent information': (RA + bytes.fromhex('0801' '8003' '000a' '0708'),
                               ['[OptNo 8] invalid reserved: reserved bits 0x3, not 0'], READ),
    # RFC 3122 section 3.
    'address list': (bytes.fromhex('8e00abcd' '00000000') + SLLA + TLLA + bytes.fromhex('0a03a1a2a3a4a5a6') + ADDRESS,
                     ['[OptNo 10] invalid reserved: reserved bits 0xa1a2a3a4a5a6, not 0'], READ),
    # RFC 4191 section 2.3.
    'route information': (RA + bytes.fromhex('1801' '00' 'ab' '00000e10'),
                          ['[OptNo 24] invalid reserved1: reserved bits 0x5, not 0',
                           '[OptNo 24] invalid reserved2: reserved bits 0x3, not 0'], READ),
    'route information prefix': (RA + bytes.fromhex('1802' '20' '08' '00000e10' '20010db800000001'),
                                 [f'[OptNo 24] invalid prefix: reserved bits {1 << 64:#x}, not 0'], READ),
    # RFC 5175 section 4, beside the bits for private experimentation.
    'ra flags extension': (RA + bytes.fromhex('1a01' '800000000003'),
                           ['[OptNo 26] invalid bits: unassigned bits 0x800000000000, not 0'], READ),
    # RFC 8106 section 5, which sets no rule for the Reserved.
    'rdnss': (RA + bytes.fromhex('1903' 'a1a2' '00000e10') + ADDRESS,
              ['[OptNo 25] invalid reserved: reserved bits 0xa1a2, not 0'], READ),
    'dnssl': (RA + bytes.fromhex('1f02' 'a1a2' '00000e10' '03636f6d00' '000000'),
              ['[OptNo 31] invalid reserved: reserved bits 0xa1a2, not 0'], READ),
}

#: The cases of bits no RFC has a sender zero, an anomaly built as given.
ANOMALIES = ('mldv2 query flags', 'mldv2 report flags', 'rdnss', 'dnssl')


class ReservedBitsTests(unittest.TestCase):
    """Each field under each value of ``PCAPKIT_MIMIC``."""

    def test_each_field_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for case, (packet, texts, silent) in CASES.items():
            for value in VALUES:
                expected = [] if value in silent else [f'ICMPv6: {text}' for text in texts]
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual(messages, expected)
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv6.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), expected))
                    if expected and case not in ANOMALIES:
                        with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError,
                                                                                 f'^{re.escape(expected[0])}$'):
                            construct(layer)
                    else:
                        with collect_protocol_warnings() as messages:
                            made = construct(layer)
                        self.assertEqual((made.data.hex(), messages), (packet.hex(), expected))


class WhereTests(unittest.TestCase):
    """A field reserved only where another field of its data model allows."""

    def check(self, packets: 'dict[Any, bytes]', texts: 'dict[Any, list[str]]') -> None:
        """Parse each of ``packets`` unset, expecting the warnings ``texts`` gives it."""
        for key, packet in packets.items():
            with self.subTest(key=key), mimic(None):
                with collect_protocol_warnings() as messages:
                    parse(packet)
                self.assertEqual(messages, [f'ICMPv6: {text}' for text in texts.get(key, [])])

    def test_another_mobility_protocol_keeps_its_reserved(self) -> None:
        # RFC 4065 section 8 leaves the octets past the Subtype to each protocol.
        self.check({subtype: bytes.fromhex('9600abcd') + bytes([subtype]) + bytes.fromhex('a1a2a3') + body
                    for subtype, body in ((0, CARD), (1, CXTP), (10, b''))},
                   {subtype: ['[TypeNo 150] invalid reserved: reserved bits 0xa1a2a3, not 0'] for subtype in (0, 1)})

    def test_the_tid_is_reserved_under_code_suffix_0(self) -> None:
        # RFC 8505 section 4.2 lays the TID over the Reserved octet of RFC 6775 section 4.4.
        self.check({(kind, suffix): da(kind, suffix, 1 if kind == 158 else 0xc0 * suffix,
                                       PREFIX if kind == 157 and suffix else ADDRESS, tid=3)
                    for kind in (157, 158) for suffix in (0, 1)},
                   {(kind, 0): [f'[TypeNo {kind}] invalid tid: reserved bits 0x3, not 0'] for kind in (157, 158)})

    def test_a_prefix_is_checked_past_a_prefix_length_of_16_to_120(self) -> None:
        # A Prefix Length out of that range breaks a value rule of its own (RFC 9926 section 7.3).
        self.check({length: da(157, 1, 0xc0, PADDED[:15] + bytes([length])) for length in (15, 16, 32, 121)},
                   {16: [f'[TypeNo 157] invalid prefix: reserved bits {0xdb80001 << 80:#x}, not 0'],
                    32: [f'[TypeNo 157] invalid prefix: reserved bits {1 << 80:#x}, not 0'],
                    15: ['[TypeNo 157] invalid Prefix Length: 15, not 16 to 120'],
                    121: ['[TypeNo 157] invalid Prefix Length: 121, not 16 to 120']})

    def test_a_prefix_length_past_128_leaves_no_prefix_bit_reserved(self) -> None:
        # No Prefix bit lies past a Prefix Length over 128, so a PIO or RIO reads on with none set.
        self.check({(kind, length): RA + bytes([kind, 4 if kind == 3 else 3, length]) + fixed + b'\xff' * 16
                    for kind, fixed in ((3, bytes.fromhex('c0' '00278d00' '00093a80' '00000000')),
                                        (24, bytes.fromhex('08' '00000e10')))
                    for length in (129, 255)}, {})


class CutTests(unittest.TestCase):
    """A message the capture cuts, behind IPv6 declaring the whole of it."""

    def test_a_cut_is_checked_for_the_bits_captured(self) -> None:
        # The zeros a cut leaves are the short read's, which sets no bit (#2880).
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for whole, cut, texts in (
                (CASES['ind'][0], 4, []),
                (CASES['ind'][0], 5, ['[TypeNo 141] invalid reserved: reserved bits 0xa1000000, not 0']),
                (CASES['ind'][0], 7, ['[TypeNo 141] invalid reserved: reserved bits 0xa1a2a300, not 0']),
                (CASES['ind'][0], 9, ['[TypeNo 141] invalid reserved: reserved bits 0xa1a2a3a4, not 0']),
                # the Prefix Length the cut leaves unread is not a Prefix Length of 16 to 120
                (CASES['edar prefix'][0], 31, []),
        ):
            frame = ipv6(whole[:cut], len(whole))
            with self.subTest(type=whole[0], cut=cut), mimic(None):
                with collect_protocol_warnings() as messages:
                    IPv6(io.BytesIO(frame), len(frame))
                self.assertEqual([each for each in messages if 'TypeNo' in each],
                                 [f'ICMPv6: {text}' for text in texts])


if __name__ == '__main__':
    unittest.main()
