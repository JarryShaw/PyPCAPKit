# -*- coding: utf-8 -*-
"""#3545: ICMPv6 decodes the SEND Trust Anchor and CGA options (RFC 3971 sections 6.4.3 and 5.1).

Trust Anchor, Type 15: a Name Type, a Pad Length, a Name, and a Padding of Pad Length octets the sender zeroes.
A Name of Name Type 1 is a DER encoded X.501 Name, one DER SEQUENCE; of Name Type 2 an FQDN in DNS
wire format, kept as captured, as tshark 5.0.1 reads it as a string. A Pad Length past the option,
or a DER encoding running past it, warns, or under ``wireshark`` is refused, as tshark ends the
message "Malformed Packet"; another Name of Name Type 1 that is not one DER SEQUENCE, and a set
Padding, warn but under ``wireshark``, which tshark reads with no expert info.

CGA, Type 11: a Pad Length, a Reserved octet, the CGA Parameters (RFC 3972 section 4) of a Modifier,
a Subnet Prefix, a Collision Count, a DER encoded Public Key and RFC 4581's Extension Fields, and a
Padding of Pad Length octets. A Pad Length, fixed fields or a Public Key past the option warn, or
under ``wireshark`` are refused, as tshark ends the message "Malformed Packet"; other CGA Parameters
holding no whole fields, and a Public Key that is no SEQUENCE, warn under each value; a Collision
Count past 2, a Public Key's BER length DER bars, and a set Reserved or Padding, warn but under
``wireshark``, which tshark reads silently.

"""

from __future__ import annotations

import io
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic
from tests.protocols.internet.test_icmpv6_send_certificate_option_3545_unit import (HEAD, MTU, construct, first, ipv6,
                                                                                    parse)

if TYPE_CHECKING:
    from typing import Any, Callable, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: A DER encoded X.501 Name of one RDN, CN=CA (RFC 5280 section 4.1.2.4).
NAME = bytes.fromhex('300d310b3009060355040313024341')
#: An FQDN in DNS wire format (RFC 3971 section 6.4.3).
FQDN = b'\x0btrustanchor\x07example\x03com\x00'
#: A domain name of 255 octets, the most RFC 1035 section 3.1 allows: labels of 63, 63, 63 and 61 octets.
LONGEST = (b'\x3f' + b'a' * 63) * 3 + b'\x3d' + b'a' * 61 + b'\x00'
#: A Trust Anchor option of Name Type 1 holding the Name, then a Padding of 5: Length 3.
TRUST = bytes([15, 3, 1, 5]) + NAME + bytes(5)
#: A Router Solicitation holding it, then an MTU option of 1500 (RFC 4861 section 4.6.4).
MESSAGE = HEAD + TRUST + MTU
#: A DER encoded SubjectPublicKeyInfo of rsaEncryption (RFC 3279 section 2.3.1).
SPKI = bytes.fromhex('3014300d06092a864886f70d0101010500' '0303003000')
#: A Modifier, a Subnet Prefix of 2001:db8::/64, and a Collision Count of 0 (RFC 3972 section 4).
FIXED = bytes(range(16)) + bytes.fromhex('20010db800000000') + b'\x00'
#: An Extension Field of Type 1 holding four octets (RFC 4581 section 3).
EXTENSION = bytes.fromhex('0001' '0004' 'deadbeef')
#: A CGA option holding the three, then a Padding of 5: Length 8.
CGA = bytes([11, 8, 5, 0]) + FIXED + SPKI + EXTENSION + bytes(5)


def cga(pad: int, body: bytes, reserved: int = 0) -> bytes:
    """A Router Solicitation holding a CGA option of Pad Length ``pad``, ``body`` after its Reserved."""
    return HEAD + bytes([11, (4 + len(body)) // 8, pad, reserved]) + body


def cuts_rebuild_as_captured(case: unittest.TestCase, message: bytes) -> None:
    """``message`` cut at every octet, on its own and behind an IPv6 header declaring it whole.

    Under each value of ``PCAPKIT_MIMIC``, a cut inside an option is the capture's: it reads
    silently and rebuilds as captured. ``scapy`` refuses a cut inside the Router Solicitation's
    Reserved on its own, keeping it as ``Raw`` behind IPv6 (#3488).

    """
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
    from pcapkit.protocols.internet.ipv6.protocol import IPv6
    from pcapkit.utilities.exceptions import ProtocolError

    for cut in range(4, len(message) + 1):
        part = message[:cut]
        frame = ipv6(part, len(message))
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with case.subTest(cut=cut, mimic=value), mimic(value), collect_protocol_warnings() as messages:
                behind = IPv6(io.BytesIO(frame), len(frame))
                if value == 'scapy' and cut < 8:
                    case.assertEqual(type(behind.payload).__name__, 'Raw')
                    with case.assertRaisesRegex(ProtocolError, 'message cut short'):
                        parse(part)
                    continue
                alone = parse(part)
                for parsed, captured, protocol in ((alone, part, ICMPv6), (behind.payload, part, ICMPv6),
                                                   (behind, frame, IPv6)):
                    rebuilt = protocol.from_data(parsed.info)
                    case.assertEqual(rebuilt.data.hex(), captured.hex())
                    case.assertEqual(protocol.from_data(parsed.info.to_dict()).data.hex(), captured.hex())
            case.assertEqual(messages, [])


def under_each_value(case: unittest.TestCase, packet: bytes, text: str, wireshark: str,
                     check: 'Optional[Callable[[Any], None]]' = None, *, also: 'tuple[str, ...]' = ()) -> None:
    """``packet`` warned of with ``text``, then ``also``, on a parse and a rebuild and refused on a construction,
    as unset, and under ``wireshark`` read so too (``'warn'``), silently (``'silent'``), or refused (``'refuse'``)."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
    from pcapkit.utilities.exceptions import ProtocolError

    for value in (None, 'wireshark', 'dpkt', 'scapy'):
        way = wireshark if value == 'wireshark' else 'warn'
        with case.subTest(packet=packet.hex(), mimic=value), mimic(value):
            if way == 'refuse':
                with collect_protocol_warnings() as messages, case.assertRaisesRegex(ProtocolError, re.escape(text)):
                    parse(packet)
                case.assertEqual(messages, [])
                continue
            expected = [] if way == 'silent' else [text, *also]
            with collect_protocol_warnings() as messages:
                layer = parse(packet)
            case.assertEqual(messages, expected)
            if check is not None:
                check(first(layer))
            with collect_protocol_warnings() as messages:
                rebuilt = ICMPv6.from_data(layer.info)
            case.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), expected))
            if expected:
                with collect_protocol_warnings(), case.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                    construct(layer)
            else:
                case.assertEqual(construct(layer).data.hex(), packet.hex())


class TrustAnchorOptionTests(unittest.TestCase):
    """The option against its RFC, and back."""

    def test_fields_against_the_rfc(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.protocols.internet.icmpv6.data import TrustAnchorOption
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        self.assertEqual(ICMPv6.__option__.get(NDOption.Trust_Anchor_option), 'trust_anchor')
        with collect_protocol_warnings() as messages:
            layer = parse(MESSAGE)
        self.assertEqual(messages, [])
        self.assertEqual([int(each) for each in layer.info.options], [15, 5])
        option = first(layer)
        self.assertIsInstance(option, TrustAnchorOption)
        self.assertEqual((option.length, option.name_type, option.pad_length, option.name, option.padding),
                         (24, 1, 5, NAME, bytes(5)))

    def test_another_name_type_is_kept_as_captured(self) -> None:
        """An FQDN, and a Name Type no check applies to, read up to the Padding."""
        for name_type, name, pad in ((2, FQDN, 3), (3, bytes(range(1, 21)), 0)):
            packet = HEAD + bytes([15, (4 + len(name) + pad) // 8, name_type, pad]) + name + bytes(pad)
            with self.subTest(name_type=name_type), collect_protocol_warnings() as messages:
                option = first(parse(packet))
            self.assertEqual((option.name_type, option.name, option.padding, messages),
                             (name_type, name, bytes(pad), []))

    def test_rebuilds_and_constructs(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for packet in (MESSAGE, HEAD + bytes([15, 4, 2, 3]) + FQDN + bytes(3) + MTU):
            with self.subTest(packet=packet.hex()):
                layer = parse(packet)
                with collect_protocol_warnings() as messages:
                    rebuilt = ICMPv6.from_data(layer.info)
                    redict = ICMPv6.from_data(layer.info.to_dict())
                    made = construct(layer)
                self.assertEqual(messages, [])
                self.assertEqual((rebuilt.data.hex(), redict.data.hex(), made.data.hex()), (packet.hex(),) * 3)
                self.assertEqual(rebuilt.info, layer.info)

    def test_maker_pads_to_the_next_unit(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for code in (NDOption.Trust_Anchor_option, 15):
            with self.subTest(code=code):
                made = ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd', body={
                    'options': [(code, {'name': NAME}), (NDOption.MTU, {'mtu': 1500})],
                })
                self.assertEqual(made.data.hex(), MESSAGE.hex())
        made = ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd',
                                  body={'options': [(15, {})]})
        self.assertEqual(made.data.hex(), (HEAD + bytes([15, 1, 1, 2, 0x30, 0]) + bytes(2)).hex())

    def test_maker_refuses_what_does_not_fit(self) -> None:
        """The 8-bit Name Type and Pad Length, and a Length in 8-octet units (RFC 3971 section 6.4.3)."""
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            'name type': ({'name_type': 256}, 'name_type'),
            'pad length': ({'pad_length': 256}, 'pad_length'),
            'name type of name': ({'name': 'abcd'}, r'\[OptNo 15\] invalid name'),
            'padding type': ({'padding': 'ab'}, r'\[OptNo 15\] invalid padding'),
            'padding size': ({'padding': bytes(5)}, 'no whole number of 8-octet units'),
            'too long': ({'name': bytes(255 * 8)}, 'no whole number of 8-octet units up to 255'),
        }
        for case, (kwargs, text) in cases.items():
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, text):
                ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, body={'options': [(15, kwargs)]})

    def test_cuts_rebuild_as_captured(self) -> None:
        cuts_rebuild_as_captured(self, MESSAGE)


class TrustAnchorRuleTests(unittest.TestCase):
    """Each rule of RFC 3971 section 6.4.3, under each value of ``PCAPKIT_MIMIC``."""

    def test_a_set_padding(self) -> None:
        """Padding octets MUST be zero from the sender: silent under ``wireshark`` alone."""
        packet = HEAD + bytes([15, 3, 1, 5]) + NAME + bytes.fromhex('0102030405')
        under_each_value(self, packet, 'ICMPv6: [OptNo 15] invalid padding: reserved bits 0x102030405, not 0',
                         'silent')

    def test_a_pad_length_past_the_option(self) -> None:
        """Kept whole as the Name and warned of, or refused under ``wireshark``."""
        packet = HEAD + bytes([15, 3, 1, 30]) + NAME + bytes(5)
        under_each_value(self, packet, 'ICMPv6: [OptNo 15] invalid pad length: 30 octet(s), past the 20 after it',
                         'refuse', lambda option: self.assertEqual((option.name, option.padding),
                                                                   (NAME + bytes(5), b'')))

    def test_a_der_encoding_past_the_option(self) -> None:
        packet = HEAD + bytes([15, 3, 1, 5]) + bytes.fromhex('3040') + NAME[2:] + bytes(5)
        under_each_value(self, packet, 'ICMPv6: [OptNo 15] invalid name: no DER encoding fits its 20 octet(s)',
                         'refuse')

    def test_a_name_not_one_der_sequence(self) -> None:
        """Read up to the Padding and warned of, but under ``wireshark``, as tshark reads it silently."""
        cases = (
            (0, NAME + bytes(5)),  # the Padding left in the Name
            (5, bytes([0x04]) + NAME[1:] + bytes(5)),  # no SEQUENCE
            (2, bytes.fromhex('3080') + NAME + bytes(2) + bytes(1)),  # an indefinite length
        )
        for pad, field in cases:
            packet = HEAD + bytes([15, 3, 1, pad]) + field
            text = f'ICMPv6: [OptNo 15] invalid name: {20 - pad} octet(s), not one DER SEQUENCE'
            under_each_value(self, packet, text, 'silent', lambda option, pad=pad, field=field: self.assertEqual(
                (option.name, option.padding), (field[:20 - pad], field[20 - pad:])))

    def test_a_name_not_of_its_name_type(self) -> None:
        """An FQDN not one domain name of at most 255 octets (RFC 1035 sections 2.3.4 and 3.1), an SKI not its
        hash's octets (RFC 6495), and a reserved or unassigned Name Type warn, and under ``wireshark`` as
        tshark 5.0.1 has it: silent, but for an FQDN holding a nonzero octet past its first zero, as an ASCII
        string with an octet over 0x7F as U+FFFD's 3 octets, which tshark flags "Trailing stray characters"."""
        longer = LONGEST[:-1] + b'\x01a\x00'  # 257 octets
        cases = (
            (2, b'ab', 'invalid name: 2 octet(s), not one domain name', 'silent'),  # a label past the Name
            (2, FQDN[:-1], 'invalid name: 24 octet(s), not one domain name', 'silent'),  # no root label
            (2, FQDN + b'\x00', 'invalid name: 26 octet(s), not one domain name', 'silent'),  # a zero past the root
            (2, FQDN + b'\x01', 'invalid name: 26 octet(s), not one domain name', 'warn'),  # a nonzero one
            (2, FQDN + b'a', 'invalid name: 26 octet(s), not one domain name', 'warn'),
            (2, FQDN + b'\x00\x01', 'invalid name: 27 octet(s), not one domain name', 'warn'),
            (2, FQDN + b'\x03com\x00', 'invalid name: 30 octet(s), not one domain name', 'warn'),  # two names
            (2, b'ab\x00\x01', 'invalid name: 4 octet(s), not one domain name', 'warn'),  # one past a zero
            (2, b'\xc0\x00\x01', 'invalid name: 3 octet(s), not one domain name', 'silent'),  # U+FFFD's 3 octets
            (2, b'\x02\xc3\xa9\x00\x01', 'invalid name: 5 octet(s), not one domain name', 'silent'),
            (2, longer, 'invalid name: 257 octets, over 255', 'silent'),
            (2, longer + b'\x01', 'invalid name: 258 octet(s), not one domain name', 'warn'),
            (3, bytes(21), 'invalid name: 21 octet(s), not the 20 of its SKI', 'silent'),  # SHA-1
            (7, bytes(32), 'invalid name: 32 octet(s), not the 64 of its SKI', 'silent'),  # SHA-512
            (0, bytes(4), 'invalid name type: 0, reserved', 'silent'),
            (8, bytes(4), 'invalid name type: 8, unassigned', 'silent'),
            (252, bytes(4), 'invalid name type: 252, unassigned', 'silent'),
            (255, bytes(4), 'invalid name type: 255, reserved', 'silent'),
        )
        for kind, name, text, wireshark in cases:
            pad = -(4 + len(name)) % 8
            packet = HEAD + bytes([15, (4 + len(name) + pad) // 8, kind, pad]) + name + bytes(pad)
            under_each_value(self, packet, f'ICMPv6: [OptNo 15] {text}', wireshark,
                             lambda option, name=name: self.assertEqual(option.name, name))

    def test_a_domain_name_tshark_flags_warns_under_wireshark(self) -> None:
        """One domain name holding a nonzero octet past a zero one, in a label, warns on a parse, a rebuild and a
        construction under ``wireshark``, as tshark flags it, and is built, as its RFC allows it (#3354)."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        name = b'\x03a\x00b\x00'
        packet = HEAD + bytes([15, 2, 2, 7]) + name + bytes(7)
        text = 'ICMPv6: [OptNo 15] name: a nonzero octet past its first zero, which Wireshark flags'
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            expected = [text] if value == 'wireshark' else []
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                self.assertEqual((first(layer).name, messages), (name, expected))
                with collect_protocol_warnings() as messages:
                    rebuilt = ICMPv6.from_data(layer.info)
                self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), expected))
                with collect_protocol_warnings() as messages:
                    built = construct(layer)
                self.assertEqual((built.data.hex(), messages), (packet.hex(), expected))

    def test_a_name_of_its_name_type_reads_silently(self) -> None:
        cases = ((2, FQDN), (2, b'\x00'), (2, LONGEST), (4, bytes(28)), (5, bytes(32)), (6, bytes(48)),
                 (253, b'ab'), (254, b''))
        for kind, name in cases:
            pad = -(4 + len(name)) % 8
            packet = HEAD + bytes([15, (4 + len(name) + pad) // 8, kind, pad]) + name + bytes(pad)
            with self.subTest(kind=kind, name=name.hex()), collect_protocol_warnings() as messages:
                option = first(parse(packet))
            self.assertEqual((option.name, messages), (name, []))

    def test_a_cut_name_is_not_checked(self) -> None:
        """A Name the capture cuts reads silently, but one it holds whole is checked (#2880)."""
        packet = HEAD + bytes([15, 3, 1, 5, 0x04]) + NAME[1:] + bytes(5)
        held = ['ICMPv6: [OptNo 15] invalid name: 15 octet(s), not one DER SEQUENCE']
        for cut, expected in ((len(packet) - 6, []), (len(packet) - 2, held)):
            with self.subTest(cut=cut), collect_protocol_warnings() as messages:
                parse(packet[:cut])
            self.assertEqual(messages, expected)
        # No Name, the encoding in the Padding, which is so set too
        under_each_value(self, HEAD + bytes([15, 3, 1, 20]) + NAME + bytes(5),
                         'ICMPv6: [OptNo 15] invalid name: 0 octet(s), not one DER SEQUENCE', 'silent',
                         also=(f'ICMPv6: [OptNo 15] invalid padding: reserved bits 0x{NAME.hex()}0000000000, not 0',))


class CGAOptionTests(unittest.TestCase):
    """The option against its RFC, and back."""

    def test_fields_against_the_rfc(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.corekit.cga.data import UnknownExtension
        from pcapkit.protocols.internet.icmpv6.data import CGAOption, CGAParameters
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        self.assertEqual(ICMPv6.__option__.get(NDOption.CGA_option), 'cga')
        with collect_protocol_warnings() as messages:
            layer = parse(HEAD + CGA + MTU)
        self.assertEqual(messages, [])
        self.assertEqual([int(each) for each in layer.info.options], [11, 5])
        option = first(layer)
        self.assertIsInstance(option, CGAOption)
        self.assertEqual((option.length, option.pad_length, option.reserved, option.padding),
                         (64, 5, b'\x00', bytes(5)))
        parameters = option.parameters
        self.assertIsInstance(parameters, CGAParameters)
        self.assertEqual((parameters.modifier, parameters.subnet_prefix, parameters.collision_count,
                          parameters.public_key), (FIXED[:16], FIXED[16:24], 0, SPKI))
        self.assertEqual(parameters.extensions, (UnknownExtension(type=1, length=8, data=EXTENSION[4:]),))

    def test_rebuilds_and_constructs(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        packets = (HEAD + CGA + MTU, cga(5, FIXED + SPKI + bytes(5)),  # no Extension Field
                   cga(0, FIXED + SPKI + EXTENSION + bytes.fromhex('0002' '0001' '01')))  # two
        for packet in packets:
            with self.subTest(packet=packet.hex()):
                layer = parse(packet)
                with collect_protocol_warnings() as messages:
                    rebuilt = ICMPv6.from_data(layer.info)
                    redict = ICMPv6.from_data(layer.info.to_dict())
                    made = construct(layer)
                self.assertEqual(messages, [])
                self.assertEqual((rebuilt.data.hex(), redict.data.hex(), made.data.hex()), (packet.hex(),) * 3)
                self.assertEqual(rebuilt.info, layer.info)

    def test_maker_pads_to_the_next_unit(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.corekit.schema.der import EMPTY_SPKI
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        fields = {'modifier': FIXED[:16], 'subnet_prefix': FIXED[16:24], 'public_key': SPKI,
                  'extensions': [{'type': 1, 'data': EXTENSION[4:]}]}
        for code, parameters in ((NDOption.CGA_option, fields), (11, FIXED + SPKI + EXTENSION)):
            with self.subTest(code=code):
                made = ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd', body={
                    'options': [(code, {'parameters': parameters}), (NDOption.MTU, {'mtu': 1500})],
                })
                self.assertEqual(made.data.hex(), (HEAD + CGA + MTU).hex())
        made = ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd',
                                  body={'options': [(11, {})]})
        pad = -(4 + 25 + len(EMPTY_SPKI)) % 8
        self.assertEqual(made.data.hex(), cga(pad, bytes(25) + EMPTY_SPKI + bytes(pad)).hex())

    def test_maker_refuses_what_does_not_fit(self) -> None:
        """Each field to its size (RFC 3971 section 5.1, RFC 3972 section 4, RFC 4581 section 3)."""
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            'modifier': ({'modifier': bytes(15)}, 'invalid modifier: must be 16 octets'),
            'subnet prefix': ({'subnet_prefix': bytes(9)}, 'invalid subnet_prefix: must be 8 octets'),
            'collision count': ({'collision_count': 256}, 'invalid collision_count: 256'),
            'public key': ({'public_key': '3000'}, r'\[OptNo 11\] invalid public key'),
            'extension': ({'extensions': [(1, b'')]}, r'\[OptNo 11\] invalid extension: '),
            'extension data': ({'extensions': [{'data': 'ab'}]}, r'\[OptNo 11\] invalid extension: '),
            'extension type': ({'extensions': [{'type': 0x10000}]}, 'invalid extension type: 65536'),
            'extension size': ({'extensions': [{'data': bytes(0x10000)}]}, 'invalid extension data length'),
        }
        cases = {case: ({'parameters': fields}, text) for case, (fields, text) in cases.items()}
        cases.update({
            'parameters': ({'parameters': 1}, r'\[OptNo 11\] invalid CGA parameters'),
            'padding type': ({'padding': 'ab'}, r'\[OptNo 11\] invalid padding'),
            'pad length': ({'pad_length': 256}, 'invalid pad_length: 256'),
            'reserved': ({'reserved': bytes(2)}, 'invalid reserved: must be 1 octet'),
            'padding size': ({'padding': bytes(5)}, 'no whole number of 8-octet units'),
            'too long': ({'parameters': bytes(255 * 8)}, 'no whole number of 8-octet units up to 255'),
        })
        for case, (kwargs, text) in cases.items():
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, text):
                ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, body={'options': [(11, kwargs)]})

    def test_cuts_rebuild_as_captured(self) -> None:
        cuts_rebuild_as_captured(self, HEAD + CGA + MTU)

    def test_cut_parameters_are_kept_as_captured(self) -> None:
        """CGA Parameters the capture cuts read silently as captured, but ones it holds whole are read (#2880)."""
        packet = cga(5, FIXED[:24] + bytes([3]) + SPKI + EXTENSION + bytes(5))
        for cut, kind, expected in ((len(packet) - 6, 'bytes', []), (len(packet) - 2, 'CGAParameters', [
                'ICMPv6: [OptNo 11] invalid collision count: 3, not 0, 1 or 2'])):
            with self.subTest(cut=cut), collect_protocol_warnings() as messages:
                option = first(parse(packet[:cut]))
            self.assertEqual((type(option.parameters).__name__, messages), (kind, expected))


class CGARuleTests(unittest.TestCase):
    """Each rule of RFC 3971 section 5.1 and RFC 3972 section 4, under each value of ``PCAPKIT_MIMIC``."""

    def test_a_set_reserved_or_padding(self) -> None:
        """Each MUST be zero from the sender: silent under ``wireshark`` alone."""
        under_each_value(self, cga(5, FIXED + SPKI + EXTENSION + bytes(5), reserved=0x80),
                         'ICMPv6: [OptNo 11] invalid reserved: reserved bits 0x80, not 0', 'silent')
        under_each_value(self, cga(5, FIXED + SPKI + EXTENSION + bytes.fromhex('0102030405')),
                         'ICMPv6: [OptNo 11] invalid padding: reserved bits 0x102030405, not 0', 'silent')

    def test_a_pad_length_past_the_option(self) -> None:
        """Kept whole as the CGA Parameters and warned of, or refused under ``wireshark``."""
        field = FIXED + SPKI + EXTENSION + bytes(5)
        under_each_value(self, cga(70, field), 'ICMPv6: [OptNo 11] invalid pad length: 70 octet(s), past the 60 '
                         'after it', 'refuse', lambda option: self.assertEqual((option.parameters, option.padding),
                                                                              (field, b'')))

    def test_a_collision_count_past_two(self) -> None:
        under_each_value(self, cga(5, FIXED[:24] + bytes([3]) + SPKI + EXTENSION + bytes(5)),
                         'ICMPv6: [OptNo 11] invalid collision count: 3, not 0, 1 or 2', 'silent',
                         lambda option: self.assertEqual(option.parameters.collision_count, 3))

    def test_a_public_key_not_one_der_sequence(self) -> None:
        """Read as captured and warned of; under ``wireshark`` too where tshark flags no SEQUENCE."""
        cases = (
            ('warn', 5, bytes([0x04]) + SPKI[1:]),  # no SEQUENCE: tshark's BER error
            ('silent', 4, bytes.fromhex('308114') + SPKI[2:]),  # a non-minimal length
            ('silent', 3, bytes.fromhex('3080') + SPKI[2:] + bytes(2)),  # an indefinite length
        )
        for way, pad, key in cases:
            under_each_value(self, cga(pad, FIXED + key + EXTENSION + bytes(pad)),
                             'ICMPv6: [OptNo 11] invalid public key: not one DER SEQUENCE', way,
                             lambda option, key=key: self.assertEqual(option.parameters.public_key, key))

    def test_parameters_holding_no_whole_fields(self) -> None:
        """Kept as captured and warned of, or refused under ``wireshark`` where they run past the option."""
        cases = (
            ('refuse', 5, FIXED + bytes.fromhex('3040') + SPKI[2:] + EXTENSION),  # a Public Key past the option
            ('refuse', 0, bytes(range(20))),  # fixed fields past the option
            ('warn', 5, FIXED + bytes.fromhex('3016') + SPKI[2:]),  # a Public Key into the Padding
            ('warn', 5, FIXED + SPKI + bytes.fromhex('0001' '0006' 'deadbeef')),  # an Extension Field into it
            ('warn', 3, bytes(range(25))),  # no Public Key
        )
        for way, pad, octets in cases:
            text = f'ICMPv6: [OptNo 11] invalid CGA parameters: {len(octets)} octet(s) hold no whole fields'
            under_each_value(self, cga(pad, octets + bytes(pad)), text, way, lambda option, octets=octets, pad=pad:
                             self.assertEqual((option.parameters, option.padding), (octets, bytes(pad))))


if __name__ == '__main__':
    unittest.main()
