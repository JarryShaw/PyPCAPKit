# -*- coding: utf-8 -*-
"""#3545: ICMPv6 decodes the Address Registration option, Type 33 (RFC 8505 section 4.1).

A Status, an Opaque, the flags r, C (RFC 8928 section 4.2), P (RFC 9685 section 7.1), I, R and T,
a TID, a Registration Lifetime and a ROVR of the octets the Length leaves. The Status is read as an
NA carries it, its two high-order bits reserved (RFC 9010 section 8), but in an NS of P-Field 3,
where they hold the F flag and a Prefix Length (RFC 9926 section 7.2); any other NS holds 0 there
(RFC 8505 section 4.1). The reserved bits, the TID of a T flag unset, RFC 6775 section 4.1's
Reserved octet there, and an I field other than 0, warn, and read silently under
``PCAPKIT_MIMIC=wireshark``, as tshark 5.0.1 reads them. A
Length other than 2 to 5 warns, under ``wireshark`` too, as tshark flags the ROVR's length
"Invalid ROVR length". One of a T flag unset is RFC 6775's ARO (RFC 8505 section 5.1), whose
Length other than 2 warns in its place, under ``wireshark`` too, as tshark flags the octets past
its EUI-64 "Unknown Data". Under ``wireshark`` an ARO's Status is the whole octet, and one of
Length 1 is refused where fewer than 8 octets follow it before the message's end, as tshark ends
it "Malformed Packet". A cut ahead of the T flag leaves it unknown, held to an EARO's Length.

"""

from __future__ import annotations

import io
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic
from tests.protocols.internet.test_icmpv6_send_certificate_option_3545_unit import MTU, construct, first, ipv6, parse

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The Target Address of the messages, 2001:db8::1.
TARGET = bytes.fromhex('20010db8000000000000000000000001')
#: The ICMPv6 header, Reserved and Target of a Neighbor Solicitation (RFC 4861 section 4.3).
NS = bytes.fromhex('8700abcd' '00000000') + TARGET
#: The ICMPv6 header, S and O flags and Target of a Neighbor Advertisement (RFC 4861 section 4.4).
NA = bytes.fromhex('8800abcd' '60000000') + TARGET
#: A ROVR of 128 bits.
ROVR = bytes(range(1, 17))
#: An EUI-64, the ROVR of an ARO (RFC 6775 section 4.1).
EUI64 = bytes(range(1, 9))
#: The values of ``PCAPKIT_MIMIC``.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')


def earo(status: int = 0, opaque: int = 0, flags: int = 0x01, rovr: bytes = ROVR, head: bytes = NS,
         length: 'Optional[int]' = None, tid: 'Optional[int]' = None, tail: bytes = MTU) -> bytes:
    """``head`` holding an Address Registration option, Registration Lifetime 0x1234, then ``tail``.

    Its TID is 5 where the T flag is set, and 0 where it is not, unless given. The Lifetime's high
    octet is not 0, so a reader keeping only its low octet fails.

    """
    length = 1 + len(rovr) // 8 if length is None else length
    tid = (5 if flags & 0x01 else 0) if tid is None else tid
    return head + bytes([33, length, status, opaque, flags, tid, 0x12, 0x34]) + rovr + tail


#: An NS holding the option: Opaque 9, the C and R flags, P-Field 1, the T flag, and a ROVR of 128 bits.
MESSAGE = earo(opaque=9, flags=0x53)


class AddressRegistrationOptionTests(unittest.TestCase):
    """The option against its RFCs, and back."""

    def test_fields_against_the_rfcs(self) -> None:
        from pcapkit.const.icmpv6.aro_status import AROStatus
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.const.icmpv6.p_field import PField
        from pcapkit.protocols.internet.icmpv6.data import AddressRegistrationOption
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        self.assertEqual(ICMPv6.__option__.get(NDOption.Address_Registration_Option), 'address_registration')
        with collect_protocol_warnings() as messages:
            layer = parse(MESSAGE)
        self.assertEqual(messages, [])
        self.assertEqual([int(each) for each in layer.info.options], [33, 5])
        option = first(layer)
        self.assertIsInstance(option, AddressRegistrationOption)
        self.assertEqual((option.length, option.status, option.reserved1, option.opaque, option.reserved2,
                          option.c_flag, option.p_field, option.i_field, option.r_flag, option.t_flag,
                          option.tid, option.lifetime, option.rovr),
                         (24, AROStatus(0), 0, 9, 0, True, PField(1), 0, True, True, 5, 0x1234, ROVR))
        self.assertIs(type(option.p_field), PField)

    def test_every_status(self) -> None:
        """The six low-order bits by the registry, 13 to 63 unassigned, the two above them Reserved."""
        from pcapkit.const.icmpv6.aro_status import AROStatus

        for value in range(256):
            with self.subTest(status=value), collect_protocol_warnings():
                option = first(parse(earo(status=value, head=NA)))
            status = AROStatus.get(value & 0x3F)
            self.assertEqual((option.status, type(option.status), option.reserved1),
                             (status, AROStatus, value >> 6))
            self.assertEqual(option.status.name.startswith('Unassigned'), 13 <= value & 0x3F)

    def test_wireshark_reads_an_aro_status_whole(self) -> None:
        """Of a T flag unset, as tshark 5.0.1 reads RFC 6775's ARO, its Status the whole octet."""
        from pcapkit.const.icmpv6.aro_status import AROStatus
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for value in (5, 63, 64, 200, 255):
            packet = earo(status=value, flags=0x00, rovr=EUI64, head=NA)
            with self.subTest(status=value), mimic('wireshark'):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    rebuilt = ICMPv6.from_data(layer.info).data.hex()
                    constructed = construct(layer).data.hex()
                option = first(layer)
                self.assertEqual((option.status, option.reserved1, messages),
                                 (AROStatus.get(value) if value < 64 else value, None, []))
                self.assertEqual((rebuilt, constructed), (packet.hex(), packet.hex()))
        with mimic('wireshark'):
            option = first(parse(earo(status=200, head=NA)))
        self.assertEqual((option.status, option.reserved1), (AROStatus.get(8), 3))

    def test_rebuilds_and_constructs(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        packets = [MESSAGE, earo(status=12, head=NA), earo(status=0xC0, flags=0x31),
                   earo(flags=0x00, opaque=255, rovr=EUI64)]
        packets += [earo(rovr=bytes(range(units * 8))) for units in (1, 3, 4)]
        for packet in packets:
            for value in VALUES:
                with self.subTest(packet=packet.hex(), mimic=value), mimic(value):
                    layer = parse(packet)
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv6.from_data(layer.info)
                        redict = ICMPv6.from_data(layer.info.to_dict())
                        made = construct(layer)
                    self.assertEqual(messages, [])
                    self.assertEqual((rebuilt.data.hex(), redict.data.hex(), made.data.hex()), (packet.hex(),) * 3)
                    self.assertEqual(rebuilt.info, layer.info)

    def test_makers(self) -> None:
        """Status and P-Field by member or ``int`` (#2593); under ``wireshark`` a T flag unset takes a whole Status."""
        from pcapkit.const.icmpv6.aro_status import AROStatus
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.const.icmpv6.p_field import PField
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        def make(*options: 'tuple') -> bytes:
            return ICMPv6.from_fields(type=Type.Neighbor_Solicitation, code=0, checksum=b'\xab\xcd', body={
                'target_address': '2001:db8::1', 'options': list(options)}).data

        kwargs = {'opaque': 9, 'c_flag': True, 'r_flag': True, 't_flag': True, 'tid': 5, 'lifetime': 0x1234,
                  'rovr': ROVR}
        for convert in (lambda value: value, int):
            with self.subTest(convert=convert):
                made = make((convert(NDOption.Address_Registration_Option),
                             dict(kwargs, p_field=convert(PField(1)), status=convert(AROStatus(0)))),
                            (NDOption.MTU, {'mtu': 1500}))
                self.assertEqual(made.hex(), MESSAGE.hex())
        self.assertEqual(make((33, {})).hex(), (NS + bytes([33, 2]) + bytes(14)).hex())
        self.assertEqual(make((33, {'status': 12, 'reserved1': 3, 'p_field': 3})).hex(),
                         (NS + bytes([33, 2, 0xCC, 0, 0x30]) + bytes(11)).hex())
        with mimic('wireshark'):
            self.assertEqual(make((33, {'status': 200})).hex(), (NS + bytes([33, 2, 200]) + bytes(13)).hex())
            self.assertEqual(make((33, {'status': 12, 'reserved1': 3, 't_flag': True})).hex(),
                             (NS + bytes([33, 2, 0xCC, 0, 1]) + bytes(11)).hex())

    def test_makers_refuse_what_does_not_fit(self) -> None:
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            'status': ({'status': 64}, 'status'),
            'reserved1': ({'reserved1': 4}, 'reserved1'),
            'opaque': ({'opaque': 256}, 'opaque'),
            'reserved2': ({'reserved2': 2}, 'reserved2'),
            'p_field': ({'p_field': 4}, 'p_field'),
            'i_field': ({'i_field': 4}, 'i_field'),
            'tid': ({'tid': 256}, 'tid'),
            'lifetime': ({'lifetime': 1 << 16}, 'lifetime'),
            'rovr': ({'rovr': bytes(7)}, r'\[OptNo 33\] invalid rovr: 7 octet\(s\), not whole units of 8 up to 2032'),
            'long rovr': ({'rovr': bytes(2040)}, r'invalid rovr: 2040 octet\(s\)'),
        }
        for case, (kwargs, text) in cases.items():
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, text):
                ICMPv6.from_fields(type=Type.Neighbor_Solicitation, code=0, body={'options': [(33, kwargs)]})
        with mimic('wireshark'), self.assertRaisesRegex(ProtocolError, 'the Status of a T flag unset takes its whole'):
            ICMPv6.from_fields(type=Type.Neighbor_Solicitation, code=0, body={'options': [(33, {'reserved1': 0})]})
        with mimic('wireshark'), self.assertRaisesRegex(ProtocolError, 'status'):
            ICMPv6.from_fields(type=Type.Neighbor_Solicitation, code=0, body={'options': [(33, {'status': 256})]})

    def test_cuts_rebuild_as_captured(self) -> None:
        """Cut at every octet, on its own and behind an IPv6 header declaring the whole message.

        Under each value of ``PCAPKIT_MIMIC``, a cut inside the option is the capture's: it reads
        silently and rebuilds as captured, the zeros it leaves warning of nothing (#2880).

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for cut in range(len(NS), len(MESSAGE) + 1):
            part = MESSAGE[:cut]
            frame = ipv6(part, len(MESSAGE))
            for value in VALUES:
                with self.subTest(cut=cut, mimic=value), mimic(value), collect_protocol_warnings() as messages:
                    behind = IPv6(io.BytesIO(frame), len(frame))
                    alone = parse(part)
                    for parsed, captured, protocol in ((alone, part, ICMPv6), (behind.payload, part, ICMPv6),
                                                       (behind, frame, IPv6)):
                        rebuilt = protocol.from_data(parsed.info)
                        self.assertEqual(rebuilt.data.hex(), captured.hex())
                        self.assertEqual(protocol.from_data(parsed.info.to_dict()).data.hex(), captured.hex())
                self.assertEqual(messages, [])


class AddressRegistrationRuleTests(unittest.TestCase):
    """Each rule under each value of ``PCAPKIT_MIMIC``."""

    def check(self, packet: bytes, text: str, silent: 'tuple[Optional[str], ...]') -> None:
        """Warned of on a parse and a rebuild, and refused on a construction; silent under ``silent``."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for value in VALUES:
            expected = [] if value in silent else [text]
            with self.subTest(text=text, packet=packet.hex(), mimic=value), mimic(value):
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

    def test_reserved_i_values(self) -> None:
        """RFC 8505 section 4.1 reserves them: silent under ``wireshark``, which shows "I: Unknown (1)"."""
        for value in (1, 2, 3):
            self.check(earo(flags=0x01 | value << 2), f'ICMPv6: [OptNo 33] invalid I field: {value}, not 0',
                       ('wireshark',))

    def test_rovr_lengths(self) -> None:
        """64 to 256 bits read silently; else it warns, as tshark 5.0.1 flags "Invalid ROVR length" (#3316)."""
        for units in range(1, 5):
            for value in VALUES:
                with self.subTest(units=units, mimic=value), mimic(value), collect_protocol_warnings() as messages:
                    option = first(parse(earo(rovr=bytes(range(8 * units)))))
                self.assertEqual((option.length, option.rovr, messages), (8 * units + 8, bytes(range(8 * units)), []))
        for length, rovr in ((1, b''), (6, bytes(range(40))), (255, bytes(2032))):
            self.check(earo(rovr=rovr), f'ICMPv6: [OptNo 33] invalid length: {length}, not 2 to 5', ())

    def test_aro_lengths(self) -> None:
        """Of a T flag unset an ARO, of Length 2 (RFC 6775 section 4.1): else it warns under every value.

        tshark 5.0.1 reads its EUI-64 and flags the octets past it "Unknown Data (not interpreted)",
        reading on (#3316). Of Length 1 tshark reads the MTU option after it as its EUI-64.

        """
        self.check(earo(rovr=EUI64, flags=0x00), '', VALUES)
        for length, rovr in ((1, b''), (3, ROVR), (4, bytes(range(24))), (5, bytes(range(32))),
                             (6, bytes(range(40))), (255, bytes(2032))):
            for head in (NS, NA):
                self.check(earo(rovr=rovr, flags=0x00, head=head),
                           f'ICMPv6: [OptNo 33] invalid length: {length}, not 2', ())

    def test_wireshark_refuses_an_aro_of_length_1_last(self) -> None:
        """tshark 5.0.1 reads its EUI-64 past the message's end, "Malformed Packet (Exception occurred)"."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.exceptions import ProtocolError

        text = 'ICMPv6: [OptNo 33] invalid length: 1, not 2'
        for head in (NS, NA):
            packet = earo(rovr=b'', flags=0x00, head=head, tail=b'')
            for value in VALUES:
                with self.subTest(head=head[0], mimic=value), mimic(value), collect_protocol_warnings() as messages:
                    if value == 'wireshark':
                        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                            parse(packet)
                        frame = ipv6(packet, len(packet))
                        self.assertEqual(type(IPv6(io.BytesIO(frame), len(frame)).payload).__name__, 'Raw')
                        continue
                    layer = parse(packet)
                    self.assertEqual(ICMPv6.from_data(layer.info).data.hex(), packet.hex())
                self.assertEqual(messages, [text] * 2)
                with mimic(value), collect_protocol_warnings(), \
                        self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                    construct(layer)

    def test_cuts_of_length_1(self) -> None:
        """Cut at every octet of one of Length 1 and of the MTU option after it, NS and NA, T set and unset.

        Under each value of ``PCAPKIT_MIMIC`` none is refused: one the capture cuts short of the 8
        octets after it tshark marks "Packet size limited during capture". A cut ahead of the T flag
        leaves it unknown, and the option is held to an EARO's Length; past it, an ARO's (#2880).

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for head in (NS, NA):
            for flags in (0x00, 0x01):
                whole = earo(rovr=b'', flags=flags, head=head)
                for cut in range(len(head), len(whole)):
                    held = cut - len(head)
                    part, frame = whole[:cut], ipv6(whole[:cut], len(whole))
                    expected = [] if held < 2 else [
                        f'ICMPv6: [OptNo 33] invalid length: 1, not {2 if held > 4 and not flags else "2 to 5"}']
                    for value in VALUES:
                        with self.subTest(head=head[0], flags=flags, cut=cut, mimic=value), mimic(value):
                            with collect_protocol_warnings() as messages:
                                behind = IPv6(io.BytesIO(frame), len(frame))
                            self.assertEqual((type(behind.payload).__name__, messages), ('ICMPv6', expected))
                            parsed = [(behind.payload, part, ICMPv6), (behind, frame, IPv6)]
                            # NOTE: Cut after the option, the message alone ends there whole, and is no cut.
                            if held != 8:
                                with collect_protocol_warnings() as messages:
                                    parsed.append((parse(part), part, ICMPv6))
                                self.assertEqual(messages, expected)
                            for layer, captured, protocol in parsed:
                                with collect_protocol_warnings() as messages:
                                    rebuilt = protocol.from_data(layer.info)
                                self.assertEqual((rebuilt.data.hex(), messages), (captured.hex(), expected))

    def test_tid_of_a_t_flag_unset(self) -> None:
        """RFC 6775 section 4.1's Reserved octet: silent under ``wireshark``, which shows "TID: 7"."""
        for head in (NS, NA):
            for tid in (1, 7, 255):
                self.check(earo(flags=0x00, tid=tid, rovr=EUI64, head=head),
                           f'ICMPv6: [OptNo 33] invalid tid: reserved bits {tid:#x}, not 0', ('wireshark',))
            self.check(earo(flags=0x01, tid=255, head=head), '', VALUES)

    def test_reserved_bits(self) -> None:
        """The flags' r bit, and the Status octet's two high-order bits but in an NS of P-Field 3.

        An NA's Status octet carries a Status whatever its P-Field (RFC 9926 section 7.2).

        """
        self.check(earo(flags=0x81), 'ICMPv6: [OptNo 33] invalid reserved2: reserved bits 0x1, not 0', ('wireshark',))
        for flags in (0x01, 0x11, 0x21, 0x31):
            self.check(earo(status=0xC5, flags=flags, head=NA),
                       'ICMPv6: [OptNo 33] invalid reserved1: reserved bits 0x3, not 0', ('wireshark',))
        self.check(earo(status=0xC0, flags=0x31, head=NA),
                   'ICMPv6: [OptNo 33] invalid reserved1: reserved bits 0x3, not 0', ('wireshark',))
        self.check(earo(status=0x40, flags=0x31, head=NA),
                   'ICMPv6: [OptNo 33] invalid reserved1: reserved bits 0x1, not 0', ('wireshark',))
        self.check(earo(status=0xC0, flags=0x31), '', VALUES)
