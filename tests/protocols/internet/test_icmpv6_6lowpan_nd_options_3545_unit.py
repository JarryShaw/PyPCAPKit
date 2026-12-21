# -*- coding: utf-8 -*-
"""#3545: ICMPv6 decodes the 6LoWPAN Context, Authoritative Border Router and 6LoWPAN Capability
Indication options (RFC 6775 sections 4.2 and 4.3, RFC 7400 section 3.3).

6LoWPAN Context, Type 34: a Context Length, Res, a C flag and a CID, a Reserved, a Valid Lifetime
and a Context Prefix of 8 or 16 octets, Length 2 or 3. A Length of 1, or a Context Length over 128
or past the bits the Context Prefix carries, warns, and reads silently under
``PCAPKIT_MIMIC=wireshark``, as tshark 5.0.1 reads it. A Length past 3 holds a Context Prefix of
16 octets and warns as any option longer than its fields does, under ``wireshark`` too, as tshark
flags it "Invalid Option Length"; under ``scapy`` it reads silently, by its Length.

Authoritative Border Router, Type 35: a Version Number split into its Low and High halves, a Valid
Lifetime and a 6LBR Address, Length 3.

6LoWPAN Capability Indication, Type 36: the Capability Bits, flag 0 the first after the Length. An
unassigned bit set warns, and at Length 1 reads silently under ``PCAPKIT_MIMIC=wireshark``, which
shows it "Reserved: Set". A Length past 1 reads silently, and warns and builds under
``PCAPKIT_MIMIC=wireshark``, as tshark flags the octets past the Capability Bits "Unknown Data"
(#3354).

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
    from typing import Any, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The first 64 bits of 2001:db8:6::/64.
PREFIX = bytes.fromhex('20010db800060000')
#: A 6LoWPAN Context option: Context Length 64, C set, CID 5, Valid Lifetime 60, Length 2.
CONTEXT = bytes([34, 2, 64, 0x15]) + bytes(2) + (60).to_bytes(2, 'big') + PREFIX
#: An Authoritative Border Router option: Version Number 0x00010002, Valid Lifetime 60, 2001:db8::1.
BORDER = bytes([35, 3]) + bytes.fromhex('0002' '0001') + (60).to_bytes(2, 'big') \
    + bytes.fromhex('20010db8000000000000000000000001')
#: A 6LoWPAN Capability Indication option, its E and G flags set (RFC 8505 section 4.3).
CAPABILITY = bytes([36, 1]) + bytes.fromhex('000300000000')
#: A Router Solicitation holding the three, then an MTU option of 1500.
MESSAGE = HEAD + CONTEXT + BORDER + CAPABILITY + MTU
#: The values of ``PCAPKIT_MIMIC``.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')


def context(length: int, context_length: int, prefix: bytes, flags: int = 0x15, reserved: bytes = bytes(2)) -> bytes:
    """A Router Solicitation holding a 6LoWPAN Context option, then the MTU option."""
    return HEAD + bytes([34, length, context_length, flags]) + reserved + (60).to_bytes(2, 'big') + prefix + MTU


def capability(bits: bytes) -> bytes:
    """A Router Solicitation holding a 6LoWPAN Capability Indication option of ``bits``, then the MTU option."""
    return HEAD + bytes([36, (len(bits) + 2) // 8]) + bits + MTU


class SixLoWPANOptionTests(unittest.TestCase):
    """The three options against their RFCs, and back."""

    def test_fields_against_the_rfcs(self) -> None:
        import ipaddress

        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.protocols.internet.icmpv6.data import (AuthoritativeBorderRouterOption,
                                                            SixLoWPANCapabilityIndicationOption,
                                                            SixLoWPANContextOption)
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        self.assertEqual([ICMPv6.__option__.get(code) for code in (
            NDOption.NDOption_6LoWPAN_Context_Option, NDOption.Authoritative_Border_Router_Option,
            NDOption.NDOption_6LoWPAN_Capability_Indication_Option,
        )], ['sixlowpan_context', 'authoritative_border_router', 'sixlowpan_capability'])
        with collect_protocol_warnings() as messages:
            layer = parse(MESSAGE)
        self.assertEqual(messages, [])
        self.assertEqual([int(each) for each in layer.info.options], [34, 35, 36, 5])
        found, border, capable = list(layer.info.options.values())[:3]
        self.assertIsInstance(found, SixLoWPANContextOption)
        self.assertEqual((found.length, found.context_length, found.reserved1, found.c_flag, found.cid,
                          found.reserved2, found.lifetime, found.prefix),
                         (16, 64, 0, True, 5, bytes(2), 60, ipaddress.IPv6Address('2001:db8:6::')))
        self.assertIsInstance(border, AuthoritativeBorderRouterOption)
        self.assertEqual((border.length, border.version, border.lifetime, border.address),
                         (24, 0x10002, 60, ipaddress.IPv6Address('2001:db8::1')))
        self.assertIsInstance(capable, SixLoWPANCapabilityIndicationOption)
        self.assertEqual((capable.length, capable.bits, capable.experimental), (8, CAPABILITY[2:], 0))
        names = ('x_flag', 'a_flag', 'd_flag', 'l_flag', 'b_flag', 'p_flag', 'e_flag', 'g_flag', 'f_flag')
        self.assertEqual([name for name in names if capable[name]], ['e_flag', 'g_flag'])

    def test_each_capability_flag_by_its_number(self) -> None:
        """Flag n is bit n after the Length, as IANA's 6LoWPAN Capability Bits numbers them."""
        names = ('x_flag', 'a_flag', 'd_flag', 'l_flag', 'b_flag', 'p_flag', 'e_flag', 'g_flag', 'f_flag')
        for number, name in enumerate(names, start=8):
            bits = (1 << 47 - number).to_bytes(6, 'big')
            with self.subTest(flag=name), collect_protocol_warnings() as messages:
                option = first(parse(capability(bits)))
            self.assertEqual(([each for each in names if option[each]], option.experimental, messages),
                             ([name], 0, []))
        with collect_protocol_warnings() as messages:
            option = first(parse(capability(bytes.fromhex('a50000000000'))))
        self.assertEqual((option.experimental, messages), (0xa5, []))

    def test_rebuilds_and_constructs(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for packet in (MESSAGE, context(3, 128, bytes(range(1, 17))), context(2, 0, bytes(8), flags=0),
                       capability(bytes.fromhex('ff0000000000')), capability(bytes(14))):
            with self.subTest(packet=packet.hex()):
                layer = parse(packet)
                with collect_protocol_warnings() as messages:
                    rebuilt = ICMPv6.from_data(layer.info)
                    redict = ICMPv6.from_data(layer.info.to_dict())
                    made = construct(layer)
                self.assertEqual(messages, [])
                self.assertEqual((rebuilt.data.hex(), redict.data.hex(), made.data.hex()), (packet.hex(),) * 3)
                self.assertEqual(rebuilt.info, layer.info)

    def test_makers(self) -> None:
        """Each by its member or its ``int``, a Context option's Length by its Context Length (#2593)."""
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        options = {
            NDOption.NDOption_6LoWPAN_Context_Option: {'context_length': 64, 'c_flag': True, 'cid': 5,
                                                       'lifetime': 60, 'prefix': '2001:db8:6::'},
            NDOption.Authoritative_Border_Router_Option: {'version': 0x10002, 'lifetime': 60,
                                                          'address': '2001:db8::1'},
            NDOption.NDOption_6LoWPAN_Capability_Indication_Option: {'e_flag': True, 'g_flag': True},
        }
        for convert in (lambda code: code, int):
            with self.subTest(convert=convert):
                made = ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd', body={
                    'options': [(convert(code), kwargs) for code, kwargs in options.items()] + [
                        (NDOption.MTU, {'mtu': 1500})],
                })
                self.assertEqual(made.data.hex(), MESSAGE.hex())
        cases = {
            'default context length': ({}, bytes([34, 2]) + bytes(14)),
            'past 64': ({'context_length': 65, 'prefix': '2001:db8::8000:0:0:0'},
                        bytes([34, 3, 65, 0]) + bytes(4) + bytes.fromhex('20010db800000000' '8000000000000000')),
            'length 24': ({'length': 24, 'context_length': 64}, bytes([34, 3, 64]) + bytes(21)),
            'bits': ({'bits': bytes(14)}, bytes([36, 2]) + bytes(14)),
        }
        for case, (kwargs, option) in cases.items():
            code = 36 if 'bits' in kwargs else 34
            with self.subTest(case=case):
                made = ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd',
                                          body={'options': [(code, kwargs)]})
                self.assertEqual(made.data.hex(), (HEAD + option).hex())

    def test_makers_refuse_what_does_not_fit(self) -> None:
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            'context length': (34, {'context_length': 256}, 'context_length'),
            'res': (34, {'reserved1': 8}, 'reserved1'),
            'cid': (34, {'cid': 16}, 'cid'),
            'reserved': (34, {'reserved2': bytes(3)}, 'reserved2'),
            'lifetime': (34, {'lifetime': 1 << 16}, 'lifetime'),
            'length': (34, {'length': 32}, r'\[OptNo 34\] invalid length: 32, not 8, 16 or 24'),
            'prefix past length': (34, {'length': 16, 'prefix': '2001:db8::1'}, 'past the 8 octet'),
            'version': (35, {'version': 1 << 32}, 'version'),
            'border lifetime': (35, {'lifetime': 1 << 16}, 'lifetime'),
            'experimental': (36, {'experimental': 256}, 'experimental'),
            'bits': (36, {'bits': bytes(7)}, r'\[OptNo 36\] invalid bits: 7 octet\(s\)'),
        }
        for case, (code, kwargs, text) in cases.items():
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, text):
                ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, body={'options': [(code, kwargs)]})

    def test_cuts_rebuild_as_captured(self) -> None:
        """Cut at every octet, on its own and behind an IPv6 header declaring the whole message.

        Under each value of ``PCAPKIT_MIMIC``, a cut inside any of the options is the capture's: it
        reads silently and rebuilds as captured. ``scapy`` refuses a cut inside the Router
        Solicitation's Reserved on its own, keeping it as ``Raw`` behind IPv6 (#3488).

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for cut in range(4, len(MESSAGE) + 1):
            part = MESSAGE[:cut]
            frame = ipv6(part, len(MESSAGE))
            for value in VALUES:
                with self.subTest(cut=cut, mimic=value), mimic(value), collect_protocol_warnings() as messages:
                    behind = IPv6(io.BytesIO(frame), len(frame))
                    if value == 'scapy' and cut < 8:
                        self.assertEqual(type(behind.payload).__name__, 'Raw')
                        with self.assertRaisesRegex(ProtocolError, 'message cut short'):
                            parse(part)
                        continue
                    alone = parse(part)
                    for parsed, captured, protocol in ((alone, part, ICMPv6), (behind.payload, part, ICMPv6),
                                                       (behind, frame, IPv6)):
                        rebuilt = protocol.from_data(parsed.info)
                        self.assertEqual(rebuilt.data.hex(), captured.hex())
                        self.assertEqual(protocol.from_data(parsed.info.to_dict()).data.hex(), captured.hex())
                self.assertEqual(messages, [])


class SixLoWPANRuleTests(unittest.TestCase):
    """Each rule under each value of ``PCAPKIT_MIMIC``."""

    def check(self, packet: bytes, text: str, silent: 'tuple[Optional[str], ...]', *also: str) -> None:
        """Warned of on a parse and a rebuild, with ``also``, and refused on a construction; silent under ``silent``."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for value in VALUES:
            expected = [] if value in silent else [text, *also]
            with self.subTest(text=text, mimic=value), mimic(value):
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

    def test_context_length_and_length(self) -> None:
        """Silent under ``wireshark`` alone, as tshark 5.0.1 reads each with no expert info."""
        cases = {
            'ICMPv6: [OptNo 34] invalid Context Length: 129, over 128': context(3, 129, bytes(16)),
            'ICMPv6: [OptNo 34] invalid Context Length: 72, past the 64 bits of its Context Prefix':
                context(2, 72, PREFIX),
            'ICMPv6: [OptNo 34] invalid length: 1, not 2 or 3': HEAD + bytes([34, 1, 0, 0x15]) + bytes(4) + MTU,
        }
        for text, packet in cases.items():
            self.check(packet, text, ('wireshark',))
        self.check(HEAD + bytes([34, 1, 1, 0x15]) + bytes(4) + MTU,
                   'ICMPv6: [OptNo 34] invalid Context Length: 1, past the 0 bits of its Context Prefix',
                   ('wireshark',), 'ICMPv6: [OptNo 34] invalid length: 1, not 2 or 3')

    def test_a_length_past_3(self) -> None:
        """Lengths 4 and 5: a Context Prefix of 16 octets, the octets past it kept as declared (#3258).

        Each warns and reads on, as tshark 5.0.1 flags it "Invalid Option Length" and reads on (#3316),
        and reads silently under ``scapy``, which frames it by its Length. A rebuild is byte-exact; a
        construction is refused, and builds under ``scapy``.

        """
        import ipaddress

        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for length in (4, 5):
            # NOTE: The Context Prefix takes 16 octets; those past it are 0xaa, so a rebuild dropping or
            # zero-filling them fails.
            packet = context(length, 64, PREFIX + bytes(8) + b'\xaa' * (8 * length - 24))
            text = ('Field options has an option whose Length disagrees with its fields: '
                    f'<NDOption.NDOption_6LoWPAN_Context_Option: 34> at offset 0 of {8 * length + 8} declares '
                    f'{8 * length} octet(s), more than its fields take (24)')
            for value in VALUES:
                expected = [] if value == 'scapy' else [text]
                with self.subTest(length=length, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual(messages, expected)
                    option = first(layer)
                    self.assertEqual((option.length, option.context_length, option.cid, option.prefix),
                                     (8 * length, 64, 5, ipaddress.IPv6Address('2001:db8:6::')))
                    self.assertEqual([int(each) for each in layer.info.options], [34, 5])
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv6.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), expected))
                    if expected:
                        with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, re.escape(text)):
                            construct(layer)
                    else:
                        self.assertEqual(construct(layer).data.hex(), packet.hex())

    def test_context_reserved_bits(self) -> None:
        """Res, Reserved and the Context Prefix past the Context Length: silent under ``wireshark`` alone."""
        cases = {
            'ICMPv6: [OptNo 34] invalid reserved1: reserved bits 0x7, not 0': context(2, 64, PREFIX, flags=0xf5),
            'ICMPv6: [OptNo 34] invalid reserved2: reserved bits 0x1234, not 0':
                context(2, 64, PREFIX, reserved=b'\x12\x34'),
            'ICMPv6: [OptNo 34] invalid prefix: reserved bits 0xffff0000000000000000, not 0':
                context(2, 48, bytes.fromhex('20010db80006ffff')),
        }
        for text, packet in cases.items():
            self.check(packet, text, ('wireshark',))

    def test_a_context_length_the_capture_cuts(self) -> None:
        """A cut ahead of the Context Length leaves none to check (#2880)."""
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as messages:
                option = first(parse(HEAD + bytes([34, 2])))
            self.assertEqual((option.context_length, messages), (0, []))

    def test_unassigned_bits_the_capture_holds(self) -> None:
        """Of a cut option, the octets held are checked and reported, not the zeros past them (#2880)."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        part = HEAD + bytes([36, 2]) + bytes.fromhex('000000000001')
        text = 'ICMPv6: [OptNo 36] invalid bits: unassigned bits 0x1, not 0'
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = parse(part)
                self.assertEqual(messages, [text])
                with collect_protocol_warnings() as messages:
                    rebuilt = ICMPv6.from_data(layer.info)
                self.assertEqual((rebuilt.data.hex(), messages), (part.hex(), [text]))

    def test_unassigned_capability_bits(self) -> None:
        """Silent under ``wireshark`` at Length 1 alone, as tshark 5.0.1 shows them "Reserved: Set"."""
        self.check(capability(bytes.fromhex('00007fffffff')),
                   'ICMPv6: [OptNo 36] invalid bits: unassigned bits 0x7fffffff, not 0', ('wireshark',))
        self.check(capability(bytes(13) + b'\x01'), 'ICMPv6: [OptNo 36] invalid bits: unassigned bits 0x1, not 0', ())

    def test_capability_bits_past_length_1(self) -> None:
        """Accepted (RFC 7400 section 3.4): read silently, and warned of and built under ``wireshark`` (#3354)."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        packet = capability(bytes.fromhex('000300000000') + bytes(8))
        text = 'ICMPv6: [OptNo 36] 8 octets past the Capability Bits, which Wireshark flags'
        for value in VALUES:
            expected = [text] if value == 'wireshark' else []
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    rebuilt = ICMPv6.from_data(layer.info)
                    made = construct(layer)
                self.assertEqual(messages, expected * 3)
                self.assertEqual((rebuilt.data.hex(), made.data.hex()), (packet.hex(),) * 2)
                self.assertEqual((first(layer).e_flag, first(layer).g_flag), (True, True))
        part = packet[:len(HEAD) + 12]
        for value in VALUES:
            with self.subTest(mimic=value, cut=len(part)), mimic(value), collect_protocol_warnings() as messages:
                layer = parse(part)
                self.assertEqual(ICMPv6.from_data(layer.info).data.hex(), part.hex())
            self.assertEqual(messages, [])


if __name__ == '__main__':
    unittest.main()
