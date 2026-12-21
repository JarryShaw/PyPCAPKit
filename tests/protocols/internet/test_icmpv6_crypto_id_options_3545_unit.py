# -*- coding: utf-8 -*-
"""#3545: ICMPv6 decodes the Crypto-ID Parameters and NDP Signature options, Types 39 and 40 (RFC 8928).

The Crypto-ID Parameters option holds Reserved1, a Public Key Length, a Crypto-Type, a Modifier and
an EARO Length, then the Public Key and Padding (section 4.3); the NDP Signature option Reserved1, a
Signature Length and Reserved2, then the Digital Signature and Padding (section 4.4). A length past
the option, a Length leaving 8 octets or more of Padding, and a reserved field or Padding set, warn
under every ``PCAPKIT_MIMIC``, as tshark 5.0.1, Scapy 2.8.0 and dpkt 1.9.8 read none of either
option's fields. An Address Registration option in an NS of P-Field 3 holds the F flag and a Prefix
Length in its Status octet (RFC 9926 section 7.2), and that Prefix Length outside 16 to 120 warns; so
does a Status other than 0 in any other NS (RFC 8505 section 4.1). Under ``wireshark`` an NS of a T
flag set holds them whatever its P-Field, and neither warns, as tshark reads them.

"""

from __future__ import annotations

import re
import unittest

from tests._support import collect_protocol_warnings, mimic
from tests.protocols.internet.test_icmpv6_6lowpan_nd_earo_3545_unit import EUI64, NA, ROVR, VALUES, earo
from tests.protocols.internet.test_icmpv6_mldv2_scapy_capture_cut_3436_unit import CaptureCutTestCase
from tests.protocols.internet.test_icmpv6_send_certificate_option_3545_unit import MTU, construct, first, parse

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The ICMPv6 header and Reserved of a Router Solicitation (RFC 4861 section 4.1).
RS = bytes.fromhex('8500abcd' '00000000')
#: An Ed25519 public key, 32 octets.
KEY = bytes(range(1, 33))
#: An Ed25519 signature, 64 octets.
SIGNATURE = bytes(range(1, 65))


def cipo(key: bytes = KEY, size: 'int | None' = None, reserved: int = 0, padding: 'bytes | None' = None) -> bytes:
    """A Crypto-ID Parameters option: Crypto-Type 1, Modifier 7, EARO Length 3, then ``key`` and its Padding."""
    size = len(key) if size is None else size
    body = bytes([reserved << 3 | size >> 8, size & 0xFF, 1, 7, 3]) + key
    body += bytes(-(2 + len(body)) % 8) if padding is None else padding
    return bytes([39, (2 + len(body)) // 8]) + body


def ndpso(signature: bytes = SIGNATURE, size: 'int | None' = None, reserved: int = 0,
          reserved2: bytes = bytes(4), padding: 'bytes | None' = None) -> bytes:
    """An NDP Signature option holding ``signature`` and its Padding."""
    size = len(signature) if size is None else size
    body = bytes([reserved << 3 | size >> 8, size & 0xFF]) + reserved2 + signature
    body += bytes(-(2 + len(body)) % 8) if padding is None else padding
    return bytes([40, (2 + len(body)) // 8]) + body


class CryptoIDOptionTests(unittest.TestCase):
    """The options against RFC 8928, and back."""

    def round_trip(self, packet: bytes) -> 'object':
        """``packet`` parsed with nothing warned of, rebuilt and constructed as captured, under each mimic."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for value in VALUES:
            with self.subTest(packet=packet.hex(), mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    rebuilt = ICMPv6.from_data(layer.info).data.hex()
                    constructed = construct(layer).data.hex()
                self.assertEqual((rebuilt, constructed, messages), (packet.hex(), packet.hex(), []))
        return first(parse(packet))

    def test_crypto_id_parameters(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.protocols.internet.icmpv6.data import CryptoIDParametersOption
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        self.assertEqual(ICMPv6.__option__.get(NDOption.Crypto_ID_Parameters_Option), 'crypto_id_parameters')
        option = self.round_trip(RS + cipo() + MTU)
        self.assertIsInstance(option, CryptoIDParametersOption)
        self.assertEqual((option.length, option.reserved1, option.key_length, option.crypto_type, option.modifier,
                          option.earo_length, option.public_key, option.padding),
                         (40, 0, 32, 1, 7, 3, KEY, bytes(1)))

    def test_ndp_signature(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.protocols.internet.icmpv6.data import NDPSignatureOption
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        self.assertEqual(ICMPv6.__option__.get(NDOption.NDP_Signature_Option), 'ndp_signature')
        option = self.round_trip(RS + ndpso(SIGNATURE[:60]) + MTU)
        self.assertIsInstance(option, NDPSignatureOption)
        self.assertEqual((option.length, option.reserved1, option.signature_length, option.reserved2,
                          option.signature, option.padding),
                         (72, 0, 60, bytes(4), SIGNATURE[:60], bytes(4)))

    def test_makes_from_fields(self) -> None:
        """Each length defaults to its field's, and the Padding to the next 8-octet boundary."""
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        cases = [
            ((NDOption.Crypto_ID_Parameters_Option, {'crypto_type': 1, 'modifier': 7, 'earo_length': 3,
                                                     'public_key': KEY}), cipo()),
            ((39, {}), bytes([39, 1]) + bytes(6)),
            ((NDOption.NDP_Signature_Option, {'signature': SIGNATURE[:60]}), ndpso(SIGNATURE[:60])),
            ((40, {}), bytes([40, 1]) + bytes(6)),
        ]
        for option, octets in cases:
            with self.subTest(option=option):
                made = ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd',
                                          body={'options': [option]})
                self.assertEqual(made.data.hex(), (RS + octets).hex())
        for option in ((39, {'public_key': 'key'}), (39, {'padding': 0}), (40, {'signature': None}),
                       (40, {'reserved2': bytes(3)}), (39, {'reserved1': 32}), (40, {'signature_length': 2048})):
            with self.subTest(option=option), self.assertRaises(ProtocolError):
                ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, body={'options': [option]})


class CryptoIDRuleTests(unittest.TestCase):
    """Each rule under each value of ``PCAPKIT_MIMIC``."""

    def check(self, packet: bytes, text: str, silent: 'tuple[str | None, ...]' = ()) -> None:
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

    def test_a_length_past_the_option(self) -> None:
        """The octets after the fields are kept whole as the field."""
        self.check(RS + cipo(size=40) + MTU, 'ICMPv6: [OptNo 39] invalid public key length: 40 octet(s), past the 33 '
                   'after it')
        self.check(RS + ndpso(size=80) + MTU, 'ICMPv6: [OptNo 40] invalid signature length: 80 octet(s), past the '
                   '64 after it')
        with collect_protocol_warnings() as messages:
            option = first(parse(RS + cipo(size=40) + MTU))
        self.assertEqual((option.public_key, option.padding, len(messages)), (KEY + bytes(1), b'', 1))

    def test_padding_of_8_octets_or_more(self) -> None:
        """Padding only completes the field to the next 8-octet boundary (RFC 8928 sections 4.3 and 4.4)."""
        self.check(RS + cipo(padding=bytes(9)) + MTU, 'ICMPv6: [OptNo 39] invalid length: 6, not 5')
        self.check(RS + ndpso(padding=bytes(8)) + MTU, 'ICMPv6: [OptNo 40] invalid length: 10, not 9')

    def test_padding_boundary(self) -> None:
        """A Public Key of 33 octets padded by 8 warns; one of 2 padded by 7, the most it takes, does not."""
        self.check(RS + cipo(bytes(range(1, 34)), padding=bytes(8)) + MTU,
                   'ICMPv6: [OptNo 39] invalid length: 6, not 5')
        self.check(RS + cipo(KEY[:2]) + MTU, 'unused', silent=VALUES)
        self.assertEqual(len(cipo(KEY[:2])), 16)
        # (14 + 2) // 8 is 2, so a Length of 3 is one past it.
        self.check(RS + cipo(KEY[:2], padding=bytes(15)) + MTU, 'ICMPv6: [OptNo 39] invalid length: 3, not 2')

    def test_reserved_fields_and_padding(self) -> None:
        """Each MUST be zero; none is read by an engine, so none is silent."""
        self.check(RS + cipo(reserved=1) + MTU, 'ICMPv6: [OptNo 39] invalid reserved1: reserved bits 0x1, not 0')
        self.check(RS + cipo(padding=b'\x01') + MTU, 'ICMPv6: [OptNo 39] invalid padding: reserved bits 0x1, not 0')
        self.check(RS + ndpso(reserved=16) + MTU, 'ICMPv6: [OptNo 40] invalid reserved1: reserved bits 0x10, not 0')
        self.check(RS + ndpso(reserved2=bytes(3) + b'\x01') + MTU,
                   'ICMPv6: [OptNo 40] invalid reserved2: reserved bits 0x1, not 0')
        self.check(RS + ndpso(SIGNATURE[:60], padding=bytes(3) + b'\x02') + MTU,
                   'ICMPv6: [OptNo 40] invalid padding: reserved bits 0x2, not 0')


class CryptoIDCutTests(CaptureCutTestCase):
    """Each option the data ends inside, at every offset, on its own and behind IPv6 (#2727)."""

    def test_every_cut(self) -> None:
        """No length check judges a length the cut left as zero, and the short read records the cut."""
        for whole in (RS + cipo(), RS + ndpso(SIGNATURE[:60])):
            for end in range(len(RS) + 1, len(whole)):
                part = whole[:end]
                for value in VALUES:
                    with self.subTest(code=whole[len(RS)], end=end - len(RS), mimic=value), mimic(value):
                        with collect_protocol_warnings() as messages:
                            layer = parse(part)
                        self.assertEqual((messages, '__short_read__' in layer.info), ([], True))
                        self.assertIn('__short_read__', self.cut(part, len(whole)))

    def test_a_length_read_as_zero(self) -> None:
        """A Public Key Length read as 0, not cut, still warns of the Padding it leaves."""
        self.check(RS + cipo(b'', size=0, padding=bytes(9)) + MTU, 'ICMPv6: [OptNo 39] invalid length: 2, not 1')
        self.check(RS + ndpso(b'', size=0, padding=bytes(8)) + MTU, 'ICMPv6: [OptNo 40] invalid length: 2, not 1')

    check = CryptoIDRuleTests.check


class NeighborSolicitationStatusTests(unittest.TestCase):
    """An Address Registration option's Status octet in an NS (RFC 9926 section 7.2, RFC 8505 section 4.1)."""

    check = CryptoIDRuleTests.check

    def test_prefix_length_of_p_field_3(self) -> None:
        from pcapkit.const.icmpv6.aro_status import AROStatus

        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                option = first(parse(earo(status=0xC0, flags=0x31)))
                self.assertEqual((option.status, option.reserved1, option.f_flag, option.prefix_length),
                                 (None, None, True, 64))
                option = first(parse(earo(status=0x05, flags=0x31, head=NA)))
                self.assertEqual((option.status, option.reserved1, option.f_flag, option.prefix_length),
                                 (AROStatus(5), 0, None, None))
        self.check(earo(status=0xC0, flags=0x31), 'unused', silent=VALUES)
        self.check(earo(status=0x08, flags=0x31), 'ICMPv6: [OptNo 33] invalid prefix length: 8, not 16 to 120',
                   ('wireshark',))
        self.check(earo(status=0xF9, flags=0x31), 'ICMPv6: [OptNo 33] invalid prefix length: 121, not 16 to 120',
                   ('wireshark',))

    def test_status_of_any_other_ns(self) -> None:
        from pcapkit.const.icmpv6.aro_status import AROStatus

        self.check(earo(status=5), 'ICMPv6: [OptNo 33] invalid status: 5, not 0 in an NS', ('wireshark',))
        self.check(earo(status=12, flags=0x11), 'ICMPv6: [OptNo 33] invalid status: 12, not 0 in an NS',
                   ('wireshark',))
        self.check(earo(status=5, flags=0x21), 'ICMPv6: [OptNo 33] invalid status: 5, not 0 in an NS', ('wireshark',))
        self.check(earo(status=5, head=NA), 'unused', silent=VALUES)
        with collect_protocol_warnings() as messages:
            option = first(parse(earo(status=5)))
        self.assertEqual((option.status, option.f_flag, option.prefix_length, messages),
                         (AROStatus(5), None, None, ['ICMPv6: [OptNo 33] invalid status: 5, not 0 in an NS']))

    def test_f_flag_and_prefix_length_bits(self) -> None:
        """The octet's high-order bit is the F flag, and the seven below it the Prefix Length."""
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for octet, fields in ((0x40, (False, 64)), (0xC0, (True, 64)), (0xF8, (True, 120)), (0x10, (False, 16))):
            for value in VALUES:
                with self.subTest(octet=octet, mimic=value), mimic(value):
                    option = first(parse(earo(status=octet, flags=0x31)))
                    self.assertEqual((option.f_flag, option.prefix_length), fields)
            made = ICMPv6.from_fields(type=Type.Neighbor_Solicitation, code=0, checksum=b'\xab\xcd', body={
                'target_address': '2001:db8::1', 'options': [
                    (NDOption.Address_Registration_Option, {'f_flag': fields[0], 'prefix_length': fields[1],
                                                            'p_field': 3, 't_flag': True, 'tid': 5,
                                                            'lifetime': 0x1234, 'rovr': ROVR}),
                    (NDOption.MTU, {'mtu': 1500})]}).data
            self.assertEqual(made.hex(), earo(status=octet, flags=0x31).hex())

    def test_wireshark_reads_any_ns_of_a_t_flag_set(self) -> None:
        """tshark 5.0.1 shows "F" and "Prefix Length" whatever the P-Field, and an ARO's Status whole."""
        with mimic('wireshark'):
            option = first(parse(earo(status=5)))
            self.assertEqual((option.status, option.reserved1, option.f_flag, option.prefix_length),
                             (None, None, False, 5))
            option = first(parse(earo(status=200, flags=0x00, rovr=EUI64)))
            self.assertEqual((option.status, option.reserved1, option.f_flag, option.prefix_length),
                             (200, None, None, None))
        self.check(earo(status=8, flags=0x00, rovr=EUI64), 'ICMPv6: [OptNo 33] invalid status: 8, not 0 in an NS',
                   ('wireshark',))

    def test_makes_a_prefix_length(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        def make(**kwargs: 'object') -> bytes:
            return ICMPv6.from_fields(type=Type.Neighbor_Solicitation, code=0, checksum=b'\xab\xcd', body={
                'target_address': '2001:db8::1', 'options': [(NDOption.Address_Registration_Option, kwargs),
                                                             (NDOption.MTU, {'mtu': 1500})]}).data

        kwargs = {'f_flag': True, 'prefix_length': 64, 'p_field': 3, 't_flag': True, 'tid': 5, 'lifetime': 0x1234,
                  'rovr': ROVR}
        self.assertEqual(make(**kwargs).hex(), earo(status=0xC0, flags=0x31).hex())
        self.assertEqual(make(**dict(kwargs, f_flag=False, prefix_length=16)).hex(),
                         earo(status=0x10, flags=0x31).hex())
        with self.assertRaises(ProtocolError):
            make(**dict(kwargs, prefix_length=128))


if __name__ == '__main__':
    unittest.main()
