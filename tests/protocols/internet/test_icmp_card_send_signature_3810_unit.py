# -*- coding: utf-8 -*-
"""SEND's RSA Signature option in an ICMPv6 CARD message, and a CARD Reply's signature. C.f. #3810.

RFC 4066 section 6.3 has an access router sign its CARD Reply with SEND's Signature
option: CARD option 137 over IPv4 (RFC 4065 section 3), and Neighbor Discovery option
12 itself over IPv6 (RFC 3971 section 5.2), which an ICMPv6 CARD message reads as a
Neighbor Discovery message does. A reply without one warns on a parse and a rebuild and
is refused on a construction (#3234); no engine reads a CARD body, so the rule holds
under every value of ``PCAPKIT_MIMIC``.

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

#: The last CARD Reply of a reply: Type 139, Length 1, Version 1 and the L flag, Sequence
#: Number 2 (RFC 4066 section 5.1.2.2).
REPLY = bytes.fromhex('8b01' '2400' '00000002')
#: A CARD Request asking for capabilities: Type 138, Length 1, Version 1 and the C flag,
#: Sequence Number 1 (RFC 4066 section 5.1.2.1).
REQUEST = bytes.fromhex('8a01' '2800' '00000001')
#: A Key Hash, then four octets of Digital Signature and Padding (RFC 3971 section 5.2).
KEY_HASH, SIGNED = bytes(range(16)), b'sig\x00'


def signature(kind: int) -> bytes:
    """A SEND Signature option of Type ``kind``, Length 3 and a zero Reserved."""
    return bytes([kind, 3, 0, 0]) + KEY_HASH + SIGNED


#: Each member's version -> its ICMP type for an Experimental Mobility message, and the
#: type of the Signature option it signs a reply with.
MEMBERS = {4: (41, 137), 6: (150, 12)}


def card(version: int, options: bytes) -> bytes:
    """A CARD message of ``version``'s ICMP type, code 0 and ``options`` (RFC 4066 section 5.1.1)."""
    return bytes([MEMBERS[version][0], 0, 0, 0, 0, 0, 0, 0]) + options


def protocol(version: int) -> 'Any':
    """ICMPv4 or ICMPv6, as ``version`` says."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv4 if version == 4 else ICMPv6


def parse(packet: bytes, version: int) -> 'Any':
    """``packet`` parsed on its own."""
    return protocol(version)(io.BytesIO(packet), len(packet))


def construct(layer: 'Any', version: int) -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    return protocol(version).from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                                         body=layer.info)


def build(version: int, *options: 'Any') -> bytes:
    """The octets after the header of a CARD message built from ``options``."""
    return protocol(version).from_fields(type=MEMBERS[version][0], code=0, checksum=b'\x00\x00', body={
        'subtype': 0, 'body': {'options': list(options)}}).data[8:]


class ICMPv6SignatureTests(unittest.TestCase):
    """Neighbor Discovery option 12 in an ICMPv6 CARD message."""

    def test_it_reads_as_in_a_neighbor_discovery_message(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.protocols.internet.icmpv6.data import SignatureOption

        expected = SignatureOption(type=12, length=24, reserved=b'\x00\x00', key_hash=KEY_HASH, signature=SIGNED)
        for options, index in ((REPLY + signature(12), 1), (signature(12) + REPLY, 0),
                               (REQUEST + signature(12), 1)):
            packet = card(6, options)
            for value in VALUES:
                with self.subTest(options=options.hex(), mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet, 6)
                        rebuilt = protocol(6).from_data(layer.info)
                        made = construct(layer, 6)
                    option = layer.info.body.options[index]
                    self.assertEqual((option, messages), (expected, []))
                    self.assertIs(option.type, NDOption.RSA_Signature_option)
                    self.assertEqual((rebuilt.data.hex(), made.data.hex()), (packet.hex(), packet.hex()))

    def test_icmpv4_reads_it_as_not_decoded(self) -> None:
        from pcapkit.protocols.internet.icmp.data import UnknownCARDOption

        packet = card(4, REPLY + signature(137) + signature(12))
        with collect_protocol_warnings() as messages:
            layer = parse(packet, 4)
        self.assertEqual((layer.info.body.options[2], messages),
                         (UnknownCARDOption(type=12, length=3, data=signature(12)[2:]), []))

    def test_a_length_short_of_its_fields_reads_as_not_decoded(self) -> None:
        from pcapkit.protocols.internet.icmp.data import UnknownCARDOption
        from pcapkit.utilities.exceptions import ProtocolError

        # Its Key Hash ends 20 octets in (RFC 3971 section 5.2); it still signs the reply.
        for length in (1, 2):
            option = bytes([12, length]) + bytes(8 * length - 2)
            packet = card(6, REPLY + option)
            message = (f'ICMPv6: [OptNo 12] invalid option length: {8 * length} octet(s), short of the fields of '
                       'its type')
            with self.subTest(length=length):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet, 6)
                self.assertEqual((layer.info.body.options[1], messages),
                                 (UnknownCARDOption(type=12, length=length, data=option[2:]), [message]))
                with collect_protocol_warnings() as messages:
                    rebuilt = protocol(6).from_data(layer.info)
                self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), [message]))
                with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                    construct(layer, 6)

    def test_a_construction_makes_it_from_its_keywords(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        reply = {'type': 139, 'l': True, 'sequence': 2}
        for kind in (12, NDOption.RSA_Signature_option):
            with self.subTest(kind=kind):
                made = build(6, reply, {'type': kind, 'key_hash': KEY_HASH, 'signature': SIGNED})
                self.assertEqual(made.hex(), (REPLY + signature(12)).hex())
        with self.assertRaisesRegex(UnexpectedKeyword, 'data'):
            build(6, reply, {'type': 12, 'data': bytes(6)})
        with self.assertRaisesRegex(ProtocolError, "^ICMPv6: invalid key_hash: must be 16 octets, not b'"):
            build(6, reply, {'type': 12, 'key_hash': bytes(15)})

    def test_icmpv4_refuses_it_as_a_card_option(self) -> None:
        from pcapkit.protocols.internet.icmp.data import UnknownCARDOption
        from pcapkit.utilities.exceptions import ProtocolError

        model = parse(card(6, signature(12)), 6).info.body.options[0]
        message = 'ICMPv4: [CARD 12] invalid CARD option: ND option 12 is not a CARD option in ICMPv4'
        for case, item in (('model', model), ('mapping', {'type': 12, 'key_hash': KEY_HASH, 'signature': SIGNED}),
                           ('reserved alone', {'type': 12, 'reserved': bytes(2)})):
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                build(4, item)
        # Its octets are still made as a CARD option not decoded.
        undecoded = UnknownCARDOption(type=12, length=1, data=bytes(6))
        self.assertEqual(build(4, {'type': 12, 'data': bytes(6)}, undecoded).hex(),
                         (bytes([12, 1]) + bytes(6)).hex() * 2)


class ReplySignatureTests(unittest.TestCase):
    """A CARD Reply carries the Signature option of its member (RFC 4066 section 6.3)."""

    def test_an_unsigned_reply_warns_and_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmp.data import CARDReplyOption
        from pcapkit.utilities.exceptions import ProtocolError

        for version, (kind, _) in MEMBERS.items():
            other = MEMBERS[6 if version == 4 else 4][1]
            message = f'ICMPv{version}: [TypeNo {kind}] invalid CARD Reply: no SEND Signature option'
            # The other member's Signature option does not sign it.
            for options in (REPLY, REQUEST + REPLY, REPLY + signature(other)):
                packet = card(version, options)
                for value in VALUES:
                    with self.subTest(version=version, options=options.hex(), mimic=value), mimic(value):
                        with collect_protocol_warnings() as messages:
                            layer = parse(packet, version)
                        self.assertEqual(([isinstance(option, CARDReplyOption) for option in layer.info.body.options]
                                          .count(True), messages), (1, [message]))
                        with collect_protocol_warnings() as messages:
                            rebuilt = protocol(version).from_data(layer.info)
                        self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), [message]))
                        with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError,
                                                                                 f'^{re.escape(message)}$'):
                            construct(layer, version)
            with self.subTest(version=version, built=True), self.assertRaisesRegex(ProtocolError,
                                                                                    f'^{re.escape(message)}$'):
                build(version, {'type': 139, 'l': True, 'sequence': 2})

    def test_a_signed_reply_reads_and_builds(self) -> None:
        for version, (_, code) in MEMBERS.items():
            fields = {'type': code, 'key_hash': KEY_HASH, 'signature': SIGNED}
            for options in (REPLY + signature(code), signature(code) + REQUEST + REPLY):
                packet = card(version, options)
                for value in VALUES:
                    with self.subTest(version=version, options=options.hex(), mimic=value), mimic(value):
                        with collect_protocol_warnings() as messages:
                            layer = parse(packet, version)
                            rebuilt = protocol(version).from_data(layer.info)
                            made = construct(layer, version)
                        self.assertEqual(messages, [])
                        self.assertEqual((rebuilt.data.hex(), made.data.hex()), (packet.hex(), packet.hex()))
            self.assertEqual(build(version, {'type': 139, 'l': True, 'sequence': 2}, fields).hex(),
                             (REPLY + signature(code)).hex())

    def test_a_short_signature_still_signs_the_reply(self) -> None:
        # One short of its fields is warned of that alone.
        for version, (kind, code) in MEMBERS.items():
            packet = card(version, REPLY + bytes([code, 1]) + bytes(6))
            with self.subTest(version=version), collect_protocol_warnings() as messages:
                parse(packet, version)
            # As an ND option's warning in ICMPv6, and a CARD option's in ICMPv4.
            prefix = '[OptNo 12]' if version == 6 else f'[TypeNo {kind}] [CARD {code}]'
            self.assertEqual(messages, [f'ICMPv{version}: {prefix} invalid option length: 8 octet(s), short of the '
                                        'fields of its type'])

    def test_a_message_without_a_reply_needs_no_signature(self) -> None:
        for version in MEMBERS:
            packet = card(version, REQUEST)
            with self.subTest(version=version), collect_protocol_warnings() as messages:
                layer = parse(packet, version)
                made = construct(layer, version)
            self.assertEqual((made.data.hex(), messages), (packet.hex(), []))


if __name__ == '__main__':
    unittest.main()
