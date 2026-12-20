# -*- coding: utf-8 -*-
"""ICMPv6 decodes the Proxy Signature option. C.f. #3545.

RFC 6496 section 5.1 lays out the Proxy Signature option (Type 32) as RFC 3971 section 5.2 lays
out the RSA Signature option, so the two share a reader and a maker. It parses against the RFC's
fields, its Digital Signature and Padding read as one, as Wireshark reads them; rebuilds and
constructs byte for byte, cut at every octet too; and its Reserved set warns unset, refused on a
construction (#3234), and reads silently under ``wireshark`` alone, as tshark 5.0.1 shows it with
no expert info. Scapy 2.8.0 reads the option as ``ICMPv6NDOptUnknown`` and dpkt 1.9.8 reads no ND
option, so neither reads its fields. tshark reads its Reserved and Key Hash whatever its Length,
as for an RSA Signature option, and ends the frame "Malformed Packet" where they run past it.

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

#: A Key Hash (RFC 6496 section 5.1).
KEY_HASH = bytes(range(0x30, 0x40))
#: A Digital Signature and its Padding, making the option 32 octets.
SIGNATURE = bytes(range(0xb0, 0xbc))
#: A Proxy Signature option, Length 4 (RFC 6496 section 5.1).
PROXY = bytes([32, 4, 0, 0]) + KEY_HASH + SIGNATURE
#: Another, Length 3, its Reserved zero.
SHORTEST = bytes([32, 3, 0, 0]) + KEY_HASH[::-1] + b'\xfe\xed\xfa\xce'
#: An MTU option of 1500 (RFC 4861 section 4.6.4), after them.
MTU = bytes.fromhex('05010000000005dc')
#: The ICMPv6 header and Reserved of a Router Solicitation (RFC 4861 section 4.1).
HEAD = bytes.fromhex('8500abcd' '00000000')
#: A Router Solicitation holding the three.
MESSAGE = HEAD + PROXY + SHORTEST + MTU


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


class ProxySignatureOptionTests(unittest.TestCase):
    """The option against its RFC, and back."""

    def test_fields_against_the_rfc(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.protocols.internet.icmpv6.data import SignatureOption
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        self.assertEqual(ICMPv6.__option__.get(NDOption.Proxy_Signature), 'signature')
        with collect_protocol_warnings() as messages:
            layer = parse(MESSAGE)
        self.assertEqual(messages, [])
        options = list(layer.info.options.items(multi=True))
        self.assertEqual([code for code, _ in options],
                         [NDOption.Proxy_Signature, NDOption.Proxy_Signature, NDOption.MTU])
        for (_, option), (length, key_hash, signature) in zip(options, (
                (32, KEY_HASH, SIGNATURE), (24, KEY_HASH[::-1], b'\xfe\xed\xfa\xce'))):
            self.assertIsInstance(option, SignatureOption)
            self.assertEqual((option.type, option.length, option.reserved, option.key_hash, option.signature),
                             (NDOption.Proxy_Signature, length, bytes(2), key_hash, signature))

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

        for code in (NDOption.Proxy_Signature, 32):
            with self.subTest(code=code):
                made = ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd', body={
                    'options': [(code, {'key_hash': KEY_HASH, 'signature': SIGNATURE}),
                                (code, {'key_hash': KEY_HASH[::-1], 'signature': b'\xfe\xed\xfa\xce'}),
                                (NDOption.MTU, {'mtu': 1500})],
                })
                self.assertEqual(made.data.hex(), MESSAGE.hex())

    def test_maker_defaults_to_the_shortest_option(self) -> None:
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        made = ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd',
                                  body={'options': [(32, {})]})
        self.assertEqual(made.data.hex(), (HEAD + bytes([32, 3]) + bytes(22)).hex())

    def test_maker_refuses_what_does_not_fit(self) -> None:
        """The 16-bit Reserved and the 128-bit Key Hash, and a Length in 8-octet units (RFC 6496 section 5.1)."""
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            'reserved': ({'reserved': bytes(3)}, 'invalid reserved'),
            'key hash': ({'key_hash': bytes(17)}, 'invalid key_hash'),
            'signature type': ({'signature': 'abcd'}, r'\[OptNo 32\] invalid signature'),
            'signature size': ({'signature': bytes(5)}, 'no whole number of 8-octet units'),
            'too long': ({'signature': bytes(255 * 8 - 12)}, 'no whole number of 8-octet units up to 255'),
        }
        for case, (kwargs, text) in cases.items():
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, text):
                ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, body={'options': [(32, kwargs)]})

    def test_cuts_rebuild_as_captured(self) -> None:
        """Cut at every octet, on its own and behind an IPv6 header declaring the whole message.

        Under each value of ``PCAPKIT_MIMIC``, a cut inside either option is the capture's: it
        reads silently and rebuilds as captured. ``scapy`` refuses a cut inside the Router
        Solicitation's Reserved on its own, keeping it as ``Raw`` behind IPv6 (#3488).

        """
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for cut in range(4, len(MESSAGE) + 1):
            part = MESSAGE[:cut]
            frame = ipv6(part, len(MESSAGE))
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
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
                        self.assertEqual(type(parsed.info).__name__,
                                         'IPv6' if protocol is IPv6 else 'RouterSolicitation')
                        rebuilt = protocol.from_data(parsed.info)
                        self.assertEqual(rebuilt.data.hex(), captured.hex())
                        self.assertEqual(rebuilt.info, parsed.info)
                        self.assertEqual(protocol.from_data(parsed.info.to_dict()).data.hex(), captured.hex())
                self.assertEqual(messages, [])


class ProxySignatureReservedTests(unittest.TestCase):
    """The Reserved set, under each value of ``PCAPKIT_MIMIC``: silent under ``wireshark`` alone."""

    def test_reserved_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        packet = HEAD + bytes([32, 3, 0x80, 0x01]) + bytes(20)
        text = 'ICMPv6: [OptNo 32] invalid reserved: reserved bits 0x8001, not 0'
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


class ProxySignatureShortLengthTests(unittest.TestCase):
    """A Length short of the 20 octets ahead of the Digital Signature, in a frame and on its own."""

    def test_short_length_in_a_frame(self) -> None:
        """Read on by its Length, and rebuilt as captured, but for ``wireshark`` where the 20 octets run past.

        Unset and ``dpkt`` warn of the Length, Scapy frames ``ICMPv6NDOptUnknown`` by it
        silently, and tshark 5.0.1 reads the 20 octets on past it silently, ending the frame
        "Malformed Packet" where they run past the message, which is then ``Raw``.

        """
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for raw, held in ((HEAD + bytes([32, 2, 0, 0]) + KEY_HASH[:12] + MTU, True),
                          (HEAD + bytes([32, 1, 0, 0]) + KEY_HASH[:4] + MTU + MTU, True),
                          (HEAD + bytes([32, 1, 0, 0]) + KEY_HASH[:4] + MTU, False),
                          (HEAD + bytes([32, 2, 0, 0]) + KEY_HASH[:12], False)):
            frame = ipv6(raw, len(raw))
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
                with self.subTest(raw=raw.hex(), mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = IPv6(io.BytesIO(frame), len(frame))
                        again = IPv6.from_data(layer.info)
                    self.assertEqual(again.data.hex(), frame.hex())
                    if value == 'wireshark' and not held:
                        self.assertEqual((type(layer.payload).__name__, messages), ('Raw', []))
                        continue
                    options = [int(each) for each, _ in layer.payload.info.options.items(multi=True)]
                    self.assertEqual(options[:2], [32, 5] if raw.endswith(MTU) else [32])
                    if value in ('wireshark', 'scapy'):
                        self.assertEqual(messages, [])
                    else:
                        self.assertIn('<NDOption.Proxy_Signature: 32> at offset 0', messages[0])
                        self.assertIn('fewer than its fields take', messages[0])

    def test_short_length_on_its_own_under_wireshark(self) -> None:
        """On its own, read silently where the data holds the 20 octets, refused where it ends before them."""
        from pcapkit.utilities.exceptions import ProtocolError

        short = bytes([32, 2, 0, 0]) + KEY_HASH[:12]
        cases = {
            'Length 2, then an MTU option': (HEAD + short + MTU, True),
            'Length 1, then two MTU options': (HEAD + bytes([32, 1, 0, 0]) + KEY_HASH[:4] + MTU + MTU, True),
            'Length 1, then an MTU option': (HEAD + bytes([32, 1, 0, 0]) + KEY_HASH[:4] + MTU, False),
            'Length 1, ending the message': (HEAD + bytes([32, 1, 0, 0]) + KEY_HASH[:4], False),
            'Length 2, ending the message': (HEAD + short, False),
            **{f'Length 2, then {count} octet(s)': (HEAD + short + MTU[:count], False) for count in (1, 2, 3)},
        }
        for case, (raw, held) in cases.items():
            with self.subTest(case=case), mimic('wireshark'), collect_protocol_warnings() as messages:
                if held:
                    layer = parse(raw)
                    self.assertEqual([int(each) for each, _ in layer.info.options.items(multi=True)][:2], [32, 5])
                    self.assertEqual(type(layer).from_data(layer.info).data.hex(), raw.hex())
                else:
                    with self.assertRaisesRegex(ProtocolError, r'Proxy_Signature: 32> .* fewer than its fields'):
                        parse(raw)
            self.assertEqual(messages, [])

    def test_a_cut_inside_a_short_length_is_refused(self) -> None:
        """A cut inside one of Length 1 or 2 does not rebuild as captured, so it is refused, silently in a frame.

        Under ``scapy`` the option reads as unknown instead, as the next test has it (#3545).

        """
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities.exceptions import ProtocolError

        whole = HEAD + bytes([32, 2, 0, 0]) + KEY_HASH[:12] + MTU
        # past its Length and ahead of the 16 octets it declares
        for cut in range(10, 24):
            part = whole[:cut]
            frame = ipv6(part, len(whole))
            for value in (None, 'wireshark', 'dpkt'):
                with self.subTest(cut=cut, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = IPv6(io.BytesIO(frame), len(frame))
                    self.assertEqual((type(layer.payload).__name__, messages), ('Raw', []))
                    self.assertEqual(IPv6.from_data(layer.info).data.hex(), frame.hex())
                    with collect_protocol_warnings(), self.assertRaisesRegex(
                            ProtocolError, r'\[OptNo 32\] option cut short: .* no whole number of 8-octet units'):
                        parse(part)

    def test_short_length_under_scapy_reads_as_unknown(self) -> None:
        """Under ``scapy``, one of Length 1 or 2 is an unknown option, by its Length, silently (#3545).

        Scapy 2.8.0 reads the option as ``ICMPv6NDOptUnknown`` whatever its Length, so a set Reserved
        decides nothing, and a cut inside it stands and rebuilds as captured; Length 3 still decodes.

        """
        from pcapkit.protocols.internet.icmpv6.data import MTUOption, SignatureOption, UnknownOption
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        def kinds(layer: 'Any') -> 'list[tuple[int, type]]':
            return [(int(code), type(option)) for code, option in layer.info.options.items(multi=True)]

        short = bytes([32, 2, 0x0d, 0xb8]) + KEY_HASH[:12]
        cases = {
            'Length 2, then an MTU option': (HEAD + short + MTU, [(32, UnknownOption), (5, MTUOption)]),
            'Length 1, ending the message': (HEAD + bytes([32, 1]) + short[2:8], [(32, UnknownOption)]),
            'Length 3': (HEAD + SHORTEST, [(32, SignatureOption)]),
        }
        for case, (raw, expected) in cases.items():
            with self.subTest(case=case), mimic('scapy'):
                with collect_protocol_warnings() as messages:
                    layer = parse(raw)
                    frame = IPv6(io.BytesIO(ipv6(raw, len(raw))), len(raw) + 40)
                    rebuilt = type(layer).from_data(layer.info).data
                self.assertEqual(messages, [])
                self.assertEqual((kinds(layer), kinds(frame.payload)), (expected, expected))
                self.assertEqual(rebuilt.hex(), raw.hex())
        whole = HEAD + short + MTU
        # past its Length and ahead of the 16 octets it declares
        for cut in range(10, 24):
            part = whole[:cut]
            frame = ipv6(part, len(whole))
            with self.subTest(cut=cut), mimic('scapy'):
                with collect_protocol_warnings() as messages:
                    layer, alone = IPv6(io.BytesIO(frame), len(frame)), parse(part)
                    rebuilt = IPv6.from_data(layer.info).data, type(alone).from_data(alone.info).data
                self.assertEqual(messages, [])
                self.assertEqual((kinds(layer.payload), kinds(alone)), ([(32, UnknownOption)],) * 2)
                self.assertEqual((rebuilt[0].hex(), rebuilt[1].hex()), (frame.hex(), part.hex()))


if __name__ == '__main__':
    unittest.main()
