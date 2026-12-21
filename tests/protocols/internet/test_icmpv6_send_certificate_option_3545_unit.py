# -*- coding: utf-8 -*-
"""#3545: ICMPv6 decodes the SEND Certificate option (RFC 3971 section 6.4.4).

Type 16: a Cert Type, a Reserved octet the sender zeroes, a Certificate and a Padding. Of Cert
Type 1 the Certificate is an X.509v3 certificate, whose ASN.1 encoding the Padding begins after,
so its DER length splits them; of another Cert Type the Certificate runs to the end of the
option, as ``dissect_icmpv6_nd_opt`` reads it. A set Reserved warns but under ``wireshark``, and
an encoding running past the option warns, or under ``wireshark`` is refused, as tshark 5.0.1 ends
the message "Malformed Packet".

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

#: A DER SEQUENCE of 15 octets standing in for an X.509v3 certificate (RFC 3971 section 6.4.4).
DER = bytes.fromhex('300f' '3003020105' '300406022a03' '03020000')
#: A Certificate option of Cert Type 1 holding it, then three octets of Padding: Length 3.
CERTIFICATE = bytes([16, 3, 1, 0]) + DER + bytes(3)
#: An MTU option of 1500 (RFC 4861 section 4.6.4), after it.
MTU = bytes.fromhex('05010000000005dc')
#: The ICMPv6 header and Reserved of a Router Solicitation (RFC 4861 section 4.1).
HEAD = bytes.fromhex('8500abcd' '00000000')
#: A Router Solicitation holding the two.
MESSAGE = HEAD + CERTIFICATE + MTU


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


def first(layer: 'Any') -> 'Any':
    """The first option of ``layer``."""
    return next(iter(layer.info.options.values()))


class CertificateOptionTests(unittest.TestCase):
    """The option against its RFC, and back."""

    def test_fields_against_the_rfc(self) -> None:
        from pcapkit.const.icmpv6.nd_option import NDOption
        from pcapkit.protocols.internet.icmpv6.data import CertificateOption
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        self.assertEqual(ICMPv6.__option__.get(NDOption.Certificate_option), 'certificate')
        with collect_protocol_warnings() as messages:
            layer = parse(MESSAGE)
        self.assertEqual(messages, [])
        self.assertEqual([int(each) for each in layer.info.options], [16, 5])
        option = first(layer)
        self.assertIsInstance(option, CertificateOption)
        self.assertEqual((option.length, option.cert_type, option.reserved, option.certificate, option.padding),
                         (24, 1, b'\x00', DER, bytes(3)))

    def test_another_cert_type_runs_to_the_end(self) -> None:
        """Only Cert Type 1 is defined, so another's Certificate is the rest of the option."""
        packet = HEAD + bytes([16, 3, 2, 0]) + DER + b'\x01\x02\x03'
        with collect_protocol_warnings() as messages:
            option = first(parse(packet))
        self.assertEqual((option.cert_type, option.certificate, option.padding, messages),
                         (2, DER + b'\x01\x02\x03', b'', []))

    def test_rebuilds_and_constructs(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for packet in (MESSAGE, HEAD + bytes([16, 3, 1, 0]) + DER + b'\x01\x02\x03' + MTU):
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

        for code in (NDOption.Certificate_option, 16):
            with self.subTest(code=code):
                made = ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd', body={
                    'options': [(code, {'certificate': DER}), (NDOption.MTU, {'mtu': 1500})],
                })
                self.assertEqual(made.data.hex(), MESSAGE.hex())
        made = ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\xab\xcd',
                                  body={'options': [(16, {})]})
        self.assertEqual(made.data.hex(), (HEAD + bytes([16, 1, 1, 0, 0x30, 0]) + bytes(2)).hex())

    def test_maker_refuses_what_does_not_fit(self) -> None:
        """The 8-bit Cert Type and Reserved, and a Length in 8-octet units (RFC 3971 section 6.4.4)."""
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            'cert type': ({'cert_type': 256}, 'cert_type'),
            'reserved': ({'reserved': bytes(2)}, 'invalid reserved'),
            'certificate type': ({'certificate': 'abcd'}, r'\[OptNo 16\] invalid certificate'),
            'padding type': ({'padding': 'ab'}, r'\[OptNo 16\] invalid padding'),
            'padding size': ({'padding': bytes(5)}, 'no whole number of 8-octet units'),
            'too long': ({'certificate': bytes(255 * 8)}, 'no whole number of 8-octet units up to 255'),
        }
        for case, (kwargs, text) in cases.items():
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, text):
                ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, body={'options': [(16, kwargs)]})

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
                        rebuilt = protocol.from_data(parsed.info)
                        self.assertEqual(rebuilt.data.hex(), captured.hex())
                        self.assertEqual(protocol.from_data(parsed.info.to_dict()).data.hex(), captured.hex())
                self.assertEqual(messages, [])


class CertificateReservedTests(unittest.TestCase):
    """The Reserved set, under each value of ``PCAPKIT_MIMIC``: silent under ``wireshark`` alone."""

    def test_reserved_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        packet = HEAD + bytes([16, 3, 1, 0x80]) + DER + bytes(3)
        text = 'ICMPv6: [OptNo 16] invalid reserved: reserved bits 0x80, not 0'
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


class CertificateEncodingTests(unittest.TestCase):
    """A Cert Type 1 encoding with no DER length fitting the option."""

    def test_an_encoding_past_the_option(self) -> None:
        """Kept whole as the Certificate and warned of, or refused under ``wireshark``."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        text = 'ICMPv6: [OptNo 16] invalid certificate: no DER encoding fits its 20 octet(s)'
        for der in (bytes.fromhex('3040') + DER[2:], bytes.fromhex('3082ffff') + DER[4:]):
            packet = HEAD + bytes([16, 3, 1, 0]) + der + bytes(3)
            for value in (None, 'dpkt', 'scapy'):
                with self.subTest(der=der.hex(), mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                        rebuilt = ICMPv6.from_data(layer.info)
                    self.assertEqual(messages, [text, text])
                    self.assertEqual((first(layer).certificate, first(layer).padding), (der + bytes(3), b''))
                    self.assertEqual(rebuilt.data.hex(), packet.hex())
                    with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                        construct(layer)
            with self.subTest(der=der.hex(), mimic='wireshark'), mimic('wireshark'):
                with collect_protocol_warnings() as messages, self.assertRaisesRegex(ProtocolError, re.escape(text)):
                    parse(packet)
                self.assertEqual(messages, [])

    def test_an_element_not_a_sequence(self) -> None:
        """Read by its length, warned of under each value, and refused on a construction (#2874)."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for tag in (0x04, 0x31):
            der = bytes([tag]) + DER[1:]
            packet = HEAD + bytes([16, 3, 1, 0]) + der + bytes(3)
            text = f'ICMPv6: [OptNo 16] invalid certificate: tag 0x{tag:02x}, not a SEQUENCE (0x30)'
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
                with self.subTest(tag=tag, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual(messages, [text])
                    self.assertEqual((first(layer).certificate, first(layer).padding), (der, bytes(3)))
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv6.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), [text]))
                    with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                        construct(layer)
        with collect_protocol_warnings() as messages:
            option = first(parse(HEAD + bytes([16, 3, 2, 0]) + bytes([0x04]) + DER[1:] + bytes(3)))
        self.assertEqual((option.cert_type, messages), (2, []))

    def test_lengths_der_bars(self) -> None:
        """Indefinite and non-minimal lengths (X.690 section 10.1), split where tshark 5.0.1 splits them."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        inner = bytes.fromhex('3003020105')
        cases = {  # field: (Length, what unset reads as the Certificate, what wireshark does, the form)
            'indefinite': (bytes.fromhex('3080') + inner + bytes(2) + bytes(3), 9, 'indefinite'),
            'empty indefinite': (bytes.fromhex('30800000'), 4, 'indefinite'),
            'nested': (bytes.fromhex('30803080') + inner + bytes(4) + bytes(7), 13, 'indefinite'),
            'long form': (bytes.fromhex('308105') + inner + bytes(4), 8, 'non-minimal'),
            'leading zero': (bytes.fromhex('30820005') + inner + bytes(3), 9, 'non-minimal'),
        }
        for case, (field, size, form) in cases.items():
            packet = HEAD + bytes([16, (4 + len(field)) // 8, 1, 0]) + field
            text = f'ICMPv6: [OptNo 16] invalid certificate: {form} length, which DER bars'
            for value in (None, 'wireshark', 'dpkt', 'scapy'):
                silent = value == 'wireshark'
                split = size if silent or form != 'indefinite' else len(field)
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual(messages, [] if silent else [text])
                    self.assertEqual((first(layer).certificate, first(layer).padding), (field[:split], field[split:]))
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv6.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), [] if silent else [text]))
                    if silent:
                        self.assertEqual(construct(layer).data.hex(), packet.hex())
                        continue
                    with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                        construct(layer)

    def test_an_indefinite_length_ending_past_the_option(self) -> None:
        """No end-of-contents inside the option: it runs past it, as a definite length past it does."""
        from pcapkit.utilities.exceptions import ProtocolError

        packet = HEAD + bytes([16, 2, 1, 0]) + bytes.fromhex('3080' '3003020105' '3003020105') + MTU
        text = 'ICMPv6: [OptNo 16] invalid certificate: no DER encoding fits its 12 octet(s)'
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                if value == 'wireshark':
                    with collect_protocol_warnings() as messages, self.assertRaisesRegex(ProtocolError,
                                                                                         re.escape(text)):
                        parse(packet)
                    self.assertEqual(messages, [])
                    continue
                with collect_protocol_warnings() as messages:
                    option = first(parse(packet))
                self.assertEqual((option.certificate, option.padding, messages), (packet[12:24], b'', [text]))

    def test_an_indefinite_length_a_cut_holds(self) -> None:
        """A cut at ``30 80`` holds an indefinite length; one at ``30 81`` decides no length (#2880)."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        text = 'ICMPv6: [OptNo 16] invalid certificate: indefinite length, which DER bars'
        for held, warned in ((bytes.fromhex('3080'), [text]), (bytes.fromhex('3081'), [])):
            part = HEAD + bytes([16, 2, 1, 0]) + held
            for value in (None, 'wireshark'):
                expected = warned if value is None else []
                with self.subTest(held=held.hex(), mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(part)
                    self.assertEqual(messages, expected)
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv6.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (part.hex(), expected))

    def test_no_der_length(self) -> None:
        """Length octets the option ends inside give no length."""
        der = bytes.fromhex('3084ffff')
        with collect_protocol_warnings() as messages:
            option = first(parse(HEAD + bytes([16, 1, 1, 0]) + der))
        self.assertEqual((option.certificate, option.padding), (der, b''))
        self.assertEqual(messages, ['ICMPv6: [OptNo 16] invalid certificate: no DER encoding fits its 4 octet(s)'])


if __name__ == '__main__':
    unittest.main()
