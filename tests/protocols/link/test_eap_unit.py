# -*- coding: utf-8 -*-
"""GitHub issue #2974: EAP's packets and Type-Data, read on their own and in EAPOL.

:class:`~pcapkit.protocols.link.eap.protocol.EAP` reads the :rfc:`3748` packet, the
Type-Data of the Identity, Notification, Legacy Nak, MD5-Challenge, OTP, GTC and
Expanded Types, and keeps the octets past the Length as its trailer. A rule of
sections 4 and 5 broken warns on a parse and a rebuild and is refused on a fresh
construction, and each value of ``PCAPKIT_MIMIC`` follows its engine as the page's
*Mimic Mode* rows say, which :class:`TheInstalledScapyTests` checks against Scapy
2.8.0 itself. Every octet string here is built by hand, and every layer rebuilds
byte-exactly.

Each test imports :mod:`pcapkit` itself.

"""

import struct
import unittest
import warnings

from tests._support import HAS_SCAPY, VALUES, collect_protocol_warnings, mimic, skip_unless_pinned
from tests.protocols.link._captures import RebuildMixin

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'


def eap(code: int, identifier: int, type_: 'int | None' = None, data: bytes = b'',
        length: 'int | None' = None, trailer: bytes = b'') -> bytes:
    """An EAP packet: its Type and data, its Length theirs by default, then ``trailer``."""
    body = (b'' if type_ is None else bytes((type_,))) + data
    return bytes((code, identifier)) + struct.pack('!H', 4 + len(body) if length is None else length) \
        + body + trailer


#: An Identity Response for ``alice`` (RFC 3748 section 5.1).
IDENTITY = eap(2, 1, 1, b'alice')

#: An MD5-Challenge Request: a 16-octet challenge, then the name ``srv``.
MD5 = eap(1, 2, 4, b'\x10' + bytes(range(16)) + b'srv')

#: An Expanded Nak Response desiring OTP and type 6 of the MIT (section 5.3.2).
EXPANDED_NAK = eap(2, 3, 254, bytes.fromhex('000000' '00000003' 'fe000000' '00000005' 'fe000014' '00000006'))

#: A packet breaking each rule, the warning its parse gives, and what each engine does
#: with it: ``warn`` as unset, ``accept`` read and built silently, ``refuse`` refused on a
#: parse and warned of on a rebuild, and ``flag`` warned of on all three and built.
RULES = (
    ('success Length 2', eap(3, 1, length=2), 'invalid length: 2',
     {'wireshark': 'warn', 'scapy': 'accept'}),
    ('request Length 2', eap(1, 1, length=2), 'invalid length: 2',
     {'wireshark': 'refuse', 'scapy': 'refuse'}),
    ('request Length 2, an octet past', eap(1, 1, length=2, trailer=b'\x01'), 'invalid length: 2',
     {'wireshark': 'warn', 'scapy': 'accept'}),
    ('initiate Length 2', eap(5, 1, length=2), 'invalid length: 2',
     {'wireshark': 'warn', 'scapy': 'refuse'}),
    ('request with no Type', eap(1, 1), '<Code.Request: 1> has no Type',
     {'wireshark': 'refuse', 'scapy': 'refuse'}),
    ('response with no Type, an octet past', eap(2, 1, trailer=b'\x01'), '<Code.Response: 2> has no Type',
     {'wireshark': 'accept', 'scapy': 'accept'}),
    ('success with data', eap(3, 1, data=b'\xaa\xbb'), '<Code.Success: 3> carries 2 octet(s) of data',
     {'wireshark': 'accept', 'scapy': 'accept'}),
    ('nak in a request', eap(1, 1, 3, b'\x04'), 'a Nak in a Request',
     {'wireshark': 'accept', 'scapy': 'accept'}),
    ('expanded nak in a request', eap(1, 1, 254, bytes.fromhex('00000000000003' 'fe00000000000004')),
     'a Nak in a Request', {'wireshark': 'accept', 'scapy': 'accept'}),
    ('nak desiring none', eap(2, 1, 3), "[Type 3] invalid desired types: b''",
     {'wireshark': 'accept', 'scapy': 'accept'}),
    ('nak desiring Type 2', eap(2, 1, 3, b'\x04\x02'), r"[Type 3] invalid desired types: b'\x04\x02'",
     {'wireshark': 'accept', 'scapy': 'accept'}),
    ('expanded nak desiring none', eap(2, 1, 254, bytes.fromhex('00000000000003')),
     "[Type 254] invalid Expanded Nak types: b''", {'wireshark': 'accept', 'scapy': 'accept'}),
    ('expanded nak desiring IETF Type 1', eap(2, 1, 254, bytes.fromhex('00000000000003' 'fe00000000000001')),
     r"[Type 254] invalid Expanded Nak types: b'\xfe\x00\x00\x00\x00\x00\x00\x01'",
     {'wireshark': 'accept', 'scapy': 'accept'}),
    ('identity response null-terminated', eap(2, 1, 1, b'bob\x00'), r"[Type 1] null-terminated text: b'bob\x00'",
     {'wireshark': 'warn', 'scapy': 'accept'}),
    ('notification request null-terminated', eap(1, 1, 2, b'hi\x00'),
     r"[Type 2] null-terminated text: b'hi\x00'", {'wireshark': 'accept', 'scapy': 'accept'}),
    ('otp response null-terminated', eap(2, 1, 5, b'ab\x00'), r"[Type 5] null-terminated text: b'ab\x00'",
     {'wireshark': 'accept', 'scapy': 'accept'}),
    ('gtc request null-terminated', eap(1, 1, 6, b'pw\x00'), r"[Type 6] null-terminated text: b'pw\x00'",
     {'wireshark': 'accept', 'scapy': 'accept'}),
    ('notification request with no message', eap(1, 1, 2), '[Type 2] no message',
     {'wireshark': 'accept', 'scapy': 'accept'}),
    ('gtc request with no message', eap(1, 1, 6), '[Type 6] no message',
     {'wireshark': 'accept', 'scapy': 'accept'}),
    ('notification response with data', eap(2, 1, 2, b'ok'), "[Type 2] data in a Response: b'ok'",
     {'wireshark': 'accept', 'scapy': 'accept'}),
    ('notification request not UTF-8', eap(1, 1, 2, b'\xff\xfe'), r"[Type 2] message not UTF-8: b'\xff\xfe'",
     {'wireshark': 'accept', 'scapy': 'accept'}),
    ('identity request not UTF-8 before its null', eap(1, 1, 1, b'\xff\x00x'),
     r"[Type 1] message not UTF-8: b'\xff'", {'wireshark': 'warn', 'scapy': 'accept'}),
    ('identity response not ASCII', eap(2, 1, 1, 'josé'.encode()),
     r"[Type 1] identity not printable ASCII: b'jos\xc3\xa9'", {'wireshark': 'flag', None: 'accept',
                                                               'dpkt': 'accept', 'scapy': 'accept'}),
    ('identity request with a null', eap(1, 1, 1, b'\x00networkid=x'),
     r"[Type 1] identity not printable ASCII: b'\x00networkid=x'",
     {'wireshark': 'flag', None: 'accept', 'dpkt': 'accept', 'scapy': 'accept'}),
    ('identity response an Encrypted IMSI', eap(2, 1, 1, b'\x00AbC123==,CertificateSerialNumber=12'), '',
     {'wireshark': 'accept', None: 'accept', 'dpkt': 'accept', 'scapy': 'accept'}),
    ('identity request an Encrypted IMSI in lower case',
     eap(1, 1, 1, b'\x00AbC123==,certificateserialnumber=,@realm'), '',
     {'wireshark': 'accept', None: 'accept', 'dpkt': 'accept', 'scapy': 'accept'}),
    ('identity response a short certificate token', eap(2, 1, 1, b'\x00AbC123==,CertificateSerial=12'),
     r"[Type 1] identity not printable ASCII: b'\x00AbC123==,CertificateSerial=12'",
     {'wireshark': 'flag', None: 'accept', 'dpkt': 'accept', 'scapy': 'accept'}),
    ('identity response a certificate token not second', eap(2, 1, 1, b'\x00AbC,x,CertificateSerialNumber=12'),
     r"[Type 1] identity not printable ASCII: b'\x00AbC,x,CertificateSerialNumber=12'",
     {'wireshark': 'flag', None: 'accept', 'dpkt': 'accept', 'scapy': 'accept'}),
    ('identity response not printable past its null', eap(2, 1, 1, b'\x00AbC\x7f,CertificateSerialNumber=12'),
     r"[Type 1] identity not printable ASCII: b'\x00AbC\x7f,CertificateSerialNumber=12'",
     {'wireshark': 'flag', None: 'accept', 'dpkt': 'accept', 'scapy': 'accept'}),
    ('identity response a certificate token with no null', eap(2, 1, 1, b'\x01AbC,CertificateSerialNumber=12'),
     r"[Type 1] identity not printable ASCII: b'\x01AbC,CertificateSerialNumber=12'",
     {'wireshark': 'flag', None: 'accept', 'dpkt': 'accept', 'scapy': 'accept'}),
)


class TestEAP(RebuildMixin, unittest.TestCase):
    """Pin the EAP layer: parse against RFC 3748, build, and bind."""

    def _parse(self, data: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.link.eap.protocol import EAP
        return EAP(data, len(data))

    ##########################################################################
    # The packet.
    ##########################################################################

    def test_a_response_reads_its_type_and_data(self) -> None:
        from pcapkit.const.eap.code import Code
        from pcapkit.const.eap.method_type import MethodType

        packet = self._parse(IDENTITY)
        info = packet.info
        self.assertEqual((info.code, info.identifier, info.length, info.type), (Code.Response, 1, 10,
                                                                                MethodType.Identity))
        self.assertEqual(info.data.text, 'alice')
        self.assertNotIn('trailer', info)
        self.assertEqual((packet.name, packet.alias, packet.length, packet.code),
                         ('Extensible Authentication Protocol', 'EAP', 10, Code.Response))
        self.assertEqual(type(packet.payload).__name__, 'NoPayload')
        self._assert_rebuilds(packet)

    def test_success_and_failure_carry_no_type(self) -> None:
        for code in (3, 4):
            with self.subTest(code=code):
                packet = self._parse(eap(code, 7))
                self.assertIsNone(packet.info.type)
                self.assertEqual((packet.info.data, packet.length), (b'', 4))
                self._assert_rebuilds(packet)

    def test_other_codes_keep_their_data_as_octets(self) -> None:
        """Initiate and Finish (RFC 6696) and an unassigned Code have no Type field."""
        for code in (5, 6, 7, 0):
            with self.subTest(code=code), collect_protocol_warnings() as messages:
                packet = self._parse(eap(code, 1, data=b'\x01\x02'))
                self.assertIsNone(packet.info.type)
                self.assertEqual(packet.info.data, b'\x01\x02')
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

    def test_octets_past_the_length_are_its_trailer(self) -> None:
        """Octets outside the Length are padding (RFC 3748 section 4.1), and rebuild."""
        for packet, padding in ((IDENTITY, bytes(6)), (eap(3, 1), b'\x01\x02')):
            with self.subTest(code=packet[0]):
                layer = self._parse(packet + padding)
                self.assertEqual(layer.info.trailer, padding)
                self.assertEqual(layer.length, len(packet))
                self._assert_rebuilds(layer)

    def test_every_cut_rebuilds_as_captured(self) -> None:
        for packet in (IDENTITY, MD5, EXPANDED_NAK, eap(3, 1), IDENTITY + bytes(2)):
            for size in range(1, len(packet) + 1):
                with self.subTest(packet=packet.hex(), size=size), warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    self._assert_rebuilds(self._parse(packet[:size]))

    def test_a_cut_warns_of_no_rule(self) -> None:
        """A cut leaves the Length, the Type and the Type-Data as zeros it did not read."""
        for packet in (IDENTITY[:3], IDENTITY[:4], IDENTITY[:8], eap(2, 1, 2, b'hi', length=9)):
            with self.subTest(packet=packet.hex()), collect_protocol_warnings() as messages:
                self._parse(packet)
            self.assertEqual(messages, [])

    def test_a_cut_record_waives_the_length_check_of_a_rebuild(self) -> None:
        """A data model holding a cut's record builds the octets captured, short of its Length (#3890)."""
        from pcapkit.protocols.link.eap.protocol import EAP
        from pcapkit.utilities.exceptions import ProtocolError

        fields = {'code': 2, 'identifier': 1, 'length': 10, 'type': 1, 'data': b'al'}
        self.assertEqual(EAP.from_data({**fields, '__short_read__': ('data', 2)}).data, IDENTITY[:7])
        with self.assertRaisesRegex(ProtocolError, r'^EAP: length 10 is not the 7 octet\(s\) of the packet$'):
            EAP.from_data(fields)

    ##########################################################################
    # Type-Data.
    ##########################################################################

    def test_text_types_read_as_text(self) -> None:
        from pcapkit.protocols.link.eap.data import Text

        for code, type_, data in ((1, 1, b''), (1, 1, b'hello\x00networkid=x'), (2, 1, b''), (1, 2, b'note'),
                                  (2, 2, b''), (1, 5, b'otp-49 ke1234'), (2, 5, b'six words'),
                                  (1, 6, b'PIN?'), (2, 6, 'pässwörd'.encode())):
            with self.subTest(code=code, type=type_, data=data), collect_protocol_warnings() as messages:
                packet = self._parse(eap(code, 1, type_, data))
                self.assertEqual(packet.info.data, Text(text=data.decode()))
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

    def test_text_not_utf8_is_kept_as_octets(self) -> None:
        packet = self._parse(eap(2, 1, 6, b'\xff\xfe'))
        self.assertEqual(packet.info.data, b'\xff\xfe')
        self._assert_rebuilds(packet)

    def test_a_legacy_nak_reads_its_types(self) -> None:
        from pcapkit.const.eap.method_type import MethodType

        packet = self._parse(eap(2, 1, 3, b'\x00\x04\xfe\xff'))
        self.assertEqual(packet.info.data.types, (MethodType.Reserved_0, MethodType.MD5_Challenge,
                                                  MethodType.Reserved_for_the_Expanded_Type,
                                                  MethodType.Experimental))
        self._assert_rebuilds(packet)

    def test_an_md5_challenge_reads_its_value_and_name(self) -> None:
        packet = self._parse(MD5)
        data = packet.info.data
        self.assertEqual((data.value_size, data.value, data.name), (16, bytes(range(16)), b'srv'))
        self._assert_rebuilds(packet)
        for octets in (b'', b'\x05abc'):
            with self.subTest(data=octets):
                layer = self._parse(eap(1, 2, 4, octets))
                self.assertEqual(layer.info.data, octets)
                self._assert_rebuilds(layer)

    def test_an_expanded_type_reads_its_vendor(self) -> None:
        from pcapkit.const.eap.method_type import MethodType

        packet = self._parse(eap(1, 1, 254, bytes.fromhex('000000' '00000005') + b'chal'))
        self.assertEqual((packet.info.data.vendor_id, packet.info.data.vendor_type, packet.info.data.vendor_data),
                         (0, MethodType.One_Time_Password, b'chal'))
        self._assert_rebuilds(packet)
        packet = self._parse(eap(1, 1, 254, bytes.fromhex('00372a' '00000001') + b'\x10\x4a'))
        self.assertEqual((packet.info.data.vendor_id, packet.info.data.vendor_type), (0x372A, 1))
        self._assert_rebuilds(packet)

    def test_an_expanded_nak_reads_its_types(self) -> None:
        from pcapkit.const.eap.method_type import MethodType

        packet = self._parse(EXPANDED_NAK)
        self.assertEqual([(each.vendor_id, each.vendor_type) for each in packet.info.data.types],
                         [(0, MethodType.One_Time_Password), (20, 6)])
        self._assert_rebuilds(packet)

    def test_an_expanded_type_its_decoder_refuses_is_kept_as_octets(self) -> None:
        """Short of its Vendor-Id and Vendor-Type, or an Expanded Nak of other than whole Types."""
        for octets in (b'\x00\x00', bytes.fromhex('00000000000003' 'fe000000'),
                       bytes.fromhex('00000000000003' '0100000000000004')):
            with self.subTest(data=octets.hex()), collect_protocol_warnings() as messages:
                packet = self._parse(eap(2, 1, 254, octets))
                self.assertEqual(packet.info.data, octets)
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

    def test_another_type_is_kept_as_octets(self) -> None:
        packet = self._parse(eap(2, 1, 13, b'\x80\x00\x00\x00\x05abcde'))
        self.assertEqual(packet.info.data, b'\x80\x00\x00\x00\x05abcde')
        self._assert_rebuilds(packet)

    def test_a_registered_type_data_decoder_reads_and_builds(self) -> None:
        from pcapkit.const.eap.method_type import MethodType
        from pcapkit.foundation.registry.protocols.link import register_eap_type
        from pcapkit.protocols.link.eap.data import Text
        from pcapkit.protocols.link.eap.protocol import EAP
        from pcapkit.utilities.exceptions import ProtocolError, RegistryError
        from pcapkit.utilities.warnings import RegistryWarning

        def parser(type_, data):  # type: ignore[no-untyped-def]
            return Text(text=data[::-1].decode())

        def constructor(type_, data):  # type: ignore[no-untyped-def]
            return data['text'][::-1].encode()

        type_ = MethodType.EAP_TLS
        self.assertNotIn(type_, EAP.__type__)
        try:
            register_eap_type(type_, (parser, constructor))
            packet = self._parse(eap(1, 1, 13, b'cba'))
            self.assertEqual(packet.info.data, Text(text='abc'))
            self.assertEqual(EAP.from_fields(type=13, data={'text': 'abc'}).data, eap(1, 0, 13, b'cba'))
            self._assert_rebuilds(packet)
            with self.assertWarns(RegistryWarning):
                EAP.register_type(type_, 'text')
            EAP.register_type(type_, 'text')
        finally:
            EAP.__type__.pop(type_, None)

        # A name with no methods is refused, and one already in the registry fails its lookup.
        with self.assertRaisesRegex(RegistryError, r'parser function'):
            register_eap_type(type_, 'bogus')
        with self.assertRaises(RegistryError):
            register_eap_type(13, 'text')
        try:
            EAP.__type__[type_] = 'bogus'
            with self.assertRaisesRegex(ProtocolError, r"^EAP: no Type-Data methods named 'bogus'$"):
                EAP.from_fields(type=type_, data={'text': 'abc'})
        finally:
            EAP.__type__.pop(type_, None)

        # A shipped decoder is overridden, then restored by its name.
        try:
            with self.assertWarns(RegistryWarning):
                register_eap_type(MethodType.Identity, (parser, constructor))
            self.assertEqual(self._parse(IDENTITY).info.data, Text(text='ecila'))
            with self.assertWarns(RegistryWarning):
                register_eap_type(MethodType.Identity, 'text')
            self.assertEqual(self._parse(IDENTITY).info.data, Text(text='alice'))
        finally:
            EAP.__type__[MethodType.Identity] = 'text'

    ##########################################################################
    # Rules.
    ##########################################################################

    def test_each_rule_under_each_mimic(self) -> None:
        from pcapkit.protocols.link.eap.protocol import EAP
        from pcapkit.utilities.exceptions import ProtocolError

        for label, packet, message, engines in RULES:
            for value in VALUES:
                outcome = engines.get(value, 'warn')
                expected = [] if outcome == 'accept' else [f'EAP: {message}']
                with self.subTest(case=label, mimic=value), mimic(value):
                    if outcome == 'refuse':
                        with self.assertRaises(ProtocolError) as context:
                            self._parse(packet)
                        self.assertEqual(str(context.exception), f'EAP: {message}')
                        layer = self._parse_unset(packet)
                    else:
                        with collect_protocol_warnings() as parsed:
                            layer = self._parse(packet)
                        self.assertEqual(parsed, expected)
                    with collect_protocol_warnings() as rebuilt:
                        again = EAP.from_data(layer.info)
                    self.assertEqual(again.data, packet)
                    self.assertEqual(rebuilt, [] if outcome == 'accept' else [f'EAP: {message}'])
                    # NOTE: ``from_data`` hands on the trailer, which ``_make_data`` leaves to it (#4323).
                    fields = {**EAP._make_data(layer.info), 'trailer': layer.info.get('trailer', b'')}  # pylint: disable=protected-access
                    if outcome in ('accept', 'flag'):
                        with collect_protocol_warnings() as made:
                            self.assertEqual(EAP.from_fields(**fields).data, packet)
                        self.assertEqual(made, expected)
                    else:
                        with self.assertRaisesRegex(ProtocolError, '^EAP: '):
                            EAP.from_fields(**fields)

    def _parse_unset(self, data: bytes):  # type: ignore[no-untyped-def]
        with mimic(None), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            return self._parse(data)

    def test_a_refused_packet_is_quiet_under_eapol(self) -> None:
        """Refused under ``wireshark``, a Request with no Type is EAPOL's body as Raw (#2588)."""
        from pcapkit.protocols.link.eapol.protocol import EAPOL

        body = eap(1, 1)
        pdu = bytes.fromhex('0300') + struct.pack('!H', len(body)) + body
        with mimic('wireshark'), self.assertNoLogs('pcapkit', level='DEBUG'), \
                collect_protocol_warnings() as messages:
            eapol = EAPOL(pdu, len(pdu))
        self.assertEqual(messages, [])
        self.assertEqual(type(eapol.payload).__name__, 'Raw')
        self.assertEqual(eapol.payload.data, body)

    ##########################################################################
    # Construction.
    ##########################################################################

    def test_make_round_trips(self) -> None:
        from pcapkit.const.eap.code import Code
        from pcapkit.const.eap.method_type import MethodType
        from pcapkit.protocols.link.eap.protocol import EAP

        cases = (
            (EAP.from_fields(code=Code.Response, identifier=1, data={'text': 'alice'}), IDENTITY),
            (EAP.from_fields(identifier=2, type=MethodType.MD5_Challenge,
                             data={'value': bytes(range(16)), 'name': b'srv'}), MD5),
            (EAP.from_fields(code=2, identifier=3, type=254,
                             data={'types': [{'vendor_id': 0, 'vendor_type': 5},
                                             {'vendor_id': 20, 'vendor_type': 6}]}), EXPANDED_NAK),
            (EAP.from_fields(code=2, identifier=1, type=3, data={'types': [MethodType.MD5_Challenge, 0]}),
             eap(2, 1, 3, b'\x04\x00')),
            (EAP.from_fields(code=1, type=254, data={'vendor_id': 0x372A, 'vendor_type': 1, 'vendor_data': b'x'}),
             eap(1, 0, 254, bytes.fromhex('00372a00000001') + b'x')),
            (EAP.from_fields(code=4, identifier=9, type=None), eap(4, 9)),
            (EAP.from_fields(code=2, type=13, data=b'\x00'), eap(2, 0, 13, b'\x00')),
            (EAP.from_fields(code=1, type=13, data={}), eap(1, 0, 13)),
            (EAP.from_fields(code=2, type=1, total_length=10, data=b'alice', trailer=b'\x00\x00'),
             eap(2, 0, 1, b'alice', trailer=b'\x00\x00')),
        )
        for made, octets in cases:
            with self.subTest(octets=octets.hex()):
                self.assertEqual(made.data, octets)
                self.assertEqual(bytes(EAP.from_data(self._parse(made.data).info)), octets)

    def test_make_refuses_what_would_not_read_back(self) -> None:
        from pcapkit.protocols.link.eap.protocol import EAP
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        cases = (
            ({'code': 'Request'}, r'invalid code'),
            ({'code': 256}, r'invalid code'),
            ({'identifier': 256}, r'invalid identifier'),
            ({'type': 'Identity'}, r'invalid type'),
            ({'code': 3}, r'^EAP: <Code.Success: 3> carries no Type$'),
            ({'code': 3, 'type': None, 'data': {'text': 'x'}}, r'invalid data: must be the octets'),
            ({'code': 1, 'type': None, 'data': b'\x01'}, r'^EAP: data given with no Type$'),
            ({'data': {'text': b'x'}}, r"invalid text: b'x'"),
            ({'type': 3, 'data': {'types': [256]}}, r'invalid \[Type 3\] type'),
            ({'type': 4, 'data': {'value': 'x'}}, r'invalid value or name'),
            ({'type': 4, 'data': {'value': b'ab', 'value_size': 3}}, r"value size 3 is not its value's 2$"),
            ({'type': 254, 'data': {'vendor_id': 0, 'vendor_type': 3}}, r'is the Expanded Nak; give its types$'),
            ({'type': 254, 'data': {'vendor_id': 1 << 24}}, r'invalid \[Type 254\] vendor ID'),
            ({'type': 254, 'data': {'vendor_data': 'x'}}, r"invalid vendor data: 'x'"),
            ({'type': 254, 'data': {'types': [1]}}, r'invalid Expanded Nak type: 1$'),
            ({'type': 13, 'data': {'x': 1}}, r'no constructor for Type'),
            ({'data': b'ab', 'total_length': 8}, r'length 8 is not the 7 octet\(s\) of the packet$'),
        )
        for kwargs, message in cases:
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ProtocolError, message):
                EAP.from_fields(**kwargs)
        with self.assertRaises(UnexpectedKeyword):
            EAP.from_fields(data={'text': 'x', 'name': b''})

    ##########################################################################
    # Bindings.
    ##########################################################################

    def test_indexed_by_its_eapol_packet_type(self) -> None:
        from pcapkit.const.eapol.packet_type import PacketType
        from pcapkit.protocols.link.eap.protocol import EAP
        from pcapkit.protocols.link.eapol.protocol import EAPOL

        self.assertIs(EAP.index_member(), PacketType.EAPOL_EAP)
        self.assertIs(EAPOL._lookup_next_layer(EAPOL.__proto__, PacketType.EAPOL_EAP), EAP)


@unittest.skipUnless(HAS_SCAPY, 'Scapy is not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy 2.8.0 reads each rule's packet as the ``scapy`` rows have it: refused as ``Raw``, or read."""

    def setUp(self) -> None:
        from scapy import VERSION

        skip_unless_pinned(self, 'scapy', VERSION)

    def test_scapy_reads_or_refuses_each_rule(self) -> None:
        from scapy.layers.eap import EAP, EAPOL
        from scapy.packet import Raw

        for label, packet, _, engines in RULES:
            with self.subTest(case=label):
                layer = EAPOL(b'\x02\x00' + struct.pack('!H', len(packet)) + packet).payload
                refused = engines.get('scapy') == 'refuse'
                self.assertIsInstance(layer, Raw if refused else EAP)
                if not refused:
                    self.assertEqual(bytes(layer)[:4], packet[:4])


if __name__ == '__main__':
    unittest.main()
