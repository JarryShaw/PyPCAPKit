# -*- coding: utf-8 -*-
"""NTP over UDP port 123 (#2968).

The ``NTP`` base gives the member the Mode names on a parse, and the one whose data
model it is given in ``from_data``, and refuses fields, as DHCP's does (#2574):
``NTPMessage`` for an NTPv2, NTPv3 or NTPv4 message (RFC 1119; RFC 1305; RFC 5905,
section 7.3), with NTPv4's extension fields and MAC (RFC 7822, section 3), and
``NTPControl`` for a control message (RFC 9327, section 2). Each reads and rebuilds
byte for byte, and builds itself from its fields. Every other Version Number, and
Mode 7, are refused, and on UDP port 123 kept as ``Raw``. A message breaking a format
or value rule warns on a parse and is refused on a construction, unless
``PCAPKIT_MIMIC`` names an engine that reads it silently; under ``wireshark`` and
``scapy`` the octets after the header split as that engine splits them.

"""
from __future__ import annotations

import io
import ipaddress
import struct
import unittest
from typing import TYPE_CHECKING, NamedTuple

from tests._support import VALUES, collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: An NTPv4 server message at stratum 2: Poll 10, Precision -20, a Root Delay of
#: 2**-8 seconds, a Root Dispersion of 2**-7, the Reference ID 10.0.0.1, and its
#: four timestamps.
SERVER = bytes.fromhex('24020aec' '00000100' '00000200' '0a000001'
                       'e7a1b2c000000000' 'e7a1b2c380000000' 'e7a1b2c380001000' 'e7a1b2c380002000')

#: The ``make()`` keywords building :data:`SERVER`.
SERVER_FIELDS = {
    'mode': 4, 'stratum': 2, 'poll': 10, 'precision': -20, 'root_delay': 2 ** -8,
    'root_dispersion': 2 ** -7, 'reference_id': b'\x0a\x00\x00\x01',
    'reference_timestamp': 0xe7a1b2c0_00000000, 'origin_timestamp': 0xe7a1b2c3_80000000,
    'receive_timestamp': 0xe7a1b2c3_80001000, 'transmit_timestamp': 0xe7a1b2c3_80002000,
}  # type: dict[str, Any]

#: An NTPv4 client request: Mode 3, Poll 6, Precision -20, and a Transmit Timestamp.
REQUEST = bytes.fromhex('230006ec') + bytes(36) + bytes.fromhex('e7a1b2c3' '00000000')

#: A MAC of Key Identifier 1 and an MD5 digest (RFC 5905, section 7.3).
MAC = bytes.fromhex('00000001') + bytes(16)

#: A 16-octet Unique Identifier extension field (RFC 5906, RFC 7822).
UNIQUE = bytes.fromhex('01040010') + bytes(range(12))

#: A 28-octet NTS Cookie extension field (RFC 8915, section 5.4).
COOKIE = bytes.fromhex('0204001c') + bytes(24)

#: An NTPv2 Read Variables control message of Sequence Number 1 carrying five
#: octets of data, as ``ntpq`` sends one.
CONTROL = bytes.fromhex('16020001' '00000000' '00000005') + b'hello'

#: The ``make()`` keywords building :data:`CONTROL`.
CONTROL_FIELDS = {'version': 2, 'mode': 6, 'opcode': 2, 'sequence': 1, 'data': b'hello'}  # type: dict[str, Any]


def message(first: int, stratum: int = 2, reference_id: bytes = SERVER[12:16]) -> bytes:
    """:data:`SERVER` with its first octet, Stratum and Reference ID replaced."""
    return bytes([first, stratum]) + SERVER[2:12] + reference_id + SERVER[16:]


def member(raw: 'bytes') -> 'Any':
    """The member the first octet of ``raw`` names."""
    from pcapkit.protocols.application.ntp_control.protocol import NTPControl
    from pcapkit.protocols.application.ntp_message.protocol import NTPMessage

    return NTPControl if raw[0] & 0b111 == 6 else NTPMessage


class NTPTestCase(unittest.TestCase):
    """Shared assertions."""

    def assertRoundTrip(self, raw: 'bytes') -> 'Any':  # pylint: disable=invalid-name
        """Parse ``raw`` quietly through the base and its member, check each rebuilds, and return the layer."""
        from pcapkit.protocols.application.ntp.protocol import NTP
        from pcapkit.utilities.exceptions import ProtocolError

        klass = member(raw)
        with collect_protocol_warnings() as messages:
            ntp = NTP(raw)
            self.assertIs(type(ntp), klass)
            self.assertEqual(klass(raw).info, ntp.info)
            for builder, data in ((NTP, ntp.info), (klass, ntp.info), (klass, ntp.info.to_dict())):
                rebuilt = builder.from_data(data)
                self.assertIs(type(rebuilt), klass)
                self.assertEqual((rebuilt.data, rebuilt.info), (raw, ntp.info))
            # no key picks the member, so the base refuses a dict (#2628)
            with self.assertRaisesRegex(ProtocolError, r'^NTP: invalid data: '):
                NTP.from_data(ntp.info.to_dict())
        self.assertEqual(messages, [])
        self.assertEqual((ntp.data, ntp.length), (raw, len(raw)))
        return ntp

    def assertMakes(self, raw: 'bytes', **fields: 'Any') -> 'None':  # pylint: disable=invalid-name
        """Check ``fields`` make ``raw`` through its member, which builds itself."""
        klass = member(raw)
        for build in (klass.from_fields, klass):
            with self.subTest(fields=fields, build=build):
                made = build(**fields)
                self.assertIs(type(made), klass)
                self.assertEqual(made.data.hex(), raw.hex())
                self.assertEqual(made.info, self.assertRoundTrip(raw).info)

    def assertRefuses(self, message: 'str', klass: 'Optional[Any]' = None,  # pylint: disable=invalid-name
                      **fields: 'Any') -> 'None':
        """Check ``fields`` make nothing through ``klass``, ``NTPMessage`` by default, with ``message``."""
        from pcapkit.protocols.application.ntp_message.protocol import NTPMessage
        from pcapkit.utilities.exceptions import ProtocolError

        with self.subTest(fields=fields), self.assertRaisesRegex(ProtocolError, message):
            (klass or NTPMessage).from_fields(**fields)

    def assertRefused(self, raw: 'bytes', message: 'str') -> 'None':  # pylint: disable=invalid-name
        """Check ``raw`` parses as nothing, with ``message``."""
        from pcapkit.protocols.application.ntp.protocol import NTP
        from pcapkit.utilities.exceptions import ProtocolError

        with self.subTest(raw=raw[:16]), self.assertRaisesRegex(ProtocolError, message):
            NTP(raw)


class NTPFamilyTests(NTPTestCase):
    """The base gives the member the octets' Mode or the data model names, and refuses fields (#2574, #3107)."""

    def test_octets_give_the_member_their_mode(self) -> None:
        from pcapkit.protocols.application.ntp.protocol import NTP
        from pcapkit.protocols.application.ntp_control.protocol import NTPControl
        from pcapkit.protocols.application.ntp_message.protocol import NTPMessage

        for raw, klass in ((SERVER, NTPMessage), (REQUEST, NTPMessage), (bytes([0x20]) + SERVER[1:], NTPMessage),
                           (CONTROL, NTPControl)):
            for source in (raw, io.BytesIO(raw)):
                with self.subTest(raw=raw[:1], source=type(source)), collect_protocol_warnings():
                    ntp = NTP(source)
                    self.assertIs(type(ntp), klass)
                    self.assertEqual(ntp.data, raw)
        for raw, error in ((b'', r'^NTP: an empty packet names no member$'),
                           (bytes([0x27]) + SERVER[1:], r'^NTP: unsupported mode: 7, reserved for private use$')):
            self.assertRefused(raw, error)
        with self.assertRaises(TypeError):
            NTP(None)

    def test_fields_through_the_base_are_refused(self) -> None:
        """No field picks a member, not even ``mode`` (#2574), so each member builds itself."""
        from pcapkit.const.ntp.mode import Mode
        from pcapkit.protocols.application.ntp.protocol import NTP
        from pcapkit.utilities.exceptions import ProtocolError

        for fields in ({}, {'mode': 3}, {'mode': Mode.Server}, {'mode': 6}, {'mode': Mode.NTP_Control_Message},
                       {'mode': 7}, {'stratum': 1}, {'opcode': 2}, {'mode': 6, 'stratum': 1}, {'version': 4}):
            for build in (NTP.from_fields, NTP):
                with self.subTest(fields=fields, build=build), self.assertRaisesRegex(
                        ProtocolError, r'^NTP: no member to build with; build NTPMessage or NTPControl$'):
                    build(**fields)

    def test_a_member_takes_only_its_own_mode(self) -> None:
        from pcapkit.protocols.application.ntp_control.protocol import NTPControl
        from pcapkit.protocols.application.ntp_message.protocol import NTPMessage
        from pcapkit.utilities.exceptions import ProtocolError

        for klass, fields, error in (
                (NTPMessage, {'mode': 6}, r'^NTPv4: invalid format: Mode 6 makes it a control message$'),
                (NTPMessage, {'mode': 7}, r'^NTPv4: unsupported mode: 7, reserved for private use$'),
                (NTPMessage, {'mode': True}, r'^NTPv4: invalid mode: True$'),
                (NTPControl, {'mode': 4}, r'^NTP Control Message: invalid mode: 4, not the 6 of a control message$'),
                (NTPControl, {'mode': 7}, r'^NTP Control Message: invalid mode: 7, ')):
            for build in (klass.from_fields, klass):
                with self.subTest(klass=klass, fields=fields), self.assertRaisesRegex(ProtocolError, error):
                    build(**fields)
        for klass, raw, error in (
                (NTPMessage, CONTROL, r'^NTP: invalid format: Mode 6 makes it a control message$'),
                (NTPMessage, bytes([0x27]) + SERVER[1:], r'^NTP: unsupported mode: 7, reserved for private use$'),
                (NTPControl, SERVER, r'^NTP Control Message: invalid mode: 4, not the 6 of a control message$'),
                (NTPControl, bytes([0x0e]) + CONTROL[1:], r'^NTP Control Message: unsupported version: 1$')):
            with self.subTest(klass=klass, raw=raw[:1]), self.assertRaisesRegex(ProtocolError, error):
                klass(raw)

    def test_from_data_reads_the_data_model(self) -> None:
        """The data model's class names the member, and no key does (#2628)."""
        from pcapkit.protocols.application.ntp.protocol import NTP
        from pcapkit.protocols.application.ntp_control.protocol import NTPControl
        from pcapkit.protocols.application.ntp_message.protocol import NTPMessage
        from pcapkit.utilities.exceptions import ProtocolError

        for raw, klass in ((SERVER, NTPMessage), (CONTROL, NTPControl)):
            with self.subTest(klass=klass):
                rebuilt = NTP.from_data(NTP(raw).info)
                self.assertEqual((type(rebuilt), rebuilt.data), (klass, raw))
        for data in (NTP(SERVER).info.to_dict(), NTP(CONTROL).info.to_dict(), {}, {'mode': 3}, None, 5, b'\x24'):
            with self.subTest(data=type(data)), self.assertRaisesRegex(
                    ProtocolError, r'^NTP: invalid data: must be a data model of NTPMessage or NTPControl$'):
                NTP.from_data(data)

    def test_a_subclass_is_constructed_as_itself(self) -> None:
        from pcapkit.protocols.application.ntp_message.data import NTPMessage as Data_NTPMessage
        from pcapkit.protocols.application.ntp_message.protocol import NTPMessage
        from pcapkit.protocols.application.ntp_message.schema import NTPMessage as Schema_NTPMessage
        from pcapkit.utilities.exceptions import ProtocolError

        class Subclass(NTPMessage, schema=Schema_NTPMessage, data=Data_NTPMessage):
            """A member's subclass."""

        self.assertIs(type(Subclass(SERVER)), Subclass)
        self.assertIs(type(Subclass.from_fields(**SERVER_FIELDS)), Subclass)
        self.assertIs(type(Subclass.from_data(Subclass(SERVER).info)), Subclass)
        with self.assertRaisesRegex(ProtocolError, r'^NTPv4: invalid format: Mode 6 makes it a control message$'):
            Subclass.from_fields(mode=6)

    def test_selectors(self) -> None:
        # 'NTP' selects both members; each member's name its own (#2438)
        from pcapkit.protocols.transport.udp.protocol import UDP

        for payload, selected in ((SERVER, {'NTP': True, 'NTPMessage': True, 'NTPControl': False}),
                                  (CONTROL, {'NTP': True, 'NTPMessage': False, 'NTPControl': True})):
            udp = UDP(struct.pack('!HHHH', 40000, 123, 8 + len(payload), 0) + payload)
            for name, expected in selected.items():
                with self.subTest(payload=payload[:1], name=name):
                    self.assertIs(name in udp, expected)


class NTPMessageTests(NTPTestCase):
    """An NTP message of each version (RFC 5905, section 7.3; RFC 1305, appendix A)."""

    def test_server(self) -> None:
        from pcapkit.const.ntp.leap_indicator import LeapIndicator
        from pcapkit.const.ntp.mode import Mode
        from pcapkit.corekit.ntp_timestamp import NTPTimestamp

        ntp = self.assertRoundTrip(SERVER)
        self.assertEqual((ntp.alias, ntp.length), ('NTPv4', 48))
        self.assertEqual({key: ntp.info[key] for key in ntp.info if key != 'packet'}, {
            'leap': LeapIndicator.No_Warning, 'version': 4, 'mode': Mode.Server, 'stratum': 2,
            'poll': 10, 'precision': -20, 'root_delay': 2 ** -8, 'root_dispersion': 2 ** -7,
            'reference_id': b'\x0a\x00\x00\x01',
            'reference_timestamp': NTPTimestamp(seconds=0xe7a1b2c0, fraction=0),
            'origin_timestamp': NTPTimestamp(seconds=0xe7a1b2c3, fraction=0x80000000),
            'receive_timestamp': NTPTimestamp(seconds=0xe7a1b2c3, fraction=0x80001000),
            'transmit_timestamp': NTPTimestamp(seconds=0xe7a1b2c3, fraction=0x80002000),
            'extension_fields': (),
        })

    def test_versions(self) -> None:
        """NTPv2 and NTPv3 share the header; their Reference ID at stratum 2 is an IPv4 address."""
        for first, alias in ((0x1c, 'NTPv3'), (0x14, 'NTPv2')):
            with self.subTest(alias=alias):
                ntp = self.assertRoundTrip(message(first))
                self.assertEqual((ntp.alias, ntp.info.version, ntp.info.reference_id),
                                 (alias, int(alias[-1]), ipaddress.IPv4Address('10.0.0.1')))
                self.assertNotIn('extension_fields', ntp.info)

    def test_root_delay_and_dispersion_are_signed_before_ntpv4(self) -> None:
        """RFC 1305, appendix A, against RFC 5905, section 6's unsigned short format."""
        raw = SERVER[:4] + bytes.fromhex('ffff8000' '80000000') + SERVER[12:]
        for first, delay, dispersion in ((0x1c, -0.5, -32768.0), (0x24, 65535.5, 32768.0)):
            with self.subTest(version=first >> 3):
                ntp = self.assertRoundTrip(bytes([first]) + raw[1:])
                self.assertEqual((ntp.info.root_delay, ntp.info.root_dispersion), (delay, dispersion))

    def test_reference_id(self) -> None:
        """RFC 5905, sections 7.3 and 7.4; RFC 1305, section 3.2.1."""
        from pcapkit.const.ntp.kiss_code import KissCode
        from pcapkit.const.ntp.reference_id import ReferenceID

        for first, stratum, octets, expected in (
                (0x24, 1, b'GPS\x00', ReferenceID.GPS),
                (0x24, 1, b'GOES', ReferenceID.GOES),
                (0x24, 0, b'RATE', KissCode.RATE),
                (0x24, 0, b'NTSN', KissCode.NTSN),
                (0x1c, 1, b'WWVB', ReferenceID.WWVB),
                (0x24, 1, bytes(4), bytes(4)),
                (0x24, 0, bytes(4), bytes(4)),
                (0x24, 16, b'\xc0\x00\x02\x01', b'\xc0\x00\x02\x01'),
                (0x1c, 3, b'\xc0\x00\x02\x01', ipaddress.IPv4Address('192.0.2.1'))):
            with self.subTest(version=first >> 3, stratum=stratum, octets=octets):
                ntp = self.assertRoundTrip(message(first, stratum, octets))
                self.assertEqual(ntp.info.reference_id, expected)
                self.assertIs(type(ntp.info.reference_id), type(expected))

    def test_an_identifier_no_registry_lists(self) -> None:
        """An NTPv3 stratum 0 identifier (RFC 1305, section 3.2.1), and a kiss code IANA lists not."""
        from pcapkit.const.ntp.kiss_code import KissCode
        from pcapkit.const.ntp.reference_id import ReferenceID

        for first, stratum, octets, klass, name in ((0x1c, 0, b'DCN\x00', ReferenceID, 'DCN'),
                                                    (0x24, 0, b'XFOO', KissCode, 'XFOO')):
            with self.subTest(octets=octets):
                ntp = self.assertRoundTrip(message(first, stratum, octets))
                self.assertIsInstance(ntp.info.reference_id, klass)
                self.assertEqual((ntp.info.reference_id.name, ntp.info.reference_id.value), (name, name))
                self.assertNotIn(name, klass.__members__)

    def test_mac(self) -> None:
        """RFC 5905, section 7.3, a crypto-NAK of section 7.4, and RFC 1305, appendix C."""
        for raw, key_id, digest in ((SERVER + bytes(4), 0, b''),
                                    (SERVER + MAC, 1, bytes(16)),
                                    (SERVER + bytes.fromhex('0000000a') + bytes(range(20)), 10, bytes(range(20))),
                                    (message(0x1c) + bytes.fromhex('00000002') + bytes(8), 2, bytes(8)),
                                    (message(0x1c) + bytes.fromhex('00000002') + bytes(32), 2, bytes(32))):
            with self.subTest(raw=raw[48:]):
                ntp = self.assertRoundTrip(raw)
                self.assertEqual((ntp.info.key_id, ntp.info.digest), (key_id, digest))

    def test_extension_fields(self) -> None:
        """RFC 7822, section 3: extension fields while more than a MAC's 24 octets remain."""
        from pcapkit.const.ntp.extension_field import ExtensionField

        for raw, types, key_id in ((SERVER + UNIQUE + MAC, (ExtensionField.Unique_Identifier,), 1),
                                   (SERVER + COOKIE, (ExtensionField.NTS_Cookie,), None),
                                   (SERVER + UNIQUE + COOKIE, (ExtensionField.Unique_Identifier,
                                                               ExtensionField.Autokey_Message_Request), None),
                                   (SERVER + UNIQUE + bytes(4), (), 0x01040010)):
            with self.subTest(raw=raw[48:]):
                ntp = self.assertRoundTrip(raw)
                self.assertEqual(tuple(field.type for field in ntp.info.extension_fields), types)
                self.assertEqual(ntp.info.get('key_id'), key_id)
        field = self.assertRoundTrip(SERVER + UNIQUE + MAC).info.extension_fields[0]
        self.assertEqual((field.length, field.value), (16, bytes(range(12))))

    def test_a_sha2_mac_whose_key_id_reads_as_a_length(self) -> None:
        """A MAC past 24 octets reads as an extension field, as the class documents."""
        digest = bytes(12) + bytes.fromhex('0000002a') + bytes(16)
        ntp = self.assertRoundTrip(SERVER + bytes.fromhex('00010010') + digest)
        self.assertEqual(len(ntp.info.extension_fields), 1)
        self.assertEqual((ntp.info.extension_fields[0].length, ntp.info.key_id), (16, 0x2a))

    def test_an_extension_field_type_no_registry_assigns(self) -> None:
        from pcapkit.const.ntp.extension_field import ExtensionField

        for code, name in ((0x1234, 'Unassigned'), (0xf001, 'Reserved_for_Private_or_Experimental_Use')):
            with self.subTest(code=code):
                raw = SERVER + code.to_bytes(2, 'big') + bytes.fromhex('0010') + bytes(12) + MAC
                field = self.assertRoundTrip(raw).info.extension_fields[0]
                self.assertEqual((field.type, field.type.name), (ExtensionField(code), name))

    def test_make(self) -> None:
        from pcapkit.const.ntp.kiss_code import KissCode
        from pcapkit.const.ntp.leap_indicator import LeapIndicator
        from pcapkit.const.ntp.mode import Mode
        from pcapkit.const.ntp.reference_id import ReferenceID
        from pcapkit.corekit.ntp_timestamp import NTPTimestamp

        self.assertMakes(b'\x23' + bytes(47))
        self.assertMakes(REQUEST, poll=6, precision=-20, transmit_timestamp=0xe7a1b2c3_00000000)
        self.assertMakes(REQUEST, mode=Mode.Client, poll=6, precision=-20,
                         transmit_timestamp=NTPTimestamp(seconds=0xe7a1b2c3, fraction=0))
        self.assertMakes(REQUEST, poll=6, precision=-20,
                         transmit_timestamp={'seconds': 0xe7a1b2c3, 'fraction': 0})
        self.assertMakes(SERVER, **SERVER_FIELDS)
        self.assertMakes(SERVER, **{**SERVER_FIELDS, 'mode': Mode.Server})
        self.assertMakes(bytes([0xe4]) + SERVER[1:], **{**SERVER_FIELDS, 'leap': LeapIndicator.Unknown})
        self.assertMakes(bytes([0x64]) + SERVER[1:], **{**SERVER_FIELDS, 'leap': 1})
        self.assertMakes(message(0x1c), **{**SERVER_FIELDS, 'version': 3,
                                           'reference_id': ipaddress.IPv4Address('10.0.0.1')})
        self.assertMakes(message(0x1c) + bytes.fromhex('00000002') + bytes(8),
                         **{**SERVER_FIELDS, 'version': 3, 'key_id': 2, 'digest': bytes(8)})
        self.assertMakes(message(0x1c) + bytes.fromhex('00000002') + bytes(32),
                         **{**SERVER_FIELDS, 'version': 3, 'key_id': 2, 'digest': bytes(32)})
        self.assertMakes(message(0x1c)[:4] + bytes.fromhex('ffff8000') + message(0x1c)[8:],
                         **{**SERVER_FIELDS, 'version': 3, 'root_delay': -0.5})
        for value in ('GPS', ReferenceID.GPS, b'GPS\x00'):
            with self.subTest(reference_id=value):
                self.assertMakes(message(0x24, 1, b'GPS\x00'), **{**SERVER_FIELDS, 'stratum': 1, 'reference_id': value})
        self.assertMakes(message(0x24, 0, b'RATE'), **{**SERVER_FIELDS, 'stratum': 0, 'reference_id': KissCode.RATE})
        self.assertMakes(SERVER + UNIQUE + MAC,
                         **SERVER_FIELDS, extension_fields=[{'type': 0x0104, 'value': bytes(range(12))}],
                         key_id=1, digest=bytes(16))
        self.assertMakes(SERVER + COOKIE,
                         **SERVER_FIELDS, extension_fields=({'type': 0x0204, 'length': 28, 'value': bytes(24)},))
        self.assertMakes(SERVER + bytes(4), **SERVER_FIELDS, key_id=0)

    def test_make_refuses_what_would_not_read_back(self) -> None:
        mapping = {'type': 0x0104, 'value': bytes(12)}
        for message_, fields in (
                (r'^NTP: unsupported version: 1$', {'version': 1}),
                (r'^NTP: unsupported version: 5$', {'version': 5}),
                (r'^NTPv4: unsupported mode: 7, reserved for private use$', {'mode': 7}),
                (r'^NTPv4: invalid format: Mode 6 makes it a control message$', {'mode': 6}),
                (r'^NTPv4: digest given, but no key_id$', {'digest': bytes(16)}),
                (r'^NTPv3: extension_fields given, but only an NTPv4 message carries them$',
                 {'version': 3, 'extension_fields': [mapping], 'key_id': 1}),
                # RFC 7822, section 7.5.1.1 allows a longer MAC after an extension field, but
                # the parse tells them apart by length alone (section 7.5.1.3)
                (r'^NTPv4: invalid trailer: 0 extension field\(s\) and a MAC of 25 octets, '
                 r'which would not read back as made$', {'key_id': 1, 'digest': bytes(21)}),
                (r'^NTPv4: invalid trailer: 1 extension field\(s\) and a MAC of 36 octets, ',
                 {'extension_fields': [mapping], 'key_id': 1, 'digest': bytes(32)}),
                (r'^NTPv4: invalid trailer: 1 extension field\(s\) and a MAC of 0 octets, ',
                 {'extension_fields': [mapping]}),
                (r'^NTPv4: invalid trailer: 1 extension field\(s\) and a MAC of 4 octets, ',
                 {'extension_fields': [mapping], 'key_id': 0}),
                (r'^NTPv4: invalid extension field: ', {'extension_fields': [b'\x01\x04\x00\x10']}),
                (r'^NTPv4: invalid extension field value: ', {'extension_fields': [{'type': 1, 'value': 'x'}]}),
                (r'^NTPv4: invalid root delay: 0\.1$', {'root_delay': 0.1}),
                (r'^NTPv4: invalid root delay: ', {'root_delay': '1'}),
                (r'^NTPv4: invalid root dispersion: ', {'root_dispersion': -1.0}),
                (r'^NTPv4: invalid reference ID: ', {'reference_id': 'GPSXX'}),
                (r'^NTPv4: invalid reference ID: ', {'reference_id': ''}),
                (r'^NTPv4: invalid reference ID: ', {'reference_id': 'GPé'}),
                (r'^NTPv4: invalid reference ID', {'reference_id': b'abc'}),
                (r'^NTPv4: invalid stratum', {'stratum': 256}),
                (r'^NTPv4: invalid poll', {'poll': 128}),
                (r'^NTPv4: invalid transmit timestamp', {'transmit_timestamp': 1 << 64}),
                (r'^NTPv4: invalid digest: ', {'key_id': 1, 'digest': 'x'})):
            self.assertRefuses(message_, **fields)


class NTPControlTests(NTPTestCase):
    """An NTP control message (RFC 9327, section 2)."""

    def test_read(self) -> None:
        from pcapkit.const.ntp.control_opcode import ControlOpcode
        from pcapkit.const.ntp.leap_indicator import LeapIndicator
        from pcapkit.const.ntp.mode import Mode

        ntp = self.assertRoundTrip(CONTROL)
        self.assertEqual((ntp.alias, ntp.length), ('NTP Control Message', 17))
        self.assertEqual({key: ntp.info[key] for key in ntp.info if key != 'packet'}, {
            'leap': LeapIndicator.No_Warning, 'version': 2, 'mode': Mode.NTP_Control_Message,
            'response': False, 'error': False, 'more': False, 'opcode': ControlOpcode.Read_Variables,
            'sequence': 1, 'status': 0, 'association_id': 0, 'offset': 0, 'count': 5, 'data': b'hello',
            'padding': b'',
        })

    def test_padding_and_authenticator(self) -> None:
        """Up to the padding to a four-octet boundary, then an authenticator."""
        for raw, padding, key_id in ((CONTROL + bytes(3), bytes(3), None),
                                     (CONTROL + bytes(1), bytes(1), None),
                                     (CONTROL + bytes(3) + MAC, bytes(3), 1),
                                     (CONTROL[:11] + b'\x04' + b'abcd' + MAC, b'', 1)):
            with self.subTest(raw=raw[12:]):
                ntp = self.assertRoundTrip(raw)
                self.assertEqual((ntp.info.padding, ntp.info.get('key_id')), (padding, key_id))

    def test_response(self) -> None:
        from pcapkit.const.ntp.control_opcode import ControlOpcode
        from pcapkit.protocols.application.ntp.protocol import NTP

        ntp = self.assertRoundTrip(bytes.fromhex('26e20001' '06180000' '00000000'))
        self.assertEqual((ntp.alias, ntp.info.version, ntp.info.response, ntp.info.error, ntp.info.more,
                          ntp.info.opcode), ('NTP Control Message', 4, True, True, True, ControlOpcode.Read_Variables))
        self.assertEqual((ntp.info.status, ntp.info.count, ntp.info.data), (0x0618, 0, b''))
        self.assertEqual(self.assertRoundTrip(bytes.fromhex('16df0001') + bytes(8)).info.opcode,
                         ControlOpcode.Unset_Trap_Address_Port)
        with collect_protocol_warnings() as messages:
            reserved = NTP(bytes.fromhex('16900001') + bytes(8))
        self.assertEqual((reserved.info.opcode.name, messages),
                         ('Reserved', ['NTP Control Message: invalid opcode: 16, which is reserved']))

    def test_make(self) -> None:
        from pcapkit.const.ntp.control_opcode import ControlOpcode
        from pcapkit.const.ntp.mode import Mode

        fields = {**CONTROL_FIELDS, 'opcode': ControlOpcode.Read_Variables}
        self.assertMakes(CONTROL, **fields)
        # read status by default, as Opcode 0 is reserved
        self.assertMakes(bytes.fromhex('26010000' '00000000' '00000000'))
        self.assertMakes(CONTROL, **{**fields, 'mode': Mode.NTP_Control_Message, 'opcode': 2})
        self.assertMakes(CONTROL, **{key: value for key, value in fields.items() if key != 'mode'})
        self.assertMakes(CONTROL + bytes(3), **fields, padding=bytes(3))
        self.assertMakes(CONTROL + bytes(3) + MAC, **fields, key_id=1, digest=bytes(16))
        self.assertMakes(CONTROL + bytes(3) + MAC, **fields, count=5, padding=bytes(3), key_id=1, digest=bytes(16))
        self.assertMakes(bytes.fromhex('26e20001' '06180001' '00020000'), mode=6, response=True, error=True,
                         more=True, opcode=2, sequence=1, status=0x0618, association_id=1, offset=2)

    def test_make_refuses_what_would_not_read_back(self) -> None:
        from pcapkit.protocols.application.ntp_control.protocol import NTPControl

        for message_, fields in (
                (r'^NTP Control Message: unsupported version: 1$', {'version': 1}),
                (r'^NTP Control Message: invalid padding: 0 octets, where 3 reach the boundary$',
                 {'data': b'hello', 'padding': b'', 'key_id': 1}),
                (r'^NTP Control Message: invalid padding: 4 octets, where 3 reach the boundary$',
                 {'data': b'hello', 'padding': bytes(4)}),
                (r'^NTP Control Message: invalid data: ', {'data': 'hello'}),
                (r'^NTP Control Message: digest given, but no key_id$', {'digest': bytes(16)}),
                (r'^NTP Control Message: invalid count', {'count': 1 << 16}),
                (r'^NTP Control Message: invalid opcode', {'opcode': 32})):
            self.assertRefuses(message_, NTPControl, **fields)


class NTPRefusalTests(NTPTestCase):
    """What NTP refuses to read, which UDP port 123 keeps as ``Raw``."""

    def test_versions_and_mode_7(self) -> None:
        """NTPv1 (RFC 1059) lays out other fields, and Mode 7 is for private use (RFC 5905, section 7.3)."""
        for first, error in ((0x03, r'^NTP: unsupported version: 0$'),
                             (0x0b, r'^NTP: unsupported version: 1$'),
                             (0x2b, r'^NTP: unsupported version: 5$'),
                             (0x33, r'^NTP: unsupported version: 6$'),
                             (0x3b, r'^NTP: unsupported version: 7$'),
                             (0x0e, r'^NTP Control Message: unsupported version: 1$'),
                             (0x17, r'^NTP: unsupported mode: 7, reserved for private use$'),
                             (0x27, r'^NTP: unsupported mode: 7, reserved for private use$')):
            self.assertRefused(bytes([first]) + SERVER[1:], error)

    def test_structure(self) -> None:
        for raw, error in (
                (SERVER + b'\x01\x02', r'^NTPv4: invalid MAC: 2 octet\(s\), short of the 4-octet Key Identifier$'),
                (message(0x1c) + b'\x01\x02\x03', r'^NTPv3: invalid MAC: 3 octet\(s\), '),
                (SERVER + bytes.fromhex('01040002') + bytes(26),
                 r'^NTPv4: invalid extension field length: 2, where 30 octets remain$'),
                (SERVER + bytes.fromhex('01040100') + bytes(26),
                 r'^NTPv4: invalid extension field length: 256, where 30 octets remain$'),
                (CONTROL[:-1], r'^NTP Control Message: invalid count: 5 runs past the 4 octets after the header$'),
                (CONTROL + bytes(3) + b'\x00\x01', r'^NTP Control Message: invalid MAC: 2 octet\(s\), ')):
            self.assertRefused(raw, error)

    def test_a_header_cut_on_its_own_is_a_short_read(self) -> None:
        """A cut on its own reads quietly as a short read (#2880), and rebuilds as cut."""
        from pcapkit.protocols.application.ntp.protocol import NTP

        for whole, counts in ((REQUEST, (1, 11, 30, 47)), (CONTROL, (1, 6, 11))):
            for count in counts:
                raw = whole[:count]
                with self.subTest(whole=whole[:1], count=count), collect_protocol_warnings() as messages:
                    ntp = NTP(raw, len(raw))
                    self.assertIs(type(ntp), member(whole))
                    self.assertIsNotNone(ntp.info.get('__short_read__'))
                    self.assertEqual(NTP.from_data(ntp.info).data, raw)
                self.assertEqual(messages, [])


class NTPDispatchTests(NTPTestCase):
    """UDP port 123 (RFC 5905, section 7.2) dispatches to the NTP base."""

    @staticmethod
    def _datagram(payload: 'bytes', srcport: 'int' = 40000, dstport: 'int' = 123) -> 'bytes':
        return struct.pack('!HHHH', srcport, dstport, 8 + len(payload), 0) + payload

    def test_port(self) -> None:
        # the chain names the version read, as the alias does
        from pcapkit.protocols.transport.udp.protocol import UDP

        for payload, chain in ((REQUEST, 'UDP:NTPv4'), (SERVER + MAC, 'UDP:NTPv4'), (message(0x1c), 'UDP:NTPv3'),
                               (CONTROL + bytes(3) + MAC, 'UDP:NTP Control Message')):
            for ports in ((40000, 123), (123, 40000), (123, 123)):
                with self.subTest(payload=payload[:4], ports=ports):
                    udp = UDP(self._datagram(payload, *ports))
                    self.assertEqual(str(udp.protochain), chain)
                    self.assertIs(type(udp.payload), member(payload))
                    self.assertEqual(udp.payload.data, payload)
                    self.assertEqual(UDP.from_data(udp.info).data, self._datagram(payload, *ports))

    def test_refused_datagram_keeps_the_error(self) -> None:
        # a header the datagram ends inside leaves the rest of it below zero (#805)
        from pcapkit.protocols.transport.udp.protocol import UDP

        for payload, error in ((bytes([0x0b]) + SERVER[1:], r'^NTP: unsupported version: 1$'),
                               (bytes([0x27]) + SERVER[1:], r'^NTP: unsupported mode: 7, '),
                               (SERVER[:30], r'^Field trailer resolved to a negative length; '),
                               (CONTROL[:10], r'^Field trailer resolved to a negative length; '),
                               (SERVER + b'\x01\x02', r'^NTPv4: invalid MAC: 2 octet\(s\), '),
                               (CONTROL[:-1], r'^NTP Control Message: invalid count: 5 runs past the 4 octets ')):
            with self.subTest(payload=payload[:4]), collect_protocol_warnings() as messages:
                udp = UDP(self._datagram(payload))
                self.assertEqual(str(udp.protochain), 'UDP:Raw')
                self.assertRegex(str(udp.payload.info.error), error)
                self.assertEqual(UDP.from_data(udp.info).data, self._datagram(payload))
            self.assertEqual(messages, [])


class Site(NamedTuple):
    """A message breaking a format or value rule."""

    #: Its octets.
    octets: bytes
    #: The ``make()`` keywords that build it.
    fields: 'dict[str, Any]'
    #: What its parse reports.
    message: str
    #: The values of ``PCAPKIT_MIMIC`` that read and build it silently.
    silent: 'tuple[str, ...]'
    #: The values that read it silently as other fields, so that ``fields`` would
    #: not read back as made, and what refusing them reports.
    unbuilt: 'tuple[tuple[str, ...], str]' = ((), '')


#: The NTP page's Mimic Mode rows that warn, one message each.
SITES = (
    # RFC 5905, section 7.3: Mode 0 is reserved
    Site(bytes([0x20]) + SERVER[1:], {**SERVER_FIELDS, 'mode': 0},
         'NTPv4: invalid mode: 0, which is reserved', ('wireshark', 'dpkt', 'scapy')),
    # RFC 5905, section 7.3: a left-justified, zero-padded ASCII identifier or code
    Site(message(0x24, 1, b'\x00GPS'), {**SERVER_FIELDS, 'stratum': 1, 'reference_id': b'\x00GPS'},
         r"NTPv4: invalid reference identifier: b'\x00GPS', not zero-padded ASCII",
         ('wireshark', 'dpkt', 'scapy')),
    Site(message(0x24, 0, b'RA\x7fE'), {**SERVER_FIELDS, 'stratum': 0, 'reference_id': b'RA\x7fE'},
         r"NTPv4: invalid kiss code: b'RA\x7fE', not zero-padded ASCII", ('wireshark', 'dpkt', 'scapy')),
    Site(message(0x1c, 0, b'DC\xc3\x8e'), {**SERVER_FIELDS, 'version': 3, 'stratum': 0, 'reference_id': b'DC\xc3\x8e'},
         r"NTPv3: invalid reference identifier: b'DC\xc3\x8e', not zero-padded ASCII",
         ('wireshark', 'dpkt', 'scapy')),
    # RFC 7822, section 3: at least 16 octets, a multiple of four; Wireshark reads a
    # shorter one into the MAC
    Site(SERVER + bytes.fromhex('0104000c') + bytes(8) + MAC,
         {**SERVER_FIELDS, 'extension_fields': [{'type': 0x0104, 'value': bytes(8)}], 'key_id': 1,
          'digest': bytes(16)},
         'NTPv4: invalid extension field length: 12, short of 16 octets', ('scapy',),
         (('wireshark',), 'NTPv4: invalid trailer: 1 extension field(s) and a MAC of 20 octets, '
                          'which would not read back as made')),
    Site(SERVER + bytes.fromhex('01040012') + bytes(14) + MAC,
         {**SERVER_FIELDS, 'extension_fields': [{'type': 0x0104, 'value': bytes(14)}], 'key_id': 1,
          'digest': bytes(16)},
         'NTPv4: invalid extension field length: 18, not a multiple of 4', ('scapy',)),
    # RFC 9327, section 2: LI zero, no reserved Opcode, at most 468 octets of data,
    # zeros to pad
    Site(bytes([0xd6]) + CONTROL[1:], {**CONTROL_FIELDS, 'leap': 3},
         'NTP Control Message: invalid leap indicator: 3, not 0 in a control message', ('wireshark', 'scapy')),
    Site(CONTROL[:1] + b'\x00' + CONTROL[2:], {**CONTROL_FIELDS, 'opcode': 0},
         'NTP Control Message: invalid opcode: 0, which is reserved', ('wireshark', 'scapy')),
    Site(CONTROL[:1] + b'\x8d' + CONTROL[2:], {**CONTROL_FIELDS, 'response': True, 'opcode': 13},
         'NTP Control Message: invalid opcode: 13, which is reserved', ('wireshark', 'scapy')),
    Site(CONTROL[:1] + b'\x1e' + CONTROL[2:], {**CONTROL_FIELDS, 'opcode': 30},
         'NTP Control Message: invalid opcode: 30, which is reserved', ('wireshark', 'scapy')),
    Site(CONTROL[:10] + (472).to_bytes(2, 'big') + bytes(472), {**CONTROL_FIELDS, 'data': bytes(472)},
         'NTP Control Message: invalid count: 472, more than 468 octets', ('wireshark', 'scapy')),
    Site(CONTROL + b'\x00\x01\x00', {**CONTROL_FIELDS, 'padding': b'\x00\x01\x00'},
         r"NTP Control Message: invalid padding: b'\x00\x01\x00', not zeros", ('wireshark', 'scapy')),
)


class NTPConformanceTests(unittest.TestCase):
    """Each site, read, rebuilt and built, under each value (#3234)."""

    def test_a_parse_warns_and_reads_on(self) -> None:
        from pcapkit.protocols.application.ntp.protocol import NTP

        for value in VALUES:
            for site in SITES:
                with self.subTest(mimic=value, message=site.message), mimic(value), \
                        collect_protocol_warnings() as messages:
                    ntp = NTP(site.octets)
                    self.assertEqual(ntp.data, site.octets)
                quiet = value in site.silent or value in site.unbuilt[0]
                self.assertEqual(messages, [] if quiet else [site.message])

    def test_a_rebuild_is_byte_exact_and_reports_what_the_parse_did(self) -> None:
        from pcapkit.protocols.application.ntp.protocol import NTP

        for value in VALUES:
            for site in SITES:
                with self.subTest(mimic=value, message=site.message), mimic(value):
                    with collect_protocol_warnings():
                        ntp = NTP(site.octets)
                    for builder, data in ((NTP, ntp.info), (type(ntp), ntp.info), (type(ntp), ntp.info.to_dict())):
                        with collect_protocol_warnings() as messages:
                            rebuilt = builder.from_data(data)
                        self.assertEqual((rebuilt.data, rebuilt.info), (site.octets, ntp.info))
                        quiet = value in site.silent or value in site.unbuilt[0]
                        self.assertEqual(messages, [] if quiet else [site.message])

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for value in VALUES:
            for site in SITES:
                if value in site.silent:
                    continue
                expected = site.unbuilt[1] if value in site.unbuilt[0] else site.message
                klass = member(site.octets)
                for label, build in (('from_fields', klass.from_fields), ('class', klass)):
                    with self.subTest(mimic=value, message=site.message, call=label), mimic(value), \
                            self.assertRaises(ProtocolError) as context:
                        build(**site.fields)
                    self.assertEqual(str(context.exception), expected)

    def test_an_engine_reading_it_builds_it_silently(self) -> None:
        from pcapkit.protocols.application.ntp.protocol import NTP

        for site in SITES:
            for value in site.silent:
                with self.subTest(mimic=value, message=site.message), mimic(value), \
                        collect_protocol_warnings() as messages:
                    made = member(site.octets).from_fields(**site.fields)
                    self.assertEqual((made.data, made.info), (site.octets, NTP(site.octets).info))
                self.assertEqual(messages, [])

    def test_on_udp_port_123(self) -> None:
        from pcapkit.protocols.transport.udp.protocol import UDP

        for site in SITES:
            datagram = struct.pack('!HHHH', 123, 123, 8 + len(site.octets), 0) + site.octets
            with self.subTest(message=site.message), collect_protocol_warnings() as messages:
                udp = UDP(datagram)
                self.assertEqual((str(udp.protochain), udp.payload.data),
                                 (f'UDP:{site.message.split(":")[0]}', site.octets))
                self.assertEqual(UDP.from_data(udp.info).data, datagram)
            self.assertEqual(messages, [site.message] * 2)


class Split(NamedTuple):
    """Octets after a header, which an engine splits otherwise than the RFC does."""

    #: The message.
    octets: bytes
    #: What each value of ``PCAPKIT_MIMIC`` reads: the extension fields' Lengths
    #: and the MAC's Key Identifier and digest length, or the error refusing it.
    read: 'dict[Optional[str], tuple[tuple[int, ...], Optional[int], Optional[int]] | str]'


#: The NTP page's Mimic Mode rows for the octets after the header.
SPLITS = (
    # a SHA-256 MAC alone (RFC 8573): its Key Identifier 1 is no Length
    Split(SERVER + bytes.fromhex('00000001') + bytes(32), {
        None: r'^NTPv4: invalid extension field length: 1, where 36 octets remain$',
        'wireshark': ((), 1, 32), 'dpkt': r'^NTPv4: invalid extension field length: 1, ', 'scapy': ((), 1, 32)}),
    # a SHA-256 MAC whose Key Identifier reads as a Length of 16
    Split(SERVER + bytes.fromhex('00010010') + bytes(32), {
        None: ((16,), 0, 16), 'wireshark': ((16,), 0, 16), 'dpkt': ((16,), 0, 16), 'scapy': ((), 0x00010010, 32)}),
    # an extension field and a crypto-NAK, which Wireshark tells apart
    Split(SERVER + UNIQUE + bytes(4), {
        None: ((), 0x01040010, 16), 'wireshark': ((16,), 0, 0), 'dpkt': ((), 0x01040010, 16),
        'scapy': ((), 0x01040010, 16)}),
    # an extension field and an MD5 MAC: Scapy reads 36 octets as a SHA-256 MAC
    Split(SERVER + UNIQUE + MAC, {
        None: ((16,), 1, 16), 'wireshark': ((16,), 1, 16), 'dpkt': ((16,), 1, 16), 'scapy': ((), 0x01040010, 32)}),
    # two extension fields: Wireshark takes the last back into a MAC under 20 octets
    Split(SERVER + UNIQUE + UNIQUE + MAC[:12], {
        None: ((16, 16), 1, 8), 'wireshark': ((16,), 0x01040010, 24), 'dpkt': ((16, 16), 1, 8),
        'scapy': ((16, 16), 0x04050607, 16)}),
    # Scapy clamps a Length to the fields before its 20-octet MAC, which keeps it as read
    Split(SERVER + bytes.fromhex('01040040') + bytes(20) + MAC, {
        None: r'^NTPv4: invalid extension field length: 64, where 44 octets remain$',
        'wireshark': ((), 0x01040040, 40), 'dpkt': r'^NTPv4: invalid extension field length: 64, ',
        'scapy': ((64,), 1, 16)}),
    # NTPv3 carries no extension field, but Wireshark and Scapy read one in any version
    Split(message(0x1c) + UNIQUE + COOKIE + MAC, {
        None: ((), 0x01040010, 60), 'wireshark': ((16, 28), 1, 16), 'dpkt': ((), 0x01040010, 60),
        'scapy': ((16, 28), 1, 16)}),
    # Scapy refuses what it would keep raw: a span short of a Field Type and Length
    Split(SERVER + bytes.fromhex('01040002') + bytes(14) + MAC, {
        None: r'^NTPv4: invalid extension field length: 2, ', 'wireshark': ((), 0x01040002, 34),
        'dpkt': r'^NTPv4: invalid extension field length: 2, ',
        'scapy': r'^NTPv4: invalid extension field: 2 octet\(s\), short of its Field Type and Length$'}),
)


class NTPSplitTests(unittest.TestCase):
    """The octets after an NTP message's header, as each engine splits them."""

    def test_each_engine_splits_as_it_does(self) -> None:
        from pcapkit.protocols.application.ntp.protocol import NTP
        from pcapkit.utilities.exceptions import ProtocolError

        for split in SPLITS:
            for value in VALUES:
                expected = split.read[value]
                with self.subTest(octets=split.octets[48:], mimic=value), mimic(value), collect_protocol_warnings():
                    if isinstance(expected, str):
                        with self.assertRaisesRegex(ProtocolError, expected):
                            NTP(split.octets)
                        continue
                    ntp = NTP(split.octets)
                    fields = ntp.info.get('extension_fields', ())
                    self.assertEqual((tuple(field.length for field in fields), ntp.info.get('key_id'),
                                      None if 'digest' not in ntp.info else len(ntp.info.digest)), expected)
                    rebuilt = NTP.from_data(ntp.info)
                    self.assertEqual((rebuilt.data, rebuilt.info), (split.octets, ntp.info))

    def test_a_construction_builds_what_the_engine_reads_back(self) -> None:
        from pcapkit.protocols.application.ntp_message.protocol import NTPMessage
        from pcapkit.utilities.exceptions import ProtocolError

        sha256 = {**SERVER_FIELDS, 'key_id': 1, 'digest': bytes(32)}
        nak = {**SERVER_FIELDS, 'extension_fields': [{'type': 0x0104, 'value': bytes(range(12))}], 'key_id': 0}
        v3 = {**SERVER_FIELDS, 'version': 3, 'reference_id': ipaddress.IPv4Address('10.0.0.1'),
              'extension_fields': [{'type': 0x0104, 'value': bytes(range(12))}], 'key_id': 1, 'digest': bytes(16)}
        for fields, raw, built in ((sha256, SERVER + bytes.fromhex('00000001') + bytes(32), ('wireshark', 'scapy')),
                                   (nak, SERVER + UNIQUE + bytes(4), ('wireshark',)),
                                   (v3, message(0x1c) + UNIQUE + MAC, ('wireshark',))):
            for value in VALUES:
                with self.subTest(fields=fields, mimic=value), mimic(value), collect_protocol_warnings() as messages:
                    if value not in built:
                        with self.assertRaises(ProtocolError):
                            NTPMessage.from_fields(**fields)
                        continue
                    made = NTPMessage.from_fields(**fields)
                    self.assertEqual(made.data, raw)
                self.assertEqual(messages, [])


class NTPControlPaddingTests(unittest.TestCase):
    """Wireshark pads a control message to eight octets from its first, before an authenticator.

    ``dissect_ntp_ctrl`` reads the padding and authenticator only in a request, or in
    a response of data to an Opcode of 8 to 12 (``auth_diss``); elsewhere the RFC's
    padding holds.

    """

    #: Count 5, seven zero octets, then Key Identifier 9 and an MD5 digest.
    PROBE = bytes.fromhex('26020001' '00000000' '00000005') + b'hello' + bytes(7) + MAC[:3] + b'\x09' + bytes(16)

    def test_read(self) -> None:
        from pcapkit.protocols.application.ntp.protocol import NTP

        for value, padding, key_id, digest in ((None, bytes(3), 0, bytes(3) + b'\x09' + bytes(16)),
                                               ('wireshark', bytes(7), 9, bytes(16)),
                                               ('dpkt', bytes(3), 0, bytes(3) + b'\x09' + bytes(16)),
                                               ('scapy', bytes(3), 0, bytes(3) + b'\x09' + bytes(16))):
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as messages:
                ntp = NTP(self.PROBE)
                self.assertEqual((ntp.info.padding, ntp.info.key_id, ntp.info.digest), (padding, key_id, digest))
                self.assertEqual(NTP.from_data(ntp.info).data, self.PROBE)
            self.assertEqual(messages, [])

    def test_make(self) -> None:
        from pcapkit.protocols.application.ntp_control.protocol import NTPControl
        from pcapkit.utilities.exceptions import ProtocolError

        fields = {'opcode': 2, 'sequence': 1, 'data': b'hello', 'key_id': 9, 'digest': bytes(16)}
        with mimic('wireshark'):
            self.assertEqual(NTPControl.from_fields(**fields).data, self.PROBE)
            # Count 4 ends the data on an eight-octet boundary
            self.assertEqual(NTPControl.from_fields(**{**fields, 'data': b'abcd'}).data,
                             bytes.fromhex('26020001' '00000000' '00000004') + b'abcd' + bytes(3) + b'\x09' + bytes(16))
            with self.assertRaisesRegex(ProtocolError,
                                        r'^NTP Control Message: invalid padding: 3 octets, where 7 reach '):
                NTPControl.from_fields(**fields, padding=bytes(3))
            self.assertEqual(NTPControl.from_fields(**{**fields, 'key_id': None, 'digest': None},
                                                    padding=bytes(7)).data, self.PROBE[:24])
        self.assertEqual(NTPControl.from_fields(**fields).data,
                         self.PROBE[:17] + bytes(3) + b'\x00\x00\x00\x09' + bytes(16))

    def test_wireshark_pads_where_it_reads_an_authenticator(self) -> None:
        from pcapkit.protocols.application.ntp.protocol import NTP
        from pcapkit.protocols.application.ntp_control.protocol import NTPControl

        key = MAC[:3] + b'\x09' + bytes(16)
        # (second octet, Count, padding RFC 9327 has, padding Wireshark reads)
        for flags, count, rfc, wireshark in ((0x82, 5, 3, 3),    # a response to Read Variables
                                             (0x88, 0, 0, 0),    # a response to Opcode 8, of no data
                                             (0x88, 5, 3, 7),    # a response to Opcode 8, of data
                                             (0x8c, 4, 0, 0),    # a response to Opcode 12, on the boundary
                                             (0x08, 0, 0, 4)):   # a request
            for value, padding in ((None, rfc), ('wireshark', wireshark), ('scapy', rfc)):
                raw = (bytes.fromhex('26') + bytes([flags]) + bytes.fromhex('0001' '00000000' '0000')
                       + count.to_bytes(2, 'big') + b'hello'[:count] + bytes(padding) + key)
                with self.subTest(flags=flags, count=count, mimic=value), mimic(value), \
                        collect_protocol_warnings() as messages:
                    ntp = NTP(raw)
                    self.assertEqual((ntp.info.padding, ntp.info.key_id, ntp.info.digest),
                                     (bytes(padding), 9, bytes(16)))
                    made = NTPControl.from_fields(response=bool(flags & 0x80), opcode=flags & 0x1f, sequence=1,
                                                  data=b'hello'[:count], key_id=9, digest=bytes(16))
                    self.assertEqual(made.data, raw)
                self.assertEqual(messages, [])


class NTPProtocolTests(unittest.TestCase):
    """The classes' own members, their exports and their registration."""

    def test_members(self) -> None:
        from pcapkit.protocols.application.ntp.protocol import NTP
        from pcapkit.protocols.application.ntp_control.protocol import NTPControl
        from pcapkit.protocols.application.ntp_message.protocol import NTPMessage

        ntp = NTP(SERVER)
        self.assertEqual((ntp.name, ntp.alias, ntp.info_name, ntp.layer, ntp.length, ntp.__length_hint__()),
                         ('Network Time Protocol', 'NTPv4', 'ntp', 'Application', 48, 48))
        control = NTP(CONTROL)
        self.assertEqual((control.name, control.alias, control.info_name, control.layer, control.length,
                          control.__length_hint__()),
                         ('NTP Control Message', 'NTP Control Message', 'ntp', 'Application', 17, 12))
        self.assertEqual((NTP.id(), NTPMessage.id(), NTPControl.id()), (('NTP', 'NTPControl'), ('NTP',),
                                                                         ('NTPControl',)))
        self.assertEqual((NTP.__index__(), NTPMessage.__index__(), NTPControl.__index__()), (123, 123, 123))

    def test_exports(self) -> None:
        import pcapkit
        import pcapkit.const
        import pcapkit.protocols.application.ntp as base
        import pcapkit.protocols.application.ntp_control as control
        import pcapkit.protocols.application.ntp_message as message_
        from pcapkit.const.ntp.mode import Mode
        from pcapkit.protocols.application.ntp import protocol
        from pcapkit.protocols.application.ntp_control import data as control_data
        from pcapkit.protocols.application.ntp_control import protocol as control_protocol
        from pcapkit.protocols.application.ntp_control import schema as control_schema
        from pcapkit.protocols.application.ntp_message import data as message_data
        from pcapkit.protocols.application.ntp_message import protocol as message_protocol
        from pcapkit.protocols.application.ntp_message import schema as message_schema
        from pcapkit.protocols.protocol import ProtocolBase
        from pcapkit.protocols.transport.udp.protocol import UDP

        self.assertEqual((base.__all__, message_.__all__, control.__all__), (['NTP'], ['NTPMessage'], ['NTPControl']))
        self.assertIs(base.NTP, protocol.NTP)
        self.assertFalse(hasattr(base, 'Schema_NTP') or hasattr(base, 'Data_NTP'))
        self.assertIs(message_.NTPMessage, message_protocol.NTPMessage)
        self.assertIs(message_.Schema_NTPMessage, message_schema.NTPMessage)
        self.assertIs(message_.Data_NTPMessage, message_data.NTPMessage)
        self.assertIs(message_.Data_ExtensionField, message_data.ExtensionField)
        self.assertIs(control.NTPControl, control_protocol.NTPControl)
        self.assertIs(control.Schema_NTPControl, control_schema.NTPControl)
        self.assertIs(control.Data_NTPControl, control_data.NTPControl)
        for name, klass in (('NTP', protocol.NTP), ('NTPMessage', message_protocol.NTPMessage),
                            ('NTPControl', control_protocol.NTPControl)):
            with self.subTest(name=name):
                self.assertIs(getattr(pcapkit, name), klass)
                self.assertIs(ProtocolBase.get_protocol(name), klass)
        self.assertIs(UDP.__proto__[123].klass, protocol.NTP)
        self.assertIs(pcapkit.const.NTP_Mode, Mode)


if __name__ == '__main__':
    unittest.main()
