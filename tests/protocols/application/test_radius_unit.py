# -*- coding: utf-8 -*-
"""GitHub issue #3123: RADIUS packets, their attributes and values, over UDP 1812, 1813 and 3799.

:class:`~pcapkit.protocols.application.radius.protocol.RADIUS` reads the :rfc:`2865`
header and attributes, each value by its data type (:rfc:`8044`), Extended and Long
Extended Type attributes by their ``Type.Extended-Type`` (:rfc:`6929`), and joins the
EAP-Message attributes into one :class:`~pcapkit.protocols.link.eap.protocol.EAP`
(:rfc:`3579#section-3.1`). A rule broken warns on a parse and a rebuild and is refused
on a fresh construction, and each value of ``PCAPKIT_MIMIC`` follows its engine as the
page's *Mimic Mode* rows say, which :class:`TheInstalledScapyTests` checks against
Scapy 2.8.0 itself. Every octet string here is built by hand, and every packet
rebuilds byte-exactly.

Each test imports :mod:`pcapkit` itself.

"""

import datetime
import importlib.util
import ipaddress
import struct
import unittest
import warnings

from tests._support import (HAS_SCAPY, VALUES, close_extractor, collect_protocol_warnings, mimic,
                            skip_unless_pinned)

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Whether the runtime dependencies an extraction needs are installed.
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in ('tbtrim', 'aenum', 'chardet',
                                                                          'dictdumper'))

#: A Request Authenticator.
AUTHENTICATOR = bytes(range(16))


def attr(type_: int, value: bytes = b'') -> bytes:
    """An attribute: its Type, its Length and ``value``."""
    return bytes((type_, 2 + len(value))) + value


def radius(code: int, identifier: int, *attributes: bytes, length: 'int | None' = None,
           trailer: bytes = b'') -> bytes:
    """A RADIUS packet of ``attributes``, its Length theirs by default, then ``trailer``."""
    body = b''.join(attributes)
    return bytes((code, identifier)) + struct.pack('!H', 20 + len(body) if length is None else length) \
        + AUTHENTICATOR + body + trailer


#: An EAP Identity Response for ``user1``, split over two EAP-Message attributes.
EAP = bytes.fromhex('0201000a') + b'\x01user1'

#: An Access-Request of each data type RFC 2865 uses (RFC 2865 section 7.1).
ACCESS_REQUEST = radius(
    1, 7,
    attr(1, b'nemo'),                                  # User-Name, text
    attr(2, bytes(range(16))),                         # User-Password, string
    attr(4, bytes((192, 0, 2, 16))),                   # NAS-IP-Address, ipv4addr
    attr(5, struct.pack('!I', 3)),                     # NAS-Port, integer
    attr(6, struct.pack('!I', 2)),                     # Service-Type, enum: Framed
    attr(79, EAP[:4]), attr(79, EAP[4:]),              # EAP-Message, concat
    attr(80, bytes(16)),                               # Message-Authenticator, string
)

#: Where each attribute of :data:`ACCESS_REQUEST` starts.
STARTS = (20, 26, 44, 50, 56, 62, 68, 76)

#: A packet breaking each rule, the warning its parse gives, and what Wireshark does with
#: it: ``warn`` as unset, ``accept`` read and built silently, ``refuse`` refused on a parse
#: and warned of on a rebuild. DPKT is as unset everywhere and Scapy accepts everything.
RULES = (
    ('unassigned Code', radius(14, 1), 'invalid code: 14', 'refuse'),
    ('reserved Code', radius(255, 1), 'invalid code: 255', 'refuse'),
    ('unassigned Code Wireshark lists', radius(129, 1), 'invalid code: 129', 'accept'),
    ('Length below 20', radius(1, 1, length=18), 'invalid length: 18', 'refuse'),
    ('Length over 4096', radius(1, 1, *([attr(24, bytes(253))] * 15), attr(24, bytes(250))),
     'invalid length: 4097', 'refuse'),
    ('ipv4addr of 3 octets', radius(1, 1, attr(4, b'\x01\x02\x03')), '[Attribute 4] invalid ipv4addr: 3 octet(s)',
     'accept'),
    ('integer of 2 octets', radius(1, 1, attr(5, b'\x00\x01')), '[Attribute 5] invalid integer: 2 octet(s)',
     'accept'),
    ('time of 5 octets', radius(1, 1, attr(55, bytes(5))), '[Attribute 55] invalid time: 5 octet(s)', 'accept'),
    ('text not UTF-8', radius(1, 1, attr(1, b'\xff')), r"[Attribute 1] invalid text: b'\xff'", 'accept'),
    ('ipv6prefix of 1 octet', radius(1, 1, attr(97, b'\x00')), '[Attribute 97] invalid ipv6prefix: 1 octet(s)',
     'accept'),
    ('ipv6prefix of a Prefix-Length over 128', radius(1, 1, attr(97, b'\x00\x81' + bytes(16))),
     '[Attribute 97] invalid prefix length: 129', 'accept'),
    ('ipv6prefix with a host bit', radius(1, 1, attr(97, b'\x00\x08\xff\xff')),
     r"[Attribute 97] invalid prefix: b'\xff\xff'", 'accept'),
    ('ipv4prefix of a Prefix-Length over 32', radius(1, 1, attr(155, b'\x00\x21\xc0\x00\x02\x00')),
     '[Attribute 155] invalid prefix length: 33', 'accept'),
    ('ipv4prefix with a host bit', radius(1, 1, attr(155, b'\x00\x18\xc0\x00\x02\x01')),
     r"[Attribute 155] invalid prefix: b'\xc0\x00\x02\x01'", 'accept'),
    ('vsa short of its Vendor-Id', radius(1, 1, attr(26, b'\x00\x00\x09')),
     '[Attribute 26] invalid vsa: 3 octet(s)', 'warn'),
    ('vsa of its Vendor-Id alone', radius(1, 1, attr(26, b'\x00\x00\x00\x09')),
     '[Attribute 26] invalid vsa: 4 octet(s)', 'accept'),
    ('tlv of a TLV-Length 2', radius(1, 1, attr(173, b'\x01\x02\x01\x03\x00')),
     '[Attribute 173] invalid TLV length at octet 0', 'accept'),
    ('tlv past its value', radius(1, 1, attr(173, b'\x01\x05\x00')),
     '[Attribute 173] invalid TLV length at octet 0', 'warn'),
    ('extended of no Extended-Type', radius(1, 1, attr(241)), '[Attribute 241] invalid extended: 0 octet(s)',
     'warn'),
    ('extended of no Ext-Data', radius(1, 1, attr(241, b'\x01')), '[Attribute 241] invalid extended: 1 octet(s)',
     'accept'),
    ('long-extended short of its flags', radius(1, 1, attr(245, b'\x01')),
     '[Attribute 245] invalid long_extended: 1 octet(s)', 'warn'),
    ('evs short of its Vendor-Id', radius(1, 1, attr(241, b'\x1a\x00\x00\x09')),
     '[Attribute 241.26] invalid evs: 3 octet(s)', 'warn'),
    ('evs of its Vendor-Id alone', radius(1, 1, attr(241, b'\x1a\x00\x00\x00\x09')),
     '[Attribute 241.26] invalid evs: 4 octet(s)', 'accept'),
    ('ipv6prefix Reserved set', radius(1, 1, attr(97, b'\x01\x40' + bytes(8))),
     '[Attribute 97] reserved field set: 0x01', 'accept'),
    ('ipv4prefix Reserved set', radius(1, 1, attr(155, b'\x02\x18\xc0\x00\x02\x00')),
     '[Attribute 155] reserved field set: 0x02', 'accept'),
    ('ipv4prefix 0.0.0.0/8', radius(1, 1, attr(155, b'\x00\x08' + bytes(4))),
     '[Attribute 155] prefix length 8 of 0.0.0.0, not 32', 'accept'),
    ('reserved Extended-Type', radius(1, 1, attr(242, b'\xf1\x00')), '[Attribute 242.241] reserved Extended-Type',
     'accept'),
    ('M flag on a short attribute', radius(1, 1, attr(245, b'\x01\x80ab'), attr(245, b'\x01\x00c')),
     '[Attribute 245.1] M flag set on a 6-octet attribute', 'accept'),
    ('M flag with no fragment following', radius(1, 1, attr(245, b'\x01\x80' + bytes(251))),
     '[Attribute 245.1] M flag set, with no fragment following', 'accept'),
    ('M flag with another Type following', radius(1, 1, attr(245, b'\x01\x80' + bytes(251)),
                                                  attr(245, b'\x02\x00c')),
     '[Attribute 245.1] M flag set, with no fragment following', 'accept'),
    ('EAP-Message not consecutive', radius(1, 1, attr(79, EAP[:4]), attr(1, b'x'), attr(79, EAP[4:])),
     '[Attribute 79] attributes not consecutive', 'accept'),
)


class TestRADIUS(unittest.TestCase):
    """Pin the RADIUS layer: parse against RFC 2865, RFC 6929 and RFC 8044, build, and bind."""

    def _parse(self, data: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.application.radius.protocol import RADIUS
        return RADIUS(data, len(data))

    def _assert_rebuilds(self, layer) -> None:  # type: ignore[no-untyped-def]
        """``layer`` rebuilds byte-exactly from its info, and from ``info.to_dict()``."""
        for data in (layer.info, layer.info.to_dict()):
            with self.subTest(data=type(data).__name__):
                rebuilt = type(layer).from_data(data)
                self.assertEqual(rebuilt.data.hex(), layer.data.hex())
                self.assertEqual(rebuilt.info, layer.info)

    ##########################################################################
    # The packet.
    ##########################################################################

    def test_an_access_request_reads_each_attribute(self) -> None:
        from pcapkit.const.radius.attribute import Attribute
        from pcapkit.const.radius.code import Code
        from pcapkit.protocols.application.radius.data import Address, Integer, Text

        with collect_protocol_warnings() as messages:
            packet = self._parse(ACCESS_REQUEST)
        self.assertEqual(messages, [])
        info = packet.info
        self.assertEqual((info.code, info.identifier, info.length, info.authenticator),
                         (Code.Access_Request, 7, len(ACCESS_REQUEST), AUTHENTICATOR))
        self.assertEqual((packet.name, packet.alias, packet.length, packet.code),
                         ('Remote Authentication Dial In User Service', 'RADIUS', len(ACCESS_REQUEST),
                          Code.Access_Request))
        self.assertEqual([attribute.type for attribute in info.attributes], [
            Attribute.User_Name, Attribute.User_Password, Attribute.NAS_IP_Address, Attribute.NAS_Port,
            Attribute.Service_Type, Attribute.EAP_Message, Attribute.EAP_Message, Attribute.Message_Authenticator,
        ])
        values = [attribute.value for attribute in info.attributes]
        self.assertEqual(values[0], Text(text='nemo'))
        # User-Password and Message-Authenticator keep their octets (RFC 2865 section 5.2).
        self.assertEqual((values[1], values[7]), (bytes(range(16)), bytes(16)))
        self.assertEqual(values[2], Address(address=ipaddress.ip_address('192.0.2.16')))
        self.assertEqual((values[3], values[4]), (Integer(value=3), Integer(value=2)))
        self.assertEqual((values[5], values[6]), (EAP[:4], EAP[4:]))
        self.assertEqual([attribute.length for attribute in info.attributes], [6, 18, 6, 6, 6, 6, 8, 18])
        self.assertNotIn('trailer', info)
        self.assertEqual(type(packet.payload).__name__, 'NoPayload')
        self._assert_rebuilds(packet)

    def test_eap_messages_are_joined_into_one_eap(self) -> None:
        """RFC 3579 section 3.1: the EAP-Message values, joined in order, are one EAP packet."""
        from pcapkit.const.eap.code import Code
        from pcapkit.protocols.link.eap.data import Text

        eap = self._parse(ACCESS_REQUEST).info.eap
        self.assertEqual(type(eap).__name__, 'EAP')
        self.assertEqual((eap.info.code, eap.info.identifier, eap.info.data), (Code.Response, 1, Text(text='user1')))
        self.assertEqual(eap.data, EAP)
        self.assertNotIn('eap', self._parse(radius(1, 1, attr(1, b'x'))).info)

    def test_eap_that_does_not_parse_is_kept_as_raw(self) -> None:
        """Refused under ``wireshark``, a Request with no Type is kept as Raw, quietly (#2588)."""
        with mimic('wireshark'), collect_protocol_warnings() as messages:
            packet = self._parse(radius(11, 1, attr(79, bytes.fromhex('01010004'))))
            self._assert_rebuilds(packet)
        self.assertEqual(messages, [])
        self.assertEqual(type(packet.info.eap).__name__, 'Raw')

    def test_accounting_and_dynamic_authorization_share_the_format(self) -> None:
        """RFC 2866 section 3 and RFC 5176 section 2.3 give the format of RFC 2865."""
        from pcapkit.const.radius.code import Code

        for code, member in ((4, Code.Accounting_Request), (5, Code.Accounting_Response),
                             (40, Code.Disconnect_Request), (43, Code.CoA_Request), (45, Code.CoA_NAK)):
            with self.subTest(code=code), collect_protocol_warnings() as messages:
                packet = self._parse(radius(code, 3, attr(40, struct.pack('!I', 1))))
                self.assertEqual(packet.info.code, member)
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

    def test_octets_past_the_length_are_its_trailer(self) -> None:
        """Octets outside the Length are padding (RFC 2865 section 3), and rebuild."""
        packet = self._parse(radius(2, 1, attr(18, b'ok'), trailer=bytes(4)))
        self.assertEqual(packet.info.trailer, bytes(4))
        self.assertEqual(packet.length, 24)
        self._assert_rebuilds(packet)

    def test_every_cut_short_of_an_attribute_rebuilds_as_captured(self) -> None:
        """A cut in the header, or at an attribute's end, reads the octets it left."""
        for size in (*range(1, 20), *STARTS):
            with self.subTest(size=size), collect_protocol_warnings() as messages:
                packet = self._parse(ACCESS_REQUEST[:size])
                self.assertNotIn('remainder', packet.info)
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

    def test_every_cut_inside_an_attribute_keeps_its_octets_as_remainder(self) -> None:
        """The attributes before the cut read, and the one it ends inside rebuilds from ``remainder``."""
        for size in range(21, len(ACCESS_REQUEST)):
            if size in STARTS:
                continue
            start = max(offset for offset in STARTS if offset < size)
            with self.subTest(size=size), collect_protocol_warnings() as messages:
                packet = self._parse(ACCESS_REQUEST[:size])
                self.assertEqual(len(packet.info.attributes), STARTS.index(start))
                self.assertEqual(packet.info.remainder, ACCESS_REQUEST[start:size])
                self.assertEqual(packet.info['__short_read__'], ('attributes', size - 20))
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

    def test_every_cut_inside_the_attributes_reads_as_radius_behind_udp(self) -> None:
        """Behind UDP port 1812, a datagram cut past the RADIUS header reads as RADIUS, as captured."""
        from pcapkit.protocols.application.radius.protocol import RADIUS
        from pcapkit.protocols.transport.udp.protocol import UDP

        for size in range(20, len(ACCESS_REQUEST)):
            datagram = struct.pack('!HHHH', 50000, 1812, 8 + len(ACCESS_REQUEST), 0) + ACCESS_REQUEST[:size]
            with self.subTest(size=size), collect_protocol_warnings() as messages:
                udp = UDP(datagram, len(datagram))
                self.assertEqual(str(udp.protochain), 'UDP:RADIUS')
                layer = udp.payload
                self.assertEqual(layer.data, ACCESS_REQUEST[:size])
                self.assertEqual(layer.info['__short_read__'], ('attributes', size - 20))
                self.assertEqual(layer.info.get('remainder', b''),
                                 ACCESS_REQUEST[max(offset for offset in STARTS if offset <= size):size])
                for data in (layer.info, layer.info.to_dict()):
                    self.assertEqual(RADIUS.from_data(data).data, ACCESS_REQUEST[:size])
            self.assertEqual(messages, [])

    @unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
    def test_snaplen_cut_inside_an_attribute_of_a_frame(self) -> None:
        import os
        import tempfile

        import pcapkit
        from pcapkit.protocols.application.radius.protocol import RADIUS
        from pcapkit.utilities.warnings import ExtractionWarning

        datagram = struct.pack('!HHHH', 50000, 1812, 8 + len(ACCESS_REQUEST), 0) + ACCESS_REQUEST
        packet = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(datagram), 1, 0, 64, 17, 0,
                             bytes(4), b'\xff' * 4) + datagram
        frame = b'\xff' * 6 + bytes.fromhex('000b8201fc42') + b'\x08\x00' + packet
        # NOTE: 53 cuts the NAS-Port (50 to 56) after its Length and an octet of its value.
        captured = 14 + 20 + 8 + 53
        tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-radius-')
        self.addCleanup(tmpdir.cleanup)
        path = os.path.join(tmpdir.name, 'cut.pcap')
        with open(path, 'wb') as file:
            file.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, captured, 1))
            file.write(struct.pack('<IIII', 1600000000, 0, captured, len(frame)) + frame[:captured])

        with warnings.catch_warnings():
            warnings.simplefilter('ignore', ExtractionWarning)  # the end of the capture
            extraction = pcapkit.extract(fin=path, store=True)
        self.addCleanup(close_extractor, extraction)
        layer = extraction.frame[0]['RADIUS']
        self.assertEqual(str(extraction.frame[0].protochain), 'Ethernet:IPv4:UDP:RADIUS')
        self.assertEqual((len(layer.info.attributes), layer.info.remainder), (3, ACCESS_REQUEST[50:53]))
        self.assertEqual(layer.info['__short_read__'], ('attributes', 33))
        self.assertEqual(RADIUS.from_data(layer.info).data, ACCESS_REQUEST[:53])

    def test_an_attribute_below_its_header_or_past_the_packet_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for body in (b'\x01', b'\x01\x01', b'\x01\x00', b'\x01\x05ab'):
            with self.subTest(body=body.hex()), self.assertRaisesRegex(ProtocolError, r'invalid attribute length'):
                self._parse(radius(1, 1, body))
        # Cut short of the Length of 30, an attribute below its header, or past that Length, is still refused.
        for body, offset in ((b'\x01\x01', 0), (b'\x01\x00abc', 0), (b'\x01\x0cabc', 0), (b'\x01\x04ab\x01\x09a', 4)):
            with self.subTest(body=body.hex(), cut=True), \
                    self.assertRaisesRegex(ProtocolError, rf'invalid attribute length at octet {offset}$'):
                self._parse(radius(1, 1, body, length=30))

    ##########################################################################
    # Values.
    ##########################################################################

    def test_each_data_type_reads_its_value(self) -> None:
        from pcapkit.const.radius.extended_attribute import ExtendedAttribute
        from pcapkit.protocols.application.radius import data as models

        cases = (
            (55, struct.pack('!I', 1700000000),
             models.Time(timestamp=datetime.datetime(2023, 11, 14, 22, 13, 20, tzinfo=datetime.timezone.utc))),
            (95, bytes.fromhex('20010db8000000000000000000000001'),
             models.Address(address=ipaddress.ip_address('2001:db8::1'))),
            (96, bytes(range(8)), bytes(range(8))),
            (97, b'\x00\x40' + bytes.fromhex('20010db800000000'),
             models.IPv6Prefix(reserved=0, prefix_length=64, prefix=ipaddress.ip_network('2001:db8::/64'),
                               prefix_size=8)),
            (97, b'\x00\x20' + bytes.fromhex('20010db800000000'),
             models.IPv6Prefix(reserved=0, prefix_length=32, prefix=ipaddress.ip_network('2001:db8::/32'),
                               prefix_size=8)),
            (124, struct.pack('!Q', 1 << 40), models.Integer(value=1 << 40)),
            (155, b'\x00\x18\xc0\x00\x02\x00',
             models.IPv4Prefix(reserved=0, prefix_length=24, prefix=ipaddress.ip_network('192.0.2.0/24'))),
            (155, b'\x00\x20' + bytes(4),
             models.IPv4Prefix(reserved=0, prefix_length=32, prefix=ipaddress.ip_network('0.0.0.0/32'))),
            (173, b'\x01\x04ab\x02\x03c',
             models.TLVs(tlvs=(models.TLV(type=1, length=4, data=b'ab'), models.TLV(type=2, length=3, data=b'c')))),
            (26, struct.pack('!I', 9) + b'\x01\x05abc', models.VendorSpecific(vendor_id=9, data=b'\x01\x05abc')),
            # Frag-Status (241.1) is an integer, IP-Port-Range (241.6) a tlv and 241.26 an evs.
            (241, b'\x01' + struct.pack('!I', 2),
             models.Extended(extended_type=ExtendedAttribute.Frag_Status, data=models.Integer(value=2))),
            (241, b'\x06\x01\x03x',
             models.Extended(extended_type=ExtendedAttribute.IP_Port_Range,
                             data=models.TLVs(tlvs=(models.TLV(type=1, length=3, data=b'x'),)))),
            (241, b'\x1a' + struct.pack('!I', 311) + b'\x05ab',
             models.Extended(extended_type=ExtendedAttribute.Extended_Vendor_Specific_1,
                             data=models.ExtendedVendorSpecific(vendor_id=311, vendor_type=5, data=b'ab'))),
            # An Extended-Type no specification assigns keeps its Ext-Data.
            (243, b'\x07ab', models.Extended(extended_type=0xF307, data=b'ab')),
            (245, b'\x01\x00saml', models.LongExtended(extended_type=ExtendedAttribute.SAML_Assertion, more=False,
                                                       truncation=False, reserved=0,
                                                       data=models.Text(text='saml'))),
            (245, b'\x01\x7fsaml', models.LongExtended(extended_type=ExtendedAttribute.SAML_Assertion, more=False,
                                                       truncation=True, reserved=0x3F,
                                                       data=models.Text(text='saml'))),
            # A Type no specification assigns, and a concat, keep their octets.
            (17, b'\x00\x01', b'\x00\x01'),
            (137, b'cert', b'cert'),
        )
        for type_, value, expected in cases:
            with self.subTest(type=type_, value=value.hex()), collect_protocol_warnings() as messages:
                packet = self._parse(radius(1, 1, attr(type_, value)))
                self.assertEqual(packet.info.attributes[0].value, expected)
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

    def test_long_extended_fragments_keep_their_ext_data(self) -> None:
        """RFC 6929 section 2.2: a fragment's Ext-Data has a format only once reassembled."""
        from pcapkit.const.radius.extended_attribute import ExtendedAttribute
        from pcapkit.protocols.application.radius.data import LongExtended, Text

        first, last = b'a' * 251, b'bc'
        cases = (
            # Two fragments of one SAML-Assertion (245.1), then a whole one.
            ((attr(245, b'\x01\x80' + first), attr(245, b'\x01\x00' + last), attr(245, b'\x01\x00x')),
             (first, last, Text(text='x'))),
            # A fragment closed by a T flag, which needs none to follow (RFC 8044 section 3.16).
            ((attr(245, b'\x01\xc0' + first),), (first,)),
            # A fragment followed by one of another space keeps nothing of it.
            ((attr(245, b'\x01\x80' + first), attr(245, b'\x01\x80' + first), attr(245, b'\x01\x00' + last),
              attr(246, b'\x01\x00x')), (first, first, last, b'x')),
        )
        for attributes, data in cases:
            with self.subTest(count=len(attributes)), collect_protocol_warnings() as messages:
                packet = self._parse(radius(1, 1, *attributes))
                values = [attribute.value for attribute in packet.info.attributes]
                self.assertTrue(all(isinstance(value, LongExtended) for value in values))
                self.assertEqual(tuple(value.data for value in values), data)
                self.assertEqual(values[0].extended_type, ExtendedAttribute.SAML_Assertion)
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

    def test_an_enum_value_reads_as_the_member_its_registry_lists(self) -> None:
        """Issue #3706: each ``enum`` attribute's value registry names its value, and rebuilds."""
        from pcapkit.protocols.application.radius.protocol import _VALUES

        for type_, registry in _VALUES.items():
            member = next(iter(registry.klass))
            with self.subTest(type=type_, member=member), collect_protocol_warnings() as messages:
                packet = self._parse(radius(1, 1, attr(int(type_), struct.pack('!I', member))))
                self.assertIs(packet.info.attributes[0].value.value, member)
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

    def test_an_enum_value_its_registry_does_not_list_stays_an_int(self) -> None:
        """A Service-Type of 0, a Tunnel-Type of L2TP its Tag 1 sets the top octet of, and an Ingress-Filters,
        which IANA keeps no value registry for, are no members."""
        from pcapkit.protocols.application.radius.protocol import _VALUES

        for type_, value in ((6, 0), (6, 0xFFFFFFFF), (64, 0x01000003), (57, 1)):
            registry = _VALUES.get(type_)  # type: ignore[call-overload]
            self.assertTrue(registry is None or value not in registry.klass._value2member_map_)
            with self.subTest(type=type_, value=value), collect_protocol_warnings() as messages:
                packet = self._parse(radius(1, 1, attr(type_, struct.pack('!I', value))))
                self.assertIs(type(packet.info.attributes[0].value.value), int)
                self.assertEqual(packet.info.attributes[0].value.value, value)
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

    def test_an_enum_value_builds_from_a_member_or_an_int(self) -> None:
        from pcapkit.const.radius.nas_port_type import NASPortType
        from pcapkit.const.radius.service_type import ServiceType
        from pcapkit.protocols.application.radius.protocol import RADIUS

        for service, port in ((ServiceType.Framed, NASPortType.Ethernet), (2, 15)):
            with self.subTest(service=service, port=port):
                made = RADIUS.from_fields(authenticator=AUTHENTICATOR, attributes=[
                    {'type': 6, 'value': {'value': service}}, {'type': 61, 'value': {'value': port}}])
                self.assertEqual(made.data, radius(1, 0, attr(6, struct.pack('!I', 2)),
                                                   attr(61, struct.pack('!I', 15))))
                values = [attribute.value.value for attribute in self._parse(made.data).info.attributes]
                self.assertEqual(values, [ServiceType.Framed, NASPortType.Ethernet])
                self.assertIs(values[0], ServiceType.Framed)

    def test_a_concat_split_over_consecutive_attributes_reads_quietly(self) -> None:
        with collect_protocol_warnings() as messages:
            packet = self._parse(radius(1, 1, attr(137, b'ab'), attr(137, b'cd'), attr(1, b'x')))
        self.assertEqual(messages, [])
        self.assertEqual([attribute.value for attribute in packet.info.attributes][:2], [b'ab', b'cd'])

    def test_a_registered_value_decoder_reads_and_builds(self) -> None:
        from pcapkit.const.radius.attribute import Attribute
        from pcapkit.const.radius.extended_attribute import ExtendedAttribute
        from pcapkit.const.radius.code import Code
        from pcapkit.foundation.registry.protocols.application import register_radius_attribute
        from pcapkit.protocols.application.radius.data import Text
        from pcapkit.protocols.application.radius.protocol import RADIUS
        from pcapkit.utilities.exceptions import ProtocolError, RegistryError
        from pcapkit.utilities.warnings import RegistryWarning

        def parser(code, data):  # type: ignore[no-untyped-def]
            return Text(text=data[::-1].decode())

        def constructor(code, data):  # type: ignore[no-untyped-def]
            return data['text'][::-1].encode()

        code = Attribute.State
        try:
            with self.assertWarns(RegistryWarning):
                register_radius_attribute(code, (parser, constructor))
            packet = self._parse(radius(1, 1, attr(24, b'cba')))
            self.assertEqual(packet.info.attributes[0].value, Text(text='abc'))
            self.assertEqual(RADIUS.from_fields(attributes=[{'type': 24, 'value': {'text': 'abc'}}]).data[20:],
                             attr(24, b'cba'))
            self._assert_rebuilds(packet)
            with self.assertWarns(RegistryWarning):
                RADIUS.register_attribute(code, 'string')
            RADIUS.register_attribute(code, 'string')
        finally:
            RADIUS.__attribute__[code] = 'string'

        # An Extended-Type registers by its own enumeration, and Code is neither.
        extended = ExtendedAttribute.Frag_Status
        try:
            with self.assertWarns(RegistryWarning):
                register_radius_attribute(extended, 'text')
            self.assertEqual(self._parse(radius(1, 1, attr(241, b'\x01ok'))).info.attributes[0].value.data,
                             Text(text='ok'))
        finally:
            RADIUS.__attribute__[extended] = 'integer'
        with self.assertRaises(RegistryError):
            register_radius_attribute(Code.Access_Request, 'text')  # type: ignore[arg-type]
        with self.assertRaises(RegistryError):
            register_radius_attribute(24, 'text')  # type: ignore[arg-type]
        with self.assertRaisesRegex(RegistryError, r'parser function'):
            register_radius_attribute(code, 'bogus')

        # A Type outside the extended spaces, registered as one, keeps its Type.Extended-Type an int.
        unassigned = Attribute.get(17)
        self.assertNotIn(unassigned, RADIUS.__attribute__)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('error', RegistryWarning)
                register_radius_attribute(unassigned, 'extended')
            packet = self._parse(radius(1, 1, attr(17, b'\x01ok')))
            value = packet.info.attributes[0].value
            self.assertEqual((type(value.extended_type), value.extended_type, value.data), (int, 0x1101, b'ok'))
            self._assert_rebuilds(packet)
        finally:
            RADIUS.__attribute__.pop(unassigned, None)
        try:
            RADIUS.__attribute__[unassigned] = 'bogus'
            with self.assertRaisesRegex(ProtocolError, r"^RADIUS: no attribute methods named 'bogus'$"):
                RADIUS.from_fields(attributes=[{'type': 17, 'value': {'text': 'x'}}])
        finally:
            RADIUS.__attribute__.pop(unassigned, None)

    ##########################################################################
    # Rules.
    ##########################################################################

    def test_each_rule_under_each_mimic(self) -> None:
        from pcapkit.protocols.application.radius.protocol import RADIUS
        from pcapkit.utilities.exceptions import ProtocolError

        for label, packet, message, wireshark in RULES:
            for value in VALUES:
                outcome = {'wireshark': wireshark, 'scapy': 'accept'}.get(value, 'warn')  # type: ignore[arg-type]
                expected = [] if outcome == 'accept' else [f'RADIUS: {message}']
                with self.subTest(case=label, mimic=value), mimic(value):
                    if outcome == 'refuse':
                        with self.assertRaises(ProtocolError) as context:
                            self._parse(packet)
                        self.assertEqual(str(context.exception), f'RADIUS: {message}')
                        layer = self._parse_unset(packet)
                    else:
                        with collect_protocol_warnings() as parsed:
                            layer = self._parse(packet)
                        self.assertEqual(parsed, expected)
                    with collect_protocol_warnings() as rebuilt:
                        again = RADIUS.from_data(layer.info)
                    self.assertEqual(again.data, packet)
                    self.assertEqual(rebuilt, expected if outcome != 'refuse' else [f'RADIUS: {message}'])
                    fields = RADIUS._make_data(layer.info)  # pylint: disable=protected-access
                    if outcome == 'accept':
                        with collect_protocol_warnings() as made:
                            self.assertEqual(RADIUS.from_fields(**fields).data, packet)
                        self.assertEqual(made, [])
                    else:
                        with self.assertRaisesRegex(ProtocolError, r'^RADIUS: '):
                            RADIUS.from_fields(**fields)

    def test_a_code_iana_assigns_and_wireshark_does_not_list_is_refused_by_wireshark_alone(self) -> None:
        """Protocol-Error (RFC 7930) and an Experimental Use Code are valid, but no RADIUS to ``is_radius``."""
        from pcapkit.protocols.application.radius.protocol import RADIUS
        from pcapkit.utilities.exceptions import ProtocolError

        for code in (52, 250):
            packet = radius(code, 1, attr(18, b'ok'))
            for value in VALUES:
                with self.subTest(code=code, mimic=value), mimic(value):
                    fields = RADIUS._make_data(self._parse_unset(packet).info)  # pylint: disable=protected-access
                    if value == 'wireshark':
                        with self.assertRaisesRegex(ProtocolError, rf'^RADIUS: unknown code: {code}$'):
                            self._parse(packet)
                        with collect_protocol_warnings() as rebuilt:
                            self.assertEqual(RADIUS.from_data(self._parse_unset(packet).info).data, packet)
                        self.assertEqual(rebuilt, [f'RADIUS: unknown code: {code}'])
                        with self.assertRaisesRegex(ProtocolError, rf'^RADIUS: unknown code: {code}$'):
                            RADIUS.from_fields(**fields)
                    else:
                        with collect_protocol_warnings() as messages:
                            self._assert_rebuilds(self._parse(packet))
                            self.assertEqual(RADIUS.from_fields(**fields).data, packet)
                        self.assertEqual(messages, [])

    def test_a_datagram_shorter_than_its_length_is_raw_and_a_cut_is_radius(self) -> None:
        """RFC 2865 section 3: a packet short of its Length on the wire is discarded; a capture cut is not."""
        from pcapkit.protocols.application.radius.protocol import RADIUS
        from pcapkit.protocols.transport.udp.protocol import UDP

        body = ACCESS_REQUEST[:53]
        for value in VALUES:
            for wire in (len(body), len(ACCESS_REQUEST)):
                datagram = struct.pack('!HHHH', 50000, 1812, 8 + wire, 0) + body
                with self.subTest(mimic=value, wire=wire), mimic(value), \
                        self.assertNoLogs('pcapkit', level='DEBUG'), collect_protocol_warnings() as messages:
                    udp = UDP(datagram, len(datagram))
                    if wire < len(ACCESS_REQUEST) and value != 'scapy':
                        self.assertEqual(type(udp.payload).__name__, 'Raw')
                        self.assertEqual(udp.payload.data, body)
                    else:
                        self.assertEqual(str(udp.protochain), 'UDP:RADIUS')
                        self.assertEqual(udp.payload.info.remainder, ACCESS_REQUEST[50:53])
                        self.assertEqual(RADIUS.from_data(udp.payload.info).data, body)
                self.assertEqual(messages, [])

    def test_a_cut_past_the_length_leaves_it_checked(self) -> None:
        """RFC 2865 section 3: a Length read whole is checked, whatever a cut past it leaves (#3890).

        A cut at or before the Length leaves it zeros, which the short read skips.
        """
        from pcapkit.protocols.application.radius.protocol import RADIUS
        from pcapkit.utilities.exceptions import ProtocolError

        for length in (18, 4097):
            packet = radius(1, 7, ACCESS_REQUEST[20:], length=length)
            for size in range(1, len(packet)):
                for value in VALUES:
                    if size < 4 or value == 'scapy':
                        outcome = 'accept'
                    else:
                        outcome = 'refuse' if value == 'wireshark' else 'warn'
                    with self.subTest(length=length, size=size, mimic=value), mimic(value):
                        if outcome == 'refuse':
                            with self.assertRaisesRegex(ProtocolError, rf'^RADIUS: invalid length: {length}$'):
                                self._parse(packet[:size])
                            continue
                        with collect_protocol_warnings() as messages:
                            layer = self._parse(packet[:size])
                            self.assertEqual(RADIUS.from_data(layer.info).data, packet[:size])
                        # NOTE: Once on the parse, once on the rebuild.
                        expected = [f'RADIUS: invalid length: {length}'] if outcome == 'warn' else []
                        self.assertEqual(messages, expected * 2)

    def _parse_unset(self, data: bytes):  # type: ignore[no-untyped-def]
        with mimic(None), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            return self._parse(data)

    def test_an_invalid_attribute_keeps_its_octets(self) -> None:
        """RFC 6929 section 2.8: an invalid attribute is kept, and the packet read on."""
        from pcapkit.protocols.application.radius.data import Text

        with collect_protocol_warnings():
            packet = self._parse(radius(1, 1, attr(4, b'\x01\x02\x03'), attr(1, b'ok')))
        self.assertEqual([attribute.value for attribute in packet.info.attributes], [b'\x01\x02\x03', Text(text='ok')])

    def test_a_concat_out_of_order_warns_once_per_type(self) -> None:
        with collect_protocol_warnings() as messages:
            self._parse(radius(1, 1, attr(79, b'a'), attr(1, b'x'), attr(79, b'b'), attr(1, b'y'), attr(79, b'c'),
                               attr(137, b'd'), attr(1, b'z'), attr(137, b'e')))
        self.assertEqual(messages, ['RADIUS: [Attribute 79] attributes not consecutive',
                                    'RADIUS: [Attribute 137] attributes not consecutive'])

    def test_a_refused_packet_is_quiet_under_udp(self) -> None:
        """A Length below 20, read on unset, is UDP's payload as Raw where ``wireshark`` refuses it (#2588)."""
        from pcapkit.protocols.transport.udp.protocol import UDP

        body = radius(1, 1, length=18)
        datagram = struct.pack('!HHHH', 1812, 1812, 8 + len(body), 0) + body
        with collect_protocol_warnings() as messages:
            udp = UDP(datagram, len(datagram))
        self.assertEqual(messages, ['RADIUS: invalid length: 18'])
        self.assertEqual(str(udp.protochain), 'UDP:RADIUS')
        with mimic('wireshark'), self.assertNoLogs('pcapkit', level='DEBUG'), \
                collect_protocol_warnings() as messages:
            udp = UDP(datagram, len(datagram))
        self.assertEqual(messages, [])
        self.assertEqual(type(udp.payload).__name__, 'Raw')
        self.assertEqual(udp.payload.data, body)

    ##########################################################################
    # Construction.
    ##########################################################################

    def test_make_round_trips(self) -> None:
        from pcapkit.const.radius.attribute import Attribute
        from pcapkit.const.radius.code import Code
        from pcapkit.const.radius.extended_attribute import ExtendedAttribute
        from pcapkit.protocols.application.radius.protocol import RADIUS

        stamp = datetime.datetime(2023, 11, 14, 22, 13, 20, tzinfo=datetime.timezone.utc)
        cases = (
            ({'code': Code.Access_Request, 'identifier': 7, 'authenticator': AUTHENTICATOR, 'attributes': [
                {'type': Attribute.User_Name, 'value': {'text': 'nemo'}},
                {'type': 2, 'value': bytes(range(16))},
                {'type': 4, 'value': {'address': '192.0.2.16'}},
                {'type': 5, 'value': {'value': 3}},
                {'type': 6, 'value': {'value': 2}},
                {'type': 79, 'value': EAP[:4]}, {'type': 79, 'value': EAP[4:], 'length': 8},
                {'type': 80, 'value': bytes(16)},
            ]}, ACCESS_REQUEST),
            ({'code': 2, 'authenticator': AUTHENTICATOR, 'trailer': b'\x00\x00', 'attributes': [
                {'type': 55, 'value': {'timestamp': stamp}}, {'type': 55, 'value': {'timestamp': 1700000000}},
                {'type': 95, 'value': {'address': ipaddress.ip_address('2001:db8::1')}},
                {'type': 97, 'value': {'prefix': '2001:db8::/32'}},
                {'type': 97, 'value': {'prefix': '2001:db8::/32', 'prefix_size': 8}},
                {'type': 124, 'value': {'value': 1 << 40}},
                {'type': 155, 'value': {'prefix': '192.0.2.0/24'}},
                {'type': 173, 'value': {'tlvs': [{'type': 1, 'data': b'ab'}, {'type': 2, 'length': 3, 'data': b'c'}]}},
                {'type': 26, 'value': {'vendor_id': 9, 'data': b'\x01\x05abc'}},
            ]}, radius(2, 0, attr(55, struct.pack('!I', 1700000000)), attr(55, struct.pack('!I', 1700000000)),
                       attr(95, bytes.fromhex('20010db8000000000000000000000001')),
                       attr(97, b'\x00\x20' + bytes.fromhex('20010db8')),
                       attr(97, b'\x00\x20' + bytes.fromhex('20010db800000000')),
                       attr(124, struct.pack('!Q', 1 << 40)), attr(155, b'\x00\x18\xc0\x00\x02\x00'),
                       attr(173, b'\x01\x04ab\x02\x03c'), attr(26, struct.pack('!I', 9) + b'\x01\x05abc'),
                       trailer=b'\x00\x00')),
            ({'code': 43, 'authenticator': AUTHENTICATOR, 'attributes': [
                {'type': 241, 'value': {'extended_type': ExtendedAttribute.Frag_Status, 'data': {'value': 1}}},
                {'type': 241, 'value': {'extended_type': 0xF11A,
                                        'data': {'vendor_id': 311, 'vendor_type': 5, 'data': b'ab'}}},
                {'type': 245, 'value': {'extended_type': 0xF501, 'more': True, 'data': b'a' * 251}},
                {'type': 245, 'value': {'extended_type': 0xF501, 'data': b'bc'}},
                {'type': 245, 'value': {'extended_type': 0xF501, 'truncation': True, 'data': {'text': 'x'}}},
            ]}, radius(43, 0, attr(241, b'\x01' + struct.pack('!I', 1)),
                       attr(241, b'\x1a' + struct.pack('!I', 311) + b'\x05ab'),
                       attr(245, b'\x01\x80' + b'a' * 251), attr(245, b'\x01\x00bc'), attr(245, b'\x01\x40x'))),
        )
        for kwargs, octets in cases:
            with self.subTest(octets=octets[:24].hex()), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                made = RADIUS.from_fields(**kwargs)
                self.assertEqual(made.data, octets)
                self.assertEqual(bytes(RADIUS.from_data(self._parse(made.data).info)), octets)

    def test_make_refuses_what_would_not_read_back(self) -> None:
        from pcapkit.protocols.application.radius.protocol import RADIUS
        from pcapkit.utilities.exceptions import FieldValueError, ProtocolError, UnexpectedKeyword

        naive = datetime.datetime(2023, 11, 14)
        cases = (
            ({'code': 'Access_Request'}, r'invalid code'),
            ({'code': 256}, r'invalid code'),
            ({'identifier': 256}, r'invalid identifier'),
            ({'authenticator': bytes(15)}, r'invalid authenticator: must be 16 octets'),
            ({'attributes': ['x']}, r"invalid attribute: 'x'"),
            ({'attributes': [{'type': 'User_Name', 'value': b'x'}]}, r'invalid attribute type'),
            ({'attributes': [{'type': 256, 'value': b'x'}]}, r'invalid attribute type'),
            ({'attributes': [{'type': 24, 'value': bytes(254)}]}, r'\[Attribute 24\] 256 octets, over 255$'),
            ({'attributes': [{'type': 24, 'value': b'x', 'length': 4}]}, r'invalid length: 4'),
            ({'attributes': [{'type': 24, 'value': 'x'}]}, r"invalid value: 'x'"),
            ({'attributes': [{'type': 24, 'value': {'x': 1}}]}, r'\[Attribute 24\] no constructor; give its octets'),
            ({'attributes': [{'type': 1, 'value': {'text': b'x'}}]}, r"invalid text: b'x'"),
            ({'attributes': [{'type': 5, 'value': {'value': 1 << 32}}]}, r'\[Attribute 5\] value'),
            ({'attributes': [{'type': 55, 'value': {'timestamp': naive}}]}, r'invalid timestamp'),
            ({'attributes': [{'type': 97, 'value': {'prefix': '2001:db8::/32', 'prefix_size': 17}}]},
             r'prefix size 17, over 16$'),
            ({'attributes': [{'type': 97, 'value': {'prefix': '2001:db8::/32', 'prefix_length': 48}}]},
             r'prefix length 48 is not that of'),
            ({'attributes': [{'type': 155, 'value': {'prefix': '192.0.2.1/24'}}]}, r'invalid prefix'),
            ({'attributes': [{'type': 173, 'value': {'tlvs': [{'type': 1, 'length': 9, 'data': b'ab'}]}}]},
             r'invalid TLV length: 9'),
            ({'attributes': [{'type': 173, 'value': {'tlvs': ['x']}}]}, r"invalid TLV: 'x'"),
            ({'attributes': [{'type': 96, 'value': {'x': 1}}]}, r'\[Attribute 96\] no constructor'),
            ({'attributes': [{'type': 137, 'value': {'x': 1}}]}, r'\[Attribute 137\] no constructor'),
            ({'attributes': [{'type': 241, 'value': {'extended_type': 0xF11A, 'data': {
                'vendor_id': 9, 'vendor_type': 1, 'data': 'x'}}}]}, r"\[Attribute 241\.26\] invalid data: 'x'"),
            ({'attributes': [{'type': 241, 'value': {'data': b'x'}}]}, r'no extended type'),
            ({'attributes': [{'type': 241, 'value': {'extended_type': 0xF201, 'data': b'x'}}]},
             r'extended type 0xf201 is not of'),
            ({'attributes': [{'type': 245, 'value': {'extended_type': 0xF501, 'more': 2, 'data': b'x'}}]},
             r'M flag'),
            ({'attributes': [{'type': 4, 'value': b'\x01\x02\x03'}]}, r'invalid ipv4addr: 3 octet\(s\)$'),
            ({'total_length': 30}, r'length 30 is not the 20 octet\(s\) of the packet$'),
            ({'total_length': 18, 'attributes': [{'type': 1, 'value': {'text': 'x'}}]},
             r'length 18 is not the 23 octet\(s\) of the packet$'),
        )
        for kwargs, message in cases:
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ProtocolError, message):
                RADIUS.from_fields(**kwargs)
        cut = self._parse(ACCESS_REQUEST[:23]).info
        self.assertEqual(cut.remainder, b'\x01\x06n')
        for remainder, message in ((1, r'invalid remainder: 1$'), (b'\x01\x03a', r"b'\\x01\\x03a' is no attribute"),
                                   (b'\x01\x01', r'is no attribute a cut ends inside$')):
            with self.subTest(remainder=remainder), self.assertRaisesRegex(ProtocolError, message):
                RADIUS.from_data({**cut.to_dict(), 'remainder': remainder})
        with self.assertRaisesRegex(ProtocolError, r"invalid remainder: b'\\x01' outside a cut packet$"):
            RADIUS.from_fields(remainder=b'\x01')
        with self.assertRaisesRegex(FieldValueError, r'^RADIUS: \[Attribute 4\] address: '):
            RADIUS.from_fields(attributes=[{'type': 4, 'value': {'address': '2001:db8::1'}}])
        with self.assertRaises(UnexpectedKeyword):
            RADIUS.from_fields(attributes=[{'type': 1, 'value': {'text': 'x', 'name': b''}}])
        with self.assertRaises(UnexpectedKeyword):
            RADIUS.from_fields(attributes=[{'type': 1, 'value': b'x', 'data': b''}])
        with self.assertRaises(UnexpectedKeyword):
            RADIUS.from_fields(attributes=[{'type': 173, 'value': {'tlvs': [{'type': 1, 'data': b'', 'x': 1}]}}])

    ##########################################################################
    # Bindings.
    ##########################################################################

    def test_udp_ports_1812_1813_and_3799_carry_it(self) -> None:
        from pcapkit.const.reg.apptype.udp import UDP as AppType_UDP
        from pcapkit.protocols.application.radius.protocol import RADIUS
        from pcapkit.protocols.transport.udp.protocol import UDP

        self.assertIs(RADIUS.index_member(), AppType_UDP.radius)
        for ports in ((50000, 1812), (1812, 50000), (50000, 1813), (3799, 50000)):
            with self.subTest(ports=ports):
                datagram = struct.pack('!HHHH', *ports, 8 + len(ACCESS_REQUEST), 0) + ACCESS_REQUEST
                udp = UDP(datagram, len(datagram))
                self.assertEqual(str(udp.protochain), 'UDP:RADIUS')
                self.assertEqual(udp.payload.info.attributes[0].value.text, 'nemo')

    def test_udp_ports_1645_1646_and_1700_are_not_radius(self) -> None:
        """IANA assigns 1645 to sightline, 1646 to sa-msg-port and 1700 to mps-raft, under every mimic."""
        from pcapkit.protocols.transport.udp.protocol import UDP

        for value in VALUES:
            for port in (1645, 1646, 1700):
                with self.subTest(mimic=value, port=port), mimic(value):
                    datagram = struct.pack('!HHHH', 50000, port, 8 + len(ACCESS_REQUEST), 0) + ACCESS_REQUEST
                    self.assertNotIn('RADIUS', str(UDP(datagram, len(datagram)).protochain))


@unittest.skipUnless(HAS_SCAPY, 'Scapy is not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy 2.8.0 reads each rule's packet as a ``Radius``, as the ``scapy`` rows have it."""

    def setUp(self) -> None:
        from scapy import VERSION

        skip_unless_pinned(self, 'scapy', VERSION)

    def test_scapy_reads_each_rule(self) -> None:
        from scapy.layers.inet import UDP
        from scapy.layers.radius import Radius

        for label, packet, _, _ in RULES:
            with self.subTest(case=label):
                datagram = struct.pack('!HHHH', 50000, 1812, 8 + len(packet), 0) + packet
                layer = UDP(datagram).payload
                self.assertIsInstance(layer, Radius)
                self.assertEqual(bytes(layer)[:20], packet[:20])

    def test_scapy_reads_a_datagram_shorter_than_its_length(self) -> None:
        from scapy.layers.inet import UDP
        from scapy.layers.radius import Radius

        body = ACCESS_REQUEST[:53]
        layer = UDP(struct.pack('!HHHH', 50000, 1812, 8 + len(body), 0) + body).payload
        self.assertIsInstance(layer, Radius)
        self.assertEqual(layer.len, len(ACCESS_REQUEST))

    def test_scapy_binds_no_port_but_1812_1813_and_3799(self) -> None:
        from scapy.layers.inet import UDP
        from scapy.layers.radius import Radius

        for port in (1645, 1646, 1700):
            with self.subTest(port=port):
                datagram = struct.pack('!HHHH', 50000, port, 8 + len(ACCESS_REQUEST), 0) + ACCESS_REQUEST
                self.assertNotIsInstance(UDP(datagram).payload, Radius)


if __name__ == '__main__':
    unittest.main()
