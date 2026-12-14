# -*- coding: utf-8 -*-
"""SIMCO at SCTP payload protocol identifier 15 (#3010).

A layer reads one message of RFC 4540, section 4, with its attributes, unpadded
(RFC 4540, section 4.3), and rebuilds byte for byte. A message breaking a format or
value rule, or holding other attributes than its type does (RFC 4540, section 5),
or a request holding its address tuples at other locations (RFC 4540, sections
8.3.1, 8.4.1 and 8.8.2), warns on a parse and on a rebuild and is refused on a
construction, under every ``MIMIC``, as no engine dissects SIMCO; a reply holding
its address tuples in any order is read silently. A message whose structure breaks
is refused, and kept as ``Raw`` behind SCTP.

"""
from __future__ import annotations

import re
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'


def sctp(raw: bytes, ppid: int = 15) -> 'object':
    """The layer SCTP dispatches a DATA chunk of ``raw`` to."""
    from pcapkit.protocols.transport.sctp.protocol import SCTP

    chunk = bytes([0, 3]) + (16 + len(raw)).to_bytes(2, 'big') + bytes(8) + ppid.to_bytes(4, 'big') + raw
    packet = bytes.fromhex('0d0d0d0d' '00000001' '00000000') + chunk + bytes(-len(chunk) % 4)
    return SCTP(packet, len(packet)).payload


def tlv(code: int, value: bytes) -> bytes:
    """A SIMCO attribute, whose length counts its value alone."""
    return code.to_bytes(2, 'big') + len(value).to_bytes(2, 'big') + value


def message(kind: int, subtype: int, attributes: bytes = b'') -> bytes:
    """A SIMCO message of transaction 1."""
    return bytes([kind, subtype]) + len(attributes).to_bytes(2, 'big') + (1).to_bytes(4, 'big') + attributes


VERSION = tlv(0x01, bytes([3, 0, 0, 0]))
LIFETIME = tlv(0x07, (60).to_bytes(4, 'big'))
TUPLE4 = tlv(0x09, bytes([0x01, 32, 17, 1]) + (5060).to_bytes(2, 'big') + (2).to_bytes(2, 'big') + bytes([10, 0, 0, 1]))
TUPLE6 = tlv(0x09, bytes([0x02, 128, 6, 2]) + (80).to_bytes(2, 'big') + (1).to_bytes(2, 'big') + bytes(15) + b'\x01')
WILDCARD = tlv(0x09, bytes([0x11, 0, 17, 3]))
INTERNAL = tlv(0x09, bytes([0x11, 0, 17, 0]))
REPLY = tlv(0x05, (7).to_bytes(4, 'big')) + tlv(0x06, (3).to_bytes(4, 'big')) + LIFETIME
STATUS = tlv(0x05, (7).to_bytes(4, 'big')) + tlv(0x06, (3).to_bytes(4, 'big')) + tlv(0x0B, bytes([3, 3, 0, 0]))

#: Messages each holding the attributes its type does (RFC 4540, section 5), an
#: attribute of each format among them (RFC 4540, section 4.3), by type.
MESSAGES = {
    'SE request': message(0x01, 0x01, VERSION + tlv(0x02, b'chal')),
    'SE positive reply': message(0x02, 0x01, tlv(0x04, bytes([0xD1, 0b11110101, 0, 0]) + (60).to_bytes(4, 'big'))),
    'PRR request': message(0x01, 0x11, tlv(0x0A, bytes([0b01100101, 17]) + (2).to_bytes(2, 'big')) + LIFETIME
                           + tlv(0x06, (3).to_bytes(4, 'big'))),
    'PES positive reply': message(0x02, 0x23, tlv(0x05, (7).to_bytes(4, 'big')) + tlv(0x06, (3).to_bytes(4, 'big'))
                                  + tlv(0x0B, bytes([3, 3, 0, 0])) + INTERNAL + TUPLE4 + TUPLE6 + WILDCARD
                                  + LIFETIME + tlv(0x08, b'owner!')),
    'PRR positive reply': message(0x02, 0x11, REPLY + TUPLE6),
    'PRR positive reply of a twice NAT': message(0x02, 0x11, REPLY + TUPLE6 + TUPLE4),
    'PER positive reply of a traditional NAT': message(0x02, 0x12, REPLY + TUPLE6),
    'PES positive reply of a traditional NAT': message(0x02, 0x23, STATUS + INTERNAL + TUPLE6 + WILDCARD + LIFETIME
                                                       + tlv(0x08, b'owner!')),
    'PDR request': message(0x01, 0x14, INTERNAL + WILDCARD + LIFETIME),
    # A reply's address tuples in any order (RFC 4540, sections 6, 8.3.2 and 8.4.2).
    'PRR positive reply, at the inside': message(0x02, 0x11, REPLY + TUPLE4),
    'PER positive reply of a pure firewall': message(0x02, 0x12, REPLY + INTERNAL + WILDCARD),
    'PER positive reply, inside first': message(0x02, 0x12, REPLY + TUPLE4 + TUPLE6),
    'PDS positive reply, external first': message(0x02, 0x24, tlv(0x05, bytes(4)) + WILDCARD + INTERNAL
                                                  + LIFETIME + tlv(0x08, b'x')),
    'PRL positive reply': message(0x02, 0x22, tlv(0x05, (7).to_bytes(4, 'big')) * 3),
    'protocol version mismatch': message(0x03, 0x22, VERSION),
    'BFM notification': message(0x04, 0x01),
}

#: Messages breaking a rule, by what each warns.
NONCONFORMING = (
    (message(1, 0x30), 'SIMCO: invalid sub-type: 0x30 of basic type 0x01, not one it defines'),
    (message(1, 1, VERSION + tlv(0x0C, b'x')), 'SIMCO: invalid attribute type: 0x000c, not one RFC 4540 defines'),
    (message(1, 1, VERSION + tlv(0x02, bytes(4097))),
     'SIMCO: invalid attribute length: 4097 of type 0x0002, more than 4096'),
    (message(2, 0x24, tlv(0x05, bytes(4)) + INTERNAL + WILDCARD + LIFETIME + tlv(0x08, bytes(256))),
     'SIMCO: invalid attribute length: 256 of type 0x0008, more than 255'),
    (message(1, 0x14, tlv(0x09, bytes([0x11, 0, 17, 4])) + WILDCARD + LIFETIME),
     'SIMCO: invalid location: 4 of attribute type 0x0009, not one it defines'),
    (message(2, 1, tlv(0x04, bytes([0x01, 0b11110101, 0, 0]) + bytes(4))),
     'SIMCO: invalid MB type: 0x01, translation without NAT'),
    (message(1, 0x14, tlv(0x09, bytes([0x01, 32, 17, 0, 0, 80, 0, 0, 10, 0, 0, 1])) + WILDCARD + LIFETIME),
     'SIMCO: invalid port range: 0, not at least 1'),
    (message(1, 0x11, tlv(0x0A, bytes([0b11100101, 17, 0, 2])) + LIFETIME),
     'SIMCO: invalid nat_mode: 3 of attribute type 0x000a, not one it defines'),
    (message(1, 0x12, tlv(0x0B, bytes([3, 0, 0, 0])) + INTERNAL + WILDCARD + LIFETIME),
     'SIMCO: invalid direction: 0 of attribute type 0x000b, not one it defines'),
    (message(4, 1, VERSION), 'SIMCO: invalid composition: 1 attribute(s) of type 0x0001 in message type 0x04/0x01, not 0'),
    (message(3, 0x12, LIFETIME),
     'SIMCO: invalid composition: 1 attribute(s) of type 0x0007 in message type 0x03/0x12, not 0'),
    (message(1, 1), 'SIMCO: invalid composition: 0 attribute(s) of type 0x0001 in message type 0x01/0x01, not 1'),
    (message(1, 1, VERSION + tlv(0x02, b'a') + tlv(0x02, b'b')),
     'SIMCO: invalid composition: 2 attribute(s) of type 0x0002 in message type 0x01/0x01, not 0 to 1'),
    (message(2, 0x11, tlv(0x05, bytes(4)) + tlv(0x06, bytes(4)) + LIFETIME),
     'SIMCO: invalid composition: 0 attribute(s) of type 0x0009 in message type 0x02/0x11, not 1 to 2'),
    (message(2, 2), 'SIMCO: invalid composition: no attribute of type 0x0002 or 0x0003 in message type 0x02/0x02'),
    (message(1, 0x12, tlv(0x0B, bytes([3, 3, 0, 0])) + WILDCARD * 2 + LIFETIME),
     'SIMCO: invalid composition: address tuples at 0x03, 0x03 in message type 0x01/0x12, not 0x00, 0x03'),
    (message(1, 0x13, tlv(0x0B, bytes([3, 3, 0, 0])) + WILDCARD + INTERNAL + LIFETIME + tlv(0x05, bytes(4))),
     'SIMCO: invalid composition: address tuples at 0x03, 0x00 in message type 0x01/0x13, not 0x00, 0x03'),
    (message(1, 0x14, INTERNAL * 2 + LIFETIME),
     'SIMCO: invalid composition: address tuples at 0x00, 0x00 in message type 0x01/0x14, not 0x00, 0x03'),
    (message(2, 0x12, REPLY),
     'SIMCO: invalid composition: 0 attribute(s) of type 0x0009 in message type 0x02/0x12, not 1 to 2'),
    (message(2, 0x23, tlv(0x05, bytes(4)) + tlv(0x06, bytes(4)) + tlv(0x0B, bytes([3, 3, 0, 0])) + INTERNAL + WILDCARD
             + LIFETIME + tlv(0x08, b'x')),
     'SIMCO: invalid composition: 2 attribute(s) of type 0x0009 in message type 0x02/0x23, not 3 to 4'),
)

#: Messages whose structure breaks, by what each refusal reads.
MALFORMED = (
    (message(5, 1), 'SIMCO: unsupported basic type: 0x05'),
    (message(1, 1) + b'\x00', 'SIMCO: invalid message length: 0, of 1 octet(s)'),
    (message(1, 1, tlv(0x01, bytes(3))), 'SIMCO: invalid attribute length: 3 of type 0x0001, not 4'),
    (message(1, 1, tlv(0x09, bytes([0x21, 0, 17, 1]))), "SIMCO: invalid address tuple: b'!\\x00\\x11\\x01'"),
    (message(1, 1, b'\x00\x01\x00\x08\x03\x00\x00\x00'), 'SIMCO: invalid attribute length: 8, of 4 octet(s) left'),
    (message(1, 1)[:7], 'SIMCO: invalid format: 7 octet(s) for the header'),
    (message(1, 1, b'\x00\x01'), 'SIMCO: invalid format: 2 octet(s) left for an attribute'),
)


class SIMCOTests(unittest.TestCase):
    """SIMCO messages."""

    def test_each_message_round_trips(self) -> None:
        from pcapkit.protocols.application.simco.protocol import SIMCO

        for kind, raw in MESSAGES.items():
            with self.subTest(message=kind):
                with collect_protocol_warnings() as caught:
                    layer = sctp(raw)
                self.assertEqual(caught, [])
                self.assertIsInstance(layer, SIMCO)
                self.assertEqual((layer.info.type, layer.info.subtype, layer.info.tid), (raw[0], raw[1], 1))
                for data in (layer.info, layer.info.to_dict()):
                    self.assertEqual(SIMCO.from_data(data).data, raw)
                self.assertEqual(SIMCO.from_fields(type=raw[0], subtype=raw[1], tid=1,
                                                   attributes=layer.info.attributes).data, raw)

    def test_each_attribute_format_is_read(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.application.simco.protocol import SIMCO

        def attributes(kind: str) -> 'tuple':
            raw = MESSAGES[kind]
            return SIMCO(raw, len(raw)).info.attributes

        version, challenge = attributes('SE request')
        self.assertEqual((version.major, version.minor, challenge.value), (3, 0, b'chal'))
        capabilities, = attributes('SE positive reply')
        self.assertEqual((capabilities.mb_type, capabilities.internal_version, capabilities.lifetime), (0xD1, 1, 60))
        prr, lifetime, group = attributes('PRR request')
        self.assertEqual((prr.protocol, prr.port_range, lifetime.value, group.value), (TransType.UDP, 2, 60, 3))
        names = [type(item).__name__ for item in attributes('PES positive reply')]
        self.assertEqual(names, ['IntegerAttribute', 'IntegerAttribute', 'PERParameterSetAttribute',
                                 'AddressTupleAttribute', 'AddressTupleAttribute', 'AddressTupleAttribute',
                                 'AddressTupleAttribute', 'IntegerAttribute', 'OctetsAttribute'])
        _, _, per, internal, tuple4, tuple6, wildcard, _, owner = attributes('PES positive reply')
        self.assertEqual([item.location for item in (internal, tuple4, tuple6, wildcard)], [0, 1, 2, 3])
        self.assertEqual((str(tuple4.address), tuple4.port, tuple4.port_range, tuple4.prefix), ('10.0.0.1', 5060, 2, 32))
        self.assertIs(tuple4.protocol, TransType.UDP)
        self.assertEqual((str(tuple6.address), tuple6.prefix), ('::1', 128))
        self.assertNotIn('address', wildcard)
        self.assertEqual((per.parity, per.direction, owner.value), (3, 3, b'owner!'))

    def test_make_takes_an_int_or_a_transport_member(self) -> None:
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.application.simco.protocol import SIMCO

        raw = MESSAGES['PDR request']
        for protocol in (TransType.UDP, 17):
            with self.subTest(protocol=protocol):
                address = {'type': 9, 'kind': 1, 'version': 1, 'protocol': protocol, 'location': 3}
                self.assertEqual(SIMCO.from_fields(type=1, subtype=0x14, tid=1, attributes=[
                    {**address, 'location': 0}, address, {'type': 7, 'value': 60}]).data, raw)

    def test_a_construction_is_refused_what_it_cannot_make(self) -> None:
        from pcapkit.protocols.application.simco.protocol import SIMCO
        from pcapkit.utilities.exceptions import ProtocolError

        raw = MESSAGES['BFM notification']
        self.assertEqual(SIMCO(raw, len(raw)).name, 'Simple Middlebox Configuration')
        for attributes, refused in (
                (['x'], "invalid attribute: 'x'"),
                ([{'type': 0x01}], "invalid format: no 'major' given"),
                ([{'type': 0x02, 'value': 'x'}], "invalid attribute value: 'x'"),
                ([{'type': 0x02, 'value': b'ab', 'length': 3}], 'invalid attribute length: 3, of 2 octet(s)'),
                ([{'type': 0x02, 'value': bytes(0x10000)}], 'invalid attribute length: None, of 65536 octet(s)'),
                ([{'type': 0x09, 'kind': 1, 'version': 1, 'port': 80}],
                 'invalid address tuple: full address fields given for kind 1'),
                ([{'type': 0x09, 'version': 3, 'address': '10.0.0.1'}],
                 'invalid address tuple: IP version 3 of full addresses'),
                ([{'type': 0x02, 'value': bytes(0x8000)}] * 2, 'invalid message length: 65544 octet(s)'),
        ):
            with self.subTest(refused=refused), self.assertRaisesRegex(ProtocolError, f'^SIMCO: {re.escape(refused)}$'):
                SIMCO.from_fields(type=1, subtype=1, attributes=attributes)
        with self.assertRaisesRegex(ProtocolError, "^SIMCO: invalid format: no 'type' and 'subtype' given$"):
            SIMCO.from_fields(type=1)

    def test_a_rule_broken_warns_and_is_refused_on_a_construction(self) -> None:
        from pcapkit.protocols.application.simco.protocol import SIMCO
        from pcapkit.utilities.exceptions import ProtocolError

        for value in VALUES:
            for raw, warned in NONCONFORMING:
                with self.subTest(mimic=value, warned=warned), mimic(value):
                    with collect_protocol_warnings() as caught:
                        layer = SIMCO(raw, len(raw))
                    self.assertEqual(caught, [warned])
                    with collect_protocol_warnings() as caught:
                        self.assertEqual(SIMCO.from_data(layer.info).data, raw)
                    self.assertEqual(caught, [warned])
                    with self.assertRaisesRegex(ProtocolError, '^SIMCO: invalid '):
                        SIMCO.from_fields(**SIMCO._make_data(layer.info))

    def test_a_broken_structure_is_refused(self) -> None:
        from pcapkit.protocols.application.simco.protocol import SIMCO
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        for raw, refused in MALFORMED:
            with self.subTest(refused=refused):
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(refused)}$'):
                    SIMCO(raw, len(raw))
                with collect_protocol_warnings() as caught:
                    self.assertIsInstance(sctp(raw), Raw)
                self.assertEqual(caught, [])

    def test_index_member_is_the_sctp_port(self) -> None:
        from pcapkit.const.reg.apptype.sctp import SCTP
        from pcapkit.protocols.application.simco.protocol import SIMCO

        self.assertIs(SIMCO.index_member(), SCTP.simco)
        self.assertEqual(SIMCO.id(), ('SIMCO',))


if __name__ == '__main__':
    unittest.main()
