# -*- coding: utf-8 -*-
"""SNMPv2c over UDP, read through the vendored ``pycrate_asn1c`` modules (#3688).

* **With** ``pycrate``, :class:`SNMPv2cTests` reads each PDU of RFC 3416 and each
  value, round-trips every message byte for byte, a non-canonical encoding through
  ``raw``, refuses what is no SNMPv2c message, and holds the rules of RFC 3416 and
  RFC 3417 to the Mimic Mode table.
* **Without** it, :class:`MissingPycrateTests` refuses a parse and a build. The
  absence is faked by resetting the loader's cache, as for SNMPv1.

Every message is built in memory, so no capture is read.

"""
from __future__ import annotations

import importlib.util
import ipaddress
import unittest
import warnings
from unittest import mock

#: Test tier (#1958): a hand-picked round trip of a new dissector.
__tier__ = 'ALL'

HAS_PYCRATE = importlib.util.find_spec('pycrate_asn1dir') is not None


def ber(tag: 'int', *contents: 'bytes') -> 'bytes':
    """A BER element of ``contents``, its length in the shortest form (ITU-T X.690, section 8.1.3)."""
    body = b''.join(contents)
    if len(body) < 0x80:
        return bytes((tag, len(body))) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, 'big')
    return bytes((tag, 0x80 | len(size))) + size + body


def message(pdu: 'bytes', version: 'bytes' = b'\x01', community: 'bytes' = b'public') -> 'bytes':
    """A message of ``version`` and ``community`` carrying ``pdu`` (RFC 1901, section 3)."""
    return ber(0x30, ber(0x02, version), ber(0x04, community), pdu)


def pdu(tag: 'int', *bindings: 'bytes', rid: 'bytes' = b'\x01', status: 'bytes' = b'\x00',
        index: 'bytes' = b'\x00') -> 'bytes':
    """A PDU of context-specific ``tag`` (RFC 3416, section 3)."""
    return ber(tag, ber(0x02, rid), ber(0x02, status), ber(0x02, index), ber(0x30, *bindings))


def bulk(*bindings: 'bytes', rid: 'bytes' = b'\x01', repeaters: 'bytes' = b'\x00',
         repetitions: 'bytes' = b'\x0a') -> 'bytes':
    """A GetBulkRequest-PDU (RFC 3416, section 3)."""
    return ber(0xA5, ber(0x02, rid), ber(0x02, repeaters), ber(0x02, repetitions), ber(0x30, *bindings))


def binding(value: 'bytes', name: 'bytes' = bytes.fromhex('2b06010201010100')) -> 'bytes':
    """A VarBind of ``value``, for sysDescr.0 unless ``name`` is given."""
    return ber(0x30, ber(0x06, name), value)


def number(value: 'int') -> 'bytes':
    """The minimal two's-complement contents of ``value`` (ITU-T X.690, section 8.3)."""
    return value.to_bytes((value + (value < 0)).bit_length() // 8 + 1, 'big', signed=True)


#: A GetRequest-PDU for sysDescr.0, its value unSpecified.
GET = message(pdu(0xA0, binding(ber(0x05))))
#: A Response-PDU with one binding of each value alternative (RFC 3416, section 3).
EVERY_VALUE = message(pdu(0xA2, *(binding(value) for value in (
    ber(0x02, b'\xff'), ber(0x04, b'x'), ber(0x06, bytes.fromhex('2b0601')),
    ber(0x40, bytes.fromhex('c0000201')), ber(0x41, b'\x05'), ber(0x43, b'\x07'), ber(0x44, b'\x01\x02'),
    ber(0x46, b'\x01\x00'), ber(0x42, b'\x06'), ber(0x05), ber(0x80), ber(0x81), ber(0x82)))))


def udp(port: 'int', payload: 'bytes') -> 'object':
    """A UDP datagram from port 1024 to ``port``, parsed."""
    from pcapkit.protocols.transport.udp.protocol import UDP

    return UDP(UDP(srcport=1024, dstport=port, payload=payload).data)


@unittest.skipUnless(HAS_PYCRATE, 'pycrate not installed')
class SNMPv2cTests(unittest.TestCase):
    """SNMPv2c read, made and checked against RFC 3416 and RFC 3417."""

    def setUp(self) -> None:
        from pcapkit.utilities import config

        patcher = mock.patch.object(config, 'MIMIC', None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def parse(self, octets: 'bytes', mimic: 'object' = None) -> 'tuple[object, list[str]]':
        """``octets`` through the base, under ``mimic``, with the warnings it gave."""
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.utilities import config

        with mock.patch.object(config, 'MIMIC', mimic), warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            layer = SNMP(octets)
        return layer, [str(warning.message) for warning in caught]

    def test_the_ports_give_the_member(self) -> None:
        from pcapkit.protocols.application.snmpv2c.protocol import SNMPv2c

        for port in (161, 162):
            with self.subTest(port=port):
                layer = udp(port, GET)
                self.assertEqual(str(layer.protochain), 'UDP:SNMPv2c')
                self.assertIs(type(layer.payload), SNMPv2c)
                self.assertEqual(layer.payload.data, GET)
                self.assertIn('SNMPv2c', layer.protochain)

    def test_identity(self) -> None:
        from pcapkit.const.reg.apptype import UDP
        from pcapkit.const.snmpv2 import SNMPv2_PDUType
        from pcapkit.protocols.application.snmpv2c.protocol import SNMPv2c

        layer, _ = self.parse(GET)
        self.assertEqual((layer.alias, layer.info_name, layer.name, layer.length, layer.type),
                         ('SNMPv2c', 'snmp', 'Community-based Simple Network Management Protocol version 2',
                          len(GET), SNMPv2_PDUType.GetRequest_PDU))
        self.assertEqual(SNMPv2c.id(), ('SNMPv2c',))
        self.assertIs(SNMPv2c.index_member(), UDP.snmp)

    def test_each_pdu_round_trips(self) -> None:
        from pcapkit.const.snmpv2 import SNMPv2_ErrorStatus, SNMPv2_PDUType
        from pcapkit.protocols.application.snmp.data import PDU, BulkPDU
        from pcapkit.protocols.application.snmp.protocol import SNMP

        for tag in (0xA0, 0xA1, 0xA2, 0xA3, 0xA6, 0xA7, 0xA8):
            octets = message(pdu(tag, binding(ber(0x05)), status=b'\x05' if tag == 0xA2 else b'\x00'))
            with self.subTest(type=SNMPv2_PDUType(tag & 0x1F).name):
                layer, caught = self.parse(octets)
                self.assertEqual(caught, [])
                self.assertIs(type(layer.info.pdu), PDU)
                self.assertIs(layer.info.pdu.type, SNMPv2_PDUType(tag & 0x1F))
                self.assertNotIn('raw', layer.info)
                self.assertEqual(SNMP.from_data(layer.info).data, octets)
        layer, _ = self.parse(message(pdu(0xA2, status=b'\x05')))
        self.assertIs(layer.info.pdu.error_status, SNMPv2_ErrorStatus.genErr)
        octets = message(bulk(binding(ber(0x05)), repeaters=b'\x01'))
        layer, caught = self.parse(octets)
        self.assertEqual(caught, [])
        self.assertIs(type(layer.info.pdu), BulkPDU)
        self.assertEqual((layer.info.pdu.request_id, layer.info.pdu.non_repeaters,
                          layer.info.pdu.max_repetitions), (1, 1, 10))
        self.assertEqual(SNMP.from_data(layer.info).data, octets)

    def test_each_value_is_read(self) -> None:
        from pcapkit.protocols.application.snmp.protocol import SNMP, ValueType

        layer, caught = self.parse(EVERY_VALUE)
        self.assertEqual(caught, [])
        values = [(item.value.syntax, item.value.value) for item in layer.info.pdu.variable_bindings]
        self.assertEqual(values, [
            (ValueType.INTEGER, -1), (ValueType.STRING, b'x'), (ValueType.OBJECT, (1, 3, 6, 1)),
            (ValueType.ADDRESS, ipaddress.IPv4Address('192.0.2.1')), (ValueType.COUNTER, 5),
            (ValueType.TICKS, 7), (ValueType.ARBITRARY, b'\x01\x02'), (ValueType.BIG_COUNTER, 256),
            (ValueType.UNSIGNED, 6), (ValueType.UNSPECIFIED, None), (ValueType.NO_SUCH_OBJECT, None),
            (ValueType.NO_SUCH_INSTANCE, None), (ValueType.END_OF_MIB_VIEW, None),
        ])
        self.assertEqual(layer.info.pdu.variable_bindings[0].name, (1, 3, 6, 1, 2, 1, 1, 1, 0))
        self.assertEqual(SNMP.from_data(layer.info).data, EVERY_VALUE)

    def test_a_non_canonical_encoding_is_kept_in_raw(self) -> None:
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.protocols.application.snmpv2c.protocol import SNMPv2c

        long_form = b'\x30\x81' + bytes((len(GET) - 2,)) + GET[2:]
        padded = message(pdu(0xA0, binding(ber(0x05)), rid=b'\x00\x01'))
        for label, octets in (('a long-form length', long_form), ('a padded INTEGER', padded)):
            with self.subTest(case=label):
                layer, caught = self.parse(octets)
                self.assertEqual(caught, [])
                self.assertEqual(layer.info.raw, octets)
                self.assertEqual(layer.info.pdu.request_id, 1)
                self.assertEqual(SNMP.from_data(layer.info).data, octets)
                self.assertEqual(SNMPv2c(raw=octets).data, octets)

    def test_make_takes_each_form(self) -> None:
        """A member or an int for each enumeration, and each form of a binding and its value."""
        from pcapkit.const.snmpv2 import SNMPv2_ErrorStatus, SNMPv2_PDUType
        from pcapkit.protocols.application.snmp.data import Value, VarBind
        from pcapkit.protocols.application.snmp.protocol import SNMP, ValueType
        from pcapkit.protocols.application.snmpv2c.protocol import SNMPv2c

        response = message(pdu(0xA2, binding(ber(0x02, b'\x07')), binding(ber(0x40, bytes.fromhex('c0000201'))),
                               binding(ber(0x05)), binding(ber(0x04, b'abc')), rid=b'\x00', status=b'\x02'))
        bindings = [
            VarBind(name=(1, 3, 6, 1, 2, 1, 1, 1, 0), value=Value(syntax=ValueType.INTEGER, value=7)),
            {'name': [1, 3, 6, 1, 2, 1, 1, 1, 0], 'value': {'syntax': 'ipAddress-value', 'value': '192.0.2.1'}},
            ((1, 3, 6, 1, 2, 1, 1, 1, 0), (ValueType.UNSPECIFIED, None)),
            ((1, 3, 6, 1, 2, 1, 1, 1, 0), ('string-value', 'abc')),
        ]
        for type_, status in ((SNMPv2_PDUType.Response_PDU, SNMPv2_ErrorStatus.noSuchName), (2, 2)):
            with self.subTest(type=type_):
                layer = SNMP(version=1, community='public', type=type_, error_status=status,
                             variable_bindings=bindings)
                self.assertIs(type(layer), SNMPv2c)
                self.assertEqual(layer.data, response)
        address = SNMPv2c(type=2, variable_bindings=[((1, 3), ('ipAddress-value', ipaddress.IPv4Address('10.0.0.1')))])
        self.assertEqual(address.info.pdu.variable_bindings[0].value.value, ipaddress.IPv4Address('10.0.0.1'))
        made = SNMPv2c(type=5, non_repeaters=1, max_repetitions=10, variable_bindings=[((1, 3), ('unSpecified', None))])
        self.assertEqual(made.data, message(bulk(binding(ber(0x05), name=b'\x2b'), rid=b'\x00', repeaters=b'\x01'),
                                            community=b''))

    def test_make_refuses_what_is_no_message(self) -> None:
        from pcapkit.protocols.application.snmpv2c.protocol import SNMPv2c
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            'no type': ({}, r'^SNMPv2c: no PDU type; pass type$'),
            'the Trap-PDU': ({'type': 4}, '^SNMPv2c: invalid PDU type: 4, which RFC 3416 does not define$'),
            'a type past the registry': ({'type': 9}, '^SNMPv2c: invalid PDU type: 9, which RFC 3416 does not define$'),
            'a bool type': ({'type': True}, '^SNMPv2c: invalid PDU type: True$'),
            'a name for a type': ({'type': 'GetRequest_PDU'}, "^SNMPv2c: invalid PDU type: 'GetRequest_PDU'$"),
            "a bulk field on a GetRequest-PDU": ({'type': 0, 'non_repeaters': 1},
                                                 '^SNMPv2c: non_repeaters is not a field of a GetRequest_PDU$'),
            'an error-status on a GetBulkRequest-PDU': (
                {'type': 5, 'error_status': 1}, '^SNMPv2c: error_status is not a field of a GetBulkRequest_PDU$'),
            'a float request-id': ({'type': 0, 'request_id': 1.0}, '^SNMPv2c: invalid request-id: 1.0$'),
            'a community of another type': ({'type': 0, 'community': 1}, '^SNMPv2c: invalid community: 1$'),
            'another version': ({'version': 0, 'type': 0}, '^SNMPv2c: version=0 names another member$'),
            'bindings of a string': ({'type': 0, 'variable_bindings': 'x'},
                                     "^SNMPv2c: invalid variable-bindings: 'x'$"),
            'a binding of three': ({'type': 0, 'variable_bindings': [(1, 2, 3)]},
                                   r'^SNMPv2c: invalid VarBind: \(1, 2, 3\)$'),
            'a name of one arc': ({'type': 0, 'variable_bindings': [((1,), ('unSpecified', None))]},
                                  r'^SNMPv2c: invalid ObjectName: \(1,\)$'),
            'a value of one': ({'type': 0, 'variable_bindings': [((1, 3), (1,))]}, r'^SNMPv2c: invalid value: \(1,\)$'),
            'an unknown syntax': ({'type': 0, 'variable_bindings': [((1, 3), ('empty', None))]},
                                  "^SNMPv2c: invalid value: 'empty'$"),
            'a NULL with content': ({'type': 0, 'variable_bindings': [((1, 3), ('noSuchObject', 1))]},
                                    '^SNMPv2c: invalid noSuchObject: 1$'),
            'an address of another type': ({'type': 2, 'variable_bindings': [((1, 3), ('ipAddress-value', 1))]},
                                           '^SNMPv2c: invalid IpAddress: 1$'),
            'an address string': ({'type': 2, 'variable_bindings': [((1, 3), ('ipAddress-value', 'x'))]},
                                  "^SNMPv2c: invalid IpAddress: 'x'$"),
            'an OID of a string': ({'type': 2, 'variable_bindings': [((1, 3), ('objectID-value', '1.3'))]},
                                   "^SNMPv2c: invalid OBJECT IDENTIFIER: '1.3'$"),
            'an integer of a string': ({'type': 2, 'variable_bindings': [((1, 3), ('counter-value', '1'))]},
                                       "^SNMPv2c: invalid Counter32: '1'$"),
        }
        for label, (fields, error) in cases.items():
            with self.subTest(case=label):
                with self.assertRaisesRegex(ProtocolError, error):
                    SNMPv2c(**fields)

    def test_what_is_no_snmpv2c_message_is_refused(self) -> None:
        from pcapkit.protocols.application.snmpv2c.protocol import SNMPv2c
        from pcapkit.utilities.exceptions import ProtocolError

        trap = message(ber(0xA4, ber(0x06, b'\x2b'), ber(0x40, bytes(4)), ber(0x02, b'\x00'), ber(0x02, b'\x00'),
                           ber(0x43, b'\x00'), ber(0x30)))
        cases = {
            'the Trap-PDU': (trap, '^SNMPv2c: malformed message: '),
            'a tag past the PDUs': (message(pdu(0xA9)), '^SNMPv2c: malformed message: '),
            'an empty INTEGER': (message(pdu(0xA2, binding(ber(0x02)))), '^SNMPv2c: malformed message: '),
            'cut short': (GET[:-3], '^SNMPv2c: malformed message: '),
            'trailing octets': (GET + b'\x00', r'^SNMPv2c: 1 octet\(s\) after the message$'),
            'a VarBind component more': (message(pdu(0xA2, ber(0x30, ber(0x06, b'\x2b'), ber(0x05), ber(0x05)))),
                                         '^SNMPv2c: invalid VarBind: 3 components, not 2$'),
            'a PDU component more': (message(ber(0xA0, ber(0x02, b'\x01'), ber(0x02, b'\x00'), ber(0x02, b'\x00'),
                                                 ber(0x30), ber(0x02, b'\x00'))),
                                     '^SNMPv2c: invalid PDU: 5 components, not 4$'),
            'a Message component more': (GET[:1] + bytes((GET[1] + 3,)) + GET[2:] + ber(0x02, b'\x00'),
                                         '^SNMPv2c: invalid Message: 4 components, not 3$'),
            'another version': (message(pdu(0xA0), version=b'\x00'), '^SNMPv2c: invalid version: 0$'),
        }
        for label, (octets, error) in cases.items():
            with self.subTest(case=label):
                with self.assertRaisesRegex(ProtocolError, error):
                    SNMPv2c(octets)
                self.assertNotIn('SNMPv2c', udp(161, octets).protochain)

    def test_the_rules_follow_the_mimic_table(self) -> None:
        """Unset, each warns on a parse and refuses a build; an engine accepts or refuses as the table says."""
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        indefinite = b'\x30\x80' + GET[2:] + b'\x00\x00'
        constructed = message(pdu(0xA2, binding(ber(0x24, ber(0x04, b'ab'), ber(0x04, b'cd')))))

        def value(tag: 'int', content: 'bytes', alternative: 'str', kind: 'str', low: 'int', high: 'int',
                  read: 'int') -> 'tuple[bytes, str, dict[str, object]]':
            """A Response-PDU binding ``content`` as ``alternative``, its warning and the fields building it."""
            return (message(pdu(0xA2, binding(ber(tag, content)))),
                    f'SNMPv2c: invalid {kind}: {read}, past {low} to {high}',
                    {'type': 2, 'variable_bindings': [((1, 3), (alternative, read))]})

        def counter(read: 'int') -> 'tuple[bytes, str, dict[str, object]]':
            return value(0x41, number(read), 'counter-value', 'Counter32', 0, 4294967295, read)

        def unsigned(read: 'int') -> 'tuple[bytes, str, dict[str, object]]':
            return value(0x42, number(read), 'unsigned-integer-value', 'Unsigned32', 0, 4294967295, read)

        def big(read: 'int') -> 'tuple[bytes, str, dict[str, object]]':
            return value(0x46, number(read), 'big-counter-value', 'Counter64', 0, 18446744073709551615, read)

        def request(rid: 'int') -> 'tuple[bytes, str, dict[str, object]]':
            return (message(pdu(0xA0, rid=number(rid))),
                    f'SNMPv2c: invalid request-id: {rid}, past -2147483648 to 2147483647',
                    {'type': 0, 'request_id': rid})

        long_sub = b'\x2b\x90\x80\x80\x80\x00'
        many = b'\x2b' + b'\x01' * 128
        sites = {
            # label: (octets, the warning, fields of a build breaking it, or None, Wireshark, Scapy)
            'definite': (indefinite, 'SNMPv2c: invalid encoding: an indefinite length, where only the definite '
                         'form is used', None, None, 'refuse'),
            'primitive': (constructed, 'SNMPv2c: invalid encoding: a constructed encoding of a simple type, '
                          'where only the primitive form is used', None, None, 'refuse'),
            # dissect_ber_integer reads up to eight octets, or nine with a leading zero
            'a request-id past 2**31': (*request(1 << 31), 'accept', 'accept'),
            'a request-id of eight octets': (*request(1 << 62), 'accept', 'accept'),
            'a request-id of nine octets': (*request(1 << 63), 'accept', 'accept'),
            'a request-id past 64 bits': (*request(1 << 64), None, 'accept'),
            'an error-index below 0': (message(pdu(0xA2, index=b'\xff')),
                                       'SNMPv2c: invalid error-index: -1, past 0 to 2147483647',
                                       {'type': 2, 'error_index': -1}, 'accept', 'accept'),
            'a bulk request-id': (message(bulk(rid=number(1 << 31))),
                                  'SNMPv2c: invalid request-id: 2147483648, past -2147483648 to 2147483647',
                                  {'type': 5, 'request_id': 1 << 31}, None, 'accept'),
            'non-repeaters': (message(bulk(repeaters=b'\xff')),
                              'SNMPv2c: invalid non-repeaters: -1, past 0 to 2147483647',
                              {'type': 5, 'non_repeaters': -1}, None, 'accept'),
            'max-repetitions': (message(bulk(repetitions=number(1 << 31))),
                                'SNMPv2c: invalid max-repetitions: 2147483648, past 0 to 2147483647',
                                {'type': 5, 'max_repetitions': 1 << 31}, None, 'accept'),
            'an Integer32': (*value(0x02, number(1 << 31), 'integer-value', 'Integer32', -2147483648, 2147483647,
                                    1 << 31), None, 'accept'),
            # dissect_snmp_VarBind decodes up to eight octets, and a ninth, leading zero
            # but for an Unsigned32, a signed field; past that it flags the value
            'a Counter32': (*counter(1 << 32), 'accept', 'accept'),
            'an Unsigned32 of eight octets': (*unsigned(1 << 62), 'accept', 'accept'),
            'an Unsigned32 of nine octets': (*unsigned(1 << 63), None, 'accept'),
            'a Counter32 of nine octets': (*counter(1 << 63), 'accept', 'accept'),
            'a Counter32 past 64 bits': (*counter(1 << 64), None, 'accept'),
            'a TimeTicks below 0': (*value(0x43, b'\xff', 'timeticks-value', 'TimeTicks', 0, 4294967295, -1),
                                    'accept', 'accept'),
            'a Counter64 past 64 bits': (*big(1 << 64), None, 'accept'),
            'a string-value': (message(pdu(0xA2, binding(ber(0x04, bytes(65536))))),
                               'SNMPv2c: invalid OCTET STRING: 65536 octets, past 65535',
                               {'type': 2, 'variable_bindings': [((1, 3), ('string-value', bytes(65536)))]},
                               'accept', 'accept'),
            'an IpAddress': (message(pdu(0xA2, binding(ber(0x40, b'\x01\x02\x03')))),
                             'SNMPv2c: invalid IpAddress: 3 octet(s), not 4',
                             {'type': 2, 'variable_bindings': [((1, 3), ('ipAddress-value', b'\x01\x02\x03'))]},
                             'accept', 'refuse'),
            'an OID value of a long sub-identifier': (message(pdu(0xA2, binding(ber(0x06, long_sub)))),
                                                      'SNMPv2c: invalid OBJECT IDENTIFIER: sub-identifier '
                                                      '4294967296, past 4294967295',
                                                      {'type': 2, 'variable_bindings': [
                                                          ((1, 3), ('objectID-value', (1, 3, 1 << 32)))]},
                                                      'accept', 'accept'),
            'an OID value of many sub-identifiers': (message(pdu(0xA2, binding(ber(0x06, many)))),
                                                     'SNMPv2c: invalid OBJECT IDENTIFIER: 130 sub-identifiers, '
                                                     'past 128', None, 'accept', 'accept'),
            'a name of many sub-identifiers': (message(pdu(0xA2, binding(ber(0x05), name=many))),
                                               'SNMPv2c: invalid ObjectName: 130 sub-identifiers, past 128',
                                               {'type': 2, 'variable_bindings': [
                                                   ((1, 3) + (1,) * 128, ('unSpecified', None))]},
                                               'accept', 'accept'),
            'a name of a long sub-identifier': (message(pdu(0xA2, binding(ber(0x05), name=long_sub))),
                                                'SNMPv2c: invalid ObjectName: sub-identifier 4294967296, past '
                                                '4294967295', {'type': 2, 'variable_bindings': [
                                                    ((1, 3, 1 << 32), ('unSpecified', None))]},
                                                None, 'accept'),
        }
        for label, (octets, warning, fields, wireshark, scapy) in sites.items():
            for mimic, verdict in ((None, None), ('dpkt', None), ('wireshark', wireshark), ('scapy', scapy)):
                with self.subTest(site=label, mimic=mimic):
                    if verdict == 'refuse':
                        with mock.patch.object(config, 'MIMIC', mimic):
                            with self.assertRaisesRegex(ProtocolError, f'^{warning}$'.replace('(', r'\(')
                                                        .replace(')', r'\)')):
                                SNMP(octets)
                    else:
                        layer, caught = self.parse(octets, mimic)
                        self.assertEqual(caught, [] if verdict == 'accept' else [warning])
                        with mock.patch.object(config, 'MIMIC', mimic), warnings.catch_warnings():
                            warnings.simplefilter('ignore')
                            self.assertEqual(SNMP.from_data(layer.info).data, octets)
                    if fields is None:
                        continue
                    with mock.patch.object(config, 'MIMIC', mimic):
                        if verdict == 'accept':
                            self.assertEqual(SNMP(SNMP(version=1, **fields).data).data,
                                             SNMP(version=1, **fields).data)
                        else:
                            with self.assertRaises(ProtocolError):
                                SNMP(version=1, **fields)

    def test_each_rule_warns_once(self) -> None:
        """Every offending field warns, but an encoding rule once per message."""
        _, caught = self.parse(message(pdu(0xA2, rid=number(1 << 31), index=b'\xff')))
        self.assertEqual(caught, ['SNMPv2c: invalid request-id: 2147483648, past -2147483648 to 2147483647',
                                  'SNMPv2c: invalid error-index: -1, past 0 to 2147483647'])
        nested = message(pdu(0xA2, binding(ber(0x24, ber(0x04, b'a'))), binding(ber(0x24, ber(0x04, b'b')))))
        _, caught = self.parse(nested)
        self.assertEqual(len(caught), 1)

    def test_an_error_status_past_the_registry_stays_an_int(self) -> None:
        """error-status is an ``INTEGER``, which the registry bounds at 0 and ``2**31-1``."""
        from pcapkit.const.snmpv2 import SNMPv2_ErrorStatus
        from pcapkit.protocols.application.snmp.protocol import SNMP

        for octets, value in ((b'\xff', -1), (b'\x13', SNMPv2_ErrorStatus(19))):
            with self.subTest(value=value):
                layer, caught = self.parse(message(pdu(0xA2, status=octets)))
                self.assertEqual(caught, [])
                self.assertEqual(layer.info.pdu.error_status, value)
                self.assertIs(type(layer.info.pdu.error_status), type(value))
                self.assertEqual(SNMP.from_data(layer.info).data, message(pdu(0xA2, status=octets)))

    def test_an_encoder_failure_is_refused(self) -> None:
        """pycrate's encoder raises from its own hierarchies, which a build reports as its own."""
        from pcapkit.protocols.application.snmpv2c import protocol as snmpv2c
        from pcapkit.utilities.exceptions import ProtocolError

        copy = snmpv2c._message
        with mock.patch.object(snmpv2c, '_message', lambda module: FailingEncoder(copy(module))), \
                self.assertRaisesRegex(ProtocolError, '^SNMPv2c: cannot encode message: no encoding$'):
            snmpv2c.SNMPv2c(type=0)

class FailingEncoder:
    """A vendored copy whose encoder raises, as pycrate's does; every other name is the copy's."""

    def __init__(self, spec: 'object') -> None:
        self._spec = spec

    def __getattr__(self, name: 'str') -> 'object':
        return getattr(self._spec, name)

    def set_val(self, value: 'object') -> 'None':  # pylint: disable=unused-argument
        raise ValueError('no encoding')


class MissingPycrateTests(unittest.TestCase):
    """Without ``pycrate``, SNMPv2c is refused, and stays ``Raw`` behind UDP."""

    def setUp(self) -> None:
        from pcapkit.protocols.application.snmp import protocol as snmp_module

        for patcher in (mock.patch.object(snmp_module, '_PYCRATE', None),
                        mock.patch('pcapkit.utilities.warnings._MISSING_EXTRAS', {'asn1'})):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_a_parse_and_a_build_are_refused(self) -> None:
        from pcapkit.protocols.application.snmpv2c.protocol import SNMPv2c
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, '^SNMP: decoding needs the optional "pycrate" dependency'):
            SNMPv2c(GET)
        with self.assertRaisesRegex(ProtocolError, '^SNMP: encoding needs the optional "pycrate" dependency'):
            SNMPv2c(type=0)
        self.assertIs(type(udp(161, GET).payload), Raw)


if __name__ == '__main__':
    unittest.main()
