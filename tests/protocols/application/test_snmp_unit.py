# -*- coding: utf-8 -*-
"""SNMPv1 over UDP ports 161 and 162, decoded with ``pycrate`` (#2979).

* **With** ``pycrate``, :class:`SNMPTests` reads each PDU and value, round-trips
  every message byte for byte, a non-canonical encoding through ``raw``, refuses
  what is no SNMPv1 message, and holds the rules of RFC 1155 and RFC 1157 to the
  Mimic Mode table.
* **Without** it, :class:`MissingPycrateTests` refuses a parse and a build, and a
  datagram at either port stays ``Raw``. The absence is faked by resetting the
  loader's cache, as for NGAP, so it runs wherever ``pycrate`` is installed too.

Every message is built in memory, so no capture is read.

"""
from __future__ import annotations

import importlib.util
import io
import ipaddress
import sys
import unittest
import warnings
from unittest import mock

from tests.protocols.application._snmp import MissingPycrateMixin, SNMPMixin, udp

#: Test tier (#1958): a hand-picked round trip of a new dissector.
__tier__ = 'ALL'

HAS_PYCRATE = importlib.util.find_spec('pycrate_asn1dir') is not None


def ber(tag: 'int', *contents: 'bytes') -> 'bytes':
    """A BER element of ``contents``, its length in the short form where it fits (ITU-T X.690, section 8.1.3)."""
    body = b''.join(contents)
    if len(body) < 0x80:
        return bytes((tag, len(body))) + body
    return bytes((tag, 0x81, len(body))) + body


def message(pdu: 'bytes', version: 'bytes' = b'\x00', community: 'bytes' = b'public') -> 'bytes':
    """A message of ``version`` and ``community`` carrying ``pdu`` (RFC 1157, section 4)."""
    return ber(0x30, ber(0x02, version), ber(0x04, community), pdu)


def pdu(tag: 'int', *bindings: 'bytes', status: 'bytes' = b'\x00', index: 'bytes' = b'\x00') -> 'bytes':
    """A PDU of context-specific ``tag``, request-id 1 (RFC 1157, section 4.1.1)."""
    return ber(tag, ber(0x02, b'\x01'), ber(0x02, status), ber(0x02, index), ber(0x30, *bindings))


def binding(value: 'bytes', name: 'bytes' = bytes.fromhex('2b06010201010100')) -> 'bytes':
    """A VarBind of ``value``, for sysDescr.0 unless ``name`` is given."""
    return ber(0x30, ber(0x06, name), value)


#: A GetRequest-PDU for sysDescr.0.
GET = message(pdu(0xA0, binding(ber(0x05))))
#: A Trap-PDU of coldStart from 192.0.2.1, enterprise net-snmp, time-stamp 100.
TRAP = message(ber(0xA4, ber(0x06, bytes.fromhex('2b06010401bf08')), ber(0x40, bytes.fromhex('c0000201')),
                   ber(0x02, b'\x00'), ber(0x02, b'\x00'), ber(0x43, b'\x64'), ber(0x30)))
#: A GetResponse-PDU with one binding of each ObjectSyntax alternative (RFC 1155, section 6).
EVERY_SYNTAX = message(pdu(0xA2, *(binding(value) for value in (
    ber(0x02, b'\xff'), ber(0x04, b'x'), ber(0x06, bytes.fromhex('2b0601')), ber(0x05),
    ber(0x40, bytes.fromhex('0a000001')), ber(0x41, b'\x05'), ber(0x42, b'\x06'), ber(0x43, b'\x07'),
    ber(0x44, b'\x01\x02')))))


@unittest.skipUnless(HAS_PYCRATE, 'pycrate not installed')
class SNMPTests(SNMPMixin, unittest.TestCase):
    """SNMPv1 read, made and checked against RFC 1155 and RFC 1157."""

    def test_the_ports_bind_the_base(self) -> None:
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.protocols.application.snmpv1.protocol import SNMPv1
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.udp.protocol import UDP

        for port, octets in ((161, GET), (162, TRAP)):
            with self.subTest(port=port):
                self.assertIs(UDP.__proto__[port].klass, SNMP)
                layer = udp(port, octets)
                self.assertEqual(str(layer.protochain), 'UDP:SNMPv1')
                self.assertIs(type(layer.payload), SNMPv1)
                self.assertEqual(layer.payload.data, octets)
                self.assertIn('SNMP', layer.protochain)
        self.assertIs(type(udp(161, message(pdu(0xA0), version=b'\x02')).payload), Raw)

    def test_identity(self) -> None:
        from pcapkit.const.reg.apptype import UDP
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.protocols.application.snmpv1.protocol import SNMPv1

        layer = SNMP(GET)
        self.assertEqual((layer.alias, layer.info_name, layer.name, layer.length),
                         ('SNMPv1', 'snmp', 'Simple Network Management Protocol', len(GET)))
        self.assertEqual((SNMP.id(), SNMPv1.id()), (('SNMP', 'SNMPv2c', 'SNMPv3'), ('SNMP',)))
        self.assertIs(SNMPv1.index_member(), UDP.snmp)
        self.assertEqual(SNMPv1.__index__(), 161)
        self.assertEqual(len(SNMPv1(version=0, type=0)), SNMP.__length_hint__(SNMPv1(GET)))

    def test_a_request_reads_its_fields(self) -> None:
        from pcapkit.const.snmpv1 import SNMPv1_ErrorStatus, SNMPv1_PDUType
        from pcapkit.protocols.application.snmpv1.protocol import Syntax

        layer, caught = self.parse(GET)
        self.assertEqual(caught, [])
        info = layer.info
        self.assertEqual((info.version, info.community), (0, b'public'))
        self.assertNotIn('raw', info)
        self.assertIs(layer.type, SNMPv1_PDUType.GetRequest_PDU)
        self.assertEqual((info.pdu.request_id, info.pdu.error_index), (1, 0))
        self.assertIs(info.pdu.error_status, SNMPv1_ErrorStatus.noError)
        (bound,) = info.pdu.variable_bindings
        self.assertEqual((bound.name, bound.value.syntax, bound.value.value),
                         ((1, 3, 6, 1, 2, 1, 1, 1, 0), Syntax.EMPTY, None))

    def test_a_trap_reads_its_fields(self) -> None:
        from pcapkit.const.snmpv1 import SNMPv1_GenericTrap, SNMPv1_PDUType

        layer, _ = self.parse(TRAP)
        trap = layer.info.pdu
        self.assertIs(trap.type, SNMPv1_PDUType.Trap_PDU)
        self.assertEqual((trap.enterprise, trap.agent_addr, trap.specific_trap, trap.time_stamp,
                          trap.variable_bindings),
                         ((1, 3, 6, 1, 4, 1, 8072), ipaddress.IPv4Address('192.0.2.1'), 0, 100, ()))
        self.assertIs(trap.generic_trap, SNMPv1_GenericTrap.coldStart)
        self.assertNotIn('request_id', trap)

    def test_every_syntax_reads_its_value(self) -> None:
        from pcapkit.protocols.application.snmpv1.protocol import Syntax

        layer, _ = self.parse(EVERY_SYNTAX)
        values = [(bound.value.syntax, bound.value.value) for bound in layer.info.pdu.variable_bindings]
        self.assertEqual(values, [
            (Syntax.NUMBER, -1), (Syntax.STRING, b'x'), (Syntax.OBJECT, (1, 3, 6, 1)), (Syntax.EMPTY, None),
            (Syntax.ADDRESS, ipaddress.IPv4Address('10.0.0.1')), (Syntax.COUNTER, 5), (Syntax.GAUGE, 6),
            (Syntax.TICKS, 7), (Syntax.ARBITRARY, b'\x01\x02'),
        ])

    def test_parse_then_rebuild_is_byte_exact(self) -> None:
        """A non-canonical encoding keeps its octets in ``raw``, and a canonical one does not."""
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.protocols.application.snmpv1.protocol import SNMPv1

        cases = {
            'GetRequest-PDU': (GET, False),
            'Trap-PDU': (TRAP, False),
            'every syntax': (EVERY_SYNTAX, False),
            'a long-form length': (b'\x30\x81' + GET[1:], True),
            'a non-minimal INTEGER': (message(ber(0xA0, ber(0x02, b'\x00\x01'), ber(0x02, b'\x00'),
                                                  ber(0x02, b'\x00'), ber(0x30))), True),
            'an indefinite length': (b'\x30\x80' + GET[2:] + b'\x00\x00', True),
            'a constructed community': (ber(0x30, ber(0x02, b'\x00'), ber(0x24, ber(0x04, b'pub'), ber(0x04, b'lic')),
                                            pdu(0xA0)), True),
        }
        for label, (octets, raw) in cases.items():
            with self.subTest(case=label), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                layer = SNMP(octets)
                self.assertEqual('raw' in layer.info, raw)
                for rebuilt in (SNMP.from_data(layer.info), SNMPv1.from_data(layer.info.to_dict()),
                                SNMP(io.BytesIO(octets + b'tail'), len(octets))):
                    self.assertIs(type(rebuilt), SNMPv1)
                    self.assertEqual(rebuilt.data, octets)

    def test_make_then_parse_is_byte_exact(self) -> None:
        """``make()`` takes an enumeration member or its :obj:`int`, and the mappings and pairs its data models give."""
        from pcapkit.const.snmpv1 import SNMPv1_ErrorStatus, SNMPv1_GenericTrap, SNMPv1_PDUType
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.protocols.application.snmpv1.protocol import SNMPv1, Syntax

        response = {'community': b'public', 'request_id': 1, 'error_status': 2, 'error_index': 1,
                    'variable_bindings': [{'name': (1, 3, 6), 'value': {'syntax': 'ticks', 'value': 100}}]}
        trap = {'community': 'public', 'enterprise': (1, 3, 6, 1, 4, 1, 8072), 'agent_addr': '192.0.2.1',
                'time_stamp': 100}
        for spelling in ('enum', 'int'):
            enum = spelling == 'enum'
            with self.subTest(spelling=spelling):
                made = SNMPv1(type=SNMPv1_PDUType.GetResponse_PDU if enum else 2, **{
                    **response, 'error_status': SNMPv1_ErrorStatus.noSuchName if enum else 2})
                self.assertEqual(SNMP(made.data).data, made.data)
                self.assertEqual(made.info.pdu.variable_bindings[0].value.syntax, Syntax.TICKS)
                self.assertEqual(SNMP.from_data(made.info).data, made.data)
                made = SNMP(version=0, type=SNMPv1_PDUType.Trap_PDU if enum else 4,
                            generic_trap=SNMPv1_GenericTrap.coldStart if enum else 0, **trap)
                self.assertEqual(made.data, TRAP)
        made = SNMP(version=0, type=2, variable_bindings=[
            ((1, 3), ('number', -1)), ((1, 3), (Syntax.STRING, 'x')), ((1, 3), ('object', [1, 3])),
            ((1, 3), ('address', ipaddress.IPv4Address('10.0.0.1'))), ((1, 3), ('arbitrary', b'\x00')),
            ((1, 3), ('counter', 0xFFFF_FFFF)), ((2, 999), ('empty', None))])
        self.assertEqual(SNMP(made.data).info.to_dict(), made.info.to_dict())
        self.assertEqual(SNMP(version=0, raw=b'\x30\x81' + GET[1:]).data, b'\x30\x81' + GET[1:])

    def test_make_refuses_what_its_pdu_does_not_take(self) -> None:
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            'no type': ({}, '^SNMPv1: no PDU type; pass type$'),
            'GetBulkRequest-PDU': ({'type': 5}, '^SNMPv1: invalid PDU type: 5, which RFC 1157 does not define$'),
            'a name for a type': ({'type': 'GetRequest_PDU'}, "^SNMPv1: invalid PDU type: 'GetRequest_PDU'$"),
            'a bool for a type': ({'type': True}, '^SNMPv1: invalid PDU type: True$'),
            'a negative type': ({'type': -1}, '^SNMPv1: invalid PDU type: -1$'),
            'a type past one tag octet': ({'type': 31}, '^SNMPv1: invalid PDU type: 31$'),
            'a Trap field': ({'type': 0, 'enterprise': (1, 3)},
                             '^SNMPv1: enterprise is not a field of a GetRequest_PDU$'),
            'a request field': ({'type': 4, 'enterprise': (1, 3), 'request_id': 1},
                                '^SNMPv1: request_id is not a field of a Trap_PDU$'),
            'no enterprise': ({'type': 4}, '^SNMPv1: no enterprise for a Trap_PDU; pass enterprise$'),
            'an int community': ({'type': 0, 'community': 1}, '^SNMPv1: invalid community: 1$'),
            'a negative arc': ({'type': 0, 'variable_bindings': [((1, -3), ('empty', None))]},
                               r'^SNMPv1: invalid ObjectName: \(1, -3\)$'),
            # BER folds the first two arcs into one (ITU-T X.690, section 8.19.4)
            'one arc': ({'type': 4, 'enterprise': (1,)}, r'^SNMPv1: invalid enterprise: \(1,\)$'),
            'a first arc past 2': ({'type': 0, 'variable_bindings': [((3, 1), ('empty', None))]},
                                   r'^SNMPv1: invalid ObjectName: \(3, 1\)$'),
            'a second arc of 40 beneath 1': ({'type': 0, 'variable_bindings': [((1, 3), ('object', (1, 40)))]},
                                             r'^SNMPv1: invalid OBJECT IDENTIFIER: \(1, 40\)$'),
            'a VarBind': ({'type': 0, 'variable_bindings': [(1, 3, 6)]}, r'^SNMPv1: invalid VarBind: \(1, 3, 6\)$'),
            'the bindings': ({'type': 0, 'variable_bindings': b'\x00'},
                             r"^SNMPv1: invalid variable-bindings: b'\\x00'$"),
            'a syntax': ({'type': 0, 'variable_bindings': [((1, 3), ('real', 1))]},
                         "^SNMPv1: invalid ObjectSyntax: 'real'$"),
            'a value': ({'type': 0, 'variable_bindings': [((1, 3), 1)]}, '^SNMPv1: invalid ObjectSyntax: 1$'),
            'a NULL': ({'type': 0, 'variable_bindings': [((1, 3), ('empty', 0))]}, '^SNMPv1: invalid NULL: 0$'),
            'an address': ({'type': 4, 'enterprise': (1, 3), 'agent_addr': 'host'},
                           "^SNMPv1: invalid agent-addr: 'host'$"),
            'a name for a status': ({'type': 0, 'error_status': 'tooBig'}, "^SNMPv1: invalid error-status: 'tooBig'$"),
            'an INTEGER': ({'type': 0, 'request_id': 1.0}, '^SNMPv1: invalid request-id: 1.0$'),
        }
        for label, (fields, error) in cases.items():
            with self.subTest(case=label):
                with self.assertRaisesRegex(ProtocolError, error):
                    SNMP(version=0, **fields)

    def test_make_refuses_another_members_version(self) -> None:
        """A member's own make refuses a version naming another, as construction does."""
        from pcapkit.protocols.application.snmpv1.protocol import SNMPv1
        from pcapkit.utilities.exceptions import ProtocolError

        message = SNMPv1(version=0, type=0)
        for version in (1, 3):
            with self.subTest(version=version):
                with self.assertRaisesRegex(ProtocolError, f'^SNMPv1: version={version} names another member$'):
                    message.make(version=version, type=0)

    def test_a_load_that_loses_the_race_keeps_the_first(self) -> None:
        """A load that finds the modules loaded once it holds the lock returns them, loading none again."""
        import pcapkit.protocols.application.snmp.protocol as module

        loaded = module.load_pycrate('decoding')

        class Racing:
            """A lock whose holder finds another thread loaded the modules while it waited."""

            def __enter__(self) -> None:
                module._PYCRATE = loaded  # pylint: disable=protected-access

            def __exit__(self, *args: object) -> None:
                pass

        with mock.patch.object(module, '_PYCRATE', NotImplemented), \
                mock.patch.object(module, '_PYCRATE_LOCK', Racing()), \
                mock.patch.dict(sys.modules, {'pycrate_asn1dir.SNMP': None}):
            self.assertIs(module.load_pycrate('decoding'), loaded)

    def test_what_is_no_snmpv1_message_is_refused(self) -> None:
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            'SNMPv2u': (message(pdu(0xA0), version=b'\x02'), '^SNMP: invalid version: 2$'),
            'GetBulkRequest-PDU': (message(pdu(0xA5)), '^SNMPv1: malformed message: '),
            'cut short': (GET[:-3], '^SNMPv1: malformed message: '),
            'no message': (b'', '^SNMP: an empty packet names no member$'),
            'trailing octets': (GET + b'\x00', r'^SNMPv1: 1 octet\(s\) after the message$'),
            'a PDU component more': (message(ber(0xA0, ber(0x02, b'\x01'), ber(0x02, b'\x00'), ber(0x02, b'\x00'),
                                                 ber(0x30), ber(0x02, b'\x00'))),
                                     '^SNMPv1: invalid PDU: 5 components, not 4$'),
            'a Message component more': (GET[:1] + bytes((GET[1] + 3,)) + GET[2:] + ber(0x02, b'\x00'),
                                         '^SNMPv1: invalid Message: 4 components, not 3$'),
        }
        for label, (octets, error) in cases.items():
            with self.subTest(case=label):
                with self.assertRaisesRegex(ProtocolError, error):
                    SNMP(octets)
                self.assertNotIn('SNMP', udp(161, octets).protochain)
        with self.assertRaisesRegex(TypeError, 'SNMP'):
            SNMP(None)

    def test_the_rules_follow_the_mimic_table(self) -> None:
        """Unset, each warns on a parse and refuses a build; an engine accepts or refuses as the table says."""
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        indefinite = b'\x30\x80' + GET[2:] + b'\x00\x00'
        constructed = message(pdu(0xA2, binding(ber(0x24, ber(0x04, b'ab'), ber(0x04, b'cd')))))

        def value(tag: 'int', number: 'int', syntax: 'str') -> 'tuple[bytes, str, dict[str, object]]':
            """A GetResponse-PDU binding ``number`` as ``syntax``, its warning and the fields building it."""
            octets = number.to_bytes((number + (number < 0)).bit_length() // 8 + 1, 'big', signed=True)
            name = {'counter': 'Counter', 'gauge': 'Gauge', 'ticks': 'TimeTicks'}[syntax]
            return (message(pdu(0xA2, binding(ber(tag, octets)))),
                    f'SNMPv1: invalid {name}: {number}, past 0 to 4294967295',
                    {'type': 2, 'variable_bindings': [((1, 3), (syntax, number))]})

        def stamp(number: 'int') -> 'tuple[bytes, str, dict[str, object]]':
            """A Trap-PDU of time-stamp ``number``, its warning and the fields building it."""
            octets = number.to_bytes((number + (number < 0)).bit_length() // 8 + 1, 'big', signed=True)
            return (message(ber(0xA4, ber(0x06, b'\x2b'), ber(0x40, b'\x00' * 4), ber(0x02, b'\x00'),
                                ber(0x02, b'\x00'), ber(0x43, octets), ber(0x30))),
                    f'SNMPv1: invalid time-stamp: {number}, past 0 to 4294967295',
                    {'type': 4, 'enterprise': (1, 3), 'time_stamp': number})

        sites = {
            # label: (octets, the warning, fields of a build breaking it, or None, Wireshark, Scapy)
            'definite': (indefinite, 'SNMPv1: invalid encoding: an indefinite length, where only the definite '
                         'form is used', None, None, 'refuse'),
            'primitive': (constructed, 'SNMPv1: invalid encoding: a constructed encoding of a simple type, '
                          'where only the primitive form is used', None, None, 'refuse'),
            'zero': (message(pdu(0xA0, status=b'\x05')), 'SNMPv1: invalid error-status: 5, where a '
                     'GetRequest_PDU always has 0', {'type': 0, 'error_status': 5}, 'accept', 'accept'),
            # dissect_snmp_VarBind decodes up to eight octets, and a ninth, leading zero
            # but for a Gauge, a signed field; past that it flags the value
            'range': (*value(0x41, 1 << 32, 'counter'), 'accept', 'accept'),
            'negative': (*value(0x43, -1, 'ticks'), 'accept', 'accept'),
            'a Gauge of eight octets': (*value(0x42, 1 << 62, 'gauge'), 'accept', 'accept'),
            'a Counter of nine octets, a leading zero': (*value(0x41, 1 << 63, 'counter'), 'accept', 'accept'),
            'a Gauge of nine octets, a leading zero': (*value(0x42, 1 << 63, 'gauge'), None, 'accept'),
            'a Counter past 64 bits': (*value(0x41, 1 << 64, 'counter'), None, 'accept'),
            'a TimeTicks past 64 bits': (*value(0x43, 1 << 64, 'ticks'), None, 'accept'),
            # by the octets read, which a padded encoding keeps in raw
            'a Counter padded past nine octets': (message(pdu(0xA2, binding(ber(0x41, bytes(5) + b'\x01' + bytes(4))))),
                                                  'SNMPv1: invalid Counter: 4294967296, past 0 to 4294967295',
                                                  None, None, 'accept'),
            # dissect_ber_constrained_integer leaves no maximum, so only octets that
            # dissect_ber_integer64 reads as a negative 64-bit integer are flagged
            'time-stamp': (*stamp(1 << 32), 'accept', 'accept'),
            'a time-stamp of 2**63': (*stamp(1 << 63), None, 'accept'),
            'a time-stamp of -2**63': (*stamp(-(1 << 63)), None, 'accept'),
            'a time-stamp past 64 bits': (*stamp(1 << 64), 'accept', 'accept'),
            'address': (message(pdu(0xA2, binding(ber(0x40, b'\x01\x02\x03')))),
                        'SNMPv1: invalid IpAddress: 3 octet(s), not 4',
                        {'type': 2, 'variable_bindings': [((1, 3), ('address', b'\x01\x02\x03'))]}, None, 'refuse'),
            'agent-addr': (message(ber(0xA4, ber(0x06, b'\x2b'), ber(0x40, b'\x00' * 5), ber(0x02, b'\x00'),
                                       ber(0x02, b'\x00'), ber(0x43, b'\x00'), ber(0x30))),
                           'SNMPv1: invalid agent-addr: 5 octet(s), not 4',
                           {'type': 4, 'enterprise': (1, 3), 'agent_addr': b'\x00' * 5}, None, 'refuse'),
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
                            self.assertEqual(SNMP(SNMP(version=0, **fields).data).data,
                                             SNMP(version=0, **fields).data)
                        else:
                            with self.assertRaises(ProtocolError):
                                SNMP(version=0, **fields)

    def test_a_response_may_carry_an_error(self) -> None:
        layer, caught = self.parse(message(pdu(0xA2, status=b'\x05', index=b'\x01')))
        self.assertEqual(caught, [])
        self.assertEqual((int(layer.info.pdu.error_status), layer.info.pdu.error_index), (5, 1))

    def test_an_integer_past_its_enumeration_stays_an_int(self) -> None:
        """error-status and generic-trap are ``INTEGER`` fields, which a registry bounds."""
        from pcapkit.const.snmpv1 import SNMPv1_ErrorStatus, SNMPv1_GenericTrap
        from pcapkit.protocols.application.snmp.protocol import SNMP

        def trap(generic: 'bytes') -> 'bytes':
            return message(ber(0xA4, ber(0x06, b'\x2b'), ber(0x40, b'\x00' * 4), ber(0x02, generic),
                               ber(0x02, b'\x00'), ber(0x43, b'\x00'), ber(0x30)))

        cases = {
            'a negative error-status': (message(pdu(0xA2, status=b'\xff')), 'error_status', -1),
            'an unassigned error-status': (message(pdu(0xA2, status=b'\x12')), 'error_status',
                                           SNMPv1_ErrorStatus(18)),
            'a negative generic-trap': (trap(b'\xff'), 'generic_trap', -1),
            'a generic-trap past the registry': (trap(b'\x00\x80\x00\x00\x00'), 'generic_trap', 0x8000_0000),
        }
        for label, (octets, field, value) in cases.items():
            with self.subTest(case=label):
                layer, caught = self.parse(octets)
                self.assertEqual(caught, [])
                read = layer.info.pdu[field]
                self.assertEqual(read, value)
                self.assertIs(type(read), type(value))
                self.assertEqual(SNMP.from_data(layer.info).data, octets)
        self.assertIs(type(SNMPv1_GenericTrap.get(6)), SNMPv1_GenericTrap)

    def test_each_rule_warns_once(self) -> None:
        """Every offending field warns, but an encoding rule once per message."""
        twice = message(pdu(0xA0, status=b'\x01', index=b'\x02'))
        _, caught = self.parse(twice)
        self.assertEqual(caught, ['SNMPv1: invalid error-status: 1, where a GetRequest_PDU always has 0',
                                  'SNMPv1: invalid error-index: 2, where a GetRequest_PDU always has 0'])
        nested = message(pdu(0xA2, binding(ber(0x24, ber(0x04, b'a'))), binding(ber(0x24, ber(0x04, b'b')))))
        _, caught = self.parse(nested)
        self.assertEqual(len(caught), 1)

    def test_an_encoder_failure_is_refused(self) -> None:
        """pycrate's encoder raises from its own hierarchies, which a build reports as its own."""
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.protocols.application.snmpv1 import protocol as snmpv1
        from pcapkit.utilities.exceptions import ProtocolError

        copy = snmpv1._message
        with mock.patch.object(snmpv1, '_message', lambda module: FailingEncoder(copy(module))), \
                self.assertRaisesRegex(ProtocolError, '^SNMPv1: cannot encode message: no encoding$'):
            snmpv1.SNMPv1(type=0)
        # the base holds no table; each member defines its own (#4320)
        self.assertFalse(hasattr(SNMP, '_mimic'))


class FailingEncoder:
    """A vendored copy whose encoder raises, as pycrate's does; every other name is the copy's."""

    def __init__(self, spec: 'object') -> None:
        self._spec = spec

    def __getattr__(self, name: 'str') -> 'object':
        return getattr(self._spec, name)

    def set_val(self, value: 'object') -> 'None':  # pylint: disable=unused-argument
        raise ValueError('no encoding')


class MissingPycrateTests(MissingPycrateMixin, unittest.TestCase):
    """Without ``pycrate``, SNMP is refused, and stays ``Raw`` behind UDP."""

    def test_a_parse_is_refused(self) -> None:
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.protocols.application.snmpv1.protocol import SNMPv1
        from pcapkit.utilities.exceptions import ProtocolError

        for klass in (SNMP, SNMPv1):
            with self.subTest(klass=klass.__name__):
                with self.assertRaisesRegex(ProtocolError, r'^SNMP: decoding needs the optional "pycrate" '
                                                           r'dependency, which is not installed; '
                                                           r'pip install pypcapkit\[asn1\]$'):
                    klass(GET)

    def test_a_build_is_refused(self) -> None:
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, '^SNMP: encoding needs the optional "pycrate" dependency'):
            SNMP(version=0, type=0)

    def test_the_ports_keep_the_datagram_raw(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw

        for port, octets in ((161, GET), (162, TRAP)):
            with self.subTest(port=port):
                layer = udp(port, octets)
                self.assertIs(type(layer.payload), Raw)
                self.assertEqual(layer.payload.data, octets)

    def test_a_failed_import_is_cached(self) -> None:
        from pcapkit.protocols.application.snmp import protocol as snmp_module
        from pcapkit.utilities.exceptions import ProtocolError

        with mock.patch.object(snmp_module, '_PYCRATE', NotImplemented), \
                mock.patch.dict(sys.modules, {'pycrate_asn1dir.SNMP': None}):
            with self.assertRaises(ProtocolError):
                snmp_module.load_pycrate('decoding')
            self.assertIsNone(snmp_module._PYCRATE)


if __name__ == '__main__':
    unittest.main()
