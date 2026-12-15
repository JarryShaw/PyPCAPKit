# -*- coding: utf-8 -*-
"""SNMPv3 over UDP, read through the vendored ``pycrate_asn1c`` modules (#3688).

* **With** ``pycrate``, :class:`SNMPv3Tests` reads a plaintext and an encrypted
  ``ScopedPDU``, the User-based Security Model's parameters and another model's,
  round-trips every message byte for byte, a non-canonical encoding through
  ``raw``, refuses what is no SNMPv3 message, and holds the rules of RFC 3412 and
  RFC 3414 to the Mimic Mode table.
* **Without** it, :class:`MissingPycrateTests` refuses a parse and a build. The
  absence is faked by resetting the loader's cache, as for SNMPv1.

Every message is built in memory, so no capture is read.

"""
from __future__ import annotations

import importlib.util
import re
import unittest
import warnings
from unittest import mock

#: Test tier (#1958): a hand-picked round trip of a new dissector.
__tier__ = 'ALL'

HAS_PYCRATE = importlib.util.find_spec('pycrate_asn1dir') is not None

#: The msgAuthoritativeEngineID and contextEngineID of every message.
ENGINE = bytes.fromhex('80001f8804')


def ber(tag: 'int', *contents: 'bytes') -> 'bytes':
    """A BER element of ``contents``, its length in the shortest form (ITU-T X.690, section 8.1.3)."""
    body = b''.join(contents)
    if len(body) < 0x80:
        return bytes((tag, len(body))) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, 'big')
    return bytes((tag, 0x80 | len(size))) + size + body


def number(value: 'int') -> 'bytes':
    """The minimal two's-complement contents of ``value`` (ITU-T X.690, section 8.3)."""
    return value.to_bytes((value + (value < 0)).bit_length() // 8 + 1, 'big', signed=True)


def usm(user: 'bytes' = b'alice', boots: 'bytes' = b'\x01', time: 'bytes' = b'\x02', priv: 'bytes' = b'') -> 'bytes':
    """A ``UsmSecurityParameters`` of no authentication parameters (RFC 3414, section 2.4)."""
    return ber(0x30, ber(0x04, ENGINE), ber(0x02, boots), ber(0x02, time), ber(0x04, user), ber(0x04),
               ber(0x04, priv))


def header(flags: 'bytes' = b'\x04', model: 'bytes' = b'\x03', mid: 'bytes' = b'\x01',
           size: 'bytes' = b'\x05\xdc') -> 'bytes':
    """A ``HeaderData`` of msgMaxSize 1500 unless ``size`` is given (RFC 3412, section 6)."""
    return ber(0x30, ber(0x02, mid), ber(0x02, size), ber(0x04, flags), ber(0x02, model))


def pdu(tag: 'int' = 0xA0, rid: 'bytes' = b'\x01', value: 'bytes' = ber(0x05)) -> 'bytes':
    """A PDU of context-specific ``tag`` binding sysDescr.0 to ``value`` (RFC 3416, section 3)."""
    return ber(tag, ber(0x02, rid), ber(0x02, b'\x00'), ber(0x02, b'\x00'),
               ber(0x30, ber(0x30, ber(0x06, bytes.fromhex('2b06010201010100')), value)))


def scoped(data: 'bytes' = pdu()) -> 'bytes':
    """A plaintext ``ScopedPDU`` of contextName ``""`` (RFC 3412, section 6.8)."""
    return ber(0x30, ber(0x04, ENGINE), ber(0x04), data)


def message(data: 'bytes' = scoped(), head: 'bytes' = header(), params: 'bytes' = usm(),
            version: 'bytes' = b'\x03') -> 'bytes':
    """An ``SNMPv3Message`` (RFC 3412, section 6)."""
    return ber(0x30, ber(0x02, version), head, ber(0x04, params), data)


#: A GetRequest-PDU for sysDescr.0, its reportableFlag set.
PLAIN = message()
#: An encryptedPDU, its authFlag, privFlag and reportableFlag set.
ENCRYPTED = message(ber(0x04, bytes.fromhex('deadbeef')), header(b'\x07'), usm(priv=bytes(8)))


def udp(port: 'int', payload: 'bytes') -> 'object':
    """A UDP datagram from port 1024 to ``port``, parsed."""
    from pcapkit.protocols.transport.udp.protocol import UDP

    return UDP(UDP(srcport=1024, dstport=port, payload=payload).data)


@unittest.skipUnless(HAS_PYCRATE, 'pycrate not installed')
class SNMPv3Tests(unittest.TestCase):
    """SNMPv3 read, made and checked against RFC 3412 and RFC 3414."""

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

    def rebuild(self, layer: 'object', mimic: 'object' = None) -> 'bytes':
        """The octets ``layer``'s data rebuilds, under ``mimic`` and silenced."""
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.utilities import config

        with mock.patch.object(config, 'MIMIC', mimic), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            return SNMP.from_data(layer.info).data  # type: ignore[attr-defined]

    def test_the_ports_give_the_member(self) -> None:
        from pcapkit.protocols.application.snmpv3.protocol import SNMPv3

        for port in (161, 162):
            with self.subTest(port=port):
                layer = udp(port, PLAIN)
                self.assertEqual(str(layer.protochain), 'UDP:SNMPv3')
                self.assertIs(type(layer.payload), SNMPv3)
                self.assertEqual(layer.payload.data, PLAIN)

    def test_identity(self) -> None:
        from pcapkit.const.reg.apptype import UDP
        from pcapkit.const.snmpv2 import SNMPv2_PDUType
        from pcapkit.protocols.application.snmpv3.protocol import SNMPv3

        layer, _ = self.parse(PLAIN)
        self.assertEqual((layer.alias, layer.info_name, layer.name, layer.length, layer.type),
                         ('SNMPv3', 'snmp', 'Simple Network Management Protocol version 3', len(PLAIN),
                          SNMPv2_PDUType.GetRequest_PDU))
        self.assertEqual(SNMPv3.id(), ('SNMPv3',))
        self.assertIs(SNMPv3.index_member(), UDP.snmp)

    def test_a_plaintext_message_is_read(self) -> None:
        from pcapkit.const.snmpv2 import SNMPv2_PDUType
        from pcapkit.protocols.application.snmp.protocol import ValueType
        from pcapkit.protocols.application.snmpv3.data import USM, Flags, ScopedPDU
        from pcapkit.protocols.application.snmpv3.protocol import SNMPv3

        layer, caught = self.parse(PLAIN)
        self.assertEqual(caught, [])
        info = layer.info
        self.assertEqual((info.version, info.msg_id, info.max_size, info.security_model), (3, 1, 1500, 3))
        self.assertEqual(info.flags, Flags(auth=False, priv=False, reportable=True, reserved=0))
        self.assertEqual(info.security_parameters, USM(engine_id=ENGINE, engine_boots=1, engine_time=2,
                                                       user_name=b'alice', authentication_parameters=b'',
                                                       privacy_parameters=b''))
        self.assertIs(type(info.scoped_pdu), ScopedPDU)
        self.assertEqual((info.scoped_pdu.context_engine_id, info.scoped_pdu.context_name), (ENGINE, b''))
        self.assertIs(info.scoped_pdu.pdu.type, SNMPv2_PDUType.GetRequest_PDU)
        binding = info.scoped_pdu.pdu.variable_bindings[0]
        self.assertEqual((binding.name, binding.value.syntax), ((1, 3, 6, 1, 2, 1, 1, 1, 0), ValueType.UNSPECIFIED))
        self.assertNotIn('raw', info)
        self.assertEqual(self.rebuild(layer), PLAIN)
        self.assertEqual(SNMPv3.from_data(info).data, PLAIN)

    def test_each_pdu_round_trips(self) -> None:
        """Each PDU type, its reportableFlag that of its class (RFC 3411, section 2.8)."""
        from pcapkit.const.snmpv2 import SNMPv2_PDUType

        for tag in (0xA0, 0xA1, 0xA2, 0xA3, 0xA5, 0xA6, 0xA7, 0xA8):
            flags = b'\x04' if tag & 0x1F in (0, 1, 3, 5, 6) else b'\x00'
            octets = message(scoped(pdu(tag)), header(flags))
            with self.subTest(type=SNMPv2_PDUType(tag & 0x1F).name):
                layer, caught = self.parse(octets)
                self.assertEqual(caught, [])
                self.assertIs(layer.type, SNMPv2_PDUType(tag & 0x1F))
                self.assertEqual(self.rebuild(layer), octets)

    def test_an_encrypted_pdu_stays_octets(self) -> None:
        """RFC 3412, section 6.7: an encryptedPDU, which no key is known to decrypt."""
        from pcapkit.protocols.application.snmpv3.protocol import SNMPv3

        layer, caught = self.parse(ENCRYPTED)
        self.assertEqual(caught, [])
        self.assertEqual(layer.info.scoped_pdu, bytes.fromhex('deadbeef'))
        self.assertIsNone(layer.type)
        self.assertEqual(layer.info.security_parameters.privacy_parameters, bytes(8))
        self.assertEqual(self.rebuild(layer), ENCRYPTED)
        made = SNMPv3(msg_id=1, max_size=1500, auth=True, priv=True, reportable=True,
                      encrypted_pdu=bytes.fromhex('deadbeef'),
                      security_parameters={'engine_id': ENGINE, 'engine_boots': 1, 'engine_time': 2,
                                           'user_name': 'alice', 'privacy_parameters': bytes(8)})
        self.assertEqual(made.data, ENCRYPTED)
        unflagged = SNMPv3(auth=True, priv=True, encrypted_pdu=b'\x00')
        self.assertEqual(unflagged.info.flags.reportable, False)

    def test_another_security_model_keeps_its_octets(self) -> None:
        """RFC 3412, section 6.6: the parameters are the Security Model's own."""
        from pcapkit.protocols.application.snmpv3.protocol import SNMPv3

        octets = message(head=header(model=b'\x04'), params=b'\x01\x02\x03')
        layer, caught = self.parse(octets)
        self.assertEqual(caught, [])
        self.assertEqual((layer.info.security_model, layer.info.security_parameters), (4, b'\x01\x02\x03'))
        self.assertEqual(self.rebuild(layer), octets)
        self.assertEqual(SNMPv3(msg_id=1, max_size=1500, security_model=4, security_parameters=b'\x01\x02\x03',
                                context_engine_id=ENGINE, type=0, request_id=1,
                                variable_bindings=[((1, 3, 6, 1, 2, 1, 1, 1, 0), ('unSpecified', None))]).data,
                         octets)
        self.assertEqual(SNMPv3(security_model=4, type=0).info.security_parameters, b'')

    def test_make_takes_each_form(self) -> None:
        """A member or an int for the PDU type, and a data model, a mapping or the octets of the USM."""
        from pcapkit.const.snmpv2 import SNMPv2_PDUType
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.protocols.application.snmpv3.data import USM
        from pcapkit.protocols.application.snmpv3.protocol import SNMPv3

        parameters = {'engine_id': ENGINE, 'engine_boots': 1, 'engine_time': 2, 'user_name': b'alice',
                      'authentication_parameters': b'', 'privacy_parameters': b''}
        bindings = [((1, 3, 6, 1, 2, 1, 1, 1, 0), ('unSpecified', None))]
        for label, type_, params in (('a member and a mapping', SNMPv2_PDUType.GetRequest_PDU, parameters),
                                     ('an int and a data model', 0, USM(**parameters)),
                                     ('the octets', 0, usm())):
            with self.subTest(case=label):
                layer = SNMP(version=3, msg_id=1, max_size=1500, security_parameters=params,
                             context_engine_id=ENGINE.decode('latin-1').encode('latin-1'), type=type_,
                             request_id=1, variable_bindings=bindings)
                self.assertIs(type(layer), SNMPv3)
                self.assertEqual(layer.data, PLAIN)
        defaults = SNMPv3(type=0)
        self.assertEqual(defaults.data, message(ber(0x30, ber(0x04), ber(0x04), ber(0xA0, ber(0x02, b'\x00'),
                                                                                    ber(0x02, b'\x00'),
                                                                                    ber(0x02, b'\x00'), ber(0x30))),
                                                header(mid=b'\x00', size=b'\x01\xe4'),
                                                ber(0x30, ber(0x04), ber(0x02, b'\x00'), ber(0x02, b'\x00'),
                                                    ber(0x04), ber(0x04), ber(0x04))))
        self.assertEqual(SNMPv3(type=2).info.flags.reportable, False)
        self.assertEqual(SNMPv3(type=0, context_name='ctx').info.scoped_pdu.context_name, b'ctx')

    def test_make_refuses_what_is_no_message(self) -> None:
        from pcapkit.protocols.application.snmpv3.protocol import SNMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            'no type': ({}, '^SNMPv3: no PDU type; pass type, or encrypted_pdu$'),
            'a type with encrypted_pdu': ({'encrypted_pdu': b'x', 'type': 0},
                                          '^SNMPv3: a PDU keyword given with encrypted_pdu$'),
            'bindings with encrypted_pdu': (
                {'encrypted_pdu': b'x', 'variable_bindings': [((1, 3), ('unSpecified', None))]},
                '^SNMPv3: a PDU keyword given with encrypted_pdu$'),
            'the Trap-PDU': ({'type': 4}, '^SNMPv3: invalid PDU type: 4, which RFC 3416 does not define$'),
            'another version': ({'version': 1, 'type': 0}, '^SNMPv3: version=1 names another member$'),
            'a msgID of a string': ({'type': 0, 'msg_id': '1'}, "^SNMPv3: invalid msgID: '1'$"),
            'a bool msgMaxSize': ({'type': 0, 'max_size': True}, '^SNMPv3: invalid msgMaxSize: True$'),
            'reserved past five bits': ({'type': 0, 'reserved': 32}, '^SNMPv3: invalid reserved: 32$'),
            'reserved below 0': ({'type': 0, 'reserved': -1}, '^SNMPv3: invalid reserved: -1$'),
            'an int authFlag': ({'type': 0, 'auth': 1}, '^SNMPv3: invalid auth: 1$'),
            'an int reportableFlag': ({'type': 0, 'reportable': 1}, '^SNMPv3: invalid reportable: 1$'),
            'an unknown USM key': ({'type': 0, 'security_parameters': {'engine': b''}},
                                   "^SNMPv3: 'engine' is not a key of UsmSecurityParameters$"),
            'a USM of an int': ({'type': 0, 'security_parameters': 1}, '^SNMPv3: invalid msgSecurityParameters: 1$'),
            'a USM for another model': ({'type': 0, 'security_model': 4, 'security_parameters': {}},
                                        r'^SNMPv3: invalid msgSecurityParameters: \{\}$'),
            'a USM field of another type': ({'type': 0, 'security_parameters': {'engine_boots': '1'}},
                                            "^SNMPv3: invalid msgAuthoritativeEngineBoots: '1'$"),
            'a contextName of an int': ({'type': 0, 'context_name': 1}, '^SNMPv3: invalid contextName: 1$'),
            'an encryptedPDU of an int': ({'encrypted_pdu': 1}, '^SNMPv3: invalid encryptedPDU: 1$'),
        }
        for label, (fields, error) in cases.items():
            with self.subTest(case=label):
                with self.assertRaisesRegex(ProtocolError, error):
                    SNMPv3(**fields)

    def test_a_non_canonical_encoding_is_kept_in_raw(self) -> None:
        from pcapkit.protocols.application.snmpv3.protocol import SNMPv3

        long_usm = message(params=b'\x30\x81' + bytes((len(usm()) - 2,)) + usm()[2:])
        padded = message(head=header(mid=b'\x00\x01'))
        for label, octets in (('a long-form length in the USM', long_usm), ('a padded msgID', padded)):
            with self.subTest(case=label):
                layer, caught = self.parse(octets)
                self.assertEqual(caught, [])
                self.assertEqual(layer.info.raw, octets)
                self.assertEqual(self.rebuild(layer), octets)
                self.assertEqual(SNMPv3(raw=octets).data, octets)
        wide = message(head=header(b'\x04\x00'))
        layer, caught = self.parse(wide)
        self.assertEqual(caught, ['SNMPv3: invalid msgFlags: 2 octet(s), not 1'])
        self.assertEqual(layer.info.flags.reportable, True)
        self.assertEqual(layer.info.raw, wide)
        self.assertEqual(self.rebuild(layer), wide)

    def test_what_is_no_snmpv3_message_is_refused(self) -> None:
        from pcapkit.protocols.application.snmpv3.protocol import SNMPv3
        from pcapkit.utilities.exceptions import ProtocolError

        trap = ber(0xA4, ber(0x06, b'\x2b'), ber(0x40, bytes(4)), ber(0x02, b'\x00'), ber(0x02, b'\x00'),
                   ber(0x43, b'\x00'), ber(0x30))
        cases = {
            'the Trap-PDU': (message(scoped(trap)), '^SNMPv3: malformed message: '),
            'cut short': (PLAIN[:-3], '^SNMPv3: malformed message: '),
            'an SNMPv2c message': (ber(0x30, ber(0x02, b'\x01'), ber(0x04, b'public'), pdu()),
                                   '^SNMPv3: malformed message: '),
            'trailing octets': (PLAIN + b'\x00', r'^SNMPv3: 1 octet\(s\) after the message$'),
            'a malformed USM': (message(params=b'\x01\x02\x03'), '^SNMPv3: malformed UsmSecurityParameters: '),
            'octets after the USM': (message(params=usm() + b'\x00'),
                                     r'^SNMPv3: 1 octet\(s\) after the UsmSecurityParameters$'),
            'a HeaderData component more': (message(head=header()[:1] + bytes((header()[1] + 3,)) + header()[2:]
                                                    + ber(0x02, b'\x00')),
                                            '^SNMPv3: invalid HeaderData: 5 components, not 4$'),
            'a USM component more': (message(params=usm()[:1] + bytes((usm()[1] + 2,)) + usm()[2:] + ber(0x04)),
                                     '^SNMPv3: invalid UsmSecurityParameters: 7 components, not 6$'),
            'a ScopedPDU component more': (message(ber(0x30, ber(0x04, ENGINE), ber(0x04), pdu(), ber(0x04))),
                                           '^SNMPv3: invalid ScopedPDU: 4 components, not 3$'),
            'another version': (message(version=b'\x04'), '^SNMPv3: invalid version: 4$'),
        }
        for label, (octets, error) in cases.items():
            with self.subTest(case=label):
                with self.assertRaisesRegex(ProtocolError, error):
                    SNMPv3(octets)
                self.assertNotIn('SNMPv3', udp(161, octets).protochain)

    def test_the_rules_follow_the_mimic_table(self) -> None:
        """Unset, each warns on a parse and refuses a build; an engine accepts or refuses as the table says.

        Scapy has no SNMPv3 dissector, so it is as unset at every site, the PDU's among them.
        """
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        indefinite = b'\x30\x80' + PLAIN[2:] + b'\x00\x00'
        sites = {
            # label: (octets, the warning, fields of a build breaking it, or None, Wireshark)
            'msgID': (message(head=header(mid=b'\xff')), 'SNMPv3: invalid msgID: -1, past 0 to 2147483647',
                      {'msg_id': -1}, None),
            'msgMaxSize': (message(head=header(size=number(483))),
                           'SNMPv3: invalid msgMaxSize: 483, past 484 to 2147483647', {'max_size': 483}, None),
            'msgSecurityModel': (message(head=header(model=b'\x00'), params=b''),
                                 'SNMPv3: invalid msgSecurityModel: 0, past 1 to 2147483647',
                                 {'security_model': 0, 'security_parameters': None}, None),
            'msgFlags of two octets': (message(head=header(b'\x04\x00')),
                                       'SNMPv3: invalid msgFlags: 2 octet(s), not 1', None, None),
            'a reserved bit': (message(head=header(b'\x0c')), 'SNMPv3: invalid msgFlags: reserved bits 0x1 set',
                               {'reserved': 1}, 'accept'),
            'the privFlag alone': (message(ber(0x04, b'\x00'), header(b'\x02')),
                                   'SNMPv3: invalid msgFlags: the privFlag without the authFlag',
                                   {'priv': True, 'encrypted_pdu': b'\x00', 'type': None}, 'accept'),
            'a plaintext ScopedPDU with the privFlag': (message(head=header(b'\x07')),
                                                        'SNMPv3: invalid msgData: a plaintext ScopedPDU with the '
                                                        'privFlag set', {'auth': True, 'priv': True}, 'accept'),
            'an encryptedPDU without it': (message(ber(0x04, b'\x00'), header(b'\x00')),
                                           'SNMPv3: invalid msgData: an encryptedPDU with the privFlag clear',
                                           {'encrypted_pdu': b'\x00', 'type': None}, 'accept'),
            'a GetRequest-PDU unreportable': (message(head=header(b'\x00')),
                                              'SNMPv3: invalid msgFlags: the reportableFlag 0 for a GetRequest_PDU',
                                              {'reportable': False}, 'accept'),
            'a Response-PDU reportable': (message(scoped(pdu(0xA2))),
                                          'SNMPv3: invalid msgFlags: the reportableFlag 1 for a Response_PDU',
                                          {'type': 2, 'reportable': True}, 'accept'),
            'msgAuthoritativeEngineBoots': (message(params=usm(boots=b'\xff')),
                                            'SNMPv3: invalid msgAuthoritativeEngineBoots: -1, past 0 to 2147483647',
                                            {'security_parameters': {'engine_boots': -1}}, None),
            'msgAuthoritativeEngineTime': (message(params=usm(time=number(1 << 31))),
                                           'SNMPv3: invalid msgAuthoritativeEngineTime: 2147483648, past 0 to '
                                           '2147483647', {'security_parameters': {'engine_time': 1 << 31}}, None),
            'msgUserName': (message(params=usm(user=b'x' * 33)), 'SNMPv3: invalid msgUserName: 33 octets, past 32',
                            {'security_parameters': {'user_name': b'x' * 33}}, None),
            # the PDU's rules, as for SNMPv2c but Scapy's
            'a PDU of an indefinite length': (indefinite, 'SNMPv3: invalid encoding: an indefinite length, where '
                                              'only the definite form is used', None, None),
            'a request-id past 2**31': (message(scoped(pdu(rid=number(1 << 31)))),
                                        'SNMPv3: invalid request-id: 2147483648, past -2147483648 to 2147483647',
                                        {'request_id': 1 << 31}, 'accept'),
            'an IpAddress': (message(scoped(pdu(0xA2, value=ber(0x40, b'\x01\x02\x03'))), header(b'\x00')),
                             'SNMPv3: invalid IpAddress: 3 octet(s), not 4',
                             {'type': 2, 'variable_bindings': [((1, 3), ('ipAddress-value', b'\x01\x02\x03'))]},
                             'accept'),
        }
        for label, (octets, warning, fields, wireshark) in sites.items():
            for mimic, verdict in ((None, None), ('dpkt', None), ('wireshark', wireshark), ('scapy', None)):
                with self.subTest(site=label, mimic=mimic):
                    layer, caught = self.parse(octets, mimic)
                    self.assertEqual(caught, [] if verdict == 'accept' else [warning])
                    self.assertEqual(self.rebuild(layer, mimic), octets)
                    if fields is None:
                        continue
                    built = {'type': 0, 'security_parameters': {'user_name': b'u'}, **fields}
                    if built['type'] is None:
                        del built['type']
                    with mock.patch.object(config, 'MIMIC', mimic):
                        if verdict == 'accept':
                            made = SNMP(version=3, **built)
                            self.assertEqual(SNMP(made.data).data, made.data)
                        else:
                            with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warning)}$'):
                                SNMP(version=3, **built)

    def test_an_empty_user_name_warns_only_for_wireshark(self) -> None:
        """RFC 3414 allows it, as discovery sends it; Wireshark's ``SIZE(1..32)`` flags it (#3359)."""
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.utilities import config

        octets = message(params=usm(user=b''))
        for mimic in (None, 'dpkt', 'scapy', 'wireshark'):
            with self.subTest(mimic=mimic):
                _, caught = self.parse(octets, mimic)
                expected = ['SNMPv3: msgUserName: empty, which Wireshark flags'] if mimic == 'wireshark' else []
                self.assertEqual(caught, expected)
                with mock.patch.object(config, 'MIMIC', mimic), warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    made = SNMP(version=3, type=0)
                self.assertEqual([str(warning.message) for warning in caught], expected)
                self.assertEqual(made.info.security_parameters.user_name, b'')

    def test_an_encoder_failure_is_refused(self) -> None:
        """pycrate's encoder raises from its own hierarchies, which a build reports as its own."""
        from pcapkit.protocols.application.snmpv3 import protocol as snmpv3
        from pcapkit.utilities.exceptions import ProtocolError

        copy = snmpv3._message
        for which, wrap in (('message', lambda specs: (FailingEncoder(specs[0]), specs[1])),
                            ('UsmSecurityParameters', lambda specs: (specs[0], FailingEncoder(specs[1])))):
            with self.subTest(which=which), \
                    mock.patch.object(snmpv3, '_message', lambda module, wrap=wrap: wrap(copy(module))), \
                    self.assertRaisesRegex(ProtocolError, f'^SNMPv3: cannot encode {which}: no encoding$'):
                snmpv3.SNMPv3(type=0)

class FailingEncoder:
    """A vendored copy whose encoder raises, as pycrate's does; every other name is the copy's."""

    def __init__(self, spec: 'object') -> None:
        self._spec = spec

    def __getattr__(self, name: 'str') -> 'object':
        return getattr(self._spec, name)

    def set_val(self, value: 'object') -> 'None':  # pylint: disable=unused-argument
        raise ValueError('no encoding')


class MissingPycrateTests(unittest.TestCase):
    """Without ``pycrate``, SNMPv3 is refused, and stays ``Raw`` behind UDP."""

    def setUp(self) -> None:
        from pcapkit.protocols.application.snmp import protocol as snmp_module

        for patcher in (mock.patch.object(snmp_module, '_PYCRATE', None),
                        mock.patch('pcapkit.utilities.warnings._MISSING_EXTRAS', {'asn1'})):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_a_parse_and_a_build_are_refused(self) -> None:
        from pcapkit.protocols.application.snmpv3.protocol import SNMPv3
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, '^SNMP: decoding needs the optional "pycrate" dependency'):
            SNMPv3(PLAIN)
        with self.assertRaisesRegex(ProtocolError, '^SNMP: encoding needs the optional "pycrate" dependency'):
            SNMPv3(type=0)
        self.assertIs(type(udp(161, PLAIN).payload), Raw)


if __name__ == '__main__':
    unittest.main()
