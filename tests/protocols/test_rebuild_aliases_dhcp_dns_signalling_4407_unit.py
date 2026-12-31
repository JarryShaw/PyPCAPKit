# -*- coding: utf-8 -*-
"""#4407: DHCP, DNS, NTP, RADIUS, SNMP and the signalling protocols declare their rebuilds.

Each class here rebuilds from ``__rebuild_aliases__`` alone, but DNS, which adds
``framed`` over ``super()._make_data(data)``. A member of the AP or TALI family
inherits its base's table. DHCPv6 picks its keywords by message type and SNMPv3 by
its scoped PDU, so their rebuild stays hand-written, with a ``# NOTE:`` saying why.

"""

import importlib
import importlib.util
import inspect
import unittest
import warnings

#: Test tier (#1958): pure-Python control flow over octets built here, the same on every interpreter.
__tier__ = 'LATEST'

HAS_PYCRATE = importlib.util.find_spec('pycrate_asn1dir') is not None

A = 'pcapkit.protocols.application.'

#: The protocols whose rebuild is their table alone.
DECLARED = {
    'ap': 'AP', 'asap': 'ASAP', 'bootp': 'BOOTP', 'cdp': 'CDP', 'ddp': 'DDP', 'dhcpv4': 'DHCPv4',
    'enrp': 'ENRP', 'forces': 'ForCES', 'ntp_control': 'NTPControl', 'ntp_message': 'NTPMessage',
    'radius': 'RADIUS', 'simco': 'SIMCO', 'snmpv1': 'SNMPv1', 'snmpv2c': 'SNMPv2c', 'tali': 'TALI',
}

#: Family members rebuilding from their base's table, by the base that declares it.
INHERITED = {
    ('ap', 'AP'): {'nbap': 'NBAP', 'ngap': 'NGAP', 'f1ap': 'F1AP', 's1ap': 'S1AP'},
    ('tali', 'TALI'): {'taliv1': 'TALIv1', 'taliv2': 'TALIv2'},
}

#: The rebuilds that pick their keywords by message type or scoped PDU, and stay hand-written.
OUTLIERS = {'dhcpv6': 'DHCPv6', 'snmpv3': 'SNMPv3'}

#: An ``NGSetupRequest`` in aligned PER, as ``tests/protocols/application/test_ngap_unit.py`` holds it.
NGSETUP_REQUEST = bytes.fromhex(
    '00150036000004001b00080002f839100001020052400d0500706361706b69742d676e62'
    '0066000d00000000010002f839000000080015400140'
)


def klass(module: 'str', name: 'str') -> 'type':
    """Import ``name`` from the ``protocol`` module of the application package ``module``."""
    return getattr(importlib.import_module(f'{A}{module}.protocol'), name)


class DeclarationTests(unittest.TestCase):
    """Which classes declare a table, which inherit one, and which stay hand-written."""

    def test_a_table_replaces_the_override(self) -> 'None':
        for module, name in DECLARED.items():
            with self.subTest(name=name):
                cls = klass(module, name)
                self.assertIn('__rebuild_aliases__', vars(cls))
                self.assertNotIn('_make_data', vars(cls))

    def test_a_member_rebuilds_from_its_base_table(self) -> 'None':
        for (module, name), members in INHERITED.items():
            base = klass(module, name)
            for member, member_name in members.items():
                with self.subTest(name=member_name):
                    cls = klass(member, member_name)
                    self.assertNotIn('__rebuild_aliases__', vars(cls))
                    self.assertNotIn('_make_data', vars(cls))
                    self.assertIs(cls.__rebuild_aliases__, base.__rebuild_aliases__)

    def test_dns_adds_framed_over_its_table(self) -> 'None':
        cls = klass('dns', 'DNS')
        self.assertIn('__rebuild_aliases__', vars(cls))
        source = inspect.getsource(vars(cls)['_make_data'])
        self.assertIn('super()._make_data(data)', source)
        self.assertIn("'framed'", source)

    def test_a_rebuild_by_message_type_stays_hand_written(self) -> 'None':
        for module, name in OUTLIERS.items():
            with self.subTest(name=name):
                cls = klass(module, name)
                self.assertNotIn('__rebuild_aliases__', vars(cls))
                source = inspect.getsource(vars(cls)['_make_data'])
                self.assertIn('# NOTE: Hand-written rather than a table, as the keywords it gives', source)


class DHCPRebuildTests(unittest.TestCase):
    """DHCPv4 and BOOTP give every field ``make`` takes, as they are, and the payload."""

    def test_dhcpv4(self) -> 'None':
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4

        octets = bytes(DHCPv4.from_fields(xid=0x3D1D, chaddr='00:0b:82:01:fc:42',
                                          options=[{'code': 53, 'data': b'\x01'}]))
        parsed = DHCPv4(octets)
        made = DHCPv4._make_data(parsed.info)
        for name in ('magic_cookie', 'split_options'):
            self.assertIn(name, parsed.info)
            self.assertNotIn(name, made)
        self.assertEqual(made['xid'], 0x3D1D)
        self.assertEqual(bytes(DHCPv4.from_data(parsed.info.to_dict())), octets)

    def test_bootp(self) -> 'None':
        from pcapkit.protocols.application.bootp.protocol import BOOTP

        octets = bytes(BOOTP.from_fields(xid=5, chaddr='00:0b:82:01:fc:42'))
        parsed = BOOTP(octets)
        self.assertNotIn('magic_cookie', BOOTP._make_data(parsed.info))
        self.assertEqual(bytes(BOOTP.from_data(parsed.info)), octets)


class DNSRebuildTests(unittest.TestCase):
    """DNS spreads its flags, renames its TCP length and says whether it is framed."""

    def test_flags_length_and_framed(self) -> 'None':
        from pcapkit.protocols.application.dns.protocol import DNS

        plain = bytes(DNS.from_fields(id=1, rd=True, question=[{'name': 'example.test', 'type': 1, 'class': 1}]))
        framed = bytes(DNS.from_fields(id=2, qr=True, framed=True))
        for octets, is_framed in ((plain, False), (framed, True)):
            with self.subTest(framed=is_framed):
                parsed = DNS(octets)
                made = DNS._make_data(parsed.info)
                self.assertIs(made['framed'], is_framed)
                self.assertEqual(made.get('message_length'), parsed.info.get('length'))
                for name in parsed.info.flags:
                    self.assertEqual(made[name], parsed.info.flags[name])
                self.assertIsInstance(made['question'], tuple)
                for name in ('flags', 'length', 'qdcount'):
                    self.assertNotIn(name, made)
                self.assertEqual(bytes(DNS.from_data(parsed.info.to_dict())), octets)

    def test_each_section_is_given_as_a_tuple(self) -> 'None':
        from pcapkit.protocols.application.dns.protocol import DNS

        info = DNS(bytes(DNS.from_fields(id=1, question=[{'name': 'example.test', 'type': 1, 'class': 1}]))).info
        sections = ('question', 'answer', 'authority', 'additional')
        made = DNS._make_data({**info.to_dict(), **{name: list(info[name]) for name in sections}})
        for name in sections:
            with self.subTest(section=name):
                self.assertIsInstance(made[name], tuple)
                self.assertEqual(made[name], tuple(info[name]))

    def test_absent_flags_take_the_defaults(self) -> 'None':
        from pcapkit.protocols.application.dns.protocol import DNS

        octets = bytes(DNS.from_fields(id=7, qr=True, rd=True))
        data = {key: value for key, value in DNS(octets).info.to_dict().items() if key != 'flags'}
        self.assertEqual(bytes(DNS.from_data(data)), bytes(DNS.from_fields(id=7)))

    def test_a_flag_given_twice_is_refused(self) -> 'None':
        from pcapkit.protocols.application.dns.protocol import DNS
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        data = DNS(bytes(DNS.from_fields(id=7))).info.to_dict()
        with self.assertRaisesRegex(UnexpectedKeyword, r"'qr' and 'flags\.qr'"):
            DNS.from_data({**data, 'qr': True})


class RADIUSRebuildTests(unittest.TestCase):
    """RADIUS gives its Length as ``total_length`` and leaves its trailer to ``from_data``."""

    def test_length_and_trailer(self) -> 'None':
        from pcapkit.protocols.application.radius.protocol import RADIUS

        octets = bytes(RADIUS.from_fields(code=2, identifier=4, trailer=b'\x00\x01'))
        parsed = RADIUS(octets)
        made = RADIUS._make_data(parsed.info)
        self.assertEqual(made['total_length'], 20)
        for name in ('length', 'trailer'):
            self.assertNotIn(name, made)
        self.assertEqual(bytes(RADIUS.from_data(parsed.info)), octets)

    def test_a_length_given_twice_is_refused(self) -> 'None':
        from pcapkit.protocols.application.radius.protocol import RADIUS
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        data = RADIUS(bytes(RADIUS.from_fields(code=2, identifier=4))).info.to_dict()
        with self.assertRaisesRegex(UnexpectedKeyword, "'total_length' and 'length'"):
            RADIUS.from_data({**data, 'total_length': 20})


class SNMPRebuildTests(unittest.TestCase):
    """SNMPv1 and SNMPv2c spread the PDU of either layout."""

    def test_each_layout_spreads_its_pdu(self) -> 'None':
        from pcapkit.protocols.application.snmpv1.protocol import SNMPv1
        from pcapkit.protocols.application.snmpv2c.protocol import SNMPv2c

        cases = (
            (SNMPv1, dict(type=0, request_id=1, error_status=0, error_index=0)),
            (SNMPv1, dict(type=4, enterprise=(1, 3, 6, 1, 4, 1, 8072), agent_addr='192.0.2.1', generic_trap=6,
                          specific_trap=1, time_stamp=100)),
            (SNMPv2c, dict(type=0, request_id=2, error_status=0, error_index=0)),
            (SNMPv2c, dict(type=5, request_id=3, non_repeaters=0, max_repetitions=4)),
        )
        for cls, fields in cases:
            with self.subTest(cls=cls.__name__, type=fields['type']):
                octets = bytes(cls.from_fields(**fields))
                parsed = cls(octets)
                made = cls._make_data(parsed.info)
                self.assertNotIn('pdu', made)
                self.assertEqual(sorted(made), sorted({'version', 'community', *parsed.info.pdu}))
                self.assertEqual(bytes(cls.from_data(parsed.info.to_dict())), octets)

    def test_an_absent_pdu_is_refused_by_make(self) -> 'None':
        from pcapkit.protocols.application.snmpv1.protocol import SNMPv1
        from pcapkit.utilities.exceptions import ProtocolError

        data = SNMPv1(bytes(SNMPv1.from_fields(type=0))).info.to_dict()
        del data['pdu']
        with self.assertRaisesRegex(ProtocolError, 'no PDU type'):
            SNMPv1.from_data(data)


class SignallingRebuildTests(unittest.TestCase):
    """The SCTP-carried protocols give their fields as they are."""

    def test_ddp_leaves_an_absent_data_to_make(self) -> 'None':
        from pcapkit.protocols.application.ddp.protocol import DDP

        octets = bytes(DDP.from_fields(ssn=1, data=b'ab'))
        data = {key: value for key, value in DDP(octets).info.to_dict().items() if key != 'data'}
        self.assertEqual(bytes(DDP.from_data(data)), octets[:-2])

    def test_tali_gives_only_what_its_message_holds(self) -> 'None':
        from pcapkit.protocols.application.tali.protocol import TALI

        octets = bytes(TALI.from_fields(opcode='test'))
        parsed = TALI(octets)
        made = TALI._make_data(parsed.info)
        self.assertEqual(sorted(made), sorted(key for key in ('opcode', 'primitive', 'operation', 'data')
                                              if key in parsed.info))
        self.assertEqual(bytes(TALI.from_data(parsed.info)), octets)

    @unittest.skipUnless(HAS_PYCRATE, 'pycrate not installed')
    def test_an_ap_member_never_gives_a_pre_encoded_pdu(self) -> 'None':
        from pcapkit.protocols.application.ngap.protocol import NGAP

        parsed = NGAP(NGSETUP_REQUEST)
        self.assertNotIn('data', NGAP._make_data(parsed.info))
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            rebuilt = NGAP.from_data({**parsed.info.to_dict(), 'data': b'\x00\x01'})
        self.assertEqual(bytes(rebuilt), NGSETUP_REQUEST)


if __name__ == '__main__':
    unittest.main()
