# -*- coding: utf-8 -*-
"""#4407: the routing protocols, STP, BGP and RSVP declare their rebuilds.

STPv0, RSVP and BGPv1 to BGPv4 rebuild from their ``__rebuild_aliases__`` alone. RIP,
OSPF, RSTP and MSTP add the rows the cut record gives over ``super()._make_data(data)``.
The BGP family base, whose ``make`` takes none of its members' keywords, hands a member
to the derived rebuild and keeps its own for itself.

"""

import importlib
import inspect
import ipaddress
import unittest
import warnings

#: Test tier (#1958): pure-Python control flow over octets built here, the same on every interpreter.
__tier__ = 'LATEST'

A = 'pcapkit.protocols.application.'

#: The protocols whose rebuild is their table and a short override over it.
OVERRIDDEN = {
    'ripv1': 'RIPv1', 'ripv2': 'RIPv2', 'ripng': 'RIPng', 'ospfv1': 'OSPFv1', 'ospfv2': 'OSPFv2',
    'ospfv3': 'OSPFv3', 'rstp': 'RSTP', 'mstp': 'MSTP',
}

#: The protocols whose rebuild is their table alone.
DERIVED = {
    'stpv0': 'STPv0', 'rsvp': 'RSVP', 'bgpv1': 'BGPv1', 'bgpv2': 'BGPv2', 'bgpv3': 'BGPv3', 'bgpv4': 'BGPv4',
}


def klass(module: 'str', name: 'str') -> 'type':
    """Import ``name`` from the ``protocol`` module of the application package ``module``."""
    return getattr(importlib.import_module(f'{A}{module}.protocol'), name)


def parsed(cls: 'type', **fields: 'object') -> 'tuple[bytes, object]':
    """The octets ``cls`` builds from ``fields``, and their parse."""
    octets = bytes(cls.from_fields(**fields))
    return octets, cls(octets)


def without(data: 'dict', *keys: 'str') -> 'dict':
    """``data`` but ``keys``."""
    return {key: value for key, value in data.items() if key not in keys}


class DeclarationTests(unittest.TestCase):
    """Which classes declare a table, and which keep an override over it."""

    def test_a_table_and_a_short_override(self) -> 'None':
        for module, name in OVERRIDDEN.items():
            with self.subTest(name=name):
                cls = klass(module, name)
                self.assertIn('__rebuild_aliases__', vars(cls))
                self.assertIn('super()._make_data(data)', inspect.getsource(vars(cls)['_make_data']))

    def test_a_table_alone(self) -> 'None':
        for module, name in DERIVED.items():
            with self.subTest(name=name):
                cls = klass(module, name)
                self.assertIn('__rebuild_aliases__', vars(cls))
                self.assertNotIn('_make_data', vars(cls))

    def test_the_bgp_base_keeps_its_own_rebuild(self) -> 'None':
        from pcapkit.protocols.application.bgp.protocol import BGP
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        self.assertIsNone(BGP.__rebuild_aliases__)
        _, proto = parsed(BGPv4)
        self.assertEqual(sorted(BGP._make_data(proto.info)), ['marker', 'message', 'payload', 'total_length', 'type'])
        self.assertEqual(BGP._make_data(proto.info)['total_length'], proto.info.length)


class RIPRebuildTests(unittest.TestCase):
    """RIP gives its fields as they are, and its version from the cut record."""

    def test_an_absent_header_is_left_out(self) -> 'None':
        for module, name, absent in (('ripv1', 'RIPv1', ('trigger', 'update', 'update_request')),
                                     ('ripv2', 'RIPv2', ('auth', 'auth_trailer', 'trigger', 'update',
                                                         'update_request'))):
            with self.subTest(name=name):
                cls = klass(module, name)
                octets, proto = parsed(cls)
                made = cls._make_data(proto.info)
                for key in absent:
                    self.assertNotIn(key, made)
                self.assertEqual(bytes(cls.from_data(proto.info)), octets)

    def test_a_capture_cut_before_the_version_writes_its_own(self) -> 'None':
        for module, name, own in (('ripv1', 'RIPv1', 1), ('ripv2', 'RIPv2', 2), ('ripng', 'RIPng', 1)):
            with self.subTest(name=name):
                cls = klass(module, name)
                octets, _ = parsed(cls)
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    cut = cls(octets[:1])
                self.assertEqual(cut.info.version, 0)
                self.assertEqual(cls._make_data(cut.info)['version'], own)


class OSPFRebuildTests(unittest.TestCase):
    """OSPF gives its renamed fields under ``make``'s keywords."""

    def test_the_renamed_fields(self) -> 'None':
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for module, name in (('ospfv1', 'OSPFv1'), ('ospfv2', 'OSPFv2'), ('ospfv3', 'OSPFv3')):
            with self.subTest(name=name):
                cls = klass(module, name)
                octets, proto = parsed(cls)
                made = cls._make_data(proto.info)
                self.assertEqual((made['checksum'], made['packet_length']), (proto.info.chksum, proto.info.len))
                self.assertFalse({'chksum', 'len', 'autype', 'auth'} & set(made))
                self.assertEqual(bytes(cls.from_data(proto.info.to_dict())), octets)
                with self.assertRaisesRegex(UnexpectedKeyword, "'checksum' and 'chksum'"):
                    cls.from_data({**proto.info.to_dict(), 'checksum': b'\x00\x00'})

    def test_an_absent_checksum_is_computed(self) -> 'None':
        for module, name in (('ospfv1', 'OSPFv1'), ('ospfv2', 'OSPFv2'), ('ospfv3', 'OSPFv3')):
            with self.subTest(name=name):
                cls = klass(module, name)
                octets, proto = parsed(cls)
                self.assertEqual(bytes(cls.from_data(without(proto.info.to_dict(), 'chksum'))), octets)

    def test_ospfv1_takes_an_absent_authentication_from_make(self) -> 'None':
        from pcapkit.protocols.application.ospfv1.protocol import OSPFv1

        octets, proto = parsed(OSPFv1)
        self.assertEqual(bytes(OSPFv1.from_data(without(proto.info.to_dict(), 'autype', 'auth'))), octets)

    def test_a_key_spelled_as_the_keyword_is_read(self) -> 'None':
        for module, name in (('ospfv1', 'OSPFv1'), ('ospfv2', 'OSPFv2'), ('ospfv3', 'OSPFv3')):
            cls = klass(module, name)
            _, proto = parsed(cls)
            data = proto.info.to_dict()
            with self.subTest(name=name, key='packet_length'):
                self.assertEqual(bytes(cls.from_data({**without(data, 'len'), 'packet_length': 40}))[2:4], b'\x00\x28')
            with self.subTest(name=name, key='checksum'):
                self.assertEqual(bytes(cls.from_data({**without(data, 'chksum'), 'checksum': b'\xab\xcd'}))[12:14],
                                 b'\xab\xcd')

    def test_ospfv2_takes_its_authentication_like_any_field(self) -> 'None':
        from pcapkit.const.ospf.authentication import Authentication
        from pcapkit.protocols.application.ospfv2.protocol import OSPFv2

        octets, proto = parsed(OSPFv2)
        with self.subTest(auth='absent'):
            self.assertEqual(bytes(OSPFv2.from_data(without(proto.info.to_dict(), 'auth'))), octets)
        octets, proto = parsed(OSPFv2, auth_type=Authentication.Cryptographic_authentication,
                               auth_data={'key_id': 1, 'len': 16, 'seq': 5})
        data = proto.info.to_dict()
        for old, new in (('auth', 'auth_data'), ('autype', 'auth_type')):
            with self.subTest(auth='cryptographic', key=new):
                self.assertEqual(bytes(OSPFv2.from_data({**without(data, old), new: data[old]})), octets)
        with self.subTest(auth='cryptographic', cut=17), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            cut = OSPFv2(octets[:17])
            self.assertEqual(OSPFv2._make_data(cut.info)['auth_data']['reserved'], b'\x00\x00')
            self.assertEqual(bytes(OSPFv2.from_data(cut.info)), octets[:17])

    def test_ospfv3_takes_a_pseudo_header(self) -> 'None':
        from pcapkit.protocols.application.ospfv3.protocol import OSPFv3
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo

        pseudo = IP_Pseudo.from_fields(src=ipaddress.ip_address('fe80::1'), dst=ipaddress.ip_address('ff02::5'),
                                       protocol=89, upper_length=16)
        _, proto = parsed(OSPFv3)
        data = {**without(proto.info.to_dict(), 'chksum'), 'pseudo': pseudo}
        self.assertEqual(bytes(OSPFv3.from_data(data)), bytes(OSPFv3.from_fields(pseudo=pseudo)))


class STPRebuildTests(unittest.TestCase):
    """STP gives the fields its BPDU has, and its versions from the cut record."""

    def test_a_tcn_bpdu_gives_its_header_alone(self) -> 'None':
        from pcapkit.const.stp.bpdu_type import BPDUType
        from pcapkit.protocols.application.stpv0.protocol import STPv0

        octets, proto = parsed(STPv0, type=BPDUType.TCN)
        self.assertEqual(sorted(STPv0._make_data(proto.info)), ['payload', 'protocol_version', 'type'])
        self.assertEqual(bytes(STPv0.from_data(proto.info)), octets)

    def test_an_absent_field_is_left_out(self) -> 'None':
        for module, name in (('rstp', 'RSTP'), ('mstp', 'MSTP')):
            with self.subTest(name=name):
                cls = klass(module, name)
                octets, proto = parsed(cls)
                made = cls._make_data(cls.__data__.from_dict(without(proto.info.to_dict(), 'flags')))
                self.assertNotIn('flags', made)
                self.assertEqual(made['protocol_version'], proto.info.protocol_version)
                self.assertEqual(bytes(cls.from_data(proto.info)), octets)

    def test_mstp_gives_a_zero_version_3_length_as_none(self) -> 'None':
        from pcapkit.protocols.application.mstp.protocol import MSTP

        _, proto = parsed(MSTP)
        data = MSTP.__data__.from_dict({**proto.info.to_dict(), 'version_3_length': 0})
        self.assertIsNone(MSTP._make_data(data)['version_3_length'])
        self.assertEqual(MSTP._make_data(proto.info)['version_3_length'], proto.info.version_3_length)


class LengthRebuildTests(unittest.TestCase):
    """BGP and RSVP give their Length as ``total_length``."""

    def test_length_is_total_length(self) -> 'None':
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for module, name in (('bgpv1', 'BGPv1'), ('bgpv2', 'BGPv2'), ('bgpv3', 'BGPv3'), ('bgpv4', 'BGPv4'),
                             ('rsvp', 'RSVP')):
            with self.subTest(name=name):
                cls = klass(module, name)
                octets, proto = parsed(cls)
                made = cls._make_data(proto.info)
                self.assertEqual(made['total_length'], proto.info.length)
                self.assertNotIn('length', made)
                self.assertEqual(bytes(cls.from_data(proto.info.to_dict())), octets)
                with self.assertRaisesRegex(UnexpectedKeyword, "'total_length' and 'length'"):
                    cls.from_data({**proto.info.to_dict(), 'total_length': len(octets)})

    def test_an_absent_bgpv1_length_is_computed(self) -> 'None':
        from pcapkit.protocols.application.bgpv1.protocol import BGPv1

        octets, proto = parsed(BGPv1)
        self.assertEqual(bytes(BGPv1.from_data(without(proto.info.to_dict(), 'length'))), octets)


if __name__ == '__main__':
    unittest.main()
