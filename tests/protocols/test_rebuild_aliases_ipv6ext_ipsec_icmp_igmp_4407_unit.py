# -*- coding: utf-8 -*-
"""#4407: the IPv6 extension headers, IPsec, ICMP and IGMP declare their rebuilds.

Shim6 rebuilds from its ``__rebuild_aliases__`` alone. Every other class here adds the
rows its table cannot name, from the cut record or the data model whole, over
``super()._make_data(data)``. IGMPv1 and IGMPv2 inherit IGMP's table and rebuild,
and IGMPv3 picks its keywords by message type, so its rebuild stays hand-written,
with a ``# NOTE:`` saying why.

"""

import importlib
import inspect
import unittest
import warnings

#: Test tier (#1958): pure-Python control flow over octets built here, the same on every interpreter.
__tier__ = 'LATEST'

I = 'pcapkit.protocols.internet.'

#: The protocols whose rebuild is their table and a short override over it.
OVERRIDDEN = {
    'ah': 'AH', 'esp': 'ESP', 'hip': 'HIP', 'hopopt': 'HOPOPT', 'icmpv4': 'ICMPv4', 'icmpv6': 'ICMPv6',
    'igmp': 'IGMP', 'ipv6_ext': 'IPv6_Ext', 'ipv6_frag': 'IPv6_Frag', 'ipv6_opts': 'IPv6_Opts',
    'ipv6_route': 'IPv6_Route', 'mh': 'MH',
}


def klass(module: 'str', name: 'str') -> 'type':
    """Import ``name`` from the ``protocol`` module of the internet package ``module``."""
    return getattr(importlib.import_module(f'{I}{module}.protocol'), name)


def parsed(cls: 'type', **fields: 'object') -> 'tuple[bytes, object]':
    """The octets ``cls`` builds from ``fields``, and their parse."""
    octets = bytes(cls.from_fields(**fields))
    return octets, cls(octets)


class DeclarationTests(unittest.TestCase):
    """Which classes declare a table, which inherit one, and which stay hand-written."""

    def test_a_table_and_a_short_override(self) -> 'None':
        for module, name in OVERRIDDEN.items():
            with self.subTest(name=name):
                cls = klass(module, name)
                self.assertIn('__rebuild_aliases__', vars(cls))
                self.assertIn('super()._make_data(data)', inspect.getsource(vars(cls)['_make_data']))

    def test_shim6_rebuilds_from_its_table_alone(self) -> 'None':
        cls = klass('shim6', 'Shim6')
        self.assertIn('__rebuild_aliases__', vars(cls))
        self.assertNotIn('_make_data', vars(cls))

    def test_igmpv1_and_igmpv2_inherit_igmp(self) -> 'None':
        base = klass('igmp', 'IGMP')
        for module, name in (('igmpv1', 'IGMPv1'), ('igmpv2', 'IGMPv2')):
            with self.subTest(name=name):
                cls = klass(module, name)
                self.assertNotIn('__rebuild_aliases__', vars(cls))
                self.assertNotIn('_make_data', vars(cls))
                self.assertIs(cls.__rebuild_aliases__, base.__rebuild_aliases__)

    def test_igmpv3_stays_hand_written(self) -> 'None':
        cls = klass('igmpv3', 'IGMPv3')
        self.assertNotIn('__rebuild_aliases__', vars(cls))
        source = inspect.getsource(vars(cls)['_make_data'])
        self.assertIn('# NOTE: Hand-written rather than a table, as the keywords it gives', source)
        self.assertNotIn('super()._make_data(data)', source)


class ExtensionHeaderRebuildTests(unittest.TestCase):
    """The IPv6 extension headers give their fields, renamed or converted where ``make`` asks."""

    def test_ipv6_ext_gives_the_octet_read_and_the_protocol(self) -> 'None':
        from pcapkit.protocols.internet.ipv6_ext.protocol import IPv6_Ext

        octets, proto = parsed(IPv6_Ext, next=59, data=b'\x00' * 6)
        made = IPv6_Ext._make_data(proto.info)
        self.assertEqual(sorted(made), ['alias', 'data', 'len', 'next', 'payload'])
        self.assertEqual(made['next'], proto.info.declared_next)
        self.assertIs(made['alias'], proto.info.protocol)
        data = {key: value for key, value in proto.info.to_dict().items() if key != 'protocol'}
        self.assertNotIn('alias', IPv6_Ext._make_data(IPv6_Ext.__data__.from_dict(data)))
        self.assertEqual(bytes(IPv6_Ext.from_data(data)), octets)

    def test_a_subclass_gives_no_alias(self) -> 'None':
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts

        for cls in (HOPOPT, IPv6_Opts):
            with self.subTest(cls=cls.__name__):
                octets, proto = parsed(cls)
                made = cls._make_data(proto.info)
                self.assertEqual(sorted(made), ['len', 'next', 'options', 'payload'])
                self.assertIsNone(made['len'])
                self.assertEqual(bytes(cls.from_data(proto.info.to_dict())), octets)

    def test_ipv6_frag_scales_the_offset(self) -> 'None':
        from pcapkit.protocols.internet.ipv6_frag.protocol import IPv6_Frag

        octets, proto = parsed(IPv6_Frag, offset=3, mf=True, id=0x1234)
        made = IPv6_Frag._make_data(proto.info)
        self.assertEqual(proto.info.offset, 24)
        self.assertEqual(made['offset'], 3)
        self.assertEqual(made['reserved_octet'], proto.info.reserved_octet)
        self.assertEqual(bytes(IPv6_Frag.from_data(proto.info)), octets)

    def test_ipv6_route_converts_its_length(self) -> 'None':
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        octets, proto = parsed(IPv6_Route)
        made = IPv6_Route._make_data(proto.info)
        self.assertEqual(made['hdr_ext_len'], 0)
        self.assertIs(made['data'], proto.info)
        self.assertNotIn('length', made)
        self.assertEqual(bytes(IPv6_Route.from_data(proto.info.to_dict())), octets)
        with self.assertRaisesRegex(UnexpectedKeyword, "'hdr_ext_len' and 'length'"):
            IPv6_Route.from_data({**proto.info.to_dict(), 'hdr_ext_len': 0})

    def test_mh_gives_its_checksum_as_checksum(self) -> 'None':
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        octets, proto = parsed(MH)
        made = MH._make_data(proto.info)
        self.assertEqual(made['checksum'], proto.info.chksum)
        self.assertIs(made['data'], proto.info)
        self.assertNotIn('chksum', made)
        data = proto.info.to_dict()
        with self.assertRaisesRegex(UnexpectedKeyword, "'checksum' and 'chksum'"):
            MH.from_data({**data, 'checksum': b'\x00\x00'})
        # NOTE: Without its Checksum, ``make`` computes one, as for a header built afresh.
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            rebuilt = MH.from_data({key: value for key, value in data.items() if key != 'chksum'})
        self.assertEqual(bytes(rebuilt), octets)

    def test_hip_renames_and_spreads(self) -> 'None':
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        octets, proto = parsed(HIP)
        info = proto.info
        made = HIP._make_data(info)
        self.assertEqual((made['packet'], made['version_reserved'], made['checksum']),
                         (info.type, info.reserved, info.chksum))
        self.assertEqual((made['controls_anonymous'], made['controls_reserved']),
                         (info.control.anonymous, info.control.reserved))
        for name in ('type', 'reserved', 'chksum', 'control', 'length'):
            self.assertNotIn(name, made)
        self.assertEqual(bytes(HIP.from_data(info.to_dict())), octets)
        # NOTE: ``packet`` is the octets every parse keeps, never the Packet Type.
        self.assertEqual(bytes(HIP.from_data({**info.to_dict(), 'packet': b'\x00'})), octets)
        with self.assertRaisesRegex(UnexpectedKeyword, "'version_reserved' and 'reserved'"):
            HIP.from_data({**info.to_dict(), 'version_reserved': 1})

    def test_shim6_gives_its_octets_as_read(self) -> 'None':
        from pcapkit.protocols.internet.shim6.protocol import Shim6

        for fields in ({}, {'p': True, 'context_tag': 5}):
            with self.subTest(**fields):
                octets, proto = parsed(Shim6, **fields)
                made = Shim6._make_data(proto.info)
                self.assertEqual(sorted(made), ['data', 'len', 'next', 'payload'])
                self.assertEqual(made['next'], proto.info.declared_next)
                self.assertEqual(bytes(Shim6.from_data(proto.info.to_dict())), octets)


class IPsecRebuildTests(unittest.TestCase):
    """AH writes its Payload Length as captured, and ESP its ciphertext."""

    def test_ah(self) -> 'None':
        from pcapkit.protocols.internet.ah.protocol import AH

        octets, proto = parsed(AH, spi=1, seq=2, icv=b'\x00' * 12)
        made = AH._make_data(proto.info)
        self.assertEqual(sorted(made), ['icv', 'next', 'payload', 'payload_length', 'reserved', 'seq', 'spi'])
        self.assertEqual(made['payload_length'], proto.info.length // 4 - 2)
        self.assertEqual(bytes(AH.from_data(proto.info.to_dict())), octets)

    def test_esp_never_encrypts_a_rebuild(self) -> 'None':
        from pcapkit.protocols.internet.esp.protocol import ESP

        octets, proto = parsed(ESP, spi=1, seq=2, payload=b'abcdefgh', icv=b'\x01' * 12)
        info = proto.info
        made = ESP._make_data(info)
        self.assertEqual(sorted(made), ['esn', 'payload', 'seq', 'spi'])
        self.assertEqual(made['payload'], info.payload_data + info.icv)
        edited = {**info.to_dict(), 'encrypt': True, 'iv': b'\x00' * 8, 'pad_len': 3, 'next': 59}
        self.assertEqual(bytes(ESP.from_data(edited)), octets)

    def test_esp_gives_no_trailer_keyword_a_hand_edit_adds(self) -> 'None':
        from pcapkit.protocols.internet.esp.protocol import ESP

        _, proto = parsed(ESP, spi=1, seq=2, payload=b'abcdefgh', icv=b'\x01' * 12)
        # Without encryption make ignores these, so only the made keywords tell a dropped entry.
        for key, value in (('encrypt', True), ('iv', b'\x00' * 8), ('next', 59), ('pad_len', 3)):
            with self.subTest(key=key):
                edited = ESP.__data__.from_dict({**proto.info.to_dict(), key: value})
                self.assertNotIn(key, ESP._make_data(edited))


class ICMPAndIGMPRebuildTests(unittest.TestCase):
    """ICMP gives its message whole as ``body``, and IGMP the version that picks its member."""

    def test_icmp_gives_the_message_as_body(self) -> 'None':
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for cls, kind in ((ICMPv4, 8), (ICMPv6, 128)):
            with self.subTest(cls=cls.__name__):
                octets, proto = parsed(cls, type=kind)
                made = cls._make_data(proto.info)
                self.assertEqual(sorted(made), ['body', 'checksum', 'code', 'type'])
                self.assertIs(made['body'], proto.info)
                self.assertEqual(bytes(cls.from_data(proto.info.to_dict())), octets)

    def test_igmp_gives_the_version(self) -> 'None':
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.internet.igmpv1.protocol import IGMPv1
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2

        for cls, fields in ((IGMPv1, {'type': 0x12}), (IGMPv2, {'type': 0x16, 'max_resp_time': 100})):
            with self.subTest(cls=cls.__name__):
                octets = bytes(cls.from_fields(group='224.0.0.1', **fields))
                proto = IGMP(octets)
                made = IGMP._make_data(proto.info)
                self.assertEqual(sorted(made), ['checksum', 'group', 'max_resp_time', 'payload', 'type', 'version'])
                rebuilt = IGMP.from_data(proto.info.to_dict())
                self.assertIs(type(rebuilt), cls)
                self.assertEqual(bytes(rebuilt), octets)
                data = {key: value for key, value in proto.info.to_dict().items() if key != 'group'}
                self.assertNotIn('group', IGMP._make_data(IGMP.__data__.from_dict(data)))


if __name__ == '__main__':
    unittest.main()
