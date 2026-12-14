from __future__ import annotations

import importlib.util
from ipaddress import ip_address
import types
import unittest
from unittest import mock

#: Test tier (#1958): the representative smoke slice for its package's main parse and
#: build paths.
__tier__ = 'ALL'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)


class DummyData(dict):
    __getattr__ = dict.__getitem__


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class LinkProtocolUnitTests(unittest.TestCase):
    def test_vlan_tags_declare_their_ethertypes_in_modules_of_their_own(self) -> None:
        """Each tag declares the EtherType it is reached by; the base declares none.

        Each class is in a package of its own, since a package holds one
        protocol class, named after it (#2529, #2534).

        """
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        from pcapkit.protocols.link.s_tag.protocol import S_Tag
        from pcapkit.protocols.link.vlan.protocol import VLAN
        from pcapkit.utilities.exceptions import UnsupportedCall

        self.assertEqual(C_Tag.__index__(), EtherType.Customer_VLAN_Tag_Type)
        self.assertEqual(C_Tag.__index__(), 0x8100)
        self.assertEqual(S_Tag.__index__(),
                         EtherType.IEEE_Std_802_1Q_Service_VLAN_tag_identifier)
        self.assertEqual(S_Tag.__index__(), 0x88A8)
        self.assertNotEqual(C_Tag.__index__(), S_Tag.__index__())

        # The abstract base is reached by nothing, so it has no index.
        with self.assertRaises(UnsupportedCall):
            VLAN.__index__()

        # ... and each class is in a module named after it.
        self.assertEqual(C_Tag.__module__, 'pcapkit.protocols.link.c_tag.protocol')
        self.assertEqual(S_Tag.__module__, 'pcapkit.protocols.link.s_tag.protocol')
        self.assertEqual(VLAN.__module__, 'pcapkit.protocols.link.vlan.protocol')

    def test_vlan_base_is_abstract_and_tags_are_concrete(self) -> None:
        from pcapkit.protocols.link.vlan.data import VLAN as DataVLAN
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        from pcapkit.protocols.link.s_tag.protocol import S_Tag
        from pcapkit.protocols.link.vlan.protocol import VLAN
        from pcapkit.protocols.link.vlan.schema import VLAN as SchemaVLAN

        # The base leaves ``name`` to its subclasses, which is what makes it
        # abstract -- the same reason ``internet.ip.IP`` is.
        self.assertEqual(VLAN.__abstractmethods__, frozenset({'name'}))
        with self.assertRaises(TypeError):
            object.__new__(VLAN)

        for klass in (C_Tag, S_Tag):
            with self.subTest(protocol=klass.__name__):
                self.assertEqual(klass.__abstractmethods__, frozenset())
                self.assertTrue(issubclass(klass, VLAN))
                # Restated on each subclass rather than inherited: an omitted
                # ``schema=``/``data=`` is resolved by *class name* lookup and
                # would silently fall back to the Raw pair.
                self.assertIs(klass.__schema__, SchemaVLAN)
                self.assertIs(klass.__data__, DataVLAN)

    def test_vlan_tags_keep_distinct_names_and_share_vlan_id(self) -> None:
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        from pcapkit.protocols.link.s_tag.protocol import S_Tag

        c_tag = object.__new__(C_Tag)
        s_tag = object.__new__(S_Tag)

        self.assertEqual(c_tag.name, '802.1Q Customer VLAN Tag Type')
        self.assertEqual(c_tag.alias, '802.1Q')
        self.assertEqual(c_tag.info_name, 'c_tag')

        self.assertEqual(s_tag.name, '802.1ad Service VLAN Tag Type')
        self.assertEqual(s_tag.alias, '802.1ad')
        self.assertEqual(s_tag.info_name, 's_tag')

        # Distinct info_name is the whole point: it is what keeps a stacked
        # service tag and customer tag apart in the parsed info dict.
        self.assertNotEqual(c_tag.info_name, s_tag.info_name)

        # Both still answer to 'VLAN' for protocol selection, with their own
        # name canonical -- element zero is what callers treat as canonical.
        self.assertEqual(C_Tag.id(), ('C_Tag', 'VLAN'))
        self.assertEqual(S_Tag.id(), ('S_Tag', 'VLAN'))
        self.assertEqual(C_Tag.id()[0], 'C_Tag')
        self.assertEqual(S_Tag.id()[0], 'S_Tag')

    def test_vlan_base_claims_its_family_in_id(self) -> None:
        from pcapkit.protocols.link.vlan.protocol import VLAN

        self.assertEqual(VLAN.id(), ('VLAN', 'C_Tag', 'S_Tag'))

    def test_vlan_tags_are_registered_at_their_own_ethertypes(self) -> None:
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link.link import Link
        from pcapkit.protocols.protocol import ProtocolBase

        size = len(Link.__proto__)
        for code, name in (
            (EtherType.Customer_VLAN_Tag_Type, 'C_Tag'),
            (EtherType.IEEE_Std_802_1Q_Service_VLAN_tag_identifier, 'S_Tag'),
        ):
            with self.subTest(ethertype=code):
                self.assertIn(code, Link.__proto__)
                entry = ProtocolBase._lookup_registry(Link.__proto__, code)
                self.assertEqual(getattr(entry, 'name', None) or entry.__name__, name)
        self.assertEqual(len(Link.__proto__), size)

    def test_ethernet_index_and_length_hint_are_stable(self) -> None:
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        proto = object.__new__(Ethernet)

        self.assertEqual(Ethernet.__index__(), LinkType.ETHERNET)
        self.assertEqual(proto.__length_hint__(), 14)

    def test_arp_id_index_and_length_hint_are_stable(self) -> None:
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link.arp.protocol import ARP
        from pcapkit.protocols.link.inarp.protocol import InARP

        proto = object.__new__(ARP)

        self.assertEqual(ARP.id(), ('ARP',))
        self.assertEqual(InARP.id(), ('InARP',))
        self.assertEqual(ARP.__index__(), EtherType.Address_Resolution_Protocol)
        self.assertEqual(proto.__length_hint__(), 28)

    def test_vlan_length_hint_is_stable(self) -> None:
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        from pcapkit.protocols.link.s_tag.protocol import S_Tag

        for klass in (C_Tag, S_Tag):
            with self.subTest(protocol=klass.__name__):
                self.assertEqual(object.__new__(klass).__length_hint__(), 4)

    def test_arp_cached_properties_expose_grouped_addresses_and_types(self) -> None:
        from pcapkit.const.arp.hardware import Hardware
        from pcapkit.const.arp.operation import Operation
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link.arp.protocol import ARP

        arp = object.__new__(ARP)
        arp._info = types.SimpleNamespace(
            htype=Hardware.Ethernet,
            ptype=EtherType.Internet_Protocol_version_4,
            hlen=6,
            plen=4,
            oper=Operation.REQUEST,
            sha='00:11:22:33:44:55',
            spa='192.0.2.1',
            tha='66:77:88:99:aa:bb',
            tpa='192.0.2.2',
            len=28,
        )

        self.assertEqual(arp.length, 28)
        self.assertEqual(arp.src.hardware, '00:11:22:33:44:55')
        self.assertEqual(arp.src.protocol, '192.0.2.1')
        self.assertEqual(arp.dst.hardware, '66:77:88:99:aa:bb')
        self.assertEqual(arp.dst.protocol, '192.0.2.2')
        self.assertEqual(arp.type.hardware, Hardware.Ethernet)
        self.assertEqual(arp.type.protocol, EtherType.Internet_Protocol_version_4)

    def test_ethernet_make_data_preserves_core_fields(self) -> None:
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        data = DummyData(
            dst='aa:bb:cc:dd:ee:ff',
            src='11:22:33:44:55:66',
            type=EtherType.Address_Resolution_Protocol,
            __next_type__=None,
        )

        values = Ethernet._make_data(data)

        self.assertEqual(values['dst'], 'aa:bb:cc:dd:ee:ff')
        self.assertEqual(values['src'], '11:22:33:44:55:66')
        self.assertEqual(values['type'], EtherType.Address_Resolution_Protocol)
        self.assertIn('payload', values)

    def test_arp_index_and_make_data_preserve_expected_values(self) -> None:
        from pcapkit.const.arp.hardware import Hardware
        from pcapkit.const.arp.operation import Operation
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link.arp.protocol import ARP

        data = DummyData(
            htype=Hardware.Ethernet,
            ptype=EtherType.Internet_Protocol_version_4,
            hlen=6,
            plen=4,
            oper=Operation.REPLY,
            sha='00:aa:bb:cc:dd:ee',
            spa='198.51.100.1',
            tha='11:22:33:44:55:66',
            tpa='198.51.100.2',
            __next_type__=None,
        )

        self.assertEqual(ARP.__index__(), EtherType.Address_Resolution_Protocol)
        values = ARP._make_data(data)
        self.assertEqual(values['oper'], Operation.REPLY)
        self.assertEqual(values['sha'], '00:aa:bb:cc:dd:ee')
        self.assertEqual(values['tpa'], '198.51.100.2')
        self.assertIn('payload', values)

    def test_arp_make_builds_schema_with_resolved_addresses(self) -> None:
        from pcapkit.const.arp.hardware import Hardware
        from pcapkit.const.arp.operation import Operation
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link.arp.protocol import ARP

        proto = object.__new__(ARP)
        schema = proto.make(
            htype=Hardware.Ethernet,
            ptype=EtherType.Internet_Protocol_version_4,
            hlen=6,
            plen=4,
            oper=Operation.REPLY,
            sha='00:aa:bb:cc:dd:ee',
            spa='198.51.100.1',
            tha='11:22:33:44:55:66',
            tpa='198.51.100.2',
        )

        self.assertEqual(schema.htype, Hardware.Ethernet)
        self.assertEqual(schema.ptype, EtherType.Internet_Protocol_version_4)
        self.assertEqual(schema.oper, Operation.REPLY)
        self.assertEqual(schema.sha, b'\x00\xaa\xbb\xcc\xdd\xee')
        self.assertEqual(schema.spa, b'\xc6\x33\x64\x01')
        self.assertEqual(schema.tha, b'\x11\x22\x33\x44\x55\x66')
        self.assertEqual(schema.tpa, b'\xc6\x33\x64\x02')

    def test_arp_proto_resolve_rejects_a_bool(self) -> None:
        """A :obj:`bool` protocol address must not be silently packed. See #540.

        ``bool`` is an :class:`int` subclass, so unguarded,
        ``ipaddress.IPv4Address(True)``/``ipaddress.IPv6Address(True)`` convert
        without complaint. Measured without the fix:

        .. code-block:: text

           ARP._make_proto_resolve(True, IPv4) -> 00000001  (i.e. 0.0.0.1)
           OSPF._make_id_numbers(True)         -> 00000001  (i.e. 0.0.0.1)

        Both IPv4 and IPv6 branches share the same guard, so both are checked here.
        """
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link.arp.protocol import ARP
        from pcapkit.utilities.exceptions import BaseError, FieldValueError

        proto = object.__new__(ARP)

        for ptype in (EtherType.Internet_Protocol_version_4, EtherType.Internet_Protocol_version_6):
            with self.subTest(ptype=ptype):
                with self.assertRaises(FieldValueError) as context:
                    proto._make_proto_resolve(True, ptype)  # type: ignore[arg-type]
                self.assertIsInstance(context.exception, BaseError)
                self.assertIn('must not be a bool', str(context.exception))
                self.assertIn('int(True)', str(context.exception))

        # the guard leaves a real address on either family packing as given
        self.assertEqual(
            proto._make_proto_resolve('198.51.100.9', EtherType.Internet_Protocol_version_4),
            b'\xc6\x33\x64\x09')
        self.assertEqual(
            proto._make_proto_resolve('2001:db8::9', EtherType.Internet_Protocol_version_6),
            b'\x20\x01\x0d\xb8' + b'\x00' * 11 + b'\x09')

    def test_vlan_make_data_preserves_tci_and_type(self) -> None:
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.const.vlan.priority_level import PriorityLevel
        from pcapkit.protocols.link.vlan.protocol import VLAN

        # ``_make_data`` is shared plumbing on the abstract base, so it is
        # reachable from the base itself as well as from either concrete tag.
        class DummyTCI(dict):
            __getattr__ = dict.__getitem__

        class DummyData(dict):
            __getattr__ = dict.__getitem__

        data = DummyData(
            tci=DummyTCI(pcp=PriorityLevel.BE, dei=False, vid=100),
            type=EtherType.Internet_Protocol_version_6,
            __next_type__=None,
        )

        values = VLAN._make_data(data)
        self.assertEqual(values['tci']['pcp'], PriorityLevel.BE)
        self.assertEqual(values['tci']['dei'], False)
        self.assertEqual(values['tci']['vid'], 100)
        self.assertEqual(values['type'], EtherType.Internet_Protocol_version_6)
        self.assertIn('payload', values)

    def test_l2tp_base_is_abstract_and_carries_no_header(self) -> None:
        """The base holds the family, not a header shape.

        The versions do not share one: all that is common is the version nibble
        in the first 16-bit word. So the base defines no ``read``/``make`` and
        binds no schema, exactly as ``internet.ip.IP`` does for its family.

        """
        from pcapkit.protocols.link.l2tp.protocol import L2TP
        from pcapkit.protocols.link.l2tpv2.protocol import L2TPv2
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3
        from pcapkit.protocols.link.l2tp.schema import L2TP as SchemaL2TP

        self.assertEqual(L2TP.__abstractmethods__,
                         frozenset({'name', 'read', 'make', 'length'}))
        with self.assertRaises(TypeError):
            object.__new__(L2TP)

        self.assertTrue(issubclass(L2TPv2, L2TP))
        self.assertEqual(L2TPv2.__abstractmethods__, frozenset())
        # v2 binds the RFC 2661 schema; the version-agnostic base binds none of
        # its own, so this must be stated on the subclass, not inherited.
        self.assertIs(L2TPv2.__schema__, SchemaL2TP)

        # Canonical family name first, then each member's label, so
        # ``protocol='L2TP'`` selects any member (#2976, #3011).
        self.assertEqual(L2TP.id(), ('L2TP', 'L2F', 'L2TPv2', 'L2TPv3'))
        self.assertEqual(L2TPv2.id(), ('L2TP', 'L2TPv2'))
        self.assertEqual(L2TPv2.id()[0], 'L2TP')
        self.assertEqual(L2TPv3.id(), ('L2TP', 'L2TPv3'))
        self.assertEqual(L2TPv3.__abstractmethods__, frozenset())

        self.assertEqual(L2TP.__module__, 'pcapkit.protocols.link.l2tp.protocol')
        self.assertEqual(L2TPv2.__module__, 'pcapkit.protocols.link.l2tpv2.protocol')

    def test_l2tpv2_index_is_its_udp_port_and_make_data_preserves_flags(self) -> None:
        from pcapkit.const.reg.apptype import UDP
        from pcapkit.protocols.link.l2tp.protocol import L2TP
        from pcapkit.protocols.link.l2tpv2.protocol import L2TPv2

        data = DummyData(
            flags=DummyData(type=True, len=True, prio=False, reserved=0),
            version=2,
            length=32,
            tunnelid=3,
            sessionid=4,
            ns=5,
            nr=6,
            offset=0,
            __next_type__=None,
        )
        proto = object.__new__(L2TPv2)

        # The abstract base's registry index is UDP port 1701, where UDP dispatches it
        # (#2976), and v2's is the same (#2627). IP protocol 115 names L2TPv3 instead.
        self.assertEqual(L2TP.__index__(), 1701)
        self.assertIs(type(L2TPv2.__index__()), int)
        self.assertEqual(int(proto), int(UDP.l2tp))
        self.assertEqual(int(proto), 1701)
        self.assertEqual(proto.__length_hint__(), 16)
        values = L2TPv2._make_data(data)
        self.assertEqual(values['type'], True)
        self.assertEqual(values['priority'], False)
        self.assertEqual(values['version'], 2)
        self.assertEqual(values['tunnel_id'], 3)
        self.assertEqual(values['session_id'], 4)
        self.assertIn('payload', values)

    def test_link_schema_callbacks_resolve_payload_fields(self) -> None:
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.corekit.fields.misc import PayloadField
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.link.ethernet.schema import callback_payload

        custom_type = EtherType.get(0x88B5)
        registry = Ethernet.__proto__
        had_original = custom_type in registry
        original = registry.get(custom_type)
        try:
            direct_field = PayloadField()
            registry[custom_type] = Raw
            callback_payload(direct_field, {'type': custom_type})
            self.assertIs(direct_field.protocol, Raw)

            descriptor_field = PayloadField()
            registry[custom_type] = ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw')
            callback_payload(descriptor_field, {'type': custom_type})
            self.assertIs(descriptor_field.protocol, Raw)

            # Resolving a registered descriptor leaves the descriptor in place:
            # a memoised class would go stale on a reload (#1559).
            self.assertIsInstance(registry[custom_type], ModuleDescriptor)

            # An *unregistered* EtherType still resolves to Raw, and must not be
            # recorded on the way: the registry is Link.__proto__, shared by
            # every Link subclass in the process, so an inserting lookup here
            # turns parsing into registration and makes Link.register afterwards
            # report an overwrite of something nobody registered.
            registry.pop(custom_type, None)
            keys = set(registry)
            missing_field = PayloadField()
            callback_payload(missing_field, {'type': custom_type})
            self.assertIs(missing_field.protocol, Raw)
            self.assertNotIn(custom_type, registry)
            self.assertEqual(set(registry), keys)
        finally:
            if had_original:
                registry[custom_type] = original
            else:
                registry.pop(custom_type, None)

    def test_link_base_layer_registry_and_protocol_reader(self) -> None:
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.corekit.module import ModuleDescriptor
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.protocols.link.link import Link
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import RegistryError

        link = object.__new__(Ethernet)
        link._read_unpack = mock.Mock(return_value=int(EtherType.Internet_Protocol_version_6))

        self.assertEqual(link.layer, 'Link')
        self.assertEqual(link._read_protos(2), EtherType.Internet_Protocol_version_6)

        registry = Link.__dict__['__proto__']
        custom_code = EtherType.get(0x88B5)
        original = registry.get(custom_code)
        try:
            Link.register(custom_code, ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw'))
            self.assertIs(registry[custom_code], Raw)

            class Other(Raw):
                pass

            # ``register`` resolves a ``ModuleDescriptor`` before storing it,
            # so the entry above is already the plain ``Raw`` class, not the
            # descriptor -- passing ``Raw`` again would be the same-object
            # no-op that the identity guard from GitHub issue #718 makes silent
            # (see ``test_link_register_stays_quiet_on_same_object_reregistration``).
            # A genuinely different class is needed to warn here.
            with mock.patch('pcapkit.protocols.link.link.warn') as warn:
                Link.register(custom_code, Other)
            warn.assert_called_once()
            with self.assertRaises(RegistryError):
                Link.register(custom_code, object)
        finally:
            if original is None:
                registry.pop(custom_code, None)
            else:
                registry[custom_code] = original

    def test_link_register_stays_quiet_on_same_object_reregistration(self) -> None:
        """GitHub issue #718: replaying a call with the identical class is a no-op.

        This guards against the guard firing on presence alone, so that the
        *second* of two calls registering the exact same class under the exact
        same code warns about an overwrite that never happens. Matches the
        identity guard :func:`register_protocol
        <pcapkit.foundation.registry.protocols.register_protocol>` applies.

        """
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link.link import Link
        from pcapkit.protocols.misc.raw.protocol import Raw

        registry = Link.__dict__['__proto__']
        custom_code = EtherType.get(0x88B6)
        original = registry.get(custom_code)
        try:
            with mock.patch('pcapkit.protocols.link.link.warn') as warn:
                Link.register(custom_code, Raw)
                Link.register(custom_code, Raw)
            warn.assert_not_called()
        finally:
            if original is None:
                registry.pop(custom_code, None)
            else:
                registry[custom_code] = original

    def test_ethernet_properties_read_make_and_mac_helpers(self) -> None:
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.protocols.link.ethernet.schema import Ethernet as SchemaEthernet
        from pcapkit.utilities.exceptions import ProtocolError

        ethernet = object.__new__(Ethernet)
        ethernet._info = types.SimpleNamespace(
            dst='aa:bb:cc:dd:ee:ff',
            src='11:22:33:44:55:66',
            type=EtherType.Address_Resolution_Protocol,
        )

        self.assertEqual(ethernet.name, 'Ethernet Protocol')
        self.assertEqual(ethernet.length, 14)
        self.assertEqual(ethernet.protocol, EtherType.Address_Resolution_Protocol)
        self.assertEqual(ethernet.src, '11:22:33:44:55:66')
        self.assertEqual(ethernet.dst, 'aa:bb:cc:dd:ee:ff')

        reader = object.__new__(Ethernet)
        reader.__cached__ = {}
        reader._data = b'\x00' * 60
        reader.__header__ = SchemaEthernet(
            dst=b'\xaa\xbb\xcc\xdd\xee\xff',
            src=b'\x11\x22\x33\x44\x55\x66',
            type=EtherType.Address_Resolution_Protocol,
            payload=b'arp',
        )
        reader._decode_next_layer = mock.Mock(side_effect=lambda data, proto, length: data)
        data = reader.read()
        self.assertEqual(data.dst, 'aa:bb:cc:dd:ee:ff')
        self.assertEqual(data.src, '11:22:33:44:55:66')
        reader._decode_next_layer.assert_called_once()

        maker = object.__new__(Ethernet)
        schema = maker.make(
            dst='aa-bb-cc-dd-ee-ff',
            src=b'11:22:33:44:55:66',
            type=EtherType.Internet_Protocol_version_6,
            payload=b'payload',
        )
        self.assertEqual(schema.dst, b'\xaa\xbb\xcc\xdd\xee\xff')
        self.assertEqual(schema.src, b'\x11\x22\x33\x44\x55\x66')
        self.assertEqual(schema.type, EtherType.Internet_Protocol_version_6)

        self.assertEqual(maker._read_mac_addr(b'\xaa\xbb\xcc\xdd\xee\xff'), 'aa:bb:cc:dd:ee:ff')
        with self.assertRaises(ProtocolError):
            maker._make_mac_addr('not-a-mac')

    def test_arp_read_variants_and_address_resolution_helpers(self) -> None:
        from pcapkit.const.arp.hardware import Hardware
        from pcapkit.const.arp.operation import Operation
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.link.arp.protocol import ARP
        from pcapkit.protocols.link.arp.schema import ARP as SchemaARP
        from pcapkit.utilities.exceptions import ProtocolError

        def read_operation(oper: int) -> tuple[str, str]:
            proto = object.__new__(ARP)
            proto.__cached__ = {}
            proto._data = b'\x00' * 28
            proto.__header__ = SchemaARP(
                htype=Hardware.Ethernet,
                ptype=EtherType.Internet_Protocol_version_4,
                hlen=6,
                plen=4,
                oper=oper,
                sha=b'\x00\x11\x22\x33\x44\x55',
                spa=b'\xc0\x00\x02\x01',
                tha=b'\x66\x77\x88\x99\xaa\xbb',
                tpa=b'\xc0\x00\x02\x02',
                payload=b'',
            )
            proto._decode_next_layer = mock.Mock(side_effect=lambda data, proto, length: data)
            data = proto.read()
            self.assertEqual(str(data.spa), '192.0.2.1')
            self.assertEqual(str(data.tpa), '192.0.2.2')
            return proto.alias, proto.name

        self.assertEqual(read_operation(5), ('DRARP', 'Dynamic Reverse Address Resolution Protocol'))
        self.assertEqual(read_operation(8), ('InARP', 'Inverse Address Resolution Protocol'))
        self.assertEqual(read_operation(3), ('RARP', 'Reverse Address Resolution Protocol'))

        arp = object.__new__(ARP)
        self.assertEqual(arp._read_addr_resolve(b'\x01\x02', Hardware.Experimental_Ethernet), '0102')
        self.assertEqual(arp._read_addr_resolve(b'\x00\x11\x22\x33\x44\x55', Hardware.Ethernet),
                         '00:11:22:33:44:55')
        self.assertEqual(arp._read_proto_resolve(b'\x20\x01\x0d\xb8' + b'\x00' * 12,
                                                 EtherType.Internet_Protocol_version_6),
                         ip_address('2001:db8::'))
        self.assertEqual(arp._read_proto_resolve(b'\x01\x02', EtherType.get(0x88B5)), '0102')

        self.assertEqual(arp._make_addr_resolve(b'raw', Hardware.Experimental_Ethernet), b'raw')
        with self.assertRaises(ProtocolError):
            arp._make_addr_resolve('not-a-mac', Hardware.Ethernet)

        self.assertEqual(arp._make_proto_resolve('2001:db8::1',
                                                 EtherType.Internet_Protocol_version_6),
                         ip_address('2001:db8::1').packed)
        self.assertEqual(arp._make_proto_resolve('c0000209', EtherType.get(0x88B5)), b'\xc0\x00\x02\x09')
        self.assertEqual(arp._make_proto_resolve(ip_address('192.0.2.9'), EtherType.get(0x88B5)),
                         ip_address('192.0.2.9').packed)
        self.assertEqual(arp._make_proto_resolve(b'bytes', EtherType.get(0x88B5)), b'bytes')

        schema = arp.make(
            htype=Hardware.Experimental_Ethernet,
            ptype=EtherType.Internet_Protocol_version_6,
            hlen=3,
            plen=16,
            oper=Operation.REPLY,
            sha=b'abc',
            spa='2001:db8::1',
            tha=b'def',
            tpa='2001:db8::2',
        )
        self.assertEqual(schema.sha, b'abc')
        self.assertEqual(schema.spa, ip_address('2001:db8::1').packed)

    def test_l2tp_properties_read_and_make_variants(self) -> None:
        from pcapkit.const.l2tp.type import Type
        from pcapkit.protocols.link.l2tpv2.protocol import L2TPv2
        from pcapkit.protocols.link.l2tp.schema import L2TP as SchemaL2TP

        l2tp = object.__new__(L2TPv2)
        l2tp._info = types.SimpleNamespace(
            hdr_len=12,
            flags=types.SimpleNamespace(type=Type.Data),
        )

        self.assertEqual(l2tp.name, 'Layer 2 Tunnelling Protocol version 2')
        self.assertEqual(l2tp.alias, 'L2TPv2')
        self.assertEqual(l2tp.version, 2)
        # info_name comes from the abstract base and is version-independent, so
        # a consumer finds the datagram under ``l2tp`` whichever version it was.
        self.assertEqual(l2tp.info_name, 'l2tp')
        self.assertEqual(l2tp.length, 12)
        self.assertEqual(l2tp.type, Type.Data)

        reader = object.__new__(L2TPv2)
        reader.__header__ = SchemaL2TP(
            flags={'type': Type.Control, 'len': True, 'seq': True, 'offset': True,
                   'prio': True, 'reserved_1': 0, 'reserved_2': 0,
                   'reserved_3': 0, 'version': 2},
            length=24,
            tunnel_id=1,
            session_id=2,
            ns=3,
            nr=4,
            offset=2,
            payload=b'xxpayload',
        )
        reader._read_fileng = mock.Mock(return_value=b'\x00\x00')
        reader._decode_next_layer = mock.Mock(side_effect=lambda data, proto, length: data)
        data = reader.read()
        self.assertTrue(data.flags.len)
        self.assertTrue(data.flags.seq)
        self.assertTrue(data.flags.offset)
        self.assertEqual(data.hdr_len, 16)
        reader._read_fileng.assert_called_once_with(2)

        reader_no_flags = object.__new__(L2TPv2)
        reader_no_flags.__cached__ = {}
        reader_no_flags._data = b'\x00' * 14
        reader_no_flags.__header__ = SchemaL2TP(
            flags={'type': Type.Data, 'len': False, 'seq': False, 'offset': False,
                   'prio': False, 'reserved_1': 0, 'reserved_2': 0,
                   'reserved_3': 0, 'version': 2},
            length=None,
            tunnel_id=5,
            session_id=6,
            ns=None,
            nr=None,
            offset=None,
            payload=b'payload',
        )
        reader_no_flags._decode_next_layer = mock.Mock(side_effect=lambda data, proto, length: data)
        data_no_flags = reader_no_flags.read()
        self.assertIsNone(data_no_flags.length)
        self.assertIsNone(data_no_flags.ns)
        self.assertIsNone(data_no_flags.offset)
        self.assertEqual(data_no_flags.hdr_len, 6)

        maker = object.__new__(L2TPv2)
        schema = maker.make(
            type=Type.Control,
            priority=True,
            total_length=20,
            tunnel_id=7,
            session_id=8,
            ns=9,
            nr=10,
            offset=2,
            payload=b'payload',
        )
        self.assertTrue(schema.flags['len'])
        self.assertTrue(schema.flags['seq'])
        self.assertTrue(schema.flags['offset'])
        self.assertTrue(schema.flags['prio'])
        self.assertEqual(schema.tunnel_id, 7)

    def test_vlan_properties_read_and_make_variants(self) -> None:
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.const.vlan.priority_level import PriorityLevel
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        from pcapkit.protocols.link.vlan.schema import TCI as SchemaTCI
        from pcapkit.protocols.link.vlan.schema import VLAN as SchemaVLAN

        vlan = object.__new__(C_Tag)
        vlan._info = types.SimpleNamespace(type=EtherType.Internet_Protocol_version_4)

        self.assertEqual(vlan.name, '802.1Q Customer VLAN Tag Type')
        self.assertEqual(vlan.alias, '802.1Q')
        self.assertEqual(vlan.info_name, 'c_tag')
        self.assertEqual(vlan.length, 4)
        self.assertEqual(vlan.protocol, EtherType.Internet_Protocol_version_4)

        reader = object.__new__(C_Tag)
        reader.__cached__ = {}
        reader._data = b'\x00' * 18
        reader.__header__ = SchemaVLAN(
            tci={'pcp': PriorityLevel.EE, 'dei': True, 'vid': 4094},
            type=EtherType.Internet_Protocol_version_6,
            payload=b'payload',
        )
        reader._decode_next_layer = mock.Mock(side_effect=lambda data, proto, length: data)
        data = reader.read()
        self.assertEqual(data.tci.pcp, PriorityLevel.EE)
        self.assertTrue(data.tci.dei)
        self.assertEqual(data.tci.vid, 4094)
        self.assertEqual(data.type, EtherType.Internet_Protocol_version_6)

        explicit_length = object.__new__(C_Tag)
        explicit_length.__header__ = reader.__header__
        explicit_length._decode_next_layer = mock.Mock(side_effect=lambda data, proto, length: data)
        self.assertEqual(explicit_length.read(64).type, EtherType.Internet_Protocol_version_6)
        explicit_length._decode_next_layer.assert_called_once()

        maker = object.__new__(C_Tag)
        schema = maker.make(
            pcp=PriorityLevel.CA,
            dei=True,
            vid=100,
            type=EtherType.Internet_Protocol_version_6,
            payload=b'payload',
        )
        self.assertEqual(schema.tci['pcp'], PriorityLevel.CA)
        self.assertTrue(schema.tci['dei'])
        self.assertEqual(schema.tci['vid'], 100)

        explicit_schema = maker.make(
            tci=SchemaTCI(pcp=PriorityLevel.VI, dei=False, vid=200),
            type=EtherType.Address_Resolution_Protocol,
        )
        self.assertEqual(explicit_schema.tci['pcp'], PriorityLevel.VI)
        self.assertFalse(explicit_schema.tci['dei'])
        self.assertEqual(explicit_schema.type, EtherType.Address_Resolution_Protocol)

    def test_vlan_dei_is_read_from_the_dei_bit_not_the_pcp(self) -> None:
        """``read`` reports the DEI bit as the DEI flag, not ``bool(tci['pcp'])``.

        Reading it from the PCP is wrong in both directions, and invisible
        whenever the two happen to agree -- which is why the case below pins
        them in *dis*agreement.

        """
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.const.vlan.priority_level import PriorityLevel
        from pcapkit.protocols.link.c_tag.protocol import C_Tag
        from pcapkit.protocols.link.s_tag.protocol import S_Tag
        from pcapkit.protocols.link.vlan.schema import VLAN as SchemaVLAN

        cases = (
            # priority set, drop-eligible clear -- reading the PCP says True here
            (PriorityLevel.CA, False, False),
            # priority clear, drop-eligible set -- reading the PCP says False here
            (PriorityLevel.BE, True, True),
            (PriorityLevel.BE, False, False),
            (PriorityLevel.CA, True, True),
        )
        for klass in (C_Tag, S_Tag):
            for pcp, dei, expected in cases:
                with self.subTest(protocol=klass.__name__, pcp=pcp, dei=dei):
                    reader = object.__new__(klass)
                    reader.__cached__ = {}
                    reader._data = b'\x00' * 18
                    reader.__header__ = SchemaVLAN(
                        tci={'pcp': pcp, 'dei': dei, 'vid': 42},
                        type=EtherType.Internet_Protocol_version_4,
                        payload=b'payload',
                    )
                    reader._decode_next_layer = mock.Mock(
                        side_effect=lambda data, proto, length: data)
                    data = reader.read()
                    self.assertIs(data.tci.dei, expected)
                    self.assertEqual(data.tci.pcp, pcp)
                    self.assertEqual(data.tci.vid, 42)

if __name__ == '__main__':
    unittest.main()
